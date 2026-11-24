"""Fail-closed, policy-backed handling for runtime tool requests."""

import asyncio
import hashlib
import logging
from collections.abc import Callable, Mapping
from contextlib import suppress
from time import monotonic
from typing import Any, Protocol

from supervisor.metrics import RequestMetrics
from supervisor.policy import Decision, PolicySnapshot
from supervisor.policy.adapter import events_from_message
from supervisor.script_scanner import scan_script

log = logging.getLogger(__name__)
__all__ = ["RequestHandler", "events_from_message"]
_REQUEST_TYPES = frozenset(
    {"exec.request", "file.request", "file.submit", "host.request", "net.connect"}
)


class AuditSink(Protocol):
    def record(self, event: Mapping[str, Any]) -> None: ...


class RequestHandler:
    """Handle already envelope-validated requests; IDs are retained for the session lifetime."""

    def __init__(
        self,
        *,
        capacity: int = 100_000,
        timeout: float = 5.0,
        publish: Callable[[Mapping[str, Any]], None] | None = None,
    ) -> None:
        self.capacity = capacity
        self.timeout = timeout
        self.publish = publish or (lambda _event: None)
        self._metrics = RequestMetrics()
        self._seen: dict[str, set[str]] = {}
        self._locked_sessions: set[str] = set()
        self._lock = asyncio.Lock()

    async def handle(
        self,
        session_id: str,
        message: Mapping[str, Any],
        snapshot: PolicySnapshot | None,
        *,
        audit_writer: AuditSink | None = None,
        audit_required: bool = False,
        running: bool = True,
        legacy_policy_requests: bool = False,
        schema_version: int = 1,
        proxy_network: bool = False,
        proxy_guest_exec: bool = False,
        audit_context: Mapping[str, Any] | None = None,
    ) -> dict[str, str | bool] | None:
        request_id = message.get("id")
        if not isinstance(request_id, str) or not request_id:
            log.warning("request_ignored reason=invalid_id session=%s", session_id)
            return None
        async with self._lock:
            seen = self._seen.setdefault(session_id, set())
            if request_id in seen:
                with suppress(Exception):
                    self._metrics.record_duplicate()
                return None
            if session_id in self._locked_sessions or len(seen) >= self.capacity:
                self._locked_sessions.add(session_id)
                # Do not emit an unaudited verdict or evict IDs to make room.
                # Silence is a runtime deny; this session stays locked until teardown.
                return None
            seen.add(request_id)

        started = monotonic()
        decision = Decision(allow=False, source="default")
        kind = message.get("type")
        try:
            async with asyncio.timeout(self.timeout):
                if (
                    kind not in _REQUEST_TYPES
                    or not isinstance(message.get("payload"), dict)
                    or type(message.get("schema_version")) is not int
                    or message.get("schema_version") != schema_version
                    or not running
                    or snapshot is None
                ):
                    raise ValueError("request unavailable")
                if (
                    kind == "exec.request"
                    or legacy_policy_requests
                    or (kind == "net.connect" and proxy_network)
                ):

                    def evaluate() -> Decision:
                        payload = message.get("payload")
                        if (
                            kind == "exec.request"
                            and isinstance(payload, dict)
                            and "script" in payload
                            and not scan_script(payload["script"])
                        ):
                            return Decision(
                                allow=False,
                                source="default",
                                rule_id="script-scanner",
                            )
                        if legacy_policy_requests:
                            return snapshot.policy_set.evaluate_message(message)
                        events = events_from_message(message)
                        return snapshot.policy_set.evaluate_all(
                            events, proxy_guest_exec=kind == "exec.request" and proxy_guest_exec
                        )

                    if schema_version != 1:
                        # The shared SA-13 adapter currently accepts only the v1 envelope.
                        adapted_message = dict(message)
                        adapted_message["schema_version"] = 1
                        message = adapted_message

                    decision = await asyncio.to_thread(evaluate)
                # Other request classes remain explicit default-deny placeholders.
        except TimeoutError:
            decision = Decision(allow=False, source="default")
        except Exception as error:
            log.warning("request_handling_failed error_type=%s", type(error).__name__)
            decision = Decision(allow=False, source="default")

        latency_ms = (monotonic() - started) * 1000
        allow = decision.allow
        if monotonic() - started >= self.timeout:
            allow = False
        payload = message.get("payload")
        safe_payload = payload if isinstance(payload, dict) else {}
        record_payload = {
            key: value
            for key, value in safe_payload.items()
            if key
            in {
                "command",
                "cwd",
                "path",
                "destination",
                "host",
                "port",
                "protocol",
                "timeout_ms",
            }
        }
        if proxy_network and audit_context is not None:
            record_payload.update(audit_context)
        script_content = safe_payload.get("script")
        if isinstance(script_content, str):
            try:
                script_bytes = script_content.encode("utf-8", errors="strict")
                record_payload["script_sha256"] = hashlib.sha256(script_bytes).hexdigest()
                record_payload["script_bytes"] = len(script_bytes)
            except Exception:
                pass
        record = {
            "type": "policy.verdict",
            "request_id": request_id,
            "request_type": kind if isinstance(kind, str) else "unknown",
            "event_type": kind if isinstance(kind, str) else "unknown",
            "allow": allow,
            "source": decision.source,
            "rule_ids": list(
                dict.fromkeys(
                    ([decision.rule_id] if decision.rule_id else [])
                    + [
                        item.removeprefix("matched:")
                        for item in decision.trace
                        if item.startswith("matched:")
                    ]
                )
            ),
            "latency_ms": latency_ms,
            "policy_hash": snapshot.policy_hash if snapshot is not None else None,
            "payload": record_payload,
        }
        try:
            if audit_writer is not None:
                remaining = self.timeout - (monotonic() - started)
                if remaining <= 0:
                    allow = False
                    record["allow"] = False
                audit_writer.record(record)
            elif audit_required:
                allow = False
        except Exception:
            log.error("audit.write_failed session=%s", session_id)
            allow = False
        # Audit failures and missing required writers fail closed. Update queued
        # UI data to the final result; an AuditWriter exception means no record
        # was accepted, so there is no persisted allow/deny mismatch.
        record["allow"] = allow
        try:
            remaining = self.timeout - (monotonic() - started)
            if remaining > 0:
                await asyncio.wait_for(asyncio.to_thread(self.publish, record), timeout=remaining)
        except Exception:
            log.warning("request_event_publish_failed")
        with suppress(Exception):
            self._metrics.record_decision(allow, (monotonic() - started) * 1000)
        return {"id": request_id, "allow": allow}

    def metrics_snapshot(self) -> dict[str, Any]:
        try:
            return self._metrics.snapshot()
        except Exception:
            return {}

    async def forget_session(self, session_id: str) -> None:
        async with self._lock:
            self._seen.pop(session_id, None)
            self._locked_sessions.discard(session_id)
