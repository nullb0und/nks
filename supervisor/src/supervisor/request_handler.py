"""Fail-closed, policy-backed handling for runtime tool requests."""

import asyncio
import hashlib
import logging
from collections.abc import Awaitable, Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from functools import lru_cache
from threading import Event
from time import monotonic
from typing import Any, Literal, Protocol, runtime_checkable
from uuid import UUID

from supervisor.file_broker import FILE_REQUESTS, FileAccess, FileBroker
from supervisor.file_changes import ChangeDenied
from supervisor.mcp_contract import McpSchemas
from supervisor.mcp_output import command_result
from supervisor.mcp_read import READ_CHUNK_BYTES, ReadDeclined, collect_file, read_file
from supervisor.mcp_types import (
    BeginTaskArguments,
    BeginTaskResult,
    ReadFileArguments,
    ReadFileResult,
    RunCommandArguments,
    RunCommandResult,
    SessionInfoResult,
    WriteFileArguments,
    WriteFileResult,
)
from supervisor.metrics import RequestMetrics
from supervisor.policy import Decision, PolicyEvent, PolicySet, PolicySnapshot, Rule
from supervisor.policy.adapter import events_from_message
from supervisor.policy.mcp import guest_exec_policy, inspect_command
from supervisor.policy.models import PathMatch
from supervisor.policy.paths import (
    is_protected_workspace_read,
    is_protected_workspace_write,
    normalize_path,
)
from supervisor.project_archive import WorkspaceFile
from supervisor.project_paths import ProjectConflict, ProjectLocked
from supervisor.script_scanner import scan_script
from supervisor.secret_filter import filter_secrets
from supervisor.sessions import SessionManager

log = logging.getLogger(__name__)
__all__ = ["RequestHandler", "events_from_message"]
_REQUEST_TYPES = frozenset({"exec.request", "host.request", "net.connect"} | FILE_REQUESTS)


class AuditSink(Protocol):
    def record(self, event: Mapping[str, Any]) -> None: ...


@runtime_checkable
class DurableAuditSink(AuditSink, Protocol):
    async def record_durable(self, event: Mapping[str, Any], timeout: float) -> None: ...


@dataclass(frozen=True)
class McpAudit:
    tool: str
    request_id: UUID | None
    client: str
    started: float
    action: str = ""
    client_version: str | None = None

    def event(self, kind: str, outcome: str, **fields: Any) -> dict[str, Any]:
        return {
            "type": kind,
            "tool": self.tool,
            "request_id": str(self.request_id) if self.request_id is not None else None,
            "client": self.client,
            **({"client_version": self.client_version} if self.client_version is not None else {}),
            "arguments": {},
            "decision": "declined",
            "outcome": outcome,
            "latency_ms": (monotonic() - self.started) * 1000,
            **({"action": self.action} if self.action else {}),
            **fields,
        }


def mcp_audit_arguments(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Project validated MCP arguments without content or report codes."""
    metadata: dict[str, Any] = {}
    for key in ("path", "from_workspace", "version"):
        if isinstance(value := arguments.get(key), str):
            metadata[key] = normalize_path(value, "posix") if value.startswith("/") else value
    if isinstance(content := arguments.get("content"), str):
        encoded = content.encode("utf-8")
        metadata.update(
            content_sha256=hashlib.sha256(encoded).hexdigest(), content_bytes=len(encoded)
        )
    for key in ("offset", "limit", "command", "cwd", "timeout_s"):
        if key in arguments:
            metadata[key] = arguments[key]
    if isinstance(summary := arguments.get("summary"), str):
        encoded = filter_secrets(summary).text.encode("utf-8")
        metadata.update(
            summary_sha256=hashlib.sha256(encoded).hexdigest(), summary_bytes=len(encoded)
        )
    return metadata


def _matched_rule_ids(decision: Decision) -> list[str]:
    return list(
        dict.fromkeys(
            ([decision.rule_id] if decision.rule_id else [])
            + [hit.removeprefix("matched:") for hit in decision.trace if hit.startswith("matched:")]
        )
    )


def _set_verdict(record: dict[str, Any], allow: bool) -> None:
    record["allow"] = allow
    if "decision" in record:
        record["decision"] = "allowed" if allow else "declined"


@lru_cache(maxsize=16)
def _container_file_policy(
    rules: tuple[Rule, ...], kind: Literal["file_read", "file_write"]
) -> PolicySet:
    guest_rules = []
    for rule in rules:
        match = rule.match
        if isinstance(match, PathMatch) and match.kind in {"path", "file_write"}:
            # Preserve case for the Linux guest even when the policy was loaded on Windows.
            guest_match = match.model_copy(update={"glob": match.glob.replace("\\", "/")})
            guest_rules.append(rule.model_copy(update={"match": guest_match}))
    roots = ("/workspace", "/host") if kind == "file_read" else ("/workspace",)
    return PolicySet(rules=tuple(guest_rules), permitted_roots=roots)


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

    async def _claim(self, session_id: str, request_id: str) -> bool:
        async with self._lock:
            seen = self._seen.setdefault(session_id, set())
            if request_id in seen:
                with suppress(Exception):
                    self._metrics.record_duplicate()
                return False
            if session_id in self._locked_sessions or len(seen) >= self.capacity:
                # Keep the session locked until teardown, without evicting IDs.
                self._locked_sessions.add(session_id)
                return False
            seen.add(request_id)
            return True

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
        file_broker: FileBroker | None = None,
        still_running: Callable[[], bool] | None = None,
    ) -> dict[str, Any] | None:
        request_id = message.get("id")
        if not isinstance(request_id, str) or not request_id:
            log.warning("request_ignored reason=invalid_id session=%s", session_id)
            return None
        if not await self._claim(session_id, request_id):
            return None

        started = monotonic()
        decision = Decision(allow=False, source="default")
        kind = message.get("type")
        is_file = isinstance(kind, str) and kind in FILE_REQUESTS
        file_access: FileAccess | None = None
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
                if is_file:
                    assert isinstance(kind, str)
                    if file_broker is not None and schema_version >= 3:
                        file_access = await asyncio.to_thread(
                            file_broker.prepare,
                            kind,
                            message["payload"],
                            snapshot.policy_set,
                            started + self.timeout,
                        )
                        decision = file_access.decision
                elif (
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
        if file_access is not None:
            record_payload.update(file_access.metadata)
        if is_file and isinstance(path := record_payload.get("path"), str):
            record_payload["path"] = path.encode("utf-8", errors="replace").decode("utf-8")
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
            "rule_ids": _matched_rule_ids(decision),
            "latency_ms": latency_ms,
            "policy_hash": snapshot.policy_hash if snapshot is not None else None,
            "payload": record_payload,
        }
        try:
            if is_file:
                allow = await self._file_result(
                    audit_writer,
                    file_broker,
                    file_access,
                    record,
                    started + self.timeout,
                    still_running,
                )
            elif audit_writer is not None:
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
        await self._publish_decision(record, allow, started)
        reply = {"id": request_id, "allow": allow}
        if allow and file_access is not None and file_access.result is not None:
            return {**reply, "result": file_access.result}
        return reply

    async def _publish_decision(self, record: dict[str, Any], allow: bool, started: float) -> None:
        try:
            remaining = self.timeout - (monotonic() - started)
            if remaining > 0:
                await asyncio.wait_for(asyncio.to_thread(self.publish, record), timeout=remaining)
        except Exception:
            log.warning("request_event_publish_failed")
        with suppress(Exception):
            self._metrics.record_decision(allow, (monotonic() - started) * 1000)

    async def handle_mcp_write(
        self,
        session_id: str,
        call: McpAudit,
        arguments: WriteFileArguments,
        snapshot: PolicySnapshot | None,
        *,
        audit_writer: DurableAuditSink | None,
        audit_completion: Callable[[dict[str, Any]], Awaitable[bool]],
        still_running: Callable[[], bool],
        dispatch: Callable[[WriteFileArguments, Callable[[str], None]], Awaitable[dict[str, Any]]],
    ) -> WriteFileResult | None:
        """Authorize a validated container write and record its execution outcome."""
        content = arguments["content"]
        metadata = mcp_audit_arguments(arguments)

        async def write(
            path: str, correlate: Callable[[str], None]
        ) -> tuple[WriteFileResult | None, dict[str, Any]]:
            reply = await dispatch({"path": path, "content": content}, correlate)
            count = reply.get("bytes_written")
            if (
                reply.get("type") == "fs.write.result"
                and type(count) is int
                and count == metadata["content_bytes"]
            ):
                return {"bytes_written": count}, {}
            return None, {}

        return await self._handle_mcp_file(
            session_id,
            call,
            "file_write",
            metadata,
            snapshot,
            audit_writer=audit_writer,
            audit_completion=audit_completion,
            still_running=still_running,
            operation=write,
        )

    async def handle_mcp_read(
        self,
        session_id: str,
        call: McpAudit,
        arguments: ReadFileArguments,
        snapshot: PolicySnapshot | None,
        *,
        audit_writer: DurableAuditSink | None,
        audit_completion: Callable[[dict[str, Any]], Awaitable[bool]],
        still_running: Callable[[], bool],
        dispatch: Callable[[dict[str, Any], Callable[[str], None]], Awaitable[dict[str, Any]]],
    ) -> ReadFileResult | None:
        """Authorize a complete bounded scan and record the outcome of the projected page."""
        offset = arguments.get("offset", 0)
        limit = arguments.get("limit", READ_CHUNK_BYTES)
        metadata = {**mcp_audit_arguments(arguments), "offset": offset, "limit": limit}

        async def read(
            path: str, correlate: Callable[[str], None]
        ) -> tuple[ReadFileResult | None, dict[str, Any]]:
            async def fetch(chunk: dict[str, Any]) -> dict[str, Any]:
                return await dispatch(chunk, correlate)

            return await read_file(path, offset, limit, fetch, still_running)

        return await self._handle_mcp_file(
            session_id,
            call,
            "file_read",
            metadata,
            snapshot,
            audit_writer=audit_writer,
            audit_completion=audit_completion,
            still_running=still_running,
            operation=read,
        )

    async def handle_mcp_session(
        self,
        session_id: str,
        call: McpAudit,
        arguments: BeginTaskArguments | dict[str, Any],
        snapshot: PolicySnapshot | None,
        *,
        sessions: SessionManager,
        audit_writer: DurableAuditSink | None,
        audit_completion: Callable[[dict[str, Any]], Awaitable[bool]],
        still_running: Callable[[], bool],
    ) -> BeginTaskResult | SessionInfoResult | None:
        name: Literal["begin_task", "session_info"] = (
            "begin_task" if call.tool == "begin_task" else "session_info"
        )
        summary = filter_secrets(arguments["summary"]) if name == "begin_task" else None
        metadata = mcp_audit_arguments(arguments)
        audit_fields = {"redacted": True} if summary is not None and summary.changed else {}

        def evaluate() -> Decision:
            assert snapshot is not None
            return snapshot.policy_set.evaluate(PolicyEvent(kind="capability", capability=name))

        async def operation(
            _correlate: Callable[[str], None],
        ) -> tuple[BeginTaskResult | SessionInfoResult, dict[str, Any]]:
            if summary is not None:
                assert call.request_id is not None
                task = sessions.append_task(UUID(session_id), summary.text, call.request_id)
                return {"recorded": True}, {"task_context": task.model_dump(mode="json")}
            info = sessions.mcp_info(UUID(session_id))
            filtered_fields = {key: filter_secrets(str(value)) for key, value in info.items()}
            info = SessionInfoResult(
                project_name=filtered_fields["project_name"].text,
                image=filtered_fields["image"].text,
                policy_name=filtered_fields["policy_name"].text,
                started_at=filtered_fields["started_at"].text,
                version=info["version"],
            )
            changed = any(field.changed for field in filtered_fields.values())
            McpSchemas().outputs["session_info"].validate(info)
            return info, ({"redacted": True} if changed else {})

        return await self._handle_mcp_action(
            session_id,
            call,
            metadata,
            snapshot,
            protected=lambda: False,
            evaluate=evaluate,
            audit_writer=audit_writer,
            audit_completion=audit_completion,
            still_running=still_running,
            operation=operation,
            read_only=name == "session_info",
            audit_fields=audit_fields,
        )

    async def handle_mcp_command(
        self,
        session_id: str,
        call: McpAudit,
        arguments: RunCommandArguments,
        snapshot: PolicySnapshot | None,
        *,
        audit_writer: DurableAuditSink | None,
        audit_completion: Callable[[dict[str, Any]], Awaitable[bool]],
        still_running: Callable[[], bool],
        dispatch: Callable[[str, dict[str, Any], Callable[[str], None]], Awaitable[dict[str, Any]]],
    ) -> RunCommandResult | None:
        metadata = mcp_audit_arguments(arguments)
        command, cwd = arguments["command"], arguments.get("cwd", "/workspace")
        timeout_s = arguments.get("timeout_s", 120)
        metadata.update(cwd=cwd, timeout_s=timeout_s)
        scripts: tuple[str, ...] = ()

        def evaluate() -> Decision:
            nonlocal scripts
            plan = inspect_command(command, cwd)
            scripts = plan.scripts
            assert snapshot is not None
            return guest_exec_policy(snapshot.policy_set.rules).evaluate_all(plan.events)

        async def prepare() -> bool:
            for path in scripts:

                async def read(
                    file_path: str, correlate: Callable[[str], None]
                ) -> tuple[bool | None, dict[str, Any]]:
                    async def fetch(payload: dict[str, Any]) -> dict[str, Any]:
                        return await dispatch("fs.read", payload, correlate)

                    data = await collect_file(file_path, fetch, still_running, cap=256 * 1024)
                    passed = await asyncio.to_thread(scan_script, data.decode("utf-8"))
                    return (True if passed else None), {
                        "content_bytes": len(data),
                        "content_sha256": hashlib.sha256(data).hexdigest(),
                    }

                internal = McpAudit(
                    call.tool,
                    call.request_id,
                    call.client,
                    call.started,
                    f"script.read:{path}",
                    client_version=call.client_version,
                )
                passed = await self._handle_mcp_file(
                    session_id,
                    internal,
                    "file_read",
                    {"path": path},
                    snapshot,
                    audit_writer=audit_writer,
                    audit_completion=audit_completion,
                    still_running=still_running,
                    operation=read,
                )
                if not passed:
                    return False
            return True

        async def execute(
            correlate: Callable[[str], None],
        ) -> tuple[RunCommandResult | None, dict[str, Any]]:
            operation_id = ""

            def remember(value: str) -> None:
                nonlocal operation_id
                operation_id = value
                correlate(value)

            reply = await dispatch(
                "exec.run", {"command": command, "cwd": cwd, "timeout_s": timeout_s}, remember
            )
            if (
                reply.get("type") != "exec.result"
                or reply.get("request_id") != operation_id
                or reply.get("log_path") != f"/workspace/.sa/logs/{operation_id}.txt"
            ):
                raise ValueError("Invalid executor result")
            return await asyncio.to_thread(command_result, reply)

        return await self._handle_mcp_action(
            session_id,
            call,
            metadata,
            snapshot,
            protected=lambda: False,
            evaluate=evaluate,
            audit_writer=audit_writer,
            audit_completion=audit_completion,
            still_running=still_running,
            operation=execute,
            list_operation_ids=True,
            prepare=prepare,
        )

    async def handle_mcp_project(
        self,
        session_id: str,
        call: McpAudit,
        arguments: dict[str, Any],
        snapshot: PolicySnapshot | None,
        *,
        broker: FileBroker | None,
        audit_writer: DurableAuditSink | None,
        audit_completion: Callable[[dict[str, Any]], Awaitable[bool]],
        still_running: Callable[[], bool],
        dispatch: Callable[[dict[str, Any], Callable[[str], None]], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any] | None:
        """Use the session's SA-28/29 broker for every project operation."""
        started = monotonic()
        deadline = started + self.timeout
        stopped = Event()

        def active() -> bool:
            return not stopped.is_set() and still_running()

        name = arguments["path"]
        kind = {
            "list_project": "file.list",
            "open_project_file": "file.request",
            "propose_project_change": "file.submit",
        }[call.tool]
        payload = {"path": name}
        content = None
        if kind == "file.submit":
            content = arguments["content"].encode("utf-8") if "content" in arguments else None
            payload.update(
                base_hash=arguments["version"],
                container_path=arguments.get("from_workspace", "/workspace/.saw-proposal"),
            )
        record = {
            **call.event(
                "policy.verdict", "policy_denied", arguments=mcp_audit_arguments(arguments)
            ),
            "request_type": kind,
            "event_type": kind,
            "allow": False,
            "source": "default",
            "rule_ids": [],
            "policy_hash": snapshot.policy_hash if snapshot else None,
            "payload": {"path": name},
        }
        access: FileAccess | None = None
        operation_ids: list[str] = []
        loop = asyncio.get_running_loop()

        async def workspace(path: str, cap: int) -> WorkspaceFile:
            if snapshot is None or is_protected_workspace_read(path) or cap < 1:
                raise ChangeDenied("invalid_workspace_file")
            policy = _container_file_policy(snapshot.policy_set.rules, "file_read")
            decision = await asyncio.to_thread(
                policy.evaluate, PolicyEvent(kind="file_read", path=path)
            )
            if not decision.allow:
                raise ChangeDenied("source_policy_denied")

            async def fetch(value: dict[str, Any]) -> dict[str, Any]:
                if not active():
                    raise ChangeDenied("inactive_session")
                return await dispatch(value, operation_ids.append)

            data = await collect_file(path, fetch, active, cap=cap)
            return WorkspaceFile(data, False)

        def pull(path: str, cap: int, until: float) -> WorkspaceFile:
            future = asyncio.run_coroutine_threadsafe(workspace(path, cap), loop)
            try:
                incoming = future.result(timeout=max(0, until - monotonic()))
                if broker is not None and broker.pull is not None:
                    # Preserve SA-29's regular-file and mode checks. The archive
                    # must contain the same bytes the executor just read.
                    archived = broker.pull(path, cap, until)
                    if archived.data != incoming.data:
                        raise ChangeDenied("workspace_changed")
                    return archived
                return incoming
            finally:
                future.cancel()

        result: dict[str, Any] | None = None
        try:
            async with asyncio.timeout(self.timeout):
                if not await self._claim(session_id, str(call.request_id)):
                    record["outcome"] = "request_ignored"
                elif not active():
                    record["outcome"] = "inactive_session"
                elif broker is None or snapshot is None:
                    record["outcome"] = "project_unavailable"
                else:
                    access = await asyncio.to_thread(
                        broker.prepare,
                        kind,
                        payload,
                        snapshot.policy_set,
                        deadline,
                        content=content,
                        pull=pull,
                    )
                    record.update(
                        allow=access.decision.allow,
                        source=access.decision.source,
                        rule_ids=_matched_rule_ids(access.decision),
                        rule_id=access.decision.rule_id,
                        payload={"path": name, **access.metadata},
                    )
                    record["outcome"] = access.metadata.get(
                        "reason", "authorized" if access.decision.allow else "policy_denied"
                    )
                if await self._file_result(audit_writer, broker, access, record, deadline, active):
                    assert access is not None and access.result is not None
                    if kind == "file.list":
                        entries = access.result["entries"]
                        result = {
                            "entries": [
                                {"name": item["name"], "kind": item["type"]} for item in entries
                            ],
                            "truncated": access.metadata["truncated"],
                        }
                    elif kind == "file.request":
                        assert access.data is not None
                        binary = access.metadata["binary"]
                        result = {
                            "container_path": access.result["path"],
                            "version": access.result["sha256"],
                            "size": access.metadata["size"],
                            "binary": binary,
                            "truncated": False,
                        }
                        if not binary:
                            text = filter_secrets(access.data.decode("utf-8")).text.encode("utf-8")
                            result["content"] = text[:READ_CHUNK_BYTES].decode(
                                "utf-8", errors="ignore"
                            )
                            result["truncated"] = len(text) > READ_CHUNK_BYTES
                    else:
                        assert access.change is not None
                        result = {
                            "version": access.change.sha256,
                            "lines_added": access.change.added,
                            "lines_removed": access.change.removed,
                        }
        except asyncio.CancelledError:
            stopped.set()
            record["outcome"] = "cancelled"
            raise
        except TimeoutError:
            stopped.set()
            record["outcome"] = "broker_timeout"
        except Exception as error:
            log.warning("mcp_project_failed error_type=%s", type(error).__name__)
            record["outcome"] = "project_operation_failed"
        finally:
            record.update(
                type="mcp.completed",
                allow=result is not None,
                decision="allowed" if result is not None else "declined",
                latency_ms=(monotonic() - started) * 1000,
                executor_request_ids=operation_ids,
            )
            if result is not None:
                record["outcome"] = "completed"
            # This also records failures before a broker or durable writer was available.
            if not await audit_completion(record):
                result = None
                _set_verdict(record, False)
            await self._publish_decision(record, result is not None, started)
        return result if active() else None

    async def _handle_mcp_file[T](
        self,
        session_id: str,
        call: McpAudit,
        kind: Literal["file_read", "file_write"],
        metadata: dict[str, Any],
        snapshot: PolicySnapshot | None,
        *,
        audit_writer: DurableAuditSink | None,
        audit_completion: Callable[[dict[str, Any]], Awaitable[bool]],
        still_running: Callable[[], bool],
        operation: Callable[
            [str, Callable[[str], None]], Awaitable[tuple[T | None, dict[str, Any]]]
        ],
    ) -> T | None:
        path: str = metadata["path"]
        protected = (
            is_protected_workspace_read if kind == "file_read" else is_protected_workspace_write
        )

        def evaluate() -> Decision:
            return (
                _container_file_policy(snapshot.policy_set.rules, kind).evaluate_all(
                    (PolicyEvent(kind=kind, path=path),)
                )
                if snapshot is not None
                else Decision(allow=False, source="default")
            )

        return await self._handle_mcp_action(
            session_id,
            call,
            metadata,
            snapshot,
            protected=lambda: protected(path),
            evaluate=evaluate,
            audit_writer=audit_writer,
            audit_completion=audit_completion,
            still_running=still_running,
            operation=lambda correlate: operation(path, correlate),
            list_operation_ids=kind == "file_read",
        )

    async def _handle_mcp_action[T](
        self,
        session_id: str,
        call: McpAudit,
        metadata: dict[str, Any],
        snapshot: PolicySnapshot | None,
        *,
        protected: Callable[[], bool],
        evaluate: Callable[[], Decision],
        audit_writer: DurableAuditSink | None,
        audit_completion: Callable[[dict[str, Any]], Awaitable[bool]],
        still_running: Callable[[], bool],
        operation: Callable[[Callable[[str], None]], Awaitable[tuple[T | None, dict[str, Any]]]],
        list_operation_ids: bool = False,
        prepare: Callable[[], Awaitable[bool]] | None = None,
        read_only: bool = False,
        audit_fields: dict[str, Any] | None = None,
    ) -> T | None:
        started = monotonic()
        outcome = "policy_denied"
        result: T | None = None
        operation_ids: list[str] = []
        rule_id: str | None = None
        evidence: dict[str, Any] = dict(audit_fields or {})
        authorized = False

        try:
            async with asyncio.timeout(self.timeout):
                if not await self._claim(session_id, str(call.request_id) + call.action):
                    outcome = "request_ignored"
                elif protected():
                    outcome = "protected_path"
                elif not still_running():
                    outcome = "inactive_session"
                elif snapshot is None:
                    outcome = "policy_unavailable"
                else:
                    decision = await asyncio.to_thread(evaluate)
                    rule_id = next(iter(_matched_rule_ids(decision)), None)
                    authorized = decision.allow
            if authorized and prepare is not None:
                outcome = "script_declined"
                authorized = await prepare()
            if authorized:
                authorized = False
                outcome = "inactive_session"
                if still_running():
                    outcome = "authorization_audit_failed"
                    if audit_writer is not None:
                        remaining = (
                            self.timeout
                            if prepare is not None
                            else self.timeout - (monotonic() - started)
                        )
                        if not read_only:
                            async with asyncio.timeout(remaining):
                                await audit_writer.record_durable(
                                    call.event(
                                        "mcp.authorized",
                                        "authorized",
                                        arguments=metadata,
                                        decision="allowed",
                                        rule_id=rule_id,
                                        **(audit_fields or {}),
                                    ),
                                    remaining,
                                )
                        authorized = True
            if authorized and still_running():
                outcome = "executor_failure"
                result, operation_evidence = await operation(operation_ids.append)
                evidence.update(operation_evidence)
                if result is not None:
                    outcome = "completed" if still_running() else "inactive_session"
                    if outcome == "inactive_session":
                        result = None
        except TimeoutError:
            if outcome != "authorization_audit_failed":
                outcome = "timeout"
        except ReadDeclined as error:
            outcome = str(error)
        except asyncio.CancelledError:
            outcome = "cancelled"
            raise
        except Exception as error:
            log.warning("mcp_file_failed error_type=%s", type(error).__name__)
        finally:
            if list_operation_ids:
                evidence["executor_request_ids"] = operation_ids
            record = call.event(
                "mcp.completed",
                outcome,
                arguments=metadata,
                decision="allowed" if result is not None else "declined",
                allow=result is not None,
                rule_id=rule_id,
                executor_request_id=operation_ids[-1] if operation_ids else None,
                **evidence,
            )
            recorded = await audit_completion(record)
            if not recorded:
                result = None
                record["allow"] = False
            await self._publish_decision(record, result is not None, started)
        return result if still_running() else None

    @staticmethod
    async def _file_result(
        writer: AuditSink | None,
        broker: FileBroker | None,
        access: FileAccess | None,
        record: dict[str, Any],
        deadline: float,
        still_running: Callable[[], bool] | None,
    ) -> bool:
        if not isinstance(writer, DurableAuditSink):
            _set_verdict(record, False)
            if writer is not None:
                writer.record(dict(record))
            return False
        _set_verdict(
            record,
            record["allow"] and (still_running is None or still_running()),
        )
        if record["allow"] and access is not None and access.change is not None and broker:
            change = access.change
            pending = {key: value for key, value in record.items() if key != "allow"}
            pending["type"] = "file.change_authorized"
            await writer.record_durable(pending, max(0.1, deadline - monotonic()))
            reason: str | None
            try:
                await asyncio.to_thread(
                    broker.apply_change, change, deadline, still_running or (lambda: True)
                )
            except ProjectConflict:
                reason = "conflict"
            except ProjectLocked:
                reason = "locked"
            except TimeoutError:
                reason = "broker_timeout"
            except Exception:
                reason = "write_failed"
            else:
                reason = None
            if reason is not None:
                _set_verdict(record, False)
                record["payload"] = {**record["payload"], "reason": reason}
            await writer.record_durable(record, max(0.1, deadline - monotonic()))
            return reason is None
        await writer.record_durable(record, max(0.1, deadline - monotonic()))
        if not record["allow"] or access is None:
            return False
        if access.data is None:
            return True
        try:
            if broker is None or (still_running is not None and not still_running()):
                raise ValueError("File grant unavailable")
            await asyncio.to_thread(broker.grant, record["payload"]["path"], access)
        except Exception:
            _set_verdict(record, False)
            await writer.record_durable(
                {
                    **record,
                    "type": "file.read_failed",
                    "allow": False,
                    "payload": {**record["payload"], "reason": "copy_failed"},
                },
                0.5,
            )
            return False
        return True

    def metrics_snapshot(self) -> dict[str, Any]:
        try:
            return self._metrics.snapshot()
        except Exception:
            return {}

    async def forget_session(self, session_id: str) -> None:
        async with self._lock:
            self._seen.pop(session_id, None)
            self._locked_sessions.discard(session_id)
