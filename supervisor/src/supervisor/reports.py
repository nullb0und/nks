"""User-authorized, one-use access to an allowlisted audit summary."""

import hashlib
import secrets
from collections import Counter
from collections.abc import Awaitable, Callable
from time import monotonic
from typing import Any
from uuid import UUID

from supervisor.policy.normalizer import Unparseable, normalize_command
from supervisor.secret_filter import filter_secrets

CODE_TTL = 600
LIMIT = 1000


class ReportCodes:
    def __init__(self) -> None:
        self._codes: dict[str, tuple[UUID, float]] = {}

    def issue(self, session_id: UUID) -> str:
        now = monotonic()
        self._codes = {
            key: value
            for key, value in self._codes.items()
            if value[1] > now and value[0] != session_id
        }
        while True:
            raw = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(7))
            code = raw[:4] + "-" + raw[4:]
            key = hashlib.sha256(code.encode()).hexdigest()
            if key not in self._codes:
                self._codes[key] = (session_id, now + CODE_TTL)
                return code

    def consume(self, code: str) -> UUID | None:
        # No await between lookup and removal: concurrent calls cannot reuse a code.
        value = self._codes.pop(hashlib.sha256(code.encode()).hexdigest(), None)
        return value[0] if value is not None and monotonic() < value[1] else None


async def summarize(
    session_id: UUID,
    page: Callable[[UUID, int], Awaitable[dict[str, Any]]],
) -> dict[str, Any]:
    actions: list[dict[str, Any]] = []
    tasks: list[str] = []
    changes: dict[str, dict[str, Any]] = {}
    hosts: set[str] = set()
    counts: Counter[str] = Counter()
    tools: Counter[str] = Counter()
    truncated = False
    cursor = -1

    # Scan metadata first so even an earlier task mentioning a later rule ID is redacted.
    private: set[str] = set()
    completed_requests: set[tuple[str, str]] = set()
    while True:
        data = await page(session_id, cursor)
        for row in data["events"]:
            event = row["event"]
            if (
                event.get("type") == "mcp.completed"
                and not event.get("action")
                and isinstance(request_id := event.get("request_id"), str)
                and isinstance(tool := event.get("tool"), str)
            ):
                completed_requests.add((request_id, tool))
            for key in ("rule_id", "policy_hash"):
                if isinstance(value := event.get(key), str) and value:
                    private.add(value)
            private.update(
                value for value in event.get("rule_ids", []) if isinstance(value, str) and value
            )
        if not data["has_more"]:
            break
        cursor = data["events"][-1]["seq"]
    cursor = -1
    private_values = sorted(private, key=len, reverse=True)

    def clean(value: str, limit: int) -> str:
        nonlocal truncated
        text = filter_secrets(value).text
        for hidden in private_values:
            text = text.replace(hidden, "[REDACTED]")
        truncated |= len(text) > limit
        return text[:limit]

    while True:
        data = await page(session_id, cursor)
        for row in data["events"]:
            event = row["event"]
            kind = event.get("type")
            if kind == "mcp.completed" and event.get("tool") == "begin_task":
                context = event.get("task_context", {})
                if isinstance(context.get("summary"), str) and context["summary"]:
                    if len(tasks) < LIMIT:
                        tasks.append(clean(context["summary"], 1000))
                    else:
                        truncated = True
            # Authorization and completion are separate records for the same action.
            if kind not in {"policy.verdict", "mcp.completed", "mcp.attempt"}:
                continue
            if (
                kind == "policy.verdict"
                and isinstance(request_id := event.get("request_id"), str)
                and isinstance(tool := event.get("tool"), str)
                and (request_id, tool) in completed_requests
            ):
                continue
            if event.get("tool") == "get_report_data":
                continue
            decision = event.get("decision")
            if decision not in {"allowed", "declined"}:
                if type(event.get("allow")) is not bool:
                    continue
                decision = "allowed" if event["allow"] else "declined"
            tool = event.get("tool") or event.get("request_type") or "unknown"
            tool = clean(str(tool), 128)
            tools[tool] += 1
            counts[decision] += 1
            payload = event.get("payload") or event.get("arguments")
            payload = payload if isinstance(payload, dict) else {}
            action = {"at": row["ts"], "tool": tool, "decision": decision}
            command = payload.get("command")
            if isinstance(command, str):
                parsed = normalize_command(command)
                if not isinstance(parsed, Unparseable):
                    # Arguments may be file contents, inline scripts, credentials or policy text.
                    # Export normalized executable names only; never shell bodies or argv values.
                    action["command"] = clean(" ; ".join(c.argv[0] for c in parsed.commands), 1000)
            if len(actions) < LIMIT:
                actions.append(action)
            else:
                truncated = True
            if decision == "allowed":
                path = payload.get("path")
                added = payload.get("added", payload.get("lines_added"))
                removed = payload.get("removed", payload.get("lines_removed"))
                # Only relative project paths belong in the public report contract.
                if (
                    isinstance(path, str)
                    and type(added) is int
                    and type(removed) is int
                    and not path.startswith("/")
                    and "\\" not in path
                    and ":" not in path
                    and len(path.encode()) <= 4096
                    and all(p not in {"", ".", ".."} for p in path.split("/"))
                    and not any(ord(c) < 32 or ord(c) == 127 for c in path)
                ):
                    name = clean(path, 4096)
                    change = changes.setdefault(
                        name,
                        {
                            "path": name,
                            "lines_added": 0,
                            "lines_removed": 0,
                        },
                    )
                    change["lines_added"] += max(0, added)
                    change["lines_removed"] += max(0, removed)
            host = payload.get("host")
            # Hostnames only: discard credentials, URL paths and query strings.
            if (
                isinstance(host, str)
                and host
                and len(host) <= 253
                and all(c.isascii() and (c.isalnum() or c in ".-:[]") for c in host)
            ):
                hosts.add(clean(host.lower(), 253))
            cursor = row["seq"]
        if not data["has_more"]:
            break
        cursor = data["events"][-1]["seq"]
    return {
        "task_summaries": tasks,
        "actions": actions,
        "file_changes": list(changes.values())[:LIMIT],
        "network_hosts": sorted(hosts)[:LIMIT],
        "totals": {
            "actions": sum(counts.values()),
            "allowed": counts["allowed"],
            "declined": counts["declined"],
            "files_changed": len(changes),
            "network_hosts": len(hosts),
        },
        "truncated": truncated or len(hosts) > LIMIT or len(changes) > LIMIT,
        "by_tool": dict(tools),
    }
