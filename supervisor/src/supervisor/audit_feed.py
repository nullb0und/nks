"""Read committed audit records and their sequence without modifying the log."""

import os
from array import array
from collections import Counter
from dataclasses import fields
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import Any, BinaryIO
from uuid import UUID

from supervisor.audit import _GENESIS, _LINE_LIMIT, AuditError, _decode, _hash
from supervisor.policy.normalizer import Unparseable, normalize_command
from supervisor.sessions import Session, SessionState

PAGE_BYTES = 4 * 1024 * 1024

EVENT_TYPES = {
    "mcp.call": "mcp",
    "mcp.attempt": "mcp",
    "mcp.authorized": "mcp",
    "mcp.completed": "mcp",
    "exec.request": "exec",
    "file.request": "file_read",
    "file.read": "file_read",
    "file.list": "file_read",
    "file.read_failed": "file_read",
    "file.submit": "file_write",
    "file.delete": "file_write",
    "file.write": "file_write",
    "host.request": "host",
    "net.connect": "network",
}


def category(event: dict[str, Any]) -> str:
    kind = event.get("type")
    if kind == "policy.verdict":
        kind = event.get("request_type") or event.get("event_type")
    if not isinstance(kind, str):
        return "other"
    if kind.startswith("model."):
        return "model"
    if kind == "syscall" or kind.startswith("syscall."):
        return "syscall"
    if kind.startswith(("net.", "network.")):
        return "network"
    return EVENT_TYPES.get(kind, "other")


def audit_path(root: Path, session: UUID) -> Path:
    sessions = root / "sessions"
    directory = sessions / str(session)
    path = directory / "audit.jsonl"
    if any(item.is_symlink() or item.is_junction() for item in (sessions, directory, path)):
        raise FileNotFoundError("Invalid audit location")
    return path


def decode_row(line: bytes, seq: int) -> dict[str, Any]:
    try:
        if len(line) > _LINE_LIMIT or not line.endswith(b"\n"):
            raise ValueError("Invalid record length")
        row = _decode(line)
        if (
            set(row) != {"seq", "ts", "event", "prev_hash", "hash"}
            or type(row["seq"]) is not int
            or row["seq"] != seq
            or not isinstance(row["ts"], str)
            or not isinstance(row["event"], dict)
            or not isinstance(row["prev_hash"], str)
            or not isinstance(row["hash"], str)
        ):
            raise ValueError("Invalid record shape")
        return row
    except (ValueError, RecursionError) as error:
        raise AuditError(seq, "Invalid audit record") from error


def audit_sessions(root: Path) -> list[Session]:
    sessions: list[Session] = []
    directories = root / "sessions"
    if directories.is_symlink() or directories.is_junction() or not directories.is_dir():
        return sessions
    for directory in directories.iterdir():
        try:
            session = UUID(directory.name)
            if str(session) != directory.name:
                continue
            with audit_path(root, session).open("rb") as stream:
                header = decode_row(stream.readline(_LINE_LIMIT + 1), 0)
            event = header["event"]
            if event.get("type") != "session.header" or event.get("session_id") != str(session):
                continue
            started = datetime.fromisoformat(event["start_time"])
            if started.tzinfo is None:
                continue
            sessions.append(
                Session(
                    id=session, state=SessionState.STOPPED, created_at=started, updated_at=started
                )
            )
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return sessions


class AuditFeed:
    """Incremental in-memory byte index. The JSONL remains the source of events."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.offsets = array("Q")
        self.end = 0
        self.head = _GENESIS
        self.file_id: tuple[int, int] | None = None
        self.types: Counter[str] = Counter()
        self.allowed = 0
        self.denied = 0
        self.task_context: dict[str, Any] | None = None
        self.lock = Lock()

    def index(self, stream: BinaryIO, committed: int | None) -> None:
        stat = os.fstat(stream.fileno())
        file_id = (stat.st_dev, stat.st_ino)
        if self.file_id not in (None, file_id) or stat.st_size < self.end:
            raise AuditError(len(self.offsets), "Audit log changed")
        self.file_id = file_id
        size = stat.st_size if committed is None else committed
        stream.seek(self.end)
        while self.end < size:
            line = stream.readline(min(_LINE_LIMIT + 1, size - self.end))
            if committed is None and len(line) <= _LINE_LIMIT and not line.endswith(b"\n"):
                break  # A crash can leave an incomplete final line.
            seq = len(self.offsets)
            row = decode_row(line, seq)
            event = row["event"]
            if seq == 0 and (
                event.get("type") != "session.header"
                or event.get("session_id") != self.path.parent.name
            ):
                raise AuditError(seq, "Invalid audit header")
            digest = row.pop("hash")
            if row["prev_hash"] != self.head or digest != _hash(row, self.head):
                raise AuditError(seq, "Audit hash mismatch")
            self.offsets.append(self.end)
            self.end += len(line)
            self.head = digest
            self.types[category(event)] += 1
            self.allowed += event.get("allow") is True
            self.denied += event.get("allow") is False
            if event.get("type") == "mcp.completed" and event.get("tool") == "begin_task":
                context = event.get("task_context")
                if isinstance(context, dict) and isinstance(context.get("summary"), str):
                    self.task_context = context

    def page(
        self, after: int | None, before: int | None, limit: int, committed: int | None
    ) -> dict[str, Any]:
        with self.lock, self.path.open("rb") as stream:
            self.index(stream, committed)
            count = len(self.offsets)
            if after is not None:
                indices = range(after + 1, min(after + 1 + limit, count))
            else:
                last = min(count, before if before is not None else count) - 1
                indices = range(last, max(-1, last - limit), -1)
            events: list[dict[str, Any]] = []
            remaining = PAGE_BYTES
            for seq in indices:
                offset = self.offsets[seq]
                size = (self.offsets[seq + 1] if seq + 1 < count else self.end) - offset
                if events and size > remaining:
                    break
                stream.seek(offset)
                row = decode_row(stream.read(size), seq)
                body = {key: value for key, value in row.items() if key != "hash"}
                if row["hash"] != _hash(body, row["prev_hash"]):
                    raise AuditError(seq, "Audit hash mismatch")
                events.append({**row, "category": category(row["event"])})
                remaining -= size
            if after is None:
                events.reverse()
            return {
                "events": events,
                "latest_seq": count - 1,
                "has_older": bool(events and events[0]["seq"] > 0),
                "has_more": bool(after is not None and events and events[-1]["seq"] < count - 1),
                "counters": {
                    "allowed": self.allowed,
                    "denied": self.denied,
                    "by_type": dict(self.types),
                },
                "task_context": self.task_context,
            }


def parsed_command(event: dict[str, Any]) -> dict[str, Any] | None:
    if category(event) != "exec":
        return None
    payload = event.get("payload")
    command = payload.get("command") if isinstance(payload, dict) else event.get("command")
    if not isinstance(command, str):
        return None
    parsed = normalize_command(command)
    if isinstance(parsed, Unparseable):
        return {"reason": parsed.reason}
    return {
        "commands": [
            {"argv": item.argv, "background": item.background, "depth": item.depth}
            for item in parsed.commands
        ],
        "flags": [field.name for field in fields(parsed) if getattr(parsed, field.name) is True],
    }
