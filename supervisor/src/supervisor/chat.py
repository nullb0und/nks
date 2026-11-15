"""Local chat history and the currently streaming turn."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from supervisor.private_files import private_directory, private_file
from supervisor.sessions import Session, SessionState

PAGE_SIZE = 100
PAGE_BYTES = 4 * 1024 * 1024
MAX_TEXT_PER_TURN = 2 * 1024 * 1024


class Transcript:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self.memory = sqlite3.connect(":memory:") if path is None else None

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        if self.memory is None:
            assert self.path is not None
            db = sqlite3.connect(self.path, timeout=0.2)
        else:
            db = self.memory
        try:
            with db:
                yield db
        finally:
            if self.memory is None:
                db.close()

    def initialize(self, session: Session) -> None:
        if self.path is not None:
            private_directory(self.path.parent)
            private_file(self.path, "")
        with self.connect() as db:
            db.execute("CREATE TABLE session (created_at TEXT NOT NULL)")
            db.execute("INSERT INTO session VALUES (?)", (session.created_at.isoformat(),))
            db.execute("CREATE TABLE chat (seq INTEGER PRIMARY KEY, row TEXT NOT NULL)")

    def append(self, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with self.connect() as db:
            db.executemany("INSERT INTO chat(row) VALUES (?)", [(json.dumps(row),) for row in rows])

    def read(self, after: int | None, before: int | None) -> tuple[list[dict[str, Any]], bool]:
        rows: list[dict[str, Any]] = []
        size = 0
        more = False
        with self.connect() as db:
            if after is not None:
                records = db.execute(
                    "SELECT seq, row FROM chat WHERE seq > ? ORDER BY seq LIMIT ?",
                    (after, PAGE_SIZE + 1),
                )
            else:
                records = db.execute(
                    "SELECT seq, row FROM chat WHERE seq < ? ORDER BY seq DESC LIMIT ?",
                    (before if before is not None else 2**63 - 1, PAGE_SIZE + 1),
                )
            for seq, row in records:
                size += len(row)
                if len(rows) == PAGE_SIZE or (rows and size > PAGE_BYTES):
                    more = True
                    break
                rows.append({"seq": seq, **json.loads(row)})
        if after is None:
            rows.reverse()
        return rows, more


def archived_sessions(root: Path | None) -> list[Session]:
    if root is None or not root.is_dir():
        return []
    sessions = []
    for directory in root.iterdir():
        try:
            session_id = UUID(directory.name)
            path = directory / "chat.sqlite"
            if str(session_id) != directory.name or directory.is_symlink() or not path.is_file():
                continue
            if path.is_symlink():
                continue
            with Transcript(path).connect() as db:
                created = datetime.fromisoformat(
                    db.execute("SELECT created_at FROM session").fetchone()[0]
                )
            sessions.append(
                Session(
                    id=session_id,
                    state=SessionState.STOPPED,
                    created_at=created,
                    updated_at=created,
                )
            )
        except (ValueError, TypeError, OSError, sqlite3.Error):
            continue
    return sessions


def tool_summary(name: str, arguments: dict[str, Any]) -> str:
    if name == "shell":
        value = arguments.get("command")
        if isinstance(value, list) and all(isinstance(part, str) for part in value):
            return " ".join(value)[:512]
        if not isinstance(value, str):
            return "Shell command"
    elif name == "http":
        try:
            return (urlsplit(arguments.get("url", "")).hostname or "HTTP request")[:512]
        except (ValueError, TypeError, AttributeError):
            return "HTTP request"
    else:
        value = arguments.get("path") or arguments.get("destination")
    return value[:512] if isinstance(value, str) else name


@dataclass
class Turn:
    id: str
    rows: list[dict[str, Any]] = field(default_factory=list)
    current_text: dict[str, Any] | None = None
    fragments: list[str] = field(default_factory=list)
    tools: dict[str, dict[str, Any]] = field(default_factory=dict)
    error: str | None = None
    cancelling: bool = False
    text_bytes: int = 0

    def accept_mock(self, result: dict[str, Any]) -> None:
        if result["content"]:
            self.accept("model.event", {"event": {"type": "text_delta", "text": result["content"]}})
        for call in result["tool_calls"]:
            self.accept("model.event", {"event": {**call, "type": "tool_call_complete"}})
        self.flush_text()

    def accept(self, kind: str, data: dict[str, Any]) -> None:
        if self.cancelling:
            return
        if kind == "model.error":
            self.error = data["code"]
            self.flush_text()
            return
        if kind != "model.event":
            return
        event = data["event"]
        if event["type"] == "text_delta":
            value = event["text"]
            size = len(value.encode())
            if self.text_bytes + size > MAX_TEXT_PER_TURN:
                return
            self.text_bytes += size
            if self.current_text is None:
                self.current_text = {"id": str(uuid4()), "kind": "agent", "text": ""}
                self.rows.append(self.current_text)
            self.fragments.append(value)
        elif event["type"] == "tool_call_complete":
            self.flush_text()
            row = {
                "id": str(uuid4()),
                "kind": "tool",
                "name": event["name"],
                "text": tool_summary(event["name"], event.get("arguments", {})),
                "status": "pending",
            }
            self.tools[event["id"]] = row
            self.rows.append(row)
        elif event["type"] == "message_stop":
            self.flush_text()

    def preview(self) -> list[dict[str, Any]]:
        return [
            {**row, "text": "".join(self.fragments)} if row is self.current_text else row
            for row in self.rows
        ]

    def flush_text(self) -> None:
        if self.current_text is not None:
            self.current_text["text"] = "".join(self.fragments)
        self.current_text = None
        self.fragments.clear()


@dataclass
class Chat:
    transcript: Transcript
    turn: Turn | None = None
    error: str | None = None

    def start(self, turn_id: str, text: str) -> Turn:
        self.transcript.append([{"id": turn_id, "kind": "user", "text": text}])
        self.error = None
        self.turn = Turn(turn_id)
        return self.turn

    def finish(self, error: str | None = None) -> None:
        turn, self.turn = self.turn, None
        if turn is None:
            return
        turn.flush_text()
        for row in turn.tools.values():
            if row["status"] == "pending":
                row["status"] = "cancelled" if turn.cancelling else "denied"
        self.error = error or turn.error
        self.transcript.append(turn.rows)
