"""Host-only session audit storage, recovery and verification."""

import argparse
import asyncio
import hashlib
import json
import os
import re
import sqlite3
import sys
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO
from uuid import UUID

import rfc8785

from supervisor import __version__
from supervisor.private_files import private_directory

_GENESIS = "0" * 64
_LIMIT = 64 * 1024
_LINE_LIMIT = _LIMIT + 1024
_FLUSH_INTERVAL = 0.025
_SECRET = re.compile(
    r"(?i)\b(?:bearer\s+[^\s,;]+|(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-)"
    r"[a-z0-9_-]{8,}|AKIA[A-Z0-9]{16}|(?:api[_-]?key|password|secret|token)"
    r"""\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+))"""
)
_SECRET_KEYS = {
    "apikey",
    "authorization",
    "cookie",
    "password",
    "secret",
    "token",
    "accesstoken",
    "refreshtoken",
    "runtimetoken",
    "controltoken",
    "clientsecret",
}
_MODEL_NUMBERS = {
    "input_bytes",
    "output_bytes",
    "prompt_tokens",
    "completion_tokens",
    "input_tokens",
    "output_tokens",
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
    "total_tokens",
    "latency_ms",
}


class AuditError(ValueError):
    def __init__(self, seq: int, reason: str):
        super().__init__(reason)
        self.seq = seq
        self.reason = reason


@dataclass(frozen=True)
class Verification:
    valid: bool
    records: int
    head: str
    broken_seq: int | None = None
    reason: str | None = None


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _decode(line: bytes) -> dict[str, Any]:
    record = json.loads(line.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(record, dict):
        raise ValueError("expected object")
    return record


def _hash(record: dict[str, Any], previous: str) -> str:
    return hashlib.sha256(bytes.fromhex(previous) + rfc8785.dumps(record)).hexdigest()


def _private_open(path: Path) -> BinaryIO:
    if path.is_symlink():
        raise OSError("Audit files cannot be symlinks")
    flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags | getattr(os, "O_BINARY", 0), 0o600)
    try:
        if sys.platform != "win32":
            os.fchmod(descriptor, 0o600)
        return os.fdopen(descriptor, "a+b")
    except BaseException:
        os.close(descriptor)
        raise


def _lock(stream: BinaryIO) -> None:
    if sys.platform == "win32":
        import msvcrt

        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _sync(stream: BinaryIO) -> None:
    stream.flush()
    os.fsync(stream.fileno())


def _scan(stream: BinaryIO, *, recover: bool = False) -> tuple[int, str, str | None, bool]:
    seq = 0
    previous = _GENESIS
    session = None
    stream.seek(0)
    while True:
        offset = stream.tell()
        line = stream.readline(_LINE_LIMIT + 1)
        if not line:
            return seq, previous, session, False
        if len(line) > _LINE_LIMIT:
            raise AuditError(seq, "oversized record")
        if not line.endswith(b"\n"):
            if recover:
                stream.truncate(offset)
                _sync(stream)
                return seq, previous, session, True
            raise AuditError(seq, "partial record")
        try:
            record = _decode(line)
            if type(record.get("seq")) is not int or record["seq"] != seq:
                raise AuditError(seq, "sequence gap")
            if set(record) != {"seq", "ts", "event", "prev_hash", "hash"}:
                raise ValueError("invalid record shape")
            if not isinstance(record["ts"], str) or not isinstance(record["event"], dict):
                raise ValueError("invalid record fields")
            if record["prev_hash"] != previous:
                raise AuditError(seq, "previous hash mismatch")
            digest = record.pop("hash")
            if digest != _hash(record, previous):
                raise AuditError(seq, "hash mismatch")
            if seq == 0:
                event = record["event"]
                if event.get("type") != "session.header":
                    raise ValueError("missing header")
                session = str(UUID(event["session_id"]))
        except AuditError:
            raise
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise AuditError(seq, "invalid record") from None
        seq += 1
        previous = digest


def _index(root: Path) -> sqlite3.Connection:
    path = root / "session-index.sqlite3"
    with _private_open(path):
        pass
    db = sqlite3.connect(path)
    try:
        db.execute(
            "CREATE TABLE IF NOT EXISTS audit_heads "
            "(session_id TEXT PRIMARY KEY, records INTEGER NOT NULL, head TEXT NOT NULL)"
        )
    except BaseException:
        db.close()
        raise
    return db


def _file_anchor(root: Path, session: str) -> tuple[int, str] | None:
    path = root / "anchors.jsonl"
    if not path.exists():
        return None
    with path.open("rb") as stream:
        return _scan_anchors(stream, session)


def _scan_anchors(
    stream: BinaryIO, session: str, *, recover: bool = False
) -> tuple[int, str] | None:
    found = None
    stream.seek(0)
    while True:
        offset = stream.tell()
        line = stream.readline(1024)
        if not line:
            return found
        if not line.endswith(b"\n"):
            if recover and len(line) < 1024:
                stream.truncate(offset)
                _sync(stream)
                return found
            raise ValueError("partial anchor")
        anchor = _decode(line)
        if anchor.get("session_id") == session:
            if found is not None:
                raise ValueError("duplicate anchor")
            found = (anchor["records"], anchor["head"])


def _database_anchor(root: Path, session: str) -> tuple[int, str] | None:
    path = root / "session-index.sqlite3"
    if not path.exists():
        return None
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute(
            "SELECT records, head FROM audit_heads WHERE session_id = ?", (session,)
        ).fetchone()
    return (row[0], row[1]) if row else None


def _anchor(root: Path, session: str, records: int, head: str) -> None:
    with closing(_index(root)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        entry = (records, head)
        with _private_open(root / "anchors.jsonl") as stream:
            existing = _scan_anchors(stream, session, recover=True)
            if existing is not None and existing != entry:
                raise ValueError("conflicting audit anchor")
            if existing is None:
                stream.write(
                    rfc8785.dumps({"session_id": session, "records": records, "head": head})
                )
                stream.write(b"\n")
                _sync(stream)
        db.execute("INSERT INTO audit_heads VALUES (?, ?, ?)", (session, records, head))


def verify(path: Path, *, anchor: bool = False) -> Verification:
    """Verify a JSONL log, optionally requiring agreement with both host anchors."""
    count = 0
    head = _GENESIS
    try:
        path = path.resolve()
        with path.open("rb") as stream:
            count, head, session, _ = _scan(stream)
        if session is None:
            raise AuditError(0, "missing session header")
        if anchor:
            root = path.parent.parent.parent
            saved = _file_anchor(root, session)
            indexed = _database_anchor(root, session)
            if saved is None or indexed is None:
                raise AuditError(count, "missing anchor")
            if saved != (count, head) or indexed != saved:
                raise AuditError(count, "anchor mismatch")
        return Verification(True, count, head)
    except AuditError as error:
        return Verification(False, count, head, error.seq, error.reason)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, sqlite3.Error):
        return Verification(False, count, head, count, "unreadable log or anchor")


def _sanitize(event: Mapping[str, Any]) -> dict[str, Any]:
    changed = False

    def clean(value: Any, depth: int = 0) -> Any:
        nonlocal changed
        if depth > 32:
            raise ValueError("event nesting limit")
        if isinstance(value, str):
            result = _SECRET.sub("[REDACTED]", value)
            changed |= result != value
            return result
        if isinstance(value, dict):
            output = {}
            for key, item in value.items():
                if re.sub(r"[^a-z]", "", key.lower()) in _SECRET_KEYS:
                    output[clean(key, depth + 1)] = "[REDACTED]"
                    changed = True
                else:
                    output[clean(key, depth + 1)] = clean(item, depth + 1)
            return output
        if isinstance(value, (list, tuple)):
            return [clean(item, depth + 1) for item in value]
        return value

    kind = event.get("type")
    # Model messages are metadata-only even if a caller supplies a full envelope.
    if isinstance(kind, str) and kind.startswith("model."):
        payload = event.get("payload")
        metadata = payload if isinstance(payload, dict) else event
        event = {
            "type": kind,
            **{
                key: metadata[key]
                for key in _MODEL_NUMBERS
                if key in metadata and type(metadata[key]) in (int, float)
            },
        }
        # Only the host's configured alias is supplied here by the model proxy.
        alias = metadata.get("model_alias")
        if isinstance(alias, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", alias):
            event["model_alias"] = alias
    try:
        result: dict[str, Any] = clean(dict(event))
        if changed:
            result["redacted"] = True
        if len(rfc8785.dumps(result)) <= _LIMIT:
            return result
    except (ValueError, TypeError, AttributeError, OverflowError):
        return {"type": "audit.invalid_event", "redacted": True}
    return {"type": "audit.truncated", "truncated": True, **({"redacted": True} if changed else {})}


class AuditWriter:
    """One consumer owns the log and acknowledges shutdown after durable anchoring."""

    def __init__(
        self, root: Path, session_id: UUID, stream: BinaryIO, lock: BinaryIO, seq: int, head: str
    ):
        self.root = root
        self.session_id = session_id
        self._stream = stream
        self._lock = lock
        self._seq = seq
        self._next_seq = seq
        self._head = head
        self.committed_bytes = os.fstat(stream.fileno()).st_size
        self._committed_seq = seq - 1
        self._updated = asyncio.Event()
        self.finished = False
        self._queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=4096)
        self._stop_task: asyncio.Task[None] | None = None
        self._task = asyncio.create_task(self._consume())

    @classmethod
    async def open(
        cls,
        root: Path,
        session_id: UUID,
        *,
        started_at: str,
        policy_hash: str | None = None,
        image_digest: str | None = None,
    ) -> "AuditWriter":
        # Initialization is synchronous so cancellation cannot orphan an acquired lock.
        directory = root / "sessions" / str(session_id)
        for path in (root, directory.parent, directory):
            private_directory(path)
        lock = _private_open(directory / "audit.lock")
        stream = None
        try:
            _lock(lock)
            stream = _private_open(directory / "audit.jsonl")
            session = str(session_id)
            with closing(_index(root)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                anchored = db.execute(
                    "SELECT 1 FROM audit_heads WHERE session_id = ?", (session,)
                ).fetchone()
                with _private_open(root / "anchors.jsonl") as anchors:
                    if anchored or _scan_anchors(anchors, session, recover=True) is not None:
                        raise AuditError(0, "session already anchored")
            seq, head, found, recovered = _scan(stream, recover=True)
            if found is not None and found != session:
                raise AuditError(0, "session header mismatch")
            writer = cls(root, session_id, stream, lock, seq, head)
            if not seq:
                writer.record(
                    {
                        "type": "session.header",
                        "session_id": session,
                        "start_time": started_at,
                        "supervisor_version": __version__,
                        "policy_hash": policy_hash,
                        "image_digest": image_digest,
                    }
                )
            if recovered:
                writer.record({"type": "recovered"})
            return writer
        except BaseException:
            if stream is not None:
                stream.close()
            lock.close()
            raise

    def record(self, event: Mapping[str, Any]) -> None:
        self.record_batch((event,))

    def record_batch(self, events: Sequence[Mapping[str, Any]]) -> None:
        self._enqueue_batch([_sanitize(event) for event in events])

    def _enqueue_batch(self, events: Sequence[dict[str, Any]]) -> int:
        if self._stop_task is not None or self._task.done():
            raise AuditError(self._seq, "writer unavailable")
        if self._queue.qsize() + len(events) > self._queue.maxsize:
            raise AuditError(self._seq, "audit queue full")
        first_seq = self._next_seq
        for event in events:
            self._queue.put_nowait(event)
        self._next_seq += len(events)
        return first_seq

    async def record_wait(self, event: Mapping[str, Any]) -> None:
        """Queue teardown records even when the normal event queue is briefly full."""
        if self._stop_task is not None or self._task.done():
            raise AuditError(self._seq, "writer unavailable")
        if not self._queue.full():
            self.record(event)
            return

        async def enqueue() -> None:
            await self._queue.put(_sanitize(event))
            self._next_seq += 1

        pending = asyncio.create_task(enqueue())
        try:
            await asyncio.wait((pending, self._task), return_when=asyncio.FIRST_COMPLETED)
            if not pending.done() or self._task.done():
                raise AuditError(self._seq, "writer unavailable")
            pending.result()
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)

    async def record_durable(self, event: Mapping[str, Any], timeout: float) -> None:
        sanitized = _sanitize(event)
        if sanitized.get("type") != event.get("type"):
            raise AuditError(self._seq, "invalid durable audit event")
        seq = self._enqueue_batch((sanitized,))
        await self.wait_after(seq - 1, timeout)
        if self._committed_seq < seq:
            raise AuditError(seq, "audit write failed")

    def _write(self, events: list[dict[str, Any]]) -> int:
        for event in events:
            record: dict[str, Any] = {
                "seq": self._seq,
                "ts": _now(),
                "event": event,
                "prev_hash": self._head,
            }
            digest = _hash(record, self._head)
            self._stream.write(rfc8785.dumps({**record, "hash": digest}) + b"\n")
            self._seq += 1
            self._head = digest
        _sync(self._stream)
        return self._stream.tell()

    async def wait_after(self, seq: int, seconds: float) -> None:
        async with asyncio.timeout(seconds):
            while self._committed_seq <= seq and not self.finished:
                self._updated.clear()
                await self._updated.wait()

    async def _consume(self) -> None:
        loop = asyncio.get_running_loop()
        try:
            while (event := await self._queue.get()) is not None:
                batch = [event]
                deadline = loop.time() + _FLUSH_INTERVAL
                stopping = False
                while len(batch) < 100:
                    try:
                        if self._queue.empty():
                            async with asyncio.timeout_at(deadline):
                                event = await self._queue.get()
                        else:
                            event = self._queue.get_nowait()
                    except TimeoutError:
                        break
                    if event is None:
                        stopping = True
                        break
                    batch.append(event)
                self.committed_bytes = await asyncio.to_thread(self._write, batch)
                self._committed_seq = self._seq - 1
                self._updated.set()
                if stopping:
                    break
            await asyncio.to_thread(_anchor, self.root, str(self.session_id), self._seq, self._head)
        finally:
            self.finished = True
            self._updated.set()
            try:
                self._stream.close()
            finally:
                self._lock.close()

    async def _finish(self, final_event: dict[str, Any] | None) -> None:
        async def signal_stop() -> None:
            if final_event is not None:
                await self._queue.put(final_event)
            await self._queue.put(None)

        signal = asyncio.create_task(signal_stop())
        try:
            await asyncio.wait((signal, self._task), return_when=asyncio.FIRST_COMPLETED)
            await self._task
        finally:
            signal.cancel()

    async def close(self, final_event: Mapping[str, Any] | None = None) -> None:
        if self._stop_task is None:
            event = _sanitize(final_event) if final_event is not None else None
            self._stop_task = asyncio.create_task(self._finish(event))
        await asyncio.shield(self._stop_task)


def main() -> None:
    parser = argparse.ArgumentParser(prog="sa-audit")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("verify")
    check.add_argument("file", type=Path)
    check.add_argument(
        "--anchor", action="store_true", help="Require matching file and SQLite anchors"
    )
    options = parser.parse_args()
    result = verify(options.file, anchor=options.anchor)
    if not result.valid:
        parser.exit(1, f"Broken seq {result.broken_seq}: {result.reason}\n")
    print(f"Verified {result.records} records, head {result.head}")
