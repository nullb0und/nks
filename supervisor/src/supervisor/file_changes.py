"""Review and persist approved project file changes and their undo records."""

import difflib
import hashlib
import os
import re
import sqlite3
import stat
import sys
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from typing import IO
from uuid import uuid4

from supervisor.private_files import private_directory
from supervisor.project_paths import ProjectConflict, ProjectFile, ProjectRoot, relative_parts
from supervisor.script_scanner import scan_script

FILE_MUTATIONS = frozenset({"file.submit", "file.delete"})
FILE_WRITE_LIMIT = 10 * 1024**2
CHANGE_ID = re.compile(r"[0-9]{8}T[0-9]{12}Z-[a-f0-9]{32}")
HASH = re.compile(r"[a-f0-9]{64}")
_SCRIPTS = {".sh", ".bash", ".zsh", ".py", ".pyw", ".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx"}
_STARTUP = {".bashrc", ".profile", ".bash_profile", ".zshrc", ".zprofile"}


class ChangeDenied(ValueError):
    """Internal denial code; the runtime receives only the bare verdict."""


@dataclass(frozen=True)
class FileChange:
    name: str
    previous: ProjectFile | None
    data: bytes | None
    sha256: str | None
    mode: int
    windows_acl: bytes | None
    diff: str
    added: int
    removed: int
    id: str


@contextmanager
def grant_database(store: Path) -> Iterator[sqlite3.Connection]:
    private_directory(store.parent)
    if store.is_symlink() or store.is_junction():
        raise OSError("Invalid file grant store")
    with closing(sqlite3.connect(store)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS grants (
            path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, mtime INTEGER NOT NULL,
            size INTEGER NOT NULL, granted_at TEXT NOT NULL)""")
        yield db


def save_grant(db: sqlite3.Connection, name: str, digest: str, size: int, mtime_ns: int) -> None:
    db.execute(
        "INSERT OR REPLACE INTO grants VALUES (?, ?, ?, ?, ?)",
        (name, digest, mtime_ns, size, datetime.now(UTC).isoformat()),
    )


def _file_text(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        return None
    return None if any(ord(char) < 32 and char not in "\r\n\t" for char in text) else text


def _lines(text: str) -> list[str]:
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _diff(
    old: str, new: str, name: str, *, creating: bool, deleting: bool
) -> tuple[str, int, int, str]:
    if max(old.count("\n") + old.count("\r"), new.count("\n") + new.count("\r")) > 100_000:
        raise ChangeDenied("diff_limit")
    before = _lines(old)
    after = _lines(new)
    old_name = "/dev/null" if creating else f"a/{name}"
    new_name = "/dev/null" if deleting else f"b/{name}"
    if before == after:
        return "", 0, 0, ""
    # Avoid quadratic diff work for adversarial or very large line sequences.
    if len(before) * len(after) <= 2_000_000:
        lines = list(difflib.unified_diff(before, after, fromfile=old_name, tofile=new_name))
    else:
        old_range = f"1,{len(before)}" if before else "0,0"
        new_range = f"1,{len(after)}" if after else "0,0"
        lines = [
            f"--- {old_name}\n",
            f"+++ {new_name}\n",
            f"@@ -{old_range} +{new_range} @@\n",
            *("-" + line for line in before),
            *("+" + line for line in after),
        ]
    additions = [line[1:] for line in lines[2:] if line.startswith("+")]
    removed = sum(line.startswith("-") for line in lines[2:])
    diff = "".join(
        line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for line in lines
    )
    return diff, len(additions), removed, "".join(additions)


def plan_change(
    name: str,
    previous: ProjectFile | None,
    data: bytes | None,
    executable: bool,
    source: str,
    max_growth: int | None,
    scan_secret: Callable[[bytes, float], tuple[str | None, bool]],
    deadline: float,
) -> FileChange:
    old = previous.data if previous is not None else b""
    before = _file_text(old)
    after = _file_text(data or b"")
    if before is None or after is None:
        raise ChangeDenied("binary_or_type_change")
    mode = stat.S_IMODE(previous.info.st_mode) if previous is not None else 0o600
    if mode & 0o7000 or (
        data is not None and executable != (sys.platform != "win32" and bool(mode & 0o111))
    ):
        raise ChangeDenied("executable_change")
    if data is not None:
        if max_growth is not None and old and len(data) > len(old) * max_growth:
            raise ChangeDenied("size_growth")
        if scan_secret(data, deadline)[0] is not None:
            raise ChangeDenied("secret_detected")
        if (
            Path(name).suffix.casefold() in _SCRIPTS
            or Path(source).suffix.casefold() in _SCRIPTS
            or Path(name).name.casefold() in _STARTUP
            or after.startswith("#!")
        ) and not scan_script(after):
            raise ChangeDenied("dangerous_script")
        if "\r\n" in before and "\r" not in after and "\n" not in before.replace("\r\n", ""):
            after = after.replace("\n", "\r\n")
            data = after.encode()
    diff, added, removed, additions = _diff(
        before, after, name, creating=previous is None, deleting=data is None
    )
    if additions and scan_secret(additions.encode(), deadline)[0] is not None:
        raise ChangeDenied("secret_detected")
    if monotonic() >= deadline:
        raise TimeoutError
    return FileChange(
        name,
        previous,
        data,
        None if data is None else hashlib.sha256(data).hexdigest(),
        mode,
        previous.windows_acl if previous is not None else None,
        diff,
        added,
        removed,
        _change_id(),
    )


def _change_id() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid4().hex


def _sync_directory(directory: Path) -> None:
    if sys.platform != "win32":
        fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _write_private(path: Path, data: bytes) -> None:
    private_directory(path.parent)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    _sync_directory(path.parent)


def _write_backup(
    store: Path, root: ProjectRoot, change: FileChange, previous: ProjectFile
) -> None:
    directory = store.parent / "backups" / change.id
    path = directory.joinpath(*relative_parts(change.name))
    # Secure the base directory before making any nested backup directories.
    private_directory(directory.parent)
    directory.mkdir(mode=0o700)
    _write_private(path, previous.data)
    parent = path.parent
    while parent != store.parent:
        _sync_directory(parent)
        parent = parent.parent
    _sync_directory(store.parent)
    with grant_database(store) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS backups (
            id TEXT PRIMARY KEY, path TEXT NOT NULL, project_root TEXT NOT NULL,
            device TEXT NOT NULL, inode TEXT NOT NULL, old_hash TEXT NOT NULL,
            new_hash TEXT, mode INTEGER NOT NULL, windows_acl BLOB)""")
        db.execute(
            "INSERT INTO backups VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                change.id,
                change.name,
                str(root.path),
                str(root.identity[0]),
                str(root.identity[1]),
                previous.sha256,
                change.sha256,
                stat.S_IMODE(previous.info.st_mode),
                previous.windows_acl,
            ),
        )


def commit_change(
    store: Path,
    root: ProjectRoot,
    change: FileChange,
    deadline: float,
    active: Callable[[], bool],
) -> None:
    candidate = root.path.joinpath(*relative_parts(change.name))
    # Recheck the bytes after durable approval and before saving/publishing.
    actual = root.snapshot(candidate, FILE_WRITE_LIMIT, deadline)
    expected = change.previous
    if (actual.sha256 if actual else None) != (expected.sha256 if expected else None) or (
        actual is not None
        and expected is not None
        and (
            actual.info.st_mode != expected.info.st_mode
            or actual.windows_acl != expected.windows_acl
        )
    ):
        raise ProjectConflict("File changed after review")
    if actual is not None:
        _write_backup(store, root, change, actual)
    _write_private(store.parent / "diffs" / f"{change.id}.diff", change.diff.encode())
    with grant_database(store) as db:
        root.replace_file(
            candidate, actual, change.data, change.mode, change.windows_acl, deadline, active
        )
        if change.sha256 is None:
            db.execute("DELETE FROM grants WHERE path = ?", (change.name,))
        else:
            assert change.data is not None
            save_grant(
                db, change.name, change.sha256, len(change.data), candidate.stat().st_mtime_ns
            )


def _read_private(stream: IO[bytes], limit: int) -> bytes:
    result = stream.read(limit + 1)
    if len(result) > limit:
        raise ValueError("Private artifact exceeds limit")
    return result


def read_diff(directory: Path, change_id: str, digest: str) -> str | None:
    if CHANGE_ID.fullmatch(change_id) is None:
        return None
    try:
        root = ProjectRoot(str(directory))
        path = root.resolve(("diffs", f"{change_id}.diff"))
        with root.open_file(path) as stream:
            if os.fstat(stream.fileno()).st_size > 256 * 1024:
                return "[Diff exceeds the drawer preview limit]"
            data = _read_private(stream, 256 * 1024)
        return data.decode() if hashlib.sha256(data).hexdigest() == digest else None
    except (OSError, ValueError):
        return None


def restore_backup(store: Path, backup_id: str, protected: tuple[Path, ...]) -> str:
    if CHANGE_ID.fullmatch(backup_id) is None or not store.is_file():
        raise FileNotFoundError
    with grant_database(store) as db:
        if (
            db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='backups'"
            ).fetchone()
            is None
        ):
            raise FileNotFoundError
        row = db.execute("SELECT * FROM backups WHERE id = ?", (backup_id,)).fetchone()
        if row is None:
            raise FileNotFoundError
    _, name, project, device, inode, old_hash, new_hash, mode, acl = row
    if not isinstance(old_hash, str) or HASH.fullmatch(old_hash) is None:
        raise ChangeDenied("invalid_backup")
    root = ProjectRoot(project)
    candidate = root.path.joinpath(*relative_parts(name))
    if (
        root.identity != (int(device), int(inode))
        or any(candidate.is_relative_to(path) for path in protected)
        or ".git" in (part.casefold() for part in candidate.parts)
    ):
        raise ChangeDenied("invalid_project_entry")
    directory = ProjectRoot(str(store.parent))
    path = directory.resolve(("backups", backup_id, *relative_parts(name)))
    with directory.open_file(path) as stream:
        data = _read_private(stream, FILE_WRITE_LIMIT)
    if hashlib.sha256(data).hexdigest() != old_hash:
        raise ChangeDenied("invalid_backup")
    deadline = monotonic() + 5
    current = root.snapshot(candidate, FILE_WRITE_LIMIT, deadline)
    if (current.sha256 if current else None) != new_hash:
        raise ProjectConflict("File changed after backup")
    diff, added, removed, _ = _diff(
        (current.data if current else b"").decode(),
        data.decode(),
        name,
        creating=current is None,
        deleting=False,
    )
    restored = FileChange(
        name,
        current,
        data,
        old_hash,
        mode,
        acl,
        diff,
        added,
        removed,
        _change_id(),
    )
    commit_change(store, root, restored, deadline, lambda: True)
    return old_hash
