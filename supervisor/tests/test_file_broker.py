import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from time import monotonic
from uuid import uuid4

import pytest
from supervisor.audit import AuditWriter, verify
from supervisor.file_broker import FileAccess, FileBroker, FileLimits
from supervisor.policy import PolicySet, PolicySnapshot
from supervisor.policy.models import PathMatch, Rule
from supervisor.project_paths import ProjectRoot
from supervisor.request_handler import RequestHandler
from supervisor.runtime_v0 import envelope


def make_broker(
    tmp_path: Path,
    limits: FileLimits | None = None,
) -> tuple[FileBroker, PolicySet, dict[str, bytes]]:
    root = tmp_path / "project"
    root.mkdir()
    copied: dict[str, bytes] = {}
    broker = FileBroker(
        ProjectRoot(str(root)),
        tmp_path / "grants" / "files.sqlite",
        copied.__setitem__,
        limits or FileLimits(),
        (),
    )
    policy = PolicySet(
        rules=(
            Rule(id="hidden", kind="hard_deny", match=PathMatch(glob="**/hidden.txt")),
            Rule(id="read", kind="allow", match=PathMatch(glob="**")),
        ),
        permitted_roots=(str(root),),
        platform="windows" if os.name == "nt" else "posix",
    )
    return broker, policy, copied


def request(
    broker: FileBroker, policy: PolicySet, path: str, kind: str = "file.request"
) -> FileAccess:
    return broker.prepare(kind, {"path": path}, policy, monotonic() + 5)


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".",
        "../outside.txt",
        "dir/../in.txt",
        "/outside",
        "\\outside",
        "C:/outside.txt",
        "//server/folder/file",
        "ok.txt:stream",
        "ok\0.txt",
        "../",
        "%2e%2E/a",
        "%252e%252e/a",
        "dir%2f..%2fok.txt",
        "%00.txt",
        "x" * 4097,
    ],
)
def test_rejects_traversal_and_ambiguous_paths(tmp_path: Path, name: str) -> None:
    broker, policy, copied = make_broker(tmp_path)
    assert not request(broker, policy, name).decision.allow
    assert not copied


@pytest.mark.skipif(os.name != "nt", reason="Win32 file aliases")
@pytest.mark.parametrize("name", ["CON", "NUL.txt", "COM1", "LPT¹.txt", "AUX .log", "SECRET~1.TXT"])
def test_windows_aliases_are_denied(tmp_path: Path, name: str) -> None:
    broker, policy, copied = make_broker(tmp_path)
    assert not request(broker, policy, name).decision.allow
    assert not copied


@pytest.mark.skipif(os.name == "nt", reason="Linux symlinks and special files")
def test_symlinks_hard_links_and_replacement_after_realpath(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    broker, policy, copied = make_broker(tmp_path)
    root = broker.root.path
    outside = tmp_path / "outside"
    outside.write_text("host-only fixture")
    (root / "passwd").symlink_to("/etc/passwd")
    (root / "internal.txt").write_text("inside")
    (root / "inside-link").symlink_to(root / "internal.txt")
    os.link(outside, root / "alias")
    if sys.platform != "win32":
        os.mkfifo(root / "pipe")
    for name in ("passwd", "inside-link", "alias", "pipe"):
        assert not request(broker, policy, name).decision.allow
    check = broker.root.resolve

    def swap(parts: tuple[str, ...]) -> Path:
        candidate = check(parts)
        candidate.rename(root / "saved.txt")
        candidate.symlink_to(outside)
        return candidate

    monkeypatch.setattr(broker.root, "resolve", swap)
    assert not request(broker, policy, "internal.txt").decision.allow
    assert not copied


@pytest.mark.skipif(os.name != "nt", reason="Windows junction")
def test_windows_junction_and_swap_after_realpath(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broker, policy, copied = make_broker(tmp_path)
    root = broker.root.path
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "fixture.txt").write_text("outside")
    target = root / "nested"
    target.mkdir()
    (target / "fixture.txt").write_text("inside")
    check = broker.root.resolve

    def swap(parts: tuple[str, ...]) -> Path:
        candidate = check(parts)
        target.rename(root / "old")
        subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(target), str(outside)],
            check=True,
            capture_output=True,
        )
        return candidate

    with monkeypatch.context() as patch:
        patch.setattr(broker.root, "resolve", swap)
        assert not request(broker, policy, "nested/fixture.txt").decision.allow
    assert not request(broker, policy, "nested/fixture.txt").decision.allow
    assert request(broker, policy, ".", "file.list").result == {
        "entries": [{"name": "old", "type": "directory"}],
    }
    assert not copied


def test_root_replacement_is_denied(tmp_path: Path) -> None:
    broker, policy, copied = make_broker(tmp_path)
    root = broker.root.path
    root.rename(tmp_path / "original")
    root.mkdir()
    (root / "inside.txt").write_text("replacement")
    assert not request(broker, policy, "inside.txt").decision.allow
    assert not copied


def test_long_relative_path_in_nested_directories(tmp_path: Path) -> None:
    broker, policy, _ = make_broker(tmp_path)
    parts = ("a" * 80, "b" * 80, "c" * 80, "d" * 80, "notes.txt")
    path = broker.root.path.joinpath(*parts)
    path.parent.mkdir(parents=True)
    path.write_text("inside")
    assert request(broker, policy, "/".join(parts)).decision.allow


def test_list_caps_visible_entries(tmp_path: Path) -> None:
    broker, policy, _ = make_broker(tmp_path)
    for index in range(2001):
        (broker.root.path / f"fixture-{index}.txt").touch()
    (broker.root.path / ".env").touch()
    result = request(broker, policy, ".", "file.list").result
    assert result is not None and len(result["entries"]) == 2000
    assert all(
        entry["type"] == "file" and entry["name"].startswith("fixture-")
        for entry in result["entries"]
    )


def test_limit_boundary_and_benign_quoted_text(tmp_path: Path) -> None:
    broker, policy, _ = make_broker(tmp_path)
    source = broker.root.path / "notes.txt"
    prefix = b'status = "hello"\n'
    source.write_bytes(prefix + b"x" * (broker.limits.file_bytes - len(prefix)))
    assert request(broker, policy, "notes.txt").decision.allow


def test_listing_filters_floor_and_custom_rules(tmp_path: Path) -> None:
    broker, policy, copied = make_broker(tmp_path)
    root = broker.root.path
    for name in (
        ".env.local",
        "private.pem",
        "tls.key",
        "id_rsa.pub",
        ".ssh/id",
        ".aws/settings",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git/config",
        "deep/credentials.dev",
        "hidden.txt",
        "readme.txt",
    ):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture")
        assert request(broker, policy, name).decision.allow == (name == "readme.txt")
    listing = request(broker, policy, ".", "file.list")
    assert listing.result == {
        "entries": [
            {"name": ".git", "type": "directory"},
            {"name": "deep", "type": "directory"},
            {"name": "readme.txt", "type": "file"},
        ]
    }
    assert request(broker, policy, ".git", "file.list").result == {"entries": []}
    assert not copied


@pytest.mark.parametrize(
    "limits",
    [
        FileLimits(file_bytes=4),
        FileLimits(reads=1),
        FileLimits(session_bytes=6),
    ],
)
def test_limits_and_binary_snapshot(tmp_path: Path, limits: FileLimits) -> None:
    broker, policy, copied = make_broker(tmp_path, limits)
    root = broker.root.path
    data = b"\x00\xff\x01x"
    (root / "picture").write_bytes(data)
    (root / "large").write_bytes(b"12345")
    allowed = request(broker, policy, "picture")
    assert allowed.decision.allow and allowed.metadata["binary"] is True
    assert allowed.result == {"path": "/host/picture", "sha256": allowed.metadata["sha256"]}
    (root / "picture").write_bytes(b"new data")
    broker.grant("picture", allowed)
    assert copied == {"picture": data}
    assert request(broker, policy, "large").metadata["reason"] == "file_limit"
    with closing(sqlite3.connect(broker.store)) as db:
        grant = db.execute("SELECT path, sha256, mtime, size, granted_at FROM grants").fetchone()
    assert grant[:2] == ("picture", hashlib.sha256(data).hexdigest())
    assert grant[2] == allowed.mtime_ns and grant[3] == len(data) and grant[4]


def test_secret_denial_and_durable_audit_before_copy(tmp_path: Path) -> None:
    broker, policy, copied = make_broker(tmp_path)
    root = broker.root.path
    secret = b"-----BEGIN " + b"PRIVATE KEY-----\nfixture-not-a-real-key"
    (root / "hidden-in-binary").write_bytes(b"\x00\xff" + secret)
    (root / "notes.txt").write_text("notes")
    session = uuid4()
    audit_root = tmp_path / "audit"
    audit = audit_root / "sessions" / str(session) / "audit.jsonl"

    def assert_audited(name: str, content: bytes) -> None:
        assert '"path":"notes.txt"' in audit.read_text(encoding="utf-8")
        copied[name] = content

    broker.copy = assert_audited

    async def run() -> None:
        handler = RequestHandler()
        writer = await AuditWriter.open(audit_root, session, started_at="2026-11-24T00:00:00Z")
        snapshot = PolicySnapshot(policy, "a" * 64, "test", None)
        try:
            for name, allow in (("hidden-in-binary", False), ("notes.txt", True)):
                message = envelope(session, "file.request", {"path": name}, version=4)
                verdict = await handler.handle(
                    str(session),
                    message,
                    snapshot,
                    audit_writer=writer,
                    file_broker=broker,
                    schema_version=4,
                )
                assert verdict is not None and verdict["allow"] is allow
                if not allow:
                    assert set(verdict) == {"id", "allow"}
        finally:
            await writer.close()

    asyncio.run(run())
    assert copied == {"notes.txt": b"notes"}
    assert verify(audit, anchor=True).valid
    text = audit.read_text(encoding="utf-8")
    assert "fixture-not-a-real-key" not in text and "BEGIN PRIVATE" not in text
    records = [json.loads(line)["event"] for line in text.splitlines()]
    assert records[1]["payload"]["secret_type"] == "Private Key"
    assert records[2]["payload"]["sha256"] == hashlib.sha256(b"notes").hexdigest()
