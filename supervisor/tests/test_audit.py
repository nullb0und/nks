"""Audit durability, tamper evidence, privacy, and lifecycle integration."""

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.audit import AuditError, AuditWriter, verify
from supervisor.docker_mgr import DockerManager, RuntimeLaunch

_STARTED = "2026-11-04T00:00:00+00:00"


async def _write_log(root: Path) -> Path:
    session = uuid4()
    writer = await AuditWriter.open(root, session, started_at=_STARTED)
    for index in range(4):
        writer.record({"type": "test", "value": index})
    await writer.close()
    return root / "sessions" / str(session) / "audit.jsonl"


def test_durable_record_waits_for_preceding_audit_batch(tmp_path: Path) -> None:
    async def run() -> None:
        session = uuid4()
        writer = await AuditWriter.open(tmp_path, session, started_at=_STARTED)
        path = tmp_path / "sessions" / str(session) / "audit.jsonl"
        try:
            # More than one flush batch precedes the file grant.
            writer.record_batch([{"type": "egress.test"}] * 100)
            await writer.record_durable({"type": "file.test"}, timeout=2)
            rows = [json.loads(line) for line in path.read_bytes().splitlines()]
            assert len(rows) == 102
            assert rows[-1]["event"] == {"type": "file.test"}
        finally:
            await writer.close()

    asyncio.run(run())


@pytest.mark.parametrize(
    ("change", "seq", "reason"),
    [
        ("modify", 1, "hash mismatch"),
        ("delete", 1, "sequence gap"),
        ("reorder", 1, "sequence gap"),
        ("tail", 4, "anchor mismatch"),
        ("partial", 4, "partial record"),
    ],
)
def test_verifier_detects_tampering(tmp_path: Path, change: str, seq: int, reason: str) -> None:
    path = asyncio.run(_write_log(tmp_path))
    assert verify(path, anchor=True).valid
    lines = path.read_bytes().splitlines(keepends=True)
    if change == "modify":
        lines[1] = lines[1].replace(b'"value":0', b'"value":9')
    elif change == "delete":
        del lines[1]
    elif change == "reorder":
        lines[1], lines[2] = lines[2], lines[1]
    elif change == "tail":
        lines.pop()
    else:
        lines[-1] = lines[-1][:-10]
    path.write_bytes(b"".join(lines))
    result = verify(path, anchor=True)
    assert (result.valid, result.broken_seq, result.reason) == (False, seq, reason)


@pytest.mark.parametrize("anchor_file", ["anchors.jsonl", "session-index.sqlite3"])
def test_verification_requires_both_anchors(tmp_path: Path, anchor_file: str) -> None:
    path = asyncio.run(_write_log(tmp_path))
    (tmp_path / anchor_file).unlink()
    assert verify(path).valid
    assert verify(path, anchor=True).reason == "missing anchor"


def test_concurrent_order_privacy_and_permissions(tmp_path: Path) -> None:
    async def run() -> Path:
        session = uuid4()
        writer = await AuditWriter.open(tmp_path, session, started_at=_STARTED)

        async def produce(producer: int) -> None:
            for index in range(100):
                writer.record({"type": "sample", "producer": producer, "index": index})
                await asyncio.sleep(0)

        await asyncio.gather(*(produce(producer) for producer in range(20)))
        writer.record({"type": "test", "text": "Привіт 🌍 Bearer actual-secret-token"})
        writer.record({"type": "test", "nested": {"api_key": "private-value"}})
        writer.record(
            {
                "type": "model.request",
                "payload": {
                    "messages": [{"content": "prompt canary"}],
                    "input_tokens": 17,
                },
            }
        )
        writer.record({"type": "model.response", "content": "response canary", "output_bytes": 42})
        writer.record({"type": "test", "text": "🌍" * 20000})
        await asyncio.gather(writer.close(), writer.close())
        with pytest.raises(AuditError, match="already anchored"):
            await AuditWriter.open(tmp_path, session, started_at=_STARTED)
        return tmp_path / "sessions" / str(session) / "audit.jsonl"

    path = asyncio.run(run())
    result = verify(path, anchor=True)
    assert result.valid and result.records == 2006
    raw = path.read_text(encoding="utf-8")
    rows = [json.loads(line) for line in raw.splitlines()]
    assert {(row["event"]["producer"], row["event"]["index"]) for row in rows[1:2001]} == {
        (producer, index) for producer in range(20) for index in range(100)
    }
    assert "Привіт 🌍" in raw
    for secret in ("actual-secret-token", "private-value", "prompt canary", "response canary"):
        assert secret not in raw
    assert rows[-5]["event"]["redacted"] is True
    assert rows[-3]["event"] == {"type": "model.request", "input_tokens": 17}
    assert rows[-2]["event"] == {"type": "model.response", "output_bytes": 42}
    assert rows[-1]["event"]["truncated"] is True
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


def test_recover_torn_record_after_process_kill(tmp_path: Path) -> None:
    session = uuid4()
    path = tmp_path / "sessions" / str(session) / "audit.jsonl"
    marker = tmp_path / "ready"
    # Inject a torn write at the file boundary, then kill the live writer before close.
    script = """
import asyncio, os, sys
from pathlib import Path
from uuid import UUID
from supervisor.audit import AuditWriter, verify

async def main():
    root, session, marker = Path(sys.argv[1]), UUID(sys.argv[2]), Path(sys.argv[3])
    writer = await AuditWriter.open(root, session, started_at="2026-11-04T00:00:00+00:00")
    for index in range(99):
        writer.record({"type": "sample", "index": index})
    path = root / "sessions" / str(session) / "audit.jsonl"
    while verify(path).records != 100:
        await asyncio.sleep(0.01)
    with path.open("ab") as out:
        out.write(b'{"seq":100,"event":')
        out.flush()
        os.fsync(out.fileno())
    marker.touch()
    await asyncio.sleep(60)

asyncio.run(main())
"""
    child = subprocess.Popen(
        [sys.executable, "-c", script, str(tmp_path), str(session), str(marker)]
    )
    try:
        deadline = time.monotonic() + 15
        while not marker.exists() and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert marker.exists()
    finally:
        child.kill()
        child.wait(timeout=5)

    assert verify(path).reason == "partial record"

    async def recover() -> None:
        writer = await AuditWriter.open(tmp_path, session, started_at=_STARTED)
        writer.record({"type": "after_recovery"})
        await writer.close()

    asyncio.run(recover())
    result = verify(path, anchor=True)
    assert result.valid and result.records == 102
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    assert rows[100]["event"]["type"] == "recovered"
    assert rows[101]["event"]["type"] == "after_recovery"


def test_api_stop_anchors_log(tmp_path: Path) -> None:
    headers = {"Authorization": "Bearer audit-test-token"}
    with TestClient(create_app("audit-test-token", audit_root=tmp_path)) as client:
        response = client.post("/sessions", headers=headers)
        assert response.status_code == 201
        session = response.json()["id"]
        assert client.post(f"/sessions/{session}/start", headers=headers).status_code == 200
        assert client.post(f"/sessions/{session}/stop", headers=headers).status_code == 200
    path = tmp_path / "sessions" / session / "audit.jsonl"
    assert verify(path, anchor=True).valid
    db = sqlite3.connect(tmp_path / "session-index.sqlite3")
    try:
        assert db.execute("SELECT session_id FROM audit_heads").fetchone() == (session,)
    finally:
        db.close()


def test_audit_root_cannot_be_inside_runtime_mount(tmp_path: Path) -> None:
    launch = RuntimeLaunch(runtime_dir=tmp_path, channel_base_url="ws://localhost:10000")
    with pytest.raises(ValueError, match="outside the runtime bind mount"):
        create_app(
            "audit-test-token",
            audit_root=tmp_path / "host",
            docker_manager=DockerManager(tmp_path / "state"),
            runtime_launch=launch,
        )
