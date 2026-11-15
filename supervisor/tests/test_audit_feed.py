"""Local live audit delivery, authenticated replay and retained history."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.audit import AuditWriter, verify
from supervisor.policy import ExecMatch, PolicySet, Rule
from supervisor.runtime_v0 import envelope

AUTH = {"Authorization": "Bearer feed-control"}


def test_live_decision_and_restart_backfill(tmp_path: Path) -> None:
    policy = PolicySet(
        rules=(Rule(id="allow-ls", kind="allow", match=ExecMatch(binary="ls")),),
        permitted_roots=("/workspace",),
    )
    with TestClient(create_app("feed-control", audit_root=tmp_path, policy=policy)) as client:
        session = client.post("/sessions", headers=AUTH).json()
        sid = session["id"]
        base = f"/sessions/{sid}"
        path = f"/session/{sid}/events"
        runtime = {"Authorization": f"Bearer {session['runtime_token']}"}
        assert client.get(path, headers=runtime).status_code == 401
        assert (
            client.get(path, headers={**AUTH, "Origin": "https://untrusted.test"}).status_code
            == 403
        )
        assert client.get(path + "?limit=501", headers=AUTH).status_code == 422
        assert client.get(path + "?after_seq=0&before_seq=1", headers=AUTH).status_code == 422
        assert client.get(f"/session/{uuid4()}/events", headers=AUTH).status_code == 404
        assert client.post(base + "/start", headers=AUTH).status_code == 200
        initial = client.get(path + "?after_seq=-1&wait_ms=1000", headers=AUTH)
        assert initial.headers["cache-control"] == "no-store"
        cursor = initial.json()["latest_seq"]
        assert initial.json()["events"][0]["event"]["type"] == "session.header"
        if initial.json()["events"][-1]["event"]["type"] != "session.start":
            started = client.get(path, params={"after_seq": cursor, "wait_ms": 1000}, headers=AUTH)
            assert started.json()["events"][-1]["event"]["type"] == "session.start"
            cursor = started.json()["latest_seq"]
        with (
            client.websocket_connect(base + "/ws", headers=runtime) as channel,
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            responses = []
            for command, allowed in [("ls -l", True), ("ls | grep item", False)]:
                pending = pool.submit(
                    client.get,
                    path,
                    params={"after_seq": cursor, "wait_ms": 1000},
                    headers=AUTH,
                )
                sent = perf_counter()
                request = envelope(
                    UUID(sid), "exec.request", {"command": command, "cwd": "/workspace"}, version=1
                )
                channel.send_json(request)
                assert channel.receive_json()["payload"] == {"id": request["id"], "allow": allowed}
                reply = pending.result(timeout=2)
                assert reply.status_code == 200
                assert perf_counter() - sent < 0.2
                data = reply.json()
                assert data["live"]
                assert [row["seq"] for row in data["events"]] == list(
                    range(cursor + 1, data["latest_seq"] + 1)
                )
                row = data["events"][-1]
                assert row["event"]["allow"] is allowed
                assert row["category"] == "exec"
                cursor = row["seq"]
                responses.append(row)
            assert responses[0]["event"]["rule_ids"] == ["allow-ls"]
            assert data["counters"]["allowed"] == data["counters"]["denied"] == 1
            details = client.get(f"{path}/{cursor}", headers=AUTH).json()
            assert details["parsed_command"]["flags"] == ["has_pipeline"]
            assert details["parsed_command"]["commands"][1]["argv"] == ["grep", "item"]
        assert client.post(base + "/stop", headers=AUTH).status_code == 200

    with TestClient(create_app("feed-control", audit_root=tmp_path)) as restarted:
        assert restarted.get("/event-sessions", headers=AUTH).json()[0]["id"] == sid
        replay = restarted.get(path, params={"after_seq": responses[0]["seq"]}, headers=AUTH).json()
        assert replay["live"] is False
        assert replay["events"][0] == responses[1]
        assert replay["events"][-1]["event"]["type"] == "session.stop"
        assert verify(tmp_path / "sessions" / sid / "audit.jsonl", anchor=True).valid


def test_large_replay_pages_both_ways_and_counters_cover_the_session(tmp_path: Path) -> None:
    session = uuid4()

    async def write() -> None:
        writer = await AuditWriter.open(tmp_path, session, started_at=datetime.now(UTC).isoformat())
        for start in range(0, 10_000, 500):
            for index in range(start, start + 500):
                writer.record(
                    {
                        "type": "policy.verdict",
                        "request_type": "net.connect",
                        "allow": index % 2 == 0,
                        "payload": {"host": "example.test", "port": 443},
                    }
                )
            await writer.wait_after(start + 499, 5)
        await writer.close()

    asyncio.run(write())
    with TestClient(create_app("feed-control", audit_root=tmp_path)) as client:
        path = f"/session/{session}/events"
        newest = client.get(path, headers=AUTH).json()
        assert [row["seq"] for row in newest["events"]] == list(range(9501, 10001))
        assert newest["counters"] == {
            "allowed": 5000,
            "denied": 5000,
            "by_type": {"network": 10000, "other": 1},
        }
        assert newest["has_older"] and not newest["has_more"]
        older = client.get(path + "?before_seq=9501", headers=AUTH).json()
        assert [row["seq"] for row in older["events"]] == list(range(9001, 9501))
        replay = client.get(path + "?after_seq=-1", headers=AUTH).json()
        assert [row["seq"] for row in replay["events"]] == list(range(500))
        assert replay["has_more"] and not replay["has_older"]


def test_feed_rejects_corrupt_audit_chain(tmp_path: Path) -> None:
    session = uuid4()

    async def write() -> None:
        writer = await AuditWriter.open(tmp_path, session, started_at=datetime.now(UTC).isoformat())
        await writer.close({"type": "session.stop"})

    asyncio.run(write())
    log = tmp_path / "sessions" / str(session) / "audit.jsonl"
    log.write_bytes(log.read_bytes().replace(b"session.stop", b"session.fake"))
    with TestClient(create_app("feed-control", audit_root=tmp_path)) as client:
        assert client.get(f"/session/{session}/events", headers=AUTH).status_code == 503
