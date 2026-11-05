from __future__ import annotations

import asyncio
import json
import os
from concurrent.futures import Future
from pathlib import Path
from typing import Any, cast
from uuid import UUID

from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.policy.locations import PolicyLocations
from supervisor.policy.reload import ReloadService
from test_api import AUTH, CONTROL_TOKEN, message, runtime_auth
from test_policy_reload import policy_text


def wait_for(service: ReloadService, coro: Any) -> None:
    task = service.task
    assert task is not None
    future: Future[None] = asyncio.run_coroutine_threadsafe(coro, task.get_loop())
    future.result(timeout=25)


def request_network(client: TestClient, session: dict[str, Any]) -> dict[str, Any]:
    request = message("net.connect", session["id"])
    request["payload"] = {"host": "a.example", "port": 443, "protocol": "tcp"}
    with client.websocket_connect(
        f"/sessions/{session['id']}/ws", headers=runtime_auth(session)
    ) as socket:
        socket.send_json(request)
        return cast(dict[str, Any], socket.receive_json())


def test_file_session_reloads_audits_warning_and_stops_watcher(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    policy_path = data_dir / "policies" / "active.yaml"
    policy_path.parent.mkdir(parents=True)
    policy_path.write_text(policy_text(allow=True, rule_id="rule-a"), encoding="utf-8")
    audit_root = tmp_path / "audit"
    app = create_app(
        CONTROL_TOKEN,
        audit_root=audit_root,
        policy_locations=PolicyLocations(data_dir, tmp_path / "presets"),
    )

    with TestClient(app) as client:
        client.headers.update(AUTH)
        session_response = client.post("/sessions", json={"policy_ref": "active"})
        assert session_response.status_code == 201
        session = session_response.json()
        assert client.post(f"/sessions/{session['id']}/start").status_code == 200
        session_uuid = UUID(session["id"])
        service: ReloadService = app.state.policy_reload_services[session_uuid]
        initial_hash = app.state.policy_holders[session_uuid].get().policy_hash

        first = request_network(client, session)
        assert first["payload"] == {"id": first["payload"]["id"], "allow": True}

        policy_path.write_text(policy_text(allow=True, rule_id="rule-b"), encoding="utf-8")
        from supervisor.policy import load_policy_file

        new_hash = load_policy_file(
            policy_path, platform="windows" if os.name == "nt" else "posix"
        ).policy_hash
        wait_for(service, service.wait_for_snapshot_hash(new_hash))
        second = request_network(client, session)
        assert second["payload"]["allow"] is True

        policy_path.write_text("version: 1\npreset: invalid\n", encoding="utf-8")
        wait_for(service, service.wait_for_warnings(1))
        third = request_network(client, session)
        assert third["payload"]["allow"] is True
        # Reload diagnostics and policy metadata are not sent on the runtime channel.
        assert set(third["payload"]) == {"id", "allow"}

        assert client.post(f"/sessions/{session['id']}/stop").status_code == 200
        assert service.task is None
        assert session_uuid not in app.state.policy_reload_services

    rows = [
        json.loads(line)
        for line in (audit_root / "sessions" / session["id"] / "audit.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    header = rows[0]["event"]
    verdicts = [row["event"] for row in rows if row["event"].get("type") == "policy.verdict"]
    warnings = [row for row in rows if row["event"].get("type") == "policy.reload_warning"]
    assert header["policy_hash"] == initial_hash
    assert [event["policy_hash"] for event in verdicts] == [
        initial_hash,
        new_hash,
        new_hash,
    ]
    assert len(warnings) == 1
    assert warnings[0]["event"]["file"] == policy_path.name
    assert warnings[0]["event"]["policy_hash"] == new_hash
    assert "2:9:" in warnings[0]["event"]["message"]
    assert "ts" in warnings[0]


def test_sessions_without_file_policy_start_no_reload_service(tmp_path: Path) -> None:
    app = create_app(CONTROL_TOKEN, audit_root=tmp_path)
    with TestClient(app) as client:
        client.headers.update(AUTH)
        response = client.post("/sessions")
        assert response.status_code == 201
        assert app.state.policy_reload_services == {}
