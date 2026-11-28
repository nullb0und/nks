from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, cast
from uuid import UUID

import pytest
import rfc8785
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.policy import NetworkMatch, PolicySet, Rule
from supervisor.policy.holder import PolicySnapshot
from supervisor.policy.locations import PolicyLocations
from test_api import AUTH, CONTROL_TOKEN, message, runtime_auth


def write_policy(path: Path, *, allow_network: bool = True) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    rules = (
        "allow:\n  - id: allow-test-https\n"
        "    match: {kind: network, host: example.com, ports: [443], protocol: tcp}\n"
        if allow_network
        else "allow: []\n"
    )
    path.write_text(
        "version: 1\npreset: balanced\nhard_deny: []\n"
        + rules
        + "host_tools: {default: deny, allow: []}\ndefault: deny\n",
        encoding="utf-8",
    )
    return path


def send_network(client: TestClient, session: dict[str, Any]) -> dict[str, Any]:
    request = message("net.connect", session["id"])
    request["payload"] = {"host": "example.com", "port": 443, "protocol": "tcp"}
    with client.websocket_connect(
        f"/sessions/{session['id']}/ws", headers=runtime_auth(session)
    ) as socket:
        socket.send_json(request)
        return cast(dict[str, Any], socket.receive_json())


def audit_events(root: Path, session_id: str) -> list[dict[str, Any]]:
    path = root / "sessions" / session_id / "audit.jsonl"
    return [json.loads(line)["event"] for line in path.read_text(encoding="utf-8").splitlines()]


def test_file_policy_header_decisions_and_mid_request_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "data"
    write_policy(data_dir / "policies" / "team.yaml")
    audit_root = tmp_path / "audit"
    locations = PolicyLocations(data_dir, tmp_path / "app" / "presets")
    app = create_app(CONTROL_TOKEN, audit_root=audit_root, policy_locations=locations)

    with TestClient(app) as client:
        client.headers.update(AUTH)
        response = client.post("/sessions", json={"policy_ref": "team"})
        assert response.status_code == 201
        session = response.json()
        assert client.post(f"/sessions/{session['id']}/start").status_code == 200
        holder = app.state.policy_holders[UUID(session["id"])]
        old_snapshot = holder.get()

        # Swapping from inside evaluation proves the in-flight decision and its
        # recorded digest both retain the snapshot read at evaluation start.
        from supervisor.policy import PolicySet as PolicySetType

        original = PolicySetType.evaluate_message
        replacement_policy = write_policy(tmp_path / "replacement.yaml", allow_network=False)
        from supervisor.policy import load_policy_file

        replacement = load_policy_file(replacement_policy)
        new_snapshot = PolicySnapshot(
            replacement.policy_set,
            replacement.policy_hash,
            "replacement",
            replacement_policy,
        )
        first_call = True

        def swapping_evaluate(policy_set: PolicySet, request: dict[str, Any]) -> Any:
            nonlocal first_call
            if first_call:
                first_call = False
                holder.swap(new_snapshot)
            return original(policy_set, request)

        monkeypatch.setattr(PolicySetType, "evaluate_message", swapping_evaluate)
        assert send_network(client, session)["payload"]["allow"] is True
        assert send_network(client, session)["payload"]["allow"] is False
        assert holder.get() is new_snapshot
        assert client.post(f"/sessions/{session['id']}/stop").status_code == 200

    events = audit_events(audit_root, session["id"])
    header = events[0]
    decisions = [event for event in events if event.get("type") == "policy.verdict"]
    assert header["policy_hash"] == old_snapshot.policy_hash
    assert [event["policy_hash"] for event in decisions] == [
        old_snapshot.policy_hash,
        new_snapshot.policy_hash,
    ]


def test_invalid_file_policy_returns_loader_diagnostics_before_session_creation(
    tmp_path: Path,
) -> None:
    data_dir = tmp_path / "data"
    invalid = data_dir / "policies" / "broken.yaml"
    invalid.parent.mkdir(parents=True)
    invalid.write_text("version: 1\npreset: broken\n", encoding="utf-8")
    app = create_app(
        CONTROL_TOKEN,
        policy_locations=PolicyLocations(data_dir, tmp_path / "presets"),
        audit_root=tmp_path / "audit",
    )
    with TestClient(app) as client:
        client.headers.update(AUTH)
        response = client.post("/sessions", json={"policy_ref": "broken"})
        assert response.status_code == 422
        diagnostic = response.json()["detail"]["diagnostics"][0]
        assert diagnostic["file"] == str(invalid.resolve())
        assert diagnostic["line"] == 2
        assert diagnostic["column"] == 9
        assert "Input should be 'strict', 'balanced' or 'permissive'" in diagnostic["message"]
        assert client.get("/sessions").json() == []


def test_legacy_policy_keeps_its_hash_and_decision(tmp_path: Path) -> None:
    policy = PolicySet(
        (
            Rule(
                id="allow-https",
                kind="allow",
                match=NetworkMatch(host="example.com", ports=(443,), protocol="tcp"),
            ),
        )
    )
    expected_hash = hashlib.sha256(
        rfc8785.dumps(
            {
                "rules": [rule.model_dump(mode="json") for rule in policy.rules],
                "permitted_roots": policy.permitted_roots,
                "platform": policy.platform,
                "max_write_growth": policy.max_write_growth,
            }
        )
    ).hexdigest()
    with TestClient(create_app(CONTROL_TOKEN, policy=policy, audit_root=tmp_path)) as client:
        client.headers.update(AUTH)
        session_response = client.post("/sessions")
        session = session_response.json()
        assert client.post(f"/sessions/{session['id']}/start").status_code == 200
        assert send_network(client, session)["payload"]["allow"] is True
        assert client.post(f"/sessions/{session['id']}/stop").status_code == 200
    events = audit_events(tmp_path, session["id"])
    assert events[0]["policy_hash"] == expected_hash
    decisions = [event for event in events if event.get("type") == "policy.verdict"]
    assert decisions[0]["policy_hash"] == expected_hash
