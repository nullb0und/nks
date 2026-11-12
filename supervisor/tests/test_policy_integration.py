"""SA-9 opt-in integration: schema validation precedes policy; no trace on wire."""

from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.policy import NetworkMatch, PolicySet, Rule
from test_api import AUTH, CONTROL_TOKEN, message, runtime_auth, start


@pytest.mark.parametrize(("configured", "paused"), [(False, False), (True, False), (True, True)])
def test_policy_verdict_uses_only_running_session_and_minimal_payload(
    configured: bool, paused: bool
) -> None:
    policy = PolicySet(
        (
            Rule(
                id="internal-rule",
                kind="allow",
                match=NetworkMatch(host="*", ports=(443,), protocol="tcp"),
                note="internal note",
            ),
        )
    )
    with TestClient(create_app(CONTROL_TOKEN, policy=policy if configured else None)) as client:
        client.headers.update(AUTH)
        session = start(client)
        if paused:
            client.post(f"/sessions/{session['id']}/pause")
        with client.websocket_connect(
            f"/sessions/{session['id']}/ws", headers=runtime_auth(session)
        ) as socket:
            request: dict[str, Any] = message("net.connect", session["id"])
            request["payload"] = {"host": "example.com", "port": 443, "protocol": "tcp"}
            socket.send_json(request)
            result = socket.receive_json()
            assert result["payload"] == {"id": request["id"], "allow": configured and not paused}
            assert "internal" not in str(result)
            request["id"] = str(uuid4())
            request["payload"]["port"] = 80
            socket.send_json(request)
            assert socket.receive_json()["payload"] == {"id": request["id"], "allow": False}
