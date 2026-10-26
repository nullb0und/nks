"""SA-16 negotiation and fail-closed tool dispatch keep v1/v2 frozen."""

import json
from pathlib import Path
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from supervisor.app import create_app
from supervisor.contracts import message_validator
from supervisor.runtime_v0 import TOOLS_SUBPROTOCOL, envelope

AUTH = {"Authorization": "Bearer control"}
EXAMPLES = Path(__file__).resolve().parents[2] / "schemas" / "v3" / "examples"


@pytest.mark.parametrize("path", sorted(EXAMPLES.glob("*.json")), ids=lambda p: p.stem)
def test_v3_shared_examples(path: Path) -> None:
    message_validator(3).validate(json.loads(path.read_text(encoding="utf-8")))


@pytest.mark.parametrize(
    "kind", ["exec.request", "file.request", "file.submit", "host.request", "net.connect"]
)
@pytest.mark.parametrize("paused", [False, True])
def test_v3_tool_requests_receive_a_correlated_bare_deny(kind: str, paused: bool) -> None:
    with TestClient(create_app("control")) as client:
        session = client.post("/sessions", headers=AUTH).json()
        base = f"/sessions/{session['id']}"
        client.post(base + "/start", headers=AUTH)
        if paused:
            client.post(base + "/pause", headers=AUTH)
        headers = {"Authorization": f"Bearer {session['runtime_token']}"}
        with client.websocket_connect(
            base + "/ws", headers=headers, subprotocols=[TOOLS_SUBPROTOCOL]
        ) as ws:
            assert ws.accepted_subprotocol == TOOLS_SUBPROTOCOL
            request = json.loads((EXAMPLES / f"{kind}.json").read_text(encoding="utf-8"))
            request["session"] = session["id"]
            ws.send_json(request)
            reply = ws.receive_json()
            message_validator(3).validate(reply)
            assert reply["payload"] == {"id": request["id"], "allow": False}
            assert client.post(base + "/stop", headers=AUTH).status_code == 200
            stop = ws.receive_json()
            message_validator(3).validate(stop)
            assert stop["type"] == "session.stop"


@pytest.mark.parametrize("kind", ["verdict", "tool.response", "wrong-version"])
def test_v3_rejects_server_messages_and_mixed_versions(kind: str) -> None:
    with TestClient(create_app("control")) as client:
        session = client.post("/sessions", headers=AUTH).json()
        base = f"/sessions/{session['id']}"
        client.post(base + "/start", headers=AUTH)
        headers = {"Authorization": f"Bearer {session['runtime_token']}"}
        with client.websocket_connect(
            base + "/ws", headers=headers, subprotocols=[TOOLS_SUBPROTOCOL]
        ) as ws:
            if kind == "wrong-version":
                request = envelope(
                    UUID(session["id"]),
                    "heartbeat",
                    {"component": "agent-runtime", "sequence": 0, "uptime_ms": 0},
                )
            else:
                request = json.loads((EXAMPLES / f"{kind}.json").read_text(encoding="utf-8"))
                request["session"] = session["id"]
            ws.send_json(request)
            with pytest.raises(WebSocketDisconnect) as error:
                ws.receive_json()
            assert error.value.code == 1008
