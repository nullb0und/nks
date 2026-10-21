"""Version negotiation, opt-in mock and credential boundaries for SA-12."""

from typing import Any
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from supervisor.app import create_app
from supervisor.contracts import message_validator
from supervisor.runtime_v0 import SUBPROTOCOL, envelope

AUTH = {"Authorization": "Bearer control"}


def start(client: TestClient) -> tuple[str, dict[str, str]]:
    session = client.post("/sessions", headers=AUTH).json()
    session_id = session["id"]
    assert client.post(f"/sessions/{session_id}/start", headers=AUTH).status_code == 200
    return session_id, {"Authorization": f"Bearer {session['runtime_token']}"}


def heartbeat(session_id: str, sequence: int = 0) -> dict[str, Any]:
    return envelope(
        UUID(session_id),
        "heartbeat",
        {"component": "agent-runtime", "sequence": sequence, "uptime_ms": sequence * 2000},
    )


def model(session_id: str, history: list[dict[str, Any]]) -> dict[str, Any]:
    return envelope(
        UUID(session_id),
        "model.request",
        {"provider": "google", "model": "mock-echo-v0", "messages": history},
    )


def test_v2_mock_round_trip_heartbeats_stop_and_observability() -> None:
    with TestClient(create_app("control", runtime_mock=True)) as client:
        session_id, headers = start(client)
        base = f"/sessions/{session_id}"
        with client.websocket_connect(
            base + "/ws", headers=headers, subprotocols=[SUBPROTOCOL]
        ) as ws:
            assert ws.accepted_subprotocol == SUBPROTOCOL
            for sequence in (0, 1):
                ws.send_json(heartbeat(session_id, sequence))
                ack = ws.receive_json()
                message_validator(2).validate(ack)
                assert ack["payload"]["sequence"] == sequence
            assert (
                client.post(base + "/task", headers=AUTH, json={"content": "private"}).status_code
                == 202
            )
            task = ws.receive_json()
            assert task["type"] == "task"
            history = [{"role": "user", "content": task["payload"]["content"]}]
            first = model(session_id, history)
            ws.send_json(first)
            reply = ws.receive_json()
            message_validator(2).validate(reply)
            assert reply["payload"]["id"] == first["id"]
            calls = reply["payload"]["tool_calls"]
            assert calls[0]["name"] == "echo"
            history += [
                {"role": "assistant", "content": "", "tool_calls": calls},
                {"role": "tool", "tool_call_id": calls[0]["id"], "content": '{"text":"hello"}'},
            ]
            second = model(session_id, history)
            ws.send_json(second)
            assert ws.receive_json()["payload"] == {
                "id": second["id"],
                "content": "Echo complete.",
                "tool_calls": [],
            }
            stats = client.get(base + "/runtime", headers=AUTH).json()
            assert stats == {
                "connected": True,
                "heartbeats": 2,
                "last_sequence": 1,
                "model_requests": 2,
                "tool_results": 1,
            }
            assert client.get(base + "/runtime", headers=headers).status_code == 401
            assert client.post(base + "/stop", headers=AUTH).status_code == 200
            assert ws.receive_json()["type"] == "session.stop"
            with pytest.raises(WebSocketDisconnect):
                ws.receive_json()


def test_mock_disabled_by_default_and_model_requests_still_denied() -> None:
    with TestClient(create_app("control")) as client:
        session_id, headers = start(client)
        base = f"/sessions/{session_id}"
        assert client.post(base + "/task", headers=AUTH, json={"content": "x"}).status_code == 404
        with client.websocket_connect(
            base + "/ws", headers=headers, subprotocols=[SUBPROTOCOL]
        ) as ws:
            request = model(session_id, [{"role": "user", "content": "x"}])
            ws.send_json(request)
            assert ws.receive_json()["payload"] == {"id": request["id"], "allow": False}


@pytest.mark.parametrize("invalid", ["version", "direction", "duplicate", "replay-heartbeat"])
def test_bad_v2_messages_fail_closed(invalid: str) -> None:
    with TestClient(create_app("control", runtime_mock=True)) as client:
        session_id, headers = start(client)
        with client.websocket_connect(
            f"/sessions/{session_id}/ws", headers=headers, subprotocols=[SUBPROTOCOL]
        ) as ws:
            message = heartbeat(session_id)
            if invalid == "version":
                message["schema_version"] = 1
            elif invalid == "direction":
                message = envelope(UUID(session_id), "session.stop", {})
            elif invalid == "replay-heartbeat":
                ws.send_json(message)
                ws.receive_json()
            if invalid == "duplicate":
                ws.send_text('{"schema_version":2,"schema_version":2}')
            else:
                ws.send_json(message)
            with pytest.raises(WebSocketDisconnect) as error:
                ws.receive_json()
            assert error.value.code == 1008


def test_mock_task_endpoint_requires_control_active_runtime_and_valid_payload() -> None:
    with TestClient(create_app("control", runtime_mock=True)) as client:
        session_id, headers = start(client)
        base = f"/sessions/{session_id}"
        assert (
            client.post(base + "/task", headers=headers, json={"content": "x"}).status_code == 401
        )
        assert client.post(base + "/task", headers=AUTH, json={"content": "x"}).status_code == 409
        assert (
            client.post(
                base + "/task", headers=AUTH, json={"content": "", "token": "x"}
            ).status_code
            == 422
        )
        with client.websocket_connect(
            base + "/ws", headers=headers, subprotocols=[SUBPROTOCOL]
        ) as ws:
            with (
                pytest.raises(WebSocketDisconnect),
                client.websocket_connect(base + "/ws", headers=headers, subprotocols=[SUBPROTOCOL]),
            ):
                pytest.fail("duplicate v2 runtime accepted")
            assert (
                client.post(base + "/task", headers=AUTH, json={"content": "x"}).status_code == 202
            )
            ws.receive_json()
            assert (
                client.post(base + "/task", headers=AUTH, json={"content": "again"}).status_code
                == 409
            )
