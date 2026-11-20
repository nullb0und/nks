"""HTTP lifecycle and authenticated, schema-backed runtime channel."""

import asyncio
import json
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from anyio import BrokenResourceError, ClosedResourceError
from fastapi import WebSocket
from fastapi.testclient import TestClient
from starlette.types import Message
from starlette.websockets import WebSocketDisconnect
from supervisor.app import _close_channels, create_app
from supervisor.contracts import REQUEST_TYPES, message_validator
from supervisor.sessions import SessionConflict, SessionManager

CONTROL_TOKEN = "test-control-token"
AUTH = {"Authorization": f"Bearer {CONTROL_TOKEN}"}
EXAMPLES = Path(__file__).resolve().parents[2] / "schemas" / "examples"


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(create_app(CONTROL_TOKEN)) as connection:
        connection.headers.update(AUTH)
        yield connection


def test_desktop_launch_requires_project_folder(client: TestClient, tmp_path: Path) -> None:
    assert client.post("/session", json={}).status_code == 422
    assert client.post("/session", json={"project_root": "relative"}).status_code == 422
    assert any(item["id"] == "ubuntu-python" for item in client.get("/images").json())
    assert "restricted" in client.get("/session-options").json()["policy_presets"]
    created = client.post(
        "/session", json={"project_root": str(tmp_path), "policy_ref": "restricted"}
    )
    assert created.status_code == 201
    assert created.json()["project_root"] == str(tmp_path)
    assert "runtime_token" not in created.json()


def create(client: TestClient) -> dict[str, Any]:
    response = client.post("/sessions")
    assert response.status_code == 201
    assert response.headers["cache-control"] == "no-store"
    result: dict[str, Any] = response.json()
    return result


def start(client: TestClient) -> dict[str, Any]:
    session = create(client)
    assert client.post(f"/sessions/{session['id']}/start").status_code == 200
    return session


def message(kind: str, session_id: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads((EXAMPLES / f"{kind}.json").read_text(encoding="utf-8"))
    result["session"] = session_id
    result["id"] = str(uuid4())
    return result


def runtime_auth(session: dict[str, Any]) -> dict[str, str]:
    return {"Authorization": f"Bearer {session['runtime_token']}"}


def test_complete_api_lifecycle_and_no_token_leak(client: TestClient) -> None:
    assert client.get("/health", headers={"Authorization": ""}).status_code == 204
    assert client.get("/sessions").json() == []
    session = create(client)
    session_id = session["id"]
    assert session["state"] == "created"
    for action, state in [
        ("start", "running"),
        ("pause", "paused"),
        ("resume", "running"),
        ("stop", "stopped"),
        ("stop", "stopped"),
    ]:
        response = client.post(f"/sessions/{session_id}/{action}")
        assert response.status_code == 200
        assert response.json()["state"] == state
        assert "runtime_token" not in response.text
        assert session["runtime_token"] not in response.text
    assert client.post(f"/sessions/{session_id}/start").status_code == 409
    assert client.get(f"/sessions/{session_id}").json()["state"] == "stopped"
    assert "runtime_token" not in client.get("/sessions").text
    assert create(client)["id"] != session_id


@pytest.mark.parametrize("state", ["created", "running", "paused"])
def test_api_reserves_slot_in_each_live_state(client: TestClient, state: str) -> None:
    session = create(client)
    if state != "created":
        client.post(f"/sessions/{session['id']}/start")
    if state == "paused":
        client.post(f"/sessions/{session['id']}/pause")
    assert client.post("/sessions").status_code == 409
    assert len(client.get("/sessions").json()) == 1


def test_concurrent_api_creation(client: TestClient) -> None:
    with ThreadPoolExecutor(max_workers=8) as pool:
        responses = list(pool.map(lambda _: client.post("/sessions").status_code, range(16)))
    assert responses.count(201) == 1
    assert responses.count(409) == 15


@pytest.mark.parametrize("authorization", ["", "Bearer wrong", "Basic abc"])
def test_control_api_requires_its_own_token(client: TestClient, authorization: str) -> None:
    client.headers["Authorization"] = authorization
    for method, path in [
        ("POST", "/sessions"),
        ("GET", "/sessions"),
        ("GET", f"/sessions/{uuid4()}"),
        ("POST", f"/sessions/{uuid4()}/stop"),
    ]:
        response = client.request(method, path)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"


def test_runtime_credential_cannot_control_lifecycle(client: TestClient) -> None:
    session = start(client)
    response = client.post(f"/sessions/{session['id']}/stop", headers=runtime_auth(session))
    assert response.status_code == 401
    assert client.get(f"/sessions/{session['id']}").json()["state"] == "running"


def test_unknown_ids_and_invalid_transitions(client: TestClient) -> None:
    assert client.get(f"/sessions/{uuid4()}").status_code == 404
    assert client.post(f"/sessions/{uuid4()}/stop").status_code == 404
    assert client.get("/sessions/invalid-id").status_code == 422
    session = create(client)
    for action in ("pause", "resume"):
        assert client.post(f"/sessions/{session['id']}/{action}").status_code == 409
    assert client.get(f"/sessions/{session['id']}").json()["state"] == "created"


@pytest.mark.parametrize("error", [BrokenResourceError, ClosedResourceError])
def test_shutdown_tolerates_disconnected_transport(error: type[Exception]) -> None:
    sent: list[Message] = []

    async def receive() -> Message:
        return {"type": "websocket.connect"}

    async def disconnected_send(message: Message) -> None:
        raise error

    async def connected_send(message: Message) -> None:
        sent.append(message)

    disconnected = WebSocket({"type": "websocket"}, receive, disconnected_send)
    connected = WebSocket({"type": "websocket"}, receive, connected_send)
    asyncio.run(_close_channels([disconnected, connected]))
    assert sent == [{"type": "websocket.close", "code": 1000, "reason": ""}]


def test_application_shutdown_revokes_the_active_session() -> None:
    manager = SessionManager()
    with TestClient(create_app(CONTROL_TOKEN, sessions=manager)) as client:
        client.headers.update(AUTH)
        session = start(client)
    assert manager.list()[0].state == "stopped"
    assert not manager.authorize(manager.list()[0].id, session["runtime_token"])
    with pytest.raises(SessionConflict):
        manager.create()


@pytest.mark.parametrize("kind", sorted(REQUEST_TYPES))
@pytest.mark.parametrize("paused", [False, True])
def test_requests_are_validated_and_denied_without_policy(
    client: TestClient, kind: str, paused: bool
) -> None:
    session = start(client)
    if paused:
        client.post(f"/sessions/{session['id']}/pause")
    request = message(kind, session["id"])
    with client.websocket_connect(
        f"/sessions/{session['id']}/ws", headers=runtime_auth(session)
    ) as ws:
        ws.send_json(request)
        verdict = ws.receive_json()
        message_validator().validate(verdict)
        assert verdict["payload"] == {"id": request["id"], "allow": False}
        assert verdict["id"] != request["id"]
        assert verdict["session"] == session["id"]


def test_heartbeat_and_pause_resume_on_open_channel(client: TestClient) -> None:
    session = start(client)
    with client.websocket_connect(
        f"/sessions/{session['id']}/ws", headers=runtime_auth(session)
    ) as ws:
        ws.send_json(message("heartbeat", session["id"]))
        for action in ("pause", "resume"):
            assert client.post(f"/sessions/{session['id']}/{action}").status_code == 200
            ws.send_json(message("exec.request", session["id"]))
            assert ws.receive_json()["payload"]["allow"] is False


def test_stop_closes_runtime_channel_and_revokes_old_token(client: TestClient) -> None:
    session = start(client)
    path = f"/sessions/{session['id']}/ws"
    with client.websocket_connect(path, headers=runtime_auth(session)) as first:
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(path, headers=runtime_auth(session)),
        ):
            pytest.fail("A second runtime connection was accepted")
        assert client.post(f"/sessions/{session['id']}/stop").status_code == 200
        with pytest.raises(WebSocketDisconnect) as error:
            first.receive_json()
        assert error.value.code == 1000
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(path, headers=runtime_auth(session)),
    ):
        pytest.fail("Stopped-session token was accepted")
    replacement = start(client)
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(
            f"/sessions/{replacement['id']}/ws", headers=runtime_auth(session)
        ),
    ):
        pytest.fail("Cross-session token was accepted")


@pytest.mark.parametrize("mode", ["created", "wrong-token", "origin", "query", "unknown"])
def test_websocket_rejects_unauthorized_peers(client: TestClient, mode: str) -> None:
    session = create(client) if mode == "created" else start(client)
    path = f"/sessions/{session['id']}/ws"
    headers = runtime_auth(session)
    if mode == "wrong-token":
        headers = AUTH
    if mode == "origin":
        headers["Origin"] = "https://untrusted.example"
    if mode == "query":
        path += f"?token={session['runtime_token']}"
        headers = AUTH
    if mode == "unknown":
        path = f"/sessions/{uuid4()}/ws"
    with pytest.raises(WebSocketDisconnect), client.websocket_connect(path, headers=headers):
        pytest.fail("Unauthenticated runtime connected")


@pytest.mark.parametrize(
    "invalid",
    [
        "null",
        "[]",
        "{",
        '{"id":"one","id":"two"}',
        '{"value": NaN}',
        "wrong-session",
        "wrong-version",
        "extra-field",
        "invalid-payload",
        "verdict",
        "event",
        "binary",
        "nonfinite-exponent",
        "oversized",
    ],
)
def test_bad_runtime_messages_close_without_policy_disclosure(
    client: TestClient, invalid: str
) -> None:
    session = start(client)
    request = message("exec.request", session["id"])
    if invalid == "wrong-session":
        request["session"] = str(uuid4())
    elif invalid == "wrong-version":
        request["schema_version"] = 2
    elif invalid == "extra-field":
        request["token"] = "not-in-payload"
    elif invalid == "invalid-payload":
        request["payload"] = {}
    elif invalid in {"verdict", "event"}:
        request = message(invalid, session["id"])
    with client.websocket_connect(
        f"/sessions/{session['id']}/ws", headers=runtime_auth(session)
    ) as ws:
        if invalid == "binary":
            ws.send_bytes(b"binary")
        elif invalid == "oversized":
            ws.send_text(" " * (1024 * 1024 + 1))
        elif invalid == "nonfinite-exponent":
            request = message("model.request", session["id"])
            request["payload"]["parameters"]["temperature"] = "exponent"
            ws.send_text(json.dumps(request).replace('"exponent"', "1e999"))
        elif invalid in {"null", "[]", "{", '{"id":"one","id":"two"}', '{"value": NaN}'}:
            ws.send_text(invalid)
        else:
            ws.send_json(request)
        with pytest.raises(WebSocketDisconnect) as error:
            ws.receive_json()
        assert error.value.code == 1008
        assert error.value.reason == ""
