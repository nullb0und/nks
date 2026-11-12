"""SA-10 allocation, real session sockets, revocation and redacted rejection logs."""

import base64
import json
import logging
import os
import re
import socket
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx2
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from supervisor.app import create_app
from supervisor.listeners import SessionListener, bind_loopback
from supervisor.private_files import _user_sid, private_directory, private_file
from supervisor.sessions import SessionManager
from websockets.exceptions import ConnectionClosedError, ConnectionClosedOK, InvalidStatus
from websockets.sync.client import connect

AUTH = {"Authorization": "Bearer control"}


def address(port: int) -> tuple[str, int]:
    return "127.0.0.1", port


def assert_closed(port: int) -> None:
    with socket.socket() as probe:
        probe.settimeout(1)
        assert probe.connect_ex(address(port)) != 0


def request(session_id: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "id": str(uuid4()),
        "ts": "2026-10-22T12:00:00Z",
        "session": session_id,
        "type": "exec.request",
        "payload": {"command": "PRIVATE_COMMAND", "cwd": "/workspace"},
    }


def test_concurrent_allocations_reserve_distinct_loopback_sockets() -> None:
    with ExitStack() as stack, ThreadPoolExecutor(max_workers=8) as pool:
        listeners = list(pool.map(lambda _: bind_loopback(), range(32)))
        for listener in listeners:
            stack.enter_context(listener)
        ports = {listener.getsockname()[1] for listener in listeners}
        assert len(ports) == len(listeners)
        for listener in listeners:
            assert listener.getsockname()[0] == "127.0.0.1"
            assert listener.family == socket.AF_INET
            assert listener.getsockname()[1] > 0
            with pytest.raises(OSError), bind_loopback(listener.getsockname()[1]):
                pytest.fail("Reserved port was reused")


@pytest.mark.parametrize("action", ["stop", "kill", "shutdown"])
def test_real_session_listener_auth_and_cleanup(
    action: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="supervisor.security")
    with TestClient(create_app("control")) as client:
        session = client.post("/sessions", headers=AUTH).json()
        port = session["runtime_port"]
        assert len(base64.urlsafe_b64decode(session["runtime_token"] + "=")) == 32
        base = f"/sessions/{session['id']}"
        url = f"ws://127.0.0.1:{port}{base}/ws"
        with httpx2.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as api:
            assert api.get("/sessions", headers=AUTH).status_code == 404
            assert api.post(base + "/stop", headers=AUTH).status_code == 404
        assert client.post(base + "/start", headers=AUTH).status_code == 200
        for headers in ({}, {"Authorization": "Bearer wrong-secret"}):
            with (
                pytest.raises(InvalidStatus) as error,
                connect(url, additional_headers=headers, proxy=None, open_timeout=2),
            ):
                pytest.fail("Unauthenticated socket was upgraded")
            assert error.value.response.status_code == 403
        headers = {"Authorization": f"Bearer {session['runtime_token']}"}
        with (
            pytest.raises(InvalidStatus),
            connect(
                url + "?token=" + session["runtime_token"],
                additional_headers=headers,
                proxy=None,
                open_timeout=2,
            ),
        ):
            pytest.fail("Query-string credential was accepted")
        with (
            pytest.raises(InvalidStatus),
            connect(
                f"ws://127.0.0.1:{port}/sessions/{uuid4()}/ws",
                additional_headers=headers,
                proxy=None,
                open_timeout=2,
            ),
        ):
            pytest.fail("A runtime port accepted another session path")
        with connect(url, additional_headers=headers, proxy=None, open_timeout=2) as ws:
            current_request = request(session["id"])
            ws.send(json.dumps(current_request))
            assert json.loads(ws.recv(timeout=2))["payload"] == {
                "id": current_request["id"],
                "allow": False,
            }
            if action != "shutdown":
                assert client.post(base + "/" + action, headers=AUTH).status_code == 200
                with pytest.raises(ConnectionClosedOK):
                    ws.recv(timeout=2)
                assert_closed(port)
                replacement = client.post("/sessions", headers=AUTH).json()
                assert replacement["runtime_token"] != session["runtime_token"]
                assert len(base64.urlsafe_b64decode(replacement["runtime_token"] + "=")) == 32
                client.post(f"/sessions/{replacement['id']}/start", headers=AUTH)
                with (
                    pytest.raises(InvalidStatus),
                    connect(
                        f"ws://127.0.0.1:{replacement['runtime_port']}/sessions/{replacement['id']}/ws",
                        additional_headers=headers,
                        proxy=None,
                        open_timeout=2,
                    ),
                ):
                    pytest.fail("Old token authenticated a replacement session")
    assert_closed(port)
    assert "auth.failed" in caplog.text
    assert "wrong-secret" not in caplog.text
    assert session["runtime_token"] not in caplog.text
    assert "PRIVATE_COMMAND" not in caplog.text


def test_listener_start_failure_releases_socket_token_and_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = SessionManager()
    ports: list[int] = []

    async def fail_start(self: SessionListener, *_args: Any) -> None:
        ports.append(self.port)
        raise OSError("Injected listener startup failure")

    with TestClient(create_app("control", sessions=manager)) as client:
        with monkeypatch.context() as patch:
            patch.setattr(SessionListener, "start", fail_start)
            with pytest.raises(OSError):
                client.post("/sessions", headers=AUTH)
        assert manager.list()[0].state == "stopped"
        assert_closed(ports[0])
        assert client.post("/sessions", headers=AUTH).status_code == 201


def test_credential_is_rechecked_before_parsing_each_frame(
    caplog: pytest.LogCaptureFixture,
) -> None:
    manager = SessionManager()
    with TestClient(create_app("control", sessions=manager)) as client:
        session = client.post("/sessions", headers=AUTH).json()
        client.post(f"/sessions/{session['id']}/start", headers=AUTH)
        with client.websocket_connect(
            f"/sessions/{session['id']}/ws",
            headers={"Authorization": f"Bearer {session['runtime_token']}"},
        ) as ws:
            manager.transition(manager.list()[0].id, "stop")
            ws.send_text("PRIVATE_MALFORMED_FRAME")
            with pytest.raises(WebSocketDisconnect) as error:
                ws.receive_json()
            assert error.value.code == 1008
    assert "reason=revoked_runtime_credential" in caplog.text
    assert "invalid_message" not in caplog.text
    assert "PRIVATE_MALFORMED_FRAME" not in caplog.text
    assert session["runtime_token"] not in caplog.text


@pytest.mark.parametrize("authorization", [None, "Bearer wrong-secret", "Basic private-secret"])
def test_control_rejections_are_logged_without_credentials(
    authorization: str | None, caplog: pytest.LogCaptureFixture
) -> None:
    with TestClient(create_app("control")) as client:
        headers = {} if authorization is None else {"Authorization": authorization}
        assert client.post("/sessions", headers=headers).status_code == 401
        assert client.get("/sessions", headers=AUTH).json() == []
    assert "auth.failed transport=http" in caplog.text
    assert "wrong-secret" not in caplog.text
    assert "private-secret" not in caplog.text


def test_twenty_sequential_sessions_have_distinct_ports() -> None:
    ports: set[int] = set()
    with TestClient(create_app("control")) as client:
        for _ in range(20):
            session = client.post("/sessions", headers=AUTH).json()
            assert session["runtime_port"] not in ports
            ports.add(session["runtime_port"])
            base = f"/sessions/{session['id']}"
            assert client.post(base + "/start", headers=AUTH).status_code == 200
            assert client.post(base + "/stop", headers=AUTH).status_code == 200
            assert_closed(session["runtime_port"])
    assert len(ports) == 20


def test_five_failed_attempts_lock_session_and_emit_one_event() -> None:
    events: list[tuple[str, UUID, str]] = []
    with TestClient(
        create_app("control", on_channel_event=lambda *event: events.append(event))
    ) as client:
        session = client.post("/sessions", headers=AUTH).json()
        base = f"/sessions/{session['id']}"
        client.post(base + "/start", headers=AUTH)
        for _ in range(5):
            with pytest.raises(WebSocketDisconnect), client.websocket_connect(base + "/ws"):
                pytest.fail("Missing credential was accepted")
        assert events == [("auth.failed", UUID(session["id"]), "attempt_limit")]
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(
                base + "/ws", headers={"Authorization": f"Bearer {session['runtime_token']}"}
            ),
        ):
            pytest.fail("Session did not lock after five failures")
        assert len(events) == 1


@pytest.mark.parametrize("header,value", [("Host", "attacker.invalid"), ("Origin", "null")])
def test_browser_and_rebinding_requests_are_rejected(
    header: str, value: str, caplog: pytest.LogCaptureFixture
) -> None:
    with TestClient(create_app("control")) as client:
        session = client.post("/sessions", headers=AUTH).json()
        base = f"/sessions/{session['id']}"
        client.post(base + "/start", headers=AUTH)
        headers = {"Authorization": f"Bearer {session['runtime_token']}", header: value}
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(base + "/ws", headers=headers),
        ):
            pytest.fail("Browser/rebinding WebSocket connected")
        assert client.get("/sessions", headers={**AUTH, header: value}).status_code == 403
    assert "auth.failed" in caplog.text
    assert value not in caplog.text
    assert session["runtime_token"] not in caplog.text


def test_requests_do_not_renew_heartbeat_deadline() -> None:
    events: list[tuple[str, UUID, str]] = []
    with TestClient(
        create_app("control", on_channel_event=lambda *event: events.append(event))
    ) as client:
        session = client.post("/sessions", headers=AUTH).json()
        base = f"/sessions/{session['id']}"
        client.post(base + "/start", headers=AUTH)
        began = time.monotonic()
        with (
            connect(
                f"ws://127.0.0.1:{session['runtime_port']}{base}/ws",
                additional_headers={"Authorization": f"Bearer {session['runtime_token']}"},
                proxy=None,
                open_timeout=2,
            ) as ws,
            pytest.raises(ConnectionClosedError),
        ):
            while time.monotonic() - began < 7:
                ws.send(json.dumps(request(session["id"])))
                ws.recv(timeout=1)
                time.sleep(0.1)
            pytest.fail("Non-heartbeat traffic kept the connection alive")
        assert 4.5 <= time.monotonic() - began < 7
        assert events == [("connection.dead", UUID(session["id"]), "heartbeat_timeout")]
        assert client.get(base, headers=AUTH).json()["state"] == "running"


def test_token_file_is_private_and_cannot_overwrite_an_existing_file(tmp_path: Path) -> None:
    directory = tmp_path / "private"
    private_directory(directory)
    token = directory / "token"
    private_file(token, "test-only-secret")
    assert token.read_text() == "test-only-secret"
    with pytest.raises(FileExistsError):
        private_file(token, "replacement")
    assert token.read_text() == "test-only-secret"
    if os.name == "posix":
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert stat.S_IMODE(token.stat().st_mode) == 0o600
    elif sys.platform == "win32":
        acl = tmp_path / "acl.txt"
        subprocess.run(
            ["icacls", str(directory), "/save", str(acl), "/q"],
            check=True,
            capture_output=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        descriptor = acl.read_text(encoding="utf-16-le")
        assert len(re.findall(r"\(A;", descriptor)) == 1
        sddl = next(line for line in descriptor.splitlines() if line.startswith("D:"))
        assert sddl.startswith("D:P")
        # Windows may serialize well-known accounts using aliases (e.g. LA).
        # Resolve the actual SID rather than assuming its textual representation.
        identity = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[System.Security.AccessControl.RawSecurityDescriptor]::new("
                "$env:SA10_TEST_ACL).DiscretionaryAcl[0].SecurityIdentifier.Value",
            ],
            env={**os.environ, "SA10_TEST_ACL": sddl},
            check=True,
            capture_output=True,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        assert identity.stdout.strip() == _user_sid()
