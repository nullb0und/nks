"""Real Rust agent -> authenticated supervisor -> gateway SSE -> correlated tool result."""

import json
import os
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, cast

import httpx2
import pytest
import uvicorn
from e2e.managed_runtime import managed_server
from e2e.model_gateway import MockGateway, https_gateway
from e2e.runtime_fixture import AUTH, wait_stats
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.model_proxy import ModelProxy


@pytest.fixture
def https_proxy(tmp_path: Path, action: str) -> Iterator[tuple[MockGateway, ModelProxy]]:
    if not (os.environ.get("SA_AGENT_NATIVE_BINARY") or os.environ.get("SA_AGENT_BINARY")):
        pytest.skip("Build sa-agent and set SA_AGENT_NATIVE_BINARY for model proxy integration")
    gateway = MockGateway("gateway-token-never-in-runtime", hang=action in {"stop", "disconnect"})
    with https_gateway(tmp_path / "tls", gateway) as proxy:
        yield gateway, proxy


def wait_chat(
    client: httpx2.Client,
    base: str,
    condition: Callable[[dict[str, Any]], bool],
    timeout: float = 5,
) -> dict[str, Any]:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        response = client.get(base + "/chat", headers=AUTH)
        response.raise_for_status()
        snapshot = cast(dict[str, Any], response.json())
        if condition(snapshot):
            return snapshot
        time.sleep(0.01)
    pytest.fail("Chat did not reach the expected state")


def exercise_chat(client: httpx2.Client, base: str, gateway: MockGateway) -> list[dict[str, Any]]:
    def send(text: str) -> None:
        path = base.replace("/sessions/", "/session/") + "/message"
        assert client.post(path, json={"content": text}).status_code == 401
        assert client.post(path, headers=AUTH, json={"content": text}).status_code == 202

    send("PRIVATE_MODEL_PROMPT")
    result = wait_chat(client, base, lambda chat: chat["turn"] is None)
    assert [(row["kind"], row["text"]) for row in result["rows"]] == [
        ("user", "PRIVATE_MODEL_PROMPT"),
        ("tool", "echo"),
        ("agent", "Conversation complete."),
    ]
    assert result["rows"][1]["status"] == "allowed"

    gateway.hang = True
    send("Cancel this reply")
    wait_chat(client, base, lambda chat: any(row["kind"] == "agent" for row in chat["live"]))
    assert client.post(base + "/message", headers=AUTH, json={"content": "Busy"}).status_code == 409
    began = time.monotonic()
    cancel = base.replace("/sessions/", "/session/") + "/cancel"
    assert client.post(cancel, headers=AUTH).status_code == 204
    wait_chat(client, base, lambda chat: chat["turn"] is None, timeout=2)
    while not gateway.streams[-1].closed and time.monotonic() - began < 2:
        time.sleep(0.005)
    assert gateway.streams[-1].closed and time.monotonic() - began < 2

    gateway.hang = False
    send("A new question")
    result = wait_chat(client, base, lambda chat: chat["turn"] is None)
    request = json.dumps(gateway.requests[-1]["messages"])
    assert "Conversation complete." in request
    assert "Cancel this reply" not in request
    assert [row["text"] for row in result["rows"][-2:]] == ["A new question", "Follow-up reply."]
    assert client.post(base + "/stop", headers=AUTH).status_code == 200
    return cast(list[dict[str, Any]], result["rows"])


@pytest.mark.parametrize("action", ["conversation", "stop", "disconnect", "chat"])
def test_real_runtime_gateway_proxy_round_trip(
    tmp_path: Path, action: str, https_proxy: tuple[MockGateway, ModelProxy]
) -> None:
    configured = os.environ.get("SA_AGENT_NATIVE_BINARY") or os.environ.get("SA_AGENT_BINARY")
    if not configured:
        pytest.skip("Build sa-agent and set SA_AGENT_NATIVE_BINARY for model proxy integration")
    gateway, proxy = https_proxy
    app = create_app("native-integration", model_proxy=proxy, audit_root=tmp_path / "audit")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        process = None
        try:
            deadline = time.monotonic() + 5
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started
            with httpx2.Client(base_url=f"http://127.0.0.1:{listener.getsockname()[1]}") as client:
                session = client.post(
                    "/sessions", headers=AUTH, json={"save_chat": action == "chat"}
                ).json()
                base = "/sessions/" + session["id"]
                client.post(base + "/start", headers=AUTH)
                config = tmp_path / "runtime"
                config.mkdir()
                (config / "config.json").write_text(
                    json.dumps(
                        {
                            "session": session["id"],
                            "channel_url": f"ws://127.0.0.1:{session['runtime_port']}{base}/ws",
                        }
                    ),
                    encoding="utf-8",
                )
                (config / "token").write_text(session["runtime_token"], encoding="utf-8")
                process = subprocess.Popen(
                    [str(Path(configured).resolve()), "--config-dir", str(config)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                wait_stats(client, base, 1)
                if action == "chat":
                    chat_rows = exercise_chat(client, base, gateway)
                else:
                    assert (
                        client.post(
                            base + "/task", headers=AUTH, json={"content": "PRIVATE_MODEL_PROMPT"}
                        ).status_code
                        == 202
                    )
                deadline = time.monotonic() + 5
                while not gateway.requests and time.monotonic() < deadline:
                    time.sleep(0.01)
                assert gateway.requests
                if action in {"stop", "disconnect"}:
                    began = time.monotonic()
                    if action == "stop":
                        assert client.post(base + "/stop", headers=AUTH).status_code == 200
                    else:
                        process.kill()
                    while not gateway.streams[-1].closed and time.monotonic() - began < 2:
                        time.sleep(0.005)
                    assert gateway.streams[-1].closed and time.monotonic() - began < 2
                stdout, stderr = process.communicate(timeout=8)
                if action != "disconnect":
                    assert process.returncode == 0
                    assert json.loads(stdout.splitlines()[-1])["event"] == (
                        "final_answer" if action == "conversation" else "session_stopped"
                    )
                if action == "conversation":
                    assert len(gateway.requests) == 2
                assert b"PRIVATE_MODEL_PROMPT" not in stdout + stderr
                assert gateway.token.encode() not in stdout + stderr
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=5)
            server.should_exit = True
            thread.join(timeout=5)
            assert not thread.is_alive()
    if action == "chat":
        restarted = create_app("native-integration", audit_root=tmp_path / "audit")
        with TestClient(restarted) as reopened:
            assert reopened.get("/sessions", headers=AUTH).json()[0]["id"] == session["id"]
            saved = reopened.get(base + "/chat", headers=AUTH).json()
            assert saved["state"] == "stopped"
            assert saved["rows"] == chat_rows
        assert (tmp_path / "audit" / "sessions" / session["id"] / "chat.sqlite").is_file()


@pytest.mark.docker
def test_container_chat_round_trip(tmp_path: Path, docker_client: Any) -> None:
    configured = os.environ.get("SA_AGENT_BINARY")
    assert configured, "Set SA_AGENT_BINARY to the static musl artifact"
    gateway = MockGateway("container-test-access-token")
    with (
        https_gateway(tmp_path / "tls", gateway) as proxy,
        managed_server(Path(configured), tmp_path, docker_client, model_proxy=proxy) as rig,
    ):
        base, _, _ = rig.create("ubuntu-python")
        rig.start(base)
        assert exercise_chat(rig.client, base, gateway)
    assert (tmp_path / "audit" / base.lstrip("/") / "chat.sqlite").is_file()
