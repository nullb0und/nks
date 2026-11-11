"""Real Rust agent -> authenticated supervisor -> gateway SSE -> correlated tool result."""

import json
import os
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import httpx2
import pytest
import uvicorn
from e2e.model_gateway import MockGateway, https_gateway
from e2e.runtime_fixture import AUTH, wait_stats
from supervisor.app import create_app
from supervisor.model_proxy import ModelProxy


@pytest.fixture
def https_proxy(tmp_path: Path, action: str) -> Iterator[tuple[MockGateway, ModelProxy]]:
    if not (os.environ.get("SA_AGENT_NATIVE_BINARY") or os.environ.get("SA_AGENT_BINARY")):
        pytest.skip("Build sa-agent and set SA_AGENT_NATIVE_BINARY for model proxy integration")
    gateway = MockGateway("gateway-token-never-in-runtime", hang=action != "conversation")
    with https_gateway(tmp_path / "tls", gateway) as proxy:
        yield gateway, proxy


@pytest.mark.parametrize("action", ["conversation", "stop", "disconnect"])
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
                session = client.post("/sessions", headers=AUTH).json()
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
                if action != "conversation":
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
