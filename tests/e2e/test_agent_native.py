"""Real Rust process against the real supervisor, without Docker.

CI builds sa-agent first and supplies SA_AGENT_BINARY. Local test runs without
that binary skip explicitly; no canned channel replaces the network connection.
"""

import json
import os
import secrets
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import httpx2 as httpx
import pytest
import uvicorn
from e2e.runtime_fixture import AUTH, wait_stats
from supervisor.app import create_app
from websockets.sync.server import ServerConnection, serve
from websockets.typing import Subprotocol


@pytest.fixture
def binary() -> Path:
    configured = os.environ.get("SA_AGENT_NATIVE_BINARY") or os.environ.get("SA_AGENT_BINARY")
    if not configured:
        pytest.skip("Build sa-agent and set SA_AGENT_BINARY to run native runtime integration")
    path = Path(configured).resolve()
    assert path.is_file(), "SA_AGENT_BINARY does not exist"
    return path


@pytest.fixture
def live_supervisor() -> Iterator[tuple[httpx.Client, int]]:
    app = create_app("native-integration", runtime_mock=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        deadline = time.monotonic() + 5
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started, "Supervisor failed to start"
        with httpx.Client(base_url=f"http://127.0.0.1:{port}") as client:
            try:
                yield client, port
            finally:
                server.should_exit = True
                thread.join(timeout=5)
                assert not thread.is_alive(), "Supervisor did not stop"


@pytest.mark.parametrize("action", ["task", "stop"])
def test_real_runtime_heartbeat_echo_and_stop(
    binary: Path, live_supervisor: tuple[httpx.Client, int], tmp_path: Path, action: str
) -> None:
    client, _port = live_supervisor
    session = client.post("/sessions", headers=AUTH).json()
    base = f"/sessions/{session['id']}"
    assert client.post(base + "/start", headers=AUTH).status_code == 200
    (tmp_path / "config.json").write_text(
        json.dumps(
            {
                "session": session["id"],
                "channel_url": f"ws://127.0.0.1:{session['runtime_port']}{base}/ws",
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "token").write_text(session["runtime_token"], encoding="utf-8")
    process = subprocess.Popen(
        [str(binary), "--config-dir", str(tmp_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        wait_stats(client, base, 2)
        payload = {"content": "PRIVATE_PROMPT_MUST_NOT_BE_LOGGED"} if action == "task" else None
        response = client.post(base + "/" + action, headers=AUTH, json=payload)
        assert response.status_code == (202 if action == "task" else 200)
        stdout, stderr = process.communicate(timeout=8)
        assert process.returncode == 0, (stdout, stderr)
        logs = [json.loads(line) for line in stdout.splitlines()]
        assert logs[-1]["event"] == ("final_answer" if action == "task" else "session_stopped")
        assert session["runtime_token"].encode() not in stdout + stderr
        assert b"PRIVATE_PROMPT_MUST_NOT_BE_LOGGED" not in stdout + stderr
        if action == "task":
            stats = client.get(base + "/runtime", headers=AUTH).json()
            assert stats["model_requests"] == 2
            assert stats["tool_results"] == 1
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=5)


def test_missing_config_is_clear_and_structured(binary: Path, tmp_path: Path) -> None:
    result = subprocess.run(
        [str(binary), "--config-dir", str(tmp_path)], capture_output=True, timeout=5, check=False
    )
    assert result.returncode == 2
    assert json.loads(result.stdout)["event"] == "missing /run/sa/config.json"


def test_silent_link_exits_the_real_process_within_loss_window(
    binary: Path, tmp_path: Path
) -> None:
    token = secrets.token_urlsafe(32)
    heartbeats: list[int] = []

    def silent(connection: ServerConnection) -> None:
        assert connection.request is not None
        assert connection.request.headers["Authorization"] == f"Bearer {token}"
        for raw in connection:
            message = json.loads(raw)
            if message["type"] == "heartbeat":
                heartbeats.append(message["payload"]["sequence"])
        # No application acknowledgement: successful TCP sends cannot renew life.

    with serve(silent, "127.0.0.1", 0, subprotocols=[Subprotocol("sa.runtime.v3")]) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.socket.getsockname()[1]
        (tmp_path / "config.json").write_text(
            json.dumps(
                {
                    "session": "silent-test",
                    "channel_url": f"ws://127.0.0.1:{port}/sessions/silent-test/ws",
                }
            ),
            encoding="utf-8",
        )
        (tmp_path / "token").write_text(token, encoding="utf-8")
        began = time.monotonic()
        process = subprocess.Popen(
            [str(binary), "--config-dir", str(tmp_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            stdout, stderr = process.communicate(timeout=11)
            elapsed = time.monotonic() - began
            assert process.returncode == 1
            # 10 s runtime deadline plus bounded process-start/scheduler tolerance.
            assert 9.5 <= elapsed < 10.75
            assert heartbeats[:2] == [0, 1]
            assert json.loads(stdout.splitlines()[-1])["event"] == "runtime_fail_closed"
            assert token.encode() not in stdout + stderr
        finally:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)
            server.shutdown()
            thread.join(timeout=5)
