"""Real agent process and WebSocket transactions for SA-16 tools."""

import json
import os
import secrets
import subprocess
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from supervisor.contracts import message_validator
from supervisor.runtime_v0 import MODEL_SUBPROTOCOL
from websockets.exceptions import ConnectionClosed
from websockets.sync.server import ServerConnection, serve
from websockets.typing import Subprotocol


@pytest.fixture
def http_server() -> Iterator[tuple[str, list[str]]]:
    requests: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            requests.append(self.path)
            body = b"PRIVATE_HTTP_OUTPUT"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/private", requests
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.mark.parametrize("name", ["shell", "file_request", "file_submit", "host_request", "http"])
@pytest.mark.parametrize("allow", [False, True])
def test_real_tools_emit_requests_and_obey_decisions(
    tmp_path: Path, name: str, allow: bool, http_server: tuple[str, list[str]]
) -> None:
    configured = os.environ.get("SA_AGENT_NATIVE_BINARY") or os.environ.get("SA_AGENT_BINARY")
    if not configured:
        pytest.skip("Build sa-agent and set SA_AGENT_BINARY for native tool integration")
    if allow and name == "shell" and os.name == "nt":
        pytest.skip("Runtime shell execution targets Linux containers")
    binary = Path(configured).resolve()
    token = secrets.token_urlsafe(32)
    session = "tool-session"
    arguments = {
        "shell": {"command": "printf PRIVATE_SHELL_OUTPUT", "cwd": str(tmp_path)},
        "file_request": {"path": str(tmp_path / "host-input")},
        "file_submit": {
            "path": "host-output",
            "container_path": "/workspace/host-output",
            "base_hash": None,
        },
        "host_request": {"command": "must-not-run-locally", "cwd": str(tmp_path)},
        "http": {"url": http_server[0]},
    }[name]
    kind = {
        "shell": "exec.request",
        "file_request": "file.request",
        "file_submit": "file.submit",
        "host_request": "host.request",
        "http": "net.connect",
    }[name]
    requests: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    failures: list[BaseException] = []
    validator = message_validator(4)

    def reply(ws: ServerConnection, kind: str, payload: dict[str, Any]) -> None:
        message = {
            "schema_version": 4,
            "id": secrets.token_hex(16),
            "ts": "2026-10-27T12:00:00Z",
            "session": session,
            "type": kind,
            "payload": payload,
        }
        validator.validate(message)
        ws.send(json.dumps(message))

    def handle(ws: ServerConnection) -> None:
        try:
            assert ws.request is not None
            assert ws.request.headers["Authorization"] == f"Bearer {token}"
            assert ws.subprotocol == MODEL_SUBPROTOCOL
            reply(ws, "task", {"content": "PRIVATE_TASK"})
            model_calls = 0
            for raw in ws:
                message = json.loads(raw)
                validator.validate(message)
                if message["type"] == "heartbeat":
                    reply(ws, "heartbeat", message["payload"])
                elif message["type"] == "model.request":
                    model_calls += 1
                    if model_calls == 1:
                        definitions = message["payload"]["parameters"]["tools"]
                        assert {tool["name"] for tool in definitions} >= {
                            "shell",
                            "file_request",
                            "file_submit",
                            "host_request",
                            "http",
                        }
                        reply(
                            ws,
                            "model.response",
                            {
                                "id": message["id"],
                                "content": "",
                                "tool_calls": [
                                    {"id": "call-one", "name": name, "arguments": arguments}
                                ],
                            },
                        )
                    else:
                        last = message["payload"]["messages"][-1]
                        assert last["role"] == "tool" and last["tool_call_id"] == "call-one"
                        results.append(json.loads(last["content"]))
                        reply(
                            ws,
                            "model.response",
                            {"id": message["id"], "content": "done", "tool_calls": []},
                        )
                else:
                    assert message["type"] == kind
                    requests.append(message)
                    reply(ws, "verdict", {"id": message["id"], "allow": allow})
                    if allow and name in {"file_request", "file_submit", "host_request"}:
                        reply(
                            ws,
                            "tool.response",
                            {"id": message["id"], "result": {"content": "broker result"}},
                        )
        except ConnectionClosed:
            # The process drops its actor socket when its final answer completes.
            # Exit code and complete request/result assertions below still catch
            # an early disconnect or a failed transaction.
            return
        except BaseException as error:
            failures.append(error)

    with serve(handle, "127.0.0.1", 0, subprotocols=[Subprotocol(MODEL_SUBPROTOCOL)]) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.socket.getsockname()[1]
        (tmp_path / "config.json").write_text(
            json.dumps(
                {"session": session, "channel_url": f"ws://127.0.0.1:{port}/sessions/{session}/ws"}
            ),
            encoding="utf-8",
        )
        (tmp_path / "token").write_text(token, encoding="utf-8")
        try:
            process = subprocess.run(
                [str(binary), "--config-dir", str(tmp_path)],
                capture_output=True,
                timeout=10,
                check=False,
            )
        finally:
            server.shutdown()
            thread.join(timeout=5)
    assert not failures
    assert process.returncode == 0, process.stderr
    assert json.loads(process.stdout.splitlines()[-1])["event"] == "final_answer"
    assert len(requests) == 1
    expected = (
        {
            "host": "127.0.0.1",
            "port": int(http_server[0].split(":")[2].split("/")[0]),
            "protocol": "tcp",
        }
        if name == "http"
        else arguments
    )
    assert requests[0]["payload"] == expected
    if not allow:
        assert results == [{"error": "tool_refused"}]
    elif name == "shell":
        assert results[0]["stdout"] == "PRIVATE_SHELL_OUTPUT"
        assert results[0]["exit_code"] == 0
    elif name == "http":
        assert results == [{"status": 200, "body": "PRIVATE_HTTP_OUTPUT", "truncated": False}]
    else:
        assert results == [{"content": "broker result"}]
    assert not (tmp_path / "host-output").exists()
    assert http_server[1] == (["/private"] if name == "http" and allow else [])
    for secret in [
        token.encode(),
        b"PRIVATE_TASK",
        b"PRIVATE_SHELL_OUTPUT",
        b"PRIVATE_HTTP_OUTPUT",
    ]:
        assert secret not in process.stdout + process.stderr
