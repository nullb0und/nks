"""Proposed SA-58 acceptance: hand-written JSON-RPC, real stdio and managed executor."""

import json
import os
import queue
import re
import secrets
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from e2e.managed_runtime import managed_server
from e2e.runtime_fixture import AUTH
from supervisor.audit import verify
from supervisor.mcp_contract import fixed_error, load_catalog
from supervisor.mcp_endpoint import McpEndpoint, publish_endpoint
from supervisor.policy import load_policy_file

from supervisor import __version__

pytestmark = pytest.mark.docker
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"  # Documented AWS example; test fixture only.
TASKS = ["SA58_PROPOSED_TASK_ONE <b>literal</b>", "SA58_PROPOSED_TASK_TWO **literal**"]
ROOT = Path(__file__).resolve().parents[2]
PRESET = ROOT / "supervisor/src/supervisor/presets/claude-desktop-default.yaml"
UUID_PATTERN = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b")
LOG_PATTERN = re.compile(r"/workspace/\.sa/logs/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.txt")


class StdioClient:
    """Newline-delimited JSON-RPC client, deliberately independent of the MCP SDK."""

    def __init__(self, state_dir: Path) -> None:
        self.transcript: list[dict[str, Any]] = []
        self.responses: queue.Queue[str | None] = queue.Queue()
        self.sequence = 0
        self.process = subprocess.Popen(
            [sys.executable, "-m", "supervisor", "mcp", "--state-dir", str(state_dir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        assert self.process.stdout is not None
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.responses.put(line)
        self.responses.put(None)

    def send(self, message: dict[str, Any]) -> None:
        self.transcript.append({"direction": "client_to_bridge", "message": message})
        assert self.process.stdin is not None
        self.process.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
        self.process.stdin.flush()

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.sequence += 1
        self.send({"jsonrpc": "2.0", "id": self.sequence, "method": method, "params": params})
        while True:
            line = self.responses.get(timeout=90)
            assert line is not None, "Bridge exited before the JSON-RPC reply"
            response = json.loads(line)
            self.transcript.append({"direction": "bridge_to_client", "message": response})
            if "id" not in response:
                continue
            assert response["id"] == self.sequence and "error" not in response, response
            result: dict[str, Any] = response["result"]
            return result

    def close(self) -> None:
        assert self.process.stdin is not None
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=5)
        self.reader.join(timeout=2)
        assert self.process.stderr is not None
        diagnostics = self.process.stderr.read()
        assert self.process.returncode == 0, diagnostics


@pytest.mark.parametrize("client_name", ["claude-desktop", "claude-code"])
def test_proposed_mcp_stdio_acceptance(
    tmp_path: Path, docker_client: Any, client_name: str
) -> None:
    binary = Path(os.environ["SA_EXECUTOR_BINARY"])
    token = secrets.token_urlsafe(32)
    calls: list[tuple[str, dict[str, Any]]] = []
    loaded = load_policy_file(PRESET)
    with managed_server(binary, tmp_path, docker_client, executor=True, mcp_token=token) as rig:
        assert rig.client.base_url.port is not None
        endpoint = McpEndpoint(
            port=rig.client.base_url.port, token=token, pid=os.getpid(), version=__version__
        )
        with publish_endpoint(tmp_path / "audit", endpoint):
            bridge = StdioClient(tmp_path / "audit")
            try:
                initialized = bridge.request(
                    "initialize",
                    {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": client_name, "version": "1.0.0"},
                    },
                )
                assert initialized["instructions"] == load_catalog()["instructions"]
                bridge.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
                tools = bridge.request("tools/list", {})["tools"]
                assert {tool["name"] for tool in tools} == {
                    tool["name"] for tool in load_catalog()["tools"]
                }
                for actual in tools:
                    expected = next(
                        tool for tool in load_catalog()["tools"] if tool["name"] == actual["name"]
                    )
                    for field in ("description", "inputSchema", "outputSchema"):
                        assert actual[field] == expected[field]
                base, _, runtime_token = rig.create("ubuntu-python")  # No explicit policy.
                rig.start(base)
                sid = base.rsplit("/", 1)[1]

                def call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
                    response = bridge.request("tools/call", {"name": name, "arguments": arguments})
                    calls.append((name, response))
                    if not response["isError"]:
                        assert (
                            json.loads(response["content"][0]["text"])
                            == response["structuredContent"]
                        )
                    return response

                for summary in TASKS:
                    assert call("begin_task", {"summary": summary})["structuredContent"] == {
                        "recorded": True
                    }
                info = call("session_info", {})["structuredContent"]
                assert set(info) == {
                    "project_name",
                    "image",
                    "policy_name",
                    "started_at",
                    "version",
                }
                assert info["version"] == __version__
                assert info["policy_name"] == "claude-desktop-default"
                assert call("run_command", {"command": "echo SA58_UNIQUE_ECHO_7"})[
                    "structuredContent"
                ] == {
                    "exit_code": 0,
                    "stdout": "SA58_UNIQUE_ECHO_7\n",
                    "stderr": "",
                    "truncated": False,
                }
                assert call("run_command", {"command": "perl SA58_UNSCANNED.pl"}) == fixed_error(
                    "declined"
                )
                assert call(
                    "write_file",
                    {"path": "/workspace/sa58-roundtrip.txt", "content": "SA58_ROUNDTRIP_7"},
                )["structuredContent"] == {"bytes_written": 16}
                assert call("read_file", {"path": "/workspace/sa58-roundtrip.txt"})[
                    "structuredContent"
                ] == {"content": "SA58_ROUNDTRIP_7", "next_offset": 16, "eof": True}
                script = (
                    f"print('SA58_KEY_BEGIN {AWS_EXAMPLE} SA58_KEY_END', flush=True)\n"
                    "print('Q' * 40000)\nprint('SA58_UNIQUE_TRAILER_7')\n"
                )
                assert call("write_file", {"path": "/workspace/sa58-demo.py", "content": script})[
                    "structuredContent"
                ] == {"bytes_written": len(script.encode())}
                result = call(
                    "run_command", {"command": f"python3 /workspace/sa58-demo.py {AWS_EXAMPLE}"}
                )["structuredContent"]
                assert result["exit_code"] == 0 and result["truncated"]
                assert "[REDACTED]" in result["stdout"] and AWS_EXAMPLE not in result["stdout"]
                assert len(result["stdout"].encode()) + len(result["stderr"].encode()) <= 30720
                log_path = result["log_path"]
                assert LOG_PATTERN.fullmatch(log_path)
                log = call("read_file", {"path": log_path, "limit": 96})["structuredContent"]
                assert "SA58_KEY_BEGIN [REDACTED] SA58_KEY_END" in log["content"]
                assert (
                    AWS_EXAMPLE not in log["content"]
                    and log["next_offset"] == 96
                    and not log["eof"]
                )
                assert call(
                    "write_file",
                    {"path": "/workspace/.sa/sa58-forbidden", "content": "SA58_DENIED_7"},
                ) == fixed_error("declined")
                feed = rig.client.get(f"/session/{sid}/events", headers=AUTH).json()
                contexts = [
                    row["event"]["task_context"]
                    for row in feed["events"]
                    if "task_context" in row["event"]
                ]
                assert [context["summary"] for context in contexts] == TASKS
                assert feed["task_context"] == contexts[-1]
                assert rig.client.post(base + "/stop", headers=AUTH).status_code == 200
                assert call("session_info", {}) == fixed_error("no_active_session")
                forbidden = [
                    token,
                    runtime_token,
                    sid,
                    str(tmp_path),
                    str(PRESET),
                    PRESET.name,
                    loaded.policy_hash,
                    "executor.error",
                    "ExecutorUnavailable",
                    "invalid_reply",
                    "process.started",
                    AWS_EXAMPLE,
                ]
                forbidden += [rule.id for rule in loaded.policy_set.rules]
                forbidden += [rule.note for rule in loaded.policy_set.rules if rule.note]
                forbidden += [rule.match.model_dump_json() for rule in loaded.policy_set.rules]
                for tool, response in calls:
                    serialized = json.dumps(response, ensure_ascii=False)
                    for value in forbidden:
                        assert value not in serialized, (tool, value)
                    if tool != "session_info" or response["isError"]:
                        assert "claude-desktop-default" not in serialized
                    assert not UUID_PATTERN.search(LOG_PATTERN.sub("", serialized))
            finally:
                bridge.close()
    transcript_path = tmp_path / f"{client_name}-transcript.json"
    transcript_path.write_text(
        json.dumps(bridge.transcript, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    output_dir = os.environ.get("SA_MCP_TRANSCRIPT_DIR")
    if output_dir:
        target = Path(output_dir)
        target.mkdir(parents=True, exist_ok=True)
        (target / transcript_path.name).write_bytes(transcript_path.read_bytes())
    rows: list[dict[str, Any]] = []
    for path in (tmp_path / "audit").glob("**/audit.jsonl"):
        assert verify(path).valid
        rows.extend(json.loads(line)["event"] for line in path.read_text().splitlines())
    completed = [
        row for row in rows if row.get("type") == "mcp.completed" and not row.get("action")
    ]
    # write_file denials use the same completion lifecycle; the stopped call is unbound.
    assert len(completed) == len(calls)
    assert sorted(row["tool"] for row in completed) == sorted(name for name, _ in calls)
    for row in completed:
        assert row["client"] == client_name
        assert {"tool", "decision", "latency_ms", "request_id", "arguments"} <= row.keys()
        UUID(row["request_id"])
    command = next(
        row for row in completed if row["tool"] == "run_command" and row.get("truncated")
    )
    assert command["redacted"] and AWS_EXAMPLE not in command["arguments"]["command"]
    assert "[REDACTED]" in command["arguments"]["command"]
    assert all("stdout" not in row and "stderr" not in row for row in rows)
    assert any(row.get("tool") == "read_file" and row.get("redacted") for row in completed)
    for row in rows:
        arguments = row.get("arguments", {})
        assert "content" not in arguments
        if row.get("tool") == "write_file" and "content_bytes" in arguments:
            assert len(arguments["content_sha256"]) == 64
    text = (tmp_path / "audit/sessions" / sid / "audit.jsonl").read_text()
    assert script not in text and "SA58_ROUNDTRIP_7" not in text and AWS_EXAMPLE not in text
    checked = subprocess.run(
        [
            sys.executable,
            "-c",
            "from supervisor.audit import main; main()",
            "verify",
            str(tmp_path / "audit/sessions" / sid / "audit.jsonl"),
            "--anchor",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert checked.returncode == 0, checked.stderr
