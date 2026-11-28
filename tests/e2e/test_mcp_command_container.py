"""MCP commands and log redaction through the real container executor."""

import json
import os
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from e2e.managed_runtime import managed_server
from e2e.runtime_fixture import AUTH
from supervisor.audit import verify
from supervisor.mcp_endpoint import BRIDGE_VERSION_HEADER
from supervisor.policy import ExecMatch, PathMatch, PolicySet, Rule

from supervisor import __version__

pytestmark = pytest.mark.docker
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"


def test_mcp_command_log_redaction_and_ten_mib_read(
    tmp_path: Path, docker_client: Any, record_property: Any
) -> None:
    binary = Path(os.environ["SA_EXECUTOR_BINARY"])
    policy = PolicySet(
        rules=(
            Rule(id="python", kind="allow", match=ExecMatch(binary="python3")),
            Rule(id="workspace-read", kind="allow", match=PathMatch(glob="/workspace/**")),
            Rule(
                id="workspace-write",
                kind="allow",
                match=PathMatch(kind="file_write", glob="/workspace/**"),
            ),
        ),
        permitted_roots=("/workspace",),
    )
    token = "mcp-container-test-token"
    with managed_server(
        binary, tmp_path, docker_client, executor=True, policy=policy, mcp_token=token
    ) as rig:
        base, container_id, _ = rig.create("ubuntu-python")
        rig.start(base)
        headers = {"Authorization": f"Bearer {token}", BRIDGE_VERSION_HEADER: __version__}

        def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            response = rig.client.post(
                f"/mcp/tools/{tool}",
                headers=headers,
                json={
                    "call_id": str(uuid4()),
                    "client": {"name": "claude-code", "version": "1.0.0"},
                    "arguments": arguments,
                },
            )
            assert response.status_code == 200
            result: dict[str, Any] = response.json()
            assert AWS_EXAMPLE not in json.dumps(result)
            if not result["isError"]:
                assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
            return result

        script = f"""import sys
from pathlib import Path
try:
    Path('/workspace/.sa/forbidden').write_text('bad')
except PermissionError:
    pass
else:
    raise RuntimeError('workload wrote protected state')
sys.stdout.write('HEAD {AWS_EXAMPLE}\\n')
sys.stdout.flush()
sys.stderr.write('ERROR {AWS_EXAMPLE}\\n')
sys.stderr.flush()
sys.stdout.buffer.write((b'row data ' + b'x' * 90 + b'\\n') * 110000)
sys.stdout.buffer.write(b'TAIL\\n')
"""
        assert not call("write_file", {"path": "/workspace/output.py", "content": script})[
            "isError"
        ]
        result = call("run_command", {"command": "python3 /workspace/output.py"})
        assert not result["isError"], result
        command = result["structuredContent"]
        assert command["exit_code"] == 0 and command["truncated"]
        assert len(command["stdout"].encode()) + len(command["stderr"].encode()) <= 30720
        path = command["log_path"]
        assert path.startswith("/workspace/.sa/logs/")
        container = docker_client.containers.get(container_id)
        assert (
            container.exec_run(
                ["test", "!", "-e", "/workspace/.sa/forbidden"], user="10001:10001"
            ).exit_code
            == 0
        )
        # The workload bypassing MCP still cannot write the root-owned .sa mount.
        permissions = container.exec_run(
            ["stat", "-c", "%u:%g %a", "/workspace/.sa"], user="10001:10001"
        )
        assert permissions.output.strip() == b"0:0 755"
        for command in (
            ["cp", "/workspace/output.py", "/workspace/.sa/cp-test"],
            ["mv", "/workspace/output.py", "/workspace/.sa/mv-test"],
            ["touch", "/workspace/.sa/touch-test"],
            ["mkdir", "/workspace/.sa/mkdir-test"],
        ):
            denied = container.exec_run(command, user="10001:10001")
            assert denied.exit_code != 0 and b"Permission denied" in denied.output
        raw = container.exec_run(["head", "-c", "1024", path], user="10001:10001").output
        assert AWS_EXAMPLE.encode() in raw  # The executor log remains raw at rest.

        offset = 0
        started = time.monotonic()
        longest_page = 0.0
        while True:
            began = time.monotonic()
            page = call("read_file", {"path": path, "offset": offset})
            longest_page = max(longest_page, time.monotonic() - began)
            assert not page["isError"], page
            data = page["structuredContent"]
            assert data["next_offset"] > offset
            offset = data["next_offset"]
            if data["eof"]:
                break
        elapsed = time.monotonic() - started
        record_property("ten_mib_log_paginated_seconds", elapsed)
        record_property("ten_mib_log_max_scan_page_seconds", longest_page)
        assert offset == 10 * 1024 * 1024
        assert call("read_file", {"path": "/workspace/.sa/other"})["isError"]
        assert rig.client.post(base + "/stop", headers=AUTH).status_code == 200
        trail = tmp_path / "audit" / "sessions" / base.rsplit("/", 1)[1] / "audit.jsonl"
        assert verify(trail, anchor=True).valid
