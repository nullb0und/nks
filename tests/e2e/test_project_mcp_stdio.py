"""Real stdio, Docker copy, executor reads and atomic project writes for SA-60."""

import hashlib
import os
import secrets
from pathlib import Path
from typing import Any

import pytest
from e2e.managed_runtime import managed_server
from e2e.runtime_fixture import AUTH
from supervisor.audit import verify
from supervisor.mcp_contract import fixed_error
from supervisor.mcp_endpoint import McpEndpoint, publish_endpoint
from test_mcp_acceptance import StdioClient

from supervisor import __version__

pytestmark = pytest.mark.docker


def test_project_tools_over_stdio_and_real_executor(tmp_path: Path, docker_client: Any) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "notes.txt").write_bytes(b"original\n")
    (root / ".env").write_text("sensitive fixture", encoding="utf-8")
    (root / "secret.txt").write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----\n")
    policies = tmp_path / "audit" / "policies"
    policies.mkdir(parents=True)
    (policies / "sa60-project.yaml").write_text(
        """version: 1
preset: strict
default: deny
hard_deny: []
allow:
  - id: project-read
    match: {kind: path, glob: "**"}
  - id: project-write
    match: {kind: file_write, glob: "**"}
host_tools: {default: deny, allow: []}
""",
        encoding="utf-8",
    )
    token = secrets.token_urlsafe(32)
    binary = Path(os.environ["SA_EXECUTOR_BINARY"])
    with managed_server(binary, tmp_path, docker_client, executor=True, mcp_token=token) as rig:
        assert rig.client.base_url.port is not None
        endpoint = McpEndpoint(
            port=rig.client.base_url.port, token=token, pid=os.getpid(), version=__version__
        )
        with publish_endpoint(tmp_path / "audit", endpoint):
            client = StdioClient(tmp_path / "audit")
            try:
                client.request(
                    "initialize",
                    {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "claude-desktop", "version": "1.0.0"},
                    },
                )
                client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
                base, container_id, _ = rig.create(
                    "ubuntu-python", project_root=str(root), policy_ref="sa60-project"
                )
                rig.start(base)

                def call(name: str, **arguments: Any) -> dict[str, Any]:
                    return client.request("tools/call", {"name": name, "arguments": arguments})

                listing_reply = call("list_project", path=".")
                diagnostic = rig.client.get(
                    f"/session/{base.rsplit('/', 1)[1]}/events", headers=AUTH
                ).json()["events"][-1]["event"]
                assert not listing_reply["isError"], (
                    diagnostic.get("outcome"),
                    diagnostic.get("payload"),
                    diagnostic.get("rule_ids"),
                )
                listing = listing_reply["structuredContent"]
                assert {entry["name"] for entry in listing["entries"]} == {
                    "notes.txt",
                    "secret.txt",
                }
                opened = call("open_project_file", path="notes.txt")["structuredContent"]
                assert (
                    opened["content"] == "original\n"
                    and opened["container_path"] == "/host/notes.txt"
                )
                assert call("open_project_file", path="secret.txt") == fixed_error("declined")
                container = docker_client.containers.get(container_id)
                stat = container.exec_run(
                    ["stat", "-c", "%a %u %g", "/host/notes.txt"], user="10001:10001"
                )
                assert stat.exit_code == 0 and stat.output.strip() == b"444 0 0"
                write = container.exec_run(
                    ["sh", "-c", "printf changed > /host/notes.txt"], user="10001:10001"
                )
                assert write.exit_code != 0

                rig.approved(
                    base, "fs.write", path="/workspace/output", content="from executor\n"
                ).result(timeout=15)
                changed = call(
                    "propose_project_change",
                    path="notes.txt",
                    version=opened["version"],
                    from_workspace="/workspace/output",
                )
                assert changed["structuredContent"] == {
                    "version": hashlib.sha256(b"from executor\n").hexdigest(),
                    "lines_added": 1,
                    "lines_removed": 1,
                }
                assert (root / "notes.txt").read_bytes() == b"from executor\n"
                assert call(
                    "propose_project_change",
                    path="notes.txt",
                    version=opened["version"],
                    content="stale\n",
                ) == fixed_error("declined")
                assert call(
                    "propose_project_change",
                    path="notes.txt",
                    version=changed["structuredContent"]["version"],
                    content="-----BEGIN " + "PRIVATE KEY-----\n",
                ) == fixed_error("declined")
                assert (root / "notes.txt").read_bytes() == b"from executor\n"
                sid = base.rsplit("/", 1)[1]
                audit = tmp_path / "audit/sessions" / sid / "audit.jsonl"
                assert verify(audit).valid
                page = rig.client.get(f"/session/{sid}/events", headers=AUTH).json()
                row = next(
                    item
                    for item in page["events"]
                    if (
                        item["event"].get("allow")
                        and item["event"].get("payload", {}).get("change_id")
                    )
                )
                details = rig.client.get(f"/session/{sid}/events/{row['seq']}", headers=AUTH)
                assert details.status_code == 200 and "+from executor" in details.json()["diff"]
                backups = list(audit.parent.glob("backups/*/notes.txt"))
                assert len(backups) == 1 and backups[0].read_bytes() == b"original\n"
                assert rig.client.post(base + "/stop", headers=AUTH).status_code == 200
            finally:
                client.close()
