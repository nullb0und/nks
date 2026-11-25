"""Project grants through the runtime channel and production Docker archive API."""

import hashlib
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.audit import verify
from supervisor.docker_mgr import DockerManager, RuntimeLaunch
from supervisor.runtime_v0 import MODEL_SUBPROTOCOL, TOOLS_SUBPROTOCOL, envelope


@pytest.mark.docker
@pytest.mark.parametrize(
    ("read_only", "version", "protocol"),
    [(False, 3, TOOLS_SUBPROTOCOL), (True, 4, MODEL_SUBPROTOCOL)],
)
def test_project_copy_is_confined_read_only_and_audited(
    tmp_path: Path,
    docker_client: Any,
    monkeypatch: pytest.MonkeyPatch,
    read_only: bool,
    version: int,
    protocol: str,
) -> None:
    root = tmp_path / "project"
    (root / "nested").mkdir(parents=True)
    (root / "nested" / "notes.txt").write_bytes(b"hello\n")
    (root / ".env").write_text("protected fixture")
    (root / "secret.txt").write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----\n")
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    executable = runtime / "agent"
    executable.write_bytes(b"#!/bin/sh\ntrap 'exit 0' TERM\nsleep infinity &\nwait\n")
    executable.chmod(0o755)
    audit_root = tmp_path / "audit"
    manager = DockerManager(tmp_path / "state", client=docker_client)
    monkeypatch.setattr(manager, "cleanup_orphans", lambda: [])
    app = create_app(
        "control-fixture",
        docker_manager=manager,
        audit_root=audit_root,
        runtime_launch=RuntimeLaunch(runtime, "ws://host.docker.internal:12345"),
    )
    with TestClient(app, headers={"Authorization": "Bearer control-fixture"}) as client:
        created = client.post("/sessions", json={"project_root": str(root), "read_only": read_only})
        assert created.status_code == 201, created.text
        session = created.json()
        session_id = UUID(session["id"])
        base = f"/sessions/{session_id}"
        container_id = client.get(base + "/container").json()["id"]
        try:
            started = client.post(base + "/start")
            assert started.status_code == 200, started.text
            with client.websocket_connect(
                base + "/ws",
                subprotocols=[protocol],
                headers={"Authorization": "Bearer " + session["runtime_token"]},
            ) as websocket:
                for kind, path, result in (
                    (
                        "file.list",
                        ".",
                        {
                            "entries": [
                                {"name": "nested", "type": "directory"},
                                {"name": "secret.txt", "type": "file"},
                            ]
                        },
                    ),
                    ("file.request", "../outside.txt", None),
                    ("file.request", ".env", None),
                    ("file.request", "secret.txt", None),
                    ("file.request", "nested/notes.txt", {"path": "/host/nested/notes.txt"}),
                ):
                    message = envelope(session_id, kind, {"path": path}, version=version)
                    websocket.send_json(message)
                    verdict = websocket.receive_json()
                    assert verdict["type"] == "verdict"
                    assert verdict["payload"] == {"id": message["id"], "allow": result is not None}
                    if result is not None:
                        reply = websocket.receive_json()
                        assert reply["type"] == "tool.response"
                        assert reply["payload"] == {"id": message["id"], "result": result}

            container = docker_client.containers.get(container_id)
            host_mount = next(
                mount for mount in container.attrs["Mounts"] if mount["Destination"] == "/host"
            )
            assert host_mount["Type"] == "volume"
            probe = container.exec_run(
                [
                    "/bin/sh",
                    "-eux",
                    "-c",
                    """
                test "$(id -u)" = 10001
                test "$(stat -c '%u:%g:%a' /host)" = 0:0:555
                test "$(stat -c '%u:%g:%a' /host/nested)" = 0:0:555
                test "$(stat -c '%u:%g:%a' /host/nested/notes.txt)" = 0:0:444
                test "$(cat /host/nested/notes.txt)" = hello
                test ! -e /host/.env
                test ! -e /host/secret.txt
                if printf 'forbidden' >> /host/nested/notes.txt; then exit 1; fi
                if rm /host/nested/notes.txt; then exit 1; fi
                if touch /host/new.txt; then exit 1; fi
            """,
                ]
            )
            assert probe.exit_code == 0, probe.output
        finally:
            assert client.post(base + "/stop").status_code == 200
    audit = audit_root / "sessions" / str(session_id) / "audit.jsonl"
    assert verify(audit, anchor=True).valid
    events = [json.loads(line)["event"] for line in audit.read_text().splitlines()]
    verdicts = [event for event in events if event["type"] == "policy.verdict"]
    assert [event["allow"] for event in verdicts] == [True, False, False, False, True]
    assert verdicts[2]["rule_ids"] == ["floor.project-dotenv"]
    assert verdicts[3]["payload"]["secret_type"] == "Private Key"
    assert verdicts[4]["payload"]["sha256"] == hashlib.sha256(b"hello\n").hexdigest()
    assert "PRIVATE KEY-----" not in audit.read_text()
