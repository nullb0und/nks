"""Project grants through the runtime channel and production Docker archive API."""

import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.audit import verify
from supervisor.docker_mgr import DockerManager, RuntimeLaunch
from supervisor.policy import PathMatch, PolicySet, Rule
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
                    (
                        "file.request",
                        "nested/notes.txt",
                        {
                            "path": "/host/nested/notes.txt",
                            "sha256": hashlib.sha256(b"hello\n").hexdigest(),
                        },
                    ),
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


@pytest.mark.docker
def test_workspace_archive_write_conflict_delete_and_restore(
    tmp_path: Path, docker_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "project"
    root.mkdir()
    target = root / "notes.txt"
    target.write_bytes(b"before\n")
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    executable = runtime / "agent"
    executable.write_bytes(b"#!/bin/sh\ntrap 'exit 0' TERM\nsleep infinity &\nwait\n")
    executable.chmod(0o755)
    audit_root = tmp_path / "audit"
    manager = DockerManager(tmp_path / "state", client=docker_client)
    monkeypatch.setattr(manager, "cleanup_orphans", lambda: [])
    policy = PolicySet(
        rules=(
            Rule(id="read", kind="allow", match=PathMatch(glob="**")),
            Rule(id="write", kind="allow", match=PathMatch(kind="file_write", glob="**")),
            Rule(id="delete", kind="allow", match=PathMatch(kind="file_delete", glob="**")),
        ),
        permitted_roots=(str(root),),
        platform="windows" if sys.platform == "win32" else "posix",
    )
    control = {"Authorization": "Bearer control-fixture"}
    app = create_app(
        "control-fixture",
        docker_manager=manager,
        audit_root=audit_root,
        policy=policy,
        runtime_launch=RuntimeLaunch(runtime, "ws://host.docker.internal:12345"),
    )
    with TestClient(app, headers=control) as client:
        created = client.post("/sessions", json={"project_root": str(root)})
        assert created.status_code == 201, created.text
        session = created.json()
        sid = UUID(session["id"])
        base = f"/sessions/{sid}"
        assert client.post(base + "/start").status_code == 200
        try:
            container = docker_client.containers.get(client.get(base + "/container").json()["id"])
            content = b"after changes\n"
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive, mode="w") as tar:
                entry = tarfile.TarInfo("change.txt")
                entry.size = len(content)
                tar.addfile(entry, io.BytesIO(content))
                linked = tarfile.TarInfo("linked")
                linked.type = tarfile.SYMTYPE
                linked.linkname = "/run"
                tar.addfile(linked)
            assert container.put_archive("/workspace", archive.getvalue())
            with client.websocket_connect(
                base + "/ws",
                subprotocols=[MODEL_SUBPROTOCOL],
                headers={"Authorization": "Bearer " + session["runtime_token"]},
            ) as websocket:

                def send(kind: str, payload: dict[str, Any], allow: bool) -> Any:
                    message = envelope(sid, kind, payload, version=4)
                    websocket.send_json(message)
                    verdict = websocket.receive_json()
                    assert verdict["type"] == "verdict"
                    assert verdict["payload"] == {"id": message["id"], "allow": allow}
                    return websocket.receive_json()["payload"]["result"] if allow else None

                grant = send("file.request", {"path": target.name}, True)
                payload = {"path": target.name, "base_hash": grant["sha256"]}
                send(
                    "file.submit",
                    {**payload, "container_path": "/workspace/linked/sa/token"},
                    False,
                )
                submission = {**payload, "container_path": "/workspace/change.txt"}
                written = send("file.submit", submission, True)
                assert written["sha256"] == hashlib.sha256(content).hexdigest()
                assert target.read_bytes() == content
                send("file.submit", submission, False)  # The grant advanced after the write.
                send("file.delete", {"path": target.name, "base_hash": written["sha256"]}, True)
                assert not target.exists()
        finally:
            assert client.post(base + "/stop").status_code == 200
        page = client.get(f"/session/{sid}/events").json()["events"]
        writes = [
            row
            for row in page
            if row["event"].get("request_type") == "file.submit"
            and row["event"].get("allow") is True
        ]
        assert len(writes) == 1
        details = client.get(f"/session/{sid}/events/{writes[0]['seq']}").json()
        assert "+after changes" in details["diff"]
        delete = next(
            row["event"]["payload"]["change_id"]
            for row in page
            if row["event"].get("request_type") == "file.delete"
            and row["event"].get("allow") is True
        )
        assert any(row["event"].get("payload", {}).get("reason") == "conflict" for row in page)

    # Reopen the supervisor without a running container or in-memory broker.
    restore = f"/session/{sid}/files/restore"
    with TestClient(create_app("control-fixture", audit_root=audit_root)) as restarted:
        assert restarted.post(restore, json={"backup_id": delete}).status_code == 401
        response = restarted.post(restore, headers=control, json={"backup_id": delete})
        assert response.status_code == 200, response.text
    assert target.read_bytes() == content
    trail = audit_root / "sessions" / str(sid) / "audit.jsonl"
    assert verify(trail, anchor=True).valid
    assert b"after changes" not in trail.read_bytes()
