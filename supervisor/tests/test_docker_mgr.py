"""SDK fault injection and launch boundary tests; real hardening is tested in Docker."""

import errno
import io
import json
import os
import tarfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Event
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import docker
import pytest
from fastapi.testclient import TestClient
from requests import Response
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import ReadTimeout, RequestException
from supervisor.app import create_app
from supervisor.docker_mgr import (
    ContainerConfig,
    DockerCode,
    DockerFailure,
    DockerManager,
    RuntimeLaunch,
    capability_args,
    classify,
    operation,
)


def config(tmp_path: Path) -> ContainerConfig:
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    (runtime / "agent").write_bytes(b"test-only-runtime")
    session = uuid4()
    return ContainerConfig(
        session,
        "ubuntu:24.04",
        runtime,
        f"ws://host.docker.internal:1234/sessions/{session}/ws",
        "a" * 43,
    )


def client_for(cfg: ContainerConfig) -> MagicMock:
    client = MagicMock()
    container = client.containers.create.return_value
    container.id = "container-id"
    container.name = f"sa-{cfg.session_id.hex[:16]}"
    container.labels = {"sa.managed": "1", "sa.session": str(cfg.session_id), "sa.fresh": "1"}
    container.status = "created"
    container.attrs = {"State": {"Status": "created", "Running": False}}
    client.containers.get.return_value = container
    volume = MagicMock()
    volume.attrs = {"Labels": {"sa.managed": "1", "sa.session": str(cfg.session_id)}}
    client.volumes.get.side_effect = [docker.errors.NotFound("absent"), volume]
    return client


def test_create_contract_and_fresh_stop_cleanup(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    client = client_for(cfg)
    mgr = DockerManager(tmp_path / "state", client=client)
    container_id = mgr.create(cfg)
    args = client.containers.create.call_args.kwargs
    assert args["user"] == "10001:10001"
    assert args["cap_drop"] == ["ALL"] and args["cap_add"] == []
    assert args["security_opt"] == ["no-new-privileges:true"]
    assert args["pids_limit"] == 256 and args["mem_limit"] == "2g"
    assert args["memswap_limit"] == "2g" and args["nano_cpus"] == 1_000_000_000
    assert args["read_only"] is False and args["privileged"] is False
    assert args["network_mode"] == "bridge" and args["ipc_mode"] == "private"
    assert args["entrypoint"] == ["/opt/sa/runtime/agent", "--config", "/run/sa/config.json"]
    assert args["command"] == [] and args["use_config_proxy"] is False
    assert set(args["tmpfs"]) == {"/tmp", "/run/sa"}
    assert "size=64m" in args["tmpfs"]["/tmp"] and "size=1m" in args["tmpfs"]["/run/sa"]
    assert args["ulimits"][0]["Name"] == "nofile"
    assert cfg.token not in repr(args)
    archives = client.containers.create.return_value.put_archive.call_args_list
    assert len(archives) == (2 if os.name == "posix" else 1)
    if os.name == "posix":
        assert archives[0].args[0] == "/sa-secrets"
        with tarfile.open(fileobj=io.BytesIO(archives[0].args[1])) as tar:
            for entry in tar.getmembers():
                assert entry.uid == entry.gid == 10001
                assert entry.mode == 0o600
    assert cfg.token not in repr(mgr._records)
    assert mgr._records[container_id].config.token == ""
    assert cfg.token not in json.dumps(args)
    client.containers.create.return_value.remove.reset_mock()
    mgr.start(container_id)
    container = client.containers.get.return_value
    container.status = "running"
    mgr.stop(container_id)
    container.stop.assert_called_once_with(timeout=10)
    container.remove.assert_called_once_with(force=False)
    assert mgr.status(container_id)["state"] == "removed"
    assert not (tmp_path / "state" / str(cfg.session_id)).exists()
    mgr.stop(container_id)  # idempotent after fresh removal


@pytest.mark.parametrize(
    "change",
    [
        {"network": "host"},
        {"network": "container:other"},
        {"network": "none"},
        {"capabilities": ("SYS_ADMIN",)},
        {"workspace": "/var/run/docker.sock"},
        {"channel_url": "ws://user:secret@localhost/sessions/x/ws"},
        {"open_files": 0},
    ],
)
def test_unsafe_configuration_cannot_reach_sdk(tmp_path: Path, change: dict[str, Any]) -> None:
    cfg = config(tmp_path)
    client = MagicMock()
    mgr = DockerManager(tmp_path / "state", client=client)
    with pytest.raises(DockerFailure) as error:
        mgr.create(replace(cfg, **change))
    assert error.value.code == DockerCode.INVALID_CONFIG
    client.containers.create.assert_not_called()


def test_dedicated_runtime_directory_cannot_expose_socket_or_symlink_tree(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    (cfg.runtime_dir / "docker.sock").write_text("untrusted")
    with pytest.raises(DockerFailure):
        cfg.validate()


def test_capability_override_and_readonly_are_explicit(tmp_path: Path) -> None:
    assert capability_args(["CAP_SYS_PTRACE"]) == {"cap_drop": ["ALL"], "cap_add": ["SYS_PTRACE"]}
    cfg = replace(config(tmp_path), read_only=True, fresh=False)
    client = client_for(cfg)
    mgr = DockerManager(tmp_path / "state", client=client)
    container_id = mgr.create(cfg)
    assert client.containers.create.call_args.kwargs["read_only"] is True
    client.containers.get.return_value.remove.reset_mock()
    mgr.stop(container_id)
    client.containers.get.return_value.remove.assert_not_called()
    assert not (tmp_path / "state" / str(cfg.session_id) / "token").exists()
    with pytest.raises(DockerFailure) as error:
        mgr.commit(container_id)
    assert error.value.code == DockerCode.NOT_SUPPORTED


@pytest.mark.parametrize(
    "error,code",
    [
        (ConnectionRefusedError("connection refused SECRET"), DockerCode.DAEMON_UNAVAILABLE),
        (RequestsConnectionError("connection refused SECRET"), DockerCode.DAEMON_UNAVAILABLE),
        (ReadTimeout("timeout SECRET"), DockerCode.DAEMON_UNAVAILABLE),
        (RequestException("invalid configuration SECRET"), DockerCode.OPERATION_FAILED),
        (docker.errors.InvalidVersion("invalid version SECRET"), DockerCode.OPERATION_FAILED),
        (FileNotFoundError("agent file missing SECRET"), DockerCode.OPERATION_FAILED),
        (docker.errors.ImageNotFound("SECRET"), DockerCode.IMAGE_MISSING),
        (PermissionError("permission denied SECRET"), DockerCode.PERMISSION_DENIED),
        (OSError("no space left on device SECRET"), DockerCode.OUT_OF_DISK),
    ],
)
def test_errors_are_typed_without_raw_diagnostics(error: Exception, code: DockerCode) -> None:
    failure = classify(error, "create")
    assert failure.code == code
    assert "SECRET" not in str(failure)


def docker_api_error(status: int, message: str) -> docker.errors.APIError:
    response = Response()
    response.status_code = status
    return docker.errors.APIError("daemon reported an HTTP error", response, message)


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (400, DockerCode.INVALID_CONFIG),
        (404, DockerCode.NOT_FOUND),
        (409, DockerCode.CONFLICT),
        (500, DockerCode.OPERATION_FAILED),
    ],
)
def test_operation_preserves_daemon_http_error(status: int, code: DockerCode) -> None:
    text = "connection refused by a helper while reading SECRET"
    original = docker_api_error(status, text)
    with pytest.raises(DockerFailure) as caught, operation("create"):
        raise original
    failure = caught.value
    assert failure.code == code
    assert failure.status_code == status
    assert failure.daemon_message == text
    assert str(failure) == f"Docker rejected the create request ({status}): {text}"
    assert failure.public_message == f"Docker rejected the create request ({status})."
    assert failure.__cause__ is original


def test_version_negotiation_failure_classifies_underlying_cause() -> None:
    for cause, code in [
        (RequestsConnectionError("connection refused"), DockerCode.DAEMON_UNAVAILABLE),
        (docker_api_error(500, "internal failure"), DockerCode.OPERATION_FAILED),
    ]:
        with pytest.raises(DockerFailure) as caught, operation("connect"):
            try:
                raise cause
            except Exception as error:
                raise docker.errors.DockerException("Error while fetching API version") from error
        assert caught.value.code == code
        assert isinstance(caught.value.__cause__, docker.errors.DockerException)
        assert caught.value.__cause__.__cause__ is cause


def test_missing_socket_is_a_connectivity_failure_only_on_connect() -> None:
    error = FileNotFoundError(errno.ENOENT, "missing file")
    assert classify(error, "connect").code == DockerCode.DAEMON_UNAVAILABLE
    assert classify(error, "create").code == DockerCode.OPERATION_FAILED


def test_docker_rejection_is_safe_in_the_supervisor_api(tmp_path: Path) -> None:
    mgr = MagicMock(spec=DockerManager)
    error = docker_api_error(400, "token=secret-test-token, file contents=secret-test-file")
    mgr.create.side_effect = classify(error, "create")
    launch = RuntimeLaunch(tmp_path, "ws://host.docker.internal:1234")
    with TestClient(create_app("control", docker_manager=mgr, runtime_launch=launch)) as client:
        response = client.post("/sessions", headers={"Authorization": "Bearer control"})
    assert response.status_code == 422
    assert response.json()["detail"] == {
        "code": "invalid_config",
        "operation": "create",
        "message": "Docker rejected the create request (400).",
    }


@pytest.mark.parametrize(("method", "name"), [("cleanup_orphans", "cleanup"), ("close", "close")])
def test_docker_lifespan_traceback_excludes_daemon_message(
    tmp_path: Path, method: str, name: str
) -> None:
    mgr = MagicMock(spec=DockerManager)

    def fail() -> None:
        with operation(name):
            raise docker_api_error(500, "secret-test-token and secret-test-file")

    getattr(mgr, method).side_effect = fail
    launch = RuntimeLaunch(tmp_path, "ws://host.docker.internal:1234")
    with (
        pytest.raises(RuntimeError, match=rf"Docker rejected the {name} request \(500\)") as err,
        TestClient(create_app("control", docker_manager=mgr, runtime_launch=launch)),
    ):
        pass
    assert "secret-test" not in "".join(traceback.format_exception(err.value))


def test_pull_only_when_missing_with_bounded_progress(tmp_path: Path) -> None:
    client = MagicMock()
    client.images.get.side_effect = [docker.errors.ImageNotFound("missing"), MagicMock()]
    client.api.pull.return_value = [
        {"status": "Downloading", "progressDetail": {"current": 1, "total": 2}}
    ]
    events: list[dict[str, object]] = []
    mgr = DockerManager(tmp_path, client=client, on_progress=events.append)
    mgr.ensure_image("ubuntu:24.04")
    client.api.pull.assert_called_once_with("ubuntu:24.04", stream=True, decode=True)
    assert events[0]["current"] == 1
    assert mgr.progress()[0]["total"] == 2


def test_cleanup_checks_both_managed_label_and_session_name(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    client = client_for(cfg)
    managed = client.containers.create.return_value
    managed.labels["sa.fresh"] = "0"
    foreign = MagicMock(
        labels={"sa.managed": "1", "sa.session": str(cfg.session_id)}, name="foreign"
    )
    foreign.name = "foreign"
    client.containers.list.return_value = [managed, foreign]
    mgr = DockerManager(tmp_path / "state", client=client)
    assert mgr.cleanup_orphans() == ["container-id"]
    managed.remove.assert_called_once_with(force=True)
    foreign.remove.assert_not_called()


def test_supervisor_uses_lifecycle_and_sanitizes_create_failures(tmp_path: Path) -> None:
    mgr = MagicMock(spec=DockerManager)
    mgr.create.side_effect = DockerFailure(DockerCode.OUT_OF_DISK, "create")
    launch = RuntimeLaunch(tmp_path, "ws://host.docker.internal:1234")
    auth = {"Authorization": "Bearer control"}
    with TestClient(create_app("control", docker_manager=mgr, runtime_launch=launch)) as client:
        response = client.post("/sessions", headers=auth)
        assert response.status_code == 503
        assert response.json()["detail"]["code"] == "out_of_disk"
        # Failed create releases the one-session slot, so a retry can succeed.
        mgr.create.side_effect = None
        mgr.create.return_value = "managed-id"
        session = client.post("/sessions", headers=auth).json()
        base = f"/sessions/{session['id']}"
        assert client.post(base + "/start", headers=auth).status_code == 200
        mgr.start.assert_called_with("managed-id")
        assert client.post(base + "/stop", headers=auth).status_code == 200
        mgr.stop.assert_called_with("managed-id")


def test_session_creation_resolves_only_catalog_image_ids(tmp_path: Path) -> None:
    mgr = MagicMock(spec=DockerManager)
    mgr.create.return_value = "managed-id"
    launch = RuntimeLaunch(tmp_path, "ws://host.docker.internal:1234")
    auth = {"Authorization": "Bearer control"}
    with TestClient(create_app("control", docker_manager=mgr, runtime_launch=launch)) as client:
        unknown = client.post("/sessions", headers=auth, json={"image_id": "registry.example/evil"})
        assert unknown.status_code == 422
        assert unknown.json()["detail"] == "Unknown image ID"
        mgr.create.assert_not_called()

        arbitrary_reference = client.post(
            "/sessions", headers=auth, json={"image": "registry.example/evil:latest"}
        )
        assert arbitrary_reference.status_code == 422
        mgr.create.assert_not_called()

        response = client.post("/sessions", headers=auth, json={"image_id": "node"})
        assert response.status_code == 201
        cfg = mgr.create.call_args.args[0]
        assert cfg.image == "saw/node:1.0.0"


def test_session_creation_waits_for_stop_and_retries_failed_stop(
    tmp_path: Path,
) -> None:
    mgr = MagicMock(spec=DockerManager)
    mgr.create.return_value = "managed-id"
    launch = RuntimeLaunch(tmp_path, "ws://host.docker.internal:1234")
    auth = {"Authorization": "Bearer control"}
    entered, release = Event(), Event()

    def slow_stop(_container_id: str) -> None:
        entered.set()
        assert release.wait(timeout=3)

    with TestClient(create_app("control", docker_manager=mgr, runtime_launch=launch)) as client:
        session = client.post("/sessions", headers=auth).json()
        base = f"/sessions/{session['id']}"
        client.post(base + "/start", headers=auth)
        mgr.stop.side_effect = slow_stop
        with ThreadPoolExecutor(max_workers=2) as pool:
            stopping = pool.submit(client.post, base + "/stop", headers=auth)
            assert entered.wait(timeout=2)
            creating = pool.submit(client.post, "/sessions", headers=auth)
            try:
                time.sleep(0.05)
                assert not creating.done()
            finally:
                release.set()
            assert stopping.result().status_code == 200
            replacement = creating.result().json()
        base = f"/sessions/{replacement['id']}"
        mgr.stop.side_effect = DockerFailure(DockerCode.DAEMON_UNAVAILABLE, "stop")
        assert client.post(base + "/stop", headers=auth).status_code == 503
        assert client.post("/sessions", headers=auth).status_code == 409
        mgr.stop.side_effect = None
        assert client.post(base + "/stop", headers=auth).status_code == 200
        assert client.post("/sessions", headers=auth).status_code == 201


@pytest.mark.parametrize("action", ["stop", "kill"])
def test_failed_physical_stop_still_deletes_host_credentials(tmp_path: Path, action: str) -> None:
    cfg = replace(config(tmp_path), fresh=False)
    client = client_for(cfg)
    mgr = DockerManager(tmp_path / "state", client=client)
    container_id = mgr.create(cfg)
    container = client.containers.get.return_value
    container.status = "running"
    getattr(container, action).side_effect = docker.errors.APIError("private daemon error")
    with pytest.raises(DockerFailure):
        getattr(mgr, action)(container_id)
    assert not (tmp_path / "state" / str(cfg.session_id) / "token").exists()
