"""Exercise approved operations over the real executor channel."""

import json
import os
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from e2e.managed_runtime import ManagedRuntime, managed_server
from e2e.runtime_fixture import AUTH
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from supervisor.app import create_app
from supervisor.executor import EXECUTOR_SUBPROTOCOL, EXECUTOR_VERSION, ExecutorUnavailable
from supervisor.runtime_v0 import envelope


@pytest.mark.parametrize("peer", ["no-token", "wrong-token", "duplicate", "wrong-direction"])
def test_executor_channel_rejects_untrusted_peer(peer: str) -> None:
    with TestClient(create_app("native-integration")) as client:
        session = client.post("/sessions", headers=AUTH).json()
        url = f"/sessions/{session['id']}"
        assert client.post(url + "/start", headers=AUTH).status_code == 200
        path = f"ws://127.0.0.1:{session['runtime_port']}{url}/ws"
        token = {"Authorization": f"Bearer {session['runtime_token']}"}
        kwargs = {"subprotocols": [EXECUTOR_SUBPROTOCOL]}
        if peer in {"no-token", "wrong-token"}:
            headers = {} if peer == "no-token" else {"Authorization": "Bearer fake"}
            with (
                pytest.raises(WebSocketDisconnect),
                client.websocket_connect(path, headers=headers, **kwargs),
            ):
                pytest.fail("The runtime accepted an unauthorized connection")
            return
        with client.websocket_connect(path, headers=token, **kwargs) as socket:
            assert socket.accepted_subprotocol == EXECUTOR_SUBPROTOCOL
            if peer == "duplicate":
                with (
                    pytest.raises(WebSocketDisconnect),
                    client.websocket_connect(path, headers=token, **kwargs),
                ):
                    pytest.fail("The supervisor accepted a second runtime")
            else:
                socket.send_json(
                    envelope(
                        UUID(session["id"]),
                        "exec.run",
                        {
                            "request_id": str(uuid4()),
                            "command": "true",
                            "cwd": "/workspace",
                            "timeout_s": 1,
                        },
                        version=EXECUTOR_VERSION,
                    )
                )
                with pytest.raises(WebSocketDisconnect) as error:
                    socket.receive_json()
                assert error.value.code == 1008


@pytest.fixture
def execution(tmp_path: Path, docker_client: Any) -> Iterator[tuple[ManagedRuntime, str, Any]]:
    binary = Path(os.environ["SA_EXECUTOR_BINARY"]).resolve()
    assert binary.is_file(), "Build the static executor before running Docker tests"
    with managed_server(binary, tmp_path, docker_client, executor=True) as rig:
        base, container_id, _ = rig.create("ubuntu-python")
        container = docker_client.containers.get(container_id)
        try:
            rig.start(base)
        except AssertionError as error:
            pytest.fail(f"{error}\n{container.logs(tail=10).decode(errors='replace')}")
        yield rig, base, container


def run(rig: ManagedRuntime, base: str, command: str, timeout: int = 5) -> dict[str, Any]:
    return rig.approved(
        base, "exec.run", command=command, cwd="/workspace", timeout_s=timeout
    ).result(timeout + 4)


@pytest.mark.docker
def test_fake_guest_cannot_open_executor_channel(
    execution: tuple[ManagedRuntime, str, Any],
) -> None:
    rig, base, container = execution
    session = base.rsplit("/", 1)[1]
    channel_url = json.loads((rig.manager.state_dir / session / "config.json").read_text())[
        "channel_url"
    ]
    probe = """
import http.client
import socket
import sys
from urllib.parse import urlsplit

if sys.argv[2] == 'unix':
    with socket.socket(socket.AF_UNIX) as peer:
        try:
            peer.connect('/run/sa/channel.sock')
        except PermissionError:
            sys.exit(0)
    sys.exit(1)

url = urlsplit(sys.argv[1])
peer = http.client.HTTPConnection(url.hostname, url.port, timeout=3)
peer.request('GET', url.path, headers={
    'Connection': 'Upgrade', 'Upgrade': 'websocket', 'Sec-WebSocket-Version': '13',
    'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
    'Sec-WebSocket-Protocol': 'sa.runtime.v5.executor', 'Authorization': 'Bearer fake',
})
assert peer.getresponse().status == 403
"""
    transport = "tcp" if sys.platform == "win32" else "unix"
    result = container.exec_run(
        ["python3", "-c", probe, channel_url, transport], user="10001:10001"
    )
    assert result.exit_code == 0, result.output.decode(errors="replace")
    assert run(rig, base, "printf ready")["stdout"] == "ready"


@pytest.mark.docker
def test_executor_workload_and_files(execution: tuple[ManagedRuntime, str, Any]) -> None:
    rig, base, _ = execution
    initial = run(rig, base, "test -z \"$(ls -A .sa/logs | sed -n '2p')\"")
    assert initial["exit_code"] == 0  # Only this approved command has created a log.
    result = run(
        rig,
        base,
        'test "$(id -u)" = 10001 && test ! -r /run/sa/token && test ! -r /proc/1/environ '
        '&& test ! -w .sa/logs && test -z "${SA_RUNTIME_TOKEN+x}" '
        "&& ! read -r unexpected && printf out && printf err >&2",
    )
    assert (result["exit_code"], result["stdout"], result["stderr"]) == (0, "out", "err")
    read_log = rig.approved(base, "fs.read", path=result["log_path"], offset=0, limit=32).result(5)
    assert sorted(read_log["content"]) == sorted("outerr")

    path = "/workspace/example.txt"
    write = rig.approved(base, "fs.write", path=path, content="a🙂z").result(5)
    assert write["bytes_written"] == 6
    first = rig.approved(base, "fs.read", path=path, offset=0, limit=4).result(5)
    assert (first["content"], first["next_offset"], first["eof"]) == ("a", 1, False)
    second = rig.approved(base, "fs.read", path=path, offset=1, limit=5).result(5)
    assert (second["content"], second["next_offset"], second["eof"]) == ("🙂z", 6, True)

    assert run(rig, base, "ln -s /etc link && printf '\\000\\377' >binary")["exit_code"] == 0
    for bad_path in ("/workspace/link/passwd", "/workspace/../etc/passwd", "/etc/passwd"):
        assert (
            rig.approved(base, "fs.read", path=bad_path, offset=0, limit=16).result(5)["code"]
            == "invalid_path"
        )
    for bad_path in ("/workspace/link/example.txt", "/workspace/.sa/logs/fake", "/host/example"):
        assert (
            rig.approved(base, "fs.write", path=bad_path, content="denied").result(5)["code"]
            == "invalid_path"
        )
    assert (
        rig.approved(base, "fs.read", path="/workspace/binary", offset=0, limit=16).result(5)[
            "code"
        ]
        == "invalid_text"
    )
    assert (
        rig.approved(base, "exec.run", command="true", cwd="/workspace/link", timeout_s=2).result(
            5
        )["code"]
        == "invalid_path"
    )


@pytest.mark.docker
def test_executor_timeout_and_cancel_kill_descendants(
    execution: tuple[ManagedRuntime, str, Any],
) -> None:
    rig, base, container = execution
    result = run(rig, base, "sh -c 'sleep 30 & echo $! > timeout.pid; wait' & wait", timeout=1)
    assert result["exit_code"] == 124

    def wait_for_exit(pid_file: str, deadline: float) -> None:
        check = (
            f"pid=$(cat {pid_file}) && "
            '(! test -e /proc/$pid/stat || grep -q ") Z " /proc/$pid/stat)'
        )
        while time.monotonic() < deadline:
            if container.exec_run(["/bin/sh", "-c", check], user="10001:10001").exit_code == 0:
                return
            time.sleep(0.02)
        pytest.fail(f"A descendant recorded in {pid_file} survived")

    wait_for_exit("timeout.pid", time.monotonic() + 2)
    active = rig.approved(
        base,
        "exec.run",
        command="sh -c 'sleep 30 & echo $! > cancel.pid; wait' & wait",
        cwd="/workspace",
        timeout_s=30,
    )
    until = time.monotonic() + 5
    while container.exec_run(["test", "-s", "/workspace/cancel.pid"], user="10001:10001").exit_code:
        assert time.monotonic() < until, "The test process failed to start"
        time.sleep(0.02)
    began = time.monotonic()
    assert active.cancel()
    wait_for_exit("cancel.pid", began + 2)
    assert time.monotonic() - began < 2


@pytest.mark.docker
def test_executor_output_limits_and_concurrency(execution: tuple[ManagedRuntime, str, Any]) -> None:
    rig, base, container = execution
    pending = [
        rig.approved(
            base, "exec.run", command=f"sleep 1; printf {index}", cwd="/workspace", timeout_s=5
        )
        for index in range(4)
    ]
    with pytest.raises(ExecutorUnavailable, match="busy"):
        rig.approved(base, "exec.run", command="true", cwd="/workspace", timeout_s=5).result(5)
    assert [future.result(6)["stdout"] for future in pending] == list("0123")

    uncut = {
        "preview_cut": False,
        "head_tail_join_utf8_byte_offset": None,
        "capture_end_clipped": False,
    }
    short = run(rig, base, "printf out; printf err >&2")
    assert (short["stdout"], short["stderr"], short["truncated"]) == ("out", "err", False)
    assert short["preview_cuts"] == {"stdout": uncut, "stderr": uncut}

    one_cut = run(rig, base, "head -c 32768 /dev/zero | tr '\\000' x; printf err >&2")
    assert one_cut["truncated"] is True and one_cut["stderr"] == "err"
    assert one_cut["stdout"] == "x" * (30720 - 3)
    assert one_cut["preview_cuts"] == {
        "stdout": {**uncut, "preview_cut": True, "head_tail_join_utf8_byte_offset": 15358},
        "stderr": uncut,
    }

    command = "head -c 11534336 /dev/zero | tr '\\000' x"
    first = run(rig, base, command)
    assert first["exit_code"] == 0 and first["truncated"] is True
    assert first["stdout"] == "x" * 30720
    assert first["preview_cuts"] == {
        "stdout": {
            "preview_cut": True,
            "head_tail_join_utf8_byte_offset": 15360,
            "capture_end_clipped": True,
        },
        "stderr": uncut,
    }
    assert int(run(rig, base, f"wc -c < {first['log_path']}")["stdout"]) == 10 * 1024 * 1024
    for _ in range(20):
        last = run(rig, base, command)
        assert last["exit_code"] == 0
    assert container.exec_run(["test", "-e", first["log_path"]], user="10001:10001").exit_code != 0
    assert container.exec_run(["test", "-e", last["log_path"]], user="10001:10001").exit_code == 0
    usage = container.exec_run(["du", "-sb", "/workspace/.sa/logs"], user="10001:10001").output
    # du includes directory metadata in its apparent byte count.
    assert int(usage.split()[0]) <= 200 * 1024 * 1024 + 4096
