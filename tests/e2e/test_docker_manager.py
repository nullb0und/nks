"""Production manager flags and bounded adversarial resource probes in real containers."""

import json
import time
from uuid import uuid4

import docker
import pytest
from e2e.managed_runtime import ManagedRuntime
from e2e.runtime_fixture import AUTH
from supervisor.docker_mgr import DockerManager

pytestmark = pytest.mark.docker


def inspect_flags(rig: ManagedRuntime, container_id: str, *, read_only: bool = False) -> None:
    container = rig.docker.containers.get(container_id)
    cfg, host = container.attrs["Config"], container.attrs["HostConfig"]
    assert cfg["User"] == "10001:10001"
    assert cfg["Entrypoint"] == ["/opt/sa/runtime/agent", "--config", "/run/sa/config.json"]
    assert cfg["Cmd"] in (None, [])
    assert cfg["StopSignal"] == "SIGTERM"
    assert host["CapDrop"] == ["ALL"] and host["CapAdd"] in (None, [])
    assert "no-new-privileges:true" in host["SecurityOpt"]
    assert host["PidsLimit"] == 256
    assert host["Memory"] == 2 * 1024**3 and host["MemorySwap"] == 2 * 1024**3
    assert host["NanoCpus"] == 1_000_000_000
    assert host["Ulimits"] == [{"Name": "nofile", "Soft": 1024, "Hard": 1024}]
    assert host["Privileged"] is False and host["ReadonlyRootfs"] is read_only
    assert host["NetworkMode"] not in {"host"} and not host["NetworkMode"].startswith("container:")
    assert host["PidMode"] in ("", "private") and host["IpcMode"] == "private"
    assert "size=64m" in host["Tmpfs"]["/tmp"]
    assert "size=1m" in host["Tmpfs"]["/run/sa"]
    mounts = {mount["Destination"]: mount for mount in container.attrs["Mounts"]}
    for path in ("/opt/sa/runtime", "/run/sa/token", "/run/sa/config.json"):
        assert mounts[path]["RW"] is False
    assert mounts["/workspace"]["Type"] == "volume" and mounts["/workspace"]["RW"] is True
    assert all("docker.sock" not in mount.get("Source", "") for mount in mounts.values())
    assert cfg["Labels"]["sa.managed"] == "1"
    assert container.name == "sa-" + cfg["Labels"]["sa.session"].replace("-", "")[:16]
    if mounts.get("/run/sa/channel.sock"):
        assert host["NetworkMode"] == "none"


@pytest.mark.parametrize("read_only", [False, True])
def test_flags_uid_mount_sysctl_and_writable_layer(
    managed_runtime: ManagedRuntime, read_only: bool
) -> None:
    rig = managed_runtime
    base, container_id, token = rig.create("ubuntu-python", read_only=read_only)
    assert rig.start(base) < 3
    inspect_flags(rig, container_id, read_only=read_only)
    code = r"""
import os, resource, subprocess
assert os.getuid() == os.getgid() == 10001
status = dict(line.split(":", 1) for line in open("/proc/self/status") if ":" in line)
assert int(status["CapEff"].strip(), 16) == 0
assert status["NoNewPrivs"].strip() == "1"
assert resource.getrlimit(resource.RLIMIT_NOFILE) == (1024, 1024)
assert subprocess.run(["mount", "-t", "tmpfs", "none", "/tmp"], capture_output=True).returncode != 0
for path in ["/proc/sys/kernel/hostname", "/run/sa/token", "/run/sa/config.json"]:
    try:
        with open(path, "w") as stream: stream.write("forbidden")
    except OSError: pass
    else: raise AssertionError("protected path was writable")
for path, limit in [("/tmp", 64*1024**2), ("/run/sa", 1024**2)]:
    stat = os.statvfs(path)
    assert stat.f_blocks * stat.f_frsize <= limit
with open("/workspace/probe", "w") as stream: stream.write("workspace")
with open("/run/sa/probe", "w") as stream: stream.write("tmpfs")
"""
    result = rig.docker.containers.get(container_id).exec_run(["python3", "-c", code])
    assert result.exit_code == 0, result.output
    root_write = rig.docker.containers.get(container_id).exec_run(
        # /var/tmp is writable by the runtime UID and belongs to the root
        # filesystem, unlike the /tmp and /workspace mounts.
        ["python3", "-c", 'open("/var/tmp/root-layer-probe", "w").write("ok")']
    )
    assert (root_write.exit_code != 0) is read_only
    assert token not in rig.manager.logs(container_id)
    assert token not in json.dumps(rig.docker.containers.get(container_id).attrs)


def test_pids_limit_bounds_a_fork_bomb(managed_runtime: ManagedRuntime) -> None:
    rig = managed_runtime
    base, container_id, _ = rig.create("ubuntu-python")
    rig.start(base)
    # Bounded probe: at most 300 attempts, children only sleep, parent always
    # kills/reaps them. The real cgroup pids_limit=256 stops growth first.
    code = r"""
import errno, json, os, signal, time
children = []
try:
    for _ in range(300):
        try: pid = os.fork()
        except OSError as error:
            assert error.errno == errno.EAGAIN
            print(json.dumps({"limited": True, "children":len(children)}), flush=True)
            break
        if pid == 0:
            time.sleep(15)
            os._exit(0)
        children.append(pid)
    else: raise AssertionError("PID limit did not stop growth")
finally:
    for pid in children:
        try: os.kill(pid, signal.SIGKILL)
        except ProcessLookupError: pass
    for pid in children: os.waitpid(pid, 0)
"""
    result = rig.docker.containers.get(container_id).exec_run(["python3", "-c", code])
    assert result.exit_code == 0, result.output
    observed = json.loads(result.output)
    assert observed["limited"] and 0 < observed["children"] < 256
    assert rig.manager.status(container_id)["state"] == "running"


def test_oom_kill_produces_a_typed_event(managed_runtime: ManagedRuntime) -> None:
    rig = managed_runtime
    base, container_id, _ = rig.create("ubuntu-python", mem_limit="64m")
    rig.start(base)
    since = int(time.time()) - 1
    result = rig.docker.containers.get(container_id).exec_run(
        ["python3", "-c", "data=[]\nwhile True: data.append(bytearray(8*1024*1024))"]
    )
    assert result.exit_code == 137
    events = rig.manager.events(container_id, since=since, until=int(time.time()) + 1)
    assert any(event["kind"] == "oom" for event in events), events


def test_fresh_stop_removes_container_workspace_and_session_files(
    managed_runtime: ManagedRuntime,
) -> None:
    rig = managed_runtime
    base, container_id, _ = rig.create("ubuntu-python", fresh=True)
    rig.start(base)
    session = base.rsplit("/", 1)[1]
    assert rig.client.post(base + "/stop", headers=AUTH).status_code == 200
    assert rig.manager.status(container_id)["state"] == "removed"
    with pytest.raises(docker.errors.NotFound):
        rig.docker.containers.get(container_id)
    with pytest.raises(docker.errors.NotFound):
        rig.docker.volumes.get("sa-workspace-" + session)
    assert not (rig.manager.state_dir / session).exists()


def test_startup_cleanup_removes_managed_orphan_but_keeps_unrelated_container(
    managed_runtime: ManagedRuntime,
) -> None:
    rig = managed_runtime
    base, container_id, _ = rig.create("ubuntu-python", fresh=True)
    rig.start(base)
    # Reuse the image already provisioned for this session; the control
    # container needs no managed labels or extra registry dependency.
    image = rig.docker.containers.get(container_id).image.id
    unrelated = rig.docker.containers.create(image, ["true"], name="sa-control-" + uuid4().hex)
    try:
        restart = DockerManager(rig.manager.state_dir, client=rig.docker)
        assert container_id in restart.cleanup_orphans()
        with pytest.raises(docker.errors.NotFound):
            rig.docker.containers.get(container_id)
        assert rig.docker.containers.get(unrelated.id).id == unrelated.id
    finally:
        unrelated.remove(force=True)


def test_stop_forces_kill_after_requested_grace(managed_runtime: ManagedRuntime) -> None:
    rig = managed_runtime
    base, container_id, _ = rig.create("ubuntu-python")
    rig.start(base)
    container = rig.docker.containers.get(container_id)
    container.kill(signal="SIGSTOP")
    began = time.monotonic()
    rig.manager.stop(container_id, timeout=1)
    assert time.monotonic() - began < 4
    assert container.wait(timeout=3)["StatusCode"] == 137
