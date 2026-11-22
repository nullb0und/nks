"""Phase 2 topology tests. The Alpine listener is a fixture with no forwarding."""

import os
import socket
from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Any
from uuid import uuid4

import docker
import pytest
from supervisor.docker_mgr import (
    DEFAULT_SUBNET_POOL,
    EGRESS_BIND_ENV,
    ISOLATED_BRIDGE_OPTIONS,
    ContainerConfig,
    DockerFailure,
    DockerManager,
    EgressSpec,
)
from supervisor.egress_contract import (
    EGRESS_OUT_NETWORK,
    PROXY_PORT,
    egress_address,
    session_network_labels,
    session_network_name,
    session_subnet,
)
from supervisor.egress_spec import build_egress_spec
from supervisor.private_files import private_file

AGENT_IMAGE = "saw/ubuntu-python:1.0.0"
STUB_IMAGE = "alpine:3.20"

FAIL_CLOSED_PROBE = r"""
import socket
import sys

proxy_ip, proxy_port = sys.argv[1:]
try:
    with socket.create_connection((proxy_ip, int(proxy_port)), timeout=2) as proxy:
        proxy.sendall(b"CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org\r\n\r\n")
        with proxy.makefile("rb") as response:
            status = response.readline()
except OSError as error:
    raise AssertionError("CONNECT pypi.org:443 through the proxy failed") from error
assert status == b"HTTP/1.1 403 Forbidden\r\n", (
    f"CONNECT pypi.org:443: expected HTTP/1.1 403 Forbidden, got {status!r}"
)

with open("/proc/net/route", encoding="ascii") as routes:
    next(routes)
    assert all(row.split()[1] != "00000000" for row in routes), (
        "Agent has an IPv4 default route in /proc/net/route"
    )

try:
    with socket.create_connection(("1.1.1.1", 443), timeout=2):
        raise AssertionError("Direct connection to 1.1.1.1:443 succeeded")
except OSError:
    pass
"""


def test_fail_closed_probe_compiles() -> None:
    compile(FAIL_CLOSED_PROBE, "<agent fail-closed probe>", "exec")


@dataclass(frozen=True)
class NetworkRig:
    docker: Any
    manager: DockerManager
    runtime_dir: Path
    run_id: str
    spec: EgressSpec

    def create(self, *, fresh: bool = True) -> tuple[ContainerConfig, str]:
        session = uuid4()
        cfg = ContainerConfig(
            session,
            AGENT_IMAGE,
            self.runtime_dir,
            f"ws://localhost:1234/sessions/{session}/ws",
            "a" * 43,
            fresh=fresh,
        )
        return cfg, self.manager.create(cfg, egress=self.spec)

    def network(self, cfg: ContainerConfig) -> Any:
        return self.docker.networks.get(session_network_name(cfg.session_id))

    def egress(self, cfg: ContainerConfig) -> Any:
        return self.docker.containers.get(f"sa-egress-{cfg.session_id.hex[:16]}")


@pytest.fixture
def network_rig(tmp_path: Path, docker_client: Any) -> Iterator[NetworkRig]:
    run_id = os.environ.get("SA_NETWORK_TEST_RUN_ID") or uuid4().hex
    filt = {"label": ["sa.managed=1", f"sa.test={run_id}"]}

    def owned(labels: dict[str, str] | None) -> bool:
        return bool(labels and labels.get("sa.managed") == "1" and labels.get("sa.test") == run_id)

    def resources() -> tuple[list[Any], list[Any], list[Any]]:
        containers = docker_client.containers.list(all=True, filters=filt)
        networks = docker_client.networks.list(filters=filt)
        volumes = docker_client.volumes.list(filters=filt)
        return (
            [item for item in containers if owned(item.labels)],
            [item for item in networks if owned(item.attrs.get("Labels"))],
            [item for item in volumes if owned(item.attrs.get("Labels"))],
        )

    assert resources() == ([], [], []), f"Existing resources for test scope {run_id}"
    for image in (STUB_IMAGE, AGENT_IMAGE):
        try:
            docker_client.images.get(image)
        except docker.errors.ImageNotFound:
            pytest.fail(f"Required local image {image} is missing")

    runtime = tmp_path / "runtime"
    runtime.mkdir()
    agent = runtime / "agent"
    # A stand-in for the agent executable. Phase 2 tests membership and lifecycle.
    agent.write_text("#!/bin/sh\nexec sleep 600\n", encoding="utf-8")
    agent.chmod(0o755)
    address = f'"${EGRESS_BIND_ENV}"'
    spec = EgressSpec(
        image=STUB_IMAGE,
        expected_image_id=docker_client.images.get(STUB_IMAGE).id,
        command=(
            "/bin/sh",
            "-ec",
            f"exec busybox nc -lk -s {address} -p {PROXY_PORT} -e /bin/echo ready",
        ),
        healthcheck={
            "Test": [
                "CMD-SHELL",
                f'busybox netstat -lnt | busybox grep -F "${EGRESS_BIND_ENV}:{PROXY_PORT}"',
            ],
            "Interval": 100_000_000,
            "Timeout": 2_000_000_000,
            "Retries": 2,
        },
    )
    manager = DockerManager(tmp_path / "state", cleanup_scope=run_id)
    try:
        yield NetworkRig(docker_client, manager, runtime, run_id, spec)
    finally:
        try:
            manager.close()
        finally:
            failures = []
            for group in resources():
                for item in group:
                    try:
                        if isinstance(item, docker.models.containers.Container):
                            item.remove(force=True)
                        else:
                            item.remove()
                    except docker.errors.NotFound:
                        pass
                    except docker.errors.DockerException as error:
                        failures.append(str(error))
            leftover = resources()
            assert not any(leftover), f"Leftovers for sa.test={run_id}: {leftover}, {failures}"


def subnet_of(network: Any) -> IPv4Network:
    return IPv4Network(network.attrs["IPAM"]["Config"][0]["Subnet"])


def inspect_topology(rig: NetworkRig, cfg: ContainerConfig, agent_id: str) -> IPv4Network:
    agent, egress, net = rig.docker.containers.get(agent_id), rig.egress(cfg), rig.network(cfg)
    out = rig.docker.networks.get(EGRESS_OUT_NETWORK)
    subnet = subnet_of(net)
    ip_range = IPv4Network(net.attrs["IPAM"]["Config"][0]["IPRange"])
    assert ip_range == list(subnet.subnets())[1]
    assert net.attrs["Internal"] and not net.attrs["EnableIPv6"]
    for key, value in ISOLATED_BRIDGE_OPTIONS.items():
        assert net.attrs["Options"][key] == value
    assert net.attrs["Labels"] == session_network_labels(cfg.session_id) | {"sa.test": rig.run_id}
    assert set(net.attrs["Containers"]) == {agent_id, egress.id}
    assert out.attrs["Driver"] == "bridge"
    assert not out.attrs["Internal"] and not out.attrs["EnableIPv6"] and not out.attrs["Options"]
    assert out.attrs["Labels"] == {
        "sa.role": "egress-out",
        "sa.managed": "1",
        "sa.test": rig.run_id,
    }
    assert egress.id in out.attrs["Containers"] and agent_id not in out.attrs["Containers"]
    agent_net = agent.attrs["NetworkSettings"]["Networks"]
    egress_net = egress.attrs["NetworkSettings"]["Networks"]
    assert set(agent_net) == {net.name}
    assert set(egress_net) == {net.name, out.name}
    assert IPv4Address(agent_net[net.name]["IPAddress"]) in ip_range
    assert IPv4Address(egress_net[net.name]["IPAddress"]) == egress_address(subnet)
    for container in (agent, egress):
        assert not container.attrs["HostConfig"]["PortBindings"]
        assert not any((container.attrs["NetworkSettings"]["Ports"] or {}).values())
        assert container.labels["sa.test"] == rig.run_id
    return subnet


@pytest.mark.docker
@pytest.mark.parametrize("end", ["stop", "kill"])
def test_session_topology_and_fresh_cleanup(network_rig: NetworkRig, end: str) -> None:
    rig = network_rig
    cfg, agent_id = rig.create()
    rig.manager.start(agent_id)
    subnet = inspect_topology(rig, cfg, agent_id)
    route = rig.egress(cfg).exec_run(["busybox", "ip", "-4", "route", "show", "default"])
    assert route.exit_code == 0 and route.output.startswith(b"default via "), route.output
    agent = rig.docker.containers.get(agent_id)
    check = agent.exec_run(
        [
            "python3",
            "-c",
            "import socket; "
            f"sock = socket.create_connection(('{egress_address(subnet)}', {PROXY_PORT}), 2); "
            "assert sock.makefile('rb').readline() == b'ready\\n'",
        ]
    )
    assert check.exit_code == 0, check.output
    assert_no_default_route = agent.exec_run(
        [
            "python3",
            "-c",
            "assert all(row.split()[1] != '00000000' "
            "for row in open('/proc/net/route').readlines()[1:])",
        ]
    )
    assert assert_no_default_route.exit_code == 0, assert_no_default_route.output
    egress_id, net_id = rig.egress(cfg).id, rig.network(cfg).id
    if end == "stop":
        rig.manager.stop(agent_id, timeout=1)
    else:
        rig.manager.kill(agent_id)
    with pytest.raises(docker.errors.NotFound):
        rig.docker.containers.get(agent_id)
    with pytest.raises(docker.errors.NotFound):
        rig.docker.containers.get(egress_id)
    with pytest.raises(docker.errors.NotFound):
        rig.docker.networks.get(net_id)
    with pytest.raises(docker.errors.NotFound):
        rig.docker.volumes.get(f"sa-workspace-{cfg.session_id}")
    assert not rig.docker.networks.get(EGRESS_OUT_NETWORK).attrs["Containers"]


@pytest.mark.docker
def test_failed_launch_removes_session_resources(network_rig: NetworkRig) -> None:
    rig = network_rig
    cfg, agent_id = rig.create()
    net_id, egress_id = rig.network(cfg).id, rig.egress(cfg).id
    # Its bind-mounted executable still exists, but launch now fails at exec.
    (rig.runtime_dir / "agent").chmod(0o644)
    with pytest.raises(DockerFailure):
        rig.manager.start(agent_id)
    with pytest.raises(docker.errors.NotFound):
        rig.docker.networks.get(net_id)
    for container_id in (agent_id, egress_id):
        with pytest.raises(docker.errors.NotFound):
            rig.docker.containers.get(container_id)
    assert not (rig.manager.state_dir / str(cfg.session_id)).exists()


@pytest.mark.docker
def test_orphan_cleanup_simulates_supervisor_crash(network_rig: NetworkRig) -> None:
    rig = network_rig
    cfg, agent_id = rig.create()
    rig.manager.start(agent_id)
    net_id, egress_id = rig.network(cfg).id, rig.egress(cfg).id
    recovered = DockerManager(rig.manager.state_dir, client=rig.docker, cleanup_scope=rig.run_id)
    assert set(recovered.cleanup_orphans()) == {agent_id, egress_id}
    for network_id in (net_id, EGRESS_OUT_NETWORK):
        with pytest.raises(docker.errors.NotFound):
            rig.docker.networks.get(network_id)


@pytest.mark.docker
def test_persistent_agent_reattaches_to_same_subnet(network_rig: NetworkRig) -> None:
    rig = network_rig
    cfg, agent_id = rig.create(fresh=False)
    rig.manager.start(agent_id)
    subnet = inspect_topology(rig, cfg, agent_id)
    first_network_id = rig.network(cfg).id
    first_egress_id = rig.egress(cfg).id
    rig.manager.stop(agent_id, timeout=1)
    agent = rig.docker.containers.get(agent_id)
    assert agent.status == "exited" and not agent.attrs["NetworkSettings"]["Networks"]
    with pytest.raises(docker.errors.NotFound):
        rig.docker.networks.get(first_network_id)
    rig.manager.resume(agent_id)
    assert rig.network(cfg).id != first_network_id
    assert rig.egress(cfg).id != first_egress_id
    assert rig.docker.containers.get(agent_id).status == "running"
    assert inspect_topology(rig, cfg, agent_id) == subnet


@pytest.mark.docker
def test_two_live_sessions_cannot_ping_the_other_stub(network_rig: NetworkRig) -> None:
    rig = network_rig
    a, agent_a = rig.create()
    b, agent_b = rig.create()
    rig.manager.start(agent_a)
    rig.manager.start(agent_b)
    subnet_a = inspect_topology(rig, a, agent_a)
    subnet_b = inspect_topology(rig, b, agent_b)
    assert not subnet_a.overlaps(subnet_b)
    # Linux ping sockets allow an echo probe without adding CAP_NET_RAW.
    ping = """
import errno, socket, struct, sys
target, = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as sock:
    sock.settimeout(1.5)
    try:
        sock.sendto(struct.pack("!BBHHH", 8, 0, 0, 0, 1), (target, 0))
        data, (source, _) = sock.recvfrom(1024)
    except TimeoutError:
        sys.exit(3)
    except OSError as error:
        if error.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH}:
            sys.exit(3)
        raise
    assert source == target and data[0] == 0
"""
    agent = rig.docker.containers.get(agent_a)
    local = agent.exec_run(["python3", "-c", ping, str(egress_address(subnet_a))])
    assert local.exit_code == 0, local.output
    other = agent.exec_run(["python3", "-c", ping, str(egress_address(subnet_b))])
    assert other.exit_code == 3, other.output


@pytest.mark.docker
def test_real_egress_image_is_healthy_hardened_and_fails_closed(
    network_rig: NetworkRig, tmp_path: Path
) -> None:
    rig = network_rig
    image = os.environ.get("SA_EGRESS_TEST_IMAGE")
    if not image:
        pytest.skip("Set SA_EGRESS_TEST_IMAGE to the prebuilt Phase 3c image")
    expected = os.environ.get("SA_EGRESS_TEST_IMAGE_ID")
    assert expected, "Set SA_EGRESS_TEST_IMAGE_ID to the build script's sha256 output"
    assert os.environ.get("SA_NETWORK_TEST_RUN_ID"), "Set a fresh SA_NETWORK_TEST_RUN_ID"
    uid, gid = os.getuid(), os.getgid()
    assert uid != 0, "Run this test as the ordinary non-root supervisor user"

    session = uuid4()
    # The manager remains authoritative and updates the bind address if there is a collision.
    slot = (session.int ^ (session.int >> 64)) % (DEFAULT_SUBNET_POOL.num_addresses // 16)
    target = egress_address(session_subnet(DEFAULT_SUBNET_POOL, slot))
    token, path = tmp_path / "token", tmp_path / "egress.sock"
    private_file(token, "t" * 43)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as unserved:
        unserved.bind(str(path))
        path.chmod(0o660)
        spec = build_egress_spec(
            image=image,
            expected_image_id=expected,
            user=f"{uid}:{gid}",
            bind_ip=target,
            session_id=session,
            token_path=token,
            socket_path=path,
            channel_url=f"ws://localhost/sessions/{session}/egress",
        )
        cfg = ContainerConfig(
            session,
            AGENT_IMAGE,
            rig.runtime_dir,
            f"ws://localhost:1234/sessions/{session}/ws",
            "a" * 43,
        )
        agent_id = rig.manager.create(cfg, egress=spec)
        rig.manager.start(agent_id)
        subnet = inspect_topology(rig, cfg, agent_id)
        assert subnet.prefixlen == 28
        target = egress_address(subnet)

        egress = rig.egress(cfg)
        assert egress.attrs["Config"]["User"] == f"{uid}:{gid}"
        assert egress.attrs["Image"] == expected
        assert egress.attrs["State"]["Health"]["Status"] == "healthy"
        host = egress.attrs["HostConfig"]
        assert host["ReadonlyRootfs"] and host["Init"]
        assert host["CapDrop"] == ["ALL"] and not host["CapAdd"]
        assert host["SecurityOpt"] == ["no-new-privileges:true"]
        assert (host["PidsLimit"], host["Memory"], host["MemorySwap"], host["NanoCpus"]) == (
            64,
            128 * 1024 * 1024,
            128 * 1024 * 1024,
            500_000_000,
        )
        assert host["RestartPolicy"]["Name"] == "no"
        assert set(host["Tmpfs"]) == {"/tmp"}
        assert not host["PortBindings"] and not host["PublishAllPorts"]
        assert {
            (mount["Destination"], mount["RW"])
            for mount in egress.attrs["Mounts"]
            if mount["Type"] == "bind"
        } == {("/run/sa-egress/token", False), ("/run/sa-egress/channel.sock", False)}
        agent = rig.docker.containers.get(agent_id)
        check = agent.exec_run(["python3", "-c", FAIL_CLOSED_PROBE, str(target), str(PROXY_PORT)])
        assert check.exit_code == 0, check.output.decode("utf-8", errors="replace")
        rig.manager.stop(agent_id, timeout=1)
