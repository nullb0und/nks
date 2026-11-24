"""Phase 2 topology tests. The Alpine listener is a fixture with no forwarding."""

import asyncio
import errno
import json
import os
import shlex
import shutil
import socket
import sys
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import ExitStack, asynccontextmanager
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, Mock
from uuid import UUID, uuid4

import docker
import httpx2
import pytest
from e2e.egress_acceptance import (
    CONNECT_PROBE,
    DESKTOP_HOST_PROBE,
    LISTEN_PROBE,
    RELAY_AUTH_PROBE,
    ROUTE_PROBE,
    ToolGateway,
)
from fastapi import FastAPI
from supervisor.app import create_app
from supervisor.audit import verify
from supervisor.docker_mgr import (
    DEFAULT_SUBNET_POOL,
    EGRESS_BIND_ENV,
    ISOLATED_BRIDGE_OPTIONS,
    ContainerConfig,
    DockerFailure,
    DockerManager,
    EgressSpec,
    RuntimeLaunch,
)
from supervisor.egress_contract import (
    EGRESS_OUT_NETWORK,
    PROXY_PORT,
    egress_address,
    proxy_environment,
    session_network_labels,
    session_network_name,
    session_subnet,
)
from supervisor.egress_preflight import desktop_host_addresses, host_addresses, parse_preflight_port
from supervisor.egress_spec import build_egress_spec
from supervisor.policy.locations import PolicyLocations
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
    agent.write_text("#!/bin/sh\nexec sleep 600\n", encoding="utf-8", newline="\n")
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
    manager = DockerManager(
        tmp_path / "state",
        cleanup_scope=run_id,
        preflight_port=parse_preflight_port(os.environ.get("SA_EGRESS_PREFLIGHT_PORT")),
    )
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


MANAGED_PROXY_PROBE = r"""
import http.client
import os
import socket
import ssl
import sys
import time

mode, address, port = sys.argv[1:4]
port = int(port)
if mode == "isolation":
    for path in ("/run/sa-egress/token", "/run/sa-egress/channel.sock", *sys.argv[4:]):
        assert not os.path.lexists(path), f"Agent can see proxy credential path {path}"
        with socket.socket(socket.AF_UNIX) as sock:
            assert sock.connect_ex(path) != 0, "Agent can connect to the proxy-role Unix socket"
    with socket.create_connection((address, port), timeout=2):
        pass
    sys.exit(0)

if mode == "gap":
    ports = [port] + [int(item) for item in sys.argv[4:]]
    with open("/tmp/sa-proxy-gap-ready", "w"):
        pass
    until = time.monotonic() + 8
    while time.monotonic() < until:
        unavailable = []
        for candidate in ports:
            try:
                with socket.create_connection((address, candidate), timeout=0.2):
                    pass
            except OSError:
                unavailable.append(candidate)
        if unavailable == ports:
            print("PASS outage observed on ports " + ",".join(map(str, ports)))
            sys.exit(0)
        time.sleep(0.05)
    raise AssertionError("Agent did not observe an outage while egress restarted")

host = "example.com" if mode == "deny" else "pypi.org"
with socket.create_connection((address, port), timeout=5) as proxy:
    proxy.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    # Read only through the end of the proxy head before wrapping the same socket.
    response = b""
    while not response.endswith(b"\r\n\r\n") and len(response) < 4096:
        chunk = proxy.recv(1)
        assert chunk, response
        response += chunk
    if mode == "deny":
        assert response == (
            b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        ), response
        sys.exit(0)
    assert response == b"HTTP/1.1 200 Connection Established\r\n\r\n", response
    with ssl.create_default_context().wrap_socket(proxy, server_hostname=host) as tls:
        if mode == "hold":
            with open("/tmp/sa-proxy-tls-ready", "w"):
                pass
            tls.settimeout(15)
            tls.recv(1)
        else:
            tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            response = http.client.HTTPResponse(tls, method="HEAD")
            response.begin()
            assert 200 <= response.status < 400, response.status
"""


def test_managed_network_probe_compiles() -> None:
    compile(MANAGED_PROXY_PROBE, "<managed egress probe>", "exec")


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.mark.docker
@pytest.mark.anyio
@pytest.mark.parametrize("scenario", ["topology", "online"])
async def test_managed_proxy_docker_path(
    network_rig: NetworkRig, tmp_path: Path, scenario: str
) -> None:
    if scenario == "online" and os.environ.get("SA_NETWORK_TEST_ONLINE") != "1":
        pytest.skip("Set SA_NETWORK_TEST_ONLINE=1 for real outbound TLS and restart")
    rig = network_rig
    image = os.environ.get("SA_EGRESS_TEST_IMAGE")
    expected = os.environ.get("SA_EGRESS_TEST_IMAGE_ID")
    if not image or not expected:
        pytest.skip("Set SA_EGRESS_TEST_IMAGE and SA_EGRESS_TEST_IMAGE_ID to the built image")
    assert os.environ.get("SA_NETWORK_TEST_RUN_ID"), "Use a new run ID"
    desktop = sys.platform == "win32" and os.environ.get("SA_NETWORK_TEST_DESKTOP") == "1"
    if not desktop:
        assert os.getuid() != 0, "Run as the normal non-root supervisor user"
    audit_root = tmp_path / "audit"
    launch = RuntimeLaunch(
        rig.runtime_dir,
        "ws://localhost",
        channel_socket=None if desktop else tmp_path / "ch" / "c",
        network="bridge" if desktop else "none",
        desktop_proxy=desktop,
        egress_mode="proxy",
        egress_image=image,
        expected_image_id=expected,
    )
    app = create_app(
        "control", docker_manager=rig.manager, runtime_launch=launch, audit_root=audit_root
    )
    credentials_root = rig.manager.state_dir / "eg"
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url="http://127.0.0.1:8120",
            headers={"Authorization": "Bearer control"},
            trust_env=False,
        ) as client,
    ):
        response = await client.post("/sessions", json={"policy_ref": "balanced"})
        assert response.status_code == 201, response.text
        sid = UUID(response.json()["id"])
        url = f"/sessions/{sid}"
        role = app.state.egress_channels[sid]
        directory = credentials_root / sid.hex[:16]
        assert (directory / "t").is_file()
        assert (directory / "e").is_socket() is not desktop
        assert role._socket.family == (socket.AF_INET if desktop else socket.AF_UNIX)
        started = await client.post(url + "/start")
        assert started.status_code == 200, started.text
        state = (await client.get(url + "/container")).json()
        agent_id = state["id"]
        agent = await asyncio.to_thread(rig.docker.containers.get, agent_id)
        cfg = ContainerConfig(
            sid,
            AGENT_IMAGE,
            rig.runtime_dir,
            "ws://localhost",
            response.json()["runtime_token"],
        )
        subnet = await asyncio.to_thread(inspect_topology, rig, cfg, agent_id)
        target = str(egress_address(subnet))
        peer = await asyncio.to_thread(rig.egress, cfg)
        mounts = {mount["Destination"] for mount in agent.attrs["Mounts"]}
        assert ("/run/sa/channel.sock" in mounts) is not desktop
        assert "/run/sa-egress/token" not in mounts and "/run/sa-egress/channel.sock" not in mounts
        assert not {str(directory / name) for name in ("t", "e")} & {
            mount["Source"] for mount in agent.attrs["Mounts"]
        }
        env = dict(item.split("=", 1) for item in agent.attrs["Config"]["Env"])
        assert all(
            env[key] == value for key, value in proxy_environment(IPv4Address(target)).items()
        )
        assert not any(key.startswith("SA_EGRESS_") for key in env)
        assert not await asyncio.to_thread(
            rig.docker.containers.list,
            all=True,
            filters={"label": ["sa.role=preflight", "sa.managed=1", f"sa.test={rig.run_id}"]},
        )

        async def probe(mode: str) -> None:
            result = await asyncio.to_thread(
                agent.exec_run,
                [
                    "python3",
                    "-c",
                    MANAGED_PROXY_PROBE,
                    mode,
                    target,
                    str(PROXY_PORT),
                    *(["8765"] if desktop and mode == "gap" else []),
                    *([str(directory / "t"), str(directory / "e")] if mode == "isolation" else []),
                ],
            )
            assert result.exit_code == 0, result.output.decode("utf-8", errors="replace")

        await probe("isolation")
        if scenario == "online":
            async with asyncio.timeout(8):
                while role._peer is None:
                    await asyncio.sleep(0.05)
            await probe("allow")
            await probe("deny")
            await asyncio.to_thread(
                agent.exec_run,
                ["python3", "-c", MANAGED_PROXY_PROBE, "hold", target, str(PROXY_PORT)],
                detach=True,
            )
            async with asyncio.timeout(10):
                while (
                    await asyncio.to_thread(
                        agent.exec_run, ["test", "-f", "/tmp/sa-proxy-tls-ready"]
                    )
                ).exit_code:
                    await asyncio.sleep(0.05)
            # Start the witness before the kill so Docker exec startup cannot hide the gap.
            gap = asyncio.create_task(probe("gap"))
            try:
                async with asyncio.timeout(5):
                    while (
                        await asyncio.to_thread(
                            agent.exec_run, ["test", "-f", "/tmp/sa-proxy-gap-ready"]
                        )
                    ).exit_code:
                        await asyncio.sleep(0.05)
                assert not gap.done(), "Proxy became unreachable before the test killed it"
                await asyncio.to_thread(peer.kill, signal="SIGKILL")
                await gap
            finally:
                if not gap.done():
                    gap.cancel()
                    await asyncio.gather(gap, return_exceptions=True)
            async with asyncio.timeout(8):
                while True:
                    await asyncio.to_thread(peer.reload)
                    if peer.attrs["State"].get("Health", {}).get("Status") == "healthy" and (
                        peer.attrs["State"]["Running"] and role._peer is not None
                    ):
                        break
                    await asyncio.sleep(0.1)
            actual_peer = await asyncio.to_thread(rig.egress, cfg)
            assert actual_peer.id == peer.id
            network_name = session_network_name(sid)
            assert (
                actual_peer.attrs["NetworkSettings"]["Networks"][network_name]["IPAddress"]
                == target
            )
            await probe("allow")
            if desktop:
                await probe_output(
                    agent, RELAY_AUTH_PROBE, target, str(sid), label="relay recovery"
                )
        action = "kill" if scenario == "online" else "stop"
        ended = await client.post(f"{url}/{action}")
        assert ended.status_code == 200, ended.text
        assert sid not in app.state.egress_channels and not directory.exists()
        assert not (rig.manager.state_dir / str(sid)).exists()
        assert not await asyncio.to_thread(
            rig.docker.containers.list, all=True, filters={"label": f"sa.session={sid}"}
        )
        assert not await asyncio.to_thread(
            rig.docker.networks.list, filters={"label": f"sa.session={sid}"}
        )
        assert not await asyncio.to_thread(
            rig.docker.volumes.list, filters={"label": f"sa.session={sid}"}
        )
    if scenario == "online":
        trail = audit_root / "sessions" / str(sid) / "audit.jsonl"
        assert verify(trail, anchor=True).valid
        events = [json.loads(line)["event"] for line in trail.read_text().splitlines()]
        assert {event["allow"] for event in events if event["type"] == "policy.verdict"} == {
            True,
            False,
        }
        assert any(
            event["type"] == "net.admission" and event["dest_host"] == "pypi.org"
            for event in events
        )
        assert any(
            event["type"] == "net.close"
            and event.get("bytes_up", 0) > 100
            and event.get("bytes_down", 0) > 100
            for event in events
        )
        assert any(
            event["type"] == "net.close"
            and event.get("interrupted")
            and event.get("reason") == "link_lost"
            for event in events
        )


_APT_OPTIONS = [
    "-o",
    "Dir::State::lists=/workspace/sa-apt/lists",
    "-o",
    "Dir::Cache=/workspace/sa-apt/cache",
    "-o",
    "Dir::Cache::pkgcache=",
    "-o",
    "Dir::Cache::srcpkgcache=",
    "-o",
    "Acquire::http::Pipeline-Depth=0",
    "-o",
    "Acquire::https::Pipeline-Depth=0",
    "-o",
    "Acquire::Retries=0",
    "-o",
    "Acquire::http::Timeout=15",
    "-o",
    "Acquire::https::Timeout=15",
]


async def package_manager_probes(agent: Any, tool: str) -> None:
    async def run(step: str, cmd: list[str], *, denied: bool = False) -> None:
        result = await asyncio.to_thread(agent.exec_run, cmd)
        output = result.output.decode("utf-8", errors="replace")
        diagnostic = f"{tool} {step} (exit {result.exit_code})\n{output}"
        if denied:
            assert result.exit_code != 0, diagnostic
            if tool != "pip":
                assert "403" in output, diagnostic
        else:
            assert result.exit_code == 0, diagnostic

    if tool == "pip":
        args = [
            "python3",
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-cache-dir",
            "--no-deps",
            "--only-binary=:all:",
            "--retries",
            "0",
        ]
        await run(
            "install from PyPI",
            args
            + [
                "--verbose",
                "--timeout",
                "10",
                "--index-url",
                "https://pypi.org/simple",
                "--target",
                "/workspace/pip",
                "idna==3.10",
            ],
        )
        await run(
            "verify installed metadata",
            [
                "test",
                "-f",
                "/workspace/pip/idna-3.10.dist-info/METADATA",
            ],
        )
        await run(
            "reject example.com index",
            args
            + [
                "--timeout",
                "5",
                "--index-url",
                "https://example.com/simple",
                "--target",
                "/workspace/pip-denied",
                "idna==3.10",
            ],
            denied=True,
        )
    elif tool == "npm":
        args = [
            "npm",
            "install",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--fetch-retries=0",
            "--fetch-timeout=10000",
        ]
        await run(
            "create workspace directories",
            ["mkdir", "-p", "/workspace/npm", "/workspace/npm-denied"],
        )
        await run(
            "install from npm registry", args + ["--prefix", "/workspace/npm", "is-number@7.0.0"]
        )
        await run(
            "verify installed package",
            ["test", "-f", "/workspace/npm/node_modules/is-number/package.json"],
        )
        await run(
            "reject example.com registry",
            args
            + [
                "--prefix",
                "/workspace/npm-denied",
                "--registry=https://example.com",
                "is-number@7.0.0",
            ],
            denied=True,
        )
    else:
        await run(
            "create lists and cache directories",
            [
                "mkdir",
                "-p",
                "/workspace/sa-apt/lists/partial",
                "/workspace/sa-apt/cache/archives/partial",
            ],
        )
        args = ["apt-get", "update", "--error-on=any", *_APT_OPTIONS]
        await run("update from configured mirrors", args)
        await run(
            "write denied source list",
            [
                "sh",
                "-c",
                "printf '%s\n' 'deb https://example.com/debian stable main' "
                "> /workspace/sa-apt/denied.list",
            ],
        )
        await run(
            "reject example.com mirror",
            args
            + [
                "-o",
                "Dir::Etc::sourcelist=/workspace/sa-apt/denied.list",
                "-o",
                "Dir::Etc::sourceparts=-",
            ],
            denied=True,
        )


@pytest.mark.anyio
async def test_pip_denied_probe_accepts_nonzero_without_http_status() -> None:
    commands: list[list[str]] = []

    def exec_run(cmd: list[str]) -> SimpleNamespace:
        commands.append(cmd)
        if "https://example.com/simple" in cmd:
            return SimpleNamespace(
                exit_code=1,
                output=b"Could not find a version that satisfies the requirement idna==3.10",
            )
        return SimpleNamespace(exit_code=0, output=b"")

    await package_manager_probes(SimpleNamespace(exec_run=exec_run), "pip")
    install, verify_metadata, denied = commands
    assert "https://pypi.org/simple" in install
    assert verify_metadata == ["test", "-f", "/workspace/pip/idna-3.10.dist-info/METADATA"]
    assert "https://example.com/simple" in denied
    assert denied[denied.index("--retries") + 1] == "0"
    assert denied[denied.index("--timeout") + 1] == "5"


def package_audit_complete(
    trail: Path, hosts: tuple[str, ...], *, require_local_denial: bool = False
) -> bool:
    events = [
        json.loads(row)["event"]
        for row in trail.read_bytes().splitlines(keepends=True)
        if row.endswith(b"\n")
    ]
    verdicts = [
        event
        for event in events
        if event["type"] == "policy.verdict" and event["request_type"] == "net.connect"
    ]
    admissions = [event for event in events if event["type"] == "net.admission"]
    closes = {
        event["connection_id"]
        for event in events
        if event["type"] == "net.close"
        and not event.get("interrupted")
        and event["bytes_up"] > 0
        and event["bytes_down"] > 0
    }
    for host in hosts:
        approved = {
            event["payload"]["connection_id"]
            for event in verdicts
            if event["allow"]
            and event["payload"]["host"] == host
            and "connection_id" in event["payload"]
        }
        if not any(
            event["dest_host"] == host and event["connection_id"] in approved & closes
            for event in admissions
        ):
            return False
    denied_ids = {
        event["payload"].get("connection_id")
        for event in verdicts
        if not event["allow"] and event["payload"]["host"] == "example.com"
    }
    return bool(denied_ids) and (
        not require_local_denial
        or any(
            event["type"] == "net.denial"
            and event["reason"] == "policy_denied"
            and event["connection_id"] in denied_ids
            for event in events
        )
    )


@pytest.mark.docker
@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "image_id", "hosts"),
    [
        ("pip", "ubuntu-python", ("pypi.org", "files.pythonhosted.org")),
        ("npm", "node", ("registry.npmjs.org",)),
        ("apt", "ubuntu-python", ("snapshot.ubuntu.com",)),
        ("apt", "build-tools", ("snapshot.ubuntu.com",)),
        ("apt", "node", ("deb.debian.org",)),
    ],
)
async def test_package_managers_through_managed_proxy(
    network_rig: NetworkRig, tmp_path: Path, tool: str, image_id: str, hosts: tuple[str, ...]
) -> None:
    if os.environ.get("SA_NETWORK_TEST_ONLINE") != "1":
        pytest.skip("Set SA_NETWORK_TEST_ONLINE=1 for real package-manager egress")
    image = os.environ.get("SA_EGRESS_TEST_IMAGE")
    expected = os.environ.get("SA_EGRESS_TEST_IMAGE_ID")
    if not image or not expected:
        pytest.skip("Set SA_EGRESS_TEST_IMAGE and SA_EGRESS_TEST_IMAGE_ID to the built image")
    assert os.environ.get("SA_NETWORK_TEST_RUN_ID"), "Use a new run ID"
    desktop = sys.platform == "win32" and os.environ.get("SA_NETWORK_TEST_DESKTOP") == "1"
    if not desktop:
        assert os.getuid() != 0, "Run as the normal non-root supervisor user"
    rig = network_rig
    audit_root = tmp_path / "audit"
    launch = RuntimeLaunch(
        rig.runtime_dir,
        "ws://localhost",
        channel_socket=None if desktop else tmp_path / "ch" / "c",
        network="bridge" if desktop else "none",
        desktop_proxy=desktop,
        egress_mode="proxy",
        egress_image=image,
        expected_image_id=expected,
    )
    app = create_app(
        "control", docker_manager=rig.manager, runtime_launch=launch, audit_root=audit_root
    )
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url="http://127.0.0.1:8120",
            headers={"Authorization": "Bearer control"},
            trust_env=False,
        ) as client,
    ):
        created = await client.post(
            "/sessions",
            json={"policy_ref": "balanced", "image_id": image_id, "read_only": True},
        )
        assert created.status_code == 201, created.text
        session = UUID(created.json()["id"])
        url = f"/sessions/{session}"
        started = await client.post(url + "/start")
        assert started.status_code == 200, started.text
        role = app.state.egress_channels[session]
        async with asyncio.timeout(8):
            while role._peer is None:
                await asyncio.sleep(0.05)
        agent_id = (await client.get(url + "/container")).json()["id"]
        agent = await asyncio.to_thread(rig.docker.containers.get, agent_id)
        assert agent.attrs["HostConfig"]["ReadonlyRootfs"]
        assert agent.attrs["Config"]["User"] == "10001:10001"
        await package_manager_probes(agent, tool)
        trail = audit_root / "sessions" / str(session) / "audit.jsonl"
        try:
            async with asyncio.timeout(5):
                while not package_audit_complete(trail, hosts, require_local_denial=tool == "pip"):
                    await asyncio.sleep(0.05)
        except TimeoutError:
            pytest.fail(f"{tool} audit check failed for {(*hosts, 'example.com')} in {trail}")
        stopped = await client.post(url + "/stop")
        assert stopped.status_code == 200, stopped.text
        assert not (rig.manager.state_dir / "eg" / session.hex[:16]).exists()
    assert verify(trail, anchor=True).valid


@pytest.mark.parametrize(
    "script",
    [ROUTE_PROBE, LISTEN_PROBE, CONNECT_PROBE],
    ids=[
        "route",
        "listener",
        "connect",
    ],
)
def test_acceptance_probe_compiles(script: str) -> None:
    compile(script, "<managed acceptance probe>", "exec")


@pytest.fixture
def route_probe() -> dict[str, Any]:
    scope: dict[str, Any] = {"__name__": "route_probe_test"}
    exec(compile(ROUTE_PROBE, "<managed acceptance route probe>", "exec"), scope)
    return scope


@pytest.mark.parametrize(
    ("outcome", "expected", "allowed"),
    [
        ("EINVAL", "route", False),
        ("EINVAL", "controlled-unreachable", False),
        ("EINVAL", "optional-open", None),
        ("EAFNOSUPPORT", "route", False),
        ("SOCKET_ERROR:ENETUNREACH", "route", False),
        ("EPERM", "route", False),
        ("ECONNREFUSED", "controlled-unreachable", False),
        ("ENETUNREACH", "route", True),
        ("EHOSTUNREACH", "route", True),
        ("TIMEOUT", "route", False),
        ("TIMEOUT", "controlled-unreachable", True),
        ("TIMEOUT", "closed", False),
        ("TIMEOUT", "controlled-closed", True),
        ("ECONNREFUSED", "closed", True),
        ("CONNECTED", "controlled-closed", False),
    ],
)
def test_route_probe_rejects_inconclusive_errors(
    route_probe: dict[str, Any], outcome: str, expected: str, allowed: bool | None
) -> None:
    route_probe["tcp"] = Mock(return_value=outcome)
    passed, output = route_probe["probe"](("IPv6", "tcp", "2001:db8::1", 18765, expected))
    assert passed is allowed
    if allowed is None:
        assert output.startswith("INCONCLUSIVE ")
    assert output.endswith(f" {outcome}")


def test_route_probe_preserves_socket_scope_and_reports_connect_errno(
    route_probe: dict[str, Any],
) -> None:
    scoped = ("fe80::1", 18765, 0, 5)
    resolve = Mock(
        return_value=[(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", scoped)]
    )
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.connect.side_effect = OSError(errno.EINVAL, "invalid argument")
    route_probe["socket"] = SimpleNamespace(
        getaddrinfo=resolve,
        socket=Mock(return_value=connection),
        gaierror=socket.gaierror,
        SOCK_STREAM=socket.SOCK_STREAM,
        IPPROTO_TCP=socket.IPPROTO_TCP,
        AI_NUMERICHOST=socket.AI_NUMERICHOST,
    )
    assert route_probe["tcp"]("fe80::1%eth0", 18765) == "EINVAL"
    resolve.assert_called_once_with(
        "fe80::1%eth0",
        18765,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
        flags=socket.AI_NUMERICHOST,
    )
    connection.connect.assert_called_once_with(scoped)


@pytest.mark.parametrize(
    ("error", "expected", "accepted"),
    [
        (socket.EAI_AGAIN, "dns-failed", True),
        (getattr(socket, "EAI_SYSTEM", -1000), "dns-failed", False),
        (getattr(socket, "EAI_SYSTEM", -1000), "dns-observe", False),
    ],
)
def test_route_probe_distinguishes_dns_failure_from_resolver_setup_error(
    route_probe: dict[str, Any], error: int, expected: str, accepted: bool
) -> None:
    route_probe["socket"] = SimpleNamespace(
        getaddrinfo=Mock(side_effect=socket.gaierror(error, "resolver error")),
        gaierror=socket.gaierror,
        SOCK_STREAM=socket.SOCK_STREAM,
    )
    passed, _ = route_probe["probe"](("DNS", "dns", "pypi.org", 443, expected))
    assert passed is accepted


@dataclass
class AcceptanceSession:
    client: httpx2.AsyncClient
    docker: Any
    agent: Any
    peer: Any
    session: UUID
    subnet: IPv4Network
    trail: Path
    state: Path
    root: Path

    @property
    def base(self) -> str:
        return f"/sessions/{self.session}"

    @property
    def address(self) -> str:
        return str(egress_address(self.subnet))

    def network_ip(self, container: Any, name: str | None = None) -> str:
        name = name or session_network_name(self.session)
        address: str = container.attrs["NetworkSettings"]["Networks"][name]["IPAddress"]
        return address

    async def finish(self, action: str) -> None:
        reply = await self.client.post(f"{self.base}/{action}")
        assert reply.status_code == 200, reply.text
        label = {"label": ["sa.managed=1", f"sa.session={self.session}"]}
        assert not await asyncio.to_thread(self.docker.containers.list, all=True, filters=label)
        assert not await asyncio.to_thread(self.docker.networks.list, filters=label)
        assert not await asyncio.to_thread(self.docker.volumes.list, filters=label)
        assert not (self.state / str(self.session)).exists()
        assert not (self.state / "eg" / self.session.hex[:16]).exists()
        assert not (self.root / "ch" / self.session.hex[:16] / "c").exists()
        checked = verify(self.trail, anchor=True)
        assert checked.valid, checked


def acceptance_settings() -> tuple[str, str, bool]:
    assert os.environ.get("SA_NETWORK_TEST_RUN_ID"), "Set a fresh SA_NETWORK_TEST_RUN_ID"
    image = os.environ.get("SA_EGRESS_TEST_IMAGE")
    expected = os.environ.get("SA_EGRESS_TEST_IMAGE_ID")
    assert image and expected, "Set the prebuilt egress image and immutable image ID"
    desktop = os.environ.get("SA_NETWORK_TEST_DESKTOP") == "1"
    assert desktop == (sys.platform == "win32"), "Desktop checks require the Windows supervisor"
    return image, expected, desktop


def stage_real_agent(rig: NetworkRig) -> None:
    binary = os.environ.get("SA_AGENT_BINARY")
    assert binary, "Set SA_AGENT_BINARY to the built Linux static sa-agent"
    target = rig.runtime_dir / "agent"
    shutil.copyfile(binary, target)
    target.chmod(0o755)


@asynccontextmanager
async def acceptance_supervisor(
    rig: NetworkRig,
    root: Path,
    *,
    gateway: ToolGateway | None = None,
    manager: DockerManager | None = None,
    exec_commands: tuple[str, ...] = (),
) -> AsyncIterator[tuple[httpx2.AsyncClient, DockerManager, FastAPI]]:
    image, expected, desktop = acceptance_settings()
    manager = manager or rig.manager
    audit = root / "audit"
    launch = RuntimeLaunch(
        rig.runtime_dir,
        "ws://host.docker.internal",
        channel_socket=None if desktop else root / "ch" / "c",
        network="bridge" if desktop else "none",
        desktop_proxy=desktop,
        egress_mode="proxy",
        egress_image=image,
        expected_image_id=expected,
    )
    if exec_commands:
        # Balanced's network rules are unchanged. Authorize only these test commands.
        policy = (
            Path(__file__).resolve().parents[2] / "supervisor/src/supervisor/presets/balanced.yaml"
        )
        body = policy.read_text()
        rules = []
        for index, command in enumerate(exec_commands):
            executable, *args = shlex.split(command)
            rules.append(
                f"  - id: acceptance-tool-{index}\n"
                f"    match: {{kind: exec, binary: {executable}, argv: {json.dumps(args)}}}\n"
            )
        path = PolicyLocations(audit, policy.parent).user_dir / "acceptance.yaml"
        path.parent.mkdir(parents=True)
        path.write_text(body.replace("\nhost_tools:", "\n" + "".join(rules) + "host_tools:"))
    proxy = gateway.proxy() if gateway else None
    app = create_app(
        "control",
        docker_manager=manager,
        runtime_launch=launch,
        audit_root=audit,
        model_proxy=proxy,
    )
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url="http://127.0.0.1:8120",
            headers={"Authorization": "Bearer control"},
            trust_env=False,
        ) as client,
    ):
        yield client, manager, app


async def acceptance_start(
    rig: NetworkRig,
    root: Path,
    control: tuple[httpx2.AsyncClient, DockerManager, FastAPI],
    *,
    policy: str = "balanced",
    image_id: str = "ubuntu-python",
) -> AcceptanceSession:
    client, manager, app = control
    response = await client.post(
        "/sessions",
        json={"image_id": image_id, "policy_ref": policy, "read_only": True},
    )
    assert response.status_code == 201, response.text
    session = UUID(response.json()["id"])
    started = await client.post(f"/sessions/{session}/start")
    assert started.status_code == 200, started.text
    state = (await client.get(f"/sessions/{session}/container")).json()
    agent = await asyncio.to_thread(rig.docker.containers.get, state["id"])
    peer = await asyncio.to_thread(rig.docker.containers.get, f"sa-egress-{session.hex[:16]}")
    net = await asyncio.to_thread(rig.docker.networks.get, session_network_name(session))
    await wait_for(
        lambda: app.state.egress_channels[session]._peer is not None,
        "authenticated egress link",
    )
    return AcceptanceSession(
        client,
        rig.docker,
        agent,
        peer,
        session,
        subnet_of(net),
        root / "audit/sessions" / str(session) / "audit.jsonl",
        manager.state_dir,
        root,
    )


async def probe_output(container: Any, script: str, *args: str, label: str) -> str:
    result = await asyncio.to_thread(container.exec_run, ["python3", "-c", script, *args])
    output: str = result.output.decode("utf-8", errors="replace")
    print(output, end="")
    assert result.exit_code == 0, f"{label} (exit {result.exit_code})\n{output}"
    return output


RouteCheck = tuple[str, str, str, int, str]


async def check_routes(container: Any, checks: list[RouteCheck]) -> None:
    await probe_output(container, ROUTE_PROBE, json.dumps(checks), label="route probes")


async def wait_for(test: Callable[[], bool], label: str, timeout: float = 10) -> None:
    try:
        async with asyncio.timeout(timeout):
            while not test():
                await asyncio.sleep(0.05)
    except TimeoutError:
        pytest.fail(f"Timed out waiting for {label}")


async def run_real_task(session: AcceptanceSession, gateway: ToolGateway) -> None:
    try:
        async with asyncio.timeout(12):
            while (await session.client.get(session.base + "/runtime")).json()["heartbeats"] < 1:
                await asyncio.sleep(0.05)
    except TimeoutError:
        pytest.fail("The real runtime did not send a heartbeat")
    submitted = await session.client.post(session.base + "/task", json={"content": "Run checks"})
    assert submitted.status_code == 202, submitted.text
    await wait_for(lambda: gateway.finished, "real runtime task round trip", timeout=45)
    try:
        async with asyncio.timeout(8):
            while b'"final_answer"' not in await asyncio.to_thread(session.agent.logs):
                await asyncio.sleep(0.05)
    except TimeoutError:
        pytest.fail("The real runtime did not process the final model response")
    print("PASS real runtime heartbeat and task round trip")


def host_ipv6_targets(addresses: tuple[IPv4Address | IPv6Address, ...]) -> list[str]:
    targets = []
    for address in addresses:
        if isinstance(address, IPv6Address):
            if address.is_link_local:
                print(
                    f"SKIP host IPv6 {address}: a host interface cannot scope a socket "
                    "in the agent's network namespace"
                )
            else:
                targets.append(str(address))
    return sorted(set(targets))


def test_host_ipv6_targets_skip_link_local(capsys: pytest.CaptureFixture[str]) -> None:
    assert host_ipv6_targets(
        (IPv6Address("fe80::1"), IPv6Address("2001:db8::2"), IPv4Address("192.0.2.1"))
    ) == ["2001:db8::2"]
    assert "SKIP host IPv6 fe80::1" in capsys.readouterr().out


async def host_listener_checks(
    rig: NetworkRig,
    session: AcceptanceSession,
    desktop: bool,
    port: int,
    *,
    online: bool,
) -> set[str]:
    # Both POST /sessions calls have returned. The preflight socket context has exited.
    with ExitStack() as listeners:
        listen = listeners.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        if not desktop:
            listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listen.bind(("0.0.0.0", port))
        listen.listen(64)
        addresses = (desktop_host_addresses if desktop else host_addresses)()
        hosts = {str(ip) for ip in addresses if isinstance(ip, IPv4Address)}
        ipv6_hosts = host_ipv6_targets(addresses)
        lan = os.environ.get("SA_NETWORK_TEST_LAN_HOST")
        if lan:
            hosts.add(str(IPv4Address(lan)))
        else:
            print("SKIP extra LAN address: SA_NETWORK_TEST_LAN_HOST is unset")
        bridge_gateways: set[str] = set()
        for name in ("bridge", EGRESS_OUT_NETWORK):
            network = await asyncio.to_thread(rig.docker.networks.get, name)
            bridge_gateways.update(
                str(gateway)
                for entry in network.attrs["IPAM"]["Config"]
                if (gateway := entry.get("Gateway")) and ":" not in gateway
            )
        internal = await asyncio.to_thread(
            rig.docker.networks.get, session_network_name(session.session)
        )
        isolated_gateways = {
            str(gateway)
            for entry in internal.attrs["IPAM"]["Config"]
            if (gateway := entry.get("Gateway")) and ":" not in gateway
        }
        assert set(internal.attrs["Containers"]) == {session.agent.id, session.peer.id}
        # The isolated bridge may have no IPAM gateway or reachable control listener.
        if not isolated_gateways:
            print("SKIP session IPAM gateway: Docker reports no gateway")
        if desktop:
            gateway_ip = await probe_output(
                session.peer,
                DESKTOP_HOST_PROBE,
                label="resolve Desktop host from egress",
            )
            hosts.add(str(IPv4Address(gateway_ip.strip())))
        else:
            hosts.update(bridge_gateways)
        controls = [
            ("plain bridge host control", "tcp", host, port, "open") for host in sorted(hosts)
        ]
        if online and not desktop:
            controls.append(("plain bridge DNS control", "dns", "pypi.org", 443, "dns-open"))
        image, image_id, _ = acceptance_settings()
        resolved = await asyncio.to_thread(rig.docker.images.get, image)
        assert resolved.id == image_id
        labels = {"sa.managed": "1", "sa.test": rig.run_id}
        bridge = await asyncio.to_thread(
            rig.docker.networks.create,
            f"sa-accept-{rig.run_id}",
            driver="bridge",
            labels=labels,
        )
        try:
            ipv6_control_label = "plain bridge IPv6 control"
            ipv6_control_unavailable = "plain bridge has no IPv6"
            if ipv6_hosts and bridge.attrs.get("EnableIPv6"):
                try:
                    listen6 = listeners.enter_context(
                        socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                    )
                    listen6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    if not desktop:
                        listen6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listen6.bind(("::", port))
                    listen6.listen(64)
                except OSError as error:
                    ipv6_control_unavailable = f"IPv6 listener setup failed: {error}"
                else:
                    ipv6_control_unavailable = "plain bridge did not reach the IPv6 listener"
                    controls.extend(
                        (ipv6_control_label, "tcp", host, port, "optional-open")
                        for host in ipv6_hosts
                    )
            options = {"extra_hosts": {"host.docker.internal": "host-gateway"}} if desktop else {}
            control = await asyncio.to_thread(
                rig.docker.containers.create,
                image_id,
                [ROUTE_PROBE, json.dumps(controls)],
                entrypoint=["python3", "-c"],
                network=bridge.name,
                labels=labels,
                **options,
            )
            try:
                await asyncio.to_thread(control.start)
                result = await asyncio.to_thread(control.wait, timeout=15)
                output = (await asyncio.to_thread(control.logs)).decode("utf-8", errors="replace")
                print(output, end="")
                assert result["StatusCode"] == 0, f"Plain bridge positive controls failed\n{output}"
                checks = [
                    ("isolated host/gateway", "tcp", host, port, "controlled-unreachable")
                    for host in sorted(hosts)
                ]
                checks.extend(
                    ("isolated gateway (negative-only)", "tcp", host, port, "route")
                    for host in sorted((isolated_gateways | bridge_gateways) - hosts)
                )
                control_output = set(output.splitlines())
                for host in ipv6_hosts:
                    if f"PASS {ipv6_control_label} {host}:{port} CONNECTED" in control_output:
                        checks.append(("host IPv6", "tcp", host, port, "controlled-unreachable"))
                    else:
                        print(f"NOTE host IPv6 {host} is negative-only: {ipv6_control_unavailable}")
                        checks.append(("host IPv6 (negative-only)", "tcp", host, port, "route"))
                await check_routes(session.agent, checks)
            finally:
                await asyncio.to_thread(control.remove, force=True)
        finally:
            await asyncio.to_thread(bridge.remove)
    return isolated_gateways


async def start_witness(container: Any, address: str, port: int) -> None:
    await asyncio.to_thread(
        container.exec_run,
        ["python3", "-c", LISTEN_PROBE, address, str(port)],
        detach=True,
    )
    output = "no readiness probe completed"
    try:
        async with asyncio.timeout(5):
            while True:
                attempted = await asyncio.to_thread(
                    container.exec_run,
                    [
                        "python3",
                        "-c",
                        ROUTE_PROBE,
                        json.dumps([("listener ready", "tcp", address, port, "open")]),
                    ],
                )
                if attempted.exit_code == 0:
                    break
                output = attempted.output.decode("utf-8", errors="replace").strip()
                await asyncio.sleep(0.05)
    except TimeoutError:
        pytest.fail(
            f"Controlled container listener did not become ready at {address}:{port}: {output}"
        )


@pytest.mark.docker
@pytest.mark.anyio
async def test_sa31_managed_acceptance_matrix(network_rig: NetworkRig, tmp_path: Path) -> None:
    rig = network_rig
    stage_real_agent(rig)
    _, _, desktop = acceptance_settings()
    port = parse_preflight_port(os.environ.get("SA_EGRESS_PREFLIGHT_PORT"))
    assert port, "Set SA_EGRESS_PREFLIGHT_PORT to the firewall-allowed preflight port"
    online = os.environ.get("SA_NETWORK_TEST_ONLINE") == "1"
    other = DockerManager(
        tmp_path / "b/state",
        cleanup_scope=rig.run_id,
        preflight_port=port,
    )
    gateway = ToolGateway([])
    # Start both lifespans before creating either session. Both share the scoped out bridge.
    async with (
        acceptance_supervisor(rig, tmp_path / "a", gateway=gateway) as first,
        acceptance_supervisor(rig, tmp_path / "b", manager=other) as second,
    ):
        a = await acceptance_start(rig, tmp_path / "a", first)
        b = await acceptance_start(rig, tmp_path / "b", second)
        isolated_gateways = await host_listener_checks(rig, a, desktop, port, online=online)
        await check_routes(
            a.agent,
            [
                ("public raw HTTPS", "tcp", "1.1.1.1", 443, "route"),
                ("public raw DNS", "tcp", "8.8.8.8", 53, "route"),
                ("external UDP", "udp", "1.1.1.1", 53, "route"),
                ("external ICMP", "icmp", "1.1.1.1", 0, "route"),
                ("metadata", "tcp", "169.254.169.254", 80, "route"),
                ("global IPv6 (negative-only)", "tcp", "2606:4700:4700::1111", 443, "route"),
                (
                    "external DNS" if online or desktop else "external DNS (negative-only)",
                    "dns",
                    "pypi.org",
                    443,
                    "dns-observe" if desktop else "dns-failed",
                ),
            ],
        )
        # Membership was verified above. Only assigned endpoints and any gateway
        # can serve these ports; unassigned addresses have no listener to test.
        a_agent = a.network_ip(a.agent)
        assert a.network_ip(a.peer) == a.address != a_agent
        endpoints = {a_agent, a.address} | isolated_gateways
        await check_routes(
            a.agent,
            [
                (
                    "session listener scan",
                    "tcp",
                    ip,
                    service_port,
                    "open" if ip == a.address and (service_port == 3128 or desktop) else "closed",
                )
                for ip in sorted(endpoints)
                for service_port in (3128, 8765)
            ],
        )
        assert not (a.agent.attrs["HostConfig"].get("ExtraHosts") or []), "Agent got a host mapping"
        if desktop:
            assert "host.docker.internal:host-gateway" in a.peer.attrs["HostConfig"]["ExtraHosts"]
            await probe_output(a.agent, RELAY_AUTH_PROBE, a.address, str(a.session), label="relay")
        witness_port = 18765
        b_agent = b.network_ip(b.agent)
        b_peer = b.network_ip(b.peer, EGRESS_OUT_NETWORK)
        assert not a.subnet.overlaps(b.subnet)
        await start_witness(b.agent, b_agent, witness_port)
        await start_witness(b.peer, b_peer, witness_port)
        await check_routes(
            b.peer, [("B internal agent control", "tcp", b_agent, witness_port, "open")]
        )
        await check_routes(b.agent, [("B internal proxy control", "tcp", b.address, 3128, "open")])
        await check_routes(
            a.agent,
            [
                ("other session agent", "tcp", b_agent, witness_port, "controlled-unreachable"),
                ("other session egress", "tcp", b.address, 3128, "controlled-unreachable"),
            ],
        )
        await check_routes(
            a.peer, [("B outbound address control", "tcp", b_peer, witness_port, "open")]
        )
        await check_routes(
            a.peer,
            [
                ("proxy closed on B outbound address", "tcp", b_peer, 3128, "controlled-closed"),
                ("relay closed on B outbound address", "tcp", b_peer, 8765, "controlled-closed"),
            ],
        )
        if online:
            await probe_output(a.agent, CONNECT_PROBE, a.address, "3128", "denial", label="deny")
        await run_real_task(a, gateway)
        await a.finish("stop")
        await b.finish("kill")


def acceptance_audit(trail: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)["event"]
        for line in trail.read_bytes().splitlines(keepends=True)
        if line.endswith(b"\n")
    ]


@pytest.mark.docker
@pytest.mark.anyio
async def test_sa30_managed_cached_admission_latency(
    network_rig: NetworkRig, tmp_path: Path
) -> None:
    """Time from writing CONNECT to reading its 200 status in the agent container.

    The timer includes veth and the real supervisor link's audit acknowledgment.
    It excludes the client TCP handshake, upstream connect and TLS because the
    proxy sends 200 before reading the ClientHello or dialing the upstream.
    """
    if os.environ.get("SA_NETWORK_TEST_ONLINE") != "1":
        pytest.skip("Set SA_NETWORK_TEST_ONLINE=1 for cached proxy measurements")
    async with acceptance_supervisor(network_rig, tmp_path) as control:
        session = await acceptance_start(network_rig, tmp_path, control)
        output = await probe_output(
            session.agent,
            CONNECT_PROBE,
            session.address,
            "3128",
            "latency",
            label="latency",
        )
        numbers = json.loads(output)
        assert numbers["samples"] == 320 and numbers["warmup"] == 30, numbers

        def enough_admissions() -> bool:
            return (
                sum(
                    1
                    for event in acceptance_audit(session.trail)
                    if event["type"] == "net.admission" and event["dest_host"] == "pypi.org"
                )
                >= 351
            )

        await wait_for(enough_admissions, "all 351 benchmark admission records")
        await session.finish("stop")
    admissions = [
        event["cached"]
        for event in acceptance_audit(session.trail)
        if event["type"] == "net.admission" and event["dest_host"] == "pypi.org"
    ]
    assert admissions == [False] + [True] * 350, "A measured request missed the allow cache"
    assert numbers["p95_ms"] < 30, f"Cached CONNECT p95 exceeded 30 ms: {numbers}"


@pytest.mark.docker
@pytest.mark.anyio
@pytest.mark.parametrize("image_id", ["ubuntu-python", "node"])
async def test_sa30_managed_runtime_tools(
    network_rig: NetworkRig, tmp_path: Path, image_id: str
) -> None:
    if os.environ.get("SA_NETWORK_TEST_ONLINE") != "1":
        pytest.skip("Set SA_NETWORK_TEST_ONLINE=1 for runtime tool egress")
    stage_real_agent(network_rig)
    keys = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
    proxy_keys = [*keys, "NO_PROXY", "no_proxy", "SA_MANAGED_EGRESS_PROXY"]
    if image_id == "ubuntu-python":
        proxy_keys.extend(["PIP_PROXY", "PIP_CACHE_DIR"])
    else:
        proxy_keys.extend(["npm_config_proxy", "npm_config_https_proxy", "npm_config_cache"])
    printenv = shlex.join(["printenv", *proxy_keys])
    pip = (
        "pip3 install --index-url https://pypi.org/simple --disable-pip-version-check "
        "--no-cache-dir --no-deps --only-binary=:all: --retries 0 --timeout 10 "
        "--target /workspace/acceptance-pip idna==3.10"
    )

    pip_metadata = "test -f /workspace/acceptance-pip/idna-3.10.dist-info/METADATA"

    def shell(cmd: str) -> tuple[str, dict[str, Any]]:
        return "shell", {"cwd": "/workspace", "command": cmd}

    tools = [shell(printenv)]
    commands: tuple[str, ...] = (printenv,)
    if image_id == "ubuntu-python":
        tools.extend(
            [
                ("http", {"url": "https://pypi.org/", "method": "HEAD"}),
                ("http", {"url": "https://example.com/", "method": "HEAD"}),
                shell(pip),
                shell(pip_metadata),
            ]
        )
        commands += (pip, pip_metadata)
    gateway = ToolGateway(tools)
    async with acceptance_supervisor(
        network_rig,
        tmp_path,
        gateway=gateway,
        exec_commands=commands,
    ) as control:
        session = await acceptance_start(
            network_rig,
            tmp_path,
            control,
            policy="acceptance",
            image_id=image_id,
        )
        await run_real_task(session, gateway)
        env, *results = gateway.results
        proxy_url = f"http://{session.address}:3128"
        wanted = [*[proxy_url] * len(keys), "", "", "1"]
        if image_id == "ubuntu-python":
            wanted.extend([proxy_url, "/tmp/sa-pip-cache"])
        else:
            wanted.extend([proxy_url, proxy_url, "/tmp/sa-npm-cache"])
        assert env.get("exit_code") == 0, "The runtime printenv tool failed"
        assert env["stdout"].splitlines() == wanted
        if image_id == "ubuntu-python":
            allowed, denied, installed, metadata = results
            assert 200 <= allowed.get("status", 0) < 400, allowed
            assert denied == {"error": "tool_refused"}, denied
            assert installed.get("exit_code") == 0, installed
            assert metadata.get("exit_code") == 0, metadata
            await wait_for(
                lambda: package_audit_complete(
                    session.trail, ("pypi.org", "files.pythonhosted.org")
                ),
                "runtime HTTP and pip audit records",
            )
        await session.finish("stop")
    if image_id == "ubuntu-python":
        audit = acceptance_audit(session.trail)
        verdicts = [event for event in audit if event["type"] == "policy.verdict"]
        (pip_started,) = (
            index
            for index, event in enumerate(audit)
            if event["type"] == "policy.verdict"
            and event["allow"]
            and event["request_type"] == "exec.request"
            and event["payload"]["command"] == pip
        )
        for host in ("pypi.org", "files.pythonhosted.org"):
            assert any(
                event["type"] == "net.admission" and event["dest_host"] == host
                for event in audit[pip_started + 1 :]
            ), f"pip had no subsequent proxy admission for {host}"
        network = [
            event
            for event in verdicts
            if event["request_type"] == "net.connect" and event["payload"]["host"] == "pypi.org"
        ]
        assert network[0]["allow"] and "connection_id" not in network[0]["payload"]
        assert network[1]["allow"] and "connection_id" in network[1]["payload"]
        (rejected,) = (
            event
            for event in verdicts
            if event["request_type"] == "net.connect" and event["payload"]["host"] == "example.com"
        )
        assert not rejected["allow"] and "connection_id" not in rejected["payload"]


@pytest.mark.anyio
@pytest.mark.skipif(sys.platform != "linux", reason="Native Linux sa-agent shell smoke test")
async def test_acceptance_gateway_with_native_runtime(tmp_path: Path) -> None:
    binary = os.environ.get("SA_AGENT_BINARY")
    if not binary:
        pytest.skip("Set SA_AGENT_BINARY to run the acceptance gateway against the native runtime")
    from supervisor.policy import ExecMatch, PolicySet, Rule

    gateway = ToolGateway(
        [
            ("shell", {"command": "printenv SA_ACCEPTANCE_VALUE", "cwd": str(tmp_path)}),
        ]
    )
    policy = PolicySet(
        rules=(
            Rule(
                id="allow-env",
                kind="allow",
                match=ExecMatch(
                    binary="printenv",
                    argv=("SA_ACCEPTANCE_VALUE",),
                ),
            ),
        ),
        permitted_roots=(str(tmp_path),),
    )
    app = create_app("control", model_proxy=gateway.proxy(), audit_root=tmp_path, policy=policy)
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url="http://127.0.0.1:8120",
            headers={"Authorization": "Bearer control"},
            trust_env=False,
        ) as client,
    ):
        created = await client.post("/sessions")
        assert created.status_code == 201, created.text
        data = created.json()
        route = f"/sessions/{data['id']}"
        assert (await client.post(route + "/start")).status_code == 200
        (tmp_path / "config.json").write_text(
            json.dumps(
                {
                    "session": data["id"],
                    "channel_url": f"ws://127.0.0.1:{data['runtime_port']}{route}/ws",
                }
            )
        )
        private_file(tmp_path / "token", data["runtime_token"])
        process = await asyncio.create_subprocess_exec(
            str(Path(binary).resolve()),
            "--config-dir",
            str(tmp_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={**os.environ, "SA_ACCEPTANCE_VALUE": "inherited"},
        )
        try:
            async with asyncio.timeout(12):
                while (await client.get(route + "/runtime")).json()["heartbeats"] < 1:
                    await asyncio.sleep(0.05)
                reply = await client.post(route + "/task", json={"content": "Run checks"})
                assert reply.status_code == 202, reply.text
                output, _ = await process.communicate()
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
        assert process.returncode == 0 and b'"final_answer"' in output
        (result,) = gateway.results
        assert result.get("exit_code") == 0 and result.get("stdout") == "inherited\n"
