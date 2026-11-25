"""Opt-in Docker lifecycle tests with an in-memory daemon and injected failures."""

import asyncio
import errno
import json
import os
import socket
import stat
import subprocess
import sys
from collections import Counter
from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network, IPv6Address
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal
from uuid import UUID, uuid4

import docker
import httpx2
import pytest
from fastapi.testclient import TestClient
from requests import Response
from supervisor.app import create_app
from supervisor.docker_mgr import (
    EGRESS_BIND_ENV,
    ISOLATED_BRIDGE_OPTIONS,
    ContainerConfig,
    DockerCode,
    DockerFailure,
    DockerManager,
    EgressSpec,
    RuntimeLaunch,
)
from supervisor.egress_contract import (
    EGRESS_OUT_NETWORK,
    GUEST_WORKSPACE,
    agent_proxy_environment,
    egress_address,
    relay_authority,
    session_network_labels,
    session_network_name,
)
from supervisor.egress_preflight import (
    PREFLIGHT_PORT_ENV,
    PROBE,
    PreflightProbeError,
    parse_preflight_port,
    probe_results,
)
from supervisor.egress_restart import RestartBudget
from supervisor.egress_spec import build_egress_spec
from supervisor.policy import ExecMatch, PathMatch, PolicySet, Rule
from supervisor.runtime_v0 import CHAT_SUBPROTOCOL, MODEL_SUBPROTOCOL, envelope
from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus
from websockets.typing import Subprotocol

from egress.relay import ChannelRelay
from egress.settings import RelaySettings
from supervisor import app as app_module
from supervisor import docker_mgr

IMAGE_ID = "sha256:" + "1" * 64
SCOPE = {"sa.test": "unit"}
SPEC = EgressSpec("alpine:3.20", IMAGE_ID, ("test-listener",))
POOL = IPv4Network("10.213.0.0/24")


def api_error(status: int, message: str) -> docker.errors.APIError:
    response = Response()
    response.status_code = status
    cls = docker.errors.NotFound if status == 404 else docker.errors.APIError
    return cls(message, response=response, explanation=message)


class FakeNetwork:
    def __init__(self, db: "FakeDocker", network_id: str, **attrs: Any) -> None:
        self.db, self.id, self.attrs = db, network_id, attrs
        self.name: str = attrs["Name"]

    def validate_endpoint(self, endpoint: dict[str, Any]) -> None:
        ipv4 = (endpoint.get("IPAMConfig") or {}).get("IPv4Address")
        if ipv4 is not None and not any(
            IPv4Address(ipv4) in IPv4Network(config["Subnet"])
            for config in self.attrs["IPAM"]["Config"]
        ):
            raise api_error(400, f"no configured subnet contains IP address {ipv4}")

    def connect(self, container_id: str, *, ipv4_address: str | None = None) -> None:
        self.db.get_network(self.id)
        container = self.db.get_container(container_id)
        self.validate_endpoint(self.db.create_endpoint_config(ipv4_address=ipv4_address))
        self.db.step(f"connect:{container.role}")
        self.attrs["Containers"][container.id] = {}
        container.networks.add(self.id)

    def disconnect(self, container_id: str, *, force: bool) -> None:
        self.db.step("disconnect:agent")
        container = self.db.get_container(container_id)
        self.attrs["Containers"].pop(container.id, None)
        container.networks.discard(self.id)

    def remove(self) -> None:
        self.db.remove_network(self.id)


class FakeContainer:
    def __init__(self, db: "FakeDocker", container_id: str, image: str, **kwargs: Any) -> None:
        self.db, self.id = db, container_id
        self.labels, self.name = kwargs["labels"], kwargs["name"]
        self.role = self.labels.get("sa.role", "agent")
        self.args = kwargs
        self.attrs: dict[str, Any] = {
            "Image": image,
            "Config": {"Healthcheck": kwargs.get("healthcheck")},
            "State": {"Status": "created", "Running": False},
        }
        self.networks: set[str] = set()
        self.pending_endpoints: dict[str, dict[str, Any]] = {}

    @property
    def status(self) -> str:
        return str(self.attrs["State"]["Status"])

    def start(self) -> None:
        for name, endpoint in self.pending_endpoints.items():
            network = self.db.get_network(name)
            network.validate_endpoint(endpoint)
            network.attrs["Containers"][self.id] = {}
            self.networks.add(network.id)
        self.pending_endpoints.clear()
        self.db.step(f"start:{self.role}")
        self.attrs["State"].update(Status="running", Running=True)

    def wait(self, *, timeout: int) -> dict[str, int]:
        assert timeout > 0 and self.role == "preflight"
        assert self.attrs["State"]["Running"]
        status = self.db.probe_status.pop(0)
        self.attrs["State"].update(Status="exited", Running=False, ExitCode=status)
        return {"StatusCode": status}

    def logs(self, *, stdout: bool, stderr: bool) -> bytes:
        assert self.role == "preflight" and self.status == "exited" and stdout and not stderr
        _, mode, port, *targets = self.args["probe_command"]
        status = self.attrs["State"]["ExitCode"]
        custom = self.db.probe_observations.get(mode, {})
        default: tuple[str, int | None]
        if mode in {"control", "desktop-control"}:
            default = ("timed out", None) if status == 10 else ("connected", None)
        else:
            default = ("connected", None) if status == 12 else ("error", errno.ENETUNREACH)
        header = b""
        if mode == "desktop-control":
            header = b'{"desktop_gateways":["192.0.2.77"]}\n'
            targets = [*targets, "192.0.2.77"]
        rows = [
            ["tcp", target, int(port), *custom.get(target, default), 12.345] for target in targets
        ]
        if mode == "isolated" and status not in {11, 12}:
            rows.extend(
                [
                    ["udp", "1.1.1.1", 53, "error", errno.ENETUNREACH, 1.5],
                    ["icmp", "1.1.1.1", None, "error", errno.ENETUNREACH, 2.5],
                ]
            )
        return (
            header
            + ("\n".join(json.dumps(row) for row in rows) + "\n").encode()
            + self.db.probe_noise
        )

    def reload(self) -> None:
        if self.role == "egress" and self.attrs["Config"]["Healthcheck"]:
            self.db.step("health:egress")
            status = self.db.health.pop(0) if self.db.health else "healthy"
            self.attrs["State"]["Health"] = {"Status": status}

    def stop(self, *, timeout: int) -> None:
        self.db.step("stop:agent")
        self.attrs["State"].update(Status="exited", Running=False)

    def kill(self, *, signal: str) -> None:
        self.db.step("kill:agent")
        self.attrs["State"].update(Status="exited", Running=False)

    def remove(self, *, force: bool) -> None:
        if not force and self.status in {"running", "paused", "restarting"}:
            raise api_error(409, "cannot remove a running container")
        self.db.remove_container(self.id, force=True)

    def put_archive(self, path: str, content: bytes) -> bool:
        return True


class FakeDocker:
    """Implement the SDK subset without opening any sockets."""

    def __init__(self) -> None:
        self.api = self
        self.network_data: dict[str, FakeNetwork] = {}
        self.container_data: dict[str, FakeContainer] = {}
        self.volume_data: dict[str, dict[str, str]] = {}
        self.networks = SimpleNamespace(list=self.list_networks, get=self.get_network)
        self.containers = SimpleNamespace(
            list=self.list_containers, get=self.get_container, create=self.create_off_agent
        )
        self.image_id: str = IMAGE_ID
        self.images = SimpleNamespace(get=lambda _: SimpleNamespace(id=self.image_id))
        self.volumes = SimpleNamespace(get=self.get_volume, create=self.create_volume)
        self.log: list[str] = []
        self.fail: Counter[str] = Counter()
        self.version_text = "29.10.0"
        self.mutate_network: dict[str, Any] = {}
        self.race_out = False
        self.health: list[str] = []
        self.network_tries: list[IPv4Network] = []
        self.probe_status: list[int] = []
        self.probe_ports: list[int] = []
        self.probe_observations: dict[str, dict[str, tuple[str, int | None]]] = {}
        self.probe_noise = b""
        self.out_pools: list[dict[str, str]] = []
        self._ids = 0

    def step(self, name: str) -> None:
        self.log.append(name)
        if self.fail[name]:
            self.fail[name] -= 1
            raise docker.errors.APIError(f"injected {name}")

    def next_id(self) -> str:
        self._ids += 1
        return str(self._ids)

    def version(self) -> dict[str, str]:
        self.step("version")
        return {"Version": self.version_text}

    def list_networks(self, *, names: list[str] | None = None, **_: Any) -> list[FakeNetwork]:
        return [net for net in self.network_data.values() if names is None or net.name in names]

    def get_network(self, network_id: str) -> FakeNetwork:
        if network_id in self.network_data:
            return self.network_data[network_id]
        for network in self.network_data.values():
            if network.name == network_id:
                return network
        raise api_error(404, f"network {network_id} not found")

    def seed_network(self, name: str, **attrs: Any) -> FakeNetwork:
        net = FakeNetwork(
            self,
            self.next_id(),
            Name=name,
            **{
                "Driver": "bridge",
                "Internal": False,
                "EnableIPv6": False,
                "Options": {},
                "Labels": {},
                "Containers": {},
                "IPAM": {"Config": []},
                **attrs,
            },
        )
        self.network_data[net.id] = net
        return net

    def create_network(
        self, name: str, *, driver: str, labels: dict[str, str], **opts: Any
    ) -> dict[str, str]:
        if name == EGRESS_OUT_NETWORK:
            self.step("create:out")
            net = self.seed_network(name, Labels=labels, IPAM={"Config": self.out_pools})
            if self.race_out:
                raise docker.errors.APIError("race", explanation="network already exists")
        elif name.startswith("sa-preflight-"):
            assert driver == "bridge" and not opts
            self.step("create:preflight_bridge")
            net = self.seed_network(
                name,
                Labels=labels,
                IPAM={"Config": [{"Subnet": "172.27.0.0/16", "Gateway": "172.27.0.1"}]},
            )
        else:
            self.step("create:network")
            assert not opts["enable_ipv6"]
            subnet = IPv4Network(opts["ipam"]["Config"][0]["Subnet"])
            self.network_tries.append(subnet)
            if self.fail["overlap"]:
                self.fail["overlap"] -= 1
                raise docker.errors.APIError("race", explanation="Pool overlaps an existing pool")
            net = self.seed_network(
                name,
                **{
                    "Driver": driver,
                    "Labels": labels,
                    "Internal": opts["internal"],
                    "IPAM": opts["ipam"],
                    "Options": opts["options"],
                    **self.mutate_network,
                },
            )
        return {"Id": net.id}

    def remove_network(self, network_id: str) -> None:
        net = self.get_network(network_id)
        self.step("remove:out" if net.name == EGRESS_OUT_NETWORK else "remove:network")
        if net.attrs["Containers"]:
            raise docker.errors.APIError("busy", explanation="network has active endpoints")
        del self.network_data[network_id]

    def get_container(self, container_id: str) -> FakeContainer:
        try:
            return self.container_data[container_id]
        except KeyError:
            raise docker.errors.NotFound("container") from None

    def list_containers(self, *, filters: dict[str, Any], **_: Any) -> list[FakeContainer]:
        network = filters.get("network")
        return [
            container
            for container in self.container_data.values()
            if network is None
            or any(self.get_network(net_id).name == network for net_id in container.networks)
        ]

    def seed_container(self, image: str, **opts: Any) -> FakeContainer:
        container = FakeContainer(self, self.next_id(), image, **opts)
        self.container_data[container.id] = container
        return container

    def create_off_agent(self, image: str, **opts: Any) -> FakeContainer:
        assert opts["network_mode"] == "none"
        assert "environment" not in opts and not opts["use_config_proxy"]
        return self.seed_container(image, **opts)

    def create_container(self, image: str, *args: Any, **opts: Any) -> dict[str, str]:
        mode = opts["host_config"]["network_mode"]
        role = opts["labels"].get("sa.role", "agent") if mode != "none" else "staging"
        self.step(f"create:{role}")
        if role == "preflight":
            script, probe, port, *targets = args[0]
            compile(script, "<preflight>", "exec")
            assert opts["entrypoint"] == ["python3", "-c"]
            assert opts["labels"]["sa.managed"] == "1" and opts["labels"]["sa.test"]
            assert opts["host_config"]["read_only"] and opts["host_config"]["cap_drop"] == ["ALL"]
            assert probe in {"control", "desktop-control", "isolated"} and 1 <= int(port) <= 65535
            if probe == "desktop-control":
                assert opts["host_config"]["extra_hosts"] == {
                    "host.docker.internal": "host-gateway"
                }
            else:
                assert "extra_hosts" not in opts["host_config"]
            assert {"172.17.0.1", "172.26.0.1", "172.27.0.1", "192.0.2.42"} <= set(targets)
            for target in targets:
                IPv4Address(target)
            opts["probe_command"] = args[0]
            self.probe_ports.append(int(port))
            with socket.create_connection(("127.0.0.1", int(port)), timeout=0.2):
                pass  # Both commands must target a real, currently bound listener.
        endpoints = (opts.get("networking_config") or {}).get("EndpointsConfig", {})
        for name, endpoint in endpoints.items():
            if endpoint is None:
                raise api_error(400, f"invalid config for network {name}: EndpointsConfig is nil")
        # This is the Phase 2 launch contract. Docker supports additional configurations.
        assert set(endpoints) == ({mode} if mode != "none" else set())
        known: list[FakeNetwork] = []
        pending = {}
        for name, endpoint in endpoints.items():
            try:
                network = self.get_network(name)
            except docker.errors.NotFound:
                pending[name] = endpoint  # Moby can defer network resolution until start.
            else:
                network.validate_endpoint(endpoint)
                known.append(network)
        container = self.seed_container(image, **opts)
        container.pending_endpoints = pending
        for network in known:
            network.attrs["Containers"][container.id] = {}
            container.networks.add(network.id)
        return {"Id": container.id}

    def remove_container(self, container_id: str, *, force: bool) -> None:
        container = self.get_container(container_id)
        self.step(f"remove:{container.role}" if container.networks else "remove:detached")
        if not force:
            raise AssertionError("Managed network container removal must tolerate a failed stop")
        for network_id in container.networks:
            self.get_network(network_id).attrs["Containers"].pop(container.id)
        del self.container_data[container.id]

    def create_host_config(self, **kwargs: Any) -> dict[str, Any]:
        docker.types.HostConfig(version="1.57", **kwargs)
        return kwargs

    def create_endpoint_config(self, **kwargs: Any) -> dict[str, Any]:
        return dict(docker.types.EndpointConfig(version="1.57", **kwargs))

    def create_networking_config(self, endpoints: dict[str, Any]) -> dict[str, Any]:
        return dict(docker.types.NetworkingConfig(endpoints))

    def create_volume(self, *, name: str, labels: dict[str, str]) -> None:
        self.volume_data[name] = labels

    def get_volume(self, name: str) -> SimpleNamespace:
        if name not in self.volume_data:
            raise docker.errors.NotFound("volume")
        return SimpleNamespace(
            attrs={"Labels": self.volume_data[name]}, remove=lambda: self.volume_data.pop(name)
        )

    def close(self) -> None:
        self.step("close")


def config(root: Path, *, fresh: bool = True, session: UUID | None = None) -> ContainerConfig:
    runtime = root / "runtime"
    runtime.mkdir(exist_ok=True)
    (runtime / "agent").write_bytes(b"fake agent")
    session = session or uuid4()
    return ContainerConfig(
        session,
        "saw/ubuntu-python:1.0.0",
        runtime,
        f"ws://localhost:1234/sessions/{session}/ws",
        "a" * 43,
        fresh=fresh,
    )


def manager(
    root: Path, db: FakeDocker, pool: IPv4Network = POOL, *, preflight_port: int | None = None
) -> DockerManager:
    return DockerManager(
        root / "state",
        client=db,
        subnet_pool=pool,
        cleanup_scope=SCOPE["sa.test"],
        preflight_port=preflight_port,
    )


def network_for(db: FakeDocker, cfg: ContainerConfig) -> FakeNetwork:
    return db.list_networks(names=[session_network_name(cfg.session_id)])[0]


def assert_rolled_back(db: FakeDocker) -> None:
    assert not db.container_data
    assert not db.volume_data
    assert all(net.name == EGRESS_OUT_NETWORK for net in db.network_data.values())


@pytest.mark.parametrize("platform", ["posix", "nt"])
def test_network_creation_and_teardown_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    monkeypatch.setattr(docker_mgr, "os", SimpleNamespace(name=platform))
    db = FakeDocker()
    mgr = manager(tmp_path, db)
    cfg = config(tmp_path)
    db.health = ["starting", "healthy"]
    agent_id = mgr.create(cfg, egress=replace(SPEC, healthcheck={"Test": ["CMD", "true"]}))
    network = network_for(db, cfg)
    agent = db.get_container(agent_id)
    egress = next(item for item in db.container_data.values() if item.role == "egress")
    out = db.list_networks(names=[EGRESS_OUT_NETWORK])[0]
    assert db.log[:8] == [
        "version",
        "create:network",
        "create:out",
        "create:egress",
        "connect:egress",
        "start:egress",
        "health:egress",
        "health:egress",
    ]
    assert db.log.index("create:agent") > 7
    assert agent.networks == {network.id}
    assert egress.networks == {network.id, out.id}
    subnet = db.network_tries[0]
    assert network.attrs["IPAM"]["Config"][0]["IPRange"] == str(list(subnet.subnets())[1])
    assert network.attrs["Options"] == ISOLATED_BRIDGE_OPTIONS
    assert network.attrs["Labels"] == session_network_labels(cfg.session_id) | SCOPE
    assert egress.args["environment"][EGRESS_BIND_ENV] == str(subnet.network_address + 2)
    assert egress.args["networking_config"]["EndpointsConfig"][network.name] == {
        "IPAMConfig": {"IPv4Address": str(subnet.network_address + 2)}
    }
    assert egress.attrs["Image"] == IMAGE_ID
    assert out.attrs["Options"] == {}
    assert out.attrs["Labels"] == {"sa.managed": "1", "sa.role": "egress-out"} | SCOPE
    assert agent.args["host_config"]["extra_hosts"] is None
    assert "ports" not in agent.args and "ports" not in egress.args

    mgr.start(agent_id)
    mgr.stop(agent_id)
    assert db.log[-4:] == ["stop:agent", "remove:agent", "remove:egress", "remove:network"]
    assert_rolled_back(db)
    assert out.id in db.network_data
    mgr.close()
    assert not db.network_data


def test_agent_endpoint_is_an_object_and_leaves_ip_assignment_to_docker(tmp_path: Path) -> None:
    db = FakeDocker()
    mgr = manager(tmp_path, db)
    cfg = config(tmp_path)
    agent = db.get_container(mgr.create(cfg, egress=SPEC))
    name = session_network_name(cfg.session_id)

    assert agent.args["networking_config"] == {"EndpointsConfig": {name: {}}}
    assert agent.args["host_config"]["network_mode"] == name
    assert agent.networks == {network_for(db, cfg).id}
    assert not agent.args.get("ports") and not agent.args["host_config"].get("port_bindings")


def test_fake_rejects_null_endpoint_with_daemon_error() -> None:
    db = FakeDocker()
    network = db.seed_network("test-network")
    with pytest.raises(docker.errors.APIError) as failure:
        db.create_container(
            IMAGE_ID,
            name="agent",
            labels={},
            host_config={"network_mode": network.name},
            networking_config=db.create_networking_config({network.name: None}),
        )
    assert failure.value.status_code == 400
    assert (
        failure.value.explanation
        == "invalid config for network test-network: EndpointsConfig is nil"
    )
    assert not db.container_data


def test_fake_validates_static_ip_on_create_and_connect() -> None:
    db = FakeDocker()
    network = db.seed_network("test-network", IPAM={"Config": [{"Subnet": "10.213.7.0/28"}]})
    with pytest.raises(docker.errors.APIError, match="no configured subnet"):
        db.create_container(
            IMAGE_ID,
            name="agent",
            labels={},
            host_config={"network_mode": network.name},
            networking_config=db.create_networking_config(
                {network.name: db.create_endpoint_config(ipv4_address="10.213.7.18")}
            ),
        )
    agent = db.seed_container(IMAGE_ID, name="agent", labels={})
    with pytest.raises(docker.errors.APIError, match="no configured subnet"):
        network.connect(agent.id, ipv4_address="10.213.7.18")
    assert not agent.networks


def test_fake_resolves_unknown_endpoint_when_starting() -> None:
    db = FakeDocker()
    result = db.create_container(
        IMAGE_ID,
        name="agent",
        labels={},
        host_config={"network_mode": "missing"},
        networking_config=db.create_networking_config({"missing": db.create_endpoint_config()}),
    )
    agent = db.get_container(result["Id"])
    with pytest.raises(docker.errors.NotFound):
        agent.start()
    network = db.seed_network("missing")
    agent.start()
    assert agent.networks == {network.id}


@pytest.mark.parametrize(
    "failure",
    [
        "create:network",
        "create:out",
        "create:egress",
        "connect:egress",
        "start:egress",
        "create:agent",
        "start:agent",
    ],
)
def test_rollback_at_each_launch_step(tmp_path: Path, failure: str) -> None:
    db = FakeDocker()
    db.fail[failure] = 1
    mgr = manager(tmp_path, db)
    cfg = config(tmp_path)
    with pytest.raises(DockerFailure):
        mgr.start(mgr.create(cfg, egress=SPEC))
    assert_rolled_back(db)
    assert not (mgr.state_dir / str(cfg.session_id)).exists()
    mgr.close()
    assert not db.network_data


@pytest.mark.parametrize(
    "attrs",
    [
        {"Internal": False},
        {"EnableIPv6": True},
        {"Driver": "overlay"},
        {"Options": {}},
        {"Labels": {}},
        {"IPAM": {"Config": [{"Subnet": "192.0.2.0/28"}]}},
    ],
)
def test_post_create_mismatch_rolls_back_by_id(tmp_path: Path, attrs: dict[str, Any]) -> None:
    db = FakeDocker()
    db.mutate_network = attrs
    with pytest.raises(DockerFailure, match="launch configuration"):
        manager(tmp_path, db).create(config(tmp_path), egress=SPEC)
    assert db.log == ["version", "create:network", "remove:network"]
    assert not db.network_data


def test_health_failure_never_creates_agent(tmp_path: Path) -> None:
    db = FakeDocker()
    db.health = ["unhealthy"]
    mgr = manager(tmp_path, db)
    with pytest.raises(DockerFailure, match="operation failed"):
        mgr.create(config(tmp_path), egress=replace(SPEC, healthcheck={"Test": ["CMD", "true"]}))
    assert "create:agent" not in db.log
    assert_rolled_back(db)


def test_engine_floor_and_image_id_mismatch(tmp_path: Path) -> None:
    db = FakeDocker()
    mgr = manager(tmp_path, db)
    cfg = config(tmp_path)
    db.version_text = "27.5.1"
    with pytest.raises(DockerFailure) as failure:
        mgr.create(cfg, egress=SPEC)
    assert failure.value.code == DockerCode.UNSUPPORTED_ENGINE
    assert db.log == ["version"]

    db.version_text = "28.0.0"
    db.image_id = "sha256:" + "f" * 64
    with pytest.raises(DockerFailure) as failure:
        mgr.create(cfg, egress=SPEC)
    assert failure.value.operation == "egress_image"
    assert "start:egress" not in db.log and not db.network_data
    assert_rolled_back(db)


def test_allocator_skips_ipam_reservations_and_daemon_races(tmp_path: Path) -> None:
    cfg = config(tmp_path, session=UUID(int=1))
    db = FakeDocker()
    occupied = db.seed_network("other", IPAM={"Config": [{"Subnet": "10.213.0.16/28"}]})
    db.fail["overlap"] = 1
    mgr = manager(tmp_path, db)
    mgr.create(cfg, egress=SPEC)
    assert db.network_tries == [IPv4Network("10.213.0.32/28"), IPv4Network("10.213.0.48/28")]
    mgr.close()
    assert list(db.network_data) == [occupied.id]

    mgr = manager(tmp_path, db)
    db.fail["overlap"] = 1
    mgr.create(cfg, egress=SPEC)
    assert db.network_tries[:2] == db.network_tries[2:]


@pytest.mark.parametrize("occupied", [True, False])
def test_allocator_exhaustion_and_overlap_retry_budget(tmp_path: Path, occupied: bool) -> None:
    db = FakeDocker()
    if occupied:
        db.seed_network("other", IPAM={"Config": [{"Subnet": str(POOL)}]})
    else:
        db.fail["overlap"] = 100
    with pytest.raises(DockerFailure) as failure:
        manager(tmp_path, db).create(config(tmp_path), egress=SPEC)
    assert failure.value.code == DockerCode.CONFLICT
    assert len(db.network_tries) == (0 if occupied else 8)
    assert not db.container_data and not db.volume_data
    assert all(net.name == "other" for net in db.network_data.values())


def test_resume_reuses_reservation_and_waits_for_egress(tmp_path: Path) -> None:
    db = FakeDocker()
    mgr = manager(tmp_path, db, IPv4Network("10.213.0.0/27"))
    cfg = config(tmp_path, fresh=False, session=UUID(int=1))
    agent_id = mgr.create(cfg, egress=SPEC)
    before = network_for(db, cfg).id
    mgr.start(agent_id)
    mgr.kill(agent_id)
    assert db.log[-4:] == ["kill:agent", "disconnect:agent", "remove:egress", "remove:network"]
    assert db.get_container(agent_id).networks == set()
    assert (mgr.state_dir / str(cfg.session_id) / "token").is_file()

    cfg_two = config(tmp_path, session=UUID(int=(1 << 64) | 2))  # Same slot, distinct name.
    mgr.create(cfg_two, egress=SPEC)
    assert db.network_tries[0] != db.network_tries[1]
    mgr.resume(agent_id)
    assert db.network_tries[0] == db.network_tries[2]
    assert network_for(db, cfg).id != before
    assert db.log[-3:] == ["start:egress", "connect:agent", "start:agent"]
    mgr.close()
    assert not db.network_data
    assert db.get_container(agent_id).status == "exited"
    assert not (mgr.state_dir / str(cfg.session_id)).exists()


def test_resume_collision_and_attach_failure_keep_retained_agent(tmp_path: Path) -> None:
    db = FakeDocker()
    mgr = manager(tmp_path, db)
    cfg = config(tmp_path, fresh=False)
    agent_id = mgr.create(cfg, egress=SPEC)
    mgr.stop(agent_id)
    occupied = db.seed_network("other", IPAM={"Config": [{"Subnet": str(db.network_tries[0])}]})
    with pytest.raises(DockerFailure) as failure:
        mgr.resume(agent_id)
    assert failure.value.code == DockerCode.CONFLICT
    assert len(db.network_tries) == 1
    occupied.remove()
    db.fail["connect:agent"] = 1
    with pytest.raises(DockerFailure):
        mgr.resume(agent_id)
    assert db.get_container(agent_id).networks == set()
    mgr.resume(agent_id)
    assert db.get_container(agent_id).status == "running"


def test_resume_refuses_a_detached_agent_that_failed_to_stop(tmp_path: Path) -> None:
    db = FakeDocker()
    mgr = manager(tmp_path, db)
    cfg = config(tmp_path, fresh=False)
    agent_id = mgr.create(cfg, egress=SPEC)
    mgr.start(agent_id)
    db.fail["stop:agent"] = 1
    with pytest.raises(DockerFailure):
        mgr.stop(agent_id)
    assert not db.get_container(agent_id).networks
    with pytest.raises(DockerFailure) as failure:
        mgr.resume(agent_id)
    assert failure.value.code == DockerCode.CONFLICT
    assert len(db.network_tries) == 1


def test_missing_resources_and_failed_step_do_not_skip_teardown(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    db = FakeDocker()
    mgr = manager(tmp_path, db)
    cfg = config(tmp_path)
    agent_id = mgr.create(cfg, egress=SPEC)
    mgr.start(agent_id)
    egress = next(item for item in db.container_data.values() if item.role == "egress")
    egress.remove(force=True)
    db.fail["stop:agent"] = 1
    with pytest.raises(DockerFailure):
        mgr.stop(agent_id)
    assert "step=stop_agent" in caplog.text
    assert "remove:network" in db.log
    assert_rolled_back(db)
    mgr.stop(agent_id)


def test_failed_egress_removal_retains_ids_for_retry(tmp_path: Path) -> None:
    db = FakeDocker()
    mgr = manager(tmp_path, db)
    cfg = config(tmp_path)
    agent_id = mgr.create(cfg, egress=SPEC)
    db.fail["remove:egress"] = 1
    with pytest.raises(DockerFailure):
        mgr.stop(agent_id)
    assert agent_id not in db.container_data
    assert "remove:network" in db.log
    assert network_for(db, cfg)
    mgr.stop(agent_id)
    assert_rolled_back(db)


def test_orphans_match_both_name_and_labels_and_skip_active_and_foreign(tmp_path: Path) -> None:
    db = FakeDocker()
    mgr = manager(tmp_path, db)
    active = config(tmp_path)
    agent_id = mgr.create(active, egress=SPEC)
    active_network = network_for(db, active)
    session = uuid4()
    labels = session_network_labels(session) | SCOPE
    orphan = db.seed_network(session_network_name(session), Labels=labels)
    egress = db.seed_container(
        IMAGE_ID, name=f"sa-egress-{session.hex[:16]}", labels=labels | {"sa.role": "egress"}
    )
    orphan.connect(egress.id)
    wrong_name = db.seed_network("unrelated", Labels=labels)
    wrong_scope = db.seed_network(
        session_network_name(session), Labels=labels | {"sa.test": "other"}
    )
    unlabeled = db.seed_network(session_network_name(session))
    wrong_role = db.seed_container(IMAGE_ID, name=f"sa-egress-{session.hex[:16]}", labels=labels)
    out = db.list_networks(names=[EGRESS_OUT_NETWORK])[0]

    assert mgr.cleanup_orphans() == [egress.id]
    assert agent_id in db.container_data and wrong_role.id in db.container_data
    assert set(db.network_data) == {
        active_network.id,
        out.id,
        wrong_name.id,
        wrong_scope.id,
        unlabeled.id,
    }


def test_shared_bridge_race_reuse_and_last_user_shutdown(tmp_path: Path) -> None:
    db = FakeDocker()
    db.race_out = True
    first = manager(tmp_path, db)
    second = DockerManager(
        tmp_path / "another", client=db, subnet_pool=POOL, cleanup_scope=SCOPE["sa.test"]
    )
    first.create(config(tmp_path), egress=SPEC)
    second.create(config(tmp_path), egress=SPEC)
    assert db.log.count("create:out") == 1
    bridge = db.list_networks(names=[EGRESS_OUT_NETWORK])[0]
    first.close()
    assert bridge.id in db.network_data
    second.close()
    assert not db.network_data


def test_orphan_cleanup_preserves_bridge_with_stopped_attachment(tmp_path: Path) -> None:
    db = FakeDocker()
    bridge = db.seed_network(
        EGRESS_OUT_NETWORK, Labels={"sa.managed": "1", "sa.role": "egress-out"} | SCOPE
    )
    foreign = db.seed_container(IMAGE_ID, name="unrelated", labels={})
    bridge.connect(foreign.id)
    # Docker's network inspect can omit attachments for stopped containers.
    bridge.attrs["Containers"].clear()
    assert manager(tmp_path, db).cleanup_orphans() == []
    assert bridge.id in db.network_data and foreign.id in db.container_data


@pytest.mark.parametrize("labels", [{}, {"sa.managed": "1", "sa.role": "egress-out"}])
def test_shared_bridge_foreign_ownership_is_rejected(
    tmp_path: Path,
    labels: dict[str, str],
) -> None:
    db = FakeDocker()
    foreign = db.seed_network(EGRESS_OUT_NETWORK, Labels=labels)
    mgr = manager(tmp_path, db)
    with pytest.raises(DockerFailure) as failure:
        mgr.create(config(tmp_path), egress=SPEC)
    assert failure.value.operation == "inspect_egress_out"
    mgr.close()
    assert list(db.network_data) == [foreign.id]


def proxy_fake(monkeypatch: pytest.MonkeyPatch) -> FakeDocker:
    db = FakeDocker()
    db.seed_network(
        "bridge",
        IPAM={"Config": [{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}]},
    )
    db.out_pools = [{"Subnet": "172.26.0.0/16", "Gateway": "172.26.0.1"}]
    monkeypatch.setattr(
        docker_mgr,
        "host_addresses",
        lambda: (IPv4Address("192.0.2.42"), IPv6Address("2001:db8::1")),
    )
    return db


@pytest.mark.parametrize(
    ("statuses", "error"),
    [
        ([0, 0], None),
        ([10], "inconclusive"),
        ([0, 11], "default route"),
        ([0, 12], "host listener"),
        ([0, 13], "external UDP"),
        ([0, 14], "external ICMP"),
    ],
)
def test_preflight_cache_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, statuses: list[int], error: str | None
) -> None:
    db = proxy_fake(monkeypatch)
    db.probe_status = statuses.copy()
    mgr = manager(tmp_path, db)
    for _ in range(2):
        if error is None:
            mgr.preflight(SPEC)
        else:
            with pytest.raises(DockerFailure, match=error):
                mgr.preflight(SPEC)
    assert db.log.count("create:preflight_bridge") == 1
    assert db.log.count("create:preflight") == len(statuses)
    assert not db.container_data
    assert {net.name for net in db.network_data.values()} == (
        {"bridge", EGRESS_OUT_NETWORK} if error is None else {"bridge"}
    )
    mgr.close()


def test_preflight_cached_engine_floor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = proxy_fake(monkeypatch)
    db.version_text = "27.9.0"
    mgr = manager(tmp_path, db)
    for _ in range(2):
        with pytest.raises(DockerFailure, match="28.0"):
            mgr.preflight(SPEC)
    assert db.log == ["version"]


@pytest.mark.parametrize("missing", ["bridge", EGRESS_OUT_NETWORK])
def test_managed_proxy_missing_gateway_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    db = proxy_fake(monkeypatch)
    db.probe_status = [0, 0]
    if missing == "bridge":
        db.get_network("bridge").attrs["IPAM"] = {"Config": []}
    else:
        db.out_pools = []
    mgr = manager(tmp_path, db)
    with pytest.raises(DockerFailure, match=f"gateway for Docker bridge {missing}"):
        mgr.create(config(tmp_path), egress=SPEC, managed_proxy=True)
    assert not db.container_data and not db.volume_data
    assert {net.name for net in db.network_data.values()} == {"bridge"}


def test_managed_restart_reuses_id_then_recreates_at_reserved_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = proxy_fake(monkeypatch)
    db.probe_status = [0, 0]
    mgr = manager(tmp_path, db)
    cfg = config(tmp_path, fresh=False)
    agent = mgr.create(cfg, egress=SPEC, managed_proxy=True)
    session = mgr._network_for_agent(agent)
    assert session is not None and session.egress_id is not None and session.subnet is not None
    original = session.egress_id
    expected_ip = str(egress_address(session.subnet))
    mgr.start(agent)
    assert mgr.egress_running(agent)
    db.get_container(original).attrs["State"]["Running"] = False
    assert not mgr.egress_running(agent)
    mgr.restart_egress(agent)
    assert session.egress_id == original
    db.get_container(original).attrs["State"]["Running"] = False
    db.fail["start:egress"] = 1
    mgr.restart_egress(agent)
    assert session.egress_id is not None and session.egress_id != original
    recreated = db.get_container(session.egress_id)
    assert recreated.args["environment"][EGRESS_BIND_ENV] == expected_ip
    blocked = recreated.args["environment"]["SA_EGRESS_BLOCKED_NETWORKS"]
    assert set(blocked.split(",")) == {
        str(session.subnet),
        "172.26.0.0/16",
        "172.26.0.1/32",
        "172.17.0.1/32",
        "192.0.2.42/32",
        "2001:db8::1/128",
    }
    mgr.stop(agent)
    with pytest.raises(DockerFailure, match="required state"):
        mgr.restart_egress(agent)
    mgr.resume(agent, egress=SPEC)
    assert mgr.egress_running(agent) and session.egress_id != original
    assert db.get_container(session.egress_id).args["environment"][EGRESS_BIND_ENV] == expected_ip
    mgr.remove(agent, force=True)
    mgr.close()


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.mark.anyio
@pytest.mark.skipif(sys.platform != "linux", reason="Native Linux managed launch")
@pytest.mark.parametrize("end", ["stop", "kill", "shutdown", "create_failed", "start_failed"])
async def test_proxy_managed_api_credentials_are_scoped_and_cleaned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    db = proxy_fake(monkeypatch)
    db.probe_status = [0, 0]
    mgr = manager(tmp_path, db)
    cfg = config(tmp_path)
    launch = RuntimeLaunch(
        cfg.runtime_dir,
        "ws://localhost",
        channel_socket=tmp_path / "ch" / "c",
        network="none",
        egress_mode="proxy",
        egress_image=SPEC.image,
        expected_image_id=SPEC.expected_image_id,
    )
    audit_root = tmp_path / "audit"
    app = create_app(
        "control",
        runtime_launch=launch,
        docker_manager=mgr,
        audit_root=audit_root,
    )
    root = mgr.state_dir / "eg"
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url="http://127.0.0.1:8120",
            headers={"Authorization": "Bearer control"},
            trust_env=False,
        ) as client,
    ):
        if end == "create_failed":
            db.fail["start:egress"] = 1
        response = await client.post("/sessions")
        if end == "create_failed":
            assert response.status_code == 503, response.text
            assert not list(root.iterdir())
            assert not db.container_data and not db.volume_data
            return
        assert response.status_code == 201, response.text
        session = UUID(response.json()["id"])
        directory = root / session.hex[:16]
        token, egress_socket = directory / "t", directory / "e"
        assert token.read_text() != response.json()["runtime_token"]
        assert stat.S_IMODE(token.stat().st_mode) == 0o600 and token.stat().st_uid == os.getuid()
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700 and egress_socket.is_socket()
        egress = next(item for item in db.container_data.values() if item.role == "egress")
        agent = next(item for item in db.container_data.values() if item.role == "agent")
        args = agent.args
        address = IPv4Address(egress.args["environment"][EGRESS_BIND_ENV])
        assert args["environment"] == agent_proxy_environment(address, "saw/ubuntu-python:1.0.0")
        assert args["host_config"]["network_mode"] == session_network_name(session)
        mounts = args["host_config"]["binds"]
        assert str(token) not in mounts and str(egress_socket) not in mounts
        assert {bind["bind"] for bind in mounts.values()} == {
            "/opt/sa/runtime",
            "/run/sa/token",
            "/run/sa/config.json",
            GUEST_WORKSPACE,
            "/run/sa/channel.sock",
        }
        assert args["working_dir"] == GUEST_WORKSPACE == args["environment"]["SA_MANAGED_EXEC_ROOT"]
        assert egress.args["host_config"]["binds"] == {
            str(token): {"bind": "/run/sa-egress/token", "mode": "ro"},
            str(egress_socket): {"bind": "/run/sa-egress/channel.sock", "mode": "ro"},
        }
        assert egress.args["user"] == f"{os.getuid()}:{os.getgid()}"
        assert all(address not in response.text for address in (token.read_text(), str(directory)))
        if end == "start_failed":
            db.fail["start:agent"] = 1
        started = await client.post(f"/sessions/{session}/start")
        if end == "start_failed":
            assert started.status_code == 503, started.text
        else:
            assert started.status_code == 200, started.text
            if end in {"stop", "kill"}:
                # Kill egress just before stopping. The intentional stop cancels any backoff.
                egress.attrs["State"].update(Running=False, Status="exited")
                await asyncio.sleep(0)
                assert (await client.post(f"/sessions/{session}/{end}")).status_code == 200
                assert db.log.count("start:egress") == 1
            else:
                assert directory.is_dir()
        if end != "shutdown":
            assert not directory.exists()
            assert session not in app.state.egress_channels
    assert not list(root.iterdir()) and not db.container_data and not db.volume_data
    assert {net.name for net in db.network_data.values()} == {"bridge"}


@pytest.mark.anyio
@pytest.mark.skipif(sys.platform != "linux", reason="Native Linux managed launch")
@pytest.mark.parametrize("missing", ["image", "id", None])
async def test_managed_egress_config_failure_and_off_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: str | None
) -> None:
    db = proxy_fake(monkeypatch)
    mgr = manager(tmp_path, db)
    launch = RuntimeLaunch(
        config(tmp_path).runtime_dir,
        "ws://localhost",
        channel_socket=tmp_path / "ch" / "c",
        network="none",
        egress_mode="proxy" if missing else "off",
        egress_image=None if missing == "image" else SPEC.image,
        expected_image_id=None if missing == "id" else SPEC.expected_image_id,
    )
    app = create_app(
        "control", docker_manager=mgr, runtime_launch=launch, audit_root=tmp_path / "a"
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
        response = await client.post("/sessions")
        assert not (mgr.state_dir / "eg").exists()
        assert "version" not in db.log
        if missing is None:
            assert response.status_code == 201, response.text
            agent = next(iter(db.container_data.values()))
            assert agent.args["network_mode"] == "none" and "environment" not in agent.args
        else:
            assert response.status_code == 422, response.text
            assert "image reference and its expected SHA-256 ID" in response.text
            assert not db.container_data and not db.volume_data


@pytest.mark.skipif(sys.platform != "linux", reason="Native Linux managed launch")
@pytest.mark.parametrize("mode", ["proxy", "off"])
@pytest.mark.parametrize("route", ["task", "chat", "legacy"])
@pytest.mark.parametrize("check", ["workspace", "outside", "file"])
def test_runtime_dispatch_preserves_policy_across_routes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: Literal["off", "proxy"],
    route: str,
    check: str,
) -> None:
    db = proxy_fake(monkeypatch)
    db.probe_status = [0, 0]
    launch = RuntimeLaunch(
        config(tmp_path).runtime_dir,
        "ws://localhost",
        channel_socket=tmp_path / "ch" / "c",
        network="none",
        egress_mode=mode,
        egress_image=SPEC.image,
        expected_image_id=SPEC.expected_image_id,
    )
    policy = PolicySet(
        rules=(
            Rule(id="allow-ls", kind="allow", match=ExecMatch(binary="ls")),
            Rule(id="allow-file", kind="allow", match=PathMatch(glob="/tmp/file")),
        ),
        permitted_roots=(GUEST_WORKSPACE, "/tmp"),
    )
    app = create_app(
        "control",
        docker_manager=manager(tmp_path, db),
        runtime_launch=launch,
        runtime_mock=True,
        policy=policy,
        audit_root=tmp_path / "audit",
    )
    subprotocols = {
        "task": [MODEL_SUBPROTOCOL],
        "chat": [CHAT_SUBPROTOCOL],
        "legacy": [],
    }
    auth = {"Authorization": "Bearer control"}
    with TestClient(app, headers=auth) as client:
        created = client.post("/sessions")
        assert created.status_code == 201, created.text
        session = created.json()
        base = f"/sessions/{session['id']}"
        assert client.post(f"{base}/start").status_code == 200
        headers = {"Authorization": f"Bearer {session['runtime_token']}"}
        with client.websocket_connect(
            f"{base}/ws", headers=headers, subprotocols=subprotocols[route]
        ) as ws:
            if route != "legacy":
                endpoint, message_type = (
                    ("message", "user.message") if route == "chat" else ("task", "task")
                )
                submitted = client.post(f"{base}/{endpoint}", json={"content": "Run ls"})
                assert submitted.status_code == 202, submitted.text
                assert ws.receive_json()["type"] == message_type
            if check == "file":
                kind = "file.request"
                payload = {"path": "/tmp/file"}
                # A policy match cannot grant a host file without a file broker.
                allowed = False
            else:
                kind = "exec.request"
                payload = {
                    "command": "ls",
                    "cwd": GUEST_WORKSPACE if check == "workspace" else "/tmp",
                }
                allowed = check == "workspace" or mode == "off" or route == "legacy"
            version = 1 if route == "legacy" else 4
            request = envelope(UUID(session["id"]), kind, payload, version=version)
            ws.send_json(request)
            verdict = ws.receive_json()
            assert verdict["schema_version"] == version
            assert verdict["type"] == "verdict"
            assert verdict["payload"] == {"id": request["id"], "allow": allowed}


def test_restart_budget_backoff_and_rolling_window() -> None:
    now = 0.0
    budget = RestartBudget(lambda: now)
    for expected in (0.5, 1, 2, 2, 2):
        assert budget.delay() == expected
        now += expected
        budget.attempted()
    assert budget.delay() is None
    now = 300.49
    assert budget.delay() is None
    now = 300.5
    assert budget.delay() == 2
    now = 308
    assert budget.delay() == 0.5


@pytest.mark.anyio
@pytest.mark.skipif(sys.platform != "linux", reason="Native Linux managed launch")
async def test_restart_exhaustion_surfaces_error_and_audits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = proxy_fake(monkeypatch)
    db.probe_status = [0, 0]
    mgr = manager(tmp_path, db)
    launch = RuntimeLaunch(
        config(tmp_path).runtime_dir,
        "ws://localhost",
        channel_socket=tmp_path / "ch" / "c",
        network="none",
        egress_mode="proxy",
        egress_image=SPEC.image,
        expected_image_id=SPEC.expected_image_id,
    )
    budget = RestartBudget(lambda: 0.0)
    for _ in range(5):
        budget.attempted()
    monkeypatch.setattr(app_module, "RestartBudget", lambda: budget)
    audit_root = tmp_path / "a"
    app = create_app("control", docker_manager=mgr, runtime_launch=launch, audit_root=audit_root)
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
        url = f"/sessions/{created.json()['id']}"
        assert (await client.post(url + "/start")).status_code == 200
        peer = next(item for item in db.container_data.values() if item.role == "egress")
        peer.attrs["State"].update(Running=False, Status="exited")
        async with asyncio.timeout(3):
            while "egress_error" not in (status := (await client.get(url + "/container")).json()):
                await asyncio.sleep(0.02)
        assert "budget exhausted" in status["egress_error"]
        assert status["state"] == "running"
        assert (await client.post(url + "/stop")).status_code == 200
        assert db.log.count("start:egress") == 1
    (trail,) = audit_root.glob("sessions/*/audit.jsonl")
    assert any(
        json.loads(line)["event"]["type"] == "egress.unavailable"
        for line in trail.read_text().splitlines()
    )


@pytest.mark.skipif(sys.platform != "linux", reason="Native Linux credential files")
def test_crashed_egress_secrets_cleanup_preserves_foreign_entries(tmp_path: Path) -> None:
    from supervisor.egress_channel import cleanup_egress_credentials

    root = tmp_path / "eg"
    stale = root / ("0" * 16)
    stale.mkdir(parents=True)
    (stale / "t").write_text("test")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.bind(str(stale / "e"))
    stranger = root / ("1" * 16)
    stranger.mkdir()
    (stranger / "foreign").touch()
    (root / ("2" * 16)).symlink_to(stranger, target_is_directory=True)
    cleanup_egress_credentials(root)
    assert not stale.exists() and (stranger / "foreign").exists()
    assert (root / ("2" * 16)).is_symlink()


@pytest.mark.parametrize("setting", ["", "0", "1023", "65536", "18.765", "abc", "99\n"])
def test_invalid_preflight_port(setting: str) -> None:
    with pytest.raises(ValueError, match="SAW_EGRESS_PREFLIGHT_PORT.*1024 to 65535"):
        parse_preflight_port(setting)


@pytest.mark.parametrize(("setting", "parsed"), [(None, None), ("1024", 1024), ("65535", 65535)])
def test_valid_preflight_port(setting: str | None, parsed: int | None) -> None:
    assert parse_preflight_port(setting) == parsed


def test_proxy_startup_rejects_invalid_preflight_port(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from supervisor.__main__ import main

    monkeypatch.setenv(PREFLIGHT_PORT_ENV, "must-not-appear")
    monkeypatch.setattr(
        sys, "argv", ["saw-supervisor", "--egress-mode", "proxy", "--runtime-dir", "."]
    )
    with pytest.raises(SystemExit) as exited:
        main()
    assert exited.value.code == 2
    stderr = capsys.readouterr().err
    assert PREFLIGHT_PORT_ENV in stderr and "must-not-appear" not in stderr


def test_preflight_fixed_port_is_used_and_taken_port_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = proxy_fake(monkeypatch)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("0.0.0.0", 0))
        occupied.listen()
        port = occupied.getsockname()[1]
        mgr = manager(tmp_path, db, preflight_port=port)
        with pytest.raises(
            DockerFailure, match=f"0.0.0.0:{port}.*[Aa]ddress already in use"
        ) as taken:
            mgr.preflight(SPEC)
        assert isinstance(taken.value.__cause__, OSError)
        assert taken.value.__cause__.errno == errno.EADDRINUSE
        assert PREFLIGHT_PORT_ENV in taken.value.public_message
    assert not db.probe_ports and not db.container_data
    assert {network.name for network in db.network_data.values()} == {"bridge"}
    db.probe_status = [0, 0]
    mgr = manager(tmp_path, db, preflight_port=port)
    mgr.preflight(SPEC)
    assert db.probe_ports == [port, port]
    mgr.close()


@pytest.mark.parametrize("control_fails", [True, False])
def test_preflight_timed_diagnostics_and_safe_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    control_fails: bool,
) -> None:
    db = proxy_fake(monkeypatch)
    secret = "do-not-log-this-token"
    db.probe_noise = (
        secret + "\n" + json.dumps(["tcp", secret, 1, "error", errno.EACCES, 0]) + "\n"
    ).encode()
    db.probe_status = [10] if control_fails else [0, 12]
    failed_mode = "control" if control_fails else "isolated"
    db.probe_observations[failed_mode] = {
        "172.17.0.1": ("refused", errno.ECONNREFUSED),
        "172.26.0.1": ("timed out", None),
        "172.27.0.1": ("error", errno.EACCES),
    }
    mgr = manager(tmp_path, db)
    with pytest.raises(DockerFailure) as rejected:
        mgr.preflight(SPEC)
    cause = rejected.value.__cause__
    assert isinstance(cause, PreflightProbeError)
    port = db.probe_ports[0]
    assert f"target=172.17.0.1:{port} outcome=refused" in str(cause)
    assert f"target=172.26.0.1:{port} outcome=timed out" in str(cause)
    assert f"target=172.27.0.1:{port} outcome=error" in str(cause)
    assert "Permission denied" in str(cause) and "elapsed_ms=12.345" in str(cause)
    assert ("outcome=connected" in str(cause)) is not control_fails
    assert str(cause) in caplog.text
    assert all(secret not in value for value in (caplog.text, str(cause), str(rejected.value)))
    summary = rejected.value.public_message
    timed_out = 2 if control_fails else 1
    assert f"1 refused, {timed_out} timed out" in summary
    if control_fails:
        assert "UFW" in summary and PREFLIGHT_PORT_ENV in summary
    else:
        assert "sa-net-" in str(cause) and "sa-preflight-" in str(cause)
        assert PREFLIGHT_PORT_ENV not in summary
    assert not db.container_data


def test_real_probe_continues_after_success_and_records_refusals() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        targets = (IPv4Address("127.0.0.1"), IPv4Address("127.0.0.2"))
        observed = subprocess.run(
            [sys.executable, "-c", PROBE, "control", str(port), *(str(ip) for ip in targets)],
            capture_output=True,
            timeout=5,
            check=True,
        )
    results = probe_results(observed.stdout, "loopback", targets, port, isolated=False)
    assert [result.outcome for result in results] == ["connected", "refused"]
    assert results[1].errno == errno.ECONNREFUSED
    assert all(item.elapsed_ms >= 0 for item in results)


@pytest.mark.anyio
@pytest.mark.skipif(sys.platform != "linux", reason="Desktop wiring exercised on Linux")
async def test_desktop_agent_uses_only_the_fixed_relay_authority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = proxy_fake(monkeypatch)
    db.probe_status = [0, 0]
    monkeypatch.setattr(
        docker_mgr,
        "desktop_host_addresses",
        lambda: (IPv4Address("192.0.2.42"), IPv6Address("2001:db8::1")),
    )
    mgr = manager(tmp_path, db)
    launch = RuntimeLaunch(
        config(tmp_path).runtime_dir,
        "ws://host.docker.internal",
        egress_mode="proxy",
        egress_image=SPEC.image,
        expected_image_id=SPEC.expected_image_id,
        desktop_proxy=True,
    )
    app = create_app(
        "control", docker_manager=mgr, runtime_launch=launch, audit_root=tmp_path / "a"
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
            "/sessions", json={"policy_ref": "balanced", "image_id": "node"}
        )
        assert created.status_code == 201, created.text
        session = UUID(created.json()["id"])
        token = created.json()["runtime_token"]
        runtime_port = created.json()["runtime_port"]
        peer = next(item for item in db.container_data.values() if item.role == "egress")
        agent = next(item for item in db.container_data.values() if item.role == "agent")
        assert agent.networks == {db.get_network(session_network_name(session)).id}
        assert len(peer.networks) == 2
        env = peer.args["environment"]
        address = IPv4Address(env[EGRESS_BIND_ENV])
        assert env["SA_RELAY_UPSTREAM_HOST"] == "host.docker.internal"
        assert env["SA_RELAY_UPSTREAM_PORT"] == str(runtime_port)
        assert env["SA_EGRESS_CHANNEL_URL"].startswith("ws://host.docker.internal:")
        assert "SA_EGRESS_SOCKET_PATH" not in env
        assert "192.0.2.77/32" in env["SA_EGRESS_BLOCKED_NETWORKS"].split(",")
        assert not agent.args["host_config"]["extra_hosts"]
        assert peer.args["host_config"]["extra_hosts"] == {"host.docker.internal": "host-gateway"}
        assert all(not item.args["host_config"].get("port_bindings") for item in (agent, peer))
        assert all(not item.args.get("ports") for item in (agent, peer))
        assert agent.args["environment"] == agent_proxy_environment(address, "saw/node:1.0.0")
        credentials = mgr.state_dir / "eg" / session.hex[:16]
        proxy_token = (credentials / "t").read_text()
        assert proxy_token != token and proxy_token not in created.text
        assert {mount["bind"] for mount in agent.args["host_config"]["binds"].values()} == {
            "/run/sa/token",
            "/run/sa/config.json",
            "/opt/sa/runtime",
            "/workspace",
        }
        assert set(peer.args["host_config"]["binds"]) == {str(credentials / "t")}
        config_data = json.loads((mgr.state_dir / str(session) / "config.json").read_text())
        authority = relay_authority(address)
        assert config_data == {
            "session": str(session),
            "channel_url": f"ws://{authority}/sessions/{session}/ws",
        }
        start = await client.post(f"/sessions/{session}/start")
        assert start.status_code == 200, start.text

        relay = ChannelRelay(
            RelaySettings(IPv4Address("127.0.0.1"), "127.0.0.1", runtime_port, port=0)
        )
        server = await relay.start()
        proxy_port = server.sockets[0].getsockname()[1]
        try:
            for host, supplied in [
                (f"localhost:{runtime_port}", token),
                (f"host.docker.internal:{runtime_port}", token),
                (f"{address}:8766", token),
                (authority, proxy_token),
            ]:
                with pytest.raises(InvalidStatus) as error:
                    async with connect(
                        f"ws://{host}/sessions/{session}/ws",
                        host="127.0.0.1",
                        port=proxy_port,
                        proxy=None,
                        additional_headers={"Authorization": f"Bearer {supplied}"},
                        subprotocols=[Subprotocol(MODEL_SUBPROTOCOL)],
                    ):
                        pytest.fail("The endpoint accepted a wrong authority or token")
                assert error.value.response.status_code == 403
            async with connect(
                config_data["channel_url"],
                host="127.0.0.1",
                port=proxy_port,
                proxy=None,
                additional_headers={"Authorization": f"Bearer {token}"},
                subprotocols=[Subprotocol(MODEL_SUBPROTOCOL)],
            ) as ws:
                for host, expected in [("pypi.org", True), ("example.com", False)]:
                    await ws.send(
                        json.dumps(
                            envelope(
                                session,
                                "net.connect",
                                {"host": host, "port": 443, "protocol": "tcp"},
                                version=4,
                            )
                        )
                    )
                    reply = json.loads(await asyncio.wait_for(ws.recv(), 3))
                    assert reply["type"] == "verdict" and reply["payload"]["allow"] is expected
        finally:
            await relay.close()
        assert (await client.post(f"/sessions/{session}/stop")).status_code == 200
        assert not credentials.exists()


def test_desktop_preflight_requires_the_mapped_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = proxy_fake(monkeypatch)
    db.probe_status = [0]
    db.probe_observations["desktop-control"] = {"192.0.2.77": ("refused", errno.ECONNREFUSED)}
    monkeypatch.setattr(docker_mgr, "desktop_host_addresses", lambda: (IPv4Address("192.0.2.42"),))
    mgr = manager(tmp_path, db)
    sid = uuid4()
    spec = build_egress_spec(
        image=SPEC.image,
        expected_image_id=SPEC.expected_image_id,
        user="10001:10001",
        bind_ip=IPv4Address("127.0.0.1"),
        session_id=sid,
        token_path=tmp_path / "t",
        channel_url=f"ws://host.docker.internal:80/sessions/{sid}/egress",
        relay_target=("host.docker.internal", 80),
    )
    with pytest.raises(DockerFailure, match="via the Desktop host mapping"):
        mgr.preflight(spec)
    assert not db.container_data
    assert {net.name for net in db.network_data.values()} == {"bridge"}
