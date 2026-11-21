"""Opt-in Docker lifecycle tests with an in-memory daemon and injected failures."""

from collections import Counter
from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import docker
import pytest
from requests import Response
from supervisor.docker_mgr import (
    EGRESS_BIND_ENV,
    ISOLATED_BRIDGE_OPTIONS,
    ContainerConfig,
    DockerCode,
    DockerFailure,
    DockerManager,
    EgressSpec,
)
from supervisor.egress_contract import (
    EGRESS_OUT_NETWORK,
    session_network_labels,
    session_network_name,
)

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
        self.role = "egress" if self.labels.get("sa.role") == "egress" else "agent"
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
        self.db.remove_container(self.id, force=force)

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
        self.containers = SimpleNamespace(list=self.list_containers, get=self.get_container)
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
            net = self.seed_network(name, Labels=labels)
            if self.race_out:
                raise docker.errors.APIError("race", explanation="network already exists")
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

    def create_container(self, image: str, *args: Any, **opts: Any) -> dict[str, str]:
        mode = opts["host_config"]["network_mode"]
        role = opts["labels"].get("sa.role", "agent") if mode != "none" else "staging"
        self.step(f"create:{role}")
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


def manager(root: Path, db: FakeDocker, pool: IPv4Network = POOL) -> DockerManager:
    return DockerManager(
        root / "state", client=db, subnet_pool=pool, cleanup_scope=SCOPE["sa.test"]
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
