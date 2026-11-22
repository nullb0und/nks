"""SA-11 Docker lifecycle with a closed configuration surface and safe UI errors."""

import errno
import io
import json
import logging
import os
import re
import sys
import tarfile
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field, replace
from enum import StrEnum
from ipaddress import IPv4Network, ip_network
from pathlib import Path
from threading import RLock
from time import monotonic, sleep
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import docker
from docker.types import IPAMConfig, IPAMPool, Ulimit
from requests import exceptions as request_errors

from supervisor.egress_contract import (
    EGRESS_OUT_NETWORK,
    SESSION_PREFIX_LENGTH,
    egress_address,
    session_network_labels,
    session_network_name,
    session_subnet,
)
from supervisor.private_files import private_directory, private_file

log = logging.getLogger(__name__)
DEFAULT_SUBNET_POOL = IPv4Network("10.213.0.0/16")
_GATEWAY_MODE = "com.docker.network.bridge.gateway_mode_ipv4"
ISOLATED_BRIDGE_OPTIONS = {_GATEWAY_MODE: "isolated"}
EGRESS_BIND_ENV = "SA_EGRESS_BIND_IP"
_OVERLAP_RETRIES = 8
_OUT_LABELS = {"sa.managed": "1", "sa.role": "egress-out"}
_RUNNING_STATES = {"running", "paused", "restarting"}


class DockerCode(StrEnum):
    DAEMON_UNAVAILABLE = "daemon_unavailable"
    IMAGE_MISSING = "image_missing"
    PERMISSION_DENIED = "permission_denied"
    OUT_OF_DISK = "out_of_disk"
    INVALID_CONFIG = "invalid_config"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    OPERATION_FAILED = "operation_failed"
    NOT_SUPPORTED = "not_supported"
    UNSUPPORTED_ENGINE = "unsupported_engine"


MESSAGES = {
    DockerCode.DAEMON_UNAVAILABLE: "Docker is not available. Start the daemon and retry.",
    DockerCode.IMAGE_MISSING: "The requested image could not be found or pulled.",
    DockerCode.PERMISSION_DENIED: "Permission to access Docker or its files was denied.",
    DockerCode.OUT_OF_DISK: "Docker has insufficient disk space.",
    DockerCode.INVALID_CONFIG: "The container launch configuration is invalid.",
    DockerCode.NOT_FOUND: "The managed container does not exist.",
    DockerCode.CONFLICT: "The managed container is not in the required state.",
    DockerCode.OPERATION_FAILED: "The Docker operation failed.",
    DockerCode.NOT_SUPPORTED: "Container commit is reserved for SA-43.",
    DockerCode.UNSUPPORTED_ENGINE: "Isolated session networks require Docker Engine 28.0 or later.",
}


class DockerFailure(RuntimeError):
    def __init__(
        self,
        code: DockerCode,
        operation: str,
        *,
        status_code: int | None = None,
        daemon_message: str | None = None,
    ) -> None:
        self.code, self.operation = code, operation
        self.status_code, self.daemon_message = status_code, daemon_message
        self.public_message = MESSAGES[code]
        if status_code is None:
            super().__init__(self.public_message)
        else:
            # Daemon diagnostics may quote configuration or other sensitive input.
            summary = f"Docker rejected the {operation} request ({status_code})"
            self.public_message = f"{summary}."
            super().__init__(f"{summary}: {daemon_message}" if daemon_message else summary)


def classify(error: Exception, operation: str) -> DockerFailure:
    # Docker SDK wraps errors encountered during API version negotiation.
    while (
        isinstance(error, docker.errors.DockerException)
        and not isinstance(error, docker.errors.APIError)
        and isinstance(error.__cause__, Exception)
    ):
        error = error.__cause__

    if isinstance(error, docker.errors.APIError) and error.status_code is not None:
        status = error.status_code
        message = error.explanation or (error.response.text if error.response is not None else "")
        if not message and error.args:
            message = str(error.args[0])
        code = {
            400: DockerCode.INVALID_CONFIG,
            401: DockerCode.PERMISSION_DENIED,
            403: DockerCode.PERMISSION_DENIED,
            404: DockerCode.NOT_FOUND,
            409: DockerCode.CONFLICT,
        }.get(status, DockerCode.OPERATION_FAILED)
        if isinstance(error, docker.errors.ImageNotFound):
            code = DockerCode.IMAGE_MISSING
        elif code == DockerCode.OPERATION_FAILED and any(
            detail in str(message).lower() for detail in ("no space left", "disk quota")
        ):
            code = DockerCode.OUT_OF_DISK
        return DockerFailure(code, operation, status_code=status, daemon_message=str(message))

    text = str(error).lower()
    if "no space left" in text or "disk quota" in text:
        code = DockerCode.OUT_OF_DISK
    elif (
        isinstance(error, PermissionError)
        or "permission denied" in text
        or "access is denied" in text
    ):
        code = DockerCode.PERMISSION_DENIED
    elif isinstance(error, docker.errors.ImageNotFound):
        code = DockerCode.IMAGE_MISSING
    elif isinstance(error, docker.errors.NotFound):
        code = DockerCode.NOT_FOUND
    elif _connection_problem(error, operation):
        code = DockerCode.DAEMON_UNAVAILABLE
    else:
        code = DockerCode.OPERATION_FAILED
    return DockerFailure(code, operation)


def _connection_problem(error: Exception, operation: str) -> bool:
    if isinstance(error, (request_errors.SSLError, request_errors.ProxyError)):
        return False
    if isinstance(
        error,
        (request_errors.ConnectionError, request_errors.Timeout, ConnectionError, TimeoutError),
    ):
        return True
    return (
        operation == "connect"
        and isinstance(error, OSError)
        and error.errno
        in {
            errno.ENOENT,
            errno.ENETUNREACH,
            errno.EHOSTUNREACH,
        }
    )


@contextmanager
def operation(name: str) -> Iterator[None]:
    try:
        yield
    except (docker.errors.DockerException, request_errors.RequestException, OSError) as error:
        raise classify(error, name) from error


def capability_args(overrides: Sequence[str] = ()) -> dict[str, Any]:
    """Future sentinel capabilities are explicit, never an arbitrary SDK override."""
    allowed = {"SYS_PTRACE", "SETUID", "SETGID", "KILL"}
    caps = sorted({cap.removeprefix("CAP_").upper() for cap in overrides})
    if not set(caps) <= allowed:
        raise DockerFailure(DockerCode.INVALID_CONFIG, "capabilities")
    return {"cap_drop": ["ALL"], "cap_add": caps}


@dataclass(frozen=True)
class ContainerConfig:
    session_id: UUID
    image: str
    runtime_dir: Path
    channel_url: str
    token: str = field(repr=False)
    fresh: bool = True
    read_only: bool = False
    mem_limit: str = "2g"
    nano_cpus: int = 1_000_000_000
    open_files: int = 1024
    network: str = "bridge"
    channel_socket: Path | None = None
    workspace: str | None = None
    capabilities: tuple[str, ...] = ()

    def validate(self) -> None:
        invalid = DockerFailure(DockerCode.INVALID_CONFIG, "create")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_./:@-]{0,254}", self.image):
            raise invalid
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", self.network):
            raise invalid
        if self.network in {"host", "container"} or (
            self.network == "none" and self.channel_socket is None
        ):
            raise invalid
        if self.workspace is not None and not re.fullmatch(
            r"sa-workspace-[a-zA-Z0-9-]{1,64}", self.workspace
        ):
            raise invalid
        if not re.fullmatch(r"[1-9][0-9]{0,4}[mMgG]", self.mem_limit):
            raise invalid
        if not 1 <= self.nano_cpus <= 16_000_000_000 or not 64 <= self.open_files <= 65536:
            raise invalid
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", self.token):
            raise invalid
        url = urlsplit(self.channel_url)
        if (
            url.scheme != "ws"
            or not url.hostname
            or url.username
            or url.password
            or url.query
            or url.fragment
        ):
            raise invalid
        if url.path != f"/sessions/{self.session_id}/ws":
            raise invalid
        # A dedicated static-runtime directory cannot accidentally expose other
        # host files, socket trees, credentials or symlink targets to the guest.
        if not self.runtime_dir.is_dir() or {p.name for p in self.runtime_dir.iterdir()} != {
            "agent"
        }:
            raise invalid
        binary = self.runtime_dir / "agent"
        if binary.is_symlink() or not binary.is_file():
            raise invalid
        if self.channel_socket is not None:
            path = self.channel_socket
            if (
                path.is_symlink()
                or not path.is_socket()
                or any(name in path.resolve().name.lower() for name in ("docker", "podman"))
            ):
                raise invalid
            daemon_paths = [Path("/var/run/docker.sock"), Path("/run/docker.sock")]
            configured = os.environ.get("DOCKER_HOST", "")
            if configured.startswith("unix://"):
                daemon_paths.append(Path(configured.removeprefix("unix://")))
            if any(daemon.exists() and path.samefile(daemon) for daemon in daemon_paths):
                raise invalid
        capability_args(self.capabilities)


@dataclass
class _Record:
    config: ContainerConfig
    directory: Path
    volume: str
    volume_created: bool
    removed: bool = False
    ready: bool = False


@dataclass(frozen=True)
class EgressSpec:
    """Trusted, local image and launch settings supplied by the caller."""

    image: str
    expected_image_id: str
    command: tuple[str, ...]
    environment: dict[str, str] = field(default_factory=dict, repr=False)
    user: str = "10001:10001"
    read_only: bool = True
    tmpfs: dict[str, str] = field(default_factory=dict)
    healthcheck: dict[str, Any] | None = None
    ready_timeout: float = 10.0
    binds: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)
    cap_drop: tuple[str, ...] = field(default=("ALL",), init=False)
    security_opt: tuple[str, ...] = field(default=("no-new-privileges:true",), init=False)
    pids_limit: int | None = None
    mem_limit: int | None = None
    nano_cpus: int | None = None
    restart_policy: dict[str, str] = field(default_factory=dict)
    init: bool | None = None


@dataclass
class _SessionNetwork:
    session_id: UUID
    spec: EgressSpec
    subnet: IPv4Network | None = None
    network_id: str | None = None
    egress_id: str | None = None
    agent_id: str | None = None
    agent_network_id: str | None = None
    directory: Path | None = None
    pending_volume: str | None = None


@dataclass(frozen=True)
class RuntimeLaunch:
    runtime_dir: Path
    channel_base_url: str
    image_id: str = "ubuntu-python"
    channel_socket: Path | None = None
    network: str = "bridge"


class DockerManager:
    def __init__(
        self,
        state_dir: Path,
        *,
        client: Any = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        subnet_pool: IPv4Network = DEFAULT_SUBNET_POOL,
        cleanup_scope: str | None = None,
    ) -> None:
        if (
            not isinstance(subnet_pool, IPv4Network)
            or subnet_pool.prefixlen > SESSION_PREFIX_LENGTH
        ):
            raise DockerFailure(DockerCode.INVALID_CONFIG, "subnet_pool")
        if cleanup_scope is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", cleanup_scope):
            raise DockerFailure(DockerCode.INVALID_CONFIG, "cleanup_scope")
        self.state_dir = state_dir.resolve()
        self._client = client
        self._lock = RLock()
        self._records: dict[str, _Record] = {}
        self._session_networks: dict[UUID, _SessionNetwork] = {}
        self._subnet_pool = subnet_pool
        self._scope_labels = {} if cleanup_scope is None else {"sa.test": cleanup_scope}
        self._out_id: str | None = None
        self._progress: deque[dict[str, Any]] = deque(maxlen=256)
        self._on_progress = on_progress

    @property
    def client(self) -> Any:
        if self._client is None:
            with operation("connect"):
                self._client = docker.from_env(timeout=15)
        return self._client

    def _owned(self, container: Any) -> bool:
        labels = container.labels or {}
        try:
            session = UUID(labels.get("sa.session", ""))
        except (ValueError, AttributeError):
            return False
        return bool(labels.get("sa.managed") == "1" and container.name == f"sa-{session.hex[:16]}")

    def _in_scope(self, labels: dict[str, str]) -> bool:
        return all(labels.get(key) == value for key, value in self._scope_labels.items())

    def _get(self, container_id: str) -> Any:
        container = self.client.containers.get(container_id)
        if not self._owned(container) or not self._in_scope(container.labels or {}):
            raise DockerFailure(DockerCode.PERMISSION_DENIED, "ownership")
        return container

    def _emit(self, event: dict[str, Any]) -> None:
        self._progress.append(event)
        if self._on_progress is not None:
            # A disconnected progress subscriber must not interrupt a pull.
            with suppress(Exception):
                self._on_progress(event)

    def progress(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._progress)

    def ensure_image(self, image: str) -> None:
        with operation("pull"):
            try:
                self.client.images.get(image)
                return
            except docker.errors.ImageNotFound:
                pass
            for item in self.client.api.pull(image, stream=True, decode=True):
                if item.get("error"):
                    raise DockerFailure(DockerCode.IMAGE_MISSING, "pull")
                detail = item.get("progressDetail", {})
                self._emit(
                    {
                        "kind": "pull",
                        "image": image,
                        "status": str(item.get("status", ""))[:128],
                        "current": detail.get("current", 0),
                        "total": detail.get("total", 0),
                    }
                )
            self.client.images.get(image)

    def _require_network_engine(self) -> None:
        version = self.client.version().get("Version")
        match = re.fullmatch(r"(\d+)\.\d+\.\d+(?:[-+].+)?", str(version))
        if match is None or int(match[1]) < 28:
            raise DockerFailure(DockerCode.UNSUPPORTED_ENGINE, "network_engine")

    def _occupied_subnets(self, current: _SessionNetwork) -> list[IPv4Network]:
        occupied = []
        for network in self.client.networks.list():
            for config in (network.attrs.get("IPAM") or {}).get("Config") or []:
                if subnet := config.get("Subnet"):
                    parsed = ip_network(subnet, strict=False)
                    if isinstance(parsed, IPv4Network):
                        occupied.append(parsed)
        return occupied + [
            session.subnet
            for session in self._session_networks.values()
            if session is not current and session.subnet is not None
        ]

    def _candidate_subnets(self, session: _SessionNetwork) -> Iterator[IPv4Network]:
        pool = self._subnet_pool
        occupied = self._occupied_subnets(session)
        if session.subnet is not None:
            if not any(session.subnet.overlaps(subnet) for subnet in occupied):
                yield session.subnet
            return

        size = session_subnet(pool, 0).num_addresses
        count = pool.num_addresses // size
        # Use both halves of the UUID so sequential or similarly prefixed IDs spread out.
        start = (session.session_id.int ^ (session.session_id.int >> 64)) % count
        base = int(pool.network_address)
        blocked = sorted(
            ((int(net.network_address) - base) // size, (int(net.broadcast_address) - base) // size)
            for net in occupied
            if net.overlaps(pool)
        )
        for begin, end in ((start, count), (0, start)):
            slot = begin
            for first, last in blocked:
                if slot >= end or first >= end:
                    break
                for free in range(slot, min(first, end)):
                    yield session_subnet(pool, free)
                slot = max(slot, last + 1)
            for free in range(slot, end):
                yield session_subnet(pool, free)

    def _create_session_network(self, session: _SessionNetwork) -> None:
        name = session_network_name(session.session_id)
        labels = session_network_labels(session.session_id) | self._scope_labels
        for attempt, subnet in enumerate(self._candidate_subnets(session), start=1):
            dynamic = str(tuple(subnet.subnets(prefixlen_diff=1))[1])
            try:
                response = self.client.api.create_network(
                    name,
                    driver="bridge",
                    internal=True,
                    enable_ipv6=False,
                    options=ISOLATED_BRIDGE_OPTIONS.copy(),
                    labels=labels,
                    ipam=IPAMConfig(pool_configs=[IPAMPool(subnet=str(subnet), iprange=dynamic)]),
                )
            except docker.errors.APIError as error:
                if "overlap" not in str(error.explanation or error).casefold():
                    raise
                if attempt >= _OVERLAP_RETRIES:
                    break
                continue
            session.network_id = response["Id"]
            attrs = self.client.networks.get(session.network_id).attrs
            ipam = (attrs.get("IPAM") or {}).get("Config") or []
            if (
                attrs.get("Name") != name
                or attrs.get("Driver") != "bridge"
                or attrs.get("Internal") is not True
                or attrs.get("EnableIPv6") is not False
                or (attrs.get("Options") or {}).get(_GATEWAY_MODE) != "isolated"
                or (attrs.get("Labels") or {}) != labels
                or len(ipam) != 1
                or ipam[0].get("Subnet") != str(subnet)
                or ipam[0].get("IPRange") != dynamic
            ):
                raise DockerFailure(DockerCode.INVALID_CONFIG, "inspect_session_network")
            session.subnet = subnet
            return
        raise DockerFailure(DockerCode.CONFLICT, "allocate_session_network")

    def _find_out_bridge(self) -> Any:
        exact = [
            net
            for net in self.client.networks.list(names=[EGRESS_OUT_NETWORK])
            if net.name == EGRESS_OUT_NETWORK
        ]
        if len(exact) > 1:
            raise DockerFailure(DockerCode.CONFLICT, "egress_out")
        return exact[0] if exact else None

    def _ensure_out_bridge(self) -> str:
        bridge = self._find_out_bridge()
        if bridge is None:
            try:
                response = self.client.api.create_network(
                    EGRESS_OUT_NETWORK,
                    driver="bridge",
                    labels=_OUT_LABELS | self._scope_labels,
                )
            except docker.errors.APIError as error:
                if (
                    error.status_code != 409
                    and "already exists" not in str(error.explanation or error).casefold()
                ):
                    raise
                bridge = self._find_out_bridge()
                if bridge is None:
                    raise
            else:
                self._out_id = response["Id"]
                bridge = self.client.networks.get(self._out_id)
        attrs = bridge.attrs
        if (
            bridge.name != EGRESS_OUT_NETWORK
            or (attrs.get("Labels") or {}) != _OUT_LABELS | self._scope_labels
            or attrs.get("Driver") != "bridge"
            or attrs.get("Internal") is not False
            or attrs.get("EnableIPv6") is not False
            or attrs.get("Options")
        ):
            raise DockerFailure(DockerCode.INVALID_CONFIG, "inspect_egress_out")
        self._out_id = str(bridge.id)
        return self._out_id

    def _start_egress(self, session: _SessionNetwork) -> None:
        spec = session.spec
        if not (0 < spec.ready_timeout <= 60) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", spec.expected_image_id
        ):
            raise DockerFailure(DockerCode.INVALID_CONFIG, "egress_spec")
        if self.client.images.get(spec.image).id != spec.expected_image_id:
            raise DockerFailure(DockerCode.INVALID_CONFIG, "egress_image")
        assert session.subnet is not None and session.network_id is not None
        address = str(egress_address(session.subnet))
        out_id = self._ensure_out_bridge()
        name = session_network_name(session.session_id)
        host = self.client.api.create_host_config(
            network_mode=name,
            read_only=spec.read_only,
            cap_drop=list(spec.cap_drop),
            security_opt=list(spec.security_opt),
            tmpfs=spec.tmpfs,
            binds=spec.binds or None,
            pids_limit=spec.pids_limit,
            mem_limit=spec.mem_limit,
            memswap_limit=spec.mem_limit,
            nano_cpus=spec.nano_cpus,
            restart_policy=spec.restart_policy or None,
            init=spec.init,
        )
        endpoint = self.client.api.create_endpoint_config(ipv4_address=address)
        response = self.client.api.create_container(
            spec.expected_image_id,
            list(spec.command),
            name=f"sa-egress-{session.session_id.hex[:16]}",
            user=spec.user,
            labels=session_network_labels(session.session_id)
            | {"sa.role": "egress"}
            | self._scope_labels,
            environment=spec.environment | {EGRESS_BIND_ENV: address},
            healthcheck=spec.healthcheck,
            host_config=host,
            networking_config=self.client.api.create_networking_config({name: endpoint}),
            use_config_proxy=False,
        )
        session.egress_id = response["Id"]
        egress = self.client.containers.get(session.egress_id)
        if egress.attrs.get("Image") != spec.expected_image_id:
            raise DockerFailure(DockerCode.INVALID_CONFIG, "egress_image")
        self.client.networks.get(out_id).connect(session.egress_id)
        egress.start()
        self._wait_for_egress(egress, spec, spec.ready_timeout)

    def _wait_for_egress(self, egress: Any, spec: EgressSpec, timeout: float) -> None:
        deadline = monotonic() + timeout
        health = spec.healthcheck or (egress.attrs.get("Config") or {}).get("Healthcheck") or {}
        needs_health = bool(health.get("Test") and health["Test"] != ["NONE"])
        while True:
            egress.reload()
            state = egress.attrs["State"]
            status = (state.get("Health") or {}).get("Status")
            if state["Running"] and (not needs_health or status == "healthy"):
                return
            if not state["Running"] or status == "unhealthy" or monotonic() >= deadline:
                raise DockerFailure(DockerCode.OPERATION_FAILED, "egress_ready")
            sleep(min(0.05, max(0, deadline - monotonic())))

    def create(self, cfg: ContainerConfig, *, egress: EgressSpec | None = None) -> str:
        with self._lock, operation("create"):
            cfg.validate()
            if egress is None:
                return self._create_agent(cfg)
            if cfg.session_id in self._session_networks:
                raise DockerFailure(DockerCode.CONFLICT, "create")
            self._require_network_engine()
            session = _SessionNetwork(cfg.session_id, egress)
            self._session_networks[cfg.session_id] = session
            try:
                self._create_session_network(session)
                self._start_egress(session)
                return self._create_agent(cfg, session)
            except Exception:
                self._teardown_network(session, retain=False)
                raise

    def _create_agent(self, cfg: ContainerConfig, session: _SessionNetwork | None = None) -> str:
        with self._lock, operation("create"):
            if session is None:
                self.ensure_image(cfg.image)
            else:
                self.client.images.get(cfg.image)
            private_directory(self.state_dir)
            directory = self.state_dir / str(cfg.session_id)
            directory.mkdir(mode=0o700)  # Never reuse stale tokens or mounts.
            labels = {
                "sa.managed": "1",
                "sa.session": str(cfg.session_id),
                "sa.fresh": str(int(cfg.fresh)),
            } | self._scope_labels
            volume_name = cfg.workspace or f"sa-workspace-{cfg.session_id}"
            created = False
            container = None
            try:
                if session is not None:
                    session.directory = directory
                private_directory(directory)
                for name, data in {
                    "token": cfg.token,
                    "config.json": json.dumps(
                        {
                            "session": str(cfg.session_id),
                            "channel_url": cfg.channel_url,
                            **(
                                {"socket_path": "/run/sa/channel.sock"}
                                if cfg.channel_socket
                                else {}
                            ),
                        }
                    ),
                }.items():
                    path = directory / name
                    private_file(path, data)
                try:
                    volume = self.client.volumes.get(volume_name)
                    volume_labels = volume.attrs.get("Labels") or {}
                    if volume_labels.get("sa.managed") != "1" or not self._in_scope(volume_labels):
                        raise DockerFailure(DockerCode.PERMISSION_DENIED, "workspace")
                except docker.errors.NotFound:
                    self.client.volumes.create(name=volume_name, labels=labels)
                    created = True
                    if session is not None:
                        session.pending_volume = volume_name
                binds = {
                    str(cfg.runtime_dir.resolve()): {"bind": "/opt/sa/runtime", "mode": "ro"},
                    str(directory / "token"): {"bind": "/run/sa/token", "mode": "ro"},
                    str(directory / "config.json"): {"bind": "/run/sa/config.json", "mode": "ro"},
                    volume_name: {"bind": "/workspace", "mode": "rw"},
                }
                if cfg.channel_socket is not None:
                    binds[str(cfg.channel_socket.resolve())] = {
                        "bind": "/run/sa/channel.sock",
                        "mode": "ro",
                    }
                create_args = dict(
                    command=[],
                    entrypoint=["/opt/sa/runtime/agent", "--config", "/run/sa/config.json"],
                    name=f"sa-{cfg.session_id.hex[:16]}",
                    labels=labels,
                    user="10001:10001",
                    **capability_args(cfg.capabilities),
                    security_opt=["no-new-privileges:true"],
                    pids_limit=256,
                    mem_limit=cfg.mem_limit,
                    memswap_limit=cfg.mem_limit,
                    nano_cpus=cfg.nano_cpus,
                    ulimits=[Ulimit(name="nofile", soft=cfg.open_files, hard=cfg.open_files)],
                    tmpfs={
                        "/tmp": "size=64m,mode=1777,nosuid,nodev",
                        "/run/sa": "size=1m,mode=0700,uid=10001,gid=10001,nosuid,nodev,noexec",
                    },
                    privileged=False,
                    read_only=False if created else cfg.read_only,
                    network_mode=cfg.network,
                    pid_mode="",
                    ipc_mode="private",
                    volumes=binds,
                    working_dir="/workspace",
                    extra_hosts={"host.docker.internal": "host-gateway"}
                    if session is None and sys.platform != "win32" and cfg.network != "none"
                    else None,
                    stop_signal="SIGTERM",
                    use_config_proxy=False,
                )
                if os.name == "posix":
                    # Docker's archive API sets the fixed guest UID without a root
                    # helper process or host sudo. The staging container never starts.
                    # Only this private staging bind is writable; final mounts are ro.
                    staging_args = dict(create_args)
                    staging_args["volumes"] = {
                        str(directory): {"bind": "/sa-secrets", "mode": "rw"}
                    }
                    staging_args["read_only"] = False
                    container = self._new_agent(cfg.image, staging_args, session, staging=True)
                    self._credential_ownership(container, directory)
                    container.remove(force=True)
                    container = None
                    if session is not None:
                        session.agent_id = None
                container = self._new_agent(cfg.image, create_args, session)
                if created:
                    # Docker's archive API initializes ownership while stopped;
                    # no privileged/root helper process or guest shell is used.
                    archive = io.BytesIO()
                    with tarfile.open(fileobj=archive, mode="w") as tar:
                        entry = tarfile.TarInfo("workspace")
                        entry.type, entry.uid, entry.gid, entry.mode = (
                            tarfile.DIRTYPE,
                            10001,
                            10001,
                            0o700,
                        )
                        tar.addfile(entry)
                        # Keep a new volume nonempty so Docker does not reseed
                        # its root ownership from the next image mount.
                        marker = tarfile.TarInfo("workspace/.sa-workspace")
                        marker.uid, marker.gid, marker.mode = 10001, 10001, 0o600
                        tar.addfile(marker)
                    container.put_archive("/", archive.getvalue())
                    if cfg.read_only:
                        # Seed only metadata in the stopped writable container,
                        # then create the final read-only container on that volume.
                        # No helper process is ever started, even in shell-free images.
                        container.remove(force=True)
                        if session is not None:
                            session.agent_id = None
                        create_args["read_only"] = True
                        container = self._new_agent(cfg.image, create_args, session)
                self._records[container.id] = _Record(
                    replace(cfg, token=""), directory, volume_name, created
                )
                return str(container.id)
            except Exception:
                if session is not None:
                    raise  # The outer transaction has IDs for every completed create.
                if container is not None:
                    with suppress(Exception):
                        container.remove(force=True)
                if created:
                    with suppress(Exception):
                        self.client.volumes.get(volume_name).remove()
                self._remove_files(directory)
                raise

    def _new_agent(
        self,
        image: str,
        args: dict[str, Any],
        session: _SessionNetwork | None,
        *,
        staging: bool = False,
    ) -> Any:
        if session is None:
            return self.client.containers.create(image, **args)
        # Use the create response ID before inspecting so inspect failures can be rolled back.
        values = args.copy()
        create = {
            key: values.pop(key)
            for key in (
                "command",
                "entrypoint",
                "name",
                "labels",
                "user",
                "working_dir",
                "stop_signal",
                "use_config_proxy",
            )
        }
        values["binds"] = values.pop("volumes")
        name = session_network_name(session.session_id)
        values["network_mode"] = "none" if staging else name
        if not staging:
            endpoint = self.client.api.create_endpoint_config()
            create["networking_config"] = self.client.api.create_networking_config({name: endpoint})
        result = self.client.api.create_container(
            image,
            **create,
            host_config=self.client.api.create_host_config(**values),
        )
        session.agent_id = result["Id"]
        session.agent_network_id = None if staging else session.network_id
        return self.client.containers.get(session.agent_id)

    def _credential_ownership(self, container: Any, directory: Path) -> None:
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as tar:
            for name in ("token", "config.json"):
                data = (directory / name).read_bytes()
                entry = tarfile.TarInfo(name)
                entry.uid, entry.gid, entry.mode, entry.size = 10001, 10001, 0o600, len(data)
                tar.addfile(entry, io.BytesIO(data))
        if not container.put_archive("/sa-secrets", archive.getvalue()):
            raise DockerFailure(DockerCode.OPERATION_FAILED, "credentials")

    def _remove_files(self, directory: Path) -> None:
        # Only two known files under our resolved per-session directory; no
        # recursive deletion or shell-built paths, including on Windows.
        resolved = directory.resolve()
        if (
            directory.is_symlink()
            or resolved.parent != self.state_dir
            or not resolved.is_relative_to(self.state_dir)
        ):
            raise DockerFailure(DockerCode.INVALID_CONFIG, "cleanup")
        if not directory.exists():
            return
        for name in ("token", "config.json"):
            path = directory / name
            if path.is_symlink():
                raise DockerFailure(DockerCode.INVALID_CONFIG, "cleanup")
            if path.exists():
                if os.name == "nt":
                    path.chmod(0o600)
                path.unlink()
        directory.rmdir()

    def start(self, container_id: str) -> None:
        with self._lock, operation("start"):
            if (session := self._network_for_agent(container_id)) is not None:
                if session.network_id is None or session.egress_id is None:
                    raise DockerFailure(DockerCode.CONFLICT, "start")
                try:
                    self._wait_for_egress(
                        self.client.containers.get(session.egress_id), session.spec, 0
                    )
                    self._start_network_agent(container_id)
                except Exception:
                    self._teardown_network(session, retain=False)
                    raise
                session.pending_volume = None
                return
            container = self._get(container_id)
            if container.status != "running":
                container.start()
                if container_id in self._records:
                    self._records[container_id].ready = False

    def _network_for_agent(self, container_id: str) -> _SessionNetwork | None:
        record = self._records.get(container_id)
        return self._session_networks.get(record.config.session_id) if record is not None else None

    def _start_network_agent(self, container_id: str) -> None:
        container = self._get(container_id)
        if container.status != "running":
            container.start()
            self._records[container_id].ready = False

    def resume(self, container_id: str) -> None:
        """Reattach a retained agent to its original subnet before starting it."""
        with self._lock, operation("resume"):
            session = self._network_for_agent(container_id)
            record = self._records.get(container_id)
            if session is None or record is None or record.config.fresh or record.removed:
                raise DockerFailure(DockerCode.CONFLICT, "resume")
            if session.network_id is not None or session.egress_id is not None:
                raise DockerFailure(DockerCode.CONFLICT, "resume")
            self._require_network_engine()
            if self._get(container_id).status not in {"created", "exited"}:
                raise DockerFailure(DockerCode.CONFLICT, "resume")
            try:
                self._create_session_network(session)
                self._start_egress(session)
                session.agent_network_id = session.network_id
                self.client.networks.get(session.network_id).connect(container_id)
                self._start_network_agent(container_id)
            except Exception:
                self._teardown_network(session, retain=True)
                raise

    def _try_cleanup(
        self,
        failures: list[DockerFailure],
        step: str,
        action: Callable[..., Any],
        *args: Any,
        **kwargs: Any,
    ) -> bool:
        try:
            with operation(step):
                action(*args, **kwargs)
        except DockerFailure as error:
            if error.code != DockerCode.NOT_FOUND:
                log.warning("docker.cleanup_failed step=%s code=%s", step, error.code)
                failures.append(error)
                return False
        except Exception as error:
            log.warning("docker.cleanup_failed step=%s error_type=%s", step, type(error).__name__)
            failures.append(DockerFailure(DockerCode.OPERATION_FAILED, step))
            return False
        return True

    def _stop_network_agent(self, container_id: str, *, kill: bool, timeout: int) -> None:
        agent = self._get(container_id)
        if agent.status in _RUNNING_STATES:
            if agent.status == "paused":
                agent.unpause()
            if kill:
                agent.kill(signal="SIGKILL")
            else:
                agent.stop(timeout=timeout)

    def _disconnect_agent(self, network_id: str, container_id: str) -> None:
        try:
            self.client.networks.get(network_id).disconnect(container_id, force=True)
        except docker.errors.APIError as error:
            if "is not connected" not in str(error.explanation or error).casefold():
                raise

    def _teardown_network(
        self, session: _SessionNetwork, *, retain: bool, kill: bool = False, timeout: int = 10
    ) -> list[DockerFailure]:
        failures: list[DockerFailure] = []
        agent_id, network_id, egress_id = session.agent_id, session.network_id, session.egress_id
        record = self._records.get(agent_id) if agent_id is not None else None
        if agent_id is not None:
            self._try_cleanup(
                failures,
                "stop_agent",
                self._stop_network_agent,
                agent_id,
                kill=kill,
                timeout=timeout,
            )
            if retain:
                if (attached := session.agent_network_id) is not None and self._try_cleanup(
                    failures, "disconnect_agent", self._disconnect_agent, attached, agent_id
                ):
                    session.agent_network_id = None
            elif self._try_cleanup(
                failures,
                "remove_agent",
                lambda: self.client.api.remove_container(agent_id, force=True),
            ):
                session.agent_id = session.agent_network_id = None
                if record is not None:
                    record.removed = True
        if egress_id is not None and self._try_cleanup(
            failures,
            "remove_egress",
            lambda: self.client.api.remove_container(egress_id, force=True),
        ):
            session.egress_id = None
        if network_id is not None and self._try_cleanup(
            failures, "remove_session_network", lambda: self.client.api.remove_network(network_id)
        ):
            session.network_id = None
            session.agent_network_id = None
        if not retain:
            if (
                record is not None
                and record.config.fresh
                and record.volume_created
                and session.pending_volume is None
            ):
                session.pending_volume = record.volume
            if (volume := session.pending_volume) is not None and self._try_cleanup(
                failures, "remove_workspace", lambda: self.client.volumes.get(volume).remove()
            ):
                session.pending_volume = None
            if (directory := session.directory) is not None and self._try_cleanup(
                failures, "remove_session_files", lambda: self._remove_files(directory)
            ):
                session.directory = None
            if not any(
                (
                    session.agent_id,
                    session.egress_id,
                    session.network_id,
                    session.pending_volume,
                    session.directory,
                )
            ):
                self._session_networks.pop(session.session_id, None)
        return failures

    def stop(self, container_id: str, timeout: int = 10) -> None:
        if not 0 <= timeout <= 10:
            raise DockerFailure(DockerCode.INVALID_CONFIG, "stop")
        with self._lock, operation("stop"):
            record = self._records.get(container_id)
            if (
                record is not None
                and (session := self._network_for_agent(container_id)) is not None
            ):
                failures = self._teardown_network(
                    session, retain=not record.config.fresh, timeout=timeout
                )
                if failures:
                    raise failures[0]
                return
            if record is not None and record.removed:
                return
            container = self._get(container_id)
            try:
                if container.status in {"running", "paused", "restarting"}:
                    if container.status == "paused":
                        container.unpause()
                    container.stop(timeout=timeout)
            finally:
                if record is not None:
                    self._remove_files(record.directory)
            if record is not None and record.config.fresh:
                self.remove(container_id)

    def kill(self, container_id: str) -> None:
        with self._lock, operation("kill"):
            record = self._records.get(container_id)
            if (
                record is not None
                and (session := self._network_for_agent(container_id)) is not None
            ):
                failures = self._teardown_network(
                    session, retain=not record.config.fresh, kill=True
                )
                if failures:
                    raise failures[0]
                return
            if record is not None and record.removed:
                return
            container = self._get(container_id)
            try:
                if container.status in {"running", "paused", "restarting"}:
                    if container.status == "paused":
                        container.unpause()
                    container.kill(signal="SIGKILL")
            finally:
                if record is not None:
                    self._remove_files(record.directory)
            if record is not None and record.config.fresh:
                self.remove(container_id)

    def remove(self, container_id: str, *, force: bool = False) -> None:
        with self._lock, operation("remove"):
            record = self._records.get(container_id)
            if (session := self._network_for_agent(container_id)) is not None:
                failures = self._teardown_network(session, retain=False, kill=force)
                if failures:
                    raise failures[0]
                return
            if record is not None and record.removed:
                return
            self._get(container_id).remove(force=force)
            if record is not None:
                record.removed = True
                if record.config.fresh and record.volume_created:
                    self.client.volumes.get(record.volume).remove()
                self._remove_files(record.directory)

    def mark_ready(self, container_id: str) -> None:
        with self._lock:
            record = self._records.get(container_id)
            if record is not None and not record.removed:
                record.ready = True

    def status(self, container_id: str) -> dict[str, Any]:
        with self._lock, operation("status"):
            record = self._records.get(container_id)
            if record is not None and record.removed:
                return {"id": container_id, "state": "removed", "ready": False, "oom_killed": False}
            container = self._get(container_id)
            state = container.attrs["State"]
            return {
                "id": container_id,
                "state": state["Status"],
                "ready": bool(record and record.ready and state["Running"]),
                "oom_killed": state.get("OOMKilled", False),
                "exit_code": state.get("ExitCode"),
            }

    def image_digest(self, container_id: str) -> str:
        with self._lock, operation("image_digest"):
            digest: str = self._get(container_id).attrs["Image"]
            return digest

    def logs(self, container_id: str, *, tail: int = 100) -> str:
        if not 1 <= tail <= 1000:
            raise DockerFailure(DockerCode.INVALID_CONFIG, "logs")
        with self._lock, operation("logs"):
            output: bytes = self._get(container_id).logs(tail=tail)
            return output[-1024 * 1024 :].decode("utf-8", errors="replace")

    def events(self, container_id: str, *, since: int, until: int) -> list[dict[str, Any]]:
        if until < since or until - since > 60:
            raise DockerFailure(DockerCode.INVALID_CONFIG, "events")
        with operation("events"):
            self._get(container_id)
            stream = self.client.events(
                since=since,
                until=until,
                filters={
                    "container": container_id,
                    "event": ["oom", "die", "start", "stop", "kill"],
                },
                decode=True,
            )
            try:
                return [
                    {
                        "kind": item.get("Action", item.get("status")),
                        "container": container_id,
                        "time": item.get("time"),
                    }
                    for item in stream
                ]
            finally:
                stream.close()

    def cleanup_orphans(self) -> list[str]:
        removed: list[str] = []
        failures: list[DockerFailure] = []
        with self._lock, operation("cleanup"):
            active = set(self._session_networks) | {
                record.config.session_id for record in self._records.values() if not record.removed
            }
            label_filters = [
                "sa.managed=1",
                *(f"{key}={value}" for key, value in self._scope_labels.items()),
            ]
            filters = {"label": label_filters}
            orphans = self.client.containers.list(all=True, filters=filters)
            for container in sorted(
                orphans, key=lambda item: (item.labels or {}).get("sa.role") == "egress"
            ):
                labels = container.labels or {}
                session = self._orphan_session(labels, active)
                if session is None:
                    continue
                agent = self._owned(container)
                egress = (
                    labels.get("sa.role") == "egress"
                    and container.name == f"sa-egress-{session.hex[:16]}"
                )
                if not (agent or egress):
                    continue
                if self._try_cleanup(
                    failures, "remove_orphan_container", container.remove, force=True
                ):
                    removed.append(str(container.id))
                if not agent:
                    continue
                # Only remove fresh workspaces owned by this exact session.
                if labels.get("sa.fresh") == "1":
                    self._try_cleanup(
                        failures,
                        "remove_orphan_workspace",
                        self._remove_orphan_volume,
                        session,
                    )
                directory = self.state_dir / str(session)
                if directory.is_dir():
                    self._try_cleanup(
                        failures, "remove_orphan_files", self._remove_files, directory
                    )
            shared_ids = []
            for network in self.client.networks.list(filters=filters):
                labels = network.attrs.get("Labels") or {}
                session = self._orphan_session(labels, active)
                if session is not None and network.name == session_network_name(session):
                    self._try_cleanup(failures, "remove_orphan_network", network.remove)
                elif network.name == EGRESS_OUT_NETWORK:
                    shared_ids.append(network.id)
            for network_id in shared_ids:
                self._try_cleanup(failures, "remove_egress_out", self._remove_empty_out, network_id)
            if failures:
                raise failures[0]
        return removed

    def _orphan_session(self, labels: dict[str, str], active: set[UUID]) -> UUID | None:
        if labels.get("sa.managed") != "1" or not self._in_scope(labels):
            return None
        try:
            session = UUID(labels.get("sa.session", ""))
        except (ValueError, AttributeError):
            return None
        return session if str(session) == labels["sa.session"] and session not in active else None

    def _remove_orphan_volume(self, session: UUID) -> None:
        volume = self.client.volumes.get(f"sa-workspace-{session}")
        labels = volume.attrs.get("Labels") or {}
        if self._orphan_session(labels, set()) == session:
            volume.remove()

    def _remove_empty_out(self, network_id: str) -> None:
        network = self.client.networks.get(network_id)
        labels = network.attrs.get("Labels") or {}
        if (
            network.name != EGRESS_OUT_NETWORK
            or any(labels.get(key) != value for key, value in _OUT_LABELS.items())
            or "sa.session" in labels
            or not self._in_scope(labels)
            or network.attrs.get("Containers")
            or self.client.containers.list(
                all=True, filters={"network": EGRESS_OUT_NETWORK}, sparse=True
            )
        ):
            return
        try:
            network.remove()
        except docker.errors.APIError as error:
            if "active endpoints" not in str(error.explanation or error).casefold():
                raise  # Docker can refuse deletion if a peer attached after inspect.

    def commit(self, container_id: str) -> None:
        raise DockerFailure(DockerCode.NOT_SUPPORTED, "commit")

    def close(self) -> None:
        with self._lock, operation("close"):
            if self._client is None:
                return
            failures: list[DockerFailure] = []
            try:
                for session in tuple(self._session_networks.values()):
                    record = self._records.get(session.agent_id) if session.agent_id else None
                    retain = record is not None and not record.config.fresh
                    self._teardown_network(session, retain=retain)
                    if retain and (directory := session.directory) is not None:
                        self._try_cleanup(
                            failures, "remove_session_files", lambda: self._remove_files(directory)
                        )
                if (out_id := self._out_id) is not None:
                    self._try_cleanup(
                        failures, "remove_egress_out", lambda: self._remove_empty_out(out_id)
                    )
            finally:
                self._client.close()
