"""SA-11 Docker lifecycle with a closed configuration surface and safe UI errors."""

import base64
import errno
import io
import json
import logging
import os
import re
import socket
import subprocess
import sys
import tarfile
from collections import Counter, deque
from collections.abc import Callable, Iterator, Sequence
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass, field, replace
from enum import StrEnum
from ipaddress import IPv4Address, IPv4Network, IPv6Address, ip_network
from pathlib import Path
from threading import RLock
from time import monotonic, sleep
from typing import Any, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import docker
from docker.types import IPAMConfig, IPAMPool, Mount, Ulimit
from requests import exceptions as request_errors

from supervisor.egress_contract import (
    EGRESS_OUT_NETWORK,
    GUEST_WORKSPACE,
    PROXY_PORT,
    SESSION_PREFIX_LENGTH,
    agent_proxy_environment,
    blocked_networks_value,
    egress_address,
    relay_authority,
    session_network_labels,
    session_network_name,
    session_subnet,
)
from supervisor.egress_preflight import (
    INVALID_PREFLIGHT_PORT,
    PREFLIGHT_PORT_ENV,
    PROBE,
    PROBE_FAILURES,
    PreflightProbeError,
    ProbeResult,
    desktop_gateways,
    desktop_host_addresses,
    host_addresses,
    probe_results,
)
from supervisor.private_files import private_directory, private_file
from supervisor.project_archive import WorkspaceFile, read_archive, workspace_parts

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
        safe_detail: str | None = None,
    ) -> None:
        self.code, self.operation = code, operation
        self.status_code, self.daemon_message = status_code, daemon_message
        self.public_message = safe_detail or MESSAGES[code]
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
    project_read: bool = False
    executor: bool = False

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
    extra_hosts: dict[str, str] = field(default_factory=dict)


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
    project_volume_created: bool = False
    managed_proxy: bool = False


@dataclass(frozen=True)
class RuntimeLaunch:
    runtime_dir: Path
    channel_base_url: str
    image_id: str = "ubuntu-python"
    channel_socket: Path | None = None
    network: str = "bridge"
    egress_mode: Literal["off", "proxy"] = "off"
    egress_image: str | None = None
    expected_image_id: str | None = None
    desktop_proxy: bool = False
    executor: bool = False
    beta_release: bool = False


class DockerManager:
    def __init__(
        self,
        state_dir: Path,
        *,
        client: Any = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        subnet_pool: IPv4Network = DEFAULT_SUBNET_POOL,
        cleanup_scope: str | None = None,
        preflight_port: int | None = None,
    ) -> None:
        if preflight_port is not None and (
            type(preflight_port) is not int or not 1024 <= preflight_port <= 65535
        ):
            raise ValueError(INVALID_PREFLIGHT_PORT)
        self._preflight_port = preflight_port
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
        self._created_out_id: str | None = None
        self._preflight_result: bool | DockerFailure | None = None
        self._desktop_gateways: tuple[IPv4Address, ...] = ()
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
                self._created_out_id = self._out_id = response["Id"]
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

    def _verify_egress_image(self, spec: EgressSpec) -> None:
        if not spec.image:
            raise DockerFailure(
                DockerCode.INVALID_CONFIG,
                "egress_image",
                safe_detail="A local egress image reference is required.",
            )
        if not (0 < spec.ready_timeout <= 60) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", spec.expected_image_id
        ):
            raise DockerFailure(
                DockerCode.INVALID_CONFIG,
                "egress_spec",
                safe_detail="A valid expected SHA-256 egress image ID is required.",
            )
        try:
            image = self.client.images.get(spec.image)
        except docker.errors.ImageNotFound as error:
            raise DockerFailure(
                DockerCode.IMAGE_MISSING,
                "egress_image",
                safe_detail="The configured egress image is unavailable locally. Build it first.",
            ) from error
        if image.id != spec.expected_image_id:
            raise DockerFailure(
                DockerCode.INVALID_CONFIG,
                "egress_image",
                safe_detail="The local egress image ID differs from the configured expected ID.",
            )

    def _bridge_ipv4(self, name: str) -> tuple[IPv4Network, tuple[IPv4Address, ...]]:
        try:
            net = self.client.networks.get(name)
        except docker.errors.NotFound as error:
            raise DockerFailure(
                DockerCode.INVALID_CONFIG,
                "egress_gateway",
                safe_detail=f"Required Docker bridge {name} was not found.",
            ) from error
        try:
            pools = []
            for config in (net.attrs.get("IPAM") or {}).get("Config") or []:
                if isinstance(subnet := ip_network(config["Subnet"]), IPv4Network):
                    if "Gateway" not in config:
                        raise ValueError("missing IPv4 gateway")
                    gateway = IPv4Address(config["Gateway"])
                    if gateway not in subnet or gateway.is_unspecified:
                        raise ValueError("gateway is outside its subnet")
                    pools.append((subnet, gateway))
            if not pools or net.attrs.get("Driver") != "bridge":
                raise ValueError("no IPv4 bridge pool")
            if net.name == EGRESS_OUT_NETWORK and len(pools) != 1:
                raise ValueError("expected one IPv4 egress bridge pool")
        except (KeyError, TypeError, ValueError) as error:
            raise DockerFailure(
                DockerCode.INVALID_CONFIG,
                "egress_gateway",
                safe_detail=f"Cannot determine IPv4 subnet and gateway for Docker bridge {name}.",
            ) from error
        return pools[0][0], tuple(gateway for _, gateway in pools)

    def _host_addresses(self, *, desktop: bool = False) -> tuple[IPv4Address | IPv6Address, ...]:
        try:
            return desktop_host_addresses() if desktop else host_addresses()
        except (OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
            raise DockerFailure(
                DockerCode.OPERATION_FAILED,
                "egress_host_addresses",
                safe_detail=(
                    "Cannot enumerate Windows host addresses with Get-NetIPAddress."
                    if desktop
                    else "Cannot enumerate Linux host addresses with ip -j address show."
                ),
            ) from error

    def preflight(self, spec: EgressSpec) -> None:
        """Run the isolation test once. Cache both success and a safe failure."""
        with self._lock:
            if isinstance(self._preflight_result, DockerFailure):
                previous = self._preflight_result
                raise DockerFailure(
                    previous.code, previous.operation, safe_detail=previous.public_message
                ) from previous
            if self._preflight_result is True:
                return
            out_before = self._created_out_id
            try:
                with operation("egress_preflight"):
                    self._require_network_engine()
                    self._verify_egress_image(spec)
                    self._run_preflight(spec)
            except DockerFailure as error:
                self._preflight_result = error
                self._rollback_new_out(out_before)
                raise
            self._preflight_result = True

    def _run_preflight(self, spec: EgressSpec) -> None:
        session = _SessionNetwork(uuid4(), spec)
        desktop = bool(spec.extra_hosts)
        plain_name = f"sa-preflight-{session.session_id.hex[:16]}"
        labels = (
            session_network_labels(session.session_id)
            | self._scope_labels
            | {"sa.role": "preflight"}
        )
        _, default_gateways = self._bridge_ipv4("bridge")
        self._ensure_out_bridge()
        _, out_gateways = self._bridge_ipv4(EGRESS_OUT_NETWORK)
        targets = (
            tuple(
                address
                for address in self._host_addresses(desktop=desktop)
                if isinstance(address, IPv4Address)
            )
            + default_gateways
            + out_gateways
        )
        plain_id: str | None = None
        containers: list[str] = []
        failures: list[DockerFailure] = []
        observations: list[ProbeResult] = []
        try:
            self._create_session_network(session)
            assert session.network_id is not None
            isolated = self.client.networks.get(session.network_id)
            isolated_gateways = tuple(
                IPv4Address(config["Gateway"])
                for config in isolated.attrs["IPAM"]["Config"]
                if config.get("Gateway")
            )
            plain_id = self.client.api.create_network(plain_name, driver="bridge", labels=labels)[
                "Id"
            ]
            _, plain_gateways = self._bridge_ipv4(plain_name)
            targets = tuple(dict.fromkeys(targets + plain_gateways + isolated_gateways))
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                try:
                    if sys.platform != "win32":
                        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listener.bind(("0.0.0.0", self._preflight_port or 0))
                    listener.listen()
                except OSError as error:
                    requested = self._preflight_port
                    target = "an ephemeral port" if requested is None else f"0.0.0.0:{requested}"
                    detail = (
                        os.strerror(error.errno)
                        if error.errno is not None
                        else type(error).__name__
                    )
                    message = f"Isolation preflight cannot listen on {target} ({detail})."
                    if requested is not None:
                        message += f" Choose an available {PREFLIGHT_PORT_ENV}."
                    log.warning("egress.preflight_listener_failed %s", message)
                    raise DockerFailure(
                        DockerCode.INVALID_CONFIG, "egress_preflight", safe_detail=message
                    ) from error
                port = listener.getsockname()[1]
                control_mode = "desktop-control" if desktop else "control"
                for mode, name in ((control_mode, plain_name), ("isolated", isolated.name)):
                    host_mapping = (
                        {"extra_hosts": spec.extra_hosts} if mode == "desktop-control" else {}
                    )
                    result = self.client.api.create_container(
                        spec.expected_image_id,
                        [PROBE, mode, str(port), *(str(target) for target in targets)],
                        entrypoint=["python3", "-c"],
                        name=f"{plain_name}-{'control' if mode == control_mode else mode}",
                        labels=labels,
                        user=spec.user,
                        host_config=self.client.api.create_host_config(
                            network_mode=name,
                            read_only=True,
                            cap_drop=["ALL"],
                            security_opt=["no-new-privileges:true"],
                            **host_mapping,
                        ),
                        networking_config=self.client.api.create_networking_config(
                            {name: self.client.api.create_endpoint_config()}
                        ),
                        use_config_proxy=False,
                    )
                    container_id = result["Id"]
                    containers.append(container_id)
                    container = self.client.containers.get(container_id)
                    container.start()
                    status: int | None = None
                    try:
                        status = container.wait(timeout=15)["StatusCode"]
                        output = container.logs(stdout=True, stderr=False)
                    except (docker.errors.DockerException, OSError) as error:
                        if status is None:
                            with suppress(docker.errors.DockerException, OSError):
                                observations.extend(
                                    probe_results(
                                        container.logs(stdout=True, stderr=False),
                                        name,
                                        targets,
                                        port,
                                        isolated=mode == "isolated",
                                    )
                                )
                        cause = PreflightProbeError(name, status, observations)
                        cause.__cause__ = error
                        reason = classify(error, "egress_preflight")
                        stage = "finish the probe" if status is None else "read probe diagnostics"
                        message = f"Isolation preflight could not {stage}. {reason.public_message}"
                        log.warning("egress.preflight_probe_failed %s %s", message, cause)
                        raise DockerFailure(
                            reason.code, "egress_preflight", safe_detail=message
                        ) from cause
                    if mode == "desktop-control":
                        self._desktop_gateways = desktop_gateways(output)
                        targets = tuple(dict.fromkeys(targets + self._desktop_gateways))
                    results = probe_results(
                        output, name, targets, port, isolated=mode == "isolated"
                    )
                    if mode == "desktop-control" and status == 0:
                        if not self._desktop_gateways:
                            status = 16
                        elif not any(
                            result.outcome == "connected"
                            and IPv4Address(result.address) in self._desktop_gateways
                            for result in results
                        ):
                            status = 10
                    observations.extend(results)
                    expected_count = len(targets) + (2 if mode == "isolated" else 0)
                    incomplete = status == 0 and len(results) != expected_count
                    if status != 0 or incomplete:
                        cause = PreflightProbeError(name, status, observations)
                        message = PROBE_FAILURES.get(
                            status, f"Isolation preflight {mode} probe exited with status {status}."
                        )
                        if incomplete:
                            message = (
                                f"Isolation preflight inconclusive: {mode} probe reported "
                                f"{len(results)} of {expected_count} required results."
                            )
                        if status in (10, 12):
                            counts = Counter(result.outcome for result in results)
                            message += (
                                f" TCP to port {port}: {counts['connected']} connected, "
                                f"{counts['refused']} refused, "
                                f"{counts['timed out']} timed out, {counts['error']} other errors."
                            )
                            if status == 10 and mode == "desktop-control":
                                message += (
                                    " The plain bridge must connect via the Desktop host mapping."
                                )
                            if status == 10 and counts["timed out"] and not desktop:
                                message += (
                                    " A host firewall (for example UFW with default deny incoming) "
                                    "may block container-to-host traffic. Set "
                                    f"{PREFLIGHT_PORT_ENV} and allow that port from Docker bridges."
                                )
                        log.warning("egress.preflight_probe_failed %s", cause)
                        raise DockerFailure(
                            DockerCode.INVALID_CONFIG, "egress_preflight", safe_detail=message
                        ) from cause
        finally:
            for container_id in reversed(containers):
                self._try_cleanup(
                    failures,
                    "remove_preflight_container",
                    self.client.api.remove_container,
                    container_id,
                    force=True,
                )
            for network_id in (plain_id, session.network_id):
                if network_id is not None:
                    self._try_cleanup(
                        failures,
                        "remove_preflight_network",
                        self.client.api.remove_network,
                        network_id,
                    )
        if failures:
            raise failures[0]

    def _rollback_new_out(self, previous: str | None) -> None:
        if (
            (out_id := self._created_out_id) is not None
            and out_id != previous
            and self._try_cleanup([], "remove_egress_out", self._remove_empty_out, out_id)
        ):
            try:
                self.client.networks.get(out_id)
            except docker.errors.NotFound:
                self._created_out_id = self._out_id = None
            except docker.errors.DockerException:
                log.warning("docker.cleanup_recheck_failed operation=remove_egress_out")

    def _prepare_managed_egress(self, session: _SessionNetwork) -> None:
        assert session.subnet is not None
        self._ensure_out_bridge()
        out_subnet, out_gateways = self._bridge_ipv4(EGRESS_OUT_NETWORK)
        _, default_gateways = self._bridge_ipv4("bridge")
        desktop = bool(session.spec.extra_hosts)
        if desktop and not self._desktop_gateways:
            raise DockerFailure(
                DockerCode.INVALID_CONFIG,
                "egress_gateway",
                safe_detail="The isolation preflight did not verify the Desktop host mapping.",
            )
        gateways = (
            *out_gateways,
            *default_gateways,
            *(self._desktop_gateways if desktop else ()),
            *self._host_addresses(desktop=desktop),
        )
        blocked = ",".join(
            dict.fromkeys(
                part
                for gateway in gateways
                for part in blocked_networks_value(session.subnet, out_subnet, gateway).split(",")
            )
        )
        session.spec = replace(
            session.spec,
            environment=session.spec.environment
            | {
                "SA_EGRESS_PROXY_PORT": str(PROXY_PORT),
                "SA_EGRESS_MAX_CONNECTIONS": "64",
                "SA_EGRESS_IDLE_TIMEOUT": "300",
                "SA_EGRESS_MAX_DURATION": "3600",
                "SA_EGRESS_VERDICT_DEADLINE": "5",
                "SA_EGRESS_CACHE_TTL": "60",
                "SA_EGRESS_REQUEST_TIMEOUT": "5",
                "SA_EGRESS_HELLO_TIMEOUT": "5",
                "SA_EGRESS_UPLOAD_CAP_BYTES": "",
                "SA_EGRESS_BLOCKED_NETWORKS": blocked,
            },
        )

    def _start_egress(self, session: _SessionNetwork) -> None:
        spec = session.spec
        self._verify_egress_image(spec)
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
            **({"extra_hosts": spec.extra_hosts} if spec.extra_hosts else {}),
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

    def egress_running(self, container_id: str) -> bool:
        with self._lock, operation("egress_status"):
            session = self._network_for_agent(container_id)
            if session is None or session.egress_id is None:
                return False
            try:
                peer = self.client.containers.get(session.egress_id)
            except docker.errors.NotFound:
                return False
            state = peer.attrs["State"]
            return bool(
                state["Running"] and (state.get("Health") or {}).get("Status") != "unhealthy"
            )

    def disable_egress(self, container_id: str) -> None:
        with self._lock, operation("remove_egress"):
            if (session := self._network_for_agent(container_id)) is not None:
                self._discard_egress(session)

    def _discard_egress(self, session: _SessionNetwork) -> None:
        if session.egress_id is not None:
            with suppress(docker.errors.NotFound):
                self.client.api.remove_container(session.egress_id, force=True)
            session.egress_id = None

    def restart_egress(
        self, container_id: str, *, cancelled: Callable[[], bool] = lambda: False
    ) -> None:
        """Restart the existing container, falling back to a new one on its reserved IP."""
        with self._lock, operation("restart_egress"):
            if cancelled():
                return
            session = self._network_for_agent(container_id)
            if session is None or session.network_id is None or not session.managed_proxy:
                raise DockerFailure(DockerCode.CONFLICT, "restart_egress")
            failure: BaseException | None = None
            if session.egress_id is not None:
                try:
                    peer = self.client.containers.get(session.egress_id)
                    if peer.attrs["State"]["Running"]:
                        peer.stop(timeout=1)
                    if cancelled():
                        return
                    peer.start()
                    self._wait_for_egress(peer, session.spec, session.spec.ready_timeout)
                    return
                except (DockerFailure, docker.errors.DockerException, OSError) as error:
                    failure = error
            if cancelled():
                return
            try:
                self._discard_egress(session)
                if not cancelled():
                    self._start_egress(session)
            except Exception as error:
                with suppress(docker.errors.DockerException, OSError):
                    self._discard_egress(session)
                if failure is not None:
                    error.add_note(
                        f"Same-container restart also failed ({type(failure).__name__})."
                    )
                raise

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
                raise DockerFailure(
                    DockerCode.OPERATION_FAILED,
                    "egress_ready",
                    safe_detail=(
                        "Egress container failed its health deadline."
                        if state["Running"] and status != "unhealthy"
                        else "Docker operation failed: egress container reported unhealthy."
                        if state["Running"]
                        else f"Egress exited before readiness (exit code {state.get('ExitCode')})."
                    ),
                )
            sleep(min(0.05, max(0, deadline - monotonic())))

    def create(
        self, cfg: ContainerConfig, *, egress: EgressSpec | None = None, managed_proxy: bool = False
    ) -> str:
        with self._lock, operation("create"):
            cfg.validate()
            if egress is None:
                if managed_proxy:
                    raise DockerFailure(
                        DockerCode.INVALID_CONFIG,
                        "egress_spec",
                        safe_detail="Proxy mode requires a local egress image and expected ID.",
                    )
                return self._create_agent(cfg)
            if cfg.session_id in self._session_networks:
                raise DockerFailure(DockerCode.CONFLICT, "create")
            out_before = self._created_out_id
            session = _SessionNetwork(cfg.session_id, egress, managed_proxy=managed_proxy)
            try:
                if managed_proxy:
                    self.preflight(egress)
                else:
                    self._require_network_engine()
                self._session_networks[cfg.session_id] = session
                self._create_session_network(session)
                if session.managed_proxy:
                    self._prepare_managed_egress(session)
                self._start_egress(session)
                return self._create_agent(cfg, session)
            except Exception:
                self._teardown_network(session, retain=False)
                if managed_proxy:
                    self._rollback_new_out(out_before)
                raise

    def _create_agent(self, cfg: ContainerConfig, session: _SessionNetwork | None = None) -> str:
        with self._lock, operation("create"):
            if session is not None and session.spec.extra_hosts:
                assert session.subnet is not None
                authority = relay_authority(egress_address(session.subnet))
                cfg = replace(cfg, channel_url=f"ws://{authority}/sessions/{cfg.session_id}/ws")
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
            if cfg.project_read:
                labels["sa.project_read"] = "1"
            volume_name = cfg.workspace or f"sa-workspace-{cfg.session_id}"
            created = False
            project_volume_created = False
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
                project_volume = f"sa-files-{cfg.session_id}"
                if cfg.project_read:
                    try:
                        self.client.volumes.get(project_volume)
                    except docker.errors.NotFound:
                        self.client.volumes.create(name=project_volume, labels=labels)
                        project_volume_created = True
                        if session is not None:
                            session.project_volume_created = True
                    else:
                        raise DockerFailure(DockerCode.CONFLICT, "file_broker")
                binds = {
                    str(cfg.runtime_dir.resolve()): {"bind": "/opt/sa/runtime", "mode": "ro"},
                    str(directory / "token"): {"bind": "/run/sa/token", "mode": "ro"},
                    str(directory / "config.json"): {"bind": "/run/sa/config.json", "mode": "ro"},
                    volume_name: {"bind": GUEST_WORKSPACE, "mode": "rw"},
                }
                if cfg.channel_socket is not None:
                    binds[str(cfg.channel_socket.resolve())] = {
                        "bind": "/run/sa/channel.sock",
                        "mode": "ro",
                    }
                runtime_uid = 0 if cfg.executor else 10001
                capabilities = cfg.capabilities
                if cfg.executor:
                    capabilities = (*capabilities, "SETUID", "SETGID", "KILL")
                tmpfs = {
                    "/tmp": "size=64m,mode=1777,nosuid,nodev",
                    "/run/sa": (
                        f"size=1m,mode=0700,uid={runtime_uid},gid={runtime_uid},nosuid,nodev,noexec"
                    ),
                }
                if cfg.executor:
                    # The nested mount prevents workload UID 10001 from moving
                    # the protected directory even though it owns /workspace.
                    tmpfs["/workspace/.sa"] = "size=200m,mode=0755,uid=0,gid=0,nosuid,nodev,noexec"
                create_args = dict(
                    command=[],
                    entrypoint=["/opt/sa/runtime/agent", "--config", "/run/sa/config.json"],
                    name=f"sa-{cfg.session_id.hex[:16]}",
                    labels=labels,
                    user=f"{runtime_uid}:{runtime_uid}",
                    **capability_args(capabilities),
                    security_opt=["no-new-privileges:true"],
                    pids_limit=256,
                    mem_limit=cfg.mem_limit,
                    memswap_limit=cfg.mem_limit,
                    nano_cpus=cfg.nano_cpus,
                    ulimits=[Ulimit(name="nofile", soft=cfg.open_files, hard=cfg.open_files)],
                    tmpfs=tmpfs,
                    privileged=False,
                    read_only=False if created or cfg.project_read else cfg.read_only,
                    network_mode=cfg.network,
                    pid_mode="",
                    ipc_mode="private",
                    volumes=binds,
                    working_dir=GUEST_WORKSPACE,
                    extra_hosts={"host.docker.internal": "host-gateway"}
                    if session is None and sys.platform != "win32" and cfg.network != "none"
                    else None,
                    stop_signal="SIGTERM",
                    use_config_proxy=False,
                )
                if cfg.project_read:
                    # No project files are mounted. Docker writes approved copies into
                    # a fresh volume, including when the container root is read-only.
                    create_args["mounts"] = [
                        Mount("/host", project_volume, type="volume", no_copy=True)
                    ]
                if os.name == "posix":
                    # Docker's archive API sets the fixed guest UID without a root
                    # helper process or host sudo. The staging container never starts.
                    # Only this private staging bind is writable; final mounts are ro.
                    staging_args = dict(create_args)
                    staging_args["volumes"] = {
                        str(directory): {"bind": "/sa-secrets", "mode": "rw"}
                    }
                    staging_args["read_only"] = False
                    staging_args.pop("mounts", None)
                    container = self._new_agent(cfg.image, staging_args, session, staging=True)
                    if cfg.executor:
                        self._credential_ownership(container, directory, uid=runtime_uid)
                    else:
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
                if cfg.project_read and not container.put_archive(
                    "/",
                    self._project_archive(("host",)),
                ):
                    raise DockerFailure(DockerCode.OPERATION_FAILED, "file_broker")
                if cfg.read_only and (created or cfg.project_read):
                    # The writable container is only used to seed volume metadata.
                    # The final read-only root filesystem reuses those volumes.
                    container.remove(force=True)
                    container = None
                    if session is not None:
                        session.agent_id = session.agent_network_id = None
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
                if project_volume_created:
                    with suppress(Exception):
                        self._remove_project_volume(cfg.session_id)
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
            if session.managed_proxy:
                assert session.subnet is not None
                create["environment"] = agent_proxy_environment(
                    egress_address(session.subnet), image
                )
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

    def _credential_ownership(self, container: Any, directory: Path, *, uid: int = 10001) -> None:
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as tar:
            for name in ("token", "config.json"):
                data = (directory / name).read_bytes()
                entry = tarfile.TarInfo(name)
                entry.uid, entry.gid, entry.mode, entry.size = uid, uid, 0o600, len(data)
                tar.addfile(entry, io.BytesIO(data))
        if not container.put_archive("/sa-secrets", archive.getvalue()):
            raise DockerFailure(DockerCode.OPERATION_FAILED, "credentials")

    @staticmethod
    def _project_archive(parts: tuple[str, ...], data: bytes | None = None) -> bytes:
        archive = io.BytesIO()
        directories = parts if data is None else parts[:-1]
        with tarfile.open(fileobj=archive, mode="w") as tar:
            for depth in range(1, len(directories) + 1):
                directory = tarfile.TarInfo("/".join(directories[:depth]))
                directory.type, directory.mode = tarfile.DIRTYPE, 0o555
                tar.addfile(directory)
            if data is not None:
                entry = tarfile.TarInfo("/".join(parts))
                entry.mode, entry.size = 0o444, len(data)
                tar.addfile(entry, io.BytesIO(data))
        return archive.getvalue()

    def copy_project_file(self, container_id: str, name: str, data: bytes) -> None:
        from supervisor.project_paths import relative_parts

        parts = relative_parts(name)
        with self._lock, operation("file_broker"):
            record = self._records.get(container_id)
            if record is None or record.removed or not record.config.project_read:
                raise DockerFailure(DockerCode.PERMISSION_DENIED, "file_broker")
            container = self._get(container_id)
            if container.status != "running" or not container.put_archive(
                "/host", self._project_archive(parts, data)
            ):
                raise DockerFailure(DockerCode.OPERATION_FAILED, "file_broker")

    def read_workspace_file(
        self, container_id: str, path: str, limit: int, deadline: float
    ) -> WorkspaceFile:
        parts = workspace_parts(path)
        with self._lock, operation("file_broker"):
            record = self._records.get(container_id)
            if record is None or record.removed or not record.config.project_read:
                raise DockerFailure(DockerCode.PERMISSION_DENIED, "file_broker")
            container = self._get(container_id)
            if container.status != "running" or monotonic() >= deadline:
                raise DockerFailure(DockerCode.CONFLICT, "file_broker")
            api = self.client.api
            url = api._url("/containers/{0}/archive", container_id)
            container.pause()
            try:
                # The workload cannot switch a parent to a link between the
                # no-follow metadata checks and the archive request.
                for index in range(len(parts) + 1):
                    entry = "/".join(("", "workspace", *parts[:index]))
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    with api.head(url, params={"path": entry}, timeout=remaining) as response:
                        api._raise_for_status(response)
                        header = response.headers["X-Docker-Container-Path-Stat"]
                    info = json.loads(base64.b64decode(header, validate=True))
                    # Docker reports Go os.FileMode, whose directory bit is 31.
                    directory = index < len(parts)
                    mode = info["mode"]
                    if info["linkTarget"] or mode & ~0o777 != (1 << 31 if directory else 0):
                        raise ValueError("Unexpected workspace entry type")
                    if not directory and not 0 <= info["size"] <= limit:
                        raise ValueError("Workspace file exceeds limit")
                bits, _ = container.get_archive(path, chunk_size=64 * 1024)
                with closing(bits):
                    result = read_archive(bits, parts[-1], limit, deadline)
                token = (record.directory / "token").read_bytes().strip()
                if token and token in result.data:
                    raise ValueError("Workspace file contains the runtime credential")
                return result
            finally:
                container.unpause()

    def _remove_project_volume(self, session: UUID) -> None:
        with suppress(docker.errors.NotFound):
            volume = self.client.volumes.get(f"sa-files-{session}")
            labels = volume.attrs.get("Labels") or {}
            if (
                self._orphan_session(labels, set()) == session
                and labels.get("sa.project_read") == "1"
            ):
                volume.remove()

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

    def agent_relay_authority(self, container_id: str) -> str:
        with self._lock:
            session = self._network_for_agent(container_id)
            assert session is not None and session.spec.extra_hosts and session.subnet is not None
            return relay_authority(egress_address(session.subnet))

    def _network_for_agent(self, container_id: str) -> _SessionNetwork | None:
        record = self._records.get(container_id)
        return self._session_networks.get(record.config.session_id) if record is not None else None

    def _start_network_agent(self, container_id: str) -> None:
        container = self._get(container_id)
        if container.status != "running":
            container.start()
            self._records[container_id].ready = False

    def resume(self, container_id: str, *, egress: EgressSpec | None = None) -> None:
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
            if egress is not None:
                session.spec = egress
            try:
                self._create_session_network(session)
                if session.managed_proxy:
                    self._prepare_managed_egress(session)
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
            if (
                session.project_volume_created
                and session.agent_id is None
                and self._try_cleanup(
                    failures,
                    "remove_project_volume",
                    self._remove_project_volume,
                    session.session_id,
                )
            ):
                session.project_volume_created = False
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
                    session.project_volume_created,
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
                if record.config.project_read:
                    self._remove_project_volume(record.config.session_id)
                return
            self._get(container_id).remove(force=force)
            if record is not None:
                record.removed = True
                if record.config.project_read:
                    self._remove_project_volume(record.config.session_id)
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

    def local_image_digest(self, image: str) -> str:
        with self._lock, operation("inspect_agent_image"):
            return str(self.client.images.get(image).id)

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
                preflight = labels.get("sa.role") == "preflight" and container.name in {
                    f"sa-preflight-{session.hex[:16]}-control",
                    f"sa-preflight-{session.hex[:16]}-isolated",
                }
                if not (agent or egress or preflight):
                    continue
                if self._try_cleanup(
                    failures, "remove_orphan_container", container.remove, force=True
                ):
                    removed.append(str(container.id))
                if not agent:
                    continue
                if labels.get("sa.project_read") == "1":
                    self._try_cleanup(
                        failures,
                        "remove_orphan_project_volume",
                        self._remove_project_volume,
                        session,
                    )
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
                if session is not None and (
                    network.name == session_network_name(session)
                    or (
                        labels.get("sa.role") == "preflight"
                        and network.name == f"sa-preflight-{session.hex[:16]}"
                    )
                ):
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
                    failures.extend(self._teardown_network(session, retain=retain))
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
            if failures:
                raise failures[0]
