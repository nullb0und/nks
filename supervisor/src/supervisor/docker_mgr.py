"""SA-11 Docker lifecycle with a closed configuration surface and safe UI errors."""

import io
import json
import os
import re
import sys
import tarfile
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from threading import RLock
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import docker
from docker.types import Mount, Ulimit
from requests.exceptions import RequestException

from supervisor.private_files import private_directory, private_file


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
}


class DockerFailure(RuntimeError):
    def __init__(self, code: DockerCode, operation: str) -> None:
        self.code, self.operation = code, operation
        super().__init__(MESSAGES[code])


def classify(error: Exception, operation: str) -> DockerFailure:
    # Classify raw daemon diagnostics without ever returning them to the UI/log.
    text = str(error).lower()
    status = getattr(error, "status_code", None)
    if "no space left" in text or "disk quota" in text:
        code = DockerCode.OUT_OF_DISK
    elif status in {401, 403} or "permission denied" in text or "access is denied" in text:
        code = DockerCode.PERMISSION_DENIED
    elif isinstance(error, docker.errors.ImageNotFound):
        code = DockerCode.IMAGE_MISSING
    elif isinstance(error, docker.errors.NotFound):
        code = DockerCode.NOT_FOUND
    elif status == 409:
        code = DockerCode.CONFLICT
    elif isinstance(error, (RequestException, OSError)) or not isinstance(
        error, docker.errors.APIError
    ):
        code = DockerCode.DAEMON_UNAVAILABLE
    else:
        code = DockerCode.OPERATION_FAILED
    return DockerFailure(code, operation)


@contextmanager
def operation(name: str) -> Iterator[None]:
    try:
        yield
    except (docker.errors.DockerException, RequestException, OSError) as error:
        raise classify(error, name) from None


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
    ) -> None:
        self.state_dir = state_dir.resolve()
        self._client = client
        self._lock = RLock()
        self._records: dict[str, _Record] = {}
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

    def _get(self, container_id: str) -> Any:
        container = self.client.containers.get(container_id)
        if not self._owned(container):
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

    def create(self, cfg: ContainerConfig) -> str:
        with self._lock, operation("create"):
            cfg.validate()
            self.ensure_image(cfg.image)
            private_directory(self.state_dir)
            directory = self.state_dir / str(cfg.session_id)
            directory.mkdir(mode=0o700)  # Never reuse stale tokens or mounts.
            private_directory(directory)
            labels = {
                "sa.managed": "1",
                "sa.session": str(cfg.session_id),
                "sa.fresh": str(int(cfg.fresh)),
            }
            if cfg.project_read:
                labels["sa.project_read"] = "1"
            volume_name = cfg.workspace or f"sa-workspace-{cfg.session_id}"
            created = False
            project_volume_created = False
            container = None
            try:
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
                    if (volume.attrs.get("Labels") or {}).get("sa.managed") != "1":
                        raise DockerFailure(DockerCode.PERMISSION_DENIED, "workspace")
                except docker.errors.NotFound:
                    self.client.volumes.create(name=volume_name, labels=labels)
                    created = True
                project_volume = f"sa-files-{cfg.session_id}"
                if cfg.project_read:
                    try:
                        self.client.volumes.get(project_volume)
                    except docker.errors.NotFound:
                        self.client.volumes.create(name=project_volume, labels=labels)
                        project_volume_created = True
                    else:
                        raise DockerFailure(DockerCode.CONFLICT, "file_broker")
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
                    read_only=False if created or cfg.project_read else cfg.read_only,
                    network_mode=cfg.network,
                    pid_mode="",
                    ipc_mode="private",
                    volumes=binds,
                    working_dir="/workspace",
                    extra_hosts={"host.docker.internal": "host-gateway"}
                    if sys.platform != "win32" and cfg.network != "none"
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
                    container = self.client.containers.create(cfg.image, **staging_args)
                    self._credential_ownership(container, directory)
                    container.remove(force=True)
                    container = None
                container = self.client.containers.create(cfg.image, **create_args)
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
                    create_args["read_only"] = True
                    container = self.client.containers.create(cfg.image, **create_args)
                self._records[container.id] = _Record(
                    replace(cfg, token=""), directory, volume_name, created
                )
                return str(container.id)
            except Exception:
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

    def _remove_project_volume(self, session: UUID) -> None:
        with suppress(docker.errors.NotFound):
            volume = self.client.volumes.get(f"sa-files-{session}")
            labels = volume.attrs.get("Labels") or {}
            if labels.get("sa.session") == str(session) and labels.get("sa.project_read") == "1":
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
            container = self._get(container_id)
            if container.status != "running":
                container.start()
                if container_id in self._records:
                    self._records[container_id].ready = False

    def stop(self, container_id: str, timeout: int = 10) -> None:
        if not 0 <= timeout <= 10:
            raise DockerFailure(DockerCode.INVALID_CONFIG, "stop")
        with self._lock, operation("stop"):
            record = self._records.get(container_id)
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
        removed = []
        with self._lock, operation("cleanup"):
            for container in self.client.containers.list(
                all=True, filters={"label": "sa.managed=1"}
            ):
                if not self._owned(container):
                    continue
                labels = container.labels
                session = UUID(labels["sa.session"])
                container.remove(force=True)
                if labels.get("sa.project_read") == "1":
                    self._remove_project_volume(session)
                removed.append(str(container.id))
                # Only remove fresh workspaces owned by this exact session.
                if labels.get("sa.fresh") == "1":
                    with suppress(docker.errors.NotFound):
                        volume = self.client.volumes.get(f"sa-workspace-{session}")
                        if (volume.attrs.get("Labels") or {}).get("sa.session") == str(session):
                            volume.remove()
                directory = self.state_dir / str(session)
                if directory.is_dir():
                    self._remove_files(directory)
        return removed

    def commit(self, container_id: str) -> None:
        raise DockerFailure(DockerCode.NOT_SUPPORTED, "commit")

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
