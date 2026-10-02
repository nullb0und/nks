"""Programmatic Docker harness for the sandbox test images.

Python counterpart of ``infra/dev/run-hardened.sh``: starts containers from
the test images with the hardened flag set that SA-3/SA-4 build on (fixed
agent uid, all capabilities dropped, no-new-privileges, resource limits,
read-only rootfs plus a writable /tmp) and execs commands inside them.

Every container started through :class:`DockerHarness` — and every container
started via ``run-hardened.sh`` — carries the ``sa.test=1`` label. Cleanup is
unconditional and label-based: labelled containers are removed when a pytest
session starts (orphans left by aborted runs) and when it ends.

Smoke tests: ``tests/harness/test_docker_smoke.py`` (``just test-docker``).
"""

import shutil
import subprocess
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any

import docker
import pytest

LABEL = "sa.test"
LABEL_VALUE = "1"
LABEL_FILTER = f"{LABEL}={LABEL_VALUE}"

DEFAULT_IMAGE = "sa-test-ubuntu"
# Keeps the container alive after `containers.run` so exec() can run inside it.
DEFAULT_COMMAND: list[str] = ["sleep", "infinity"]

# Mirrors infra/dev/run-hardened.sh — keep the two in sync.
HARDENED_DEFAULTS: dict[str, Any] = {
    "user": "10001:10001",
    "cap_drop": ["ALL"],
    "security_opt": ["no-new-privileges"],
    "pids_limit": 256,
    "mem_limit": "1g",
    "nano_cpus": 1_000_000_000,  # --cpus 1
    "read_only": True,
    "tmpfs": {"/tmp": ""},
}


@dataclass(frozen=True)
class ExecResult:
    """Outcome of one command executed inside a container."""

    stdout: str
    stderr: str
    exit_code: int


def new_client() -> Any:
    """Build a Docker SDK client from the environment (DOCKER_HOST, ...)."""
    return docker.from_env()


class DockerHarness:
    """Start hardened test containers, run commands, clean up by label."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def start_container(
        self,
        image: str = DEFAULT_IMAGE,
        *,
        command: Sequence[str] | None = None,
        labels: dict[str, str] | None = None,
        name: str | None = None,
        **overrides: Any,
    ) -> Any:
        """Run ``image`` detached with the hardened defaults.

        Keyword overrides are forwarded to the docker SDK's
        ``containers.run()``, so SA-3/SA-4 can relax or extend any flag.
        """
        run_kwargs: dict[str, Any] = {
            **HARDENED_DEFAULTS,
            "detach": True,
            "command": list(command if command is not None else DEFAULT_COMMAND),
            "labels": {LABEL: LABEL_VALUE, **(labels or {})},
        }
        if name is not None:
            run_kwargs["name"] = name
        run_kwargs.update(overrides)
        try:
            container = self._client.containers.run(image, **run_kwargs)
        except docker.errors.ImageNotFound as err:
            raise RuntimeError(
                f"Test image {image!r} not found; build it with "
                "infra/dev/build-images.sh (or build-images.ps1)"
            ) from err
        _wait_running(container)
        return container

    def exec(self, container: Any, cmd: Sequence[str] | str, **exec_kwargs: Any) -> ExecResult:
        """Run ``cmd`` inside ``container``; return stdout, stderr, exit code."""
        exit_code, output = container.exec_run(cmd, demux=True, **exec_kwargs)
        stdout, stderr = output if output is not None else (None, None)
        return ExecResult(_decode(stdout), _decode(stderr), int(exit_code))

    def labeled_containers(self) -> list[Any]:
        """All containers carrying the ``sa.test=1`` label, running or not."""
        return list(self._client.containers.list(all=True, filters={"label": LABEL_FILTER}))

    def cleanup_labeled(self) -> list[str]:
        """Force-remove every ``sa.test=1`` container; returns removed names."""
        removed: list[str] = []
        for container in self.labeled_containers():
            removed.append(container.name)
            container.remove(force=True)
        return removed


def _wait_running(container: Any, timeout: float = 10.0) -> None:
    """Block until the container reports ``running``.

    ``containers.run(detach=True)`` can return while the entrypoint is still
    coming up; exec-ing into such a container fails with a 409 conflict.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        container.reload()
        if container.status == "running":
            return
        if container.status in ("exited", "dead"):
            logs = container.logs().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"Container {container.name!r} exited immediately "
                f"(status={container.status}); logs:\n{logs}"
            )
        time.sleep(0.05)
    raise TimeoutError(f"Container {container.name!r} not running after {timeout:.0f}s")


def _decode(raw: bytes | None) -> str:
    if raw is None:
        return ""
    return raw.decode("utf-8", errors="replace")


def _docker_daemon_reachable() -> bool:
    docker_cli = shutil.which("docker")
    if docker_cli is None:
        return False
    result = subprocess.run(
        [docker_cli, "version", "--format", "{{.Server.Version}}"],
        capture_output=True,
        check=False,
        timeout=30,
    )
    return result.returncode == 0


@pytest.fixture(scope="session")
def docker_available() -> bool:
    """Skip the requesting tests when Docker is missing or unreachable."""
    if not _docker_daemon_reachable():
        pytest.skip("Docker daemon not reachable; skipping Docker-dependent tests")
    return True


@pytest.fixture(scope="session")
def docker_client(docker_available: bool) -> Iterator[Any]:
    """Docker SDK client for the session; closed afterwards."""
    client = new_client()
    yield client
    client.close()


@pytest.fixture(scope="session")
def docker_harness(docker_client: Any) -> Iterator[DockerHarness]:
    """Harness that removes ``sa.test=1`` containers before and after the session."""
    harness = DockerHarness(docker_client)
    harness.cleanup_labeled()  # orphans from aborted runs
    yield harness
    harness.cleanup_labeled()
