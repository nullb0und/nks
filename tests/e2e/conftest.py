"""Shared fixtures for the end-to-end suite.

Docker-dependent tests are marked `docker` and excluded from the default run
(`addopts = "-m 'not docker'"` in the root pyproject); run them explicitly with
`pytest -m docker` — `just e2e`. They run on Linux only for now (README §10).
"""

import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from docker_fixture import docker_client as docker_client
from docker_fixture import docker_harness as docker_harness
from e2e.managed_runtime import ManagedRuntime, managed_server


def _docker_daemon_reachable() -> bool:
    docker = shutil.which("docker")
    if docker is None:
        return False
    result = subprocess.run(
        [docker, "version", "--format", "{{.Server.Version}}"],
        capture_output=True,
        check=False,
        timeout=30,
    )
    return result.returncode == 0


@pytest.fixture(scope="session")
def docker_available() -> bool:
    """Assert Docker is usable; skip the requesting test when it is not."""
    if not _docker_daemon_reachable():
        pytest.skip("Docker daemon not reachable; skipping Docker-dependent tests")
    return True


@pytest.fixture
def managed_runtime(tmp_path: Path, docker_client: Any) -> Iterator[ManagedRuntime]:
    configured = os.environ.get("SA_AGENT_BINARY")
    assert configured, "Set SA_AGENT_BINARY to the static musl release artifact"
    binary = Path(configured).resolve()
    assert binary.is_file(), "Static runtime artifact missing"
    with managed_server(binary, tmp_path, docker_client) as rig:
        yield rig
