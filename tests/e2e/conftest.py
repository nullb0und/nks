"""Shared fixtures for the end-to-end suite.

Docker-dependent tests are marked `docker` and excluded from the default run
(`addopts = "-m 'not docker'"` in the root pyproject); run them explicitly with
`pytest -m docker` — `just e2e`. They run on Linux only for now (README §10).
"""

import shutil
import subprocess

import pytest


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
