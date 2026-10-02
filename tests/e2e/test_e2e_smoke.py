"""Skeleton e2e tests: verify the harness and Docker reachability."""

import pytest


@pytest.mark.docker
def test_docker_daemon_reachable(docker_available: bool) -> None:
    assert docker_available
