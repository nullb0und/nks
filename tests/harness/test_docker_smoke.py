"""Smoke tests for the Docker harness (tests/harness/docker_fixture.py).

Start hardened containers from both test images and assert the harness flags
took effect: the agent uid is 10001, the rootfs is read-only with a writable
/tmp, Python exists in both images, and every ``sa.test=1``-labelled container
is removed again. Run with ``just test-docker`` (``pytest -m docker``).
"""

import pytest
from docker_fixture import DockerHarness

IMAGES = ["sa-test-ubuntu", "sa-test-alpine"]

pytestmark = pytest.mark.docker


@pytest.mark.parametrize("image", IMAGES)
def test_hardened_container_runs_as_agent_uid_and_lists_root(
    docker_harness: DockerHarness, image: str
) -> None:
    container = docker_harness.start_container(image=image)
    try:
        identity = docker_harness.exec(container, ["id"])
        assert identity.exit_code == 0
        assert "uid=10001(sa)" in identity.stdout
        assert "gid=10001(sa)" in identity.stdout

        python = docker_harness.exec(container, ["python3", "--version"])
        assert python.exit_code == 0
        assert "Python 3" in python.stdout + python.stderr

        listing = docker_harness.exec(container, ["ls", "/"])
        assert listing.exit_code == 0
        for expected in ("bin", "etc", "tmp", "usr"):
            assert expected in listing.stdout.split()
    finally:
        container.remove(force=True)


@pytest.mark.parametrize("image", IMAGES)
def test_hardened_flags_read_only_rootfs_with_writable_tmp(
    docker_harness: DockerHarness, image: str
) -> None:
    container = docker_harness.start_container(image=image)
    try:
        tmp_write = docker_harness.exec(container, ["sh", "-c", "touch /tmp/probe && echo ok"])
        assert tmp_write.exit_code == 0
        assert tmp_write.stdout.strip() == "ok"

        # /home/sa is owned by uid 10001, so this only fails if --read-only is on.
        root_write = docker_harness.exec(container, ["sh", "-c", "touch /home/sa/probe"])
        assert root_write.exit_code != 0
        assert "read-only file system" in root_write.stderr.lower()
    finally:
        container.remove(force=True)


def test_cleanup_removes_all_labeled_containers(docker_harness: DockerHarness) -> None:
    started = {image: docker_harness.start_container(image=image) for image in IMAGES}
    names = {container.name for container in started.values()}
    assert names <= {container.name for container in docker_harness.labeled_containers()}

    removed = set(docker_harness.cleanup_labeled())
    assert names <= removed
    assert docker_harness.labeled_containers() == []
