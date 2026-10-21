"""Five unmodified images launched through SA-9 + production SA-11 + SA-12."""

import json

import pytest
from e2e.managed_runtime import ManagedRuntime
from e2e.runtime_fixture import AUTH, wait_stats

pytestmark = pytest.mark.docker
IMAGES = [
    "ubuntu:24.04",
    "alpine:3.22",
    "debian:12-slim",
    "python:3.12-slim",
    "gcr.io/distroless/static-debian12:nonroot",
]


@pytest.mark.parametrize("image", IMAGES)
@pytest.mark.parametrize("action", ["task", "stop", "signal"])
def test_static_runtime_in_unmodified_image(
    image: str, action: str, managed_runtime: ManagedRuntime, request: pytest.FixtureRequest
) -> None:
    rig = managed_runtime
    base, container_id, token = rig.create(image)
    elapsed = rig.start(base)
    request.node.user_properties.append(("start_to_ready_seconds", elapsed))
    assert elapsed < 3, "Warm container start-to-first-heartbeat exceeded 3 seconds"
    wait_stats(rig.client, base, 2)
    status = rig.client.get(base + "/container", headers=AUTH).json()
    assert status["ready"] is True
    if action == "signal":
        rig.manager.stop(container_id)
    elif action == "task":
        assert (
            rig.client.post(
                base + "/task", headers=AUTH, json={"content": "PRIVATE_PROMPT"}
            ).status_code
            == 202
        )
    else:
        assert rig.client.post(base + "/stop", headers=AUTH).status_code == 200
    assert rig.docker.containers.get(container_id).wait(timeout=8)["StatusCode"] == 0
    stdout = rig.manager.logs(container_id)
    assert token not in stdout and "PRIVATE_PROMPT" not in stdout
    assert json.loads(stdout.splitlines()[-1])["event"] == (
        "final_answer" if action == "task" else "session_stopped"
    )
    if action == "task":
        stats = rig.client.get(base + "/runtime", headers=AUTH).json()
        assert stats["model_requests"] == 2 and stats["tool_results"] == 1
