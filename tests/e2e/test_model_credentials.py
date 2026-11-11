"""Credential canaries must be absent from every guest-visible storage surface."""

import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

import pytest
from e2e.credential_scan import assert_absent, assert_image_absent
from e2e.managed_runtime import managed_server
from e2e.model_gateway import MockGateway
from e2e.runtime_fixture import AUTH

pytestmark = pytest.mark.docker


def test_gateway_and_provider_credentials_never_enter_guest(
    tmp_path: Path, docker_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = os.environ.get("SA_AGENT_BINARY")
    assert configured, "Set SA_AGENT_BINARY to the static musl artifact"
    gateway_token = "gateway-canary-" + secrets.token_hex(32)
    provider_key = "sk-ant-test-canary-" + secrets.token_hex(32)
    forbidden = [gateway_token.encode(), provider_key.encode()]
    monkeypatch.setenv("SAW_MODEL_DEV_TOKEN", gateway_token)
    monkeypatch.setenv("SAW_GATEWAY_CLAUDE_API_KEY", provider_key)
    monkeypatch.setenv("ANTHROPIC_API_KEY", provider_key)
    gateway = MockGateway(gateway_token, hang=True)
    with managed_server(
        Path(configured).resolve(), tmp_path, docker_client, model_proxy=gateway.proxy()
    ) as rig:
        base, container_id, _ = rig.create("ubuntu-python")
        rig.start(base)
        assert (
            rig.client.post(
                base + "/task", headers=AUTH, json={"content": "echo hello"}
            ).status_code
            == 202
        )
        deadline = time.monotonic() + 5
        while not gateway.requests and time.monotonic() < deadline:
            time.sleep(0.01)
        assert gateway.requests, "Real runtime never reached the gateway"
        container = docker_client.containers.get(container_id)
        container.reload()
        assert_absent([json.dumps(container.attrs["Config"]["Env"]).encode()], forbidden)
        result = container.exec_run(
            [
                "sh",
                "-c",
                'for f in /proc/[0-9]*/environ; do if [ -r "$f" ]; then cat "$f"; fi; done',
            ],
            user="0",
        )
        assert result.exit_code == 0
        assert_absent([result.output], forbidden)
        # Docker get_archive emits uncompressed tar data, including each mounted file.
        for mount in container.attrs["Mounts"]:
            if mount["Destination"] == "/run/sa/channel.sock":
                assert container.exec_run(["test", "-S", mount["Destination"]]).exit_code == 0
                continue  # A Unix socket has no stored file contents to archive.
            chunks, _ = container.get_archive(mount["Destination"])
            assert_absent(chunks, forbidden)
        assert_image_absent(container.image.save(named=True), forbidden)
        began = time.monotonic()
        assert rig.client.post(base + "/stop", headers=AUTH).status_code == 200
        assert gateway.streams[-1].closed, "Session stop left upstream work alive"
        assert time.monotonic() - began < 2
