"""Static image and local process checks without Docker."""

import asyncio
import os
import re
import subprocess
import sys
from pathlib import Path
from uuid import UUID

import pytest

from egress.__main__ import StartupError, configure, serve
from infra.dev.build_sa_egress import DOCKERFILE, ROOT, WHEEL_NAME, locked_wheel, stage_context

SESSION = UUID("00000000-0000-4000-8000-000000000001")
TOKEN = "a" * 43


def test_image_pins_hash_copies_and_healthcheck() -> None:
    source = DOCKERFILE.read_text()
    assert re.findall(r"^FROM (.*)$", source, re.M) == [
        "alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
    ]
    assert ":latest" not in source
    assert re.findall(r"^USER (.*)$", source, re.M) == ["10001:10001"]
    assert re.findall(r"^COPY (.*)$", source, re.M) == ["egress/ /opt/sa-egress/egress/"]
    url, digest = locked_wheel()
    assert url.endswith("/" + WHEEL_NAME)
    assert digest.removeprefix("sha256:") in source and f"source={WHEEL_NAME}" in source
    assert "sha256sum -c" in source
    assert re.findall(r"apk add --no-cache (\S+)", source) == ["python3"]
    assert not re.search(r"(?im)^\s*(ADD|ARG)\b|token|secret|\.git|pip install", source)
    assert "HEALTHCHECK" in source and "busybox netstat -lnt" in source
    assert "${SA_EGRESS_BIND_IP}:3128" in source and "$4 == addr" in source
    assert " nc " not in source and "curl" not in source
    assert 'ENTRYPOINT ["python3", "-m", "egress"]' in source


def test_build_staging_rejects_tampered_dependency(tmp_path: Path) -> None:
    supplied = tmp_path / "invalid.whl"
    supplied.write_bytes(b"not the locked wheel")
    context = tmp_path / "context"
    context.mkdir()
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        stage_context(context, supplied)
    assert list(context.iterdir()) == []


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    path = tmp_path / "token"
    path.write_text(TOKEN)
    return {
        "SA_EGRESS_BIND_IP": "127.0.0.1",
        "SA_EGRESS_SESSION_ID": str(SESSION),
        "SA_EGRESS_TOKEN_FILE": str(path),
        "SA_EGRESS_CHANNEL_URL": f"ws://localhost:1/sessions/{SESSION}/egress",
    }


def test_entrypoint_validates_required_settings_and_relay(env: dict[str, str]) -> None:
    services = configure(env)
    assert services.proxy.settings.session_id == SESSION
    assert services.relay is None
    for name in env:
        with pytest.raises(StartupError, match=name):
            configure({key: value for key, value in env.items() if key != name})
    desktop = env | {"SA_RELAY_UPSTREAM_HOST": "host.docker.internal"}
    with pytest.raises(StartupError, match="SA_RELAY_UPSTREAM_PORT"):
        configure(desktop)
    relay = configure(desktop | {"SA_RELAY_UPSTREAM_PORT": "12345"}).relay
    assert relay is not None and relay.settings.upstream_port == 12345
    with pytest.raises(StartupError, match="SA_EGRESS_PROXY_PORT"):
        configure(env | {"SA_EGRESS_PROXY_PORT": "8999"})
    with pytest.raises(StartupError, match="SA_EGRESS_CHANNEL_URL"):
        configure(env | {"SA_EGRESS_CHANNEL_URL": "not a channel URL"})


def test_entrypoint_reports_missing_settings_and_keeps_bad_values_private(
    env: dict[str, str],
) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "egress"],
        cwd=ROOT,
        env={key: val for key, val in os.environ.items() if not key.startswith("SA_EGRESS_")},
        capture_output=True,
        check=False,
        timeout=5,
    )
    assert result.returncode == 1 and b"Missing settings: SA_EGRESS_BIND_IP" in result.stderr
    result = subprocess.run(
        [sys.executable, "-m", "egress"],
        cwd=ROOT,
        env=env | {"SA_EGRESS_SESSION_ID": "trusted-value-must-not-leak"},
        capture_output=True,
        check=False,
        timeout=5,
    )
    assert result.returncode == 1 and b"Invalid proxy settings" in result.stderr
    assert (
        b"trusted-value-must-not-leak" not in result.stderr and TOKEN.encode() not in result.stderr
    )


@pytest.mark.anyio
@pytest.mark.parametrize("component", ["proxy", "relay"])
async def test_entrypoint_exits_when_a_listener_stops(env: dict[str, str], component: str) -> None:
    services = configure(
        env | {"SA_RELAY_UPSTREAM_HOST": "localhost", "SA_RELAY_UPSTREAM_PORT": "1"}
    )
    # Use OS-assigned ports to keep the test independent of machine port usage.
    object.__setattr__(services.proxy.settings, "port", 0)
    assert services.relay is not None
    object.__setattr__(services.relay.settings, "port", 0)
    server = services.proxy if component == "proxy" else services.relay
    running = asyncio.create_task(serve(services, asyncio.Event()))
    try:
        async with asyncio.timeout(3):
            while services.relay._server is None or not services.relay._server.is_serving():
                if running.done():
                    running.result()
                await asyncio.sleep(0.001)
        await server.close()
        with pytest.raises(StartupError, match=f"{component} listener stopped unexpectedly"):
            await asyncio.wait_for(running, 3)
    finally:
        if not running.done():
            running.cancel()
        await asyncio.gather(running, return_exceptions=True)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
