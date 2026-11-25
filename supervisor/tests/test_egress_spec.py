from functools import partial
from ipaddress import IPv4Address
from pathlib import Path
from uuid import UUID

import pytest
from docker.types import HostConfig
from supervisor.egress_spec import build_egress_spec

SESSION = UUID("00000000-0000-4000-8000-000000000001")
IMAGE_ID = "sha256:" + "1" * 64


def test_production_spec_inputs_and_hardening(tmp_path: Path) -> None:
    token, sock = tmp_path / "token", tmp_path / "channel.sock"
    url = f"ws://localhost/sessions/{SESSION}/egress"
    spec = build_egress_spec(
        image="sa-egress:1.0.0",
        expected_image_id=IMAGE_ID,
        user="1234:5678",
        bind_ip=IPv4Address("10.213.0.2"),
        session_id=SESSION,
        token_path=token,
        channel_url=url,
        socket_path=sock,
        blocked_networks="10.213.0.0/28",
    )
    assert (spec.image, spec.expected_image_id, spec.user) == (
        "sa-egress:1.0.0",
        IMAGE_ID,
        "1234:5678",
    )
    assert not spec.command and spec.healthcheck is None
    assert spec.environment == {
        "SA_EGRESS_BIND_IP": "10.213.0.2",
        "SA_EGRESS_SESSION_ID": str(SESSION),
        "SA_EGRESS_TOKEN_FILE": "/run/sa-egress/token",
        "SA_EGRESS_SOCKET_PATH": "/run/sa-egress/channel.sock",
        "SA_EGRESS_CHANNEL_URL": url,
        "SA_EGRESS_BLOCKED_NETWORKS": "10.213.0.0/28",
    }
    assert spec.binds == {
        str(token): {"bind": "/run/sa-egress/token", "mode": "ro"},
        str(sock): {"bind": "/run/sa-egress/channel.sock", "mode": "ro"},
    }
    assert spec.read_only and spec.init
    assert spec.tmpfs == {"/tmp": "size=16m,mode=1777,nosuid,nodev,noexec"}
    assert spec.cap_drop == ("ALL",)
    assert spec.security_opt == ("no-new-privileges:true",)
    assert spec.pids_limit == 64
    assert spec.mem_limit == 128 * 1024 * 1024
    assert spec.nano_cpus == 500_000_000
    assert spec.restart_policy == {"Name": "no"}
    host = HostConfig(
        version="1.45",
        network_mode="sa-net-example",
        read_only=spec.read_only,
        binds=spec.binds,
        tmpfs=spec.tmpfs,
        cap_drop=list(spec.cap_drop),
        security_opt=list(spec.security_opt),
        pids_limit=spec.pids_limit,
        mem_limit=spec.mem_limit,
        memswap_limit=spec.mem_limit,
        nano_cpus=spec.nano_cpus,
        restart_policy=spec.restart_policy,
        init=spec.init,
    )
    assert host["ReadonlyRootfs"] and host["Init"]
    assert host["Memory"] == host["MemorySwap"] == 128 * 1024 * 1024
    assert host["NanoCpus"] == 500_000_000
    assert not host.get("PortBindings") and not host.get("PublishAllPorts")
    assert not token.exists() and not sock.exists()  # The builder makes no files.


def test_production_spec_desktop_relay_and_non_root(tmp_path: Path) -> None:
    build = partial(
        build_egress_spec,
        image="sa-egress:1.0.0",
        expected_image_id=IMAGE_ID,
        bind_ip=IPv4Address("10.213.0.2"),
        session_id=SESSION,
        token_path=tmp_path / "token",
        channel_url=f"ws://host.docker.internal:8000/sessions/{SESSION}/egress",
        relay_target=("host.docker.internal", 8001),
    )
    spec = build(user="10001:10001")
    assert len(spec.binds) == 1 and "SA_EGRESS_SOCKET_PATH" not in spec.environment
    assert spec.environment["SA_RELAY_UPSTREAM_HOST"] == "host.docker.internal"
    assert spec.environment["SA_RELAY_UPSTREAM_PORT"] == "8001"
    with pytest.raises(ValueError, match="non-root"):
        build(user="0:0")
