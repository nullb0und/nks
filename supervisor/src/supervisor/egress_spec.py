"""Build the real image's isolated EgressSpec from trusted launch inputs."""

import re
from ipaddress import IPv4Address
from pathlib import Path
from uuid import UUID

from supervisor.docker_mgr import EGRESS_BIND_ENV, EgressSpec
from supervisor.egress_contract import DESKTOP_HOST

_TOKEN_MOUNT = "/run/sa-egress/token"
_SOCKET_MOUNT = "/run/sa-egress/channel.sock"


def build_egress_spec(
    *,
    image: str,
    expected_image_id: str,
    user: str,
    bind_ip: IPv4Address,
    session_id: UUID,
    token_path: Path,
    channel_url: str,
    socket_path: Path | None = None,
    relay_target: tuple[str, int] | None = None,
    blocked_networks: str = "",
) -> EgressSpec:
    """Describe the hardened container without touching Docker or the filesystem."""
    if not image or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_image_id):
        raise ValueError("Expected a local egress image reference and sha256 image ID")
    if not re.fullmatch(r"[1-9][0-9]*:[0-9]+", user):
        raise ValueError("Expected a non-root numeric egress uid:gid")
    if not token_path.is_absolute() or (socket_path is not None and not socket_path.is_absolute()):
        raise ValueError("Egress credential mounts must use absolute host paths")
    if socket_path == token_path:
        raise ValueError("The egress token and Unix socket require distinct host paths")
    if socket_path is not None and relay_target is not None:
        raise ValueError("A native Unix egress channel cannot enable the Desktop relay")

    env = {
        EGRESS_BIND_ENV: str(bind_ip),
        "SA_EGRESS_SESSION_ID": str(session_id),
        "SA_EGRESS_TOKEN_FILE": _TOKEN_MOUNT,
        "SA_EGRESS_CHANNEL_URL": channel_url,
        "SA_EGRESS_BLOCKED_NETWORKS": blocked_networks,
    }
    binds = {str(token_path): {"bind": _TOKEN_MOUNT, "mode": "ro"}}
    if socket_path is not None:
        env["SA_EGRESS_SOCKET_PATH"] = _SOCKET_MOUNT
        binds[str(socket_path)] = {"bind": _SOCKET_MOUNT, "mode": "ro"}
    extra_hosts = {}
    if relay_target is not None:
        host, port = relay_target
        if host != DESKTOP_HOST or not 1 <= port <= 65535:
            raise ValueError("Expected the fixed Desktop host and a valid session relay port")
        extra_hosts[DESKTOP_HOST] = "host-gateway"
        env |= {"SA_RELAY_UPSTREAM_HOST": host, "SA_RELAY_UPSTREAM_PORT": str(port)}

    return EgressSpec(
        image=image,
        expected_image_id=expected_image_id,
        command=(),
        environment=env,
        user=user,
        read_only=True,
        tmpfs={"/tmp": "size=16m,mode=1777,nosuid,nodev,noexec"},
        binds=binds,
        pids_limit=64,
        mem_limit=128 * 1024 * 1024,
        nano_cpus=500_000_000,
        restart_policy={"Name": "no"},
        init=True,
        extra_hosts=extra_hosts,
    )
