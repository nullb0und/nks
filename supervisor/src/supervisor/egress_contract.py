"""Pure launch values shared by the supervisor and egress integration."""

from ipaddress import IPv4Address, IPv4Network, IPv6Address
from uuid import UUID

PROXY_PORT = 3128
CHANNEL_RELAY_PORT = 8765
DESKTOP_HOST = "host.docker.internal"
EGRESS_OUT_NETWORK = "sa-egress-out"
GUEST_WORKSPACE = "/workspace"
SESSION_PREFIX_LENGTH = 28
PROXY_SUBPROTOCOL = "sa.egress.v1"
PROXY_MESSAGE_MAX_BYTES = 4096


def blocked_networks_value(
    session_subnet: IPv4Network,
    outbound_subnet: IPv4Network,
    host_gateway: IPv4Address | IPv6Address,
) -> str:
    """Format trusted launch inputs for SA_EGRESS_BLOCKED_NETWORKS."""
    gateway = f"{host_gateway}/{host_gateway.max_prefixlen}"
    if isinstance(host_gateway, IPv6Address) and host_gateway.ipv4_mapped is not None:
        gateway = str(IPv4Network((host_gateway.ipv4_mapped, 32)))
    return ",".join(dict.fromkeys((str(session_subnet), str(outbound_subnet), gateway)))


def session_network_name(session_id: UUID) -> str:
    return f"sa-net-{session_id.hex[:16]}"


def session_network_labels(session_id: UUID) -> dict[str, str]:
    return {"sa.managed": "1", "sa.session": str(session_id)}


def session_subnet(pool: IPv4Network, slot: int) -> IPv4Network:
    """Derive a /28 from an allocator-selected slot in a configured IPv4 pool."""
    if pool.prefixlen > SESSION_PREFIX_LENGTH:
        raise ValueError("Pool cannot fit a session subnet")
    if not 0 <= slot < 1 << (SESSION_PREFIX_LENGTH - pool.prefixlen):
        raise ValueError("Session subnet slot is outside the pool")
    subnet_size = 1 << (pool.max_prefixlen - SESSION_PREFIX_LENGTH)
    return IPv4Network((pool.network_address + slot * subnet_size, SESSION_PREFIX_LENGTH))


def egress_address(subnet: IPv4Network) -> IPv4Address:
    if subnet.prefixlen != SESSION_PREFIX_LENGTH:
        raise ValueError("Expected a /28 session subnet")
    return subnet.network_address + 2


def proxy_url(address: IPv4Address) -> str:
    return f"http://{address}:{PROXY_PORT}"


def proxy_environment(address: IPv4Address) -> dict[str, str]:
    url = proxy_url(address)
    return {
        "HTTP_PROXY": url,
        "HTTPS_PROXY": url,
        "http_proxy": url,
        "https_proxy": url,
        "NO_PROXY": "",
        "no_proxy": "",
    }


def agent_proxy_environment(address: IPv4Address, image: str) -> dict[str, str]:
    """Configure only the approved manager tools shipped by each catalog image."""
    env = proxy_environment(address) | {
        "SA_MANAGED_EGRESS_PROXY": "1",
        "SA_MANAGED_EXEC_ROOT": GUEST_WORKSPACE,
    }
    name = image.rsplit("/", 1)[-1].split("@", 1)[0].split(":", 1)[0]
    if name == "ubuntu-python":
        env |= {"PIP_PROXY": proxy_url(address), "PIP_CACHE_DIR": "/tmp/sa-pip-cache"}
    elif name == "node":
        env |= {
            "npm_config_proxy": proxy_url(address),
            "npm_config_https_proxy": proxy_url(address),
            "npm_config_cache": "/tmp/sa-npm-cache",
        }
    return env


def relay_authority(address: IPv4Address) -> str:
    return f"{address}:{CHANNEL_RELAY_PORT}"
