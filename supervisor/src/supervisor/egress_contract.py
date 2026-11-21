"""Pure launch values shared by the supervisor and egress integration."""

from ipaddress import IPv4Address, IPv4Network
from uuid import UUID

PROXY_PORT = 3128
CHANNEL_RELAY_PORT = 8765
EGRESS_OUT_NETWORK = "sa-egress-out"
SESSION_PREFIX_LENGTH = 28
PROXY_SUBPROTOCOL = "sa.egress.v1"
PROXY_MESSAGE_MAX_BYTES = 4096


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
