"""Session network and proxy launch values without Docker."""

from ipaddress import IPv4Address, IPv4Network
from uuid import UUID

import pytest
from supervisor.egress_contract import (
    CHANNEL_RELAY_PORT,
    EGRESS_OUT_NETWORK,
    GUEST_WORKSPACE,
    PROXY_MESSAGE_MAX_BYTES,
    PROXY_SUBPROTOCOL,
    agent_proxy_environment,
    egress_address,
    proxy_environment,
    proxy_url,
    session_network_labels,
    session_network_name,
    session_subnet,
)


def test_network_identity() -> None:
    session_id = UUID("01234567-89ab-cdef-0123-456789abcdef")
    assert session_network_name(session_id) == "sa-net-0123456789abcdef"
    assert session_network_labels(session_id) == {
        "sa.managed": "1",
        "sa.session": "01234567-89ab-cdef-0123-456789abcdef",
    }
    assert EGRESS_OUT_NETWORK == "sa-egress-out"


def test_session_subnets_and_egress_addresses() -> None:
    pool = IPv4Network("10.23.5.0/24")
    first = session_subnet(pool, 0)
    second = session_subnet(pool, 1)
    last = session_subnet(pool, 15)

    assert first == IPv4Network("10.23.5.0/28")
    assert second == IPv4Network("10.23.5.16/28")
    assert last == IPv4Network("10.23.5.240/28")
    assert session_subnet(pool, 1) == second
    assert session_subnet(last, 0) == last
    assert egress_address(first) == IPv4Address("10.23.5.2")
    assert egress_address(second) == IPv4Address("10.23.5.18")
    assert egress_address(last) == IPv4Address("10.23.5.242")


@pytest.mark.parametrize(
    ("pool", "slot"), [("10.23.5.0/24", -1), ("10.23.5.0/24", 16), ("10.23.5.0/29", 0)]
)
def test_session_subnet_rejects_invalid_slots_and_pools(pool: str, slot: int) -> None:
    with pytest.raises(ValueError):
        session_subnet(IPv4Network(pool), slot)


def test_egress_address_requires_a_session_subnet() -> None:
    with pytest.raises(ValueError, match="/28 session subnet"):
        egress_address(IPv4Network("10.23.5.0/30"))


def test_proxy_launch_settings() -> None:
    address = IPv4Address("10.23.5.18")
    url = "http://10.23.5.18:3128"
    assert proxy_url(address) == url
    assert proxy_environment(address) == {
        "HTTP_PROXY": url,
        "HTTPS_PROXY": url,
        "http_proxy": url,
        "https_proxy": url,
        "NO_PROXY": "",
        "no_proxy": "",
    }
    assert CHANNEL_RELAY_PORT == 8765
    assert PROXY_SUBPROTOCOL == "sa.egress.v1"
    assert PROXY_MESSAGE_MAX_BYTES == 4096


def test_blocked_networks_value() -> None:
    from ipaddress import IPv6Address

    from supervisor.egress_contract import blocked_networks_value

    session = IPv4Network("10.213.6.0/28")
    outbound = IPv4Network("172.18.0.0/16")
    assert blocked_networks_value(session, outbound, IPv4Address("8.8.8.8")) == (
        "10.213.6.0/28,172.18.0.0/16,8.8.8.8/32"
    )
    assert blocked_networks_value(session, outbound, IPv6Address("2001:db8::1")).endswith(
        "2001:db8::1/128"
    )
    assert blocked_networks_value(session, session, IPv6Address("::ffff:8.8.8.8")) == (
        "10.213.6.0/28,8.8.8.8/32"
    )


@pytest.mark.parametrize(
    ("image", "extra"),
    [
        ("saw/build-tools:1.0.0", {}),
        (
            "saw/ubuntu-python:1.0.0",
            {
                "PIP_PROXY": "http://10.23.5.2:3128",
                "PIP_CACHE_DIR": "/tmp/sa-pip-cache",
            },
        ),
        (
            "saw/node:1.0.0",
            {
                "npm_config_proxy": "http://10.23.5.2:3128",
                "npm_config_https_proxy": "http://10.23.5.2:3128",
                "npm_config_cache": "/tmp/sa-npm-cache",
            },
        ),
    ],
)
def test_catalog_proxy_environment(image: str, extra: dict[str, str]) -> None:
    address = IPv4Address("10.23.5.2")
    assert agent_proxy_environment(address, image) == proxy_environment(address) | extra | {
        "SA_MANAGED_EGRESS_PROXY": "1",
        "SA_MANAGED_EXEC_ROOT": GUEST_WORKSPACE,
    }
