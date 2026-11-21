"""Resolve once, validate the full answer set, and select a numeric IPv4 peer."""

import asyncio
import re
import socket
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address
from typing import Protocol

from egress.settings import SESSION_POOL, Network

Answer = tuple[int, str]
DNS_NAME = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*",
    re.ASCII,
)
_NAT64 = IPv6Network("64:ff9b::/96")
_GLOBAL_V6 = IPv6Network("2000::/3")
# Fill special-use gaps in the Python 3.12 ipaddress tables. Do not accept
# transition or documentation space as an ordinary public IPv6 answer.
_SPECIAL_V6 = tuple(map(IPv6Network, ("2001::/23", "2002::/16", "3fff::/20")))
_GLOBAL_V6_EXCEPTIONS = tuple(
    map(
        IPv6Network,
        (
            "2001:1::1/128",
            "2001:1::2/128",
            "2001:1::3/128",
            "2001:3::/32",
            "2001:4:112::/48",
            "2001:20::/28",
            "2001:30::/28",
        ),
    )
)
_SPECIAL_V4 = IPv4Network("192.0.0.0/24")
_DEPRECATED_V4 = IPv4Network("192.88.99.0/24")
_GLOBAL_V4_EXCEPTIONS = {IPv4Address("192.0.0.9"), IPv4Address("192.0.0.10")}


class Resolver(Protocol):
    async def resolve(self, host: str) -> list[Answer]: ...


class SystemResolver:
    async def resolve(self, host: str) -> list[Answer]:
        results = await asyncio.get_running_loop().getaddrinfo(
            host,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
        return [(family, str(sockaddr[0])) for family, _, _, _, sockaddr in results]


def normalize_dns(host: str) -> str:
    host = host.lower().removesuffix(".")
    if len(host) > 253 or DNS_NAME.fullmatch(host) is None:
        raise ValueError("Invalid DNS name")
    return host


def select_address(answers: list[Answer], blocked: tuple[Network, ...]) -> IPv4Address | None:
    selected = None
    for family, value in answers:
        if "%" in value:
            return None
        try:
            address = ip_address(value)
        except ValueError:
            return None
        if family != (socket.AF_INET if address.version == 4 else socket.AF_INET6):
            return None
        if any(address in network for network in blocked):
            return None
        if isinstance(address, IPv6Address):
            embedded = address.ipv4_mapped
            if address in _NAT64:
                embedded = IPv4Address(int(address) & 0xFFFFFFFF)
            if embedded is not None:
                if not _global_v4(embedded, blocked):
                    return None
            elif (
                not address.is_global
                or address not in _GLOBAL_V6
                or any(address in net for net in _SPECIAL_V6)
            ) and not any(address in net for net in _GLOBAL_V6_EXCEPTIONS):
                return None
        else:
            if not _global_v4(address, blocked):
                return None
            if selected is None:
                selected = address
    return selected


def _global_v4(address: IPv4Address, blocked: tuple[Network, ...]) -> bool:
    return (
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and address not in SESSION_POOL
        and address not in _DEPRECATED_V4
        and (address not in _SPECIAL_V4 or address in _GLOBAL_V4_EXCEPTIONS)
        and not any(address in network for network in blocked)
    )
