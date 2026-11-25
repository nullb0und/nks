"""Trusted launch settings for the proxy and the fixed-target relay."""

import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, IPv6Network, ip_network
from pathlib import Path
from uuid import UUID

Network = IPv4Network | IPv6Network
SESSION_POOL = IPv4Network("10.213.0.0/16")


def validate_bind(bind_ip: IPv4Address, port: int) -> None:
    if (
        not isinstance(bind_ip, IPv4Address)
        or bind_ip.is_unspecified
        or bind_ip.is_multicast
        or bind_ip == IPv4Address("255.255.255.255")
        or not 0 <= port <= 65535
    ):
        raise ValueError("Expected a specific IPv4 bind address and valid port")


@dataclass(frozen=True)
class ProxySettings:
    bind_ip: IPv4Address
    session_id: UUID
    token: str = field(repr=False)
    port: int = 3128
    max_connections: int = 64
    idle_timeout: float = 300
    max_duration: float = 3600
    upload_cap: int | None = None
    verdict_deadline: float = 5
    cache_ttl: float = 60
    request_timeout: float = 5
    hello_timeout: float = 5
    blocked_networks: tuple[Network, ...] = ()

    def __post_init__(self) -> None:
        validate_bind(self.bind_ip, self.port)
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", self.token):
            raise ValueError("Invalid egress token")
        for value in (
            self.idle_timeout,
            self.max_duration,
            self.verdict_deadline,
            self.cache_ttl,
            self.request_timeout,
            self.hello_timeout,
        ):
            if not math.isfinite(value) or value <= 0:
                raise ValueError("Egress time limits must be finite and positive")
        if self.max_connections < 1 or (self.upload_cap is not None and self.upload_cap < 0):
            raise ValueError("Invalid egress connection or upload limit")

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "ProxySettings":
        env = os.environ if environ is None else environ
        with Path(env["SA_EGRESS_TOKEN_FILE"]).open("rb") as stream:
            token_bytes = stream.read(259).removesuffix(b"\n").removesuffix(b"\r")
        if not re.fullmatch(rb"[A-Za-z0-9_-]{32,256}", token_bytes):
            raise ValueError("Invalid egress token file")
        cap = env.get("SA_EGRESS_UPLOAD_CAP_BYTES")
        return cls(
            bind_ip=IPv4Address(env["SA_EGRESS_BIND_IP"]),
            session_id=UUID(env["SA_EGRESS_SESSION_ID"]),
            token=token_bytes.decode("ascii"),
            port=int(env.get("SA_EGRESS_PROXY_PORT", "3128")),
            max_connections=int(env.get("SA_EGRESS_MAX_CONNECTIONS", "64")),
            idle_timeout=float(env.get("SA_EGRESS_IDLE_TIMEOUT", "300")),
            max_duration=float(env.get("SA_EGRESS_MAX_DURATION", "3600")),
            upload_cap=None if cap in (None, "") else int(cap),
            verdict_deadline=float(env.get("SA_EGRESS_VERDICT_DEADLINE", "5")),
            cache_ttl=float(env.get("SA_EGRESS_CACHE_TTL", "60")),
            request_timeout=float(env.get("SA_EGRESS_REQUEST_TIMEOUT", "5")),
            hello_timeout=float(env.get("SA_EGRESS_HELLO_TIMEOUT", "5")),
            blocked_networks=tuple(
                ip_network(entry.strip())
                for entry in env.get("SA_EGRESS_BLOCKED_NETWORKS", "").split(",")
                if entry.strip()
            ),
        )


@dataclass(frozen=True)
class RelaySettings:
    bind_ip: IPv4Address
    upstream_host: str
    upstream_port: int
    port: int = 8765
    max_connections: int = 4
    connect_timeout: float = 5

    def __post_init__(self) -> None:
        validate_bind(self.bind_ip, self.port)
        if (
            not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", self.upstream_host)
            or not 1 <= self.upstream_port <= 65535
            or self.max_connections < 1
            or not math.isfinite(self.connect_timeout)
            or self.connect_timeout <= 0
        ):
            raise ValueError("Invalid fixed relay target or limit")

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "RelaySettings":
        env = os.environ if environ is None else environ
        return cls(
            IPv4Address(env["SA_EGRESS_BIND_IP"]),
            env["SA_RELAY_UPSTREAM_HOST"],
            int(env["SA_RELAY_UPSTREAM_PORT"]),
        )
