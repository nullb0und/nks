"""Bounded outbound transport for future SA-19 adapters; no provider keys yet."""

from httpx2 import AsyncClient, Limits, Timeout

from gateway.config import Settings


def upstream_client(settings: Settings) -> AsyncClient:
    return AsyncClient(
        timeout=Timeout(settings.upstream_timeout_seconds, connect=5, pool=5),
        limits=Limits(max_connections=100, max_keepalive_connections=20),
        follow_redirects=False,
        trust_env=False,
    )
