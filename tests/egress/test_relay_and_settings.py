"""The Desktop relay has one configured upstream and no proxy protocol."""

import asyncio
from pathlib import Path

import pytest
from test_proxy import LOOPBACK, SESSION, SETTINGS, eof, listen, port_of, shut

from egress.relay import ChannelRelay
from egress.settings import ProxySettings, RelaySettings


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.mark.anyio
async def test_relay_forwards_to_fixed_target_and_preserves_half_close() -> None:
    destinations: list[bytes] = []

    async def decoy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        destinations.append(b"unexpected")

    async def fixed(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        destinations.append(await eof(reader))
        writer.write(b"channel response after client FIN")
        await writer.drain()

    async with listen(decoy) as decoy_port, listen(fixed) as fixed_port:
        relay = ChannelRelay(RelaySettings(LOOPBACK, str(LOOPBACK), fixed_port, port=0))
        port = port_of(await relay.start())
        try:
            reader, writer = await asyncio.open_connection(str(LOOPBACK), port)
            apparent_request = f"CONNECT 127.0.0.1:{decoy_port} HTTP/1.1\r\n\r\n".encode()
            writer.write(apparent_request)
            writer.write_eof()
            assert await eof(reader) == b"channel response after client FIN"
            assert destinations == [apparent_request]
            await shut(writer)
        finally:
            await relay.close()


@pytest.mark.anyio
async def test_relay_counts_connections_without_waiting_for_input() -> None:
    ready = asyncio.Event()

    async def fixed(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ready.set()
        await eof(reader)

    async with listen(fixed) as fixed_port:
        relay = ChannelRelay(
            RelaySettings(LOOPBACK, str(LOOPBACK), fixed_port, port=0, max_connections=1)
        )
        port = port_of(await relay.start())
        first = await asyncio.open_connection(str(LOOPBACK), port)
        await asyncio.wait_for(ready.wait(), timeout=2)
        second = await asyncio.open_connection(str(LOOPBACK), port)
        assert await eof(second[0]) == b""
        await shut(second[1])
        await relay.close()
        assert await eof(first[0]) == b""
        await shut(first[1])


def test_proxy_reads_token_from_file_and_keeps_it_out_of_repr(tmp_path: Path) -> None:
    token = tmp_path / "token"
    token.write_text(SETTINGS.token + "\n", encoding="ascii")
    config = ProxySettings.from_env(
        {
            "SA_EGRESS_BIND_IP": str(LOOPBACK),
            "SA_EGRESS_SESSION_ID": str(SESSION),
            "SA_EGRESS_TOKEN_FILE": str(token),
            "SA_EGRESS_UPLOAD_CAP_BYTES": "123",
            "SA_EGRESS_BLOCKED_NETWORKS": "192.0.2.4/32,2001:db8::/32",
        }
    )
    assert config.token == SETTINGS.token and SETTINGS.token not in repr(config)
    assert config.port == 3128 and config.max_connections == 64
    assert config.idle_timeout == 300 and config.max_duration == 3600
    assert config.cache_ttl == 60 and config.verdict_deadline == 5
    assert config.upload_cap == 123 and len(config.blocked_networks) == 2


def test_relay_environment_default_bind() -> None:
    config = RelaySettings.from_env(
        {
            "SA_EGRESS_BIND_IP": str(LOOPBACK),
            "SA_RELAY_UPSTREAM_HOST": "host.docker.internal",
            "SA_RELAY_UPSTREAM_PORT": "48201",
        }
    )
    assert config.port == 8765 and config.upstream_port == 48201
