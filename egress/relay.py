"""Fixed-target TCP relay for the Docker Desktop supervisor channel."""

import asyncio
import logging

from egress.settings import RelaySettings
from egress.streams import half_close, run_duplex

log = logging.getLogger(__name__)


class ChannelRelay:
    def __init__(self, settings: RelaySettings) -> None:
        self.settings = settings
        self._server: asyncio.Server | None = None
        self._closing = False
        self._clients: dict[asyncio.Task[None], asyncio.StreamWriter] = {}

    async def start(self) -> asyncio.Server:
        if self._server is not None:
            raise RuntimeError("Channel relay already started")
        self._server = await asyncio.start_server(
            self._accept,
            str(self.settings.bind_ip),
            self.settings.port,
        )
        return self._server

    async def close(self) -> None:
        self._closing = True
        if self._server is not None:
            self._server.close()
        clients = tuple(self._clients)
        for client, writer in self._clients.items():
            writer.transport.abort()
            client.cancel()
        await asyncio.gather(*clients, return_exceptions=True)
        if self._server is not None:
            await self._server.wait_closed()

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._closing or len(self._clients) >= self.settings.max_connections:
            writer.close()
            return
        task = asyncio.create_task(self._serve(reader, writer))
        self._clients[task] = writer
        task.add_done_callback(lambda done: self._clients.pop(done, None))

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = None
        try:
            async with asyncio.timeout(self.settings.connect_timeout):
                upstream, peer = await asyncio.open_connection(
                    self.settings.upstream_host,
                    self.settings.upstream_port,
                )
            await run_duplex(_copy(reader, peer), _copy(upstream, writer))
        except OSError as error:
            log.debug("egress.channel_relay_failed error_type=%s", type(error).__name__)
        except asyncio.CancelledError:
            writer.transport.abort()
            if peer is not None:
                peer.transport.abort()
            raise
        finally:
            if peer is not None:
                peer.close()
            writer.close()


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while data := await reader.read(16384):
        writer.write(data)
        await writer.drain()
    half_close(writer)
