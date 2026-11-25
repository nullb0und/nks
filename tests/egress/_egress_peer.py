"""Process fixture used to exercise actual abrupt egress and supervisor exits."""

import asyncio
import json
import socket
import sys
from ipaddress import IPv4Address
from pathlib import Path
from uuid import UUID

import uvicorn
from supervisor.app import create_app
from supervisor.egress_channel import EgressChannelConfig, EgressEndpoint
from supervisor.listeners import bind_loopback

from egress.link import WebSocketLink
from egress.proxy import Proxy, dial_ipv4
from egress.settings import ProxySettings

LOOPBACK = IPv4Address("127.0.0.1")


async def supervise(root: Path) -> None:
    def publish(endpoint: EgressEndpoint) -> None:
        (root / "endpoint.json").write_text(
            json.dumps(
                {
                    "url": endpoint.url,
                    "token_file": str(endpoint.token_file),
                }
            )
        )

    app = create_app(
        "test-control-token",
        audit_root=root / "audit",
        egress_config=EgressChannelConfig(root / "eg", False, "127.0.0.1", publish),
    )
    listener = bind_loopback()
    server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="warning"))
    task = asyncio.create_task(server.serve(sockets=[listener]))
    while not server.started:
        if task.done():
            await task
            raise RuntimeError("Supervisor fixture failed before startup")
        await asyncio.sleep(0.001)
    print(listener.getsockname()[1], flush=True)
    await task


class Resolver:
    async def resolve(self, _host: str) -> list[tuple[int, str]]:
        return [(socket.AF_INET, "93.184.216.34")]


async def proxy(url: str, session: UUID, token: Path, upstream: int) -> None:
    async def dial(
        _ip: IPv4Address, _port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await dial_ipv4(LOOPBACK, upstream)

    link = WebSocketLink(url, session, token, deadline=1)
    link.start()
    await asyncio.wait_for(link.wait_connected(), 3)
    instance = Proxy(
        ProxySettings(LOOPBACK, session, token.read_text(), port=0, verdict_deadline=1),
        link,
        resolver=Resolver(),
        dial=dial,
    )
    server = await instance.start()
    print(server.sockets[0].getsockname()[1], flush=True)
    await asyncio.Future[None]()


if __name__ == "__main__":
    if sys.argv[1] == "supervisor":
        asyncio.run(supervise(Path(sys.argv[2])))
    else:
        asyncio.run(proxy(sys.argv[2], UUID(sys.argv[3]), Path(sys.argv[4]), int(sys.argv[5])))
