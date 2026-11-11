"""Own loopback sockets from allocation through server shutdown (no port probe race)."""

import asyncio
import socket
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

import uvicorn
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

from supervisor.private_files import private_directory

MAX_MESSAGE_BYTES = 2 * 1024 * 1024 + 4096


def expected_host(scope: Scope, extra: set[str] | None = None) -> bool:
    headers = Headers(scope=scope).getlist("host")
    if len(headers) != 1:
        return False
    allowed = set(extra or ())
    server = scope.get("server")
    if server:
        host, port = server
        allowed.add(f"{host}:{port}")
        if port == 80:
            allowed.add(host)
        if host == "127.0.0.1":
            allowed.add(f"localhost:{port}")
    return headers[0].lower() in allowed


def bind_loopback(port: int = 0) -> socket.socket:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", port))
        return listener
    except BaseException:
        listener.close()
        raise


class _SessionServer(uvicorn.Server):
    @contextmanager
    def capture_signals(self) -> Iterator[None]:
        # Only the process-level control server owns signal handlers.
        yield


class SessionListener:
    def __init__(self, excluded_ports: set[int] | None = None) -> None:
        for _ in range(64):
            self.socket = bind_loopback()
            if self.socket.getsockname()[1] not in (excluded_ports or ()):
                break
            self.socket.close()
        else:
            raise OSError("Cannot allocate an unused session port")
        self.port: int = self.socket.getsockname()[1]
        self.unix_path: Path | None = None
        self.unix_socket: socket.socket | None = None
        self.server: _SessionServer | None = None
        self.task: asyncio.Task[None] | None = None

    async def start(
        self,
        app: ASGIApp,
        session_id: UUID,
        unix_path: Path | None = None,
        on_reject: Callable[[str], None] | None = None,
    ) -> None:
        async def channel(scope: Scope, receive: Receive, send: Send) -> None:
            # A runtime port exposes only its own WebSocket, never the control API.
            if scope["type"] == "websocket":
                if scope["path"] == f"/sessions/{session_id}/ws":
                    await app(scope, receive, send)
                else:
                    if on_reject is not None:
                        on_reject("wrong_listener")
                    await send({"type": "websocket.close", "code": 1008})
            else:
                await send({"type": "http.response.start", "status": 404, "headers": []})
                await send({"type": "http.response.body", "body": b""})

        sockets = [self.socket]
        if unix_path is not None:
            private_directory(unix_path.parent)
            self.unix_socket = socket.socket(socket.AddressFamily["AF_UNIX"], socket.SOCK_STREAM)
            self.unix_socket.bind(str(unix_path))
            self.unix_path = unix_path
            unix_path.chmod(0o666)
            sockets.append(self.unix_socket)
        self.server = _SessionServer(
            uvicorn.Config(
                channel,
                host="127.0.0.1",
                lifespan="off",
                proxy_headers=False,
                access_log=False,
                log_config=None,
                log_level="warning",
                ws="websockets",
                ws_max_size=MAX_MESSAGE_BYTES,
                timeout_graceful_shutdown=1,
            )
        )
        self.task = asyncio.create_task(self.server.serve(sockets=sockets))
        try:
            async with asyncio.timeout(5):
                while not self.server.started:
                    if self.task.done():
                        await self.task
                        raise RuntimeError("Session listener failed to start")
                    await asyncio.sleep(0.001)
        except BaseException:
            await self.close()
            raise

    async def close(self) -> None:
        if self.server is not None:
            self.server.should_exit = True
        try:
            if self.task is not None:
                await self.task
        finally:
            self.socket.close()
            if self.unix_socket is not None:
                self.unix_socket.close()
            if self.unix_path is not None:
                self.unix_path.unlink(missing_ok=True)
                self.unix_path.parent.rmdir()
                self.unix_path = None
