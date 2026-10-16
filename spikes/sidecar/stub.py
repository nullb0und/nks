"""SA-6 loopback supervisor. Stdout is exclusively the READY protocol."""

import asyncio
import contextlib
import json
import secrets
import socket
import time
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect

HEARTBEAT_TIMEOUT = 10.0
ORIGINS = {
    "tauri://localhost",
    "http://tauri.localhost",
    "https://tauri.localhost",
    "http://localhost:1420",
}


def make_server(sock: socket.socket) -> uvicorn.Server:
    token = secrets.token_urlsafe(32)
    last_heartbeat = time.monotonic()

    async def watchdog():
        while True:
            await asyncio.sleep(0.1)
            if time.monotonic() - last_heartbeat >= HEARTBEAT_TIMEOUT:
                server.should_exit = True
                return

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        task = asyncio.create_task(watchdog())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.websocket("/ws")
    async def websocket(ws: WebSocket):
        nonlocal last_heartbeat
        origin = ws.headers.get("origin")
        if origin is not None and origin not in ORIGINS:
            await ws.close(code=1008)
            return
        await ws.accept()
        try:
            # Browser WebSockets cannot send an Authorization header. Keep the token
            # out of URLs/logs and require it on every envelope, including auth.
            auth = await asyncio.wait_for(ws.receive_json(), timeout=3)
            if not valid(auth, token) or auth.get("type") != "auth":
                await ws.close(code=1008)
                return
            await ws.send_json({"type": "authenticated"})
            while not server.should_exit:
                message = await ws.receive_json()
                if not valid(message, token):
                    await ws.close(code=1008)
                    return
                kind = message.get("type")
                if kind == "heartbeat":
                    last_heartbeat = time.monotonic()
                    await ws.send_json({"type": "heartbeat"})
                elif kind == "ping":
                    await ws.send_json({"type": "pong", "id": message.get("id")})
                elif kind == "shutdown":
                    await ws.send_json({"type": "stopping"})
                    server.should_exit = True
                    await ws.close(code=1000)
                    return
                else:
                    await ws.close(code=1008)
                    return
        except (WebSocketDisconnect, asyncio.TimeoutError, ValueError, TypeError):
            with contextlib.suppress(RuntimeError):
                await ws.close(code=1008)

    class ReadyServer(uvicorn.Server):
        async def startup(self, sockets=None):
            await super().startup(sockets=sockets)
            if self.started:
                print(
                    "READY " + json.dumps({"port": sock.getsockname()[1], "token": token}),
                    flush=True,
                )

    server = ReadyServer(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            log_level="warning",
            access_log=False,
            ws="websockets",
            loop="asyncio",
            lifespan="on",
            ws_max_size=4096,
            timeout_graceful_shutdown=1,
        )
    )
    return server


def valid(message, token: str) -> bool:
    return (
        isinstance(message, dict)
        and isinstance(message.get("token"), str)
        and secrets.compare_digest(message["token"], token)
    )


def main():
    # Bind once to port zero and give the same socket to Uvicorn: no free-port race.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(("127.0.0.1", 0))
        make_server(sock).run(sockets=[sock])


if __name__ == "__main__":
    main()
