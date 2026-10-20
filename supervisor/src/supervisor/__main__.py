"""Single-worker loopback entry point; stdout contains only the READY record."""

import argparse
import json
import secrets
import socket

import uvicorn

from supervisor.app import MAX_MESSAGE_BYTES, create_app


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local supervisor skeleton")
    parser.add_argument("--port", type=int, default=0, help="Loopback port (default: OS-assigned)")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("port must be between 0 and 65535")
    token = secrets.token_urlsafe(32)
    app = create_app(token)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", args.port))

        class ReadyServer(uvicorn.Server):
            async def startup(self, sockets: list[socket.socket] | None = None) -> None:
                await super().startup(sockets=sockets)
                if self.started:
                    print(
                        "READY " + json.dumps({"port": listener.getsockname()[1], "token": token}),
                        flush=True,
                    )

        server = ReadyServer(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                workers=1,
                loop="asyncio",
                ws="websockets",
                lifespan="on",
                proxy_headers=False,
                access_log=False,
                log_level="warning",
                ws_max_size=MAX_MESSAGE_BYTES,
                timeout_graceful_shutdown=1,
            )
        )
        server.run(sockets=[listener])


if __name__ == "__main__":
    main()
