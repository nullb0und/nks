"""Single-worker loopback entry point; stdout contains only the READY record."""

import argparse
import json
import os
import secrets
import socket
from contextlib import ExitStack
from pathlib import Path

import uvicorn

from supervisor.app import MAX_MESSAGE_BYTES, create_app
from supervisor.docker_mgr import DockerManager, RuntimeLaunch


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local supervisor skeleton")
    parser.add_argument("--port", type=int, default=0, help="Loopback port (default: OS-assigned)")
    parser.add_argument(
        "--runtime-mock", action="store_true", help="Enable the SA-12 echo-only model fixture"
    )
    parser.add_argument("--runtime-dir", type=Path, help="Dedicated directory containing agent")
    parser.add_argument("--state-dir", type=Path, help="Private per-session state directory")
    parser.add_argument("--image", default="ubuntu:24.04")
    parser.add_argument("--channel-socket", type=Path, help="Linux container channel socket path")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("port must be between 0 and 65535")
    token = secrets.token_urlsafe(32)
    if args.runtime_dir is not None and args.state_dir is None:
        parser.error("--runtime-dir requires --state-dir")
    if args.channel_socket is not None and (args.runtime_dir is None or os.name != "posix"):
        parser.error("--channel-socket requires a Linux runtime configuration")

    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", args.port))
        listeners = [listener]
        docker_manager = None
        runtime_launch = None
        if args.runtime_dir is not None:
            state_dir = args.state_dir.resolve()
            state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            state_dir.chmod(0o700)
            channel_socket = None
            if os.name == "posix":
                channel_socket = (args.channel_socket or state_dir / "channel.sock").resolve()
                if channel_socket.exists():
                    parser.error(
                        "Channel socket already exists; check for an active supervisor first"
                    )
                unix = stack.enter_context(
                    socket.socket(socket.AddressFamily["AF_UNIX"], socket.SOCK_STREAM)
                )
                unix.bind(str(channel_socket))
                # The private host parent protects this file; the mounted socket
                # must permit the fixed non-root UID in an arbitrary guest image.
                channel_socket.chmod(0o666)
                stack.callback(channel_socket.unlink, missing_ok=True)
                listeners.append(unix)
            docker_manager = DockerManager(state_dir)
            runtime_launch = RuntimeLaunch(
                runtime_dir=args.runtime_dir.resolve(),
                channel_base_url=f"ws://host.docker.internal:{listener.getsockname()[1]}",
                image=args.image,
                channel_socket=channel_socket,
                network="none" if channel_socket is not None else "bridge",
            )
        app = create_app(
            token,
            runtime_mock=args.runtime_mock,
            docker_manager=docker_manager,
            runtime_launch=runtime_launch,
        )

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
        server.run(sockets=listeners)


if __name__ == "__main__":
    main()
