"""Supervisor and MCP bridge entry points, with separate stdout protocols."""

import argparse
import asyncio
import json
import os
import secrets
import socket
import sys
from contextlib import ExitStack
from pathlib import Path

import uvicorn

from supervisor import __version__
from supervisor.app import create_app
from supervisor.catalog import is_published_image
from supervisor.docker_mgr import DockerManager, RuntimeLaunch
from supervisor.egress_preflight import PREFLIGHT_PORT_ENV, parse_preflight_port
from supervisor.listeners import MAX_MESSAGE_BYTES, bind_loopback
from supervisor.mcp_endpoint import McpEndpoint, publish_endpoint
from supervisor.model_proxy import ModelProxy, ProxySettings
from supervisor.private_files import private_directory


def main() -> None:
    if sys.argv[1:2] == ["mcp"]:
        from supervisor.mcp_bridge import run_bridge

        bridge_parser = argparse.ArgumentParser(prog="saw-supervisor mcp")
        bridge_parser.add_argument(
            "--selftest", action="store_true", help="Check the bundled MCP contract and server"
        )
        bridge_parser.add_argument(
            "--state-dir", type=Path, default=os.getenv("SAW_STATE_DIR") or Path.home() / ".saw"
        )
        bridge_parser.add_argument(
            "--launch-app", type=Path, help="Absolute app executable to launch on demand"
        )
        bridge = bridge_parser.parse_args(sys.argv[2:])
        if bridge.selftest:
            from supervisor.mcp_bridge import selftest

            selftest()
            return
        if bridge.launch_app is not None and (
            not bridge.launch_app.is_absolute() or not bridge.launch_app.is_file()
        ):
            bridge_parser.error("--launch-app must be an existing absolute executable path")
        asyncio.run(run_bridge(bridge.state_dir.resolve(), bridge.launch_app))
        return
    parser = argparse.ArgumentParser(
        description="Run the local supervisor", epilog="Use 'mcp --help' for the stdio bridge."
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--port", type=int, default=0, help="Loopback port (default: OS-assigned)")
    parser.add_argument(
        "--runtime-mock", action="store_true", help="Enable the SA-12 echo-only model fixture"
    )
    parser.add_argument(
        "--runtime-dir",
        type=Path,
        default=os.getenv("SAW_RUNTIME_DIR"),
        help="Dedicated directory containing agent (or SAW_RUNTIME_DIR)",
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=os.getenv("SAW_STATE_DIR"),
        help="Private per-session state directory (or SAW_STATE_DIR)",
    )
    parser.add_argument("--image-id", default="ubuntu-python")
    parser.add_argument(
        "--runtime-mode",
        choices=("executor", "gateway-agent"),
        default=os.getenv("SAW_RUNTIME_MODE", "executor"),
    )
    parser.add_argument(
        "--egress-mode", choices=("off", "proxy"), default=os.getenv("SAW_EGRESS_MODE", "off")
    )
    parser.add_argument("--egress-image", default=os.getenv("SAW_EGRESS_IMAGE"))
    parser.add_argument("--egress-image-id", default=os.getenv("SAW_EGRESS_IMAGE_ID"))
    parser.add_argument("--beta-release", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--channel-socket", type=Path, help="Base path for per-session Linux channel sockets"
    )
    args = parser.parse_args()
    if args.runtime_mode not in {"executor", "gateway-agent"}:
        parser.error("SAW_RUNTIME_MODE must be executor or gateway-agent")
    if not 0 <= args.port <= 65535:
        parser.error("port must be between 0 and 65535")
    if args.egress_mode not in {"off", "proxy"}:
        parser.error("SAW_EGRESS_MODE must be off or proxy")
    if args.egress_mode == "proxy" and args.runtime_dir is None:
        parser.error("Proxy mode requires --runtime-dir")
    if args.beta_release:
        if (
            args.egress_mode != "proxy"
            or args.runtime_mode != "executor"
            or not args.egress_image
            or not is_published_image(args.egress_image)
        ):
            parser.error("The beta runtime requires its digest-pinned egress image and executor")
        if args.state_dir is None:
            args.state_dir = Path.home() / ".saw"
    preflight_port = None
    if args.egress_mode == "proxy":
        try:
            preflight_port = parse_preflight_port(os.environ.get(PREFLIGHT_PORT_ENV))
        except ValueError as error:
            parser.error(str(error))
    token = secrets.token_urlsafe(32)
    mcp_token = secrets.token_urlsafe(32)
    if args.runtime_dir is not None and args.state_dir is None:
        parser.error("--runtime-dir requires --state-dir")
    if args.channel_socket is not None and (args.runtime_dir is None or os.name != "posix"):
        parser.error("--channel-socket requires a Linux runtime configuration")

    with ExitStack() as stack:
        listener = stack.enter_context(bind_loopback(args.port))
        data_dir = (args.state_dir or Path.home() / ".saw").resolve()
        listeners = [listener]
        docker_manager = None
        runtime_launch = None
        if args.runtime_dir is not None:
            state_dir = args.state_dir.resolve()
            private_directory(state_dir)
            channel_socket = None
            if os.name == "posix":
                # A template parent; each session creates/remounts its own inode.
                channel_socket = (
                    args.channel_socket or state_dir / "channels" / "channel.sock"
                ).resolve()
                private_directory(channel_socket.parent)
            docker_manager = DockerManager(state_dir, preflight_port=preflight_port)
            runtime_launch = RuntimeLaunch(
                runtime_dir=args.runtime_dir.resolve(),
                channel_base_url=f"ws://host.docker.internal:{listener.getsockname()[1]}",
                image_id=args.image_id,
                channel_socket=channel_socket,
                network="none" if channel_socket is not None else "bridge",
                egress_mode=args.egress_mode,
                egress_image=args.egress_image,
                expected_image_id=args.egress_image_id,
                desktop_proxy=sys.platform == "win32" and args.egress_mode == "proxy",
                executor=args.runtime_mode == "executor",
                beta_release=args.beta_release,
            )

        def request_shutdown() -> None:
            server.should_exit = True

        app = create_app(
            token,
            audit_root=data_dir,
            runtime_mock=args.runtime_mock,
            docker_manager=docker_manager,
            runtime_launch=runtime_launch,
            mcp_token=mcp_token,
            request_shutdown=request_shutdown,
            model_proxy=(
                ModelProxy(
                    ProxySettings(
                        gateway_url=os.environ["SAW_MODEL_GATEWAY_URL"],
                        model_alias=os.environ.get("SAW_MODEL_ALIAS", "claude-default"),
                    ),
                    dev_token=os.environ.pop("SAW_MODEL_DEV_TOKEN", None),
                )
                if os.environ.get("SAW_MODEL_GATEWAY", "1") in {"1", "true"}
                and os.environ.get("SAW_MODEL_GATEWAY_URL")
                and not args.runtime_mock
                else None
            ),
        )

        class ReadyServer(uvicorn.Server):
            async def startup(self, sockets: list[socket.socket] | None = None) -> None:
                await super().startup(sockets=sockets)
                if self.started:
                    stack.enter_context(
                        publish_endpoint(
                            data_dir,
                            McpEndpoint(
                                port=listener.getsockname()[1],
                                token=mcp_token,
                                pid=os.getpid(),
                                version=__version__,
                            ),
                        )
                    )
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
