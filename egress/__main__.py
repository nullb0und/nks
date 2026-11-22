"""Start the isolated HTTP proxy and, when configured, its fixed Desktop relay."""

import asyncio
import logging
import os
import signal
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from egress.link import WebSocketLink
from egress.proxy import Proxy
from egress.relay import ChannelRelay
from egress.settings import ProxySettings, RelaySettings

_REQUIRED = (
    "SA_EGRESS_BIND_IP",
    "SA_EGRESS_SESSION_ID",
    "SA_EGRESS_TOKEN_FILE",
    "SA_EGRESS_CHANNEL_URL",
)
_RELAY = ("SA_RELAY_UPSTREAM_HOST", "SA_RELAY_UPSTREAM_PORT")


class StartupError(ValueError):
    """A startup error safe to print without echoing setting values."""


@dataclass(frozen=True)
class Services:
    proxy: Proxy
    link: WebSocketLink
    relay: ChannelRelay | None


def configure(env: Mapping[str, str]) -> Services:
    missing = [name for name in _REQUIRED if not env.get(name)]
    if missing:
        raise StartupError("Missing settings: " + ", ".join(missing))
    if any(env.get(name) for name in _RELAY) and not all(env.get(name) for name in _RELAY):
        raise StartupError("Set both " + " and ".join(_RELAY) + " to enable the relay")
    try:
        settings = ProxySettings.from_env(env)
    except OSError as error:
        raise StartupError(f"Cannot read SA_EGRESS_TOKEN_FILE ({type(error).__name__})") from error
    except ValueError as error:
        raise StartupError(
            "Invalid proxy settings (check bind IP, session ID, token file, ports and limits)"
        ) from error
    if settings.port != 3128:
        raise StartupError("SA_EGRESS_PROXY_PORT must be 3128 in the image")
    socket = env.get("SA_EGRESS_SOCKET_PATH")
    try:
        link = WebSocketLink(
            env["SA_EGRESS_CHANNEL_URL"],
            settings.session_id,
            Path(env["SA_EGRESS_TOKEN_FILE"]),
            socket_path=Path(socket) if socket else None,
            deadline=settings.verdict_deadline,
        )
    except OSError as error:
        raise StartupError(f"Cannot read SA_EGRESS_TOKEN_FILE ({type(error).__name__})") from error
    except ValueError as error:
        raise StartupError(
            "Invalid SA_EGRESS_CHANNEL_URL, token file or verdict deadline"
        ) from error
    relay = None
    if all(env.get(name) for name in _RELAY):
        try:
            relay = ChannelRelay(RelaySettings.from_env(env))
        except ValueError as error:
            raise StartupError("Invalid values for " + " and ".join(_RELAY)) from error
    return Services(Proxy(settings, link), link, relay)


async def serve(services: Services, stopping: asyncio.Event) -> None:
    tasks: dict[asyncio.Task[None], str] = {}
    stopping_task: asyncio.Task[None] | None = None
    try:
        services.link.start()
        proxy = await services.proxy.start()
        tasks[asyncio.create_task(proxy.serve_forever())] = "proxy listener"
        if services.relay is not None:
            relay = await services.relay.start()
            tasks[asyncio.create_task(relay.serve_forever())] = "relay listener"
        tasks[asyncio.create_task(services.link.wait_stopped())] = "supervisor link"

        async def wait_for_stop() -> None:
            await stopping.wait()

        stopping_task = asyncio.create_task(wait_for_stop())
        done, _ = await asyncio.wait((*tasks, stopping_task), return_when=asyncio.FIRST_COMPLETED)
        for task in done - {stopping_task}:
            name = tasks[task]
            if not task.cancelled():
                try:
                    task.result()
                except Exception as error:
                    raise StartupError(f"{name} failed ({type(error).__name__})") from error
            raise StartupError(f"{name} stopped unexpectedly")
    finally:
        await services.proxy.close()
        if services.relay is not None:
            await services.relay.close()
        await services.link.close()
        pending = [*tasks, *([stopping_task] if stopping_task is not None else [])]
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)


async def _run(services: Services) -> None:
    loop = asyncio.get_running_loop()
    stopping = asyncio.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stopping.set)
    await serve(services, stopping)


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    try:
        asyncio.run(_run(configure(os.environ)))
    except StartupError as error:
        print(f"sa-egress: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(
            f"sa-egress: listener startup failed ({type(error).__name__}, errno={error.errno})",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
