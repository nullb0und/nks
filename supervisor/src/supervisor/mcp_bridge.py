"""The supervisor binary's local stdio MCP bridge."""

import asyncio
import logging
import os
import re
import subprocess
import sys
from contextlib import suppress
from io import TextIOWrapper
from pathlib import Path
from typing import Any
from uuid import uuid4

import anyio
import httpx2
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.shared.memory import create_connected_server_and_client_session
from mcp.shared.message import SessionMessage
from pydantic import ValidationError

from supervisor import __version__
from supervisor.mcp_contract import (
    APP_NOT_RUNNING,
    INVALID_ARGUMENTS,
    TOOL_FAILED,
    TOOL_UNAVAILABLE,
    UPDATE_EXTENSION,
    load_catalog,
    tool_error,
)
from supervisor.mcp_endpoint import (
    BRIDGE_VERSION_HEADER,
    VERSION_PATTERN,
    McpEndpoint,
    compatible_version,
    load_endpoint,
)
from supervisor.mcp_supervisor import McpClient

_CLIENT_NAMES = {
    "claude": "claude-desktop",
    "claude-ai": "claude-desktop",
    "claude-desktop": "claude-desktop",
    "claude desktop": "claude-desktop",
    "claude-code": "claude-code",
    "claude code": "claude-code",
}


def client_info(client: types.Implementation) -> McpClient:
    name = _CLIENT_NAMES.get(client.name.casefold(), "other")
    version = client.version if re.fullmatch(VERSION_PATTERN, client.version) else "unknown"
    return McpClient.model_validate({"name": name, "version": version})


def error(message: str) -> types.CallToolResult:
    return types.CallToolResult.model_validate(tool_error(message))


class McpBridge:
    def __init__(
        self, state_dir: Path, http: httpx2.AsyncClient, launch_app: Path | None = None
    ) -> None:
        self.state_dir = state_dir
        self.http = http
        self.launch_app = launch_app
        self.tools = [types.Tool.model_validate(tool) for tool in load_catalog()["tools"]]
        self.names = {tool.name for tool in self.tools}
        self.client = McpClient(name="other", version="unknown")
        self._launch_lock = asyncio.Lock()
        self._child: subprocess.Popen[bytes] | None = None

    def _read(self) -> McpEndpoint | None:
        try:
            return load_endpoint(self.state_dir)
        except (OSError, ValidationError):
            return None

    async def _discover(self) -> McpEndpoint | None:
        endpoint = self._read()
        if endpoint is not None or self.launch_app is None:
            return endpoint
        async with self._launch_lock:
            if endpoint := self._read():
                return endpoint
            if self._child is None or self._child.poll() is not None:
                try:
                    self._child = subprocess.Popen(
                        [str(self.launch_app)],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        env={**os.environ, "SAW_STATE_DIR": str(self.state_dir)},
                    )
                except OSError:
                    return None
            for _ in range(40):
                await asyncio.sleep(0.25)
                if endpoint := self._read():
                    return endpoint
                if self._child.poll() is not None:
                    break
        return None

    @staticmethod
    def _headers(endpoint: McpEndpoint) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {endpoint.token}",
            BRIDGE_VERSION_HEADER: __version__,
        }

    async def announce(self) -> None:
        endpoint = self._read()
        if endpoint is None or not compatible_version(endpoint.version):
            return
        with anyio.move_on_after(2), suppress(httpx2.HTTPError):
            await self.http.post(
                endpoint.origin + "/mcp/client",
                headers=self._headers(endpoint),
                json=self.client.model_dump(),
            )

    async def _cancel(self, endpoint: McpEndpoint, call_id: str) -> None:
        # MCP v1 cancels the tool's AnyIO scope. Forward on a short, shielded
        # request to the original endpoint, even if discovery has since changed.
        with anyio.move_on_after(2, shield=True), suppress(httpx2.HTTPError):
            await self.http.post(
                endpoint.origin + "/mcp/cancel/" + call_id,
                headers=self._headers(endpoint),
            )

    async def call(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        if name not in self.names:
            return error(TOOL_UNAVAILABLE)
        endpoint = await self._discover()
        if endpoint is None:
            return error(APP_NOT_RUNNING)
        if not compatible_version(endpoint.version):
            return error(UPDATE_EXTENSION)
        call_id = str(uuid4())
        try:
            reply = await self.http.post(
                endpoint.origin + "/mcp/tools/" + name,
                headers=self._headers(endpoint),
                json={
                    "call_id": call_id,
                    "client": self.client.model_dump(),
                    "arguments": arguments,
                },
            )
        except asyncio.CancelledError:
            await self._cancel(endpoint, call_id)
            raise
        except (ValueError, RecursionError):
            return error(INVALID_ARGUMENTS)
        except httpx2.HTTPError:
            await self._cancel(endpoint, call_id)
            return error(APP_NOT_RUNNING)
        if reply.status_code == 426:
            return error(UPDATE_EXTENSION)
        if reply.status_code in {401, 404}:
            return error(APP_NOT_RUNNING)
        if not reply.is_success:
            return error(TOOL_FAILED)
        try:
            return types.CallToolResult.model_validate_json(reply.content)
        except ValidationError:
            return error(TOOL_FAILED)


def bridge_server(bridge: McpBridge) -> Server[Any, Any]:
    server: Server[Any, Any] = Server(
        "saw-supervisor", version=__version__, instructions=load_catalog()["instructions"]
    )

    @server.list_tools()  # type: ignore[no-untyped-call, untyped-decorator]
    async def list_tools() -> list[types.Tool]:
        return bridge.tools

    @server.call_tool(validate_input=False)  # type: ignore[untyped-decorator]
    async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        return await bridge.call(name, arguments)

    return server


def selftest() -> None:
    async def probe() -> None:
        from supervisor.mcp_contract import McpSchemas

        McpSchemas()
        async with asyncio.timeout(5), httpx2.AsyncClient(trust_env=False) as http:
            bridge = McpBridge(Path.cwd(), http)
            async with create_connected_server_and_client_session(bridge_server(bridge)) as client:
                names = {tool.name for tool in (await client.list_tools()).tools}
                if "session_info" not in names or names != bridge.names:
                    raise RuntimeError("The packaged MCP tool catalog did not load")

    asyncio.run(probe())
    print(f"SAW MCP self-test passed ({__version__})")


async def run_bridge(state_dir: Path, launch_app: Path | None = None) -> None:
    # The SDK may include malformed incoming data in debug/warning logs.
    logging.getLogger("mcp").setLevel(logging.CRITICAL)
    async with httpx2.AsyncClient(
        trust_env=False, follow_redirects=False, timeout=httpx2.Timeout(5405, connect=2, pool=2)
    ) as http:
        bridge = McpBridge(state_dir, http, launch_app)
        server = bridge_server(bridge)

        # Keep the original process streams open for the frozen launcher to flush.
        if isinstance(sys.stdin, TextIOWrapper):
            sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        if isinstance(sys.stdout, TextIOWrapper):
            sys.stdout.reconfigure(encoding="utf-8")
        transport = stdio_server(anyio.wrap_file(sys.stdin), anyio.wrap_file(sys.stdout))
        async with transport as (incoming, outgoing), anyio.create_task_group() as tasks:
            send, receive = anyio.create_memory_object_stream[SessionMessage | Exception](0)

            async def observe_client() -> None:
                async with send:
                    async for item in incoming:
                        if isinstance(item, SessionMessage):
                            message = item.message.root
                            if (
                                isinstance(message, types.JSONRPCRequest)
                                and message.method == "initialize"
                            ):
                                try:
                                    params = types.InitializeRequestParams.model_validate(
                                        message.params
                                    )
                                except ValidationError:
                                    pass
                                else:
                                    bridge.client = client_info(params.clientInfo)
                            if (
                                isinstance(message, types.JSONRPCNotification)
                                and message.method == "notifications/initialized"
                            ):
                                tasks.start_soon(bridge.announce)
                        await send.send(item)

            tasks.start_soon(observe_client)
            await server.run(receive, outgoing, server.create_initialization_options())
            tasks.cancel_scope.cancel()
