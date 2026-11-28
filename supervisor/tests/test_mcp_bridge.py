"""Exercise the MCP SDK over real stdio and authenticated loopback."""

import asyncio
import json
import os
import secrets
import socket
import stat
import subprocess
import sys
from collections.abc import AsyncIterator
from contextlib import ExitStack, asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx2
import pytest
import uvicorn
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.shared.message import SessionMessage
from supervisor.app import create_app
from supervisor.mcp_bridge import McpBridge
from supervisor.mcp_contract import APP_NOT_RUNNING, CALL_CANCELLED, UPDATE_EXTENSION, fixed_error
from supervisor.mcp_endpoint import (
    BRIDGE_VERSION_HEADER,
    McpEndpoint,
    endpoint_path,
    load_endpoint,
    publish_endpoint,
)
from supervisor.mcp_supervisor import (
    MAX_PARALLEL,
    MAX_PER_MINUTE,
    MAX_QUEUED,
    CallContext,
    McpClient,
    McpService,
    McpToolHandler,
    ToolCall,
)
from supervisor.mcp_types import SERVER_INSTRUCTIONS
from supervisor.policy import CapabilityMatch, PolicySet, Rule
from supervisor.private_files import _user_sid
from supervisor.sessions import SessionManager

from supervisor import __version__

CONTROL = {"Authorization": "Bearer test-control-only"}
TEST_CLIENT = McpClient(name="claude-code", version="2.1.0")
CLIENT_INFO = types.Implementation(name="Claude Code", version="2.1.0")


def parameters(state: Path) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable, args=["-m", "supervisor", "mcp", "--state-dir", str(state)]
    )


@asynccontextmanager
async def running(
    state: Path, handlers: dict[str, McpToolHandler] | None = None
) -> AsyncIterator[tuple[httpx2.AsyncClient, McpEndpoint]]:
    token = secrets.token_urlsafe(32)
    app = create_app(
        "test-control-only",
        audit_root=state,
        policy=PolicySet(
            (
                Rule(id="info", kind="allow", match=CapabilityMatch(name="session_info")),
                Rule(id="task", kind="allow", match=CapabilityMatch(name="begin_task")),
            )
        ),
        mcp_token=token,
        mcp_handlers=handlers,
        request_shutdown=lambda: None,
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        endpoint = McpEndpoint(
            port=listener.getsockname()[1], token=token, pid=os.getpid(), version=__version__
        )
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False))
        task = asyncio.create_task(server.serve([listener]))
        try:
            async with asyncio.timeout(10):
                while not server.started:
                    if task.done():
                        task.result()
                        pytest.fail("Loopback fixture did not start")
                    await asyncio.sleep(0.01)
            with publish_endpoint(state, endpoint):
                async with httpx2.AsyncClient(base_url=endpoint.origin, trust_env=False) as http:
                    yield http, endpoint
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, 10)


async def start(http: httpx2.AsyncClient) -> str:
    response = await http.post("/sessions", json={}, headers=CONTROL)
    assert response.status_code == 201
    sid: str = response.json()["id"]
    response = await http.post(f"/sessions/{sid}/start", headers=CONTROL)
    assert response.status_code == 200
    return sid


def test_stdio_discovery_scope_and_restart(tmp_path: Path) -> None:
    async def exercise() -> None:
        async with (
            stdio_client(parameters(tmp_path)) as (incoming, outgoing),
            ClientSession(incoming, outgoing, client_info=CLIENT_INFO) as mcp,
        ):
            initialized = await mcp.initialize()
            assert initialized.instructions == SERVER_INSTRUCTIONS
            tools = await mcp.list_tools()
            assert len(tools.tools) == 9
            assert not {"start_session", "stop_session", "get_policy"} & {
                t.name for t in tools.tools
            }
            result = await mcp.call_tool("session_info")
            assert result.content == [types.TextContent(type="text", text=APP_NOT_RUNNING)]

            async with running(tmp_path) as (http, first):
                info = endpoint_path(tmp_path)
                assert load_endpoint(tmp_path) == first
                if os.name == "posix":
                    assert stat.S_IMODE(info.stat().st_mode) == 0o600
                    assert stat.S_IMODE(info.parent.stat().st_mode) == 0o700
                scope = {
                    "Authorization": f"Bearer {first.token}",
                    BRIDGE_VERSION_HEADER: __version__,
                }
                for route in ("/sessions", "/session-options", "/gateway/events", "/mcp-status"):
                    assert (await http.get(route, headers=scope)).status_code == 401
                assert (await http.post("/sessions", headers=scope, json={})).status_code == 401
                assert (await http.post("/supervisor/shutdown", headers=scope)).status_code == 401
                assert (
                    await http.post("/mcp/tools/session_info", headers=CONTROL, json={})
                ).status_code == 401
                result = await mcp.call_tool("session_info")
                assert result.model_dump(exclude_none=True) == fixed_error("no_active_session")
                status = (await http.get("/mcp-status", headers=CONTROL)).json()
                assert status["client"] == status["last_call"]["client"] == TEST_CLIENT.model_dump()
                assert status["session"] is None and status["task_summary"] is None
                assert status["no_session_call_at"] == status["last_call"]["at"]
                first_check = status["last_session_info"]
                assert first_check["client"] == TEST_CLIENT.model_dump()
                sid = await start(http)
                status = (await http.get("/mcp-status", headers=CONTROL)).json()
                assert status["session"]["id"] == sid and status["no_session_call_at"] is None
                assert status["last_session_info"] == first_check
                summary = "Update README; password=fixture-private"
                result = await mcp.call_tool("begin_task", {"summary": summary})
                assert result.structuredContent == {"recorded": True}
                status = (await http.get("/mcp-status", headers=CONTROL)).json()
                assert status["task_summary"] == "Update README; [REDACTED]"
                assert status["last_call"]["client"] == TEST_CLIENT.model_dump()
                assert status["last_session_info"] == first_check
                version_mismatch = await http.post(
                    "/mcp/tools/session_info",
                    headers={**scope, BRIDGE_VERSION_HEADER: "99.0.0"},
                    json={},
                )
                assert version_mismatch.status_code == 426
                result = await mcp.call_tool("session_info")
                assert result.structuredContent is not None
                assert result.structuredContent["project_name"] == "Workspace"
                assert set(result.structuredContent) == {
                    "project_name",
                    "image",
                    "policy_name",
                    "started_at",
                    "version",
                }
                assert result.structuredContent["version"] == __version__
                assert result.content == [
                    types.TextContent(type="text", text=json.dumps(result.structuredContent))
                ]
                status = (await http.get("/mcp-status", headers=CONTROL)).json()
                checked = status["last_session_info"]
                assert checked["client"] == TEST_CLIENT.model_dump()
                assert checked["request_id"] != first_check["request_id"]
                assert (
                    await http.post(f"/sessions/{sid}/stop", headers=CONTROL)
                ).status_code == 200
                audit = tmp_path / "sessions" / sid / "audit.jsonl"
                header = json.loads(audit.read_bytes().splitlines()[0])["event"]
                assert header["mcp_client"] == TEST_CLIENT.model_dump()
                feed = (await http.get(f"/session/{sid}/events", headers=CONTROL)).json()
                calls = [
                    row["event"]
                    for row in feed["events"]
                    if row["category"] == "mcp" and row["event"]["type"] == "mcp.completed"
                ]
                assert [call["tool"] for call in calls] == ["begin_task", "session_info"]
                assert all(call["client"] == TEST_CLIENT.name for call in calls)
                assert all(call["client_version"] == TEST_CLIENT.version for call in calls)
                assert calls[1]["request_id"] == checked["request_id"]
                assert calls[0]["task_context"]["summary"] == "Update README; [REDACTED]"
                assert "fixture-private" not in audit.read_text(encoding="utf-8")
                stopped = (await http.get("/mcp-status", headers=CONTROL)).json()
                assert stopped["session"] is None and stopped["task_summary"] is None
            assert not endpoint_path(tmp_path).exists()
            async with running(tmp_path) as (http, second):
                assert second.token != first.token
                await start(http)
                assert not (await mcp.call_tool("session_info")).isError
            assert not endpoint_path(tmp_path).exists()

    asyncio.run(exercise())


def test_stdio_forwards_cancellation_and_only_writes_protocol(tmp_path: Path) -> None:
    async def exercise() -> None:
        entered = asyncio.Event()
        cancelled = asyncio.Event()

        async def handler(_context: CallContext, _arguments: dict[str, Any]) -> dict[str, Any]:
            entered.set()
            try:
                await asyncio.Future()
            finally:
                cancelled.set()
            return {}

        async with (
            running(tmp_path, {"run_command": handler}) as (http, _),
            stdio_client(parameters(tmp_path)) as (incoming, outgoing),
        ):
            await start(http)

            async def send(payload: dict[str, Any]) -> None:
                await outgoing.send(SessionMessage(types.JSONRPCMessage.model_validate(payload)))

            async def receive_id() -> types.RequestId:
                async with asyncio.timeout(10):
                    reply = await incoming.receive()
                assert isinstance(reply, SessionMessage)
                response = reply.message.root
                assert isinstance(response, types.JSONRPCResponse)
                return response.id

            await send(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": types.LATEST_PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": CLIENT_INFO.model_dump(),
                    },
                }
            )
            assert await receive_id() == 1
            await send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            await send(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "run_command", "arguments": {"command": "pwd"}},
                }
            )
            await asyncio.wait_for(entered.wait(), 10)
            await send(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": 2, "reason": "test cancellation"},
                }
            )
            await asyncio.wait_for(cancelled.wait(), 10)
            # The SDK sends a cancellation error response, or suppresses it once
            # the request is cancelled. Either way, stdout stays JSON-RPC.
            await send({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            async with asyncio.timeout(10):
                while True:
                    message = await incoming.receive()
                    assert isinstance(message, SessionMessage)
                    response = message.message.root
                    assert isinstance(response, types.JSONRPCResponse | types.JSONRPCError)
                    if response.id == 3:
                        assert isinstance(response, types.JSONRPCResponse)
                        assert len(response.result["tools"]) == 9
                        break

    asyncio.run(exercise())


def test_queue_session_replacement_and_rate_limit() -> None:
    async def exercise() -> None:
        manager = SessionManager()
        four_running = asyncio.Event()
        started: list[CallContext] = []

        async def handler(context: CallContext, _arguments: dict[str, Any]) -> dict[str, Any]:
            started.append(context)
            if len(started) == MAX_PARALLEL:
                four_running.set()
            await asyncio.Future()
            return {}

        async def info(context: CallContext, _arguments: dict[str, Any]) -> dict[str, Any]:
            return dict(manager.mcp_info(context.session_id))

        service = McpService(
            manager, lambda _sid, _event: True, {"run_command": handler, "session_info": info}
        )

        def replace() -> None:
            active = manager.create()
            service.bind(active.id, "Demo", "ubuntu-python", "Default")
            manager.transition(active.id, "start")
            service.start(active.id, datetime.now(UTC))

        def request(**arguments: Any) -> ToolCall:
            return ToolCall(call_id=uuid4(), client=TEST_CLIENT, arguments=arguments)

        replace()
        tasks = [
            asyncio.create_task(service.call("run_command", request(command="pwd")))
            for _ in range(MAX_PARALLEL + MAX_QUEUED)
        ]
        await asyncio.wait_for(four_running.wait(), 10)
        overflow = await service.call("run_command", request(command="pwd"))
        assert "queue is full" in overflow["content"][0]["text"]
        previous = manager.active()
        assert previous is not None
        manager.transition(previous.id, "stop")
        service.close(previous.id)
        replace()
        assert await asyncio.gather(*tasks) == [fixed_error("no_active_session")] * len(tasks)
        assert len(started) == MAX_PARALLEL

        early = request()
        service.cancel(early.call_id)
        assert (await service.call("session_info", early))["content"][0]["text"] == CALL_CANCELLED
        for _ in range(MAX_PER_MINUTE - 1):
            assert not (await service.call("session_info", request()))["isError"]
        excess = await service.call("session_info", request())
        assert "Too many tool calls" in excess["content"][0]["text"]

    asyncio.run(exercise())


def test_invalid_discovery_and_major_version(tmp_path: Path) -> None:
    async def exercise() -> None:
        endpoint = McpEndpoint(
            port=1, token=secrets.token_urlsafe(32), pid=os.getpid(), version="99.0.0"
        )
        with publish_endpoint(tmp_path, endpoint):
            with pytest.raises(OSError), publish_endpoint(tmp_path, endpoint):
                pytest.fail("A second supervisor acquired an active state directory")
            async with (
                stdio_client(parameters(tmp_path)) as (incoming, outgoing),
                ClientSession(incoming, outgoing) as mcp,
            ):
                await mcp.initialize()
                result = await mcp.call_tool("session_info")
                assert result.content == [types.TextContent(type="text", text=UPDATE_EXTENSION)]

    asyncio.run(exercise())


@pytest.mark.skipif(os.name != "nt", reason="NTFS access control")
def test_endpoint_windows_acl(tmp_path: Path) -> None:
    endpoint = McpEndpoint(
        port=1, token=secrets.token_urlsafe(32), pid=os.getpid(), version=__version__
    )
    with publish_endpoint(tmp_path, endpoint):
        acl = tmp_path / "acl.txt"
        subprocess.run(
            ["icacls", str(endpoint_path(tmp_path)), "/save", str(acl), "/q"],
            check=True,
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        sddl = next(
            line
            for line in acl.read_text(encoding="utf-16-le").splitlines()
            if line.startswith("D:")
        )
        identity = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$acl = [System.Security.AccessControl.RawSecurityDescriptor]::new("
                "$env:SAW_TEST_MCP_ACL).DiscretionaryAcl; "
                "$acl.Count; $acl[0].SecurityIdentifier.Value",
            ],
            env={**os.environ, "SAW_TEST_MCP_ACL": sddl},
            check=True,
            capture_output=True,
            text=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        assert identity.stdout.splitlines() == ["1", _user_sid()]


def test_auto_launch_is_opt_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def exercise() -> None:
        endpoint = McpEndpoint(
            port=1, token=secrets.token_urlsafe(32), pid=os.getpid(), version=__version__
        )
        executable = tmp_path / "test-app"
        launches: list[list[str]] = []

        class Child:
            def poll(self) -> int | None:
                return None

        with ExitStack() as stack:

            def launch(command: list[str], **options: Any) -> Child:
                assert options["env"]["SAW_STATE_DIR"] == str(tmp_path)
                launches.append(command)
                stack.enter_context(publish_endpoint(tmp_path, endpoint))
                return Child()

            monkeypatch.setattr(subprocess, "Popen", launch)
            transport = httpx2.MockTransport(
                lambda _request: httpx2.Response(200, json=fixed_error("no_active_session"))
            )
            async with httpx2.AsyncClient(transport=transport) as http:
                default = await McpBridge(tmp_path, http).call("session_info", {})
                assert default.content == [types.TextContent(type="text", text=APP_NOT_RUNNING)]
                assert not launches
                enabled = McpBridge(tmp_path, http, executable)
                for _ in range(2):
                    assert (await enabled.call("session_info", {})).model_dump(
                        exclude_none=True
                    ) == fixed_error("no_active_session")
                assert launches == [[str(executable)]]

    asyncio.run(exercise())
