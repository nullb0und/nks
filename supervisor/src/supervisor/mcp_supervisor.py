"""Authenticate MCP traffic and bind every admitted call to one session."""

import asyncio
import secrets
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from time import monotonic
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jsonschema import ValidationError
from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as ModelError

from supervisor.audit import redact_text
from supervisor.mcp_contract import (
    CALL_CANCELLED,
    INVALID_ARGUMENTS,
    TOOL_FAILED,
    TOOL_UNAVAILABLE,
    UPDATE_EXTENSION,
    McpSchemas,
    ToolResult,
    fixed_error,
    tool_error,
)
from supervisor.mcp_endpoint import BRIDGE_VERSION_HEADER, VERSION_PATTERN, compatible_version
from supervisor.mcp_types import SessionInfoResult
from supervisor.sessions import SessionManager, SessionState

MAX_PARALLEL = 4
MAX_QUEUED = 30
MAX_PER_MINUTE = 120
MAX_BODY = 8 * 1024**2  # A 1 MiB replacement may be JSON-escaped.
MAX_EARLY_CANCELLATIONS = 128


class McpClient(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    name: Literal["claude-desktop", "claude-code", "other"]
    version: str = Field(max_length=64, pattern=f"(?:{VERSION_PATTERN})|^unknown$")


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_id: UUID
    client: McpClient
    arguments: dict[str, Any]


@dataclass(frozen=True)
class CallContext:
    session_id: UUID
    call_id: UUID
    client: McpClient


McpToolHandler = Callable[[CallContext, dict[str, Any]], Awaitable[dict[str, Any]]]
AuditClient = Callable[[UUID, dict[str, Any]], bool]


@dataclass
class _Binding:
    session_id: UUID
    project_name: str
    image: str
    policy_name: str
    started_at: datetime | None = None
    task_summary: str | None = None
    closed: bool = False
    permits: asyncio.Semaphore = field(default_factory=lambda: asyncio.Semaphore(MAX_PARALLEL))
    calls: dict[UUID, asyncio.Task[ToolResult]] = field(default_factory=dict)
    timestamps: deque[float] = field(default_factory=deque)
    early_cancellations: dict[UUID, float] = field(default_factory=dict)


class McpService:
    def __init__(
        self,
        manager: SessionManager,
        audit: AuditClient,
        handlers: Mapping[str, McpToolHandler] | None = None,
    ) -> None:
        self._manager = manager
        self._audit = audit
        self._handlers = dict(handlers or {})
        self._schemas = McpSchemas()
        self._binding: _Binding | None = None
        self.client: McpClient | None = None
        self._last_call: tuple[datetime, McpClient] | None = None
        self._no_session_call_at: datetime | None = None

    def status(self) -> dict[str, Any]:
        session = self._manager.active()
        binding = self._binding
        last_call = self._last_call
        return {
            "client": self.client.model_dump() if self.client else None,
            "last_call": {"at": last_call[0].isoformat(), "client": last_call[1].model_dump()}
            if last_call
            else None,
            "no_session_call_at": self._no_session_call_at.isoformat()
            if self._no_session_call_at
            else None,
            "session": session.model_dump(mode="json") if session else None,
            "task_summary": binding.task_summary
            if session and binding and session.id == binding.session_id
            else None,
        }

    def announce(self, client: McpClient) -> None:
        if client == self.client:
            return
        self.client = client
        if session := self._manager.active():
            self._audit(session.id, {"type": "mcp.client", "client": client.model_dump()})

    def bind(self, session_id: UUID, project_name: str, image: str, policy_name: str) -> None:
        self._binding = _Binding(session_id, project_name, image, policy_name)

    def start(self, session_id: UUID, when: datetime) -> None:
        if (binding := self._binding) is not None and binding.session_id == session_id:
            if binding.started_at is None:
                binding.started_at = when
            self._no_session_call_at = None

    def close(self, session_id: UUID | None = None) -> None:
        binding = self._binding
        if binding is None or (session_id is not None and binding.session_id != session_id):
            return
        self._binding = None
        binding.closed = True
        for task in binding.calls.values():
            task.cancel()

    def cancel(self, call_id: UUID) -> None:
        if (binding := self._binding) is None:
            return
        if task := binding.calls.get(call_id):
            task.cancel()
        else:
            if len(binding.early_cancellations) >= MAX_EARLY_CANCELLATIONS:
                del binding.early_cancellations[next(iter(binding.early_cancellations))]
            binding.early_cancellations[call_id] = monotonic()

    def _is_running(self, binding: _Binding) -> bool:
        session = self._manager.active()
        return (
            not binding.closed
            and session is not None
            and session.id == binding.session_id
            and session.state is SessionState.RUNNING
            and binding.started_at is not None
        )

    async def call(self, name: str, request: ToolCall) -> ToolResult:
        self.announce(request.client)
        self._last_call = (datetime.now(UTC), request.client)
        binding = self._binding
        if binding is None or not self._is_running(binding):
            self._no_session_call_at = self._last_call[0]
            return fixed_error("no_active_session")
        validator = self._schemas.inputs.get(name)
        if validator is None:
            return tool_error(TOOL_UNAVAILABLE)
        now = monotonic()
        while binding.timestamps and binding.timestamps[0] <= now - 60:
            binding.timestamps.popleft()
        if len(binding.timestamps) >= MAX_PER_MINUTE:
            return tool_error("Too many tool calls. Wait a moment and try again.")
        binding.timestamps.append(now)
        if len(binding.calls) >= MAX_PARALLEL + MAX_QUEUED:
            return tool_error("The sandbox tool queue is full. Wait for a call to finish.")
        if request.call_id in binding.calls:
            return tool_error(INVALID_ARGUMENTS)
        cancelled = binding.early_cancellations.pop(request.call_id, None)
        if cancelled is not None and cancelled > now - 60:
            return tool_error(CALL_CANCELLED)
        try:
            validator.validate(request.arguments)
        except (ValidationError, ValueError, RecursionError):
            return tool_error(INVALID_ARGUMENTS)
        task = asyncio.create_task(self._run(binding, name, request))
        binding.calls[request.call_id] = task
        try:
            return await task
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                raise
            if binding.closed:
                return fixed_error("no_active_session")
            return tool_error(CALL_CANCELLED)
        finally:
            binding.calls.pop(request.call_id, None)

    async def _run(self, binding: _Binding, name: str, request: ToolCall) -> ToolResult:
        async with binding.permits:
            if not self._is_running(binding):
                return fixed_error("no_active_session")
            event = {
                "type": "mcp.call",
                "tool": name,
                "client": request.client.model_dump(),
                "request_id": str(request.call_id),
            }
            if name == "begin_task":
                summary = redact_text(request.arguments["summary"])
                if not self._audit(binding.session_id, {**event, "task_summary": summary}):
                    return tool_error(TOOL_FAILED)
                binding.task_summary = summary
                return self._schemas.success(name, {"recorded": True})
            if not self._audit(binding.session_id, event):
                return tool_error(TOOL_FAILED)
            if name == "session_info":
                assert binding.started_at is not None
                result: SessionInfoResult = {
                    "project_name": binding.project_name,
                    "image": binding.image,
                    "policy_name": binding.policy_name,
                    "started_at": binding.started_at.isoformat(),
                }
                return self._schemas.success(name, dict(result))
            if (handler := self._handlers.get(name)) is None:
                return tool_error(TOOL_UNAVAILABLE)
            # SA-59 handlers forward task cancellation to the executor's process group.
            context = CallContext(binding.session_id, request.call_id, request.client)
            try:
                data = await handler(context, request.arguments)
            except Exception:
                return tool_error(TOOL_FAILED)
            if not self._is_running(binding):
                return fixed_error("no_active_session")
            return self._schemas.success(name, data)


ReadBody = Callable[[Request, int], Awaitable[dict[str, Any]]]


def mcp_router(service: McpService, token: str, read_body: ReadBody) -> APIRouter:
    bearer = HTTPBearer(auto_error=False)

    async def authorize(
        request: Request,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> None:
        if (
            credentials is None
            or len(request.headers.getlist("authorization")) != 1
            or not credentials.credentials.isascii()
            or not secrets.compare_digest(credentials.credentials, token)
        ):
            raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": "Bearer"})
        versions = request.headers.getlist(BRIDGE_VERSION_HEADER)
        if len(versions) != 1 or not compatible_version(versions[0]):
            raise HTTPException(426, UPDATE_EXTENSION)

    router = APIRouter(prefix="/mcp", dependencies=[Depends(authorize)])

    @router.post("/client", status_code=204)
    async def register_client(request: Request) -> Response:
        try:
            client = McpClient.model_validate(await read_body(request, 1024))
        except ModelError:
            raise HTTPException(422, INVALID_ARGUMENTS) from None
        service.announce(client)
        return Response(status_code=204)

    @router.post("/tools/{name}")
    async def call_tool(name: str, request: Request) -> ToolResult:
        try:
            call = ToolCall.model_validate(await read_body(request, MAX_BODY))
        except (ModelError, HTTPException):
            return tool_error(INVALID_ARGUMENTS)
        return await service.call(name, call)

    @router.post("/cancel/{call_id}", status_code=204)
    async def cancel_tool(call_id: UUID) -> Response:
        service.cancel(call_id)
        return Response(status_code=204)

    return router
