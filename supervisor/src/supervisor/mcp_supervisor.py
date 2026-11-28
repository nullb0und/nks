"""Authenticate MCP traffic and bind every admitted call to one session."""

import asyncio
import secrets
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from contextlib import suppress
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
from supervisor.policy.paths import (
    is_protected_workspace_read,
    is_protected_workspace_write,
    normalize_path,
)
from supervisor.request_handler import McpAudit, mcp_audit_arguments
from supervisor.sessions import SessionManager, SessionState

MAX_PARALLEL = 4
MAX_QUEUED = 30
MAX_PER_MINUTE = 120
MAX_BODY = 8 * 1024**2  # A 1 MiB replacement may be JSON-escaped.
MAX_EARLY_CANCELLATIONS = 128
PROJECT_TOOLS = frozenset({"list_project", "open_project_file", "propose_project_change"})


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
    started: float = field(default_factory=monotonic)

    def audit(self, name: str) -> McpAudit:
        return McpAudit(
            name, self.call_id, self.client.name, self.started, client_version=self.client.version
        )


McpToolHandler = Callable[[CallContext, dict[str, Any]], Awaitable[dict[str, Any] | None]]
AuditClient = Callable[[UUID, dict[str, Any]], bool]
AttemptAudit = Callable[[UUID | None, dict[str, Any]], Awaitable[bool]]


@dataclass
class _Binding:
    session_id: UUID
    started_at: datetime | None = None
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
        *,
        audit_attempt: AttemptAudit | None = None,
        declined_tools: frozenset[str] = frozenset(),
        report_data: Callable[[str], Awaitable[dict[str, Any] | None]] | None = None,
    ) -> None:
        self._report_timestamps: deque[float] = deque()
        self._report_data = report_data
        self._manager = manager
        self._audit = audit
        self._handlers = dict(handlers or {})
        self._audit_attempt = audit_attempt
        self._declined_tools = declined_tools
        self._schemas = McpSchemas()
        self._binding: _Binding | None = None
        self.client: McpClient | None = None
        self._last_call: tuple[datetime, McpClient] | None = None
        self._no_session_call_at: datetime | None = None
        self._last_session_info: tuple[UUID, McpClient] | None = None

    def status(self) -> dict[str, Any]:
        session = self._manager.active()
        tasks = self._manager.task_history(session.id) if session is not None else ()
        last_call = self._last_call
        last_session_info = self._last_session_info
        return {
            "client": self.client.model_dump() if self.client else None,
            "last_call": {"at": last_call[0].isoformat(), "client": last_call[1].model_dump()}
            if last_call
            else None,
            "no_session_call_at": self._no_session_call_at.isoformat()
            if self._no_session_call_at
            else None,
            "last_session_info": {
                "request_id": str(last_session_info[0]),
                "client": last_session_info[1].model_dump(),
            }
            if last_session_info
            else None,
            "session": session.model_dump(mode="json") if session else None,
            "task_summary": tasks[-1].summary if tasks else None,
        }

    def announce(self, client: McpClient) -> None:
        if client == self.client:
            return
        self.client = client
        if session := self._manager.active():
            self._audit(session.id, {"type": "mcp.client", "client": client.model_dump()})

    def bind(self, session_id: UUID, project_name: str, image: str, policy_name: str) -> None:
        self._manager.bind_mcp_info(session_id, project_name, image, policy_name)
        self._binding = _Binding(session_id)

    def start(self, session_id: UUID, when: datetime) -> None:
        if (binding := self._binding) is not None and binding.session_id == session_id:
            if binding.started_at is None:
                binding.started_at = when
                self._manager.start_mcp_info(session_id, when)
            self._no_session_call_at = None

    def close(self, session_id: UUID | None = None) -> tuple[asyncio.Task[ToolResult], ...]:
        binding = self._binding
        if binding is None or (session_id is not None and binding.session_id != session_id):
            return ()
        self._binding = None
        binding.closed = True
        for task in binding.calls.values():
            task.cancel()
        return tuple(binding.calls.values())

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

    def _audited(self, name: str) -> bool:
        return self._audit_attempt is not None and (
            name in {"write_file", "read_file", "run_command", "begin_task", "session_info"}
            or name in PROJECT_TOOLS
            or name in self._declined_tools
        )

    async def _attempt(
        self,
        session_id: UUID | None,
        call: McpAudit,
        outcome: str,
        response: ToolResult,
        arguments: dict[str, Any] | None = None,
    ) -> ToolResult:
        if self._audit_attempt is not None and self._audited(call.tool):
            metadata = mcp_audit_arguments(arguments) if arguments is not None else {}
            kind = "mcp.attempt"
            if call.tool in {
                "read_file",
                "run_command",
                "begin_task",
                "session_info",
            } and outcome in {
                "inactive_session",
                "cancelled",
            }:
                kind = "mcp.completed"
            await self._audit_attempt(session_id, call.event(kind, outcome, arguments=metadata))
        return response

    async def invalid_request(self, name: str, body: dict[str, Any], started: float) -> ToolResult:
        if name == "get_report_data" and self._report_data is not None:
            return fixed_error("declined")
        active = self._manager.active()
        request_id = None
        client = None
        if isinstance(raw_id := body.get("call_id"), str):
            with suppress(ValueError):
                request_id = UUID(raw_id)
        with suppress(ModelError):
            client = McpClient.model_validate(body.get("client"))
        return await self._attempt(
            active.id if active is not None else None,
            McpAudit(
                name,
                request_id,
                client.name if client else "other",
                started,
                client_version=client.version if client else None,
            ),
            "invalid_arguments",
            tool_error(INVALID_ARGUMENTS),
        )

    def _inactive(self, name: str) -> ToolResult:
        return fixed_error(
            "declined"
            if (
                (
                    name in {"write_file", "read_file", "run_command", "begin_task", "session_info"}
                    or name in PROJECT_TOOLS
                )
                and self._audited(name)
            )
            or name in self._declined_tools
            else "no_active_session"
        )

    def _cancelled(self, name: str) -> ToolResult:
        return (
            fixed_error("declined")
            if (
                name in {"write_file", "read_file", "run_command", "begin_task", "session_info"}
                or name in PROJECT_TOOLS
            )
            and self._audited(name)
            else tool_error(CALL_CANCELLED)
        )

    def _validate_arguments(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        validator = self._schemas.inputs[name]
        try:
            validator.validate(arguments)
        except ValidationError:
            path = arguments.get("path")
            protected = (
                is_protected_workspace_read if name == "read_file" else is_protected_workspace_write
            )
            if not (
                name in {"read_file", "write_file"}
                and self._audited(name)
                and isinstance(path, str)
                and len(path.encode("utf-8")) <= 4096
                and protected(path)
            ):
                raise
            # Give aliases of the protected path the same hard-floor verdict.
            # All other fields must still pass the catalog, and the alias is never dispatched.
            validator.validate({**arguments, "path": normalize_path(path, "posix")})
        if name in {"read_file", "run_command"} and self._audited(name):
            defaults = ("offset", "limit") if name == "read_file" else ("cwd", "timeout_s")
            return {
                **arguments,
                **{
                    key: arguments.get(key, validator.schema["properties"][key]["default"])
                    for key in defaults
                },
            }
        return arguments

    async def call(
        self, name: str, request: ToolCall, *, started: float | None = None
    ) -> ToolResult:
        now = monotonic()
        started = now if started is None else started
        self.announce(request.client)
        self._last_call = (datetime.now(UTC), request.client)
        if name == "session_info" and not request.arguments:
            self._last_session_info = (request.call_id, request.client)
        binding = self._binding
        audit = McpAudit(
            name,
            request.call_id,
            request.client.name,
            started,
            client_version=request.client.version,
        )

        async def reject(outcome: str, response: ToolResult) -> ToolResult:
            arguments = None
            if self._audited(name) and outcome != "invalid_arguments":
                with suppress(ValidationError, ValueError, RecursionError):
                    arguments = self._validate_arguments(name, request.arguments)
            return await self._attempt(
                binding.session_id if binding is not None else None,
                audit,
                outcome,
                response,
                arguments,
            )

        if name == "get_report_data" and self._report_data is not None:
            while self._report_timestamps and self._report_timestamps[0] <= now - 60:
                self._report_timestamps.popleft()
            if len(self._report_timestamps) >= MAX_PER_MINUTE:
                return fixed_error("declined")
            self._report_timestamps.append(now)
            result = fixed_error("declined")
            try:
                arguments = self._validate_arguments(name, request.arguments)
                data = await self._report_data(arguments["code"])
                if data is not None:
                    candidate = self._schemas.success(name, data)
                    if not candidate["isError"]:
                        result = candidate
            except Exception:
                pass
            if self._audit_attempt is not None:
                recorded = await self._audit_attempt(
                    None,
                    audit.event(
                        "mcp.completed",
                        "report_declined" if result["isError"] else "report_shared",
                        decision="declined" if result["isError"] else "allowed",
                    ),
                )
                if not recorded:
                    return fixed_error("declined")
            return result

        if binding is None or not self._is_running(binding):
            self._no_session_call_at = self._last_call[0]
            return await reject("inactive_session", fixed_error("no_active_session"))
        if name not in self._schemas.inputs:
            return tool_error(TOOL_UNAVAILABLE)
        while binding.timestamps and binding.timestamps[0] <= now - 60:
            binding.timestamps.popleft()
        if len(binding.timestamps) >= MAX_PER_MINUTE:
            response = tool_error("Too many tool calls. Wait a moment and try again.")
            return await reject(
                "rate_limited", fixed_error("declined") if self._audited(name) else response
            )
        binding.timestamps.append(now)
        if len(binding.calls) >= MAX_PARALLEL + MAX_QUEUED:
            response = tool_error("The sandbox tool queue is full. Wait for a call to finish.")
            return await reject(
                "queue_full", fixed_error("declined") if self._audited(name) else response
            )
        if request.call_id in binding.calls:
            response = (
                fixed_error("declined") if self._audited(name) else tool_error(INVALID_ARGUMENTS)
            )
            return await reject("duplicate", response)
        cancelled = binding.early_cancellations.pop(request.call_id, None)
        if cancelled is not None and cancelled > now - 60:
            return await reject("cancelled", self._cancelled(name))
        try:
            arguments = self._validate_arguments(name, request.arguments)
            request = request.model_copy(update={"arguments": arguments})
        except (ValidationError, ValueError, RecursionError):
            return await reject("invalid_arguments", tool_error(INVALID_ARGUMENTS))
        entered = False

        def enter() -> None:
            nonlocal entered
            entered = True

        task = asyncio.create_task(self._run(binding, name, request, started, enter))
        binding.calls[request.call_id] = task
        try:
            return await task
        except asyncio.CancelledError:
            if not entered:
                await reject("cancelled", self._cancelled(name))
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                raise
            if binding.closed:
                return self._inactive(name)
            return self._cancelled(name)
        finally:
            binding.calls.pop(request.call_id, None)

    async def _run(
        self,
        binding: _Binding,
        name: str,
        request: ToolCall,
        started: float,
        enter: Callable[[], None],
    ) -> ToolResult:
        async with binding.permits:
            enter()
            context = CallContext(binding.session_id, request.call_id, request.client, started)
            if not self._is_running(binding):
                return await self._attempt(
                    context.session_id,
                    context.audit(name),
                    "inactive_session",
                    self._inactive(name),
                    request.arguments,
                )
            if (handler := self._handlers.get(name)) is None:
                return tool_error(TOOL_UNAVAILABLE)
            # SA-59 handlers forward task cancellation to the executor's process group.
            try:
                data = await handler(context, request.arguments)
            except Exception:
                if self._audited(name):
                    return await self._attempt(
                        context.session_id,
                        context.audit(name),
                        "handler_error",
                        fixed_error("declined"),
                        request.arguments,
                    )
                return tool_error(TOOL_FAILED)
            if data is None:
                return fixed_error("declined")
            if not self._is_running(binding):
                return self._inactive(name)
            result = self._schemas.success(name, data)
            return fixed_error("declined") if self._audited(name) and result["isError"] else result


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
        started = monotonic()
        body: dict[str, Any] = {}
        try:
            body = await read_body(request, MAX_BODY)
            call = ToolCall.model_validate(body)
        except (ModelError, HTTPException):
            return await service.invalid_request(name, body, started)
        return await service.call(name, call, started=started)

    @router.post("/cancel/{call_id}", status_code=204)
    async def cancel_tool(call_id: UUID) -> Response:
        service.cancel(call_id)
        return Response(status_code=204)

    return router
