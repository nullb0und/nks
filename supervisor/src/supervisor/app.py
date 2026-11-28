"""Authenticated control API and fail-closed SA-7 runtime WebSocket."""

import asyncio
import hashlib
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import sys
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from functools import lru_cache, partial
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import rfc8785
from anyio import BrokenResourceError, ClosedResourceError
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jsonschema import ValidationError
from pydantic import BaseModel, ConfigDict, Field
from starlette.websockets import WebSocketDisconnect

from supervisor import __version__
from supervisor.audit import AuditError, AuditWriter
from supervisor.audit_feed import AuditFeed, audit_path, audit_sessions, parsed_command
from supervisor.catalog import ImageCatalog, is_published_image
from supervisor.chat import Chat, Transcript, Turn, archived_sessions
from supervisor.contracts import REQUEST_TYPES, message_validator
from supervisor.docker_mgr import (
    ContainerConfig,
    DockerCode,
    DockerFailure,
    DockerManager,
    EgressSpec,
    RuntimeLaunch,
)
from supervisor.egress_channel import EgressChannel, EgressChannelConfig, cleanup_egress_credentials
from supervisor.egress_contract import DESKTOP_HOST
from supervisor.egress_restart import RestartBudget
from supervisor.egress_spec import build_egress_spec
from supervisor.executor import EXECUTOR_SUBPROTOCOL, EXECUTOR_VERSION, Executor
from supervisor.file_broker import FILE_REQUESTS, FileBroker, FileLimits
from supervisor.file_changes import ChangeDenied, read_diff, restore_backup
from supervisor.listeners import MAX_MESSAGE_BYTES, SessionListener, expected_host
from supervisor.mcp_supervisor import McpService, McpToolHandler, mcp_router
from supervisor.mcp_tools import DECLINED_TOOLS, build_mcp_handlers
from supervisor.model_proxy import ModelProxy
from supervisor.model_proxy.protocol import ProxyError, normalize
from supervisor.policy import (
    PolicyFileError,
    PolicyHolder,
    PolicySet,
    PolicySnapshot,
    load_policy_file,
)
from supervisor.policy.locations import PolicyLocationError, PolicyLocations
from supervisor.policy.paths import Platform
from supervisor.policy.reload import ReloadService
from supervisor.private_files import private_file
from supervisor.project_paths import ProjectConflict, ProjectLocked, ProjectRoot
from supervisor.reports import ReportCodes, summarize
from supervisor.request_handler import RequestHandler
from supervisor.runtime_v0 import (
    CHAT_SUBPROTOCOL,
    MODEL_SUBPROTOCOL,
    SUBPROTOCOL,
    TOOLS_SUBPROTOCOL,
    RuntimeConnection,
    RuntimeV0,
    envelope,
)
from supervisor.sessions import (
    CreatedSession,
    Session,
    SessionConflict,
    SessionManager,
    SessionNotFound,
    SessionState,
)

security_log = logging.getLogger("supervisor.security")
HEARTBEAT_TIMEOUT = 5.0


class LaunchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    image_id: str | None = Field(default=None, min_length=1, max_length=63)
    fresh: bool = True
    read_only: bool = False
    mem_limit: str = Field(default="2g", pattern=r"^[1-9][0-9]{0,4}[mMgG]$")
    policy_ref: str | None = Field(default=None, min_length=1, max_length=128)
    project_root: str | None = Field(default=None, min_length=1, max_length=4096)
    model_alias: str | None = Field(default=None, min_length=1, max_length=64)
    save_chat: bool = False


async def bounded_object(request: Request, limit: int) -> dict[str, Any]:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(413, detail={"code": "payload_too_large"})
        body.extend(chunk)
    try:
        payload = json.loads(body, object_pairs_hook=_unique_object)
        if not isinstance(payload, dict):
            raise ValueError("Object required")
        return payload
    except (ValueError, UnicodeError, RecursionError):
        raise HTTPException(422, detail={"code": "invalid_request"}) from None


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    raise ValueError("Nonfinite JSON number")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Nonfinite JSON number")
    return number


async def _close_channels(channels: list[WebSocket]) -> None:
    async def close(channel: WebSocket) -> None:
        # The peer can disconnect after the shutdown snapshot was taken.
        with suppress(
            RuntimeError,
            OSError,
            WebSocketDisconnect,
            TimeoutError,
            BrokenResourceError,
            ClosedResourceError,
        ):
            await asyncio.wait_for(channel.close(code=1000), timeout=1)

    await asyncio.gather(*(close(channel) for channel in channels))


def create_app(
    control_token: str,
    *,
    sessions: SessionManager | None = None,
    runtime_mock: bool = False,
    docker_manager: DockerManager | None = None,
    runtime_launch: RuntimeLaunch | None = None,
    image_catalog: ImageCatalog | None = None,
    on_channel_event: Callable[[str, UUID, str], None] | None = None,
    policy: PolicySet | None = None,
    policy_locations: PolicyLocations | None = None,
    audit_root: Path | None = None,
    model_proxy: ModelProxy | None = None,
    egress_config: EgressChannelConfig | None = None,
    mcp_token: str | None = None,
    mcp_handlers: Mapping[str, McpToolHandler] | None = None,
    request_shutdown: Callable[[], None] | None = None,
) -> FastAPI:
    """One app/worker owns one session slot; tokens are never accepted in URLs."""
    if not control_token or not control_token.isascii():
        raise ValueError("A nonempty ASCII control token is required")
    if mcp_token is not None and (
        not mcp_token or not mcp_token.isascii() or secrets.compare_digest(mcp_token, control_token)
    ):
        raise ValueError("MCP requires a separate ASCII token")
    if (docker_manager is None) != (runtime_launch is None):
        raise ValueError("Docker manager and runtime launch settings must be supplied together")
    if runtime_mock and model_proxy is not None:
        raise ValueError("The model mock and gateway proxy are mutually exclusive")
    managed_proxy = runtime_launch is not None and runtime_launch.egress_mode == "proxy"
    desktop_proxy = bool(managed_proxy and runtime_launch and runtime_launch.desktop_proxy)
    if managed_proxy and docker_manager is not None and egress_config is None:
        egress_config = EgressChannelConfig(
            docker_manager.state_dir / "eg", use_unix_socket=not desktop_proxy
        )
    if egress_config is not None and runtime_launch is not None:
        credentials = egress_config.credentials_root.resolve()
        mount = runtime_launch.runtime_dir.resolve()
        if credentials.is_relative_to(mount) or mount.is_relative_to(credentials):
            raise ValueError("Egress credentials must be outside the agent runtime bind mount")
    catalog = image_catalog or ImageCatalog.load()
    manager = sessions if sessions is not None else SessionManager()
    validator = message_validator()
    runtime_validator = message_validator(2)
    tools_validator = message_validator(3)
    model_validator = message_validator(4)
    runtime = RuntimeV0(enabled=runtime_mock)
    channels: dict[UUID, set[WebSocket]] = {}
    listeners: dict[UUID, SessionListener] = {}
    relay_authorities: dict[UUID, str] = {}
    used_ports: set[int] = set()
    containers: dict[UUID, str] = {}
    unsettled_containers: set[UUID] = set()
    gate = asyncio.Lock()
    audits: dict[UUID, AuditWriter] = {}
    egress_channels: dict[UUID, EgressChannel] = {}
    feed_for = lru_cache(maxsize=4)(AuditFeed)
    request_handler = RequestHandler()
    file_brokers: dict[UUID, FileBroker] = {}
    file_limits = FileLimits.from_env()
    if audit_root is not None:
        audit_root = audit_root.resolve()
        if runtime_launch is not None:
            mount = runtime_launch.runtime_dir.resolve()
            if audit_root.is_relative_to(mount) or mount.is_relative_to(audit_root / "sessions"):
                raise ValueError("Audit data must be outside the runtime bind mount")
    data_dir = audit_root if audit_root is not None else Path.home() / ".saw"
    if mcp_token is not None and runtime_launch is not None:
        discovery = (data_dir / "mcp").resolve()
        runtime_mount = runtime_launch.runtime_dir.resolve()
        if discovery.is_relative_to(runtime_mount) or runtime_mount.is_relative_to(discovery):
            raise ValueError("MCP discovery must be outside the runtime bind mount")
    chat_root = audit_root / "sessions" if audit_root is not None else None
    archives: dict[UUID, Session] = {}
    chats: dict[UUID, Chat] = {}

    def session_for_chat(session_id: UUID) -> Session:
        return archives[session_id] if session_id in archives else manager.get(session_id)

    def finish_chat(session_id: UUID, error: str | None = None) -> None:
        chat = chats.get(session_id)
        if chat is not None:
            try:
                chat.finish(error)
            except (OSError, sqlite3.Error):
                chat.error = "history_unavailable"
                security_log.error("chat.write_failed session=%s", session_id)

    policy_locations = policy_locations or PolicyLocations(
        data_dir=data_dir,
        presets_dir=Path(__file__).resolve().parent / "presets",
    )
    legacy_snapshot = (
        PolicySnapshot(
            policy_set=policy,
            policy_hash=hashlib.sha256(
                rfc8785.dumps(
                    {
                        "rules": [rule.model_dump(mode="json") for rule in policy.rules],
                        "permitted_roots": policy.permitted_roots,
                        "platform": policy.platform,
                        "max_write_growth": policy.max_write_growth,
                    }
                )
            ).hexdigest(),
            source_name="<memory>",
            source_path=None,
        )
        if policy is not None
        else None
    )
    policy_holders: dict[UUID, PolicyHolder] = {}
    reload_services: dict[UUID, ReloadService] = {}

    def audit_event(session_id: UUID, event: dict[str, Any]) -> bool:
        writer = audits.get(session_id)
        if writer is None:
            return audit_root is None
        try:
            writer.record(event)
        except AuditError:
            security_log.error("audit.write_failed session=%s", session_id)
            return False
        return True

    executor = Executor(manager, audit_event)
    unbound_mcp_audit: AuditWriter | None = None

    async def audit_mcp_attempt(session_id: UUID | None, event: dict[str, Any]) -> bool:
        nonlocal unbound_mcp_audit
        writer = audits.get(session_id) if session_id is not None else None
        if writer is not None:
            try:
                await writer.record_durable(event, request_handler.timeout)
                return True
            except Exception as error:
                security_log.error("mcp.audit_failed error_type=%s", type(error).__name__)
        if audit_root is not None:
            # Calls made without a live writer cannot append to a sealed session log.
            try:
                if unbound_mcp_audit is None:
                    unbound_mcp_audit = await AuditWriter.open(
                        audit_root / "mcp", uuid4(), started_at=datetime.now(UTC).isoformat()
                    )
                await unbound_mcp_audit.record_durable(
                    {**event, "session_id": str(session_id) if session_id is not None else None},
                    request_handler.timeout,
                )
                return writer is None and session_id is None
            except Exception as error:
                security_log.error("mcp.audit_failed error_type=%s", type(error).__name__)
        return False

    def mcp_snapshot(session_id: UUID) -> PolicySnapshot | None:
        holder = policy_holders.get(session_id)
        return holder.get() if holder is not None else None

    report_codes = ReportCodes()

    async def report_summary(session_id: UUID) -> dict[str, Any]:
        session: Session | None
        try:
            session = manager.get(session_id)
        except SessionNotFound:
            saved = await asyncio.to_thread(audit_sessions, audit_root) if audit_root else []
            session = next((item for item in saved if item.id == session_id), None)
        if session is None:
            raise HTTPException(404, "Session not found")
        if session.state != SessionState.STOPPED:
            raise HTTPException(409, "Stop the session first")
        writer = audits.get(session_id)
        if writer is not None and not writer.finished:
            raise HTTPException(409, "Session audit is still closing")

        async def page(session_id: UUID, cursor: int) -> dict[str, Any]:
            return await event_page(session_id, cursor, None, 500, 0)

        return await summarize(session_id, page)

    async def report_data(code: str) -> dict[str, Any] | None:
        session_id = report_codes.consume(code)
        if session_id is None:
            return None
        data = await report_summary(session_id)
        data.pop("by_tool")
        return data

    mcp = None
    if mcp_token is not None:
        handlers = build_mcp_handlers(
            request_handler,
            executor,
            mcp_snapshot,
            audits.get,
            audit_mcp_attempt,
            lambda session_id: manager.get(session_id).state == SessionState.RUNNING,
            manager,
            file_brokers.get,
        )
        mcp = McpService(
            manager,
            audit_event,
            {
                **(mcp_handlers or {}),
                **handlers,
                **{
                    name: handler
                    for name, handler in (mcp_handlers or {}).items()
                    if name == "run_command"
                },
            },
            audit_attempt=audit_mcp_attempt,
            declined_tools=DECLINED_TOOLS,
            report_data=report_data,
        )

    async def close_mcp(session_id: UUID | None = None) -> None:
        if mcp is not None:
            await asyncio.gather(*mcp.close(session_id), return_exceptions=True)

    async def finish_audit(session_id: UUID, action: str) -> None:
        writer = audits.get(session_id)
        if writer is not None:
            await writer.close({"type": "session.stop", "action": action})
            audits.pop(session_id, None)

    def channel_event(kind: str, session_id: UUID, reason: str) -> None:
        security_log.warning(
            "%s session=%s reason=%s",
            kind,
            session_id,
            reason,
            extra={"event": kind, "session": str(session_id), "reason": reason},
        )
        if on_channel_event is not None:
            with suppress(Exception):
                on_channel_event(kind, session_id, reason)
        if session_id in audits:
            audit_event(session_id, {"type": kind, "reason": reason})

    def reject(session_id: UUID, reason: str) -> None:
        security_log.warning(
            "auth.failed transport=websocket session=%s reason=%s", session_id, reason
        )
        if manager.authentication_failed(session_id) == 5:
            channel_event("auth.failed", session_id, "attempt_limit")

    restart_tasks: dict[UUID, tuple[asyncio.Event, asyncio.Task[None]]] = {}
    egress_errors: dict[UUID, str] = {}

    async def monitor_egress(
        docker: DockerManager, session_id: UUID, container_id: str, stopping: asyncio.Event
    ) -> None:
        budget = RestartBudget()
        failure = "The egress container stopped."

        async def wait(seconds: float) -> bool:
            try:
                await asyncio.wait_for(stopping.wait(), seconds)
            except TimeoutError:
                return False
            return True

        while not stopping.is_set():
            try:
                if await asyncio.to_thread(docker.egress_running, container_id):
                    if await wait(0.5):
                        return
                    continue
            except DockerFailure as error:
                failure = error.public_message
            if stopping.is_set():
                return
            role = egress_channels.get(session_id)
            if role is not None:
                role.accept_reconnect(False)
                await role.drop_peer()
            delay = budget.delay()
            if delay is None:
                # Reject a new proxy connection before attempting physical removal.
                egress_errors[session_id] = "Egress restart budget exhausted. " + failure
                try:
                    await asyncio.to_thread(docker.disable_egress, container_id)
                except DockerFailure as error:
                    egress_errors[session_id] += " Removal failed: " + error.public_message
                if (writer := audits.get(session_id)) is not None:
                    try:
                        await writer.record_wait(
                            {"type": "egress.unavailable", "reason": egress_errors[session_id]}
                        )
                    except AuditError:
                        security_log.error("egress.unavailable_audit_failed session=%s", session_id)
                return
            if await wait(delay):
                return
            budget.attempted()
            try:
                await asyncio.to_thread(
                    docker.restart_egress, container_id, cancelled=stopping.is_set
                )
                failure = "The egress container stopped again."
                if role is not None and not stopping.is_set():
                    role.accept_reconnect(True)
            except DockerFailure as error:
                failure = error.public_message
                security_log.warning(
                    "egress.restart_failed session=%s operation=%s status=%s code=%s",
                    session_id,
                    error.operation,
                    error.status_code,
                    error.code,
                )

    async def stop_monitor(session_id: UUID) -> None:
        if monitor := restart_tasks.pop(session_id, None):
            stopping, task = monitor
            stopping.set()
            await task

    async def open_audit(
        created: CreatedSession, snapshot: PolicySnapshot | None, image_digest: str | None
    ) -> None:
        if audit_root is not None:
            audits[created.id] = await AuditWriter.open(
                audit_root,
                created.id,
                started_at=created.created_at.isoformat(),
                policy_hash=snapshot.policy_hash if snapshot is not None else None,
                image_digest=image_digest,
                mcp_client=mcp.client.model_dump() if mcp and mcp.client else None,
            )

    async def start_egress_role(
        session_id: UUID, explicit_policy: bool, runtime_port: int
    ) -> EgressSpec | None:
        if egress_config is None:
            return None
        holder = policy_holders.get(session_id) if explicit_policy else None
        role = EgressChannel(
            session_id,
            egress_config,
            holder.get if holder is not None else lambda: None,
            lambda: manager.get(session_id).state == "running" and session_id not in egress_errors,
            audits.get(session_id),
        )
        try:
            endpoint = await role.start()
        except OSError as error:
            if not managed_proxy:
                raise
            raise DockerFailure(
                DockerCode.OPERATION_FAILED,
                "egress_channel",
                safe_detail=f"Cannot create private egress files (errno {error.errno}).",
            ) from error
        egress_channels[session_id] = role
        if not managed_proxy:
            return None
        assert runtime_launch is not None
        assert runtime_launch.egress_image and runtime_launch.expected_image_id
        return build_egress_spec(
            image=runtime_launch.egress_image,
            expected_image_id=runtime_launch.expected_image_id,
            user="10001:10001" if desktop_proxy else f"{os.getuid()}:{os.getgid()}",
            # Docker picks the subnet and substitutes its reserved address when creating egress.
            bind_ip=IPv4Address("127.0.0.1"),
            session_id=session_id,
            token_path=endpoint.token_file,
            channel_url=endpoint.url,
            socket_path=endpoint.socket_path,
            relay_target=(DESKTOP_HOST, runtime_port) if desktop_proxy else None,
        )

    def verify_proxy_config() -> None:
        if not managed_proxy:
            return
        assert runtime_launch is not None
        if desktop_proxy and runtime_launch.channel_socket is not None:
            message = "Desktop proxy mode requires the agent's fixed TCP relay."
        elif not desktop_proxy and (
            sys.platform != "linux" or runtime_launch.channel_socket is None
        ):
            message = "Proxy mode requires native Linux with A4 or the Windows Desktop relay."
        elif egress_config is None or egress_config.use_unix_socket == desktop_proxy:
            message = "The proxy-role listener transport does not match the launch platform."
        elif not runtime_launch.egress_image or not runtime_launch.expected_image_id:
            message = (
                "Proxy mode requires both an egress image reference and its expected SHA-256 ID."
            )
        elif not re.fullmatch(r"sha256:[0-9a-f]{64}", runtime_launch.expected_image_id):
            message = "The expected egress image ID must be a SHA-256 image ID."
        elif not desktop_proxy and os.getuid() == 0:
            message = "Proxy mode requires a non-root supervisor for private credential mounts."
        elif audit_root is None:
            message = "Proxy mode requires a configured audit directory."
        else:
            return
        raise DockerFailure(DockerCode.INVALID_CONFIG, "egress_config", safe_detail=message)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        archives.update({session.id: session for session in archived_sessions(chat_root)})
        if docker_manager is not None:
            try:
                await asyncio.to_thread(docker_manager.cleanup_orphans)
                if (
                    managed_proxy
                    and egress_config is not None
                    and (desktop_proxy or sys.platform == "linux")
                ):
                    try:
                        await asyncio.to_thread(
                            cleanup_egress_credentials, egress_config.credentials_root
                        )
                    except OSError as error:
                        raise RuntimeError(
                            f"Cannot clean up private egress credentials (errno {error.errno})."
                        ) from None
            except DockerFailure as error:
                # ASGI servers log lifespan tracebacks. Keep daemon diagnostics private.
                raise RuntimeError(error.public_message) from None
        try:
            yield
        finally:
            if model_proxy is not None:
                await model_proxy.close()
            for session_id in chats:
                finish_chat(session_id)
                memory = chats[session_id].transcript.memory
                if memory is not None:
                    memory.close()
            async with gate:
                await close_mcp()
                manager.shutdown()
                pending = [channel for group in channels.values() for channel in group]
                channels.clear()
                stopping_services = tuple(reload_services.values())
                reload_services.clear()
            await asyncio.gather(*(service.stop() for service in stopping_services))
            await asyncio.gather(*(stop_monitor(sid) for sid in tuple(restart_tasks)))
            await asyncio.gather(*(channel.close() for channel in egress_channels.values()))
            egress_channels.clear()
            await _close_channels(pending)
            await asyncio.gather(
                *(request_handler.forget_session(str(session.id)) for session in manager.list())
            )
            await asyncio.gather(*(listener.close() for listener in listeners.values()))
            listeners.clear()
            if docker_manager is not None:
                for container_id in containers.values():
                    try:
                        await asyncio.to_thread(docker_manager.stop, container_id)
                    except DockerFailure:
                        with suppress(DockerFailure):
                            await asyncio.to_thread(docker_manager.kill, container_id)
                try:
                    docker_manager.close()
                except DockerFailure as error:
                    raise RuntimeError(error.public_message) from None
            results = await asyncio.gather(
                *(finish_audit(session_id, "shutdown") for session_id in tuple(audits)),
                return_exceptions=True,
            )
            for result in results:
                if isinstance(result, BaseException):
                    security_log.error("audit.close_failed")
            if unbound_mcp_audit is not None:
                await unbound_mcp_audit.close()

    app = FastAPI(
        title="Sandboxed Agent Workbench supervisor", version=__version__, lifespan=lifespan
    )
    app.state.policy_holders = policy_holders
    app.state.policy_reload_services = reload_services
    app.state.executor = executor
    if egress_config is not None:
        app.state.egress_channels = egress_channels
    bearer = HTTPBearer(auto_error=False)

    @app.middleware("http")
    async def protect_browser_boundary(request: Request, call_next: Any) -> Response:
        if "origin" in request.headers or not expected_host(request.scope):
            security_log.warning("auth.failed transport=http reason=invalid_origin_or_host")
            return Response(status_code=403)
        response: Response = await call_next(request)
        return response

    @app.exception_handler(DockerFailure)
    async def docker_error(_request: Request, error: DockerFailure) -> JSONResponse:
        status = {"invalid_config": 422, "not_found": 404, "conflict": 409}.get(error.code, 503)
        return JSONResponse(
            status_code=status,
            content={
                "detail": {
                    "code": error.code,
                    "operation": error.operation,
                    "message": error.public_message,
                }
            },
        )

    async def require_control(
        request: Request,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> None:
        if (
            credentials is None
            or len(request.headers.getlist("authorization")) != 1
            or not credentials.credentials.isascii()
            or not secrets.compare_digest(credentials.credentials, control_token)
        ):
            security_log.warning("auth.failed transport=http reason=invalid_control_credential")
            raise HTTPException(
                status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Bearer"}
            )

    if mcp is not None and mcp_token is not None:
        app.include_router(mcp_router(mcp, mcp_token, bounded_object))

        @app.get("/mcp-status", dependencies=[Depends(require_control)])
        async def mcp_status() -> JSONResponse:
            return JSONResponse(
                mcp.status(),
                headers={"Cache-Control": "no-store"},
            )

    if request_shutdown is not None:

        @app.post("/supervisor/shutdown", dependencies=[Depends(require_control)], status_code=204)
        async def shutdown_supervisor() -> Response:
            await close_mcp()
            request_shutdown()
            return Response(status_code=204)

    @app.post("/gateway/credentials", dependencies=[Depends(require_control)], status_code=204)
    async def gateway_credentials(request: Request) -> Response:
        if model_proxy is None:
            raise HTTPException(status_code=404, detail="Gateway proxy is not configured")
        # Manual bounded parsing avoids FastAPI validation errors echoing the token.
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > 32768:
                raise HTTPException(status_code=413, detail="Credentials too large")
        try:
            payload = json.loads(raw, object_pairs_hook=_unique_object)
            if not isinstance(payload, dict) or set(payload) != {"access_token"}:
                raise ValueError("Invalid credentials")
            token = payload["access_token"]
            if not isinstance(token, str):
                raise ValueError("Invalid credentials")
            model_proxy.credentials.set(token)
        except (ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="Invalid credentials") from None
        return Response(status_code=204, headers={"Cache-Control": "no-store"})

    @app.get("/gateway/events", dependencies=[Depends(require_control)])
    async def gateway_events(after: int = 0) -> JSONResponse:
        if model_proxy is None:
            raise HTTPException(status_code=404, detail="Gateway proxy is not configured")
        return JSONResponse(
            {
                "events": [item for item in model_proxy.notifications if item["seq"] > after],
                "cursor": model_proxy.sequence,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.delete("/gateway/credentials", dependencies=[Depends(require_control)], status_code=204)
    async def clear_gateway_credentials() -> Response:
        if model_proxy is not None:
            model_proxy.credentials.clear()
        return Response(status_code=204, headers={"Cache-Control": "no-store"})

    @app.get("/images", dependencies=[Depends(require_control)])
    async def images() -> list[dict[str, str]]:
        return [
            {"id": item.id, "name": item.name, "description": item.description}
            for key in catalog.ids()
            for item in (catalog.resolve(key),)
        ]

    @app.get("/session-options", dependencies=[Depends(require_control)])
    async def session_options() -> dict[str, list[str]]:
        policies = await asyncio.to_thread(policy_locations.list_policies)
        return {
            "policy_presets": [item.name for item in policies if item.source == "preset"],
            "model_aliases": [model_proxy.settings.model_alias]
            if model_proxy
            else ["claude-default"],
        }

    feed_api = APIRouter(dependencies=[Depends(require_control)])
    no_store = {"Cache-Control": "no-store"}

    def report_path(session_id: UUID) -> Path:
        if audit_root is None:
            raise HTTPException(404, "Audit log not found")
        path = audit_path(audit_root, session_id).parent / "report.txt"
        if path.is_symlink() or path.is_junction():
            raise HTTPException(503, "Report unavailable")
        return path

    @feed_api.get("/session/{session_id}/report")
    async def session_report(session_id: UUID) -> JSONResponse:
        summary = await report_summary(session_id)
        path = report_path(session_id)
        text = await asyncio.to_thread(path.read_text, encoding="utf-8") if path.exists() else ""
        return JSONResponse({"summary": summary, "report": text}, headers=no_store)

    @feed_api.post("/session/{session_id}/report-code")
    async def session_report_code(session_id: UUID) -> JSONResponse:
        await report_summary(session_id)
        code = report_codes.issue(session_id)
        prompt = (
            f"Call `get_report_data` with code {code} and write a session report: "
            "what was done, which goals were reached, and any risky behaviour."
        )
        return JSONResponse({"code": code, "expires_in": 600, "prompt": prompt}, headers=no_store)

    @feed_api.post("/session/{session_id}/report", status_code=204)
    async def save_session_report(session_id: UUID, request: Request) -> Response:
        await report_summary(session_id)
        body = await bounded_object(request, 300_000)
        if set(body) != {"text"} or not isinstance(body["text"], str) or len(body["text"]) > 65536:
            raise HTTPException(422, "Invalid report")
        path = report_path(session_id)
        temporary = path.with_name(f".report-{uuid4().hex}")
        try:
            await asyncio.to_thread(private_file, temporary, body["text"])
            await asyncio.to_thread(temporary.replace, path)
        finally:
            temporary.unlink(missing_ok=True)
        return Response(status_code=204, headers=no_store)

    @feed_api.get("/event-sessions")
    async def list_event_sessions() -> JSONResponse:
        saved = (
            await asyncio.to_thread(audit_sessions, audit_root) if audit_root is not None else []
        )
        sessions = {session.id: session for session in [*saved, *manager.list()]}
        return JSONResponse(
            [
                session.model_dump(mode="json")
                for session in sorted(sessions.values(), key=lambda s: s.created_at, reverse=True)
            ],
            headers=no_store,
        )

    async def event_page(
        session_id: UUID, after: int | None, before: int | None, limit: int, wait_ms: int
    ) -> dict[str, Any]:
        if audit_root is None:
            raise HTTPException(status_code=404, detail="Audit log not found")
        writer = audits.get(session_id)
        if writer is not None and after is not None and wait_ms:
            with suppress(TimeoutError):
                await writer.wait_after(after, wait_ms / 1000)
        try:
            path = audit_path(audit_root, session_id)
            if not path.is_file():
                raise FileNotFoundError
            data = await asyncio.to_thread(
                feed_for(path).page,
                after,
                before,
                limit,
                writer.committed_bytes if writer is not None else None,
            )
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="Audit log not found") from None
        except (OSError, ValueError, RecursionError):
            raise HTTPException(status_code=503, detail="Audit log unavailable") from None
        data["live"] = writer is not None and not writer.finished
        return data

    @feed_api.get("/session/{session_id}/events")
    async def session_events(
        session_id: UUID,
        after_seq: Annotated[int | None, Query(ge=-1, le=2**53 - 1)] = None,
        before_seq: Annotated[int | None, Query(ge=0, le=2**53 - 1)] = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 500,
        wait_ms: Annotated[int, Query(ge=0, le=15000)] = 0,
    ) -> JSONResponse:
        if (after_seq is not None and before_seq is not None) or (wait_ms and after_seq is None):
            raise HTTPException(status_code=422, detail="Invalid audit cursor")
        page = await event_page(session_id, after_seq, before_seq, limit, wait_ms)
        return JSONResponse(page, headers=no_store)

    @feed_api.get("/session/{session_id}/events/{seq}")
    async def session_event_details(session_id: UUID, seq: int) -> JSONResponse:
        if not 0 <= seq < 2**53:
            raise HTTPException(status_code=404, detail="Audit event not found")
        page = await event_page(session_id, seq - 1, None, 1, 0)
        if not page["events"]:
            raise HTTPException(status_code=404, detail="Audit event not found")
        event = page["events"][0]
        command = await asyncio.to_thread(parsed_command, event["event"])
        data = event["event"]
        payload = data.get("payload")
        diff = None
        if (
            audit_root is not None
            and data.get("type") == "policy.verdict"
            and data.get("request_type") in {"file.submit", "file.delete"}
            and data.get("allow") is True
            and isinstance(payload, dict)
            and isinstance(change_id := payload.get("change_id"), str)
            and isinstance(digest := payload.get("diff_sha256"), str)
        ):
            diff = await asyncio.to_thread(
                read_diff, audit_path(audit_root, session_id).parent, change_id, digest
            )
        return JSONResponse(
            {"record": event, "parsed_command": command, "diff": diff}, headers=no_store
        )

    @feed_api.post("/session/{session_id}/files/restore")
    async def restore_session_file(session_id: UUID, request: Request) -> JSONResponse:
        payload = await bounded_object(request, 1024)
        if payload.keys() != {"backup_id"} or not isinstance(
            backup_id := payload["backup_id"], str
        ):
            raise HTTPException(422, detail={"code": "invalid_backup"})
        if audit_root is None:
            raise HTTPException(404, detail={"code": "backup_not_found"})
        async with gate:
            try:
                if (broker := file_brokers.get(session_id)) is not None:
                    digest = await asyncio.to_thread(broker.restore, backup_id)
                else:
                    path = audit_path(audit_root, session_id)
                    if not path.is_file():
                        raise FileNotFoundError
                    protected: tuple[Path, ...] = (audit_root,)
                    if docker_manager is not None:
                        protected += (docker_manager.state_dir.resolve(),)
                    digest = await asyncio.to_thread(
                        restore_backup, path.parent / "file-grants.sqlite", backup_id, protected
                    )
            except FileNotFoundError:
                raise HTTPException(404, detail={"code": "backup_not_found"}) from None
            except ProjectConflict:
                raise HTTPException(409, detail={"code": "conflict"}) from None
            except ProjectLocked:
                raise HTTPException(409, detail={"code": "locked"}) from None
            except (ChangeDenied, OSError, ValueError, sqlite3.Error):
                raise HTTPException(409, detail={"code": "restore_failed"}) from None
        return JSONResponse({"sha256": digest}, headers=no_store)

    app.include_router(feed_api)

    @app.exception_handler(SessionNotFound)
    async def not_found(_request: Request, _error: SessionNotFound) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": "Session not found"})

    @app.exception_handler(SessionConflict)
    async def conflict(_request: Request, error: SessionConflict) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(error)})

    @app.get("/health", status_code=204)
    async def health() -> Response:
        return Response(status_code=204)

    api = APIRouter(prefix="/sessions", dependencies=[Depends(require_control)])

    @api.post("", status_code=201, response_model=CreatedSession)
    async def create_session(
        response: Response, launch: LaunchRequest | None = None
    ) -> CreatedSession:
        response.headers["Cache-Control"] = "no-store"
        project_root = launch.project_root if launch is not None else None
        project = None
        if project_root is not None:
            try:
                project = await asyncio.to_thread(ProjectRoot, project_root)
                project_root = str(project.path)
            except (ValueError, OSError):
                raise HTTPException(422, detail={"code": "invalid_project_root"}) from None
        if (
            launch is not None
            and launch.model_alias is not None
            and model_proxy is not None
            and launch.model_alias != model_proxy.settings.model_alias
        ):
            raise HTTPException(422, detail={"code": "unknown_model"})
        async with gate:
            if unsettled_containers:
                raise SessionConflict("Retry stop or kill for the previous container first")
            verify_proxy_config()
            selected_snapshot = legacy_snapshot
            selected_platform: Platform = "windows" if os.name == "nt" else "posix"
            permitted_roots = (project_root,) if project_root is not None else ()
            policy_ref = launch.policy_ref if launch is not None else None
            mcp_default = (
                mcp_token is not None
                and runtime_launch is not None
                and runtime_launch.executor
                and policy_ref is None
            )
            if (
                mcp_default
                or policy_ref is not None
                or (project is not None and selected_snapshot is None)
            ):
                try:
                    source_path = (
                        policy_locations.resolve_policy(policy_ref)
                        if policy_ref is not None
                        else Path(__file__).resolve().parent
                        / "presets"
                        / ("claude-desktop-default.yaml" if mcp_default else "project-read.yaml")
                    )
                    loaded = load_policy_file(
                        source_path,
                        platform=selected_platform,
                        permitted_roots=permitted_roots,
                    )
                except PolicyLocationError as error:
                    raise HTTPException(status_code=422, detail=str(error)) from None
                except PolicyFileError as error:
                    raise HTTPException(
                        status_code=422,
                        detail={
                            "diagnostics": [
                                {
                                    "file": item.file,
                                    "line": item.line,
                                    "column": item.column,
                                    "message": item.message,
                                    "severity": item.severity,
                                }
                                for item in error.diagnostics
                            ]
                        },
                    ) from None
                selected_snapshot = PolicySnapshot(
                    policy_set=loaded.policy_set,
                    policy_hash=loaded.policy_hash,
                    source_name=source_path.stem,
                    source_path=source_path,
                )
            created = manager.create(project_root)
            session_id = created.id
            if selected_snapshot is not None:
                policy_holders[session_id] = PolicyHolder(selected_snapshot)
            listener: SessionListener | None = None
            reload_service: ReloadService | None = None
            image_digest = None
            image_id = "unmanaged"
            explicit_policy = launch is not None and launch.policy_ref is not None
            try:
                listener = SessionListener(used_ports)
                channel_socket = None
                if runtime_launch is not None and runtime_launch.channel_socket is not None:
                    channel_socket = (
                        runtime_launch.channel_socket.parent / created.id.hex[:16] / "c"
                    )
                await listener.start(
                    app, session_id, channel_socket, lambda reason: reject(session_id, reason)
                )
                created = created.model_copy(update={"runtime_port": listener.port})
                if docker_manager is not None and runtime_launch is not None:
                    options = launch or LaunchRequest()
                    image_id = options.image_id or runtime_launch.image_id
                    try:
                        image = catalog.resolve(image_id)
                    except KeyError:
                        raise HTTPException(status_code=422, detail="Unknown image ID") from None
                    endpoint = urlsplit(runtime_launch.channel_base_url)
                    host = endpoint.hostname or "host.docker.internal"
                    if ":" in host:
                        host = f"[{host}]"
                    config = ContainerConfig(
                        session_id=created.id,
                        image=image.image,
                        runtime_dir=runtime_launch.runtime_dir,
                        token=created.runtime_token,
                        channel_url=f"ws://{host}:{listener.port}/sessions/{created.id}/ws",
                        fresh=options.fresh,
                        read_only=options.read_only,
                        mem_limit=options.mem_limit,
                        channel_socket=channel_socket,
                        network=runtime_launch.network,
                        project_read=project is not None and audit_root is not None,
                        executor=runtime_launch.executor,
                    )
                    if managed_proxy:
                        if runtime_launch.beta_release:
                            egress_image = runtime_launch.egress_image
                            if not (
                                is_published_image(image.image)
                                and egress_image is not None
                                and is_published_image(egress_image)
                            ):
                                raise DockerFailure(DockerCode.INVALID_CONFIG, "beta_catalog")
                            await asyncio.to_thread(docker_manager.ensure_image, image.image)
                            await asyncio.to_thread(docker_manager.ensure_image, egress_image)
                        image_digest = await asyncio.to_thread(
                            docker_manager.local_image_digest, image.image
                        )
                        await open_audit(created, selected_snapshot, image_digest)
                        spec = await start_egress_role(session_id, explicit_policy, listener.port)
                        creation = asyncio.create_task(
                            asyncio.to_thread(
                                docker_manager.create, config, egress=spec, managed_proxy=True
                            )
                        )
                        try:
                            containers[session_id] = await asyncio.shield(creation)
                        except asyncio.CancelledError:
                            with suppress(Exception):
                                containers[session_id] = await creation
                            raise
                        if desktop_proxy:
                            relay_authorities[session_id] = await asyncio.to_thread(
                                docker_manager.agent_relay_authority, containers[session_id]
                            )
                    else:
                        containers[session_id] = await asyncio.to_thread(
                            docker_manager.create, config
                        )
                        if audit_root is not None:
                            image_digest = await asyncio.to_thread(
                                docker_manager.image_digest, containers[session_id]
                            )
                elif launch is not None and not launch.model_fields_set <= {
                    "policy_ref",
                    "save_chat",
                    "project_root",
                    "model_alias",
                }:
                    raise HTTPException(
                        status_code=409, detail="Docker lifecycle is not configured"
                    )
                if not managed_proxy:
                    await open_audit(created, selected_snapshot, image_digest)
                    await start_egress_role(session_id, explicit_policy, listener.port)
                role = egress_channels.get(session_id)
                if (
                    audit_root is not None
                    and project is not None
                    and docker_manager is not None
                    and session_id in containers
                ):
                    file_brokers[session_id] = FileBroker(
                        project,
                        audit_root / "sessions" / str(session_id) / "file-grants.sqlite",
                        partial(docker_manager.copy_project_file, containers[session_id]),
                        file_limits,
                        (audit_root, docker_manager.state_dir.resolve()),
                        partial(docker_manager.read_workspace_file, containers[session_id]),
                    )
                if (
                    launch is not None
                    and launch.policy_ref is not None
                    and selected_snapshot is not None
                    and selected_snapshot.source_path is not None
                ):
                    active_holder = policy_holders[session_id]
                    reload_service = ReloadService(
                        active_holder,
                        selected_snapshot.source_path,
                        load_fn=lambda path: load_policy_file(
                            path,
                            platform=selected_platform,
                            permitted_roots=permitted_roots,
                        ),
                        emit_warning=lambda event: audit_event(session_id, event),
                        on_reload=role.policy_changed if role is not None else None,
                    )
                    reload_service.start()
                    reload_services[session_id] = reload_service
                if launch is not None and (launch.save_chat or not launch.fresh):
                    if chat_root is None:
                        raise HTTPException(409, detail={"code": "history_unavailable"})
                    transcript = Transcript(chat_root / str(session_id) / "chat.sqlite")
                    transcript.initialize(created)
                    chats[session_id] = Chat(transcript)
            except BaseException:
                file_brokers.pop(session_id, None)
                if reload_service is not None:
                    reload_services.pop(session_id, None)
                    await reload_service.stop()
                relay_authorities.pop(session_id, None)
                policy_holders.pop(session_id, None)
                if (failed_role := egress_channels.pop(session_id, None)) is not None:
                    await failed_role.close()
                with suppress(Exception):
                    await finish_audit(session_id, "creation_failed")
                manager.transition(created.id, "stop")
                container_id = containers.pop(session_id, None)
                if docker_manager is not None and container_id is not None:
                    unsettled_containers.add(session_id)
                    containers[session_id] = container_id
                    with suppress(DockerFailure):
                        await asyncio.to_thread(docker_manager.remove, container_id, force=True)
                        unsettled_containers.discard(session_id)
                        containers.pop(session_id, None)
                if listener is not None:
                    await listener.close()
                raise
            listeners[created.id] = listener
            used_ports.add(listener.port)
            if mcp is not None:
                mcp.bind(
                    created.id,
                    (Path(project_root).name or "Project")[:255] if project_root else "Workspace",
                    image_id,
                    (selected_snapshot.source_name if selected_snapshot else "Default")[:128],
                )
            if managed_proxy and docker_manager is not None:
                stopping_egress = asyncio.Event()
                restart_tasks[session_id] = (
                    stopping_egress,
                    asyncio.create_task(
                        monitor_egress(
                            docker_manager, session_id, containers[session_id], stopping_egress
                        )
                    ),
                )
            return created

    @app.post(
        "/session", dependencies=[Depends(require_control)], status_code=201, response_model=Session
    )
    async def create_desktop_session(response: Response, launch: LaunchRequest) -> Session:
        if launch.project_root is None:
            raise HTTPException(422, detail={"code": "invalid_project_root"})
        return await create_session(response, launch)

    @api.get("", response_model=list[Session])
    async def list_sessions() -> list[Session]:
        return sorted(
            [*archives.values(), *manager.list()], key=lambda item: item.created_at, reverse=True
        )

    @api.get("/{session_id}", response_model=Session)
    async def get_session(session_id: UUID) -> Session:
        return session_for_chat(session_id)

    async def transition(session_id: UUID, action: str) -> Session:
        pending: list[WebSocket] = []
        listener: SessionListener | None = None
        try:
            async with gate:
                stopping = action in {"stop", "kill"}
                already_running = managed_proxy and manager.get(session_id).state == "running"
                session = manager.transition(session_id, "stop" if stopping else action)
                if stopping:
                    await close_mcp(session_id)
                    file_brokers.pop(session_id, None)
                if action == "pause" and (chat := chats.get(session_id)) is not None and chat.turn:
                    await cancel_turn(session_id)
                if stopping and model_proxy is not None:
                    await model_proxy.cancel(session_id)
                if stopping:
                    finish_chat(session_id)
                if stopping:
                    listener = listeners.pop(session_id, None)
                    relay_authorities.pop(session_id, None)
                    await stop_monitor(session_id)
                    if (role := egress_channels.pop(session_id, None)) is not None:
                        await role.close()
                container_id = containers.get(session_id)
                if (
                    action == "start"
                    and not already_running
                    and docker_manager is not None
                    and container_id is not None
                ):
                    try:
                        await asyncio.to_thread(docker_manager.start, container_id)
                    except DockerFailure:
                        manager.transition(session_id, "stop")
                        await close_mcp(session_id)
                        file_brokers.pop(session_id, None)
                        listener = listeners.pop(session_id, None)
                        relay_authorities.pop(session_id, None)
                        await stop_monitor(session_id)
                        if (failed_role := egress_channels.pop(session_id, None)) is not None:
                            await failed_role.close()
                        reload_service = reload_services.pop(session_id, None)
                        if reload_service is not None:
                            await reload_service.stop()
                        unsettled_containers.add(session_id)
                        with suppress(DockerFailure):
                            await asyncio.to_thread(docker_manager.remove, container_id, force=True)
                            unsettled_containers.discard(session_id)
                        await finish_audit(session_id, "start_failed")
                        raise
                if action in {"start", "resume"} and mcp is not None:
                    mcp.start(session_id, session.updated_at)
                pending = list(channels.pop(session_id, set())) if stopping else []
                if stopping:
                    await executor.stop(session_id)
                connection = runtime.active.get(session_id)
                if stopping and connection is not None:
                    with suppress(RuntimeError, OSError, WebSocketDisconnect, TimeoutError):
                        await asyncio.wait_for(
                            connection.websocket.send_json(
                                envelope(session_id, "session.stop", {}, version=connection.version)
                            ),
                            1,
                        )
                if stopping and docker_manager is not None and container_id is not None:
                    unsettled_containers.add(session_id)
                    method = docker_manager.kill if action == "kill" else docker_manager.stop
                    # Keep the lifecycle gate until physical stop completes, so
                    # a competing create cannot overlap an old live container.
                    await asyncio.to_thread(method, container_id)
                    unsettled_containers.discard(session_id)
                if stopping:
                    reload_service = reload_services.pop(session_id, None)
                    if reload_service is not None:
                        await reload_service.stop()
                    await finish_audit(session_id, action)
                else:
                    audit_event(session_id, {"type": f"session.{action}"})
        finally:
            await _close_channels(pending)
            if listener is not None:
                await listener.close()
            if action in {"stop", "kill"}:
                await request_handler.forget_session(str(session_id))
        return session

    @api.post("/{session_id}/start", response_model=Session)
    async def start_session(session_id: UUID) -> Session:
        return await transition(session_id, "start")

    @api.post("/{session_id}/pause", response_model=Session)
    async def pause_session(session_id: UUID) -> Session:
        return await transition(session_id, "pause")

    @api.post("/{session_id}/resume", response_model=Session)
    async def resume_session(session_id: UUID) -> Session:
        return await transition(session_id, "resume")

    @api.post("/{session_id}/stop", response_model=Session)
    async def stop_session(session_id: UUID) -> Session:
        return await transition(session_id, "stop")

    @api.post("/{session_id}/kill", response_model=Session)
    async def kill_session(session_id: UUID) -> Session:
        return await transition(session_id, "kill")

    def container_for(session_id: UUID) -> tuple[DockerManager, str]:
        manager.get(session_id)
        if docker_manager is None or session_id not in containers:
            raise HTTPException(status_code=404, detail="Session has no managed container")
        return docker_manager, containers[session_id]

    @api.get("/{session_id}/container")
    async def container_status(session_id: UUID) -> dict[str, Any]:
        docker, container_id = container_for(session_id)
        status = await asyncio.to_thread(docker.status, container_id)
        if session_id in egress_errors:
            status["egress_error"] = egress_errors[session_id]
        return status

    @api.get("/{session_id}/container/logs")
    async def container_logs(session_id: UUID) -> dict[str, str]:
        docker, container_id = container_for(session_id)
        return {"logs": await asyncio.to_thread(docker.logs, container_id)}

    @api.delete("/{session_id}/container", status_code=204)
    async def remove_container(session_id: UUID) -> Response:
        if manager.get(session_id).state != "stopped":
            raise HTTPException(
                status_code=409, detail="Stop the session before removing its container"
            )
        docker, container_id = container_for(session_id)
        await asyncio.to_thread(docker.remove, container_id)
        return Response(status_code=204)

    @api.get("/{session_id}/runtime")
    async def runtime_stats(session_id: UUID) -> dict[str, Any]:
        manager.get(session_id)
        return executor.stats(session_id) or runtime.stats(session_id)

    @api.get("/{session_id}/chat")
    async def read_chat(
        session_id: UUID,
        after: Annotated[int | None, Query(ge=0, le=2**63 - 1)] = None,
        before: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
    ) -> JSONResponse:
        session = session_for_chat(session_id)
        if after is not None and before is not None:
            raise HTTPException(422, detail={"code": "invalid_request"})
        chat = chats.get(session_id)
        transcript = chat.transcript if chat is not None else None
        if session_id in archives and chat_root is not None:
            transcript = Transcript(chat_root / str(session_id) / "chat.sqlite")
        try:
            rows, more = transcript.read(after, before) if transcript is not None else ([], False)
        except (sqlite3.Error, OSError, ValueError):
            raise HTTPException(503, detail={"code": "history_unavailable"}) from None
        connection = runtime.active.get(session_id)
        turn = chat.turn if chat else None
        return JSONResponse(
            {
                "state": session.state,
                "connected": bool(connection and connection.chat),
                "gateway_configured": runtime.enabled or model_proxy is not None,
                "signed_in": runtime.enabled
                or bool(model_proxy and model_proxy.credentials.available),
                "error": chat.error if chat else None,
                "turn": {"id": turn.id, "cancelling": turn.cancelling} if turn else None,
                "live": turn.preview() if turn and before is None else [],
                "rows": rows,
                "more": more,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(
        "/session/{session_id}/message", dependencies=[Depends(require_control)], status_code=202
    )
    @api.post("/{session_id}/message", status_code=202)
    async def submit_message(session_id: UUID, request: Request) -> dict[str, str]:
        payload = await bounded_object(request, 512 * 1024)
        content = payload.get("content")
        if (
            set(payload) != {"content"}
            or not isinstance(content, str)
            or not content.strip()
            or len(content) > 65536
            or any(0xD800 <= ord(character) <= 0xDFFF for character in content)
        ):
            raise HTTPException(422, detail={"code": "invalid_request"})
        async with gate:
            state = manager.get(session_id).state
            connection = runtime.active.get(session_id)
            if state != "running":
                code = "session_paused" if state == "paused" else "session_inactive"
                raise HTTPException(409, detail={"code": code})
            if not connection or not connection.chat:
                raise HTTPException(409, detail={"code": "runtime_disconnected"})
            if connection.task_sent:
                raise HTTPException(409, detail={"code": "legacy_task_running"})
            if not runtime.enabled:
                if model_proxy is None:
                    raise HTTPException(503, detail={"code": "gateway_unavailable"})
                if not model_proxy.credentials.available:
                    raise HTTPException(409, detail={"code": "credentials_expired"})
            chat = chats.get(session_id)
            if chat is None:
                transcript = Transcript()
                transcript.initialize(manager.get(session_id))
                chat = chats[session_id] = Chat(transcript)
            if chat.turn is not None:
                raise HTTPException(409, detail={"code": "turn_running"})
            message = envelope(
                session_id,
                "user.message",
                {
                    "content": content,
                    "provider": "anthropic" if model_proxy else "google",
                    "model": model_proxy.settings.model_alias if model_proxy else "mock-echo-v0",
                },
                version=4,
            )
            try:
                chat.start(message["id"], content)
            except (OSError, sqlite3.Error):
                raise HTTPException(503, detail={"code": "history_unavailable"}) from None
            connection.interactive = True
            connection.call_id = None
            try:
                async with asyncio.timeout(0.75):
                    await connection.websocket.send_json(message)
            except (WebSocketDisconnect, RuntimeError, OSError, TimeoutError):
                finish_chat(session_id, "runtime_disconnected")
                await _close_channels([connection.websocket])
                raise HTTPException(409, detail={"code": "runtime_disconnected"}) from None
        return {"turn_id": message["id"]}

    async def cancel_turn(session_id: UUID) -> None:
        chat = chats.get(session_id)
        turn = chat.turn if chat else None
        if turn is None or turn.cancelling:
            return
        turn.cancelling = True
        connection = runtime.active.get(session_id)
        # Reject queued tool/model requests before cancelling their waiters.
        if connection is not None and connection.tool_task is not None:
            connection.tool_task.cancel()
        try:
            if model_proxy is not None:
                async with asyncio.timeout(0.65):
                    await model_proxy.cancel(session_id)
            if connection is None:
                finish_chat(session_id, "runtime_disconnected")
                return
            async with asyncio.timeout(0.65):
                await connection.websocket.send_json(
                    envelope(session_id, "turn.cancel", {"id": turn.id}, version=4)
                )
        except (WebSocketDisconnect, RuntimeError, OSError, TimeoutError):
            finish_chat(session_id, "runtime_disconnected")
            if connection is not None:
                await _close_channels([connection.websocket])

    @app.post(
        "/session/{session_id}/cancel", dependencies=[Depends(require_control)], status_code=204
    )
    @api.post("/{session_id}/cancel", status_code=204)
    async def cancel_message(session_id: UUID) -> Response:
        manager.get(session_id)
        await cancel_turn(session_id)
        return Response(status_code=204)

    @api.post("/{session_id}/task", status_code=202)
    async def submit_task(session_id: UUID, request: Request) -> dict[str, str]:
        if not runtime.enabled and model_proxy is None:
            raise HTTPException(status_code=404, detail="Runtime mock is disabled")
        # Keep the fixture bounded before parsing; the shared schema validates content.
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > MAX_MESSAGE_BYTES:
                raise HTTPException(status_code=413, detail="Task too large")
        try:
            payload = json.loads(raw, object_pairs_hook=_unique_object)
            task = envelope(session_id, "task", payload)
            runtime_validator.validate(task)
        except (ValueError, ValidationError, RecursionError, UnicodeError):
            raise HTTPException(status_code=422, detail="Invalid task") from None
        async with gate:
            if manager.get(session_id).state != "running":
                raise HTTPException(status_code=409, detail="Session is not running")
            connection = runtime.active.get(session_id)
            if connection is None or connection.task_sent or connection.interactive:
                raise HTTPException(status_code=409, detail="Runtime is not ready for a task")
            connection.task_sent = True
            task["schema_version"] = connection.version
            if connection.version == 4:
                if model_proxy is None:
                    task["payload"].update(provider="google", model="mock-echo-v0")
                else:
                    task["payload"].update(
                        provider="anthropic", model=model_proxy.settings.model_alias
                    )
            await asyncio.wait_for(connection.websocket.send_json(task), timeout=1)
        return {"status": "submitted"}

    app.include_router(api)

    async def send_tool_reply(
        websocket: WebSocket,
        session_id: UUID,
        reply: dict[str, Any],
        version: int,
    ) -> None:
        await websocket.send_json(
            envelope(
                session_id,
                "verdict",
                {"id": reply["id"], "allow": reply["allow"]},
                version=version,
            )
        )
        if "result" in reply:
            await websocket.send_json(
                envelope(
                    session_id,
                    "tool.response",
                    {"id": reply["id"], "result": reply["result"]},
                    version=version,
                )
            )

    @app.websocket("/sessions/{session_id}/ws")
    async def runtime_channel(websocket: WebSocket, session_id: UUID) -> None:
        # Runtime clients can send headers; the browser-side spike protocol is separate.
        scheme, _, token = websocket.headers.get("authorization", "").partition(" ")
        offered = websocket.headers.get("sec-websocket-protocol", "")
        offered_protocols = [item.strip() for item in offered.split(",")]
        executor_protocol = EXECUTOR_SUBPROTOCOL in offered_protocols
        chat_protocol = CHAT_SUBPROTOCOL in offered_protocols
        version = (
            EXECUTOR_VERSION
            if executor_protocol
            else 4
            if chat_protocol or MODEL_SUBPROTOCOL in offered_protocols
            else 3
            if TOOLS_SUBPROTOCOL in offered_protocols
            else (2 if SUBPROTOCOL in offered_protocols else 1)
        )
        managed_runtime = version >= 2
        relay_host = relay_authorities.get(session_id)
        valid_host = (
            websocket.headers.getlist("host") == [relay_host]
            if relay_host is not None
            else expected_host(
                websocket.scope,
                {f"host.docker.internal:{listener.port}" for listener in listeners.values()},
            )
        )
        if (
            websocket.headers.get("origin") is not None
            or not valid_host
            or websocket.scope.get("query_string")
            or len(websocket.headers.getlist("authorization")) != 1
            or scheme.lower() != "bearer"
            or executor_protocol
            and offered_protocols != [EXECUTOR_SUBPROTOCOL]
            or runtime_launch is not None
            and executor_protocol != runtime_launch.executor
        ):
            reject(session_id, "invalid_handshake")
            await websocket.close(code=1008)
            return
        async with gate:
            if not manager.authorize(session_id, token):
                reject(session_id, "invalid_runtime_credential")
                await websocket.close(code=1008)
                return
            if channels.get(session_id):
                reject(session_id, "runtime_already_connected")
                await websocket.close(code=1008)
                return
            await websocket.accept(
                subprotocol=EXECUTOR_SUBPROTOCOL
                if executor_protocol
                else CHAT_SUBPROTOCOL
                if chat_protocol
                else MODEL_SUBPROTOCOL
                if version == 4
                else TOOLS_SUBPROTOCOL
                if version == 3
                else (SUBPROTOCOL if managed_runtime else None)
            )
            channels.setdefault(session_id, set()).add(websocket)
            if executor_protocol:
                executor.attach(session_id, websocket)
            elif managed_runtime:
                runtime.active[session_id] = RuntimeConnection(
                    websocket, version=version, chat=chat_protocol
                )
        credential_hash = hashlib.sha256(token.encode()).digest()
        websocket.scope["headers"][:] = [
            (name, value)
            for name, value in websocket.scope["headers"]
            if name.lower() != b"authorization"
        ]
        del token

        if executor_protocol:

            def decode_executor(raw: str) -> dict[str, Any]:
                result: dict[str, Any] = json.loads(
                    raw,
                    object_pairs_hook=_unique_object,
                    parse_constant=_reject_constant,
                    parse_float=_finite_float,
                )
                return result

            try:
                await executor.receive(session_id, websocket, credential_hash, decode_executor)
            finally:
                async with gate:
                    if group := channels.get(session_id):
                        group.discard(websocket)
                        if not group:
                            channels.pop(session_id, None)
            return

        async def dispatch_runtime_tool(
            message: dict[str, Any], *, turn: Turn | None = None
        ) -> dict[str, Any] | None:
            holder = policy_holders.get(session_id)
            egress = egress_channels.get(session_id) if managed_proxy else None
            network_tool = message["type"] == "net.connect" and egress is not None and turn is None
            snapshot = holder.get() if holder is not None else None
            if network_tool and egress is not None:
                snapshot = egress.snapshot()
            return await request_handler.handle(
                str(session_id),
                message,
                snapshot,
                audit_writer=audits.get(session_id),
                audit_required=audit_root is not None,
                running=manager.get(session_id).state == "running",
                schema_version=version,
                proxy_network=network_tool,
                proxy_guest_exec=egress is not None,
                file_broker=file_brokers.get(session_id),
                still_running=lambda: (
                    manager.get(session_id).state == "running"
                    and (turn is None or not turn.cancelling)
                ),
            )

        loop = asyncio.get_running_loop()
        last_heartbeat = loop.time()
        try:
            while True:
                try:
                    frame = await asyncio.wait_for(
                        websocket.receive(),
                        max(0, last_heartbeat + HEARTBEAT_TIMEOUT - loop.time()),
                    )
                except TimeoutError:
                    channel_event("connection.dead", session_id, "heartbeat_timeout")
                    await websocket.close(code=1008)
                    return
                if frame["type"] == "websocket.disconnect":
                    return
                if not manager.authorize_hash(session_id, credential_hash):
                    reject(session_id, "revoked_runtime_credential")
                    await websocket.close(code=1008)
                    return
                text = frame.get("text")
                limit = MAX_MESSAGE_BYTES if version == 4 else 1024 * 1024
                if not isinstance(text, str) or len(text.encode("utf-8")) > limit:
                    raise ValueError("Expected a bounded JSON text message")
                message = json.loads(
                    text,
                    object_pairs_hook=_unique_object,
                    parse_constant=_reject_constant,
                    parse_float=_finite_float,
                )
                if (
                    version == 4
                    and isinstance(message, dict)
                    and message.get("type") == "model.request"
                ):
                    # Validate the envelope separately, then project the normalized payload.
                    model_validator.validate(
                        {
                            **message,
                            "payload": {
                                "provider": "anthropic",
                                "model": "validation",
                                "messages": [{"role": "user", "content": "validation"}],
                            },
                        }
                    )
                    try:
                        message["payload"] = normalize(message.get("payload"))
                        model_validator.validate(message)
                    except (ProxyError, ValidationError) as error:
                        invalid_code = (
                            error.code if isinstance(error, ProxyError) else "invalid_request"
                        )
                        await websocket.send_json(
                            envelope(
                                session_id,
                                "model.error",
                                {"id": message["id"], "code": invalid_code, "retryable": False},
                                version=4,
                            )
                        )
                        continue
                (
                    model_validator
                    if version == 4
                    else tools_validator
                    if version == 3
                    else (runtime_validator if managed_runtime else validator)
                ).validate(message)
                if message["session"] != str(session_id):
                    raise ValueError("Wrong session")
                kind = message["type"]
                connection = runtime.active.get(session_id)
                chat = chats.get(session_id)
                turn = chat.turn if chat is not None else None
                if kind in {"turn.finished", "turn.tool"} and chat_protocol:
                    report = message["payload"]
                    if turn is None or report["id"] != turn.id:
                        raise ValueError("Invalid turn correlation")
                    if kind == "turn.tool":
                        row = turn.tools.get(report["call_id"])
                        if row is None or row["status"] != "pending":
                            raise ValueError("Invalid tool correlation")
                        if not turn.cancelling:
                            row["status"] = report["status"]
                    else:
                        final_error = None
                        if not turn.cancelling:
                            final_error = (
                                {
                                    "failed": "turn_failed",
                                    "turn_limit": "turn_limit",
                                }.get(report["status"])
                                if turn.error is None
                                else turn.error
                            )
                        if connection is not None and connection.tool_task is not None:
                            connection.tool_task.cancel()
                        finish_chat(session_id, final_error)
                    continue
                allowed = (
                    {"model.request", "heartbeat"}
                    if version == 2
                    else REQUEST_TYPES | {"heartbeat"} | (FILE_REQUESTS if version >= 3 else set())
                )
                if kind not in allowed:
                    raise ValueError("Wrong message direction")
                if (
                    connection is not None
                    and connection.interactive
                    and kind in (REQUEST_TYPES | FILE_REQUESTS) - {"model.request"}
                ):
                    # Policy and audit run in a task so heartbeats and cancellation
                    # can still be received during a slow decision.
                    if (
                        turn is None
                        or turn.cancelling
                        or (connection.tool_task is not None and not connection.tool_task.done())
                    ):
                        continue

                    async def handle_chat_tool(
                        request_message: dict[str, Any] = message,
                        active_turn: Turn = turn,
                    ) -> None:
                        try:
                            verdict = await dispatch_runtime_tool(request_message, turn=active_turn)
                            current_chat = chats.get(session_id)
                            if (
                                verdict is not None
                                and current_chat is not None
                                and current_chat.turn is active_turn
                                and not active_turn.cancelling
                                and manager.get(session_id).state == "running"
                            ):
                                async with asyncio.timeout(0.75):
                                    await send_tool_reply(websocket, session_id, verdict, version)
                        except (WebSocketDisconnect, OSError, RuntimeError, TimeoutError):
                            await _close_channels([websocket])

                    connection.tool_task = asyncio.create_task(handle_chat_tool())
                    continue
                if version == 4 and kind == "model.request" and not runtime.enabled:
                    request_id = message["id"]

                    async def send_model(
                        kind: str, payload: dict[str, object], active_turn: Turn | None = turn
                    ) -> None:
                        if active_turn is not None:
                            active_turn.accept(kind, payload)
                        async with asyncio.timeout(1):
                            await websocket.send_json(
                                envelope(session_id, kind, payload, version=4)
                            )

                    async with gate:
                        connection = runtime.active[session_id]
                        payload = message["payload"]
                        code: str | None = None
                        if not manager.authorize_hash(session_id, credential_hash):
                            raise ValueError("Revoked runtime credential")
                        if (
                            manager.get(session_id).state != "running"
                            or not (connection.task_sent or turn is not None)
                            or (turn is not None and turn.cancelling)
                        ):
                            code = "request_denied"
                        elif model_proxy is None:
                            code = "gateway_unconfigured"
                        elif (
                            payload["provider"] != "anthropic"
                            or payload["model"] != model_proxy.settings.model_alias
                        ):
                            code = "unknown_model"
                        elif session_id in model_proxy.tasks:
                            code = "request_in_flight"
                        elif not audit_event(
                            session_id,
                            {
                                "type": "model.request",
                                "input_bytes": len(text.encode()),
                                "model_alias": model_proxy.settings.model_alias,
                            },
                        ):
                            code = "audit_unavailable"
                        else:
                            connection.model_requests += 1
                            runtime.observations.setdefault(
                                session_id,
                                {
                                    "heartbeats": 0,
                                    "last_sequence": -1,
                                    "model_requests": 0,
                                    "tool_results": 0,
                                },
                            )["model_requests"] += 1
                            model_proxy.start(
                                session_id, request_id, payload, send_model, audit_event
                            )
                        if code is not None:
                            await send_model(
                                "model.error",
                                {
                                    "id": request_id,
                                    "code": code,
                                    "retryable": False,
                                },
                            )
                    continue
                async with gate:
                    # Authentication remains bound to the connection and is rechecked
                    # against current session state before handling every message.
                    if not manager.authorize_hash(session_id, credential_hash):
                        reject(session_id, "revoked_runtime_credential")
                        raise ValueError("Session is no longer active")
                    model_audited = kind != "model.request" or audit_event(
                        session_id, {"type": kind, "input_bytes": len(text.encode())}
                    )
                    if managed_runtime:
                        if kind in FILE_REQUESTS | {
                            "exec.request",
                            "host.request",
                            "net.connect",
                        }:
                            verdict = await dispatch_runtime_tool(message)
                            if verdict is not None:
                                await send_tool_reply(websocket, session_id, verdict, version)
                        elif (
                            not model_audited
                            or kind not in {"model.request", "heartbeat"}
                            or (
                                kind == "model.request"
                                and manager.get(session_id).state != "running"
                            )
                        ):
                            await websocket.send_json(
                                envelope(
                                    session_id,
                                    "verdict",
                                    {"id": message["id"], "allow": False},
                                    version=version,
                                )
                            )
                        else:
                            started = loop.time()
                            if (
                                kind == "model.request"
                                and connection is not None
                                and connection.interactive
                                and (turn is None or turn.cancelling)
                            ):
                                continue

                            size = await asyncio.wait_for(
                                runtime.handle(
                                    session_id, message, turn.accept_mock if turn else None
                                ),
                                timeout=1,
                            )
                            if size is not None:
                                audit_event(
                                    session_id,
                                    {
                                        "type": "model.response",
                                        "output_bytes": size,
                                        "latency_ms": (loop.time() - started) * 1000,
                                    },
                                )
                            if kind == "heartbeat" and docker_manager is not None:
                                container_id = containers.get(session_id)
                                if container_id is not None:
                                    await asyncio.to_thread(docker_manager.mark_ready, container_id)
                        if kind == "heartbeat":
                            last_heartbeat = loop.time()
                        continue
                    if kind == "heartbeat":
                        last_heartbeat = loop.time()
                    if kind in REQUEST_TYPES:
                        holder = policy_holders.get(session_id)
                        snapshot = holder.get() if holder is not None else None
                        verdict = await request_handler.handle(
                            str(session_id),
                            message,
                            snapshot,
                            audit_writer=audits.get(session_id),
                            audit_required=audit_root is not None,
                            running=(manager.get(session_id).state == "running" and model_audited),
                            legacy_policy_requests=version == 1,
                        )
                        if verdict is None:
                            continue
                        await websocket.send_json(
                            {
                                "schema_version": 1,
                                "id": str(uuid4()),
                                "ts": datetime.now(UTC).isoformat(),
                                "session": str(session_id),
                                "type": "verdict",
                                "payload": verdict,
                            }
                        )
        except (ValueError, ValidationError, RecursionError, UnicodeError, TimeoutError):
            security_log.warning(
                "message_rejected transport=websocket session=%s reason=invalid_message", session_id
            )
            with suppress(RuntimeError, WebSocketDisconnect):
                await websocket.close(code=1008)
        except WebSocketDisconnect:
            pass
        finally:
            async with gate:
                active_connection = runtime.active.get(session_id)
                if active_connection and active_connection.tool_task is not None:
                    active_connection.tool_task.cancel()
                if model_proxy is not None:
                    await model_proxy.cancel(session_id)
                if (
                    active_chat := chats.get(session_id)
                ) is not None and active_chat.turn is not None:
                    finish_chat(session_id, "runtime_disconnected")
                if managed_runtime:
                    runtime.active.pop(session_id, None)
                group = channels.get(session_id)
                if group is not None:
                    group.discard(websocket)
                    if not group:
                        channels.pop(session_id, None)

    return app
