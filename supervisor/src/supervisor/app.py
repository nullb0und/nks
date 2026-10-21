"""Authenticated control API and fail-closed SA-7 runtime WebSocket."""

import asyncio
import json
import math
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response, WebSocket
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jsonschema import ValidationError
from pydantic import BaseModel, ConfigDict, Field
from starlette.websockets import WebSocketDisconnect

from supervisor import __version__
from supervisor.contracts import REQUEST_TYPES, message_validator
from supervisor.docker_mgr import ContainerConfig, DockerFailure, DockerManager, RuntimeLaunch
from supervisor.runtime_v0 import SUBPROTOCOL, RuntimeConnection, RuntimeV0, envelope
from supervisor.sessions import (
    CreatedSession,
    Session,
    SessionConflict,
    SessionManager,
    SessionNotFound,
)

MAX_MESSAGE_BYTES = 1024 * 1024


class LaunchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    image: str | None = Field(default=None, min_length=1, max_length=255)
    fresh: bool = True
    read_only: bool = False
    mem_limit: str = Field(default="2g", pattern=r"^[1-9][0-9]{0,4}[mMgG]$")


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
        with suppress(RuntimeError, OSError, WebSocketDisconnect, TimeoutError):
            await asyncio.wait_for(channel.close(code=1000), timeout=1)

    await asyncio.gather(*(close(channel) for channel in channels))


def create_app(
    control_token: str,
    *,
    sessions: SessionManager | None = None,
    runtime_mock: bool = False,
    docker_manager: DockerManager | None = None,
    runtime_launch: RuntimeLaunch | None = None,
) -> FastAPI:
    """One app/worker owns one session slot; tokens are never accepted in URLs."""
    if not control_token or not control_token.isascii():
        raise ValueError("A nonempty ASCII control token is required")
    if (docker_manager is None) != (runtime_launch is None):
        raise ValueError("Docker manager and runtime launch settings must be supplied together")
    manager = sessions if sessions is not None else SessionManager()
    validator = message_validator()
    runtime_validator = message_validator(2)
    runtime = RuntimeV0(enabled=runtime_mock)
    channels: dict[UUID, set[WebSocket]] = {}
    containers: dict[UUID, str] = {}
    unsettled_containers: set[UUID] = set()
    gate = asyncio.Lock()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if docker_manager is not None:
            await asyncio.to_thread(docker_manager.cleanup_orphans)
        try:
            yield
        finally:
            async with gate:
                manager.shutdown()
                pending = [channel for group in channels.values() for channel in group]
                channels.clear()
            await _close_channels(pending)
            if docker_manager is not None:
                for container_id in containers.values():
                    try:
                        await asyncio.to_thread(docker_manager.stop, container_id)
                    except DockerFailure:
                        with suppress(DockerFailure):
                            await asyncio.to_thread(docker_manager.kill, container_id)
                docker_manager.close()

    app = FastAPI(
        title="Sandboxed Agent Workbench supervisor", version=__version__, lifespan=lifespan
    )
    bearer = HTTPBearer(auto_error=False)

    @app.exception_handler(DockerFailure)
    async def docker_error(_request: Request, error: DockerFailure) -> JSONResponse:
        status = {"invalid_config": 422, "not_found": 404, "conflict": 409}.get(error.code, 503)
        return JSONResponse(
            status_code=status,
            content={
                "detail": {"code": error.code, "operation": error.operation, "message": str(error)}
            },
        )

    async def require_control(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> None:
        if (
            credentials is None
            or not credentials.credentials.isascii()
            or not secrets.compare_digest(credentials.credentials, control_token)
        ):
            raise HTTPException(
                status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Bearer"}
            )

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
        async with gate:
            if unsettled_containers:
                raise SessionConflict("Retry stop or kill for the previous container first")
            created = manager.create()
            if docker_manager is not None and runtime_launch is not None:
                options = launch or LaunchRequest()
                try:
                    config = ContainerConfig(
                        session_id=created.id,
                        image=options.image or runtime_launch.image,
                        runtime_dir=runtime_launch.runtime_dir,
                        token=created.runtime_token,
                        channel_url=f"{runtime_launch.channel_base_url.rstrip('/')}/sessions/{created.id}/ws",
                        fresh=options.fresh,
                        read_only=options.read_only,
                        mem_limit=options.mem_limit,
                        channel_socket=runtime_launch.channel_socket,
                        network=runtime_launch.network,
                    )
                    containers[created.id] = await asyncio.to_thread(docker_manager.create, config)
                except Exception:
                    manager.transition(created.id, "stop")
                    raise
            elif launch is not None:
                manager.transition(created.id, "stop")
                raise HTTPException(status_code=409, detail="Docker lifecycle is not configured")
            return created

    @api.get("", response_model=list[Session])
    async def list_sessions() -> list[Session]:
        return manager.list()

    @api.get("/{session_id}", response_model=Session)
    async def get_session(session_id: UUID) -> Session:
        return manager.get(session_id)

    async def transition(session_id: UUID, action: str) -> Session:
        pending: list[WebSocket] = []
        try:
            async with gate:
                stopping = action in {"stop", "kill"}
                session = manager.transition(session_id, "stop" if stopping else action)
                container_id = containers.get(session_id)
                if action == "start" and docker_manager is not None and container_id is not None:
                    try:
                        await asyncio.to_thread(docker_manager.start, container_id)
                    except DockerFailure:
                        manager.transition(session_id, "stop")
                        unsettled_containers.add(session_id)
                        with suppress(DockerFailure):
                            await asyncio.to_thread(docker_manager.remove, container_id, force=True)
                            unsettled_containers.discard(session_id)
                        raise
                pending = list(channels.pop(session_id, set())) if stopping else []
                connection = runtime.active.get(session_id)
                if stopping and connection is not None:
                    with suppress(RuntimeError, OSError, WebSocketDisconnect, TimeoutError):
                        await asyncio.wait_for(
                            connection.websocket.send_json(
                                envelope(session_id, "session.stop", {})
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
        finally:
            await _close_channels(pending)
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
        return await asyncio.to_thread(docker.status, container_id)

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
        return runtime.stats(session_id)

    @api.post("/{session_id}/task", status_code=202)
    async def submit_task(session_id: UUID, request: Request) -> dict[str, str]:
        if not runtime.enabled:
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
            if connection is None or connection.task_sent:
                raise HTTPException(status_code=409, detail="Runtime is not ready for a task")
            connection.task_sent = True
            await asyncio.wait_for(connection.websocket.send_json(task), timeout=1)
        return {"status": "submitted"}

    app.include_router(api)

    @app.websocket("/sessions/{session_id}/ws")
    async def runtime_channel(websocket: WebSocket, session_id: UUID) -> None:
        # Runtime clients can send headers; the browser-side spike protocol is separate.
        scheme, _, token = websocket.headers.get("authorization", "").partition(" ")
        offered = websocket.headers.get("sec-websocket-protocol", "")
        version2 = SUBPROTOCOL in [item.strip() for item in offered.split(",")]
        if websocket.headers.get("origin") is not None or scheme.lower() != "bearer":
            await websocket.close(code=1008)
            return
        async with gate:
            if not manager.authorize(session_id, token):
                await websocket.close(code=1008)
                return
            if version2 and session_id in runtime.active:
                await websocket.close(code=1008)
                return
            await websocket.accept(subprotocol=SUBPROTOCOL if version2 else None)
            channels.setdefault(session_id, set()).add(websocket)
            if version2:
                runtime.active[session_id] = RuntimeConnection(websocket)
        try:
            while True:
                frame = await websocket.receive()
                if frame["type"] == "websocket.disconnect":
                    return
                text = frame.get("text")
                if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_MESSAGE_BYTES:
                    raise ValueError("Expected a bounded JSON text message")
                message = json.loads(
                    text,
                    object_pairs_hook=_unique_object,
                    parse_constant=_reject_constant,
                    parse_float=_finite_float,
                )
                (runtime_validator if version2 else validator).validate(message)
                if message["session"] != str(session_id):
                    raise ValueError("Wrong session")
                kind = message["type"]
                allowed = (
                    {"model.request", "heartbeat"} if version2 else REQUEST_TYPES | {"heartbeat"}
                )
                if kind not in allowed:
                    raise ValueError("Wrong message direction")
                async with gate:
                    # Authentication remains bound to the connection and is rechecked
                    # against current session state before handling every message.
                    if not manager.authorize(session_id, token):
                        raise ValueError("Session is no longer active")
                    if version2:
                        if kind == "model.request" and manager.get(session_id).state != "running":
                            await websocket.send_json(
                                envelope(
                                    session_id, "verdict", {"id": message["id"], "allow": False}
                                )
                            )
                        else:
                            await asyncio.wait_for(runtime.handle(session_id, message), timeout=1)
                            if kind == "heartbeat" and docker_manager is not None:
                                container_id = containers.get(session_id)
                                if container_id is not None:
                                    await asyncio.to_thread(docker_manager.mark_ready, container_id)
                        continue
                    if kind in REQUEST_TYPES:
                        # No policy/broker exists in SA-9: nothing is executed.
                        await websocket.send_json(
                            {
                                "schema_version": 1,
                                "id": str(uuid4()),
                                "ts": datetime.now(UTC).isoformat(),
                                "session": str(session_id),
                                "type": "verdict",
                                "payload": {"id": message["id"], "allow": False},
                            }
                        )
        except (ValueError, ValidationError, RecursionError, UnicodeError, TimeoutError):
            with suppress(RuntimeError, WebSocketDisconnect):
                await websocket.close(code=1008)
        except WebSocketDisconnect:
            pass
        finally:
            async with gate:
                if version2:
                    runtime.active.pop(session_id, None)
                group = channels.get(session_id)
                if group is not None:
                    group.discard(websocket)
                    if not group:
                        channels.pop(session_id, None)

    return app
