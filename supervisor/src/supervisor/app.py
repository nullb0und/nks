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
from starlette.websockets import WebSocketDisconnect

from supervisor import __version__
from supervisor.contracts import REQUEST_TYPES, message_validator
from supervisor.sessions import (
    CreatedSession,
    Session,
    SessionConflict,
    SessionManager,
    SessionNotFound,
)

MAX_MESSAGE_BYTES = 1024 * 1024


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


def create_app(control_token: str, *, sessions: SessionManager | None = None) -> FastAPI:
    """One app/worker owns one session slot; tokens are never accepted in URLs."""
    if not control_token or not control_token.isascii():
        raise ValueError("A nonempty ASCII control token is required")
    manager = sessions if sessions is not None else SessionManager()
    validator = message_validator()
    channels: dict[UUID, set[WebSocket]] = {}
    gate = asyncio.Lock()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            async with gate:
                manager.shutdown()
                pending = [channel for group in channels.values() for channel in group]
                channels.clear()
            await _close_channels(pending)

    app = FastAPI(
        title="Sandboxed Agent Workbench supervisor", version=__version__, lifespan=lifespan
    )
    bearer = HTTPBearer(auto_error=False)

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
    async def create_session(response: Response) -> CreatedSession:
        response.headers["Cache-Control"] = "no-store"
        return manager.create()

    @api.get("", response_model=list[Session])
    async def list_sessions() -> list[Session]:
        return manager.list()

    @api.get("/{session_id}", response_model=Session)
    async def get_session(session_id: UUID) -> Session:
        return manager.get(session_id)

    async def transition(session_id: UUID, action: str) -> Session:
        async with gate:
            session = manager.transition(session_id, action)
            pending = list(channels.pop(session_id, set())) if action == "stop" else []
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

    app.include_router(api)

    @app.websocket("/sessions/{session_id}/ws")
    async def runtime_channel(websocket: WebSocket, session_id: UUID) -> None:
        # Runtime clients can send headers; the browser-side spike protocol is separate.
        scheme, _, token = websocket.headers.get("authorization", "").partition(" ")
        if websocket.headers.get("origin") is not None or scheme.lower() != "bearer":
            await websocket.close(code=1008)
            return
        async with gate:
            if not manager.authorize(session_id, token):
                await websocket.close(code=1008)
                return
            await websocket.accept()
            channels.setdefault(session_id, set()).add(websocket)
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
                validator.validate(message)
                if message["session"] != str(session_id):
                    raise ValueError("Wrong session")
                kind = message["type"]
                if kind not in REQUEST_TYPES and kind != "heartbeat":
                    raise ValueError("Wrong message direction")
                async with gate:
                    # Authentication remains bound to the connection and is rechecked
                    # against current session state before handling every message.
                    if not manager.authorize(session_id, token):
                        raise ValueError("Session is no longer active")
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
        except (ValueError, ValidationError, RecursionError, UnicodeError):
            with suppress(RuntimeError, WebSocketDisconnect):
                await websocket.close(code=1008)
        except WebSocketDisconnect:
            pass
        finally:
            async with gate:
                group = channels.get(session_id)
                if group is not None:
                    group.discard(websocket)
                    if not group:
                        channels.pop(session_id, None)

    return app
