"""Host-side dispatch of approved work over the SA-59 session channel."""

import asyncio
import logging
from collections import deque
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID, uuid4

from fastapi import WebSocket
from jsonschema import ValidationError
from starlette.websockets import WebSocketDisconnect

from supervisor.contracts import message_validator
from supervisor.runtime_v0 import envelope
from supervisor.sessions import SessionManager, SessionState

log = logging.getLogger(__name__)
EXECUTOR_VERSION = 5
EXECUTOR_SUBPROTOCOL = "sa.runtime.v5.executor"
INCOMING_LIMIT = 2 * 1024 * 1024
MAX_RUNNING = 4
KINDS = {"exec.run": "exec.result", "fs.read": "fs.read.result", "fs.write": "fs.write.result"}


def _valid_preview_cuts(
    cuts: dict[str, Any], stdout: bytes, stderr: bytes, truncated: bool
) -> bool:
    any_cut = False
    for name, stream in (("stdout", stdout), ("stderr", stderr)):
        cut = cuts[name]
        offset = cut["head_tail_join_utf8_byte_offset"]
        if offset is not None:
            if not cut["preview_cut"] or type(offset) is not int or not 0 <= offset <= len(stream):
                return False
            # A UTF-8 character boundary cannot start with a continuation byte.
            if offset < len(stream) and stream[offset] & 0xC0 == 0x80:
                return False
        any_cut |= cut["preview_cut"] or cut["capture_end_clipped"]
    return any_cut == truncated


class ExecutorUnavailable(RuntimeError):
    pass


@dataclass
class _Call:
    kind: str
    reply: asyncio.Future[dict[str, Any]]
    started: bool = False


@dataclass
class _Peer:
    websocket: WebSocket
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    calls: dict[str, _Call] = field(default_factory=dict)
    late: deque[str] = field(default_factory=lambda: deque(maxlen=128))
    sequence: int = -1
    heartbeats: int = 0


class Executor:
    def __init__(
        self,
        sessions: SessionManager,
        audit: Callable[[UUID, dict[str, Any]], bool],
    ) -> None:
        self._sessions = sessions
        self._audit = audit
        self._validator = message_validator(EXECUTOR_VERSION)
        self._peers: dict[UUID, _Peer] = {}

    def attach(self, session_id: UUID, channel: WebSocket) -> None:
        self._peers[session_id] = _Peer(channel)

    def stats(self, session_id: UUID) -> dict[str, Any] | None:
        if (peer := self._peers.get(session_id)) is None:
            return None
        return {
            "connected": True,
            "heartbeats": peer.heartbeats,
            "last_sequence": peer.sequence,
            "model_requests": 0,
            "tool_results": 0,
        }

    async def _send(
        self, peer: _Peer, session_id: UUID, kind: str, payload: dict[str, Any]
    ) -> None:
        message = envelope(session_id, kind, payload, version=EXECUTOR_VERSION)
        self._validator.validate(message)
        async with asyncio.timeout(1), peer.send_lock:
            await peer.websocket.send_json(message)

    async def approved(
        self,
        session_id: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Dispatch after the caller has approved this exact operation and session."""
        if kind not in KINDS or "request_id" in arguments:
            raise ValueError("Invalid executor operation")
        peer = self._peers.get(session_id)
        active = self._sessions.active()
        if (
            peer is None
            or active is None
            or active.id != session_id
            or active.state is not SessionState.RUNNING
        ):
            raise ExecutorUnavailable("Executor disconnected or session inactive")
        if len(peer.calls) >= MAX_RUNNING:
            raise ExecutorUnavailable("Executor busy")
        request_id = str(uuid4())
        call = _Call(kind, asyncio.get_running_loop().create_future())
        peer.calls[request_id] = call
        try:
            if on_request_id is not None:
                on_request_id(request_id)
            await self._send(peer, session_id, kind, {**arguments, "request_id": request_id})
            timeout = arguments["timeout_s"] + 2 if kind == "exec.run" else 10
            async with asyncio.timeout(timeout):
                return await call.reply
        except (asyncio.CancelledError, TimeoutError):
            peer.late.append(request_id)
            if kind == "exec.run":
                with suppress(RuntimeError, WebSocketDisconnect, OSError, TimeoutError):
                    await self._send(peer, session_id, "exec.cancel", {"request_id": request_id})
            raise
        except (RuntimeError, WebSocketDisconnect, OSError) as error:
            raise ExecutorUnavailable("Executor connection lost") from error
        finally:
            peer.calls.pop(request_id, None)
            if not call.reply.done():
                call.reply.cancel()
            elif not call.reply.cancelled():
                call.reply.exception()

    async def stop(self, session_id: UUID) -> None:
        if peer := self._peers.get(session_id):
            with suppress(RuntimeError, OSError, TimeoutError, WebSocketDisconnect):
                await self._send(peer, session_id, "session.stop", {})

    async def receive(
        self,
        session_id: UUID,
        websocket: WebSocket,
        credential: bytes,
        decode: Callable[[str], dict[str, Any]],
    ) -> None:
        peer = self._peers[session_id]
        try:
            while self._sessions.authorize_hash(session_id, credential):
                frame = await asyncio.wait_for(websocket.receive(), timeout=5)
                if frame["type"] == "websocket.disconnect":
                    return
                raw = frame.get("text")
                if not isinstance(raw, str) or len(raw.encode("utf-8")) > INCOMING_LIMIT:
                    raise ValueError("Invalid frame")
                message = decode(raw)
                self._validator.validate(message)
                if message["session"] != str(session_id):
                    raise ValueError("Wrong executor session")
                self._observe(session_id, peer, message["type"], message["payload"])
                if message["type"] == "heartbeat":
                    await self._send(peer, session_id, "heartbeat", message["payload"])
        except (
            ValueError,
            ValidationError,
            TimeoutError,
            WebSocketDisconnect,
            RecursionError,
            RuntimeError,
            OSError,
        ):
            with suppress(RuntimeError, OSError, WebSocketDisconnect):
                await websocket.close(code=1008)
        finally:
            if self._peers.get(session_id) is peer:
                self._peers.pop(session_id)
            for call in peer.calls.values():
                if not call.reply.done():
                    call.reply.set_exception(ExecutorUnavailable("Executor disconnected"))

    def _observe(self, session_id: UUID, peer: _Peer, kind: str, payload: dict[str, Any]) -> None:
        if kind == "heartbeat":
            if payload["component"] != "agent-runtime" or payload["sequence"] != peer.sequence + 1:
                raise ValueError("Invalid executor heartbeat")
            peer.sequence = payload["sequence"]
            peer.heartbeats += 1
            return
        if kind not in (*KINDS.values(), "process.started", "executor.error"):
            raise ValueError("Wrong executor message direction")
        request_id = payload["request_id"]
        if request_id in peer.late:
            return
        call = peer.calls.get(request_id)
        if call is None or call.reply.done():
            raise ValueError("Uncorrelated executor reply")
        if kind == "process.started":
            if call.kind != "exec.run" or call.started or payload["pid"] != payload["pgid"]:
                raise ValueError("Unexpected process event")
            call.started = True
            self._audit(session_id, {"type": kind, **payload})
            return
        if kind not in {KINDS[call.kind], "executor.error"}:
            raise ValueError("Wrong executor result kind")
        if kind == "exec.result":
            stdout = payload["stdout"].encode()
            stderr = payload["stderr"].encode()
            if (
                not call.started
                or len(stdout) + len(stderr) > 30720
                or payload["log_path"] != f"/workspace/.sa/logs/{request_id}.txt"
            ):
                raise ValueError("Invalid command result")
            if "preview_cuts" in payload and not _valid_preview_cuts(
                payload["preview_cuts"], stdout, stderr, payload["truncated"]
            ):
                log.warning("executor_preview_cuts_invalid")
                payload = {key: value for key, value in payload.items() if key != "preview_cuts"}
        if kind == "fs.read.result" and len(payload["content"].encode()) > 262144:
            raise ValueError("Invalid read result")
        call.reply.set_result({"type": kind, **payload})
