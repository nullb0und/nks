"""Opt-in, session-owned egress control listener and audit dispatch."""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import socket
import stat
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast
from uuid import UUID

import uvicorn
from jsonschema import ValidationError
from starlette.types import Receive, Scope, Send
from starlette.websockets import WebSocket, WebSocketDisconnect
from uvicorn.protocols.websockets.websockets_impl import WebSocketProtocol

from supervisor.audit import AuditError, AuditWriter
from supervisor.contracts import egress_message_validator
from supervisor.egress_contract import PROXY_MESSAGE_MAX_BYTES, PROXY_SUBPROTOCOL
from supervisor.listeners import _SessionServer, bind_loopback, expected_host
from supervisor.policy import PolicySnapshot
from supervisor.private_files import private_directory, private_file
from supervisor.request_handler import RequestHandler
from supervisor.runtime_v0 import envelope

log = logging.getLogger(__name__)
_AUDIT_TYPES = {"net.admission", "net.denial", "net.limit_exceeded", "net.close"}
_MAX_OPEN = 1024
_MAX_FLUSHES = 16


@dataclass(frozen=True)
class EgressEndpoint:
    session_id: UUID
    url: str
    token_file: Path
    socket_path: Path | None


@dataclass(frozen=True)
class EgressChannelConfig:
    credentials_root: Path
    use_unix_socket: bool = True
    tcp_host: str = "host.docker.internal"
    on_ready: Callable[[EgressEndpoint], None] | None = None


def cleanup_egress_credentials(root: Path) -> None:
    """Delete only our private, same-owner session directories and known files."""
    try:
        root_info = root.lstat()
    except FileNotFoundError:
        return
    uid = os.getuid() if os.name == "posix" else None
    if (
        not stat.S_ISDIR(root_info.st_mode)
        or (uid is not None and root_info.st_uid != uid)
        or getattr(root_info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise PermissionError("Egress credential root must be a directory owned by the supervisor")
    private_directory(root)
    for directory in root.iterdir():
        if not re.fullmatch(r"[0-9a-f]{16}", directory.name):
            continue
        info = directory.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or (uid is not None and info.st_uid != uid)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            continue
        files = {path.name: path for path in directory.iterdir()}
        if files.keys() - {"t", "e"}:
            continue
        if any(
            (uid is not None and path.lstat().st_uid != uid)
            or (
                not stat.S_ISREG(path.lstat().st_mode)
                if name == "t"
                else not stat.S_ISSOCK(path.lstat().st_mode)
            )
            for name, path in files.items()
        ):
            continue
        for path in files.values():
            path.unlink()
        directory.rmdir()


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate egress message member")
        result[key] = value
    return result


def _invalid_constant(_value: str) -> None:
    raise ValueError("Non-finite egress value")


class _EgressWebSocketProtocol(WebSocketProtocol):
    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        # The HTTP upgrade reuses Uvicorn's accepted socket, which can retain Nagle
        # even when the client has TCP_NODELAY. Small audit ACKs are latency-sensitive.
        peer_socket = transport.get_extra_info("socket")
        if peer_socket is not None and peer_socket.family in (socket.AF_INET, socket.AF_INET6):
            peer_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super().connection_made(cast(asyncio.Transport, transport))


class EgressChannel:
    def __init__(
        self,
        session_id: UUID,
        config: EgressChannelConfig,
        snapshot: Callable[[], PolicySnapshot | None],
        running: Callable[[], bool],
        writer: AuditWriter | None,
    ) -> None:
        self.session_id, self.config = session_id, config
        self.snapshot, self.running, self.writer = snapshot, running, writer
        self.path = f"/sessions/{session_id}/egress"
        self.directory = config.credentials_root / session_id.hex[:16]
        self._credential_dir_owned = False
        self._token_hash = b""
        self._hosts = {"localhost"} if config.use_unix_socket else set()
        self._socket: socket.socket | None = None
        self._socket_path: Path | None = None
        self._server: _SessionServer | None = None
        self._task: asyncio.Task[None] | None = None
        self._peer: WebSocket | None = None
        self._stopped = False
        self._accepting = True
        self._lock = asyncio.Lock()
        self._open: dict[str, bool] = {}
        self._flushes: set[str] = set()
        self._validator = egress_message_validator()
        self._handler = RequestHandler()

    async def start(self) -> EgressEndpoint:
        try:
            private_directory(self.config.credentials_root)
            self.directory.mkdir(mode=0o700)
            self._credential_dir_owned = True
            private_directory(self.directory)
            token = secrets.token_urlsafe(32)
            self._token_hash = hashlib.sha256(token.encode("ascii")).digest()
            token_file = self.directory / "t"
            private_file(token_file, token)
            if self.config.use_unix_socket:
                self._socket = socket.socket(socket.AddressFamily["AF_UNIX"], socket.SOCK_STREAM)
                path = self.directory / "e"
                self._socket.bind(str(path))
                self._socket_path = path
                # Only this file is mounted into egress. The host directory is private.
                path.chmod(0o666)
                url = f"ws://localhost{self.path}"
            else:
                self._socket = bind_loopback()
                port = self._socket.getsockname()[1]
                self._hosts.add(f"{self.config.tcp_host.lower()}:{port}")
                url = f"ws://{self.config.tcp_host}:{port}{self.path}"
            self._server = _SessionServer(
                uvicorn.Config(
                    self._serve,
                    interface="asgi3",
                    host="127.0.0.1",
                    lifespan="off",
                    proxy_headers=False,
                    access_log=False,
                    log_config=None,
                    log_level="warning",
                    ws=_EgressWebSocketProtocol,
                    ws_max_size=PROXY_MESSAGE_MAX_BYTES,
                    ws_max_queue=16,
                    ws_per_message_deflate=False,
                    timeout_graceful_shutdown=1,
                )
            )
            self._task = asyncio.create_task(self._server.serve(sockets=[self._socket]))
            async with asyncio.timeout(5):
                while not self._server.started:
                    if self._task.done():
                        await self._task
                        raise RuntimeError("Egress listener failed to start")
                    await asyncio.sleep(0.001)
            endpoint = EgressEndpoint(self.session_id, url, token_file, self._socket_path)
            if self.config.on_ready is not None:
                self.config.on_ready(endpoint)
            return endpoint
        except BaseException:
            await self.close()
            raise

    def accept_reconnect(self, accepting: bool) -> None:
        self._accepting = accepting

    async def drop_peer(self, reason: str = "link_lost") -> None:
        async with self._lock:
            peer = self._peer
            self._peer = None
            self._flushes.clear()
            await self._interrupt(reason)
        if peer is not None:
            with suppress(OSError, RuntimeError, TimeoutError, WebSocketDisconnect):
                async with asyncio.timeout(0.5):
                    await peer.close(code=1001)

    async def close(self) -> None:
        self._stopped = True
        await self.drop_peer("session_stop")
        if self._server is not None:
            self._server.should_exit = True
        try:
            if self._task is not None:
                await self._task
        finally:
            if self._socket is not None:
                self._socket.close()
            if self._socket_path is not None:
                self._socket_path.unlink(missing_ok=True)
            if self._credential_dir_owned:
                (self.directory / "t").unlink(missing_ok=True)
                self.directory.rmdir()
                self._credential_dir_owned = False

    async def policy_changed(self) -> None:
        peer = self._peer
        if peer is None or self._stopped:
            return
        message = envelope(self.session_id, "cache.flush", {}, version=1)
        # Mark the barrier before yielding, even if a verdict is still in flight.
        self._flushes.add(message["id"])
        try:
            async with asyncio.timeout(1), self._lock:
                if self._peer is peer and not self._stopped:
                    if len(self._flushes) > _MAX_FLUSHES:
                        await peer.close(code=1008)
                    else:
                        await peer.send_json(message)
        except (OSError, RuntimeError, TimeoutError, WebSocketDisconnect) as error:
            log.warning("egress.cache_flush_failed error_type=%s", type(error).__name__)
            # The pending barrier remains until a reconnect or a valid ACK.

    async def _serve(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "websocket":
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        peer = WebSocket(scope, receive, send)
        async with self._lock:
            if not self._authorize(peer) or self._peer is not None:
                await peer.close(code=1008)
                return
            await peer.accept(subprotocol=PROXY_SUBPROTOCOL)
            self._peer = peer
        try:
            while True:
                frame = await peer.receive()
                if frame["type"] == "websocket.disconnect":
                    return
                text = frame.get("text")
                if not isinstance(text, str) or len(text.encode("utf-8")) > PROXY_MESSAGE_MAX_BYTES:
                    raise ValueError("Egress frame must be bounded text")
                message = json.loads(
                    text, object_pairs_hook=_unique, parse_constant=_invalid_constant
                )
                self._validator.validate(message)
                if type(message["schema_version"]) is not int or message["session"] != str(
                    self.session_id
                ):
                    raise ValueError("Wrong egress protocol or session")
                async with self._lock:
                    if self._stopped or self._peer is not peer:
                        return
                    await self._dispatch(peer, message)
        except (ValueError, ValidationError, RecursionError) as error:
            log.warning("egress.message_rejected error_type=%s", type(error).__name__)
            with suppress(OSError, RuntimeError, WebSocketDisconnect):
                await peer.close(code=1008)
        except (OSError, RuntimeError, WebSocketDisconnect) as error:
            log.debug("egress.link_closed error_type=%s", type(error).__name__)
        finally:
            async with self._lock:
                if self._peer is peer:
                    self._peer = None
                    self._flushes.clear()
                    await self._interrupt("link_lost")

    def _authorize(self, peer: WebSocket) -> bool:
        scheme, _, token = peer.headers.get("authorization", "").partition(" ")
        protocols = peer.scope.get("subprotocols", [])
        if (
            self._stopped
            or not self._accepting
            or peer.scope["path"] != self.path
            or peer.scope.get("query_string")
            or peer.headers.getlist("origin")
            or not expected_host(peer.scope, self._hosts)
            or len(peer.headers.getlist("authorization")) != 1
            or scheme.lower() != "bearer"
            or not (32 <= len(token) <= 256 and token.isascii())
            or protocols != [PROXY_SUBPROTOCOL]
        ):
            return False
        return hmac.compare_digest(self._token_hash, hashlib.sha256(token.encode("ascii")).digest())

    async def _dispatch(self, peer: WebSocket, message: dict[str, Any]) -> None:
        kind = message["type"]
        if kind == "net.connect":
            p = message["payload"]
            projected = {"host": p["dest_host"], "port": p["port"], "protocol": p["protocol"]}
            if p["sni"] is not None:
                projected["sni"] = p["sni"]
            verdict = await self._handler.handle(
                str(self.session_id),
                message | {"payload": projected},
                self.snapshot(),
                proxy_network=True,
                audit_writer=self.writer,
                audit_required=True,
                running=self.running(),
                audit_context={key: p[key] for key in ("dest_ip", "sni", "connection_id")},
            )
            if verdict is not None:
                await peer.send_json(envelope(self.session_id, "verdict", verdict, version=1))
        elif kind in _AUDIT_TYPES:
            if self._audit(kind, message["id"], message["payload"]):
                await peer.send_json(
                    envelope(
                        self.session_id,
                        "net.audit.ack",
                        {"id": message["id"], "accepted": True},
                        version=1,
                    )
                )
        elif kind == "net.audit.ack" and message["payload"]["id"] in self._flushes:
            if message["payload"]["accepted"] is not True:
                raise ValueError("Egress cache flush declined")
            self._flushes.remove(message["payload"]["id"])
        else:
            raise ValueError("Wrong egress message direction or correlation")

    def _audit(self, kind: str, event_id: str, payload: dict[str, Any]) -> bool:
        cid = payload["connection_id"]
        if kind == "net.admission" and (
            self._flushes or not self.running() or cid in self._open or len(self._open) >= _MAX_OPEN
        ):
            return False
        if kind == "net.close" and cid not in self._open:
            return False
        if self.writer is None:
            return False
        gap = payload.get("dropped_events")
        event = {"type": kind, "event_id": event_id} | {
            key: value for key, value in payload.items() if key != "dropped_events"
        }
        records = [event]
        if gap is not None:
            records.insert(
                0, {"type": "net.audit_gap", "event_id": event_id, "dropped_events": gap}
            )
        try:
            self.writer.record_batch(records)
        except AuditError as error:
            log.warning("egress.audit_unavailable error_type=%s", type(error).__name__)
            return False
        if kind == "net.admission":
            self._open[cid] = payload["cached"]
        elif kind == "net.close":
            self._open.pop(cid)
        return True

    async def _interrupt(self, reason: str) -> None:
        if self._open and self.writer is not None:
            try:
                for cid, cached in self._open.items():
                    await self.writer.record_wait(
                        {
                            "type": "net.close",
                            "connection_id": cid,
                            "cached": cached,
                            "interrupted": True,
                            "reason": reason,
                        }
                    )
            except AuditError as error:
                log.error("egress.interrupted_audit_failed error_type=%s", type(error).__name__)
        self._open.clear()
