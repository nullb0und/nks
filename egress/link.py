"""Authenticated egress WebSocket transport. The proxy core can run without it."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

if TYPE_CHECKING:
    from websockets.asyncio.client import ClientConnection

log = logging.getLogger(__name__)
_SUBPROTOCOL = "sa.egress.v1"
_MAX_BYTES = 4096
_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


class LinkError(RuntimeError):
    """A safe transport description with the underlying failure retained."""

    def __init__(self, reason: str, *, status: int | None = None, code: int | None = None):
        self.status_code, self.close_code = status, code
        detail = f" (HTTP {status})" if status is not None else f" (close {code})" if code else ""
        super().__init__(reason + detail)


@dataclass
class _Pending:
    kind: str
    future: asyncio.Future[dict[str, Any]]


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise LinkError("Duplicate supervisor message member")
        result[key] = value
    return result


def _invalid_constant(_value: str) -> None:
    raise LinkError("Non-finite supervisor value")


class WebSocketLink:
    def __init__(
        self,
        url: str,
        session_id: UUID,
        token_file: Path,
        *,
        socket_path: Path | None = None,
        deadline: float = 5,
    ) -> None:
        uri = urlsplit(url)
        if (
            uri.scheme not in {"ws", "wss"}
            or not uri.hostname
            or uri.username is not None
            or uri.password is not None
            or uri.query
            or uri.fragment
            or uri.path != f"/sessions/{session_id}/egress"
            or not 0 < deadline <= 5
        ):
            raise ValueError("Invalid egress WebSocket endpoint or deadline")
        with token_file.open("rb") as stream:
            token = stream.read(259).removesuffix(b"\n").removesuffix(b"\r")
        if not re.fullmatch(rb"[A-Za-z0-9_-]{32,256}", token):
            raise ValueError("Invalid egress token file")
        self._url, self._session = url, str(session_id)
        self._token = token.decode("ascii")
        self._socket_path, self._deadline = socket_path, deadline
        self._peer: ClientConnection | None = None
        self._pending: dict[str, _Pending] = {}
        self._ready = asyncio.Event()
        self._loss = asyncio.Event()
        self._cache_generation = 0
        self._task: asyncio.Task[None] | None = None
        self.last_error: LinkError | None = None

    @property
    def connected(self) -> bool:
        return self._peer is not None

    @property
    def cache_generation(self) -> int:
        return self._cache_generation

    def start(self) -> None:
        if self._task is not None:
            raise RuntimeError("Egress WebSocket link already started")
        self._task = asyncio.create_task(self._run())

    async def wait_connected(self) -> None:
        task = self._task
        if task is None:
            raise LinkError("Egress WebSocket link is not started")
        ready = asyncio.create_task(self._ready.wait())
        try:
            done, _ = await asyncio.wait((task, ready), return_when=asyncio.FIRST_COMPLETED)
            if task in done:
                task.result()
                raise LinkError("Egress WebSocket link stopped") from self.last_error
        finally:
            ready.cancel()
            await asyncio.gather(ready, return_exceptions=True)

    async def wait_disconnected(self) -> None:
        if self._peer is not None:
            await self._loss.wait()

    async def wait_stopped(self) -> None:
        if self._task is None:
            raise LinkError("Egress WebSocket link is not started")
        await asyncio.shield(self._task)

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    async def request_verdict(self, message: dict[str, Any]) -> object:
        return await self._exchange(message, "verdict")

    async def send_audit(self, event: dict[str, Any], require_ack: bool) -> object:
        if not require_ack:
            await self._send(event)
            return None
        return await self._exchange(event, "net.audit.ack")

    async def _exchange(self, message: dict[str, Any], kind: str) -> dict[str, Any]:
        correlation = message["id"]
        if correlation in self._pending:
            raise LinkError("Duplicate outstanding egress request ID")
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[correlation] = _Pending(kind, future)
        try:
            async with asyncio.timeout(self._deadline):
                await self._send(message)
                return await future
        except TimeoutError as error:
            raise TimeoutError(f"Egress WebSocket timed out awaiting {kind}") from error
        finally:
            self._pending.pop(correlation, None)
            if not future.done():
                future.cancel()
            elif not future.cancelled():
                future.exception()  # Consume a disconnect racing a failed send.

    @staticmethod
    def _encode(message: dict[str, Any]) -> str:
        payload = json.dumps(message, separators=(",", ":"), allow_nan=False)
        if len(payload.encode("utf-8")) > _MAX_BYTES:
            raise LinkError("Egress WebSocket message exceeds 4096 bytes")
        return payload

    async def _send(self, message: dict[str, Any]) -> None:
        peer = self._peer
        if peer is None:
            raise LinkError("Egress WebSocket is disconnected") from self.last_error
        async with asyncio.timeout(self._deadline):
            await peer.send(self._encode(message))

    def _disconnect(self, error: LinkError) -> None:
        if self._peer is not None:
            self._cache_generation += 1
        self._peer = None
        self._ready.clear()
        self._loss.set()
        for pending in self._pending.values():
            if not pending.future.done():
                pending.future.set_exception(error)

    async def _run(self) -> None:
        # This is the only runtime module in egress that depends on websockets.
        from websockets.asyncio.client import connect
        from websockets.exceptions import ConnectionClosed, InvalidStatus, WebSocketException

        class DirectConnect(connect):
            def process_redirect(self, exc: Exception) -> Exception:
                # The bearer credential is scoped to this exact endpoint.
                return exc

        # The library's debug logging can include handshake headers.
        library_log = logging.Logger("egress.websocket.protocol", logging.WARNING)
        library_log.addHandler(logging.NullHandler())
        backoff = 0.1
        options: dict[str, Any] = {
            "additional_headers": {"Authorization": f"Bearer {self._token}"},
            "subprotocols": [_SUBPROTOCOL],
            "compression": None,
            "max_size": _MAX_BYTES,
            "max_queue": 16,
            "open_timeout": self._deadline,
            "close_timeout": 0.5,
            "ping_interval": 10,
            "ping_timeout": 5,
            "logger": library_log,
        }
        if self._socket_path is not None:
            # These are the options used by the locked library's unix_connect helper.
            options.update(unix=True, path=str(self._socket_path))
        try:
            while True:
                try:
                    async with DirectConnect(self._url, proxy=None, **options) as peer:
                        if peer.subprotocol != _SUBPROTOCOL:
                            raise LinkError("Supervisor did not negotiate the egress subprotocol")
                        backoff = 0.1
                        self._loss = asyncio.Event()
                        self._peer = peer
                        self._ready.set()
                        while True:
                            await self._receive(peer, await peer.recv())
                except (WebSocketException, OSError, LinkError) as cause:
                    if isinstance(cause, LinkError):
                        failure = cause
                    else:
                        status = (
                            cause.response.status_code if isinstance(cause, InvalidStatus) else None
                        )
                        code = (
                            cause.rcvd.code
                            if isinstance(cause, ConnectionClosed) and cause.rcvd
                            else None
                        )
                        failure = LinkError(
                            f"Egress WebSocket failed: {type(cause).__name__}",
                            status=status,
                            code=code,
                        )
                        failure.__cause__ = cause
                    self.last_error = failure
                    self._disconnect(failure)
                    log.debug(
                        "egress.websocket_disconnected error_type=%s status=%s close_code=%s",
                        type(cause).__name__,
                        failure.status_code,
                        failure.close_code,
                    )
                await asyncio.sleep(backoff)
                backoff = min(2.0, backoff * 2)
        finally:
            self._disconnect(LinkError("Egress WebSocket stopped"))

    async def _receive(self, peer: ClientConnection, frame: str | bytes) -> None:
        if not isinstance(frame, str):
            raise LinkError("Supervisor must send text frames")
        try:
            message = json.loads(frame, object_pairs_hook=_unique, parse_constant=_invalid_constant)
        except (ValueError, RecursionError) as error:
            raise LinkError("Invalid supervisor JSON") from error
        if (
            not isinstance(message, dict)
            or message.keys() != {"schema_version", "id", "ts", "session", "type", "payload"}
            or type(message["schema_version"]) is not int
            or message["schema_version"] != 1
            or message["session"] != self._session
            or not isinstance(message["id"], str)
            or not _ID.fullmatch(message["id"])
            or not isinstance(message["ts"], str)
            or len(message["ts"]) > 40
            or not isinstance(message["payload"], dict)
        ):
            raise LinkError("Invalid supervisor envelope")
        try:
            timestamp = datetime.fromisoformat(message["ts"])
            if timestamp.tzinfo is None:
                raise ValueError("Missing timestamp timezone")
        except ValueError as error:
            raise LinkError("Invalid supervisor timestamp") from error
        kind, payload = message["type"], message["payload"]
        if kind == "cache.flush" and not payload:
            self._cache_generation += 1
            ack = {
                "schema_version": 1,
                "id": uuid4().hex,
                "session": self._session,
                "ts": datetime.now(UTC).isoformat(),
                "type": "net.audit.ack",
                "payload": {"id": message["id"], "accepted": True},
            }
            async with asyncio.timeout(self._deadline):
                await peer.send(self._encode(ack))
            return
        if kind not in ("verdict", "net.audit.ack"):
            raise LinkError("Unexpected supervisor message type")
        flag = "allow" if kind == "verdict" else "accepted"
        if (
            payload.keys() != {"id", flag}
            or not isinstance(payload["id"], str)
            or not _ID.fullmatch(payload["id"])
            or type(payload[flag]) is not bool
        ):
            raise LinkError("Invalid supervisor reply payload")
        pending = self._pending.get(payload["id"])
        if pending is not None and not pending.future.done():
            if kind != pending.kind:
                raise LinkError("Supervisor replied with the wrong message type")
            pending.future.set_result(message)
