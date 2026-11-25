"""Session HTTP egress with injected verdicts, audit acknowledgments and DNS."""

import asyncio
import logging
import re
import socket
from collections import OrderedDict
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network, ip_address
from time import monotonic
from typing import Any, Protocol
from uuid import uuid4

from egress.addresses import Resolver, SystemResolver, select_address
from egress.http import BLOCK, HEAD_LIMIT, InvalidRequest, Request, read_body, read_request
from egress.settings import ProxySettings
from egress.streams import half_close, run_duplex
from egress.tls import ClientHelloError, checked_client_hello

log = logging.getLogger(__name__)
Message = dict[str, Any]
Dial = Callable[
    [IPv4Address, int], Coroutine[Any, Any, tuple[asyncio.StreamReader, asyncio.StreamWriter]]
]
_BAD_REQUEST = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
_FORBIDDEN = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
_ESTABLISHED = b"HTTP/1.1 200 Connection Established\r\n\r\n"
_CACHE_SIZE = 4096
_AUDIT_PENDING = 256
_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)


class SupervisorLink(Protocol):
    @property
    def connected(self) -> bool: ...

    @property
    def cache_generation(self) -> int: ...

    async def wait_disconnected(self) -> None:
        """Return on link loss, including when already disconnected."""

    async def request_verdict(self, message: Message) -> object: ...

    async def send_audit(self, event: Message, require_ack: bool) -> object: ...


class _Denied(Exception):
    def __init__(
        self,
        reason: str,
        *,
        bad_request: bool = False,
        sni: str | None = None,
        hello: bool = False,
    ) -> None:
        self.reason, self.bad_request, self.sni, self.hello = reason, bad_request, sni, hello
        super().__init__(reason)


@dataclass
class _Connection:
    started: float
    activity: float
    id: str = field(default_factory=lambda: uuid4().hex)
    admitted: bool = False
    cached: bool = False
    response_started: bool = False
    bytes_up: int = 0
    bytes_down: int = 0

    def event_fields(self) -> Message:
        return {"connection_id": self.id, "cached": self.cached}


async def dial_ipv4(
    address: IPv4Address, port: int
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        await asyncio.get_running_loop().sock_connect(sock, (str(address), port))
        return await asyncio.open_connection(sock=sock)
    except BaseException:
        sock.close()
        raise


class Proxy:
    def __init__(
        self,
        settings: ProxySettings,
        link: SupervisorLink,
        *,
        resolver: Resolver | None = None,
        clock: Callable[[], float] = monotonic,
        dial: Dial = dial_ipv4,
    ) -> None:
        self.settings, self.link, self.clock = settings, link, clock
        self.resolver = SystemResolver() if resolver is None else resolver
        self.dial = dial
        self._blocked = settings.blocked_networks + (IPv4Network(f"{settings.bind_ip}/32"),)
        self._session = str(settings.session_id)
        self._server: asyncio.Server | None = None
        self._closing = False
        self._clients: dict[asyncio.Task[None], asyncio.StreamWriter] = {}
        self._audit_tasks: set[asyncio.Task[None]] = set()
        self._cache: OrderedDict[tuple[str, int], float] = OrderedDict()
        self._cache_generation = link.cache_generation
        self._audit_dropped = 0
        self.bytes_uploaded = 0

    async def start(self) -> asyncio.Server:
        if self._server is not None:
            raise RuntimeError("Egress proxy already started")
        self._server = await asyncio.start_server(
            self._accept,
            str(self.settings.bind_ip),
            self.settings.port,
            limit=HEAD_LIMIT,
        )
        return self._server

    async def close(self) -> None:
        self._closing = True
        if self._server is not None:
            self._server.close()
        clients = tuple(self._clients)
        for client, writer in self._clients.items():
            writer.transport.abort()
            client.cancel()
        await asyncio.gather(*clients, return_exceptions=True)
        if self._server is not None:
            await self._server.wait_closed()
        audits = tuple(self._audit_tasks)
        # Let immediately available best-effort sends finish without waiting on the link.
        if audits:
            await asyncio.sleep(0)
            for pending in audits:
                if not pending.done():
                    pending.cancel()
            await asyncio.gather(*audits, return_exceptions=True)

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._closing:
            writer.transport.abort()
            return
        now = self.clock()
        connection = _Connection(now, now)
        if len(self._clients) >= self.settings.max_connections:
            writer.write(_FORBIDDEN)
            writer.close()
            self._audit("net.limit_exceeded", connection.event_fields())
            return
        task = asyncio.create_task(self._serve(connection, reader, writer))
        self._clients[task] = writer
        task.add_done_callback(lambda done: self._clients.pop(done, None))

    async def _serve(
        self,
        connection: _Connection,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        lost = asyncio.create_task(self.link.wait_disconnected())
        guard = asyncio.create_task(self._watch_limits(connection))
        work = asyncio.create_task(self._process(connection, reader, writer, lost))
        try:
            done, _ = await asyncio.wait((lost, guard, work), return_when=asyncio.FIRST_COMPLETED)
            if lost in done:
                if not lost.cancelled() and (error := lost.exception()) is not None:
                    log.warning(
                        "egress.link_notification_failed error_type=%s", type(error).__name__
                    )
                raise _Denied("link_lost")
            if guard in done:
                guard.result()
            work.result()
        except _Denied as error:
            fields = connection.event_fields() | {"reason": error.reason}
            if error.hello:
                fields["sni"] = error.sni
            self._audit("net.denial", fields)
            if not connection.response_started:
                writer.write(_BAD_REQUEST if error.bad_request else _FORBIDDEN)
            else:
                writer.transport.abort()
        except OSError as error:
            log.debug("egress.stream_failed error_type=%s", type(error).__name__)
            if not connection.admitted:
                self._audit("net.denial", connection.event_fields() | {"reason": "stream_failed"})
        except asyncio.CancelledError:
            writer.transport.abort()
            raise
        except Exception as error:
            # Untrusted peer details and payloads must stay out of diagnostics.
            log.error("egress.connection_failed error_type=%s", type(error).__name__)
            writer.transport.abort()
        finally:
            for task in (lost, guard, work):
                task.cancel()
            writer.close()
            await asyncio.gather(lost, guard, work, return_exceptions=True)
            if connection.admitted:
                self._audit(
                    "net.close",
                    connection.event_fields()
                    | {
                        "bytes_up": connection.bytes_up,
                        "bytes_down": connection.bytes_down,
                        "duration_ms": int(max(0, self.clock() - connection.started) * 1000),
                    },
                )

    def _check_limits(self, connection: _Connection) -> None:
        now = self.clock()
        if now - connection.started >= self.settings.max_duration:
            raise _Denied("duration_exceeded")
        if now - connection.activity >= self.settings.idle_timeout:
            raise _Denied("idle_timeout")

    async def _watch_limits(self, connection: _Connection) -> None:
        interval = min(0.05, self.settings.idle_timeout, self.settings.max_duration)
        while True:
            self._check_limits(connection)
            await asyncio.sleep(interval)

    def _check_link(self, lost: asyncio.Task[None]) -> None:
        if lost.done() or not self.link.connected:
            raise _Denied("link_lost")

    async def _process(
        self,
        connection: _Connection,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        lost: asyncio.Task[None],
    ) -> None:
        self._check_link(lost)
        try:
            async with asyncio.timeout(self.settings.request_timeout):
                request = await read_request(reader)
        except InvalidRequest as error:
            raise _Denied("invalid_request", bad_request=True) from error
        except TimeoutError as error:
            raise _Denied("request_timeout", bad_request=True) from error

        host, port = request.authority.host, request.authority.port
        address = await self._resolve(host)
        self._check_link(lost)
        target = {
            "dest_host": host,
            "dest_ip": str(address),
            "port": port,
            "protocol": "tcp",
            "sni": None,
        }
        await self._authorize(connection, target, (host, port))
        self._check_link(lost)
        self._check_limits(connection)
        hello = b""
        if request.tunnel:
            connection.response_started = True
            connection.activity = self.clock()
            writer.write(_ESTABLISHED)
            await writer.drain()
            try:
                hello = await checked_client_hello(reader, host, self.settings.hello_timeout)
            except ClientHelloError as error:
                raise _Denied(error.reason, sni=error.sni, hello=True) from error
            self._check_link(lost)
            self._check_limits(connection)

        try:
            async with asyncio.timeout(self.settings.request_timeout):
                upstream, peer = await self.dial(address, port)
        except TimeoutError as error:
            raise _Denied("upstream_timeout") from error
        except OSError as error:
            log.debug("egress.dial_failed error_type=%s", type(error).__name__)
            raise _Denied("upstream_unavailable") from error

        try:
            self._check_link(lost)
            if request.tunnel:
                await self._forward(connection, peer, hello, upload=True)
                await run_duplex(
                    self._copy(connection, reader, peer, upload=True, eof=True),
                    self._copy(connection, upstream, writer, upload=False, eof=True),
                )
            else:
                await self._forward(connection, peer, request.head, upload=True)
                await run_duplex(
                    self._body(connection, reader, peer, request),
                    self._copy(connection, upstream, writer, upload=False, eof=False),
                    end_at_response_eof=True,
                )
        except BaseException:
            peer.transport.abort()
            raise
        finally:
            peer.close()

    async def _resolve(self, host: str) -> IPv4Address:
        try:
            literal = ip_address(host)
        except ValueError:
            try:
                async with asyncio.timeout(self.settings.request_timeout):
                    answers = await self.resolver.resolve(host)
            except TimeoutError as error:
                raise _Denied("dns_timeout") from error
            except Exception as error:
                log.debug("egress.resolve_failed error_type=%s", type(error).__name__)
                raise _Denied("dns_failed") from error
        else:
            family = socket.AF_INET if literal.version == 4 else socket.AF_INET6
            answers = [(family, host)]
        address = select_address(answers, self._blocked)
        if address is None:
            raise _Denied("blocked_address")
        return address

    async def _authorize(
        self,
        connection: _Connection,
        target: Message,
        key: tuple[str, int],
    ) -> None:
        generation = self.link.cache_generation
        if generation != self._cache_generation:
            self._cache.clear()
            self._cache_generation = generation
        expiry = self._cache.pop(key, 0)
        connection.cached = expiry > self.clock()
        if connection.cached:
            self._cache[key] = expiry
        else:
            request = self._message("net.connect", target | {"connection_id": connection.id})
            verdict = await self._exchange(request, require_verdict=True)
            if generation != self.link.cache_generation:
                raise _Denied("verdict_unavailable")
            if not verdict:
                raise _Denied("policy_denied")
            self._cache[key] = self.clock() + self.settings.cache_ttl
            if len(self._cache) > _CACHE_SIZE:
                self._cache.popitem(last=False)
        event = self._message("net.admission", target | connection.event_fields())
        if not await self._send_audit(event, require_ack=True):
            raise _Denied("audit_unavailable")
        connection.admitted = True
        if generation != self.link.cache_generation:
            raise _Denied("audit_unavailable")

    async def _exchange(self, request: Message, *, require_verdict: bool) -> bool:
        label = "verdict" if require_verdict else "audit"
        deadline = self.clock() + self.settings.verdict_deadline
        try:
            async with asyncio.timeout(self.settings.verdict_deadline) as timer:
                response = (
                    await self.link.request_verdict(request)
                    if require_verdict
                    else await self.link.send_audit(request, True)
                )
            if timer.expired() or self.clock() >= deadline:
                raise TimeoutError
        except TimeoutError as error:
            raise _Denied(f"{label}_timeout") from error
        except Exception as error:
            log.warning(
                "egress.exchange_failed stage=%s error_type=%s", label, type(error).__name__
            )
            raise _Denied(f"{label}_unavailable") from error
        kind = "verdict" if require_verdict else "net.audit.ack"
        field = "allow" if require_verdict else "accepted"
        value = self._check_reply(response, kind, request["id"], field)
        if value is None:
            raise _Denied("invalid_verdict" if require_verdict else "invalid_audit_ack")
        return value

    def _check_reply(self, reply: object, kind: str, correlation: str, field: str) -> bool | None:
        if (
            not isinstance(reply, dict)
            or reply.keys() != {"schema_version", "id", "ts", "session", "type", "payload"}
            or type(reply["schema_version"]) is not int
            or reply["schema_version"] != 1
            or reply["session"] != self._session
            or reply["type"] != kind
            or not isinstance(reply["id"], str)
            or not _ID.fullmatch(reply["id"])
            or not isinstance(reply["ts"], str)
            or len(reply["ts"]) > 40
            or not _TIMESTAMP.fullmatch(reply["ts"])
        ):
            return None
        try:
            datetime.fromisoformat(reply["ts"])
        except ValueError:
            return None
        payload = reply["payload"]
        if (
            not isinstance(payload, dict)
            or payload.keys() != {"id", field}
            or payload["id"] != correlation
            or type(payload[field]) is not bool
        ):
            return None
        return bool(payload[field])

    async def _body(
        self,
        connection: _Connection,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        request: Request,
    ) -> None:
        try:
            async for data in read_body(reader, request):
                await self._forward(connection, writer, data, upload=True)
        except InvalidRequest as error:
            raise _Denied("invalid_body", bad_request=True) from error

    async def _copy(
        self,
        connection: _Connection,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        upload: bool,
        eof: bool,
    ) -> None:
        while data := await reader.read(BLOCK):
            await self._forward(connection, writer, data, upload=upload)
        if eof:
            half_close(writer)

    async def _forward(
        self,
        connection: _Connection,
        writer: asyncio.StreamWriter,
        data: bytes,
        *,
        upload: bool,
    ) -> None:
        if not self.link.connected:
            raise _Denied("link_lost")
        self._check_limits(connection)
        cap = self.settings.upload_cap
        over_cap = upload and cap is not None and self.bytes_uploaded + len(data) > cap
        if over_cap and cap is not None:
            data = data[: cap - self.bytes_uploaded]
        if data:
            writer.write(data)
            if upload:
                connection.bytes_up += len(data)
                self.bytes_uploaded += len(data)
            else:
                connection.response_started = True
                connection.bytes_down += len(data)
            connection.activity = self.clock()
            await writer.drain()
        if over_cap:
            raise _Denied("upload_cap_exceeded")

    def _message(self, kind: str, payload: Message) -> Message:
        return {
            "schema_version": 1,
            "id": uuid4().hex,
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "session": self._session,
            "type": kind,
            "payload": payload,
        }

    def _audit(self, kind: str, payload: Message) -> None:
        if len(self._audit_tasks) >= _AUDIT_PENDING:
            self._audit_dropped += 1
            log.warning("egress.audit_backlog kind=%s", kind)
            return
        task = asyncio.create_task(self._send_best_effort(self._message(kind, payload)))
        self._audit_tasks.add(task)
        task.add_done_callback(self._audit_tasks.discard)

    async def _send_best_effort(self, event: Message) -> None:
        try:
            async with asyncio.timeout(self.settings.verdict_deadline):
                await self._send_audit(event, require_ack=False)
        except Exception as error:
            log.debug(
                "egress.audit_failed kind=%s error_type=%s", event["type"], type(error).__name__
            )

    async def _send_audit(self, event: Message, *, require_ack: bool) -> bool:
        dropped = self._audit_dropped
        if not dropped and not require_ack:
            await self.link.send_audit(event, False)
            return True
        if dropped:
            self._audit_dropped = 0
            event = event | {"payload": event["payload"] | {"dropped_events": dropped}}
        accepted = False
        try:
            accepted = await self._exchange(event, require_verdict=False)
            return accepted
        finally:
            if not accepted:
                self._audit_dropped += dropped
