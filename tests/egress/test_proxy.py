"""Exercise proxy behavior over loopback with a schema-checked in-process link."""

import asyncio
import socket
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, ip_network
from time import perf_counter
from uuid import UUID, uuid4

import pytest

from egress.addresses import Answer, SystemResolver, select_address
from egress.proxy import Message, Proxy, dial_ipv4
from egress.settings import ProxySettings
from infra.scripts.validate_schemas import load_validators

pytestmark = pytest.mark.anyio
SESSION = UUID("ad31a350-874a-42f4-8271-6223e907b3b1")
LOOPBACK = IPv4Address("127.0.0.1")
PUBLIC = (socket.AF_INET, "93.184.216.34")
PUBLIC_V6 = (socket.AF_INET6, "2606:4700::1111")
SETTINGS = ProxySettings(LOOPBACK, SESSION, "t" * 43, port=0)
HTTP = b"GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n"
CONNECT = b"CONNECT example.com:443 HTTP/1.1\r\nHost: EXAMPLE.COM.:443\r\n\r\n"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
Peer = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class FakeLink:
    def __init__(self) -> None:
        self.loss = asyncio.Event()
        self.cache_generation = 0
        self.verdict_mode = "allow"
        self.audit_mode = "allow"
        self.messages: list[Message] = []
        self.ack_requests: list[str] = []

    @property
    def connected(self) -> bool:
        return not self.loss.is_set()

    async def wait_disconnected(self) -> None:
        await self.loss.wait()

    def reply(self, request: Message, kind: str, **payload: object) -> Message:
        return {
            "schema_version": 1,
            "id": uuid4().hex,
            "session": str(SESSION),
            "ts": "2026-11-21T12:00:00Z",
            "type": kind,
            "payload": {"id": request["id"], **payload},
        }

    async def request_verdict(self, message: Message) -> object:
        self.messages.append(message)
        if self.verdict_mode == "time":
            await asyncio.Future[None]()
        if self.verdict_mode == "error":
            raise OSError("sensitive detail must not be logged: " + SETTINGS.token)
        reply = self.reply(message, "verdict", allow=self.verdict_mode != "deny")
        if self.verdict_mode == "invalid":
            reply["payload"]["allow"] = 1
        return reply

    async def send_audit(self, event: Message, require_ack: bool) -> object:
        self.messages.append(event)
        if not require_ack:
            return None
        self.ack_requests.append(event["id"])
        if self.audit_mode == "time":
            await asyncio.Future[None]()
        reply = self.reply(event, "net.audit.ack", accepted=self.audit_mode != "deny")
        if self.audit_mode == "invalid":
            reply["payload"]["id"] = "wrong-id"
        return reply

    def events(self, name: str) -> list[Message]:
        return [message for message in self.messages if message["type"] == name]


@dataclass
class FakeResolver:
    answers: list[list[Answer]] = field(default_factory=lambda: [[PUBLIC]])
    calls: list[str] = field(default_factory=list)

    async def resolve(self, host: str) -> list[Answer]:
        index = len(self.calls)
        self.calls.append(host)
        return self.answers[min(index, len(self.answers) - 1)]


@dataclass
class Clock:
    now: float = 100

    def __call__(self) -> float:
        return self.now


async def eventually(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(3):
        while not condition():
            await asyncio.sleep(0.002)


def port_of(server: asyncio.Server) -> int:
    return int(server.sockets[0].getsockname()[1])


@asynccontextmanager
async def listen(callback: Peer) -> AsyncIterator[int]:
    tasks: list[asyncio.Task[None]] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await callback(reader, writer)
        finally:
            writer.close()
            with suppress(ConnectionError):
                await writer.wait_closed()

    def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        tasks.append(asyncio.create_task(handle(reader, writer)))

    server = await asyncio.start_server(accept, str(LOOPBACK), 0)
    try:
        yield port_of(server)
    finally:
        server.close()
        for task in tasks:
            if not task.done():
                task.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        await server.wait_closed()
        for result in results:
            if isinstance(result, Exception):
                raise result


async def http_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await reader.readuntil(b"\r\n\r\n")
    writer.write(OK)
    await writer.drain()


@dataclass
class Rig:
    proxy: Proxy
    port: int
    link: FakeLink
    resolver: FakeResolver
    clock: Clock
    dialed: list[tuple[str, int]]

    async def open(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.open_connection(str(LOOPBACK), self.port)

    async def request(self, request: bytes) -> bytes:
        reader, writer = await self.open()
        try:
            writer.write(request)
            async with asyncio.timeout(3):
                return await reader.read()
        finally:
            await shut(writer)

    async def denial(self, reason: str) -> Message:
        def matching() -> list[Message]:
            return [m for m in self.link.events("net.denial") if m["payload"]["reason"] == reason]

        await eventually(lambda: bool(matching()))
        return matching()[-1]


@asynccontextmanager
async def run_proxy(
    handler: Peer = http_origin,
    *,
    settings: ProxySettings = SETTINGS,
    answers: list[list[Answer]] | None = None,
) -> AsyncIterator[Rig]:
    link, clock = FakeLink(), Clock()
    resolver = FakeResolver(answers=answers) if answers is not None else FakeResolver()
    dialed: list[tuple[str, int]] = []
    validator = load_validators()["egress-message.schema.json"]
    async with listen(handler) as upstream_port:
        # The dial seam substitutes the physical loopback listener after address checks.
        async def dial(
            ip: IPv4Address, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            dialed.append((str(ip), port))
            return await dial_ipv4(LOOPBACK, upstream_port)

        proxy = Proxy(settings, link, resolver=resolver, clock=clock, dial=dial)
        server = await proxy.start()
        try:
            yield Rig(proxy, port_of(server), link, resolver, clock, dialed)
        finally:
            await proxy.close()
            for message in link.messages:
                validator.validate(message)
                assert settings.token not in str(message)


async def shut(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with suppress(ConnectionError):
        await writer.wait_closed()


async def eof(reader: asyncio.StreamReader) -> bytes:
    try:
        async with asyncio.timeout(3):
            return await reader.read()
    except ConnectionResetError:
        return b""


def tls_hello(server_name: str | None) -> bytes:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False  # The test stops before OpenSSL checks a server certificate.
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=server_name)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def add_extension(record: bytes, kind: int, content: bytes) -> bytes:
    # Parse lengths in the test-generated OpenSSL record before appending a test extension.
    hello = record[9:]
    offset = 34
    offset += 1 + hello[offset]
    offset += 2 + int.from_bytes(hello[offset : offset + 2], "big")
    offset += 1 + hello[offset]
    assert len(hello) == offset + 2 + int.from_bytes(hello[offset : offset + 2], "big")
    extension = kind.to_bytes(2, "big") + len(content).to_bytes(2, "big") + content
    extensions = hello[offset + 2 :] + extension
    payload = hello[:offset] + len(extensions).to_bytes(2, "big") + extensions
    handshake = b"\x01" + len(payload).to_bytes(3, "big") + payload
    return record[:3] + len(handshake).to_bytes(2, "big") + handshake


async def tunnel(rig: Rig) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await rig.open()
    writer.write(CONNECT)
    async with asyncio.timeout(3):
        assert await reader.readuntil(b"\r\n\r\n") == b"HTTP/1.1 200 Connection Established\r\n\r\n"
    return reader, writer


@pytest.mark.parametrize("chunked", [False, True])
async def test_http_rewrites_head_and_relays_only_one_framed_body(chunked: bool) -> None:
    observed: list[bytes] = []
    body_parts = (
        [b"3;name=token\r\nabc\r\n", b'2;name="v"\r\nde\r\n', b"0\r\nX-Checksum: 5\r\n\r\n"]
        if chunked
        else [b"abc", b"de"]
    )
    body = b"".join(body_parts)

    async def origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        observed.append(await reader.readuntil(b"\r\n\r\n"))
        observed.append(await reader.readexactly(len(body)))
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.02):
                await reader.read(1)
        writer.write(OK)
        await writer.drain()

    async with run_proxy(origin) as rig:
        request = (
            b"POST http://Example.com:8123/path?key=test-secret HTTP/1.1\r\n"
            b"Host: EXAMPLE.COM.:8123\r\nConnection: X-Hop, keep-alive\r\n"
            b"X-Hop: discard\r\nProxy-Authorization: discard\r\nProxy-Whatever: discard\r\n"
            b"Keep-Alive: timeout=42\r\nX-End: yes\r\n"
            + (
                b"Transfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n"
                if chunked
                else b"Content-Length: 5\r\n"
            )
            + b"\r\n"
        )
        reader, writer = await rig.open()
        writer.write(request)
        for item in body_parts:
            writer.write(item)
            await writer.drain()
            await asyncio.sleep(0)
        writer.write(HTTP)  # A subsequent request must never reach the origin.
        assert await eof(reader) == OK
        await shut(writer)
        assert observed[1] == body
        assert observed[0].startswith(
            b"POST /path?key=test-secret HTTP/1.1\r\nHost: example.com:8123"
        )
        assert b"discard" not in observed[0] and b"timeout=42" not in observed[0]
        assert b"x-end: yes\r\n" in observed[0] and b"Connection: close\r\n" in observed[0]
        assert rig.dialed == [(PUBLIC[1], 8123)]
        await eventually(lambda: bool(rig.link.events("net.close")))
        counts = rig.link.events("net.close")[0]["payload"]
        admission = rig.link.events("net.admission")[0]
        assert counts["bytes_up"] == len(observed[0]) + len(body)
        assert counts["bytes_down"] == len(OK)
        assert counts["connection_id"] == admission["payload"]["connection_id"]
        assert "test-secret" not in str(rig.link.messages)


@pytest.mark.parametrize(
    "request_bytes",
    [
        b"GET /relative HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET http://u@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET http://example.com:99999/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET http://example.com/ HTTP/1.1\r\nHost: another.com\r\n\r\n",
        b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n\r\n",
        HTTP[:-2] + b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
        HTTP[:-2] + b"Content-Length: 1, 2\r\n\r\n",
        HTTP[:-2] + b"Content-Length: 1\r\nContent-Length: 1\r\n\r\n",
        HTTP[:-2] + b"Content-Length : 1\r\n\r\n",
        HTTP[:-2] + b"Connection: Content-Length\r\nContent-Length: 1\r\n\r\n",
        HTTP[:-2] + b"Transfer-Encoding: identity, chunked\r\n\r\n",
        HTTP[:-2] + b"Transfer-Encoding: chunked\r\n\tContent-Length: 4\r\n\r\n",
        b"GET http://example.com/" + b"x" * 4096 + b" HTTP/1.1\r\nHost: example.com\r\n\r\n",
        HTTP[:-2] + (b"X-Large: " + b"x" * 3900 + b"\r\n") * 5 + b"\r\n",
        b"\x05\x01\x00\r\n\r\n",
    ],
)
async def test_bad_http_requests_are_rejected_before_resolution(request_bytes: bytes) -> None:
    async with run_proxy() as rig:
        reply = await rig.request(request_bytes)
        assert (
            reply == b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        )
        await rig.denial("invalid_request")
        assert not rig.dialed and not rig.resolver.calls and not rig.link.events("net.connect")


async def test_slow_headers_have_a_bound() -> None:
    async with run_proxy(settings=replace(SETTINGS, request_timeout=0.04)) as rig:
        reply = await rig.request(HTTP[:-2])
        assert reply.startswith(b"HTTP/1.1 400 ")
        await rig.denial("request_timeout")


@pytest.mark.parametrize(
    "body",
    [
        b"3\r\nabcZZ",
        b"0\r\nContent-Length: 10\r\n\r\n",
        b"0\r\nX-Hop: discard\r\n\r\n",
    ],
)
async def test_malformed_chunk_body_closes_without_forwarding_more(body: bytes) -> None:
    observed: list[bytes] = []

    async def origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        observed.append(await eof(reader))

    async with run_proxy(origin) as rig:
        reply = await rig.request(
            HTTP[:-2] + b"Connection: X-Hop\r\nTransfer-Encoding: chunked\r\n\r\n" + body + HTTP
        )
        assert reply.startswith(b"HTTP/1.1 400 ")
        await rig.denial("invalid_body")
        await eventually(lambda: bool(observed))
        assert b"GET " not in observed[0] and b"Content-Length:" not in observed[0]


async def test_connect_preserves_real_client_hello_and_counts_each_byte_once() -> None:
    hello = tls_hello("EXAMPLE.COM.")
    following = b"client bytes after ClientHello"
    response = b"fixed origin bytes"

    async def origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        assert await reader.readexactly(len(hello) + len(following)) == hello + following
        assert await reader.read() == b""
        writer.write(response)
        await writer.drain()

    async with run_proxy(origin) as rig:
        reader, writer = await tunnel(rig)
        assert not rig.dialed
        verdict, admission = rig.link.messages[:2]
        assert verdict["type"] == "net.connect" and verdict["payload"]["sni"] is None
        assert admission["id"] in rig.link.ack_requests
        writer.write(hello[:4])
        await writer.drain()
        await asyncio.sleep(0)
        writer.write(hello[4:] + following)
        writer.write_eof()
        assert await eof(reader) == response
        await shut(writer)
        await eventually(lambda: bool(rig.link.events("net.close")))
        record = rig.link.events("net.close")[0]["payload"]
        assert record["bytes_up"] == len(hello + following)
        assert record["bytes_down"] == len(response)
        assert rig.proxy.bytes_uploaded == len(hello + following)
        assert rig.dialed == [(PUBLIC[1], 443)]


@pytest.mark.parametrize(
    "reason,sni",
    [
        ("missing_sni", None),
        ("sni_mismatch", "other.example"),
        ("sni_ip_literal", "93.184.216.34"),
        ("ech", "example.com"),
        ("invalid_client_hello", None),
        ("client_hello_timeout", None),
    ],
)
async def test_bad_client_hello_closes_after_200_and_never_dials(
    reason: str,
    sni: str | None,
) -> None:
    async with run_proxy(settings=replace(SETTINGS, hello_timeout=0.08)) as rig:
        reader, writer = await tunnel(rig)
        if reason == "sni_ip_literal":
            assert sni is not None
            name = b"\x00" + len(sni).to_bytes(2, "big") + sni.encode()
            client_data = add_extension(tls_hello(None), 0, len(name).to_bytes(2, "big") + name)
        elif reason == "ech":
            client_data = add_extension(tls_hello(sni), 0xFE0D, b"test-ech")
        elif reason == "invalid_client_hello":
            client_data = b"plain text"
        elif reason == "client_hello_timeout":
            client_data = b""
        else:
            client_data = tls_hello(sni)
        writer.write(client_data)
        assert await eof(reader) == b""
        await shut(writer)
        event = await rig.denial(reason)
        assert event["payload"]["sni"] == sni
        assert not rig.dialed
        await eventually(lambda: bool(rig.link.events("net.close")))
        assert rig.link.events("net.close")[0]["payload"]["bytes_up"] == 0


@pytest.mark.parametrize(
    "address",
    [
        "10.213.1.1",
        "172.17.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "100.64.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "198.18.0.1",
        "192.88.99.2",
        "192.0.0.8",
        "::",
        "::1",
        "fd00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "3fff::1",
        "5f00::1",
        "::ffff:10.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::1234",
        "fe80::1%eth0",
    ],
)
async def test_entire_mixed_answer_set_is_rejected(address: str) -> None:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    assert select_address([PUBLIC, (family, address)], ()) is None


@pytest.mark.parametrize("host", ["10.0.0.1", "169.254.169.254", "[::ffff:169.254.169.254]"])
async def test_ip_literal_does_not_bypass_address_checks(host: str) -> None:
    request = f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode()
    async with run_proxy() as rig:
        assert (await rig.request(request)).startswith(b"HTTP/1.1 403 ")
        await rig.denial("blocked_address")
        assert not rig.resolver.calls and not rig.dialed


async def test_ipv4_selection_and_no_second_lookup() -> None:
    answers: list[list[Answer]] = [
        [
            PUBLIC_V6,
            PUBLIC,
            (socket.AF_INET6, "::ffff:8.8.8.8"),
            (socket.AF_INET6, "64:ff9b::808:808"),
        ],
        [(socket.AF_INET, "127.0.0.1")],
    ]
    async with run_proxy(answers=answers) as rig:
        assert await rig.request(HTTP) == OK
        assert rig.resolver.calls == ["example.com"] and rig.dialed == [(PUBLIC[1], 80)]
        assert (await rig.request(HTTP)).startswith(b"HTTP/1.1 403 ")
        await rig.denial("blocked_address")
        assert len(rig.link.events("net.connect")) == 1
        assert rig.resolver.calls == ["example.com", "example.com"] and len(rig.dialed) == 1


async def test_aaaa_only_and_configured_public_docker_addresses_are_denied() -> None:
    cases: list[tuple[list[Answer], ProxySettings]] = [
        ([PUBLIC_V6], SETTINGS),
        ([(socket.AF_INET6, "::ffff:8.8.8.8")], SETTINGS),
        ([(socket.AF_INET6, "64:ff9b::808:808")], SETTINGS),
        ([PUBLIC], replace(SETTINGS, blocked_networks=(ip_network(PUBLIC[1]),))),
    ]
    for answers, settings in cases:
        async with run_proxy(settings=settings, answers=[answers]) as rig:
            assert (await rig.request(HTTP)).startswith(b"HTTP/1.1 403 ")
            assert not rig.dialed and not rig.link.events("net.connect")


async def test_real_default_resolver_reads_loopback_addresses() -> None:
    answers = await SystemResolver().resolve("localhost")
    assert any(address == "127.0.0.1" for _, address in answers)
    assert select_address(answers, ()) is None


async def test_cached_admissions_wait_for_ack_and_expire() -> None:
    async with run_proxy() as rig:
        assert await rig.request(HTTP) == OK
        rig.link.audit_mode = "deny"
        assert (await rig.request(HTTP)).startswith(b"HTTP/1.1 403 ")
        await rig.denial("audit_unavailable")
        rig.link.audit_mode = "allow"
        rig.clock.now += 59
        assert await rig.request(HTTP) == OK
        rig.clock.now += 1
        assert await rig.request(HTTP) == OK
        assert len(rig.link.events("net.connect")) == 2
        events = rig.link.events("net.admission")
        assert [e["payload"]["cached"] for e in events] == [False, True, True, False]
        assert rig.link.ack_requests == [e["id"] for e in events]
        assert len(rig.dialed) == 3


async def test_cached_connect_still_checks_sni_and_ack_timeout() -> None:
    valid = tls_hello("example.com")

    async def origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        assert await reader.readexactly(len(valid)) == valid
        writer.write(b"origin")
        await writer.drain()

    async with run_proxy(origin, settings=replace(SETTINGS, verdict_deadline=0.08)) as rig:
        reader, writer = await tunnel(rig)
        writer.write(valid)
        writer.write_eof()
        assert await eof(reader) == b"origin"
        await shut(writer)

        reader, writer = await tunnel(rig)
        writer.write(tls_hello("other.example"))
        assert await eof(reader) == b""
        await shut(writer)
        assert (await rig.denial("sni_mismatch"))["payload"]["cached"] is True

        rig.link.audit_mode = "time"
        assert (await rig.request(CONNECT)).startswith(b"HTTP/1.1 403 ")
        assert (await rig.denial("audit_timeout"))["payload"]["cached"] is True
        assert len(rig.link.events("net.connect")) == len(rig.dialed) == 1


async def test_denied_host_is_generic_and_never_cached() -> None:
    async with run_proxy() as rig:
        rig.link.verdict_mode = "deny"
        for _ in range(2):
            assert await rig.request(HTTP) == (
                b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            )
        await rig.denial("policy_denied")
        assert len(rig.link.events("net.connect")) == 2 and not rig.dialed


@pytest.mark.parametrize(
    "which,mode,reason",
    [
        ("verdict_mode", "time", "verdict_timeout"),
        ("verdict_mode", "invalid", "invalid_verdict"),
        ("verdict_mode", "error", "verdict_unavailable"),
        ("audit_mode", "time", "audit_timeout"),
        ("audit_mode", "invalid", "invalid_audit_ack"),
    ],
)
async def test_verdict_and_audit_fail_closed(
    which: str,
    mode: str,
    reason: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async with run_proxy(settings=replace(SETTINGS, verdict_deadline=0.04)) as rig:
        setattr(rig.link, which, mode)
        assert (await rig.request(CONNECT)).startswith(b"HTTP/1.1 403 ")
        await rig.denial(reason)
        assert not rig.dialed
        assert SETTINGS.token not in caplog.text


async def test_dropping_link_closes_admitted_connections_and_denies_new_ones() -> None:
    async def origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await eof(reader)

    async with run_proxy(origin) as rig:
        a = await tunnel(rig)
        b = await tunnel(rig)
        for _, writer in (a, b):
            writer.write(tls_hello("example.com"))
        await eventually(lambda: len(rig.dialed) == 2)
        rig.link.loss.set()
        for reader, writer in (a, b):
            assert await eof(reader) == b""
            await shut(writer)
        reader, writer = await rig.open()
        assert (await eof(reader)).startswith(b"HTTP/1.1 403 ")
        await shut(writer)
        await eventually(lambda: len(rig.link.events("net.close")) == 2)
        assert len(rig.dialed) == 2


async def test_sixty_four_slots_include_incomplete_requests() -> None:
    async with run_proxy() as rig:
        clients = [await rig.open() for _ in range(64)]
        await eventually(lambda: len(rig.proxy._clients) == 64)
        extra_reader, extra_writer = await rig.open()
        assert (await eof(extra_reader)).startswith(b"HTTP/1.1 403 ")
        await shut(extra_writer)
        await eventually(lambda: bool(rig.link.events("net.limit_exceeded")))
        assert not rig.resolver.calls
        for _, writer in clients:
            writer.write(HTTP)
        for reader, writer in clients:
            assert await eof(reader) == OK
            await shut(writer)


@pytest.mark.parametrize("limit", ["idle_timeout", "duration_exceeded"])
async def test_injected_clock_enforces_idle_in_both_directions_and_max_duration(limit: str) -> None:
    hello = tls_hello("example.com")
    origin_writer: list[asyncio.StreamWriter] = []

    async def origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        assert await reader.readexactly(len(hello)) == hello
        origin_writer.append(writer)
        assert await reader.readexactly(1) == b"x"
        writer.write(b"y")
        await writer.drain()
        await eof(reader)

    settings = replace(
        SETTINGS, idle_timeout=5, max_duration=12 if limit == "duration_exceeded" else 30
    )
    async with run_proxy(origin, settings=settings) as rig:
        reader, writer = await tunnel(rig)
        writer.write(hello)
        await eventually(lambda: bool(origin_writer))
        rig.clock.now += 4
        writer.write(b"x")
        assert await reader.readexactly(1) == b"y"
        rig.clock.now += 4
        origin_writer[0].write(b"z")
        assert await reader.readexactly(1) == b"z"
        rig.clock.now += 5 if limit == "idle_timeout" else 4
        assert await eof(reader) == b""
        await rig.denial(limit)
        await shut(writer)


async def test_idle_closes_even_without_stream_reads() -> None:
    hello = tls_hello("example.com")

    async def origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        assert await reader.readexactly(len(hello)) == hello
        writer.write(b"ready")
        await eof(reader)

    async with run_proxy(origin, settings=replace(SETTINGS, idle_timeout=5)) as rig:
        reader, writer = await tunnel(rig)
        writer.write(hello)
        assert await reader.readexactly(5) == b"ready"
        rig.clock.now += 5
        assert await eof(reader) == b""
        await shut(writer)
        await rig.denial("idle_timeout")


@pytest.mark.parametrize("capped", [False, True])
async def test_upload_cap_and_counter_across_connections(capped: bool) -> None:
    head = b"GET /path HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
    settings = replace(SETTINGS, upload_cap=len(head) if capped else None)

    async def origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        received = await eof_head(reader)
        if received:
            assert received == head
            writer.write(OK)
            await writer.drain()

    async with run_proxy(origin, settings=settings) as rig:
        assert await rig.request(HTTP) == OK
        reply = await rig.request(HTTP)
        assert reply.startswith(b"HTTP/1.1 403 ") if capped else reply == OK
        if capped:
            await rig.denial("upload_cap_exceeded")
        await eventually(lambda: len(rig.link.events("net.close")) == 2)
        assert rig.proxy.bytes_uploaded == len(head) * (1 if capped else 2)
        assert sum(e["payload"]["bytes_up"] for e in rig.link.events("net.close")) == (
            rig.proxy.bytes_uploaded
        )


async def eof_head(reader: asyncio.StreamReader) -> bytes:
    try:
        return await reader.readuntil(b"\r\n\r\n")
    except (asyncio.IncompleteReadError, ConnectionError):
        return b""


async def test_cached_loopback_decision_microbenchmark() -> None:
    async with run_proxy() as rig:
        reader, writer = await tunnel(rig)
        await shut(writer)
        await eventually(lambda: not rig.proxy._clients)
        samples = []
        for _ in range(100):
            reader, writer = await rig.open()
            start = perf_counter()
            writer.write(CONNECT)
            assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200 ")
            samples.append((perf_counter() - start) * 1000)
            await shut(writer)
        print(f"cached loopback proxy admission p95={sorted(samples)[94]:.3f} ms (n=100)")
        assert len(rig.link.events("net.connect")) == 1
        assert len(rig.link.events("net.admission")) == 101
