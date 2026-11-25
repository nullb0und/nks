"""Read a single bounded TLS record and inspect the cleartext ClientHello."""

import asyncio
import socket
from dataclasses import dataclass
from ipaddress import ip_address

from egress.addresses import normalize_dns

_RECORD_MAX = 16384
_ECH = 0xFE0D


class ClientHelloError(ValueError):
    def __init__(self, reason: str, sni: str | None = None) -> None:
        self.reason, self.sni = reason, sni
        super().__init__(reason)


@dataclass
class _Cursor:
    data: bytes
    offset: int = 0

    def take(self, size: int) -> bytes:
        end = self.offset + size
        if end > len(self.data):
            raise ClientHelloError("invalid_client_hello")
        value = self.data[self.offset : end]
        self.offset = end
        return value

    def number(self, width: int) -> int:
        return int.from_bytes(self.take(width), "big")

    def vector(self, width: int) -> bytes:
        return self.take(self.number(width))

    @property
    def done(self) -> bool:
        return self.offset == len(self.data)


async def checked_client_hello(reader: asyncio.StreamReader, host: str, timeout: float) -> bytes:
    try:
        async with asyncio.timeout(timeout):
            header = await reader.readexactly(5)
            size = int.from_bytes(header[3:5], "big")
            if header[0] != 22 or header[1] != 3 or not 1 <= header[2] <= 3:
                raise ClientHelloError("invalid_client_hello")
            if not 4 < size <= _RECORD_MAX:
                raise ClientHelloError("invalid_client_hello")
            body = await reader.readexactly(size)
    except TimeoutError:
        raise ClientHelloError("client_hello_timeout") from None
    except asyncio.IncompleteReadError:
        raise ClientHelloError("invalid_client_hello") from None
    _check(body, host)
    return header + body


def _check(data: bytes, host: str) -> None:
    handshake = _Cursor(data)
    if handshake.number(1) != 1:
        raise ClientHelloError("invalid_client_hello")
    hello = _Cursor(handshake.vector(3))
    if not handshake.done or hello.take(2) not in (b"\x03\x01", b"\x03\x02", b"\x03\x03"):
        raise ClientHelloError("invalid_client_hello")
    hello.take(32)
    sid = hello.vector(1)
    suites = hello.vector(2)
    compression = hello.vector(1)
    if len(sid) > 32 or not suites or len(suites) % 2 or not compression:
        raise ClientHelloError("invalid_client_hello")
    extensions = _Cursor(b"" if hello.done else hello.vector(2))
    if not hello.done:
        raise ClientHelloError("invalid_client_hello")
    seen: set[int] = set()
    sni = None
    while not extensions.done:
        kind = extensions.number(2)
        item = extensions.vector(2)
        if kind in seen:
            raise ClientHelloError("invalid_client_hello", sni)
        seen.add(kind)
        if kind == 0:
            sni = _server_name(item)
    if _ECH in seen:
        raise ClientHelloError("ech", sni)
    if sni is None:
        raise ClientHelloError("missing_sni")
    try:
        ip_address(sni)
    except ValueError:
        # Reject IPv4 spellings also recognized as numeric by libc.
        try:
            socket.inet_aton(sni.lower().removesuffix("."))
        except OSError:
            pass
        else:
            raise ClientHelloError("sni_ip_literal", sni) from None
    else:
        raise ClientHelloError("sni_ip_literal", sni)
    if normalize_dns(sni) != host:
        raise ClientHelloError("sni_mismatch", sni)


def _server_name(data: bytes) -> str:
    item = _Cursor(data)
    names = _Cursor(item.vector(2))
    if not item.done or names.number(1) != 0:
        raise ClientHelloError("invalid_client_hello")
    value = names.vector(2)
    if not names.done:
        raise ClientHelloError("invalid_client_hello")
    try:
        sni = value.decode("ascii")
        if "%" not in sni and ":" in sni:
            return str(ip_address(sni))
        if len(sni) > 253:
            raise ValueError("Oversized server name")
        normalize_dns(sni)
        return sni
    except ValueError:
        raise ClientHelloError("invalid_client_hello") from None
