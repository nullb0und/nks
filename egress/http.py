"""Bounded HTTP/1 request parsing and one-request body forwarding."""

import asyncio
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address
from urllib.parse import urlsplit

from egress.addresses import normalize_dns

LINE_LIMIT = 4096
HEAD_LIMIT = 16384
BLOCK = 16384
_TOKEN = rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_TOKEN_RE = re.compile(_TOKEN)
_FIELD = re.compile(rb"(" + _TOKEN + rb"):[ \t]*([^\x00-\x08\x0a-\x1f\x7f]*)")
_HOP = {
    b"connection",
    b"keep-alive",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
}
_FRAMING = {b"host", b"content-length", b"transfer-encoding"}
_CHUNK = re.compile(
    rb"([0-9a-fA-F]{1,16})(?:[ \t]*;[ \t]*"
    + _TOKEN
    + rb"(?:[ \t]*=[ \t]*(?:"
    + _TOKEN
    + rb'|"(?:(?:[\x09\x20\x21\x23-\x5b\x5d-\x7e\x80-\xff])|\\[\x09\x20-\x7e\x80-\xff])*"))?)*'
)


class InvalidRequest(ValueError):
    """An invalid request line, header section or body framing."""


@dataclass(frozen=True)
class Authority:
    host: str
    port: int
    explicit_port: bool

    def header(self) -> bytes:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return (f"{host}:{self.port}" if self.explicit_port else host).encode("ascii")


def _authority(value: str, *, default: int | None) -> Authority:
    host: str
    port: str
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise InvalidRequest("Malformed IPv6 authority")
        host, suffix = value[1:end], value[end + 1 :]
        if "%" in host or (suffix and not suffix.startswith(":")):
            raise InvalidRequest("Malformed IPv6 authority")
        host = str(IPv6Address(host))
        port, specified = suffix[1:], bool(suffix)
    else:
        host, separator, port = value.partition(":")
        specified = bool(separator)
        try:
            host = str(ip_address(host))
        except ValueError:
            host = normalize_dns(host)
    if specified and re.fullmatch(r"[0-9]{1,5}", port, re.ASCII):
        number = int(port)
    elif not specified and default is not None:
        number = default
    else:
        raise InvalidRequest("Invalid port")
    if not 1 <= number <= 65535:
        raise InvalidRequest("Invalid port")
    return Authority(host, number, specified)


@dataclass(frozen=True)
class Request:
    authority: Authority
    tunnel: bool
    head: bytes = b""
    content_length: int = 0
    chunked: bool = False
    connection_fields: frozenset[bytes] = frozenset()


async def _line(reader: asyncio.StreamReader, limit: int = LINE_LIMIT) -> bytes:
    try:
        line = await reader.readuntil(b"\r\n")
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        raise InvalidRequest("Incomplete or oversized line") from None
    if len(line) > limit:
        raise InvalidRequest("Oversized line")
    return line


def _field(line: bytes) -> tuple[bytes, bytes]:
    match = _FIELD.fullmatch(line[:-2])
    if match is None:
        raise InvalidRequest("Invalid header field")
    return match[1].lower(), match[2].strip(b" \t")


async def read_request(reader: asyncio.StreamReader) -> Request:
    first = await _line(reader)
    parts = first[:-2].split(b" ")
    if len(parts) != 3:
        raise InvalidRequest("Invalid request line")
    method, target, version = parts
    if (
        not _TOKEN_RE.fullmatch(method)
        or version not in (b"HTTP/1.0", b"HTTP/1.1")
        or not target
        or any(value < 33 or value > 126 for value in target)
    ):
        raise InvalidRequest("Invalid request line")
    headers: list[tuple[bytes, bytes]] = []
    total = len(first)
    while (line := await _line(reader)) != b"\r\n":
        total += len(line)
        if total + 2 > HEAD_LIMIT:
            raise InvalidRequest("Oversized header section")
        headers.append(_field(line))
    return _request(method, target, version, headers)


def _request(
    method: bytes, target: bytes, version: bytes, headers: list[tuple[bytes, bytes]]
) -> Request:
    fields: dict[bytes, list[bytes]] = {}
    for key, value in headers:
        fields.setdefault(key, []).append(value)
    hosts = fields.get(b"host", [])
    length = fields.get(b"content-length", [])
    transfer = fields.get(b"transfer-encoding", [])
    connection = {
        part.strip().lower()
        for header in fields.get(b"connection", [])
        for part in header.split(b",")
    }
    if (
        len(hosts) != 1
        or len(length) > 1
        or len(transfer) > 1
        or (length and transfer)
        or any(not _TOKEN_RE.fullmatch(name) for name in connection)
        or connection & _FRAMING
    ):
        raise InvalidRequest("Ambiguous request headers")
    if transfer and (version != b"HTTP/1.1" or transfer[0].lower() != b"chunked"):
        raise InvalidRequest("Unsupported transfer encoding")
    if length and not re.fullmatch(rb"[0-9]{1,19}", length[0]):
        raise InvalidRequest("Invalid content length")
    try:
        raw_target = target.decode("ascii")
        if method == b"CONNECT":
            authority = _authority(raw_target, default=None)
            supplied = _authority(hosts[0].decode("ascii"), default=authority.port)
            if (
                (supplied.host, supplied.port) != (authority.host, authority.port)
                or length
                or transfer
            ):
                raise InvalidRequest("Invalid CONNECT headers")
            return Request(authority, tunnel=True)

        uri = urlsplit(raw_target)
        if uri.scheme != "http" or not uri.netloc or "#" in raw_target or "\\" in raw_target:
            raise InvalidRequest("Expected an absolute HTTP URI")
        authority = _authority(uri.netloc, default=80)
        supplied = _authority(hosts[0].decode("ascii"), default=80)
        if (supplied.host, supplied.port) != (authority.host, authority.port):
            raise InvalidRequest("Host does not match URI")
    except (ValueError, UnicodeError):
        raise InvalidRequest("Invalid request authority") from None

    origin = (uri.path or "/") + ("?" + uri.query if "?" in raw_target else "")
    outgoing = [method + b" " + origin.encode("ascii") + b" " + version]
    outgoing.append(b"Host: " + authority.header())
    outgoing.extend(
        key + b": " + value
        for key, value in headers
        if key != b"host" and key not in _HOP | connection and not key.startswith(b"proxy-")
    )
    if transfer:
        outgoing.append(b"Transfer-Encoding: chunked")
    outgoing.append(b"Connection: close")
    return Request(
        authority,
        tunnel=False,
        head=b"\r\n".join(outgoing) + b"\r\n\r\n",
        content_length=int(length[0]) if length else 0,
        chunked=bool(transfer),
        connection_fields=frozenset(connection),
    )


async def _exact(reader: asyncio.StreamReader, count: int) -> bytes:
    try:
        return await reader.readexactly(count)
    except asyncio.IncompleteReadError:
        raise InvalidRequest("Truncated body") from None


async def read_body(reader: asyncio.StreamReader, request: Request) -> AsyncIterator[bytes]:
    if not request.chunked:
        remaining = request.content_length
        while remaining:
            data = await reader.read(min(remaining, BLOCK))
            if not data:
                raise InvalidRequest("Truncated body")
            remaining -= len(data)
            yield data
        return

    while True:
        size_line = await _line(reader)
        match = _CHUNK.fullmatch(size_line[:-2])
        if match is None:
            raise InvalidRequest("Invalid chunk size")
        size = int(match[1], 16)
        if not size:
            terminal = bytearray(size_line)
            while (line := await _line(reader)) != b"\r\n":
                key, _ = _field(line)
                if (
                    len(terminal) + len(line) + 2 > HEAD_LIMIT
                    or key in _HOP | _FRAMING | request.connection_fields
                    or key.startswith(b"proxy-")
                ):
                    raise InvalidRequest("Invalid chunk trailer")
                terminal.extend(line)
            yield bytes(terminal) + line
            return
        yield size_line
        while size:
            data = await reader.read(min(size, BLOCK))
            if not data:
                raise InvalidRequest("Truncated chunk")
            size -= len(data)
            yield data
        if await _exact(reader, 2) != b"\r\n":
            raise InvalidRequest("Invalid chunk terminator")
        yield b"\r\n"
