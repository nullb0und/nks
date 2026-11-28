"""Collect a bounded file buffer and project a redacted page from it."""

import asyncio
import hashlib
from collections.abc import Awaitable, Callable
from typing import Any

from supervisor.mcp_types import ReadFileResult
from supervisor.secret_filter import REDACTION, filter_secrets

READ_CHUNK_BYTES = 256 * 1024
READ_SCAN_CAP = 10 * 1024 * 1024
READ_TIMEOUT = 30.0
_MARKER = REDACTION.encode("utf-8")


class ReadDeclined(ValueError):
    """A fixed internal reason for a read that could not be completed safely."""


def _page(data: bytes, offset: int, limit: int) -> tuple[ReadFileResult, dict[str, Any]]:
    if offset > len(data) or (offset < len(data) and data[offset] & 0xC0 == 0x80):
        raise ReadDeclined("invalid_file_range")
    end = min(len(data), offset + limit)
    while end < len(data) and data[end] & 0xC0 == 0x80:
        end -= 1
    if end == offset < len(data):
        raise ReadDeclined("invalid_file_range")

    text = data.decode("utf-8")
    filtered = filter_secrets(text)
    start = len(data[:offset].decode("utf-8"))
    stop = start + len(data[offset:end].decode("utf-8"))
    output = bytearray()
    cursor = start
    redacted = False

    def copy_plain(until: int) -> None:
        nonlocal cursor
        available = READ_CHUNK_BYTES - len(output)
        chunk = text[cursor:until].encode("utf-8")
        if len(chunk) > available:
            # The original text is valid UTF-8, so only a partial final character can be lost.
            fitted = chunk[:available].decode("utf-8", errors="ignore")
            output.extend(fitted.encode("utf-8"))
            cursor += len(fitted)
        else:
            output.extend(chunk)
            cursor = until

    for first, last in filtered.spans:
        if first >= stop:
            copy_plain(stop)
            break
        if last <= cursor:
            continue
        plain_end = max(cursor, first)
        copy_plain(plain_end)
        if cursor < plain_end or len(output) + len(_MARKER) > READ_CHUNK_BYTES:
            break
        output.extend(_MARKER)
        cursor = min(last, stop)
        redacted = True
    else:
        copy_plain(stop)
    if cursor < stop and not output:
        raise ReadDeclined("invalid_file_range")
    next_offset = offset + len(text[start:cursor].encode("utf-8"))
    result: ReadFileResult = {
        "content": output.decode("utf-8"),
        "next_offset": next_offset,
        "eof": next_offset == len(data),
    }
    evidence: dict[str, Any] = {
        "content_bytes": len(data),
        "content_sha256": hashlib.sha256(data).hexdigest(),
    }
    if redacted:
        evidence["redacted"] = True
    return result, evidence


async def read_file(
    path: str,
    offset: int,
    limit: int,
    dispatch: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    still_running: Callable[[], bool],
) -> tuple[ReadFileResult, dict[str, Any]]:
    data = await collect_file(path, dispatch, still_running, cap=READ_SCAN_CAP)
    return await asyncio.to_thread(_page, data, offset, limit)


async def collect_file(
    path: str,
    dispatch: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    still_running: Callable[[], bool],
    *,
    cap: int,
) -> bytes:
    """Collect original bytes once under the existing file collection deadline."""
    buffer = bytearray()
    async with asyncio.timeout(READ_TIMEOUT):
        while still_running():
            position = len(buffer)
            chunk_limit = min(READ_CHUNK_BYTES, cap - position)
            reply = await dispatch({"path": path, "offset": position, "limit": chunk_limit})
            content = reply.get("content")
            next_offset = reply.get("next_offset")
            eof = reply.get("eof")
            if (
                reply.get("type") != "fs.read.result"
                or not isinstance(content, str)
                or type(next_offset) is not int
                or type(eof) is not bool
            ):
                raise ReadDeclined("executor_failure")
            chunk = content.encode("utf-8")
            if (
                next_offset != position + len(chunk)
                or len(chunk) > chunk_limit
                or (not chunk and (position != 0 or not eof))
                or (not eof and len(chunk) < chunk_limit - 3)
            ):
                raise ReadDeclined("incomplete_file")
            buffer.extend(chunk)
            if eof:
                return bytes(buffer)
            if len(buffer) >= cap:
                raise ReadDeclined("scan_limit")
    raise ReadDeclined("inactive_session")
