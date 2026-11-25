"""Helpers for owning both sides of a TCP stream."""

import asyncio
from collections.abc import Coroutine
from typing import Any


async def run_duplex(
    upload: Coroutine[Any, Any, None],
    download: Coroutine[Any, Any, None],
    *,
    end_at_response_eof: bool = False,
) -> None:
    up = asyncio.create_task(upload)
    down = asyncio.create_task(download)
    try:
        if end_at_response_eof:
            done, _ = await asyncio.wait((up, down), return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
            if down in done:
                return
        await asyncio.gather(up, down)
    finally:
        up.cancel()
        down.cancel()
        await asyncio.gather(up, down, return_exceptions=True)


def half_close(writer: asyncio.StreamWriter) -> None:
    if writer.can_write_eof() and not writer.is_closing():
        writer.write_eof()
