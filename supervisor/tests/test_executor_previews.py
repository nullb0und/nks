"""Exercise executor preview metadata through the real v5 receive path."""

import asyncio
import hashlib
import json
import logging
from typing import Any
from unittest.mock import Mock

import pytest
from fastapi import WebSocket
from supervisor.executor import EXECUTOR_VERSION, Executor, ExecutorUnavailable
from supervisor.runtime_v0 import envelope
from supervisor.sessions import SessionManager

WARNING = "executor_preview_cuts_invalid"


def stream_cut(
    *, preview_cut: bool = False, offset: int | None = None, capture_clipped: bool = False
) -> dict[str, Any]:
    return {
        "preview_cut": preview_cut,
        "head_tail_join_utf8_byte_offset": offset,
        "capture_end_clipped": capture_clipped,
    }


async def exchange(socket: Mock, result: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    sessions = SessionManager()
    session = sessions.create()
    sessions.transition(session.id, "start")
    executor = Executor(sessions, lambda _session, _event: True)
    incoming: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    socket.receive.side_effect = incoming.get
    expected: dict[str, Any] = {}

    async def send(message: dict[str, Any]) -> None:
        request_id = message["payload"]["request_id"]
        expected.update(
            request_id=request_id,
            exit_code=0,
            stdout="a🙂z",
            stderr="err",
            truncated=False,
            log_path=f"/workspace/.sa/logs/{request_id}.txt",
            duration_ms=1,
        )
        expected.update(result)
        for kind, payload in (
            ("process.started", {"request_id": request_id, "pid": 42, "pgid": 42}),
            ("exec.result", expected),
        ):
            reply = envelope(session.id, kind, payload, version=EXECUTOR_VERSION)
            incoming.put_nowait({"type": "websocket.receive", "text": json.dumps(reply)})

    socket.send_json.side_effect = send
    executor.attach(session.id, socket)
    credential = hashlib.sha256(session.runtime_token.encode()).digest()
    reader = asyncio.create_task(executor.receive(session.id, socket, credential, json.loads))
    try:
        async with asyncio.timeout(2):
            reply = await executor.approved(
                session.id, "exec.run", {"command": "true", "cwd": "/workspace", "timeout_s": 1}
            )
        return reply, {"type": "exec.result", **expected}
    finally:
        incoming.put_nowait({"type": "websocket.disconnect"})
        await asyncio.wait_for(reader, timeout=2)


@pytest.mark.parametrize("truncated", [False, True], ids=["legacy-short", "legacy-truncated"])
def test_old_executor_result_is_accepted_unchanged(
    truncated: bool, caplog: pytest.LogCaptureFixture
) -> None:
    socket = Mock(spec=WebSocket)
    reply, expected = asyncio.run(exchange(socket, {"truncated": truncated}))
    assert reply == expected and "preview_cuts" not in reply
    socket.close.assert_not_awaited()
    assert WARNING not in caplog.messages


@pytest.mark.parametrize(
    ("truncated", "stdout_cut", "stderr_cut"),
    [
        (False, stream_cut(), stream_cut()),
        (True, stream_cut(preview_cut=True, offset=5), stream_cut()),
        (True, stream_cut(), stream_cut(capture_clipped=True)),
        (True, stream_cut(preview_cut=True), stream_cut()),
    ],
    ids=["no-cut", "utf8-boundary", "capture-only", "clip-without-join"],
)
def test_valid_preview_cuts_are_preserved(
    truncated: bool,
    stdout_cut: dict[str, Any],
    stderr_cut: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    socket = Mock(spec=WebSocket)
    reply, expected = asyncio.run(
        exchange(
            socket,
            {
                "truncated": truncated,
                "preview_cuts": {"stdout": stdout_cut, "stderr": stderr_cut},
            },
        )
    )
    assert reply == expected
    socket.close.assert_not_awaited()
    assert WARNING not in caplog.messages


@pytest.mark.parametrize(
    ("truncated", "offset"),
    [(True, 7), (True, 2), (False, 5)],
    ids=["offset-past-stream", "inside-utf8-character", "aggregate-mismatch"],
)
def test_inconsistent_preview_cuts_are_dropped_without_losing_reply(
    truncated: bool,
    offset: int,
    caplog: pytest.LogCaptureFixture,
) -> None:
    socket = Mock(spec=WebSocket)
    reply, expected = asyncio.run(
        exchange(
            socket,
            {
                "truncated": truncated,
                "preview_cuts": {
                    "stdout": stream_cut(preview_cut=True, offset=offset),
                    "stderr": stream_cut(),
                },
            },
        )
    )
    del expected["preview_cuts"]
    assert reply == expected
    socket.close.assert_not_awaited()
    assert caplog.record_tuples == [("supervisor.executor", logging.WARNING, WARNING)]


@pytest.mark.parametrize(
    "metadata",
    [
        {"stdout": stream_cut(preview_cut=True, offset=30721), "stderr": stream_cut()},
        {"stdout": stream_cut(offset=1), "stderr": stream_cut()},
        {"stdout": stream_cut()},
    ],
    ids=["offset-past-schema-limit", "join-without-cut", "missing-stream"],
)
def test_schema_invalid_preview_metadata_still_rejects_the_reply(metadata: dict[str, Any]) -> None:
    socket = Mock(spec=WebSocket)
    with pytest.raises(ExecutorUnavailable):
        asyncio.run(exchange(socket, {"preview_cuts": metadata}))
    socket.close.assert_awaited_once_with(code=1008)
