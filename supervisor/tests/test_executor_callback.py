"""Verify request ID callbacks against the real executor dispatch path."""

import asyncio
from typing import Any
from unittest.mock import Mock
from uuid import UUID

import pytest
from fastapi import WebSocket
from supervisor.executor import MAX_RUNNING, Executor, ExecutorUnavailable
from supervisor.sessions import SessionManager

WRITE = {"path": "/workspace/example.txt", "content": "text"}


def running_session() -> tuple[Executor, UUID]:
    sessions = SessionManager()
    session = sessions.create()
    sessions.transition(session.id, "start")
    return Executor(sessions, lambda _session, _event: True), session.id


def test_callback_matches_wire_request_id() -> None:
    async def exercise() -> None:
        executor, session = running_session()
        socket = Mock(spec=WebSocket)
        observed: list[str] = []

        async def send(message: dict[str, Any]) -> None:
            payload = message["payload"]
            assert message["type"] == "fs.write"
            assert payload == {**WRITE, "request_id": observed[0]}
            assert len(observed) == 1 and str(UUID(observed[0])) == observed[0]
            executor._observe(
                session,
                executor._peers[session],
                "fs.write.result",
                {"request_id": payload["request_id"], "bytes_written": 4},
            )

        socket.send_json.side_effect = send
        executor.attach(session, socket)
        reply = await executor.approved(session, "fs.write", WRITE, on_request_id=observed.append)
        assert reply == {"type": "fs.write.result", "request_id": observed[0], "bytes_written": 4}
        socket.send_json.assert_awaited_once()

    asyncio.run(exercise())


def test_callback_is_skipped_when_executor_is_unavailable_or_busy() -> None:
    async def exercise() -> None:
        executor, session = running_session()
        callback = Mock()
        with pytest.raises(ExecutorUnavailable, match="disconnected"):
            await executor.approved(session, "fs.write", WRITE, on_request_id=callback)

        socket = Mock(spec=WebSocket)
        sent: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        socket.send_json.side_effect = sent.put_nowait
        executor.attach(session, socket)
        peer = executor._peers[session]
        tasks = [
            asyncio.create_task(executor.approved(session, "fs.write", WRITE))
            for _ in range(MAX_RUNNING)
        ]
        try:
            async with asyncio.timeout(2):
                await asyncio.gather(*(sent.get() for _ in tasks))
            assert len(peer.calls) == MAX_RUNNING
            with pytest.raises(ExecutorUnavailable, match="busy"):
                await executor.approved(session, "fs.write", WRITE, on_request_id=callback)
            callback.assert_not_called()
            assert socket.send_json.await_count == MAX_RUNNING
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        assert not peer.calls

    asyncio.run(exercise())


def test_callback_exception_cleans_up_and_next_call_succeeds() -> None:
    async def exercise() -> None:
        executor, session = running_session()
        socket = Mock(spec=WebSocket)
        executor.attach(session, socket)
        peer = executor._peers[session]
        callback = Mock(side_effect=ValueError("callback failed"))

        with pytest.raises(ValueError, match="callback failed"):
            await executor.approved(session, "fs.write", WRITE, on_request_id=callback)
        callback.assert_called_once()
        failed_id = callback.call_args.args[0]
        assert not peer.calls
        socket.send_json.assert_not_awaited()

        async def send(message: dict[str, Any]) -> None:
            request_id = message["payload"]["request_id"]
            assert request_id != failed_id
            executor._observe(
                session, peer, "fs.write.result", {"request_id": request_id, "bytes_written": 4}
            )

        socket.send_json.side_effect = send
        assert (await executor.approved(session, "fs.write", WRITE))["bytes_written"] == 4
        assert not peer.calls

    asyncio.run(exercise())
