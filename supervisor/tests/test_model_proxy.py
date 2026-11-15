"""Host credential boundary, finite SSE relay, retry gating and cancellation."""

import asyncio
import json
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx2
import pytest
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.contracts import message_validator
from supervisor.model_proxy import ModelProxy, ProxySettings
from supervisor.model_proxy.protocol import (
    MAX_PAYLOAD,
    EventSequence,
    ProxyError,
    normalize,
    strict_json,
)
from supervisor.runtime_v0 import MODEL_SUBPROTOCOL, envelope

AUTH = {"Authorization": "Bearer control"}
TOKEN = "test-only-gateway-access-canary"
PROMPT = "PRIVATE_PROMPT_NEVER_LOG"


def test_chat_sign_in_keeps_gateway_credentials_in_supervisor(
    caplog: pytest.LogCaptureFixture,
) -> None:
    password = "test-only-password-canary"
    refresh = "test-only-refresh-canary"
    received = []

    def login(attempt: httpx2.Request) -> httpx2.Response:
        assert str(attempt.url) == "https://gateway.invalid/v1/auth/login"
        received.append(attempt)
        return httpx2.Response(200, json={"access_token": TOKEN, "refresh_token": refresh})

    proxy = ModelProxy(
        ProxySettings("https://gateway.invalid"), transport=httpx2.MockTransport(login)
    )
    payload = {"email": "test@example.org", "password": password}
    with TestClient(create_app("control", model_proxy=proxy)) as client:
        assert client.post("/gateway/sign-in", json=payload).status_code == 401
        assert received == []
        response = client.post("/gateway/sign-in", headers=AUTH, json=payload)
        assert response.status_code == 204
        assert response.headers["cache-control"] == "no-store"
        assert response.content == b""
        assert json.loads(received[0].content) == {**payload, "device_name": "SAW Desktop"}
        assert proxy.credentials.available
    assert not proxy.credentials.available
    assert all(secret not in caplog.text for secret in (password, refresh, TOKEN))


def request() -> dict[str, Any]:
    return {
        "provider": "anthropic",
        "model": "claude-default",
        "messages": [{"role": "user", "content": PROMPT}],
    }


def events(*, tool: bool = False) -> list[dict[str, Any]]:
    body = (
        [
            {
                "type": "tool_call_delta",
                "index": 0,
                "id": "call1",
                "name": "echo",
                "arguments_delta": '{"text":"hello"}',
            },
            {
                "type": "tool_call_complete",
                "index": 0,
                "id": "call1",
                "name": "echo",
                "arguments": {"text": "hello"},
            },
        ]
        if tool
        else [{"type": "text_delta", "index": 0, "text": "Hello 🌍"}]
    )
    return [
        {"type": "message_start", "id": "msg1", "model_alias": "claude-default"},
        *body,
        {"type": "usage", "input_tokens": 10, "output_tokens": 4},
        {"type": "message_stop", "stop_reason": "tool_use" if tool else "end_turn"},
    ]


class Stream(httpx2.AsyncByteStream):
    def __init__(
        self,
        frames: list[dict[str, Any]] | None = None,
        *,
        hang: bool = False,
        raw: bytes | None = None,
        fail: bool = False,
    ):
        self.frames, self.hang, self.raw, self.fail = frames or [], hang, raw, fail
        self.closed = False
        self.entered = asyncio.Event()

    async def __aiter__(self) -> AsyncIterator[bytes]:
        self.entered.set()
        raw = (
            self.raw
            if self.raw is not None
            else b"".join(
                (
                    f"event: {event['type']}\r\n"
                    f"data: {json.dumps(event, ensure_ascii=False)}\r\n\r\n"
                ).encode()
                for event in self.frames
            )
        )
        # Deliberately split UTF-8 and CRLF over arbitrary transport boundaries.
        for index in range(0, len(raw), 7):
            yield raw[index : index + 7]
        if self.fail:
            raise httpx2.ReadError("upstream private exception " + TOKEN)
        if self.hang:
            await asyncio.sleep(60)

    async def aclose(self) -> None:
        self.closed = True


def proxy_for(stream: Stream, **kwargs: Any) -> ModelProxy:
    return ModelProxy(
        ProxySettings("https://gateway.invalid", **kwargs),
        dev_token=TOKEN,
        transport=httpx2.MockTransport(
            lambda _: httpx2.Response(
                200, headers={"content-type": "text/event-stream"}, stream=stream
            )
        ),
    )


@pytest.mark.parametrize("tool", [False, True])
def test_stream_relay_and_metadata_only_audit(tool: bool, caplog: pytest.LogCaptureFixture) -> None:
    async def run() -> None:
        frames = events(tool=tool)
        stream = Stream(frames)
        proxy = proxy_for(stream)
        sent, audited = [], []
        session = uuid4()

        async def send(kind: str, payload: dict[str, object]) -> None:
            sent.append((kind, payload))

        def audit(session: UUID, event: dict[str, object]) -> bool:
            audited.append(event)
            return True

        assert proxy.start(session, "request", request(), send, audit)
        await proxy.tasks[session]
        assert [p["event"] for k, p in sent if k == "model.event"] == frames
        assert audited[0]["input_tokens"] == 10
        assert audited[0]["model_alias"] == "claude-default"
        assert TOKEN not in json.dumps(audited) and PROMPT not in json.dumps(audited)
        assert stream.closed
        await proxy.close()

    asyncio.run(run())
    assert TOKEN not in caplog.text and PROMPT not in caplog.text


def test_401_refresh_pauses_without_blocking_and_new_token_race() -> None:
    async def run() -> None:
        calls: list[str] = []

        def respond(req: httpx2.Request) -> httpx2.Response:
            calls.append(req.headers["Authorization"])
            if len(calls) == 1:
                return httpx2.Response(401)
            return httpx2.Response(
                200, headers={"content-type": "text/event-stream"}, stream=Stream(events())
            )

        proxy = ModelProxy(
            ProxySettings("https://gateway.invalid"),
            dev_token=TOKEN,
            transport=httpx2.MockTransport(respond),
        )
        sent: list[tuple[str, dict[str, object]]] = []

        async def send(kind: str, payload: dict[str, object]) -> None:
            sent.append((kind, payload))

        session = uuid4()
        proxy.start(session, "request", request(), send, lambda s, e: True)
        task = proxy.tasks[session]
        for _ in range(100):
            if proxy.notifications:
                break
            await asyncio.sleep(0.001)
        assert proxy.notifications[0]["type"] == "credentials.expired"
        assert not task.done() and len(calls) == 1 and sent == []
        proxy.credentials.set("fresh-token")
        assert not proxy.credentials.expire(1)  # A delayed old 401 cannot erase a fresh credential.
        await task
        assert calls == ["Bearer " + TOKEN, "Bearer fresh-token"]
        assert sent[-1][1]["event"] == events()[-1]
        await proxy.close()

    asyncio.run(run())


@pytest.mark.parametrize("phase", ["before_bytes", "midstream", "credentials"])
def test_cancel_closes_upstream_within_two_seconds(phase: str) -> None:
    async def run() -> None:
        stream = Stream(events()[:2] if phase == "midstream" else [], hang=True)
        proxy = proxy_for(stream)
        if phase == "credentials":
            proxy.credentials.clear()

        async def send(kind: str, payload: dict[str, object]) -> None:
            pass

        session = uuid4()
        proxy.start(session, "request", request(), send, lambda s, e: True)
        if phase != "credentials":
            await asyncio.wait_for(stream.entered.wait(), 1)
        assert not proxy.start(session, "second", request(), send, lambda s, e: True)
        began = time.monotonic()
        await proxy.cancel(session)
        assert time.monotonic() - began < 2
        assert session not in proxy.tasks
        if phase != "credentials":
            assert stream.closed
        await proxy.close()

    asyncio.run(run())


@pytest.mark.parametrize(
    "failure",
    [
        "connect",
        "status",
        "status_body",
        "first_byte",
        "midstream",
        "invalid",
        "oversized",
        "deadline",
    ],
)
def test_errors_retry_only_before_first_body_byte(
    failure: str, caplog: pytest.LogCaptureFixture
) -> None:
    async def run() -> None:
        attempts = 0

        def respond(req: httpx2.Request) -> httpx2.Response:
            nonlocal attempts
            attempts += 1
            if failure == "connect":
                raise httpx2.ConnectError(TOKEN, request=req)
            if failure == "status":
                return httpx2.Response(503)
            if failure == "status_body":
                return httpx2.Response(503, json={"error": {"message": TOKEN, "retryable": False}})
            if failure == "first_byte":
                stream = Stream(raw=b": ping\n\n", fail=True)
            elif failure == "midstream":
                stream = Stream(events()[:2], fail=True)
            elif failure == "oversized":
                stream = Stream(raw=b":" + b"x" * MAX_PAYLOAD)
            elif failure == "deadline":
                stream = Stream(hang=True)
            else:
                stream = Stream(
                    raw=b'event: text_delta\ndata: {"type":"text_delta","text":"bad"}\n\n'
                )
            return httpx2.Response(
                200, headers={"content-type": "text/event-stream"}, stream=stream
            )

        proxy = ModelProxy(
            ProxySettings(
                "https://gateway.invalid", total_seconds=0.03 if failure == "deadline" else 5
            ),
            dev_token=TOKEN,
            transport=httpx2.MockTransport(respond),
        )
        sent = []

        async def send(kind: str, payload: dict[str, object]) -> None:
            sent.append((kind, payload))

        session = uuid4()
        proxy.start(session, "request", request(), send, lambda s, e: True)
        await proxy.tasks[session]
        assert sent[-1][0] == "model.error"
        assert attempts == (3 if failure in {"connect", "status"} else 1)
        assert TOKEN not in json.dumps(sent) and PROMPT not in json.dumps(sent)
        await proxy.close()

    asyncio.run(run())
    assert TOKEN not in caplog.text and PROMPT not in caplog.text


def test_projection_and_invalid_payloads() -> None:
    payload = request()
    payload["api_key"] = TOKEN
    payload["messages"][0]["token"] = TOKEN
    payload["parameters"] = {"headers": {"Authorization": TOKEN}, "max_tokens": 32}
    clean = normalize(payload)
    assert TOKEN not in json.dumps(clean)
    message_validator(4).validate(envelope(uuid4(), "model.request", clean, version=4))
    invalid: list[Any] = [
        None,
        [],
        {"messages": [None]},
        {"parameters": []},
        {"messages": float("nan")},
    ]
    for value in invalid:
        with pytest.raises(ProxyError):
            normalize(value)
    with pytest.raises(ProxyError, match="payload_too_large"):
        normalize({"messages": "x" * MAX_PAYLOAD})


def test_ui_credentials_and_runtime_proxy_boundaries(tmp_path: Path) -> None:
    observed = []

    def respond(req: httpx2.Request) -> httpx2.Response:
        observed.append(json.loads(req.content))
        assert req.url == "https://gateway.invalid/v1/chat"
        assert req.headers["Authorization"] == "Bearer " + TOKEN
        return httpx2.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Stream(events())
        )

    proxy = ModelProxy(
        ProxySettings("https://gateway.invalid"), transport=httpx2.MockTransport(respond)
    )
    with TestClient(create_app("control", model_proxy=proxy, audit_root=tmp_path)) as client:
        assert client.post("/gateway/credentials", json={"access_token": TOKEN}).status_code == 401
        assert (
            client.post(
                "/gateway/credentials", headers=AUTH, json={"access_token": TOKEN}
            ).status_code
            == 204
        )
        assert (
            client.post(
                "/gateway/credentials", headers=AUTH, json={"access_token": TOKEN, "extra": TOKEN}
            ).status_code
            == 422
        )
        session = client.post("/sessions", headers=AUTH).json()
        sid = session["id"]
        base = "/sessions/" + sid
        headers = {"Authorization": "Bearer " + session["runtime_token"]}
        assert (
            client.post(
                "/gateway/credentials", headers=headers, json={"access_token": TOKEN}
            ).status_code
            == 401
        )
        assert client.get("/gateway/events", headers=headers).status_code == 401
        client.post(base + "/start", headers=AUTH)
        with client.websocket_connect(
            base + "/ws", headers=headers, subprotocols=[MODEL_SUBPROTOCOL]
        ) as ws:
            assert (
                client.post(base + "/task", headers=AUTH, json={"content": PROMPT}).status_code
                == 202
            )
            task = ws.receive_json()
            assert task["payload"]["model"] == "claude-default"
            for payload, code in [
                ({}, "invalid_request"),
                ({**request(), "model": "unknown"}, "unknown_model"),
                (
                    {**request(), "messages": [{"role": "user", "content": "x" * MAX_PAYLOAD}]},
                    "payload_too_large",
                ),
            ]:
                ws.send_json(envelope(UUID(sid), "model.request", payload, version=4))
                reply = ws.receive_json()
                assert reply["type"] == "model.error" and reply["payload"]["code"] == code
            ws.send_json(
                envelope(UUID(sid), "model.request", {**request(), "token": TOKEN}, version=4)
            )
            for event in events():
                reply = ws.receive_json()
                message_validator(4).validate(reply)
                assert reply["payload"]["event"] == event
            assert client.post(base + "/stop", headers=AUTH).status_code == 200
        assert len(observed) == 1 and TOKEN not in json.dumps(observed)
    log = (tmp_path / "sessions" / sid / "audit.jsonl").read_text("utf-8")
    assert PROMPT not in log and TOKEN not in log and "Hello" not in log
    assert '"model_alias":"claude-default"' in log and '"input_tokens":10' in log


@pytest.mark.parametrize("action", ["stop", "disconnect"])
def test_channel_heartbeats_continue_and_stop_cancels(action: str) -> None:
    stream = Stream(events()[:2], hang=True)
    proxy = proxy_for(stream)
    with TestClient(create_app("control", model_proxy=proxy)) as client:
        session = client.post("/sessions", headers=AUTH).json()
        sid, base = session["id"], "/sessions/" + session["id"]
        client.post(base + "/start", headers=AUTH)
        with client.websocket_connect(
            base + "/ws",
            headers={"Authorization": "Bearer " + session["runtime_token"]},
            subprotocols=[MODEL_SUBPROTOCOL],
        ) as ws:
            client.post(base + "/task", headers=AUTH, json={"content": PROMPT})
            ws.receive_json()
            ws.send_json(envelope(UUID(sid), "model.request", request(), version=4))
            ws.receive_json()
            ws.receive_json()
            ws.send_json(envelope(UUID(sid), "model.request", request(), version=4))
            assert ws.receive_json()["payload"]["code"] == "request_in_flight"
            ws.send_json(
                envelope(
                    UUID(sid),
                    "heartbeat",
                    {"component": "agent-runtime", "sequence": 0, "uptime_ms": 0},
                    version=4,
                )
            )
            assert ws.receive_json()["type"] == "heartbeat"
            began = time.monotonic()
            if action == "stop":
                assert client.post(base + "/stop", headers=AUTH).status_code == 200
                assert ws.receive_json()["type"] == "session.stop"
        while not stream.closed and time.monotonic() - began < 2:
            time.sleep(0.005)
        assert stream.closed and time.monotonic() - began < 2


def test_configuration_rejects_insecure_or_credentialed_destinations() -> None:
    for origin in [
        "http://gateway.invalid",
        "https://user:secret@gateway.invalid",
        "https://gateway.invalid/path",
        "https://gateway.invalid?token=x",
    ]:
        with pytest.raises(ValueError):
            ProxySettings(origin)


@pytest.mark.parametrize(
    "corruption",
    [
        "missing_start",
        "duplicate_start",
        "duplicate_usage",
        "after_usage",
        "incomplete_tool",
        "wrong_arguments",
        "wrong_id",
        "duplicate_complete",
        "error",
        "max_tokens",
        "missing_usage",
    ],
)
def test_bad_gateway_streams_never_complete(corruption: str) -> None:
    frames = events(tool=True)
    if corruption == "missing_start":
        frames.pop(0)
    elif corruption == "duplicate_start":
        frames.insert(1, frames[0])
    elif corruption == "duplicate_usage":
        frames.insert(-1, frames[-2])
    elif corruption == "after_usage":
        frames.insert(-1, {"type": "text_delta", "index": 1, "text": "bad"})
    elif corruption == "incomplete_tool":
        frames.pop(2)
    elif corruption == "wrong_arguments":
        frames[2]["arguments"] = {"text": "different"}
    elif corruption == "wrong_id":
        frames[2]["id"] = "different"
    elif corruption == "duplicate_complete":
        frames.insert(3, frames[2])
    elif corruption == "missing_usage":
        frames.pop(-2)
    else:
        frames[-1]["stop_reason"] = corruption
    sequence = EventSequence()
    with pytest.raises(ProxyError):
        for frame in frames:
            sequence.accept(frame)
    assert not sequence.stopped


def test_strict_json_rejects_duplicates_and_nonfinite_values() -> None:
    for text in ['{"value":1,"value":2}', '{"value":NaN}', '{"value":1e999}']:
        with pytest.raises(ValueError):
            strict_json(text)


def test_gateway_event_contract_is_shared_with_the_gateway() -> None:
    from gateway.providers.types import Event
    from pydantic import TypeAdapter
    from supervisor.model_proxy.protocol import event_validator

    adapter = TypeAdapter(Event)
    validator = event_validator()
    for event in [*events(), *events(tool=True)]:
        gateway_event = adapter.validate_python(event).model_dump(exclude_none=True)
        validator.validate(gateway_event)


def test_ui_observes_expiry_and_refresh_resumes_the_same_request() -> None:
    calls: list[bytes] = []

    def respond(req: httpx2.Request) -> httpx2.Response:
        calls.append(req.content)
        if len(calls) == 1:
            return httpx2.Response(401)
        assert req.headers["Authorization"] == "Bearer fresh-token"
        return httpx2.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Stream(events())
        )

    proxy = ModelProxy(
        ProxySettings("https://gateway.invalid"),
        dev_token=TOKEN,
        transport=httpx2.MockTransport(respond),
    )
    with TestClient(create_app("control", model_proxy=proxy)) as client:
        session = client.post("/sessions", headers=AUTH).json()
        sid, base = session["id"], "/sessions/" + session["id"]
        client.post(base + "/start", headers=AUTH)
        with client.websocket_connect(
            base + "/ws",
            subprotocols=[MODEL_SUBPROTOCOL],
            headers={"Authorization": "Bearer " + session["runtime_token"]},
        ) as ws:
            client.post(base + "/task", headers=AUTH, json={"content": PROMPT})
            ws.receive_json()
            message = envelope(UUID(sid), "model.request", request(), version=4)
            ws.send_json(message)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                notification = client.get("/gateway/events", headers=AUTH).json()
                if notification["events"]:
                    break
                time.sleep(0.005)
            assert notification == {
                "events": [{"seq": 1, "type": "credentials.expired", "session": sid}],
                "cursor": 1,
            }
            assert client.get("/gateway/events?after=1", headers=AUTH).json()["events"] == []
            assert len(calls) == 1
            assert (
                client.post(
                    "/gateway/credentials", headers=AUTH, json={"access_token": "fresh-token"}
                ).status_code
                == 204
            )
            for _ in events():
                reply = ws.receive_json()
                assert reply["type"] == "model.event" and reply["payload"]["id"] == message["id"]
            assert len(calls) == 2 and calls[0] == calls[1]
