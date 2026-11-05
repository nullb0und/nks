"""Authenticated HTTP/SSE round trips and disconnect/privacy boundaries."""

import asyncio
import io
import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import httpx2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from gateway.api.app import create_app
from gateway.config import Settings
from gateway.db import Base, Database
from gateway.observability import SafeJsonFormatter
from gateway.providers.claude import ClaudeAdapter
from gateway.providers.smoke import smoke
from gateway.providers.types import Adapter
from pydantic import SecretStr
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
from starlette.types import Message
from test_auth import EMAIL, PASSWORD, Harness, Inbox, private_pem
from test_claude_adapter import (
    CANARY,
    SSE,
    config,
    ending,
    payload,
    sdk,
    start,
    text_events,
    tool_events,
)

TOKEN = "test-chat-credential-" + "a" * 32
HEADERS = {"Authorization": f"Bearer {TOKEN}"}


def settings(**overrides: Any) -> Settings:
    return config(
        auth_signing_key=SecretStr(private_pem(Ed25519PrivateKey.generate())),
        auth_signing_kid="chat-test",
        auth_pepper=SecretStr("chat-test-" + "p" * 32),
        **overrides,
    )


@contextmanager
def authenticated(configuration: Settings, adapter: Adapter | None = None) -> Iterator[TestClient]:
    database = object.__new__(Database)
    database.timeout = 3
    database.engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
        hide_parameters=True,
    )
    Base.metadata.create_all(database.engine)
    inbox = Inbox()
    app = create_app(configuration, database=database, mailer=inbox, adapter=adapter)
    try:
        with TestClient(app) as browser:
            harness = Harness(browser, app.state.auth, inbox)
            harness.verified()
            pair = harness.login()
            browser.headers["Authorization"] = f"Bearer {pair['access_token']}"
            yield browser
    finally:
        database.engine.dispose()


@contextmanager
def connection(events: list[dict[str, Any]], **overrides: Any) -> Iterator[TestClient]:
    client = sdk(httpx2.MockTransport(lambda request: httpx2.Response(200, stream=SSE(events))))
    configuration = settings(**overrides)
    try:
        with authenticated(configuration, ClaudeAdapter(client, configuration)) as browser:
            yield browser
    finally:
        asyncio.run(client.close())


def decoded(response: httpx2.Response) -> list[dict[str, Any]]:
    frames = response.text.strip().split("\n\n")
    result = []
    for frame in frames:
        name, data = frame.split("\n")
        value = json.loads(data.removeprefix("data: "))
        assert name == f"event: {value['type']}"
        result.append(value)
    return result


def test_sse_tool_roundtrip() -> None:
    with connection(tool_events(2)) as client:
        data = payload(tools=[{"name": "weather", "input_schema": {"type": "object"}}])
        response = client.post("/v1/chat", json=data)
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        assert response.headers["x-accel-buffering"] == "no"
        assert response.headers["cache-control"] == "no-store"
        events = decoded(response)
        calls = [event for event in events if event["type"] == "tool_call_complete"]
        assert len(calls) == 2
        assert events[-1] == {"type": "message_stop", "stop_reason": "tool_use"}
        data["messages"].extend(
            [
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_call",
                            "id": call["id"],
                            "name": call["name"],
                            "arguments": call["arguments"],
                        }
                        for call in calls
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_call_id": call["id"], "content": "sunny"}
                        for call in calls
                    ],
                },
            ]
        )
    with connection(text_events()) as client:
        response = client.post("/v1/chat", json=data)
        events = decoded(response)
        assert [event["type"] for event in events] == [
            "message_start",
            "text_delta",
            "usage",
            "message_stop",
        ]
        assert events[-1]["stop_reason"] == "end_turn"


def test_nonstream_and_legacy_contract_translate() -> None:
    with connection(text_events()) as client:
        modern = client.post("/v1/chat", json=payload(stream=False))
        legacy = client.post(
            "/v1/chat",
            json={
                "provider": "anthropic",
                "model": "claude-default",
                "messages": [{"role": "user", "content": CANARY}],
                "parameters": {"max_tokens": 64},
                "stream": False,
            },
        )
        assert modern.status_code == legacy.status_code == 200
        assert modern.json() == legacy.json()
        assert modern.json()["content"] == [{"type": "text", "text": "Hi\n\nevent: fake"}]


def test_optional_smoke_roundtrip_with_mock_provider() -> None:
    async def run() -> None:
        calls = 0

        def respond(request: httpx2.Request) -> httpx2.Response:
            nonlocal calls
            calls += 1
            events = tool_events(arguments='{"value":"ok"}') if calls == 1 else text_events()
            if calls == 1:
                events[1]["content_block"]["name"] = "echo"
            else:
                wire = json.loads(request.content)
                assert wire["messages"][-1]["content"][0]["type"] == "tool_result"
                assert wire["messages"][-1]["content"][0]["content"] == "ok"
            return httpx2.Response(200, stream=SSE(events))

        async with sdk(httpx2.MockTransport(respond)) as provider:
            configuration = settings()
            with authenticated(configuration, ClaudeAdapter(provider, configuration)) as browser:
                async with httpx2.AsyncClient(
                    transport=httpx2.ASGITransport(app=browser.app),
                    base_url="https://testserver",
                    headers={"Authorization": browser.headers["Authorization"]},
                ) as client:
                    await smoke(client, "claude-default")
        assert calls == 2

    asyncio.run(run())


@pytest.mark.parametrize("authorization", [None, "Bearer wrong", "Basic test"])
def test_auth_is_required(authorization: str | None) -> None:
    with connection(text_events()) as client:
        del client.headers["Authorization"]
        headers = {"Authorization": authorization} if authorization else {}
        assert client.post("/v1/chat", json=payload(), headers=headers).status_code == 401


def test_duplicate_credentials_and_unconfigured_auth() -> None:
    with connection(text_events()) as client:
        valid = client.headers["Authorization"]
        assert (
            client.post(
                "/v1/chat",
                json=payload(),
                headers=[
                    ("Authorization", valid),
                    ("Authorization", valid),
                ],
            ).status_code
            == 401
        )
    with TestClient(create_app(config())) as client:
        assert client.post("/v1/chat", json=payload()).status_code == 401
        assert client.post("/v1/chat", json=payload(), headers=HEADERS).status_code == 401


def test_real_user_auth_and_revocation_protect_chat() -> None:
    with connection(text_events()) as client:
        assert client.post("/v1/chat", json=payload()).status_code == 200
        assert client.post("/v1/chat", json=payload(), headers=HEADERS).status_code == 401
        pair = client.post("/v1/auth/login", json={"email": EMAIL, "password": PASSWORD}).json()
        headers = {"Authorization": f"Bearer {pair['access_token']}"}
        assert client.post("/v1/chat", json=payload(), headers=headers).status_code == 200
        assert (
            client.post(
                "/v1/auth/logout", json={"refresh_token": pair["refresh_token"]}
            ).status_code
            == 204
        )
        assert client.post("/v1/chat", json=payload(), headers=headers).status_code == 401


@pytest.mark.parametrize(
    "variant",
    [
        "cap",
        "tools",
        "alias",
        "extra",
        "temperature",
        "tool_result",
        "tool_role",
        "duplicate_tool",
        "secret",
    ],
)
def test_limits_and_invalid_inputs_do_not_call_provider(variant: str) -> None:
    def forbidden(request: httpx2.Request) -> httpx2.Response:
        pytest.fail("Invalid request reached provider")

    client = sdk(httpx2.MockTransport(forbidden))
    configuration = settings(chat_max_tokens=32, chat_max_tools=0)
    data = payload(params={"model_alias": "claude-default", "max_tokens": 32})
    if variant == "cap":
        data["params"]["max_tokens"] = 33
    elif variant == "tools":
        data["tools"] = [{"name": "tool", "input_schema": {"type": "object"}}]
    elif variant == "alias":
        data["params"]["model_alias"] = "private-unconfigured-alias"
    elif variant == "extra":
        data["params"]["raw_provider_key"] = CANARY
    elif variant == "temperature":
        data["params"]["temperature"] = 0.5
    elif variant in {"tool_result", "tool_role"}:
        data["messages"][0] = {
            "role": "user" if variant == "tool_result" else "tool",
            "content": [{"type": "tool_result", "tool_call_id": "missing", "content": CANARY}],
        }
    elif variant == "duplicate_tool":
        data["tools"] = [{"name": "tool", "input_schema": {"type": "object"}}] * 2
    else:
        data = {
            "provider": "anthropic",
            "model": "claude-default",
            "messages": [{"role": "user", "content": CANARY}],
            "parameters": {"api_key": CANARY},
        }
    try:
        with authenticated(configuration, ClaudeAdapter(client, configuration)) as browser:
            response = browser.post("/v1/chat", json=data)
            assert response.status_code == 422
            assert CANARY not in response.text
    finally:
        asyncio.run(client.close())


def test_unconfigured_provider_is_generic() -> None:
    with authenticated(settings()) as client:
        response = client.post("/v1/chat", json=payload())
        assert response.status_code == 503
        assert response.json()["error"]["retryable"] is False


@pytest.mark.parametrize("midstream", [False, True])
def test_error_frames_are_sanitized_and_terminal(midstream: bool) -> None:
    events = [*text_events()[:3]] if midstream else []
    events.append({"type": "error", "error": {"type": "overloaded_error", "message": CANARY}})
    with connection(events) as client:
        response = client.post("/v1/chat", json=payload())
        assert CANARY not in response.text
        if midstream:
            assert response.status_code == 200
            terminal = decoded(response)[-1]
            assert terminal["type"] == "message_stop" and terminal["stop_reason"] == "error"
            assert isinstance(terminal["error"]["retryable"], bool)
        else:
            assert response.status_code == 503
            assert response.json()["error"]["code"] == "provider_unavailable"
            assert response.json()["error"]["retryable"] is True


def test_truncated_tool_is_never_completed() -> None:
    events = tool_events(arguments='{"city":')[:-2] + ending("max_tokens")
    with connection(events) as client:
        response = client.post("/v1/chat", json=payload())
        normalized = decoded(response)
        assert all(event["type"] != "tool_call_complete" for event in normalized)
        assert normalized[-1]["stop_reason"] == "max_tokens"


def test_provider_bodies_and_secrets_never_reach_logs(caplog: pytest.LogCaptureFixture) -> None:
    output = io.StringIO()
    handler = logging.StreamHandler(output)
    handler.setFormatter(SafeJsonFormatter())
    logger = logging.getLogger("gateway")
    logger.addHandler(handler)
    try:
        with caplog.at_level(logging.INFO, logger="gateway"), connection(text_events()) as client:
            assert client.post("/v1/chat", json=payload()).status_code == 200
            assert client.post("/v1/chat", json=payload(stream=False)).status_code == 200
            invalid = payload(params={"model_alias": "private-unconfigured-alias"})
            assert client.post("/v1/chat", json=invalid).status_code == 422
        with connection([start(), {"type": "error", "error": {"message": CANARY}}]) as client:
            client.post("/v1/chat", json=payload())
    finally:
        logger.removeHandler(handler)
    combined = output.getvalue() + caplog.text
    for secret in (CANARY, TOKEN, "Hi", "private-unconfigured-alias"):
        assert secret not in combined
    logs = [json.loads(line) for line in output.getvalue().splitlines()]
    models = [record for record in logs if record["event"] == "model_request_complete"]
    assert len(models) >= 2
    assert any(record["input_tokens"] == 10 and record["output_tokens"] == 7 for record in models)
    assert all(
        record["model_alias"] == "claude-default" and "request_id" in record for record in models
    )


@pytest.mark.parametrize("streaming,after_first", [(True, False), (True, True), (False, False)])
def test_disconnect_cancels_upstream(streaming: bool, after_first: bool) -> None:
    async def run() -> None:
        upstream_open, first_sent = asyncio.Event(), asyncio.Event()
        upstream = SSE([start()] if after_first else [], hang=True)

        def respond(request: httpx2.Request) -> httpx2.Response:
            upstream_open.set()
            return httpx2.Response(200, stream=upstream)

        async with sdk(httpx2.MockTransport(respond)) as client:
            configuration = settings()
            body = json.dumps(payload(stream=streaming)).encode()
            delivered = False

            async def receive() -> Message:
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": body, "more_body": False}
                await upstream_open.wait()
                if after_first:
                    await first_sent.wait()
                return {"type": "http.disconnect"}

            async def send(message: Message) -> None:
                if message["type"] == "http.response.body" and message.get("body"):
                    first_sent.set()

            scope: Any = {
                "type": "http",
                "asgi": {"version": "3.0", "spec_version": "2.4"},
                "method": "POST",
                "scheme": "http",
                "path": "/v1/chat",
                "root_path": "",
                "query_string": b"",
                "http_version": "1.1",
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"authorization", b""),
                ],
            }
            with authenticated(configuration, ClaudeAdapter(client, configuration)) as browser:
                authorization = browser.headers["Authorization"]
                scope["headers"][-1] = (b"authorization", authorization.encode())
                await asyncio.wait_for(browser.app(scope, receive, send), timeout=2)
            assert upstream.closed

    asyncio.run(run())
