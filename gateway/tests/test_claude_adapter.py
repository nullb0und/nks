"""Contracts exercised through the real SDK and mocked HTTP/SSE transport (no API key)."""

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import Any

import anthropic
import httpx2
import pytest
from gateway.config import Settings
from gateway.providers.claude import ClaudeAdapter, make_client
from gateway.providers.types import ProviderError, ProviderRequest
from pydantic import SecretStr

CANARY = "private-provider-body-canary"


def config(**overrides: Any) -> Settings:
    return Settings(
        environment="test",
        claude_model_aliases={"claude-default": "configured-model"},
        claude_retry_base_seconds=0.001,
        **overrides,
    )


def payload(**overrides: Any) -> dict[str, Any]:
    return {
        "messages": [{"role": "user", "content": [{"type": "text", "text": CANARY}]}],
        "params": {"model_alias": "claude-default", "max_tokens": 64},
        "stream": True,
        **overrides,
    }


def start() -> dict[str, Any]:
    return {
        "type": "message_start",
        "message": {
            "id": "msg_test",
            "type": "message",
            "role": "assistant",
            "model": "configured-model",
            "content": [],
            "stop_reason": None,
            "stop_sequence": None,
            "usage": {
                "input_tokens": 10,
                "output_tokens": 1,
                "cache_read_input_tokens": 2,
                "cache_creation_input_tokens": 3,
            },
        },
    }


def ending(reason: str = "end_turn") -> list[dict[str, Any]]:
    return [
        {
            "type": "message_delta",
            "delta": {"stop_reason": reason, "stop_sequence": None},
            "usage": {"output_tokens": 7},
        },
        {"type": "message_stop"},
    ]


def text_events() -> list[dict[str, Any]]:
    return [
        start(),
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": "Hi\n\nevent: fake"},
        },
        {"type": "content_block_stop", "index": 0},
        *ending(),
    ]


def tool_events(count: int = 1, arguments: str = '{"city":"Kyiv"}') -> list[dict[str, Any]]:
    events = [start()]
    for index in range(count):
        events.extend(
            [
                {
                    "type": "content_block_start",
                    "index": index,
                    "content_block": {
                        "type": "tool_use",
                        "id": f"call_{index}",
                        "name": "weather",
                        "input": {},
                    },
                },
                {
                    "type": "content_block_delta",
                    "index": index,
                    "delta": {"type": "input_json_delta", "partial_json": arguments[:5]},
                },
                {
                    "type": "content_block_delta",
                    "index": index,
                    "delta": {"type": "input_json_delta", "partial_json": arguments[5:]},
                },
                {"type": "content_block_stop", "index": index},
            ]
        )
    return [*events, *ending("tool_use")]


class SSE(httpx2.AsyncByteStream):
    def __init__(self, events: list[dict[str, Any]], *, hang: bool = False):
        self.events, self.hang, self.closed = events, hang, False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for event in self.events:
            yield f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode()
        if self.hang:
            await asyncio.sleep(10)

    async def aclose(self) -> None:
        self.closed = True


def sdk(transport: httpx2.MockTransport) -> anthropic.AsyncAnthropic:
    return anthropic.AsyncAnthropic(
        api_key="test-only",
        max_retries=0,
        open_telemetry=False,
        http_client=httpx2.AsyncClient(transport=transport),
    )


@pytest.mark.parametrize("count", [0, 1, 2])
def test_exact_event_contract_and_complete(count: int) -> None:
    async def run() -> None:
        streams: list[SSE] = []

        def respond(request: httpx2.Request) -> httpx2.Response:
            wire = json.loads(request.content)
            assert wire["model"] == "configured-model" and wire["max_tokens"] == 64
            assert wire["thinking"] == {"type": "disabled"}
            assert "temperature" not in wire
            stream = SSE(tool_events(count) if count else text_events())
            streams.append(stream)
            return httpx2.Response(
                200, headers={"content-type": "text/event-stream"}, stream=stream
            )

        async with sdk(httpx2.MockTransport(respond)) as client:
            adapter = ClaudeAdapter(client, config())
            request = ProviderRequest.model_validate(payload())
            events = [
                event.model_dump(exclude_none=True) async for event in adapter.stream(request)
            ]
            expected: list[dict[str, Any]] = [
                {"type": "message_start", "id": "msg_test", "model_alias": "claude-default"}
            ]
            for index in range(count):
                for fragment in ("", '{"cit', 'y":"Kyiv"}'):
                    expected.append(
                        {
                            "type": "tool_call_delta",
                            "index": index,
                            "id": f"call_{index}",
                            "name": "weather",
                            "arguments_delta": fragment,
                        }
                    )
            if not count:
                expected.append({"type": "text_delta", "index": 0, "text": "Hi\n\nevent: fake"})
            expected.extend(
                {
                    "type": "tool_call_complete",
                    "index": i,
                    "id": f"call_{i}",
                    "name": "weather",
                    "arguments": {"city": "Kyiv"},
                }
                for i in range(count)
            )
            expected.extend(
                [
                    {
                        "type": "usage",
                        "input_tokens": 10,
                        "output_tokens": 7,
                        "cache_read_input_tokens": 2,
                        "cache_creation_input_tokens": 3,
                    },
                    {"type": "message_stop", "stop_reason": "tool_use" if count else "end_turn"},
                ]
            )
            assert events == expected
            complete = await adapter.complete(request)
            assert complete.usage.output_tokens == 7
            assert len(complete.content) == (count or 1)
            assert all(stream.closed for stream in streams)

    asyncio.run(run())


def test_roles_tools_results_and_generation_mapping() -> None:
    async def run() -> None:
        def respond(request: httpx2.Request) -> httpx2.Response:
            wire = json.loads(request.content)
            assert wire["system"] == "rules"
            assert wire["tools"] == [
                {"name": "weather", "description": "forecast", "input_schema": {"type": "object"}}
            ]
            assert wire["stop_sequences"] == ["STOP"]
            assert [m["role"] for m in wire["messages"]] == ["user", "assistant", "user"]
            assert wire["messages"][1]["content"][1] == {
                "type": "tool_use",
                "id": "call_0",
                "name": "weather",
                "input": {"city": "Kyiv"},
            }
            assert wire["messages"][2]["content"] == [
                {
                    "type": "tool_result",
                    "tool_use_id": "call_0",
                    "content": "offline",
                    "is_error": True,
                },
                {"type": "text", "text": "continue"},
            ]
            return httpx2.Response(200, stream=SSE(text_events()))

        data = payload(
            messages=[
                {"role": "system", "content": [{"type": "text", "text": "rules"}]},
                {"role": "user", "content": [{"type": "text", "text": "weather?"}]},
                {
                    "role": "assistant",
                    "content": [
                        {"type": "text", "text": "checking"},
                        {
                            "type": "tool_call",
                            "id": "call_0",
                            "name": "weather",
                            "arguments": {"city": "Kyiv"},
                        },
                    ],
                },
                {
                    "role": "tool",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_call_id": "call_0",
                            "content": "offline",
                            "is_error": True,
                        }
                    ],
                },
                {"role": "user", "content": [{"type": "text", "text": "continue"}]},
            ],
            tools=[
                {"name": "weather", "description": "forecast", "input_schema": {"type": "object"}}
            ],
            params={"model_alias": "claude-default", "max_tokens": 64, "stop": ["STOP"]},
        )
        async with sdk(httpx2.MockTransport(respond)) as client:
            await ClaudeAdapter(client, config()).complete(ProviderRequest.model_validate(data))

    asyncio.run(run())


@pytest.mark.parametrize(
    "status,attempts,retryable", [(429, 3, True), (503, 3, True), (401, 1, False), (400, 1, False)]
)
def test_error_retry_policy(status: int, attempts: int, retryable: bool) -> None:
    async def run() -> None:
        calls = 0

        def respond(request: httpx2.Request) -> httpx2.Response:
            nonlocal calls
            calls += 1
            return httpx2.Response(status, json={"error": {"type": "api_error", "message": CANARY}})

        async with sdk(httpx2.MockTransport(respond)) as client:
            adapter = ClaudeAdapter(client, config())
            with pytest.raises(ProviderError) as error:
                await adapter.complete(ProviderRequest.model_validate(payload()))
            assert error.value.detail.retryable is retryable
            assert CANARY not in str(error.value.detail)
            assert calls == attempts

    asyncio.run(run())


def test_retry_then_success_and_retry_after_dates() -> None:
    async def run() -> None:
        calls = 0

        def respond(request: httpx2.Request) -> httpx2.Response:
            nonlocal calls
            calls += 1
            if calls == 1:
                return httpx2.Response(429, headers={"retry-after": "0.001"}, json={"error": {}})
            return httpx2.Response(200, stream=SSE(text_events()))

        async with sdk(httpx2.MockTransport(respond)) as client:
            adapter = ClaudeAdapter(client, config())
            await adapter.complete(ProviderRequest.model_validate(payload()))
            assert calls == 2
            date = format_datetime(datetime.now(UTC) + timedelta(seconds=60), usegmt=True)
            for value, minimum in [(date, 58), ("60", 60)]:
                response = httpx2.Response(
                    429,
                    headers={"retry-after": value},
                    request=httpx2.Request("POST", "https://example.invalid"),
                )
                error = anthropic.RateLimitError(CANARY, response=response, body={})
                assert adapter.retry_delay(error, 0) >= minimum

    asyncio.run(run())


@pytest.mark.parametrize("prefix", [[], [start()], [{"type": "ping"}]])
def test_error_frame_never_restarts_an_open_stream(prefix: list[dict[str, Any]]) -> None:
    async def run() -> None:
        calls = 0
        stream = SSE(
            [*prefix, {"type": "error", "error": {"type": "overloaded_error", "message": CANARY}}]
        )

        def respond(request: httpx2.Request) -> httpx2.Response:
            nonlocal calls
            calls += 1
            return httpx2.Response(200, stream=stream)

        async with sdk(httpx2.MockTransport(respond)) as client:
            with pytest.raises(ProviderError):
                await ClaudeAdapter(client, config()).complete(
                    ProviderRequest.model_validate(payload())
                )
        assert calls == 1 and stream.closed

    asyncio.run(run())


@pytest.mark.parametrize("variant", ["truncated", "json", "duplicate", "unknown", "limit"])
def test_malformed_streams_are_closed(variant: str) -> None:
    async def run() -> None:
        events = tool_events(2, arguments="[1]" if variant == "json" else "{}")
        if variant == "truncated":
            events = events[:-1]
        if variant == "duplicate":
            events[5]["content_block"]["id"] = "call_0"
        if variant == "unknown":
            events[1]["content_block"] = {"type": "thinking", "thinking": CANARY}
        stream = SSE(events)
        settings = config(claude_response_max_bytes=1024) if variant == "limit" else config()
        if variant == "limit":
            events[2]["delta"]["partial_json"] = "x" * 2000
        async with sdk(
            httpx2.MockTransport(lambda request: httpx2.Response(200, stream=stream))
        ) as client:
            with pytest.raises(ProviderError) as error:
                await ClaudeAdapter(client, settings).complete(
                    ProviderRequest.model_validate(payload())
                )
            assert error.value.detail.code == "provider_bad_response"
        assert stream.closed

    asyncio.run(run())


def test_total_timeout_includes_stream_and_retry_after() -> None:
    async def run() -> None:
        for hang in (True, False):
            stream = SSE([start()], hang=True)
            response = (
                httpx2.Response(200, stream=stream)
                if hang
                else httpx2.Response(429, headers={"retry-after": "60"}, json={"error": {}})
            )
            async with sdk(
                httpx2.MockTransport(lambda request, response=response: response)
            ) as client:
                adapter = ClaudeAdapter(client, config(claude_total_timeout_seconds=0.02))
                with pytest.raises(ProviderError) as error:
                    await adapter.complete(ProviderRequest.model_validate(payload()))
                assert error.value.detail.code == "provider_timeout"
                if hang:
                    assert stream.closed

    asyncio.run(run())


def test_cancellation_closes_sdk_stream() -> None:
    async def run() -> None:
        stream = SSE([start()], hang=True)
        async with sdk(
            httpx2.MockTransport(lambda request: httpx2.Response(200, stream=stream))
        ) as client:
            adapter = ClaudeAdapter(client, config())
            task = asyncio.create_task(adapter.complete(ProviderRequest.model_validate(payload())))
            await asyncio.sleep(0.02)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert stream.closed

    asyncio.run(run())


@pytest.mark.parametrize(
    "reason,expected",
    [
        ("stop_sequence", "end_turn"),
        ("model_context_window_exceeded", "max_tokens"),
        ("refusal", "error"),
        ("future", "error"),
    ],
)
def test_stop_reason_mapping(reason: str, expected: str) -> None:
    async def run() -> None:
        events = text_events()[:-2] + ending(reason)
        async with sdk(
            httpx2.MockTransport(lambda request: httpx2.Response(200, stream=SSE(events)))
        ) as client:
            adapter = ClaudeAdapter(client, config())
            normalized = [
                event async for event in adapter.stream(ProviderRequest.model_validate(payload()))
            ]
            assert normalized[-1].model_dump()["stop_reason"] == expected
            assert bool(normalized[-1].model_dump()["error"]) is (expected == "error")

    asyncio.run(run())


@pytest.mark.parametrize(
    "error_type,status,retryable",
    [
        ("overloaded_error", 503, True),
        ("api_error", 503, True),
        ("rate_limit_error", 429, True),
        ("authentication_error", 502, False),
    ],
)
def test_stream_error_type_mapping(error_type: str, status: int, retryable: bool) -> None:
    async def run() -> None:
        events = [{"type": "error", "error": {"type": error_type, "message": CANARY}}]
        async with sdk(
            httpx2.MockTransport(lambda request: httpx2.Response(200, stream=SSE(events)))
        ) as client:
            with pytest.raises(ProviderError) as caught:
                await ClaudeAdapter(client, config()).complete(
                    ProviderRequest.model_validate(payload())
                )
            assert caught.value.status == status
            assert caught.value.detail.retryable is retryable

    asyncio.run(run())


def test_connect_timeout_maps_without_retry() -> None:
    async def run() -> None:
        calls = 0

        def respond(request: httpx2.Request) -> httpx2.Response:
            nonlocal calls
            calls += 1
            raise httpx2.ConnectTimeout(CANARY, request=request)

        async with sdk(httpx2.MockTransport(respond)) as client:
            with pytest.raises(ProviderError) as caught:
                await ClaudeAdapter(client, config()).complete(
                    ProviderRequest.model_validate(payload())
                )
            assert caught.value.status == 504 and caught.value.detail.retryable
            assert calls == 1

    asyncio.run(run())


def test_client_pins_destination_and_disables_environment_telemetry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://untrusted.invalid")
        async with make_client(config(claude_api_key=SecretStr("test-only"))) as client:
            assert str(client.base_url) == "https://api.anthropic.com"
            assert client.max_retries == 0
            assert isinstance(client.timeout, httpx2.Timeout)
            assert client.timeout.connect == 5

    asyncio.run(run())
