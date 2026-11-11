"""A finite gateway SSE fixture used with the real native/container runtime."""

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx2
from supervisor.model_proxy import ModelProxy, ProxySettings


class GatewayStream(httpx2.AsyncByteStream):
    def __init__(self, events: list[dict[str, Any]], *, hang: bool = False):
        self.events, self.hang, self.closed = events, hang, False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for event in self.events:
            yield f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode()
        if self.hang:
            await asyncio.sleep(60)

    async def aclose(self) -> None:
        self.closed = True


class MockGateway:
    def __init__(self, token: str, *, hang: bool = False):
        self.token, self.hang = token, hang
        self.requests: list[dict[str, Any]] = []
        self.streams: list[GatewayStream] = []

    def respond(self, request: httpx2.Request) -> httpx2.Response:
        assert request.headers["Authorization"] == "Bearer " + self.token
        payload = json.loads(request.content)
        assert payload["provider"] == "anthropic" and payload["model"] == "claude-default"
        assert payload["stream"] is True
        assert all("input_schema" in tool for tool in payload["parameters"]["tools"])
        self.requests.append(payload)
        events: list[dict[str, Any]] = [
            {"type": "message_start", "id": "message", "model_alias": "claude-default"}
        ]
        if len(self.requests) == 1:
            events += [
                {
                    "type": "tool_call_delta",
                    "index": 0,
                    "id": "echo_call",
                    "name": "echo",
                    "arguments_delta": '{"text":"hello"}',
                },
                {
                    "type": "tool_call_complete",
                    "index": 0,
                    "id": "echo_call",
                    "name": "echo",
                    "arguments": {"text": "hello"},
                },
            ]
            reason = "tool_use"
        else:
            assert payload["messages"][-1]["tool_call_id"] == "echo_call"
            assert json.loads(payload["messages"][-1]["content"]) == {"text": "hello"}
            events.append({"type": "text_delta", "index": 0, "text": "Conversation complete."})
            reason = "end_turn"
        if not self.hang:
            events += [
                {"type": "usage", "input_tokens": 10, "output_tokens": 5},
                {"type": "message_stop", "stop_reason": reason},
            ]
        stream = GatewayStream(events, hang=self.hang)
        self.streams.append(stream)
        return httpx2.Response(200, headers={"content-type": "text/event-stream"}, stream=stream)

    def proxy(self) -> ModelProxy:
        return ModelProxy(
            ProxySettings("https://mock-gateway.invalid"),
            dev_token=self.token,
            transport=httpx2.MockTransport(self.respond),
        )
