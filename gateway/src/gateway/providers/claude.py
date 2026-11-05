"""Official Claude SDK boundary. No request content or provider exception text is logged."""

import asyncio
import json
import random
from collections.abc import AsyncIterator, Awaitable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, cast

import anthropic
from anthropic.types import MessageParam, ToolParam
from httpx2 import AsyncClient, Limits, Timeout
from pydantic import JsonValue

from gateway.config import Settings

from .types import (
    Capabilities,
    Completion,
    Event,
    MessageStart,
    MessageStop,
    ProviderError,
    ProviderRequest,
    StopReason,
    TextBlock,
    TextDelta,
    ToolCall,
    ToolCallComplete,
    ToolCallDelta,
    ToolResult,
    Usage,
)


def bad_response() -> ProviderError:
    return ProviderError("provider_bad_response", "Invalid provider response.", False)


def make_client(settings: Settings) -> anthropic.AsyncAnthropic:
    assert settings.claude_api_key is not None
    timeout = Timeout(
        settings.claude_total_timeout_seconds,
        connect=settings.claude_connect_timeout_seconds,
        pool=5,
    )
    return anthropic.AsyncAnthropic(
        api_key=settings.claude_api_key.get_secret_value(),
        base_url="https://api.anthropic.com",
        max_retries=0,
        timeout=timeout,
        open_telemetry=False,
        http_client=AsyncClient(
            timeout=timeout,
            trust_env=False,
            follow_redirects=False,
            limits=Limits(max_connections=100, max_keepalive_connections=20),
        ),
    )


def sdk_messages(request: ProviderRequest) -> tuple[list[MessageParam], str]:
    messages: list[dict[str, Any]] = []
    system: list[str] = []
    for message in request.messages:
        if message.role == "system":
            system.extend(block.text for block in message.content if isinstance(block, TextBlock))
            continue
        content: list[dict[str, Any]] = []
        for block in message.content:
            if isinstance(block, TextBlock):
                if block.text:
                    content.append({"type": "text", "text": block.text})
            elif isinstance(block, ToolCall):
                content.append(
                    {
                        "type": "tool_use",
                        "id": block.id,
                        "name": block.name,
                        "input": block.arguments,
                    }
                )
            elif isinstance(block, ToolResult):
                content.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block.tool_call_id,
                        "content": block.content,
                        "is_error": block.is_error,
                    }
                )
        role = "user" if message.role == "tool" else message.role
        if messages and messages[-1]["role"] == role:
            messages[-1]["content"].extend(content)
        else:
            messages.append({"role": role, "content": content})
    return cast(list[MessageParam], messages), "\n\n".join(system)


@dataclass
class Block:
    kind: str
    id: str = ""
    name: str = ""
    initial: dict[str, JsonValue] = field(default_factory=dict)
    fragments: list[str] = field(default_factory=list)
    closed: bool = False


class Parser:
    def __init__(self, alias: str, max_bytes: int):
        self.alias, self.max_bytes = alias, max_bytes
        self.size = 0
        self.started = self.stopped = self.delta_seen = False
        self.blocks: dict[int, Block] = {}
        self.ids: set[str] = set()
        self.usage = Usage()
        self.reason: StopReason = "error"

    def feed(self, raw: dict[str, Any]) -> list[Event]:
        self.size += len(json.dumps(raw, ensure_ascii=False).encode())
        if self.size > self.max_bytes or self.stopped:
            raise bad_response()
        kind = raw["type"]
        if kind == "message_start":
            if self.started:
                raise bad_response()
            self.started = True
            message = raw["message"]
            if message["role"] != "assistant" or message["content"]:
                raise bad_response()
            self.update_usage(message["usage"])
            return [MessageStart(id=message["id"], model_alias=self.alias)]
        if not self.started:
            raise bad_response()
        if kind == "content_block_start":
            index, data = raw["index"], raw["content_block"]
            if index != len(self.blocks) or self.delta_seen:
                raise bad_response()
            block = Block(kind=data["type"])
            self.blocks[index] = block
            if block.kind == "text":
                return [TextDelta(index=index, text=data["text"])] if data["text"] else []
            if block.kind != "tool_use" or data["id"] in self.ids:
                raise bad_response()
            block.id, block.name, block.initial = data["id"], data["name"], data["input"]
            self.ids.add(block.id)
            return [ToolCallDelta(index=index, id=block.id, name=block.name, arguments_delta="")]
        if kind in {"content_block_delta", "content_block_stop"}:
            index = raw["index"]
            block = self.blocks[index]
            if block.closed or self.delta_seen:
                raise bad_response()
            if kind == "content_block_stop":
                block.closed = True
                # Tool completion is withheld until the stop reason:
                # a max_tokens truncation must never become an executable tool call.
                return []
            delta = raw["delta"]
            if block.kind == "text" and delta["type"] == "text_delta":
                return [TextDelta(index=index, text=delta["text"])]
            if block.kind == "tool_use" and delta["type"] == "input_json_delta":
                fragment = delta["partial_json"]
                block.fragments.append(fragment)
                return [
                    ToolCallDelta(
                        index=index, id=block.id, name=block.name, arguments_delta=fragment
                    )
                ]
            raise bad_response()
        if kind == "message_delta":
            if self.delta_seen or any(not block.closed for block in self.blocks.values()):
                raise bad_response()
            self.delta_seen = True
            self.update_usage(raw["usage"])
            reason = raw["delta"]["stop_reason"]
            reasons: dict[str, StopReason] = {
                "end_turn": "end_turn",
                "stop_sequence": "end_turn",
                "tool_use": "tool_use",
                "max_tokens": "max_tokens",
                "model_context_window_exceeded": "max_tokens",
            }
            self.reason = reasons.get(reason, "error")
            return []
        if kind == "message_stop":
            if not self.delta_seen:
                raise bad_response()
            self.stopped = True
            result: list[Event] = []
            for index, block in self.blocks.items():
                if block.kind != "tool_use":
                    continue
                if self.reason != "tool_use":
                    if self.reason == "end_turn":
                        raise bad_response()
                    continue
                if block.fragments and block.initial:
                    raise bad_response()
                arguments = (
                    json.loads("".join(block.fragments)) if block.fragments else block.initial
                )
                result.append(
                    ToolCallComplete(index=index, id=block.id, name=block.name, arguments=arguments)
                )
            if self.reason == "tool_use" and not result:
                raise bad_response()
            error = bad_response().detail if self.reason == "error" else None
            return [*result, self.usage, MessageStop(stop_reason=self.reason, error=error)]
        raise bad_response()

    def update_usage(self, raw: dict[str, Any]) -> None:
        values = self.usage.model_dump(exclude={"type"})
        for key in values:
            if raw.get(key) is not None:
                if raw[key] < values[key]:
                    raise bad_response()
                values[key] = raw[key]
        self.usage = Usage(**values)


class ClaudeAdapter:
    capabilities = Capabilities()

    def __init__(self, client: anthropic.AsyncAnthropic, settings: Settings):
        self.client, self.settings = client, settings

    def map_error(self, error: Exception) -> ProviderError:
        if isinstance(error, ProviderError):
            return error
        if isinstance(error, TimeoutError | anthropic.APITimeoutError):
            return ProviderError("provider_timeout", "Provider deadline exceeded.", True, 504)
        if isinstance(error, anthropic.APIStatusError):
            status = error.status_code
            # SDK stream error frames retain HTTP 200. Only inspect the bounded error type;
            # never propagate the message or any other provider payload field.
            body = error.body
            stream_type = ""
            if status == 200 and isinstance(body, dict):
                detail = body.get("error")
                if isinstance(detail, dict) and isinstance(detail.get("type"), str):
                    stream_type = detail["type"]
            if status == 429 or stream_type == "rate_limit_error":
                return ProviderError(
                    "provider_rate_limited", "Provider temporarily unavailable.", True, 429
                )
            if 500 <= status < 600 or stream_type in {"overloaded_error", "api_error"}:
                return ProviderError(
                    "provider_unavailable", "Provider temporarily unavailable.", True, 503
                )
            return ProviderError("provider_rejected", "Provider request rejected.", False)
        if isinstance(error, anthropic.APIConnectionError):
            return ProviderError(
                "provider_unavailable", "Provider temporarily unavailable.", True, 503
            )
        return bad_response()

    def retry_delay(self, error: anthropic.APIStatusError, attempt: int) -> float:
        backoff = self.settings.claude_retry_base_seconds * 2.0**attempt * random.uniform(1, 1.25)
        value = error.response.headers.get("retry-after")
        if value:
            try:
                delay = float(value)
            except ValueError:
                try:
                    date = parsedate_to_datetime(value)
                    delay = (date - datetime.now(UTC)).total_seconds()
                except (ValueError, TypeError, OverflowError):
                    delay = 0
            backoff = max(backoff, delay)
        return backoff

    async def stream(self, request: ProviderRequest) -> AsyncIterator[Event]:
        model = self.settings.claude_model_aliases.get(request.params.model_alias)
        if not model:
            raise ProviderError("unknown_model", "Unknown model alias.", False, 422)
        messages, system = sdk_messages(request)
        params = request.params
        if params.temperature is not None:
            raise ProviderError(
                "unsupported_parameter", "Temperature is unsupported by Claude.", False, 422
            )
        deadline = asyncio.get_running_loop().time() + self.settings.claude_total_timeout_seconds

        async def within[T](operation: Awaitable[T]) -> T:
            async with asyncio.timeout_at(deadline):
                return await operation

        for attempt in range(self.settings.claude_max_retries + 1):
            upstream: anthropic.AsyncStream[anthropic.types.RawMessageStreamEvent] | None = None
            seen = False
            parser = Parser(params.model_alias, self.settings.claude_response_max_bytes)
            try:
                upstream = await within(
                    self.client.messages.create(
                        model=model,
                        messages=messages,
                        max_tokens=params.max_tokens,
                        stream=True,
                        system=system or anthropic.omit,
                        thinking={"type": "disabled"},
                        stop_sequences=params.stop or anthropic.omit,
                        tools=cast(list[ToolParam], [tool.model_dump() for tool in request.tools])
                        if request.tools
                        else anthropic.omit,
                    )
                )
                iterator = upstream.__aiter__()
                while True:
                    try:
                        raw = await within(anext(iterator))
                    except StopAsyncIteration:
                        if not parser.stopped:
                            raise bad_response() from None
                        return
                    seen = True
                    for event in parser.feed(raw.model_dump()):
                        yield event
                    if parser.stopped:
                        return
            except Exception as error:
                consumed = seen or (
                    upstream is not None and upstream.response.num_bytes_downloaded > 0
                )
                if (
                    not consumed
                    and isinstance(error, anthropic.APIStatusError)
                    and (error.status_code == 429 or 500 <= error.status_code < 600)
                    and attempt < self.settings.claude_max_retries
                ):
                    # Release the old connection before sleeping, including on cancellation.
                    if upstream is not None:
                        await upstream.close()
                    try:
                        await within(asyncio.sleep(self.retry_delay(error, attempt)))
                    except TimeoutError as timeout:
                        raise self.map_error(timeout) from None
                    continue
                raise self.map_error(error) from None
            finally:
                if upstream is not None:
                    await upstream.close()

    async def complete(self, request: ProviderRequest) -> Completion:
        start: MessageStart | None = None
        content: dict[int, TextBlock | ToolCall] = {}
        usage = Usage()
        reason: StopReason = "error"
        async for event in self.stream(request):
            if isinstance(event, MessageStart):
                start = event
            elif isinstance(event, TextDelta):
                block = content.setdefault(event.index, TextBlock(text=""))
                assert isinstance(block, TextBlock)
                block.text += event.text
            elif isinstance(event, ToolCallComplete):
                content[event.index] = ToolCall(
                    id=event.id, name=event.name, arguments=event.arguments
                )
            elif isinstance(event, Usage):
                usage = event
            elif isinstance(event, MessageStop):
                if event.error:
                    raise bad_response()
                reason = event.stop_reason
        if start is None:
            raise bad_response()
        return Completion(
            id=start.id,
            model_alias=start.model_alias,
            content=[content[i] for i in sorted(content)],
            usage=usage,
            stop_reason=reason,
        )
