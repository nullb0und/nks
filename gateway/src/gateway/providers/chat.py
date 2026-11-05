"""Chat HTTP/SSE delivery, compatibility translation and disconnect cancellation."""

import asyncio
from collections.abc import AsyncIterator, Awaitable
from contextlib import suppress
from time import perf_counter

from fastapi import HTTPException, Request
from starlette.responses import StreamingResponse
from starlette.types import Receive, Scope, Send

from gateway.api.models import ChatRequest
from gateway.observability import log

from .types import (
    Adapter,
    ContentBlock,
    Event,
    Message,
    MessageStop,
    Parameters,
    ProviderRequest,
    TextBlock,
    Tool,
    ToolCall,
    ToolResult,
    Usage,
)


def normalize(payload: ChatRequest | ProviderRequest) -> ProviderRequest:
    if isinstance(payload, ProviderRequest):
        return payload
    if payload.provider != "anthropic":
        raise HTTPException(501)
    if set(payload.parameters) - {"max_tokens", "temperature", "stop", "tools"}:
        raise ValueError("Unsupported generation parameter")
    messages: list[Message] = []
    for message in payload.messages:
        blocks: list[ContentBlock] = []
        if message.role == "tool":
            assert message.tool_call_id is not None
            blocks.append(ToolResult(tool_call_id=message.tool_call_id, content=message.content))
        else:
            if message.content or not message.tool_calls:
                blocks.append(TextBlock(text=message.content))
            blocks.extend(ToolCall(**call.model_dump()) for call in message.tool_calls or [])
        messages.append(Message(role=message.role, content=blocks))
    parameters = dict(payload.parameters)
    tools = parameters.pop("tools", [])
    return ProviderRequest(
        messages=messages,
        tools=[Tool.model_validate(tool) for tool in tools]
        if isinstance(tools, list)
        else _invalid_tools(),
        params=Parameters.model_validate({"model_alias": payload.model, **parameters}),
        stream=payload.stream,
    )


def _invalid_tools() -> list[Tool]:
    raise ValueError("Invalid tools")


async def connected[T](request: Request, operation: Awaitable[T]) -> T:
    async def disconnected() -> None:
        while (await request.receive())["type"] != "http.disconnect":
            pass

    work = asyncio.ensure_future(operation)
    watch = asyncio.create_task(disconnected())
    try:
        done, _ = await asyncio.wait({work, watch}, return_when=asyncio.FIRST_COMPLETED)
        if work in done:
            return await work
        raise HTTPException(499)
    finally:
        for task in (work, watch):
            if not task.done():
                task.cancel()
        await asyncio.gather(work, watch, return_exceptions=True)


def telemetry(request: Request, payload: ProviderRequest, started: float, usage: Usage) -> None:
    log.info(
        "model_request_complete",
        extra={
            "request_id": request.state.request_id,
            "model_alias": payload.params.model_alias,
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "duration_ms": round((perf_counter() - started) * 1000, 3),
        },
    )


async def events(
    request: Request, adapter: Adapter, payload: ProviderRequest
) -> AsyncIterator[Event]:
    started, began, usage = perf_counter(), False, Usage()
    stream = adapter.stream(payload)
    try:
        async for event in stream:
            began = True
            if isinstance(event, Usage):
                usage = event
            yield event
    except Exception as error:
        mapped = adapter.map_error(error)
        if not began:
            raise mapped from None
        yield MessageStop(stop_reason="error", error=mapped.detail)
    finally:
        # Protocol permits custom iterators, including ones without aclose().
        close = getattr(stream, "aclose", None)
        if close:
            await close()
        telemetry(request, payload, started, usage)


class ChatStreamResponse(StreamingResponse):
    def __init__(self, request: Request, stream: AsyncIterator[Event], first: Event):
        self.request, self.events = request, stream

        async def body() -> AsyncIterator[bytes]:
            yield self.encode(first)
            async for event in stream:
                yield self.encode(event)

        super().__init__(
            body(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"}
        )

    @staticmethod
    def encode(event: Event) -> bytes:
        return f"event: {event.type}\ndata: {event.model_dump_json(exclude_none=True)}\n\n".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await connected(self.request, self.stream_response(send))
        except HTTPException as error:
            if error.status_code != 499:
                raise
        finally:
            close_events = getattr(self.events, "aclose", None)
            if close_events:
                await close_events()
            with suppress(RuntimeError):
                close = getattr(self.body_iterator, "aclose", None)
                if close:
                    await close()
