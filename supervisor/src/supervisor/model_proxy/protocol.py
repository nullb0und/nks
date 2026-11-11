"""Bounded normalized requests and gateway SSE events. No provider dependencies."""

import codecs
import json
from collections.abc import AsyncIterator
from importlib.resources import files
from pathlib import Path
from typing import Any

import httpx2
from jsonschema import Draft202012Validator

MAX_PAYLOAD = 2 * 1024 * 1024


class ProxyError(Exception):
    def __init__(self, code: str, retryable: bool = False):
        super().__init__(code)
        self.code, self.retryable = code, retryable


def strict_json(text: str | bytes) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    value = json.loads(text, object_pairs_hook=unique)
    json.dumps(value, allow_nan=False)
    return value


def normalize(payload: Any) -> dict[str, Any]:
    """Project only normalized fields; arbitrary JSON inside arguments/schemas stays data."""
    try:
        if len(json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()) > MAX_PAYLOAD:
            raise ProxyError("payload_too_large")
        if not isinstance(payload, dict):
            raise ValueError("object required")
        result = {
            k: v
            for k, v in payload.items()
            if k in {"provider", "model", "messages", "parameters", "stream"}
        }
        if isinstance(result.get("messages"), list):
            messages = []
            for message in result["messages"]:
                if not isinstance(message, dict):
                    raise ValueError("message object required")
                item = {
                    k: v
                    for k, v in message.items()
                    if k in {"role", "content", "tool_call_id", "tool_calls"}
                }
                if isinstance(item.get("tool_calls"), list):
                    item["tool_calls"] = [
                        {k: v for k, v in call.items() if k in {"id", "name", "arguments"}}
                        if isinstance(call, dict)
                        else call
                        for call in item["tool_calls"]
                    ]
                messages.append(item)
            result["messages"] = messages
        if "parameters" in result:
            parameters = result["parameters"]
            if not isinstance(parameters, dict):
                raise ValueError("parameters object required")
            result["parameters"] = {
                k: v
                for k, v in parameters.items()
                if k in {"max_tokens", "temperature", "stop", "tools"}
            }
            tools = result["parameters"].get("tools")
            if isinstance(tools, list):
                result["parameters"]["tools"] = [
                    {k: v for k, v in tool.items() if k in {"name", "description", "input_schema"}}
                    if isinstance(tool, dict)
                    else tool
                    for tool in tools
                ]
        return result
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        raise ProxyError("invalid_request") from None


def event_validator() -> Draft202012Validator:
    directory = files("supervisor").joinpath("_schemas")
    if not directory.is_dir():
        directory = Path(__file__).resolve().parents[4] / "schemas"
    schema = json.loads(directory.joinpath("v4/gateway-event.schema.json").read_text("utf-8"))
    return Draft202012Validator(schema)


async def sse(response: httpx2.Response, received: list[int]) -> AsyncIterator[dict[str, Any]]:
    """UTF-8, CR/LF/CRLF, comments and multiline data, with a total byte budget.

    See https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation
    An unfinished event at EOF is a protocol failure for this finite chat stream.
    """
    decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
    characters: list[str] = []
    data: list[str] = []
    kind, after_cr = "", False
    validator = event_validator()
    async for chunk in response.aiter_bytes():
        received[0] += len(chunk)
        if received[0] > MAX_PAYLOAD:
            raise ProxyError("response_too_large")
        for char in decoder.decode(chunk):
            if after_cr and char == "\n":
                after_cr = False
                continue
            after_cr = char == "\r"
            if char not in "\r\n":
                characters.append(char)
                continue
            line = "".join(characters)
            characters.clear()
            if not line:
                if data:
                    event = strict_json("\n".join(data))
                    if not validator.is_valid(event) or event["type"] != kind:
                        raise ProxyError("invalid_response")
                    yield event
                data, kind = [], ""
            elif not line.startswith(":"):
                field, separator, value = line.partition(":")
                if separator and value.startswith(" "):
                    value = value[1:]
                if field == "data":
                    data.append(value)
                elif field == "event":
                    kind = value
    decoder.decode(b"", final=True)
    if characters or data:
        raise ProxyError("invalid_response")


class EventSequence:
    """Reject incomplete, reordered or contradictory tool streams before execution."""

    def __init__(self) -> None:
        self.started = self.stopped = self.used = False
        self.blocks: dict[int, dict[str, Any]] = {}
        self.ids: set[str] = set()

    def accept(self, event: dict[str, Any]) -> None:
        kind = event["type"]
        if self.stopped or (not self.started and kind != "message_start"):
            raise ProxyError("invalid_response")
        if kind == "message_start":
            if self.started:
                raise ProxyError("invalid_response")
            self.started = True
        elif kind == "usage":
            if self.used:
                raise ProxyError("invalid_response")
            self.used = True
        elif kind == "message_stop":
            reason = event["stop_reason"]
            if reason == "error":
                raise ProxyError("upstream_error", event.get("error", {}).get("retryable", False))
            if not self.used or (reason == "tool_use") != bool(self.blocks):
                raise ProxyError("invalid_response")
            if reason == "max_tokens" or any(not b["complete"] for b in self.blocks.values()):
                raise ProxyError("incomplete_response")
            self.stopped = True
        elif self.used:
            raise ProxyError("invalid_response")
        elif kind.startswith("tool_call_"):
            index = event["index"]
            block = self.blocks.get(index)
            if block is None:
                if kind != "tool_call_delta" or event["id"] in self.ids or len(self.blocks) >= 16:
                    raise ProxyError("invalid_response")
                self.ids.add(event["id"])
                block = {"id": event["id"], "name": event["name"], "text": "", "complete": False}
                self.blocks[index] = block
            if block["complete"] or (block["id"], block["name"]) != (event["id"], event["name"]):
                raise ProxyError("invalid_response")
            if kind == "tool_call_delta":
                block["text"] += event["arguments_delta"]
            else:
                if strict_json(block["text"]) != event["arguments"]:
                    raise ProxyError("invalid_response")
                block["complete"] = True
