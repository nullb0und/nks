"""Opt-in staging tool round trip: python -m gateway.providers.smoke. Never prints bodies."""

import asyncio
import json
import os
from typing import Any
from urllib.parse import urlsplit

from httpx2 import AsyncClient, Timeout


async def exchange(client: AsyncClient, payload: dict[str, Any]) -> list[dict[str, Any]]:
    events = []
    async with client.stream("POST", "/v1/chat", json=payload) as response:
        response.raise_for_status()
        if not response.headers.get("content-type", "").startswith("text/event-stream"):
            raise ValueError("Expected SSE")
        async for line in response.aiter_lines():
            if line.startswith("data: "):
                event = json.loads(line[6:])
                if event.get("error"):
                    raise ValueError("Gateway stream failed")
                events.append(event)
    if not events or events[0]["type"] != "message_start" or events[-1]["type"] != "message_stop":
        raise ValueError("Incomplete stream")
    if not any(event["type"] == "usage" for event in events):
        raise ValueError("Missing usage")
    return events


async def smoke(client: AsyncClient, model_alias: str) -> None:
    payload: dict[str, Any] = {
        "params": {"model_alias": model_alias, "max_tokens": 128},
        "stream": True,
        "tools": [
            {
                "name": "echo",
                "description": "Return value unchanged.",
                "input_schema": {
                    "type": "object",
                    "properties": {"value": {"type": "string", "enum": ["ok"]}},
                    "required": ["value"],
                    "additionalProperties": False,
                },
            }
        ],
        "messages": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "text",
                        "text": "Call echo with value ok. After the tool result reply OK.",
                    }
                ],
            }
        ],
    }
    first = await exchange(client, payload)
    calls = [event for event in first if event["type"] == "tool_call_complete"]
    if (
        len(calls) != 1
        or calls[0]["name"] != "echo"
        or calls[0]["arguments"] != {"value": "ok"}
        or first[-1]["stop_reason"] != "tool_use"
    ):
        raise ValueError("Expected echo call")
    call = calls[0]
    payload["messages"].extend(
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
                ],
            },
            {
                "role": "user",
                "content": [{"type": "tool_result", "tool_call_id": call["id"], "content": "ok"}],
            },
        ]
    )
    second = await exchange(client, payload)
    if second[-1]["stop_reason"] != "end_turn" or not any(
        event["type"] == "text_delta" and event["text"] for event in second
    ):
        raise ValueError("Expected final text")


async def main() -> None:
    url, token = os.environ["SAW_CLAUDE_SMOKE_URL"], os.environ["SAW_CLAUDE_SMOKE_TOKEN"]
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or parts.path not in {"", "/"}
    ):
        raise ValueError("Invalid smoke URL")
    async with AsyncClient(
        base_url=url,
        headers={"Authorization": f"Bearer {token}"},
        timeout=Timeout(40, connect=5),
        trust_env=False,
        follow_redirects=False,
    ) as client:
        async with asyncio.timeout(90):
            await smoke(client, os.environ.get("SAW_CLAUDE_SMOKE_MODEL_ALIAS", "claude-default"))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception:
        print("Claude staging smoke failed; inspect safe gateway telemetry.")
        raise SystemExit(1) from None
    print("Claude staging text/tool round trip passed.")
