"""Opt-in SA-12 echo fixture and heartbeat observation; no provider or tool execution."""

import asyncio
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from fastapi import WebSocket

SUBPROTOCOL = "sa.runtime.v2"
TOOLS_SUBPROTOCOL = "sa.runtime.v3"
MODEL_SUBPROTOCOL = "sa.runtime.v4"
CHAT_SUBPROTOCOL = "sa.runtime.v4.chat"


def envelope(
    session_id: UUID, kind: str, payload: dict[str, Any], *, version: int = 2
) -> dict[str, Any]:
    return {
        "schema_version": version,
        "id": str(uuid4()),
        "ts": datetime.now(UTC).isoformat(),
        "session": str(session_id),
        "type": kind,
        "payload": payload,
    }


@dataclass
class RuntimeConnection:
    websocket: WebSocket
    version: int = 2
    chat: bool = False
    interactive: bool = False
    tool_task: asyncio.Task[None] | None = None
    call_id: str | None = None
    task_sent: bool = False
    model_requests: int = 0
    tool_results: int = 0


@dataclass
class RuntimeV0:
    enabled: bool = False
    active: dict[UUID, RuntimeConnection] = field(default_factory=dict)
    observations: dict[UUID, dict[str, int]] = field(default_factory=dict)

    def stats(self, session_id: UUID) -> dict[str, Any]:
        return {
            "connected": session_id in self.active,
            **self.observations.get(
                session_id,
                {"heartbeats": 0, "last_sequence": -1, "model_requests": 0, "tool_results": 0},
            ),
        }

    async def handle(
        self,
        session_id: UUID,
        message: dict[str, Any],
        observe: Callable[[dict[str, Any]], None] | None = None,
    ) -> int | None:
        connection = self.active[session_id]
        stats = self.observations.setdefault(
            session_id,
            {"heartbeats": 0, "last_sequence": -1, "model_requests": 0, "tool_results": 0},
        )
        kind, payload = message["type"], message["payload"]
        if kind == "heartbeat":
            if (
                payload["component"] != "agent-runtime"
                or payload["sequence"] <= stats["last_sequence"]
            ):
                raise ValueError("Invalid heartbeat sequence")
            stats["heartbeats"] += 1
            stats["last_sequence"] = payload["sequence"]
            # Application acknowledgement detects silent/half-open links; it is
            # not a new supervisor-originated sequence or an authentication token.
            await connection.websocket.send_json(
                envelope(session_id, "heartbeat", payload, version=connection.version)
            )
        elif kind == "model.request":
            if not self.enabled or not (connection.task_sent or connection.interactive):
                await connection.websocket.send_json(
                    envelope(
                        session_id,
                        "verdict",
                        {"id": message["id"], "allow": False},
                        version=connection.version,
                    )
                )
                return None
            connection.model_requests += 1
            stats["model_requests"] += 1
            if connection.call_id is None:
                connection.call_id = str(uuid4())
                result = {
                    "id": message["id"],
                    "content": "",
                    "tool_calls": [
                        {"id": connection.call_id, "name": "echo", "arguments": {"text": "hello"}}
                    ],
                }
            else:
                last = payload["messages"][-1]
                if last["role"] != "tool" or last.get("tool_call_id") != connection.call_id:
                    raise ValueError("Uncorrelated tool result")
                connection.tool_results += 1
                stats["tool_results"] += 1
                result = {"id": message["id"], "content": "Echo complete.", "tool_calls": []}
            response = envelope(session_id, "model.response", result, version=connection.version)
            if observe is not None:
                observe(result)
            await connection.websocket.send_json(response)
            return len(json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode())
        else:
            raise ValueError("Wrong message direction")
        return None
