"""Spike C container side: minimal agent loop (throwaway).

Loop: send model.request -> if the model asks for tools, run them INSIDE the
container and append the results -> send again -> print the final answer.
The model is reached only through the mounted unix socket; the container has
no network at all (--network none).

Exit codes: 0 = round trip complete, 2 = server closed the connection (e.g.
bad token), 3 = could not connect, 4 = too many turns, 5 = model error.
"""

import argparse
import asyncio
import datetime as dt
import json
import os
import socket
import subprocess
import sys

import websockets

MAX_TURNS = 5

MESSAGES = [{"role": "user", "text": "List the files in the working directory."}]
TOOLS = [
    {
        "name": "ls",
        "description": "List files in the current working directory",
        "parameters": {"type": "object", "properties": {}},
    }
]


def run_tool(name: str) -> str:
    out = subprocess.run([name], capture_output=True, text=True, timeout=10)
    return out.stdout.strip()


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sock", required=True)
    parser.add_argument("--token-env", default="SESSION_TOKEN")
    parser.add_argument("--bad-token", action="store_true",
                        help="send a wrong token (negative test)")
    args = parser.parse_args()

    token = "wrong-token-on-purpose" if args.bad_token else os.environ.get(args.token_env, "")
    messages = list(MESSAGES)

    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(args.sock)
        ws = await websockets.connect("ws://localhost/", sock=s)
    except Exception as err:  # spike: report anything and stop
        print(f"CONNECT_ERROR {type(err).__name__}: {err}")
        return 3

    try:
        for turn in range(1, MAX_TURNS + 1):
            req = {
                "token": token,
                "id": str(turn),
                "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
                "session": "spike-c",
                "type": "model.request",
                "payload": {"messages": messages, "tools": TOOLS},
            }
            print(f"STEP{turn}_AGENT_SENDS_MODEL_REQUEST messages={len(messages)}")
            await ws.send(json.dumps(req))
            try:
                reply = json.loads(await ws.recv())
            except websockets.ConnectionClosed as err:
                print(f"CLOSED_BY_SERVER code={err.code} reason={err.reason!r}")
                return 2
            if not reply.get("ok"):
                print(f"MODEL_ERROR {reply.get('error')}")
                return 5
            calls = reply.get("tool_calls") or []
            if not calls:
                print(f"STEP{turn}_MODEL_FINAL_ANSWER {reply.get('text')}")
                print("ROUND_TRIP COMPLETE")
                return 0
            for call in calls:
                name = call.get("name", "")
                print(f"STEP{turn}_MODEL_ASKS_TOOL {name} {json.dumps(call.get('args', {}))}")
                result = run_tool(name)
                print(f"STEP{turn}_TOOL_RESULT {name} -> {result!r}")
                # model_parts: the model's original parts, passed through
                # untouched so the proxy can replay them verbatim (signatures!)
                messages.append(
                    {"role": "model", "text": None, "tool_calls": [call],
                     "model_parts": reply.get("model_parts")}
                )
                messages.append(
                    {"role": "tool", "name": name, "result": result,
                     "call_id": call.get("id")}
                )
        print("GAVE_UP too many turns")
        return 4
    finally:
        await ws.close()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
