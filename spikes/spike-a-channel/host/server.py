"""Spike A host side: token-checked WebSocket server (throwaway spike code).

Listens on TCP (the unix-socket variant is added in experiment 3). Every
message must carry the session token. An exec.request gets a bare verdict
{"id", "allow"}: allowed unless the command starts with "rm" — a fake rule
so the spike can show both an allow and a deny.
"""

import argparse
import asyncio
import json
import os

import websockets

TOKEN = os.environ["SESSION_TOKEN"]


def allow(cmd: str) -> bool:
    return not cmd.strip().startswith("rm")


async def handler(ws):
    print(f"CONN from {ws.remote_address}", flush=True)
    async for raw in ws:
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            await ws.close(code=1003, reason="bad json")
            return
        if msg.get("token") != TOKEN:
            print("DENY bad token", flush=True)
            await ws.close(code=4001, reason="bad token")
            return
        if msg.get("type") != "exec.request":
            await ws.close(code=1008, reason="unknown type")
            return
        verdict = {"id": msg.get("id"), "allow": allow(msg.get("cmd", ""))}
        print(f"VERDICT {json.dumps(verdict)}", flush=True)
        await ws.send(json.dumps(verdict))


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", required=True, help="host:port, e.g. 172.17.0.1:8971")
    args = parser.parse_args()
    host, port = args.listen.rsplit(":", 1)
    async with websockets.serve(handler, host, int(port)):
        print(f"LISTENING {host}:{port}", flush=True)
        await asyncio.Future()  # serve forever


if __name__ == "__main__":
    asyncio.run(main())
