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
import socket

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
    parser.add_argument("--listen", help="TCP mode: host:port, e.g. 172.17.0.1:8971")
    parser.add_argument("--unix", help="unix mode: socket path, e.g. /tmp/spike-a.sock")
    parser.add_argument("--chmod", help="unix mode only: octal mode for the socket, e.g. 666")
    args = parser.parse_args()
    if bool(args.listen) == bool(args.unix):
        parser.error("pass exactly one of --listen or --unix")
    if args.unix:
        if os.path.exists(args.unix):
            os.unlink(args.unix)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(args.unix)
        if args.chmod:
            os.chmod(args.unix, int(args.chmod, 8))
        serve_kwargs = {"sock": sock}
        label = f"unix:{args.unix}"
    else:
        host, port = args.listen.rsplit(":", 1)
        serve_kwargs = {"host": host, "port": int(port)}
        label = f"{host}:{port}"
    async with websockets.serve(handler, **serve_kwargs):
        print(f"LISTENING {label}", flush=True)
        await asyncio.Future()  # serve forever


if __name__ == "__main__":
    asyncio.run(main())
