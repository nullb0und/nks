"""Spike A container side: one-shot client (throwaway spike code).

Connects, sends ONE exec.request, prints the reply and the round-trip time,
then exits. Exit codes: 0 = got a reply (any verdict), 2 = server closed the
connection (e.g. bad token), 3 = could not connect at all.
"""

import argparse
import asyncio
import json
import os
import socket
import sys
import time

import websockets


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", help="ws://host:port (TCP mode)")
    parser.add_argument("--sock", help="unix socket path (unix mode)")
    parser.add_argument("--token-env", default="SESSION_TOKEN")
    parser.add_argument("--cmd", default="echo hello")
    parser.add_argument(
        "--bad-token", action="store_true", help="send a wrong token (negative test)"
    )
    args = parser.parse_args()
    if not args.url and not args.sock:
        parser.error("pass --url or --sock")

    token = "wrong-token-on-purpose" if args.bad_token else os.environ.get(args.token_env, "")
    msg = {"token": token, "id": "1", "type": "exec.request", "cmd": args.cmd}

    t0 = time.perf_counter()
    try:
        if args.sock:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(args.sock)
            ws = await websockets.connect("ws://localhost/", sock=s)
        else:
            ws = await websockets.connect(args.url)
    except Exception as err:  # spike: report anything and stop
        print(f"CONNECT_ERROR {type(err).__name__}: {err}")
        return 3
    try:
        await ws.send(json.dumps(msg))
        try:
            reply = json.loads(await ws.recv())
        except websockets.ConnectionClosed as err:
            print(f"CLOSED_BY_SERVER code={err.code} reason={err.reason!r}")
            return 2
    finally:
        await ws.close()
    dt = (time.perf_counter() - t0) * 1000
    print(f"REPLY {json.dumps(reply)}")
    print(f"RTT_MS {dt:.1f}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
