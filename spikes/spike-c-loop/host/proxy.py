"""Spike C host side: token-checked WebSocket proxy for model calls (throwaway).

Same channel as Spike A (unix socket, 0666, mounted :ro in the container).
Speaks a spike-local model.request / model.response protocol on top of it.

Two backends:
- --mock (stage 1): plays the model from a script — no key, no internet.
- real (stage 2): forwards to Google Gemini generateContent. The API key is
  read ONLY from this process's GEMINI_API_KEY environment variable (the
  user exports it in their terminal before run-real.sh). It is never printed,
  logged, written to a file, or sent towards the container. HTTP uses stdlib
  urllib only. Endpoint/model facts verified against the live docs
  2026-10-17: POST .../v1beta/models/{model}:generateContent, key in the
  x-goog-api-key header, functionCall/functionResponse round trip with the
  call id echoed back.
"""

import argparse
import asyncio
import json
import os
import socket
import sys
import urllib.error
import urllib.request

import websockets

TOKEN = os.environ["SESSION_TOKEN"]

GEMINI_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
)

MODE = "real"
MODEL = "gemini-3.8-flash"
FALLBACK_MODEL = "gemini-3.5-flash-lite"


# ---------------------------------------------------------------- mock backend
def mock_reply(payload: dict) -> dict:
    messages = payload.get("messages", [])
    tool_msgs = [m for m in messages if m.get("role") == "tool"]
    if not tool_msgs:
        return {
            "ok": True,
            "text": None,
            "tool_calls": [{"name": "ls", "args": {}}],
        }
    result = str(tool_msgs[-1].get("result", "")).strip()
    return {
        "ok": True,
        "text": f"The working directory contains: {result}",
        "tool_calls": [],
    }


# ------------------------------------------------------------- gemini backend
class GeminiError(Exception):
    """str(err) is always safe to print: HTTP status + body, never the key."""


def _debug_parts(label: str, parts) -> None:
    """Debug print: structure only — field NAMES per part, plus whether a
    thought signature is present and its length. Never any values (no key,
    no headers, no signature bytes, no text)."""
    for i, p in enumerate(parts if isinstance(parts, list) else []):
        if not isinstance(p, dict):
            print(f"DEBUG {label} part[{i}] type={type(p).__name__}", flush=True)
            continue
        sig = p.get("thoughtSignature") or p.get("thought_signature")
        siginfo = f" sig=present(len={len(str(sig))})" if sig else " sig=absent"
        print(f"DEBUG {label} part[{i}] fields={sorted(p.keys())}{siginfo}", flush=True)


def to_gemini_contents(messages: list) -> list:
    """spike-local history -> Gemini `contents`."""
    contents = []
    for m in messages:
        role = m.get("role")
        if role == "user" and m.get("text") is not None:
            contents.append({"role": "user", "parts": [{"text": m["text"]}]})
        elif role == "model":
            if m.get("model_parts"):
                # Replay the model's ORIGINAL parts exactly as received —
                # docs (thought-signatures): "resend exactly as received".
                # This preserves the signature, its field-name spelling, and
                # any thought parts, with nothing rebuilt or reordered.
                contents.append({"role": "model", "parts": m["model_parts"]})
            else:
                # legacy path (mock / no captured parts): rebuild
                parts = []
                if m.get("text"):
                    parts.append({"text": m["text"]})
                for call in m.get("tool_calls") or []:
                    parts.append({"functionCall": call})
                if parts:
                    contents.append({"role": "model", "parts": parts})
        elif role == "tool":
            fr = {"name": m.get("name"), "response": {"output": m.get("result", "")}}
            if m.get("call_id"):
                fr["id"] = m["call_id"]  # Gemini 3 requires echoing the call id
            contents.append({"role": "user", "parts": [{"functionResponse": fr}]})
    return contents


def from_gemini_reply(data: dict) -> dict:
    """Gemini response -> spike-local reply {ok, text, tool_calls, model_parts}."""
    cands = data.get("candidates") or []
    if not cands:
        return {
            "ok": False,
            "error": f"gemini sent no candidates: {json.dumps(data)[:300]}",
        }
    cand = cands[0]
    parts = (cand.get("content") or {}).get("parts") or []
    raw = [p for p in parts if isinstance(p, dict)]
    calls = [dict(p["functionCall"]) for p in raw if "functionCall" in p]
    # thought summary parts ({"thought": true, ...}) are not user-facing text
    text = "".join(
        p.get("text", "") for p in raw if "text" in p and not p.get("thought")
    ).strip()
    if calls:
        # model_parts = the model's original parts VERBATIM; the agent echoes
        # them back untouched and we replay them as-is on the next request
        return {"ok": True, "text": text or None, "tool_calls": calls,
                "model_parts": raw}
    if text:
        return {"ok": True, "text": text, "tool_calls": [], "model_parts": raw}
    return {
        "ok": False,
        "error": f"gemini empty reply (finishReason={cand.get('finishReason')})",
    }


def gemini_post(model: str, key: str, body: dict) -> dict:
    req = urllib.request.Request(
        GEMINI_URL.format(model=model),
        data=json.dumps(body).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "x-goog-api-key": key},
    )
    with urllib.request.urlopen(req, timeout=90) as resp:
        return json.loads(resp.read().decode())


def gemini_reply(payload: dict) -> dict:
    key = os.environ.get("GEMINI_API_KEY", "")
    body = {
        "contents": to_gemini_contents(payload.get("messages", [])),
        "tools": [{"functionDeclarations": payload.get("tools", [])}],
    }
    # debug: structure of what we are about to send (field names only)
    for c in body["contents"]:
        _debug_parts(f"REQ role={c.get('role')}", c.get("parts", []))
    try:
        data = gemini_post(MODEL, key, body)
    except urllib.error.HTTPError as err:
        detail = err.read().decode(errors="replace")[:400]
        if err.code == 404 and FALLBACK_MODEL and FALLBACK_MODEL != MODEL:
            print(
                f"GEMINI HTTP 404 for model {MODEL}; retrying once with {FALLBACK_MODEL}",
                flush=True,
            )
            try:
                data = gemini_post(FALLBACK_MODEL, key, body)
            except urllib.error.HTTPError as err2:
                raise GeminiError(
                    f"gemini HTTP {err2.code} (model {FALLBACK_MODEL}): "
                    f"{err2.read().decode(errors='replace')[:400]}"
                ) from None
            except urllib.error.URLError as err2:
                raise GeminiError(f"network error reaching Gemini: {err2.reason}") from None
        else:
            raise GeminiError(f"gemini HTTP {err.code} (model {MODEL}): {detail}") from None
    except urllib.error.URLError as err:
        raise GeminiError(f"network error reaching Gemini: {err.reason}") from None
    # debug: structure of what Gemini sent back (field names only)
    cands = data.get("candidates") or []
    if cands:
        _debug_parts("RSP role=model", (cands[0].get("content") or {}).get("parts") or [])
    return from_gemini_reply(data)


# ----------------------------------------------------------------- websocket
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
        if msg.get("type") != "model.request":
            await ws.close(code=1008, reason="unknown type")
            return
        payload = msg.get("payload", {})
        if MODE == "mock":
            reply = mock_reply(payload)
        else:
            try:
                reply = await asyncio.to_thread(gemini_reply, payload)
            except GeminiError as err:
                print(f"MODEL_ERROR {err}", flush=True)
                reply = {"ok": False, "error": str(err)}
        print(f"MODEL_RESPONSE {json.dumps(reply)}", flush=True)
        await ws.send(json.dumps({"id": msg.get("id"), **reply}))


async def main() -> None:
    global MODE, MODEL, FALLBACK_MODEL
    parser = argparse.ArgumentParser()
    parser.add_argument("--mock", action="store_true", help="scripted model (stage 1)")
    parser.add_argument("--model", default=os.environ.get("GEMINI_MODEL", MODEL))
    parser.add_argument(
        "--fallback-model",
        default=os.environ.get("GEMINI_FALLBACK_MODEL", FALLBACK_MODEL),
        help="used once if the primary model returns HTTP 404",
    )
    parser.add_argument("--unix", required=True, help="socket path, e.g. /tmp/spike-c.sock")
    parser.add_argument("--chmod", help="octal mode for the socket, e.g. 666")
    args = parser.parse_args()
    MODE = "mock" if args.mock else "real"
    MODEL = args.model
    FALLBACK_MODEL = args.fallback_model
    if MODE == "real" and not os.environ.get("GEMINI_API_KEY"):
        sys.exit(
            "GEMINI_API_KEY is not set — export it in your terminal, then rerun "
            "run-real.sh. The key is never printed or stored."
        )
    if os.path.exists(args.unix):
        os.unlink(args.unix)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(args.unix)
    if args.chmod:
        os.chmod(args.unix, int(args.chmod, 8))
    async with websockets.serve(handler, sock=sock):
        label = f"LISTENING unix:{args.unix} mode={MODE} model={MODEL}"
        if MODE == "real":
            label += f" fallback={FALLBACK_MODEL}"
        print(label, flush=True)
        await asyncio.Future()  # serve forever


if __name__ == "__main__":
    asyncio.run(main())
