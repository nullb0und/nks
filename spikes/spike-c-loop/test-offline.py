"""Offline tests for the spike-local <-> Gemini translation (no network, no key).

Run from anywhere:  python3 test-offline.py
Covers the real-API pitfalls hit so far:
- tool-call ids must survive the round trip;
- the model's original parts (incl. the thoughtSignature sibling on the
  functionCall part and any thought parts) must be replayed VERBATIM — the
  real API returns camelCase "thoughtSignature", which earlier snake_case
  handling silently dropped -> HTTP 400 "missing thought_signature".
"""

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, ".deps"))
sys.path.insert(0, os.path.join(_HERE, "host"))
os.environ.setdefault("SESSION_TOKEN", "offline-test-token-not-real")  # proxy reads it at import
import proxy  # noqa: E402

SIG_A = "canary-thought-signature-A-not-real-data"
SIG_B = "canary-thought-signature-B-not-real-data"

# --- 1) response shaped EXACTLY like the real one --------------------------
# thought summary part first, then the functionCall part; BOTH carry a
# camelCase thoughtSignature (what gemini-3.8-flash actually returns).
REAL_SHAPE = {
    "candidates": [{
        "content": {
            "role": "model",
            "parts": [
                {"text": "Internal planning...", "thought": True,
                 "thoughtSignature": SIG_A},
                {"functionCall": {"name": "ls", "args": {}, "id": "abc123"},
                 "thoughtSignature": SIG_B},
            ],
        },
        "finishReason": "STOP",
    }]
}

reply = proxy.from_gemini_reply(REAL_SHAPE)
assert reply["ok"] is True, reply
# tool_calls: clean functionCall objects for the agent's own logic
assert reply["tool_calls"] == [{"name": "ls", "args": {}, "id": "abc123"}], reply
# thought-summary text must NOT surface as user-facing text
assert reply["text"] is None, reply
# model_parts: the original parts, byte-for-byte, spelling and all
assert reply["model_parts"] == REAL_SHAPE["candidates"][0]["content"]["parts"], reply

# --- 2) the agent's stored history replays the original parts verbatim -----
messages = [
    {"role": "user", "text": "List the files in the working directory."},
    {"role": "model", "text": None,
     "tool_calls": reply["tool_calls"],
     "model_parts": reply["model_parts"]},
    {"role": "tool", "name": "ls", "result": "hello.txt\nnotes.txt",
     "call_id": "abc123"},
]
contents = proxy.to_gemini_contents(messages)
# the replayed model turn must equal the original parts EXACTLY — same
# objects, same order, same field names, signatures in place as siblings
assert contents[1] == {"role": "model",
                       "parts": REAL_SHAPE["candidates"][0]["content"]["parts"]}, contents[1]
# ids still flow to the functionResponse
assert contents[2]["parts"][0]["functionResponse"]["id"] == "abc123"

# --- 3) snake_case signature spelling is handled the same way --------------
SNAKE_SHAPE = {
    "candidates": [{"content": {"role": "model", "parts": [
        {"functionCall": {"name": "ls", "args": {}},
         "thought_signature": "snake-canary-sig"},
    ]}, "finishReason": "STOP"}]}
r2 = proxy.from_gemini_reply(SNAKE_SHAPE)
m2 = [
    {"role": "user", "text": "hi"},
    {"role": "model", "text": None, "tool_calls": r2["tool_calls"],
     "model_parts": r2["model_parts"]},
]
c2 = proxy.to_gemini_contents(m2)
assert c2[1]["parts"][0] == {"functionCall": {"name": "ls", "args": {}},
                             "thought_signature": "snake-canary-sig"}, c2[1]

# --- 4) legacy rebuild (mock path: no model_parts) unchanged ---------------
plain = proxy.to_gemini_contents([
    {"role": "user", "text": "hi"},
    {"role": "model", "text": None, "tool_calls": [{"name": "ls", "args": {}}]},
])
assert plain[1]["parts"][0] == {"functionCall": {"name": "ls", "args": {}}}, plain

# --- 5) final text answer parses as before ----------------------------------
final = {"candidates": [{"content": {"role": "model", "parts": [
    {"text": "The files are hello.txt and notes.txt."}]},
    "finishReason": "STOP"}]}
r3 = proxy.from_gemini_reply(final)
assert r3["text"].startswith("The files") and r3["tool_calls"] == [], r3

# --- 6) mock backend unaffected ----------------------------------------------
m1 = proxy.mock_reply({"messages": [{"role": "user", "text": "list files"}]})
assert m1 == {"ok": True, "text": None,
              "tool_calls": [{"name": "ls", "args": {}}]}, m1
m2b = proxy.mock_reply({"messages": [
    {"role": "user", "text": "list files"},
    {"role": "tool", "name": "ls", "result": "hello.txt\nnotes.txt"},
]})
assert m2b["text"] == "The working directory contains: hello.txt\nnotes.txt", m2b

# --- 7) debug printer: field names + sig presence/length only, never values -
proxy._debug_parts("TEST label", REAL_SHAPE["candidates"][0]["content"]["parts"])

print("OFFLINE TESTS OK (verbatim replay, ids, snake/camel sigs, legacy, mock)")
