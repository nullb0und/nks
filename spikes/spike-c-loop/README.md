# Spike C — minimal agent loop + host proxy (COMPLETE)

Goal (README §13): a minimal agent loop in a container calling a model
through a proxy on the host. AC: no API key inside the container; a full
tool-call round trip (model asks for a tool → agent runs it → result goes
back → model gives the final answer).

**BOTH STAGES PASS.**

- Stage 1, mock model (2026-10-16): H1 C1 C2 C3 all PASS.
- Stage 2, real Gemini (run by the user 2026-10-19, model
  `gemini-3.5-flash-lite`): **E1 E2 T1 K1 K2 K3 all PASS** — both
  acceptance criteria met. The default model `gemini-3.8-flash` returned
  HTTP 503 ("high demand", Google-side, temporary) during the same session
  and was not driven to a full round trip; the spike is model-agnostic
  (`GEMINI_MODEL` env), so a 3.8-flash pass is just a rerun away.
- The API key lived only in the user's shell on the host: never in a file,
  a log, a command line, a docker argument, and — proven by K1–K3 — never
  anywhere inside the container.

## Test rig (throwaway, per repo spike rules)

- `host/proxy.py` — Spike A's unix-socket WebSocket server shape, speaking
  a spike-local `model.request` → `{id, ok, text, tool_calls, model_parts}`
  protocol. Two backends: `--mock` (scripted model, no key/internet) and
  real Gemini via stdlib `urllib` (key from the process environment, sent
  in the `x-goog-api-key` header; default `gemini-3.8-flash`, one retry on
  HTTP 404 with the fallback model; errors printed as HTTP status + body,
  never the key or headers; structure-only `DEBUG REQ/RSP` lines).
- `guest/agent.py` + `guest/Dockerfile` — the agent loop: send
  `model.request`, run requested tools inside the container, send results
  back, print the final answer. Carries the model's original parts
  (`model_parts`) through the history as an opaque blob. Image:
  `python:3.12-slim` + `websockets` (same as Spike A); `workspace/` holds
  two dummy files so `ls` has content.
- `run-mock.sh` — stage 1: build, hardened flags + `--network none`,
  round trip, bad-token check.
- `run-real.sh` — stage 2: key guard first, docker/deps guards, E2E round
  trip (E1/E2), bad-token check (T1), AC1 key-absence checks (K1 `docker
  inspect` env names + value-count; K2 filesystem search over explicit
  real directories, 60 s timeout; K3 `/proc/*/environ`, 20 s timeout —
  counts/names only, never values; the SUMMARY always prints).
- `test-offline.py` — offline translation tests (no network, no key),
  built around a response shaped like the real one.
- Container flags: the project's hardened set from Spike A's
  `run4-hardened.sh` (`--user 10001:10001 --cap-drop ALL --security-opt
  no-new-privileges --read-only --tmpfs /tmp`) **plus `--network none`**
  (approved extra) and the socket mounted `:ro`.
- Host deps in `./.deps` via `pip install --target` (CachyOS has no
  venv), used as `PYTHONPATH=.deps` — Spike A's trick, unchanged.

## Stage 2 results (real Gemini, 2026-10-19, all PASS)

| Check | Result |
| --- | --- |
| E1 round trip | real model asked for `ls` → agent ran it in /workspace → result sent back → `STEP2_MODEL_FINAL_ANSWER` listed `hello.txt`, `notes.txt` → `ROUND_TRIP COMPLETE` |
| E2 final answer | the model's final answer itself references both files (checked against the final-answer block only, and gated on E1) |
| T1 token | wrong token refused (close 4001) before any model call |
| K1 inspect env | no key-shaped variable names, 0 occurrences of the key value in the container config |
| K2 filesystem | 0 files inside the container contain the key |
| K3 /proc/*/environ | 0 occurrences; only the expected variable names |

Model actually used: `gemini-3.5-flash-lite`. `gemini-3.8-flash` returned
HTTP 503 "high demand" (Google-side capacity, temporary — not a code
failure) on earlier attempts; retry later or pick a model via
`GEMINI_MODEL`.

## Findings

1. **The whole agent loop works with ZERO container network.** With
   `--network none` the container has no route anywhere; the model channel
   is just the mounted socket file. Strongest possible version of "the
   container needs nothing but the supervisor".
2. **Spike A's channel transfers to Spike C unchanged** — same server
   shape, same token discipline, same 0666 + `:ro` mount, no firewall
   involvement.
3. **thoughtSignature — the HTTP 400 lesson (confirmed live):** the raw
   REST response carries the signature as a camelCase `thoughtSignature`
   field that is a SIBLING of `functionCall` in the same part (live debug:
   `part fields=['functionCall', 'thoughtSignature'] sig=present(len=132)`);
   the final text part carries one too. A snake_case-only reader silently
   drops it, and the next request fails with `HTTP 400: Function call is
   missing a thought_signature`. Fix that finally worked — per the docs'
   "resend exactly as received" rule: capture the model's ENTIRE original
   parts array, carry it through the agent's history untouched, and replay
   it VERBATIM (nothing rebuilt, renamed, or reordered). Live debug showed
   the replayed request part fields matching the response's exactly, and
   the call succeeded.
4. **Key placement deviates from the product design on purpose:** this
   spike's proxy reads `GEMINI_API_KEY` from the host process environment,
   while the product design (README §3.5) keeps provider keys in a
   separate gateway ("no provider keys exist on the host or in the
   container"). The spike proves the container-side guarantee (K1–K3);
   splitting the key out into a gateway is product work, not spike scope.
5. **Schema gap (needs schema owners):** `model.request` exists in
   `schemas/message.schema.json`, but no message type can carry a model
   reply — the only defined reply is `verdict {id, allow}`. This spike
   invented a minimal spike-local reply (`{id, ok, text, tool_calls,
   model_parts}`); the shared contract needs a proper response type,
   including a story for opaque provider fields (thought signatures) that
   must survive a round trip through the container.
6. **README §3.5 vs §4 contradiction stands:** §3.5 says the agent calls
   `http://host:<port>/v1/...` (HTTP), §4 + message.schema.json say one
   WebSocket channel with `model.request`. The spike follows §4; the
   sections should be reconciled.

## Reproduce

- Mock (no key, no internet): `./run-mock.sh`
- Real (your key, your terminal only): `export GEMINI_API_KEY='...'` then
  `./run-real.sh` (optionally `GEMINI_MODEL=gemini-3.5-flash-lite`).
- Offline translation tests: `python3 test-offline.py`.

Code here is throwaway per repo spike rules; findings should move to a
docs/ design note when the team accepts them. Nothing outside
`spikes/spike-c-loop/` is modified.
