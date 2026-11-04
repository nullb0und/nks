# Claude adapter (SA-19)

`POST /v1/chat` supports Claude text and client-side tools, streamed as SSE or
aggregated as JSON (`stream: false`). The adapter never executes tools. The caller
executes a validated `tool_call_complete` and submits its correlated `tool_result`.
The legacy SA-7 request (`provider`, `model`, string `messages`, `parameters`) remains
accepted unchanged; for Claude, `model` is a configured alias. Other providers still
return 501. No shared `schemas/` files changed.

## Configuration and authentication

Supply settings through the deployment secret manager, never a repository `.env`:

| Variable | Purpose / default |
| --- | --- |
| `SAW_GATEWAY_CLAUDE_API_KEY` | Commercial provider key; set a spending limit in the provider console |
| `SAW_GATEWAY_CLAUDE_MODEL_ALIASES` | JSON allowlist; empty by default, no model IDs in application code |
| `SAW_GATEWAY_CHAT_TOKEN` | Temporary independent bearer credential, at least 32 characters, while on SA-17 |
| `SAW_GATEWAY_CHAT_MAX_TOKENS` | Per-request output cap, default 4096 |
| `SAW_GATEWAY_CHAT_MAX_TOOLS` | Tool count cap, default 32 |
| `SAW_GATEWAY_CLAUDE_CONNECT_TIMEOUT_SECONDS` | Connect timeout, default 5 seconds |
| `SAW_GATEWAY_CLAUDE_TOTAL_TIMEOUT_SECONDS` | Total provider deadline including retries, default 30 seconds |
| `SAW_GATEWAY_CLAUDE_MAX_RETRIES` | Additional attempts for HTTP 429/5xx before any upstream bytes, default 2 |
| `SAW_GATEWAY_CLAUDE_RETRY_BASE_SECONDS` | Exponential backoff base, default 0.5 seconds plus jitter |
| `SAW_GATEWAY_CLAUDE_RESPONSE_MAX_BYTES` | Parsed response event budget, default 2 MiB |

Example **configuration value**, checked against the official model list on
2026-11-04: `{"claude-default":"claude-haiku-5-5"}`. This is an inexpensive model for
the optional smoke test. Deployment administrators choose the real mapping; clients
cannot override a provider destination, model ID, credential, SDK options or headers.
The SDK targets `https://api.anthropic.com` and ignores environment proxy/base-URL
overrides. Redirects, SDK retries and SDK content tracing are disabled.

When SA-18's `gateway.auth.require_user` is available, FastAPI uses that dependency
instead of the temporary credential, including its dependency chain. A rejected user
token cannot fall back to `CHAT_TOKEN`. On SA-17, missing/invalid credentials return
401; an absent temporary credential fails closed. Metrics credentials never grant chat
access. SA-18 app/lifespan changes still require the ordinary merge conflict review.

The current official SDK uses API version `2026-10-21`, which removed sampling
parameters. The normalized interface retains optional `temperature` for other
adapters; Claude reports `capabilities.temperature == false` and rejects any explicit
value with a sanitized, non-retryable 422. It never silently ignores the setting.
Thinking is explicitly disabled for this text/tool-only adapter; choose a model that
supports disabling it. Always-on reasoning models and image blocks are outside SA-19.

## Request and event contract

Send `Authorization: Bearer <credential>` and `Content-Type: application/json`.
Example normalized body:

```json
{
  "messages": [{"role": "user", "content": [{"type": "text", "text": "Check the weather in Kyiv."}]}],
  "tools": [{"name": "weather", "description": "Get a forecast", "input_schema": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}}],
  "params": {"model_alias": "claude-default", "max_tokens": 128},
  "stream": true
}
```

The types and protocol live in `gateway/src/gateway/providers/types.py`. Content blocks:

- `text`: `text` string.
- `tool_call`: `id`, `name`, `arguments` JSON object; assistant only.
- `tool_result`: `tool_call_id`, `content` string, `is_error` boolean (default false);
  user or tool role only. Results must immediately follow calls and precede new text.

System messages precede the conversation. Requests begin and end with a user turn
(tool results count as user content), have unique tool/call IDs and resolve all calls.
Multiple tool result messages are merged into one provider user turn. Unknown fields,
invalid histories, non-finite numbers and cap violations are rejected. Both request
forms use SA-17's 5 MiB body cap and bounded overall request deadline.

Each SSE frame is `event: <type>` followed by `data: <JSON>` and a blank line; JSON
contains the same `type`. Newlines inside content are JSON-escaped. Exact sequence:

1. `message_start {id, model_alias}` once.
2. `text_delta {index, text}` and/or `tool_call_delta {index, id, name, arguments_delta}`.
   Tool start emits an empty argument delta to announce the ID/name, followed by raw
   JSON fragments. Indices identify provider content blocks.
3. `tool_call_complete {index, id, name, arguments}` for each complete call, in block
   order, after the provider stop reason confirms `tool_use`. Partial JSON is never
   executable. A truncated `max_tokens` call has no completion event.
4. `usage {input_tokens, output_tokens, cache_read_input_tokens, cache_creation_input_tokens}`
   once, with cumulative counters (not summed delta values).
5. `message_stop {stop_reason}` once. Reasons: `end_turn` (includes `stop_sequence`),
   `tool_use`, `max_tokens` (includes context-window exhaustion), `error`.

On an error after streaming starts, the terminal `message_stop` has `stop_reason:
"error"` and an `error {code, message, retryable}` object; success usage may be absent.
Clients must handle an error terminal and a transport disconnect, and must not execute
partial tool deltas. Refusals, unsupported blocks, malformed/truncated streams and
unknown stop reasons terminate safely. Non-streaming success returns
`{id, model_alias, content, usage, stop_reason}` with the same text/tool blocks.

Before response headers, provider failures use a JSON `error` object with the same
three fields: 429 for rate limits, 503 for unavailable/overloaded/connection errors,
504 for timeout, 502 for other provider rejections or invalid responses. Unknown aliases
and unsupported generation parameters return 422. Provider messages are never echoed.

Retries honor `Retry-After` (seconds or HTTP date), exponential backoff and the total
deadline. Even a ping or unparsed upstream bytes prohibit replay. Mid-stream errors
are never retried automatically. Client disconnects cancel pending reads and close
the SDK stream, before the first event and during SSE or JSON completion.

The safe log event `model_request_complete` records request ID, configured alias,
input/output token counts and duration. Counts are zero if final usage was unavailable.
Bodies, tool arguments, results, headers, provider exception messages and SDK content
traces are excluded. Invalid/unconfigured aliases are not logged.

## Validation and optional live smoke

Mocked official-SDK transport tests cover text, tools, multiple calls, exact event
sequences, usage, role mapping, errors, retry gating, deadlines and cancellation.
HTTP tests cover the full tool round trip, auth handover, caps and body-free telemetry.
Run `uv run pytest gateway/tests` without any provider credentials.

Live calls are **disabled** for this change by the task owner's request. The staging
acceptance criterion remains pending until a spending-limited commercial key is
available and the deployed alias/auth are configured. No staging database credentials,
resource identifiers or concrete deployment bindings are needed by this feature.

An optional nightly/manual workflow, `claude-smoke.yml`, stays skipped unless repository
variable `CLAUDE_SMOKE_ENABLED` is `true`. Provision environment `staging` secrets
`CLAUDE_SMOKE_URL` (HTTPS gateway origin), `CLAUDE_SMOKE_TOKEN` (a dedicated temporary
chat credential or short-lived SA-18 user session) and optionally variable
`CLAUDE_SMOKE_MODEL_ALIAS`. A short-lived user token must be refreshed by the staging
secret-management flow before a run. Do not store a long-lived user access JWT.

For a manual run, set `SAW_CLAUDE_SMOKE_URL`, `SAW_CLAUDE_SMOKE_TOKEN`, and optionally
`SAW_CLAUDE_SMOKE_MODEL_ALIAS` in the process environment and run
`uv run python -m gateway.providers.smoke`. The test makes at most two requests with
128 output tokens each, performs a local echo tool, checks final text and usage, and
prints only a generic pass/fail. It never receives the commercial provider key.

Sources checked 2026-11-04:
[models](https://platform.claude.com/docs/en/models/overview),
[official SDK](https://github.com/anthropics/anthropic-sdk-python),
[streaming](https://platform.claude.com/docs/en/build-with-claude/streaming),
[API migration](https://platform.claude.com/docs/en/api/migration-2026-10-21).
