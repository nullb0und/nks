# Host model proxy (SA-24)

The runtime sends `model.request` over its authenticated session WebSocket. The
supervisor owns the user's gateway access token, opens HTTPS `POST /v1/chat`
with SSE, and relays validated `model.event` messages. Only the gateway holds a
provider key. The container receives its existing session-channel credential,
workspace and runtime mounts. Gateway tokens, provider keys and HTTP proxy
configuration stay outside the container.

This implements [ADR-0009](../adr/ADR-0009-model-gateway-boundary.md). The original
design's HTTP proxy wording applies to the host-to-gateway HTTPS hop. The
[v4 contract](../../schemas/v4/README.md) negotiates streaming without widening
v1-v3. The gateway currently supports Claude text and tools. Opaque continuation
handles, images and provider-specific reasoning state remain outside this contract.

## Configure and run

Build the agent following [runtime/README.md](../../runtime/README.md). Put its
static Linux executable at a dedicated runtime directory's `agent`. Supply host
environment values through launcher secret controls or an interactive process
environment. Keep secrets out of CLI arguments, URLs and mounted directories.

| Variable | Meaning |
| --- | --- |
| `SAW_MODEL_GATEWAY_URL` | Required HTTPS origin, for example `https://saw-gateway-staging.onrender.com` |
| `SAW_MODEL_ALIAS` | Gateway-configured alias, default `claude-default` |
| `SAW_MODEL_DEV_TOKEN` | Optional SA-18 user access token, consumed from the host environment at startup |

Build `sa-agent` with `--features gateway-agent` for this runtime path.
Start `uv run saw-supervisor --runtime-mode gateway-agent --runtime-dir <runtime-directory> --state-dir <private-state-directory>`.
The READY record provides the UI control credential and port. Configure gateway
auth and provider secrets separately following [gateway-auth.md](gateway-auth.md)
and [gateway-claude.md](gateway-claude.md). The supervisor has no provider SDK or
provider-key setting.

Create and start a session through the authenticated session control API. Submit
`POST /sessions/{id}/task` with `{"content":"Echo hello with the echo tool"}`.
The host supplies the task's model alias. One task per connection is accepted.
Gateway configuration enables this endpoint. Without it tasks stay disabled.
`--runtime-mock` enables the canned echo fixture and excludes the real proxy.

## Desktop chat (SA-25)

Use Docker with the `ubuntu-python` catalog image and a static Linux runtime
named `agent` in its own directory. See [the runtime setup](sa12-runtime-validation.md).
Set `SAW_RUNTIME_DIR` to that directory and `SAW_STATE_DIR` to a private state
directory. Set `SAW_MODEL_GATEWAY_URL` and match the gateway's model alias.
Launch the desktop app from that environment with `just sidecar-build` and
`just ui-dev`. In **Settings**, sign in with a verified Gateway account.
Open **Sessions** and pick a project folder before starting a session. The
supervisor records the folder as session metadata. Project access enforcement
is tracked in SA-28.

The desktop app keeps its access token in Rust memory and stores the refresh
token in Windows Credential Manager or Linux Secret Service. If the keychain
is unavailable, choose **Stay signed in for this session only** to keep the
refresh token in memory until the app closes. Session defaults and recent
project folders are saved in the app config directory.

**Stop** cancels the current reply, including the upstream model stream.
**End session** stops the runtime. With **Save chat locally** enabled, the
transcript lives in `<data>/sessions/<id>/chat.sqlite`. Docker sessions created
with `fresh: false` also save chat. Open a stopped session from the list to
read its transcript after restarting the app. The transcript includes
messages and compact tool summaries. The runtime sends recent conversation
context to the gateway during an active session.

The control API accepts `POST /session/{id}/message` with `{"content":"..."}`
and `POST /session/{id}/cancel`. The UI reads text deltas, tool statuses and
history from `GET /sessions/{id}/chat` with `after` or `before` sequence
cursors. All three use the local control bearer credential.

## UI credential handoff

These routes require the UI control bearer credential. Runtime session
credentials cannot access them. The loopback boundary rejects browser Origin
requests and invalid Host headers.

1. Push `POST /gateway/credentials` with `{"access_token":"<fresh-user-access-token>"}`.
   Success is 204 with `Cache-Control: no-store`. The token replaces the old one
   in memory. Validation errors never echo input.
2. Poll `GET /gateway/events?after=<cursor>`. The response has `events` and `cursor`
   with a history of 100 notifications. A gateway 401 clears the rejected token
   and emits `credentials.expired` containing only sequence and session ID.
3. The desktop Rust client rotates the refresh token through SA-18 about 60
   seconds before expiry or upon `credentials.expired`, and pushes the new
   access token. The waiting model request resumes with its original normalized
   payload. A delayed 401 for an old token cannot erase a newer credential.
4. `DELETE /gateway/credentials` clears the supervisor credential and wakes
   waiting requests when the desktop account signs out.

The proxy does not persist credentials or return them in responses, events or
audits. Shutdown clears its token reference. The 300-second model deadline
bounds credential waiting.

## Limits, errors and cancellation

Requests are capped at 2 MiB before normalization. Unknown fields are dropped
and required fields validated. One request per session is allowed. The host
forces `stream: true`, uses its configured HTTPS origin, checks TLS, ignores
environment proxies and disables redirects. Connect timeout is 10 seconds.
The 300-second total deadline includes retries and credential waiting.

At most two additional attempts are made for transport failures before any
response-body byte, or empty 429/502/503/504 responses. Backoff is 100 then 200 ms.
Any body byte, including an SSE comment or JSON error, prohibits automatic
replay. JSON errors are bounded and only their boolean retry hint is used.
Other statuses, malformed streams, stream errors and premature EOF produce
fixed-code `model.error` messages. The runtime never automatically retries them.

SSE decoding follows the [WHATWG event stream rules](https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation)
for UTF-8, BOM, CR/LF/CRLF, comments and multiline data. Gateway event types and
sequence are additionally constrained by v4. Responses are capped at 2 MiB.
The runtime independently bounds aggregation and releases complete tool calls
only after a successful terminal event.

Audit data includes input/output sizes, configured alias, token counts and
latency. Prompts, responses, tool arguments and headers are excluded. Proxy logs
contain fixed event names and error codes. Stop/kill, runtime disconnect,
heartbeat loss and supervisor shutdown close the upstream HTTP stream.
Cancellation runs before Docker stop waits.

## Verification

```sh
uv run pytest supervisor/tests/test_model_proxy.py tests/schemas/test_model_stream_contract.py
cargo test --manifest-path runtime/Cargo.toml --workspace --locked
# Build the native agent first. Add .exe on Windows.
SA_AGENT_NATIVE_BINARY="$PWD/runtime/target/debug/sa-agent" uv run pytest tests/e2e/test_agent_model_proxy.py
# Linux Docker host, static musl agent, no commercial credentials required.
SA_AGENT_BINARY="$PWD/runtime/target/x86_64-unknown-linux-musl/release/sa-agent" uv run pytest tests/e2e/test_model_credentials.py -m docker
```

The native test runs the real Rust process through a supervisor and a mock
gateway over real HTTPS/SSE with a test CA and certificate verification. An echo
tool call returns its correlated result in a second model request. The test
checks upstream closure within two seconds after stop/disconnect. The Docker
test scans container environment entries, readable process environments, every
mounted directory archive and saved image layers for gateway/provider canaries.
The image scan checks plain and gzip-compressed historical layers, including
deleted files. Unsupported layer compression fails the check.
CI runs native tests on Windows/Linux and isolation tests on Linux.

Live acceptance requires deployed SA-19 provider configuration, an alias and a
valid SA-18 user access token. Repeat the echo conversation against the HTTPS
staging gateway and confirm two model turns, correlated tool results, metadata-only
audit and prompt-free logs. Mock tests do not establish live acceptance. This
change does not provision provider accounts or purchase model usage.
