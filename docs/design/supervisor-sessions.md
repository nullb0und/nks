# Supervisor API and session lifecycle (SA-9 / SA-10)

Run the single-worker service from the workspace:

```sh
uv sync --locked
uv run saw-supervisor
# Equivalent: uv run python -m supervisor
# Optional fixed development port: uv run saw-supervisor --port 8765
```

The service binds IPv4 loopback only. It binds its socket once, using an
OS-assigned free port by default, and passes that same socket to Uvicorn.
After startup, stdout emits one `READY` line containing JSON `port` and `token`
fields. The token is a random 256-bit control credential for the trusted UI or
local API client; keep this bootstrap output private. Logs go to stderr and
HTTP access logging is disabled. Shutdown uses the normal process signal.

## HTTP API

All `/sessions` endpoints require `Authorization: Bearer <control-token>`.
Credentials never belong in URLs. Missing/wrong credentials return `401`.
There is no cross-origin browser access enabled.

| Method | Path | Result |
| --- | --- | --- |
| GET | `/health` | `204`, no body; process readiness only |
| POST | `/sessions` | `201`, creates the sole session in `created` |
| GET | `/sessions` | Session snapshots, including stopped sessions |
| GET | `/sessions/{id}` | One snapshot, or `404` |
| POST | `/sessions/{id}/start` | Moves `created` to `running` |
| POST | `/sessions/{id}/pause` | Moves `running` to `paused` |
| POST | `/sessions/{id}/resume` | Moves `paused` to `running` |
| POST | `/sessions/{id}/stop` | Moves any state to `stopped`; closes runtime channels |

Creation takes no configuration body. A snapshot contains `id`, `state`,
`created_at` and `updated_at`; IDs are UUIDs and timestamps use UTC.
Only the creation response also includes `runtime_token`. It is a separate
random 256-bit credential for that session's runtime, never a control credential.
SA-10 also returns `runtime_port`, bound to `127.0.0.1` using port zero. The
open socket is handed to Uvicorn without releasing and rebinding it. A port is
never reused within the supervisor process. Each session owns its listener from
creation until stop, kill, failed container start or application shutdown.
Failed creation closes the socket, revokes the credential and releases the slot.
The runtime port exposes only its own session WebSocket, with no HTTP control API.
Creation responses use `Cache-Control: no-store`; reads, history and transition
responses never disclose the runtime token or port.

Tokens are base64url-encoded `secrets.token_bytes(32)`. The session manager
retains only their SHA-256 digests and checks them with `hmac.compare_digest`.
Container delivery uses a private host file, never an environment variable;
see the [Docker lifecycle contract](../runbooks/docker-lifecycle.md).

## State transitions

There are exactly four states:

| Current state | start | pause | resume | stop |
| --- | --- | --- | --- | --- |
| `created` | `running` | `409` | `409` | `stopped` |
| `running` | `running` | `paused` | `running` | `stopped` |
| `paused` | `409` | `paused` | `running` | `stopped` |
| `stopped` | `409` | `409` | `409` | `stopped` |

Repeated operations already at their target state are idempotent and preserve
the timestamps. A stopped session cannot restart; create a new one instead.
Invalid transitions do not change the session. Unknown IDs return `404` and
malformed UUIDs return `422`.

Creation reserves the only slot immediately. `created`, `running` and `paused`
all prevent another creation with `409`, including concurrent HTTP calls.
Stop releases the slot and revokes the runtime credential. Stopping a historical
session again cannot release a newer session's slot. Application shutdown stops
the live session, revokes its credential and closes channels.

The manager stores immutable snapshots in memory, protected by a lock. History
lasts only for this process lifetime; it is not the durable audit log. Run one
supervisor process with one worker, as the supplied entry point does. Multiple
workers/processes would each have their own manager and are unsupported. The
desktop's single-instance ownership remains separate from this session invariant.

## Runtime WebSocket and SA-7

Connect a non-browser runtime to
`ws://127.0.0.1:<runtime_port>/sessions/{id}/ws` with an
`Authorization: Bearer <runtime-token>` handshake header. Only `running` and
`paused` sessions accept connections. The credential is scoped to the connection
and rechecked against current session state before each message is handled.
Query-string credentials, browser Origins, unknown/stopped sessions and control
credentials are rejected. The runtime credential cannot use the control API.
Exactly one runtime connection is allowed per session, across both protocol
versions and transports. A second connection with the same token is rejected.
Any `Origin`, duplicate authorization/Host header, unexpected Host or query
string is rejected. HTTP control routes also reject Origins and unexpected Hosts.

Every authentication rejection is logged without headers, URLs, tokens or
payloads. Five failed runtime handshakes lock that session's credential and emit
one `auth.failed` event with reason `attempt_limit`; create a new session to
recover. Runtime heartbeats are expected every two seconds. Five seconds without
a validated heartbeat closes the connection and emits `connection.dead` with
reason `heartbeat_timeout`. Other messages do not renew the deadline. Neither
event performs container termination here; SA-34 owns that reaction. An optional
`create_app(on_channel_event=...)` callback receives `(kind, session_uuid, reason)`;
structured log records also carry these fields. Subscriber failure cannot bypass
authentication or prevent closure.

Frames are UTF-8 JSON text matching the existing
[SA-7 message schema](../../schemas/message.schema.json). Their `session` must
equal the URL's session ID. The supervisor registers the shared schemas locally,
including date/time and IP format validation; it never retrieves schema URLs.
Wheel and source builds bundle these exact source resources rather than defining
another wire contract.

The channel accepts the six SA-7 request types and heartbeat. It rejects incoming
verdict/audit messages, unknown fields/types/versions, malformed or duplicate-key
JSON, nonfinite numbers, binary frames and frames over 1 MiB. Schema/protocol
errors close with code `1008` without a reason; the WebSocket transport may close
oversized frames with `1009`. Stop closes existing channels with
code `1000`; old tokens cannot connect again or authenticate a new session.

SA-9 has no policy/broker execution yet: every valid action request returns a
schema-valid `verdict` envelope whose payload is exactly
`{"id": "<request-id>", "allow": false}`. This also holds while paused. Heartbeats
are accepted without an application reply on v1. Runtime v2 sends heartbeat
acknowledgements and uses the opt-in mock described in the runtime guide.
The control-port WebSocket remains compatible with existing local clients;
new clients use the per-session port. Managed Docker launches use the selected
[ADR-0006 adapter](../adr/ADR-0006-container-host-channel.md): a fresh per-session
Unix socket on native Linux, or the loopback TCP port on Windows Desktop. Unix
socket files are removed on stop and each new container mounts a new inode.
Policy evaluation, durable audit persistence and UI wiring remain separate work. The SA-6 UI
continues to use its isolated spike protocol; shipped supervisor code imports
nothing from `spikes/`.

## Verification

```sh
uv run pytest supervisor/tests
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run python infra/scripts/validate_schemas.py
uv build --project supervisor
```

Tests cover the transition matrix, competing creation calls, reservation in
each live state, shutdown, credential separation/revocation, live WebSocket
closure, shared request/response validation and rejection boundaries.
The process smoke test also starts the real Uvicorn listener, exercises the API
and runtime socket over loopback, and checks that stdout contains only READY.
SA-10 tests additionally exercise 20 sequential distinct ports, exclusive
allocation, real TCP authentication, Host/Origin rejection, the five-attempt
limit, heartbeat expiry, private credential files and failure cleanup.

For a LAN negative check, run a temporary control listener on the supervisor
machine's LAN interface, then run this from another machine:

```sh
python infra/scripts/check_loopback.py --host <supervisor-LAN-IP> \
  --port <runtime_port> --control-port <temporary-LAN-control-port>
```

The script requires the control port to be reachable and the runtime port to be
unreachable. An unreachable control is inconclusive, preventing firewall or
routing failures from being mistaken for proof of loopback isolation. It changes
no firewall rules and accepts no credentials.
