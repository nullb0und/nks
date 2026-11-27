# SA-11 / SA-12 managed agent runtime v0

`sa-agent` is a static Linux x86-64 binary injected into an existing image. It
needs no shell, Python, dynamic loader or package installation in the guest.
SA-16 registers shell, file-request/submit, host-request and HTTP tools alongside
`echo`. Shell execution additionally requires `/bin/sh` in the selected image;
agent startup and the channel do not. See [tool behavior and limits](../docs/runbooks/sa16-runtime-tools.md).

| Crate | Responsibility |
| --- | --- |
| `sa-protocol` (`crates/protocol`) | Build-time Rust bindings from shared schemas, strict bounded JSON and offline runtime validation |
| `sa-channel` (`crates/channel`) | WebSocket upgrade authentication, heartbeat/ack, correlation, timeout and reconnect ownership |
| `sa-agent-core` (`crates/agent-core`) | Task/model/tool loop, stop cancellation and 50-turn limit; mock-channel unit tests |
| `sa-tools` (`crates/tools`) | Shared tool schemas, approval-gated shell/HTTP and brokered file/host operations |
| `sa-agent` (`crates/agent`) | Process entrypoint, configuration, signals and structured stdout logs |

The original `agent-runtime`, `launcher` and `sentinel` skeleton crates remain
for compatibility with existing stories; the runnable v0 entrypoint is
`sa-agent`. No shipped code imports `spikes/`.

## Build and check

On Linux with Rust stable, `musl-tools`, `binutils`, `uv` and Docker available:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --manifest-path runtime/Cargo.toml --locked --release \
  --target x86_64-unknown-linux-musl -p sa-agent
uv run python infra/scripts/check_runtime_artifact.py \
  runtime/target/x86_64-unknown-linux-musl/release/sa-agent
```

The checker requires x86-64 ELF, size **below 15,000,000 bytes**, no ELF
interpreter/shared-library dependency and static `ldd` output. Depending on
the linker/libc, `ldd` reports either `not a dynamic executable` or
`statically linked`; both are accepted only with the ELF checks. CI uploads
the binary, its SHA-256 and size in `sa-agent-x86_64-unknown-linux-musl`.
Artifact downloads may lose executable permission: run `chmod +x sa-agent`
before mounting it. Release builds strip symbols and enable thin LTO.

```sh
cargo test --manifest-path runtime/Cargo.toml --workspace --locked
cargo clippy --manifest-path runtime/Cargo.toml --workspace --all-targets -- -D warnings
uv run python infra/scripts/validate_schemas.py
SA_AGENT_BINARY="$PWD/runtime/target/x86_64-unknown-linux-musl/release/sa-agent" \
  uv run pytest tests/e2e/test_agent_native.py
SA_AGENT_BINARY="$PWD/runtime/target/x86_64-unknown-linux-musl/release/sa-agent" \
  uv run pytest tests/e2e/test_agent_container.py -m docker
```

The native process tests also support a native Windows debug build. The new
[workflow](../.github/workflows/runtime.yml) runs those on Ubuntu and Windows;
the existing CI retains workspace lint/unit tests. Local default pytest runs
explicitly skip process tests if `SA_AGENT_BINARY` is unset. The dedicated CI
sets it and checks Docker before the image matrix so an absent daemon fails.

## Configuration and injection contract

Default paths are `/run/sa/config.json` and `/run/sa/token`. Example config:

```json
{
  "session": "SESSION_ID_FROM_SUPERVISOR",
  "channel_url": "ws://host.docker.internal:51234/sessions/SESSION_ID_FROM_SUPERVISOR/ws"
}
```

The session ID must match the started supervisor session. The token file holds
only that session's runtime token from the authenticated creation response,
with an optional trailing newline. It is not the supervisor control token or a
provider key. Tokens are accepted only as URL-safe ASCII, 32–256 characters.
Missing/invalid files cause a structured, non-secret error and exit code 2.
Configuration is bounded, rejects unknown fields, URL userinfo, query strings,
fragments and non-`ws` URLs. This local channel is not a public Internet endpoint.

For a native Linux Unix channel, add an absolute `socket_path`, e.g.
`/run/sa/channel.sock`; the `channel_url` still supplies the upgrade path/host.
The supervisor must be launched with an appropriate UDS server configuration.
The production manager selects this transport with `network="none"` on Linux.
The recorded local five-image run uses Windows Docker Desktop TCP; Linux CI
runs the same manager against a mounted Unix socket. A real Unix-socket
transport test also runs in the native Linux Rust suite.

SA-11's launch contract is:

- Mount a dedicated directory containing only `agent` read-only at
  `/opt/sa/runtime`, executable by UID 10001.
- Mount the two session files read-only at their fixed paths, readable by the
  agent, in a protected per-session directory. Never put the token in argv,
  environment variables, image layers or the URL.
- Override the entrypoint using exec form
  `['/opt/sa/runtime/agent', '--config', '/run/sa/config.json']`, with no inherited
  image command. No `sh -c`, install command or guest tooling is required.
- Preserve non-root, dropped capabilities, `no-new-privileges`, a **writable
  root filesystem by default**, and resource limits. `read_only` is an explicit
  config switch; the original SA-2 harness retains its read-only profile.
  Configure the selected platform channel/network boundary
  according to [ADR-0006](../docs/adr/ADR-0006-container-host-channel.md).

The production [Docker manager](../supervisor/src/supervisor/docker_mgr.py)
and supervisor session API now implement this launch contract. The five-image
matrix launches through them, rather than through a test-only container
launcher. Host network/PID/IPC and Docker socket mounts are prohibited. On
Windows, bridge networking still needs SA-30/31 egress enforcement before it
can support a sandbox security claim. See the
[lifecycle guide](../docs/runbooks/docker-lifecycle.md).

`--config-dir DIRECTORY` overrides the fixed directory for native integration
tests/development only. `--config FILE` selects the mounted config, and its
sibling `token` is always used. Neither option accepts a token directly.
SIGINT/SIGTERM and `session.stop` cancel pending work.

## Executor v5 command results

The executor always includes `preview_cuts` in `exec.result`. For `stdout`
and `stderr`, `preview_cut` reports omitted captured bytes and
`head_tail_join_utf8_byte_offset` locates the retained tail in the final
returned UTF-8 string. The executor measures the offset after lossy decoding
and trimming. A `null` offset means there is no head/tail join.
`capture_end_clipped` reports bytes discarded from that stream by the shared
10 MiB capture cap. The aggregate `truncated` is true when either stream has
either flag set. The combined preview limit is 30,720 bytes.

Absent metadata on the wire indicates an older executor. If metadata passes
schema validation but its join offset or aggregate flag is inconsistent, the
supervisor logs a warning and forwards the result without the metadata. Cut
positions are then unknown. The supervisor and runtime ship from the same app
build, so the updated supervisor accepts the field when the executor emits it.
[Executor contract](../schemas/README.md)

## Channel and loop behavior

The client upgrades `/sessions/{id}/ws` with `Authorization: Bearer <token>`
and requires `Sec-WebSocket-Protocol: sa.runtime.v4`. No token appears in a
JSON message. Version/session/format/schema/direction errors fail closed.
The [v4 contract](../schemas/v4/README.md) is negotiated explicitly; legacy
v1/v2/v3 clients retain their existing contracts and default-deny behavior.

Heartbeats start at sequence zero and continue every two seconds independently
of model requests. The supervisor acknowledges them and exposes authenticated
`GET /sessions/{id}/runtime` counts, never token/prompt content. A validated
incoming message renews channel liveness; a handshake, successful TCP write or
WebSocket ping alone does not. A silent, half-open or repeatedly reconnecting
peer therefore cannot extend the ten-second monotonic deadline indefinitely.

Reconnect attempts and handshakes fit within that original deadline. Requests
are correlated by payload `id` with five-second tool deadlines and a 305-second
model deadline. Unknown
reply IDs cannot satisfy another caller. Requests with an uncertain outcome
are never replayed. A normal close/explicit stop ends cleanly; authentication,
protocol or liveness failures stop the process without executing more tools.

A task starts up to 50 model turns. Returned tool calls run through the registry;
results preserve `tool_call_id` in the next normalized model request. Unknown
tools/invalid arguments yield `tool_refused`; repeated call IDs fail closed.
No tool calls means final answer and process exit. Stop interrupts task/model
waits and tool futures. Logs contain only fixed event names and component,
never tokens, full prompts, model responses or tool output. Exit codes: 0 final
answer/stop, 1 channel/protocol failure, 2 config/usage error, 3 turn limit.

## Opt-in supervisor mock

```sh
mkdir -p .tools/runtime
cp runtime/target/x86_64-unknown-linux-musl/release/sa-agent .tools/runtime/agent
chmod +x .tools/runtime/agent
uv run saw-supervisor --runtime-mock --runtime-dir .tools/runtime --state-dir .tools/sessions
```

The supervisor provisions the files/mounts and creates the container when the
authenticated control client creates a session. `POST /sessions` accepts optional
`image`, `fresh`, `read_only` and `mem_limit` fields; defaults are Ubuntu 24.04,
fresh mode, writable root and 2 GiB memory. Start it through
`POST /sessions/{id}/start`. After runtime connection, submit
`POST /sessions/{id}/task` with body `{"content":"Echo hello"}` and the control
credential. Only one task per connection is accepted. The fixture returns a
canned `echo` call, validates result correlation and then a final answer. It
never invokes a provider, executes tools on the host or reads provider keys.
The supervisor enables the real host model proxy when `SAW_MODEL_GATEWAY_URL`
is configured. See the [SA-24 runbook](../docs/runbooks/model-proxy.md) for model
alias selection, in-memory user credentials, streaming and cancellation.
Without a gateway configuration or the test mock, tasks remain disabled.

## Recorded validation

See [SA-12 validation](../docs/runbooks/sa12-runtime-validation.md) for measured
results and remaining scope boundaries.
