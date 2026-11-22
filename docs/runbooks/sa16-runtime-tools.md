# Agent runtime tools and channel client (SA-16)

The production `sa-agent` registry contains `echo` plus five channel-backed
tools. `Registry::default()` remains an unconnected echo-only registry for
isolated loop tests; the executable uses `Registry::with_channel` with its real
authenticated client. Tool parameter schemas are inlined from the shared
resources during the Rust build and validated before sending requests.

| Tool | Arguments | Channel request | After allow |
| --- | --- | --- | --- |
| `shell` | `command`, absolute `cwd`; optional `timeout_ms`, `script`, `task_context` | `exec.request` | Run the exact command through `/bin/sh -c` in the container |
| `file_request` | Host `path`, optional container `destination` | `file.request` | Wait for the broker's result |
| `file_submit` | Host `path` and exactly one of `content` or `patch` | `file.submit` | Wait for the broker's result |
| `host_request` | `command`, `cwd`, optional `timeout_ms` | `host.request` | Wait for the broker's result |
| `http` | `url`; optional `method`, `headers`, `body`, `timeout_ms` | `net.connect` | Send the HTTP(S) request to the approved host/port |

Shell/file/host payloads reuse SA-7 definitions. `script` and `task_context`
are review context; they do not replace or append to `command`. File and host
tools never read/write host paths or spawn host commands from the runtime.
The broker returns data only after its allow verdict; a verdict by itself does
not imply a copy, write or command result. See the
[v3 wire contract](../../schemas/v3/README.md).

## Approval and cancellation

Every action requires an explicit correlated true verdict. Deny, malformed
replies, wrong IDs/sessions, deadline expiry, failed authentication and lost
channels cannot authorize execution. Shell and HTTP have no filesystem,
process, DNS or socket effects before approval. File/host operations remain
entirely on the supervisor side. The model loop reports failures with the
existing `tool_refused` result and preserves each model `tool_call_id`.

Stop and connection loss cancel tool futures. Shell uses a private POSIX
process group with kill-on-drop; timeout/cancellation kills ordinary shell
descendants as well as the direct child. A process that deliberately detaches
still requires the owning container's lifecycle and syscall enforcement.
This is not a replacement for the sentinel or container isolation.

## Execution limits

Shell is a Linux-container tool and requires `/bin/sh` in the selected image.
Native Windows runtime tests refuse an allowed shell call instead of turning
it into a Windows host command. Distroless can still run the agent and other
tools; invoking shell there fails without installing guest dependencies.
Stdout/stderr are captured concurrently, limited to 64 KiB each and returned
with exit code and separate truncation flags. They are never inherited by the
runtime's log stream. Non-UTF-8 bytes are decoded with replacement characters.

HTTP permits `http`/`https`, the documented method enum, and explicit headers
and body. It rejects URL credentials/fragments and headers that override the
approved authority, proxy routing or message framing. Standalone calls ignore
environment proxies. Managed proxy launches opt in through
`SA_MANAGED_EGRESS_PROXY=1` and an explicit numeric IPv4 `HTTP_PROXY` URL. They
still require an approved `net.connect` before any socket opens. The tool
does not follow redirects. A redirected destination requires a fresh tool
call and decision. HTTPS includes SNI in `net.connect` and verifies TLS with
bundled trust roots. Responses contain numeric `status`, text `body` and
`truncated`; the body is limited to 64 KiB. HTTP error status codes are returned
as responses rather than hidden as transport failures.

Local execution defaults to 30 seconds; explicit `timeout_ms` must be between
1 and 120,000. These limits do not extend the channel's five-second approval /
broker-result deadline. Input is bounded by the shared schemas and a 768 KiB
tool-argument budget; the channel frame and model-history limits still apply.
HTTP request headers are limited to 16 KiB in total. Errors are fixed enum
values and never include tokens, URL credentials or HTTP-client diagnostics.

## Integration and checks

The new client explicitly negotiates `sa.runtime.v3`. The supervisor responds
using the negotiated version for task, model reply, heartbeat, denial and stop.
Existing v1/v2 clients retain their previous dispatch. No shared v1/v2 JSON
schema was edited. Host file/command broker implementations, policy allows,
gateway/provider integration and egress enforcement remain their own stories;
the production supervisor currently denies tool actions. HTTP is still subject
to the container's network boundary; this tool is not an egress proxy.

```sh
cargo test --manifest-path runtime/Cargo.toml --workspace --locked
cargo clippy --manifest-path runtime/Cargo.toml --workspace --all-targets -- -D warnings
uv run python infra/scripts/validate_schemas.py
SA_AGENT_BINARY="$PWD/runtime/target/debug/sa-agent" \
  uv run pytest tests/e2e/test_agent_native.py tests/e2e/test_agent_tools.py
```

Tests cover matching requests for every tool, allow/deny and channel errors,
broker result ordering/correlation, output bounds, no effects before approval,
redirect refusal, timeout and cancellation. Native process tests exercise the
real model/tool loop and authenticated WebSocket on Linux and Windows, and
check that prompts, tokens and tool output are absent from process logs.
The existing musl artifact size/static-linkage checks and catalog-container
matrix continue to exercise the executable; CI runs the native tool tests too.
