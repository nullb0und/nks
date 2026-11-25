# Runtime streaming contract v4 (SA-24)

Negotiate `sa.runtime.v4`. Envelopes have `schema_version: 4`. Versions 1 and 2
retain their original schemas and negotiation. Streaming model events are sent
only to v4 clients.
The v4 frame limit is 2 MiB plus 4096 bytes of envelope overhead. The normalized
model payload itself is limited to 2 MiB. Other versions keep 1 MiB.

| Message | Direction | Payload |
| --- | --- | --- |
| `task` | Supervisor to runtime | Existing `content`, optional host-selected `provider` and `model` |
| `model.request` | Runtime to supervisor | Existing SA-7 normalized text and tool history |
| `model.event` | Supervisor to runtime | `{id, event}`, where `id` is the request envelope ID |
| `model.error` | Supervisor to runtime | `{id, code, retryable}`, terminal for that request |

The v3 and v4 broker contracts use `file.submit {path, container_path, base_hash}`
and `file.delete {path, base_hash}`. A submit uses a workspace path instead of
inline content. A null base hash requests creation of a new project file.
Authorization and hash requirements are described in the
[project file broker runbook](../../docs/runbooks/project-file-broker.md).

The supervisor drops unknown request fields before shared-schema validation.
Arbitrary JSON inside tool arguments and input schemas remains data. Generation
parameters are `max_tokens`, `temperature`, `stop` and `tools`. Tool definitions
use `name`, optional `description`, and `input_schema`. Request fields cannot
select HTTP headers, credentials or routing. The host chooses the model alias
and requires that same alias on subsequent requests.

`gateway-event.schema.json` describes the SA-19 SSE objects. Each `model.event`
carries one complete validated object. Order is `message_start`, text/tool
deltas, completed tool calls, `usage`, then `message_stop`. Tool deltas identify
their block index, stable ID and name. Completed arguments must equal the
concatenated JSON deltas. Partial, duplicate, conflicting and truncated calls
fail closed. The runtime waits for a successful terminal event before releasing
any tool call to its existing registry and policy channel. A turn allows at most
16 calls and 2 MiB of response data.

Errors carry fixed host-selected codes and a retryability hint. Provider error
messages and HTTP bodies are excluded. Premature EOF is an error. `max_tokens`
is incomplete and never executes tools. `model.response` remains for the opt-in
supervisor echo fixture and the runtime's internal aggregated result.

One model request may be in flight per session, including credential waiting.
A competing request receives `request_in_flight`. The 300-second host deadline
includes refresh waiting and retries. The runtime allows 305 seconds to receive
the host terminal. Heartbeats remain independent. Stop, disconnect, heartbeat
loss and shutdown close upstream work. Reconnection never replays requests.

## Interactive chat (SA-25)

An interactive runtime offers `sa.runtime.v4.chat` before `sa.runtime.v4`.
The chat subprotocol uses the same v4 envelopes and adds these messages.

| Message | Direction | Payload |
| --- | --- | --- |
| `user.message` | Supervisor to runtime | The same `content`, `provider` and `model` as a task. Its envelope ID identifies the turn. |
| `turn.cancel` | Supervisor to runtime | `{id}` for the active turn. Cancel its model and tool work and keep listening for the next turn. |
| `turn.tool` | Runtime to supervisor | `{id, call_id, status}` for a tool call already announced in the model stream. |
| `turn.finished` | Runtime to supervisor | `{id, status}` where status is `completed`, `cancelled`, `failed` or `turn_limit`. |

The supervisor allows one turn at a time. It closes the upstream model
request on cancellation and ignores late deltas. A finished turn frees the
session for another message. The plain v4 subprotocol keeps the original
one-shot task behavior.

Examples validate offline in Python and Rust. See
[the proxy runbook](../../docs/runbooks/model-proxy.md) for host configuration.
