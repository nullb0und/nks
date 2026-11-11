# Runtime streaming contract v4 (SA-24)

Negotiate `sa.runtime.v4`. Envelopes have `schema_version: 4`. Versions 1, 2 and 3
retain their original schemas and negotiation. New types are sent only to v4 clients.
The v4 frame limit is 2 MiB plus 4096 bytes of envelope overhead. The normalized
model payload itself is limited to 2 MiB. Other versions keep 1 MiB.

| Message | Direction | Payload |
| --- | --- | --- |
| `task` | Supervisor to runtime | Existing `content`, optional host-selected `provider` and `model` |
| `model.request` | Runtime to supervisor | Existing SA-7 normalized text and tool history |
| `model.event` | Supervisor to runtime | `{id, event}`, where `id` is the request envelope ID |
| `model.error` | Supervisor to runtime | `{id, code, retryable}`, terminal for that request |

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

Examples validate offline in Python and Rust. See
[the proxy runbook](../../docs/runbooks/model-proxy.md) for host configuration.
