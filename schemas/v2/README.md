# Runtime protocol v2 (SA-12)

Negotiate `sa.runtime.v2` during WebSocket upgrade. Its envelope has
`schema_version: 2` and the same ID/timestamp/session conventions as
[v1](../README.md). V1 is unchanged. V1 model requests, heartbeat and bare
verdict payload schemas are reused by their stable IDs, not duplicated.
Authentication remains an upgrade header, never part of the envelope.

| Type | Direction | Meaning |
| --- | --- | --- |
| `task` | Supervisor → agent | Bounded task content; one task per v0 connection |
| `model.request` | Agent → supervisor | Existing normalized text/tool history |
| `model.response` | Supervisor → agent | `id` references request envelope ID, text `content`, up to 16 `tool_calls` |
| `verdict` | Supervisor → agent | Existing `{id, allow}`; default model denial is `allow:false` |
| `heartbeat` | Agent → supervisor, then acknowledgement | Agent sequence and uptime; server echoes payload in a new envelope |
| `session.stop` | Supervisor → agent | Empty payload; cancels all pending runtime work |

IDs in responses correlate to requests, not the response envelope's own ID.
Wrong session/version/direction, unknown fields, malformed JSON and duplicate
keys are rejected. Cross-session or stale replies never authorize a different
request. The runtime accepts frames up to 1 MiB, bounded task/final text and a
bounded turn/history budget. A normal WebSocket close also stops work.

The supervisor's mock is opt-in and returns only canned echo calls. New v2
message types do not authorize v1 callers to send/receive them. Provider
continuation handles, multimodal content, streaming and real gateway responses
are not specified by this v0 contract; SA-19/24 must version those additions
and update consumers together, as required by ADR-0004/0009.

`sa-protocol/build.rs` generates Rust payload bindings with Typify on each
build. It inlines local references for generation only and leaves conditional
requirements to the unchanged schema validator. Both the Rust receiver and
Python supervisor validate against these same resources, offline. Generated
Rust source lives in Cargo's `OUT_DIR`, not a second maintained schema copy.
The supervisor wheel/sdist includes v1 and v2 schemas recursively.

Examples in [examples/](examples/) are validated with all references and format
assertions by `uv run python infra/scripts/validate_schemas.py`. Python and Rust
tests cover rejection boundaries; native process tests cover the real wire.
