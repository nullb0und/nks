# schemas — shared contract v1 (SA-7)

SA-12 adds an explicitly negotiated [runtime protocol v2](v2/README.md) for
tasks/model replies/stop. Existing v1 resources and consumers remain unchanged.

SA-16 adds [runtime protocol v3](v3/README.md) for approval-gated tool requests
and broker results, reusing the unchanged v1/v2 payload resources.

SA-59 adds the separately negotiated [executor protocol v5](v5/README.md)
for operations the supervisor has approved.

An `exec.result` from the current executor includes `preview_cuts` for both
`stdout` and `stderr`. For each stream, `preview_cut` is true when the preview
omits captured bytes. `head_tail_join_utf8_byte_offset` is the byte position
where the retained tail starts in the returned UTF-8 string (`null` if there
is no join). `capture_end_clipped` is true when the shared 10 MiB saved capture
cap discarded bytes from that stream. The aggregate `truncated` flag is true
when either stream has either flag set. Both previews share a 30,720-byte limit.

Absent metadata on the wire indicates an older executor. The supervisor also
logs a warning and discards schema-valid metadata when a join is outside the
returned string, falls inside a UTF-8 character, or the aggregate flag is
inconsistent. It passes the rest of the result through so downstream code can
treat the cut positions as unknown. Schema-invalid replies still fail protocol
validation. The supervisor and runtime ship from the same app build because
an older supervisor's closed schema rejects the new field.

These JSON Schemas are the single source of truth for the UI, supervisor,
Rust runtime/sentinel and model gateway. Payload definitions are reused by
the message envelope and audit records through `$ref`; do not maintain separate
copies in each language. The supervisor validates its runtime WebSocket against
these resources; the remaining component transports must use the same contract.

## Version and validation

Every file declares JSON Schema **draft 2020-12** and a stable `$id` under
`https://saw.example/schemas/v1/`. This is an identifier namespace, not a hosted
service. Register all schema files locally by `$id`; validation must not fetch
the placeholder URLs. Enable `date-time`, `ipv4` and `ipv6` format assertions.

Messages and persisted events require `schema_version: 1`. Bare verdict payloads
keep exactly `{id, allow}` and inherit their version from the envelope. Policy
files retain their existing `version` field and are outside SA-7's wire changes.
Reject unknown versions, message types and fields. Since v1 objects are closed,
adding a field or type requires a new contract version and an atomic consumer
update. These v1 schemas replace the initial draft skeletons; no production
consumer or persisted sessions exist to migrate. See
[ADR-0004](../docs/adr/ADR-0004-event-message-schema-v1.md).

## Envelope and payloads

`message.schema.json` requires `schema_version`, `id`, `ts`, `session`, `type`
and `payload`. IDs are opaque nonempty strings without whitespace, at most
128 characters. `ts` is an RFC 3339 timestamp with a timezone; producers should
use UTC. The envelope ID identifies this message; `verdict.payload.id` refers
to the original request ID. Authentication is transport metadata, never a JSON
field or an audit-log field. Session-token checks still happen on every message.

| Message type | Shared payload schema | Required payload fields |
| --- | --- | --- |
| `exec.request` | [exec-request](exec-request.schema.json) | `command`, `cwd` |
| `file.request` | [file-request](file-request.schema.json) | `path` |
| `file.submit` | [file-submit](file-submit.schema.json) | `path` and exactly one of `content` / `patch` |
| `host.request` | [host-request](host-request.schema.json) | `command`, `cwd` |
| `net.connect` | [net-connect](net-connect.schema.json) | `host`, `port`, `protocol` |
| `model.request` | [model-request](model-request.schema.json) | `provider`, `model`, `messages` |
| `verdict` | [verdict](verdict.schema.json) | `id`, boolean `allow` |
| `event` | [event](event.schema.json) | audit record described below |
| `heartbeat` | [heartbeat](heartbeat.schema.json) | `component`, `sequence`, `uptime_ms` |

Requests and heartbeats flow from the runtime/sentinel to the supervisor;
verdicts flow back. Completed audit events flow from the supervisor to the
trusted UI only. Never send an audit `event` to the agent: it contains policy
metadata intentionally absent from verdicts. The supervisor alone creates audit
records; a container cannot supply its own verdict, source, rule hits or hash.
Direction and peer authorization are enforced by the transport, not JSON Schema.

Execution may also carry `script` (full script text), `task_context` and a
positive integer `timeout_ms`. Host execution accepts `timeout_ms`; its environment
is supervisor controlled. Requested timeouts never override supervisor limits.
File requests may suggest `destination`; the broker validates all paths and
chooses a safe container location. Paths support Windows and POSIX syntax and
exclude NUL; schema validation does not establish path safety or containment.
Submissions carry UTF-8 replacement text (empty text is valid) or a nonempty
unified diff. Binary transfers require a future contract extension.

Network requests use a DNS name or unbracketed IP literal, a port from 1 to
65535, `tcp` / `udp`, and optional `sni`. Resolution, address normalization,
egress policy and SNI consistency remain broker responsibilities.

Model requests select `openai`, `google` or `anthropic` and contain nonempty
text-message arrays with `role` and `content`. Optional `stream` and
`parameters` are generation settings; `parameters` is the deliberate open
extension point for provider-specific options and tool definitions. The gateway
must validate its supported options and prohibit credentials, auth headers,
base URLs and routing overrides there. Provider adapters translate the shared
text representation. Assistant messages may include `tool_calls` with `id`,
`name` and object `arguments`; tool-result messages require `tool_call_id`.
Only assistants may issue calls, and only tool messages may carry a result ID.
Matching calls/results across the conversation remains an adapter responsibility.
Multimodal content and response/result channel messages are outside this story.

Heartbeats identify `agent-runtime` or `sentinel`. Each starts at sequence zero
and increments independently in a session; `uptime_ms` is nonnegative. The
supervisor tracks freshness and monotonicity per peer; schema validation only
checks one heartbeat's shape. Missing/stale peers fail closed.

## Audit records

`event.schema.json` requires `schema_version`, unique record `id`, `request_id`,
`ts`, `session`, `event_type`, `payload`, `rule_hits`, `judge`, `final_verdict`,
`source`, `latency_ms`, `prev_hash` and `hash`. `request_id` correlates with the
original envelope ID; an override creates another record for that request.
`event_type` selects one of the six request types above and validates the same
payload schema. Sensitive strings must be redacted before persistence and UI
delivery, preserving the payload's shape. Never log session/provider credentials.

In v1, `judge` is explicitly `null`, `source` is `rule` or `override`, and the
final verdict is `allow` or `deny`. Rule hits are unique rule identifiers (an
empty list represents no match); latency is a nonnegative number of milliseconds,
including fractional milliseconds. Judge decisions require a future version.
Heartbeats are liveness messages, not policy decision records.

Hashes are 64 lowercase hexadecimal characters. The first record's `prev_hash`
is 64 zeroes; subsequent records refer to the previous record's `hash`.
For an unambiguous cross-language representation, canonical JSON uses
[RFC 8785 JCS](https://www.rfc-editor.org/rfc/rfc8785):

```text
hash = hex(SHA256(hex_decode(prev_hash) || UTF8(JCS(record without hash))))
```

The canonical record includes `prev_hash`; only `hash` itself is omitted.
Producers must use valid I-JSON values and reject duplicate object keys and
nonfinite numbers when parsing. Schema validation checks hash shape; recomputing
the chain, enforcing request/session correlation and protecting the log are
responsibilities of the audit implementation. The event example has a valid
genesis digest but is not evidence of an authenticated decision.

## Shared examples and checks

[`examples/`](examples/) contains one complete envelope for each message type.
These are portable conformance fixtures for all component languages. The Python
checker provides an executable reference for local `$ref` registration and
format validation in [validate_schemas.py](../infra/scripts/validate_schemas.py).
It is development tooling, not a production service dependency.

```sh
just schema-check                  # metaschemas, all refs, every example; offline
uv run pytest tests/schemas        # valid and invalid contract cases
just py-lint                      # Python lint, formatting and typing
```

Schema checks run in CI lint and contract tests run in CI tests on Linux and
Windows. Invalid inputs must never trigger an action; runtime handling must
deny the request or close the channel without exposing policy details.

## Claude Desktop MCP contract (SA-56)

[`mcp-tools.json`](mcp-tools.json) defines the nine tools in
[ADR-0011](../docs/adr/ADR-0011-claude-desktop-mcp.md). Its
`contractVersion` is the revision of this tool catalog. MCP protocol version
negotiation happens separately at initialization.

Use the `tools` array for discovery and return successful data as
`structuredContent` matching the tool's `outputSchema`. Include the same
data as serialized JSON in a text block for clients that use text results.
Schema defaults are annotations. The caller or supervisor applies them
before dispatch. `errors.declined` and `errors.no_active_session` are
complete MCP tool results. A decline returns only its fixed text. The bridge
keeps internal policy metadata on the host.

- File paths use forward slashes. Project tools take a relative path, with
  `.` available to list the project root. Container paths are absolute under
  the roots listed for each tool. The supervisor still resolves paths safely,
  checks containment and evaluates policy before it accesses any file.
- `x-maxUtf8Bytes` limits UTF-8 bytes and `x-maxCombinedUtf8Bytes` limits the
  sum across the specified fields. The supervisor enforces these limits
  alongside JSON Schema validation. `maxLength` counts Unicode characters.
- A command returns a shell exit status from 0 to 255 on completion.
  Truncated command output keeps the head and tail inside the combined
  limit and includes a container log path. A read returns complete UTF-8
  characters from the requested byte offset. The result's `next_offset`
  counts original bytes, including bytes affected by redaction. A leading
  partial character or a limit too small for the next character is invalid.
- `open_project_file` supplies the opaque version for
  `propose_project_change`. The caller supplies exactly one replacement
  source and uses the returned version for subsequent changes. The
  supervisor applies the SA-29 conflict and content checks to both sources.
- `list_project` returns up to 2,000 names and kinds after SA-28 policy filtering.
  `open_project_file` returns `size`, `binary`, and `truncated` alongside the
  container path and version. Text is redacted and limited to 256 KiB of UTF-8.
  Binary results omit `content`. A successful proposal returns the new version
  and line counts. Its full diff is available through the local audit feed.
- `get_report_data` addresses a stopped session using its single-use code,
  independent of any active session. Codes expire after ten minutes. Wrong,
  expired, and used codes yield `errors.declined`. The result exposes only a
  redacted summary. If a bounded listing or report is shortened, its
  `truncated` field is true.

Generate the supervisor's Python `TypedDict` shapes from the catalog.
These types describe fields, while the schemas define runtime validation.
The conformance fixtures load the catalog directly and exercise the extra
byte limits offline.

```sh
uv run python infra/scripts/generate_mcp_types.py
uv run python infra/scripts/generate_mcp_types.py --check
uv run pytest tests/schemas/test_mcp_contract.py
```
