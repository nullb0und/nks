# Runtime tool protocol v3 (SA-16)

Negotiate `sa.runtime.v3` in the authenticated WebSocket upgrade and use
`schema_version: 3`. There is no silent downgrade. The supervisor still accepts
explicit v2 and legacy v1 clients under their existing contracts; those schemas
are unchanged. V3 reuses v2 task/model-response/stop and v1 request, heartbeat
and bare-verdict payloads by their stable IDs.

In addition to the six v2 message types, v3 accepts agent-originated
`exec.request`, `file.request`, `file.list`, `file.submit`, `file.delete`, `host.request` and `net.connect`.
The new supervisor-originated `tool.response` has exactly `id` and object
`result`; its ID references the original request, not a verdict envelope.
HTTP tool arguments have a separate shared schema; the channel receives the
derived `net.connect` payload, not an unversioned HTTP message.

| Request | Completion |
| --- | --- |
| `exec.request` | Correlated `verdict`; only true permits local container shell execution |
| `net.connect` | Correlated `verdict`; only true permits an HTTP connection to that destination |
| `file.request`, `file.list`, `file.submit`, `file.delete`, `host.request` | Correlated true `verdict`, then correlated `tool.response` with the broker result |

False verdicts fail immediately. A broker result before allow is a protocol
failure; allow without a result is not success. The existing five-second
response deadline covers the whole broker transaction and is not extended by
allow. Unknown/expired response IDs cannot satisfy another request. Requests
are sent once and never replayed after uncertain delivery or disconnect.
Cancellation/stop terminates pending work and no partial broker response is
returned as a completed result. Client requests are validated before queueing.

The broker's `result` object is deliberately extensible for file contents,
grant locations and command output; credentials and policy explanations do not
belong there. Errors exposed to the model remain `tool_refused`. The file read broker
accepts a project-relative `path` and returns `{ "path": "/host/<path>" }`.
`file.list` accepts `.` for the project root and returns `entries` with `name`
and `type` (`file` or `directory`) for each visible entry. File write and host
execution remain separate brokers. The runtime uses the returned container path
to access the read-only copy.

Strict JSON, session/direction checks, 1 MiB frame limits, header-only auth,
heartbeats and stop semantics follow v2. Shared [examples](examples/) are
validated offline by Python and Rust. Runtime behavior, resource limits and
tests are described in [the tool guide](../../docs/runbooks/sa16-runtime-tools.md).
