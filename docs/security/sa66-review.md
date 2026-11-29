# SA-66 security review

Reviewed on 2026-11-29 against the SA-57 through SA-65 implementation and the
SA-66 changes. The primary developer reviewed the integration. At the user's
request, an independent subagent filled the Dev A review role. This record
describes a code review with automated checks. A one-hour human review session
is not asserted.

## Accepted same-user trust boundary

The MCP discovery file is a local bearer credential. Any program running as the
signed-in OS user can read endpoint.json and call the tools with the same
authority as Claude Desktop. SAW accepts this boundary. Each admitted call is
still session-bound, policy-checked and audited. MCP client names are supplied
by the client and identify reported client type, not an authenticated program.

The separate control token protects session administration, report-code issue
and gateway credentials. Possession of the MCP token does not authorize those
routes. POSIX discovery mode is 0600 beneath a 0700 directory. Windows uses the
existing user-only ACL. The boundary excludes protection from other software
already running as the same OS user or an administrator.

## Findings

| ID | Severity | Finding and disposition |
| --- | --- | --- |
| SA66-01 | P1 | PEM private-key blocks could leave through read_file, command previews, task summaries and reports. Fixed in the shared secret filter, including incomplete BEGIN blocks and orphan END preview tails. Offset mapping is preserved. |
| SA66-02 | P2 | Secret-bearing filenames could leave through list_project and open_project_file metadata. The broker now omits those names and declines matching request paths. |
| SA66-03 | P1 | Credential userinfo in common HTTP/database URLs and GitLab PAT formats was absent from the shared text filter. Added recognized-format redaction and regression cases. |
| SA66-04 | P2 | Current Windows Store Claude uses LocalAppData/Claude-Data/claude_pzs8sxrjxfjjc. The wizard selected the older package profile. Added current-profile detection before the legacy fallback and a filesystem regression test. |
| SA66-05 | P2, Sprint 6 | A permitted workspace script can change after supervisor inspection and before the executor reopens its path. The inspected bytes are not pinned to execution. Bind execution to the inspected hash or descriptor and add a deterministic concurrent write/scan/execute regression. |
| SA66-06 | P2 | An allowed project operation could persist allow=true with decision=declined, and reports counted both its verdict and completion, doubling actions and diff statistics. Fixed verdict synchronization across success/failure paths and report precedence by request ID/tool. Legacy and incomplete records remain visible. Real broker roundtrip, failure and paginated report regressions pass. |
| SA66-07 | P2, Sprint 6 | Default WSL polling missed policy changes in four real reload tests, leaving the prior snapshot/cache authoritative. Native-backend diagnostics passed those four tests. Add content-aware polling or digest reconciliation and deterministic same-second allow-to-deny regression coverage. |

SA66-05 is evident in RequestHandler.handle_mcp_command, between script
collection and durable command authorization, and in the runtime command
launcher, which receives a script path. This review did not execute a
real-runtime exploit. Script scanning therefore provides a content check of
the collected snapshot, with the recorded race remaining.

SA66-07 was observed under UID 1001 with WSL auto-polling enabled and the
unchanged policy watcher from main. Upstream notify stores polling mtime in
whole seconds; content comparison is disabled by default. Watchfiles uses
that default. This supports a same-second missed-edit explanation, an
inference from source and the backend comparison. A watcher-readiness race
was not established. See [notify PollWatcher](https://raw.githubusercontent.com/notify-rs/notify/notify-8.0.0/notify/src/poll.rs),
[notify configuration](https://raw.githubusercontent.com/notify-rs/notify/notify-8.0.0/notify/src/config.rs)
and [watchfiles RustNotify](https://raw.githubusercontent.com/samuelcolvin/watchfiles/v1.3.0/src/lib.rs).

Without a detected change, ReloadService does not replace the active policy
or flush the egress admission cache. A tightening can therefore leave previous
permissions active until a detectable edit or a new session. No bypass of the
non-removable floor was demonstrated. The diagnostic backend override is not
a product fix, and no watcher code or dependency was changed in this PR.

## Residual limits and follow-up

Redaction recognizes documented credential patterns. Arbitrary unmarked,
encoded, fragmented or previously unknown credentials can evade pattern
recognition. Sprint 6 should add corpus coverage for additional provider
formats, encoding/fragment boundaries and credential URLs without weakening
the current broker's deny-on-secret behavior. The test fixtures contain inert
synthetic strings and a public AWS documentation example.

Saved executor stdout and stderr remain raw local files by design. Their MCP
read_file projection and command previews are redacted before being returned
to a client. Approved project diffs remain local and the MCP proposal result
contains version and line counts.

## Evidence

- The MCP SDK end-to-end suite checks the dedicated bearer against control
  routes, discovery permissions, exact declines, all tool outputs, redaction,
  parallel calls, cancellation, supervisor restart and a write-back conflict.
- Focused tests in test_sa66_secret_projection.py and
  test_sa66_project_metadata.py exercise PEM boundaries, offsets, capture
  clipping, credential URLs and project metadata.
- Existing bridge tests exercise the Windows ACL and token rotation.
- The flag-off subprocess test starts with an invalid gateway URL and proves
  the supervisor still initializes and rejects a credential push.
- Existing App flag tests and Rust code review confirm skipped account
  restoration and monitoring when model_gateway is disabled.

The manual Windows run also found a client compatibility limit: Claude Desktop
6.28899.6.0 ended its response on Stop without sending an MCP cancellation
notification. The transport metadata and failed M08 result are recorded in
[the execution record](../testing/sa66-execution.md). This is not reported as a
successful client cancellation test; explicit SDK cancellation passes.

