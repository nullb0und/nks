# SA-58 MCP tools and acceptance evidence

Status: automated proposed scenario verified; manual Claude Desktop acceptance is
pending. Numbered demo steps 4/5 and the SA-66 script are absent, so the scenario
in [the tuning runbook](../runbooks/mcp-policy-tuning.md) is explicitly proposed.
This branch does not integrate PR #112 / SA-62.

## Request flow

The stdio bridge initializes from the shared catalog, normalizes client identity,
and forwards calls to the authenticated `/mcp/tools/{name}` route. The supervisor
binds each admitted call to a session, validates catalog arguments with defaults,
and uses `mcp_tools.py` to invoke typed methods in `RequestHandler`. The shared
`_handle_mcp_action` lifecycle performs policy evaluation, durable authorization,
operation, durable completion, host feed publication and fail-closed return.

| Tool | Evaluation and operation |
| --- | --- |
| run_command | Parse; authorize every static branch in the MCP POSIX snapshot; authorize/read/scan recognized workspace scripts; durable command authorization; exec.run; sanitize preview; durable completion; catalog-only result. Internal script reads have their own authorization/completion pairs. |
| read_file | Normalize path; .sa read floor; file_read policy; durable authorization; collect a bounded complete file through fs.read; filter complete text and project the page in original-byte coordinates; durable completion. |
| write_file | Normalize path; .sa write floor before policy; file_write policy; durable authorization; fs.write; durable completion; bytes_written only. |
| begin_task | Capability policy; filter summary; durable authorization; append task context; durable completion; recorded=true only. |
| session_info | Capability policy; read and filter four metadata strings; one durable audit record before return. No mutation or separate authorization record is needed. |
| get_report_data | [SA-64](session-reports.md): stopped-session summary authorized by an explicit one-use code from the UI. |
| list_project | Reuse the project's SA-28 listing, read-policy filtering and 2,000-entry cap. |
| open_project_file | SA-28 descriptor, path, secret and quota checks; durable verdict; read-only container copy and grant; bounded redacted text or binary metadata. |
| propose_project_change | Check the grant and current host hash; read a workspace source through the executor or use inline text; SA-29 content checks, durable authorization, backup and atomic write; return version and line counts. |

Host audit records are not tool results. Content is represented by hashes and
sizes; filtered task summaries are intentionally retained as task_context.

## Decisions

| Decision | Reason |
| --- | --- |
| Bare `Request declined.` after admission | Avoid disclosing rule or operational diagnostics; never replay an executed side effect automatically. |
| Catalog no_active_session before argument validation | Let the user start a session; Stage 5 corrected the Stage 4 deviation and preserved unbound audit. All nine tools follow it. |
| `Invalid tool arguments.` for catalog violations | Give fixed validation feedback without submitted values or field diagnostics. |
| Bridge call_id is audit request_id | Correlate every call; executor operation UUIDs and log paths are host-side operation correlation, with log_path the documented output exception. |
| Client is claude-desktop, claude-code or other | Use bridge-normalized identity on every tool record. |
| Filter before supervisor cuts; log_path on every truncated result | Do not expose cut fragments of secrets; omission markers share the <=min(30,720, incoming bytes) budget. |
| Raw logs stay raw at rest | Preserve executor behavior and permissions; redact every return, including log read_file. |
| read_file scans at most 10 MiB | Bound memory/work; incomplete, oversized or failed collection declines. A page comes from the scanned buffer. |
| Suppress truncated previews without usable cut positions | Unknown joins cannot safely reconstruct secret boundaries; return exit_code, empty streams and log_path. Complete old-style previews remain intact before filtering. |
| Optional preview_cuts; paired app shipping | Old executor replies remain accepted; inconsistent metadata is dropped with a host warning. Runtime and supervisor ship from the same app build; schema ID/version negotiation stay unchanged. |
| Inspect python/python3/bash/sh/node followed directly by a literal workspace script, and direct workspace command paths | Read-policy authorization and scan_script precede execution; interpreter flags before the script decline. |
| MCP-only POSIX policy snapshot | Confine cwd to /workspace and executable paths to explicit catalog roots without changing other sessions. Roots: /bin, /usr/bin, /sbin, /usr/sbin, /usr/local/bin. |
| Exact top-level exec names only | Default preset allows echo, pwd, true, false and the five inspected interpreters. Uninspected tools, file-handling commands and sed are excluded. |
| Latest 100 task entries in memory | Bound session storage while audit replay retains completed history. Completion-audit failure after append declines but retains the entry; retry with a new call ID can duplicate it, the same ID cannot. |
| Only session_info exposes policy_name | Return exactly project_name, image, policy_name and started_at, all filtered; never expose policy rules, paths, hashes or task history to Claude. |

## Known limits

- The exec allowlist constrains only the top-level command. An allowed workspace
  script can launch any installed tool inside the container. Nested scripts,
  imports and modules are not scanned. Container hardening, configured egress
  proxy enforcement and returned-output redaction are the remaining boundaries;
  the allowlist is not a nested-command sandbox. The acceptance rig uses network
  isolation; egress proxy enforcement applies only when configured.
- There is no directory-listing tool: list_project is a stub. Claude currently
  needs to write an inspected script to list a directory.
- A scanned script can change between scan and execution through something that
  escaped the process group, for example a double fork. Current mitigations are
  the narrow sequential window, detach-command declines and process-group kill
  at command end. Hash-binding is not implemented.
- Ordinary exec path arguments are not evaluated as file events. The narrow .sa
  literal-argument guard is not general path authorization. Default policy
  excludes ls/cat/head/tail/wc/grep/cp/mv/touch/mkdir/sort/uniq/diff and sed.
- ADR-0011 defers the sentinel/syscall layer; it is not a current mitigation.
- Up to 30 MCP calls queue without a deadline against the 5,405-second bridge
  timeout. Roughly 648 seconds is a planning estimate for one maximum-duration
  call, not an enforced worst-case total. More script reads add time.
- Every read page scans the whole file again. The Stage 5 10 MiB paginated-log
  measurement was 23.51 seconds total (0.69 seconds for its slowest page). This
  is a local observation, not a latency guarantee.
- Chunk collection has a bounded single scanned buffer but no wire-level stable
  file identity across reads. A concurrently changing file can race collection.
- This branch retains the old desktop UI. #112's Home/setup/status additions are
  not present; packaged installation paths and manual Claude access are local
  prerequisites. Automated client-name simulation does not prove Desktop UX.

## Baseline failures and follow-up tickets

All four known failures reproduce in a complete `git archive 8027c14` copy.
The final baseline run also builds both native runtime artifacts from that archive.
The first three fail with the same assertions as this branch. SA-31 was also run
with the documented image settings and preflight port 18765: its positive-control
container-to-host connections timed out. The fully configured Docker run additionally enables the managed-proxy topology
case; it fails the same preflight check and is an extra blocker beyond the four
previously known failures. No tests or production behavior were changed to hide
these failures.

| Proposed ticket | Scope and reason |
| --- | --- |
| Authorize command path arguments | Emit/evaluate read/write events, including option targets, before admitting file-handling commands. |
| Bind script execution to scanned bytes | Execute a verified immutable artifact or check a content hash to close the scan/run race. |
| Bound queue and complete-call deadlines | Add queue admission and end-to-end budgets without replaying side effects. |
| Cache stable log scans | Avoid rescanning the same 10 MiB file for every page; require safe snapshot/invalidation semantics. |
| Assign project-tool handlers; deliver report data in SA-64 | Replace the three project stubs under their assigned follow-up and get_report_data under SA-64; project ownership remains unverified here. |
| Add a directory-listing capability | Avoid requiring arbitrary scripts for a basic listing; keep path authorization and bounded results. |
| Correct legacy expected policy hash | `test_legacy_policy_keeps_its_hash_and_decision` fails on 8027c14. Commit f8b0e12 (SA-29) added max_write_growth to app.py's digest. Smallest proposed fix: add `"max_write_growth": policy.max_write_growth,` after `"platform": policy.platform,` at supervisor/tests/test_policy_session_selection.py:149. Do not remove the production hash field. Not applied here. |
| Repair fake-guest executor-channel fixture permissions | `test_fake_guest_cannot_open_executor_channel` fails on 8027c14 reading root-owned config.json before testing the handshake. Fix fixture access without weakening runtime credentials. |
| Diagnose workspace archive write-back fixture | `test_workspace_archive_write_conflict_delete_and_restore` fails on 8027c14: file.submit expects allow but receives decline. Establish a valid workspace read/write-back path before changing enforcement. |
| Make SA-31 preflight environment reproducible | `test_sa31_managed_acceptance_matrix` fails on 8027c14 with configured image/run ID/port because bridge-to-host positive controls time out. Document/firewall-provision the test port; do not weaken preflight. |
| Make managed-proxy topology preflight reproducible | Newly enabled `test_managed_proxy_docker_path[topology]` also fails the same container-to-host preflight positive control on 8027c14. It was skipped in earlier runs without image settings. Track separately rather than hiding a fifth failure. |
| Remove or justify unused regress dependency | Runtime clippy warns about regress. Blame traces runtime/crates/protocol/Cargo.toml:11 to cf8196d (core/sa11-12), not SA-58. No dependency edit in this ticket. |

Reproduction, from the archived root with this checkout's virtualenv on PATH:

```sh
SA_AGENT_BINARY=/absolute/path/gateway-agent \
SA_EXECUTOR_BINARY=/absolute/path/executor \
SA_NETWORK_TEST_RUN_ID=sa58-main-proof \
SA_EGRESS_TEST_IMAGE=sa-egress:1.0.0 \
SA_EGRESS_TEST_IMAGE_ID=sha256:IMMUTABLE_IMAGE_ID \
SA_EGRESS_PREFLIGHT_PORT=18765 \
pytest -o addopts=--strict-markers \
  supervisor/tests/test_policy_session_selection.py::test_legacy_policy_keeps_its_hash_and_decision \
  tests/e2e/test_executor.py::test_fake_guest_cannot_open_executor_channel \
  tests/e2e/test_project_file_grants.py::test_workspace_archive_write_conflict_delete_and_restore \
  tests/e2e/test_session_network_lifecycle.py::test_sa31_managed_acceptance_matrix
```

Set PYTHONPATH to the archived supervisor/src, gateway/src, tests/e2e/src, root
and tests/harness so editable installs cannot accidentally import this branch.
Actual local baseline image ID:
`sha256:2c1074f31dd479f887d5b943c6c71e2ccfb3bfb83dee8e46b3bd0a4ae64c5b8f`.

## Merge note for PR #112 / SA-62 (not integrated)

The branches both change these ten files:

- docs/runbooks/mcp-bridge.md
- supervisor/src/supervisor/app.py
- supervisor/src/supervisor/audit.py
- supervisor/src/supervisor/audit_feed.py
- supervisor/src/supervisor/mcp_supervisor.py
- supervisor/tests/test_mcp_bridge.py
- ui/src/feed/LiveFeed.tsx
- ui/src/feed/LiveFeed.test.tsx
- ui/src/feed/feedModel.ts
- ui/src/feed/types.ts

The four textual conflicts are mcp-bridge.md, audit.py, mcp_supervisor.py and
feedModel.ts. Whoever merges second must retain SA-58's shared begin_task and
session_info handlers, capability policy, durable audit lifecycle and shared
secret filter. Do not restore shortcut handlers or duplicate mcp.call production.
Keep the audited no_active_session path before validation and the bare decline
when a session stops after admission. Keep task_context as the feed-header source;
accept audit client identity as either string or legacy object. Derive #112's
control-only /mcp-status summary from SessionManager.task_history(), not a second
binding cache. Preserve the original started_at across resume.

Semantic clean merges also need review: map modern MCP audit phases in the feed,
update bridge/UI fixtures to durable record shapes and explicit capabilities,
and avoid duplicate status-prop/feed task headers. None of this is implemented
in SA-58. See the [PR description draft](sa58-pr-description.md).

## Evidence mapping

| Requirement | Automated evidence | Manual evidence still needed |
| --- | --- | --- |
| Proposed demo steps 4/5 substitute | test_mcp_acceptance.py runs real stdio JSON-RPC and managed executor for both client names | Repeat the proposed checklist in actual Claude Desktop; numbered demo steps remain unavailable. |
| No policy/rule metadata reaches Claude | Acceptance transcript scan and per-tool leak tests, both text and structuredContent; session_info exception | Inspect expanded real tool results in Desktop. |
| Step 1: registered tools/shared lifecycle | test_mcp_write.py, test_mcp_read.py, test_mcp_command.py, test_mcp_session_tools.py | Desktop tool visibility. |
| Step 2: command parsing/scripts/results/log | test_mcp_command.py, test_executor_previews.py, real-container command and acceptance tests | Desktop preview/log workflow. |
| Step 3: file paths/floors | test_mcp_write.py, test_mcp_read.py, test_mcp_default_policy.py | Desktop round trip and protected write. |
| Step 4: task history/header | test_mcp_session_tools.py, acceptance host feed assertions, LiveFeed.test.tsx inert markup/history | Observe actual host UI header and replay. |
| Step 5: session_info | test_mcp_session_tools.py and acceptance exact-field/default-name assertions | Actual installed client connection. |
| Step 6: secret filter | Audit/read/command tests and fake AWS acceptance output/log/audit checks | Inspect masked tool results in Desktop. |
| Step 7: audit metadata | Hash-chain tests; acceptance checks all 12 tool responses, normalized clients and CLI verification | Inspect host records and correlate Desktop calls. |
| Step 8: policy preset/tuning | test_mcp_default_policy.py and CLI/schema validation | Proposed manual tuning checklist; SA-66 script absent. |
| Step 9: positive/negative coverage | Existing per-tool tests plus real stdio acceptance test | Desktop allow/decline and transcript review. |

The complete structurally unredacted automated Desktop-identity transcript is
[recorded here](../evidence/sa58-proposed-claude-desktop-transcript.json). It
includes initialize, initialized notification, full tools/list, and all twelve
tool requests/results. Request text contains only the documented fake AWS fixture;
responses never expose it. This is a scripted protocol run, not a manual Desktop
run. Re-run artifacts use SA_MCP_TRANSCRIPT_DIR, or pytest's per-test tmp directory.

## Local rerun commands

Prerequisites: the repository's Python/Rust/musl toolchain and local Docker,
plus the catalog and egress images. Build missing images using
`bash infra/dev/build-catalog.sh` and `uv run python infra/dev/build_sa_egress.py`.
From the repository root on Linux/WSL2:

```sh
cargo build --manifest-path runtime/Cargo.toml --release --target x86_64-unknown-linux-musl -p sa-agent --features gateway-agent
cp runtime/target/x86_64-unknown-linux-musl/release/sa-agent /tmp/sa58-gateway-agent
cargo build --manifest-path runtime/Cargo.toml --release --target x86_64-unknown-linux-musl -p sa-agent --no-default-features
cp runtime/target/x86_64-unknown-linux-musl/release/sa-agent /tmp/sa58-executor
SA_EXECUTOR_BINARY=/tmp/sa58-executor SA_MCP_TRANSCRIPT_DIR=/tmp/sa58-transcripts \
  uv run pytest -m docker tests/e2e/test_mcp_acceptance.py -v
```

All configured offline Docker tests, with the immutable local egress image ID:

```sh
SA_AGENT_BINARY=/tmp/sa58-gateway-agent \
SA_EXECUTOR_BINARY=/tmp/sa58-executor \
SA_NETWORK_TEST_RUN_ID=sa58-manual-local-run \
SA_EGRESS_TEST_IMAGE=sa-egress:1.0.0 \
SA_EGRESS_TEST_IMAGE_ID="$(docker image inspect sa-egress:1.0.0 --format '{{.Id}}')" \
SA_EGRESS_PREFLIGHT_PORT=18765 \
uv run pytest -m docker -v
```

Use a fresh run ID. The host must permit Docker bridge connections to its
preflight listener on that port; this environment currently times out. No
firewall changes or preflight bypass were made. Online package/egress scenarios
also require SA_NETWORK_TEST_ONLINE=1 and working preflight/network access;
Postgres tests need the DSN documented by the gateway runbook. These are not
silently represented as passed when skipped.
