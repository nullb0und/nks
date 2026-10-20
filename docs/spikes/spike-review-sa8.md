# SA-8: Spike review and go/no-go

Prepared 2026-10-20 against `main` at `1e8be27`, for
[SA-8 / issue #15](https://github.com/nullb0und/nks/issues/15).
Status: **proposed assessment; meeting and team approval pending**. No meeting
date, attendance, vote or actual retro outcome was supplied. This document
records the evidence and recommendation for that decision, not invented minutes.

## Recommendation

**Conditional GO for bounded Sprint 2 implementation; NO-GO for claiming a
production, unbypassable sandbox or approving release.** The strict sentinel
check is not satisfied. Continuing development requires explicit team approval
of the remediation plan and capacity changes below; it is not an automatic pass
of the day-10 gate. If the team requires every listed check to pass before any
further development, the aggregate result is NO-GO until those gaps close.

## Evidence and gate assessment

| Check and pass condition | Evidence available | Assessment and required action | Accountable role |
| --- | --- | --- | --- |
| Channel works on both platforms: SA-3 recommendation reproducible | [SA-3](../../spikes/spike-a-channel/README.md) tested native Linux sockets/TCP; [SA-4](../design/spike-b-seccomp.md) subsequently tested Windows loopback via Desktop `host.docker.internal` and Linux bridge TCP | Feasibility passes in recorded configurations. Repeat the selected adapters, token rejection and socket restart on supported systems in SA-10 and early SA-39; Desktop Unix sockets and 0660 group access remain unverified. On failure, re-plan Windows and move remaining SA-39 earlier. | Dev B |
| Sentinel is unbypassable: SA-4 attack tests all fail | SA-4 has 48/48 expected outcomes, but same-UID control is weak, pointer-based exec/connect has TOCTOU, and the filter is incomplete | **Blocked.** Require independent filesystem/exec and network boundaries, production syscall inventory, separate-UID protection and host watchdog. If closure is infeasible, evaluate gVisor or explicitly scoped tool-level-only MVP and re-estimate Sprints 5–6. No fallback has been validated. | Dev B, Dev A security review |
| Notify latency acceptable: p95 within targets | [WSL2 quantiles](../../spikes/spike-b-seccomp/MEASURED.md) and [Linux VM quantiles](../../spikes/spike-b-seccomp/MEASURED-LINUX.md); SA-36 requires cached added p95 under 5 ms | Spike scalar cached path is comfortably below that target; production workload acceptance remains open. Preserve local immutable rules, measure load/concurrency and policy invalidation in SA-36/49. If failing, reduce notified syscall set only with threat-model review and bring safe caching work earlier. | Dev B |
| Key never in container: SA-5 checks pass | [SA-5](../../spikes/spike-c-loop/README.md) records real Gemini E1/E2/T1/K1/K2/K3 passing on 2026-10-19; mock also passed | **Pass for spike container guarantee.** Product gateway boundary remains open: the spike held the provider key on the host. SA-24 must repeat container checks and demonstrate no provider key on host. Any failed key check blocks release and triggers proxy redesign. | Dev A, Dev C |
| Sidecar packaging OK: installs and shuts down cleanly | [SA-6](spike-ui-sidecar.md) built Windows/Linux installers and tested bundled release application lifecycle; local Defender scan clean | Lifecycle/package feasibility passes; clean-machine install/upgrade, signing, update and SmartScreen reputation gates remain open in SA-54. Hosted WebView regressions are documented; require current two-platform CI evidence in SA-50. If PyInstaller is flagged, test Nuitka; if shell viability fails, evaluate Electron. | Dev C |

The scalar timing fixture used 20 warmups and 500 samples per case. Values below
are total measured syscall p95, not baseline-subtracted added-latency quantiles;
do not subtract unrelated quantiles to invent an added p95. A total p95 below
5 ms supports feasibility, but does not certify arbitrary workloads or caching
of mutable data.

| Environment | Ubuntu local / host p95 | Alpine local / host p95 |
| --- | --- | --- |
| Docker Desktop / WSL2 | 0.06470 / 1.51080 ms | 0.07150 / 1.40269 ms |
| Native Linux Engine in Kali VM | 0.42480 / 1.54417 ms | 0.40476 / 1.54761 ms |

There is no separately approved remote-notification p95 budget in the source
issues. Agree one for representative workloads before SA-36 acceptance. Neither
environment measures bare-metal Linux or an AI judge path.

SA-6 measured installer sizes Windows/Linux 17.02/20.89 MiB, median
spawn-to-READY 936.42/481.83 ms and memory 72.72/54.28 MiB. These support the
Tauri proposal; no comparable Electron measurement exists. SA-5 also exposed
the missing shared model-response/continuation contract and the difference
between the spike's host key and the intended gateway-only key boundary.

## Decision package

The five requested decisions use the existing [MADR template](../adr/adr-template.md).
Existing ADR numbers are preserved:

| SA-8 requested ID | Repository decision | Proposed choice |
| --- | --- | --- |
| ADR-001 | [ADR-0005](../adr/ADR-0005-ui-framework.md) | Tauri v2, React/TypeScript, native bundled Python; Electron/Nuitka contingencies |
| ADR-002 | [ADR-0006](../adr/ADR-0006-container-host-channel.md) | Unix socket on native Linux, TCP Desktop adapter, explicit Linux bridge fallback |
| ADR-003 | [ADR-0007](../adr/ADR-0007-interception-architecture.md) | Tool checks + separate sentinel + independent egress/filesystem enforcement |
| ADR-004 | [ADR-0008](../adr/ADR-0008-runtime-sentinel-language.md) | Rust runtime/launcher/sentinel; no measured Go comparison |
| ADR-005 | [ADR-0009](../adr/ADR-0009-model-gateway-boundary.md) | Schema-owned normalized messages, opaque continuation, gateway-only provider keys |

## Day-10 meeting record and 45-minute agenda

Planned milestone: Sprint 1 day 10, before Sprint 2 planning. Actual calendar
date/time: **not supplied; to schedule/confirm**. Preparation date above is not
asserted to be day 10. Required participants: Dev A (facilitator/policy), Dev B
(runtime/security), Dev C (UI/gateway); actual attendees and deciders pending.

| Minutes | Topic | Required recorded output |
| --- | --- | --- |
| 0–5 | Scope and evidence completeness | Supported environments and missing evidence acknowledged |
| 5–15 | Channel and packaging | Transport choice, Windows preflight and release gates |
| 15–27 | Sentinel, latency and key isolation | Blockers, fallback threshold and remediation owners |
| 27–35 | Ratify five ADRs | Accept/revise/reject each decision with named deciders |
| 35–42 | Sprint 2–7 replanning | Approve estimates, capacity trade-offs and dependencies |
| 42–45 | Go/no-go and actions | Explicit vote/outcome, dissent, next gate date |

Record after the meeting:

- Actual date, attendees and facilitator: pending.
- Outcome (GO / conditional GO with scope / NO-GO), deciders and dissent: pending.
- ADR acceptance or requested revisions: pending for all five.
- Approved backlog changes and Sprint 2 capacity: pending; see
  [proposed backlog](../planning/sa8-backlog.md).
- Next gate/review date and evidence owners' commitments: pending.

Recommended exit evidence before changing the blocked security gate: repeatable
two-platform bypass suite covering races/alternative I/O/direct egress;
container kill within 5 s on sentinel death; representative cached p95 under
5 ms; gateway-only provider-key tests; and supported-system installation and
shutdown evidence. Re-open this record when any platform or boundary changes.

## Sprint review, retro and acceptance handoff

The [sprint review notes](../planning/sprint-1-review.md) record estimate deltas
and delivery impact. The [retro](../planning/sprint-1-retro.md) proposes exactly
three measurable Sprint 2 process changes. They await team confirmation, and
no GitHub issue or project was edited by this task.

| Acceptance item | Current state | Completion owner/action |
| --- | --- | --- |
| Five ADRs merged | Five proposed documents prepared locally; uncommitted and unmerged | Team ratifies; user commits/publishes/merges |
| Go/no-go recorded | Evidence assessment and recommendation recorded; actual meeting decision pending | Dev A records actual date, attendees and decision |
| Backlog updated before Sprint 2 planning | Local proposed issue estimates and sprint totals prepared | Team approves capacity; user applies accepted changes to GitHub before planning |
| Retro run with three changes | Three proposed changes written; actual retro pending | Team confirms owners and adopted changes |

Do not mark SA-8 accepted or close #15 until the remaining human decisions,
backlog publication and merge are complete.
