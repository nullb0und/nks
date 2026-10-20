# Sprint 1 review: SA-8 spike findings and plan changes

Prepared 2026-10-20. This is an evidence-based review draft; presentation date,
attendees, team approval and delivered-sprint acceptance are not recorded.
See the [go/no-go assessment](../spikes/spike-review-sa8.md) and the
[issue-by-issue planning revision](sa8-backlog.md).

## What the spikes established

- SA-3 plus SA-4 establish a platform-specific authenticated channel direction.
  SA-3's missing Desktop result is supplemented by SA-4, rather than treated
  as either a universal pass or a permanent failure.
- SA-4 demonstrates notification/FD-broker mechanics and measured quantiles,
  but does not establish complete security. Same-UID controls, pointer races,
  incomplete filtering and listener-loss semantics must remain visible.
- SA-5 establishes the real container model/tool loop and container key absence.
  It identifies provider continuation and response-schema gaps; moving provider
  keys from the spike host into the product gateway is still required.
- SA-6 establishes Tauri/Python packaging and lifecycle feasibility. Signed
  clean-machine distribution, supported Linux compatibility and reliable
  hosted native checks need release acceptance evidence.

## Recorded estimate changes

These deltas are proposals relative to the source issues, not team estimates
already accepted. The backlog table supplies old/new points and issue links.

| Finding | Revised work | Net points |
| --- | --- | --- |
| Lifecycle/channel adapters and static client are production work | SA-9 +3, SA-10 +2, SA-11 +3, SA-12 +3, SA-15 +3 | +14 |
| Schema and provider-state gap | Local schema task +5, SA-16 +2, SA-19 +3, SA-24 +3, SA-38 +3 | +16 |
| Filesystem and direct-egress boundaries | SA-28 +3, SA-31 +3; SA-29/30 reviewed, unchanged | +6 |
| Sentinel isolation, watchdog and TOCTOU remediation | SA-34 +2 with 2 SP moved into S2; SA-35 +5, SA-36 +5 | +12 |
| Early Windows proof and safe session restart | SA-39 +3 with 3 SP in S2; SA-43 +2 | +5 |
| Gateway hardening | SA-46 +3; SA-17 reviewed, unchanged | +3 |
| Security, performance and native integration acceptance | SA-48 +5, SA-49 +3, SA-50 +3 | +11 |
| Distribution and user guidance | SA-54 +5, SA-55 +2 | +7 |
| Total additional demand | Includes new schema task, excludes unchanged issues' existing points | **+74** |

The additional work is not a delivery promise. SA-39 is split so the S2
preflight does not have a circular dependency on S5's SA-36. SA-34 is split so
container death handling is not deferred until the S5 audit/override UI exists.
The full backlog contains unchanged stories in each sprint; its totals include
them. S5–7 demand requires a capacity decision and likely decomposition or
schedule changes before committing to dates.

## Review decisions and handoff

Proposed outcome: conditional GO for bounded implementation, NO-GO for full
security/release claims. All five new ADRs await ratification. No completed
meeting or vote is asserted. Dev A owns recording actual decisions; Dev B owns
boundary/latency and Windows evidence; Dev C owns packaging/provider adapters.

Before Sprint 2 planning, the team must approve estimates and available capacity,
choose any feature deferrals, assign the local schema task an issue, and apply
accepted changes to GitHub. The user requested local work only, so issue bodies,
projects, commits and branches have not been published by this task. After
ratification, record the actual plan and meeting outcome rather than removing
the evidence limitations. Track adoption through the [retro changes](sprint-1-retro.md).
