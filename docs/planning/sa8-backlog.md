# SA-8: Proposed backlog revision for Sprints 2–7

Prepared 2026-10-20. **Local planning proposal, not team-approved estimates.**
Baseline: read-only GitHub issue descriptions in `nullb0und/nks` on this date,
including their explicit Sprint, Story points, Owner role and Dependencies
fields. GitHub issue numbers below link to that source; SA story IDs differ
from issue numbers. Existing issue content has not been changed remotely.
The ignored `.tools/sa8/issues.json` is only a working snapshot; all baseline
figures needed for review are included here.

Owner abbreviations A/B/C mean the existing Dev A/B/C roles. Re-estimates are
engineering proposals based on the linked ADRs, not measured team velocity.
Unlisted stories retain their baseline sprint, estimate and dependencies.
No spike code is assumed production-ready or imported into shipped code.

## Changed or explicitly reviewed work

| Story / issue | Owner | Baseline sprint, SP | Proposed sprint, SP | Scope, added dependency or acceptance change |
| --- | --- | --- | --- | --- |
| [SA-9 #16](https://github.com/nullb0und/nks/issues/16) | A | S2, 5 | S2, 8 | Supervisor state machine, serialized starts, complete cleanup and authenticated peer roles; ADR-0005/6 |
| [SA-10 #17](https://github.com/nullb0und/nks/issues/17) | B | S2, 3 | S2, 5 | Platform channel adapters; amend loopback-only wording for Linux container socket/bridge, negative auth and inode restart; ADR-0006 |
| [SA-11 #25](https://github.com/nullb0und/nks/issues/25) | B | S2, 5 | S2, 8 | Hardened lifecycle plus external container-kill primitive, feature/preflight checks and cleanup on loss; ADR-0007 |
| [SA-12 #26](https://github.com/nullb0und/nks/issues/26) | B | S2, 5 | S2, 8 | Static Rust in Ubuntu/Alpine, shared transport and normalized loop; depend on SA-10 and local schema follow-up; mock gateway in S2, real gateway integration in SA-24 |
| [SA-15 #51](https://github.com/nullb0und/nks/issues/51) | C | S2, 5 | S2, 8 | Production sidecar lifecycle and native two-platform checks, no stub reuse; add SA-9 integration dependency |
| [SA-17 #41](https://github.com/nullb0und/nks/issues/41) | C | S2, 5 | S2, 5 | Retain estimate; gateway-only provider secrets boundary and staging configuration must be explicit |
| Local SA-8-SCHEMA (no GitHub issue yet) | A, C review | Not scheduled, 0 | S2, 5 | Versioned model response, stream/error/cancel, tool correlation and continuation-handle contract; fixtures and consumer review before SA-12/19; ADR-0009 |
| [SA-16 #28](https://github.com/nullb0und/nks/issues/28) | B | S3, 3 | S3, 5 | Tool/verdict correlation and typed client, timeout/cancel rejection; depend on SA-10 and schema follow-up |
| [SA-19 #43](https://github.com/nullb0und/nks/issues/43) | C | S3, 5 | S3, 8 | Gateway adapter interface plus Claude, opaque session state and streaming; add schema prerequisite; do not generalize Gemini-only proof |
| [SA-24 #44](https://github.com/nullb0und/nks/issues/44) | A | S3, 5 | S3, 8 | WebSocket host relay to authenticated gateway; no provider key on host/container; repeat K1–K3 and host checks; reconcile root transport wording |
| [SA-28 #37](https://github.com/nullb0und/nks/issues/37) | A | S4, 5 | S4, 8 | Path/object identity, symlink/hardlink and broker credential tests; define relation between copy broker and ADDFD; ADR-0007 |
| [SA-29 #38](https://github.com/nullb0und/nks/issues/38) | A | S4, 8 | S4, 8 | Retain estimate; explicit write-back identity/race and cancellation-side-effect tests; depends on hardened SA-28 |
| [SA-30 #32](https://github.com/nullb0und/nks/issues/32) | B | S4, 8 | S4, 8 | Retain estimate; enforcement integration with SA-31, DNS/direct-IP/IPv6 bypass fixtures; no logging-only acceptance |
| [SA-31 #33](https://github.com/nullb0und/nks/issues/33) | B | S4, 5 | S4, 8 | Enforce proxy/channel-only routes on Linux and Desktop; direct/alternative egress denied; Windows preflight prerequisite |
| [SA-34 #18](https://github.com/nullb0und/nks/issues/18) | A | S5, 3 | S2, 2 + S5, 3 (5 total) | S2 watchdog core after SA-9/11: sentinel loss kills container within 5 s; S5 pause/override/audit after SA-22. Do not depend on future audit implementation for early watchdog |
| [SA-35 #34](https://github.com/nullb0und/nks/issues/34) | B | S5, 8 | S5, 13 | Production PID1/UID/capability isolation, listener death, protected fds/tokens, namespaces and feature gates; requires early watchdog; no spike default-ALLOW policy |
| [SA-36 #35](https://github.com/nullb0und/nks/issues/35) | B | S5, 8 | S5, 13 | Syscall inventory, independent exec boundary, races, immutable cache invalidation and representative cached added p95 <5 ms; add SA-28/31 and SA-35 prerequisites |
| [SA-38 #45](https://github.com/nullb0und/nks/issues/45) | C | S5, 5 | S5, 8 | OpenAI/Gemini tool-call streams and original provider continuation replay; expiry/retry/invalid-state fixtures |
| [SA-39 #63](https://github.com/nullb0und/nks/issues/63) | B | S6, 8 | S2, 3 + S6, 8 (11 total) | Move Windows channel/feature reproducibility forward after SA-10/11, independent of unfinished SA-36; retain full enforcement suite in S6 after SA-36 |
| [SA-43 #29](https://github.com/nullb0und/nks/issues/29) | A | S6, 3 | S6, 5 | Persist packages, never stale session token/listener/socket identity; reapply policy and remount on restart; depend on SA-34 lifecycle |
| [SA-46 #46](https://github.com/nullb0und/nks/issues/46) | C | S6, 5 | S6, 8 | Gateway secret rotation/redaction and bounded continuation-state retention plus original metering/rate-limit scope; add SA-19/24 integration dependency |
| [SA-48 #67](https://github.com/nullb0und/nks/issues/67) | B | S7, 8 | S7, 13 | Two-platform race/alternate-I/O/direct-egress/agent-to-sentinel attacks; blocked security gate closes only with independent boundary evidence |
| [SA-49 #68](https://github.com/nullb0und/nks/issues/68) | B | S7, 5 | S7, 8 | Original 8-hour soak plus notification quantiles under load, cancellation, orphan cleanup and cache behavior |
| [SA-50 #69](https://github.com/nullb0und/nks/issues/69) | A | S7, 5 | S7, 8 | Real gateway credential isolation and native Windows/Linux lifecycle in main-flow CI; preserve SA-6 driver-regression tests |
| [SA-54 #71](https://github.com/nullb0und/nks/issues/71) | C | S7, 8 | S7, 13 | Clean install/upgrade/uninstall, supported Linux floor, signing/update verification, downloaded Windows Defender/SmartScreen check; Nuitka/Electron only if needed |
| [SA-55 #72](https://github.com/nullb0und/nks/issues/72) | C | S7, 3 | S7, 5 | Platform setup/firewall/socket troubleshooting, security limitations and gateway credential boundary; keep outside-team review |

The 13-SP sentinel and release items should be decomposed into independently
reviewable implementation/test slices during planning without counting the
parent estimate twice. No new GitHub story IDs have been invented for those
slices. The two split stories above replace their original estimates; they
are not additional full copies of SA-34 or SA-39.

## Whole-sprint impact

Totals include **all** existing issues assigned to Sprints 2–7, including
unchanged work, plus the one new local schema task. No capacity or velocity
was supplied. These are demand totals, not commitments.

| Sprint | Baseline SP | Proposed SP | Delta |
| --- | --- | --- | --- |
| 2 | 36 | 60 | +24 |
| 3 | 39 | 47 | +8 |
| 4 | 39 | 45 | +6 |
| 5 | 42 | 55 | +13 |
| 6 | 42 | 47 | +5 |
| 7 | 40 | 58 | +18 |
| Total | 238 | 312 | +74 |

Approve scope/capacity before Sprint 2 planning. Protect the schema, channel,
container lifecycle and Windows preflight gates; finish the schema contract
before the runtime model client. Use dependency-ready mock integration until
the real gateway exists. If the team cannot fit this demand, defer downstream
feature delivery and publish a revised schedule; do not silently remove
security tests or claim the original sprint dates still hold.

## Fallback triggers and replanning

- Windows channel fails reproduction: halt Windows claims, prioritize the
  remaining SA-39 work before dependent integration, and re-plan SA-40/54/50.
- Sentinel boundaries cannot close the known bypasses: evaluate gVisor versus
  an explicitly scoped tool-level-only MVP; replace SA-35/36 scope and
  re-estimate S5–6 (including SA-39) before accepting that direction. The
  current estimates cover remediation, not an unmeasured gVisor integration.
- Cached p95 fails SA-36: move immutable-cache profiling into the earliest
  failing slice and review the notified set; never drop coverage without a
  security decision. Retest under representative workload.
- Any key appears in container or host: block release, redesign SA-24/gateway
  boundary and repeat absence/redaction tests before proceeding.
- Packaging fails: try Nuitka for a PyInstaller detection; evaluate Electron
  if shell/platform viability fails. Re-estimate SA-15/54 after actual trials;
  fallback work is not hidden inside the current point totals.

Review rationale is recorded in the [Sprint 1 review](sprint-1-review.md).
Ratification and remote backlog application remain pending with the user/team.
