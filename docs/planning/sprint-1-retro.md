# Sprint 1 retrospective: three proposed Sprint 2 changes

Prepared 2026-10-20. **Retro preparation, pending a real team session.**
Actual date, attendees, facilitator and adopted actions: not supplied. The
observations below come from spike artifacts and CI history, not attributed
participant feedback. Confirm named owners and adoption before Sprint 2 planning.

The spikes produced useful negative results as well as working prototypes:
SA-3 initially lacked Desktop evidence, SA-4 distinguishes expected controls
from security guarantees, SA-5 exposed contract gaps during a real provider
call, and SA-6 encountered hosted native WebView regressions.

| # | Process change for Sprint 2 | Proposed owner and cadence | Success measure / evidence |
| --- | --- | --- | --- |
| 1 | Require a Windows + Linux evidence row when opening a platform-sensitive story. Run the smallest native/daemon preflight early, preserve logs and record untested configurations before expanding implementation. | Dev B for channel/runtime, Dev C for UI; check at story start and daily standup until both rows exist | SA-10/11/15 and the early SA-39 slice each link reproducible commands, environment versions and positive/negative results from both platforms before acceptance. Missing coverage is a visible blocker, not an implied pass. |
| 2 | Agree the threat boundary, failure behavior and latency budget before implementing an interception slice. Review adversarial fixtures alongside the design, including a deliberately weak control, races, listener death and bypass routes. | Dev A + Dev B; review at refinement and demonstrate at completion | Every security slice names which boundary denies each attack, proves container kill within 5 s where applicable, and records cached p95 against SA-36's <5 ms budget with workload/sample metadata. A passing harness control is never reported as proof of an unbypassable system. |
| 3 | Hold a short cross-component contract review before runtime/gateway integration. Write shared examples for model replies, streams, errors and opaque continuation, and include gateway/host/container secret-placement checks in the integration acceptance plan. | Dev A schema owner + Dev C adapter owner, Dev B consumer review; before SA-12/19 and on contract changes | The S2 schema follow-up is approved and tested by consumers before integration; a tool-call round trip preserves provider state, wrong/cross-session handles fail, and no provider key appears on host/container/logs in the product integration. |

At the retro, record accepted/revised/rejected status for each row, named
owners and a Sprint 2 review date. At the Sprint 2 review, attach the evidence
and decide whether to retain each change. These are exactly three proposed
process changes; their adoption is not yet claimed.
