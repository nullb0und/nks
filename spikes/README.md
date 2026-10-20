# spikes

Throwaway code for time-boxed experiments (Spike A/B/C in README §13).

Rules:

- One subdirectory per spike: `spike-a-channel/`, `spike-b-seccomp/`, `spike-c-agent-loop/`, ...
- `spikes/` is excluded from the default CI lint/test/build and from release builds;
  an experiment may have a dedicated workflow (SA-6 does). Nothing under
  `spikes/` may be imported by `ui/`, `supervisor/`, `runtime/`, or `gateway/`.
- No tests required, no code review beyond "does it answer the question". Delete freely.
- When a spike concludes, write the findings into `docs/` (ADR or design note) and delete
  the code — or leave it clearly marked as dead before it rots.

Current spikes:

- [SA-8 — cross-spike review](../docs/spikes/spike-review-sa8.md): proposed ADRs,
  go/no-go gates and Sprint 2–7 planning changes.
- [Spike C — agent loop and proxy](spike-c-loop/README.md): mock and real-provider
  round trips, container key-absence checks and shared-contract findings.

- [Spike A — container-to-host channel](spike-a-channel/README.md): Linux findings recorded.
- [SA-6 — Tauri + Python sidecar](sidecar/README.md): runnable desktop packaging and
  lifecycle spike, with a dedicated Windows/Linux CI workflow. Findings:
  [UI sidecar report](../docs/spikes/spike-ui-sidecar.md).
- [Spike B — seccomp notification](spike-b-seccomp/README.md): **complete, archived**;
  24/24 scenarios passed on WSL2 and 24/24 on a Linux Docker Engine.
  Conclusions: [design note](../docs/design/spike-b-seccomp.md).
