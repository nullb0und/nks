# spikes

Throwaway code for time-boxed experiments (Spike A/B/C in README §13).

Rules:

- One subdirectory per spike: `spike-a-channel/`, `spike-b-seccomp/`, `spike-c-agent-loop/`, ...
- `spikes/` is excluded from CI lint/test/build and from release builds. Nothing under
  `spikes/` may be imported by `ui/`, `supervisor/`, `runtime/`, or `gateway/`.
- No tests required, no code review beyond "does it answer the question". Delete freely.
- When a spike concludes, write the findings into `docs/` (ADR or design note) and delete
  the code — or leave it clearly marked as dead before it rots.

Current spikes:

- (none yet — see README §13 for the planned Spike A/B/C)
