# Design notes

The living design document is the root [README.md](../../README.md)
("Sandboxed Agent Workbench: Architecture & Design (v1 draft)").

Rules of thumb:

- Decisions that change what we build go into an ADR in `../adr/`.
- Longer-form design explorations and diagrams that would bloat the README go
  here, linked from the README section they elaborate.

## Supervisor

- [Session API and lifecycle (SA-9)](supervisor-sessions.md): local FastAPI service,
  single-session transitions, authentication and the SA-7 runtime channel.

## Gateway

- [User accounts and authentication (SA-18)](gateway-auth.md): versioned-route
  protection, credential rotation, Postgres locking, email and abuse protection.

## Completed experiments

- [Spike B — seccomp notification](spike-b-seccomp.md): measured Linux/WSL2
  behavior, required sentinel capabilities, latency and production design limits.
