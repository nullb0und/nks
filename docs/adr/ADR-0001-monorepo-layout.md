# ADR-0001: Monorepo layout

- **Status:** accepted (SA-1)
- **Date:** 2026-10-02
- **Deciders:** nullb0und, kristoferUA, SaloEdusBEER

## Context

The Sandboxed Agent Workbench has four components in three languages (Tauri UI,
Python supervisor, Rust runtime, Python gateway) plus a shared wire contract,
spikes, e2e tests and infra. The team is 2–5 people (README §13) and the
components are tightly coupled through the contract in `schemas/`.

## Decision

One monorepo with fixed top-level directories:

| Path | Contents |
| --- | --- |
| `ui/` | Tauri app frontend (React + TypeScript) |
| `supervisor/` | Python host-side supervisor service |
| `runtime/` | Rust cargo workspace: agent runtime, sentinel, launcher |
| `gateway/` | Python gateway service |
| `schemas/` | JSON Schemas — the shared contract |
| `spikes/` | Throwaway spike code; excluded from CI and release builds |
| `tests/e2e/` | End-to-end tests (Docker-dependent, Linux-only for now) |
| `infra/` | Dev scripts, Dockerfiles, CI helpers |
| `docs/` | ADRs, design notes, runbooks |

Rules that make the layout work:

- `schemas/` is the single source of truth for wire formats; PRs that change it
  must say so (PR template checklist).
- Nothing in `spikes/` is ever imported by shipped code, and CI ignores the
  directory entirely.
- Cross-component changes land as one PR with a conventional-commit scope list.

## Consequences

- Atomic contract changes: schema + all consumers update together.
- One CI pipeline guards everything; per-area jobs keep feedback fast.
- Rust `target/`, Python `.venv/` and Node `node_modules/` caches all coexist —
  enforced via `.gitignore` and CI caches (cargo, pnpm, uv).
