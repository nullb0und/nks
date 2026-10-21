# docs

- `adr/` — Architecture Decision Records; one numbered file per decision, start new
  ones from `adr-template.md`
- `design/` — design notes; the living design doc is the root [README.md](../README.md)
- `runbooks/` — step-by-step operational guides (dev environment, repo administration)
- `dev-setup.md` — Docker + test harness setup for new developers (Linux and Windows/WSL2)
- [SA-11 / SA-12 validation](runbooks/sa12-runtime-validation.md) — measured static artifact, hardening and integration results
- [SA-11 Docker lifecycle](runbooks/docker-lifecycle.md) — production launch flags, API, cleanup and typed errors
- `spikes/` — measured feasibility reports, including [SA-6: Tauri + Python sidecar](spikes/spike-ui-sidecar.md)
- [Architecture decision index](adr/README.md) — existing decisions and the five SA-8 proposals
- [SA-8 spike review and go/no-go](spikes/spike-review-sa8.md) — evidence, gates and meeting handoff
- `planning/` — [SA-8 backlog revision](planning/sa8-backlog.md),
  [Sprint 1 review](planning/sprint-1-review.md) and [retro](planning/sprint-1-retro.md)
