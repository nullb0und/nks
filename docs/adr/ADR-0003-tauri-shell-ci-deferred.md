# ADR-0003: CI builds the UI frontend now; Tauri shell deferred

- **Status:** accepted (SA-1)
- **Date:** 2026-10-02
- **Deciders:** nullb0und, kristoferUA, SaloEdusBEER

SA-6 follow-up: `ui/src-tauri/` now contains the desktop shell. The dedicated
`.github/workflows/sidecar-spike.yml` validates the shell and frozen supervisor,
builds Windows/Linux installers, and exercises both native webviews. The fast
frontend checks remain in the original CI. See [the spike report](../spikes/spike-ui-sidecar.md).

## Context

SA-1 requires a passing build on an empty skeleton, on both `ubuntu-latest` and
`windows-latest`. The design (README §12) picks Tauri for the desktop shell.
A full Tauri build on CI needs system libraries (webkit2gtk/GTK dev packages on
Linux, MSVC bundling on Windows) and pulls a large Rust dependency tree — slow,
platform-sensitive, and pure overhead for a UI that has no features yet.

## Decision

- `ui/` starts as the Tauri **frontend** only: React + TypeScript + Vite,
  with eslint, prettier and vitest. CI builds it with `tsc --noEmit && vite build`.
- The Tauri shell (`ui/src-tauri/`, Rust) is added by the first UI story that
  needs a window. When it lands: extend the CI build job with the tauri build
  (plus the Linux system-package step), keep `cargo fmt/clippy/test` covering it
  via the workspace.
- `.gitignore` already reserves `ui/src-tauri/target/` and `ui/src-tauri/gen/`.

## Consequences

- Fast, reliable CI on both runners from day one (SA-1 acceptance).
- Tauri-specific wiring (IPC to the supervisor, bundled sidecar) is not
  validated by CI until the shell lands — acceptable while no UI behavior
  exists; revisit when the first window ships.
