# ADR-0005: Use Tauri v2 with a bundled Python supervisor

- **Status:** success
- **Date:** 2026-10-20
- **Deciders:** nks

## Context

SA-8 requested ADR-001. [SA-6](../spikes/spike-ui-sidecar.md) measured a React /
TypeScript Tauri v2 shell with a FastAPI supervisor bundled by PyInstaller on
Windows x86-64 and Linux x86-64. Frozen protocol and native lifecycle tests
cover shutdown, renderer loss and duplicate starts. The Windows NSIS installer
was 17.02 MiB and Linux deb 20.89 MiB; median spawn-to-READY was 936.42 ms and
481.83 ms respectively. Measured memory medians were 72.72 and 54.28 MiB.
These are local measurements with warm OS caches, not universal budgets or
fresh-install validation. Linux native testing used WSL2/Xvfb.

Electron offers a JavaScript-oriented shell and a uniform bundled browser;
Tauri reuses the existing Rust workspace but requires system WebView testing.
SA-6's engineering scores (20/25 versus 17/25) favor Tauri, but Electron was
not equivalently benchmarked and team proficiency was not surveyed. Signing,
updates and downloaded unsigned-binary reputation remain release work.

## Decision

We will use Tauri v2 with React/TypeScript and a native PyInstaller supervisor
per supported target. Register target-triple binaries through `externalBin`,
allow only the bundled sidecar command, and validate the READY port/token
before connecting to loopback WebSocket IPC. Keep session tokens out of URLs
and logs. Production code must be implemented in its owning component, without
importing the stub or other code under `spikes/`.

We will serialize starts, enforce one application instance, terminate the
whole sidecar process tree on shutdown and retain an independent sidecar
heartbeat watchdog for renderer failure. SA-6's ten-second heartbeat timeout
is a UI-sidecar policy; it does not replace the five-second container-kill
requirement in SA-34.

We will retain Electron as the fallback if the team cannot maintain the Rust
shell or repeatable WebView automation/packaging fails. Test Nuitka first if
PyInstaller triggers antivirus detection; SA-6 did not trigger Defender locally
and therefore did not establish Nuitka results. Re-measure the chosen fallback
on both platforms before accepting a switch.

## Consequences

SA-15 incorporates the measured lifecycle approach and cross-platform tests;
SA-54 must demonstrate clean install, upgrade, uninstall, signing and update
verification on supported systems, including a downloaded Windows artifact's
SmartScreen behavior. Defender's local clean scan does not establish reputation.
SA-50 must retain native platform coverage: hosted WebView regressions recorded
in SA-6 mean local success alone cannot close its acceptance criteria.

The shell remains small in the measured spike. We accept Rust, target-specific
packaging and WebView compatibility maintenance. A team skills review and
supported Linux distribution floor are required before ratification/release.
This decision advances the initial deferral in [ADR-0003](ADR-0003-tauri-shell-ci-deferred.md).
