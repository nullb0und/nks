# SA-11 / SA-12 combined validation

Prepared 2026-10-21 on local branch `core/sa-11-and-sa-12`, based on fetched
`origin/main` at `50cc0cd` (SA-9 and SA-8 included). No commit, push or PR is
created by this work. The production Docker manager and runtime are delivered
together, so the SA-12 integration no longer depends on a test-only launcher.

See [runtime instructions](../../runtime/README.md),
[Docker lifecycle/API](docker-lifecycle.md), and
[machine-readable evidence](../measurements/sa11-sa12.json).

## Results

| Check | Local result |
| --- | --- |
| Complete Python suite | 258 passed, including Docker tests and real native Windows runtime processes; none skipped |
| Docker-specific suite | 28 passed: SA-2 regression, 15 five-image scenarios, 7 lifecycle/hardening probes and daemon smoke |
| Rust workspace | Passed on native Windows and Ubuntu WSL; Linux additionally tests the real Unix-socket transport |
| Python static checks | Ruff lint/format, mypy and offline schema validation passed |
| UI regression | ESLint, Prettier, 10 Vitest tests, TypeScript and Vite build passed |
| Static binary | Linux x86-64 musl, 3,857,856 bytes, below 15,000,000-byte ceiling; exact SHA-256 in evidence |
| Static linkage | `ldd`: `statically linked`; no ELF interpreter or shared-library dependency |
| Supervisor distribution | Wheel built from sdist; bundled v1/v2 registries loaded and validated offline from the wheel |
| Warm start → ready | 15 measurements from Docker start through first authenticated heartbeat; all below 3 s, approximately 0.2–0.3 s locally. Exact extrema/mean in evidence |

The full Python command overrides the normal Docker exclusion and supplies
separate native/static artifacts on Windows:

```powershell
$env:SA_AGENT_BINARY = "$PWD/runtime/target/x86_64-unknown-linux-musl/release/sa-agent"
$env:SA_AGENT_NATIVE_BINARY = "$PWD/.tools/sa12-windows-target/debug/sa-agent.exe"
uv run pytest -o 'addopts=--strict-markers'
```

Normal pytest skips native process tests if no executable is configured, and
deselects Docker tests by default. Dedicated CI supplies the executable and
checks Docker first; the recorded full run has no such skips.

## Compatibility and hardening

All five images use the same static binary mounted read-only at
`/opt/sa/runtime/agent`, plus read-only token/config files and a writable named
workspace volume. The supervisor's authenticated session API calls the real
SA-11 manager. No shell or guest installation step is used.

| Image | Echo/tool round trip + final | Session stop | Docker SIGTERM |
| --- | --- | --- | --- |
| Ubuntu 24.04 | Pass | Pass | Pass |
| Alpine 3.22 | Pass | Pass | Pass |
| Debian 12 slim | Pass | Pass | Pass |
| Python 3.12 slim | Pass | Pass | Pass |
| Distroless static Debian 12 nonroot (no shell) | Pass | Pass | Pass |

The seven additional probes inspect the actual hardening flags; test UID/GID
10001, zero effective capabilities, `no_new_privs`, nofile limits, mount/sysctl
denial, protected files and tmpfs sizes; verify writable/default versus
read-only root; exercise bounded PID pressure and a 64 MiB OOM event; check
fresh cleanup and orphan ownership; and verify SIGKILL after a shortened stop
grace. Unrelated containers are retained. Unit fault injection verifies safe
daemon/image/permission/disk errors and physical-stop serialization/retry.

## Connection-loss and contract evidence

Four real process tests pass on both Windows and Linux: echo/final, heartbeat
then stop, missing configuration and a silent connection. The process test
allows 0.75 s beyond the ten-second monotonic runtime deadline for process
startup/scheduling; the channel test allows 0.5 s. Successful writes, pings or
repeated handshakes do not renew liveness. Reconnect is limited to the original
window, and uncertain requests are never replayed.

The Rust loop tests cover mock-channel tool correlation, unknown/refused tools,
duplicate call IDs, final answers, 50 turns and stop cancellation, including
an in-flight model wait. Transport tests cover upgrade-header auth, reversed
reply order, timeouts, malformed/different-session messages and reconnect.
Captured runtime output contains neither tokens nor full prompts.

The negotiated [v2 protocol](../../schemas/v2/README.md) adds task, model reply
and stop messages while leaving v1 unchanged. Rust payload bindings are
generated from the shared resources. Both consumers validate strict schemas
offline, including conditions the type generator cannot encode. Distribution
bundles the resources recursively. No code imports `spikes/`.

## Environment and limits

Local container measurements use Windows Docker Desktop 29.1.3 with the
Windows loopback supervisor reached through `host.docker.internal`. Static
builds and Linux process/Unix transport tests run in Ubuntu WSL. The Linux CI
job uses native Engine with a mounted Unix socket and no container network;
hosted results remain pending until the user publishes this branch.

This implements SA-11's **writable-root MVP**, with an explicit read-only
switch; it does not silently change the read-only SA-2 harness. Non-root
identity does not permit system package installation into root-owned paths.
SA-43 still owns commit/restore and durable persistence. SA-24 owns the real
gateway/provider path, and SA-16 owns real shell/file tools. Bridge networking
on Windows is not complete egress enforcement; SA-30/31 and SA-35/36 remain
required before claiming an unbypassable sandbox.

[CI](../../.github/workflows/runtime.yml) builds native binaries on both hosts,
uploads the verified static artifact and runs the production lifecycle, full
hardening and five-image tests on Linux. The user started Docker Desktop for
local tests; no separate Docker daemon was installed in WSL.
