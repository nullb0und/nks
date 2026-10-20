# ADR-0006: Select the container channel by host platform

- **Status:** success
- **Date:** 2026-10-20
- **Deciders:** nks

## Context

SA-8 requested ADR-002. [SA-3](../../spikes/spike-a-channel/README.md) proves
Unix sockets and bridge-bound TCP on native Linux. A container cannot reach a
Linux host service bound only to 127.0.0.1. SA-3 did not test Docker Desktop;
the later [SA-4 report](../design/spike-b-seccomp.md) fills that observation:
Ubuntu and Alpine containers reached a Windows loopback supervisor through
`host.docker.internal` on Docker Desktop/WSL2. It also reproduced bridge-bound
TCP under a separate Linux Engine in a VM. These are measured configurations,
not a guarantee for every daemon, firewall or Docker networking mode.

## Decision

We will use one schema-backed WebSocket application protocol with platform
transport adapters:

| Host | Primary transport | Binding and discovery |
| --- | --- | --- |
| Native Linux Engine | Unix socket in a per-session protected directory | Create socket before container startup; mount socket read-only; non-root agent must have connect permission |
| Windows Docker Desktop / WSL2 Linux containers | TCP WebSocket to `host.docker.internal:<port>` | Supervisor binds Windows loopback on an ephemeral port; verify reachability in preflight |
| Native Linux TCP fallback | TCP WebSocket through host-gateway alias | Discover and bind only the Docker bridge address; add `host.docker.internal:host-gateway`; never silently bind all interfaces |

We will keep desktop UI IPC on loopback separately from the container endpoint.
SA-10's unconditional loopback requirement must be amended for the Linux
container adapter. Authenticate every session with a cryptographically random
256-bit token, reject unauthenticated messages before dispatch, and bind the
authenticated connection to its session and peer role. Do not log tokens or
treat IP addresses/socket permissions as authentication.

We will recreate/remount the Unix socket when the supervisor restarts, since
an existing bind mount can retain the old inode. Prefer 0660 with a dedicated
group after a non-root acceptance test; the spike's working 0666 socket in a
protected directory is evidence, not the final permission policy. TCP fallback
needs explicit narrow firewall guidance and bounded, actionable timeouts.

## Consequences

Unix sockets support SA-5's `--network none` Linux model loop. Windows TCP
requires an allowlisted network path, so equivalent zero-egress behavior must
be established by SA-31 rather than copying that flag indiscriminately.
Unix sockets through Desktop host filesystem shares are not selected without
evidence. Linux firewall restrictions must not be worked around by disabling
the firewall or exposing `0.0.0.0`.

SA-10, SA-11 and SA-12 need platform preflight, token-negative and restart tests.
Move the reproducibility portion of SA-39 to Sprint 2; full Windows enforcement
acceptance still depends on SA-36. If Desktop channel reproduction fails,
stop promising Windows support, re-plan it and prioritize the remainder of
SA-39, as recorded in the [go/no-go record](../spikes/spike-review-sa8.md).
