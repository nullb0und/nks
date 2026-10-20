# ADR-0007: Combine tool checks, isolated sentinel and enforced egress

- **Status:** success
- **Date:** 2026-10-20
- **Deciders:** nks

## Context

SA-8 requested ADR-003. [SA-4](../design/spike-b-seccomp.md) reports 48/48
expected scenario outcomes across WSL2 and native Linux Engine in a VM, on
Ubuntu/glibc and Alpine/musl. This includes controls that deliberately expose
weak configurations. It does not mean every bypass attempt fails: same-UID
full-drop does not isolate the sentinel, pointer-based `CONTINUE` retains
TOCTOU, the spike filter defaults to ALLOW, and listener loss does not kill
the container. Docker's outer filter denying an operation is not proof that
the sentinel intercepted it.

## Decision

We will combine three layers with separately testable responsibilities:

1. Tool-level requests carry command/script intent to the supervisor and
   require an allow verdict before execution. Parsing failures deny.
2. A separate-UID sentinel owns the seccomp listener and immutable local rules;
   the non-root agent has no capabilities and `no_new_privs`. Constrain the
   sentinel's startup and runtime capabilities independently. Rebuild the
   syscall inventory for production, including alternative I/O and inherited
   writable file descriptors; do not reuse the spike's default-ALLOW filter.
3. Network enforcement permits only the authenticated host channel and the
   controlled egress proxy. DNS, direct-IP, IPv6 and alternative routes must
   fail when they bypass that proxy. Logging alone is not enforcement.

We will use brokered operations with stable object identity where possible:
the measured `openat2` + ADDFD approach is a starting point for safe file
opens, subject to credential, dirfd, hardlink and cancellation semantics.
Copying an exec pathname or connect address and then returning `CONTINUE`
does not bind the kernel to that copy; those decisions require independent
filesystem/kernel and network boundaries before security acceptance.

We will deny pending operations on invalid, stale or unauthenticated verdicts,
disconnects and deadlines. A host watchdog kills the whole container within
SA-34's five-second limit on sentinel/heartbeat loss. Validate that separately
from killing only an agent process group. Check kernel features at startup:
the selected atomic ADDFD+SEND path needs the supported feature set demonstrated
in SA-4; unsupported environments fail closed.

## Consequences

This is a direction for production implementation, not an assertion of an
unbypassable sandbox. SA-28/29, SA-30/31, SA-34/35/36 and SA-48 gain explicit
escape, race, lifecycle and namespace tests. Cache only established immutable
rules with policy-generation invalidation; mutable paths/destinations require
new authorization. SA-36 retains cached-decision added p95 below 5 ms and must
measure real workloads, not only SA-4's `getppid` fixture.

The current strict sentinel go/no-go gate remains blocked. If independent
boundaries cannot close the bypasses, evaluate gVisor on both required platforms
or a clearly scoped tool-level-only MVP with no equivalent sandbox claim.
Neither fallback is already validated. Re-estimate Sprints 5–6 and obtain an
explicit scope/security decision before proceeding with either fallback.
