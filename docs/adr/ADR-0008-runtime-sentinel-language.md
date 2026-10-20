# ADR-0008: Use Rust for the runtime, launcher and sentinel

- **Status:** success
- **Date:** 2026-10-20
- **Deciders:** nks

## Context

SA-8 requested ADR-004. The [runtime workspace](../../runtime/Cargo.toml)
already defines Rust runtime, sentinel and launcher crates. SA-4's
[Rust experiment](../../spikes/spike-b-seccomp/README.md) ran the same static
musl executable in Ubuntu and Alpine across two host environments. The runtime
must work without installing a language runtime inside a customer's image and
must manage Linux syscall, capability, process and file-descriptor lifecycles.

Rust and Go are the considered alternatives. The strongest local evidence is
the working Rust experiment and existing workspace/CI. There is no equivalent
Go implementation, size/startup comparison or team skills survey in these
spikes; this decision makes no claim that Rust benchmarks faster than Go.

## Decision

We will implement the injected agent runtime, launcher and Linux sentinel in
Rust, targeting static musl builds for the initially tested Linux x86-64
containers. Windows hosts still run these components in Linux containers under
Docker Desktop/WSL2; this is not a Windows-native seccomp port. Port ARM64 and
other kernel configurations only after separate feature and compatibility tests.

We will keep unsafe Linux ABI and ioctl operations in small reviewed modules,
document their invariants, use explicit descriptor ownership and cleanup, and
test cancellation, races and process termination. Static linking and Rust's
type system do not establish policy correctness or remove unsafe-code review.
Production crates may draw on spike findings but must not import spike code.

We will retain Python for the supervisor and gateway and TypeScript for the UI.
Go remains the fallback if the team cannot maintain the Rust implementation;
reopening this choice requires a comparable static Go prototype, both-image
tests, lifecycle measurements and an ownership assessment before a rewrite.

## Consequences

SA-12 and SA-35 include native builds, ABI reviews and feature checks. The team
must assign a Rust reviewer and document toolchain/target reproducibility.
Maintaining the measured language avoids a speculative rewrite, while binding
the project to Rust skills and explicit unsafe-boundary review. Rust does not
resolve the security limitations in [ADR-0007](ADR-0007-interception-architecture.md).
