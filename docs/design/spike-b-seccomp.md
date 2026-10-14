# Spike B: seccomp notification findings

- **Status:** completed experiment; retained code is archived.
- **Date:** 2026-10-14.
- **Scope:** launcher/sentinel notification mechanism, host verdicts, failure
  behavior and latency on Linux Docker Engine and Docker Desktop/WSL2.

The experiment passed **48/48 scenarios**: 24 on each host environment, using
Ubuntu/glibc and Alpine/musl containers. The same static executable was used
on both hosts. This note records the measured results and recommendations for
subsequent runtime implementation.

| Host environment | Kernel | Docker Engine | Matrix |
| --- | --- | --- | --- |
| Windows Docker Desktop / WSL2 | `6.6.114.1-microsoft-standard-WSL2` | `29.8.2` | 24/24 PASS |
| Kali Linux 2026.2 in VirtualBox | `6.19.14+kali-amd64` | `28.5.2+dfsg4` | 24/24 PASS |

Kali ran its own daemon at `unix:///var/run/docker.sock`; the runner's kernel
matched the engine's kernel. The Linux results cover a VM, not bare-metal
performance. Default Docker seccomp was active on both hosts, and AppArmor was
also active on Kali.

Evidence and reproduction:

- [WSL2 measured report](../../spikes/spike-b-seccomp/MEASURED.md).
- [Linux Engine measured report](../../spikes/spike-b-seccomp/MEASURED-LINUX.md).
- [Archived experiment and run instructions](../../spikes/spike-b-seccomp/README.md).
- Raw observations are preserved locally in
  `spikes/spike-b-seccomp/results/results.json` and
  `spikes/spike-b-seccomp/results/native-linux/results.json` (generated, ignored
  by Git). The saved reports retain the environment, image IDs, binary digest,
  scenario outcomes and quantiles.

Static binary SHA-256: `4748ebb7782acd6bef6948d43ebf03b1ebc974a16f485399bc9aa51c317efdd2`.

## Recorded latency

All numbers below are p50 microseconds, with 500 samples per path and 20 warm-ups.
The local rule uses an immutable scalar getppid allow; the host path forwards
that same syscall to the fake supervisor. Different VM/engine/CPU configurations
limit causal comparisons between the hosts.

| Host | Container image | Baseline | Local rule | Host rule |
| --- | --- | --- | --- | --- |
| WSL2 | sa-test-ubuntu | 0.24 | 51.86 | 1145.60 |
| WSL2 | sa-test-alpine | 0.29 | 50.56 | 1113.27 |
| Linux Engine / Kali VM | sa-test-ubuntu | 0.24 | 240.40 | 1040.82 |
| Linux Engine / Kali VM | sa-test-alpine | 0.26 | 241.26 | 1055.33 |

## Architecture reviewed

The root design puts policy, provider access, host tools, container lifecycle
and audit state in the host supervisor. The non-root agent requests tools; the
separate root sentinel handles kernel notifications. The gateway holds model
credentials. UI, supervisor, gateway and the Rust runtime currently contain
versioned skeletons; the shared schemas define an envelope, bare verdict,
policy and audit record. Spike A is the working channel experiment.

Spike B exercises only the syscall/sentinel/host-rule portion of that design.
It uses a fake host policy and a controlled probe instead of the eventual agent
loop. Production services, schemas and the runtime workspace were not changed.

## Measured conclusions

1. **Both measured kernels support the mechanism.** NEW_LISTENER, SCM_RIGHTS handoff,
   RECV, ID_VALID, SEND, ADDFD and atomic ADDFD+SEND worked in both existing test
   images with Docker's default seccomp profile enabled. One static musl binary
   served both images. Forked descendants remained filtered, and the dynamic
   Python workloads exercised each image's own libc.

   The dynamic probe caught a real libc difference: Alpine/musl's open added
   O_LARGEFILE, while the Ubuntu Python request did not. Initially the broker's
   restricted flag set rejected it. Accepting that flag made the same Python
   workload usable on both images; raw syscall probes alone missed this.

   The Linux run used Kali 2026.2 in VirtualBox, kernel 6.19.14+kali-amd64 and
   Docker Engine 28.5.2+dfsg4 at unix:///var/run/docker.sock. The runner and
   engine reported the same kernel. Default seccomp and AppArmor stayed active;
   all 24 scenarios passed without changing the experiment code or binary.

2. **Root uid is not enough after capability drop.** The separate-uid control
   without SYS_PTRACE could not copy the bootstrap exec pathname and denied it.
   The split profile worked with startup SETUID/SETGID and runtime SYS_PTRACE/KILL.
   SETUID/SETGID were removed from the sentinel after fork. The agent ran with
   uid 10001, no-new-privileges and zero effective capabilities. This is a change
   required in the eventual container-start design, not a reason to give the
   agent capabilities. `process_vm_readv` uses ptrace access checks.
   [Linux process_vm_readv documentation](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)

3. **Full capability drop works only as a weaker control here.** With both
   processes uid 10001, the parent could read its descendant's memory and the
   suite passed. The agent's harmless `kill(sentinel, 0)` also succeeded, unlike
   the split-uid case. Thus a PASS for `full-drop` does not mean that profile
   satisfies sentinel isolation.

4. **File opens can use copied arguments and fd injection.** The broker opened
   its copied path under an anchored fixture directory using openat2 and
   RESOLVE_BENEATH/NO_MAGICLINKS/NO_SYMLINKS, then injected the fd. Both ADDFD
   variants worked and preserved the requested CLOEXEC flag. A second tracee
   thread changed the pathname during a held verdict; the fd still referenced
   the originally approved fixture. A symlink to the blocked fixture failed
   in the broker and yielded EPERM to the agent.
   [Linux openat2 documentation](https://man7.org/linux/man-pages/man2/openat2.2.html)

5. **Stale IDs must be checked before applying an allow.** A descendant was
   killed while its allow response was delayed. ID_VALID rejected the abandoned
   request and its O_CREAT pathname was not created. This proves that particular
   cancellation schedule; a cancellation after the final validity check can
   still overlap broker side effects. Even atomic fd injection does not roll
   back an earlier open/create/truncate.

6. **Failure is closed, but listener loss is not a container-kill mechanism.**
   Closing the last listener returned ENOSYS for the blocked notification.
   The process can still run syscalls that the filter allows. A separate host
   watchdog therefore remains required. In this rig the host killed sentinel
   PID 1 through Docker, and both containers exited 137. A blocked syscall can
   return ENOSYS briefly before namespace teardown finishes. Killing PID 1 from
   inside its own PID namespace is not a valid fault injection method.
   [Linux PID namespace documentation](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)

7. **Supervisor errors stop the whole workload.** Timeout, EOF, wrong response
   ID and bad token all ended with exit 124. The sentinel denied the current
   notification and killed the agent process group. No completed workload
   summary was emitted. An agent may observe the refusal before its termination;
   that is expected, and no success is returned for the rejected operation.

8. **The outer Docker filter wins for some syscalls.** In the split profile,
   ptrace/openat2/execveat reached the sentinel and were denied. The mount, bpf
   and io_uring probes got EPERM without corresponding host notifications.
   Those are measured outer-filter denials, not proof that sentinel saw those
   calls. The experiment never disabled Docker seccomp or used privileged mode.

9. **Desktop host loopback worked.** The Windows supervisor listened on
   127.0.0.1 at an ephemeral port and was reachable through host.docker.internal
   from both containers. This adds the previously missing Desktop observation
   to Spike A; it does not change Spike A's native-Linux bridge/loopback result.

10. **The Linux bridge path also worked.** On Kali the supervisor bound only
    172.17.0.1 at an ephemeral port. Docker's host-gateway alias let the
    containers reach it using host.docker.internal. No firewall change was
    needed in this VM. The runner discovered the bridge address automatically;
    it did not use the Windows supervisor or Docker Desktop daemon.

## Latency interpretation

The baseline, local-rule and host-rule cases time the same raw getppid syscall,
with 20 warm-ups and 500 recorded samples. The local `cached` path is an already
installed immutable scalar allow rule; it never caches mutable paths or network
destinations. The host path includes kernel notification, JSON, TCP and Python
rule handling. In the Desktop run it crosses the VM boundary to Windows; in
the Kali run the supervisor runs on the Linux host within the same VM.
Neither path uses an AI judge.

Observed local-rule p50 was about 50–52 us on WSL2 and 240–241 us on the Kali
VM. Host-rule p50 was about 1.11–1.15 ms and 1.04–1.06 ms respectively. These
are distinct virtualized environments with different kernels, engine/Python
versions, CPU allocation and freshly built test-image IDs. They are not a
controlled comparison that isolates a kernel or virtualization effect.

The run supports keeping established syscall rules local to the sentinel.
It does not establish a cache design for pathname-based authorization, a
performance target on bare-metal Linux, or performance for arbitrary agent loads.
Use the recorded quantiles, not a claimed universal latency.

## Changes needed before production

- Treat pointer-based CONTINUE as observational/experimental. The fixture
  exec/connect allow decisions still have TOCTOU; copying their arguments does
  not make the kernel consume the copies. Exec policy needs an independent
  kernel/filesystem boundary, and network policy needs the proposed egress
  boundary. Kernel docs explicitly warn against using notification alone as a
  security policy. [seccomp user notification notes](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)
- Design a least-privilege sentinel lifecycle around the measured capability
  requirements, with an external watchdog and protected token/channel/fds.
  Restrict sentinel capabilities separately from the agent. Verify under user
  namespaces, rootless engines and target LSM policies.
- Define broker credential and filesystem semantics. This fixture uses the
  sentinel's credentials, not transparent agent access checks. Production must
  handle dirfds, credentials, namespace changes, object identity/hardlinks,
  special files, and cancellation side effects before offering general opens.
- Add a real syscall inventory. This filter is deliberately incomplete; default
  ALLOW is only for the spike. Existing writable fds and alternative I/O APIs
  need a filesystem/LSM boundary. Keep architecture guards, restrict filter
  replacement, and validate concurrency/signals across the required workloads.
- Select a kernel floor by features: user notification is older than ADDFD;
  ADDFD is available since 5.9 and atomic ADDFD+SEND since 5.14. This runner's
  default atomic profile needs the latter and fails closed when emulation is
  unsupported; `addfd-separate` does not prove operation on an older kernel.
  [seccomp ioctl documentation](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)
- Replace the spike protocol with the real schema-backed channel, heartbeat,
  correlated verdict deadlines and host audit record. No production contract
  changes are proposed by the JSONL fixture.

## Follow-up beyond this spike

The planned Linux Engine and WSL2 experiment is complete. Production follow-up
includes bare-metal performance, other kernels, ARM64 after an explicit port,
rootless/user namespace configurations and representative multi-threaded agent
workloads. These extend the two measured environments. The archived experiment
and the measured limitations above provide the evidence for subsequent runtime
work; implementation decisions that change the architecture belong in an ADR.

Reference for filter precedence, architecture checks and inherited filters:
[Linux kernel seccomp documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html).
