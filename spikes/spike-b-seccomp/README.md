# Spike B — seccomp user notification (ARCHIVED)

**Completed 2026-10-14. Archived experiment retained for reproducing the results;
the code is no longer maintained.** Findings are recorded in the
[design note](../../docs/design/spike-b-seccomp.md).

Docker Desktop / WSL2 and native Docker Engine on a
Kali Linux VirtualBox VM: 24/24 scenarios passed on each, using Ubuntu and
Alpine containers. Nothing here is imported by the production runtime or
included in repository CI. See [FINDINGS.md](FINDINGS.md) for the architectural
conclusions, [MEASURED.md](MEASURED.md) for WSL2, and
[MEASURED-LINUX.md](MEASURED-LINUX.md) for the separate Linux Engine run.

The question from the root README §§5.2, 10, 14: can a launcher install a
seccomp notification filter, pass its listener to a separate sentinel, and
enforce host verdicts under Docker hardening? What does this require on WSL2,
what happens on failures, and how expensive is the syscall path?

## Run

Prerequisites: Python 3.12+, a Linux x86-64 Docker engine, Docker Buildx, and
internet access for the first build. No host Rust toolchain or Python packages
are required. The runner builds a static musl executable and checks it with
Clippy, then injects the **same binary** read-only into the existing
`sa-test-ubuntu` and `sa-test-alpine` images. Missing default test images are
built from `infra/images/` automatically.

From the repository root, in Windows PowerShell:

```powershell
python spikes/spike-b-seccomp/run.py
```

Or use the repository's environment:

```powershell
.\.venv\Scripts\python.exe spikes/spike-b-seccomp/run.py
```

On a Linux host running its own Docker Engine:

```sh
python3 spikes/spike-b-seccomp/run.py
```

The Kali validation reused the previously built static executable to keep its
SHA-256 identical to the WSL2 run:

```sh
python3 spikes/spike-b-seccomp/run.py --skip-build --iterations 500 --output spikes/spike-b-seccomp/results/native-linux
```

The host supervisor binds `127.0.0.1` for Docker Desktop. This was measured
with the runner on **Windows**, not inside a WSL distribution. With a local
Linux Docker Engine it instead binds the bridge gateway, discovered via
`docker network inspect bridge`, and adds the host-gateway alias. The latter
worked on Kali with a 172.17.0.1-bound supervisor; no firewall change was needed
on that VM. Other Linux firewall configurations may need a narrow rule (Spike A).
For a remote/rootless engine or a runner inside WSL, select addresses that
actually reach that runner:

```sh
python3 spikes/spike-b-seccomp/run.py --bind <host-interface-IP> --host <IP-visible-to-container>
```

Useful subsets, after the first build:

```sh
python3 spikes/spike-b-seccomp/run.py --skip-build --scenarios split no-ptrace
python3 spikes/spike-b-seccomp/run.py --skip-build --scenarios listener-loss sentinel-death
python3 spikes/spike-b-seccomp/run.py --skip-build --images sa-test-alpine --iterations 1000
```

Each invocation writes `results/results.json` (observations, host events,
inspected flags, stdout/stderr) and `results/REPORT.md` (matrix and timings).
Use `--output` to keep separate runs. Generated results and the binary under
`artifacts/` are ignored by Git. A failed assertion returns exit 1; setup errors
return 2. Expected denial/failure scenarios count as PASS only when their
specific failure behavior is observed.

The separate Linux observations are in `results/native-linux/results.json`;
`environment.json` records engine/VM/image details, and `preflight.json` records
source-transfer checks. These generated files are ignored by Git. The compact
Linux report is saved as `MEASURED-LINUX.md`.

Containers have unique names and the `sa.spike=b` label. Cleanup removes only
containers created by that invocation, including on timeout. No Docker socket
or host project directory is mounted inside the agent container. The only host
mount is the read-only executable directory; all writable fixtures are in the
container's `/tmp` tmpfs. An externally killed runner can leave a labelled
container; inspect it before removing it.

## Implementation

```text
Windows / Linux host                    Hardened Linux container
run.py fake supervisor                  spike-b (sentinel, PID 1)
  token + id + syscall summary   <---TCP---  |
  {id, allow}                   ---TCP--->  | fork
                                           v
                                        launcher child
                                          drop uid/gid to 10001
                                          set no_new_privs
                                          install BPF + NEW_LISTENER
                                          --SCM_RIGHTS--> sentinel
                                          close listener + control sockets
                                          exec spike-b --probe
                                             |
                                  kernel blocks notified syscalls
                                             |
                                  sentinel: copy args / host verdict /
                                  ID_VALID / deny, CONTINUE, or ADDFD
```

The three roles share one standalone Rust binary to keep the experiment small.
The production `runtime/` launcher and sentinel remain skeletons. The Python
supervisor is a disposable rule fixture, not the production service or gateway.

| File | Purpose |
| --- | --- |
| `src/filter.rs` | x86-64 BPF filter, architecture/x32 checks, write-open flag routing |
| `src/linux.rs` | kernel-sized notification buffer, ioctl responses, fd handoff, argument copying, capability reduction |
| `src/sentinel.rs` | PID-1 watchdog, launcher fork, supervisor channel, bounded file broker |
| `src/probe.rs` | disposable workload, descendants/threads, dynamic Python probe, latency samples |
| `run.py` | authenticated host rules, container matrix, fault injection, assertions, reports |
| `Dockerfile` | pinned Rust toolchain, Linux Clippy, static ELF check and artifact export |

Spike wire format: newline-delimited JSON over one TCP connection per
sentinel. A request contains `token`, `id`, `type: syscall`, `syscall`, `nr`,
`pid`, and copied arguments where applicable. Response is exactly
`{"id": "...", "allow": true/false}`. Agents see only kernel results/errors.
The token is removed before the launcher fork and omitted from saved logs.
The sentinel rejects EOF, timeouts, malformed/oversized replies, unknown fields,
wrong IDs and non-boolean verdicts, then stops its workload. This deliberately
does not change or implement the production WebSocket/envelope/audit schemas.

## Matrix

Every scenario runs independently on both images (24 cases by default).

| Scenario | What PASS means |
| --- | --- |
| `baseline` | Same `getppid` syscall runs without the inner notification filter |
| `split` | Root sentinel and uid-10001 agent; all workload checks pass |
| `remote` | Every benchmark notification goes to host rules |
| `full-drop` | Same-uid control works with zero capabilities; signal-access check demonstrates missing uid separation |
| `no-ptrace` | Cross-uid pointer copy fails and the bootstrap exec is denied |
| `addfd-separate` | Non-atomic ADDFD + SEND variant passes the same workload |
| `listener-loss` | Last listener is closed while a syscall is blocked; agent gets ENOSYS |
| `sentinel-death` | Host sends SIGKILL to PID 1 while a syscall is blocked; container exits 137 |
| `supervisor-timeout` | Missing verdict stops the workload; sentinel exits 124 |
| `supervisor-disconnect` | EOF stops the workload; sentinel exits 124 |
| `supervisor-malformed` | Wrong reply ID stops the workload; sentinel exits 124 |
| `bad-token` | Host rejects the session; sentinel exits 124 before workload exec |

The successful suite covers read-only opens, write-open/creat allow and deny,
O_RDONLY with O_CREAT/O_TRUNC, CLOEXEC preservation, invalid pointers,
fork/exec inheritance, a real Python write/network workload, connect allow/deny,
unlink/rename variants, mount/ptrace/bpf/openat2/execveat/io_uring denials,
filter replacement, copied-path mutation, and stale notification cancellation.

All normal cases retain Docker's default seccomp profile, read-only rootfs,
no-new-privileges, no host PID namespace, CPU/memory/pid limits, and a noexec
tmpfs. The split-uid profiles initially add only SETUID, SETGID, SYS_PTRACE and
KILL to `--cap-drop ALL`. After fork the sentinel keeps just SYS_PTRACE and
KILL; after uid drop the agent has zero effective capabilities.
`no-ptrace` omits SYS_PTRACE; `full-drop` starts both processes as uid 10001.

## Limits

This is a mechanism probe, not a complete sandbox. Its filter intentionally
allows unlisted syscalls and ordinary read-only opens. It does not cover
inherited writable fds, mmap writes, every filesystem API, all network families,
arbitrary dirfds/namespaces, heartbeat/reconnect handling, or production policy
and audit logging. `execve` and the allowed fixture `connect` use CONTINUE;
copied pointer arguments can still change before the kernel uses them.

The file broker accepts only explicit fixture paths, restricted flags, and
AT_FDCWD for openat. It operates with sentinel credentials, in the same mount
namespace. Atomic ADDFD protects fd delivery, not every filesystem side effect
or filesystem-object race. See [FINDINGS.md](FINDINGS.md) before using any of
these conclusions in a production design.
