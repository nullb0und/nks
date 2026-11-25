# Docker Desktop egress validation

**Unvalidated on real Docker Desktop.** This procedure is for a Windows
supervisor using Docker Desktop's WSL2 backend in Linux-container mode. Record
results before drawing conclusions about Desktop isolation or DNS.

## Prepare

1. Enable the WSL2 engine, select the Desktop context, and use the existing
   Desktop bridge configuration. Keep the default bridge available and IPv4
   enabled. Record the Docker Engine version (28.0 or later) and any changed
   network settings. The harness creates a fresh isolated bridge per session
   and one scoped shared outbound bridge.
2. Stage the existing static Linux x86-64 `sa-agent` binary on a Windows path
   Docker Desktop can share. Build it in WSL if needed. It runs in the Linux
   container. Run the supervisor and pytest from **Windows PowerShell**, using
   a Windows Python environment prepared with `uv sync --locked`. Starting
   pytest from WSL would select the native Linux Unix-socket path.
3. Populate the Desktop engine with the existing local `alpine:3.20`,
   `saw/ubuntu-python:1.0.0`, `saw/build-tools:1.0.0`, `saw/node:1.0.0` and
   `sa-egress:1.0.0` images. If building egress locally, use
   `uv run --no-sync python infra/dev/build_sa_egress.py --tag sa-egress:1.0.0`
   and record its printed ID. The validation script uses existing images.
4. Reserve TCP 18765 for the host preflight and positive controls. The
   supervisor releases it after preflight, and the matrix binds it again.
   If Windows firewall rules block the Desktop backend from reaching that
   listener, arrange the narrowly scoped allowance with the administrator.
   The harness never changes firewall rules. Desktop additionally needs
   container-to-host reachability for **two supervisor-assigned TCP ports**,
   the per-session agent-channel listener and the separate proxy-role
   listener. Docker Desktop's handling of these loopback listeners still
   needs verification. Linux's A4 Unix sockets have no such dependency.
   For an extra LAN probe, the chosen IPv4 address must present a reachable
   positive control on the same TCP port. An IP on the Windows host can
   use the matrix's wildcard listener. An address on a separate machine
   requires an independently managed listener there.

## Run the matrix

From the Windows checkout root, in PowerShell:

```powershell
$egressId = docker image inspect --format '{{.Id}}' sa-egress:1.0.0
.\infra\dev\verify-desktop-egress.ps1 -AgentBinary .tools\runtime\agent -ImageId $egressId -PreflightPort 18765
```

Optionally add `-LanHost <IPv4-address>`. The script records Windows, WSL,
Desktop and Engine versions and the selected context. It assigns a fresh
`sa.test` label to each run, checks leftovers, and writes probe output under
`.tools/desktop-egress-evidence`. It stops on scoped leftovers. When a probe
fails, retain its output and address the cause before accepting that row.

Review these gates in the output:

- **Isolation.** Raw public TCP, UDP, ICMP, metadata, IPv6, host addresses and
  gateways, optional LAN address, and another session must be inaccessible.
  UDP and ICMP require a kernel routing error such as `ENETUNREACH`; a
  permission failure or lack of a reply is insufficient. The plain bridge
  must first reach the known host listener. VM-only bridge gateways have
  no corresponding Windows listener and are negative-only checks.
- **Routes and identity.** On the session subnet only the fixed egress IP
  may answer on 3128 and 8765. Egress A must reach the positive-control
  listener on egress B's outbound address, where B's proxy and relay ports
  must remain closed. Confirm the host mapping is present only in egress
  (and the temporary positive-control container), and that the agent has no
  proxy-role token or socket mounts. Record whether external DNS resolves
  from the agent. The harness reports the observation without assuming it.
- **Runtime and failure behavior.** The real Linux runtime must heartbeat
  and complete a task via the relay. An invalid bearer via the relay must
  get HTTP 403 even with the correct authority. During egress death both
  agent-facing listeners must become unavailable. After recovery the same
  egress address must serve requests, and the relay must again forward the
  authenticated channel handshake to the supervisor. An HTTP 403 for an
  invalid bearer after recovery proves that forwarding has resumed.
- **Packages, audit and timing.** Run the five balanced package-manager cases
  plus the actual runtime exec and HTTP cases. Check allowed and denied
  verdicts, correlated admissions and closing byte counts, and valid hash
  chains. Record the first CONNECT, cached p50/p95/p99 and sample count.
  The cache-hit p95 must be below 30 ms. This timer includes veth and
  the real audit acknowledgment and ends at HTTP 200 before upstream TLS.
- **Cleanup.** Stop and kill must leave no scoped containers, networks,
  volumes, per-session credentials or sockets. The shared bridge disappears
  when the last supervisor closes it. Inspect `sa-egress-out` by name.
  Keep failure logs and audit evidence in the test temp directories. The
  script never prunes or changes unrelated resources.

## Results template

Paste into [Spike A](../../spikes/spike-a-channel/README.md). Record failures,
skips and operator prerequisites as well as successes. Do not include tokens.

| Item | Expected evidence | Observed |
| --- | --- | --- |
| Windows / WSL / Desktop / Engine / context | Version output and Linux engine on WSL2 | Unvalidated |
| Supervisor and bridge setup | Windows process, named bridge and run IDs | Unvalidated |
| Preflight and host controls | Real positive control at the selected port, target-by-target negatives | Unvalidated |
| Raw IPv4 TCP / UDP / ICMP / IPv6 / metadata / LAN | No connection, routing errors and any LAN skip reason | Unvalidated |
| Same-session and cross-session scan | Only fixed egress ports reachable; positive controls pass | Unvalidated |
| Shared bridge | Control open; outbound 3128 and 8765 closed | Unvalidated |
| Host mapping and token mount | Egress-only mapping; role authenticates; agent has no role credentials | Unvalidated |
| Internal DNS | External lookup resolves or fails, with observed result | Unvalidated |
| Relay and runtime | Heartbeat, task, invalid bearer denied, outage and recovery | Unvalidated |
| pip / npm / APT / real runtime tools | Allowed and denied outcomes with valid audit chains | Unvalidated |
| Latency | First sample, warm-ups, sample count, p50/p95/p99; p95 < 30 ms | Unvalidated |
| Stop / kill / shutdown | Scoped Docker and credential leftovers empty | Unvalidated |
