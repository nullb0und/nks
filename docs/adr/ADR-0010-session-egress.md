# ADR-0010: Isolate managed sessions and route egress through a proxy

- **Status:** proposed
- **Date:** 2026-11-19
- **Deciders:** nks

## Context

SA-31 requests ADR-006. SA-31 owns Docker isolation and SA-30 owns the egress
proxy. [The channel ADR](ADR-0006-container-host-channel.md) and
[Spike A, experiment A4](../../spikes/spike-a-channel/README.md) established the
native Linux Unix socket path. The managed runtime currently uses an ordinary
bridge on Windows. The Rust HTTP tool's `.no_proxy()` setting needs a separate
managed-mode change before real-image acceptance.

The maintainer observed the following on native Linux (CachyOS), using rootful
Docker Engine 29.10.0, cgroup v2 and the iptables firewall backend:

- Docker accepted `docker network create --internal --ipv6=false -o com.docker.network.bridge.gateway_mode_ipv4=isolated`.
- A container on that network had no default route. Raw TCP and ICMP to
  `1.1.1.1` failed.
- Docker's embedded DNS at `127.0.0.11` returned `SERVFAIL` for external names.
  The Linux setup needs no additional resolver.
- The container received the first host address (`x.x.0.1`). This configuration
  reserves no IPv4 gateway address on the internal network.
- The isolated bridge accepted `--subnet 10.213.7.0/28 --ip-range 10.213.7.8/29`.
  An automatically addressed container received `10.213.7.8` and had no default
  route. An explicitly addressed container at `10.213.7.2`, outside the dynamic
  range, was reachable from the agent.
- After joining a plain bridge, the explicitly addressed container acquired a
  default route via that bridge, reached the internet and resolved DNS. DNS
  could return an IPv6 address while the bridge had IPv6 disabled.
- `enable_icc=false` failed on this host with `br_netfilter` unavailable.

Docker Desktop isolation and embedded DNS behavior remain unverified. The team
has no Desktop runner for this work.

## Decision

### Network and lifecycle

- Create an IPv4-only internal bridge `sa-net-<first 16 UUID hex chars>` for
  each session with `sa.managed=1` and `sa.session=<full UUID>`. Apply
  `com.docker.network.bridge.gateway_mode_ipv4=isolated`. Only the agent and
  its egress container join this bridge. Only egress joins the dedicated normal
  bridge `sa-egress-out` as well.
- Require Docker Engine 28.0 or later. Use a behavioral preflight to verify
  that gateway and host ports are unreachable from the agent. Treat Engine
  version and successful network creation as prerequisites for that check.
- Default the configurable IPv4 pool to `10.213.0.0/16` and derive a `/28`
  from a deterministic UUID-derived starting slot. Skip existing Docker IPAM
  blocks and this supervisor's reservations. Retry at most eight attempts
  on overlapping pool errors. Fail closed if no candidate remains. Verify
  the network's isolation, IPv6 setting, ownership labels and IPAM after creation.
- Use subnet base + 2 for egress and limit Docker auto-assignment to the upper
  `/29` starting at base + 8. Create the session network, create egress at
  its explicit internal IP and attach it to `sa-egress-out`, then start it.
  Wait for running state and health when configured before creating the agent.
  The agent joins only its session bridge and publishes no ports.
- Ensure `sa-egress-out` on demand as a plain bridge with default options and
  labels `sa.managed=1` and `sa.role=egress-out`. It has no `sa.session` label.
  Ownership requires both its exact name and labels. Remove it only during
  shutdown or orphan cleanup when it is empty, using Docker's normal removal
  operation. Use internal-address service binding and proxy destination checks
  for isolation from other egress containers. Relying on `enable_icc=false`
  would require bridge netfilter support that is unavailable on the measured host.
- Stop the agent and remove it or disconnect it when retained. Remove egress,
  then the session network. Track Docker IDs through partial launches and
  attempt later cleanup steps when one fails. Startup cleanup matches both
  names and ownership labels and skips sessions active in this supervisor.
  Resume within the same supervisor lifetime recreates the network with its
  saved subnet, starts egress at the same address, then reattaches and starts
  the retained agent. If the saved subnet becomes occupied, resume fails closed.
- Docker-touching tests may create and remove only resources labeled
  `sa.managed=1` and scoped to their unique `sa.test` run label. Verify external
  DNS on each target. If a target forwards
  external queries, record it and seek a new resolver decision before adding
  resolver behavior.

### Proxy and supervisor transport

- On the internal egress address, listen for HTTP proxy requests on TCP 3128.
  Supply `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy` and `https_proxy` with
  `http://<egress-ip>:3128`. Set `NO_PROXY` and `no_proxy` to empty strings.
- On native Linux, the agent uses only the read-only A4 Unix socket mount.
  The proxy opens a separate authenticated WebSocket over a second per-session
  Unix socket in a protected host directory. Phase 4 mounts that socket file
  and its separate token file into egress only. The agent receives neither
  file nor the directory, and the Linux egress role binds no TCP listener.
  On Docker Desktop with the WSL2 backend, run a TCP relay at the
  internal egress address on port 8765. Its sole upstream is the supervisor's
  per-session runtime port via `host.docker.internal`. The agent authenticates
  end to end. The proxy uses a separate supervisor loopback TCP port through
  `host.docker.internal`. Bind the proxy and relay to the internal egress address and
  publish neither port on the host. The relay forwards opaque TCP to the one
  upstream selected at launch. It accepts no client-supplied destination,
  preserves TCP half-closes, limits concurrent clients, and relies on the
  channel's own heartbeats for idle detection.
- Use the [egress role schema](../../schemas/egress-message.schema.json) on a
  WebSocket negotiated as `sa.egress.v1`, with a 4096-byte limit per message.
  Use `/sessions/<uuid>/egress` with its own random per-session bearer token.
  Store the token in a private file and compare its hash in constant time.
  The control API never discloses it. Accept one proxy peer and bind its
  role and session before dispatch. Check both on every message and enforce
  message direction at the supervisor boundary. The existing agent schema and
  credentials retain their own scope.
- The proxy sends `net.connect` with the checked destination and a connection
  ID. Its envelope `id` is the request correlation ID, echoed in
  `verdict.payload.id`. Each audit envelope has its own ID and uses
  `payload.connection_id` to join all records for the connection. `net.audit.ack`
  correlates to an audit envelope ID and reports queue acceptance. The proxy
  sends requests and audit events. The supervisor sends verdicts and audit
  acknowledgments. The admission event includes the checked destination for
  both a fresh allow and a cache hit. Project `net.connect` to the existing
  RequestHandler and SA-13 matcher as host, port, protocol and SNI when
  present. Destination IP and connection ID are audit metadata. Without an
  explicit `policy_ref`, egress defaults to deny.

### Proxy decisions, limits and audit

- Resolve A and AAAA once per connection and reject the whole answer set if
  any member is non-global or matches a configured host gateway or Docker
  network. Check IPv4-mapped IPv6 and the well-known NAT64 prefix
  `64:ff9b::/96` using their embedded IPv4 addresses. Select a numeric IPv4
  address from an A answer and dial it directly. An AAAA-only answer is denied
  because `sa-egress-out` has no IPv6. Supply host gateways and Docker-network
  CIDRs that could appear globally routable via `SA_EGRESS_BLOCKED_NETWORKS`.
- On a cache miss, send the actual port to the supervisor and accept only a
  correlated `net.connect` verdict within five seconds. The default 80/443
  policy and its exceptions belong to the supervisor. Cache only allow
  verdicts for 60 seconds per session, normalized host and port. A hit runs
  the same parsing, DNS and address checks, requires an acknowledged admission,
  and still runs CONNECT SNI validation. A hit does not extend the TTL.
  On successful policy reload the supervisor sends `cache.flush` and pauses
  new admissions on that link until the proxy discards the cache generation
  and acknowledges the flush. Reconnection starts a fresh cache generation.
- For CONNECT, get a verdict and an admission acknowledgment before sending
  `200 Connection Established`. The verdict and admission have null SNI
  because the client sends the ClientHello only after tunnel establishment.
  Read one bounded TLS record, require DNS SNI that matches the normalized
  CONNECT host, then dial and forward that record unchanged. A failure after
  `200` closes the tunnel and reports the observed SNI, if usable, in a local
  denial event. Non-TLS CONNECT and IP-literal SNI are outside v1.
- Reject the ECH extension `0xfe0d`. Browsers that send a GREASE ECH extension
  may also be rejected because the proxy does not distinguish it from real
  ECH. The proxy never decrypts TLS. See [RFC 9849 section 6.2](https://www.rfc-editor.org/rfc/rfc9849#section-6.2).
- Plain HTTP accepts one absolute-form request per client connection. Require
  the URI and `Host` authority to match, reject ambiguous framing, and send
  origin-form with `Connection: close`. Forward only the declared body and
  drop any later client bytes.
- Enforce 64 concurrent connections, a five-minute idle timeout and a one-hour
  maximum connection lifetime. The 65th concurrent connection gets a generic
  `403` and a `net.limit_exceeded` audit event. The optional upload cap counts
  bytes per session and defaults to off. Measure uploads in either mode. The
  upload counter resets when the proxy restarts. Count bytes handed to the
  opposite socket, including forwarded HTTP framing and the original
  ClientHello exactly once. Proxy-generated responses do not count.
- Send an audit event for each connection decision, with `cached=true` for an
  allow-cache hit and `cached=false` otherwise. Queue acceptance is sufficient.
  Audit each verdict as `policy.verdict`. Audit proxy events as `net.admission`,
  `net.denial`, `net.limit_exceeded` and `net.close`. Send an ACK only after
  AuditWriter accepts the records. If the proxy's best-effort backlog fills,
  it includes the dropped count in its next deliverable event. Audit that
  count as `net.audit_gap` in the same queue operation as the event. Deny
  forwarding if required intake is unavailable, including on cache hits.
  Send a closing event with `bytes_up`, `bytes_down` and `duration_ms`. If
  egress disconnects or the session stops, record an interrupted close for
  each unmatched admission. Omit counters the supervisor did not observe.
  A lost supervisor link terminates admitted tunnels and denies new
  connections while disconnected. The link handles reconnection. Session stop
  also terminates admitted tunnels. Session pause and policy reload leave
  admitted tunnels running under the normal limits. Denial and close delivery
  is best-effort when the link is unavailable.
### Local egress image

Build `sa-egress:1.0.0` with `infra/dev/build_sa_egress.py`. The script
stages only the egress Python sources, the Dockerfile and the pure-Python
`websockets` 16.1.1 wheel. It uses the URL and SHA-256 from `uv.lock`, or
accepts the same wheel from local storage via `--wheel`. The Dockerfile
rechecks its hash and extracts it with the standard library. The final image
contains Python and the egress package with the link dependency. The base is
`alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc`.
The v1 APK install is `apk add --no-cache python3` and checks for Python 3.12.
The APK version and index are unpinned, so rebuilding can require repository
access and produce a different image ID even with the same base and wheel.

The build script reads the local engine's image ID and emits that
`sha256:…` on stdout. Pass it to the existing `EgressSpec.expected_image_id`.
The manager verifies it before startup and uses the immutable ID for
container creation. V1 requires no egress registry.

The image defaults to UID and GID 10001 with no home or login shell. Phase 4
will supply the supervisor's non-root numeric UID and GID in `EgressSpec.user`
so it can mount the 0600 token file and per-session Unix socket read-only
without changing host ownership or widening permissions. The agent follows the
same private-file and read-only mount convention. On POSIX, its fixed UID
10001 uses an archive upload to set token and config ownership in a stopped
staging container. Egress can use the existing owner directly.

`python3 -m egress` starts the HTTP listener on port 3128 and starts the fixed
Desktop relay when both `SA_RELAY_UPSTREAM_HOST` and `SA_RELAY_UPSTREAM_PORT`
are set. It exits non-zero if a configured service stops unexpectedly.
A disconnected control link retries and leaves the proxy denying requests.
The BusyBox `netstat` health check matches the listening IPv4 address and
port without opening a connection or counting as a client or audit event.

The production EgressSpec uses a read-only root filesystem, drops all
capabilities, enables no-new-privileges and init, and publishes no ports.
Its only tmpfs is a 16 MiB `/tmp` with nosuid, nodev and noexec. Defaults are
64 PIDs, 128 MiB memory with no additional swap, and half a CPU. The daemon
restart policy is disabled. Supervisor restart behavior is part of Phase 4.

### Cached-admission measurements

Native Linux loopback with a real proxy, supervisor and AuditWriter used 320
cached CONNECTs per transport after 30 warm-ups, timed from request-header
write through reading the 200 response. TCP initially took 48.165 ms at p95.
The supervisor's accepted WebSocket TCP socket had TCP_NODELAY disabled, and
the ACK send-to-receive segment accounted for 38.557 ms at p95. Unix had no
equivalent delay. Enabling TCP_NODELAY on the egress WebSocket transport
reduced observed p95 to 5.962 ms over TCP and 5.933 ms over Unix in the same
instrumented test. Audit acknowledgments still follow queue acceptance. The
persistent audit batching, sync and hash-chain semantics are unchanged.
The benchmark prints stage timings and does not enforce a threshold. Phase 4
measures the acceptance target over the real container route.

### Proposed presets

The shipped `strict`, `balanced` and `permissive` files propose explicit TCP
80 and 443 rules for `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`,
`snapshot.ubuntu.com` and `deb.debian.org`. PyPI index and artifact URLs appear
in the lockfile. The [npm registry documentation](https://docs.npmjs.com/using-npm/registry.html)
specifies the default registry. Both Ubuntu catalog Dockerfiles rewrite APT
sources to the Ubuntu snapshot host. The Node catalog image inherits the
Bookworm-slim sources generated by [debuerreotype](https://github.com/debuerreotype/debuerreotype).

Balanced and permissive also propose `github.com` for
[HTTPS clones](https://docs.github.com/en/repositories/creating-and-managing-repositories/cloning-a-repository),
`release-assets.githubusercontent.com` for
[release assets](https://docs.github.com/en/actions/reference/runners/github-hosted-runners),
and `codeload.github.com` for
[release source archives](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives).
Everything else defaults to deny. The maintainer approved the list for
Phase 4. Package-manager requests and actual redirects are verified there.

### Native Linux opt-in

Phase 4a adds `--egress-mode proxy` or `SAW_EGRESS_MODE=proxy`. The default
`off` preserves the existing Linux A4 and Windows launch behavior. The
default stays off because native Linux `network=none` is the more restrictive
profile. On native Linux, proxy mode requires the agent A4 socket, auditing,
a non-root supervisor, and both `SAW_EGRESS_IMAGE` and `SAW_EGRESS_IMAGE_ID`
(or their CLI flags). The ID is passed through `EgressSpec.expected_image_id`.

Open the audit writer and a separate egress-role Unix WebSocket before starting
egress. The proxy token belongs to the supervisor with mode 0600. The token
and socket are mounted read-only into egress alone, which runs as the
supervisor's UID and GID. The agent retains its existing A4 mount and receives
the six standard proxy variables plus the managed client settings below. The manager verifies the local image ID, creates
the isolated bridge, derives the egress address from the actual subnet, starts
egress and checks its health before starting the agent. It inspects the default
Docker bridge and `sa-egress-out` for their IPv4 gateways and blocks both
gateways, the two session and out subnets, and the host addresses found via
`ip -j address show`. An unknown required gateway rejects the launch.

Run the behavioral preflight once per supervisor lifetime and cache either
outcome. Verify Engine 28.0 or later and use the pinned local egress image to
run two short probes. A temporary normal bridge must reach a supervisor IPv4
listener on an ephemeral port by default. This positive control makes an unreachable
listener or a host firewall that hides it an inconclusive result. The
temporary isolated bridge uses the real session bridge settings and verified
IPv6-off IPAM. It must show no default route and must fail to connect to the
same listener via each discovered IPv4 host address and Docker gateway,
including an isolated IPAM gateway when present. UDP and unprivileged ICMP
sends to 1.1.1.1 must fail with no route. Remove the temporary containers and
networks by ID even on failure. Startup cleanup recognizes their managed
names and labels if the supervisor crashed.

On default-deny hosts, set `SAW_EGRESS_PREFLIGHT_PORT` to a dedicated TCP port
from 1024 through 65535 and allow that port from the Docker bridge address
ranges. For example, for local bridges within `172.16.0.0/12` use
`ufw allow from 172.16.0.0/12 to any port <port> proto tcp`. The supervisor
binds the listener for the preflight only and never changes firewall rules.
This allowance is for the positive control and leaves the isolated-network
criteria intact. A refusal is reported separately from a timeout and cannot
satisfy the positive control. Logs record target, network, outcome and
duration. Structural inspection alone cannot show whether host ports are
actually reachable. See the [Docker lifecycle runbook](../runbooks/docker-lifecycle.md#native-linux-proxy-preflight).

Poll egress state every 0.5 seconds during an active launch. The isolated
agent has no route while egress is unavailable. Disable proxy-role acceptance
and record interrupted closes on the old link before retrying. Start the same
container first to preserve its address, and recreate it at that address if
start or readiness fails. Reopen the role after readiness. Back off by
0.5, 1, then 2 seconds, with up to five attempts in a rolling five-minute
window. On exhaustion, remove egress, keep the agent and its A4 channel live,
write `egress.unavailable`, and expose `egress_error` on the session's
container status. Intentional stop and kill cancel pending recovery. Logical
pause and resume keep the channel and supervision alive. A physically
retained agent can reattach to the original subnet within the same
DockerManager lifetime with a live egress spec.

On teardown close the proxy role and remove its private per-session directory.
The managed credential root is `<state-dir>/eg`. Proxy-mode startup cleanup
after Docker orphan removal recognizes same-owner directories named by the first
16 hexadecimal UUID characters, containing only the known token (`t`) and
socket (`e`). It leaves symlinks and directories with unexpected contents
alone. Neither the token nor the proxy-role endpoint is exposed in the
control API or mounted into the agent.

### Phase 4b client and Desktop wiring

Catalog images get a per-session proxy at launch. Both Ubuntu Dockerfiles
rewrite their APT sources to `snapshot.ubuntu.com`. The Node Bookworm Slim
base uses `deb.debian.org`. APT's HTTP and HTTPS transports read the lowercase
proxy environment. Ubuntu Python receives `PIP_PROXY`. Node receives
`npm_config_proxy` and `npm_config_https_proxy`. Their cache overrides point
into `/tmp`. APT can write its lists and cache below `/workspace` under a
read-only root. The approved preset hosts and catalog images remain the same.

The Rust HTTP tool ignores ambient proxy settings by default. A managed
proxy launch explicitly enables the tool's numeric IPv4 `HTTP_PROXY` through
`SA_MANAGED_EGRESS_PROXY=1`. The agent-channel authorization, TLS
verification and no-redirect behavior still apply. The proxy makes its own
admission decision and audits it. The agent binary is supplied by the
existing read-only runtime bind mount.

**Desktop behavior is unvalidated on real Docker Desktop.** A Windows proxy
launch configures the agent to use `ws://<egress-ip>:8765/sessions/<uuid>/ws`.
The egress relay forwards to the dedicated supervisor session port through
`host.docker.internal`. The supervisor accepts exactly the session relay
authority and still requires the agent bearer token. Egress uses a separate
authenticated TCP endpoint and mounts only its token file. The egress
container and the temporary plain-bridge preflight control get the
`host.docker.internal:host-gateway` mapping. The isolated agent does not.
Desktop egress uses UID 10001 because Windows does not expose a POSIX
supervisor UID, and the host credential directory retains its private ACL.

The Desktop preflight uses Windows interface enumeration and requires the
plain bridge to connect via the mapped Desktop host. It checks that the
isolated bridge cannot connect to that address, which the proxy also blocks.
The Engine floor, internal IPv6-off bridge and other behavioral checks remain
in force. Linux keeps its A4 path. The fixed relay and exact Host check were
exercised on Linux with a strict Docker fake and real loopback WebSockets.
Host-gateway behavior, Windows loopback reachability and token mount
readability, internal DNS and the full isolation matrix are still unvalidated
on real Docker Desktop.

### Implementation order

1. Record this contract, its pure launch helpers, and the proxy message schema.
2. Implement network lifecycle using a test-only egress stub.
3. Implement the proxy core with a fake supervisor (3a), the supervisor role,
   dispatch, presets and audit (3b), then the local image and hardening (3c).
4. Integrate the real image and run Linux acceptance. From egress A, verify
   that TCP connections to the external-bridge IP of egress B fail on both
   ports 3128 and 8765. Phase 4b wires package clients and the Desktop relay.
   Phase 4c owns the full isolation matrix, real-Docker latency and Desktop
   validation.
5. Run the Desktop acceptance suite manually from a runbook and record the
   results in Spike A. Unit test the Desktop relay on Linux first.

## Consequences

Managed sessions depend on egress health for network access. Desktop sessions
also depend on the relay for the runtime channel. A restarted proxy starts
with an empty allow cache and upload counter. The host-side audit log preserves
the records that reached the supervisor before interruption.

SA-31 acceptance requires behavioral isolation, channel and cleanup checks on
both target platforms. SA-30 acceptance also requires balanced-preset package
manager tests, audited decisions and a cached decision p95 below 30 ms.
Desktop validation remains pending until the manual run.

Phase 2 exposes explicit DockerManager opt-in via a caller-supplied egress
specification. It provides the internal address to that container as
`SA_EGRESS_BIND_IP`. Managed production launches keep their existing network
modes until Phase 4.

### Phase 4c acceptance evidence

The maintainer verified native Linux managed topology and online egress,
restart and teardown in Phase 4a. In 4b the maintainer verified all five
package-manager cases (pip, npm and APT on all three catalog images) with clean
teardown, then rebuilt the runtime and passed 14 native runtime tests.

The runtime's approved `exec.request` calls `/bin/sh -c` with the environment
inherited from the agent process. There is no child environment clear or
allowlist in the shell tool. The container launch supplies the existing
per-image proxy settings and does not inject proxy-role secrets. Both task
and interactive chat exec requests in managed proxy sessions use the same
policy check. The guest working directory must be under `/workspace` and under
a configured permitted root when that list is nonempty. With an empty list,
`/workspace` is the cwd boundary. The policy still needs an explicit exec
allow rule, and hard denies retain precedence.

The launch uses the same workspace path for the volume mount, the container's
initial working directory, and the managed exec root supplied to the runtime.
The Linux runtime opens the requested directory and sends its kernel-resolved
path for policy evaluation. Resolution follows symlinks and handles `..` in
filesystem order. A directory outside the workspace returns
`cwd_outside_workspace`. A directory that cannot be resolved or that moves
before the launch check returns `cwd_unavailable`. After approval, the shell
enters the checked directory through its open descriptor. Standalone runtime
cwd handling is unchanged.

The Phase 4c real-runtime case uses a scripted local model fixture with the
production dispatcher and policy. Its test policy adds only the exact exec
commands to the balanced rule list. The native loopback smoke test confirmed
that the existing Linux binary heartbeats, completes a task, and returns an
inherited environment value through the real shell tool.

Phase 4c adds scoped real-Docker acceptance for raw isolation, host positive
controls, two concurrent sessions, the shared bridge, successful runtime
channel traffic, and stop/kill cleanup. The fixed preflight port is reused
after its listener closes. Linux needs no other container-to-host TCP port.
The optional extra LAN target is skipped when unset. Session IPAM gateway
checks are skipped when Docker reports no gateway. The cached p95 test uses
320 samples after 30 warm-ups and distinguishes the first cache miss. It
starts at CONNECT write and ends at receipt of HTTP 200, including veth and
the real AuditWriter acknowledgment. Upstream connect and TLS follow the timer.

The maintainer's real-Docker run is still needed for the Phase 4c Linux matrix,
the real exec and HTTP cases, and the real-Docker 30 ms p95 gate. Docker Desktop
reachability, host-gateway mapping, Windows token-mount readability, internal
DNS, relay authentication and restart, isolation, package installs, audit
verification and latency remain unverified on real Desktop. Desktop uses two
OS-assigned host TCP listeners in addition to the preflight listener. Record
the environment and results using the
[Desktop validation runbook](../runbooks/desktop-egress-validation.md).

The default remains `off`. The ADR remains proposed.
