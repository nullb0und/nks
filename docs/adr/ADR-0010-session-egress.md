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
  The proxy opens a separate authenticated WebSocket over a supervisor Unix
  socket. On Docker Desktop with the WSL2 backend, run a TCP relay at the
  internal egress address on port 8765. Its sole upstream is the supervisor's
  per-session runtime port via `host.docker.internal`. The agent authenticates
  end to end. The proxy uses its own authenticated connection to the
  supervisor. Bind the proxy and relay to the internal egress address and
  publish neither port on the host. The relay forwards opaque TCP to the one
  upstream selected at launch. It accepts no client-supplied destination,
  preserves TCP half-closes, limits concurrent clients, and relies on the
  channel's own heartbeats for idle detection.
- Use the [egress role schema](../../schemas/egress-message.schema.json) on a
  WebSocket negotiated as `sa.egress.v1`, with a 4096-byte limit per message.
  Use a separate per-session bearer token for the proxy, scoped to its role
  and kept out of the agent, message bodies and logs. Bind the authenticated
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
  both a fresh allow and a cache hit. `sni` is null for plain HTTP.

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
  Deny forwarding if required intake is unavailable, including on cache hits.
  Send a closing event with `bytes_up`, `bytes_down` and `duration_ms`. If
  egress dies, the supervisor records an interrupted close for open admissions.
  A lost supervisor link terminates admitted tunnels and denies new
  connections while disconnected. The link handles reconnection. Session stop
  also terminates admitted tunnels. Session pause and policy reload leave
  admitted tunnels running under the normal limits. Denial and close delivery
  is best-effort when the link is unavailable.
- Build the `sa-egress` image locally. Record its `sha256` image ID at build
  time and verify it at launch. V1 requires no registry. Launch egress non-root
  with a read-only root filesystem, all capabilities dropped, and a health
  check. The supervisor restarts it after failure.

### Implementation order

1. Record this contract, its pure launch helpers, and the proxy message schema.
2. Implement network lifecycle using a test-only egress stub.
3. Implement the proxy core with a fake supervisor (3a), the supervisor role,
   dispatch, presets and audit (3b), then the local image and hardening (3c).
4. Integrate the real image and run Linux acceptance. From egress A, verify
   that TCP connections to the external-bridge IP of egress B fail on both
   ports 3128 and 8765.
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
