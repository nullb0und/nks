# SA-11: Managed Docker lifecycle

`supervisor.docker_mgr.DockerManager` owns `create(cfg) -> id`, `start`,
`stop(timeout=10)`, `kill`, `remove`, `status` and bounded-tail `logs`.
`commit()` deliberately returns `not_supported`; SA-43 owns image snapshots and
durable persistence. Docker SDK calls run in worker threads outside the ASGI
event loop. A lifecycle lock serializes create/start/stop; a failed physical
stop blocks replacement sessions until stop/kill succeeds.

## Start the backend

Build/stage the static binary as described in [runtime/README.md](../../runtime/README.md).
The staged directory must contain only a regular, executable `agent` file.

```powershell
New-Item -ItemType Directory -Force .tools/runtime | Out-Null
Copy-Item runtime/target/x86_64-unknown-linux-musl/release/sa-agent .tools/runtime/agent
uv run saw-supervisor --runtime-mock --runtime-dir .tools/runtime --state-dir .tools/sessions
```

Docker Desktop must be running on Windows. On native Linux the same CLI creates
a Unix socket in the private state directory and uses `network="none"` for the
container; use the shell staging commands in the runtime guide. The CLI also
keeps its authenticated control API on an OS-assigned loopback port. The
existing one-time READY record supplies that control credential to the caller;
the container runtime never prints tokens. Do not persist READY credentials in
general application logs.

The state directory must belong to the current user and have private host
permissions/Windows ACLs. POSIX directories are mode 0700. A per-session UUID
directory holds only the generated config and token. Files are mounted read-only
and readable by UID 10001. Token/config files are created exclusively with mode
0600; on Linux Docker's archive API sets UID/GID 10001 in a stopped staging
container before the final read-only mounts are created. The staging container
never runs a helper process. Windows directories receive a user-only ACL before
credentials are written. The manager retains no plaintext token in its records.
Stop/kill removes credential files even when the stopped workspace is retained
or physical termination fails. The Linux socket is mode 0666 inside that
protected host parent so an arbitrary
guest's fixed UID can connect. Authentication still requires the session token.

## Opt-in HTTP egress

The default is `SAW_EGRESS_MODE=off`. This keeps native Linux sessions on
`network=none` with their Unix channel. To opt in, build the local egress image
and pass the printed immutable image ID to the supervisor. In fish:

```fish
set sa_egress_image_id (uv run --no-sync python infra/dev/build_sa_egress.py --tag sa-egress:1.0.0)
env SAW_EGRESS_MODE=proxy SAW_EGRESS_IMAGE=sa-egress:1.0.0 SAW_EGRESS_IMAGE_ID=$sa_egress_image_id uv run saw-supervisor --runtime-dir .tools/runtime --state-dir .tools/sessions
```

On hosts with default-deny inbound rules, include `SAW_EGRESS_PREFLIGHT_PORT`
and configure the firewall allowance described below. Choose a policy preset
when creating the session. The shipped `strict`, `balanced` and `permissive`
presets allow the documented package hosts on ports 80 and 443. Balanced and
permissive also allow selected GitHub hosts. Other hosts and ports are denied
unless an explicit policy permits them. With no selected policy, egress
defaults to deny.

The agent receives the session-specific proxy URL at launch. APT reads
`http_proxy` and `https_proxy`, pip reads `PIP_PROXY`, and npm reads
`npm_config_proxy` and `npm_config_https_proxy`. No catalog image rebuild is
needed. For a read-only root, put package targets or APT lists and cache in
`/workspace`. For example, the unprivileged APT probe uses:

```sh
mkdir -p /workspace/sa-apt/lists/partial /workspace/sa-apt/cache/archives/partial
apt-get update --error-on=any -o Dir::State::lists=/workspace/sa-apt/lists -o Dir::Cache=/workspace/sa-apt/cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o Acquire::http::Pipeline-Depth=0 -o Acquire::https::Pipeline-Depth=0 -o Acquire::Retries=0 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15
```

Clients must support an HTTP proxy. Raw SSH and other raw TCP are unavailable
in v1. CONNECT requires TLS and a ClientHello whose SNI matches the CONNECT
host. Browsers that send the ECH extension, including GREASE ECH, are denied.
The agent sees a generic HTTP 403 for a pre-tunnel denial. A denied ClientHello
after HTTP 200 closes the tunnel. The audit log records the decision.

## Native Linux proxy preflight

In `SAW_EGRESS_MODE=proxy`, the first launch runs an isolation preflight. Its
positive control requires a real TCP connection from a temporary plain Docker
bridge to a supervisor listener. Hosts with a default-deny inbound firewall
such as UFW can block that connection. The supervisor logs the probe address,
port, originating network, outcome and duration. A refusal is reported
separately from a timeout. Either result is inconclusive if no target connects.

For such hosts, choose a dedicated available port and allow only that TCP port
from the Docker bridge address ranges in use. For example, if the bridges are
in `172.16.0.0/12` and the chosen port is `18765`, an administrator can run:

```sh
ufw allow from 172.16.0.0/12 to any port 18765 proto tcp
```

Start the supervisor with `SAW_EGRESS_PREFLIGHT_PORT=18765` in its environment.
For the Docker-marked topology and online tests, use `SA_EGRESS_PREFLIGHT_PORT=18765`.
The setting accepts integers from 1024 through 65535, uses an ephemeral port when
unset, and fails if the selected port is occupied. Restart the supervisor after
changing the setting or firewall because it caches the preflight result.

This rule is for the preflight positive control. The temporary listener closes
after the probe, and the supervisor never edits host firewall rules. The
isolated container must still be unable to reach the host listener. A bridge
config inspection cannot measure real host reachability.

## Control API

Every endpoint below requires the supervisor control bearer credential; a
runtime token cannot operate the lifecycle. Existing SA-9 lifecycle-only mode
continues to work when no Docker launch configuration is supplied to the app.

| Endpoint | Behavior |
| --- | --- |
| `POST /sessions` | Reserve one session and create its container; optional `image_id`/fresh/read_only/mem_limit body |
| `POST /sessions/{id}/start` | Start the mounted runtime; startup readiness is confirmed by its first valid heartbeat |
| `POST /sessions/{id}/stop` | Revoke runtime credential, send stop, SIGTERM container and force kill after at most 10 s |
| `POST /sessions/{id}/kill` | Revoke credential and force termination |
| `GET /sessions/{id}/container` | State, readiness, exit code and OOM flag, without config/token/inspect dumps |
| `GET /sessions/{id}/container/logs` | Bounded tail of structured runtime output |
| `DELETE /sessions/{id}/container` | Remove a stopped session's container; running sessions must stop first |
| `GET /sessions/{id}/runtime` | Connection state, heartbeat and model/tool-result counts |

The opt-in mock's task endpoint is described in the runtime guide. A fresh
session removes its container, newly created workspace volume and session files
on stop/kill. `fresh=false` retains the stopped container/workspace until an
explicit remove or startup orphan cleanup; this is not an implemented SA-43
commit/restore guarantee. Missing images are pulled before start with bounded
progress snapshots and an optional progress callback for UI integration.

## Enforced container contract

| Area | SDK configuration |
| --- | --- |
| Identity | `user="10001:10001"`, `cap_drop=["ALL"]`, no added capabilities by default |
| Privileges | `security_opt=["no-new-privileges:true"]`, `privileged=False` |
| Resources | 256 PIDs, 2 GiB RAM by default, swap ceiling equal to RAM, one CPU, nofile soft/hard 1024 |
| Temporary storage | `/tmp` 64 MiB tmpfs; `/run/sa` 1 MiB tmpfs owned by UID/GID 10001, noexec |
| Root | Writable by default; explicit `read_only=True` supported |
| Namespaces | No host network, PID or IPC; private IPC; Linux Unix-channel profile has no network |
| Mounts | Dedicated runtime directory → `/opt/sa/runtime` read-only; token/config → `/run/sa` read-only; named volume → `/workspace` writable |
| Entrypoint | `/opt/sa/runtime/agent --config /run/sa/config.json`, empty inherited command, SIGTERM |
| Labels/name | `sa.managed=1`, `sa.session=<UUID>`, `sa.fresh=0/1`; `sa-<16 hex characters>` |

The runtime directory cannot contain other files/sockets/symlinks. Channel
socket symlinks, Docker/Podman names and known Docker socket inode aliases are
rejected; arbitrary host mounts or SDK kwargs are not exposed by config.
On native Linux TCP fallback the alias maps to `host-gateway`; the host must
bind the discovered bridge address. Windows uses Desktop's existing
`host.docker.internal` mapping and a loopback-bound supervisor.

Workspace ownership is initialized through Docker's archive API while the
container is stopped, with no root/helper process. The marker `.sa-workspace`
prevents Docker from reseeding an empty volume's ownership. Read-only mode
uses a stopped metadata-seeding container, then creates the final read-only
container on that volume. Every started container retains all requested flags.

`capability_args()` permits reviewed `SYS_PTRACE`, `SETUID`, `SETGID`, `KILL`
overrides for later sentinel work while retaining `cap_drop=ALL`. HTTP launch
requests cannot request these capabilities. SA-35 must implement and validate
its separate sentinel identity; no sentinel security claim is made here.

Startup cleanup checks both the managed label and the matching UUID-derived
name before force-removing orphan containers. Only a fresh workspace labelled
for that exact session is deleted. Unrelated containers/volumes are retained.
Session cleanup deletes only the two known files under the resolved state
directory; it does not recursively delete caller-supplied paths.

## Errors and verification

UI errors contain fixed `code`, `operation` and `message` fields, never raw
daemon diagnostics. Codes include `daemon_unavailable`, `image_missing`,
`permission_denied`, `out_of_disk`, `invalid_config`, `not_found`, `conflict`
and `operation_failed`. Unit tests inject faults rather than filling the host
disk or altering host permissions. `events(id, since, until)` surfaces bounded
Docker event windows, including OOM kills.

Run the real probes only against the labelled test containers:

```sh
bash infra/dev/build-images.sh
bash infra/dev/build-catalog.sh
SA_EXECUTOR_BINARY="/absolute/path/to/default/static/sa-agent" \
SA_AGENT_BINARY="/absolute/path/to/static/sa-agent-built-with-gateway-agent" \
  uv run pytest tests/harness tests/e2e -m docker
```

The tests inspect every requested flag, verify UID/capabilities/nofile,
mount and `/proc/sys` denial, tmpfs sizes, protected mounts, writable/read-only
layers, workspace access, PID exhaustion, OOM event delivery, fresh removal,
orphan ownership and forced-stop deadlines. Fork pressure is limited to 300
attempts inside a 256-PID container, and every child is killed/reaped. The OOM
probe uses a separate 64 MiB container. No host fork bomb or disk-fill probe runs.

[Combined validation](sa12-runtime-validation.md) records measured readiness and
artifact evidence. Windows bridge networking is not an egress allowlist;
SA-30/31 and SA-35/36 still own network enforcement and syscall isolation.

## Phase 4c network acceptance

The Linux matrix reuses the configured preflight port after the preflight
listener closes. It needs no additional host firewall port. Cross-session
positive controls listen inside the containers, with no published ports.
Use `SA_NETWORK_TEST_LAN_HOST` to add a LAN target. That target needs a working
positive control on the configured port. The test prints a skip if it is unset.

On Docker Desktop, the supervisor's per-session runtime and proxy-role
listeners also need to be reachable through the Desktop host mapping. These
are OS-assigned TCP ports. Use the separate
[Desktop validation procedure](desktop-egress-validation.md) to measure that
path and record firewall requirements.
