# Spike A — container-to-host channel (COMPLETE on Linux)

Compare three ways for the agent container to reach the supervisor on the host:
`host.docker.internal`, the docker0 bridge IP, and a bind-mounted Unix socket.
Acceptance: a working loopback channel with a token on Linux and Docker
Desktop, plus this written result.

**Linux: DONE — all experiments passed, including under the project's
hardened container flags. Docker Desktop / WSL2: NOT TESTED — no access to
a Docker Desktop machine during this spike; the team will run the same
scripts later. Every Desktop/WSL2 claim below is marked accordingly.**

Test rig (throwaway, per repo spike rules): `host/server.py` (token-checked
WebSocket server; fake rule "allow unless cmd starts with rm") +
`guest/client.py` in image `spike-a-guest` (python:3.12-slim + websockets +
iproute2). Message: `{"token", "id", "type": "exec.request", "cmd"}` →
reply `{"id", "allow"}`. Token: `secrets.token_urlsafe(32)`, passed to the
container as `SESSION_TOKEN`. Reproduce with `run1-hostgw.sh`,
`run2-bridge.sh`, `run3-unix.sh`, `run4-hardened.sh` (host deps in `./.deps`,
see tooling notes).

## Final comparison (Linux = measured; Desktop = NOT TESTED)

| | `host.docker.internal` | bridge IP direct | unix socket |
| --- | --- | --- | --- |
| Works on Linux (this rig) | **YES** (3/3) | **YES** (6/6) | **YES** (5/5, + hardened 4/4) |
| Works on Docker Desktop / WSL2 | **NOT TESTED** — name is documented as built-in there, expected to work without flags | **NOT TESTED** — concept differs (no docker0 on the host; VM-internal bridge) | **NOT TESTED** — known risk: host FS is shared through the VM layer and unix sockets often do not survive it |
| Extra `docker run` flags | `--add-host=host.docker.internal:host-gateway` | none — gateway discovered inside the container via `ip route` | `-v /tmp/x.sock:/run/x.sock:ro` (file mount) |
| Server bind | bridge IP (never `0.0.0.0`; loopback-only never works) | bridge IP (verified via `ss`) | no network listener at all |
| Exposure scope | bridge interface only (containers on docker0) | bridge interface only | none — nothing on any network interface |
| Firewall dependency (ufw) | **yes** — without a rule, connections time out silently | **yes** — same | **none** — no TCP involved |
| Permissions needed | token only | token only | token + socket file write bit for the container uid: default `srwxr-xr-x` blocks non-root (`PermissionError`); `0666` works. `0660`+group NOT TESTED |
| Address stability | alias → bridge IP (Docker default, movable by `--bip`/rootless) | Docker default, movable — but discovered at runtime, so self-correcting | path chosen by us — stable; but a rebind creates a new inode, so the mount must happen after bind (per session) |
| Latency (RTT incl. WS handshake) | 35–36 ms | 28–39 ms | 27–39 ms (65–92 ms under hardened flags) — no meaningful difference; handshake dominates |

## Key findings

1. **Loopback-only binding never works from a container** — `127.0.0.1`
   inside the container is the container itself. The server must bind the
   bridge address (TCP) or no address at all (unix).
2. **ufw blocks container→host TCP by default, and the failure is a silent
   hang, not a refusal.** Closed ports time out instead of refusing —
   extremely misleading to debug. After `ufw allow in on docker0` (since
   removed by the user), everything passed and the loopback negative test
   flipped from hang to instant `ConnectionRefusedError`. Product must-dos:
   connect timeout with a "check your firewall" message; docs must mention
   the firewall requirement for the TCP path.
3. **`host.docker.internal` on Linux is just an alias for the bridge IP.**
   It resolves to `172.17.0.1` here, requires `--add-host=...:host-gateway`,
   and does not exist without the flag. Same code path as experiment 2 with
   one extra flag and one extra name dependency.
4. **The container can find the host itself.** `ip route` inside the
   container returns `default via 172.17.0.1` — no flags, no hardcoding;
   this survives custom bridge addressing (rootless, `--bip`), unlike a
   hardcoded IP.
5. **Unix socket: read-only mount still allows connecting** (`:ro` blocks
   replacing/deleting the socket file, not using it) — ideal for the
   product: tamper-proof mount + working channel.
6. **Unix socket: the permission knob is the file's write bit.** Default
   perms block a non-root container user; `0666` was sufficient. The access
   control surface is filesystem permissions instead of network reachability.
7. **The whole thing works under the project's hardened flags** —
   `--user 10001:10001 --cap-drop ALL --security-opt no-new-privileges
   --read-only --tmpfs /tmp` + `:ro` socket mount: allow/deny/bad-token all
   pass (verified via `docker inspect` + `id` that the flags really applied).
8. **Unix sockets have no peer address** — the server saw `CONN from ` with
   an empty remote address; the audit log cannot identify the container by
   IP on that channel.
9. **Tooling notes.** Host python has no venv/ensurepip on this machine
   (CachyOS) — deps live in `./.deps` via `pip install --target`, used as
   `PYTHONPATH=.deps`. `python:3.12-slim` has no `ip` command (guest image
   installs `iproute2`) — relevant when the runtime image is built.

## Recommendation for the supervisor

**Primary channel on Linux: the bind-mounted Unix socket.** It has the
smallest attack surface (no network listener at all, no firewall dependency,
mount can be `:ro`), works non-root and under the full hardened flag set,
and the token still gates every message. Practical requirements: bind the
socket **before** starting the container (bind-mount captures the inode),
set its mode to `0666` (or better, see open questions), keep it out of any
world-readable directory.

**Fallback / cross-platform path: TCP to the runtime-discovered gateway**
(`ip route` inside the container; `host.docker.internal` where the name
already exists). This is the likely route on Docker Desktop (NOT TESTED —
team pass will confirm) and costs the ufw rule plus a bridge-bound listener.
Bind the bridge address only, never `0.0.0.0`.

Final channel decision should be revisited after the Docker Desktop pass,
since the unix socket's viability there is the main unknown.

## Open questions

1. Socket mode `0666` vs `0660` + a dedicated group (tighter: only the
   session container's group can connect) — not tested.
2. Container identity without a peer IP (unix channel): bind identity to
   the session token / per-session socket instead of network address —
   design detail for the supervisor.
3. Docker Desktop: does the unix socket survive the VM file share at all,
   and does `host.docker.internal` work without flags? — team pass.
4. ufw/firewall UX: detect the silent-timeout signature (connect timeout)
   and produce a user-facing hint; maybe auto-suggest the narrow rule.
5. Socket inode lifetime: server restart mid-session requires re-creating
   and re-mounting the socket — acceptable (supervisor owns container
   lifecycle) but worth an explicit story in the session manager.
6. Heartbeat/keepalive behavior over the chosen channel — out of scope for
   Spike A (README §4 mentions it; needs its own test when the real
   supervisor exists).

## Status

| Item | State |
| --- | --- |
| Experiment 1 — host.docker.internal (loopback negative, verdicts, token) | **done — PASS (4/4)** |
| Experiment 2 — bridge IP direct, gateway via `ip route`, bind-scope check | **done — PASS (6/6)** |
| Experiment 3 — unix socket (:ro works; non-root needs 0666) | **done — PASS (5/5)** |
| Experiment 4 — unix socket under hardened flags | **done — PASS (4/4)** |
| Step 5 — Docker Desktop pass | **NOT TESTED — waiting for team access** |

Code here is throwaway per repo spike rules; findings should move to a
docs/ ADR when the team accepts them (repo decision, not mine to make).
Nothing outside `spikes/spike-a-channel/` was modified.

### Phase 4c Desktop evidence

Real Docker Desktop validation is pending. Use the
[Desktop egress validation procedure](../../docs/runbooks/desktop-egress-validation.md)
and paste its results table here after the manual run.
