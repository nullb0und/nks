# Spike A — container-to-host channel (in progress)

Compare three ways for the agent container to reach the supervisor on the host:
`host.docker.internal`, the docker0 bridge IP, and a bind-mounted Unix socket.
Goal per acceptance criteria: a working loopback channel with a token on Linux
(and later Docker Desktop, via the team), plus this written result.

Test rig: `host/server.py` (token-checked WebSocket server, fake rule
"allow unless cmd starts with rm") + `guest/client.py` (one-shot client,
shipped in the throwaway image `spike-a-guest`). Run `bash run1-hostgw.sh`.

## Findings so far (experiment 1: host.docker.internal, Linux)

1. **The name works on Linux, but only with an extra flag.**
   `docker run --add-host=host.docker.internal:host-gateway ...` makes the
   name resolve inside the container. Verified with getent inside the
   container: `host.docker.internal -> 172.17.0.1` (the docker0 bridge IP).
   Without the flag the name does not resolve at all on plain Docker Engine.

2. **ufw drops container → host TCP until a rule allows it.**
   With the server listening on 172.17.0.1:8971 and no rule:
   - container → 172.17.0.1:8971 (open port): **timeout**
   - container → 172.17.0.1:8972 (closed port): **timeout** (a closed port
     without a firewall would refuse instantly, not hang — so packets are
     silently dropped, and `firewalld` is inactive while `ufw` is active)
   - container → 1.1.1.1:443 (internet): **works** (container networking itself is fine)
   - host → 172.17.0.1:8971: **works** (the server itself is fine)

   After `sudo ufw allow in on docker0` everything below passed, and the
   loopback sub-test failure changed from a *hang* to an instant
   `ConnectionRefusedError` — further confirming ufw was the dropper.
   Product consequence: the supervisor must handle this (connect timeout
   with a clear message), because real users will hit the same wall.

3. **Loopback-only binding never works from a container** (sub-test A):
   server bound to 127.0.0.1 only was unreachable from the container —
   instant `ConnectionRefusedError` once the firewall allowed the path.
   Reason: 127.0.0.1 inside the container is the container itself.

4. **Experiment 1 PASSED on Linux** (server bound to 172.17.0.1, guest via
   `--add-host=host.docker.internal:host-gateway`, token in env):
   - echo request → `{"id": "1", "allow": true}`, RTT 36.2 ms
   - `rm -rf ...` → `{"id": "1", "allow": false}`, RTT 35.4 ms
   - wrong token → server closed the socket (code 4001 "bad token"), no reply
   - server saw the guest at 172.17.0.2; verdicts in its log match the client output
   - RTT caveat: measured from before-connect to reply, so it includes the
     TCP+WebSocket handshake, not just one message hop; fine for comparing
     approaches, not an absolute latency figure.

5. **Experiment 2 PASSED on Linux** (bridge IP directly, no magic name):
   - the gateway IP was discovered **inside** the container with `ip route`
     (`default via 172.17.0.1`) and matched the host's docker0 view — the
     container knows the way to the host without any flags at all;
   - confirmed `host.docker.internal` does NOT resolve without
     `--add-host` (experiment 1's flag is genuinely required);
   - server bound to `172.17.0.1:8971` only (verified via `ss`: the listen
     address is the bridge IP, never `0.0.0.0`);
   - same three round-trip tests passed: echo → allow:true (RTT 39.1 ms),
     `rm -rf` → allow:false (RTT 28.2 ms), wrong token → closed (4001);
   - guest image now includes `iproute2` because `python:3.12-slim` has no
     `ip` command (worth remembering for the hardened runtime image).
   - Comparison so far: experiment 2 is strictly simpler than experiment 1
     (no `--add-host`, no name dependency, identical code path — the "name"
     is literally a hosts-file entry pointing at the bridge IP). The bridge
     IP is a Docker default, not a guarantee (custom `--bip`/`default-address-pools`
     or rootless setups move it) — but since it is discovered from *inside*
     the container at runtime, that drawback mostly disappears.

6. **Experiment 3 PASSED on Linux** (unix socket bind-mounted into the
   container; socket file at `/tmp/spike-a.sock`, mounted at
   `/run/spike-a.sock` inside):
   - **Sub-test A (:ro mount, root client): connect WORKS.** Mounting the
     socket read-only does not prevent connecting — the kernel checks write
     permission against the file's mode bits, not against the mount's
     read-only flag. So `:ro` still gives "container cannot replace the
     socket file" without breaking the channel. (Same reason the
     `-v /var/run/docker.sock:...:ro` pattern works elsewhere.)
   - **Sub-test B (non-root client, `--user 10001:10001`):**
     - default socket perms after `bind()` are `srwxr-xr-x` (umask 022) →
       client got `PermissionError` — connect requires **write** permission
       on the socket file;
     - `chmod 0666` (`srw-rw-rw-`) was sufficient → all three message tests
       passed (echo → allow:true, RTT 27.5 ms; `rm -rf` → allow:false,
       RTT 34.6 ms; wrong token → closed with code 4001).
     - So the required permission is: **write for the container's uid**
       (0666 works; a tighter 0660 + group-matching could be an option for
       the product — not tested here).
   - The server log shows `CONN from ` with an empty address — unix sockets
     have no peer address; the audit log will need to use something else
     (session id) to identify the peer.
   - RTT (27–39 ms) is in the same range as TCP — the opening WebSocket
     handshake dominates, not the transport.
   - Caveats to carry forward: (1) on **Docker Desktop** the socket is on a
     host filesystem shared through a VM layer — behavior must be verified
     there (this is the known weak point of the unix approach); (2) the
     socket file must be re-mounted if the server recreates it (new inode) —
     the supervisor should bind once per session, before container start.

7. **Tooling notes.** Host python has no venv/ensurepip on this machine
   (CachyOS) — dependencies live in `./.deps` via `pip install --target`,
   used as `PYTHONPATH=.deps`.

## Status

| Item | State |
| --- | --- |
| Experiment 1 sub-test A (loopback bind unreachable) | **done — PASS** |
| Experiment 1 sub-test B (bridge bind, token, verdicts) | **done — PASS (3/3)** |
| Experiment 2 (bridge IP direct, gateway from ip route) | **done — PASS (6/6)** |
| Experiment 3 (unix socket, ro-mount, non-root) | **done — PASS (5/5)** |
| Hardened-flags re-run | not started |
| Docker Desktop pass | waiting for team access |

Nothing outside `spikes/spike-a-channel/` was modified.
