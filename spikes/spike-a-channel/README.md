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

5. **Tooling notes.** Host python has no venv/ensurepip on this machine
   (CachyOS) — dependencies live in `./.deps` via `pip install --target`,
   used as `PYTHONPATH=.deps`.

## Status

| Item | State |
| --- | --- |
| Experiment 1 sub-test A (loopback bind unreachable) | **done — PASS** |
| Experiment 1 sub-test B (bridge bind, token, verdicts) | **done — PASS (3/3)** |
| Experiment 2 (bridge IP direct) | not started |
| Experiment 3 (unix socket, ro-mount, non-root) | not started |
| Hardened-flags re-run | not started |
| Docker Desktop pass | waiting for team access |

Nothing outside `spikes/spike-a-channel/` was modified.
