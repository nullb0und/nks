# infra/docker (planned)

Dockerfiles land here with Spike A/B and the container stories (README §3.6):

- **Catalog images** — Ubuntu+Python, Node, build tools, ML stack. Kept plain;
  the app injects the static agent runtime binary and sentinel at start
  (bind-mounted read-only).
- **Hardened runtime image** — non-root agent user, `no_new_privs`, caps
  dropped, read-only root where possible, resource limits, no Docker socket.

Until then this directory is a placeholder. The smaller *test* images used by
the Docker harness today live in [`../images/`](../images/).
