# infra

Development infrastructure: dev scripts, Dockerfiles, CI helpers.

- `scripts/` — repo-level dev scripts (e.g. `validate_schemas.py`, wired into
  `just schema-check` and CI)
- `docker/` — Dockerfiles for the agent catalog images and the hardened runtime
  image (land with Spike A/B and the container stories; see README §3.6)
- `ci/` — CI helper scripts, if any grow beyond what fits in the workflow files
