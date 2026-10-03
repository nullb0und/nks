# infra

Development infrastructure: dev scripts, Dockerfiles, CI helpers.

- `scripts/` — repo-level dev scripts (e.g. `validate_schemas.py`, wired into
  `just schema-check` and CI)
- `dev/` — Docker harness helpers: `build-images.sh`/`.ps1` (test images) and
  `run-hardened.sh` (hardened container flags, reused by SA-3/SA-4)
- `images/` — test images for the Docker harness (`sa-test-ubuntu`,
  `sa-test-alpine`); setup guide: [docs/dev-setup.md](../docs/dev-setup.md)
- `docker/` — Dockerfiles for the agent catalog images and the hardened runtime
  image (land with Spike A/B and the container stories; see README §3.6)
- `ci/` — CI helper scripts, if any grow beyond what fits in the workflow files
