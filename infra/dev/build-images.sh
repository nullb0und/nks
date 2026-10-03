#!/usr/bin/env bash
# Build the test images (sa-test-ubuntu, sa-test-alpine) used by the Docker
# harness: `just test-docker`, tests/harness/docker_fixture.py and
# infra/dev/run-hardened.sh. Extra args are forwarded to `docker build`
# (e.g. ./infra/dev/build-images.sh --pull).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if ! command -v docker >/dev/null 2>&1; then
    echo "error: docker CLI not found; see docs/dev-setup.md" >&2
    exit 1
fi
if ! docker version --format '{{.Server.Version}}' >/dev/null 2>&1; then
    echo "error: Docker daemon not reachable; is Docker Desktop / dockerd running?" >&2
    exit 1
fi

for image in sa-test-ubuntu sa-test-alpine; do
    echo "==> Building ${image}:latest"
    docker build "$@" --tag "${image}:latest" "$repo_root/infra/images/$image"
done

echo "==> Done:"
docker images --format '{{.Repository}}:{{.Tag}} ({{.Size}})' 'sa-test-*'
