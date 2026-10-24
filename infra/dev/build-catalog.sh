#!/usr/bin/env bash
# Build the selectable application images listed in infra/docker/catalog.yaml.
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

docker build --tag saw/ubuntu-python:1.0.0 "$repo_root/infra/docker/ubuntu-python"
docker build --tag saw/node:1.0.0 "$repo_root/infra/docker/node"
docker build --tag saw/build-tools:1.0.0 "$repo_root/infra/docker/build-tools"
