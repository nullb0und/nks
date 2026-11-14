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

build_log="$(mktemp)"
trap 'rm -f "$build_log"' EXIT

# Retry temporary repository outages with the same pinned inputs and cached layers.
build_image() {
    local image="$1" directory="$2" attempt status
    for attempt in 1 2 3; do
        if docker build --tag "$image" "$directory" 2>&1 | tee "$build_log"; then
            return 0
        else
            status=${PIPESTATUS[0]}
        fi
        if [[ "$attempt" == 3 ]] || ! grep -Eq \
            '(^|[[:space:]])(429|500|502|503|504)[[:space:]]|Temporary failure resolving|Connection timed out' \
            "$build_log"; then
            return "$status"
        fi
        echo "Retrying $image after a transient repository failure (attempt $attempt of 3)" >&2
        sleep "$((attempt * 10))"
    done
}

build_image saw/ubuntu-python:1.0.0 "$repo_root/infra/docker/ubuntu-python"
build_image saw/node:1.0.0 "$repo_root/infra/docker/node"
build_image saw/build-tools:1.0.0 "$repo_root/infra/docker/build-tools"
