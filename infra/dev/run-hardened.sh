#!/usr/bin/env bash
# Start a test image with the hardened flag set that SA-3/SA-4 build on:
# fixed agent uid, all capabilities dropped, no-new-privileges, pids/mem/cpu
# limits, read-only rootfs with a writable /tmp. Python counterpart:
# tests/harness/docker_fixture.py (keep the two in sync).
#
# Usage:
#   bash infra/dev/run-hardened.sh                    # interactive shell
#   bash infra/dev/run-hardened.sh id                 # one command
#   SA_TEST_IMAGE=sa-test-alpine bash infra/dev/run-hardened.sh id
#
# Containers carry the sa.test=1 label and are reaped by the test harness
# (see docs/dev-setup.md -> "Container cleanup contract").

set -euo pipefail

image="${SA_TEST_IMAGE:-sa-test-ubuntu}"

if ! docker image inspect "$image" >/dev/null 2>&1; then
    echo "error: image '$image' not found; build it with infra/dev/build-images.sh" >&2
    exit 1
fi

# -t needs a real TTY; SA-3/SA-4 call this from scripts where stdin is piped.
tty_flags=(-i)
if [ -t 0 ] && [ -t 1 ]; then
    tty_flags=(-it)
fi

# Git Bash (MSYS) rewrites POSIX-looking arguments such as "--tmpfs /tmp" into
# Windows paths before docker.exe sees them; opt out. No-op on native Linux.
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*)
        export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL="*"
        ;;
esac

exec docker run --rm "${tty_flags[@]}" \
    --user 10001:10001 \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --pids-limit 256 \
    --memory 1g \
    --cpus 1 \
    --read-only \
    --tmpfs /tmp \
    --label sa.test=1 \
    "$image" "$@"
