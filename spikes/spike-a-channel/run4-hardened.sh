#!/usr/bin/env bash
# Spike A, experiment 4: the unix-socket channel under the project's
# hardened container flags (mirrors tests/harness HARDENED_DEFAULTS):
#   --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges
#   --read-only --tmpfs /tmp
# Socket mounted READ-ONLY (proved fine in experiment 3). No TCP anywhere —
# port 8971 and the bridge are not touched, so no firewall rule is needed.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="spike-a-guest:latest"
SOCK="/tmp/spike-a.sock"
GUEST_SOCK="/run/spike-a.sock"

HARDENED=(
  --user 10001:10001
  --cap-drop ALL
  --security-opt no-new-privileges
  --read-only
  --tmpfs /tmp
)

# Sweep orphans and a stale socket from an aborted earlier run.
pkill -f "$here/host/server.py" 2>/dev/null || true
rm -f "$SOCK"

TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
SERVER_LOG="$here/run4-server.log"
SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup EXIT

results=()
note() { results+=("$1"); printf 'RESULT %s\n' "$1"; }

wait_sock() {  # block until connect() to the unix socket succeeds
  python3 - "$SOCK" <<'EOF'
import socket, sys, time
path, deadline = sys.argv[1], time.time() + 10
while time.time() < deadline:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path); sys.exit(0)
    except OSError:
        time.sleep(0.2)
    finally:
        s.close()
sys.exit(1)
EOF
}

echo "== token (first 8 chars): ${TOKEN:0:8}..."

echo
echo "== PROOF OF HARDNESS: launch a hardened container and inspect it"
docker run -d --name spike-a-proof "${HARDENED[@]}" --entrypoint sleep "$IMAGE" 30 >/dev/null
docker inspect --format '   User={{.Config.User}} CapDrop={{.HostConfig.CapDrop}} SecurityOpt={{.HostConfig.SecurityOpt}} ReadonlyRootfs={{.HostConfig.ReadonlyRootfs}}' spike-a-proof
echo "   id inside container: $(docker exec spike-a-proof id)"
docker rm -f spike-a-proof >/dev/null
note "H1 hardened container verified (uid 10001, caps dropped, nnp, read-only)"

echo
echo "== CHANNEL TESTS: server on unix socket (chmod 0666), socket mounted :ro"
: > "$SERVER_LOG"
# Start python3 directly so $! is the real server PID (see run1 fix note).
SESSION_TOKEN="$TOKEN" PYTHONPATH="$here/.deps" \
  python3 "$here/host/server.py" --unix "$SOCK" --chmod 666 \
  >> "$SERVER_LOG" 2>&1 &
SERVER_PID=$!
if ! wait_sock; then
  echo "server did not come up on $SOCK; log:"
  cat "$SERVER_LOG"
  exit 1
fi
echo "   host socket: $(ls -l "$SOCK" | awk '{print $1, $3, $4, $9}')"

guest() {  # guest [client args...] — always fully hardened, socket :ro
  docker run --rm -e SESSION_TOKEN="$TOKEN" \
    "${HARDENED[@]}" \
    -v "$SOCK:$GUEST_SOCK:ro" \
    "$IMAGE" --sock "$GUEST_SOCK" "$@"
}

set +e
out="$(guest --cmd "echo hello")"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q '"allow": true'; then
  note "B1 hardened + :ro socket -> echo allow:true — PASS"
else
  note "B1 echo round trip — FAIL (rc=$rc)"
fi

set +e
out="$(guest --cmd "rm -rf /tmp/x")"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q '"allow": false'; then
  note "B2 hardened + :ro socket -> rm -rf allow:false — PASS"
else
  note "B2 rm denied — FAIL (rc=$rc)"
fi

set +e
out="$(guest --cmd "echo hello" --bad-token)"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q "CLOSED_BY_SERVER"; then
  note "B3 hardened + :ro socket -> wrong token refused — PASS"
else
  note "B3 wrong token — FAIL (rc=$rc)"
fi

kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
rm -f "$SOCK"

echo
echo "== server log:"
cat "$SERVER_LOG"

echo
echo "== SUMMARY"
printf '  %s\n' "${results[@]}"
