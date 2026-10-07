#!/usr/bin/env bash
# Spike A, experiment 1: host.docker.internal on Linux.
#
# Linux does not define this name by default; docker run needs
# --add-host=host.docker.internal:host-gateway, which points it at the host's
# address on the docker0 bridge.
#
# Sub-test A: server bound to 127.0.0.1 only -> the container must FAIL to
#             connect (shows why plain loopback binding does not work).
# Sub-test B: server bound to the docker0 bridge IP -> full round trip:
#             allow verdict, deny verdict ("rm ..."), bad token refused.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="spike-a-guest:latest"
PORT="8971"

py() { PYTHONPATH="$here/.deps" python3 "$@"; }

# Sweep orphans from an aborted earlier run (the harness "cleanup by label" idea).
pkill -f "$here/host/server.py" 2>/dev/null || true

TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
BRIDGE_IP="$(ip -4 -o addr show docker0 | awk '{print $4}' | cut -d/ -f1)"
SERVER_LOG="$here/run1-server.log"

SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup EXIT

results=()
note() { results+=("$1"); printf 'RESULT %s\n' "$1"; }

guest() {  # guest <url> [extra client args...]
  docker run --rm \
    --add-host=host.docker.internal:host-gateway \
    -e SESSION_TOKEN="$TOKEN" \
    "$IMAGE" --url "$@"
}

start_server() {  # start_server <bind-ip> ; blocks until the port answers
  : > "$SERVER_LOG"
  # Start python3 directly (not via the py() function): $! must be the real
  # server PID, otherwise kill() below leaves an orphaned python behind.
  SESSION_TOKEN="$TOKEN" PYTHONPATH="$here/.deps" \
    python3 "$here/host/server.py" --listen "$1:$PORT" \
    >> "$SERVER_LOG" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 50); do
    (exec 3<>"/dev/tcp/$1/$PORT") 2>/dev/null && { exec 3>&- 3<&-; return 0; }
    sleep 0.2
  done
  echo "server did not come up on $1:$PORT; log:"
  cat "$SERVER_LOG"
  exit 1
}

stop_server() {
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  SERVER_PID=""
}

echo "== token (first 8 chars): ${TOKEN:0:8}...   docker0 bridge IP: $BRIDGE_IP"

echo
echo "== what the container resolves host.docker.internal to:"
docker run --rm --add-host=host.docker.internal:host-gateway \
  --entrypoint getent "$IMAGE" hosts host.docker.internal

echo
echo "== SUB-TEST A: server on 127.0.0.1:$PORT, guest connects to host.docker.internal"
echo "   (expected: FAILURE — loopback inside the container is not the host)"
start_server 127.0.0.1
set +e
guest "ws://host.docker.internal:$PORT" --cmd "echo hello"
rc=$?
set -e
if [ "$rc" -eq 3 ]; then
  note "A1 loopback-bound server unreachable from container (expected) — PASS"
else
  note "A1 container reached the 127.0.0.1-bound server — UNEXPECTED (rc=$rc)"
fi
stop_server

echo
echo "== SUB-TEST B: server on $BRIDGE_IP:$PORT (docker0 bridge address)"
start_server "$BRIDGE_IP"
echo "   socket table row (bind scope):"
ss -tl | grep ":$PORT " || true

set +e
out="$(guest "ws://host.docker.internal:$PORT" --cmd "echo hello")"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q '"allow": true'; then
  note "B1 echo hello -> allow:true round trip — PASS"
else
  note "B1 echo round trip — FAIL (rc=$rc)"
fi

set +e
out="$(guest "ws://host.docker.internal:$PORT" --cmd "rm -rf /tmp/x")"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q '"allow": false'; then
  note "B2 rm -rf -> allow:false — PASS"
else
  note "B2 rm denied — FAIL (rc=$rc)"
fi

set +e
out="$(guest "ws://host.docker.internal:$PORT" --cmd "echo hello" --bad-token)"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q "CLOSED_BY_SERVER"; then
  note "B3 wrong token -> connection refused by server (rc=$rc) — PASS"
else
  note "B3 wrong token — FAIL (rc=$rc)"
fi
stop_server

echo
echo "== server log:"
cat "$SERVER_LOG"

echo
echo "== SUMMARY"
printf '  %s\n' "${results[@]}"
