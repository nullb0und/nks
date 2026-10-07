#!/usr/bin/env bash
# Spike A, experiment 2: connect straight to the docker0 bridge IP — no
# host.docker.internal name, no --add-host flag.
#
# - The gateway IP is discovered from INSIDE the container (ip route),
#   not hardcoded and not read from the host.
# - The server binds ONLY to the bridge IP (never 0.0.0.0), so it is
#   reachable from containers on the bridge, not from the LAN.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="spike-a-guest:latest"
PORT="8971"  # same port as experiment 1, so the existing ufw rule still applies

# Sweep orphans from an aborted earlier run.
pkill -f "$here/host/server.py" 2>/dev/null || true

TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
SERVER_LOG="$here/run2-server.log"
SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup EXIT

results=()
note() { results+=("$1"); printf 'RESULT %s\n' "$1"; }

start_server() {  # start_server <bind-ip> ; blocks until the port answers
  : > "$SERVER_LOG"
  # Start python3 directly so $! is the real server PID (see run1 fix note).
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

guest() {  # guest [extra client args...] — URL is always the raw bridge IP
  docker run --rm -e SESSION_TOKEN="$TOKEN" \
    "$IMAGE" --url "ws://$GATEWAY:$PORT" "$@"
}

echo "== token (first 8 chars): ${TOKEN:0:8}..."

echo
echo "== STEP 1: discover the default gateway from inside a container (ip route)"
GATEWAY="$(docker run --rm --entrypoint ip "$IMAGE" route | awk '/^default/ {print $3}')"
if [ -z "$GATEWAY" ]; then
  echo "no default route found inside the container"
  exit 1
fi
HOST_VIEW="$(ip -4 -o addr show docker0 | awk '{print $4}' | cut -d/ -f1)"
echo "   container view (default gateway): $GATEWAY"
echo "   host view      (docker0 address): $HOST_VIEW"
if [ "$GATEWAY" = "$HOST_VIEW" ]; then
  note "G1 container-discovered gateway matches docker0 — PASS"
else
  note "G1 gateway ($GATEWAY) != docker0 ($HOST_VIEW) — UNEXPECTED"
fi

echo
echo "== STEP 2: prove the magic name is NOT used in this experiment"
if docker run --rm --entrypoint getent "$IMAGE" hosts host.docker.internal >/dev/null 2>&1; then
  note "G2 host.docker.internal resolves WITHOUT the flag — UNEXPECTED"
else
  note "G2 host.docker.internal does not resolve without --add-host (expected) — PASS"
fi

echo
echo "== STEP 3: server bound only to $GATEWAY:$PORT"
start_server "$GATEWAY"
echo "   bind scope (must be $GATEWAY, never 0.0.0.0):"
ss -tl | grep ":$PORT " || true
if ss -tl | grep -q "$GATEWAY:$PORT " && ! ss -tl | grep -q "0.0.0.0:$PORT "; then
  note "G3 server bound to bridge IP only — PASS"
else
  note "G3 bind scope wrong — FAIL"
fi

set +e
out="$(guest --cmd "echo hello")"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q '"allow": true'; then
  note "B1 echo hello -> allow:true — PASS"
else
  note "B1 echo round trip — FAIL (rc=$rc)"
fi

set +e
out="$(guest --cmd "rm -rf /tmp/x")"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q '"allow": false'; then
  note "B2 rm -rf -> allow:false — PASS"
else
  note "B2 rm denied — FAIL (rc=$rc)"
fi

set +e
out="$(guest --cmd "echo hello" --bad-token)"; rc=$?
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
