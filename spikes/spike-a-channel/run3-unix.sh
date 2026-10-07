#!/usr/bin/env bash
# Spike A, experiment 3: unix socket bind-mounted into the container.
# The socket file lives in /tmp on the host (not in the repo).
#
# Sub-test A: socket mounted READ-ONLY (:ro), client as root — does connect
#             still work? (If yes, :ro is a useful "don't touch the file"
#             property, because connecting to a unix socket normally needs
#             write access to the socket file.)
# Sub-test B: client runs as non-root (--user 10001:10001):
#             B1 default socket perms -> expect PermissionError
#             B2 chmod 0666 on the socket -> expect success, then the
#                standard allow / deny / bad-token message tests.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="spike-a-guest:latest"
SOCK="/tmp/spike-a.sock"
GUEST_SOCK="/run/spike-a.sock"

# Sweep orphans and a stale socket from an aborted earlier run.
pkill -f "$here/host/server.py" 2>/dev/null || true
rm -f "$SOCK"

TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
SERVER_LOG="$here/run3-server.log"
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

start_server() {  # start_server [chmod-octal]
  : > "$SERVER_LOG"
  # Start python3 directly so $! is the real server PID (see run1 fix note).
  SESSION_TOKEN="$TOKEN" PYTHONPATH="$here/.deps" \
    python3 "$here/host/server.py" --unix "$SOCK" ${1:+--chmod "$1"} \
    >> "$SERVER_LOG" 2>&1 &
  SERVER_PID=$!
  if ! wait_sock; then
    echo "server did not come up on $SOCK; log:"
    cat "$SERVER_LOG"
    exit 1
  fi
}

stop_server() {
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  SERVER_PID=""
}

sockstat() { ls -l "$SOCK" | awk '{print $1, $3, $4, $9}'; }

guest() {  # guest <ro|rw> <docker-run args...> -- <client args...>
  local flag="$1"; shift
  local vol=(-v "$SOCK:$GUEST_SOCK")
  [ "$flag" = "ro" ] && vol=(-v "$SOCK:$GUEST_SOCK:ro")
  local docker_args=() client_args=() seen=0 a
  for a in "$@"; do
    if [ "$a" = "--" ]; then seen=1; continue; fi
    if [ "$seen" = 0 ]; then docker_args+=("$a"); else client_args+=("$a"); fi
  done
  docker run --rm -e SESSION_TOKEN="$TOKEN" "${vol[@]}" \
    "${docker_args[@]}" "$IMAGE" --sock "$GUEST_SOCK" "${client_args[@]}"
}

echo "== token (first 8 chars): ${TOKEN:0:8}..."

echo
echo "== SUB-TEST A: socket mounted read-only (:ro), client as root"
start_server 666
echo "   host socket: $(sockstat)"
set +e
out="$(guest ro -- --cmd "echo hello")"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q '"allow": true'; then
  note "A1 :ro mount, root -> echo allow:true — PASS (:ro does NOT block connect)"
else
  note "A1 :ro mount, root -> $(echo "$out" | head -1) — FAIL (rc=$rc)"
fi
stop_server

echo
echo "== SUB-TEST B1: non-root client, default socket permissions"
start_server
echo "   host socket: $(sockstat)"
set +e
out="$(guest rw --user 10001:10001 -- --cmd "echo hello")"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q "CONNECT_ERROR PermissionError"; then
  note "B1 non-root + default perms -> PermissionError (expected) — PASS"
else
  note "B1 non-root + default perms -> connected?! UNEXPECTED (rc=$rc)"
fi
stop_server

echo
echo "== SUB-TEST B2-B4: non-root client, socket chmod 0666 (write for others)"
start_server 666
echo "   host socket: $(sockstat)"

set +e
out="$(guest rw --user 10001:10001 -- --cmd "echo hello")"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q '"allow": true'; then
  note "B2 non-root + 0666 -> echo allow:true — PASS (0666 suffices)"
else
  note "B2 non-root + 0666 -> $(echo "$out" | head -1) — FAIL (rc=$rc)"
fi

set +e
out="$(guest rw --user 10001:10001 -- --cmd "rm -rf /tmp/x")"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q '"allow": false'; then
  note "B3 non-root + 0666 -> rm -rf allow:false — PASS"
else
  note "B3 non-root + 0666 -> $(echo "$out" | head -1) — FAIL (rc=$rc)"
fi

set +e
out="$(guest rw --user 10001:10001 -- --cmd "echo hello" --bad-token)"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q "CLOSED_BY_SERVER"; then
  note "B4 non-root + 0666 -> bad token closed by server — PASS"
else
  note "B4 non-root + 0666 -> $(echo "$out" | head -1) — FAIL (rc=$rc)"
fi
stop_server

rm -f "$SOCK"

echo
echo "== server log:"
cat "$SERVER_LOG"

echo
echo "== SUMMARY"
printf '  %s\n' "${results[@]}"
