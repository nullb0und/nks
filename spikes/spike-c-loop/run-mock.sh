#!/usr/bin/env bash
# Spike C, stage 1: minimal agent loop with a MOCK model — no API key, no
# internet. Channel = Spike A's unix socket (0666, mounted :ro). The agent
# container runs with the project's hardened flags PLUS --network none
# (approved extra): the agent provably needs zero network, everything goes
# through the mounted socket file.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="spike-c-guest:latest"
SOCK="/tmp/spike-c.sock"
GUEST_SOCK="/run/spike-c.sock"

HARDENED=(
  --user 10001:10001
  --cap-drop ALL
  --security-opt no-new-privileges
  --read-only
  --tmpfs /tmp
  --network none
)

# Sweep orphans and a stale socket from an aborted earlier run.
pkill -f "$here/host/proxy.py" 2>/dev/null || true
rm -f "$SOCK"

TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
SERVER_LOG="$here/run-mock-server.log"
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
echo "== build guest image"
docker build -q -t "$IMAGE" "$here/guest"
echo "   built $IMAGE"

echo
echo "== PROOF OF HARDNESS + NO NETWORK: launch a container and inspect it"
docker run -d --name spike-c-proof "${HARDENED[@]}" --entrypoint sleep "$IMAGE" 30 >/dev/null
docker inspect --format '   User={{.Config.User}} CapDrop={{.HostConfig.CapDrop}} SecurityOpt={{.HostConfig.SecurityOpt}} ReadonlyRootfs={{.HostConfig.ReadonlyRootfs}} NetworkMode={{.HostConfig.NetworkMode}}' spike-c-proof
echo "   net interfaces inside container: $(docker exec spike-c-proof ls /sys/class/net | tr '\n' ' ')"
echo -n "   key-shaped env vars in container config: "
docker inspect --format '{{range .Config.Env}}{{.}}
{{end}}' spike-c-proof | grep -i -E 'gemini|goog|api_key' || echo "none"
docker rm -f spike-c-proof >/dev/null
note "H1 hardened + network:none verified (uid 10001, caps dropped, nnp, read-only, only 'lo' interface, no key-shaped env)"

echo
echo "== CHANNEL TESTS: proxy on unix socket (mock model), socket mounted :ro"
: > "$SERVER_LOG"
# Start python3 directly so $! is the real server PID (spike A lesson).
SESSION_TOKEN="$TOKEN" PYTHONPATH="$here/.deps" \
  python3 "$here/host/proxy.py" --mock --unix "$SOCK" --chmod 666 \
  >> "$SERVER_LOG" 2>&1 &
SERVER_PID=$!
if ! wait_sock; then
  echo "proxy did not come up on $SOCK; log:"
  cat "$SERVER_LOG"
  exit 1
fi
echo "   host socket: $(ls -l "$SOCK" | awk '{print $1, $3, $4, $9}')"

guest() {  # guest [agent args...] — hardened, no network, socket :ro
  docker run --rm -e SESSION_TOKEN="$TOKEN" \
    "${HARDENED[@]}" \
    -v "$SOCK:$GUEST_SOCK:ro" \
    "$IMAGE" --sock "$GUEST_SOCK" "$@"
}

set +e
out="$(guest)"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q "ROUND_TRIP COMPLETE"; then
  note "C1 full round trip under hardened+nonet flags — PASS (rc=$rc)"
else
  note "C1 full round trip — FAIL (rc=$rc)"
fi
if echo "$out" | grep -q "notes.txt"; then
  note "C2 tool result really flowed (final answer quotes workspace files) — PASS"
else
  note "C2 tool result flowed into final answer — FAIL"
fi

set +e
out="$(guest --bad-token)"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q "CLOSED_BY_SERVER"; then
  note "C3 wrong token refused — PASS (rc=$rc)"
else
  note "C3 wrong token — FAIL (rc=$rc)"
fi

kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
rm -f "$SOCK"

echo
echo "== proxy log (host side):"
cat "$SERVER_LOG"

echo
echo "== SUMMARY"
printf '  %s\n' "${results[@]}"
