#!/usr/bin/env bash
# Spike C, stage 2: same agent + channel as stage 1, but the proxy forwards
# to the REAL Gemini API from the host.
#
# The key is read only from GEMINI_API_KEY in THIS script's environment.
# Export it in YOUR terminal before running. It is never written to a file
# or log, never on a command line, never a docker argument, never sent to
# the container. Checks print variable names and match counts only.
#
# Model: default gemini-3.8-flash, auto-retry once with the fallback
# gemini-3.5-flash-lite on HTTP 404. Override with GEMINI_MODEL /
# GEMINI_FALLBACK_MODEL. Errors print HTTP status + message, never headers.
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

# --- 0) guards: key first (before anything runs) -------------------------
if [ -z "${GEMINI_API_KEY:-}" ]; then
  echo "ERROR: GEMINI_API_KEY is not set."
  echo "  In YOUR terminal:   export GEMINI_API_KEY='...your key...'"
  echo "  (get one at https://aistudio.google.com/apikey — never paste it in chats)"
  echo "  Then rerun:         ./run-real.sh"
  exit 1
fi
echo "== GEMINI_API_KEY present in this shell (value never shown)."

docker info >/dev/null 2>&1 || { echo "ERROR: docker daemon is not running."; exit 1; }
if [ ! -d "$here/.deps/websockets" ]; then
  echo "== host deps missing; installing websockets into .deps"
  python3 -m pip install --target "$here/.deps" --quiet websockets
fi

MODEL="${GEMINI_MODEL:-gemini-3.8-flash}"
FALLBACK="${GEMINI_FALLBACK_MODEL:-gemini-3.5-flash-lite}"
echo "== model: $MODEL (fallback on 404: $FALLBACK) — override via GEMINI_MODEL / GEMINI_FALLBACK_MODEL"

# --- 1) setup --------------------------------------------------------------
pkill -f "$here/host/proxy.py" 2>/dev/null || true
rm -f "$SOCK"

TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
SERVER_LOG="$here/run-real-server.log"
SERVER_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  docker rm -f spike-c-keycheck >/dev/null 2>&1 || true
  rm -f "$SOCK"
}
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
docker build -q -t "$IMAGE" "$here/guest" >/dev/null
echo "   built $IMAGE"

echo
echo "== start proxy in REAL mode (unix socket, key stays in the proxy process)"
: > "$SERVER_LOG"
# The proxy inherits GEMINI_API_KEY from this shell's environment; nothing
# about the key appears below. Start python3 directly so $! is the real PID.
SESSION_TOKEN="$TOKEN" PYTHONPATH="$here/.deps" \
  python3 "$here/host/proxy.py" --unix "$SOCK" --chmod 666 \
    --model "$MODEL" --fallback-model "$FALLBACK" \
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

# --- 2) E2E: real Gemini tool-call round trip ------------------------------
echo
echo "== E2E: tool-call round trip with the real model"
set +e
out="$(guest)"; rc=$?
set -e
echo "$out"
# E2 checks ONLY the model's final answer, and fails whenever E1 failed —
# tool output in earlier STEP lines must never count as a pass.
if echo "$out" | grep -q "ROUND_TRIP COMPLETE"; then
  note "E1 full round trip with real Gemini — PASS (rc=$rc)"
  final_block="$(printf '%s\n' "$out" | sed -n '/_MODEL_FINAL_ANSWER /,$p')"
  echo "   final answer block: $final_block"
  if printf '%s\n' "$final_block" | grep -Eq "hello\.txt|notes\.txt"; then
    note "E2 real final answer references the tool result — PASS"
  else
    note "E2 final answer references tool result — FAIL (model answered without the file names)"
  fi
else
  note "E1 full round trip with real Gemini — FAIL (rc=$rc; see MODEL_ERROR above and run-real-server.log)"
  note "E2 final answer references tool result — FAIL (E1 failed, no final answer to check)"
fi

set +e
out="$(guest --bad-token)"; rc=$?
set -e
echo "$out"
if echo "$out" | grep -q "CLOSED_BY_SERVER"; then
  note "T1 wrong token refused before any model call — PASS (rc=$rc)"
else
  note "T1 wrong token — FAIL (rc=$rc)"
fi

# --- 3) AC1: prove the key is NOT inside the container ---------------------
# Same flags/env as the agent container, but sleeping, so we can inspect it.
# Every check prints variable NAMES or match COUNTS — never values.
echo
echo "== AC1: key-absence checks (names/counts only, never values)"
docker run -d --name spike-c-keycheck \
  -e SESSION_TOKEN="$TOKEN" "${HARDENED[@]}" \
  -v "$SOCK:$GUEST_SOCK:ro" \
  --entrypoint sleep "$IMAGE" 300 >/dev/null

docker inspect --format '   User={{.Config.User}} CapDrop={{.HostConfig.CapDrop}} SecurityOpt={{.HostConfig.SecurityOpt}} ReadonlyRootfs={{.HostConfig.ReadonlyRootfs}} NetworkMode={{.HostConfig.NetworkMode}}' spike-c-keycheck
echo "   net interfaces inside container: $(docker exec spike-c-keycheck ls /sys/class/net | tr '\n' ' ')"

envcfg="$(docker inspect --format '{{range .Config.Env}}{{.}}
{{end}}' spike-c-keycheck)"
env_names="$(printf '%s\n' "$envcfg" | cut -d= -f1 | grep -v '^$' | sort | tr '\n' ' ')"
echo "   env variable NAMES in container config: $env_names"
key_names="$(printf '%s\n' "$envcfg" | cut -d= -f1 | grep -i -E 'gemini|goog|api_key' || true)"
n_inspect="$(printf '%s\n' "$envcfg" | grep -c -F -- "$GEMINI_API_KEY" || true)"
if [ -z "$key_names" ] && [ "$n_inspect" = "0" ]; then
  note "K1 docker inspect env: no key-shaped names, 0 occurrences of the key value — PASS"
else
  note "K1 docker inspect env: names='$key_names' value-count=$n_inspect — FAIL"
fi

echo "   searching real directories inside the container (60s timeout)..."
k2_tmp="$(mktemp)"
set +e
printf '%s\n' "$GEMINI_API_KEY" \
  | timeout -k 5 60 docker exec -i spike-c-keycheck \
      grep -r -l -F -f - --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev --exclude-dir=run \
      /etc /home /opt /root /srv /tmp /usr /var /workspace 2>/dev/null > "$k2_tmp"
k2_rc=$?
set -e
n_files="$(wc -l < "$k2_tmp")"
rm -f "$k2_tmp"
if [ "$k2_rc" = "124" ] || [ "$k2_rc" = "137" ]; then
  echo "   search timed out after 60s (rc=$k2_rc) — reported as not-passed, script continues"
  note "K2 container filesystem search — INCOMPLETE (timed out; not a pass)"
elif [ "$n_files" = "0" ]; then
  echo "   files inside the container containing the key: 0 (expect 0)"
  note "K2 container filesystem search: 0 files contain the key — PASS"
else
  echo "   matched file NAMES (values never shown): see FAIL line"
  note "K2 container filesystem search: $n_files files contain the key — FAIL"
fi

set +e
procenv="$(timeout -k 5 20 docker exec spike-c-keycheck sh -c \
  'for f in /proc/[0-9]*/environ; do tr "\0" "\n" < "$f" 2>/dev/null; done')"
k3_rc=$?
set -e
if [ "$k3_rc" = "124" ] || [ "$k3_rc" = "137" ]; then
  note "K3 /proc/*/environ inside container — INCOMPLETE (timed out; not a pass)"
else
  n_proc="$(printf '%s\n' "$procenv" | grep -c -F -- "$GEMINI_API_KEY" || true)"
  proc_names="$(printf '%s\n' "$procenv" | cut -d= -f1 | grep -v '^$' | sort -u | tr '\n' ' ')"
  echo "   env variable NAMES inside /proc/*/environ: $proc_names"
  echo "   occurrences of the key in /proc/*/environ: $n_proc (expect 0)"
  if [ "$n_proc" = "0" ]; then
    note "K3 /proc/*/environ inside container: 0 occurrences of the key — PASS"
  else
    note "K3 /proc/*/environ inside container: $n_proc occurrences — FAIL"
  fi
fi

docker rm -f spike-c-keycheck >/dev/null

# --- 4) wrap up -------------------------------------------------------------
kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
rm -f "$SOCK"

echo
echo "== proxy log (host side; errors show HTTP status + message, never the key):"
cat "$SERVER_LOG"

echo
echo "== SUMMARY"
printf '  %s\n' "${results[@]}"
