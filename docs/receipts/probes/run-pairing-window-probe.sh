#!/usr/bin/env bash
# Pairing-window measurement driver (run 4, Phase E). NOT a gate: no CI job, no sweep and no other
# script in this repository runs it. Run it by hand from the repository root:
#   OUT=docs/receipts/taskNN-pairing-window-probe.log bash docs/receipts/probes/run-pairing-window-probe.sh
#
# It builds the relay image it then measures, from relay/ in the working tree, so the receipt is
# self-evidencing about which relay it talks to; it never depends on a tag some other harness left
# behind. Two cases, in order, each in its own fresh container so §5.6 rate-limit windows and session
# state never mix:
#   case phantom: ttl=60, phone joins at t+65 s  -> §4.8 step 8 still accepts the QR, the session is gone
#   case control: ttl=60, phone joins at t+20 s  -> same code path with a live session: must NOT confirm
# A probe that cannot answer "nothing happened" is not evidence (D39), which is why the control runs.
#
# Containers are created and removed by this script only, one at a time, under a name no other harness
# uses (pockpass-pairing-probe). Do not start it while docs/smoke/run-smoke.sh is running.
set -u
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$HERE/../../.." && pwd)"   # probes -> receipts -> docs -> repository root
RELAY="$ROOT/relay"
SRC="$ROOT/docs/smoke/run-smoke.sh"   # the throwaway id and token live there already
IMAGE=pockpass-relay:probe
PROBE="$HERE/pairing-window-probe.mjs"
OUT="${OUT:-/dev/stdout}"
NAME=pockpass-pairing-probe

EXT_ID=$(sed -n 's/^EXT_ID=//p' "$SRC")
EXT_TOKEN=$(sed -n 's/^EXT_TOKEN=//p' "$SRC")
if [ -z "$EXT_ID" ] || [ -z "$EXT_TOKEN" ]; then
  echo "driver could not read the smoke harness's POCKPASS_EXT_ID / POCKPASS_EXT_TOKEN values from $SRC" >&2
  exit 1
fi

: > "$OUT"   # truncate: a second run must not silently append to the first receipt
{
  echo "# pairing-window measurement, run at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# commit under test: $(git -C "$ROOT" rev-parse --short HEAD)"
  echo "# relay/ files dirty at this run: $(git -C "$ROOT" status --porcelain -- relay | wc -l)"
  TMP=$(mktemp -d)   # build noise stays out of the repository tree
  trap 'rm -rf "$TMP"' EXIT
  if ! docker build -q -t "$IMAGE" "$RELAY" >"$TMP/image-id" 2>"$TMP/build-err"; then
    echo "IMAGE BUILD FAILED (see also stderr)"
    tail -5 "$TMP/build-err"
    tail -5 "$TMP/build-err" >&2
    exit 1
  fi
  echo "# image $IMAGE built from relay/ at this commit; digest $(docker inspect --format '{{.Id}}' "$IMAGE")"
  echo "# cases: ttl 60 s, phone joins at 65 s (phantom candidate) and at 20 s (control)"
} >>"$OUT"

run_case() {
  local label="$1" ttl="$2" delay="$3" port="$4"
  docker rm -f "$NAME" >/dev/null 2>&1
  docker run -d --name "$NAME" -p "127.0.0.1:${port}:8080" \
    -e POCKPASS_EXT_ID="$EXT_ID" -e POCKPASS_EXT_TOKEN="$EXT_TOKEN" \
    -e LOG_LEVEL=info "$IMAGE" >/dev/null || { echo "case $label: container failed" >>"$OUT"; return 1; }
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    curl -fsS "http://127.0.0.1:${port}/health" >/dev/null 2>&1 && break
    sleep 0.5
  done
  {
    echo "=== case $label ttl=${ttl}s join_delay_ms=${delay} ==="
    PROBE_BASE="http://127.0.0.1:${port}" PROBE_EXT_ID="$EXT_ID" PROBE_EXT_TOKEN="$EXT_TOKEN" \
      PROBE_TTL="$ttl" PROBE_JOIN_DELAY_MS="$delay" node "$PROBE" 2>&1
    echo "--- relay log lines for this case ---"
    # Masked so no per-machine detail reaches a committed receipt: log_ref is an opaque marker by
    # section 9, and ip is the docker bridge address of the client.
    docker logs "$NAME" 2>&1 | grep -vE "relay_starting|tls_header_not_required" | tail -10 \
      | sed -E 's/"log_ref":"[0-9a-f]+"/"log_ref":"<opaque>"/g; s/"ip":"[0-9.]+"/"ip":"<client>"/g'
    docker rm -f "$NAME" >/dev/null 2>&1
    echo
  } >>"$OUT"
}

run_case phantom 60 65000 18092
run_case control 60 20000 18093

docker rmi -f "$IMAGE" >/dev/null 2>&1
# The teardown claims belong IN the receipt, not only on the operator's terminal: a reader of the
# committed log must be able to see that nothing was left running.
echo "PAIRING_WINDOW_PROBE_DRIVER done" | tee -a "$OUT"
n_running=$(docker ps --format '{{.Names}}' | grep -c '^pockpass' || true)
echo "pockpass containers still running: $n_running" | tee -a "$OUT"
image_left=$(docker images -q "$IMAGE" | wc -l)
echo "image $IMAGE still present: $image_left" | tee -a "$OUT"
if [ "$n_running" -ne 0 ] || [ "$image_left" -ne 0 ]; then
  echo "TEARDOWN_INCOMPLETE containers=$n_running images=$image_left" | tee -a "$OUT"
  exit 1
fi
