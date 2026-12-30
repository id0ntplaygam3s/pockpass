#!/usr/bin/env bash
# Relay disconnect-cause driver (M1, section 4 investigation). NOT a gate: no CI job, no sweep and no
# other script in this repository runs it. Run it by hand from the repository root:
#   OUT=docs/receipts/m1-2026-12-01-ws-close-probe.log bash docs/receipts/probes/run-ws-close-cause-probe.sh
#
# Four cases, each in its own fresh container, so the section 5.6 connect windows and the session state of
# one case can never colour another:
#   illegal_close  close(1001) from a client -> refused by the client itself, session survives it, and the
#                  same session is then removed by close(1000). Failure mode and fix in one measurement.
#   clean_close    close(1000) from the same client, same relay, same role -> session removed. Positive
#                  control: the only difference between the two cases is the code the client was allowed to send.
#   tcp_dropped    the peer's transport is destroyed with no close frame, to separate a close frame from a
#                  dead socket in the relay's own peer_closed labels.
#   silent_wait    an authenticated extension, no phone, ttl 20 s: row C arms no timer, so the expected
#                  mid-flight answer is NOTHING_HAPPENED. A probe that cannot say that is not evidence (D39).
#
# It builds the relay image it then measures from relay/ in the working tree, so the receipt says which
# relay it talked to. Containers are created and removed by this script only, one at a time, under a name
# no other harness uses (pockpass-ws-close-probe). Do not run it while another harness holds port 8080.
set -u
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$HERE/../../.." && pwd)"   # probes -> receipts -> docs -> repository root
RELAY="$ROOT/relay"
SRC="$ROOT/docs/smoke/run-smoke.sh"   # the throwaway id and token live there already
IMAGE=pockpass-relay:wsprobe
PROBE="$HERE/ws-close-cause-probe.mjs"
OUT="${OUT:-/dev/stdout}"
NAME=pockpass-ws-close-probe

EXT_ID=$(sed -n 's/^EXT_ID=//p' "$SRC")
EXT_TOKEN=$(sed -n 's/^EXT_TOKEN=//p' "$SRC")
if [ -z "$EXT_ID" ] || [ -z "$EXT_TOKEN" ]; then
  echo "driver could not read the smoke harness's POCKPASS_EXT_ID / POCKPASS_EXT_TOKEN values from $SRC" >&2
  exit 1
fi

: > "$OUT"   # truncate: a second run must not silently append to the first receipt
{
  echo "# relay disconnect-cause probe, run at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# commit under test: $(git -C "$ROOT" rev-parse --short HEAD)"
  echo "# relay/ files dirty at this run: $(git -C "$ROOT" status --porcelain -- relay | wc -l)"
  echo "# extension files dirty at this run: $(git -C "$ROOT" status --porcelain -- extension | wc -l)"
  echo "# node: $(node --version)"
  TMP=$(mktemp -d)   # build noise stays out of the repository tree
  trap 'rm -rf "$TMP"' EXIT
  if ! docker build -q -t "$IMAGE" "$RELAY" >"$TMP/image-id" 2>"$TMP/build-err"; then
    echo "IMAGE BUILD FAILED (see also stderr)"
    tail -5 "$TMP/build-err"
    tail -5 "$TMP/build-err" >&2
    exit 1
  fi
  echo "# image $IMAGE built from relay/ at this commit; digest $(docker inspect --format '{{.Id}}' "$IMAGE")"
} >>"$OUT"

run_case() {
  local label="$1" ttl="$2" port="$3"
  docker rm -f "$NAME" >/dev/null 2>&1
  docker run -d --name "$NAME" -p "127.0.0.1:${port}:8080" \
    -e POCKPASS_EXT_ID="$EXT_ID" -e POCKPASS_EXT_TOKEN="$EXT_TOKEN" \
    -e LOG_LEVEL=info "$IMAGE" >/dev/null || { echo "case $label: container failed" >>"$OUT"; return 1; }
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    curl -fsS "http://127.0.0.1:${port}/health" >/dev/null 2>&1 && break
    sleep 0.5
  done
  {
    echo "=== case $label ttl=${ttl}s ==="
    PROBE_BASE="http://127.0.0.1:${port}" PROBE_EXT_ID="$EXT_ID" PROBE_EXT_TOKEN="$EXT_TOKEN" \
      PROBE_CASE="$label" PROBE_TTL="$ttl" node "$PROBE" 2>&1
    echo "--- relay log lines for this case ---"
    # Masked so no per-machine detail reaches a committed receipt: log_ref is an opaque marker by
    # section 9, and ip is the docker bridge address of the client.
    docker logs "$NAME" 2>&1 | grep -vE "relay_starting|tls_header_not_required" \
      | sed -E 's/"log_ref":"[0-9a-f]+"/"log_ref":"<opaque>"/g; s/"ip":"[0-9.]+"/"ip":"<client>"/g'
    docker rm -f "$NAME" >/dev/null 2>&1
    echo
  } >>"$OUT"
  sleep 2
}

run_case illegal_close 60 18094
run_case clean_close 60 18095
run_case tcp_dropped 60 18096
run_case silent_wait 20 18097

docker rmi -f "$IMAGE" >/dev/null 2>&1
# The teardown claims belong IN the receipt, not only on the operator's terminal.
echo "WS_CLOSE_CAUSE_PROBE_DRIVER done" | tee -a "$OUT"
n_running=$(docker ps --format '{{.Names}}' | grep -c '^pockpass-ws-close' || true)
echo "probe containers still running: $n_running" | tee -a "$OUT"
image_left=$(docker images -q "$IMAGE" | wc -l)
echo "image $IMAGE still present: $image_left" | tee -a "$OUT"
if [ "$n_running" -ne 0 ] || [ "$image_left" -ne 0 ]; then
  echo "TEARDOWN_INCOMPLETE containers=$n_running images=$image_left" | tee -a "$OUT"
  exit 1
fi
