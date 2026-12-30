#!/usr/bin/env bash
# Relay request-shape driver (M1). NOT a gate: no CI job, no sweep and no other script in this repository
# runs it. Run it by hand from the repository root:
#   OUT=docs/receipts/relay-2026-12-01-interop-probe.log bash docs/receipts/probes/run-relay-interop-probe.sh
#
# Why it exists: extension/ is JavaScript and relay/ is Go, and each side's own test suite speaks the shape
# its own implementation expects. Every mismatch listed below was invisible until a real pairing was
# attempted, and two of them are cited in the source (extension/background/pairing-state.js and
# extension/test/protocol.test.mjs), so this driver is what makes those citations resolve to a run.
#
# Each case gets its own fresh container, so no §5.6 window (10 sessions and 5 upgrades per IP per minute)
# and no session state from one case can colour another. A shared container would put 9 POST /session calls
# against a limit of 10 and make the last case measure the rate limiter instead of the request shape.
set -u
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$HERE/../../.." && pwd)"   # probes -> receipts -> docs -> repository root
RELAY="$ROOT/relay"
SRC="$ROOT/docs/smoke/run-smoke.sh"   # the throwaway id and token live there already
IMAGE=pockpass-relay:interopprobe
PROBE="$HERE/relay-interop-probe.mjs"
OUT="${OUT:-/dev/stdout}"
NAME=pockpass-relay-interop

EXT_ID=$(sed -n 's/^EXT_ID=//p' "$SRC")
EXT_TOKEN=$(sed -n 's/^EXT_TOKEN=//p' "$SRC")
if [ -z "$EXT_ID" ] || [ -z "$EXT_TOKEN" ]; then
  echo "driver could not read the smoke harness's POCKPASS_EXT_ID / POCKPASS_EXT_TOKEN values from $SRC" >&2
  exit 1
fi

: > "$OUT"   # truncate: a second run must not silently append to the first receipt
{
  echo "# relay request-shape probe, run at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# commit under test: $(git -C "$ROOT" rev-parse --short HEAD)"
  echo "# relay/ files dirty at this run: $(git -C "$ROOT" status --porcelain -- relay | wc -l)"
  echo "# extension files dirty at this run: $(git -C "$ROOT" status --porcelain -- extension | wc -l)"
  echo "# node: $(node --version)"
  echo "# the session token is never printed: the probe reports its length and whether the relay accepted it"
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
  local label="$1" port="$2"
  docker rm -f "$NAME" >/dev/null 2>&1
  docker run -d --name "$NAME" -p "127.0.0.1:${port}:8080" \
    -e POCKPASS_EXT_ID="$EXT_ID" -e POCKPASS_EXT_TOKEN="$EXT_TOKEN" \
    -e LOG_LEVEL=info "$IMAGE" >/dev/null || { echo "case $label: container failed" >>"$OUT"; return 1; }
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    curl -fsS "http://127.0.0.1:${port}/health" >/dev/null 2>&1 && break
    sleep 0.5
  done
  {
    echo "=== case $label ==="
    PROBE_BASE="http://127.0.0.1:${port}" PROBE_EXT_ID="$EXT_ID" PROBE_EXT_TOKEN="$EXT_TOKEN" \
      PROBE_CASE="$label" node "$PROBE" 2>&1
    echo "--- relay log lines for this case ---"
    # Masked so no per-machine detail reaches a committed receipt: log_ref is an opaque marker by
    # section 9, and ip is the docker bridge address of the client.
    docker logs "$NAME" 2>&1 | grep -vE "relay_starting|tls_header_not_required" \
      | sed -E 's/"log_ref":"[0-9a-f]+"/"log_ref":"<opaque>"/g; s/"ip":"[0-9.]+"/"ip":"<client>"/g'
    docker rm -f "$NAME" >/dev/null 2>&1
    echo
  } >>"$OUT"
  sleep 1
}

run_case unknown_body_key 18098
run_case token_absent 18099
run_case token_wrong 18100
run_case session_created 18101
run_case bare_base_url 18102
run_case connect_ok 18103
run_case phone_with_origin 18104
run_case duplicate_id 18105

docker rmi -f "$IMAGE" >/dev/null 2>&1
green=$(grep -c '^CLAIM_HELD' "$OUT" || true)
red=$(grep -c '^CLAIM_FAILED' "$OUT" || true)
echo "RELAY_INTEROP_PROBE done: claims held=$green failed=$red cases=8" | tee -a "$OUT"
n_running=$(docker ps --format '{{.Names}}' | grep -c '^pockpass-relay-interop' || true)
echo "probe containers still running: $n_running" | tee -a "$OUT"
image_left=$(docker images -q "$IMAGE" | wc -l)
echo "image $IMAGE still present: $image_left" | tee -a "$OUT"
if [ "$n_running" -ne 0 ] || [ "$image_left" -ne 0 ] || [ "$red" -ne 0 ]; then
  echo "RELAY_INTEROP_PROBE_FAILURE claims_failed=$red containers=$n_running images=$image_left" | tee -a "$OUT"
  exit 1
fi
