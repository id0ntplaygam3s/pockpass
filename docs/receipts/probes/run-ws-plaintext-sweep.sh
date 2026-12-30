#!/usr/bin/env bash
# Run the WebSocket plaintext sweep against a live pairing: byte tap, pairing probe, M1 demo,
# then the sweep over everything the run put on the wire and in the logs.
#
# Documented command shape (repeatable, carries no checkout path, no credential literal, no
# browser path):
#
#   POCKPASS_CHROME=<path to chromium> \
#   WS_RELAY_CONTAINER=pockpass-relay-ci6 WS_RELAY_PORT=8081 \
#   bash docs/receipts/probes/run-ws-plaintext-sweep.sh
#
# Optional: WS_TAP_PORT (default 8092), WS_SCRATCH (default a stamped directory under
# ${TMPDIR:-/tmp}), WS_LOGIN_PORT (default 8099), WS_SKIP_DEMO=1 to run the probe only.
#
# WS_ANALYSIS_DIR=<a scratch directory from an earlier run> re-runs the merge and both sweeps
# against that run's capture, probe log, relay log and demo logs, without re-running the tap, the
# probe or the demo. Used when the instrument changes but the traffic being measured does not: the
# artefacts stay the same, only the reading of them changes, and the new sweep logs land in the same
# directory with a new stamp.
#
# The wire capture is written to scratch and never committed: it carries the provisioned token
# in the X-Ext-Token header and the session id in the pairing query, so committing it would be
# committing a credential. The sweep that reads it prints digests only.
#
# Rate limits are respected rather than widened: the relay caps /connect at five attempts per
# minute per source address (PROTOCOL.md 5.6), and both the probe and the demo reach the relay
# through the tap, so they share one source address. The probe therefore runs first, and the
# demo starts after the relay is restarted, which gives the demo a clean window of its own.

set -uo pipefail

HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$HERE/../../.." && pwd)"
cd "$ROOT" || exit 1

relay_container="${WS_RELAY_CONTAINER:-pockpass-relay-m1}"
relay_port="${WS_RELAY_PORT:-8080}"
tap_port="${WS_TAP_PORT:-8092}"
login_port="${WS_LOGIN_PORT:-8099}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
scratch="${WS_SCRATCH:-${TMPDIR:-/tmp}/pockpass-ws-sweep-$stamp}"
analysis_dir="${WS_ANALYSIS_DIR:-}"
reused=0

fail() { echo "WS SWEEP REFUSED: $1" >&2; exit 1; }

command -v node >/dev/null 2>&1 || fail "node is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v docker >/dev/null 2>&1 || fail "docker is required"
[ -f docs/receipts/probes/ws-byte-tap.mjs ] || fail "the tap script is missing"
[ -f docs/receipts/probes/pairing-credential-probe.mjs ] || fail "the pairing probe is missing"
[ -f docs/receipts/probes/ws-plaintext-search.py ] || fail "the sweep script is missing"
mkdir -p "$scratch" || fail "cannot create the scratch directory"

capture="$scratch/wire-$stamp.jsonl"
secrets="$scratch/secrets-$stamp.json"
probe_out="$scratch/probe-$stamp.log"
tap_out="$scratch/tap-$stamp.log"
relay_log="$scratch/relay-$stamp.log"
tap_pid=""

cleanup() {
  if [ -n "$tap_pid" ] && kill -0 "$tap_pid" 2>/dev/null; then
    kill -TERM "$tap_pid" 2>/dev/null
    sleep 1
    kill -KILL "$tap_pid" 2>/dev/null
  fi
}
trap cleanup EXIT INT TERM

if [ -n "$analysis_dir" ]; then
  newest() { ls -1 "$analysis_dir"/$1 2>/dev/null | tail -1; }
  capture="$(newest 'wire-*.jsonl')"
  secrets="$(newest 'secrets-*.json')"
  probe_out="$(newest 'probe-*.log')"
  relay_log="$(newest 'relay-*.log')"
  demo_scratch="$analysis_dir/demo"
  for f in "$capture" "$secrets" "$probe_out" "$relay_log"; do
    [ -f "$f" ] || fail "analysis mode found no $f in $analysis_dir"
  done
  probe_rc=0
  demo_rc=0
  echo "analysis mode: reusing an earlier run's capture and logs; no tap, no probe, no demo, no relay restart"
  echo "  capture reused:  $capture ($(wc -l < "$capture") lines)"
  echo "  probe log reused: $probe_out"
  echo "  relay log reused: $relay_log ($(wc -l < "$relay_log") lines)"
  echo "  demo logs:       $demo_scratch"
else
  docker inspect "$relay_container" >/dev/null 2>&1 || fail "relay container $relay_container is not running"
  env_fmt='{{range .Config.Env}}{{println .}}{{end}}'
  env_lines="$(docker inspect "$relay_container" --format "$env_fmt")"
  ext_token="$(printf '%s\n' "$env_lines" | sed -n 's/^POCKPASS_EXT_TOKEN=//p')"
  ext_id="$(printf '%s\n' "$env_lines" | sed -n 's/^POCKPASS_EXT_ID=//p')"
  [ -n "$ext_token" ] || fail "container $relay_container carries no POCKPASS_EXT_TOKEN"
  [ -n "$ext_id" ] || fail "container $relay_container carries no POCKPASS_EXT_ID"

  # Start the tap and make sure it is actually accepting before anything is asked to trust it.
  TAP_LISTEN_PORT="$tap_port" TAP_UPSTREAM_PORT="$relay_port" TAP_CAPTURE="$capture" \
    TAP_LABEL="wire-$stamp" node docs/receipts/probes/ws-byte-tap.mjs >"$tap_out" 2>&1 &
  tap_pid=$!
  ready=0
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if curl -s --max-time 2 "http://127.0.0.1:${tap_port}/health" >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
  done
  [ "$ready" = 1 ] || fail "the tap on port ${tap_port} did not answer /health through the relay"
  echo "tap: pid_visible_to_this_shell=1 port=${tap_port} upstream=${relay_port} capture_in_scratch=1"

  # The pairing probe: values this run chooses, so the sweep has something knowable to look for.
  PAIR_RELAY_URL="http://127.0.0.1:${tap_port}" PAIR_EXT_ID="$ext_id" PAIR_EXT_TOKEN="$ext_token" \
    PAIR_SECRETS_FILE="$secrets" PAIR_ORIGIN="http://127.0.0.1:${login_port}" PAIR_TTL=60 \
    PAIR_LABEL="probe-$stamp" \
    node docs/receipts/probes/pairing-credential-probe.mjs 2>&1 | tee "$probe_out"
  probe_rc="${PIPESTATUS[0]}"
  echo "pairing probe exit=$probe_rc"
  [ "$probe_rc" = 0 ] || fail "the pairing probe failed; the sweep would have nothing known to search for"

  if [ "${WS_SKIP_DEMO:-0}" = 1 ]; then
    demo_rc=0
    echo "demo skipped by WS_SKIP_DEMO=1"
  else
    # Give the relay a clean connect window of its own before the demo, the same way the demo harness
    # documents doing it: a restart, not a raised limit.
    docker restart "$relay_container" >/dev/null 2>&1 || fail "could not restart the relay container"
    sleep 3
    curl -s --max-time 3 "http://127.0.0.1:${tap_port}/health" >/dev/null 2>&1 || fail "relay is not healthy through the tap after the restart"

    demo_scratch="$scratch/demo"
    M1_RELAY_URL="http://127.0.0.1:${tap_port}" M1_RELAY_CONTAINER="$relay_container" \
      M1_LOGIN_PORT="$login_port" M1_SCRATCH_DIR="$demo_scratch" \
      bash docs/receipts/probes/run-m1-demo.sh
    demo_rc=$?
    echo "M1 demo through the tap exit=$demo_rc"
  fi

  # Collect the logs the sweep must search: the relay's own stdout/stderr for this run's window.
  docker logs --since 25m "$relay_container" >"$relay_log" 2>&1
  echo "relay log copy lines=$(wc -l < "$relay_log")"
fi

# Stop the tap so its summary line lands in the capture before the sweep reads it.
cleanup
trap - EXIT INT TERM
sleep 1

SELF_ARGS=(
  --self docs/receipts/probes/ws-plaintext-search.py
  --self docs/receipts/probes/ws-byte-tap.mjs
  --self docs/receipts/probes/pairing-credential-probe.mjs
  --self docs/receipts/probes/ws-corpus-merge.py
  --self docs/receipts/probes/run-ws-plaintext-sweep.sh
  --self docs/receipts/probes/run-m1-demo.sh
)

# Sweep 1: the probe's own known values against the capture, the probe's log and the relay's log.
sweep_log="$scratch/sweep-probe-$stamp.log"
python3 docs/receipts/probes/ws-plaintext-search.py \
  --capture "$capture" \
  --log "$probe_out" \
  --relay-log "$relay_log" \
  --secrets-file "$secrets" \
  "${SELF_ARGS[@]}" \
  --label "probe-sweep-$stamp" 2>&1 | tee "$sweep_log"
sweep_rc="${PIPESTATUS[0]}"

# Sweep 2: the same capture against the full corpus - harness logs included, and the harness's own
# fingerprint of the credential it transferred used as the handle to search for.
harness_logs=("$probe_out")
if [ -d "$demo_scratch" ]; then
  for f in "$demo_scratch"/*.log "$demo_scratch"/*.stdout; do
    [ -f "$f" ] && [ "$f" != "$probe_out" ] && harness_logs+=("$f")
  done
fi
merged="$scratch/corpus-$stamp.json"
demo_log_args=()
for f in "${harness_logs[@]}"; do demo_log_args+=(--demo-log "$f"); done
python3 docs/receipts/probes/ws-corpus-merge.py --base "$secrets" --out "$merged" \
  "${demo_log_args[@]}" 2>&1 | tee "$scratch/corpus-merge-$stamp.log"
merge_rc="${PIPESTATUS[0]}"

log_args=()
for f in "${harness_logs[@]}"; do log_args+=(--log "$f"); done

sweep_full_log="$scratch/sweep-full-$stamp.log"
if [ "$merge_rc" = 0 ]; then
  python3 docs/receipts/probes/ws-plaintext-search.py \
    --capture "$capture" \
    "${log_args[@]}" \
    --relay-log "$relay_log" \
    --secrets-file "$merged" \
    "${SELF_ARGS[@]}" \
    --label "full-sweep-$stamp" 2>&1 | tee "$sweep_full_log"
  sweep_full_rc="${PIPESTATUS[0]}"
else
  sweep_full_rc=2
  echo "corpus merge failed; the full-corpus sweep did not run"
fi

echo "artefacts (all in scratch, none committed):"
echo "  wire capture: $capture ($(wc -l < "$capture") lines)"
echo "  tap notes:    $tap_out"
echo "  probe log:    $probe_out"
echo "  relay log:    $relay_log"
echo "  harness logs: ${#harness_logs[@]} file(s) searched as harness evidence"
echo "  sweep logs:   $sweep_log, $sweep_full_log"
echo "  corpus file:  $merged (mode $(stat -c '%a' "$merged")), values and digests only in scratch"
echo "  secrets file: $secrets (mode $(stat -c '%a' "$secrets")), digests only in the sweep output"
echo "SWEEP_RUN_DONE probe=$probe_rc demo=$demo_rc sweep=$sweep_rc sweep_full=$sweep_full_rc"
[ "$probe_rc" = 0 ] && [ "$sweep_rc" = 0 ] && [ "$sweep_full_rc" = 0 ] || exit 1
