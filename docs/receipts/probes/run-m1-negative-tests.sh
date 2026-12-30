#!/usr/bin/env bash
# Documented command shape for the M1 security-negative tests (NT1-NT7).
#
# What this file deliberately does not contain: a browser path, a personal home directory, a
# checkout path, or any credential literal. The browser comes from POCKPASS_CHROME; the relay
# token is read from the environment of the running relay container; every scratch artefact
# lives under ${TMPDIR:-/tmp}. A committed harness carrying the token would contradict
# PROTOCOL.md 6.5 and would trip docs/receipts/check-committed-secrets.py.
#
# Prerequisites, each refused with a message rather than a stack trace:
#   - node 22 or newer
#   - POCKPASS_CHROME pointing at a Chromium build that supports --remote-debugging-port
#     (only needed for the browser tests; nt3 and nt6 are relay-only)
#   - docker, and a running relay container (started by run-m1-demo.sh or
#     docs/smoke/run-smoke.sh) with published port 8080
#   - two free loopback ports: M1_LOGIN_PORT (127.0.0.1 origin) and M1_IFRAME_PORT (the
#     second loopback origin, localhost) - two origins is what NT1 and NT2 measure
#
# The relay container is restarted before every test, which is how the run stays inside
# PROTOCOL.md 5.6 (five GET /connect attempts per minute per IP) without raising the limit: a
# restart also gives each test a clean session store and a clean log window for the
# no-credential-in-relay-logs assertion.
#
# Usage:
#   POCKPASS_CHROME=<path to chromium> bash docs/receipts/probes/run-m1-negative-tests.sh
#   bash docs/receipts/probes/run-m1-negative-tests.sh --only nt3,nt6      # relay-only group
#   bash docs/receipts/probes/run-m1-negative-tests.sh --only nt7          # MV3 idle watch
# Optional: M1_RELAY_CONTAINER (default pockpass-relay-m1),
#           M1_RELAY_URL (default http://127.0.0.1:8080),
#           M1_LOGIN_PORT (8099), M1_IFRAME_PORT (8100),
#           M1_NT7_IDLE_MS and M1_NT7_WATCH_MS (the harness defaults: 45000 and 45000),
#           M1_SCRATCH_DIR.

set -uo pipefail

# probes -> receipts -> docs -> repository root: the script finds its own tree instead of
# being told one, so it carries no checkout path.
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$HERE/../../.." && pwd)"
cd "$ROOT" || exit 1

container="${M1_RELAY_CONTAINER:-pockpass-relay-m1}"
relay_url="${M1_RELAY_URL:-http://127.0.0.1:8080}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
scratch="${M1_SCRATCH_DIR:-${TMPDIR:-/tmp}/pockpass-m1-negative-$stamp}"
login_port="${M1_LOGIN_PORT:-8099}"
iframe_port="${M1_IFRAME_PORT:-8100}"

fail() { echo "M1 NEGATIVE TESTS REFUSED: $1" >&2; exit 1; }

node_major="$(node --version 2>/dev/null | sed 's/^v//' | cut -d. -f1)"
[ -n "$node_major" ] && [ "$node_major" -ge 22 ] || fail "node 22 or newer is required"
command -v docker >/dev/null 2>&1 || fail "docker is required"
command -v curl >/dev/null 2>&1 || fail "curl is required"
[ -f demo/run-negative-tests.mjs ] || fail "demo/run-negative-tests.mjs is missing"

# The selected group decides whether a browser is needed, so the relay-only gate can run on a
# machine with no Chromium installed.
only_args=()
if [ "${1:-}" = "--only" ]; then
  [ -n "${2:-}" ] || fail "--only needs a comma-separated list of nt1..nt7"
  only_args=(--only "$2")
  case "$2" in
    *nt1*|*nt2*|*nt4*|*nt5*|*nt7*) need_browser=1 ;;
    *) need_browser=0 ;;
  esac
  if [ "$need_browser" = 1 ]; then
    [ -n "${POCKPASS_CHROME:-}" ] || fail "POCKPASS_CHROME must point at a Chromium build for the browser tests"
    [ -x "$POCKPASS_CHROME" ] || fail "POCKPASS_CHROME is not executable"
  fi
else
  [ -n "${POCKPASS_CHROME:-}" ] || fail "POCKPASS_CHROME must point at a Chromium build"
  [ -x "$POCKPASS_CHROME" ] || fail "POCKPASS_CHROME is not executable"
fi

docker inspect "$container" >/dev/null 2>&1 || fail "relay container $container is not present; run docs/receipts/probes/run-m1-demo.sh first"
env_fmt='{{range .Config.Env}}{{println .}}{{end}}'
env_lines="$(docker inspect "$container" --format "$env_fmt")"
token="$(printf '%s\n' "$env_lines" | sed -n 's/^POCKPASS_EXT_TOKEN=//p')"
[ -n "$token" ] || fail "container $container carries no POCKPASS_EXT_TOKEN"
ext_id="$(printf '%s\n' "$env_lines" | sed -n 's/^POCKPASS_EXT_ID=//p')"
[ -n "$ext_id" ] || fail "container $container carries no POCKPASS_EXT_ID"

# /health is the readiness gate: the container compiles the relay at start, so "running" is not
# yet "answering".
curl -s --max-time 5 "$relay_url/health" >/dev/null 2>&1 || fail "relay $relay_url did not answer /health"

for port in "$login_port" "$iframe_port"; do
  if curl -s --max-time 2 "http://127.0.0.1:${port}/" >/dev/null 2>&1; then
    fail "port ${port} is busy: stop whatever is serving it or set M1_LOGIN_PORT / M1_IFRAME_PORT"
  fi
done

mkdir -p "$scratch" || fail "cannot create the scratch directory"
export M1_RELAY_URL="$relay_url" M1_EXT_TOKEN="$token" M1_EXT_ID="$ext_id"
export M1_RELAY_CONTAINER="$container" M1_SCRATCH_DIR="$scratch"
export M1_LOGIN_PORT="$login_port" M1_IFRAME_PORT="$iframe_port"
export M1_LOG="$scratch/negative-tests-$stamp.log"
# Passed through only when the caller set them; the harness owns the defaults.
[ -n "${M1_NT7_IDLE_MS:-}" ] && export M1_NT7_IDLE_MS
[ -n "${M1_NT7_WATCH_MS:-}" ] && export M1_NT7_WATCH_MS

node demo/run-negative-tests.mjs "${only_args[@]}" 2>&1 | tee "$scratch/negative-tests-$stamp.stdout"
rc="${PIPESTATUS[0]}"
echo "negative tests exit=$rc"
echo "harness log copy: $M1_LOG"
echo "relay container: $container (restarted before each test; rate limit unchanged)"
exit "$rc"
