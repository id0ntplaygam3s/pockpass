#!/usr/bin/env bash
# Runs every extension gate once and writes the raw output to a receipt log.
#
# The browser binary is supplied by the environment through POCKPASS_CHROME and its path is
# deliberately not recorded in the log: a committed receipt that names a personal home directory
# fails docs/receipts/check-no-machine-paths.py (D38), and the gate prints nothing about which
# browser it used, so the log stays portable. POCKPASS_PROFILE keeps the browser profile outside
# the repository.
set -u
LOG=${1:?usage: ext-gate-run.sh <log path>}
cd "$(cd "$(dirname "$0")" && pwd)" || exit 2
cd "$(git rev-parse --show-toplevel)" || exit 2
W=--disable-warning=MODULE_TYPELESS_PACKAGE_JSON
PROFILE_DIR="${TMPDIR:-/tmp}/pockpass-pp-gate"
export POCKPASS_PROFILE="$PROFILE_DIR"
{
  date -u '+EXT GATE RUN %Y-%m-%dT%H:%M:%SZ'
  echo "node: $(node --version)"
  echo "branch: $(git rev-parse --abbrev-ref HEAD) tip: $(git rev-parse --short HEAD)"
  echo "browser: supplied by POCKPASS_CHROME (path not recorded); profile: $PROFILE_DIR"
  for g in protocol hpke fill browser; do
    printf '\n=== extension/test/%s.test.mjs\n' "$g"
    ( cd extension && node $W "test/$g.test.mjs" ) 2>&1
    printf 'exit=%d\n' "$?"
  done
  printf '\n=== extension/scripts/gen-label-classes.mjs --check\n'
  node $W extension/scripts/gen-label-classes.mjs --check 2>&1
  printf 'exit=%d\n' "$?"
  printf '\n=== extension/scripts/check-vendor.mjs\n'
  node $W extension/scripts/check-vendor.mjs 2>&1
  printf 'exit=%d\n' "$?"
  printf '\n=== extension/scripts/browser-harness.mjs (page route then worker route)\n'
  node $W extension/scripts/browser-harness.mjs 2>&1
  printf 'exit=%d\n' "$?"
} > "$LOG" 2>&1
cat "$LOG"
