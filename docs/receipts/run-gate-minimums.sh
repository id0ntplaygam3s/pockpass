#!/usr/bin/env bash
# Run the gate harnesses and check their receipts against docs/gate-minimums.txt (D41).
#
# Why a wrapper: the floors describe counts that only exist once a harness has run, and the counts
# are spread across three harnesses - a Go receipt never contains the cross-implementation row, a
# doc receipt never contains the fuzz-target row, and neither contains the CI-mode status rows. So
# the floors are enforced over the receipts *together*, and the wrapper's exit status is the gate,
# not the checker's pretty print (D36).
#
# Usage: docs/receipts/run-gate-minimums.sh [fuzz_seconds] [skip_ci_mode]
#        default 10 s per fuzz target; pass 0 to skip the Go harness, "noci" to skip the CI-mode
#        harness. Scratch, images and pins are the harnesses' own; nothing here re-implements them.
#
# EXTRA_RECEIPTS lists receipts this sweep must also satisfy the floors against. It exists because
# one floor measures a suite that this script deliberately does not re-run here: the canary suite and
# the smoke suite start containers and plant defects in their own worktrees, so they are run
# separately and their receipts are handed to the checker. A floor measured only against a receipt from
# an older run is weaker than one measured against today's, and that is exactly the kind of thing worth
# stating out loud. (The name of this variable was itself a drift until this run: the header said
# EXISTING_RECEIPTS while the code read EXTRA_RECEIPTS, so a caller following the comment would have
# handed nothing in and the smoke and canary floors would have failed - loudly, which is the right
# failure, but for the wrong reason.)
set -u

here="$(cd "$(dirname "$0")" && pwd)"
fuzz_seconds="${1:-10}"
with_ci="${2:-ci}"
out="${OUT:-$HOME/.cache/pockpass-gate-minimums-scratch.log}"
mkdir -p "$(dirname "$out")"
: > "$out"
echo "combined harness scratch receipt: \${HOME}/.cache/pockpass-gate-minimums-scratch.log"

echo "== harness receipts under test (floors from docs/gate-minimums.txt)"
if [ "$fuzz_seconds" != 0 ]; then
  bash "$here/run-go-gates.sh" "$fuzz_seconds" >> "$out" 2>&1
  go_status=$?
fi
bash "$here/run-doc-gates.sh" >> "$out" 2>&1
doc_status=$?
if [ "$with_ci" = ci ]; then
  bash "$here/run-ci-mode-gates.sh" >> "$out" 2>&1
  ci_status=$?
fi

echo "== floor enforcement"
# EXTRA_RECEIPTS is a space-separated list of receipts to check alongside this sweep's own output
# (paths must contain no spaces). Splitting it deliberately is what lets a fresh canary receipt join
# the sweep without re-running a 13-minute suite inside a 13-minute suite.
#
# Which receipts the documented set has to contain, and why (D51): the sweep's own output covers the go,
# doc and ci-mode floors ONLY when those harnesses actually ran (fuzz_seconds 0 skips the go suite, and a
# second argument other than "ci" skips ci-mode). Four floor groups are not in this script's output at all
# and go red as GATE_MINIMUM_COUNT_ABSENT if the caller forgets them:
#   ^CANARIES_PASS= / ^SECRETS_CANARIES_PASS=      a fresh docs/receipts/run-canary-gates.sh log
#   ^KOTLIN VECTORS / ^KOTLIN                      a fresh Kotlin vector log, or docs/receipts/task9-29-kotlin.log
#   ^stale check ... / documents in scope:         a STANDALONE check-doc-stale-values.py run - the doc sweep
#                                                  prints section K indented, and these patterns are anchored
#                                                  at line start, so the sweep's own log cannot satisfy them
#   SMOKE PASS                                     a docs/smoke/run-smoke.sh log
# A red that names absent rows is therefore read against the "receipt <path>: <N> lines" rows below it
# first: a missing input is an invocation error, not a gate regression.
python3 "$here/check-gate-minimums.py" --label "go gates + doc gates + ci-mode" \
  ${EXTRA_RECEIPTS:-} "$out"
minimums_status=$?

status=0
[ "${go_status:-0}" = 0 ] || status=1
[ "$doc_status" = 0 ] || status=1
[ "${ci_status:-0}" = 0 ] || status=1
[ "$minimums_status" = 0 ] || status=1

echo "== summary"
# One labelled status row per harness that ran, and no repeats: docs/gate-minimums.txt floors the number
# of labelled zero-status rows in the sweep, so a duplicated echo inflates the very count that is supposed
# to detect a skipped gate. The duplicated `run-doc-gates-status` / `gate-minimums-status` pair here was
# drift of exactly that kind (D41).
echo "run-go-gates-status: ${go_status:-skipped}"
echo "run-doc-gates-status: $doc_status"
echo "run-ci-mode-status: ${ci_status:-skipped}"
echo "gate-minimums-status: $minimums_status"
if [ "$status" = 0 ]; then
  echo "GATE_MINIMUMS_GATE_GREEN"
else
  echo "GATE_MINIMUMS_GATE_RED"
fi
printf 'GATE_MINIMUMS_GATE_EXIT=%d\n' "$status"
exit "$status"
