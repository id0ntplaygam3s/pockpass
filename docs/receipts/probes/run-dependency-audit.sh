#!/usr/bin/env bash
# Phase H dependency audit: re-run the whole pin/provenance chain against a scratch copy of HEAD.
#
# Why a scratch copy. provenance-fetch.sh writes into docs/receipts/provenance/, and a committed
# receipt is never edited afterwards. Running the chain in a copy of HEAD re-fetches what the
# registries say today without rewriting the committed cache, and it is also the only honest way to
# measure what B12's first candidate fix (re-fetch and re-date) would actually do to the ages.
#
# The chain, in the order the committed gate chain runs it:
#   provenance-fetch.sh          -> raw registry responses (gitignored, in the copy only)
#   provenance/trim-cache.py     -> dates.json in the copy
#   provenance-summary.py --check-> the 14-day rule as a pass/fail
#   verify-pin-content.py        -> published checksums vs what the repo vendors and pins
#   check-spec-pin-dates.py      -> the ages docs/PROTOCOL.md 3.5 claims vs the recorded dates
#
# Nothing here installs or executes a downloaded artifact. It fetches, hashes and compares.
# Not invoked by any gate.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
BASE="${HOME}/.cache/pockpass-pinaudit"
HEAD_FULL="$(cd "$ROOT" && git rev-parse HEAD)"
HEAD_SHORT="$(cd "$ROOT" && git rev-parse --short HEAD)"

echo "# dependency audit, started $(date -u +%FT%TZ)"
echo "# commit audited: $HEAD_SHORT ($HEAD_FULL)"
echo "# scratch copy: a git archive of HEAD, expanded outside the repository"
echo "# this script self-hash: $(sha256sum "$0" | cut -c1-64)"
echo

rm -rf "$BASE"
mkdir -p "$BASE"
if ! ( cd "$ROOT" && git archive "$HEAD_FULL" ) | tar -x -C "$BASE"; then
  echo "AUDIT_ARCHIVE_FAILED: nothing was audited" >&2
  exit 2
fi
# The copy must be HEAD, not the working tree: prove it rather than assume git archive behaved.
if diff -r "$BASE/relay" "$ROOT/relay" >/dev/null 2>&1; then
  echo "scratch copy's relay/ == relay/ at HEAD (verified by diff -r)"
else
  echo "AUDIT_COPY_DIFFERS_FROM_HEAD: the audit would measure the wrong tree" >&2
  exit 2
fi
echo

run_step() { # run_step <label> <command...>  - no pipeline: a pipe would hide the step's exit code
  local label="$1"; shift
  echo "## $label"
  local log="$BASE/step.log" rc=0
  ( cd "$BASE" && "$@" >"$log" 2>&1 ); rc=$?
  sed 's/^/  /' "$log"
  echo "  STEP_EXIT=$rc for $label"
  echo
  return "$rc"
}

overall=0
run_step "1 fetch registry responses"   bash docs/receipts/provenance-fetch.sh            || overall=1
run_step "2 trim to dates.json"         python3 docs/receipts/provenance/trim-cache.py    || overall=1
run_step "3 age rule (--check)"         python3 docs/receipts/provenance-summary.py --check || overall=1
run_step "4 published checksums"        python3 docs/receipts/verify-pin-content.py       || overall=1
run_step "5 claimed ages vs dates.json" python3 docs/receipts/check-spec-pin-dates.py     || overall=1

echo "## what the re-fetch changed, relative to the committed cache"
if [ -f "$BASE/docs/receipts/provenance/dates.json" ]; then
  python3 - "$BASE/docs/receipts/provenance/dates.json" "$ROOT/docs/receipts/provenance/dates.json" <<'PY'
import json, sys
new = json.load(open(sys.argv[1]))["items"]
old = json.load(open(sys.argv[2]))["items"]
print(f"  dates.json items: committed {len(old)}, re-fetched {len(new)}")
FIELD = "latest_published"
moved = 0
for name in sorted(old):
    o = old[name].get(FIELD, "?")
    n = new.get(name, {}).get(FIELD, "MISSING")
    if o != n:
        moved += 1
    print(f"  {name:26s} committed {o:26s} re-fetched {n:26s} {'moved' if o != n else 'same'}")
print(f"  items whose recorded publication date moved between the committed fetch and today: {moved}")
extra = sorted(set(new) - set(old))
if extra:
    print(f"  items present only in the re-fetch: {extra}")
PY
else
  echo "  DATES_JSON_MISSING: trim-cache.py did not produce a cache to compare"
  overall=1
fi
echo
echo "## the repository this audit read"
dirty="$(cd "$ROOT" && git status --porcelain -- docs/receipts/provenance | wc -l)"
echo "dirty files under docs/receipts/provenance after the audit: $dirty"
[ "$dirty" = 0 ] || { echo "COMMITTED_CACHE_TOUCHED: the audit was supposed to stay in the copy" >&2; exit 2; }
echo
echo "AUDIT_RC=$overall (1 means at least one step in the chain reported a failure; a failure is"
echo "  evidence, not a reason to stop: every step's output above is the record)"
exit "$overall"
