#!/usr/bin/env bash
# Phase H pin-provenance measurement: what the CI pin gate reads today, and what a re-fetch
# would hand it instead.
#
# Why this exists. docs/BLOCKERS.md B12 records that check-spec-pin-dates.py compares the
# ages docs/PROTOCOL.md 3.5 claims against the day it runs, while the dates it compares them
# to are a committed file (docs/receipts/provenance/dates.json, fetched 2026-11-30). One
# candidate fix is "re-fetch and re-date". This script measures the cost of that candidate
# instead of arguing about it, and it separates two things that are easy to conflate:
#
# Part A is the chain exactly as CI runs it: offline, in the repository, against the
# committed cache. The "provenance" job in .github/workflows/ci.yml runs
# provenance-summary.py --check and check-spec-pin-dates.py and nothing else.
#
# Part B runs the same two checks against a dates.json produced by a fresh fetch today, in a
# scratch copy of HEAD.
#
# Part C compares the two caches field by field: which recorded dates moved and which fields
# a fresh fetch cannot produce.
#
# Nothing here installs or executes anything it downloads: it fetches metadata, hashes text
# and compares. It writes nothing inside the repository - the fetch runs only in the scratch
# copy - and it proves at the end that the committed cache is untouched. Not invoked by any
# gate.
#
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
BASE="${HOME}/.cache/pockpass-pinchain"
HEAD_FULL="$(cd "$ROOT" && git rev-parse HEAD)"
HEAD_SHORT="$(cd "$ROOT" && git rev-parse --short HEAD)"

echo "# pin-provenance chain, started $(date -u +%FT%TZ)"
echo "# commit measured: $HEAD_SHORT ($HEAD_FULL)"
echo "# this script self-hash: $(sha256sum "$0" | cut -c1-64)"
echo

rm -rf "$BASE"
mkdir -p "$BASE"
if ! ( cd "$ROOT" && git archive "$HEAD_FULL" ) | tar -x -C "$BASE"; then
  echo "ARCHIVE_FAILED: nothing was measured" >&2
  exit 2
fi
if diff -r "$BASE/relay" "$ROOT/relay" >/dev/null 2>&1; then
  echo "scratch copy's relay/ == relay/ at HEAD (verified by diff -r)"
else
  echo "COPY_DIFFERS_FROM_HEAD: the measurement would be of the wrong tree" >&2
  exit 2
fi
echo

step() { # step <label> <dir> <command...>  - no pipeline: a pipe would hide the exit code
  local label="$1" dir="$2"; shift 2
  local log="$BASE/step.log" rc=0
  ( cd "$dir" && "$@" >"$log" 2>&1 ); rc=$?
  echo "## $label"
  sed 's/^/  /' "$log"
  echo "  STEP_EXIT=$rc for $label"
  echo
  return "$rc"
}

fails=0

echo "# part A: the chain CI runs, offline, in the repository, on the committed cache"
step "A1 provenance-summary.py --check (committed dates.json)" "$ROOT" \
  python3 docs/receipts/provenance-summary.py --check || fails=$((fails + 1))
step "A2 check-spec-pin-dates.py (committed dates.json)" "$ROOT" \
  python3 docs/receipts/check-spec-pin-dates.py || fails=$((fails + 1))

echo "# part B: the same two checks against a cache re-fetched today, in a scratch copy"
step "B1 provenance-fetch.sh (fetches into the copy only)" "$BASE" \
  bash docs/receipts/provenance-fetch.sh || fails=$((fails + 1))
step "B2 provenance/trim-cache.py (writes dates.json in the copy)" "$BASE" \
  python3 docs/receipts/provenance/trim-cache.py || fails=$((fails + 1))
step "B3 provenance-summary.py --check (fresh dates.json)" "$BASE" \
  python3 docs/receipts/provenance-summary.py --check || fails=$((fails + 1))
step "B4 check-spec-pin-dates.py (fresh dates.json)" "$BASE" \
  python3 docs/receipts/check-spec-pin-dates.py || fails=$((fails + 1))

echo "# part C: field by field, committed cache vs today's fetch"
python3 - "$ROOT/docs/receipts/provenance/dates.json" \
          "$BASE/docs/receipts/provenance/dates.json" <<'PY'
import json, sys
com = json.load(open(sys.argv[1]))["items"]
new = json.load(open(sys.argv[2]))["items"]
print(f"  items: committed {len(com)}, re-fetched {len(new)}")
identical = dropped = moved = 0
for name in sorted(com):
    c, n = com[name], new.get(name, {})
    only_old, only_new = sorted(set(c) - set(n)), sorted(set(n) - set(c))
    same = [k for k in sorted(set(c) & set(n)) if c[k] == n[k]]
    diff = [k for k in sorted(set(c) & set(n)) if c[k] != n[k]]
    if not only_old and not only_new and not diff:
        identical += 1
        print(f"  {name:36s} identical ({len(same)} fields), a re-fetch changes nothing")
        continue
    if only_old:
        dropped += 1
        print(f"  {name:36s} fields a fresh fetch does NOT produce: {only_old}")
    for k in diff:
        print(f"  {name:36s} {k}: {c[k]!r} -> {n[k]!r}")
        moved += 1
    if only_new:
        print(f"  {name:36s} new fields today: {only_new}")
print(f"  summary: {identical} identical, {dropped} items lose fields, {moved} field values moved")
KEYS = ("pinned_published", "pinned_version", "pinned_branch", "pinned_tag", "tag_object_sha")
missing = {name: [k for k in KEYS if k in com[name] and k not in new.get(name, {})]
           for name in sorted(com)}
missing = {k: v for k, v in missing.items() if v}
print("  pin fields the age check reads, present in the committed cache and absent after a "
      f"re-fetch: {json.dumps(missing)}")
PY
echo

echo "# the repository this script read"
dirty="$(cd "$ROOT" && git status --porcelain -- docs/receipts/provenance | wc -l)"
echo "dirty files under docs/receipts/provenance afterwards: $dirty"
[ "$dirty" = 0 ] || { echo "COMMITTED_CACHE_TOUCHED: the measurement was meant to stay outside" >&2
  exit 2; }
echo
echo "PINCHAIN_RC=$fails (counts steps that reported a failure. A failure here is a,"
echo "  measurement, not an accident: the text printed above is the record of what the"
echo "  chain actually does.)"
exit "$fails"
