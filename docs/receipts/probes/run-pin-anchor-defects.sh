#!/usr/bin/env bash
# Pin-age anchor defect cases: does the anchored age rule refuse, or does it quietly pass?
#
# Why this exists. B12 was closed by changing *what the 14-day rule measures*: an artifact's age
# at the commit that introduced the pin, with the anchor recorded in
# docs/receipts/provenance/dates.json (pinned_at_commit, pinned_at_commit_date, age_at_pin_days,
# pin_declared_in) and written by docs/receipts/provenance/anchor-dates.py. A change like that is
# only a gate if it refuses when the anchor is wrong, so every claim in it is planted as a defect
# here and the refusal is required:
#
#   1 the recorded age disagrees with the record          -> PIN_AGE_MISMATCH
#   2 the recorded anchor is not the introducing commit   -> PIN_AGE_ANCHOR_NOT_INTRODUCER
#   3 the anchor is a commit that is not an ancestor      -> PIN_AGE_ANCHOR_NOT_ANCESTOR
#   4 the pin is absent from the file at the anchor       -> PIN_AGE_PIN_ABSENT
#   4a the record names the wrong declaring file          -> PIN_AGE_DECLARED_FILE
#   5 an anchor field is deleted                          -> PIN_RECORD_MISSING
#   6 the spec's age cell is edited                       -> PIN_AGE_SPEC_CLAIM
#   7 history is truncated (CI's default checkout)        -> PIN_AGE_HISTORY_UNAVAILABLE
#   8 provenance-summary.py --check loses an anchor       -> PIN_AGE_ANCHOR_MISSING
#   9 the registry cache is incomplete                    -> TRIM_CACHE_REFUSED, dates.json identical
#  10 a publication date is unreadable                    -> anchor-dates.py refuses, file identical
#
# Cases 1-9 run in a scratch clone of HEAD - a clone, not a `git archive` copy, because the gate
# under test reads git history and an archive has none. Case 10 runs in a second clone so a
# corrupted publication date cannot contaminate the others. The repository itself is only read;
# the probe proves at the end that its tree is still clean. Not invoked by any gate.
#
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
BASE="${HOME}/.cache/pockpass-pinanchor"
HEAD_FULL="$(cd "$ROOT" && git rev-parse HEAD)"
HEAD_SHORT="$(cd "$ROOT" && git rev-parse --short HEAD)"

# A non-ancestor to plant: a commit this branch does not contain, so a record naming it as an anchor
# is a record about a commit this repository cannot have pinned. It is derived from the repository's
# own refs and then verified - a sha typed by hand is exactly the kind of defect that would make this
# case test nothing, and the first run of this probe proved that by planting a sha that does not exist.
FOREIGN="${PIN_ANCHOR_FOREIGN:-}"
if [ -z "$FOREIGN" ]; then
  while read -r sha ref; do
    [ "$sha" = "$HEAD_FULL" ] && continue
    if ! (cd "$ROOT" && git merge-base --is-ancestor "$sha" "$HEAD_FULL" 2>/dev/null); then
      FOREIGN="$sha"; FOREIGN_REF="$ref"; break
    fi
  done < <(cd "$ROOT" && git for-each-ref --format='%(objectname) %(refname)' refs/heads refs/tags)
fi
if [ -z "$FOREIGN" ]; then
  echo "PIN_ANCHOR_PROBE_REFUSED  no commit in this repository's refs is a non-ancestor of HEAD"
  echo "  (case 3 cannot be planted without one; refusing rather than guessing at a sha)"
  exit 1
fi
if ! (cd "$ROOT" && git cat-file -e "$FOREIGN^{commit}" 2>/dev/null); then
  echo "PIN_ANCHOR_PROBE_REFUSED  $FOREIGN is not a commit object; case 3 would test nothing"
  exit 1
fi
if (cd "$ROOT" && git merge-base --is-ancestor "$FOREIGN" "$HEAD_FULL"); then
  echo "PIN_ANCHOR_PROBE_REFUSED  $FOREIGN is an ancestor of HEAD; case 3 needs a non-ancestor"
  exit 1
fi

echo "# pin-age anchor defects, started $(date -u +%FT%TZ)"
echo "# commit measured: $HEAD_SHORT ($HEAD_FULL)"
echo "# this script self-hash: $(sha256sum "$0" | cut -c1-64)"
echo

# The tree must match the commit being measured: a tracked edit means the gate would be run against
# a state that is not the one this receipt describes. Untracked files - this script before its own
# commit, the receipt being written from this output - are not in any clone and cannot affect it.
if [ -n "$(cd "$ROOT" && git status --porcelain | grep '^[MADRC]' || true)" ]; then
  echo "PIN_ANCHOR_PROBE_REFUSED  tracked files differ from HEAD; measure a committed state"
  (cd "$ROOT" && git status --porcelain | grep '^[MADRC]' || true) | sed 's/^/  /'
  exit 1
fi

rm -rf "$BASE"
mkdir -p "$BASE"
WORK="$BASE/clone"
git clone -q --no-hardlinks "$ROOT" "$WORK" || { echo "CLONE_FAILED"; exit 1; }
git -C "$WORK" checkout -q "$HEAD_FULL"
echo "clone at HEAD: commits reachable=$(git -C "$WORK" rev-list --count HEAD) shallow=$(git -C "$WORK" rev-parse --is-shallow-repository)"
echo "non-ancestor planted for case 3: $FOREIGN ${FOREIGN_REF:-}(derived from refs/heads)"
# The clone must contain the change under test. An earlier run of this probe measured a commit that
# predated anchors and reported 13 defects that were really 13 "the fix is not committed yet".
if [ ! -f "$WORK/docs/receipts/provenance/anchor-dates.py" ]; then
  echo "PIN_ANCHOR_PROBE_REFUSED  HEAD has no docs/receipts/provenance/anchor-dates.py; commit the change first"
  exit 1
fi
if ! grep -q 'pinned_at_commit' "$WORK/docs/receipts/provenance/dates.json"; then
  echo "PIN_ANCHOR_PROBE_REFUSED  HEAD's dates.json carries no anchor fields; commit the anchors first"
  exit 1
fi
echo

DATES="$WORK/docs/receipts/provenance/dates.json"
GATE="python3 docs/receipts/check-spec-pin-dates.py"
SUMMARY="python3 docs/receipts/provenance-summary.py --check"

pass=0 fail=0
step() { # step <label> <want: 0|1> <needle> <cwd> <command...>
  local label="$1" want="$2" needle="$3" dir="$4"; shift 4
  local out rc hit ok
  out="$("$@" 2>&1)"; rc=$?
  hit=0
  if [ -n "$needle" ]; then grep -qF -- "$needle" <<<"$out" && hit=1; fi
  ok=0
  if [ "$rc" -eq "$want" ]; then
    if [ -n "$needle" ]; then [ "$hit" -eq 1 ] && ok=1; else ok=1; fi
  fi
  if [ "$ok" -eq 1 ]; then
    pass=$((pass + 1)); echo "OK      $label  (exit $rc as expected)"
  else
    fail=$((fail + 1)); echo "DEFECT  $label  (exit $rc, wanted $want; expected string present: $hit)"
    grep -E 'FAIL|REFUSED|Traceback|Error' <<<"$out" | head -8 | sed 's/^/          | /'
    tail -2 <<<"$out" | sed 's/^/          | /'
  fi
  git -C "$dir" checkout -q -- . 2>/dev/null || true
}

plant() { # plant <file> <python snippet operating on text>
  python3 - "$@" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path).read()
if text.count(old) < 1:
    print(f"PLANT_FAILED  {old!r} not found in {path}")
    sys.exit(1)
open(path, "w").write(text.replace(old, new, 1))
PY
}

# Case 1: the record claims an age the record's own two dates do not produce.
step "1 recorded age disagrees with the dates it is measured from" 1 "PIN_AGE_MISMATCH" "$WORK" \
  bash -c "cd '$WORK' && python3 - <<'PY'
import json
p='docs/receipts/provenance/dates.json'
d=json.load(open(p)); d['items']['tailscale/tailscale']['age_at_pin_days']=3
json.dump(d, open(p,'w'), indent=2, sort_keys=True)
PY
$GATE"

# Case 2: an anchor that is a real ancestor of HEAD but plainly not the commit that added the pin.
step "2 anchor is a real commit that did not introduce the pin" 1 "PIN_AGE_ANCHOR_NOT_INTRODUCER" "$WORK" \
  bash -c "cd '$WORK' && python3 - <<'PY'
import json,subprocess
p='docs/receipts/provenance/dates.json'
head=subprocess.run(['git','rev-parse','HEAD'],capture_output=True,text=True).stdout.strip()
d=json.load(open(p)); it=d['items']['tailscale/tailscale']
it['pinned_at_commit']=head
it['pinned_at_commit_date']=subprocess.run(['git','show','-s','--format=%cI',head],capture_output=True,text=True).stdout.strip()
json.dump(d, open(p,'w'), indent=2, sort_keys=True)
PY
$GATE"

# Case 3: an anchor this repository cannot have pinned.
step "3 anchor is not an ancestor of HEAD" 1 "PIN_AGE_ANCHOR_NOT_ANCESTOR" "$WORK" \
  bash -c "cd '$WORK' && python3 - <<'PY'
import json
p='docs/receipts/provenance/dates.json'
d=json.load(open(p)); d['items']['tailscale/tailscale']['pinned_at_commit']='$FOREIGN'
json.dump(d, open(p,'w'), indent=2, sort_keys=True)
PY
$GATE"

# Case 4: the anchor is an ancestor and a real commit, but the pin is not in the file there. The
# repository's own root commit is planted, and docker-compose.yml does not exist at it.
step "4 pin absent from the file at its recorded anchor" 1 "PIN_AGE_PIN_ABSENT" "$WORK" \
  bash -c "cd '$WORK' && python3 - <<'PY'
import json,subprocess
p='docs/receipts/provenance/dates.json'
root=subprocess.run(['git','rev-list','--max-parents=0','HEAD'],capture_output=True,text=True).stdout.split()[-1]
d=json.load(open(p)); d['items']['tailscale/tailscale']['pinned_at_commit']=root
json.dump(d, open(p,'w'), indent=2, sort_keys=True)
PY
$GATE"

# Case 4a: the record points at a file this gate does not read the pin from.
step "4a record names the wrong declaring file" 1 "PIN_AGE_DECLARED_FILE" "$WORK" \
  bash -c "cd '$WORK' && python3 - <<'PY'
import json
p='docs/receipts/provenance/dates.json'
d=json.load(open(p)); d['items']['tailscale/tailscale']['pin_declared_in']='docs/STATE.md'
json.dump(d, open(p,'w'), indent=2, sort_keys=True)
PY
$GATE"

# Case 5: an anchor field deleted, i.e. the record no longer says when the pin was made.
step "5 anchor date deleted from the record" 1 "PIN_RECORD_MISSING" "$WORK" \
  bash -c "cd '$WORK' && python3 - <<'PY'
import json
p='docs/receipts/provenance/dates.json'
d=json.load(open(p)); del d['items']['tailscale/tailscale']['pinned_at_commit_date']
json.dump(d, open(p,'w'), indent=2, sort_keys=True)
PY
$GATE"

# Case 6: the spec table claims an age the measurement does not produce. The row must stay
# well-formed, or this would be testing the table parser rather than the age rule.
step "6 spec 3.5 age cell edited" 1 "PIN_AGE_SPEC_CLAIM" "$WORK" \
  bash -c "cd '$WORK' && sed -i 's@| 17 d |@| 5 d |@' docs/PROTOCOL.md && $GATE"

# Case 7: history truncated the way actions/checkout does by default. --no-local is required:
# a local-path clone ignores --depth by optimizing to a hardlink/pack copy, and the first run of
# this probe produced a full-history clone and so tested nothing.
SHALLOW="$BASE/shallow"
git clone -q --no-hardlinks --no-local --depth 1 "$ROOT" "$SHALLOW" 2>/dev/null
git -C "$SHALLOW" checkout -q "$HEAD_FULL" 2>/dev/null
step "7 truncated history is refused, not guessed" 1 "PIN_AGE_HISTORY_UNAVAILABLE" "$SHALLOW" \
  bash -c "cd '$SHALLOW' && $GATE"

# Case 8: the other gate that reads the same record.
step "8 provenance-summary --check with an anchor removed" 1 "PIN_AGE_ANCHOR_MISSING" "$WORK" \
  bash -c "cd '$WORK' && python3 - <<'PY'
import json
p='docs/receipts/provenance/dates.json'
d=json.load(open(p)); del d['items']['golang']['pinned_at_commit_date']
json.dump(d, open(p,'w'), indent=2, sort_keys=True)
PY
$SUMMARY"

# Case 9: an incomplete registry cache may not rewrite the committed record.
BEFORE="$(sha256sum "$DATES" | cut -c1-16)"
step "9 trim-cache refuses to publish a thinner record" 1 "TRIM_CACHE_REFUSED=1" "$WORK" \
  bash -c "cd '$WORK' && python3 docs/receipts/provenance/trim-cache.py"
AFTER="$(sha256sum "$DATES" | cut -c1-16)"
if [ "$BEFORE" = "$AFTER" ]; then
  pass=$((pass + 1)); echo "OK      9b dates.json byte-identical across the refused trim ($BEFORE)"
else
  fail=$((fail + 1)); echo "DEFECT  9b dates.json changed under a refused trim ($BEFORE -> $AFTER)"
fi

# Case 10: a publication date that cannot be read must stop the writer, not produce an age.
WORK2="$BASE/clone2"
git clone -q --no-hardlinks "$ROOT" "$WORK2" && git -C "$WORK2" checkout -q "$HEAD_FULL"
DATES2="$WORK2/docs/receipts/provenance/dates.json"
BEFORE2="$(sha256sum "$DATES2" | cut -c1-16)"
step "10 anchor writer refuses an unreadable publication date" 1 "PIN_ANCHOR_FAIL" "$WORK2" \
  bash -c "cd '$WORK2' && python3 - <<'PY'
import json
p='docs/receipts/provenance/dates.json'
d=json.load(open(p)); d['items']['golang']['pinned_published']=None
json.dump(d, open(p,'w'), indent=2, sort_keys=True)
PY
python3 docs/receipts/provenance/anchor-dates.py"
AFTER2="$(sha256sum "$DATES2" | cut -c1-16)"
if [ "$BEFORE2" = "$AFTER2" ]; then
  pass=$((pass + 1)); echo "OK      10b dates.json byte-identical across the refused anchor ($BEFORE2)"
else
  fail=$((fail + 1)); echo "DEFECT  10b dates.json changed under a refused anchor writer ($BEFORE2 -> $AFTER2)"
fi

# And the unmutated baseline, last, so a defect cannot be mistaken for the repository's state.
step "baseline gate green at HEAD" 0 "" "$WORK" bash -c "cd '$WORK' && $GATE"
step "baseline provenance-summary --check green at HEAD" 0 "PIN_AGE_OK" "$WORK" bash -c "cd '$WORK' && $SUMMARY"
step "baseline anchor writer green at HEAD" 0 "PIN_ANCHORS_PASS=13" "$WORK" \
  bash -c "cd '$WORK' && python3 docs/receipts/provenance/anchor-dates.py"

echo
echo "repository tree dirty afterwards: $(cd "$ROOT" && git status --porcelain | grep -c '^[MADRC]' || true)"
echo "PIN_ANCHOR_DEFECTS_PASS=$pass PIN_ANCHOR_DEFECTS_FAIL=$fail"
[ "$fail" -eq 0 ] || exit 1
