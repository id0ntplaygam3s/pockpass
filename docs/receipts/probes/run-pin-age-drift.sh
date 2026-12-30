#!/usr/bin/env bash
# Does PROTOCOL.md 3.5's pin-age table stay true on its own, or only while nobody runs a calendar?
#
# docs/receipts/check-spec-pin-dates.py compares the age PROTOCOL.md claims for each pinned
# dependency against the age implied by docs/receipts/provenance/dates.json, measured against
# *today*, and allows a drift of 2 days. dates.json was fetched on 2026-11-30 and is committed, so
# every claimed age drifts by one day per day while the file itself never changes. This harness
# measures today's drift, shows the check is sensitive to it, and shows what the check says when the
# clock moves forward one day with no file in the repository changed at all.
#
# Nothing here edits the repository. Every mutation happens inside a scratch copy made with
# `git archive HEAD`, and the last section proves the repository was not touched.
#
# Usage: docs/receipts/probes/run-pin-age-drift.sh
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
SCRATCH="${HOME}/.cache/pockpass-pindrift"
CHECK=docs/receipts/check-spec-pin-dates.py

[ -f "$ROOT/$CHECK" ] || { echo "no $CHECK under $ROOT" >&2; exit 2; }

echo "# pin-age drift probe, started $(date -u +%FT%TZ)"
echo "# commit under test: $(cd "$ROOT" && git rev-parse --short HEAD)"
echo "# the check compares PROTOCOL.md 3.5's claimed ages with dates.json, measured against today,"
echo "# and tolerates a drift of 2 days. Tolerance is read from the check, not assumed:"
grep -n "abs(claimed - measured)" "$ROOT/$CHECK" | sed "s/^/#   /"

BASE=/tmp/pindrift-base.txt
python3 "$ROOT/$CHECK" > "$BASE" 2>&1
base_rc=$?
echo
echo "## 1. the check as committed, run at HEAD"
grep -E "^  (OK|FAIL)  " "$BASE" | sed -n "1,16p"
echo "check_spec_pin_dates exit=${base_rc} at HEAD"

echo
echo "## 2. today's drift on every row of the age table"
python3 - "$BASE" <<'PY'
import re, sys
rows = []
for line in open(sys.argv[1], encoding="utf-8"):
    m = re.search(r"spec claims (\d+) d, the recorded date gives (\d+) d", line)
    if m:
        claimed, measured = int(m.group(1)), int(m.group(2))
        rows.append((abs(claimed - measured), claimed, measured, line.split(":", 1)[0].strip()))
rows.sort(reverse=True)
print(f"  rows measured: {len(rows)}")
for drift, claimed, measured, label in rows:
    print(f"  drift={drift} claimed={claimed} measured={measured}  {label[:64]}")
at_limit = sum(1 for drift, _, _, _ in rows if drift >= 2)
print(f"  rows already at the 2-day tolerance limit: {at_limit}")
print(f"  PREDICTION: with no file changed, the same check reports {at_limit} failing rows tomorrow")
PY

echo
echo "## 3. control A: is the check sensitive to a wrong claimed age? (planted in the scratch copy)"
rm -rf "$SCRATCH"
mkdir -p "$SCRATCH"
(cd "$ROOT" && git archive HEAD) | tar -x -C "$SCRATCH"
planted=$(python3 - "$SCRATCH/docs/PROTOCOL.md" <<'PY'
import re, sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
lines = text.splitlines()
header = None
for i, line in enumerate(lines):
    if line.strip().startswith("|") and "Age" in line:
        header = i
        break
if header is None:
    print("PLANT_FAILED: no Age table found"); sys.exit(1)
row = header + 2
cells = [c.strip() for c in lines[row].strip().strip("|").split("|")]
old = cells[2]
n = int(re.match(r"(\d+)", old).group(1))
cells[2] = f"{n + 4} d"
lines[row] = "| " + " | ".join(cells) + " |"
open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print(f"{lines[header + 2 - 1][:40]}... row {row}: claimed age {old} -> {cells[2]} (+4, outside the 2-day tolerance)")
PY
)
echo "  planted: $planted"
A_OUT=/tmp/pindrift-control-a.txt
python3 "$SCRATCH/$CHECK" > "$A_OUT" 2>&1
a_rc=$?
a_fails=$(grep -cE "^  FAIL  " "$A_OUT" || true)
grep -E "^  FAIL  " "$A_OUT" | sed -n "1,4p" | sed "s/^/  /"
if [ "$a_rc" -ne 0 ]; then
  echo "PLANTED_AGE_CONTROL=CAUGHT (exit=$a_rc, failing rows=$a_fails)"
else
  echo "PLANTED_AGE_CONTROL=MISSED (a claimed age 4 days off was not reported; this check cannot be trusted)"
fi

echo
echo "## 4. control B: the same files, tomorrow's clock (scratch copy only)"
rm -rf "$SCRATCH"
mkdir -p "$SCRATCH"
(cd "$ROOT" && git archive HEAD) | tar -x -C "$SCRATCH"
python3 - "$SCRATCH/docs/receipts/provenance-summary.py" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
old = "RUN_DATE = datetime.datetime.now(datetime.timezone.utc)"
new = "RUN_DATE = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)"
assert text.count(old) == 1, f"expected exactly one RUN_DATE line, found {text.count(old)}"
open(path, "w", encoding="utf-8").write(text.replace(old, new))
print("  scratch copy patched: RUN_DATE = now + 1 day (the repository's own copy is untouched)")
PY
B_OUT=/tmp/pindrift-control-b.txt
python3 "$SCRATCH/$CHECK" > "$B_OUT" 2>&1
b_rc=$?
b_fails=$(grep -cE "^  FAIL  " "$B_OUT" || true)
grep -E "^  FAIL  " "$B_OUT" | sed -n "1,8p" | sed "s/^/  /"
echo "SIMULATED_TOMORROW exit=$b_rc failing_rows=$b_fails (PROTOCOL.md and dates.json in the scratch copy are byte-identical to HEAD)"

echo
echo "## 5. the repository was not touched by this harness"
DIRTY_SPEC="$(cd "$ROOT" && git status --porcelain -- docs/PROTOCOL.md docs/receipts/provenance docs/receipts/check-spec-pin-dates.py docs/receipts/provenance-summary.py | grep -c '^[MADRC]' || true)"
echo "dirty files among the spec, the pin cache and the two checks: $DIRTY_SPEC"

rc=0
[ "$base_rc" -eq 0 ] || { echo "BASELINE_RED: the committed check does not pass today"; rc=1; }
[ "$a_rc" -ne 0 ] || { echo "CONTROL_A_NOT_CAUGHT"; rc=1; }
[ "$b_rc" -ne 0 ] || { echo "PREDICTION_WRONG: tomorrow's clock did not make the check fail"; rc=1; }
[ "$DIRTY_SPEC" -eq 0 ] || { echo "REPO_TOUCHED: this harness modified committed files"; rc=1; }
rm -rf "$SCRATCH"
echo "PIN_AGE_DRIFT_RC=$rc"
exit "$rc"
