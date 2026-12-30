#!/usr/bin/env bash
# Canary suite for docs/gate-minimums.txt and check-gate-minimums.py (D41, D39, D36).
#
# A floor file that nothing enforces is decoration, and a checker only ever seen passing is not
# evidence. This suite feeds the checker the receipts it must refuse - an empty file, a header-only
# file, a receipt whose every count is 0, a receipt that lost one item in every category, and a
# canary total that shrank by one - and compares the *exit code class*, not just the text. D36 is
# the rule being applied here: a gate is its exit status, so a checker that printed a violation and
# exited 0 would fail this suite.
#
# The green fixture is generated from docs/gate-minimums.txt itself, from each row's example line,
# so raising a floor raises the fixture too and a row deleted from the file removes a fixture
# instead of leaving an unfloored gate behind. Scratch lives under ${HOME}/.cache; nothing is
# written into the repository.
set -u

here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"
minimums="$repo_root/docs/gate-minimums.txt"
checker="$here/check-gate-minimums.py"
scratch="${SCRATCH:-$HOME/.cache/pockpass-gate-minimums-canary}"
pass=0; fail=0

canary() { # name expected_exit command...
  local name="$1" want="$2"; shift 2
  local out; out="$("$@" 2>&1)"; local code=$?
  if [ "$code" != "$want" ]; then
    printf 'CANARY FAIL  %s  exit %s, expected %s\n' "$name" "$code" "$want"
    printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/             /'
    fail=$((fail + 1)); return
  fi
  printf 'CANARY PASS  %s  (exit %s as expected)\n' "$name" "$code"
  pass=$((pass + 1))
}

rm -rf "$scratch"; mkdir -p "$scratch"

python3 "$checker" --min "$minimums" --emit-fixtures > "$scratch/synthetic-good.log"
python3 "$checker" --min "$minimums" --emit-fixtures --zero-counts > "$scratch/zeroed.log"
python3 "$checker" --min "$minimums" --emit-fixtures --shrink-by-one > "$scratch/shrank-by-one.log"
if [ ! -s "$scratch/synthetic-good.log" ] || [ ! -s "$scratch/zeroed.log" ] || [ ! -s "$scratch/shrank-by-one.log" ]; then
  echo "CANARY FIXTURE GENERATION FAILED: the checker emitted no fixture"
  printf 'CANARIES_PASS=0 CANARIES_FAIL=1\nCANARY_EXIT=1\n'; exit 1
fi
echo "-- green fixture built from the minimums file ($(wc -l < "$scratch/synthetic-good.log") lines):"
sed -n '2,5p' "$scratch/synthetic-good.log" | sed 's/^/   /'

: > "$scratch/empty.log"
printf 'gate receipt\n-- section A\n' > "$scratch/header-only.log"

# A fixture where the label is mangled rather than the count: it proves the checker's two failure
# classes are genuinely different, because the line stops matching its pattern at all.
python3 - "$scratch/synthetic-good.log" "$scratch/mangled-label.log" <<'PY'
import sys
out = [l.replace("erratum 265 context:", "erratum context:") for l in open(sys.argv[1]).read().splitlines()]
open(sys.argv[2], "w").write("\n".join(out) + "\n")
PY

python3 - "$scratch/synthetic-good.log" "$scratch/one-short-range.log" <<'PY'
import re, sys
out = [re.sub(r"matches the generator \(\d+ ranges", "matches the generator (741 ranges", l)
         for l in open(sys.argv[1]).read().splitlines()]
open(sys.argv[2], "w").write("\n".join(out) + "\n")
PY
python3 - "$scratch/synthetic-good.log" "$scratch/one-status-row-lost.log" <<'PY'
import sys
lines = open(sys.argv[1]).read().splitlines()
# Drop exactly one `count` row: the shape of a gate whose sweep lost a status line.
for i in range(len(lines) - 1, -1, -1):
    if lines[i].endswith("_status: 0"):
        del lines[i]
        break
open(sys.argv[2], "w").write("\n".join(lines) + "\n")
PY

: > "$scratch/minimums-empty.txt"
python3 - "$minimums" "$scratch/minimums-broken-row.txt" <<'PY'
import sys
lines = open(sys.argv[1]).read().splitlines()
i = next(k for k, l in enumerate(lines) if l.strip() and not l.startswith("#"))
lines[i] = r"number|^test functions: (\d+$|50|1|unbalanced parenthesis, pattern never compiles|test functions: 57"
open(sys.argv[2], "w").write("\n".join(lines) + "\n")
PY
python3 - "$minimums" "$scratch/minimums-zero-floor.txt" <<'PY'
import sys
lines = open(sys.argv[1]).read().splitlines()
i = next(k for k, l in enumerate(lines) if l.strip() and not l.startswith("#"))
kind, pattern, _value, minm, why, example = lines[i].split("|")
lines[i] = "|".join([kind, pattern, "0", minm, "floor lowered to zero by this canary", example])
open(sys.argv[2], "w").write("\n".join(lines) + "\n")
PY
python3 - "$minimums" "$scratch/minimums-wrong-example.txt" <<'PY'
import sys
lines = open(sys.argv[1]).read().splitlines()
i = next(k for k, l in enumerate(lines) if l.strip() and not l.startswith("#"))
kind, pattern, value, minm, why, _ = lines[i].split("|")
lines[i] = "|".join([kind, pattern, value, minm, why, "test functions: this example matches nothing"])
open(sys.argv[2], "w").write("\n".join(lines) + "\n")
PY
python3 - "$minimums" "$scratch/minimums-no-rows.txt" <<'PY'
import sys
open(sys.argv[2], "w").write("\n".join(l for l in open(sys.argv[1]).read().splitlines()
                                       if not l.strip() or l.startswith("#")) + "\n")
PY

echo "-- canaries: inputs the checker must refuse"
canary minimums-empty-rejected         2 python3 "$checker" --min "$scratch/minimums-empty.txt" "$scratch/synthetic-good.log"
canary minimums-no-rows-rejected       2 python3 "$checker" --min "$scratch/minimums-no-rows.txt" "$scratch/synthetic-good.log"
canary minimums-broken-regex-rejected  2 python3 "$checker" --min "$scratch/minimums-broken-row.txt" "$scratch/synthetic-good.log"
canary minimums-zero-floor-rejected    2 python3 "$checker" --min "$scratch/minimums-zero-floor.txt" "$scratch/synthetic-good.log"
canary minimums-bad-example-rejected   2 python3 "$checker" --min "$scratch/minimums-wrong-example.txt" "$scratch/synthetic-good.log"
canary minimums-file-missing-rejected  2 python3 "$checker" --min "$scratch/no-such-minimums.txt" "$scratch/synthetic-good.log"
canary no-receipt-given-rejected       2 python3 "$checker" --min "$minimums"
canary receipt-empty-rejected          5 python3 "$checker" --min "$minimums" "$scratch/empty.log"
canary receipt-unreadable-rejected     5 python3 "$checker" --min "$minimums" "$scratch/does-not-exist.log"
canary receipt-header-only-rejected    4 python3 "$checker" --min "$minimums" "$scratch/header-only.log"
canary all-counts-zero-caught          3 python3 "$checker" --min "$minimums" "$scratch/zeroed.log"
canary every-floor-short-by-one        4 python3 "$checker" --min "$minimums" "$scratch/shrank-by-one.log"
canary mangled-label-count-absent      4 python3 "$checker" --min "$minimums" "$scratch/mangled-label.log"
canary one-range-shy-caught            3 python3 "$checker" --min "$minimums" "$scratch/one-short-range.log"
canary one-status-row-lost-caught      4 python3 "$checker" --min "$minimums" "$scratch/one-status-row-lost.log"
echo "-- the control that must pass: a receipt meeting every floor"
canary synthetic-good-accepted         0 python3 "$checker" --min "$minimums" "$scratch/synthetic-good.log"

printf '\nMINIMUMS_CANARIES_PASS=%d MINIMUMS_CANARIES_FAIL=%d\n' "$pass" "$fail"
if [ "$fail" = 0 ]; then
  echo "CANARY_RUN_OK  the floors are enforced, and empty or shrunk input is refused"
else
  echo "CANARIES_RED"
fi
printf 'MINIMUMS_CANARY_EXIT=%d\n' "$([ "$fail" = 0 ] && echo 0 || echo 1)"
[ "$fail" = 0 ]
