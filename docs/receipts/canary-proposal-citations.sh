#!/usr/bin/env bash
# Canary suite for docs/receipts/check-proposal-citations.py (D39, D40, D41, D36, B14).
#
# check-proposal-citations.py carries three internal controls, and internal controls prove the audit
# function works - they do not prove the gate, as wired into a repository, catches a real edit. So this
# suite copies the proposal and the files it cites into scratch, breaks the *copy*, and requires the gate
# to refuse it with the right exit class. D36 is what is being tested: the gate is its exit status, so a
# refusal that prints the right words and exits 0 fails here.
#
# Scratch lives under ${HOME}/.cache and is removed on exit. Nothing in the repository is touched, and no
# defect is planted in a tracked file.
#
# B14, which is why the copy set below is derived and not listed. Until this file was rewritten it copied
# seven hand-picked files. The four proposals cited 61 distinct paths across 227 citation rows at the time
# (the blocks have grown since), so the baseline probe failed on 74 citations whose files the harness never
# copied, and `probe-baseline-green`
# has been red in every suite run since (`CANARIES_PASS=85 CANARIES_FAIL=1` in
# docs/receipts/task9-98-canary-run5.log, `95/1` in docs/receipts/m1-2026-12-02-canary-run-configrule.log).
# The gate itself was never wrong: on the real tree it reports 227/227 resolved. The copy set now comes
# from `check-proposal-citations.py --list-paths`, so it cannot drift from the blocks the gate reads, and
# the case named `copy-set-covers-every-cited-path` fails loudly if it ever does.
set -u

here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"
scratch="${HOME}/.cache/pockpass-citation-canary"
checker="docs/receipts/check-proposal-citations.py"
path_list="${HOME}/.cache/pockpass-citation-canary.paths"

pass=0
fail=0
notes=""

say() { printf '%s\n' "$1"; notes="$notes
$1"; }
canary_pass() { pass=$((pass + 1)); printf 'CANARY PASS  %s\n' "$1"; }
canary_fail() {
  fail=$((fail + 1))
  printf 'CANARY FAIL  %s  %s\n' "$1" "$2"
}

# Exit-class comparison, not text comparison.
expect_exit() {
  local name="$1" want="$2"; shift 2
  local out rc
  out="$("$@" 2>&1)"
  rc=$?
  if [ "$rc" -eq "$want" ]; then
    canary_pass "$name  (exit $rc as expected)"
  else
    canary_fail "$name" "exit $rc, wanted $want"
    printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/             /'
  fi
}

# The first cited line of a refusal, as the gate prints it.
first_fail() { printf '%s\n' "$1" | grep -m1 'PROPOSAL_CITATION_FAIL '; }

cd "$repo_root" || exit 2

if [ ! -f "$checker" ]; then
  say "CHECKER_MISSING  $checker is not in the tree, so there is nothing to canary"
  printf 'CITATION_CANARIES_PASS=%d CITATION_CANARIES_FAIL=%d\n' 0 1
  printf 'CITATION_CANARY_EXIT=1\n'
  exit 1
fi

rm -rf "$scratch"
mkdir -p "$scratch/docs/receipts" "$scratch/docs/proposals" || exit 2

# The copy set, derived from the gate's own parse of the citation blocks (B14). stdout of --list-paths is
# the list and nothing else; the tally and the status row come on stderr.
if ! python3 "$checker" --list-paths > "$path_list" 2> "$path_list.summary"; then
  say "CITATION_SET_UNLISTED  --list-paths refused, so the copy set has no source:"
  sed -n '1,4p' "$path_list.summary" | while IFS= read -r line; do say "   ${line}"; done
  printf 'CITATION_CANARIES_PASS=%d CITATION_CANARIES_FAIL=%d\n' "$pass" $((fail + 1))
  printf 'CITATION_CANARY_EXIT=1\n'
  exit 1
fi

# Copies the whole cited set, plus the proposals themselves and the checker under test. Called again after
# every defect below, so a later case can never inherit an earlier case's mutation: without that, a refusal
# in case 5 could be the leftover damage from case 1 and prove nothing.
#
# The cited set can name paths that have left the working tree - the 2026-12-30 purge retired receipts
# and process docs the proposals still cite. Those are materialized from git history (the latest revision
# in which the file exists), so the scratch copy set stays complete. Where git cannot answer - no git, a
# tarball export - the copy fails loudly with exit 2 rather than silently shrinking the set, because a
# baseline that is red for a copy gap would make every refusal below meaningless.
copy_evidence() {
  local rel c found
  while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    mkdir -p "$scratch/$(dirname "$rel")" || return 1
    if [ -f "$rel" ]; then
      cp "$rel" "$scratch/$rel" || return 1
    else
      found=""
      for c in $(git log --format=%H -25 -- "$rel" 2>/dev/null); do
        if git cat-file -e "$c:$rel" 2>/dev/null; then found="$c"; break; fi
      done
      if [ -z "$found" ]; then
        say "COPY_EVIDENCE_FAILED  $rel is in neither the working tree nor the git history; the copy \
set cannot be completed"
        return 1
      fi
      git show "$found:$rel" > "$scratch/$rel" || return 1
    fi
  done < "$path_list"
  cp docs/proposals/*.md "$scratch/docs/proposals/" || return 1
  cp "$checker" "$scratch/docs/receipts/" || return 1
  return 0
}

copy_evidence || exit 2
proposal_files=$(ls docs/proposals/*.md 2>/dev/null)
if [ -z "$proposal_files" ]; then
  say "NO_PROPOSALS  docs/proposals holds no markdown: the defect canaries below have no document to break"
  printf 'CITATION_CANARIES_PASS=%d CITATION_CANARIES_FAIL=%d\n' "$pass" $((fail + 1))
  printf 'CITATION_CANARY_EXIT=1\n'
  exit 1
fi

probe_checker="$scratch/docs/receipts/check-proposal-citations.py"
cited_files=$(wc -l < "$path_list")
cited_rows=$(sed -n 's/^# citation paths: \([0-9]*\) rows.*/\1/p' "$path_list.summary")
say "citation canary copy set: ${cited_rows} citation rows, ${cited_files} distinct files, derived from \
docs/receipts/check-proposal-citations.py --list-paths (B14: the set was a hand-picked seven before)"

# 0. The B14 guard itself: every path a proposal cites must be present in scratch, or every refusal below
#    is measuring the harness instead of the gate. This case fails on the defect that made this suite red.
missing_from_scratch=""
while IFS= read -r rel; do
  [ -n "$rel" ] || continue
  [ -f "$scratch/$rel" ] || missing_from_scratch="$missing_from_scratch $rel"
done < "$path_list"
if [ -z "$missing_from_scratch" ]; then
  canary_pass "copy-set-covers-every-cited-path  (${cited_files} files present in scratch)"
else
  canary_fail "copy-set-covers-every-cited-path" "scratch lacks:${missing_from_scratch}"
fi

# The baseline must be green, or every refusal below could be the baseline being broken for an
# unrelated reason.
expect_exit "probe-baseline-green" 0 python3 "$probe_checker"

# 1. A symbol the proposal cites is renamed in the file it cites. The claim is still in the document;
#    only the evidence is gone.
sed -i 's/socketReadDeadline/detachedSocketDeadline/; s/SetPingHandler/SetNothingHandler/' "$scratch/relay/server.go"
expect_exit "renamed-symbol-caught" 1 python3 "$probe_checker"
grep -q "PROPOSAL_CITATION_FAIL .*socketReadDeadline" <(python3 "$probe_checker" 2>&1) \
  && canary_pass "renamed-symbol-names-the-claim" \
  || canary_fail "renamed-symbol-names-the-claim" "the refusal did not name the citation it refused"

# 2. A cited file disappears from the tree.
rm "$scratch/relay/timeout_test.go"
expect_exit "missing-file-caught" 1 python3 "$probe_checker"

# 3. The damage from cases 1 and 2 is cleared, and the gate must go green again. A suite that only ever
#    gets redder proves nothing about the repair: this is the row that says the scratch tree, rebuilt from
#    the derived set, is a tree the gate accepts.
copy_evidence || exit 2
expect_exit "scratch-restored-after-defects" 0 python3 "$probe_checker"

# 4. A citation pointing at a file that exists in the repository but was deliberately not copied into
#    scratch. This is B14's failure class, planted on purpose: a "no such file" refusal inside a scratch
#    tree means "this harness did not copy that file", not "the repository lost it", and the case below
#    demands the refusal name the path so the two cannot be confused.
plant=$(python3 - "$path_list" <<'PY'
import os, re, subprocess, sys

listed = {line.strip() for line in open(sys.argv[1], encoding="utf-8") if line.strip()}
tracked = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout.splitlines()
# A plant that looks like evidence, so the refusal this case produces reads like the real thing: a
# source file, outside the cited set, with a real identifier in it.
candidates = [rel for rel in tracked
              if rel and not rel.startswith("docs/proposals/") and rel not in listed
              and not rel.startswith(".") and rel.endswith((".go", ".mjs", ".py", ".kt", ".sh", ".ts"))]
for rel in candidates:
    if not os.path.isfile(rel) or os.path.getsize(rel) > 200_000:
        continue
    text = open(rel, encoding="utf-8", errors="replace").read()
    if "\0" in text[:4096]:
        continue
    for symbol in re.findall(r"[A-Za-z_][A-Za-z0-9_]{9,}", text):
        print(rel)
        print(symbol)
        sys.exit(0)
PY
)
if [ -z "$plant" ]; then
  canary_fail "uncopied-citation-is-caught" "no tracked file outside the cited set was usable as the plant"
else
  plant_path=$(printf '%s\n' "$plant" | sed -n '1p')
  plant_symbol=$(printf '%s\n' "$plant" | sed -n '2p')
  target=$(ls "$scratch"/docs/proposals/*.md | sed -n '1p')
  # The row has to land *inside* the citation block: a row after `citations:end -->` is prose the gate
  # never reads, and the case would pass by testing nothing.
  python3 - "$target" "$plant_path" "$plant_symbol" <<'PY'
import sys
path, rel, symbol = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path, encoding="utf-8").read()
end = "citations:end -->"
if end not in text:
    sys.exit(1)
head, tail = text.rsplit(end, 1)
open(path, "w", encoding="utf-8").write(head.rstrip("\n") + "\n%s\t%s\n" % (rel, symbol) + end + tail)
PY
  if [ $? -ne 0 ]; then
    canary_fail "uncopied-citation-is-caught" "no citation block to plant into in $(basename "$target")"
  else
    say "citation canary plant: ${plant_path} cited for '${plant_symbol}' in $(basename "$target"), and \
${plant_path} is not in the copy set"
    out=$(python3 "$probe_checker" 2>&1)
    expect_exit "uncopied-citation-is-caught" 1 python3 "$probe_checker"
    if printf '%s\n' "$out" | grep -F -q "${plant_path}: no such file"; then
      canary_pass "uncopied-citation-names-the-file  (${plant_path}, the class a copy gap produces)"
    else
      canary_fail "uncopied-citation-names-the-file" "the refusal did not name ${plant_path}: no such file"
      first_fail "$out" | sed 's/^/             /'
    fi
  fi
fi

# 5. And the gap closed again: with the proposals restored to the committed text, the same scratch tree is
#    green. A refusal that disappears when the copy set is complete was a copy gap, not a lost claim.
copy_evidence || exit 2
expect_exit "restored-copy-set-is-green" 0 python3 "$probe_checker"

# 5b. The history half of the reader, end to end. The scratch becomes a git repository of its own, one
#     cited file leaves the working tree while its history keeps it, and the gate must still resolve the
#     citation - then a path that never existed must still be refused, so the history branch cannot
#     become a blanket pardon. The scratch repository is removed again after, so cases 6-8 measure the
#     same non-git scratch they always did.
copy_evidence || exit 2
if git -C "$scratch" init -q; then
  git -C "$scratch" add -A
  git -C "$scratch" -c user.name=pockpass-citation-canary -c user.email=canary@invalid \
    -c commit.gpgsign=false commit -qm "citation canary scratch"
  hist_rel=$(sed -n '1p' "$path_list")
  rm "$scratch/$hist_rel" || exit 2
  expect_exit "retired-citation-resolves-from-scratch-history" 0 python3 "$probe_checker"
  python3 - "$scratch" <<'PY'
import os, sys
scratch = sys.argv[1]
begin, end = "<!-- citations:begin", "citations:end -->"
for name in sorted(os.listdir(os.path.join(scratch, "docs", "proposals"))):
    path = os.path.join(scratch, "docs", "proposals", name)
    text = open(path, encoding="utf-8").read()
    if begin not in text or end not in text:
        continue
    head, tail = text.rsplit(end, 1)
    open(path, "w", encoding="utf-8").write(
        head.rstrip("\n") + "\nrelay/never-existed-here.go\tsocketReadDeadline\n" + end + tail)
    sys.exit(0)
sys.exit(1)
PY
  if [ $? -ne 0 ]; then
    canary_fail "phantom-citation-still-refused-with-history-branch" "no citation block to plant into"
  else
    expect_exit "phantom-citation-still-refused-with-history-branch" 1 python3 "$probe_checker"
  fi
  rm -rf "$scratch/.git"
else
  canary_fail "history-cases-need-git" "git could not turn the scratch into a repository; the \
history half of the reader is untested"
fi

# 6. The citation block is gutted: rows deleted, everything left resolving. This is the D41 failure
#    class - a gate whose evidence was deleted while its verdict stayed "resolved".
copy_evidence || exit 2
python3 - "$scratch" <<'PY'
import os, sys
scratch = sys.argv[1]
begin, end = "<!-- citations:begin", "citations:end -->"
for name in sorted(os.listdir(os.path.join(scratch, "docs", "proposals"))):
    path = os.path.join(scratch, "docs", "proposals", name)
    text = open(path).read()
    if begin not in text:
        continue
    head, rest = text.split(begin, 1)
    rows = [l for l in rest.split(end, 1)[0].splitlines() if l.strip()][:12]
    tail = rest.split(end, 1)[1]
    open(path, "w").write(head + begin + "\n" + "\n".join(rows) + "\n" + end + tail)
PY
expect_exit "gutted-block-caught" 1 python3 "$probe_checker"
grep -q "at least 30 required" <(python3 "$probe_checker" 2>&1) \
  && canary_pass "gutted-block-names-the-floor" \
  || canary_fail "gutted-block-names-the-floor" "the refusal did not state the floor it refused"

# 7. A block that opens and never closes: the gate could not parse its own input, which is a different
#    failure class from a violated claim (exit 2, not exit 1).
python3 - "$scratch" <<'PY'
import os, sys
scratch = sys.argv[1]
for name in sorted(os.listdir(os.path.join(scratch, "docs", "proposals"))):
    path = os.path.join(scratch, "docs", "proposals", name)
    text = open(path).read().replace("citations:end -->", "")
    open(path, "w").write(text)
PY
expect_exit "unclosed-block-is-unusable" 2 python3 "$probe_checker"

# 8. The proposal itself deleted: the gate exists to audit proposal evidence, so an empty docs/proposals
#    is "the gate had nothing to audit", not a pass.
rm -f "$scratch"/docs/proposals/*.md
expect_exit "deleted-proposal-is-unusable" 2 python3 "$probe_checker"

rm -rf "$scratch"
rm -f "$path_list" "$path_list.summary"

echo
printf 'citation canary scratch: ${HOME}/.cache/pockpass-citation-canary (removed on exit; the repository working tree is untouched)\n'
printf 'CITATION_CANARIES_PASS=%d CITATION_CANARIES_FAIL=%d\n' "$pass" "$fail"
if [ "$fail" -eq 0 ]; then
  printf 'CITATION_CANARY_OK  the gate refuses a proposal whose evidence moved, vanished, lost its rows, \
or left the tree with its history unread\n'
  printf 'CITATION_CANARY_EXIT=0\n'
  exit 0
fi
printf 'CITATION_CANARY_RED\n'
printf 'CITATION_CANARY_EXIT=1\n'
exit 1
