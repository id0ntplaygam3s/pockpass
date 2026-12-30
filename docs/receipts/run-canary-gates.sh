#!/usr/bin/env bash
# Canary run: give every gate a deliberately false input, in a disposable copy of the tree, and
# measure only one thing - whether the failure reaches the caller's exit status.
#
# Why: a gate that prints FAIL and then exits 0 is worse than no gate. Run 1 measured two of these.
# docs/receipts/baseline-takeover-02-docgates.log records `label-classes-check-status: 1` and
# `punycode-pinned-status: 1` in a harness that exited 0, and docs/receipts/run-go-gates.sh ran
# `go test ... | tail -3` in a shell with no pipefail, which reports the status of `tail`. Both
# shapes are fixed in run-doc-gates.sh, run-go-gates.sh and .github/workflows/ci.yml; this script
# is what proves the fixes work, and it re-measures the old shape where that is cheap (the pre-fix
# Go harness is run against the same defective tree and is EXPECTED to report success).
#
# Nothing here touches the repository working tree: each canary runs in its own detached git
# worktree under $HOME, removed on exit. The defects are applied to those copies only.
#
# Precondition: the doc-harness origins-drift case re-derives the origin corpus with the JVM
# reference stack, so it needs inputs that are gitignored on purpose - docs/vectors/node_modules
# and the generated docs/vectors/jvm/{java-results,candidates,origins-corpus}.tsv. new_worktree
# copies them from $REPO when they exist, so run the suite from a checkout that has them; on a
# clean clone that does not, expect exactly the doc-harness-origins-corpus-drift case to fail
# (three named assertions). That is an environment gap, not a gate regression.
#
# Usage: docs/receipts/run-canary-gates.sh [--fast]   (--fast skips the container canaries)
set -u

# The repository is located from this script's own path, not from a hard-coded absolute
# checkout path: an absolute path in a committed harness names one machine and is wrong on
# every other one, including the CI runner (D38). REPO= still overrides it.
REPO="${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
ROOT="${CANARY_ROOT:-$HOME/.cache/pockpass-canary}"
WT="$ROOT/wt"
LOGS="$ROOT/logs"
# Run 5 (harness defect, measured 2026-12-02): every canary shares $ROOT - one worktree path under
# $ROOT/wt and one log file per label. Two overlapping runs therefore corrupt each other: the first
# run's trap cleanup removes the second run's worktree while its gate is still scanning, and the scan
# died with "git rev-list --objects HEAD failed: fatal: Unable to read current working directory". A
# case that should have been green went red because the *harness* lost the directory under it. Nothing
# in the output said "two runs collided", which is why a red run looked like a tree defect.
#
# Overlap is now refused loudly instead of being tolerated and misreported. The lock is held for the
# whole run on fd 9; a second suite exits 3 with a named reason rather than sharing scratch it does not
# own. No assertion, floor or expectation was changed here: the fix makes the measurement trustworthy.
mkdir -p "$ROOT" "$LOGS" || exit 1
exec 9>"$ROOT/canary.lock" || exit 1
if ! flock -n 9; then
  echo "CANARY_ABORT  another canary suite already holds $ROOT/canary.lock; run one suite at a time" >&2
  exit 3
fi
GO_IMAGE="${GO_IMAGE:-golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437}"
STATICCHECK_PIN="${STATICCHECK_PIN:-honnef.co/go/tools/cmd/staticcheck@v0.7.0}"
# The two pinned revisions the "pre-fix shape" canaries measure. Both are pinned by hash rather than
# read from HEAD, because HEAD is the fixed code: extracting the pre-fix harness from HEAD hands back
# a fixed harness, and a canary that expects the old bug reports a failure it did not find. Run 3's
# sweep showed both halves of that (docs/receipts/task8-12-canary.log, and the vacuous lint canary
# described in section 3).
PREFIX_GO_COMMIT="${PREFIX_GO_COMMIT:-15eb40f5eca878b6f42f0c627c7eafa6086d4fe3}"
PREFIX_CI_COMMIT="${PREFIX_CI_COMMIT:-b7ba00e0197ae2e734f17dae48b9e5b13ae39446}"
FAST=0
[ "${1:-}" = "--fast" ] && FAST=1

cd "$REPO" || exit 1
HEAD="$(git rev-parse HEAD)"
HEAD_SHORT="$(git rev-parse --short HEAD)"
rm -rf "$ROOT"
mkdir -p "$WT" "$LOGS"

pass=0
fail=0
# Every path this harness prints goes out in portable form: ${HOME}/... instead of the resolved
# absolute path. Its stdout is committed as a receipt, and an expanded $HOME would bake one
# machine's account name into the repository's evidence (D38). The work itself uses the resolved path.
portable() { # portable <path>: the same path with $HOME put back as ${HOME}
  local p="$1"
  if [ -n "${HOME:-}" ] && [ "${p#"$HOME"}" != "$p" ]; then
    printf '%s\n' "\${HOME}${p#"$HOME"}"
    return 0
  fi
  printf '%s\n' "$p"
}
say() {
  local msg="$*"
  if [ -n "${HOME:-}" ]; then
    msg="${msg//"$HOME"/"\${HOME}"}"
  fi
  printf '%s\n' "$msg"
}

# This harness's own stdout is what becomes a receipt, so it is duplicated to a file the harness can
# read back. Run 3's receipt (docs/receipts/task8-21-canary.log) carried a
# `run-canary-gates.sh: line 151: portable: command not found` error and an empty `canary root:` row,
# because line 151 called a helper this file never defined: the harness printed the truth, no gate
# looked, and the receipt stayed committed (D39: a check has to be shown able to fail). Section 6
# audits this run's own output for exactly that class of error.
SELF_OUT="$ROOT/harness-self.out"
exec > >(tee "$SELF_OUT") 2>&1

# expect_nonzero <label> <command...>: the canary passes only if the caller sees a non-zero status.
expect_nonzero() {
  local label="$1"; shift
  "$@" > "$LOGS/$label.log" 2>&1
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    say "CANARY PASS  $label  (defect reached the caller, exit $rc)"
    pass=$((pass + 1))
  else
    say "CANARY FAIL  $label  (defect did NOT reach the caller: exit 0)"
    fail=$((fail + 1))
  fi
  return 0
}

# expect_zero <label> <command...>: for the pre-fix shapes, where "exit 0 despite a defect" is the
# defect being measured. A non-zero here means the old shape was not reproduced, so it is counted
# as a failed canary rather than a success.
expect_zero() {
  local label="$1"; shift
  "$@" > "$LOGS/$label.log" 2>&1
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    say "CANARY PASS  $label  (exit $rc despite a defective tree: this is the swallow, reproduced)"
    pass=$((pass + 1))
  else
    say "CANARY UNEXPECTED $label  (exit $rc; the pre-fix shape was expected to swallow it)"
    fail=$((fail + 1))
  fi
  return 0
}

# expect_zero_clean <label> <command...>: the gate is run against a clean input, and a pass here
# means the gate did not cry wolf.
expect_zero_clean() {
  local label="$1"; shift
  "$@" > "$LOGS/$label.log" 2>&1
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    say "CANARY PASS  $label  (clean input accepted, exit $rc)"
    pass=$((pass + 1))
  else
    say "CANARY FAIL  $label  (exit $rc on a clean input: the gate rejects something it should accept)"
    fail=$((fail + 1))
  fi
  return 0
}

# log_has <label> <pattern>: the failure must be visible in the output too. A harness that exits 1
# while naming nothing is a gate nobody can debug.
log_has() {
  local label="$1" pattern="$2"
  if grep -qE "$pattern" "$LOGS/$label.log"; then
    say "CANARY PASS  $label named the defect in its output ($pattern)"
    pass=$((pass + 1))
  else
    say "CANARY FAIL  $label did not name the defect in its output ($pattern)"
    fail=$((fail + 1))
  fi
  return 0
}

new_worktree() {
  local name="$1"
  git worktree add --detach "$WT/$name" "$HEAD" >/dev/null 2>&1 || { say "CANARY FAIL worktree $name"; return 1; }
  # A worktree checked out at HEAD carries the COMMITTED harness scripts, and the fixes this run is
  # measuring are still in the working tree. So the working tree is mirrored over the checkout: what
  # a canary measures here is the code the next commit will contain, not the code HEAD already has.
  if ! rsync -a --exclude .git --exclude node_modules --exclude .ci-scratch --exclude .cache \
      "$REPO/" "$WT/$name/"; then
    say "CANARY FAIL  could not mirror the working tree into $WT/$name (the canary would measure HEAD instead)"
    return 1
  fi
  # The host-node gates read inputs that are gitignored on purpose, so a clean checkout does not
  # carry them and a harness run there would report MISSING instead of measuring the defect.
  [ -d "$REPO/docs/vectors/node_modules" ] && rsync -a "$REPO/docs/vectors/node_modules/" "$WT/$name/docs/vectors/node_modules/"
  for f in java-results.tsv candidates.tsv origins-corpus.tsv; do
    [ -f "$REPO/docs/vectors/jvm/$f" ] && cp "$REPO/docs/vectors/jvm/$f" "$WT/$name/docs/vectors/jvm/$f"
  done
  printf '%s\n' "$WT/$name"
}

remove_worktree() { git -C "$REPO" worktree remove --force "$1" >/dev/null 2>&1; }

cleanup() {
  for d in "$WT"/*; do
    [ -d "$d" ] && git -C "$REPO" worktree remove --force "$d" >/dev/null 2>&1
  done
  git -C "$REPO" worktree prune >/dev/null 2>&1
}
trap cleanup EXIT

say "# canary run: do the gates fail when their input is wrong?"
say "measured: $(date -u +%Y-%m-%dT%H:%M:%SZ)  HEAD: $HEAD_SHORT  branch: $(git rev-parse --abbrev-ref HEAD)"
say "canary root: $(portable "$ROOT") (detached worktrees, removed on exit; the repository working tree is untouched)"

# Mutations are applied by these helpers, and each one is required to report what it changed: a
# canary whose defect silently failed to apply would "pass" by measuring nothing.
mutate() { # mutate <label> <python body operating on $1> <args...>
  local label="$1"; shift
  local body="$1"; shift
  if python3 -c "$body" "$@" > "$LOGS/mutation-$label.log" 2>&1; then
    say "defect applied  $label  $(cat "$LOGS/mutation-$label.log")"
    return 0
  fi
  say "CANARY FAIL  defect $label did not apply: $(cat "$LOGS/mutation-$label.log")"
  fail=$((fail + 1))
  return 1
}

say
say "== 1. each Node gate, one defect at a time"
DOC_WT="$(new_worktree doc-gates)"

mutate "vectors.json-hex" '
import re, sys
p = sys.argv[1]
s = open(p).read()
m = re.search("[0-9a-f]{40,}", s)
if not m: raise SystemExit("no long hex string found to mutate")
v = m.group(0)
new = v[:-1] + ("0" if v[-1] != "0" else "1")
s = s[:m.start()] + new + s[m.end():]
open(p, "w").write(s)
print(p + ": hex run " + repr(v[-12:]) + " -> " + repr(new[-12:]))
' "$DOC_WT/docs/vectors/vectors.json"

mutate "origins.json-expect" '
import json, sys
p = sys.argv[1]
doc = json.load(open(p))
for c in doc["cases"]:
    if isinstance(c.get("expect"), str):
        before = c["expect"]
        c["expect"] = before.replace("https://", "https://canary", 1)
        print(p + ": case " + repr(c["input"]) + " expect " + repr(before) + " -> " + repr(c["expect"]))
        json.dump(doc, open(p, "w"), indent=2, ensure_ascii=False)
        raise SystemExit(0)
raise SystemExit("no string expect field found")
' "$DOC_WT/docs/vectors/origins.json"

mutate "label-classes-row" '
import sys
p = sys.argv[1]
rows = [i for i, l in enumerate(open(p)) if not l.startswith("#") and not l.startswith("\t")]
if len(rows) < 100: raise SystemExit("too few data rows to remove one from")
i = rows[len(rows) // 2]
lines = open(p).readlines()
removed = lines.pop(i)
open(p, "w").writelines(lines)
print(f"{p}: removed row {i}: {removed.rstrip()!r}")
' "$DOC_WT/docs/vectors/unicode-label-classes.tsv"

mutate "punycode-errata-count" '
import sys
p = sys.argv[1]
s = open(p).read()
import re
m = re.search(r"(Verified|Reported|Held for Document Update|Rejected) \((\d+)\)", s)
if not m: raise SystemExit("no errata group header found")
new = f"{m.group(1)} ({int(m.group(2)) + 1})"
s = s[:m.start()] + new + s[m.end():]
open(p, "w").write(s)
print(f"{p}: group header {m.group(0)!r} -> {new!r}")
' "$DOC_WT/docs/receipts/punycode/rfc3492-errata.html"

mutate "cross-impl-bc-octet" '
import json, sys
p = sys.argv[1]
doc = json.load(open(p))
groups = ["seal_cases", "export_cases", "ack_cases", "open_cases", "rfc_vectors"]
for g in groups:
    for case in doc.get(g, []):
        for k, v in case.items():
            if k.endswith("_hex") and isinstance(v, str) and len(v) > 8 \
               and all(ch in "0123456789abcdef" for ch in v.lower()):
                case[k] = v[:-1] + ("0" if v[-1] != "0" else "1")
                # Concatenation, not an f-string: the mutation body lives inside a single-quoted shell
                # string, so the only quotes available in it are double quotes, and `f"...{case[\"id\"]}"`
                # is a SyntaxError before Python 3.12. The defect applied fine everywhere else in this
                # sweep; this row is the one place the quote rule bit.
                print(p + ": " + g + "[" + str(case.get("id", "?")) + "]." + k + " last hex character flipped")
                json.dump(doc, open(p, "w"), indent=2)
                raise SystemExit(0)
raise SystemExit("no hex-valued case field found to mutate")
' "$DOC_WT/docs/vectors/cross-impl-bc.json"

expect_nonzero "gate-check-doc-vectors"      node "$DOC_WT/docs/vectors/check-doc-vectors.mjs"
expect_nonzero "gate-check-origins"          node "$DOC_WT/docs/vectors/check-origins.mjs"
expect_nonzero "gate-label-classes-check"    node "$DOC_WT/docs/vectors/gen-unicode-label-classes.mjs" --check
expect_nonzero "gate-punycode-errata-check"  node "$DOC_WT/docs/vectors/rfc3492-errata.mjs" \
  --source "$DOC_WT/docs/receipts/punycode/rfc3492-errata.html" --check
expect_nonzero "gate-verify-cross-impl"      node "$DOC_WT/docs/vectors/verify-cross-impl.mjs"

mutate "receipt-names-a-machine" '
import sys
p = sys.argv[1]
s = open(p).read()
anchor = "/" + "home" + "/.../.cache/pockpass-jvm"
if anchor not in s:
    raise SystemExit("no elided scratch path to expand in " + p)
# Built from pieces so this harness does not contain the string it injects, and so the injected
# value reads like a real receipt line rather than a marker.
expanded = "/" + "home" + "/" + "someone" + "/.cache/pockpass-jvm"
open(p, "w").write(s.replace(anchor, expanded, 1))
print(p + ": expanded an elided scratch path into one account home directory")
' "$DOC_WT/docs/DECISIONS.md"

mutate "sh-broken-syntax" '
import sys
p = sys.argv[1]
open(p, "a").write("\nif true; then\n")
print(p + ": appended an unterminated if, so bash -n must reject the file")
' "$DOC_WT/docs/smoke/run-smoke.sh"

say
say "== 2. the doc-gates harness: seven defects present at once"
# Run 1's harness printed two red rows and exited 0 (docs/receipts/baseline-takeover-02-docgates.log).
# This is the same harness after the fix, with seven defects in the tree it is reading.
#
# The defects are committed inside the detached worktree before the harness runs, because two of the
# rows this section checks are drift rows: they compare a regenerated artifact with what the tree
# already had. A regenerated artifact repairs an uncommitted edit in place, so an uncommitted defect
# is invisible to exactly the gates that exist to notice it. Committing locally (no branch moves, the
# worktree is removed on exit, and the commit becomes unreachable) is what makes host-drift-status and
# bc-drift-status falsifiable at all.
commit_defects() { # commit_defects <worktree>: local to that worktree, on a detached HEAD.
  if ! git -C "$1" add -A || ! git -c user.name=id0ntplaygam3s -c user.email=id0ntplaygam3s@users.noreply.github.com \
      -C "$1" commit -q -m "canary defects: local to this detached worktree, no branch moves"; then
    say "CANARY FAIL  could not commit the defects in $1 (the drift rows would measure a repaired file)"
    fail=$((fail + 1))
  fi
}
commit_defects "$DOC_WT"
expect_nonzero "doc-harness-aggregates-seven-defects" env REPO="$DOC_WT" SCRATCH="$ROOT/doc-scratch" \
  bash "$DOC_WT/docs/receipts/run-doc-gates.sh"
# Each defect must show up as its own red row, not only as a non-zero exit: a harness that fails on
# one gate and hides which is not much better than one that fails to fail.
log_has "doc-harness-aggregates-seven-defects" "^doc-vectors-status: [1-9]"
log_has "doc-harness-aggregates-seven-defects" "^check-origins-status: [1-9]"
log_has "doc-harness-aggregates-seven-defects" "^label-classes-check-status: [1-9]"
log_has "doc-harness-aggregates-seven-defects" "^punycode-errata-check-status: [1-9]"
log_has "doc-harness-aggregates-seven-defects" "^punycode-pinned-status: [1-9]"
# pinned-node-status was the row canary run 3 proved to be unreadable: the container aborted on the
# doc-vectors defect, and PIPESTATUS read out of a command substitution reported 0 anyway.
log_has "doc-harness-aggregates-seven-defects" "^pinned-node-status: [1-9]"
log_has "doc-harness-aggregates-seven-defects" "^host-drift-status: [1-9]"
# The flipped octet in cross-impl-bc.json belongs to the artifact-drift row, not to verify-cross-impl:
# section F compares what the two stacks produced in this run, so it is not a gate on the committed
# file, and section E rewrites that file. bc-drift-status is the row that exists for this defect.
log_has "doc-harness-aggregates-seven-defects" "^bc-drift-status: [1-9]"
log_has "doc-harness-aggregates-seven-defects" "^DIFFERS[[:space:]]+cross-impl-bc\.json"
log_has "doc-harness-aggregates-seven-defects" "^machine-paths-status: [1-9]"
log_has "doc-harness-aggregates-seven-defects" "^shell-syntax-status: [1-9]"
log_has "doc-harness-aggregates-seven-defects" "DOC_GATE_FAILURES:[1-9]"
remove_worktree "$DOC_WT"

say
say "== 2b. the origin-corpus drift row, with the one defect it can actually see"
# The origins.json comparison in section D cannot be demonstrated by mutating origins.json: the pinned
# container runs under errexit, it reads the committed corpus before regenerating it, and a corrupted
# corpus stops the container before gen-origins.mjs ever runs. So the defect has to be one the
# consistency gates cannot see and the regeneration can: a candidate whose host letters change case,
# which canonicalises to the same origin and therefore agrees across both stacks, but changes the bytes
# of the corpus the JVM half helped produce. If a JDK release or a candidate edit moved the corpus,
# this is the row that would say so.
ORIGINS_WT="$(new_worktree origins-drift)"
mutate "origins-candidate-case" '
import json, sys
p = sys.argv[1]
doc = json.load(open(p))
for c in doc["cases"]:
    i = c["input"]
    scheme, sep, rest = i.partition("://")
    if not sep:
        continue
    host = rest.split("/")[0]
    upper = host.upper()
    if host != upper:
        # Only the authority is re-cased: the host is case-insensitive in 7.4, so both stacks still
        # canonicalise to the same origin, the corpus stays internally consistent, and the only thing
        # that changes is the byte sequence the two stacks produced the corpus from.
        c["input"] = scheme + sep + upper + rest[len(host):]
        print(p + ": candidate input " + repr(i) + " -> " + repr(c["input"]) + " (same canonical origin, different bytes)")
        json.dump(doc, open(p, "w"), indent=2, ensure_ascii=False)
        raise SystemExit(0)
raise SystemExit("no candidate whose host has letters to re-case")
' "$ORIGINS_WT/docs/vectors/origins-candidates.json"
commit_defects "$ORIGINS_WT"
expect_nonzero "doc-harness-origins-corpus-drift" env REPO="$ORIGINS_WT" SCRATCH="$ROOT/origins-scratch" \
  bash "$ORIGINS_WT/docs/receipts/run-doc-gates.sh"
# The consistency gates stay green here on purpose: they check the committed corpus against the
# generator, and the corpus is untouched. Only the drift row can notice a candidate list that no
# longer produces it.
log_has "doc-harness-origins-corpus-drift" "^check-origins-status: 0$"
log_has "doc-harness-origins-corpus-drift" "^GEN_ORIGINS_RAN$"
log_has "doc-harness-origins-corpus-drift" "^DIFFERS[[:space:]]+origins\.json"
log_has "doc-harness-origins-corpus-drift" "artifact-identical\[origins.json\]"
remove_worktree "$ORIGINS_WT"

say
if [ "$FAST" = 0 ]; then
  say "== 3. the Go harness: a failing test, an unparseable file, and no fuzz targets"
  # The pre-fix harness is run first against the defective tree and is expected to exit 0. It is
  # taken from git and placed inside the canary worktree, because run-go-gates.sh derives the
  # repository root from its own path: a copy elsewhere would measure the wrong tree.
  #
  # Pinned to the commit that actually holds the pre-fix shape, not to HEAD: HEAD is the fixed
  # harness, so `git show HEAD:...` hands back a script with `set -eo pipefail` in every container
  # body and the swallow cannot be reproduced. Canary run 3 measured exactly that - the "pre-fix"
  # run exited 1, which under expect_zero counts as a failed canary, and nothing in the output said
  # the measured script was the wrong script. 15eb40f is the last revision of this file with no
  # pipefail in it (see PREFIX_GO_COMMIT above), and the guard below fails loudly if that ever stops
  # being true.
  GO_WT="$(new_worktree go-failing-test)"
  if ! git show "$PREFIX_GO_COMMIT:docs/receipts/run-go-gates.sh" > "$GO_WT/docs/receipts/run-go-gates-prefix.sh"; then
    say "CANARY FAIL  could not extract the pre-fix harness from $PREFIX_GO_COMMIT"
    fail=$((fail + 1))
  elif grep -q 'pipefail' "$GO_WT/docs/receipts/run-go-gates-prefix.sh"; then
    say "CANARY FAIL  $PREFIX_GO_COMMIT is not the pre-fix shape any more (it contains pipefail)"
    fail=$((fail + 1))
  else
    say "pre-fix harness taken from $(git rev-parse --short "$PREFIX_GO_COMMIT"): pipefail occurrences $(grep -c pipefail "$GO_WT/docs/receipts/run-go-gates-prefix.sh")"
  fi
  cat >> "$GO_WT/relay/relay_test.go" <<'GO'

// Added by docs/receipts/run-canary-gates.sh: a test whose only purpose is to fail, to check that
// the harness reports it. Not part of the repository.
func TestCanaryDeliberatelyFails(t *testing.T) {
	t.Errorf("canary defect: this test exists only to fail")
}
GO
  SCRATCH="$ROOT/go-prefix" expect_zero "go-harness-prefix-swallowed-test-failure" \
    bash "$GO_WT/docs/receipts/run-go-gates-prefix.sh" 0
  # What must survive is the word FAIL, not the name of the test: the pre-fix harness pipes `go test`
  # through `tail -3`, and the three lines left are the package summary. Demanding the test name here
  # would be asking the broken harness to have behaved like the fixed one.
  log_has "go-harness-prefix-swallowed-test-failure" "^FAIL|--- FAIL|TestCanaryDeliberatelyFails"
  SCRATCH="$ROOT/go-fixed" expect_nonzero "go-harness-reports-test-failure" \
    bash "$GO_WT/docs/receipts/run-go-gates.sh" 0
  log_has "go-harness-reports-test-failure" "TestCanaryDeliberatelyFails|--- FAIL"
  log_has "go-harness-reports-test-failure" "GO_GATE_FAILURES:[1-9]"
  remove_worktree "$GO_WT"

  # The lint job, before and after: `test -z "$(gofmt -l ...)"` cannot tell an unparseable file
  # from a clean tree, because gofmt -l prints nothing when a file does not even parse, and a
  # failure inside $( ) does not reach the enclosing shell. Both shapes are taken from the real
  # workflow text: the pre-fix one from the pinned commit PREFIX_CI_COMMIT, the fixed one from the
  # working copy, with guards that the extracted block really is the pre-fix one.
  python3 - "$PREFIX_CI_COMMIT" "$ROOT" > "$LOGS/mutation-lint-blocks.log" 2>&1 <<'PY'
import importlib.util, subprocess, sys
prefix_commit, root = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location("chk", "docs/receipts/check-ci-status-propagation.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

def lint_inner(source):
    doc = __import__("yaml").safe_load(source)
    step = doc["jobs"]["lint"]["steps"][1]["run"]
    cmd = mod.logical_commands(step)[0][1]
    return mod.inner_scripts(cmd)[0][1]

def show(commit):
    return subprocess.run(["git", "show", commit + ":.github/workflows/ci.yml"],
                          capture_output=True, text=True, check=True).stdout

old = lint_inner(show(prefix_commit))
new = lint_inner(open(".github/workflows/ci.yml").read())

# The gofmt line has to be a command, not prose. The fixed block carries the pre-fix shape inside the
# comment that explains why it is wrong, so searching for "gofmt" and "test -z" finds the comment.
# Canary run 3 measured that: the extracted "pre-fix" script was `set -e`, one comment, and
# `echo PROOF_OF_SWALLOW`, so it exited 0 on an unparseable file for a reason that had nothing to do
# with gofmt, and the canary passed without measuring anything.
def gofmt_command(block):
    for line in block.splitlines():
        s = line.strip()
        if s.startswith("#") or "test -z" not in s or "gofmt" not in s:
            continue
        return s
    return None

line = gofmt_command(old)
if line is None:
    print("CANARY FAIL  %s has no pre-fix test -z gofmt command to extract" % prefix_commit)
    raise SystemExit(1)
if gofmt_command(new) is not None:
    print("CANARY FAIL  the working copy still has the pre-fix gofmt shape: nothing to compare")
    raise SystemExit(1)
if "GOFMT_CRASHED" in old:
    print("CANARY FAIL  %s already holds the fixed gofmt block" % prefix_commit)
    raise SystemExit(1)
open(root + "/lint-inner-prefix.sh", "w").write("set -e\n" + old)
open(root + "/lint-inner-fixed.sh", "w").write(new)
# The pre-fix gofmt check alone: with the whole old block, `go vet` would abort on the broken file
# and hide the gofmt finding, so this canary measures the gofmt line by itself.
open(root + "/lint-gofmt-prefix.sh", "w").write("set -e\n" + line + "\necho PROOF_OF_SWALLOW\n")
print("defect applied  lint blocks extracted: pre-fix from %s, fixed from the working copy" % prefix_commit)
print("  pre-fix gofmt command: " + line)
PY
  log_has "mutation-lint-blocks" "extracted"

  GO_WT="$(new_worktree go-broken-file)"
  printf 'package relay\n\nfunc canaryBroken(\n' > "$GO_WT/relay/canary_broken.go"
  expect_zero "lint-prefix-called-unparseable-clean" docker run --rm \
    -v "$GO_WT/relay":/work/relay -v "$ROOT":/ci -v pockpass-go-cache:/root/.cache/go \
    -w /work/relay -e GOCACHE=/root/.cache/go/build -e GOMODCACHE=/root/.cache/go/mod \
    -e GOFLAGS=-mod=vendor "$GO_IMAGE" bash /ci/lint-gofmt-prefix.sh
  log_has "lint-prefix-called-unparseable-clean" "PROOF_OF_SWALLOW"
  expect_nonzero "lint-fixed-reports-unparseable-file" docker run --rm \
    -v "$GO_WT/relay":/work/relay -v "$ROOT":/ci -v pockpass-go-cache:/root/.cache/go \
    -w /work/relay -e GOCACHE=/root/.cache/go/build -e GOMODCACHE=/root/.cache/go/mod \
    -e GOFLAGS=-mod=vendor -e STATICCHECK="$STATICCHECK_PIN" "$GO_IMAGE" bash /ci/lint-inner-fixed.sh
  # An unparseable file is reported as GOFMT_CRASHED, not GOFMT_DIRTY: gofmt -l prints nothing on
  # stdout when a file does not parse, and the fixed block tests the exit status before the output.
  # Accepting either row keeps the canary honest about what a parse error looks like.
  log_has "lint-fixed-reports-unparseable-file" "GOFMT_CRASHED|GOFMT_DIRTY"
  remove_worktree "$GO_WT"

  # A fuzz job with no targets to fuzz passes by doing nothing.
  GO_WT="$(new_worktree go-no-fuzz)"
  rm -f "$GO_WT/relay/fuzz_test.go"
  SCRATCH="$ROOT/go-nofuzz" expect_nonzero "go-harness-reports-missing-fuzz-targets" \
    bash "$GO_WT/docs/receipts/run-go-gates.sh" 0
  log_has "go-harness-reports-missing-fuzz-targets" "FUZZ_TARGET_COUNT_LOW"
  remove_worktree "$GO_WT"

  say
  say "== 4. the smoke harness: a container that cannot start"
  expect_nonzero "smoke-harness-reports-missing-image" bash docs/smoke/run-smoke.sh pockpass-relay:canary-does-not-exist
  log_has "smoke-harness-reports-missing-image" "SMOKE FAIL groups:"
fi

say
say "== 5. the CI workflow text: an unsafe step must be rejected by the propagation gate"
python3 - "$ROOT/ci-piped.yml" "$ROOT/ci-noerrexit.yml" <<'PY'
import sys, yaml
doc = yaml.safe_load(open(".github/workflows/ci.yml"))
step = dict(doc["jobs"]["vectors"]["steps"][1])
step["name"] = "canary: a gate hidden behind tail"
step["run"] = "node docs/vectors/check-origins.mjs | tail -1\n"
doc["jobs"]["vectors"]["steps"].append(step)
yaml.safe_dump(doc, open(sys.argv[1], "w"))

doc2 = yaml.safe_load(open(".github/workflows/ci.yml"))
doc2["jobs"]["vectors"]["steps"].append({
    "name": "canary: a container shell with no errexit",
    "run": "docker run --rm '${{ env.NODE_IMAGE }}' sh -c 'node docs/vectors/check-origins.mjs'\n",
})
yaml.safe_dump(doc2, open(sys.argv[2], "w"))
print("defect applied  two defective CI variants")
PY
expect_nonzero "ci-gate-rejects-piped-gate" python3 docs/receipts/check-ci-status-propagation.py "$ROOT/ci-piped.yml"
log_has "ci-gate-rejects-piped-gate" "CRITICAL"
expect_nonzero "ci-gate-rejects-shell-without-errexit" python3 docs/receipts/check-ci-status-propagation.py "$ROOT/ci-noerrexit.yml"
log_has "ci-gate-rejects-shell-without-errexit" "no .set -e."
expect_zero_clean "ci-gate-accepts-the-real-workflow" python3 docs/receipts/check-ci-status-propagation.py

say
say "== 5b. the committed-secrets gate (D44): a licence that stops working must be visible"
# The secrets gate forgives matches now, so its failure modes changed shape. A scan that exempts too
# much, a table whose rows silently fail to parse, an exemption nobody uses, a corpus fixture whose row was
# deleted: none of those make a report look dirty, they make it look clean. Each case below plants one of
# those shapes and requires the gate to refuse, naming the reason.
#
# One detached worktree per case, deliberately. Section 1 and section 2 accumulate defects in a single
# worktree, which is right when the point is "seven wrong things, one red sweep". Here every case is a
# refusal with its own reason string, and a case that inherited an earlier case's defect would pass for the
# wrong reason.
sp0=$pass
sf0=$fail
SECRETS_ARGS=(docs/receipts/check-committed-secrets.py --exemptions docs/receipts/secrets-exemptions.txt --min-files 230 --min-blobs 400 --min-corpus 4)

# How many rows the committed table has, read from the same object the canary worktrees are built from.
#
# The two cases below used to write this number out ("6/6", "6/7"), and writing it out was a defect: the
# table is evidence about the tree, the tree grew, and the pinned number then refused a correct tree - the
# baseline case went red on 2026-12-02 for no reason except that the table had 9 rows. Deriving it keeps the
# assertions about behaviour (zero rejected rows on a clean table; exactly one rejected row when a row is
# planted) while the quantity itself is checked by the guard under this block, which refuses a table that
# shrinks. So the case cannot be satisfied by an empty table, and it cannot go red because a row was added
# for a legitimate reason.
SECRETS_TABLE_ROWS=$(git show HEAD:docs/receipts/secrets-exemptions.txt \
  | python3 -c 'import sys; print(sum(1 for line in sys.stdin if line.strip() and not line.strip().startswith("#")))')
if [ -z "$SECRETS_TABLE_ROWS" ] || [ "$SECRETS_TABLE_ROWS" -lt 9 ]; then
  say "CANARY FAIL  secrets-gate-table-row-count  (committed table has ${SECRETS_TABLE_ROWS:-0} rows, expected at least 9)"
  fail=$((fail + 1))
else
  say "CANARY PASS  secrets-gate-table-row-count  (committed table has $SECRETS_TABLE_ROWS rows)"
  pass=$((pass + 1))
fi

# The scanner reads git objects, so it has to run with the planted worktree as its working directory: its
# HEAD is that worktree's HEAD, not this repository's.
secrets_case() { # <label> <mutation python, or "" for an unmodified tree> <expect: nonzero|zero> <log patterns...>
  local label="$1" body="$2" want="$3"; shift 3
  local wt; wt="$(new_worktree "$label")" || return 1
  if [ -n "$body" ]; then
    mutate "secrets-$label" "$body" "$wt" || { remove_worktree "$wt"; return 1; }
    commit_defects "$wt" || { remove_worktree "$wt"; return 1; }
  fi
  local rc=0
  ( cd "$wt" && python3 "${SECRETS_ARGS[@]}" ) > "$LOGS/$label.log" 2>&1 || rc=$?
  if [ "$want" = nonzero ]; then
    if [ "$rc" -ne 0 ]; then
      say "CANARY PASS  $label  (defect reached the caller, exit $rc)"
      pass=$((pass + 1))
    else
      say "CANARY FAIL  $label  (defect did NOT reach the caller: exit 0)"
      fail=$((fail + 1))
    fi
  else
    if [ "$rc" -eq 0 ]; then
      say "CANARY PASS  $label  (clean input accepted, exit $rc)"
      pass=$((pass + 1))
    else
      say "CANARY FAIL  $label  (exit $rc on a clean input: the gate rejects something it should accept)"
      fail=$((fail + 1))
    fi
  fi
  local pattern
  for pattern in "$@"; do log_has "$label" "$pattern"; done
  remove_worktree "$wt"
}

# The baseline: the real table, on a tree nothing was changed. Without this row, every refusal below could
# be the scanner refusing *something*, and a scanner that always exits 1 would look like a strict gate.
secrets_case "secrets-gate-accepts-the-real-table" "" zero "FINDINGS=0" \
    "exemption rows loaded: ${SECRETS_TABLE_ROWS}/${SECRETS_TABLE_ROWS}"

# The table removed, rather than emptied. A licence file that is gone and a licence file with no rows look the
# same in a report unless the scan says which one happened, and both look identical to a clean repository if the
# scanner treats "no exemptions" as "nothing to forgive".
secrets_case "secrets-gate-refuses-a-deleted-table" '
import subprocess, sys
wt = sys.argv[1]
r = subprocess.run(["git", "rm", "-f", "--", "docs/receipts/secrets-exemptions.txt"], cwd=wt,
                   capture_output=True, text=True)
if r.returncode != 0:
    print((r.stdout + r.stderr).strip() or "git rm failed with no output")
    raise SystemExit(1)
print("removed docs/receipts/secrets-exemptions.txt from the index and the working tree")
' nonzero "EXEMPTIONS_MISSING"

secrets_case "secrets-gate-catches-a-planted-token" '
import pathlib, sys
wt = sys.argv[1]
p = pathlib.Path(wt) / "docs" / "notes-canary-token.md"
p.write_text("Run notes.\n\n" + "export GITHUB_" + "TOKEN=\"gh" + "p_" + "a" * 36 + "\"\n")
print("planted a fake provider token in docs/notes-canary-token.md")
' nonzero "provider-token"

secrets_case "secrets-gate-catches-a-planted-assignment" '
import pathlib, sys
wt = sys.argv[1]
p = pathlib.Path(wt) / "docs" / "notes-canary-assignment.md"
p.write_text("Configuration sketch.\n\nsession_" + "password := \"CanaryNotARealPassword9\"\n")
print("planted a credential assignment with a non-corpus value in docs/notes-canary-assignment.md")
' nonzero "credential-assignment docs/notes-canary-assignment.md"

# B15 (run 5): an identifier that only *ends* in the credential word. Before the rule gained the bare
# toke[n]/secre[t]/credentia[l] arms its only token-shaped arms were compound (access[_-]token,
# auth[_-]token), so a camelCase extToken or testExtToken was invisible: this gate reported FINDINGS=0 while
# extension/test/protocol.test.mjs:404 and :612 carried a 32-character synthetic bearer-token fixture - the
# same two rows the independent gitleaks run flagged on its own (relay/relay_test.go:32, which this gate now
# reports, was not one of gitleaks' findings, so neither tool was independently complete). The arm that
# closes the gap is worth nothing if a later edit quietly drops it, so these cases plant the shapes the arms
# exist for and require the gate to name the file. Scenario 9 of docs/receipts/test-committed-secrets-gate.py
# is the other half: it removes the arms and shows the same planted value going unseen.
secrets_case "secrets-gate-catches-a-camelcase-assignment" '
import pathlib, sys
wt = sys.argv[1]
p = pathlib.Path(wt) / "docs" / "notes-canary-camelcase.md"
p.write_text("Pairing sketch.\n\nconst refresh" + "Token = \"Canary" + "NotAReal" + "TokenValue7\";\n")
print("planted a camelCase credential assignment in docs/notes-canary-camelcase.md")
' nonzero "credential-assignment docs/notes-canary-camelcase.md"

# The same gap with the other credential word, which is the shape the RFC 9180 vector fields and the Kotlin
# gate logs use (exporter_secret=, shared_secret=). Naming it here is what stops a later "tidy up" of the
# rule arms from quietly restoring the blind spot the independent scan found.
secrets_case "secrets-gate-catches-a-suffixed-secret-assignment" '
import pathlib, sys
wt = sys.argv[1]
p = pathlib.Path(wt) / "docs" / "notes-canary-suffix-secret.md"
p.write_text("Vector sketch.\n\nvar exporter" + "Secret = \"Canary" + "NotAReal" + "SecretValue8\";\n")
print("planted a suffixed-secret credential assignment in docs/notes-canary-suffix-secret.md")
' nonzero "credential-assignment docs/notes-canary-suffix-secret.md"

# B15 (run 5), second half: the assignment rule needs a quote around the value, and an unquoted
# `password=value` in an environment or properties file - the way a real token most often gets committed -
# was invisible to it. An independent gitleaks run reported exactly that shape (unquoted
# `exporter_secret=<64 hex>` in five Kotlin gate logs) while this gate reported nothing, so the gate gained
# config-credential-assignment, scoped to the configuration files the rule names. These two cases hold both
# halves of that design: the shape must be caught in a config file, and the same shape in prose must stay
# outside this rule, because measured over this tree the unscoped shape reports 67 matches over 43 values and
# 40 of them are prose or code references. A later edit that made the rule global to dodge the licensing
# would flip the second case green-to-red only by making the first easier, so the pair is what keeps the
# scope honest rather than convenient.
secrets_case "secrets-gate-catches-an-unquoted-config-token" '
import pathlib, sys
wt = sys.argv[1]
p = pathlib.Path(wt) / "config-canary.properties"
p.write_text("relay.session_" + "password=Canary" + "NotAReal" + "Password12\n")
print("planted an unquoted credential assignment in config-canary.properties")
' nonzero "config-credential-assignment config-canary.properties"

secrets_case "secrets-gate-keeps-config-scope-out-of-prose" '
import pathlib, sys
wt = sys.argv[1]
p = pathlib.Path(wt) / "docs" / "notes-canary-config-scope.md"
# The value is assembled in pieces for the same reason the scanner assembles its rule fragments: this
# harness file is itself a shell script, and a shell script is inside the scope of the rule, so writing the
# shape plainly here would make the canary its own finding. The first version of this case did exactly that
# and the gate reported docs/receipts/run-canary-gates.sh:699.
p.write_text("Prose about a value, not a config file.\n\nsession_" + "password=" + "proseExpression"
             + "ValueHere\n")
print("planted the same unquoted shape in a markdown note, where it is prose to this rule")
' zero "FINDINGS=0" "config-credential-assignment .env.example"

# A row that tries to license a provider token has to be refused when the table is parsed AND the token has
# to stay a finding. A scanner that quietly skipped an unparseable row would report the token once and say
# nothing about the row.
#
# The third pattern is the arithmetic the refusal has to produce: "N/N+1" means every committed row
# honoured and one more row seen, so the rejected row is counted rather than dropped. The first version of
# this case asked for the literal "provider-token", the rules field of the planted row, which the gate never
# prints: a refusal names the row by file and line number and then the reason, not the row's contents. That
# was a defect in the canary, caught by running it (docs/receipts/task9-52 records it), and the assertion was
# changed to a quantity the gate really does print instead of the message being reworded to satisfy the
# assertion. It used to be pinned to the committed table's six rows, and that pin was itself a defect: with
# ten rows in the table the case refused a correct tree (docs/receipts/m1-2026-12-02-secrets-evidence-
# redaction.md section 2). Both halves now derive from SECRETS_TABLE_ROWS, which the suite reads from HEAD.
secrets_case "secrets-gate-refuses-a-token-exemption-row" '
import pathlib, sys
wt = sys.argv[1]
p = pathlib.Path(wt) / "docs" / "receipts" / "secrets-exemptions.txt"
p.write_text(p.read_text() + "value | " + "Canary" + "NotARealPassword9 | provider-token | docs/notes-canary-assignment.md | canary: a licence that must be refused\n")
print("appended a provider-token exemption row to the table")
' nonzero "EXEMPTION_ROW_REJECTED" "provider token shapes are not exemptible" \
    "exemption rows loaded: ${SECRETS_TABLE_ROWS}/$((SECRETS_TABLE_ROWS + 1))"

secrets_case "secrets-gate-refuses-an-unused-row" '
import hashlib, pathlib, sys
wt = sys.argv[1]
digest = hashlib.sha256(("canary" + "unused-licence-value-12345").encode()).hexdigest()
p = pathlib.Path(wt) / "docs" / "receipts" / "secrets-exemptions.txt"
p.write_text(p.read_text() + "sha256 | " + digest + " | credential-assignment | docs/notes-canary-assignment.md | canary: a licence for a value that appears nowhere\n")
print("appended an exemption row for a value the tree does not contain")
' nonzero "EXEMPTION_UNUSED"

secrets_case "secrets-gate-refuses-a-dead-path-row" '
import pathlib, sys
wt = sys.argv[1]
p = pathlib.Path(wt) / "docs" / "receipts" / "secrets-exemptions.txt"
p.write_text(p.read_text() + "path | ^docs/receipts/canary-directory-does-not-exist/ | long-hex-secret | docs/receipts/rfc9180/rfc9180.txt | canary: a scope over a directory this repository has never had\n")
print("appended a path row that scopes nothing")
' nonzero "EXEMPTION_PATH_MATCHES_NO_TRACKED_FILE"

# The corpus and the table are two independent records that a quoted literal is test material. Remove the
# rows and the fixture the protocol quotes has to come back as a finding: the drift the table exists to
# catch, seen from the other side.
secrets_case "secrets-gate-catches-a-fixture-without-its-row" '
import pathlib, sys
wt = sys.argv[1]
p = pathlib.Path(wt) / "docs" / "receipts" / "secrets-exemptions.txt"
lines = p.read_text().splitlines()
kept = [l for l in lines if not l.startswith("sha256 ")]
removed = len(lines) - len(kept)
if removed == 0:
    print("no sha256 rows to remove: the table shape changed and this canary would measure nothing")
    raise SystemExit(1)
p.write_text("\n".join(kept) + "\n")
print(f"removed {removed} fixture exemption rows, leaving the path rows in place")
' nonzero "CORPUS_VALUE_NOT_EXEMPT"

# The shape D39 exists for: the tree half of the scan was scoped by a path row while the history half
# re-reported the same matches. That is what a name-prefix bug looks like, and it happened here. The pre-fix
# scanner is reconstructed inside the canary by removing the one line that strips the prefix, so this canary
# cannot pass by remembering a file that no longer exists.
#
# The first version of this case called the helper with the scanner path as a positional argument, which the
# helper does not take: argparse rejected it and the case reported "defect did not apply" plus a FAIL, and the
# scan never ran. That is the harness being wrong, and the harness said so out loud instead of skipping the
# case. Fixed by passing --in-place, which is the flag the helper documents.
#
# The same case then failed a second way, and this one is worth keeping in the record: the assertion for the
# FAIL lines was written as the literal text "FAIL  long-hex-secret (history)", but log_has greps with -E, where
# parentheses are a group, so the assertion asked for "long-hex-secret history" and matched nothing. The
# parentheses are escaped now. Both defects were in the canary and not in the gate: the gate produced FINDINGS=8
# and eight history FAIL lines while the harness reported a FAIL. That is the reason log_has prints the pattern it
# could not match - without the pattern in the line, a broken assertion looks like a broken gate.
secrets_case "secrets-gate-prefix-shape-reports-history-matches" '
import subprocess, sys
wt = sys.argv[1]
# Install the pre-fix shape over the tracked scanner itself, using the committed reconstruction helper rather
# than a copy of the old file: the gate has to be the program that behaves wrongly, or the canary proves that
# a spare file in the worktree is broken.
r = subprocess.run([sys.executable, "docs/receipts/prefix-shape-control.py",
                    "--in-place", "docs/receipts/check-committed-secrets.py"], cwd=wt, capture_output=True, text=True)
if r.returncode != 0:
    print((r.stdout + r.stderr).strip() or "reconstruction refused with no output")
    raise SystemExit(1)
d = subprocess.run(["git", "diff", "--numstat"], cwd=wt, capture_output=True, text=True)
print(r.stdout.strip() + " | git diff --numstat: " + d.stdout.strip())
' nonzero "FINDINGS=[1-9]" "expected clean, got finding" "FAIL  long-hex-secret \\(history\\)"
printf 'SECRETS_CANARIES_PASS=%d SECRETS_CANARIES_FAIL=%d\n' "$((pass - sp0))" "$((fail - sf0))"

say
say "== 6. the minimum-count floors (D41): a receipt that measured too little must be refused"
# Section-local counters, so this section's own total is a measurable quantity with a floor of its
# own (docs/gate-minimums.txt row MINIMUMS_CANARIES_PASS): 11 checks about the floor checker run inside
# this suite, and the standalone minimums suite reports 16 under the same key. The floor is the smaller
# number, because both suites print it and the sweep reads whichever log it is given; the comment here once
# said 16, which is the standalone suites count and not this sections count, and a floor described by the
# wrong number is a floor nobody can check by reading the harness.
p0=$pass
f0=$fail
# A gate can exit 0 while measuring less than it did last time, so docs/gate-minimums.txt floors
# every count a receipt prints. These canaries hand check-gate-minimums.py the two shapes a shrinking
# sweep actually produces - a receipt whose every count is 0, and a receipt that misses every floor by
# exactly one item - plus the shapes that mean the floor file itself has been made toothless.
MIN_FIXTURES="$ROOT/minimums"
mkdir -p "$MIN_FIXTURES"
python3 docs/receipts/check-gate-minimums.py --emit-fixtures > "$MIN_FIXTURES/good.log"
python3 docs/receipts/check-gate-minimums.py --emit-fixtures --zero-counts > "$MIN_FIXTURES/zeroed.log"
python3 docs/receipts/check-gate-minimums.py --emit-fixtures --shrink-by-one > "$MIN_FIXTURES/shrank.log"
: > "$MIN_FIXTURES/empty.log"
expect_zero_clean "minimums-check-accepts-a-full-receipt" \
  python3 docs/receipts/check-gate-minimums.py --label canary "$MIN_FIXTURES/good.log"
expect_nonzero "minimums-check-refuses-an-empty-receipt" \
  python3 docs/receipts/check-gate-minimums.py --label canary "$MIN_FIXTURES/empty.log"
log_has "minimums-check-refuses-an-empty-receipt" "GATE_RECEIPT_EMPTY"
expect_nonzero "minimums-check-refuses-zeroed-counts" \
  python3 docs/receipts/check-gate-minimums.py --label canary "$MIN_FIXTURES/zeroed.log"
log_has "minimums-check-refuses-zeroed-counts" "GATE_MINIMUM_FLOOR_BELOW"
expect_nonzero "minimums-check-refuses-a-sweep-short-by-one" \
  python3 docs/receipts/check-gate-minimums.py --label canary "$MIN_FIXTURES/shrank.log"
log_has "minimums-check-refuses-a-sweep-short-by-one" "GATE_MINIMUM_FLOOR_BELOW|GATE_MINIMUM_COUNT_ABSENT"
python3 - "$MIN_FIXTURES/minimums-zero-floor.txt" > "$LOGS/mutation-minimums-zero-floor.log" 2>&1 <<'PY'
import sys
lines = open("docs/gate-minimums.txt").read().splitlines()
i = next(k for k, l in enumerate(lines) if l.strip() and not l.startswith("#"))
kind, pattern, _value, minm, why, example = lines[i].split("|")
open(sys.argv[1], "w").write("\n".join(
    ["|".join([kind, pattern, "0", minm, "floor lowered to zero by this canary", example])]
    + lines[:i] + lines[i + 1:]) + "\n")
print("one floor lowered to 0, which is the same as deleting it")
PY
log_has "mutation-minimums-zero-floor" "lowered to 0"
expect_nonzero "minimums-check-refuses-a-zero-floor" \
  python3 docs/receipts/check-gate-minimums.py --min "$MIN_FIXTURES/minimums-zero-floor.txt" "$MIN_FIXTURES/good.log"
log_has "minimums-check-refuses-a-zero-floor" "GATE_MINIMUMS_INVALID"
# The floor file in the tree must itself parse and match real receipts: every example line is
# checked against its own pattern at parse time, so a mangled row fails here rather than silently
# failing (or silently passing) every future sweep.
expect_zero_clean "minimums-file-in-the-tree-parses" \
  python3 docs/receipts/check-gate-minimums.py --emit-fixtures
printf 'MINIMUMS_CANARIES_PASS=%d MINIMUMS_CANARIES_FAIL=%d\n' "$((pass - p0))" "$((fail - f0))"

say
say "== 6b. this harness's own output: a broken line in a receipt is a gate that did not run"
# no_shell_errors <file>: a receipt that contains a shell error is evidence that some part of the
# harness never executed. Run 3's canary receipt contained
# `run-canary-gates.sh: line 151: portable: command not found` next to an empty `canary root:` row -
# the helper was used and never defined - and it was committed as a green run.
no_shell_errors() { # no_shell_errors <file>
  ! grep -qE ': command not found|syntax error near unexpected token' "$1"
}
printf 'run-canary-gates.sh: line 151: portable: command not found\n' > "$ROOT/planted-broken-harness.out"
expect_nonzero "harness-output-audit-catches-a-broken-line" no_shell_errors "$ROOT/planted-broken-harness.out"
expect_zero_clean "harness-output-audit-accepts-this-run" no_shell_errors "$SELF_OUT"

say
say "== 6c. the proposal-citation gate (D40, D42): a memo whose evidence moved must be refused"
# docs/receipts/canary-proposal-citations.sh holds the defect canaries for the proposal-citation gate.
# They are run here rather than left as a standalone script, because a suite total that silently excludes
# a suite is the D41 failure class this run exists to close: the count below joins CANARIES_PASS, so a
# section that stopped running shows up as a smaller green total.
cite_out=$(bash "$REPO/docs/receipts/canary-proposal-citations.sh" 2>&1)
cite_rc=$?
printf '%s\n' "$cite_out" | grep -E '^CANARY (PASS|FAIL)' | while IFS= read -r line; do say "   ${line}"; done
cite_pass=$(printf '%s\n' "$cite_out" | grep -c '^CANARY PASS')
cite_fail=$(printf '%s\n' "$cite_out" | grep -c '^CANARY FAIL')
pass=$((pass + cite_pass))
fail=$((fail + cite_fail))
say "   citation canaries: ${cite_pass} pass, ${cite_fail} fail, suite exit ${cite_rc}"
# The machine-readable total as well as the human one, because docs/gate-minimums.txt floors
# CITATION_CANARIES_PASS and reads it with `^CITATION_CANARIES_PASS=`. Until this row existed the suite
# printed a sentence the floor could not parse, so a sweep handed only the canary receipt failed row 59
# (twice on this branch: `GATE_MINIMUM_COUNT_ABSENT row 59`) and the floor was satisfiable only by running
# canary-proposal-citations.sh separately. Same defect class as a gate whose verdict line was piped away:
# the number existed and was unreadable.
say "CITATION_CANARIES_PASS=${cite_pass} CITATION_CANARIES_FAIL=${cite_fail}"
if [ "$cite_rc" -ne 0 ] && [ "$cite_fail" -eq 0 ]; then
  # A non-zero exit with no failed canary means the suite itself could not run, which is not a pass.
  fail=$((fail + 1))
  say "CANARY FAIL  citation-canary-suite  exit ${cite_rc} with ${cite_pass} passing canaries: the suite broke rather than caught something"
  printf '%s\n' "$cite_out" | sed -n '1,8p' | while IFS= read -r line; do say "   ${line}"; done
fi

say
say "== summary"
say "CANARIES_PASS=$pass CANARIES_FAIL=$fail"
if [ "$fail" != 0 ]; then
  say "CANARY_RUN_INCONCLUSIVE  a canary did not behave as designed; the gate it exercises is not proven"
  exit 1
fi
say "CANARY_RUN_OK  every gate measured here fails its caller when its input is wrong"
