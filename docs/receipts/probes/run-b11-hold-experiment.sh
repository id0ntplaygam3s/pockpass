#!/usr/bin/env bash
# B11 mechanism experiment: does holding a reference to every peer a test dials change the rate?
#
# Why this exists. The samples in task9-60/62 (the timeout test alone: 0 red in 260 repetitions) and
# task9-64/66/71 (the whole suite: 4 red in 50 repetitions at the default GOGC, 17 red in 25 at GOGC=1)
# differ in one measured variable, and task9-70 shows the pinned toolchain closes a connection that
# nothing refers to. The candidate reading is that the test harness, not the relay, is what lets the
# extension's connection become unreachable. A candidate reading has to be tested, not asserted.
#
# Two arms, same image, same commit, same container settings, both in this one receipt:
#   control    - the tree exactly as committed. Expected to reproduce the GOGC=1 rate.
#   treatment  - the same tree with one harness change applied to a SCRATCH COPY: testEnv records every
#                connection dialOK returns, so a peer a test stopped naming stays reachable.
# If the treatment arm's rate collapses, the harness-reference candidate is a measured candidate. If it
# does not, that reading is refuted and B11 is a relay defect to chase.
#
# Gate freeze is respected exactly: relay/ in the worktree is never edited, the diff of the scratch copy
# against HEAD is printed in full, and the worktree's relay/ is re-checked byte-for-byte at the end. The
# two edits are 2 hunks in relay/relay_test.go (a struct field and one line in dialOK) and 1 hunk in
# relay/server.go that logs *why* a phone dial was refused, because the refusal is the part of the
# evidence this run cannot otherwise read.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
BASE="${HOME}/.cache/pockpass-b11diag"
CONTROL_SRC="$BASE/control/relay"
TREAT_SRC="$BASE/treatment/relay"
IMAGE="$(grep -oE 'golang:1\.25\.14-bookworm@sha256:[0-9a-f]{64}' "$HERE/run-b11-hunt.sh" | head -1)"
[ -n "$IMAGE" ] || { echo "could not read the pinned golang digest from run-b11-hunt.sh" >&2; exit 2; }
CNAME='pockpass-b11diag'
REPS="${1:-25}"
GOGC_SET="${GOGC_SET:-1}"

HEAD_SHORT="$(cd "$ROOT" && git rev-parse --short HEAD)"
HEAD_FULL="$(cd "$ROOT" && git rev-parse HEAD)"

echo "# B11 hold-a-reference experiment, started $(date -u +%FT%TZ)"
echo "# commit under test: $HEAD_SHORT ($HEAD_FULL)"
echo "# reps per arm: $REPS, GOGC in the container: $GOGC_SET"
echo "# image: $IMAGE"
echo "# script self-hash: $(sha256sum "$0" | cut -c1-64)"
echo "# both arms run in one container each, sequentially; nothing here runs concurrently"

if docker ps -a --format '{{.Names}}' | grep -qx "$CNAME"; then
  echo "a container named $CNAME already exists; refusing to share it" >&2
  exit 2
fi
# A measurement taken while another suite is running measures the other suite's CPU pressure.
busy="$(docker ps --format '{{.Names}}' | tr '\n' ' ')"
if [ -n "$busy" ]; then
  echo "refusing to start while containers are running: $busy" >&2
  exit 2
fi
if [ -n "$(cd "$ROOT" && git status --porcelain -- relay)" ]; then
  echo "relay/ is dirty in $ROOT; this experiment must start from a clean tree" >&2
  exit 2
fi

# ---- build both arms from HEAD, into scratch directories -------------------------------------------
rm -rf "$BASE"
mkdir -p "$BASE/control" "$BASE/treatment"
for arm in control treatment; do
  ( cd "$ROOT" && git archive "$HEAD_FULL" relay ) | tar -x -C "$BASE/$arm"
done
# Prove the control arm is the commit, byte for byte, without trusting the archive command's silence.
if diff -r "$CONTROL_SRC" "$ROOT/relay" >/dev/null 2>&1; then
  echo "control arm == relay/ at HEAD, verified by diff -r"
else
  echo "CONTROL_ARM_DIFFERS_FROM_HEAD: the control arm is not the committed tree, so nothing is measured" >&2
  exit 2
fi

# ---- the treatment: hold a reference to every dial, and log the phone refusal ----------------------
python3 - "$TREAT_SRC" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1])
rt = (src / "relay_test.go").read_text(encoding="utf-8")
sv = (src / "server.go").read_text(encoding="utf-8")

# 1. testEnv gains a list of every connection it handed out.
a = "\tholds []*websocket.Conn\n}\n"
old_struct = "\tsrv  *server\n\ths   *httptest.Server\n\tlogs *syncBuffer\n}\n"
assert rt.count(old_struct) == 1, "testEnv struct anchor"
rt = rt.replace(old_struct, "\tsrv  *server\n\ths   *httptest.Server\n\tlogs *syncBuffer\n\tholds []*websocket.Conn\n}\n")

# 2. dialOK is the single choke point every test dial passes through.
old_dial = ('\tif err != nil {\n\t\te.t.Fatalf("dial role=%s: status=%d err=%v", role, status, err)\n\t}\n\treturn conn\n}\n')
assert rt.count(old_dial) == 1, "dialOK anchor"
new_dial = ('\tif err != nil {\n\t\te.t.Fatalf("dial role=%s: status=%d err=%v", role, status, err)\n\t}\n'
            '\te.holds = append(e.holds, conn) // EXPERIMENT: keep every dial reachable for the env\'s lifetime\n\treturn conn\n}\n')
rt = rt.replace(old_dial, new_dial)

# 3. Name the reason a phone dial is refused, which the committed tree does not print.
old_ref = ('\tif err := sess.attachPhone(p); err != nil {\n\t\t// Second phone on a live session: rejected with a close frame (5.3 step 4).\n')
assert sv.count(old_ref) == 1, "servePhone anchor"
new_ref = ('\tif err := sess.attachPhone(p); err != nil {\n'
           '\t\t// EXPERIMENT: this branch is the one the tests see as relay_error code=phone_attached, and the\n'
           '\t\t// committed tree logs nothing here. Say who was already in the slot and what state the session is in.\n'
           '\t\tsess.mu.Lock()\n\t\tvar priorRole, priorFinished, closed string\n'
           '\t\tif sess.phone != nil {\n\t\t\tpriorRole = sess.phone.role\n\t\t\tpriorFinished = fmt.Sprintf("%v", sess.phone.finished())\n\t\t}\n'
           '\t\tclosed = fmt.Sprintf("%v", sess.closed)\n\t\tsess.mu.Unlock()\n'
           '\t\ts.log.Warn("phone_attach_race", "log_ref", sess.logRef, "prior_role", priorRole,\n'
           '\t\t\t"prior_finished", priorFinished, "session_closed", closed, "attach_err", err.Error())\n'
           '\t\t// Second phone on a live session: rejected with a close frame (5.3 step 4).\n')
sv = sv.replace(old_ref, new_ref)

old_import = '\t"errors"\n\t"log/slog"\n'
assert sv.count(old_import) == 1, "server.go import anchor"
sv = sv.replace(old_import, '\t"errors"\n\t"fmt"\n\t"log/slog"\n', 1)  # sorted, so gofmt stays quiet

(src / "relay_test.go").write_text(rt, encoding="utf-8")
(src / "server.go").write_text(sv, encoding="utf-8")
print("treatment arm edited: testEnv.holds, dialOK records each dial, servePhone logs the refusal")
PY
treat_rc=$?
if [ "$treat_rc" != 0 ]; then
  echo "TREATMENT_EDIT_FAILED: the experiment did not apply, so it measured nothing" >&2
  exit 2
fi

echo
echo "## the whole difference between the two arms (control -> treatment)"
diff -u "$CONTROL_SRC/relay_test.go" "$TREAT_SRC/relay_test.go" | sed "s/^/  /"
diff -u "$CONTROL_SRC/server.go" "$TREAT_SRC/server.go" | sed "s/^/  /"
# The treatment arm must still compile: a treatment that cannot build measures nothing.
echo
echo "## does the treatment arm build and vet"
build_out="$(docker run --rm --name "$CNAME" -v "$TREAT_SRC:/work" -v pockpass-go-cache:/root/.cache/go \
  -w /work -e GOCACHE=/root/.cache/go/build -e GOFLAGS=-mod=vendor "$IMAGE" \
  sh -c 'go vet ./... && go test -run XXX_NONE ./... 2>&1' 2>&1)"
printf "%s\n" "$build_out" | sed "s/^/  /"
if printf "%s\n" "$build_out" | grep -qE "build failed|cannot use|undefined|syntax error|vet: "; then
  echo "TREATMENT_ARM_DOES_NOT_BUILD: the experiment measured nothing" >&2
  exit 2
fi
echo "  (no build or vet complaint above; -run XXX_NONE_MATCHING selects no test, it only has to link)"

# ---- run one arm -------------------------------------------------------------------------
run_arm() {
  local label="$1" dir="$2"
  echo
  echo "## arm: $label"
  local out rc=0
  out="$(docker run --rm --name "$CNAME" -v "$dir:/work" -v pockpass-go-cache:/root/.cache/go \
    -w /work -e GOCACHE=/root/.cache/go/build -e GOFLAGS=-mod=vendor -e "GOGC=$GOGC_SET" "$IMAGE" sh -c '
      set -u
      go version
      echo "GOGC=$GOGC nproc=$(nproc) cpu.max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo ?)"
      fails=0; done=0; : > /tmp/sigs.txt
      for i in $(seq 1 "'"$REPS"'"); do
        o=$(go test -race -count=1 -timeout 600s ./... 2>&1); st=$?
        done=$((done+1))
        if [ "$st" = 0 ]; then printf "rep %s PASS\n" "$i"
        else
          fails=$((fails+1))
          printf "rep %s FAIL exit=%s\n" "$i" "$st"
          printf "%s\n" "$o" | grep -E "FAIL: |read frame|dial role|relay_error code|phone_attach_race" | sed "s/^[[:space:]]*//" >> /tmp/sigs.txt
        fi
      done
      printf "repetitions: %s\nred repetitions: %s\n" "$done" "$fails"
      printf "failure signatures:\n"; sort /tmp/sigs.txt | uniq -c | sort -rn | head -25 | sed "s/^/  /"
      [ "$fails" -gt 0 ] && exit 1
      exit 0
    ' 2>&1)" || rc=1
  printf "%s\n" "$out" | sed "s/^/  /"
  local reds
  reds="$(printf "%s\n" "$out" | sed -n 's/^red repetitions: //p' | tail -1)"
  [ -n "$reds" ] || { echo "ARM_DID_NOT_REPORT_A_TALLY: $label measured nothing"; reds=""; }
  eval "${label}_REDS=$reds"
  echo "  arm $label: red repetitions = $reds / $REPS (exit status $rc: 1 means repetitions were red, not that the arm failed to run)"
}

run_arm control "$CONTROL_SRC"
run_arm treatment "$TREAT_SRC"

CONTAINERS_LEFT="$(docker ps -a --format '{{.Names}}' | grep -cx "$CNAME" || true)"
echo "container $CNAME still present after the experiment: $CONTAINERS_LEFT"

echo
echo "## the repository this experiment was run from"
dirty_relay="$(cd "$ROOT" && git status --porcelain -- relay | wc -l)"
echo "dirty files under $ROOT/relay after the experiment: $dirty_relay"
if [ "$dirty_relay" != 0 ]; then
  echo "WORKTREE_TOUCHED: this experiment was supposed to leave relay/ alone" >&2
  exit 2
fi

echo
echo "## verdict"
echo "control (committed harness)   : ${control_REDS:-?} red / $REPS at GOGC=$GOGC_SET"
echo "treatment (holds every dial)  : ${treatment_REDS:-?} red / $REPS at GOGC=$GOGC_SET"
if [ -z "${control_REDS:-}" ] || [ -z "${treatment_REDS:-}" ]; then
  echo "EXPERIMENT_INCONCLUSIVE: an arm did not report a tally"
  exit 1
fi
if [ "$control_REDS" = 0 ]; then
  echo "CONTROL_ARM_CLEAN: the control did not reproduce the rate, so this sample carries no signal"
  exit 1
fi
if [ "$treatment_REDS" = 0 ]; then
  echo "HOLD_ELIMINATES_THE_RATE: with every dial held, $REPS repetitions of the suite were green at the GC pressure that made the committed harness red $control_REDS times"
elif [ "$treatment_REDS" -lt "$control_REDS" ]; then
  echo "HOLD_REDUCES_THE_RATE: $control_REDS -> $treatment_REDS out of $REPS"
else
  echo "HOLD_CHANGES_NOTHING: $control_REDS -> $treatment_REDS out of $REPS, so the reference reading does not explain these failures"
fi
exit 0
