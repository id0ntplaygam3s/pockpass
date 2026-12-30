#!/usr/bin/env bash
# Scratch harness for blocker B11 (D48). Never invoked by a gate; committed so the receipt it
# produces can be re-run by someone other than the person who ran it.
#
# B11 is `TestPhaseDeadlineIsCappedBySessionLifetime` failing on an unmodified tree under `-race`.
# task9-54 measured 4 failures in 150 repetitions and left the rate open. D48 says Phase G measures it
# properly and keeps both the red runs and the green run that follows them.
#
# Usage: run-b11-hunt.sh <mode> <reps>
#   test  <n>   n repetitions of the one test, errexit off so every repetition runs
#   suite <n>   n repetitions of the whole package, errexit off, per-repetition status
# An optional third argument caps the container's CPUs (`--cpus N`): the mechanism B11 suspects is the
# test's own setup outrunning its 1 s session ttl, and a starved container is the cheapest way to make
# scheduling slow on purpose.
#
# errexit is deliberately NOT enabled: task9-54 section 3 showed that a `set -eo pipefail` harness stops
# at the first red repetition and therefore reports 1 failure instead of the rate. The output goes to
# stdout; the caller redirects it into a receipt file.
set -uo pipefail

MODE="${1:-test}"
REPS="${2:-25}"
CPUS="${3:-}"
case "$MODE" in test | suite) : ;; *) echo "mode must be test or suite" >&2; exit 2 ;; esac
case "$REPS" in '' | *[!0-9]*) echo "reps must be a positive integer" >&2; exit 2 ;; esac
[ "$REPS" -ge 1 ] || { echo "reps must be >= 1" >&2; exit 2; }
DOCKER_LIMITS=()
if [ -n "$CPUS" ]; then
  case "$CPUS" in '' | *[!0-9.]*) echo "cpus must be a number such as 1 or 0.5" >&2; exit 2 ;; esac
  DOCKER_LIMITS=(--cpus "$CPUS")
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
SRC="${HOME}/.cache/pockpass-b11hunt"
IMAGE='golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437'
CNAME='pockpass-b11-hunt'
TARGET='^TestPhaseDeadlineIsCappedBySessionLifetime$'
# RUN_REGEX overrides TARGET in test mode, which is how a hunt is narrowed to a set of tests once a
# signature names them. It is an environment variable rather than a fourth argument so the interface
# of the harness stays what the receipts say it is.
if [ -n "${RUN_REGEX:-}" ]; then TARGET="$RUN_REGEX"; fi
# GOGC_SET is passed to the container as GOGC. It is a separate name on purpose: an ambient GOGC in
# the caller's shell must not silently change what a measured sample means. GOGC=1 and GOGC=off are
# the two ends of one experiment about whether the Go runtime closes a client connection the test
# has stopped referring to.
GC_ENV=()
if [ -n "${GOGC_SET:-}" ]; then GC_ENV=(-e "GOGC=${GOGC_SET}"); fi

[ -d "$ROOT/relay" ] || { echo "no relay/ under $ROOT" >&2; exit 2; }
[ -f "$ROOT/relay/go.mod" ] || { echo "no relay/go.mod" >&2; exit 2; }

mkdir -p "$SRC"
rsync -a --delete "$ROOT/relay/" "$SRC/"
if ! diff -r "$ROOT/relay" "$SRC" >/dev/null 2>&1; then
  echo "MIRROR_MISMATCH: the staged source does not equal relay/ in the working tree" >&2
  diff -r "$ROOT/relay" "$SRC" | head -10 >&2
  exit 2
fi
DIRTY_RELAY="$(cd "$ROOT" && git status --porcelain -- relay | grep -c '^[MADRC]' || true)"

# Negative control (D39): a hunt that reports 0 reds has to be shown able to report 1. PLANT_DEFECT=1
# inserts a failing statement into the target test **inside the staged copy only**, after the copy has
# been verified equal to relay/ and before anything runs. The repository's own relay/ is never touched,
# and the line above proves it.
PLANT_NOTE="none"
if [ "${PLANT_DEFECT:-0}" = "1" ]; then
  PLANT_NOTE="$(python3 - "$SRC" "$TARGET" <<'PY'
import pathlib, re, sys
src = pathlib.Path(sys.argv[1])
pattern = sys.argv[2].strip("^$")
for path in sorted(src.glob("*_test.go")):
    text = path.read_text(encoding="utf-8")
    m = re.search("(?m)^func " + re.escape(pattern) + r"\(t \*testing\.T\) [{]$", text)
    if not m:
        continue
    planted = ('\n\tt.Fatalf("PLANTED DEFECT: this repetition must be reported red by the hunt '
               'harness (D39 negative control)")')
    new = text[:m.end()] + planted + text[m.end():]
    path.write_text(new, encoding="utf-8")
    lineno = new[: m.end() + len(planted)].count("\n")
    print(f"{path.name}:{lineno} {planted.strip()}")
    break
else:
    print("PLANT_FAILED: target test not found in the staged copy", file=sys.stderr)
    sys.exit(1)
PY
)" || { echo "PLANT_FAILED: cannot plant the negative control" >&2; exit 2; }
fi

if docker ps -a --format '{{.Names}}' | grep -qx "$CNAME"; then
  echo "a container named $CNAME already exists; refusing to share it" >&2
  exit 2
fi

echo "# B11 hunt, mode=$MODE reps=$REPS, started $(date -u +%FT%TZ)"
echo "# commit under test: $(cd "$ROOT" && git rev-parse --short HEAD)"
echo "# relay/ files dirty at this run: $DIRTY_RELAY"
echo "# image: $IMAGE"
echo "# staged source: rsync of relay/ to a scratch directory, verified equal to the tree by diff -r"
echo "# errexit is off on purpose: a harness that stops at the first red measures 1, not a rate"
echo "# harness self-hash: $(sha256sum "$0" | cut -c1-64)  (this receipt was produced by this text)"
if [ "$MODE" = test ]; then echo "# -run regex: $TARGET"; fi
if [ -n "${GOGC_SET:-}" ]; then echo "# GOGC in the container: $GOGC_SET (gc pressure applied on purpose)"; fi
if [ -n "$CPUS" ]; then echo "# cpu cap on the container: --cpus $CPUS (scheduling pressure applied on purpose)"; else echo "# cpu cap on the container: none"; fi
if [ "$PLANT_NOTE" = none ]; then
  echo "# planted defect: none. This run measures the tree as committed."
else
  echo "# planted defect (D39 negative control, staged copy only): $PLANT_NOTE"
  echo "# the repository's relay/ was not modified; git status reports $DIRTY_RELAY dirty files under relay/"
fi

FAILS=0
REPS_DONE=0
rc=0
if docker run --rm --name "$CNAME" "${DOCKER_LIMITS[@]}" \
  -v "$SRC:/work" \
  -v pockpass-go-cache:/root/.cache/go \
  -w /work \
  -e GOCACHE=/root/.cache/go/build \
  -e GOFLAGS=-mod=vendor \
  "${GC_ENV[@]}" \
  "$IMAGE" sh -c '
    set -u
    go version
    echo "container env: GOGC=${GOGC:-unset}"
    echo "container limits: nproc=$(nproc) cpu.max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo '?') memory.max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo '?')"
    fails=0
    done=0
    : > /tmp/hunt-signatures.txt
    for i in $(seq 1 "$2"); do
      if [ "$1" = test ]; then
        out=$(go test -race -count=1 -timeout 300s -run "'"$TARGET"'" ./... 2>&1); st=$?
      else
        out=$(go test -race -count=1 -timeout 600s ./... 2>&1); st=$?
      fi
      done=$((done + 1))
      if [ "$st" = 0 ]; then
        printf "rep %s PASS\n" "$i"
      else
        fails=$((fails + 1))
        printf "rep %s FAIL exit=%s\n" "$i" "$st"
        printf "%s\n" "$out" | grep -vE "^(ok|FAIL|---|# )" | sed "s/^/    /" | head -60
        printf "%s\n" "$out" | grep -E "FAIL: |DATA RACE|no such|connection refused|close 10[0-9]{2}|already has a phone|expected control frame|read frame" \
          | sed "s/^[[:space:]]*//" >> /tmp/hunt-signatures.txt
      fi
    done
    printf "repetitions: %s\n" "$done"
    printf "red repetitions: %s\n" "$fails"
    printf "signatures (count, first line of each distinct failure line):\n"
    sort /tmp/hunt-signatures.txt | uniq -c | sed "s/^/  /" | head -20
    printf "HUNT_FAILS=%s\n" "$fails"
    if [ "$fails" -gt 0 ]; then exit 1; fi
    exit 0
  ' sh "$MODE" "$REPS"
then :
else rc=1
fi

# A planted control that the harness does not report is a harness defect, not a green run.
if [ "${PLANT_DEFECT:-0}" = "1" ] && [ "$rc" = 0 ]; then
  echo "PLANT_NOT_CAUGHT: the planted failure produced no red repetition, so this harness cannot be trusted to report a real one"
  rc=2
fi

CONTAINERS_LEFT="$(docker ps -a --format '{{.Names}}' | grep -cx "$CNAME" || true)"
echo "container $CNAME still present after the run: $CONTAINERS_LEFT"

if [ "$rc" -ne 0 ]; then
  echo "HUNT_RC=$rc (non-zero: at least one repetition was reported red, or a planted control was not caught)"
else
  echo "HUNT_RC=0 (no red repetition observed at this sample size; the tally line above is the evidence, not this line)"
fi
exit "$rc"
