#!/usr/bin/env bash
# B11 repetition run in the shape the `test` job of .github/workflows/ci.yml uses: the same pinned
# golang image digest, the same -race -count=1 -timeout 300s ./... command, the same GORACE value, the
# same GOFLAGS, a Go cache volume, and a clean-tree checkout of the commit under test (git archive of
# HEAD, so no untracked files and no build caches from earlier probes).
#
# Two arms, both unpatched:
#   arm 1: the CI command, repeated as separate invocations (CI runs -count=1 once; repeating the whole
#          invocation is what a CI retry does, and keeps every invocation inside the job's own 300 s budget).
#   arm 2: the single test in isolation, 400 repetitions, which is the shape the earlier samples used.
# Every invocation's exit status and the relay-side event lines that the failing assertions key on are
# kept in the log, so a red run can be read rather than counted.
set -u
SRC=${1:?usage: run-b11-ci-shape.sh <repo-with-HEAD> <scratch-dir> <logfile>}
DST=${2:?}
LOG=${3:?}
exec >"$LOG" 2>&1
GO_IMAGE='golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437'
CACHE=pockpass-go-cache

rm -rf "$DST"; mkdir -p "$DST"
( cd "$SRC" && git archive HEAD ) | tar -x -C "$DST"
echo "checkout: $(cd "$DST" && git log --oneline -1 2>/dev/null || echo 'archive of HEAD (no .git)')"
cd "$DST/relay" || exit 2

run() {
  local label=$1; shift
  echo "=== $label"
  if docker run --rm -v "$PWD:/work" -v "$CACHE":/root/.cache/go -w /work \
      -e GOCACHE=/root/.cache/go/build -e GOMODCACHE=/root/.cache/go/mod \
      -e GOFLAGS=-mod=vendor -e GORACE=halt_on_error=1 "$GO_IMAGE" bash -c "set -eo pipefail; $*"; then
    echo "$label OK"
    return 0
  else
    echo "$label FAIL exit=$?"
    return 1
  fi
}

suite_red=0; suite_total=31
for i in $(seq 1 $suite_total); do
  run "whole-suite invocation $i (CI command as written)" 'go test -race -count=1 -timeout 300s ./...' || suite_red=$((suite_red+1))
done
echo "B11_SUITE_RED=$suite_red/$suite_total"

iso_red=0; iso_total=400
for i in $(seq 1 $iso_total); do
  run "isolation invocation $i (one test, -count=1)" 'go test -race -count=1 -timeout 300s -run TestPhaseDeadlineIsCappedBySessionLifetime ./...' || iso_red=$((iso_red+1))
done
echo "B11_ISOLATION_RED=$iso_red/$iso_total"
echo "B11_CI_SHAPE_DONE"
