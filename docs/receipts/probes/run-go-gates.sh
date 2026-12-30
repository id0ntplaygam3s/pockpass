#!/usr/bin/env bash
# Local reproduction of the Go gates CI runs, at a ref, in the pinned Go image.
#
# The tree handed to the container is `git archive <ref> relay/`. relay/ is the Go module
# root, and there is no root go.mod, so the container works in /w/relay: a `-w /w` container
# reports "directory prefix . does not contain main module or its selected dependencies".
# The image reference is read from the workflow so this probe cannot drift from CI's pin.
#
# Usage: run-go-gates.sh <log> [ref]
set -u
LOG="${1:?log path required}"
REF="${2:-HEAD}"
REPO="$(git rev-parse --show-toplevel)"
GO_IMAGE="$(sed -n 's/^  GO_IMAGE: //p' "$REPO/.github/workflows/ci.yml" | head -1)"
[ -n "$GO_IMAGE" ] || exit 2
SCRATCH_ROOT="${HOME}/.cache/pockpass-scratch"
SCRATCH="$SCRATCH_ROOT/r9-go-$(date +%s)"
mkdir -p "$SCRATCH"
cd "$REPO" || exit 1
git archive "$REF" relay/ | tar -x -C "$SCRATCH" || exit 1

: > "$LOG"
echo "== ref: $REF ($(git rev-parse "$REF"))" >> "$LOG"
echo "== image: $GO_IMAGE" >> "$LOG"
echo "== go test -race -count=1 ./... (relay module root)" >> "$LOG"
docker run --rm -v "$SCRATCH:/w" -w /w/relay -e GOFLAGS=-buildvcs=false "$GO_IMAGE" \
  bash -c 'go version; go test -race -count=1 ./... > /tmp/t.log 2>&1; rc=$?; tail -16 /tmp/t.log; exit $rc' \
  >> "$LOG" 2>&1
echo "go-race-status: $?" >> "$LOG"
for T in FuzzAuthFrame FuzzControlFrameShape FuzzCreateSessionRequest FuzzPeerTextFrame \
         FuzzSessionForward; do
  echo "== bounded fuzz: $T (-fuzztime 20s)" >> "$LOG"
  docker run --rm -v "$SCRATCH:/w" -w /w/relay -e GOFLAGS=-buildvcs=false "$GO_IMAGE" \
    bash -c "go test -run '^$' -fuzz '$T' -fuzztime 20s ./... > /tmp/f.log 2>&1; rc=\$?; tail -8 /tmp/f.log; exit \$rc" \
    >> "$LOG" 2>&1
  echo "fuzz-$T-status: $?" >> "$LOG"
done
echo "GO_GATES_DONE" >> "$LOG"
