#!/usr/bin/env bash
# Run the Go gates exactly as the lint/test/fuzz CI jobs do.
#
# Host facts this works around: no go/gofmt on the host, and Docker bind mounts are only
# permitted under $HOME, so relay/ is copied to a scratch directory and the container works
# there. `rsync -a --delete relay/ dst/` copies the *contents* of relay/ flat, which is why
# the container workdir is /work and not /work/relay.
#
# bash inside the container, not sh: /bin/sh in the pinned image is dash, and dash aborts on
# `set -o pipefail`. Without pipefail, `go test ... | tail -3` reports the status of `tail`,
# which is always 0 - a failing test suite would have printed its FAIL line and then exited 0.
# Every container block below therefore sets `set -eo pipefail`, and every container's status is
# recorded on its own labelled row so the summary at the bottom can fail this run.
#
# Usage: docs/receipts/run-go-gates.sh [fuzz_seconds]   (default 15; 0 skips the fuzz pass)
set -u

FUZZ_SECONDS="${1:-15}"
GO_IMAGE="${GO_IMAGE:-golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437}"
STATICCHECK_PIN="${STATICCHECK_PIN:-honnef.co/go/tools/cmd/staticcheck@v0.7.0}"
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
scratch="${SCRATCH:-$HOME/.cache/pockpass-go}"

# Where a fuzz reproducer is kept. When a fuzz target fails, Go writes the failing input into
# the package's testdata/ directory *inside the scratch tree*, and the next run's
# `rsync -a --delete` erases it. That is how the only real fuzz failure this repository has ever
# recorded (FuzzControlFrameShape, 2026-11-30T19:41Z, docs/receipts/task8-08-go-gate.log) lost its
# failing input: the engine saved it and the harness deleted it. Any reproducer is now copied to
# this durable directory before the tree can be reused, and a failure with no reproducer is said
# out loud instead of being inferred (B9).
evidence="${EVIDENCE_DIR:-$HOME/.cache/pockpass-fuzz-evidence}"

# The corpus lives in a named volume, so an experiment that intends to corrupt or replace the corpus has
# to run against a *copy* of it. Without these overrides the only corpus a run can touch is the live one,
# which every later gate then seeds from - the same way the 19:41Z failure's scratch corpus became this
# machine's corpus. The defaults are the volumes every green receipt was measured against; Phase B's
# corrupted-corpus experiment (B9) points them at a throwaway copy instead.
go_cache_volume="${GO_CACHE_VOLUME:-pockpass-gocache}"
go_mod_volume="${GO_MOD_VOLUME:-pockpass-gomod}"

# A fuzz job with no targets to fuzz is a job that passes by doing nothing, so the count is
# asserted rather than printed. 5 is the number `go test -list .` reports today (docs/fuzz_test.go);
# changing a fuzz target's name is a deliberate edit to this line, not a surprise.
EXPECT_FUZZ_TARGETS="${EXPECT_FUZZ_TARGETS:-5}"

# The committed corpus under relay/testdata/fuzz is the portable half of the B9 evidence: unlike the
# corpus in the build cache, it is the same set of inputs on every machine. It is replayed by Go
# itself, not by a test of ours: `go test -run <TargetName>` runs a fuzz target's seed-corpus replay,
# which reads `testdata/fuzz/<TargetName>/*` as subtests before any fuzzing starts. There is no
# `TestCommittedFuzzCorpusReplay` in relay/ - this comment claimed there was one until Phase B checked
# `grep -rn "testdata/fuzz" relay/*.go` and found no Go code that opens that directory. The line at the
# end of the fuzz stage below is the replay, and the count is floored here (D41) so a receipt can be
# read against the number of inputs the stage actually started from.
#
# The measured value is 5, and saying so is the point of this row. The corpora Task 1 searched with -
# 223 seeded inputs, a 405-entry union, a 459k-case table sweep - lived only in scratch directories
# under $HOME, and those directories are gone now. What the repository actually carries is the five
# window inputs committed in 3cbd4ea. The floor is 5, and raising it means committing more seeds
# deliberately (D40: evidence a later run can audit), not editing a number.
EXPECT_COMMITTED_SEEDS="${EXPECT_COMMITTED_SEEDS:-5}"

FAILING=""
status() {
  local label="$1" code="$2"
  echo "${label}: ${code}"
  if [ "$code" -ne 0 ]; then
    FAILING="${FAILING} ${label}"
  fi
}

# Every path this script prints is printed in portable form: ${HOME}/... rather than the resolved
# absolute path. This receipt ends up committed, and an expanded $HOME would bake one machine's
# username into the repository's evidence (D38). The work itself uses the resolved path.
portable() {
  case "$1" in
    "$HOME"/*) printf '%s' "\${HOME}${1#"$HOME"}" ;;
    *) printf '%s' "$1" ;;
  esac
}

mkdir -p "$scratch" "$evidence"
# A failed mirror would leave an older tree in the container while every row below still reads 0.
if ! rsync -a --delete "$repo_root/relay/" "$scratch/"; then
  echo "GO_RSYNC_FAILED relay/ -> $(portable "$scratch")/ (the containers would measure a stale or empty tree)"
  exit 1
fi

echo "== go gates in $GO_IMAGE"
echo "-- lint job commands"
docker run --rm -v "$scratch":/work -v "$go_cache_volume":/root/.cache/go -v "$go_mod_volume":/root/.cache/go/mod \
  -w /work -e GOCACHE=/root/.cache/go/build -e GOMODCACHE=/root/.cache/go/mod -e GOFLAGS=-mod=vendor \
  "$GO_IMAGE" bash -c '
    set -eo pipefail
    # gofmt -l prints nothing on stdout when a file does not even parse, so a crash and a clean
    # tree look identical unless the command status is checked before the output is inspected.
    # The status is the first thing tested; the parse error goes to its own file so it survives.
    if ! gofmt -l $(ls *.go) > /tmp/gofmt.out 2>/tmp/gofmt.err; then
      echo "GOFMT_CRASHED"
      cat /tmp/gofmt.err
      exit 1
    fi
    if [ -s /tmp/gofmt.out ]; then
      echo "GOFMT_DIRTY"
      cat /tmp/gofmt.out
      exit 1
    fi
    echo GOFMT_CLEAN
    go vet ./... && echo VET_OK
  '
status "go-lint-status" $?

echo "-- test job commands"
docker run --rm -v "$scratch":/work -v "$go_cache_volume":/root/.cache/go -v "$go_mod_volume":/root/.cache/go/mod \
  -w /work -e GOCACHE=/root/.cache/go/build -e GOMODCACHE=/root/.cache/go/mod -e GOFLAGS=-mod=vendor \
  -e EXPECT_FUZZ_TARGETS="$EXPECT_FUZZ_TARGETS" \
  "$GO_IMAGE" bash -c '
    set -eo pipefail
    # tail shortens the output; it must not shorten it so far that the name of the failing test is
    # gone. `tail -3` leaves only the package summary, which is how a real failure once looked like
    # FAIL and nothing else, and with pipefail the status at least now reaches the caller.
    # Beware while editing this block: an apostrophe inside a single-quoted container body closes
    # the quote, and the remaining lines then run on the host instead of inside the image.
    : "${EXPECT_FUZZ_TARGETS:?EXPECT_FUZZ_TARGETS was not passed into the container}"
    # The listing and its guard come BEFORE the race run. `go test -list` compiles the package and
    # prints the test and fuzz names without executing any test, so a missing fuzz_test.go is named
    # by the guard that exists to name it. When the race run came first, errexit ended this body at
    # the first failing test and the guard never executed: the harness then reported
    # `go-test-status: 1` while quoting an unrelated test, and the reason it was written to give was
    # absent from its own output. The canary case go-harness-reports-missing-fuzz-targets caught that
    # in run 4 - it deleted relay/fuzz_test.go, a test failed for its own reasons, and the log showed
    # GO_GATE_FAILURES:2 with no FUZZ_TARGET_COUNT_LOW line anywhere.
    go test -list . > /tmp/list.txt
    echo "test functions: $(grep -cE "^Test[A-Za-z0-9_]+$" /tmp/list.txt || true)"
    fuzz_targets=$(grep -cE "^Fuzz[A-Za-z0-9_]+$" /tmp/list.txt || true)
    echo "fuzz targets: $fuzz_targets"
    # The guard runs before the listing print: a bare `grep` with no match exits 1, and under errexit
    # that would end the container body here, so the harness would fail without ever naming why.
    if [ "$fuzz_targets" -lt "$EXPECT_FUZZ_TARGETS" ]; then
      echo "FUZZ_TARGET_COUNT_LOW $fuzz_targets < $EXPECT_FUZZ_TARGETS (a fuzz job with no targets passes by doing nothing)"
      exit 1
    fi
    grep -E "^Fuzz[A-Za-z0-9_]+$" /tmp/list.txt
    # tail shortens the output; it must not shorten it so far that the name of the failing test is
    # gone. `tail -3` leaves only the package summary, which is how a real failure once looked like
    # FAIL and nothing else, and with pipefail the status at least now reaches the caller.
    # Beware while editing this block: an apostrophe inside a single-quoted container body closes
    # the quote, and the remaining lines then run on the host instead of inside the image.
    go test -race -count=1 -timeout 300s ./... 2>&1 | tail -40
  '
status "go-test-status" $?

if [ "$FUZZ_SECONDS" != 0 ]; then
  echo "-- fuzz job commands ($FUZZ_SECONDS s per target; any reproducer is kept under $(portable "$evidence")/; corpus from the volume $go_cache_volume)"
  docker run --rm -v "$scratch":/work -v "$go_cache_volume":/root/.cache/go -v "$go_mod_volume":/root/.cache/go/mod \
    -v "$evidence":/evidence \
    -w /work -e GOCACHE=/root/.cache/go/build -e GOMODCACHE=/root/.cache/go/mod -e GOFLAGS=-mod=vendor \
    -e EXPECT_FUZZ_TARGETS="$EXPECT_FUZZ_TARGETS" \
    -e EXPECT_COMMITTED_SEEDS="$EXPECT_COMMITTED_SEEDS" \
    -e EVIDENCE_SHOWN="$(portable "$evidence")" \
    -e GO_CACHE_VOLUME_SHOW="$go_cache_volume" \
    "$GO_IMAGE" bash -c '
      set -eo pipefail
      # An unset EXPECT_FUZZ_TARGETS here is the bug this line exists to kill: a comparison against
      # an empty string prints an error, and under errexit an erroring `if` condition is simply false,
      # so the count guard below could never have fired. Referencing a host variable inside a
      # single-quoted body does not read the host variable; it has to be passed with -e or spliced.
      : "${EXPECT_FUZZ_TARGETS:?EXPECT_FUZZ_TARGETS was not passed into the container}"
      : "${EVIDENCE_SHOWN:?EVIDENCE_SHOWN was not passed into the container}"
      # A `for` over a command substitution is not covered by errexit: a failed `go test -list`
      # yields an empty word list and the loop simply runs zero times. The count is checked first
      # so a fuzz stage cannot pass by doing nothing.
      go test -list . > /tmp/list.txt
      targets="$(grep -E "^Fuzz[A-Za-z0-9]+$" /tmp/list.txt || true)"
      n=0
      for t in $targets; do n=$((n + 1)); done
      if [ "$n" -lt "$EXPECT_FUZZ_TARGETS" ]; then
        echo "FUZZ_TARGET_COUNT_LOW $n < $EXPECT_FUZZ_TARGETS (the fuzz stage would have run zero targets)"
        exit 1
      fi
      # Each target keeps its own log, and the reason is printed when a target fails. Filtering the
      # output down to summary lines is what made a real fuzz failure unreadable: the verdict arrived
      # as `--- FAIL: FuzzControlFrameShape` with the failing input, the panic text and the elapsed
      # line all discarded by grep, so the failure could not be reproduced or classified (D36).
      # Corpus seeding, as a count. `go test -fuzz` seeds from f.Add plus whatever the build
      # cache already holds for the package, and those are different experiments: the 15 s run
      # that failed (task8-08-go-gate.log) was seeded from a large saved corpus, while a run on a
      # machine with an empty build cache is seeded from f.Add alone (B9). The directory is tested
      # first because a glob that matches nothing hands a nonexistent path to `wc -l`, and under
      # errexit that would end the whole stage without naming a reason.
      # The committed corpus is the half of the seeding that travels with the repository: on a machine
      # with an empty build cache it is the only corpus there is (B9). Count it before fuzzing, and
      # count it out loud, so a receipt that says `PASS` can be read against the number of inputs the
      # stage actually started from. A vanished corpus while the stage still passes is the failure this
      # row exists to make impossible.
      committed_corpus="$(find testdata/fuzz -type f 2>/dev/null | wc -l)"
      printf "committed seed corpus: %s entries under testdata/fuzz\n" "$committed_corpus"
      if [ "$committed_corpus" -lt "$EXPECT_COMMITTED_SEEDS" ]; then
        echo "COMMITTED_SEED_CORPUS_LOW $committed_corpus < $EXPECT_COMMITTED_SEEDS (the corpus that is supposed to travel with the tree is not in it)"
        exit 1
      fi
      corpus=/root/.cache/go/build/fuzz/pockpass.local/relay
      if [ -d "$corpus" ]; then
        for dir in "$corpus"/*/; do
          printf "   corpus-seeds: %s %s entries\n" "$(basename "$dir")" "$(ls "$dir" | wc -l)"
        done
      else
        printf "   corpus-seeds: 0 (no corpus for this package in the build cache)\n"
      fi

      for target in $targets; do
        log="/tmp/fuzz-${target}.log"
        # Snapshot what the target testdata directory already holds *before* the run, so a copied file
        # can be labelled as either a committed seed or an input the engine wrote during this run. Without
        # the snapshot every copied file is called a reproducer, which mislabels evidence: the 900 s
        # reproduction of 2026-12-01 printed the five committed seeds as "reproducer kept" for a run that
        # found nothing at all.
        reprodir="testdata/fuzz/${target}"
        before=" "
        if [ -d "$reprodir" ]; then
          for pre in "$reprodir"/*; do
            if [ -f "$pre" ]; then before="$before$(basename "$pre") "; fi
          done
        fi
        if go test -run "^$" -fuzz "^${target}$" -fuzztime '"$FUZZ_SECONDS"'s ./... > "$log" 2>&1; then
          echo "   ${target}: PASS  $(grep -E "^fuzz: elapsed" "$log" | tail -1)"
        else
          echo "   ${target}: FAIL"
          sed -n "/--- FAIL/,\$p" "$log" | head -60
          # The engine writes the failing input into the testdata directory of the package, inside
          # the scratch tree, and the next run wipes the scratch tree with rsync --delete. Copy it
          # to the durable evidence directory while it still exists, and say plainly when there is
          # no file to copy: a failure the engine reported without saving an input is a fact the
          # receipt has to record, not something a later reader may infer (B9).
          if [ -d "$reprodir" ]; then
            mkdir -p "/evidence/${target}"
            stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
            new_inputs=0
            for file in "$reprodir"/*; do
              if [ -f "$file" ]; then
                name="$(basename "$file")"
                kind="committed seed"
                case "$before" in
                  *" $name "*) ;;
                  *) kind="written by the engine during this run"; new_inputs=$((new_inputs + 1)) ;;
                esac
                cp "$file" "/evidence/${target}/${stamp}-${target}-${name}"
                printf "   reproducer kept (%s): %s -> %s/%s/\n" "$kind" "$name" "$EVIDENCE_SHOWN" "$target"
              fi
            done
            if [ "$new_inputs" -eq 0 ]; then
              echo "   no new input was written: every file in $reprodir was already a committed seed, so this failure saved no crasher"
            fi
          else
            echo "   no reproducer file was written: the engine reported a failure without saving an input"
          fi
        fi
      done
      go test -run "Fuzz" -count=1 ./... 2>&1 | tail -1 | sed "s/^/   seed corpus: /"
    '
  status "go-fuzz-status" $?
fi

echo "-- staticcheck"
docker run --rm -v "$scratch":/work -v "$go_cache_volume":/root/.cache/go -v "$go_mod_volume":/root/.cache/go/mod \
  -w /work -e GOCACHE=/root/.cache/go/build -e GOMODCACHE=/root/.cache/go/mod \
  "$GO_IMAGE" bash -c '
    set -eo pipefail
    env GOFLAGS="" go install '"$STATICCHECK_PIN"' >/dev/null 2>&1
    export PATH="$PATH:/root/go/bin"
    staticcheck -version
    staticcheck ./... && echo STATICCHECK_CLEAN
  '
status "go-staticcheck-status" $?

# The containers never write back to the repository, and there is no gofmt on the host, so
# formatting is only ever proven inside the pinned image (row go-lint-status above).
echo "note: gofmt was checked only inside the pinned image; the repository copy was never rewritten"

echo
echo "== summary"
if [ -z "$FAILING" ]; then
  echo "GO_GATES_ALL_GREEN"
  exit 0
fi
echo "GO_GATE_FAILURES:$(echo "$FAILING" | wc -w)${FAILING}"
exit 1
