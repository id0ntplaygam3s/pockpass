#!/usr/bin/env bash
# Runs the CI-mode gate shapes on this machine, before CI ever sees them.
#
# Why a separate harness: the two gates that need a JVM (the origin corpus and the A-label
# grammar differential) run in .github/workflows/ci.yml as three steps against one shared
# directory, because a container that runs Node cannot start a container. A gate shape that has
# only ever executed on a developer laptop is a gate shape nobody has measured, so this script
# executes exactly the CI sequence locally: the pinned Node image runs the Node steps, the pinned
# JDK image runs the JVM steps, and every step's exit status is recorded on its own line.
#
# Host fact worked around: Docker bind mounts are only permitted under $HOME here, so the JVM
# scratch directories live under $HOME/.cache instead of the repository's .ci-scratch.
set -u

# The repository is located from this script's own path, not from a hard-coded absolute
# checkout path: an absolute path in a committed harness names one machine and is wrong on
# every other one, including the CI runner (D38). REPO= still overrides it.
REPO="${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
SCRATCH="${SCRATCH:-$HOME/.cache/pockpass-ci-mode}"
NODE_IMAGE="${NODE_IMAGE:-node:22.23.4@sha256:7702d8aa4d5910871692af4480eb3ba86f23047a6417a44d857d06c95d060d3f}"
JDK_IMAGE="${JDK_IMAGE:-eclipse-temurin:21.0.5_11-jdk@sha256:d59ca4960a17035592a5c928343ba56862ea6067929da4e776d7a0f4ec26aa44}"

# Every path this script prints is printed in portable form: ${HOME}/... rather than the resolved
# absolute path. This output is committed as a receipt, and an expanded $HOME would bake one
# machine's username into the repository's evidence (D38). The work itself uses the resolved path.
portable() {
  case "$1" in
    "$HOME"/*) printf %s "\${HOME}${1#"$HOME"}" ;;
    *) printf %s "$1" ;;
  esac
}
cd "$REPO" || exit 1
echo "measured: $(date -u +%Y-%m-%dT%H:%M:%SZ)  HEAD: $(git rev-parse --short HEAD)  branch: $(git rev-parse --abbrev-ref HEAD)"
echo "host node: $(node -v)"
node -e 'console.log("host unicode:", process.versions.unicode)'
docker run --rm "$NODE_IMAGE" node -e 'console.log("pinned image node:", process.versions.node, "unicode:", process.versions.unicode)'

# Each section reports its own exit status; nothing here pipes a gate through `tail` without
# PIPESTATUS, because a status swallowed by a pipeline is the defect this run is auditing.
# The helper used to end with `return 0`, which meant every labelled row was a fact nobody acted on:
# a row reading 1 could not fail this harness. Non-zero rows are collected and the exit says so.
FAILING=""
run() {
  local label="$1"
  shift
  echo
  echo "== $label"
  "$@"
  local status=$?
  echo "${label// /_}_status: $status"
  if [ "$status" -ne 0 ]; then
    FAILING="${FAILING} ${label// /_}"
  fi
  return 0
}

# note_status <label> <code>: for the rows this harness cannot route through run(), such as a
# container whose status is read straight from $? on the next line.
note_status() {
  local label="$1" code="$2"
  echo "${label}: $code"
  if [ "$code" -ne 0 ]; then
    FAILING="${FAILING} $label"
  fi
}

echo
echo "== 1. label table: regenerate, prove the data rows did not move, check in the pinned image"
if ! git show HEAD:docs/vectors/unicode-label-classes.tsv | grep -v '^#' > "$SCRATCH-old-rows.txt"; then
  echo "CI_MODE_BASELINE_READ_FAILED git show HEAD:docs/vectors/unicode-label-classes.tsv (the comparison below would compare against an empty file)"
  exit 1
fi
node docs/vectors/gen-unicode-label-classes.mjs
grep -v '^#' docs/vectors/unicode-label-classes.tsv > "$SCRATCH-new-rows.txt"
if cmp "$SCRATCH-old-rows.txt" "$SCRATCH-new-rows.txt"; then
  echo "DATA_ROWS_IDENTICAL $(wc -l < "$SCRATCH-new-rows.txt") ranges (only the header text changed)"
else
  echo "DATA_ROWS_DIFFER"
  FAILING="${FAILING} data_rows"
fi
run "label-classes check host" node docs/vectors/gen-unicode-label-classes.mjs --check

# The mirror has to succeed for the pinned-image rows to mean anything: a mirror that failed would
# leave an older tree in $SCRATCH while every row below still read 0.
if ! rsync -a --delete --exclude node_modules --exclude 'receipts/rfc9180/test-vectors.json' docs/ "$SCRATCH/docs/"; then
  echo "CI_MODE_RSYNC_FAILED docs/ -> $(portable "$SCRATCH")/docs/ (the pinned image would measure a stale or empty tree)"
  exit 1
fi
docker run --rm -v "$SCRATCH:/work:ro" -w /work "$NODE_IMAGE" bash -c '
  set -eo pipefail
  node docs/vectors/gen-unicode-label-classes.mjs --check | tail -1
  node docs/vectors/check-punycode.mjs | tail -1
  node docs/vectors/rfc3492-errata.mjs --source docs/receipts/punycode/rfc3492-errata.html --check | tail -1
  echo PUNYCODE_PINNED_IMAGE_OK
'
note_status "label_classes_and_punycode_pinned_status" $?

echo
echo "== 2. origin corpus, the three CI steps"
JVM_DIR="$SCRATCH-jvm"
rm -rf "$JVM_DIR"
mkdir -p "$JVM_DIR"
run "origins prepare" node docs/vectors/gen-origins.mjs --prepare-only --jvm-build-dir "$JVM_DIR"
ls "$JVM_DIR"
docker run --rm -v "$JVM_DIR":/work -w /work "$JDK_IMAGE" \
  sh -c 'javac OriginCanonicalise.java OriginCorpus.java && java OriginCorpus --emit candidates.tsv' \
  > docs/vectors/jvm/java-results.tsv
note_status "origins_jdk_emit_status" $?
echo "java_results_lines: $(wc -l < docs/vectors/jvm/java-results.tsv)"
run "origins merge" node docs/vectors/gen-origins.mjs --jvm-none --jvm-build-dir "$JVM_DIR"
run "check-origins" node docs/vectors/check-origins.mjs
# Per file: in CI the checkout is clean, so any drift here is the working tree holding an
# uncommitted change rather than a stale committed artifact - the two cases have to be told apart,
# because only the second one is what this gate is looking for.
for f in docs/vectors/origins.json docs/vectors/origins-candidates.json docs/vectors/unicode-label-classes.tsv; do
  if git diff --exit-code -- "$f" > /dev/null; then
    echo "NO_DRIFT   $f"
  else
    echo "DIFFERS    $f  (working tree holds an uncommitted change to it)"
  fi
done
git diff --exit-code -- docs/vectors/origins.json docs/vectors/origins-candidates.json > /dev/null
note_status "origins_corpus_drift_status" $?
cp docs/vectors/jvm/origins-corpus.tsv "$JVM_DIR/"
docker run --rm -v "$JVM_DIR":/work -w /work "$JDK_IMAGE" \
  sh -c 'javac OriginCanonicalise.java OriginCorpus.java && java OriginCorpus --check origins-corpus.tsv'
note_status "origins_jdk_check_status" $?

echo
echo "== 3. A-label grammar differential, the three CI steps"
FUZZ_DIR="$SCRATCH-fuzz"
rm -rf "$FUZZ_DIR"
mkdir -p "$FUZZ_DIR"
run "fuzz emit" node docs/vectors/fuzz-origins.mjs --emit-jvm-cases "$FUZZ_DIR/punycode-cases.tsv"
docker run --rm -v "$FUZZ_DIR":/work -w /work "$JDK_IMAGE" \
  sh -c 'javac OriginCanonicalise.java OriginCorpus.java && java OriginCorpus --punycode punycode-cases.tsv' \
  > "$FUZZ_DIR/jvm-verdicts.tsv"
note_status "fuzz_jdk_status" $?
echo "jvm_verdict_lines: $(wc -l < "$FUZZ_DIR/jvm-verdicts.tsv")"
run "fuzz compare" node docs/vectors/fuzz-origins.mjs --jvm-results "$FUZZ_DIR/jvm-verdicts.tsv"

echo
echo "== 4. developer mode regression: the single-command Docker path still works"
run "origins jvm-docker" node docs/vectors/gen-origins.mjs --jvm-docker --jvm-image "$JDK_IMAGE"
if git diff --exit-code -- docs/vectors/origins.json; then
  note_status "docker_mode_drift_status" 0
else
  note_status "docker_mode_drift_status" 1
fi

echo
echo "== 5. CI workflow YAML parses with the new jobs"
python3 -c 'import yaml; d=yaml.safe_load(open(".github/workflows/ci.yml")); print("CI_YAML_OK jobs:", ", ".join(d["jobs"]))'
note_status "ci_yaml_status" $?

echo
echo "== summary"
if [ -z "$FAILING" ]; then
  echo "CI_MODE_GATES_ALL_GREEN"
  exit 0
fi
echo "CI_MODE_GATE_FAILURES:$(echo "$FAILING" | wc -w)${FAILING}"
exit 1
