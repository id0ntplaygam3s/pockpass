#!/usr/bin/env bash
# Replays the `origins` job of .github/workflows/ci.yml, step by step, on a scratch checkout,
# so the scratch-directory failure can be observed instead of inferred. Each step is numbered and
# its exit status is printed; the run stops at the first failing step unless --keep-going is given.
set -u
WORK=${1:?usage: ci-origins-steps.sh <checkout> [--keep-going]}
KEEP=${2:-}
GO_IMAGE='golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437'
NODE_IMAGE='node:22.23.4@sha256:7702d8aa4d5910871692af4480eb3ba86f23047a6417a44d857d06c95d060d3f'
JDK_IMAGE='eclipse-temurin:21.0.5_11-jdk@sha256:d59ca4960a17035592a5c928343ba56862ea6067929da4e776d7a0f4ec26aa44'
cd "$WORK" || exit 2
rm -rf .ci-scratch
step() {
  local n=$1; shift
  echo "--- step $n: $*"
  if bash -eo pipefail -c "$*"; then
    echo "STEP $n OK"
  else
    echo "STEP $n FAIL exit=$?"
    [ "$KEEP" = "--keep-going" ] || return 1
  fi
  return 0
}
# The CI file as committed has no runner-side mkdir here; the fix candidate adds exactly this step.
if [ "${PRECREATE:-0}" = 1 ]; then
  step 0 'mkdir -p .ci-scratch/jvm' || exit $?
fi
step 1 "docker run --rm -v \"\$PWD:/work\" -w /work '${NODE_IMAGE}' bash -c 'set -eo pipefail
  node docs/vectors/gen-origins.mjs --prepare-only --jvm-build-dir /work/.ci-scratch/jvm'" || exit 1
step 2 "docker run --rm -v \"\$PWD:/work\" -w /work/.ci-scratch/jvm '${JDK_IMAGE}' bash -c 'set -eo pipefail
  javac OriginCanonicalise.java OriginCorpus.java
  java OriginCorpus --emit candidates.tsv' > docs/vectors/jvm/java-results.tsv" || exit 1
step 3 "docker run --rm -v \"\$PWD:/work\" -w /work '${NODE_IMAGE}' bash -c 'set -eo pipefail
  node docs/vectors/gen-origins.mjs --jvm-none --jvm-build-dir /work/.ci-scratch/jvm
  node docs/vectors/check-origins.mjs'" || exit 1
step 4 "cp docs/vectors/jvm/origins-corpus.tsv .ci-scratch/jvm/
docker run --rm -v \"\$PWD:/work\" -w /work/.ci-scratch/jvm '${JDK_IMAGE}' bash -c 'set -eo pipefail
  javac OriginCanonicalise.java OriginCorpus.java
  java OriginCorpus --check origins-corpus.tsv'" || exit 1
step 5 'git diff --exit-code -- docs/vectors/origins.json docs/vectors/origins-candidates.json docs/vectors/unicode-label-classes.tsv' || exit 1
echo "ls -n of the scratch tree created by the containers:"
ls -ln .ci-scratch .ci-scratch/jvm | head -20
rm -rf .ci-scratch
echo "ORIGINS_JOB PASS"
