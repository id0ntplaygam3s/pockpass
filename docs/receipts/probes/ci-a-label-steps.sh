#!/usr/bin/env bash
# Replays the `a-label-grammar` job of .github/workflows/ci.yml, step by step, on a scratch checkout,
# in the order and with the commands the workflow file gives. Step 0 is the runner-side mkdir the fix adds;
# run with SKIP_MKDIR=1 to see the job as it was before the fix.
set -u
WORK=$(cd "${1:?usage: ci-a-label-steps.sh <checkout>}" && pwd)
NODE_IMAGE='node:22.23.4@sha256:7702d8aa4d5910871692af4480eb3ba86f23047a6417a44d857d06c95d060d3f'
JDK_IMAGE='eclipse-temurin:21.0.5_11-jdk@sha256:d59ca4960a17035592a5c928343ba56862ea6067929da4e776d7a0f4ec26aa44'
cd "$WORK" || exit 2
rm -rf .ci-scratch
step() {
  local n=$1; shift
  echo "--- step $n: $1"
  if bash -eo pipefail -c "$*"; then
    echo "STEP $n OK"
  else
    echo "STEP $n FAIL exit=$?"
    return 1
  fi
  return 0
}
if [ "${SKIP_MKDIR:-0}" = 1 ]; then
  echo "--- step 0 skipped (pre-fix shape)"
else
  step 0 'mkdir -p .ci-scratch/fuzz' || exit $?
fi
step 1 "docker run --rm -v \"\$PWD:/work\" -w /work '${NODE_IMAGE}' bash -c 'set -eo pipefail
  node docs/vectors/fuzz-origins.mjs --emit-jvm-cases /work/.ci-scratch/fuzz/punycode-cases.tsv'" || exit 1
step 2 "docker run --rm -v \"\$PWD:/work\" -w /work/.ci-scratch/fuzz '${JDK_IMAGE}' bash -c 'set -eo pipefail
  javac OriginCanonicalise.java OriginCorpus.java
  java OriginCorpus --punycode punycode-cases.tsv' > .ci-scratch/fuzz/jvm-verdicts.tsv" || exit 1
step 3 "docker run --rm -v \"\$PWD:/work\" -w /work '${NODE_IMAGE}' bash -c 'set -eo pipefail
  node docs/vectors/fuzz-origins.mjs --jvm-results /work/.ci-scratch/fuzz/jvm-verdicts.tsv'
rm -rf .ci-scratch" || exit 1
echo "A_LABEL_JOB PASS"
