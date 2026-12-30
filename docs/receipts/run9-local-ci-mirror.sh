#!/usr/bin/env bash
# Local mirror of the CI jobs that run-go-gates.sh, run-doc-gates.sh and run-ci-mode-gates.sh do
# not cover: cross-impl, ext-id, ext-gates, provenance, smoke, android. Same pinned images, same
# step commands as .github/workflows/ci.yml, and every step's exit status on its own labelled row
# so a skipped or failing step cannot be read as a success.
#
# It exists because this repository is merged only behind a full local gate run: a gate shape that
# has only ever run on a GitHub runner has never been measured here.
#
# Usage: docs/receipts/run9-local-ci-mirror.sh [sha]
#   sha      commit to mirror (default: HEAD). With a sha, the tree is materialised by
#            `git archive <sha> | tar -x` into $HOME/.cache/pockpass-ci-shape/<sha>, so no
#            working-tree state and no build/ directory is measured or scanned.
#   SKIP=1   skip a job (SKIP="android" skips the Gradle job; it needs a JDK and an SDK).
#
# Host fact worked around: the provenance gate verifies its anchors by running git inside the
# mounted tree. A `git worktree` stores its .git outside the working tree, so the container cannot
# see the objects (measured: "fatal: not a git repository", ANCHOR_NOT_VISIBLE). This script
# therefore runs the git-reading steps in a scratch clone, which is also what a CI runner has.
set -u

REPO="${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
SHA="${1:-HEAD}"
NODE_IMAGE="${NODE_IMAGE:-node:22.23.4@sha256:7702d8aa4d5910871692af4480eb3ba86f23047a6417a44d857d06c95d060d3f}"
GO_IMAGE="${GO_IMAGE:-golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437}"
SKIP="${SKIP:-}"
FAILING=""
WORK="$REPO"

step() {
  local label="$1"; shift
  echo; echo "== $label"
  ( "$@" )
  local s=$?
  echo "${label// /_}_status: $s"
  [ "$s" -ne 0 ] && FAILING="$FAILING ${label// /_}"
  return 0
}

wants() { case " $SKIP " in *" $1 "*) return 1;; *) return 0;; esac; }

echo "ci-mirror: repo_branch=$(git -C "$REPO" rev-parse --abbrev-ref HEAD) requested=$SHA at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# A linked worktree needs a clone before any step may read git history.
COMMON="$(git -C "$REPO" rev-parse --git-common-dir)"
case "$COMMON" in
  "$REPO/.git") : ;;
  *)
    SHA_FULL="$(git -C "$REPO" rev-parse "$SHA")"
    WORK="${SCRATCH:-$HOME/.cache/pockpass-ci-shape/${SHA_FULL:0:7}}"
    mkdir -p "$WORK"
    step "materialise scratch clone" bash -c "
      if [ -d '$WORK/.git' ]; then
        git -C '$WORK' fetch --quiet '$COMMON/..' 2>/dev/null || true
      else
        git clone --no-hardlinks -q '$(git -C "$REPO" rev-parse --show-toplevel)' '$WORK'
      fi
      git -C '$WORK' checkout -q '$SHA_FULL'
      git -C '$WORK' reset --hard -q '$SHA_FULL'
      echo \"CLONE_READY \$(git -C '$WORK' rev-parse --short HEAD) history=\$(git -C '$WORK' rev-list --count HEAD)\"
    "
    ;;
esac
cd "$WORK" || exit 1
echo "ci-mirror: measuring tree=$(git rev-parse --short HEAD) index_equals_head=$([ -n "$(git status --porcelain)" ] && echo no || echo yes)"

if wants cross-impl; then
  echo; echo "### job: cross-implementation HPKE gate"
  step "cross-impl rfc re-derive" docker run --rm -v "$PWD:/work" -w /work "$NODE_IMAGE" \
    bash -c 'set -eo pipefail
      node docs/vectors/rfc9180-rfc-text.mjs --source docs/receipts/rfc9180/rfc9180.txt --check
      node docs/vectors/rfc9180-errata.mjs --source docs/receipts/rfc9180/rfc9180-errata.html --check'
  step "cross-impl bouncy castle" bash docs/vectors/jvm/run-hpke-interop.sh
  step "cross-impl node compare" docker run --rm -v "$PWD:/work" -v pockpass-npm-cache:/root/.npm -w /work "$NODE_IMAGE" \
    bash -c 'set -eo pipefail
      (cd docs/vectors && npm ci --no-audit --no-fund --loglevel=error)
      node docs/vectors/verify-cross-impl.mjs'
  step "cross-impl no drift" git diff --exit-code -- docs/vectors/cross-impl-bc.json
fi

if wants ext-id; then
  echo; echo "### job: extension ID derived from manifest key and stale-reference scan"
  step "ext-id derive" docker run --rm -v "$PWD:/work" -w /work "$NODE_IMAGE" \
    bash -c 'set -eo pipefail
      node extension/scripts/gen-ext-id.mjs --check'
  step "ext-id stale refs" docker run --rm -v "$PWD:/work" -w /work "$NODE_IMAGE" \
    bash -c 'set -eo pipefail
      node extension/scripts/check-ext-id-hardcoded.mjs'
fi

if wants ext-gates; then
  echo; echo "### job: extension gates under the pinned Node"
  step "ext-gates pinned node" docker run --rm -v "$PWD:/work" -w /work "$NODE_IMAGE" \
    bash -c 'set -eo pipefail
      node --version
      node extension/test/protocol.test.mjs
      node extension/test/hpke.test.mjs
      node extension/test/fill.test.mjs
      node extension/test/fill-census.test.mjs
      node extension/test/fill-outcome.test.mjs
      node extension/test/targeted-fill.test.mjs
      node extension/test/logging.test.mjs
      node extension/test/relay-settings.test.mjs
      node extension/options/test-validator.mjs
      node extension/scripts/check-vendor.mjs
      node extension/scripts/check-test-only-strings.mjs
      node extension/scripts/gen-ext-id.mjs --check
      node extension/scripts/check-ext-id-hardcoded.mjs
      node extension/scripts/build-test-extension.mjs
      node extension/scripts/build-test-extension.mjs --check'
fi

if wants provenance; then
  echo; echo "### job: pin provenance"
  step "provenance pin ages" docker run --rm -v "$PWD:/work" -w /work \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/work \
    "$NODE_IMAGE" python3 docs/receipts/provenance-summary.py --check
  step "provenance spec pin dates" docker run --rm -v "$PWD:/work" -w /work \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/work \
    "$NODE_IMAGE" python3 docs/receipts/check-spec-pin-dates.py
fi

if wants smoke; then
  echo; echo "### job: smoke suite against the built image"
  IMAGE="${IMAGE:-pockpass-relay:$(git rev-parse --short HEAD)}"
  step "smoke image build" docker build -q -t "$IMAGE" relay/
  step "smoke suite" env DOCKER_IMAGE="$IMAGE" bash docs/smoke/run-smoke.sh "$IMAGE"
fi

if wants android; then
  echo; echo "### job: android debug APK and unit tests"
  JDK="${JAVA_HOME:-$HOME/.local/opt/temurin-21}"
  if [ -d "${ANDROID_HOME:-$HOME/Android/Sdk}" ] && [ -x "$JDK/bin/java" ]; then
    step "android gradle job" env JAVA_HOME="$JDK" PATH="$JDK/bin:$PATH" \
      ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}" SRC_REPO="$REPO" \
      bash "$REPO/docs/receipts/run9-local-android-job.sh" "$(git -C "$REPO" rev-parse "$SHA")" \
      "${ANDROID_SCRATCH:-$HOME/.cache/pockpass-android/$(git -C "$REPO" rev-parse --short "$SHA")}"
  else
    echo "ANDROID_JOB_SKIPPED no local JDK or Android SDK on PATH: the CI job's shape was not measured"
    FAILING="$FAILING android-job-skipped"
  fi
fi

echo; echo "=== summary"
if [ -z "$FAILING" ]; then echo "CI_JOB_MIRROR_ALL_GREEN"; exit 0; fi
echo "CI_JOB_MIRROR_FAILURES:$(echo "$FAILING" | wc -w)${FAILING}"
exit 1
