#!/usr/bin/env bash
# Local mirror of the CI `android` job: fetch-gradle-wrapper.sh, assembleDebug +
# testDebugUnitTest, unit-test totals read from the JUnit XML (a NO-SOURCE task is a failure, not
# a pass), the two-duplicate-source-tree identity check, the produced APK, assembleRelease +
# bundleRelease, and check-release-build.sh. Same commands as .github/workflows/ci.yml; each
# step's status is printed on its own labelled row.
#
# Usage: docs/receipts/run9-local-android-job.sh <sha> [scratch-dir]
#
# Why a scratch tree: the CI job checks out the commit under test, and a Gradle build writes
# build/ into the tree. docs/receipts/check-no-machine-paths.py and check-committed-secrets.py
# walk the working tree, so build output must never appear inside the repository. The tree here is
# produced by `git archive <sha> | tar -x` from a clone of this repository, so no working-tree
# state is measured.
#
# Host facts worked around: no java on PATH (a Temurin 21 JDK is used from ~/.local/opt), and the
# Android SDK lives under $HOME/Android/Sdk. If either is missing the run says so rather than
# pretending the job was measured.
set -u

SHA="${1:?usage: run9-local-android-job.sh <sha> [scratch-dir]}"
SCRATCH="${2:-$HOME/.cache/pockpass-android/$(printf '%s' "$SHA" | cut -c1-7)}"
export JAVA_HOME="${JAVA_HOME:-$HOME/.local/opt/temurin-21}"
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
FAILING=""
TREE="$SCRATCH/tree"

step() {
  local label="$1"; shift
  echo; echo "== $label"
  ( "$@" )
  local s=$?
  echo "${label// /_}_status: $s"
  [ "$s" -ne 0 ] && FAILING="$FAILING ${label// /_}"
  return 0
}

SRC_REPO="${SRC_REPO:-$(git rev-parse --show-toplevel 2>/dev/null || true)}"
[ -n "$SRC_REPO" ] || { echo "ANDROID_JOB_SKIPPED not inside a git repository and SRC_REPO is unset"; exit 1; }
[ -d "$SRC_REPO" ] || { echo "ANDROID_JOB_SKIPPED SRC_REPO=$SRC_REPO is not a directory"; exit 1; }
if [ ! -x "$JAVA_HOME/bin/java" ]; then
  echo "ANDROID_JOB_SKIPPED no JDK at JAVA_HOME=$JAVA_HOME: the CI job's shape was not measured"
  exit 1
fi
export PATH="$JAVA_HOME/bin:$PATH"
if [ ! -d "$ANDROID_HOME" ]; then
  echo "ANDROID_JOB_SKIPPED no Android SDK (ANDROID_HOME=$ANDROID_HOME): the CI job's shape was not measured"
  exit 1
fi

echo "android-mirror: sha=$SHA scratch=${SCRATCH#"$HOME"} java=$JAVA_HOME sdk=${ANDROID_HOME#"$HOME"} at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export SCRATCH_DIR="$TREE"

step "materialise tree from the commit" bash -c "
  mkdir -p '$TREE'
  git -C '$SRC_REPO' archive '$SHA' | tar -x -C '$TREE'
  echo \"TREE_READY files=\$(git -C '$SRC_REPO' ls-tree -r --name-only '$SHA' | wc -l) sha=\$(git -C '$SRC_REPO' rev-parse --short '$SHA')\"
"
cd "$TREE" || exit 1

step "fetch the Gradle wrapper jar and verify it against Gradle's published checksum" \
  bash android/a1-shell/scripts/fetch-gradle-wrapper.sh
step "assembleDebug testDebugUnitTest" bash -c \
  "cd android/a1-shell && chmod +x gradlew && ./gradlew --console=plain assembleDebug testDebugUnitTest 2>&1 | tee gradle-build.log"
step "report unit-test totals" python3 - <<'PY'
import glob, os, re
os.chdir(os.environ["SCRATCH_DIR"])
files = sorted(glob.glob("android/a1-shell/a1-shell/build/test-results/testDebugUnitTest/*.xml"))
if not files:
    print("UNIT_TEST_RESULTS_MISSING testDebugUnitTest produced no XML")
    raise SystemExit(1)
tests = skipped = failures = errors = 0
for path in files:
    text = open(path, encoding="utf-8").read()
    m = re.search(r'<testsuite[^>]*\btests="(\d+)"[^>]*\bskipped="(\d+)"'
                  r'[^>]*\bfailures="(\d+)"[^>]*\berrors="(\d+)"', text)
    if not m:
        print("UNIT_TEST_RESULTS_UNPARSEABLE %s" % path)
        raise SystemExit(1)
    tests += int(m.group(1)); skipped += int(m.group(2))
    failures += int(m.group(3)); errors += int(m.group(4))
    name = re.search(r'<testsuite[^>]*\bname="([^"]+)"', text)
    print("  suite=%s tests=%s skipped=%s failures=%s errors=%s" % (name.group(1), *m.groups()))
if tests == 0:
    print("ANDROID_UNIT_TESTS tests=0 -> NO-SOURCE: the task compiled no test code")
    raise SystemExit(1)
if failures or errors:
    print("ANDROID_UNIT_TESTS tests=%d failures=%d errors=%d" % (tests, failures, errors))
    raise SystemExit(1)
print("ANDROID_UNIT_TESTS suites=%d tests=%d skipped=%d failures=%d errors=%d"
      % (len(files), tests, skipped, failures, errors))
PY
step "the two android source trees must be identical" bash -c "
  diff -r android/a1-shell/src android/a1-shell/a1-shell/src
  diff -r android/a1-shell/res android/a1-shell/a1-shell/res
  diff -r android/a1-shell/assets android/a1-shell/a1-shell/assets
  diff android/a1-shell/AndroidManifest.xml android/a1-shell/a1-shell/AndroidManifest.xml
  echo DUPLICATE_TREE_IDENTICAL pairs=src,res,assets,AndroidManifest.xml
"
step "verify APK produced" bash -c "
  test -f android/a1-shell/a1-shell/build/outputs/apk/debug/a1-shell-debug.apk || exit 1
  echo \"APK size: $(stat -c%s android/a1-shell/a1-shell/build/outputs/apk/debug/a1-shell-debug.apk) bytes\"
  sha256sum android/a1-shell/a1-shell/build/outputs/apk/debug/a1-shell-debug.apk
"
step "assembleRelease bundleRelease" bash -c "cd android/a1-shell && ./gradlew --console=plain assembleRelease bundleRelease 2>&1 | tee gradle-release.log"
step "the release build is wss-only" bash android/a1-shell/scripts/check-release-build.sh

echo; echo "=== summary"
if [ -z "$FAILING" ]; then echo "ANDROID_JOB_MIRROR_ALL_GREEN"; exit 0; fi
echo "ANDROID_JOB_MIRROR_FAILURES:$(echo "$FAILING" | wc -w)${FAILING}"
exit 1
