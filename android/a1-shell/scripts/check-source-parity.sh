#!/usr/bin/env bash
# Two source trees, one build.
#
# `android/a1-shell/src` and `android/a1-shell/a1-shell/src` both hold the shell's Kotlin, and both are
# tracked. Only the inner one is compiled: `a1-shell/build.gradle` sets `java.srcDirs = ['src', ...]`,
# resolved from the module directory `android/a1-shell/a1-shell/`. Editing the outer tree changes a copy
# nothing builds.
#
# That is not a style problem. Commit 34ed254 ("Round 1.5: relay-gated camera, biometric retry, crash
# protection") touched only the outer tree, so every APK built from it shipped without any of those
# fixes — and the device kept crashing, kept showing no preview, and kept failing the second biometric
# scan, for reasons that were already fixed in a file the compiler never opened.
#
# Run: android/a1-shell/scripts/check-source-parity.sh   (exit 0 = the trees agree)
#      android/a1-shell/scripts/check-source-parity.sh --update   (re-record the tests/jvm golden)
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
outer="$root/src"
inner="$root/a1-shell/src"
outer_n="${outer#"$root"/}"
inner_n="${inner#"$root"/}"

drift=0
checked=0

for f in $(cd "$inner" && find . -name '*.kt' | sed 's|^\./||' | sort); do
  checked=$((checked + 1))
  if [ ! -f "$outer/$f" ]; then
    echo "DRIFT  $f: built in $inner_n, absent from $outer_n"
    drift=$((drift + 1))
    continue
  fi
  if ! cmp -s "$inner/$f" "$outer/$f"; then
    echo "DRIFT  $f: $(diff <(cat "$inner/$f") <(cat "$outer/$f") | grep -c '^[+-]') lines differ"
    drift=$((drift + 1))
  fi
done

for f in $(cd "$outer" && find . -name '*.kt' | sed 's|^\./||' | sort); do
  checked=$((checked + 1))
  if [ ! -f "$inner/$f" ]; then
    echo "DRIFT  $f: present in $outer_n, never compiled (absent from $inner_n)"
    drift=$((drift + 1))
  fi
done

# res/, assets/ and AndroidManifest.xml are mirrored the same way and are read from the module directory.
for extra in res assets AndroidManifest.xml; do
  checked=$((checked + 1))
  if [ -e "$outer/$extra" ] && [ -e "$inner/$extra" ]; then
    if ! diff -rq "$inner/$extra" "$outer/$extra" >/dev/null 2>&1; then
      echo "DRIFT  $extra: the mirrored copy and the built copy disagree"
      drift=$((drift + 1))
    fi
  fi
done

# ── Golden record for tests/jvm/ (FINDINGS L16) ─────────────────────────────
# tests/jvm/ is inner-only: nothing in the outer tree mirrors it, so there is no pair of copies
# to compare. What the 34ed254-class mistake needs here is visibility instead - the JVM test
# tree's file list and hashes are recorded in scripts/tests-jvm.golden.txt, and an edit, an
# addition or a deletion shows up as drift until someone re-records it on purpose. The gradle
# test gate runs whatever is in the tree; this is what says the tree still holds what it held.
golden="$root/scripts/tests-jvm.golden.txt"
jvm="$root/a1-shell/tests/jvm"
jvm_n="${jvm#"$root"/}"

record_tests_jvm() {
  (cd "$jvm" && find . -type f | sed 's|^\./||' | sort | xargs -r sha256sum)
}

if [ "${1:-}" = "--update" ]; then
  if [ ! -d "$jvm" ]; then
    echo "DRIFT  $jvm_n: no test tree to record"
    exit 1
  fi
  record_tests_jvm > "$golden"
  echo "tests_jvm_golden_re_recorded files=$(grep -c . "$golden")"
  # No early exit: the check below still runs, so an --update made while the src trees
  # drift cannot leave the run looking green.
fi

jvm_recorded=0
if [ -d "$jvm" ]; then
  current="$(record_tests_jvm)"
  if [ ! -f "$golden" ]; then
    echo "DRIFT  $jvm_n: no golden record; run check-source-parity.sh --update to record one"
    drift=$((drift + 1))
  elif [ "$current" != "$(cat "$golden")" ]; then
    echo "DRIFT  $jvm_n: the test tree differs from the golden record $(basename "$golden"):"
    diff <(printf '%s\n' "$(cat "$golden")") <(printf '%s\n' "$current") | sed 's/^/       /'
    echo "       If the change is intended (a test was added, edited or removed on purpose),"
    echo "       re-record it: android/a1-shell/scripts/check-source-parity.sh --update"
    drift=$((drift + 1))
  else
    jvm_recorded=$(printf '%s\n' "$current" | grep -c .)
  fi
else
  echo "DRIFT  $jvm_n: the JVM test tree is gone"
  drift=$((drift + 1))
fi

echo "source_parity files_checked=$checked tests_jvm_recorded=$jvm_recorded drift=$drift"
if [ "$drift" -ne 0 ]; then
  echo "The compiled tree is '$inner_n'; '$outer_n' is a mirror. Copy the edited file across, or edit the built tree, before building an APK."
  exit 1
fi
exit 0
