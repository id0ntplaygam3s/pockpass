#!/usr/bin/env bash
# Run 10 item 4 (M2b-3, run-10 row): prove the release guard refuses the regressions it claims to.
#
# M2b-3 says the release build is wss-only, that no trust-everything TLS manager exists outside
# TlsPolicy.kt, and that android/a1-shell/scripts/check-release-build.sh fails if any of it comes
# back. A claim about a check is only evidence if the defect the check names is planted and the
# check is seen refusing it. This script plants three, in a scratch tree exported from a commit,
# and never in the repository: the working tree and the index never contain a trust-all manager,
# a cleartext grant or a release-build user trust anchor.
#
# Variants, each planted and then reverted in the same scratch tree:
#   A  a trust-everything X509TrustManager in a new file in both source trees (the "it reappears"
#      case the item names). No rebuild needed: the confinement check is a source-level search.
#   B  android:usesCleartextTraffic="true" in both manifests plus a second cleartext
#      <domain-config>. Rebuilt, so both the source half and the aapt2 half of the guard see it.
#   C  a user trust-anchor moved into <base-config>, where a release build reads it. This is the
#      "custom trust" case; the outcome is reported as measured, not assumed. Measured at c329a7b
#      this variant SLIPPED THROUGH: the guard had no rule about where the anchor sits, only that it
#      exists. The guard was then extended (section 2b, plus the compiled-config half) and the whole
#      harness re-run, which is why two logs exist.
#   D  a certificate resource pinned in <base-config> (<certificates src="@raw/planted_ca" />), the
#      other route to custom trust, which the extended guard refuses on the source and the APK.
#
# The harness exits 0 only when every planted defect is refused and the clean tree is green.
#
# Usage: bash docs/receipts/run10-release-guard-negative-control.sh <log> [sha] [scratch]
# gradle and aapt2 run on the host, from the tree `git archive` produces. JAVA_HOME and
# ANDROID_HOME are respected; defaults are the ones every other Android receipt in this repo uses.
set -u

log_path=${1:?usage: run10-release-guard-negative-control.sh <log> [sha] [scratch]}
sha=${2:-HEAD}
scratch=${3:-${HOME}/.cache/pockpass-release-guard/run10}

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
case "$log_path" in
  /*) ;;
  *) log_path="$PWD/$log_path" ;;
esac
export JAVA_HOME=${JAVA_HOME:-${HOME}/.local/opt/temurin-21}
export ANDROID_HOME=${ANDROID_HOME:-${HOME}/Android/Sdk}
tree=$scratch/tree
module=$tree/android/a1-shell

mkdir -p "$tree" "$scratch"
rm -f "$log_path"
say() { printf '%s\n' "$1" | tee -a "$log_path"; }

say "release-guard negative control: sha=$sha scratch=$scratch at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
say ""
say "== 0. materialise the tree from the commit (the guard never sees the working tree)"
cd "$repo_root" || exit 2
git archive "$sha" | tar -x -C "$tree"
say "TREE_READY files=$(find "$tree" -type f | wc -l) sha=$(git -C "$repo_root" rev-parse --short "$sha")"

say ""
say "== 1. build the clean APKs the guard inspects"
cd "$module" || exit 2
bash scripts/fetch-gradle-wrapper.sh >>"$log_path" 2>&1
say "wrapper_fetch_status=$?"
JAVA_HOME="$JAVA_HOME" sh ./gradlew --console=plain assembleDebug assembleRelease >>"$log_path" 2>&1
build_status=$?
say "clean_build_status=$build_status"
[ "$build_status" -eq 0 ] || { say "NEGATIVE_CONTROL_REFUSED clean build failed"; exit 2; }

guard() { # guard <variant-name>
  bash scripts/check-release-build.sh >"$scratch/guard-$1.txt" 2>&1
  local status=$?
  say "variant_$1 guard_status=$status lines=$(wc -l <"$scratch/guard-$1.txt")"
  say "variant_${1}_fails:"
  grep '^RELEASE_BUILD_CHECK_FAIL' "$scratch/guard-$1.txt" | sed 's/^/  /' | tee -a "$log_path"
  return $status
}

say ""
say "== 2. baseline: the guard is green before anything is planted"
guard baseline
baseline_status=$?
say "baseline_refused=$([ $baseline_status -eq 0 ] && echo no || echo yes)"
[ $baseline_status -eq 0 ] || { say "NEGATIVE_CONTROL_REFUSED the guard is already red at this commit"; exit 2; }

# --- variant A: the trust-everything manager reappears in a new file ------------
plant_a() {
  for src in "$module/a1-shell/src/pockpass/a1" "$module/src/pockpass/a1"; do
    cat >"$src/ReleaseTlsPatch.kt" <<'KT'
package pockpass.a1

import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

/** Planted by docs/receipts/run10-release-guard-negative-control.sh. Not committed anywhere. */
object ReleaseTlsPatch {
    val acceptEverything: X509TrustManager = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String): Array<X509Certificate> = chain
    }
}
KT
  done
}
unplant_a() { rm -f "$module/a1-shell/src/pockpass/a1/ReleaseTlsPatch.kt" "$module/src/pockpass/a1/ReleaseTlsPatch.kt"; }

say ""
say "== 3. variant A: a trust-everything X509TrustManager reappears in a new file (both trees)"
plant_a
say "planted: a1-shell/src/pockpass/a1/ReleaseTlsPatch.kt and src/pockpass/a1/ReleaseTlsPatch.kt"
guard A; a_status=$?
unplant_a
say "planted files after revert: $(ls "$module/a1-shell/src/pockpass/a1/ReleaseTlsPatch.kt" "$module/src/pockpass/a1/ReleaseTlsPatch.kt" 2>/dev/null | wc -l)"

# --- variant B: cleartext comes back in the manifest and as a second grant ------
plant_b() {
  for m in "$module/a1-shell/AndroidManifest.xml" "$module/AndroidManifest.xml"; do
    sed -i 's/android:usesCleartextTraffic="false"/android:usesCleartextTraffic="true"/' "$m"
  done
  for n in "$module/a1-shell/res/xml/network_security_config.xml" "$module/res/xml/network_security_config.xml"; do
    awk '{print} /<\/domain-config>/ && !done {print "    <domain-config cleartextTrafficPermitted=\"true\">"; print "        <domain includeSubdomains=\"false\">example.com</domain>"; print "    </domain-config>"; done=1}' "$n" >"$n.plant"
    mv "$n.plant" "$n"
  done
}
unplant_b() {
  for m in "$module/a1-shell/AndroidManifest.xml" "$module/AndroidManifest.xml"; do
    sed -i 's/android:usesCleartextTraffic="true"/android:usesCleartextTraffic="false"/' "$m"
  done
  git -C "$repo_root" archive "$sha" android/a1-shell/res/xml/network_security_config.xml \
    android/a1-shell/a1-shell/res/xml/network_security_config.xml | tar -x -C "$tree"
}

say ""
say "== 4. variant B: cleartext returns in the manifest and as a second domain-config grant"
plant_b
say "planted: usesCleartextTraffic=\"true\" in both manifests, plus a second cleartext domain-config in both configs"
JAVA_HOME="$JAVA_HOME" sh ./gradlew --console=plain assembleRelease >>"$log_path" 2>&1
say "rebuild_after_B_status=$?"
guard B; b_status=$?
unplant_b
say "manifest_cleartext_after_revert=$(grep -c 'usesCleartextTraffic=\"true\"' "$module/a1-shell/AndroidManifest.xml" "$module/AndroidManifest.xml" | tr '\n' ' ')"

# --- variant C: a user trust anchor moves where a release build reads it ---------
plant_c() {
  for n in "$module/a1-shell/res/xml/network_security_config.xml" "$module/res/xml/network_security_config.xml"; do
    awk '{ if ($0 ~ /<base-config cleartextTrafficPermitted="false" \/>/) {
             print "    <base-config cleartextTrafficPermitted=\"false\">";
             print "        <trust-anchors><certificates src=\"user\" /></trust-anchors>";
             print "    </base-config>";
           } else print }' "$n" >"$n.plant"
    mv "$n.plant" "$n"
  done
}
unplant_c() {
  git -C "$repo_root" archive "$sha" android/a1-shell/res/xml/network_security_config.xml \
    android/a1-shell/a1-shell/res/xml/network_security_config.xml | tar -x -C "$tree"
}

# --- variant D: a certificate resource pinned where a release build reads it -----
plant_d() {
  for n in "$module/a1-shell/res/xml/network_security_config.xml" "$module/res/xml/network_security_config.xml"; do
    awk '{ if ($0 ~ /<base-config cleartextTrafficPermitted="false" \/>/) {
             print "    <base-config cleartextTrafficPermitted=\"false\">";
             print "        <trust-anchors><certificates src=\"@raw/planted_ca\" /></trust-anchors>";
             print "    </base-config>";
           } else print }' "$n" >"$n.plant"
    mv "$n.plant" "$n"
  done
  for r in "$module/a1-shell/res/raw" "$module/res/raw"; do
    mkdir -p "$r"
    printf 'planted by docs/receipts/run10-release-guard-negative-control.sh: not a certificate\n' \
      >"$r/planted_ca.pem"
  done
}
unplant_d() {
  git -C "$repo_root" archive "$sha" android/a1-shell/res/xml/network_security_config.xml \
    android/a1-shell/a1-shell/res/xml/network_security_config.xml | tar -x -C "$tree"
  rm -f "$module/a1-shell/res/raw/planted_ca.pem" "$module/res/raw/planted_ca.pem"
  rmdir "$module/a1-shell/res/raw" "$module/res/raw" 2>/dev/null
}

say ""
say "== 5. variant C: the user trust anchor moves into <base-config>, which a release build reads"
plant_c
say "planted: <certificates src=\"user\" /> inside <base-config> in both configs"
JAVA_HOME="$JAVA_HOME" sh ./gradlew --console=plain assembleRelease >>"$log_path" 2>&1
say "rebuild_after_C_status=$?"
guard C; c_status=$?
unplant_c

say ""
say "== 5b. variant D: a certificate resource is pinned where a release build reads it"
plant_d
say "planted: <certificates src=\"@raw/planted_ca\" /> inside <base-config> in both configs, plus res/raw/planted_ca.pem"
JAVA_HOME="$JAVA_HOME" sh ./gradlew --console=plain assembleRelease >>"$log_path" 2>&1
say "rebuild_after_D_status=$?"
guard D; d_status=$?
unplant_d

say ""
say "== 6. tree restored: compare the scratch tree with a fresh export of the same commit"
fresh=$scratch/fresh
mkdir -p "$fresh"
git -C "$repo_root" archive "$sha" | tar -x -C "$fresh"
restore_diff=$(diff -r --brief -x build -x .gradle -x .kotlin -x gradle-wrapper.jar "$tree/android" "$fresh/android")
say "restore_diff_lines=$([ -z "$restore_diff" ] && echo 0 || printf '%s\n' "$restore_diff" | wc -l)"
[ -z "$restore_diff" ] || printf '%s\n' "$restore_diff" | sed 's/^/  /' | tee -a "$log_path"
say "planted_files_left=$(find "$module" -name 'ReleaseTlsPatch.kt' -o -name '*.plant' | wc -l)"
say "manifest_cleartext=$(grep -c 'usesCleartextTraffic=\"false\"' "$module/a1-shell/AndroidManifest.xml" "$module/AndroidManifest.xml" | tr '\n' ' ')"
say "user_anchors_in_scratch_config=$(grep -c '<certificates src=\"user\" />' "$module/a1-shell/res/xml/network_security_config.xml")"

say ""
say "== verdict"
say "CONTROL_A trust-all manager reappears: $([ $a_status -ne 0 ] && echo REFUSED_AS_EXPECTED || echo SLIPPED_THROUGH)"
say "CONTROL_B cleartext returns: $([ $b_status -ne 0 ] && echo REFUSED_AS_EXPECTED || echo SLIPPED_THROUGH)"
say "CONTROL_C user anchor in base-config: $([ $c_status -ne 0 ] && echo REFUSED_AS_EXPECTED || echo SLIPPED_THROUGH)"
say "CONTROL_D certificate pin in base-config: $([ $d_status -ne 0 ] && echo REFUSED_AS_EXPECTED || echo SLIPPED_THROUGH)"
say "CONTROL_BASELINE clean tree: $([ $baseline_status -eq 0 ] && echo GREEN || echo RED)"
[ $a_status -ne 0 ] && [ $b_status -ne 0 ] && [ $c_status -ne 0 ] && [ $d_status -ne 0 ] || exit 1
exit 0
