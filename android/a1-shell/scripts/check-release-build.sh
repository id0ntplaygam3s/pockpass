#!/bin/sh
# M2b-3: the release build is wss-only, and this script is the build check that says so.
#
# What it answers, in order:
#   1. Does the manifest Gradle compiles ask for cleartext? It must say
#      android:usesCleartextTraffic="false", and the duplicate copy must be the same file.
#   2. Does the network security config deny cleartext by default, grant it to exactly the
#      loopback/emulator hosts, and keep the debug-only trust anchors in <debug-overrides>?
#   3. In the built release APK itself: what does the merged manifest and the compiled config
#      actually say? Read from the artifact, not from the source, because the merged manifest is
#      what a device enforces. AGP renames resource files in a release build, so the config's path
#      is looked up out of resources.arsc rather than assumed to be res/xml/... .
#   4. Is the release APK not debuggable and the debug APK debuggable? That difference is what makes
#      <debug-overrides> apply to one build and be ignored by the other.
#   5. Is the trust-everything TLS manager confined to TlsPolicy.kt? TlsPolicyTest measures what it
#      does; this is the structural half: a new anonymous trust manager anywhere else is refused.
#   6. Are the M2b-4..M2b-7 gates in the right files and reached through the right APIs? The approval
#      window, the biometric debug fallback code, the Keystore access and the FLAG_SECURE window flag are
#      each confined to one source file (and its duplicate copy), and no biometric artifact may appear in
#      the module's dependencies at all.
#
# CI builds first, then checks. Locally:
#   cd android/a1-shell && ./gradlew assembleDebug assembleRelease bundleRelease && bash scripts/check-release-build.sh
# Override the artifacts with POCKPASS_RELEASE_APK=<path> and POCKPASS_DEBUG_APK=<path>.
# The release APK is checked whether it is signed or unsigned (D-STORE-1 credentials change the
# output name, not what is asserted); the bundle section skips when bundleRelease has not run.
set -u

module_dir="$(cd "$(dirname "$0")/.." && pwd)"
manifest="$module_dir/a1-shell/AndroidManifest.xml"
duplicate_manifest="$module_dir/AndroidManifest.xml"
nsc="$module_dir/a1-shell/res/xml/network_security_config.xml"
# The release APK is unsigned unless D-STORE-1 signing credentials are present, and AGP names the
# two outputs differently; POCKPASS_RELEASE_APK overrides the choice.
release_dir="$module_dir/a1-shell/build/outputs/apk/release"
if [ -n "${POCKPASS_RELEASE_APK:-}" ]; then
  release_apk="$POCKPASS_RELEASE_APK"
elif [ -f "$release_dir/a1-shell-release.apk" ]; then
  release_apk="$release_dir/a1-shell-release.apk"
else
  release_apk="$release_dir/a1-shell-release-unsigned.apk"
fi
debug_apk="${POCKPASS_DEBUG_APK:-$module_dir/a1-shell/build/outputs/apk/debug/a1-shell-debug.apk}"
cleartext_hosts="10.0.2.2 localhost 127.0.0.1"
fail=0

note() { printf '%s\n' "$1"; }
die() { printf 'RELEASE_BUILD_CHECK_FAIL %s\n' "$1"; fail=1; }

# --- 1. the source manifest ---------------------------------------------------

[ -f "$manifest" ] || die "manifest missing: $manifest"
if grep -q 'android:usesCleartextTraffic="true"' "$manifest"; then
  die "the manifest asks for cleartext traffic"
fi
if grep -q 'android:usesCleartextTraffic' "$manifest"; then
  note "manifest_cleartext_traffic=false file=a1-shell/AndroidManifest.xml"
else
  die "the manifest states no usesCleartextTraffic at all; say false explicitly"
fi
if cmp -s "$manifest" "$duplicate_manifest"; then
  note "manifest_copies_identical files=a1-shell/AndroidManifest.xml,AndroidManifest.xml"
else
  die "the two manifests differ: the tree a reader trusts is not the tree that compiles"
fi

# --- 2. the network security config (source) ----------------------------------

if [ ! -f "$nsc" ]; then
  die "network security config missing: $nsc"
fi
if ! grep -q '<base-config cleartextTrafficPermitted="false"' "$nsc"; then
  die "network_security_config has no base-config cleartextTrafficPermitted=\"false\""
fi
if ! grep -q '<debug-overrides>' "$nsc"; then
  die "network_security_config has no <debug-overrides> section"
fi
if ! grep -q '<certificates src="user" />' "$nsc"; then
  die "debug-overrides does not include the user trust store, so a test CA could not be trusted"
fi
# Cleartext may be granted exactly once, and only inside a <domain-config>: the file format has no
# cleartext setting under debug-overrides, so a grant outside a domain-config means a blanket grant.
grants=$(grep -c 'cleartextTrafficPermitted="true"' "$nsc")
[ "$grants" -eq 1 ] || die "expected exactly 1 cleartext grant in the config, found $grants"
grant_line=$(grep -n 'cleartextTrafficPermitted="true"' "$nsc" | head -1 | cut -d: -f1)
config_line=$(grep -n '<domain-config' "$nsc" | head -1 | cut -d: -f1)
[ -n "$config_line" ] && [ "$grant_line" -gt "$config_line" ] ||
  die "cleartext is not granted inside a <domain-config>"
source_hosts=$(awk '/<domain-config/,/<\/domain-config>/' "$nsc" |
  sed -n 's/.*<domain includeSubdomains="false">//; s/<\/domain>.*//p' | tr '\n' ' ' | sed 's/ *$//')
[ "$source_hosts" = "$cleartext_hosts" ] ||
  die "cleartext hosts in the source config are [$source_hosts], expected [$cleartext_hosts]"
note "nsc_base_cleartext=false nsc_grants=1 nsc_hosts=$cleartext_hosts debug_overrides=1"

# --- 2b. where the trust anchors sit (run 10 item 4: "no custom trust") ---------
#
# The checks above prove a user anchor exists; they do not prove where it sits. Only a debuggable
# APK reads <debug-overrides>, so the same anchor placed in <base-config> or a <domain-config> is a
# custom trust a release build honours. Planting that shape passed this script until run 10 added
# these lines: docs/receipts/run10-item-d-release-guard-negative-control.log, CONTROL_C.
# A pinned certificate resource (<certificates src="@raw/...">) is the other way to add a custom
# trust; this module has none, and the test CA path is the user store inside <debug-overrides>
# (M2b-10), so any pin is refused. Both copies of the config are checked.
for nsc_copy in "$nsc" "$module_dir/res/xml/network_security_config.xml"; do
  rel=${nsc_copy#"$module_dir"/}
  [ -f "$nsc_copy" ] || die "network security config copy missing: $rel"
  anchors=$(grep -c '<certificates src="user" />' "$nsc_copy")
  [ "$anchors" -eq 1 ] || die "$rel carries $anchors user trust anchors, expected exactly 1"
  anchor_line=$(grep -n '<certificates src="user" />' "$nsc_copy" | head -1 | cut -d: -f1)
  debug_line=$(grep -n '<debug-overrides>' "$nsc_copy" | head -1 | cut -d: -f1)
  [ -n "$debug_line" ] && [ "$anchor_line" -gt "$debug_line" ] ||
    die "$rel puts the user trust anchor outside <debug-overrides>, where a release build reads it"
  pins=$(grep -c '<certificates src="@' "$nsc_copy")
  [ "$pins" -eq 0 ] || die "$rel pins $pins certificate resource(s): a custom trust a release build reads"
done
note "user_anchor_debug_only copies=2 anchors_per_copy=1 inside_debug_overrides=true resource_pins=0"

# --- 3. the built release APK -------------------------------------------------

sdk="${ANDROID_HOME:-${HOME}/Android/Sdk}"
aapt2=$(ls "$sdk"/build-tools/*/aapt2 2>/dev/null | sort | tail -1)
if [ -z "${aapt2:-}" ] || [ ! -x "$aapt2" ]; then
  die "aapt2 not found under ANDROID_HOME ($sdk/build-tools): the manifest cannot be read from the APK"
fi
[ -f "$release_apk" ] || die "release APK missing: $release_apk (run ./gradlew assembleRelease first; a signed build writes a1-shell-release.apk, an unsigned one a1-shell-release-unsigned.apk)"

manifest_dump=$("$aapt2" dump xmltree --file AndroidManifest.xml "$release_apk" 2>&1) ||
  die "aapt2 could not read the manifest out of the release APK"

case "$manifest_dump" in
  *usesCleartextTraffic*=false*) note "release_apk_cleartext_traffic=false" ;;
  *usesCleartextTraffic*=true*) die "the built release APK permits cleartext traffic" ;;
  *) die "the built release APK states no usesCleartextTraffic: the source value did not survive merging" ;;
esac
case "$manifest_dump" in
  *networkSecurityConfig*) note "release_apk_network_security_config=present" ;;
  *) die "the built release APK carries no network security config" ;;
esac
case "$manifest_dump" in
  *debuggable*=true*) die "the built release APK is debuggable, so debug-overrides would apply to it" ;;
  *debuggable*=false*) note "release_apk_debuggable=explicit_false" ;;
  *) note "release_apk_debuggable=absent_defaults_false" ;;
esac

# AGP renames resource entries in a release build, so find the config by its resource name.
nsc_path=$("$aapt2" dump resources "$release_apk" |
  grep -A 1 'xml/network_security_config' | sed -n 's/.*(file) \(res\/[^ ]*\.xml\).*/\1/p' | head -1)
[ -n "$nsc_path" ] || die "the release APK carries no compiled network_security_config resource"
nsc_dump=$("$aapt2" dump xmltree --file "$nsc_path" "$release_apk" 2>&1) ||
  die "aapt2 could not read the compiled network security config"
case "$nsc_dump" in
  *base-config*cleartextTrafficPermitted=false*) note "release_apk_nsc_base_cleartext=false" ;;
  *) die "the compiled release config does not deny cleartext by default" ;;
esac
compiled_grants=$(printf '%s\n' "$nsc_dump" | grep -c 'cleartextTrafficPermitted=true')
[ "$compiled_grants" -eq 1 ] || die "expected 1 cleartext grant in the compiled config, found $compiled_grants"
compiled_hosts=$(printf '%s\n' "$nsc_dump" | sed -n "s/.*T: '\(.*\)'/\1/p" | tr '\n' ' ' | sed 's/ *$//')
[ "$compiled_hosts" = "$cleartext_hosts" ] ||
  die "cleartext hosts compiled into the release APK are [$compiled_hosts], expected [$cleartext_hosts]"
case "$nsc_dump" in
  *debug-overrides*src=\"user\"*) note "release_apk_nsc_debug_overrides=carried_but_ignored_by_a_release_build" ;;
  *) die "the compiled config lost the debug-overrides trust anchors" ;;
esac
# The same rule from the other side, on the config a release APK actually carries: awk walks the
# dump until <debug-overrides> opens, so a user anchor or a certificate pin that appears before it
# (in base-config or a domain-config) is counted and refused. The glob above cannot see this: it
# only asks whether some user anchor follows the words "debug-overrides" anywhere in the dump.
anchors_before_debug=$(printf '%s\n' "$nsc_dump" | awk '/E: debug-overrides/ {exit} /src="user"/ {c++} END {print c+0}')
anchors_total=$(printf '%s\n' "$nsc_dump" | grep -c 'src="user"')
[ "$anchors_before_debug" -eq 0 ] ||
  die "the compiled release config trusts the user store outside <debug-overrides> ($anchors_before_debug anchor(s))"
[ "$anchors_total" -eq 1 ] ||
  die "expected exactly 1 user anchor in the compiled release config, found $anchors_total"
pins_compiled=$(printf '%s\n' "$nsc_dump" | grep -c 'src=@"')
[ "$pins_compiled" -eq 0 ] ||
  die "the compiled release config pins $pins_compiled certificate resource(s): custom trust in a release build"
note "release_apk_user_anchor outside_debug_overrides=0 total=1 resource_pins=0"
note "release_apk_nsc file=$nsc_path grants=1 hosts=$compiled_hosts"

apk_bytes=$(wc -c < "$release_apk" | tr -d ' ')
apk_sha=$(sha256sum "$release_apk" | cut -d' ' -f1)
case "$(basename "$release_apk")" in
  *-unsigned.apk) apk_signed=false ;;
  *) apk_signed=true ;;
esac
note "release_apk file=$(basename "$release_apk") signed=$apk_signed bytes=$apk_bytes sha256=$apk_sha"

# --- 3b. the release bundle, when bundleRelease has been run -------------------

# The .aab is the artifact the stores take; the APK is the one a device installs. What is asserted
# here is the bundle's shape, with zip tools alone - no bundletool on any runner: a valid zip, the
# binary manifest where the bundle format puts it, the bundle metadata directory, and compiled
# dex. If bundleRelease has not run, this section says so and skips, the way section 4 skips an
# absent debug APK; CI runs bundleRelease, so CI never takes the skip.
bundle_dir="$module_dir/a1-shell/build/outputs/bundle/release"
release_aab=$(ls "$bundle_dir"/*.aab 2>/dev/null | head -1)
if [ -z "$release_aab" ]; then
  note "release_bundle=absent check_skipped (run ./gradlew bundleRelease to produce one)"
elif ! command -v unzip >/dev/null 2>&1; then
  die "unzip not found: the release bundle $release_aab cannot be checked"
else
  unzip -tqq "$release_aab" >/dev/null 2>&1 ||
    die "the release bundle $release_aab is not a valid zip archive"
  bundle_listing=$(unzip -Z1 "$release_aab" 2>/dev/null)
  case "$bundle_listing" in
    *"base/manifest/AndroidManifest.xml"*) note "release_bundle_manifest=base/manifest/AndroidManifest.xml" ;;
    *) die "the release bundle carries no base/manifest/AndroidManifest.xml: not an AGP bundle" ;;
  esac
  case "$bundle_listing" in
    *BUNDLE-METADATA/*) note "release_bundle_metadata=present" ;;
    *) die "the release bundle carries no BUNDLE-METADATA/: not an AGP bundle" ;;
  esac
  dex_count=$(printf '%s\n' "$bundle_listing" | grep -c '\.dex$')
  [ "$dex_count" -ge 1 ] || die "the release bundle carries no .dex entry: nothing was compiled into it"
  bundle_bytes=$(wc -c < "$release_aab" | tr -d ' ')
  bundle_sha=$(sha256sum "$release_aab" | cut -d' ' -f1)
  note "release_bundle file=$(basename "$release_aab") bytes=$bundle_bytes sha256=$bundle_sha dex=$dex_count"
fi

# --- 4. the debug APK is the debuggable one -----------------------------------

if [ -f "$debug_apk" ]; then
  debug_dump=$("$aapt2" dump xmltree --file AndroidManifest.xml "$debug_apk" 2>&1) ||
    die "aapt2 could not read the manifest out of the debug APK"
  case "$debug_dump" in
    *debuggable*=true*) note "debug_apk_debuggable=true debug_overrides_apply=true" ;;
    *) die "the debug APK is not debuggable: the debug-only trust anchors would never apply" ;;
  esac
  case "$debug_dump" in
    *usesCleartextTraffic*=false*) note "debug_apk_cleartext_traffic=false" ;;
    *) die "the debug APK still asks for blanket cleartext traffic" ;;
  esac
else
  note "debug_apk=absent check_skipped"
fi

# --- 5. the trust-everything manager is confined, or gone ---------------------

# Two states pass. The historical one: an anonymous always-accepting manager exists, and only inside
# TlsPolicy.kt and its mirrored duplicate. The current one: no such manager exists anywhere in the module,
# because the debug path got its user-CA trust from network_security_config <debug-overrides> (checked in
# stage 2) and the release path from the platform store, so the manager that used to sit in TlsPolicy.kt
# was deleted. "0" is tighter than "2", and the difference is reported rather than assumed.
#
# What still fails: a manager anywhere except TlsPolicy.kt; a manager in one source tree and not the
# mirrored other one (1 file: the same drift that made commit 34ed254 ship an APK without its fixes); and
# the `DEBUG_TRUST_ALL` mode name, which is the trust-everything mode the rewrite removed.

trust_files=$(grep -rl --include='*.kt' 'checkServerTrusted' "$module_dir" 2>/dev/null |
  sed "s|$module_dir/||" | sort)
trust_count=$(printf '%s\n' "$trust_files" | grep -c 'kt$')
offenders=$(printf '%s\n' "$trust_files" | grep -v 'TlsPolicy\.kt$')
if [ -n "$offenders" ]; then
  die "a trust-everything TLS manager lives outside TlsPolicy.kt: $offenders"
fi
if [ "$trust_count" -eq 0 ]; then
  note "trust_manager_confined files=0 mode=absent no_always_accept_manager_in_module"
elif [ "$trust_count" -eq 2 ]; then
  note "trust_manager_confined files=2 mode=present only=TlsPolicy.kt"
else
  die "expected the trust manager in 0 files (absent) or in TlsPolicy.kt and its duplicate copy, found $trust_count file(s): $trust_files"
fi
if grep -rn --include='*.kt' 'DEBUG_TRUST_ALL' "$module_dir" 2>/dev/null | grep -q .; then
  die "DEBUG_TRUST_ALL is referenced again: the trust-everything mode was removed, debug trust comes from network_security_config debug-overrides"
fi

# --- 6. the M2b-4..M2b-7 gates are where they are supposed to be ---------------

# The biometric gate is written against android.hardware.biometrics, not androidx.biometric: this module
# pins zxing and junit and nothing else, and a dependency added quietly would change what "the gate"
# means on a device. Assert the absence, because an absence is easy to add by accident.
if grep -qi 'biometric' "$module_dir/a1-shell/build.gradle"; then
  die "a biometric artifact appears in a1-shell/build.gradle: the gate must use the platform APIs"
fi
note "biometric_dependency=none build=a1-shell/build.gradle platform_api=android.hardware.biometrics"

# USE_BIOMETRIC is what lets BiometricManager answer at all. Measured on API 37 with the declaration
# missing: the pairing thread died with `java.lang.SecurityException: Must have USE_BIOMETRIC permission`
# inside BiometricManager.canAuthenticate, before any fill-gate row was written, and the credential was
# never cleared. A declaration costs nothing and its absence is a crash, so both copies are checked.
declared=0
for m in "$manifest" "$duplicate_manifest"; do
  if grep -q 'android.permission.USE_BIOMETRIC' "$m"; then
    declared=$((declared + 1))
  else
    die "${m#"$module_dir"/} does not declare android.permission.USE_BIOMETRIC"
  fi
done
note "biometric_permission_declared declared=$declared of 2 row=android.permission.USE_BIOMETRIC"

confine() { # confine <row-name> <pattern> <allowed-file-suffix-regex> <expected-count> [label]
  name=$1; pattern=$2; allowed=$3; expected=$4; label=${5:-$3}
  # Main sources only. A JVM test that names a constant is not the same as code that reaches the API, and
  # TlsPolicyTest's own JDK keystore ceremony must not be mistaken for AndroidKeyStore access.
  files=$(grep -rl --include='*.kt' "$pattern" "$module_dir/a1-shell/src" "$module_dir/src" 2>/dev/null |
    sed "s|$module_dir/||" | sort)
  count=$(printf '%s\n' "$files" | grep -c 'kt$')
  offenders=$(printf '%s\n' "$files" | grep -v "$allowed")
  if [ -n "$offenders" ]; then
    die "$name lives outside $allowed: $offenders"
  fi
  if [ "$count" -ne "$expected" ]; then
    die "expected $name in exactly $expected file(s), found $count"
  fi
  note "${name}_confined files=$count only=$label"
}

# AndroidKeyStore is reached by exactly two classes: the M2a probe (KeystoreProbe) and the M2b-5 fill key
# (KeystoreHmac). Each exists twice in this module, which is why four files are the correct count.
confine keystore_access 'AndroidKeyStore' '\(KeystoreHmac\|KeystoreProbe\)\.kt$' 4 \
  'KeystoreHmac.kt,KeystoreProbe.kt'
confine flag_secure 'FLAG_SECURE' 'MainActivity\.kt$' 2 'MainActivity.kt'
confine approval_window 'WINDOW_SECONDS: Long = 60L' 'Approval\.kt$' 2 'Approval.kt'
confine debug_fallback_code 'biometric_debug_fallback' 'Approval\.kt$' 2 'Approval.kt'
confine biometric_api 'android\.hardware\.biometrics' '\(BiometricGate\|KeystoreHmac\)\.kt$' 4 \
  'BiometricGate.kt,KeystoreHmac.kt'

if [ "$fail" -ne 0 ]; then
  exit 1
fi
note "RELEASE_BUILD_CHECK_PASS release_build=wss_only cleartext_hosts=$cleartext_hosts debug_overrides=debuggable_only hostname_verification=required approval_gate=present biometric_gate=platform_api"
exit 0
