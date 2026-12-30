#!/usr/bin/env bash
#
# Phase 2 draft: run the Kotlin crypto-core vector harness.
#
#   docs/vectors/gen-kotlin-cases.mjs      shared corpora -> testdata/vectors.tsv
#   this script                            kotlinc + Bouncy Castle recompute every case
#
# The toolchain is pinned and cached, not installed: the Kotlin compiler zip is verified against
# the checksum committed in android/crypto-core/tools/, and the Bouncy Castle jar against its pin
# and against the checksum Maven Central publishes for it. Everything compiles and runs inside a
# digest-pinned JDK image, so the host needs no JVM or Kotlin installation. The harness opens no
# sockets and writes nothing.
#
# Usage:
#   bash android/crypto-core/scripts/run-kotlin-vectors.sh
#   POCKPASS_KOTLIN_CACHE=/tmp/pk bash android/crypto-core/scripts/run-kotlin-vectors.sh
#
set -euo pipefail

# Pinned 2026-11-30; every version here is at least two weeks old. Bump deliberately, never implicitly.
JDK_IMAGE="${JDK_IMAGE:-eclipse-temurin:21.0.5_11-jdk@sha256:d59ca4960a17035592a5c928343ba56862ea6067929da4e776d7a0f4ec26aa44}"
KOTLIN_VERSION="${KOTLIN_VERSION:-2.2.0}"
KOTLIN_ARTIFACT="kotlin-compiler-${KOTLIN_VERSION}.zip"
KOTLIN_URL="${KOTLIN_URL:-https://github.com/JetBrains/kotlin/releases/download/v${KOTLIN_VERSION}/${KOTLIN_ARTIFACT}}"

BC_VERSION="${BC_VERSION:-1.87}"
BC_ARTIFACT="bcprov-jdk18on-${BC_VERSION}.jar"
BC_URL="https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/${BC_VERSION}/${BC_ARTIFACT}"
BC_SHA256="${BC_SHA256:-12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa}"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# Scratch lives under $HOME because that is the only path this machine's Docker daemon allows as a
# bind mount; CI may point it at the workspace instead.
cache="${POCKPASS_KOTLIN_CACHE:-$HOME/.cache/pockpass-kotlin}"
run="$cache/run"

sha256_of() { sha256sum "$1" | cut -d' ' -f1; }

# D38: committed evidence names no machine. Every path this script echoes goes through display_path,
# which rewrites the personal home directory as the literal text ${HOME}/... so that a receipt copied
# into the repository cannot carry a username or a concrete checkout path. The paths used to do the work
# are untouched; only what is printed.
display_path() {
  local path="$1"
  if [ -n "${HOME:-}" ] && [ "${path#"$HOME"/}" != "$path" ]; then
    printf '%s\n' "\${HOME}/${path#"$HOME"/}"
  else
    printf '%s\n' "$path"
  fi
}

# The Kotlin compiler checksum has one source of truth: the file in the repository. Maven Central
# publishes no .sha256 for the Kotlin artifacts (only .sha1), which is why the release checksum is
# vendored rather than fetched.
kotlin_sha_file="$repo_root/android/crypto-core/tools/${KOTLIN_ARTIFACT}.sha256"
test -f "$kotlin_sha_file" || { echo "FAIL   missing $kotlin_sha_file" >&2; exit 1; }
KOTLIN_SHA256="$(cut -d' ' -f1 <"$kotlin_sha_file")"

mkdir -p "$cache/tools" "$cache/lib" "$run"

# --- Kotlin compiler ---------------------------------------------------------
if [ -x "$cache/kotlinc/bin/kotlinc" ]; then
  echo "kotlinc cached $(display_path "$cache/kotlinc/bin/kotlinc")"
else
  if [ -f "$cache/tools/$KOTLIN_ARTIFACT" ] && [ "$(sha256_of "$cache/tools/$KOTLIN_ARTIFACT")" = "$KOTLIN_SHA256" ]; then
    echo "kotlinc zip cached $(display_path "$cache/tools/$KOTLIN_ARTIFACT"), sha256 matches the vendored checksum"
  else
    echo "kotlinc fetching $KOTLIN_URL"
    curl -fsSL --retry 3 -o "$cache/tools/$KOTLIN_ARTIFACT" "$KOTLIN_URL"
    if [ "$(sha256_of "$cache/tools/$KOTLIN_ARTIFACT")" != "$KOTLIN_SHA256" ]; then
      echo "FAIL   downloaded $KOTLIN_ARTIFACT sha256 does not match $KOTLIN_SHA256" >&2
      exit 1
    fi
    echo "kotlinc verified against $kotlin_sha_file"
  fi
  command -v unzip >/dev/null || { echo "FAIL   unzip is required to unpack the Kotlin compiler" >&2; exit 1; }
  rm -rf "$cache/kotlinc"
  unzip -q "$cache/tools/$KOTLIN_ARTIFACT" -d "$cache"
  test -x "$cache/kotlinc/bin/kotlinc"
fi

# --- Bouncy Castle -----------------------------------------------------------
if [ -f "$cache/lib/$BC_ARTIFACT" ] && [ "$(sha256_of "$cache/lib/$BC_ARTIFACT")" = "$BC_SHA256" ]; then
  echo "jar    cached $(display_path "$cache/lib/$BC_ARTIFACT")"
else
  echo "jar    fetching $BC_URL"
  curl -fsSL --retry 3 -o "$cache/lib/$BC_ARTIFACT" "$BC_URL"
  curl -fsSL --retry 3 -o "$cache/lib/$BC_ARTIFACT.sha256" "$BC_URL.sha256"
  published="$(cut -d' ' -f1 <"$cache/lib/$BC_ARTIFACT.sha256")"
  if [ "$published" != "$BC_SHA256" ]; then
    echo "FAIL   Maven Central publishes sha256 $published for $BC_ARTIFACT, expected $BC_SHA256" >&2
    exit 1
  fi
  if [ "$(sha256_of "$cache/lib/$BC_ARTIFACT")" != "$BC_SHA256" ]; then
    echo "FAIL   downloaded jar sha256 does not match the pin" >&2
    exit 1
  fi
  echo "jar    verified against the pin and against Maven Central's own checksum"
fi
jar_sha="$(sha256_of "$cache/lib/$BC_ARTIFACT")"
test "$jar_sha" = "$BC_SHA256"

# --- sources and case files --------------------------------------------------
# The harness reads the case files through the repository layout, so the scratch copy mirrors it.
rm -rf "$run"
mkdir -p "$run/android/crypto-core" "$run/docs/vectors/jvm"
rsync -a --delete --exclude scripts --exclude out "$repo_root/android/crypto-core/" "$run/android/crypto-core/"
# The pinned code point table is part of the grammar, not an optional input: Origin.kt refuses to
# canonicalise an xn-- label before it has been loaded (DECISIONS D33), so it travels with the case
# files, and VerifyVectors reports how many ranges it read.
mkdir -p "$run/docs/vectors"
cp "$repo_root/docs/vectors/unicode-label-classes.tsv" "$run/docs/vectors/unicode-label-classes.tsv"
mkdir -p "$run/docs/vectors/jvm"
cp "$repo_root/docs/vectors/jvm/hpke-cases.tsv" "$run/docs/vectors/jvm/hpke-cases.tsv"

# --- the case file is a generated artifact, so prove it is current ------------------------------
# The same rule the doc gates apply to docs/vectors/vectors.json and docs/vectors/origins.json:
# regenerate it in the pinned image and fail if the committed copy moved. A disagreement between
# gen-kotlin-cases.mjs and the committed corpora is caught here, rather than turning into a vector row
# the Kotlin core cannot pass.
NODE_IMAGE="${NODE_IMAGE:-node:22.23.4@sha256:7702d8aa4d5910871692af4480eb3ba86f23047a6417a44d857d06c95d060d3f}"
node_run="$cache/node-run"
rm -rf "$node_run"
mkdir -p "$node_run/docs/vectors"
for f in origins.json vectors.json cross-impl.json cross-impl-bc.json gen-kotlin-cases.mjs; do
  cp "$repo_root/docs/vectors/$f" "$node_run/docs/vectors/$f"
done
echo "gen    $(display_path "$node_run")"
docker run --rm -v "$node_run:/work" -w /work "$NODE_IMAGE" node docs/vectors/gen-kotlin-cases.mjs
diff -u "$repo_root/android/crypto-core/testdata/vectors.tsv" "$node_run/android/crypto-core/testdata/vectors.tsv" \
  || { echo "FAIL   android/crypto-core/testdata/vectors.tsv is not what gen-kotlin-cases.mjs generates from the committed corpora" >&2; exit 1; }
echo "gen    committed case file matches the regenerated copy"

rc=0
docker run --rm \
  -v "$cache:/work" -w /work/run \
  "$JDK_IMAGE" sh -c "
    set -e
    /work/kotlinc/bin/kotlinc -nowarn -jvm-target 21 \
      -cp /work/lib/$BC_ARTIFACT \
      -d /work/run/out/kotlin-vectors.jar \
      android/crypto-core/src/pockpass/crypto/*.kt android/crypto-core/src/pockpass/vectors/*.kt
    java -cp out/kotlin-vectors.jar:/work/lib/$BC_ARTIFACT:/work/kotlinc/lib/kotlin-stdlib.jar \
      pockpass.vectors.VerifyVectors .
  " || rc=$?

exit "$rc"
