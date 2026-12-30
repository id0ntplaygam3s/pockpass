#!/usr/bin/env bash
#
# JVM half of the cross-implementation HPKE gate.
#
#   docs/vectors/gen-cross-impl.mjs          Node hpke-js reference -> hpke-cases.tsv
#   this script                              Bouncy Castle recomputes every case
#   docs/vectors/verify-cross-impl.mjs       byte-for-byte comparison of the two
#
# Everything runs inside a digest-pinned JDK image; the only network access is the
# Bouncy Castle jar download below, which is verified against the pinned sha256 and
# against the checksum Maven Central publishes for it. The harness itself opens no
# sockets and writes one JSON file.
#
# Usage:
#   bash docs/vectors/jvm/run-hpke-interop.sh            # regenerate docs/vectors/cross-impl-bc.json
#   POCKPASS_JVM_SCRATCH=/tmp/pj bash docs/vectors/jvm/run-hpke-interop.sh
#
set -euo pipefail

# Pinned 2026-11-30; both older than two weeks. Bump deliberately, never implicitly.
JDK_IMAGE="${JDK_IMAGE:-eclipse-temurin:21.0.5_11-jdk@sha256:d59ca4960a17035592a5c928343ba56862ea6067929da4e776d7a0f4ec26aa44}"
BC_VERSION="${BC_VERSION:-1.87}"
BC_ARTIFACT="bcprov-jdk18on-${BC_VERSION}.jar"
BC_URL="https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/${BC_VERSION}/${BC_ARTIFACT}"
BC_SHA256="${BC_SHA256:-12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa}"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# Scratch lives under $HOME because that is the only path this machine's Docker
# daemon allows as a bind mount; CI may point it at the workspace instead.
scratch="${POCKPASS_JVM_SCRATCH:-$HOME/.cache/pockpass-jvm}"

sha256_of() {
  sha256sum "$1" | cut -d' ' -f1
}

# Every path this script prints is printed in portable form: ${HOME}/... rather than the resolved
# absolute path. This output is committed as a receipt, and an expanded $HOME would bake one
# machine's username into the repository's evidence (D38). The work itself uses the resolved path.
portable() {
  case "$1" in
    "$HOME"/*) printf %s "\${HOME}${1#"$HOME"}" ;;
    *) printf %s "$1" ;;
  esac
}
mkdir -p "$scratch/lib"

if [ -f "$scratch/lib/$BC_ARTIFACT" ] && [ "$(sha256_of "$scratch/lib/$BC_ARTIFACT")" = "$BC_SHA256" ]; then
  echo "jar    cached $(portable "$scratch")/lib/$BC_ARTIFACT"
else
  echo "jar    fetching $BC_URL"
  curl -fsSL --retry 3 -o "$scratch/lib/$BC_ARTIFACT" "$BC_URL"
  curl -fsSL --retry 3 -o "$scratch/lib/$BC_ARTIFACT.sha256" "$BC_URL.sha256"
  published="$(cut -d' ' -f1 <"$scratch/lib/$BC_ARTIFACT.sha256")"
  if [ "$published" != "$BC_SHA256" ]; then
    echo "FAIL   Maven Central publishes sha256 $published for $BC_ARTIFACT, expected $BC_SHA256" >&2
    exit 1
  fi
  if [ "$(sha256_of "$scratch/lib/$BC_ARTIFACT")" != "$BC_SHA256" ]; then
    echo "FAIL   downloaded jar sha256 does not match the pin" >&2
    exit 1
  fi
  echo "jar    verified against the pin and against Maven Central's own checksum"
fi
jar_sha="$(sha256_of "$scratch/lib/$BC_ARTIFACT")"
test "$jar_sha" = "$BC_SHA256"

cp "$repo_root/docs/vectors/jvm/HpkeInterop.java" "$scratch/HpkeInterop.java"
cp "$repo_root/docs/vectors/jvm/hpke-cases.tsv" "$scratch/hpke-cases.tsv"

rc=0
docker run --rm \
  -v "$scratch:/work" -w /work \
  "$JDK_IMAGE" sh -c "
    set -e
    javac -Xlint:all -cp lib/$BC_ARTIFACT -d out HpkeInterop.java
    java -cp out:lib/$BC_ARTIFACT \
      -DbcJar=lib/$BC_ARTIFACT -DbcJarSha256=$jar_sha \
      HpkeInterop hpke-cases.tsv cross-impl-bc.json
  " || rc=$?

if [ -f "$scratch/cross-impl-bc.json" ]; then
  if [ "$rc" = 0 ]; then
    cp "$scratch/cross-impl-bc.json" "$repo_root/docs/vectors/cross-impl-bc.json"
    echo "wrote  docs/vectors/cross-impl-bc.json ($(wc -c <"$repo_root/docs/vectors/cross-impl-bc.json") bytes)"
  else
    # A container that failed can still leave a file behind - and if an earlier run left one, this
    # harness used to copy that stale artifact into the repository and then exit non-zero, putting a
    # green-looking JSON next to a red run.
    echo "FAIL   container exited $rc; the stale cross-impl-bc.json in $(portable "$scratch") was not copied" >&2
  fi
else
  echo "FAIL   harness produced no cross-impl-bc.json" >&2
  # `rc=${rc:-1}` was dead code: rc was already 0 from the line above, so this printed FAIL and
  # then exited 0. CI runs this harness directly (ci.yml cross-impl job), so the hole was CI's too.
  rc=1
fi

exit "$rc"
