#!/usr/bin/env bash
# Re-fetches the two published documents the punycode gates of PROTOCOL.md 7.4 rule 5 are derived
# from, and checks each against the digest those gates pin. Read-only GETs; nothing that is
# downloaded is executed.
#
#   node docs/vectors/check-punycode.mjs
#   node docs/vectors/rfc3492-errata.mjs --source docs/receipts/punycode/rfc3492-errata.html --check
#
# Both files are committed, so CI re-derives the fixtures offline; this script exists to prove the
# digests still describe what upstream publishes, and to re-fetch without network trust when they do
# not. A digest mismatch here means upstream moved: that is a human decision (DECISIONS.md D29), not
# something to paper over by re-pinning.
set -euo pipefail

out="$(cd "$(dirname "$0")" && pwd)/punycode"
mkdir -p "$out"

fetch() { # name url sha256
  local name="$1" url="$2" want="$3"
  # Downloaded to a scratch name and only moved into place when the digest matches, so an upstream
  # change cannot overwrite a committed source that the gates pin.
  curl -sSL --fail -o "$out/$name.new" "$url"
  local got
  got="$(sha256sum "$out/$name.new" | cut -d' ' -f1)"
  if [[ "$got" == "$want" ]]; then
    mv "$out/$name.new" "$out/$name"
    echo "MATCH    $name  $got  ($(stat -c %s "$out/$name") bytes)"
  else
    echo "MISMATCH $name  got $got  pinned $want  url $url  (left $name as it was, new content kept for inspection)"
    return 1
  fi
}

fetch rfc3492.txt \
  https://www.rfc-editor.org/rfc/rfc3492.txt \
  d1848b1b4f01e20708a64f42394e5f4b840141935bed7f09ad7baeb6693b8772
fetch rfc3492-errata.html \
  'https://www.rfc-editor.org/errata_search.php?rfc=3492&rec=50' \
  80ad44ca9f3ef4cd089cec3d809dca0b013ede8d1aa42c0f429cbc95a28545a7

echo PUNYCODE_SOURCES_OK
