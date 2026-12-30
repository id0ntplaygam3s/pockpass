#!/usr/bin/env bash
# Re-fetches the three published documents the RFC 9180 Appendix A gates are derived from, and checks
# each against the digest the gates pin. Read-only GETs; nothing that is downloaded is executed.
#
#   node docs/vectors/rfc9180-rfc-text.mjs --source docs/receipts/rfc9180/rfc9180.txt
#   node docs/vectors/rfc9180-errata.mjs   --source docs/receipts/rfc9180/rfc9180-errata.html
#   node docs/vectors/rfc9180-extract.mjs  --source docs/receipts/rfc9180/test-vectors.json
#
# Two of the three files are committed (the RFC text and the errata record) so CI re-derives without
# network. The CFRG vector set is 5.9 MB and is gitignored; a digest mismatch here means upstream has
# moved, which is a human decision, not something to paper over by re-pinning.
set -euo pipefail

out="$(cd "$(dirname "$0")" && pwd)/rfc9180"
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

fetch rfc9180.txt \
  https://www.rfc-editor.org/rfc/rfc9180.txt \
  f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6
fetch rfc9180-errata.html \
  'https://www.rfc-editor.org/errata_search.php?rfc=9180&rec=50' \
  b4676f828846f5683c8a3a31e1a58f480fe63a0b83572f20e43cfac40888251c
fetch test-vectors.json \
  https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json \
  61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6

echo RFC9180_SOURCES_OK
