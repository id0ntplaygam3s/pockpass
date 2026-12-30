#!/usr/bin/env bash
# Verify that every image digest this repository pins actually is what the registry
# reports for the human-readable tag, and record the registry's own version annotations.
#
# `docker buildx imagetools inspect` reads the registry manifest without downloading any
# layer, so this is a read-only lookup: nothing is pulled, built or pushed.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$HERE/provenance"
RAW="$OUT_DIR/imagetools.txt"
VERDICTS="$OUT_DIR/image-digest-verdicts.txt"

refs=(
  "golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437"
  "node:22.23.4@sha256:7702d8aa4d5910871692af4480eb3ba86f23047a6417a44d857d06c95d060d3f"
  "alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"
  "tailscale/tailscale:v1.104.7@sha256:72c1e19e0aedca96b8533bbb0b4368564410ff20b17e53b804eb6c1f04a31be4"
  "eclipse-temurin:21.0.5_11-jdk@sha256:d59ca4960a17035592a5c928343ba56862ea6067929da4e776d7a0f4ec26aa44"
)

: > "$RAW"
: > "$VERDICTS"

for ref in "${refs[@]}"; do
  tag="${ref%@sha256:*}"
  pinned="${ref##*@}"
  block=$(mktemp)
  {
    echo "================================================================"
    echo "checked: $ref"
    echo "checked-at: $(date -u '+%Y-%m-%d %H:%M:%SZ')"
  } >> "$RAW"
  if docker buildx imagetools inspect "$tag" > "$block" 2>&1; then
    cat "$block" >> "$RAW"
    reported=$(grep -m1 '^Digest:' "$block" | awk '{print $2}')
    if [ "$reported" = "$pinned" ]; then
      echo "DIGEST_MATCH     $tag  ->  $pinned" | tee -a "$VERDICTS"
    else
      echo "DIGEST_MISMATCH  $tag  pinned=$pinned  registry_reports=${reported:-none}" | tee -a "$VERDICTS"
    fi
  else
    cat "$block" >> "$RAW"
    echo "INSPECT-FAILED   $tag  (registry lookup failed: UNVERIFIED)" | tee -a "$VERDICTS"
  fi
  rm -f "$block"
done

echo "== registry-carried version annotations"
python3 - "$RAW" <<'PY'
import re, sys
raw = open(sys.argv[1]).read()
cur = None
seen = set()
for line in raw.splitlines():
    if line.startswith("checked: "):
        cur = line[len("checked: "):].split("@")[0]
    m = re.search(r'org\.opencontainers\.image\.(created|version)\s*:\s*(\S+)', line)
    if m and cur and (cur, m.group(1)) not in seen:
        seen.add((cur, m.group(1)))
        print(f"  {cur:40} {m.group(1)}={m.group(2)}")
PY
