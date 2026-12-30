#!/usr/bin/env bash
# Why the same smoke suite is red against one local relay image and green against another.
#
# What was observed. `docs/smoke/run-smoke.sh` with no argument uses the mutable local tag
# `pockpass-relay:phase1-smoke`. Run 5 measured that run at the tip of this branch: 10 of 11
# groups passed and `tls-unnamed` failed 4 checks, while every committed smoke receipt on this
# branch (docs/receipts/task9-12, task9-26, task9-36, task9-78-1..5) recorded that group as
# green. Building the image from the tree and passing the tag in made all 11 groups and
# startup-rejection pass. No relay file, no compose file and no smoke file changed between the
# green receipts and this tip, so the difference is in the artifact, not in the source.
#
# What this probe measures, per image tag, without editing anything:
#   1. the container's own identity: Created timestamp, image id, RootFS layer count;
#   2. a fingerprint of the relay binary inside the image;
#   3. the tls-unnamed group executed exactly as docs/smoke/run-smoke.sh starts it
#      (REQUIRE_TLS_HEADER=true, no TRUSTED_PROXIES, one container per group), with the group's
#      own exit status and its FAIL lines;
#   4. the plain-HTTP control in the same container, which every version refuses, to show the
#      difference is about a forwarded-proto assertion and not about TLS being off.
#
# The two credentials the relay needs are read out of docs/smoke/run-smoke.sh rather than
# copied here: a second literal copy of a test credential in the tree is exactly what the
# committed-secrets gate exists to catch (D45), and a probe that duplicates a constant can drift
# from the harness it is supposed to mirror.
#
# Nothing is written to the repository and no gate is edited. Each container is removed.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
NAME=pockpass-probe-stale
PORT=18181
BASE="http://127.0.0.1:${PORT}"

read_const() {
  sed -n "s/^$1=\\(.*\\)\$/\\1/p" "$ROOT/docs/smoke/run-smoke.sh" | head -1
}
EXT_ID="$(read_const EXT_ID)"
EXT_TOKEN="$(read_const EXT_TOKEN)"
if [ -z "$EXT_ID" ] || [ -z "$EXT_TOKEN" ]; then
  echo "probe aborted: the smoke harness constants could not be read" >&2
  exit 2
fi

TAGS="${TAGS:-pockpass-relay:phase1-smoke pockpass-relay:smoke pockpass-relay:phase2-smoke pockpass-relay:run5ci}"

echo "# relay-image staleness probe, started $(date -u +%FT%TZ)"
echo "commit measured: $(cd "$ROOT" && git rev-parse --short HEAD) on $(cd "$ROOT" && git rev-parse --abbrev-ref HEAD)"
echo "tags probed: $TAGS"
echo

for tag in $TAGS; do
  echo "===== $tag"
  if ! docker image inspect "$tag" >/dev/null 2>&1; then
    echo "absent locally"
    echo
    continue
  fi
  docker image inspect --format 'created={{.Created}} id={{.Id}}' "$tag" | head -1
  echo "layers=$(docker image inspect --format '{{len .RootFS.Layers}}' "$tag")"
  echo -n "binary sha256: "
  docker run --rm --entrypoint sha256sum "$tag" /usr/local/bin/pockpass-relay 2>&1 | head -1
  echo "-- start with the tls-unnamed posture (REQUIRE_TLS_HEADER=true, TRUSTED_PROXIES unset)"
  docker rm -f "$NAME" >/dev/null 2>&1
  docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:8080" \
    -e POCKPASS_EXT_ID="$EXT_ID" -e POCKPASS_EXT_TOKEN="$EXT_TOKEN" \
    -e LOG_LEVEL=info -e REQUIRE_TLS_HEADER=true "$tag" >/dev/null || {
    echo "container did not start"
    continue
  }
  healthy=no
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if curl -fsS "$BASE/health" >/dev/null 2>&1; then healthy=yes; break; fi
    sleep 0.5
  done
  echo "healthy=$healthy"
  sid1=$(printf '%032x' $((RANDOM * RANDOM + 7)))
  sid2=$(printf '%032x' $((RANDOM * RANDOM + 13)))
  echo -n "control, plain HTTP with no forwarded header: "
  curl -s -o /tmp/probe_body_$$ -w 'status %{http_code} ' \
    -X POST "$BASE/session" -H "Origin: chrome-extension://$EXT_ID" -H "X-Ext-Token: $EXT_TOKEN" \
    -H 'Content-Type: application/json' -H "X-Forwarded-For: 203.0.113.9" \
    -d "{\"session_id\":\"$sid1\",\"ttl\":60}"
  head -c 120 /tmp/probe_body_$$ 2>/dev/null; echo
  rm -f /tmp/probe_body_$$
  echo -n "assertion, X-Forwarded-Proto: https with no proxy named: "
  curl -s -o /tmp/probe_body2_$$ -w 'status %{http_code} ' \
    -X POST "$BASE/session" -H "Origin: chrome-extension://$EXT_ID" -H "X-Ext-Token: $EXT_TOKEN" \
    -H 'Content-Type: application/json' -H 'X-Forwarded-Proto: https' -H "X-Forwarded-For: 203.0.113.9" \
    -d "{\"session_id\":\"$sid2\",\"ttl\":60}"
  head -c 120 /tmp/probe_body2_$$ 2>/dev/null; echo
  rm -f /tmp/probe_body2_$$
  echo "-- the group as the harness runs it"
  out=$(node "$ROOT/docs/smoke/relay-smoke.mjs" --group tls-unnamed --base "$BASE" \
    --ext-id "$EXT_ID" --ext-token "$EXT_TOKEN" 2>&1)
  rc=$?
  printf '%s\n' "$out" | grep -E '^(FAIL|SMOKE (PASS|FAIL))' | sed 's/^/   /'
  echo "group exit=$rc"
  docker rm -f "$NAME" >/dev/null 2>&1
  echo
done

docker rm -f "$NAME" >/dev/null 2>&1

# Second half: date the artifacts. A Go build with -trimpath and a digest-pinned
# toolchain is reproducible, so building relay/ from a chosen commit produces a binary
# whose sha256 identifies which commit that artifact came from. Comparing those hashes
# to the hashes printed above says, for each local tag, which commit its binary was
# built from, and that is the measurement that separates "the source changed" from
# "the artifact is old". BUILD_COMMITS is empty by default; pass the commits to date.
if [ -n "${BUILD_COMMITS:-}" ]; then
  echo "# building relay/ from chosen commits"
  tmp=$(mktemp -d)
  for sha in $BUILD_COMMITS; do
    ( cd "$ROOT" && git archive "$sha" relay ) | tar -x -C "$tmp" 2>/dev/null || {
      echo "$sha: could not export relay/"
      continue
    }
    created=$(cd "$ROOT" && git log -1 --format='%cI' "$sha")
    echo "===== $(cd "$ROOT" && git rev-parse --short "$sha") committed $created"
    if docker build -q -t "pockpass-probe-img:$(cd "$ROOT" && git rev-parse --short "$sha")" \
        "$tmp/relay" >/dev/null 2>&1; then
      echo -n "binary sha256: "
      docker run --rm --entrypoint sha256sum \
        "pockpass-probe-img:$(cd "$ROOT" && git rev-parse --short "$sha")" \
        /usr/local/bin/pockpass-relay 2>&1 | head -1
      echo -n "tls-unnamed posture, X-Forwarded-Proto https with no proxy named: "
      docker rm -f "$NAME" >/dev/null 2>&1
      docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:8080" \
        -e POCKPASS_EXT_ID="$EXT_ID" -e POCKPASS_EXT_TOKEN="$EXT_TOKEN" \
        -e LOG_LEVEL=info -e REQUIRE_TLS_HEADER=true \
        "pockpass-probe-img:$(cd "$ROOT" && git rev-parse --short "$sha")" >/dev/null 2>&1
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        curl -fsS "$BASE/health" >/dev/null 2>&1 && break
        sleep 0.5
      done
      sid=$(printf '%032x' $((RANDOM * RANDOM + 21)))
      curl -s -o /tmp/probe_body3_$$ -w 'status %{http_code} ' \
        -X POST "$BASE/session" -H "Origin: chrome-extension://$EXT_ID" -H "X-Ext-Token: $EXT_TOKEN" \
        -H 'Content-Type: application/json' -H 'X-Forwarded-Proto: https' -H "X-Forwarded-For: 203.0.113.9" \
        -d "{\"session_id\":\"$sid\",\"ttl\":60}"
      head -c 90 /tmp/probe_body3_$$ 2>/dev/null; echo
      rm -f /tmp/probe_body3_$$
      docker rm -f "$NAME" >/dev/null 2>&1
    else
      echo "docker build failed for $sha"
    fi
    rm -rf "${tmp:?}"/*
  done
  rm -rf "${tmp:?}"
  for sha in $BUILD_COMMITS; do
    docker rmi "pockpass-probe-img:$(cd "$ROOT" && git rev-parse --short "$sha")" >/dev/null 2>&1
  done
  echo
fi

echo "# probe finished $(date -u +%FT%TZ)"
