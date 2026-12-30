#!/usr/bin/env bash
# Run the relay smoke groups against a freshly started container per group (§12.2).
#
# A new container per group is required because the §5.6 rate limits are per-IP sliding
# windows (10 POST /session and 5 WS /connect per minute) and the whole suite would
# otherwise trip its own limits. The relay is started on 127.0.0.1 only, with a fake
# extension id and token that exist for this test run and nothing else.
#
# Usage: docs/smoke/run-smoke.sh [image]   (default $DOCKER_IMAGE, else
# pockpass-relay:phase1-smoke, which is what `docker build -t pockpass-relay:phase1-smoke relay/`
# produces). CI passes the image tag it just built.
set -u

IMAGE="${1:-${DOCKER_IMAGE:-pockpass-relay:phase1-smoke}}"
NAME=pockpass-smoke
PORT=18080
BASE="http://127.0.0.1:${PORT}"
EXT_ID=abcdefghijklmnopabcdefghijklmnop
EXT_TOKEN=smoke-test-token-0123456789abcdef0123
SMOKE_GROUPS=(http upgrade phone-first handshake e2e phone-race auth-fail tls tls-unnamed timeouts limits)
HERE="$(cd "$(dirname "$0")" && pwd)"

failed=()

# In this suite the client runs on the host and reaches the relay through a published port, so the
# peer address the relay sees on the wire is the bridge gateway. D37 makes that address the whole
# question: a peer that asserts X-Forwarded-Proto counts as a TLS sidecar only if the operator named
# it, so the tls group names the one peer it actually has, read from Docker rather than hard-coded.
GATEWAY=$(docker network inspect bridge --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}')

start_relay() {
  # The tls group needs the deployment posture of §5.1.1: REQUIRE_TLS_HEADER=true, plus the named
  # sidecar that posture now requires (D37). Without a named proxy the same header is refused, which
  # is what the go tests assert; this group asserts the posture where the proxy is named.
  # The timeouts group needs the §5.3.1 tunable rows at their minimum, and the liveness
  # write at its minimum so that row C can show the relay still writing to a waiting peer.
  local extra=()
  if [ "$1" = tls-unnamed ]; then extra=(-e REQUIRE_TLS_HEADER=true); fi
  if [ "$1" = tls ]; then
    if [ -z "$GATEWAY" ]; then
      echo "SMOKE FAIL tls(container): the bridge gateway address could not be read" >&2
      return 1
    fi
    extra=(-e REQUIRE_TLS_HEADER=true -e TRUSTED_PROXIES="$GATEWAY")
  fi
  if [ "$1" = timeouts ]; then
    extra=(-e RELAY_KEEPALIVE_SECONDS=5 -e PHONE_SEND_TIMEOUT_SECONDS=5 -e ACK_TIMEOUT_SECONDS=5)
  fi
  docker rm -f "$NAME" >/dev/null 2>&1
  docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:8080" \
    -e POCKPASS_EXT_ID="$EXT_ID" \
    -e POCKPASS_EXT_TOKEN="$EXT_TOKEN" \
    -e LOG_LEVEL=info \
    ${extra+"${extra[@]}"} \
    "$IMAGE" >/dev/null || return 1
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    curl -fsS "$BASE/health" >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  echo "relay container did not become healthy" >&2
  return 1
}

for group in "${SMOKE_GROUPS[@]}"; do
  start_relay "$group" || { failed+=("$group(container)"); continue; }
  out=$(node "$HERE/relay-smoke.mjs" --group "$group" --base "$BASE" \
    --ext-id "$EXT_ID" --ext-token "$EXT_TOKEN" 2>&1)
  # The status has to be read from the assignment itself. `${PIPESTATUS[0]}` here was dead: the
  # assignment is not a pipeline, and the `echo` on the next line reset it to 0.
  group_rc=$?
  echo "$out"
  if [ "$group_rc" -ne 0 ] || ! printf '%s\n' "$out" | grep -q "^SMOKE PASS $group\$"; then
    failed+=("$group")
  fi
done

# §5.3.1 rule 1 and DECISIONS D31: the removed read-idle deadline must make the relay
# refuse to start rather than be quietly ignored, because a compose file or .env that
# still carries it would otherwise advertise a knob that does nothing. This container is
# expected to exit non-zero, so it cannot go through start_relay.
docker rm -f "$NAME" >/dev/null 2>&1
startup_out=$(timeout 60 docker run --rm --name "$NAME-rejected" \
  -e POCKPASS_EXT_ID="$EXT_ID" \
  -e POCKPASS_EXT_TOKEN="$EXT_TOKEN" \
  -e IDLE_TIMEOUT_SECONDS=45 \
  "$IMAGE" 2>&1)
startup_rc=$?
if [ "$startup_rc" -ne 0 ] && printf '%s\n' "$startup_out" | grep -q "IDLE_TIMEOUT_SECONDS"; then
  echo "SMOKE PASS startup-rejection (exit $startup_rc)"
else
  failed+=("startup-rejection")
  echo "SMOKE FAIL startup-rejection (exit $startup_rc)"
  printf '%s\n' "$startup_out" | tail -3
fi

docker rm -f "$NAME" >/dev/null 2>&1
echo
if [ ${#failed[@]} -eq 0 ]; then
  echo "SMOKE PASS all ${#SMOKE_GROUPS[@]} groups + startup-rejection"
  exit 0
fi
echo "SMOKE FAIL groups: ${failed[*]}"
exit 1
