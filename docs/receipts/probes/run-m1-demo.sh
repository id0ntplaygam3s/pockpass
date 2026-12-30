#!/usr/bin/env bash
# Documented command shape for the M1 end-to-end demo (M1 8: "the demonstration can be
# repeated from documented commands").
#
# What this file deliberately does not contain: a browser path, a personal home directory,
# a checkout path, or any credential literal. The browser comes from POCKPASS_CHROME; the
# relay token is read from the environment variable of the running relay container, or
# generated fresh into a shell variable, and every scratch artefact lives under
# ${TMPDIR:-/tmp}. A committed harness that carried the token would contradict PROTOCOL.md
# 6.5 (the token is provisioned for the deployment) and would trip docs/receipts/check-
# committed-secrets.py.
#
# Prerequisites, each refused with a message rather than a stack trace:
#   - node 22 or newer
#   - POCKPASS_CHROME pointing at a Chromium build that supports --remote-debugging-port
#   - docker, and a published port 8080 nothing else is holding
#   - python3, and a free login-page port (M1_LOGIN_PORT, default 8099)
#   - the repository's own relay/, vendor/, go.mod and go.sum (mounted read-only)
#
# Usage: run it by hand from the repository root, with your own browser path in the
# environment:
#   POCKPASS_CHROME=<path to chromium> bash docs/receipts/probes/run-m1-demo.sh
# Optional: M1_RELAY_CONTAINER (default pockpass-relay-m1),
#           M1_RELAY_IMAGE (default the pinned golang image digest the relay harness uses),
#           M1_RELAY_URL (default http://127.0.0.1:8080),
#           M1_EXT_ID (default extension/EXTENSION_ID: the id the unpacked extension reports,
#                      which is the Origin the relay pins; see the relay section below),
#           M1_SCRATCH_DIR (default ${TMPDIR:-/tmp}/pockpass-m1-demo-<stamp>).

set -uo pipefail

# probes -> receipts -> docs -> repository root: the script finds its own tree instead of
# being told one, so it carries no checkout path.
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$HERE/../../.." && pwd)"
cd "$ROOT" || exit 1

container="${M1_RELAY_CONTAINER:-pockpass-relay-m1}"
# The same pinned image the Go harness uses (docs/receipts/run-go-gates.sh:19).
image_repo='golang:1.25.14-bookworm'
image_digest='sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437'
image="${M1_RELAY_IMAGE:-$image_repo@$image_digest}"
relay_url="${M1_RELAY_URL:-http://127.0.0.1:8080}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
scratch="${M1_SCRATCH_DIR:-${TMPDIR:-/tmp}/pockpass-m1-demo-$stamp}"

fail() { echo "M1 DEMO REFUSED: $1" >&2; exit 1; }

node_major="$(node --version 2>/dev/null | sed 's/^v//' | cut -d. -f1)"
[ -n "$node_major" ] && [ "$node_major" -ge 22 ] || fail "node 22 or newer is required"
[ -n "${POCKPASS_CHROME:-}" ] || fail "POCKPASS_CHROME must point at a Chromium build"
[ -x "$POCKPASS_CHROME" ] || fail "POCKPASS_CHROME is not executable"
command -v docker >/dev/null 2>&1 || fail "docker is required"
command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required (it serves the login page)"
[ -f demo/run-demo.mjs ] || fail "demo/run-demo.mjs is missing"
mkdir -p "$scratch" || fail "cannot create the scratch directory"

# The relay is the pinned Go image compiling the current source at container start: relay/,
# vendor/, go.mod and go.sum are mounted read-only and the command is `go run .`, so the
# binary that answers is built from the commit this checkout is at.
#
# An existing container is reused, and the demo speaks the token that container was started
# with (the relay refuses any other). A fresh container is started with the extension's own
# id and the throwaway token the smoke harness carries.
#
# The id matters: the relay pins exactly one Origin, `chrome-extension://<POCKPASS_EXT_ID>`
# (relay/config.go:110, refused at relay/server.go:164), and the unpacked extension this demo
# drives reports the id its own manifest key derives to - extension/EXTENSION_ID, re-derived by
# extension/scripts/gen-ext-id.mjs --check. docs/smoke/run-smoke.sh's EXT_ID is a placeholder
# that exists to prove the Origin gate refuses a wrong id, so pairing it with the real extension
# makes the relay answer 401 origin_rejected and the demo stop at step 7 with
# "qr text: empty base64url". That is the failure run 6 recorded in
# docs/receipts/run6-2026-12-02-demo-ci-image.md section 4; it is refused here instead.
src="$ROOT/docs/smoke/run-smoke.sh"
id_file="$ROOT/extension/EXTENSION_ID"
expected_ext_id="${M1_EXT_ID:-}"
if [ -z "$expected_ext_id" ]; then
  [ -f "$id_file" ] || fail "extension/EXTENSION_ID is missing and M1_EXT_ID was not set"
  expected_ext_id="$(tr -d ' \t\r\n' < "$id_file")"
fi
[ "${#expected_ext_id}" -eq 32 ] \
  || fail "extension id must be 32 characters, got ${#expected_ext_id}"
case "$expected_ext_id" in
  *[!a-z]*) fail "extension id must be Chrome letters a-p, got a character outside that range" ;;
esac

if docker inspect "$container" >/dev/null 2>&1; then
  env_fmt='{{range .Config.Env}}{{println .}}{{end}}'
  env_lines="$(docker inspect "$container" --format "$env_fmt")"
  token="$(printf '%s\n' "$env_lines" | sed -n 's/^POCKPASS_EXT_TOKEN=//p')"
  [ -n "$token" ] || fail "container $container carries no POCKPASS_EXT_TOKEN"
  ext_id="$(printf '%s\n' "$env_lines" | sed -n 's/^POCKPASS_EXT_ID=//p')"
  [ -n "$ext_id" ] || fail "container $container carries no POCKPASS_EXT_ID"
  [ "$ext_id" = "$expected_ext_id" ] \
    || fail "container $container pins Origin chrome-extension://$ext_id but the unpacked extension reports $expected_ext_id; the relay refuses every other Origin (PROTOCOL.md 5.2), so start it with the extension's own id or set M1_EXT_ID"
else
  [ -f "$src" ] || fail "$src is missing; the relay needs a 32-char extension token"
  ext_id="$expected_ext_id"
  token="$(sed -n 's/^EXT_TOKEN=//p' "$src")"
  [ -n "$token" ] || fail "could not read EXT_TOKEN from $src"
  docker run -d --name "$container" \
    -p 127.0.0.1:8080:8080 \
    -e POCKPASS_EXT_ID="$ext_id" \
    -e POCKPASS_EXT_TOKEN="$token" \
    -e LISTEN_ADDR=0.0.0.0:8080 \
    -e REQUIRE_TLS_HEADER=false \
    -e LOG_LEVEL=debug \
    -e GOTOOLCHAIN=local \
    -v "$ROOT/relay:/work:ro" \
    -v "$ROOT/vendor:/vendor:ro" \
    -v "$ROOT/go.mod:/go.mod:ro" \
    -v "$ROOT/go.sum:/go.sum:ro" \
    "$image" bash -c 'cd /work && CGO_ENABLED=0 GOFLAGS=-mod=vendor go run .' >/dev/null \
    || fail "could not start the relay container"
fi

# A restart gives the run a clean session store, a clean rate-limit window and a log that
# contains only this demo: the log-is-clean assertion is only meaningful if it is.
docker restart "$container" >/dev/null 2>&1 || docker start "$container" >/dev/null 2>&1 \
  || fail "could not restart the relay container"
ready=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if curl -s --max-time 2 "$relay_url/health" >/dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
[ "$ready" = 1 ] || fail "relay did not report /health within 20 s"

# The demo starts its own login-page server on this port. A server left behind by an
# interrupted run would make this one fail at step 2, so a busy port is refused with a reason
# rather than surfacing later as an unexplained "fetch failed".
login_port="${M1_LOGIN_PORT:-8099}"
if curl -s --max-time 2 "http://127.0.0.1:${login_port}/" >/dev/null 2>&1; then
  fail "port ${login_port} is busy: stop the stale login-page server or set M1_LOGIN_PORT"
fi

export POCKPASS_CHROME M1_RELAY_URL="$relay_url" M1_EXT_TOKEN="$token"
export M1_RELAY_CONTAINER="$container" M1_SCRATCH_DIR="$scratch" M1_LOGIN_PORT="$login_port"
export M1_LOG="$scratch/demo-$stamp.log"

node demo/run-demo.mjs 2>&1 | tee "$scratch/demo-$stamp.stdout"
rc="${PIPESTATUS[0]}"
echo "demo exit=$rc"
echo "relay log copy: $M1_LOG"
echo "relay container: $container (image pinned by digest)"
exit "$rc"
