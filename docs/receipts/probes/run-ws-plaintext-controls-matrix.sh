#!/usr/bin/env bash
# Run the three control corpora through the plaintext sweep and state the verdict.
#
# Row 1 carries planted leaks and must FAIL, which is what makes a clean live result mean something.
# Row 2 is protocol traffic only and must PASS, with the harness account name reported as a note.
# Row 3 has a clean wire but an account name, a session id and a login origin written into a log the
# relay itself wrote; PROTOCOL.md 5.7 governs that stream, so it must FAIL.
#
# Row 1 additionally names one failure about a pairing payload carrying a credential, and rows 2 and 3
# must not name it: that is the control proving the bearer-payload rule of PROTOCOL.md 4.8 fires.
#
# Scratch dir is positional and must already hold the ctl-* files that
# docs/receipts/probes/ws-plaintext-controls.py writes. Repo root defaults to this file's own root.
set -u
scratch="${1:?usage: run-ws-plaintext-controls-matrix.sh <scratch-dir> [repo-root]}"
repo="${2:-$(cd "$(dirname "$0")/../../.." && pwd)}"
self=(
  --self "$repo/docs/receipts/probes/ws-plaintext-search.py"
  --self "$repo/docs/receipts/probes/ws-plaintext-controls.py"
  --self "$repo/docs/receipts/probes/ws-byte-tap.mjs"
  --self "$repo/docs/receipts/probes/pairing-credential-probe.mjs"
  --self "$repo/docs/receipts/probes/ws-corpus-merge.py"
)
search="$repo/docs/receipts/probes/ws-plaintext-search.py"

echo "=== control 1: planted leaks on the wire and in a harness log (expected SWEEP_FAIL) ==="
python3 "$search" \
  --capture "$scratch/ctl-capture-leak.jsonl" --log "$scratch/ctl-log-leak.txt" \
  --secrets-file "$scratch/ctl-secrets-leak.json" "${self[@]}" --label ctl-leak \
  >"$scratch/ctl-out-leak.log" 2>&1
leak_exit=$?
echo "exit=$leak_exit"

echo "=== control 2: protocol traffic only, account name in harness evidence (expected SWEEP_PASS) ==="
python3 "$search" \
  --capture "$scratch/ctl-capture-clean.jsonl" --log "$scratch/ctl-log-clean.txt" \
  --secrets-file "$scratch/ctl-secrets.json" "${self[@]}" --label ctl-clean \
  >"$scratch/ctl-out-clean.log" 2>&1
clean_exit=$?
echo "exit=$clean_exit"

echo "=== control 3: clean wire, credential-shaped values in a relay-written log (expected SWEEP_FAIL) ==="
python3 "$search" \
  --capture "$scratch/ctl-capture-clean.jsonl" --log "$scratch/ctl-log-clean.txt" \
  --relay-log "$scratch/ctl-log-relaynamed.txt" \
  --secrets-file "$scratch/ctl-secrets.json" "${self[@]}" --label ctl-relayname \
  >"$scratch/ctl-out-relayname.log" 2>&1
relay_exit=$?
echo "exit=$relay_exit"

payload_rule_leak=0
if grep -q "appeared in a pairing payload" "$scratch/ctl-out-leak.log"; then
  payload_rule_leak=1
fi
payload_rule_clean=0
if grep -q "appeared in a pairing payload" "$scratch/ctl-out-clean.log" "$scratch/ctl-out-relayname.log"; then
  payload_rule_clean=1
fi
echo "payload rule evidence: leak_log_names_it=$payload_rule_leak other_rows_name_it=$payload_rule_clean"

echo "=== control matrix verdict ==="
if [ "$leak_exit" -eq 1 ] && [ "$clean_exit" -eq 0 ] && [ "$relay_exit" -eq 1 ] \
  && [ "$payload_rule_leak" -eq 1 ] && [ "$payload_rule_clean" -eq 0 ]; then
  echo "CONTROLS_OK leak_detected=1 clean_corpus_pass=1 relay_log_rule_enforced=1 bearer_payload_rule=1"
  exit 0
fi
echo "CONTROLS_INVALID leak_exit=$leak_exit clean_exit=$clean_exit relay_log_exit=$relay_exit bearer_payload_rule_leak=$payload_rule_leak bearer_payload_rule_other_rows=$payload_rule_clean"
exit 1
