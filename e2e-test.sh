#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo "=== Pockpass E2E Test: Extension ↔ Android via Relay ==="

# Kill any existing simulator
pkill -f 'e2e-extension-sim.mjs' 2>/dev/null || true
sleep 1

# Clear QR file and logcat
rm -f /tmp/pockpass-qr.txt /tmp/pockpass-session.json
adb logcat -c 2>/dev/null || true

# Start the extension simulator in background
echo ""
echo "Starting extension simulator..."
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON e2e-extension-sim.mjs &
SIM_PID=$!

# Wait for QR text to be generated
for i in $(seq 1 30); do
  if [ -f /tmp/pockpass-qr.txt ]; then
    break
  fi
  sleep 0.5
done

if [ ! -f /tmp/pockpass-qr.txt ]; then
  echo "FAIL: QR text not generated within 15 seconds"
  kill $SIM_PID 2>/dev/null || true
  exit 1
fi

QR_TEXT=$(cat /tmp/pockpass-qr.txt)
echo "QR text: $QR_TEXT"

# Force-stop and launch Android app with QR text
echo ""
echo "Launching Android app with QR text..."
adb shell am force-stop com.pockpass.android 2>/dev/null || true
sleep 1
adb shell am start -n com.pockpass.android/.MainActivity --es test_qr_text "$QR_TEXT" 2>&1

# Wait for pairing to complete (max 30 seconds)
echo ""
echo "Waiting for pairing to complete..."
for i in $(seq 1 60); do
  # Check for ack_verify in logcat
  if adb logcat -d pockpass-a1:* *:S 2>&1 | grep -q "ack_verify.*ok"; then
    echo ""
    echo "=== E2E TEST PASSED ==="
    echo "Android → Extension: credential encrypted, relayed, decrypted, ack verified"
    kill $SIM_PID 2>/dev/null || true
    exit 0
  fi
  # Check for pairing failure
  if adb logcat -d pockpass-a1:* *:S 2>&1 | grep -q "pairing.*fail"; then
    echo ""
    echo "=== E2E TEST FAILED: Android pairing failed ==="
    echo "Last 20 logcat lines:"
    adb logcat -d pockpass-a1:* *:S 2>&1 | tail -20
    kill $SIM_PID 2>/dev/null || true
    exit 1
  fi
  sleep 0.5
done

echo ""
echo "=== E2E TEST FAILED: Timeout waiting for ack ==="
echo "Last 30 logcat lines:"
adb logcat -d pockpass-a1:* *:S 2>&1 | tail -30
kill $SIM_PID 2>/dev/null || true
exit 1
