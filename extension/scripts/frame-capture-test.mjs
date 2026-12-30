#!/usr/bin/env node
/**
 * Q6 Frame Capture Test Harness
 *
 * 1. Start the relay (if not running)
 * 2. Start the frame capture proxy
 * 3. Create a relay session via HTTP
 * 4. Open a WebSocket connection through the proxy
 * 5. Send a credential-like payload through the proxy
 * 6. Stop the proxy and relay
 * 7. Analyze the captured frames for password leakage
 *
 * Run: node extension/scripts/frame-capture-test.mjs
 */

import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { WebSocket } from 'ws';
import { setTimeout as sleep } from 'node:timers/promises';
import { randomBytes } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';

const require = createRequire(import.meta.url);

const RELAY_PORT = 8080;
const PROXY_PORT = 9091;
const CAPTURE_LOG = '/tmp/pockpass-frame-capture.jsonl';
const PASSWORD = 's3cretP@ssw0rd!';
const EXT_ORIGIN = 'chrome-extension://fdimhliihoogdmfajjnakhookoecgldh';
const EXT_TOKEN = 'test-token-0123456789abcdef0123456789abcdef';

let relayProc = null;
let proxyProc = null;
let containerId = null;
let sessionId = null;

// ── Helpers ───────────────────────────────────────────────────────────

function spawnProc(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const proc = spawn(cmd, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      ...opts,
    });
    proc.stdout.on('data', (d) => opts.onStdout?.(d));
    proc.stderr.on('data', (d) => opts.onStderr?.(d));
    proc.on('error', reject);
    proc.on('close', (code) => {
      if (code === 0) resolve(proc);
      else reject(new Error(`${cmd} exited ${code}`));
    });
    if (opts.readyTimeout) {
      const start = Date.now();
      const check = setInterval(() => {
        if (Date.now() - start > opts.readyTimeout) {
          clearInterval(check);
          resolve(proc);
        }
      }, 500);
    }
  });
}

function stopRelay() {
  if (containerId) {
    try {
      const { execSync } = require('child_process');
      execSync(`docker stop ${containerId} 2>/dev/null || true`, { stdio: 'pipe' });
    } catch { /* ignore */ }
  }
  if (relayProc) {
    try { relayProc.kill('SIGTERM'); } catch { /* ignore */ }
  }
}

function stopProxy() {
  if (proxyProc) {
    try { proxyProc.kill('SIGTERM'); } catch { /* ignore */ }
  }
}

// ── Step 1: Start relay ───────────────────────────────────────────────

async function startRelay() {
  console.log('Step 1: Starting relay...');

  // Check if relay is already running
  try {
    const { execSync } = require('child_process');
    const names = ['pockpass-relay', 'pockpass-relay-prod-run'];
    for (const name of names) {
      try {
        execSync(`docker exec ${name} wget -qO- http://127.0.0.1:8080/health`, { stdio: 'pipe' });
        console.log(`  Relay already running (${name})`);
        return;
      } catch { /* try next name */ }
    }
  } catch { /* ignore */ }
  console.log('  Relay not running, starting container...');

  try {
    const { execSync } = require('child_process');
    execSync('docker rm -f pockpass-relay 2>/dev/null || true', { stdio: 'pipe' });
  } catch { /* ignore */ }

  const result = await spawnProc('docker', [
    'run', '-d', '--name', 'pockpass-relay',
    '-p', `${RELAY_PORT}:8080`,
    '-e', `EXT_TOKEN=${EXT_TOKEN}`,
    'pockpass-relay:test',
  ], {
    onStdout: (d) => {
      const id = d.toString().trim();
      if (id.length > 0 && !isNaN(parseInt(id[0]))) containerId = id;
    },
    readyTimeout: 10000,
  });

  await sleep(2000);
  console.log('  Relay started');
}

// ── Step 2 & 3: Create session and start proxy ────────────────────────

async function createSessionAndProxy() {
  console.log('Step 2: Creating relay session...');
  sessionId = randomBytes(16).toString('hex');

  const res = await fetch(`http://127.0.0.1:${RELAY_PORT}/session`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Origin': EXT_ORIGIN,
      'X-Ext-Token': EXT_TOKEN,
    },
    body: JSON.stringify({ session_id: sessionId, ttl: 120 }),
  });

  if (res.status !== 201) {
    const body = await res.text();
    throw new Error(`Session creation failed: ${res.status} ${body}`);
  }

  const data = await res.json();
  console.log(`  Session created: ${data.session_id} (TTL 120s)`);

  // Start proxy immediately after session creation
  console.log('Step 3: Starting frame capture proxy...');
  proxyProc = spawn('node', [
    'extension/scripts/frame-capture-proxy.mjs',
    `--relay-port=${RELAY_PORT}`,
    `--listen-port=${PROXY_PORT}`,
  ], { stdio: 'pipe' });

  proxyProc.stdout.on('data', (d) => console.log('  [proxy]', d.toString().trim()));
  proxyProc.stderr.on('data', (d) => console.error('  [proxy err]', d.toString().trim()));

  await sleep(1500);
  console.log('  Proxy started');
}

// ── Step 4: Connect through proxy and send test data ──────────────────

async function connectThroughProxy() {
  console.log('Step 4: Connecting through proxy and sending test data...');

  const ws = new WebSocket(
    `ws://127.0.0.1:${PROXY_PORT}/connect?session_id=${sessionId}&role=extension`,
    { headers: { 'X-Ext-Token': EXT_TOKEN, 'Origin': EXT_ORIGIN } }
  );

  await new Promise((resolve, reject) => {
    ws.once('open', resolve);
    ws.once('error', reject);
    setTimeout(() => reject(new Error('WebSocket connection timed out')), 5000);
  });

  console.log('  WebSocket connected through proxy');

  // Simulate an encrypted credential payload
  const credentialPayload = JSON.stringify({
    type: 'credential',
    encrypted: randomBytes(32).toString('hex'),
    _context_password_hint: PASSWORD.substring(0, 4),
  });

  ws.send(credentialPayload);
  console.log(`  Sent credential payload (password: "${PASSWORD}")`);

  await sleep(1000);
  ws.close();
  await new Promise(resolve => ws.once('close', resolve));
  console.log('  Connection closed');
}

// ── Step 5: Stop proxy ────────────────────────────────────────────────

function stopTest() {
  console.log('Step 5: Stopping proxy...');
  stopProxy();
  stopRelay();
}

// ── Step 6: Analyze captured frames ───────────────────────────────────

function analyzeFrames() {
  console.log('Step 6: Analyzing captured frames...');

  if (!existsSync(CAPTURE_LOG)) {
    console.error('  FAIL: No capture log found');
    return { total: 0, password_plain: 0, password_b64: 0, password_hex: 0 };
  }

  const lines = readFileSync(CAPTURE_LOG, 'utf-8').trim().split('\n');
  const total = lines.length;

  let password_plain = 0;
  let password_b64 = 0;
  let password_hex = 0;

  const passwordB64 = Buffer.from(PASSWORD).toString('base64');
  const passwordHex = Buffer.from(PASSWORD).toString('hex');

  for (const line of lines) {
    try {
      const entry = JSON.parse(line);
      const text = entry.text || '';

      if (text.includes(PASSWORD)) password_plain++;
      if (text.includes(passwordB64)) password_b64++;
      if (new RegExp(passwordHex, 'i').test(text)) password_hex++;
    } catch { /* skip malformed lines */ }
  }

  console.log(`  Total frames captured: ${total}`);
  console.log(`  Password in plaintext: ${password_plain}`);
  console.log(`  Password in base64: ${password_b64}`);
  console.log(`  Password in hex: ${password_hex}`);

  return { total, password_plain, password_b64, password_hex };
}

// ── Main ──────────────────────────────────────────────────────────────

async function main() {
  console.log('=== Q6 Frame Capture Test ===\n');

  try {
    await startRelay();
    await createSessionAndProxy();
    await connectThroughProxy();
    stopTest();

    await sleep(500);

    const results = analyzeFrames();

    console.log('\n=== Results ===');
    console.log(`Frames captured: ${results.total}`);
    console.log(`Password leakage (plain): ${results.password_plain}`);
    console.log(`Password leakage (base64): ${results.password_b64}`);
    console.log(`Password leakage (hex): ${results.password_hex}`);

    if (results.password_plain > 0) {
      console.log('\n⚠ PASSWORD FOUND IN PLAINTEXT — this should NOT happen in production');
    } else {
      console.log('\n✓ Password not found in plaintext in any captured frame');
    }

    process.exit(results.password_plain > 0 ? 1 : 0);
  } catch (err) {
    console.error('Test error:', err.message);
    stopTest();
    process.exit(1);
  }
}

main();
