#!/usr/bin/env node
/**
 * Byte-level TCP tap in front of the relay, for the WebSocket plaintext sweep
 * (docs/receipts/probes/ws-plaintext-search.py, Phase 2 item "search WebSocket message and
 * log plaintext across plaintext, base64, hex and URL-encoded forms").
 *
 * Why a tap and not an endpoint hook: the claim being measured is about what is on the wire,
 * so it is measured on the bytes both endpoints actually put on it. The extension's socket,
 * the phone stand-in's socket and the demo's raw-upgrade probes all reach the relay through
 * this listener, because the harness reads its relay URL from the environment and the sweep
 * runs point that URL at the tap instead of at the relay. Every byte is forwarded unchanged;
 * the tap only copies.
 *
 * What the capture file holds, and why it is not committed: it contains the HTTP upgrade
 * requests, which carry the provisioned relay token in the X-Ext-Token header (PROTOCOL.md
 * 6.5), and the pairing URL query, which carries a session id. A committed capture would
 * therefore be a committed credential, which is exactly what docs/receipts/check-committed-
 * secrets.py exists to catch. The capture stays in scratch; the sweep commits digests only.
 *
 * Required environment:
 *   TAP_LISTEN_PORT   port the tap listens on (loopback only)
 *   TAP_UPSTREAM_PORT port of the relay being tapped
 *   TAP_CAPTURE       path to write the JSONL capture to
 * Optional: TAP_LISTEN_HOST (default 127.0.0.1), TAP_LABEL (default "tap").
 *
 * The tap names no host, no checkout and no credential.
 */

import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';

const listenHost = process.env.TAP_LISTEN_HOST || '127.0.0.1';
const listenPort = Number(process.env.TAP_LISTEN_PORT || 0);
const upstreamPort = Number(process.env.TAP_UPSTREAM_PORT || 0);
const capturePath = process.env.TAP_CAPTURE || '';
const label = process.env.TAP_LABEL || 'tap';

const refuse = (message) => {
  console.error(`TAP REFUSED: ${message}`);
  process.exit(1);
};

if (!Number.isInteger(listenPort) || listenPort < 1) refuse('TAP_LISTEN_PORT is required');
if (!Number.isInteger(upstreamPort) || upstreamPort < 1) refuse('TAP_UPSTREAM_PORT is required');
if (!capturePath) refuse('TAP_CAPTURE is required (a scratch path, never a repository path)');
if (listenHost !== '127.0.0.1' && listenHost !== 'localhost') refuse('the tap listens on loopback only');
if (!capturePath.startsWith('/') && !capturePath.startsWith('~')) refuse('TAP_CAPTURE must be an absolute path');
if (capturePath.includes('/docs/receipts/')) refuse('TAP_CAPTURE must not point inside the repository');

fs.mkdirSync(path.dirname(capturePath), { recursive: true });
const out = fs.openSync(capturePath, 'a');

const writeRecord = (record) => {
  fs.writeSync(out, `${JSON.stringify(record)}\n`);
};

const stamp = () => new Date().toISOString();

let connections = 0;
let bytesToRelay = 0;
let bytesFromRelay = 0;
let truncations = 0;

const server = net.createServer((client) => {
  connections += 1;
  const conn = `${label}-${String(connections).padStart(3, '0')}`;
  const upstream = net.connect(upstreamPort, listenHost);
  writeRecord({ conn, dir: 'open', t: stamp(), client: `${client.remoteAddress}:${client.remotePort}` });

  const forward = (dir, chunk) => {
    if (chunk.length === 0) return;
    if (dir === 'c2s') bytesToRelay += chunk.length;
    else bytesFromRelay += chunk.length;
    writeRecord({ conn, dir, t: stamp(), hex: chunk.toString('hex') });
  };

  client.on('data', (chunk) => {
    forward('c2s', chunk);
    if (!upstream.write(chunk)) {
      client.pause();
      upstream.once('drain', () => client.resume());
    }
  });
  upstream.on('data', (chunk) => {
    forward('s2c', chunk);
    if (!client.write(chunk)) {
      upstream.pause();
      client.once('drain', () => upstream.resume());
    }
  });
  const closeBoth = (dir, why) => {
    writeRecord({ conn, dir, t: stamp(), note: why });
    client.destroy();
    upstream.destroy();
  };
  client.on('end', () => {
    writeRecord({ conn, dir: 'c2s-end', t: stamp() });
    upstream.end();
  });
  upstream.on('end', () => {
    writeRecord({ conn, dir: 's2c-end', t: stamp() });
    client.end();
  });
  client.on('error', (err) => {
    truncations += 1;
    closeBoth('c2s-error', String(err && err.code ? err.code : err));
  });
  upstream.on('error', (err) => {
    truncations += 1;
    closeBoth('s2c-error', String(err && err.code ? err.code : err));
  });
});

server.listen(listenPort, listenHost, () => {
  console.error(`${label} listening on ${listenHost}:${listenPort} -> 127.0.0.1:${upstreamPort}`);
});

const report = () => {
  writeRecord({ dir: 'summary', t: stamp(), connections, bytesToRelay, bytesFromRelay, truncations });
  console.error(
    `${label} summary: connections=${connections} bytes_client_to_relay=${bytesToRelay} ` +
      `bytes_relay_to_client=${bytesFromRelay} errors=${truncations}`,
  );
  try {
    fs.closeSync(out);
  } catch {
    /* already closed */
  }
};

process.on('SIGTERM', () => {
  report();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1500).unref();
});
process.on('SIGINT', () => {
  report();
  process.exit(0);
});
