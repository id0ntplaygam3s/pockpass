#!/usr/bin/env node
/**
 * TCP/WebSocket proxy for frame capture (Q6).
 *
 * Sits between client and relay. Records every WebSocket frame with direction
 * and timestamp. Writes a JSONL log to the path given by CAPTURE_LOG (default:
 * /tmp/pockpass-frame-capture.jsonl).
 *
 * Usage:
 *   node extension/scripts/frame-capture-proxy.mjs --relay-port 8080 --listen-port 9091
 *
 * The proxy uses the `ws` library (bundled with the extension) for both sides
 * of the WebSocket connection, so frame parsing is handled correctly.
 *
 * Each log line:
 *   {"ts":"ISO","dir":"C→R|R→C","len":N,"text":"...","binary":false}
 */

import { WebSocketServer, WebSocket } from 'ws';

const args = process.argv.slice(2);
const relayPort = parseInt(args.find(a => a.startsWith('--relay-port='))?.split('=')[1] || '8080', 10);
const listenPort = parseInt(args.find(a => a.startsWith('--listen-port='))?.split('=')[1] || '9091', 10);
const captureLog = process.env.CAPTURE_LOG || '/tmp/pockpass-frame-capture.jsonl';

const fs = await import('node:fs');
const { appendFileSync } = fs;

/** Write a frame capture entry. */
function logFrame(dir, data, isBinary) {
  const entry = {
    ts: new Date().toISOString(),
    dir,
    len: Buffer.isBuffer(data) ? data.byteLength : Buffer.byteLength(data),
    binary: isBinary,
  };
  if (!isBinary && Buffer.byteLength(data) < 4096) {
    try { entry.text = typeof data === 'string' ? data : data.toString('utf-8'); }
    catch { entry.text = '<non-utf8>'; }
  }
  appendFileSync(captureLog, JSON.stringify(entry) + '\n');
}

/**
 * Proxy a single client connection.
 *
 * The client connects via raw TCP (ws library handles the WebSocket upgrade).
 * We create a second WebSocket to the relay and forward frames bidirectionally.
 */
function proxyConnection(clientWs, req) {
  // Forward the client's Origin header to the relay
  const origin = req.headers['origin'] || 'chrome-extension://fdimhliihoogdmfajjnakhookoecgldh';
  const token = req.headers['x-ext-token'] || 'test-token-0123456789abcdef0123456789abcdef';
  const relayUrl = `ws://127.0.0.1:${relayPort}${req.url}`;
  const relayWs = new WebSocket(relayUrl, {
    headers: { 'X-Ext-Token': token, 'Origin': origin },
  });

  let relayReady = false;

  relayWs.once('open', () => { relayReady = true; });

  // Client → Relay
  clientWs.on('message', (data, isBinary) => {
    logFrame('C→R', data, isBinary);
    if (relayReady && relayWs.readyState === WebSocket.OPEN) {
      relayWs.send(data, { binary: isBinary });
    }
  });

  // Relay → Client
  relayWs.on('message', (data, isBinary) => {
    if (relayWs.readyState === WebSocket.OPEN && clientWs.readyState === WebSocket.OPEN) {
      logFrame('R→C', data, isBinary);
      clientWs.send(data, { binary: isBinary });
    }
  });

  relayWs.on('close', (code, reason) => {
    if (clientWs.readyState === WebSocket.OPEN) clientWs.close(code, reason);
  });

  clientWs.on('close', () => {
    if (relayReady) relayWs.close(1000);
  });

  relayWs.on('error', (err) => {
    console.error('Relay WS error:', err.message);
    if (clientWs.readyState === WebSocket.OPEN) clientWs.close(1011, 'relay error');
  });

  clientWs.on('error', (err) => {
    console.error('Client WS error:', err.message);
    if (relayReady) relayWs.close(1011, 'client error');
  });
}

const wss = new WebSocketServer({ port: listenPort });
console.log(`Frame capture proxy listening on port ${listenPort} → relay:127.0.0.1:${relayPort}`);
console.log(`Capture log: ${captureLog}`);

wss.on('connection', proxyConnection);

process.on('SIGINT', () => {
  wss.close();
  process.exit(0);
});
