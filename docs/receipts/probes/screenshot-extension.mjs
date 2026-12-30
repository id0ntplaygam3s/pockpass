#!/usr/bin/env node
/**
 * Visual probe for the extension popup and the Relay Settings page (run 14).
 *
 * It opens the real MV3 popup inside a real Chromium (the same harness the extension gates use:
 * `--load-extension` plus a CDP port), presses the controls a person would press, and writes one PNG per
 * state together with the facts read out of the DOM beside each shot: `body[data-phase]`, which section is
 * on screen, the timer notes, and the worker's own status line. A screenshot is therefore never taken on
 * the probe's own guess about what state the popup was in - the state and the picture come from one
 * evaluation of the same page.
 *
 * The pairing is a real one over a real relay: the popup starts it, this probe joins the same session as
 * role=phone, seals a throwaway credential with the frozen suite, and sends the 560-byte frame. The popup
 * opens the credential, reports the paired page's fields, writes the page, and acks; this probe opens that
 * ack with the 4.7 exporter key and reads the outcome byte the phone would read. So the states below are
 * integration states, not DOM mock-ups. What a probe cannot show is a phone: nothing here is a device test,
 * and the offer it photographs is the offer the worker arms when a credential arrives.
 *
 * Chrome is not pinned (POCKPASS_CHROME) and the relay is not pinned (RUN14_RELAY_URL). The login page is
 * served by this probe on loopback. The extension tree Chrome loads is the test build produced by
 * `extension/scripts/build-test-extension.mjs`, because the shipped manifest asks the user for the loopback
 * hosts at runtime and `chrome.permissions.request` needs a real gesture an automated harness cannot give
 * (see `extension/scripts/browser-harness.mjs`). The production tree is not modified, and no screenshot is
 * written inside the repository.
 *
 * Tab shape: Chromium's first tab is navigated to the popup page, and a second tab carrying the login page
 * is created before that navigation, because creating a target makes it the window's active tab while
 * navigating an existing tab does not. That is what makes `chrome.tabs.query({active: true, currentWindow:
 * true})` inside the popup answer with the login page, which is the tab the pairing is for.
 *
 * Required environment:
 *   POCKPASS_CHROME   Chromium binary (as everywhere else in this repository)
 *   RUN14_OUT_DIR     scratch directory for the PNGs and the staged tree, outside the repository
 *   RUN14_RELAY_URL   a running relay, e.g. http://127.0.0.1:<port>
 *   RUN14_RELAY_TOKEN the token that relay was started with (32+ chars)
 *
 * Run (a relay on loopback first, then):
 *   RUN14_OUT_DIR=<scratch> RUN14_RELAY_URL=http://127.0.0.1:<port> \
 *   RUN14_RELAY_TOKEN=<token> POCKPASS_CHROME=<chrome> \
 *     node docs/receipts/probes/screenshot-extension.mjs
 *
 * stdout prints state names, byte counts and 12-hex sha256 prefixes only: no absolute paths, no token, no
 * credential value, no session id (docs/receipts/check-no-machine-paths.py, D38).
 */

import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const OUT = process.env.RUN14_OUT_DIR ? path.resolve(process.env.RUN14_OUT_DIR) : '';
const RELAY = (process.env.RUN14_RELAY_URL || '').replace(/\/$/, '');
const TOKEN = process.env.RUN14_RELAY_TOKEN || '';

const refuse = (message) => {
  process.stderr.write(`EXT_VISUAL_REFUSED: ${message}\n`);
  process.exit(1);
};
const say = (...parts) => process.stdout.write(`${parts.join(' ')}\n`);
const fp = (value) => createHash('sha256').update(value).digest('hex').slice(0, 12);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

if (!OUT) refuse('RUN14_OUT_DIR is required (a scratch directory outside the repository)');
if (OUT.startsWith(ROOT)) refuse('RUN14_OUT_DIR must not be inside the repository');
if (!RELAY) refuse('RUN14_RELAY_URL is required');
if (TOKEN.length < 32) refuse('RUN14_RELAY_TOKEN must be the provisioned value, 32 characters or more');
fs.mkdirSync(OUT, { recursive: true });

// ---------------------------------------------------------------- extension staging

const STAGE_DIR = path.join(OUT, 'ext-stage');
const staged = spawnSync(process.execPath, [path.join(ROOT, 'extension/scripts/build-test-extension.mjs'), '--out', STAGE_DIR], { encoding: 'utf8' });
if (staged.status !== 0) refuse(`test extension staging failed: ${String(staged.stderr).split('\n')[0]}`);
say('stage:', String(staged.stdout).trim().split('\n').map((line) => line.replace(/dir=\S+/, 'dir=<scratch>')).join(' | '));
process.env.POCKPASS_EXTENSION_DIR = STAGE_DIR;

const { EXPECTED_EXTENSION_ID: EXT_ID } = await import(path.join(ROOT, 'extension/protocol/ext-id.js'));
const extUrl = (file) => `chrome-extension://${EXT_ID}/${file}`;

// ---------------------------------------------------------------- login page

const LOGIN_PORT = 8443;
const LOGIN_URL = `http://127.0.0.1:${LOGIN_PORT}/login.html`;
const LOGIN_ORIGIN = `http://127.0.0.1:${LOGIN_PORT}`;

const loginServer = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  res.end(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Pockpass visual probe login</title>
<style>body{font:15px/1.5 system-ui;max-width:34rem;margin:2rem auto;padding:0 1rem}
label{display:block;margin:0.9rem 0 0.3rem;font-weight:600}input{width:100%;padding:0.5rem}
button{margin-top:1.2rem;padding:0.55rem 1rem}</style></head>
<body><h1>Sign in</h1><p>A throwaway page this probe serves on loopback, with the shape a real login form
has: one account field and one secret field.</p>
<form id="login" method="post">
  <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" />
  <label for="password">password</label><input id="password" name="password" type="password" autocomplete="current-password" />
  <button id="signin" type="submit">Sign in</button>
</form></body></html>`);
});
await new Promise((resolve) => loginServer.listen(LOGIN_PORT, '127.0.0.1', resolve));

// ---------------------------------------------------------------- browser and CDP sessions

const harness = await import(path.join(ROOT, 'extension/scripts/browser-harness.mjs'));
const { launchChrome, waitForCdp, freeCdpPort, DEFAULT_CDP_PORT, Cdp } = harness;
harness.chromeBinary(); // fail fast and legibly when no browser is configured
const cdpPort = await freeCdpPort(DEFAULT_CDP_PORT);

/**
 * Chrome leaves its child processes behind when it is killed outright, and a stray browser sitting next to
 * this probe is what made its screenshot route stop answering: the run that started clean captured eight
 * states, and the runs that started on top of a previous run's leftovers captured none. So the reaper looks
 * for a Chromium process whose command line names this probe's own profile directory and kills those, and
 * nothing wider than that.
 */
const reapStrayChrome = () => {
  // Two conditions, both required. The process's own executable name must be a Chromium one, so a shell
  // whose command line merely mentions a browser is never touched (an earlier version of this reaper killed
  // the shell that had launched the probe). And the command line must name this probe's own output directory,
  // which is where its profile lives and where nothing else in this session runs a browser.
  const reaped = [];
  for (const entry of fs.readdirSync('/proc', { withFileTypes: true })) {
    if (!entry.isDirectory() || !/^\d+$/.test(entry.name)) continue;
    const pid = Number(entry.name);
    if (!Number.isFinite(pid) || pid === process.pid) continue;
    let cmdline = '';
    try {
      cmdline = fs.readFileSync(path.join('/proc', pid, 'cmdline'), 'utf8');
    } catch {
      continue;
    }
    let comm = '';
    try {
      comm = fs.readFileSync(path.join('/proc', pid, 'comm'), 'utf8').trim();
    } catch {
      continue;
    }
    if (!comm.startsWith('chrome') || !cmdline.includes(OUT)) continue;
    try {
      process.kill(pid, 'SIGKILL');
      reaped.push(pid);
    } catch {
      /* already gone */
    }
  }
  return reaped;
};

const stopBrowser = async () => {
  try {
    launched.proc.kill('SIGKILL');
  } catch {
    /* already gone */
  }
  await sleep(700);
  const reaped = reapStrayChrome();
  if (reaped.length > 0) say('browser cleanup', `stray chromium processes reaped=${reaped.length}`);
};

const preReaped = reapStrayChrome();
if (preReaped.length > 0) say('before launch', `stray chromium processes reaped=${preReaped.length}`);

const launched = launchChrome({
  userDataDir: path.join(OUT, 'chrome-profile'),
  url: 'about:blank',
  cdpPort,
  extraArgs: ['--window-size=420,1000'],
});
await waitForCdp(cdpPort, 45_000);

const cdp = new Cdp(cdpPort);
await cdp.connect();

/** A tab is addressed through the flattened session `openTab` attaches: one route for reading the page and
 * for photographing it. See the note above `measurePage` for why it is not the tab's own page-level socket. */

/** The PNG's own IHDR dimensions: the honest size of a screenshot is the one the bytes carry. */
const pngDimensions = (png) => {
  if (png.length < 24 || png.readUInt32BE(0) !== 0x89504e47) return { width: 0, height: 0 };
  return { width: png.readUInt32BE(16), height: png.readUInt32BE(20) };
};


const evalIn = (page, expression, timeoutMs = 30_000) => cdp.evaluate(expression, page.sessionId, timeoutMs);

const waitEval = async (page, expression, timeoutMs, label) => {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await evalIn(page, expression, 10_000)) return true;
    await sleep(250);
  }
  throw new Error(`the page never reached ${label} within ${timeoutMs} ms`);
};

/** The same wait, for the places where a failure has to be reported with the facts beside it. */
const waitFor = async (page, expression, timeoutMs) => {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await evalIn(page, expression, 10_000)) return true;
    await sleep(250);
  }
  return false;
};

const click = async (page, id) => {
  const ok = await evalIn(page, `(() => { const n = document.getElementById(${JSON.stringify(id)}); if (!n || n.hidden || n.disabled) return false; n.click(); return true; })()`);
  if (!ok) {
    // The refusal is printed with the control's own state beside it: "not pressable" is only useful if the
    // reading says whether the control was absent, disabled, or labelled something the page never changed.
    const why = await evalIn(page, `(() => {
      const n = document.getElementById(${JSON.stringify(id)});
      return JSON.stringify({
        page: document.location.pathname,
        phase: document.body.dataset.phase ?? '(none)',
        present: !!n,
        hidden: n ? n.hidden : null,
        disabled: n ? n.disabled === true : null,
        label: n ? (n.textContent ?? '').trim().slice(0, 60) : null,
      });
    })()`);
    throw new Error(`control ${id} is not pressable where it is shown ${why}`);
  }
};

// ---------------------------------------------------------------- screenshot bookkeeping

const written = [];
const STATE_QUERY = `(() => {
  const shown = (id) => {
    const node = document.getElementById(id);
    if (!node) return 'missing';
    const section = node.closest('section') ?? node;
    return section.hidden ? 'hidden' : 'shown';
  };
  const text = (id) => (document.getElementById(id)?.textContent ?? '').trim();
  const bar = (id) => {
    const node = document.getElementById(id);
    return node ? (node.style.width || '(unset)') : 'missing';
  };
  return {
    phase: document.body.dataset.phase ?? '(none)',
    sections: ['permission', 'idle', 'pairing', 'offer', 'closed'].map((id) => id + '=' + shown(id)).join(' '),
    origin: text('origin'),
    pairingStatus: text('pairingStatus'),
    pairingNote: text('pairingTimerNote'),
    pairingBar: bar('pairingTimerBar'),
    offerUser: text('offerUser'),
    offerNote: text('offerSecondsNote'),
    offerBar: bar('offerTimerBar'),
    offerTargets: text('offerTargets'),
    offerRefusal: text('offerRefusal'),
    credUser: text('credUser'),
    credPass: text('credPass'),
    fillState: text('fillState'),
    closedText: text('closedText'),
    error: text('error'),
  };
})()`;


/**
 * Screenshot plumbing, from what this Chromium answers. Measured across five probe runs and three isolation
 * experiments: `Page.captureScreenshot` over the flattened session that was created by `Target.attachToTarget`
 * answered every single time (19-51 ms), while the same call over the tab's own page-level WebSocket hung on
 * most attempts, and `Browser.setWindowBounds` or `Emulation.setDeviceMetricsOverride` hung and then broke
 * every later capture of that tab. So this probe captures through the flattened session, never resizes a
 * window, and never emulates a viewport: it photographs the viewport as it is, and a state taller than the
 * viewport is walked in viewport-high parts. Each PNG is reported at the dimensions its own IHDR carries, not
 * the dimensions this code asked for.
 */
const measurePage = (page) =>
  evalIn(
    page,
    'JSON.stringify({ page_h: Math.ceil(Math.max(document.body.scrollHeight, document.documentElement.scrollHeight)), page_w: Math.ceil(Math.max(document.body.scrollWidth, document.documentElement.scrollWidth)), view_h: Math.ceil(window.innerHeight), view_w: Math.ceil(window.innerWidth) })',
  ).then((text) => JSON.parse(text));

/**
 * Capture routes, in the order this Chromium was measured to answer them. `format:'png'` on the flattened
 * session answered in 0.05-1.1 s; `format:'jpeg'` hung on every attempt it was tried, as did a capture
 * issued right after `Target.activateTarget` on another tab, so neither is used. When a plain capture
 * refuses, the tab is raised with `Page.bringToFront` and the page's own facts are re-read afterwards: if
 * raising the tab changed what the page shows, that is reported beside the image rather than left hidden.
 */
const captureViewport = async (page) => {
  const routes = [];
  const attempts = [];
  const tryRoute = async (label, run) => {
    try {
      const { data } = await run();
      const png = Buffer.from(data, 'base64');
      const dims = pngDimensions(png);
      if (dims.width < 100 || dims.height < 100) throw new Error(`the image was ${dims.width}x${dims.height}`);
      routes.push(label);
      return { png, dims, routes, attempts };
    } catch (error) {
      attempts.push(`${label}: ${String(error.message).slice(0, 50)}`);
      return null;
    }
  };

  let out = await tryRoute('plain png', () => cdp.send('Page.captureScreenshot', { format: 'png' }, page.sessionId, 15_000));
  if (!out) {
    out = await tryRoute('png fromSurface false', () =>
      cdp.send('Page.captureScreenshot', { format: 'png', fromSurface: false }, page.sessionId, 15_000));
  }
  if (!out) {
    try {
      await cdp.send('Page.bringToFront', {}, page.sessionId, 10_000);
      await sleep(700);
    } catch {
      /* the raise is only an aid */
    }
    page.raisedTab = true;
    out = await tryRoute('png after Page.bringToFront', () => cdp.send('Page.captureScreenshot', { format: 'png' }, page.sessionId, 15_000));
  }
  if (!out) throw new Error(`no capture route answered (${attempts.join('; ')})`);
  return out;
};

/** A capture route that raises the tab can change what the page shows, so the facts are read a second time
 * and any difference is printed rather than hidden. */
let captureRestoreTab = null; // the pairing page, raised back after a capture that raised the popup

const reportStateDrift = async (page, before) => {
  if (!page.raisedTab) return;
  page.raisedTab = false;
  if (captureRestoreTab && captureRestoreTab !== page) {
    try {
      await cdp.send('Page.bringToFront', {}, captureRestoreTab.sessionId, 10_000);
      await sleep(600);
    } catch {
      /* the popup's own pairing state lives in the service worker, not in which tab is raised */
    }
  }
  const after = await evalIn(page, STATE_QUERY);
  const changed = Object.entries(after).filter(([key, value]) => before[key] !== undefined && String(before[key]) !== String(value));
  if (changed.length === 0) {
    say('  state after tab raise', 'unchanged');
    return;
  }
  say('  state after tab raise', changed.map(([key, value]) => `${key}=${String(value).replace(/\s+/g, ' ').slice(0, 120)}`).join(' ').slice(0, 300));
};

const writeShot = (name, png, dims, entry) => {
  fs.writeFileSync(path.join(OUT, `${name}.png`), png);
  const full = { name, bytes: png.length, sha256: fp(png), png_width: dims.width, png_height: dims.height, ...entry };
  written.push(full);
  say(`shot ${full.name}`, `bytes=${full.bytes} sha256=${full.sha256} png=${full.png_width}x${full.png_height}` +
    ` page_height=${full.page_height} viewport=${full.viewport_height} full_page=${full.full_page}` +
    `${full.scroll_y !== undefined ? ` scroll_y=${full.scroll_y}` : ''} ${full.note}`);
  return full;
};

/**
 * One state, photographed completely. A state that fits the viewport is one image; a taller state is walked in
 * viewport-high parts and reported as covered up to the lowest part captured. A part that refuses is reported
 * rather than hidden, and a state with no image at all stops the probe instead of being claimed as photographed.
 */
const shot = async (page, name, extraFacts = {}) => {
  const facts = await evalIn(page, STATE_QUERY);
  const all = { ...facts, ...extraFacts };
  const size = await measurePage(page);
  const got = [];
  const refusals = [];

  if (size.page_h <= size.view_h) {
    for (let attempt = 1; attempt <= 2 && got.length === 0; attempt += 1) {
      try {
        const { png, dims, routes, attempts } = await captureViewport(page);
        got.push(writeShot(name, png, dims, {
          page_height: size.page_h,
          viewport_height: size.view_h,
          full_page: dims.height >= size.page_h - 2,
          note: `single viewport capture via ${routes.join(', ')}` + (attempts.length > 0 ? `; refused first: ${attempts.join('; ')}` : ''),
        }));
        await reportStateDrift(page, all);
      } catch (error) {
        refusals.push(`attempt ${attempt}: ${String(error.message).slice(0, 60)}`);
        await sleep(800);
      }
    }
    if (got.length > 0) {
      for (const [key, value] of Object.entries(all)) say(`  ${key}=${String(value).replace(/\s+/g, ' ').slice(0, 220)}`);
      return { name, parts: 1, full_page: got[0].full_page, page_height: size.page_h, facts: all };
    }
  }

  await evalIn(page, "window.scrollTo(0, 0); 'ok'");
  await sleep(400);
  const stepHeight = Math.max(300, size.view_h - 60);
  let prevScroll = -1;
  for (let part = 1; part <= 6 && (part - 1) * stepHeight < size.page_h; part += 1) {
    const y = (part - 1) * stepHeight;
    // A short page clamps the scroll: asking for 853 on a 952 px page lands at 39. The position the page
    // actually ended up at is read back, so a part is labelled with the band of page it really shows and a
    // part that could not move any further ends the walk instead of adding a duplicate image.
    const scrolled = Number(await evalIn(page, `(async () => {
      window.scrollTo(0, ${y});
      await new Promise((r) => setTimeout(r, 350));
      return document.scrollingElement ? document.scrollingElement.scrollTop : Math.round(window.scrollY);
    })()`));
    await sleep(300);
    try {
      const { png, dims, routes, attempts } = await captureViewport(page);
      const entry = writeShot(`${name}-part${part}`, png, dims, {
        page_height: size.page_h,
        viewport_height: size.view_h,
        full_page: scrolled + dims.height >= size.page_h - 2,
        scroll_y: y,
        scroll_y_actual: scrolled,
        note: `part ${part} of a ${size.page_h} px page via ${routes.join(', ')}` + (attempts.length > 0 ? `; refused first: ${attempts.join('; ')}` : ''),
      });
      if (part === 1) for (const [key, value] of Object.entries(all)) say(`  ${key}=${String(value).replace(/\s+/g, ' ').slice(0, 220)}`);
      got.push(entry);
      if (entry.full_page || scrolled <= prevScroll) break;
      prevScroll = scrolled;
    } catch (error) {
      refusals.push(`part ${part} at scroll_y=${y}: ${String(error.message).slice(0, 60)}`);
      await sleep(800);
    }
  }

  if (got.length === 0) throw new Error(`${name}: every capture attempt refused (${refusals.join('; ')})`);
  if (refusals.length > 0) say(`  capture refusals for ${name}`, refusals.join(' | ').slice(0, 200));
  const covered = got.reduce((max, e) => Math.max(max, (e.scroll_y_actual ?? e.scroll_y) + e.png_height), 0);
  return { name, parts: got.length, full_page: covered >= size.page_h - 2, page_height: size.page_h, captured_to: covered, refusals, facts: all };
};

// ---------------------------------------------------------------- the phone side of one pairing

const protocol = {
  qr: await import(path.join(ROOT, 'extension/protocol/qr.js')),
  info: await import(path.join(ROOT, 'extension/protocol/info.js')),
  credential: await import(path.join(ROOT, 'extension/protocol/credential.js')),
  frames: await import(path.join(ROOT, 'extension/protocol/frames.js')),
  hpke: await import(path.join(ROOT, 'extension/protocol/hpke.js')),
  ack: await import(path.join(ROOT, 'extension/protocol/ack.js')),
};

/**
 * The relay limits connect attempts to 5 per IP per minute and counts every attempt, including one it
 * refuses (5.6). This probe makes two connects per pairing - the extension's socket, then the phone join -
 * so three pairings back to back outrun that minute, which is what an earlier run hit on its third pairing:
 * three refused phone joins, five seconds apart, all inside the same window. The fix is to wait, because
 * waiting with a `Retry-After` is what 5.6 asks a client to do. `relayConnectHeadroom` asks the live relay
 * instead of guessing: a GET on /connect with no upgrade headers still passes the rate check first, so 429
 * means this IP's minute is full and any other answer (403 for a session that does not exist) means it has
 * room. The probe also counts its own attempts and keeps a slot spare for the extension's reconnects.
 */
const CONNECT_LIMIT = 5; // 5.6, measured in relay/config.go: maxConnectsPerIP = 5, rateWindow = 1 minute
const CONNECT_HEADROOM = 1; // a slot left for connects this probe does not make itself
const CONNECT_WINDOW_MS = 60_000;
const connectStamps = [];
const connectCountInWindow = () => connectStamps.filter((t) => Date.now() - t < CONNECT_WINDOW_MS).length;
const noteConnect = (label) => {
  connectStamps.push(Date.now());
  say('connect noted', `${label} own_attempts_in_window=${connectCountInWindow()}`);
};

const relayConnectHeadroom = async () => {
  const response = await fetch(`${RELAY}/connect?session_id=${'0'.repeat(32)}&role=phone`, { method: 'GET' });
  const body = await response.text().catch(() => '');
  return { status: response.status, limited: response.status === 429, error: (body.match(/"error":"([^"]+)"/) ?? [])[1] ?? '' };
};

const pacePairing = async (label) => {
  for (let round = 1; round <= 6; round += 1) {
    const mine = connectCountInWindow();
    if (mine + 2 > CONNECT_LIMIT - CONNECT_HEADROOM) {
      const oldest = connectStamps.filter((t) => Date.now() - t < CONNECT_WINDOW_MS)[0];
      const waitMs = Math.max(1_000, oldest + CONNECT_WINDOW_MS - Date.now() + 400);
      say('connect pacing', `${label} own attempts=${mine}, waiting ${Math.round(waitMs / 1000)} s for the window to clear`);
      await sleep(waitMs);
      continue;
    }
    const head = await relayConnectHeadroom();
    noteConnect(`reachability check for ${label}`);
    if (head.limited) {
      say('connect pacing', `${label} relay says connect_rate_limited, waiting 15 s (round ${round})`);
      await sleep(15_000);
      continue;
    }
    say('connect pacing', `${label} relay has room http=${head.status} error=${head.error || '(none)'} own_attempts_in_window=${connectCountInWindow()}`);
    return;
  }
  throw new Error(`${label}: the relay kept this IP outside its 5.6 connect window`);
};

/**
 * Join the session this QR describes as role=phone and send one sealed credential: the frozen suite, the
 * frozen info string, the frozen 512-byte plaintext and 560-byte frame, with a throwaway credential chosen
 * here and never printed. Returns the socket plus the sender context, which is what the 4.7 ack key is
 * derived from on this side.
 */
const joinAsPhone = async (qrText) => {
  const payload = protocol.qr.decodePairingQrText(qrText);
  if (payload.origin !== LOGIN_ORIGIN) {
    throw new Error(`the QR carries origin ${payload.origin}, expected ${LOGIN_ORIGIN}: the popup paired for a different page`);
  }
  const username = `visual-user-${randomBytes(5).toString('hex')}`;
  const password = `visual-pass-${randomBytes(14).toString('hex')}`;
  const infoBytes = await protocol.info.buildInfo({
    sessionIdHex: payload.sessionIdHex,
    origin: payload.origin,
    expiryHex: payload.expiryUnix.toString(16).padStart(8, '0'),
  });
  const suite = protocol.hpke.createSuite();
  const ephemeral = await protocol.hpke.deriveEphemeralKeyPair(suite, randomBytes(32).toString('hex'));
  const senderCtx = await protocol.hpke.createSenderContext({
    suite,
    recipientPublicKey: Buffer.from(payload.publicKeyHex, 'hex'),
    infoBytes,
    ephemeralKeyPair: ephemeral.keyPair,
  });
  const sealed = await protocol.hpke.sealCredential(senderCtx.sender, protocol.credential.buildCredential({ username, password }));
  const frame = protocol.frames.buildCredentialFrame({ encBytes: senderCtx.encapsulationHex, ciphertextWithTag: sealed });
  const ackKey = await protocol.hpke.exportValue(senderCtx.sender, protocol.info.EXPORTER_CONTEXT, 32);

  const openPhoneSocket = async () => {
    const socket = new globalThis.WebSocket(`${RELAY.replace(/^http/, 'ws')}/connect?session_id=${payload.sessionIdHex}&role=phone`);
    const seen = [];
    const binary = [];
    socket.addEventListener('close', (event) => seen.push(`close code=${event.code} reason=${event.reason || '(none)'}`));
    socket.addEventListener('error', (event) => {
      const cause = event?.error?.message ?? event?.message ?? event?.error?.name ?? 'no reason given';
      seen.push(`socket error: ${String(cause).slice(0, 120)}`);
    });
    socket.addEventListener('message', (event) => {
      const data = event.data;
      if (typeof data === 'string') {
        seen.push(`text ${data.slice(0, 160)}`);
        return;
      }
      if (data instanceof ArrayBuffer) binary.push(Buffer.from(data));
      else if (ArrayBuffer.isView(data)) binary.push(Buffer.from(data.buffer, data.byteOffset, data.byteLength));
      else if (data instanceof Blob) data.arrayBuffer().then((buf) => binary.push(Buffer.from(buf)));
    });
    await new Promise((resolve, reject) => {
      socket.addEventListener('open', resolve);
      socket.addEventListener('error', (event) => {
        const cause = event?.error?.message ?? event?.message ?? 'no reason given';
        reject(new Error(`the phone socket could not reach the relay: ${String(cause).slice(0, 120)}`));
      });
      socket.addEventListener('close', (event) =>
        reject(new Error(`the relay dropped the phone socket before it opened: code=${event.code} reason=${event.reason || '(none)'} events=${seen.slice(0, 3).join(' | ') || '(none)'}`)));
      setTimeout(() => reject(new Error(`the phone socket did not open within 12 s: events=${seen.slice(0, 3).join(' | ') || '(none)'}`)), 12_000);
    });
    return { socket, seen, binary };
  };

  // One retry loop because this is a real network call to a real relay: a refused handshake is reported as
  // what it is, and a pairing that survives the retry is still the same pairing (same session id, same key).
  let link = null;
  let lastRefusal = '(none)';
  for (let attempt = 1; attempt <= 4 && !link; attempt += 1) {
    try {
      noteConnect(`phone join attempt ${attempt}`);
      link = await openPhoneSocket();
    } catch (error) {
      lastRefusal = String(error && error.message ? error.message : error);
      say('phone socket attempt', `${attempt} refused: ${lastRefusal.slice(0, 120)}`);
      // A refusal here is the relay's own connect limit most of the time, so the retry waits long enough
      // for a slot to come free rather than spending another slot a second later.
      await sleep(attempt === 1 ? 1500 : 16_000);
    }
  }
  if (!link) throw new Error(`the phone socket never reached the relay: ${lastRefusal}`);
  const { socket, seen, binary } = link;

  socket.send(new Uint8Array(frame));
  say('phone joined', `frame_bytes=${frame.byteLength} frame_sha256=${fp(frame)}`);
  return { binary, seen, socket, ackKey, sessionIdHex: payload.sessionIdHex, username, password };
};

/** Wait for the ack the worker seals back, then open it the way the phone would. */
const readAck = async (phone) => {
  const deadline = Date.now() + 25_000;
  while (Date.now() < deadline && phone.binary.length === 0) await sleep(150);
  if (phone.binary.length === 0) return { frames: 0 };
  const frame = phone.binary[0];
  const opened = await protocol.ack.openAck({
    frameBytes: new Uint8Array(frame),
    ackKeyBytes: phone.ackKey,
    sessionIdHex: phone.sessionIdHex,
  });
  const statusName = opened.status === protocol.ack.ACK_STATUS_SUCCESS ? 'success' : opened.status === protocol.ack.ACK_STATUS_FAILURE ? 'failure' : `status_${opened.status}`;
  say('ack opened at the phone', `frames=${phone.binary.length} frame_bytes=${frame.length} status=${statusName} error_code=${opened.errorCode}`);
  return { frames: phone.binary.length, bytes: frame.length, status: statusName, errorCode: opened.errorCode };
};

// ---------------------------------------------------------------- run


/**
 * Tab shape, and it is the part of this probe that took three measured attempts to get right. Creating a
 * target makes it the window's active tab; navigating an existing tab does not. The popup decides which page
 * to pair for by asking Chrome for the active tab of its window, so the pairing page has to be the tab
 * created last, and the popup has to travel in a tab that already existed. A popup opened in a freshly created
 * tab reads *itself* as the active tab and answers "This page is not an origin Pockpass can pair for." -
 * measured, and the reason the order below is fixed rather than incidental.
 */
const attachId = async (targetId) => {
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Runtime.enable', {}, sessionId, 20_000);
  await cdp.send('Page.enable', {}, sessionId, 20_000);
  return { targetId, sessionId };
};

const main = async () => {
  const popupHost = await attachId((await cdp.send('Target.createTarget', { url: 'about:blank' })).targetId);

  // The login tab, created after the popup's tab: it is the window's active tab, and it is the tab the popup
  // pairs for and the tab the fill lands in.
  const pair = await attachId((await cdp.send('Target.createTarget', { url: LOGIN_URL })).targetId);
  captureRestoreTab = pair;
  await waitEval(pair, "document.readyState === 'complete' && !!document.getElementById('email')", 20_000, 'the login form');

  // The popup, carried in the tab that existed first.
  await cdp.send('Page.navigate', { url: extUrl('popup/popup.html') }, popupHost.sessionId);
  await sleep(2_000);
  await cdp.send('Runtime.enable', {}, popupHost.sessionId, 20_000);
  await cdp.send('Page.enable', {}, popupHost.sessionId, 20_000);
  const landed = await evalIn(popupHost, 'document.location.href');
  if (!String(landed).startsWith(extUrl('popup/'))) throw new Error(`the tab landed on ${String(landed).slice(0, 60)}, not the popup page`);
  await waitEval(popupHost, 'document.readyState === "complete" && !!document.getElementById("start")', 20_000, 'the popup controls');
  await sleep(2_500); // let the popup's own init (config:get, tabs.query, permission probe) settle first
  const shell = popupHost;

  const activeTab = await evalIn(shell, 'new Promise((res) => chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => res(tabs.map((t) => t.url ?? "(no url)").join(","))))');
  const pairingOrigin = await evalIn(shell, "(document.getElementById('origin')?.textContent ?? '').trim()");
  const identity = await evalIn(shell, 'JSON.stringify({ id: chrome.runtime.id, keys: Object.keys(chrome.runtime.getManifest() ?? {}).length })');
  say('popup tab view', `active_tab=${String(activeTab).slice(0, 80)} origin_line=${String(pairingOrigin).slice(0, 60)}`);
  say('extension under test', `id_matches=${JSON.parse(identity).id === EXT_ID} manifest_keys=${JSON.parse(identity).keys}`);
  if (!String(pairingOrigin).startsWith(LOGIN_ORIGIN)) {
    throw new Error(`the popup reads its pairing page as ${String(pairingOrigin).slice(0, 70)}, not ${LOGIN_ORIGIN}: the tab shape is wrong`);
  }

  await shot(shell, '01-popup-unconfigured', { active_tab: String(activeTab).slice(0, 90) });

  // Save the relay through the popup's own controls, including the loopback checkbox the worker requires.
  // The values are read back inside the same evaluation that presses *Save*: the popup fills these fields
  // from `config:get` during its own init, and pressing before that settles is how an earlier run of this
  // probe printed "Not saved" for a payload the validator accepts.
  const saveOnce = () => evalIn(shell, `(async () => {
    document.getElementById('settings').open = true;
    const set = (id, value) => { const n = document.getElementById(id); n.value = value; n.dispatchEvent(new Event('input', { bubbles: true })); };
    set('relayUrl', ${JSON.stringify(RELAY)});
    set('ttl', '120');
    document.getElementById('secure').checked = false; // plaintext on loopback only, 6.6, and this is loopback
    set('extToken', ${JSON.stringify(TOKEN)});
    const fields = ['relayUrl', 'ttl'].map((id) => id + '=' + document.getElementById(id).value).join(' ');
    const token_chars = document.getElementById('extToken').value.length;
    const insecure_checked = document.getElementById('secure').checked;
    document.getElementById('save').click();
    await new Promise((r) => setTimeout(r, 2500));
    return JSON.stringify({ fields, token_chars, insecure_checked, state: document.getElementById('settingsState').textContent.trim() });
  })()`, 45_000);
  let saved = JSON.parse(await saveOnce());
  if (!saved.state.startsWith('Saved')) {
    say('save attempt', `state=${saved.state.slice(0, 100)} - pressing Save once more`);
    await sleep(2_000);
    saved = JSON.parse(await saveOnce());
  }
  // The control the save was supposed to free: a first-run popup disables *Start pairing* while no relay is
  // on file, and a panel that has just saved one must not leave it saying "Configure relay first". This is
  // read here, and photographed in the state above, so the claim rests on the rendered page and not on the
  // line of JavaScript that changed it.
  const startControl = JSON.parse(await evalIn(shell, `(() => {
    const start = document.getElementById('start');
    const token = document.getElementById('extToken');
    return JSON.stringify({
      disabled: start.disabled === true,
      label: (start.textContent ?? '').trim(),
      token_placeholder: (token.placeholder ?? '').trim(),
    });
  })()`));
  say('start control after save', `disabled=${startControl.disabled} label=${startControl.label}`);
  if (startControl.disabled) throw new Error(`the popup saved a relay and left *Start pairing* disabled as "${startControl.label}"`);
  // The token field is the page's own answer to "is a token on file", and the line below it has just said
  // one is. The two readings have to agree, or the page contradicts itself in the thing a person reads.
  say('token field after save', startControl.token_placeholder);
  if (!startControl.token_placeholder.startsWith('token on file')) {
    throw new Error(`the popup saved a token and left the field reading "${startControl.token_placeholder}" beside "${saved.state.slice(0, 60)}"`);
  }
  await shot(shell, '02-popup-ready', { settings_state: saved.state, fields: saved.fields, token_chars: saved.token_chars, start_control: `${startControl.disabled ? 'still disabled' : 'pressable'} label=${startControl.label}`, token_field: startControl.token_placeholder, loopback_checkbox: saved.insecure_checked === false ? 'unchecked (plaintext loopback asked for)' : 'checked' });
  if (!saved.state.startsWith('Saved')) throw new Error(`the popup refused the relay: ${String(saved.state).slice(0, 120)}`);

  // The offer window is its own control and its own save (`saveConfig` merges, so this does not undo the
  // relay above). 120 s is the top of the documented 5..120 s range: a screenshot loop is slow, and a person
  // reading a popup is slower than a machine, so the probe takes the widest window the protocol allows rather
  // than photographing a pairing it timed itself into.
  const offerWindow = await evalIn(shell, `(async () => {
    const n = document.getElementById('offerSeconds');
    n.value = '120';
    n.dispatchEvent(new Event('change', { bubbles: true }));
    await new Promise((r) => setTimeout(r, 1500));
    return JSON.stringify({ value: n.value, note: (document.getElementById('offerSecondsNote')?.textContent ?? '').trim() });
  })()`, 30_000);
  const window120 = JSON.parse(offerWindow);
  say('offer window', `seconds=${window120.value} note_chars=${window120.note.length}`);
  if (window120.value !== '120') say('offer window', `kept ${window120.value} s - the popup refused 120 s`);

  // ---- the helpers every pairing below uses
  const lines = async () => JSON.parse(await evalIn(shell, `JSON.stringify({
    phase: document.body.dataset.phase ?? '(none)',
    pairing_line: (document.getElementById('pairingStatus')?.textContent ?? '').trim(),
    offer_line: (document.getElementById('offerUser')?.textContent ?? '').trim(),
    offer_targets: (document.getElementById('offerTargets')?.textContent ?? '').trim(),
    offer_refusal: (document.getElementById('offerRefusal')?.textContent ?? '').trim(),
    cred_user: (document.getElementById('credUser')?.textContent ?? '').trim(),
    cred_pass: (document.getElementById('credPass')?.textContent ?? '').trim(),
    fill_line: (document.getElementById('fillState')?.textContent ?? '').trim(),
    closed_line: (document.getElementById('closedText')?.textContent ?? '').trim(),
    error_line: (document.getElementById('error')?.textContent ?? '').trim(),
  })`));
  const formState = (expected) => evalIn(pair, `(() => {
    const read = (id) => document.getElementById(id)?.value ?? '';
    const marks = Array.from(document.querySelectorAll('[data-pockpass-badge]'));
    return JSON.stringify({
      page_origin: document.location.origin,
      user_chars: read('email').length,
      pass_chars: read('password').length,
      user_is_credential: read('email') === ${JSON.stringify(expected.username)},
      pass_is_credential: read('password') === ${JSON.stringify(expected.password)},
      badge_count: marks.length,
      badge_kinds: marks.map((n) => n.getAttribute('data-pockpass-badge')).join(',') || '(none)',
    });
  })()`).then(JSON.parse);
  // Each pairing seals its own fresh credential, and all three pairings run against the same login tab, so a
  // field still holding the previous pairing's value makes a later `*_is_credential` comparison answer about
  // the wrong credential. Every pairing therefore starts on an empty page, and the empty reading is printed:
  // "the secret half did not land" has to mean *this* pairing's secret, on a page this pairing began clean.
  const pageShape = () => evalIn(pair, `(() => {
    const read = (id) => (document.getElementById(id)?.value ?? '');
    return JSON.stringify({ user_chars: read('email').length, pass_chars: read('password').length });
  })()`).then(JSON.parse);
  const clearLoginPage = async (label) => {
    await evalIn(pair, `(() => {
      for (const id of ['email', 'password']) { const n = document.getElementById(id); if (n) n.value = ''; }
      return true;
    })()`);
    const shape = await pageShape();
    say(`login page before ${label}`, `user_chars=${shape.user_chars} pass_chars=${shape.pass_chars}`);
    if (shape.user_chars + shape.pass_chars !== 0) {
      throw new Error(`the ${label} pairing began on a page still holding ${shape.user_chars + shape.pass_chars} characters from the previous pairing`);
    }
  };
  const readBackConfig = () => evalIn(shell, `chrome.runtime.sendMessage({ type: 'config:get' }).then((r) => JSON.stringify({ autoFill: r?.config?.autoFill, fillOfferSeconds: r?.config?.fillOfferSeconds, relaySet: r?.config?.configured === true }))`).then(JSON.parse);
  const setAutoFill = async (on) => {
    const pressed = await evalIn(shell, `(() => { const n = document.getElementById('autoFill'); if (!n) return 'missing'; if (n.checked === ${on ? 'true' : 'false'}) return 'already set'; n.click(); return 'clicked'; })()`);
    await sleep(1_200);
    const cfg = await readBackConfig();
    say('auto-fill control', `press=${pressed} autoFill=${cfg.autoFill}`);
    return cfg.autoFill === on;
  };
  const newPairing = async (label) => {
    await clearLoginPage(label);
    await pacePairing(label);
    const report = (qrText) => {
      const decoded = protocol.qr.decodePairingQrText(qrText);
      say('pairing qr', `${label} qr_sha256=${fp(qrText)} session=${fp(decoded.sessionIdHex).slice(0, 12)} origin=${decoded.origin}`);
      return qrText;
    };
    await evalIn(shell, `(() => { const n = document.getElementById('again'); if (n && !n.hidden) n.click(); return true; })()`);
    await sleep(1_200);
    await click(shell, 'start');
    await waitEval(shell, "document.body.dataset.phase === 'pairing' && document.getElementById('qrText').value.length > 0", 30_000, `the ${label} pairing section`);
    noteConnect(`extension socket for ${label}`);
    return report(await evalIn(shell, 'document.getElementById("qrText").value'));
  };

  // ---- pairing A: the manual path. *Fill the form* is pressed by the probe, so the offer is on screen and
  // the ack the phone reads must be the one the worker sealed after a person's press.
  await setAutoFill(false);
  const qrA = await newPairing('first');
  await shot(shell, '03-popup-pairing', { qr_chars: qrA.length, qr_sha256: fp(qrA) });
  const phoneA = await joinAsPhone(qrA);
  const offerA = await waitFor(shell, "document.body.dataset.phase === 'offer'", 30_000);
  const joinA = await lines();
  say('after the phone joined', `phase=${joinA.phase} pairing_line=${joinA.pairing_line.slice(0, 80)} offer_line=${joinA.offer_line.slice(0, 80)} closed_line=${joinA.closed_line.slice(0, 80)}`);
  say('phone socket frames', `binary=${phoneA.binary.length} events=${phoneA.seen.slice(0, 3).join(' | ').slice(0, 240) || '(none)'}`);
  if (!offerA) throw new Error(`the popup did not show the offer with auto-fill off: phase=${joinA.phase} pairing_line=${joinA.pairing_line.slice(0, 110)} error_line=${joinA.error_line.slice(0, 110)}`);

  // One press before the fill: the field marks are a separate ask (`pair:annotate`), and the popup's own
  // field-count line only appears beside them.
  await click(shell, 'remark');
  await waitFor(shell, "document.getElementById('offerTargets').hidden === false", 20_000);
  const marksA = JSON.parse(await evalIn(pair, `(() => {
    const marks = Array.from(document.querySelectorAll('[data-pockpass-badge]'));
    return JSON.stringify({ badge_count: marks.length, badge_kinds: marks.map((n) => n.getAttribute('data-pockpass-badge')).join(',') || '(none)' });
  })()`));
  await shot(shell, '04-popup-offer-marks', { ...joinA, ...marksA });

  const beforeA = await formState(phoneA);
  await click(shell, 'approve');
  const ackA = await readAck(phoneA);
  await sleep(1_200);
  const filledA = await formState(phoneA);
  const closedA = await waitFor(shell, "document.body.dataset.phase === 'closed'", 25_000);
  const closedLinesA = await lines();
  await shot(shell, closedA ? '05-popup-closed-after-fill' : '05-popup-still-open-after-fill', { ...closedLinesA, ...filledA });
  phoneA.socket.close(1000);
  await sleep(600);
  const pairingA = { auto_fill: false, offer_reached: offerA, ack: ackA, badges: marksA, before_fill: beforeA, after_fill: filledA, closed_reached: closedA, closed_line: closedLinesA.closed_line };
  say('pairing A', `ack_status=${ackA.status ?? 'none'} ack_bytes=${ackA.bytes ?? 0} filled_user=${filledA.user_is_credential} filled_password=${filledA.pass_is_credential} closed=${closedA}`);

  // ---- pairing B: the shipped default, where no button is pressed. This is the state a person who left
  // *Fill automatically* on actually sees, and it is the one the offer photographs cannot show.
  let pairingB = { attempted: false };
  try {
    if (await setAutoFill(true)) {
      const qrB = await newPairing('second');
      const phoneB = await joinAsPhone(qrB);
      const closedB = await waitFor(shell, "document.body.dataset.phase === 'closed'", 30_000);
      const ackB = await readAck(phoneB);
      const filledB = await formState(phoneB);
      const linesB = await lines();
      await shot(shell, closedB ? '06-popup-closed-after-autofill' : '06-popup-not-closed-after-autofill', { ...linesB, ...filledB });
      phoneB.socket.close(1000);
      pairingB = { attempted: true, auto_fill: true, ack: ackB, after_fill: filledB, closed_reached: closedB, closed_line: linesB.closed_line };
      say('pairing B', `ack_status=${ackB.status ?? 'none'} filled_user=${filledB.user_is_credential} filled_password=${filledB.pass_is_credential} closed=${closedB}`);
    } else {
      pairingB.reason = 'the popup would not turn auto-fill back on';
    }
  } catch (error) {
    pairingB = { attempted: false, reason: error && error.message ? error.message : String(error) };
  }
  if (!pairingB.attempted) say('pairing B:', `not captured reason=${String(pairingB.reason).slice(0, 140)}`);

  // ---- pairing C: fill the account half only, which the worker must ack as a failure (5.3.1 row G).
  let pairingC = { attempted: false };
  try {
    if (await setAutoFill(false)) {
      const qrC = await newPairing('third');
      const phoneC = await joinAsPhone(qrC);
      await waitEval(shell, "document.body.dataset.phase === 'offer'", 30_000, 'the third offer');
      await click(shell, 'approveUser');
      const ackC = await readAck(phoneC);
      await sleep(1_200);
      const filledC = await formState(phoneC);
      const closedC = await waitFor(shell, "document.body.dataset.phase === 'closed'", 25_000);
      const linesC = await lines();
      await shot(shell, closedC ? '07-popup-closed-username-only' : '07-popup-still-open-username-only', { ...linesC, ...filledC });
      phoneC.socket.close(1000);
      pairingC = { attempted: true, auto_fill: false, ack: ackC, after_fill: filledC, closed_reached: closedC, closed_line: linesC.closed_line };
      say('pairing C', `ack_status=${ackC.status ?? 'none'} filled_user=${filledC.user_is_credential} filled_password=${filledC.pass_is_credential} closed=${closedC}`);
    // 5.3.1 row G: a write that left the secret half out is a failure the phone must be told about. The
    // probe states the expectation next to the measurement so a silent change of behaviour cannot hide.
    if (ackC.status !== 'failure') say('pairing C ack mismatch', `expected=failure got=${ackC.status ?? 'no ack read'}`);
    if (filledC.pass_is_credential) say('pairing C fill mismatch', 'the secret half was written by a username-only approval');
    } else {
      pairingC.reason = 'the popup would not turn auto-fill back off';
    }
  } catch (error) {
    pairingC = { attempted: false, reason: error && error.message ? error.message : String(error) };
  }
  if (!pairingC.attempted) say('pairing C:', `not captured reason=${String(pairingC.reason).slice(0, 140)}`);

  // ---- Relay Settings, the same extension and the same palette, holding what the popup saved.
  const options = await attachId((await cdp.send('Target.createTarget', { url: extUrl('options/options.html') })).targetId);
  await waitEval(options, "document.readyState === 'complete' && !!document.getElementById('relayUrl')", 20_000, 'the Relay Settings controls');
  await sleep(1_500);
  const optionsFacts = JSON.parse(await evalIn(options, `(() => JSON.stringify({
    page: document.location.pathname,
    heading: document.querySelector('h1')?.textContent?.trim() ?? '(none)',
    relay_value: document.getElementById('relayUrl')?.value ?? '(missing)',
    controls: Array.from(document.querySelectorAll('input, select, button')).length,
    sections: Array.from(document.querySelectorAll('section, fieldset')).length,
  }))()`));
  await shot(options, '10-relay-settings', optionsFacts);

  // *Test connection* is the page's own reachability check: it fetches /health on the relay this page holds
  // and reports the version the relay answers with. Photographing the line after the press shows both the
  // saved value and the status colour the page gives a working relay.
  await click(options, 'testConnection');
  // The page's own placeholder is 'Testing reachability of /health ...', so waiting for any long text would
  // photograph the question rather than the answer.
  const testReached = await waitFor(options, "(() => { const t = (document.getElementById('testStatus')?.textContent ?? '').trim(); return t.length > 20 && !t.startsWith('Testing'); })()", 25_000);
  const testStatus = await evalIn(options, "(document.getElementById('testStatus')?.textContent ?? '').trim()");
  const testClass = await evalIn(options, "document.getElementById('testStatus')?.className ?? ''");
  await shot(options, '11-relay-settings-test-connection', { test_status: testStatus, test_status_class: testClass, test_line_appeared: testReached, ...optionsFacts });

  // The other half of a settings page is the refusal, and a screenshot of a saved value only proves the page
  // accepts things. `http://relay.example.com` is a real TLS relay spelled in plaintext, which this page
  // refuses for the same reason the worker refuses it: plaintext is reserved for a loopback host. The field
  // keeps what was typed and the line says it was not saved, which is what a person needs to see.
  await evalIn(options, `(() => { const n = document.getElementById('relayUrl'); n.value = 'http://relay.example.com'; n.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
  await click(options, 'save');
  const refusedLine = await waitFor(options, "(() => (document.getElementById('saveStatus')?.textContent ?? '').trim().length > 10)", 15_000);
  await shot(options, '12-relay-settings-invalid', {
    typed_relay: 'http://relay.example.com',
    save_status: await evalIn(options, "(document.getElementById('saveStatus')?.textContent ?? '').trim()"),
    save_status_class: await evalIn(options, "document.getElementById('saveStatus')?.className ?? ''"),
    refusal_line_appeared: refusedLine,
    field_after_refusal: await evalIn(options, "document.getElementById('relayUrl')?.value ?? ''"),
    // "Not saved" is a claim about the stored setting, not about a line of text, so the setting the pairing
    // would actually use is read back from the worker after the refusal. The field can hold what was typed
    // while the stored relay is still the loopback one, and that difference is the whole point of the line.
    stored_relay_after_refusal: await evalIn(options, `(async () => {
      const response = await chrome.runtime.sendMessage({ type: 'config:get' });
      if (!response || response.ok !== true || !response.config) {
        return 'config:get refused: ' + String(response && response.error ? response.error : 'no answer');
      }
      return String(response.config.relayUrl ?? '(no relay stored)');
    })()`),
    ...optionsFacts,
    relay_field_at_shot: await evalIn(options, "document.getElementById('relayUrl')?.value ?? '(missing)'"),
  });

  cdp.close();
  await stopBrowser();
  return {
    states: written.length,
    pairing_manual: { auto_fill: false, ...pairingA },
    pairing_auto_fill: pairingB,
    pairing_username_only: pairingC,
  };
};

try {
  const summary = await main();
  loginServer.close();
  await stopBrowser();
  fs.writeFileSync(path.join(OUT, 'states.json'), `${JSON.stringify({ summary, states: written }, null, 2)}\n`);
  const pairings = [summary.pairing_manual, summary.pairing_auto_fill, summary.pairing_username_only];
  say(
    'EXT_VISUAL_PASS',
    `states=${summary.states} pairings_captured=${pairings.filter((p) => p.attempted !== false).length}/3 ` +
      pairings.map((p, i) => `pairing_${i + 1}_closed=${p.closed_reached === true} pairing_${i + 1}_ack=${p.ack?.status ?? 'none'}`).join(' '),
  );
} catch (error) {
  loginServer.close();
  await stopBrowser();
  for (const entry of written) say(`captured ${entry.name}`, `bytes=${entry.bytes} sha256=${entry.sha256}`);
  refuse(error && error.message ? error.message : String(error));
}
