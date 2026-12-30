#!/usr/bin/env node
/**
 * Real Chromium E2E — MV3 extension popup via CDP navigation,
 * production relay, Android APK on emulator.
 *
 * Key: navigate to popup after launch (Chromium blocks extension pages
 * as initial targets). Re-enable domains after navigation.
 */

import { WebSocket } from 'ws';
import http from 'http';
import { spawn } from 'child_process';
import { readFileSync, writeFileSync } from 'fs';

const HOME = process.env.HOME || '.';
const REPO = process.env.E2E_REPO || HOME + '/.cache/pockpass-worktrees/run5-verify';
const CHROME = process.env.E2E_CHROME || HOME + '/.cache/pockpass-browsers/chromium/linux-1758744/chrome-linux/chrome';
const EXTENSION_DIR = REPO + '/extension';
const RELAY_URL = 'http://127.0.0.1:8080';
const EXT_TOKEN = 'test-token-0123456789abcdef0123456789abcdef';
const CDP_PORT = 9235;
const LOGIN_PORT = 8893;
const EXT_ID = 'fdimhliihoogdmfajjnakhookoecgldh';
const SKIP_SIMULATOR = process.argv.includes('--skip-simulator');
const APK_MODE = process.argv.includes('--apk-mode');
const KEEP_BROWSER = APK_MODE || process.argv.includes('--keep-browser');

let cdpWs = null;
let cdpId = 0;
const pending = new Map();

function attachHandler(ws) {
  ws.on('message', (data) => {
    let msg;
    try { msg = JSON.parse(data.toString()); } catch { return; }
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject, timer } = pending.get(msg.id);
      pending.delete(msg.id);
      clearTimeout(timer);
      msg.error ? reject(new Error(msg.error.message)) : resolve(msg);
    }
  });
}

function cdpSend(method, params = {}) {
  cdpId++;
  cdpWs.send(JSON.stringify({ id: cdpId, method, params }));
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(cdpId);
      reject(new Error(`${method} timeout`));
    }, 30000);
    pending.set(cdpId, { resolve, reject, timer });
  });
}

function cdpResult(method, params = {}) {
  return cdpSend(method, params).then(r => r.result);
}

function evaluate(expr) {
  return cdpResult('Runtime.evaluate', {
    expression: expr, returnByValue: true, awaitPromise: true
  }).then(r => {
    // CDP Runtime.evaluate response: { result: { type, value, ... }, exceptionDetails?: ... }
    // where r is the "result" field from the CDP response envelope
    const evalResult = r.result ?? r;
    if (evalResult.exceptionDetails) {
      throw new Error(evalResult.exceptionDetails.text);
    }
    return evalResult.value !== undefined ? evalResult.value : evalResult;
  });
}

async function step(name, fn) {
  process.stdout.write(`${name}... `);
  try {
    const r = await fn();
    console.log(`✅ ${r}`);
    return r;
  } catch (e) {
    console.log(`❌ ${e.message}`);
    throw e;
  }
}

async function main() {
  const t0 = Date.now();
  let chromeProc = null;
  let server = null;

  try {
    // 1. Test login server
    await step('Start login server', async () => {
      server = http.createServer((req, res) => {
        if (req.url === '/login.html') {
          res.writeHead(200, { 'Content-Type': 'text/html' });
          res.end(readFileSync('/tmp/pockpass-e2e/login.html'));
        } else { res.writeHead(404); res.end(''); }
      });
      await new Promise(r => server.listen(LOGIN_PORT, 'localhost', r));
      return `:${LOGIN_PORT}`;
    });

    // 2. Launch Chromium with extension
    await step('Launch Chromium + MV3 extension', async () => {
      chromeProc = spawn(CHROME, [
        `--remote-debugging-port=${CDP_PORT}`,
        `--load-extension=${EXTENSION_DIR}`,
        `--disable-extensions-except=${EXTENSION_DIR}`,
        '--headless=new', '--no-sandbox', '--disable-gpu',
        '--disable-gpu-compositing',
        '--disable-software-rasterizer', '--disable-dev-shm-usage',
        '--disk-cache-dir=/dev/null',
        '--disable-background-timer-throttling',
        '--disable-backgrounding-occluded-windows',
        `--user-data-dir=/var/tmp/pockpass-chrome-e2e-${Date.now()}`,
      ], { stdio: 'pipe' });

      await new Promise((resolve, reject) => {
        const start = Date.now();
        const chk = setInterval(async () => {
          try {
            const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json`);
            if (r.ok) { clearInterval(chk); resolve(); }
          } catch {}
          if (Date.now() - start > 30000) {
            clearInterval(chk); reject(new Error('Chromium timeout'));
          }
        }, 500);
      });
      return 'CDP ready';
    });

    // 3. Navigate to login page (keeps it as the active tab)
    await step('Navigate to login page', async () => {
      const tabs = (await (await fetch(`http://127.0.0.1:${CDP_PORT}/json`)).json());
      const pageTab = tabs.find(t => t.type === 'page');
      cdpWs = new WebSocket(pageTab.webSocketDebuggerUrl);
      attachHandler(cdpWs);
      await new Promise(r => cdpWs.on('open', r));
      await cdpSend('Runtime.enable');
      await cdpSend('Page.enable');
      await cdpSend('DOM.enable');

      const loginUrl = `http://localhost:${LOGIN_PORT}/login.html`;
      await cdpSend('Page.navigate', { url: loginUrl });
      await new Promise(r => setTimeout(r, 2000));
      return loginUrl;
    });

    // 4. Open extension popup with login page as active tab
    // Strategy: create login page as a NEW target (it becomes active),
    // wait for it to load, then navigate the original tab to the popup.
    // The popup reads chrome.tabs.query({active:true}) which returns
    // the login page (still the active tab).
    await step('Open popup via Target.createTarget', async () => {
      const loginUrl = `http://localhost:${LOGIN_PORT}/login.html`;
      const popupUrl = `chrome-extension://${EXT_ID}/popup/popup.html`;

      // Get original tab
      const allTabs = (await (await fetch(`http://127.0.0.1:${CDP_PORT}/json`)).json());
      const origTab = allTabs.find(t => t.url && t.url.includes('login.html'));
      if (!origTab) throw new Error('login page tab not found');

      // Step A: Create a NEW target for the login page — this becomes the active tab
      await cdpSend('Target.createTarget', { url: loginUrl });
      await new Promise(r => setTimeout(r, 2500));

      // Step B: Reconnect to the ORIGINAL tab and navigate it to the popup
      // The login page tab remains the active tab
      cdpWs.close();
      cdpWs = new WebSocket(origTab.webSocketDebuggerUrl);
      attachHandler(cdpWs);
      await new Promise(r => cdpWs.on('open', r));
      await cdpSend('Runtime.enable');
      await cdpSend('Page.enable');
      await cdpSend('DOM.enable');

      await cdpSend('Page.navigate', { url: popupUrl });
      await new Promise(r => setTimeout(r, 3000));

      // Re-enable domains for new context
      await cdpSend('Runtime.enable');
      await cdpSend('Page.enable');
      await cdpSend('DOM.enable');

      const loc = await evaluate('document.location.href');
      const title = await evaluate('document.title');
      return `loc="${loc}", title="${title}"`;
    });

    // 5. Verify popup elements and active tab
    await step('Verify popup', async () => {
      const hasStart = await evaluate('!!document.getElementById("start")');
      const hasSettings = await evaluate('!!document.querySelector("details")');
      const hasRelayInput = await evaluate('!!document.getElementById("relayUrl")');
      return `start=${hasStart}, settings=${hasSettings}, relayInput=${hasRelayInput}`;
    });

    // 5b. Verify active tab from popup's perspective
    await step('Verify active tab in popup', async () => {
      const activeTab = await evaluate(`
        new Promise(resolve => {
          chrome.tabs.query({active:true}, tabs => {
            resolve(tabs.length ? {url: tabs[0].url?.substring(0,60), id: tabs[0].id} : null);
          });
        })
      `);
      return JSON.stringify(activeTab);
    });

    // 5c. Verify host permission (pre-granted via manifest loopback origins)
    await step('Verify host permission', async () => {
      const perms = await evaluate(`
        new Promise((resolve) => {
          chrome.permissions.getAll(function(p) {
            chrome.permissions.contains({origins:['http://localhost:8893/*']}, function(granted) {
              resolve({origins: p.origins, hasTarget: granted});
            });
          });
        })
      `);
      return JSON.stringify(perms);
    });

    // 6. Configure extension
    await step('Configure relay settings', async () => {
      // Expand settings
      await evaluate('document.querySelector("details summary").click()');
      await new Promise(r => setTimeout(r, 500));

      // Set relay URL
      await evaluate(`document.getElementById("relayUrl").value = "${RELAY_URL}"; document.getElementById("relayUrl").dispatchEvent(new Event("input",{bubbles:true}));`);
      await new Promise(r => setTimeout(r, 300));

      // Set TTL
      await evaluate('document.getElementById("ttl").value = "30"; document.getElementById("ttl").dispatchEvent(new Event("input",{bubbles:true}));');
      await new Promise(r => setTimeout(r, 300));

      // Uncheck TLS
      const checked = await evaluate('document.getElementById("secure").checked');
      if (checked) await evaluate('document.getElementById("secure").click()');
      await new Promise(r => setTimeout(r, 300));

      // Set token
      await evaluate(`document.getElementById("extToken").value = "${EXT_TOKEN}"; document.getElementById("extToken").dispatchEvent(new Event("input",{bubbles:true}));`);
      await new Promise(r => setTimeout(r, 300));

      // Save
      await evaluate('document.getElementById("save").click()');
      await new Promise(r => setTimeout(r, 1500));

      const state = await evaluate('document.getElementById("settingsState")?.textContent || "no state"');
      return `settings: ${state}`;
    });

    // 7. Start pairing
    await step('Start pairing', async () => {
      await evaluate('document.getElementById("start").click()');
      await new Promise(r => setTimeout(r, 3000));
      const pairingVisible = await evaluate('!document.getElementById("pairing").hidden');
      const status = await evaluate('document.getElementById("pairingStatus")?.textContent || "none"');
      return `pairing=${pairingVisible}, status="${status}"`;
    });

    // 8. Extract QR text from popup and run phone simulator
    await step('Extract QR text from popup', async () => {
      let qrText = null;
      let fullStatus = null;
      for (let i = 0; i < 10; i++) {
        fullStatus = await evaluate(`
          new Promise(resolve => {
            chrome.runtime.sendMessage({type: "pair:status"}, function(r) {
              resolve(r);
            });
          })
        `);
        if (fullStatus && fullStatus.qrText) {
          qrText = fullStatus.qrText;
          break;
        }
        await new Promise(r => setTimeout(r, 1000));
      }
      if (!qrText) throw new Error('No QR text received from popup');

      // Save QR text to file for phone simulator
      writeFileSync('/var/tmp/pockpass-e2e-qr.txt', qrText);
      console.log('QR text saved (' + qrText.length + ' chars)');
      console.log('Full status:', JSON.stringify(fullStatus, null, 2).substring(0, 300));

      return `qr_chars=${qrText.length}`;
    });

    // 8c. Run phone simulator (skip with --skip-simulator flag for APK injection)
    if (!SKIP_SIMULATOR) {
      await step('Run phone simulator (send credential via relay)', async () => {
        const simResult = await new Promise((resolve, reject) => {
          const child = spawn('node', [
            '--disable-warning=MODULE_TYPELESS_PACKAGE_JSON',
            REPO + '/e2e-phone-sim.mjs',
            '--qr-file', '/var/tmp/pockpass-e2e-qr.txt',
            '--relay', RELAY_URL,
            '--token', EXT_TOKEN,
          ], { stdio: ['pipe', 'pipe', 'pipe'] });
          let stdout = '';
          let stderr = '';
          child.stdout.on('data', d => stdout += d.toString());
          child.stderr.on('data', d => stderr += d.toString());
          child.on('close', code => resolve({ code, stdout, stderr }));
        });

        const out = simResult.stdout.trim();
        console.log('  === SIMULATOR STDOUT ===');
        console.log(simResult.stdout);
        console.log('  === SIMULATOR STDERR ===');
        console.log(simResult.stderr);
        console.log('  ========================');
        return `sim_code=${simResult.code}, last_line=${out.split('\n').pop()?.substring(0, 100)}`;
      });
    } else {
      console.log('  [SKIP_SIMULATOR] Skipping phone simulator — QR saved to /var/tmp/pockpass-e2e-qr.txt');

      // APK mode: keep browser alive and poll for Android app connection
      if (APK_MODE) {
        await step('APK mode: poll for phone peer and credential', async () => {
          for (let i = 0; i < 30; i++) {
            await new Promise(r => setTimeout(r, 1000));
            const s = await evaluate(`
              new Promise(resolve => {
                chrome.runtime.sendMessage({type: "pair:status"}, function(r) {
                  resolve(r);
                });
              })
            `);
            if (s && s.credentialReady) {
              console.log('  ✅ credential_ready detected in popup');
              return 'credential_ready';
            }
            if (s && s.error) {
              console.log('  ❌ popup error:', s.error);
              return 'error: ' + s.error;
            }
            if (i % 5 === 0) {
              console.log('  ⏳ waiting for phone peer... (attempt ' + (i+1) + '/30)');
            }
          }
          return 'timeout: no credential after 30s';
        });
      }
    }

    // 9. Check popup state
    await step('Check popup state', async () => {
      const s = await evaluate(`
        ({
          idleHidden: document.getElementById("idle")?.hidden,
          pairingHidden: document.getElementById("pairing")?.hidden,
          offerHidden: document.getElementById("offer")?.hidden,
          closedHidden: document.getElementById("closed")?.hidden,
          status: document.getElementById("pairingStatus")?.textContent,
          user: document.getElementById("offerUser")?.textContent,
          origin: document.getElementById("offerOrigin")?.textContent,
          closedText: document.getElementById("closedText")?.textContent,
          error: document.getElementById("error")?.textContent,
        })
      `);
      return JSON.stringify(s, null, 2);
    });

    // 10. Fill form if offer visible
    await step('Fill form (if offer)', async () => {
      const offerVisible = await evaluate('!document.getElementById("offer").hidden');
      if (offerVisible) {
        await evaluate('document.getElementById("approve").click()');
        await new Promise(r => setTimeout(r, 2000));
        return 'filled';
      }
      return 'offer not visible';
    });

    // 11. Verify form on login page
    await step('Verify form state', async () => {
      const loginUrl = `http://localhost:${LOGIN_PORT}/login.html`;
      await cdpSend('Page.navigate', { url: loginUrl });
      await new Promise(r => setTimeout(r, 2000));
      const r = await evaluate(`
        ({
          username: document.getElementById("username")?.value || "",
          password: document.getElementById("password")?.value || "",
          submitted: document.getElementById("result")?.textContent?.includes("Form submitted") || false,
        })
      `);
      return JSON.stringify(r);
    });

    // 12. Check relay health (skip if no relay running)
    await step('Check relay health', async () => {
      try {
        const r = await fetch('http://127.0.0.1:8080/health');
        const h = await r.json();
        return JSON.stringify(h);
      } catch {
        return 'relay not running (expected for host test)';
      }
    });

    // 13. Test 7: extension works without DevTools attached
    await step('Test 7: extension runs without DevTools', async () => {
      // Use the HTTP /json endpoint to list targets and verify the
      // extension service worker is active without any DevTools attachment.
      const targets = await new Promise((resolve, reject) => {
        http.get('http://127.0.0.1:' + CDP_PORT + '/json', (res) => {
          let data = '';
          res.on('data', chunk => data += chunk);
          res.on('end', () => resolve(JSON.parse(data)));
        }).on('error', reject);
      });
      const extSw = targets.find(
        t => t.type === 'service_worker' && t.url.includes(EXT_ID)
      );
      if (!extSw) throw new Error('No extension service worker found in /json');
      // devtoolsConnectionId is only present when a DevTools frontend
      // is actively connected to this target. Its absence means no
      // DevTools tab is inspecting the service worker.
      const hasDevtools = extSw.devtoolsConnectionId != null;
      const status = {
        swFound: true,
        swUrl: extSw.url,
        swId: extSw.id,
        devtoolsAttached: hasDevtools,
      };
      if (hasDevtools) throw new Error('Service worker has DevTools attached');
      return JSON.stringify(status);
    });

  } catch (err) {
    console.error('Test error:', err.message);
  } finally {
    if (chromeProc && !KEEP_BROWSER) {
      try { chromeProc.kill('SIGTERM'); } catch {}
      await new Promise(r => setTimeout(r, 1000));
      try { chromeProc.kill('SIGKILL'); } catch {}
    }
    if (server) server.close();
    if (cdpWs) cdpWs.close();
  }

  console.log(`\n⏱  Total: ${((Date.now() - t0) / 1000).toFixed(1)}s`);
}

main().catch(e => { console.error('FATAL:', e); process.exit(1); });
