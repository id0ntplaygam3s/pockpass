# Pockpass browser extension (Manifest V3)

What is here: the browser half of the credential hand-off described in `docs/PROTOCOL.md`.
The extension pairs with the phone by showing a QR code, receives one credential through the
Go relay in `relay/`, opens it locally, and writes it into the login form of the site the QR
was shown for. It submits nothing and it stores nothing.

Status of this directory, measured rather than intended:

| part | state | evidence |
| --- | --- | --- |
| protocol modules (`protocol/`) | implemented, gated | `test/protocol.test.mjs`, `test/hpke.test.mjs` |
| HPKE recipient side | implemented, gated against two independent corpora | `test/hpke.test.mjs` |
| pairing state machine and timers (`background/`) | implemented, gated | `test/protocol.test.mjs` (`pairing` suites) |
| fill into a login form, no submit (`content/`) | implemented, gated | `test/fill.test.mjs` |
| popup UI (`popup/`) | implemented, loaded by Chrome | `test/browser.test.mjs` worker route |
| vendored third-party code (`vendor/`) | pinned, inventoried, mutation-tested | `scripts/check-vendor.mjs` |
| running inside a real browser | verified in Chromium 161 | `test/browser.test.mjs`, `scripts/browser-harness.mjs` |
| phone half | built in `android/`, unit-gated; not measured on a real device | `android/` suites; `docs/ANDROID_INSTALL.md` |
| end-to-end demo | Node stand-in for the phone, not a phone | `demo/run-demo.mjs` |

## Read this first if you want to run it

1. Start the relay (it needs no database and no configuration for a loopback demo):

   ```sh
   docker build -t pockpass-relay:local -f relay/Dockerfile relay
   docker run --rm -p 127.0.0.1:8080:8080 \
     -e LISTEN_ADDR=0.0.0.0:8080 \
     -e REQUIRE_TLS_HEADER=false \
     -e POCKPASS_EXT_ID=fdimhliihoogdmfajjnakhookoecgldh \
     -e POCKPASS_EXT_TOKEN="$(openssl rand -hex 24)" \
     pockpass-relay:local
   ```

   `POCKPASS_EXT_ID` and `POCKPASS_EXT_TOKEN` have no defaults: the relay refuses to start
   without them (`relay/config.go`), and the token is 32..256 printable ASCII characters. The
   value above generates one; it is not a value to reuse.

   `REQUIRE_TLS_HEADER=false` is the development-only exception PROTOCOL.md §5.1.1 rule 7
   allows for a loopback listener. It is not a deployment setting, and the extension refuses
   a non-loopback `http` relay regardless of what this file says.

2. Load the unpacked extension in a browser that accepts unpacked extensions. Measured on
   this machine: Chromium 161 loads it and registers the module service worker; a branded
   `google-chrome` 158 refuses unpacked extensions, so use Chromium, or `chrome://extensions`
   in a developer-profile Chrome.

   - open `chrome://extensions`
   - turn on **Developer mode**
   - **Load unpacked** → select this `extension/` directory
   - the extension id is fixed by the `key` in `manifest.json`, so it is
     `fdimhliihoogdmfajjnakhookoecgldh` on every machine. The relay must be started with that
     `EXT_ID`, because §6.2b compares them.

3. On a login page, open the toolbar popup. For the loopback relay above, open the popup's
   settings and untick **Require a TLS-fronted relay** first: §6.6 makes an `http` relay
   reachable only after that explicit choice, and only for a loopback host. Then press **Allow
   this site** (the host permission, §6.4) and **Start pairing**, and the popup draws the QR.
   The pairing is live for the session TTL shown in the popup; nothing is retryable, and a
   service-worker restart kills the pairing rather than resuming it (§8.6).

## Gates

Run them from `extension/` unless a line says otherwise. Node 22 is the version these numbers
were taken on (`v22.22.1`). `--disable-warning=MODULE_TYPELESS_PACKAGE_JSON` is required:
`@hpke` tarballs carry no `type` field, and the vendored files are not re-formatted to fix that.

| command | what it measures | last observed |
| --- | --- | --- |
| `node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON test/protocol.test.mjs` | byte and TLV helpers, origin grammar against the committed corpus, QR payload bytes, §5.3.1 timer state machine, ack framing, manifest-key→extension-id derivation | `PROTOCOL_GATE=PASS`, 11/11 suites, 423 checks (re-measured 2026-12-04; `docs/MILESTONES.md` M2a-4) |
| `node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON test/hpke.test.mjs` | HPKE single-shot and export paths, sealed frames, rejections, RFC 9180 vectors, and the Bouncy Castle corpus in `docs/vectors/cross-impl-bc.json` byte-for-byte | `HPKE_GATE=PASS`, 9/9 suites, 589 checks |
| `node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON test/fill.test.mjs` | real fills, refusals, and which field is chosen, against DOM fixtures | `FILL_GATE=PASS`, 3/3 suites, 127 checks |
| `node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON test/relay-settings.test.mjs` | the §6.5/§6.6 relay setting a user types: shape limits, the wss-only rule and its loopback exception, canonicalisation, what counts as a change worth aborting a pairing for, and that no page-facing object carries the token value | `RELAY_SETTINGS_GATE=PASS`, 7/7 suites, 359 checks |
| `node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON test/browser.test.mjs` | the key→id derivation against an independently generated key, and the loaded extension in Chromium | `BROWSER_GATE=PASS`, 2/2 suites, 26 checks — last observed in an earlier run, on a browser this host no longer has. As of 2026-12-04 it exits 2 with `BROWSER_GATE=BLOCKED`: no Chromium here loads an unpacked MV3 service worker, and no CI job runs a browser. See `docs/MILESTONES.md` M2a-8. |
| `POCKPASS_CHROME=<browser binary> node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON extension/scripts/browser-harness.mjs` (repo root) | loads the unpacked extension twice: a `--dump-dom` page route and a DevTools worker route that reads `chrome.runtime.id` and `self.pockpassWorker.status()` inside the service worker | `BROWSER_HARNESS=PASS`, both routes `checks=55 failed=0` |
| `node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON extension/scripts/check-vendor.mjs` (repo root) | every file under `extension/` is in the inventory, byte-identical to its pinned tarball or marked rewritten, licence or licence note present, pin age ≥ 14 days, no bare third-party specifier in shipped code, scanner quarantined to `probe/`, exactly one manifest, no private key material | `CHECK_VENDOR PASS files=75 rows=73+2 failures=0` |
| `node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON extension/scripts/gen-label-classes.mjs --check` (repo root) | `protocol/label-classes.js` is what the generator produces from `docs/vectors/unicode-label-classes.tsv` | `GEN_LABEL_CLASSES PASS`, 10623 bytes |

Raw output of one run of each gate is committed as `docs/receipts/ext-2026-12-01-gates.log`.

`POCKPASS_CHROME` is the only way to point the browser gate at a browser; the repository pins
no browser binary, and the gate skips its browser suite with a clear message when the variable
is unset.

## What each directory is

- `protocol/` - the wire. `bytes.js`, `frames.js`, `wire.js`, `credential.js`, `ack.js` build and
  parse the frames the relay forwards; `info.js` derives the HPKE `info` input; `hpke.js` is the
  recipient side; `origin.js` is the origin grammar; `qr.js` is the payload text the QR encodes
  (the payload bytes come from here, never from the QR library); `qr-render.js` turns that text
  into a module matrix; `label-classes.js` is generated, not written; `ext-id.js` is the
  manifest-key→extension-id derivation §6.2b needs; `relay-client.js` is `POST /session` and the
  WebSocket URL.
- `background/` - one pairing at a time: `service-worker.js` owns the socket, the keypair and the
  timers; `pairing-state.js` is the §5.3.1 state machine with no I/O in it, which is what makes
  the timer suites testable without a browser; `config.js` validates the relay URL through
  `protocol/relay-settings.js` and holds the config in `chrome.storage.local`, read from that area
  only (Amendment F item 1; `docs/OWNER_DECISIONS.md` D-EXTSTORE). The token is stored there and
  never read back out as a value: the worker hands the pages a length, not the secret.
- `content/fill.js` - the only place the extension writes to a page. Re-checks the origin at the
  moment of the write, refuses a page with more than one password field, fires `input`/`change`
  and nothing else, and never submits.
- `popup/` - the pairing UI: permission request, QR, live phase, and the manual approve/deny
  buttons used when `autoFill` is off.
- `probe/` - the self-check page the browser harness opens: same assertions in `probe-run.js`
  (DOM-free) so the page route and the worker route measure the same thing.
- `vendor/` - pinned third-party code, with `PINS.json` (what is pinned and its `measured_on`
  date) and `VENDOR.tsv` (one row per file). There is no `node_modules` and no bundler.
- `scripts/` - the gates above.
- `test/` - the four Node gates plus `browser.test.mjs`, which needs a browser the environment
  supplies; `test/README.md` says what each one is for and what it is not for.

## Deliberate absences

- No `node_modules`, no bundler, no build step: the manifest loads the files as they are.
  Third-party code is pinned by version and sha512 in `vendor/PINS.json` and copied by
  `scripts/vendor-sync.mjs`, which refuses a hash mismatch and refuses to copy anything outside
  the pinned package's own build directories.
- No host permission until the user grants one for the site being paired with.
  `host_permissions` is empty; `optional_host_permissions` covers the loopback demo and `https`.
- No `tabs`, no `cookies`, no `chrome.management`, no accessibility permission, no native
  messaging host.
- No page credential, HPKE key or pairing state is persisted anywhere. The relay URL and the relay
  token are persisted, in `chrome.storage.local`, because §6.5 step 4 and Amendment F say so; the
  token is a relay-access secret, not a page credential, and no page-facing object returns its
  value - only `describeTokenLength()`, "token on file, N characters".
- The `jsQR` scanner is vendored only for `probe/` diagnostics. Nothing in `protocol/`,
  `background/`, `content/` or `popup/` may reference it, and `check-vendor.mjs` enforces that.
  The extension never scans a QR: the phone does.
- No third-party key, token or service credential appears in this directory.

## What is not here yet

- A real-device round. The phone half is built and lives in `android/` - it scans this QR and
  gates on the biometric - but nothing here has been measured on a physical device: the emulator
  evidence is quoted in `docs/ANDROID_INSTALL.md`, and the end-to-end demo in `demo/` is a Node
  stand-in that reads the QR from the extension's own canvas; that is recorded as a stand-in, not
  as a phone.
- Biometric approval. §6.1 and §10.6 put the biometric gate on the phone, so nothing in this
  directory implements it and nothing here bypasses it.
- Real autofill interop. Autofill hints are set on the fields the extension fills, but
  compatibility with Google Password Manager or Bitwarden needs a device and has not been
  measured.
- A browser in CI. `.github/workflows/ci.yml` runs this directory's Node gates (`ext-gates`);
  `test/browser.test.mjs` is deliberately not run there - it needs a real Chromium that loads an
  unpacked MV3 extension, the CI runner image has none, and the gate says `BROWSER_GATE=BLOCKED`
  out loud rather than skipping quietly.
