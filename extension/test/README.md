# The five extension gates

Each file here is a runnable gate, not a library: run it and it prints suite lines, a check
count, and a `*_GATE=PASS` or `*_GATE=FAIL` line, exiting non-zero on any failed assertion. Run
them from `extension/` (see `extension/README.md` for the commands and the last measured totals)
on Node 22. Every gate counts its own assertions as they run, so the check totals in the output
are measured, not written down by hand.

| gate | what it proves | what it does not prove |
| --- | --- | --- |
| `protocol.test.mjs` | the wire grammar in both directions: byte and TLV helpers, credential and ack frames, the origin grammar against the 188-case corpus in `docs/vectors/origins.json`, the QR payload text and its §4.8 version/size limits, the §5.3.1 phase deadlines and close codes, the manifest-key→extension-id derivation | that a browser runs any of it; that a phone produces the same bytes |
| `hpke.test.mjs` | the recipient side of HPKE against two independent corpora: `docs/vectors/cross-impl.json` (hpke-js) and `docs/vectors/cross-impl-bc.json` (Bouncy Castle on a JVM), reproducing `enc` and ciphertext bytes for every sealed case, opening JVM-produced frames, and matching every ack case; RFC 9180 fixed vectors; the negative cases (wrong info length, wrong AAD, truncated frame, replayed sequence) | that the JVM half was built on this machine: `cross-impl-bc.json` is read as a committed record from `docs/vectors/jvm`, with its own `status: PASS` and check count |
| `fill.test.mjs` | `content/fill.js` against DOM fixtures: the fields it picks, the values it writes, the events it fires, the cases it refuses (wrong origin, no form, two password fields, hidden inputs, cross-origin iframe), and that it never submits | that a real login page behaves like a fixture; autofill-provider compatibility |
| `relay-settings.test.mjs` | the §6.5/§6.6 relay setting a user types, through the one path the shipped code uses (`protocol/relay-settings.js` → `checkRelayUrl`): shape limits before any network call, the wss-only rule and its loopback exception, what canonicalisation treats as a different relay, that saving a different relay aborts a live pairing, and that nothing the pages can read contains the token value or any 3-character slice of it | that Chrome granted the host permission, which is a user gesture; that the worker's live socket actually closed on a relay change |
| `browser.test.mjs` | that a different manifest key derives a different id, and that Chromium actually loads this manifest: a `--dump-dom` page route and a DevTools worker route, both reading the extension's own probe results, both required to report the same number of checks | that any branded Chrome build accepts unpacked extensions; that the pairing completed against a real phone |

`scripts/browser-harness.mjs` is the browser plumbing the last gate uses, and it runs on its own
too. It needs a browser supplied by the environment through `POCKPASS_CHROME`; the repository
pins no browser binary. Two routes exist because neither is enough alone:

- **page route** - `--dump-dom` with a virtual time budget, no debugging port. The probe page
  renders the QR payload onto a canvas and prints its assertions into `<pre id="out">`, which the
  harness parses. This route proves the shipped modules work in a real Chromium page.
- **worker route** - `--remote-debugging-port` plus a DevTools attach to the extension's module
  service worker, reading `chrome.runtime.id`, the popup path, `self.pockpassWorker.status()` and
  the request-handler table from inside the worker. The worker then opens the probe page itself
  and the harness polls `window.__probeState`, because a module service worker forbids `import()`.

Both routes run the same assertions, which live in `extension/probe/probe-run.js` (no DOM in
them); `extension/probe/probe.js` is only the page glue that draws the canvas and, in the page
route, hands the drawn pixels to the vendored `jsQR` scanner. A pixels-only check is recorded as
`skip` when no scanner exists in that route, so the two routes cannot disagree about what was
measured - and the gate then fails on the count mismatch rather than letting one route look
better than the other.

## How these gates were shown to be able to fail

A gate that cannot fail is not a gate. Thirteen mutations were run against a copy of this tree
(`docs/receipts/probes/` holds the probe scripts): an appended byte in a vendored file, a deleted
vendored file, an unrecorded file, a tampered sha256 in the inventory, a bare third-party
specifier in shipped code, a pin date moved to six days old, a `jsQR` reference in a shipped
module, a replaced manifest key, a second `manifest.json` in a subdirectory, a duplicated
inventory row, drift in a repo-internal copy, a status flag flipped, and a narrowed keep-glob.
Each one was detected, and the narrowed keep-glob case produced 20 failures.
