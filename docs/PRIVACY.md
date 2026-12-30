# What pockpass collects — and what it does not

The one-page answer for store listings, reviewers and users: **pockpass collects nothing.**
There are no accounts, no analytics, no telemetry, no crash reporting, no ads, and no
third-party SDKs anywhere in the three implementations. The only data the software ever
handles is the credential you hand off, and it handles it encrypted, end to end, in
transit only.

This page is the source for the Play Store data-safety answers and the Chrome Web Store
privacy tab; the claims below are structural, and each one points at the file or gate
that keeps it true. It describes pockpass 0.2.3 (the version all three implementations
carry in parity); the posture is not version-specific.

## The credential's journey

1. You type a username and password into the browser tab. The extension offers to move
   them to your phone.
2. The phone seals them with HPKE (RFC 9180: X25519-HKDF-SHA256, HKDF-SHA256,
   AES-256-GCM) before anything leaves the device. The page's origin is bound
   cryptographically into the sealed frame's `info` field, so the bytes can only be
   opened by the tab they were addressed to.
3. The relay carries the sealed bytes. It cannot read them: it never sees the password,
   the HPKE keys, or the browser origin, in memory or in any log line. Each session gets
   a random 8-byte log reference, and sessions are ephemeral — the spec's lifetimes
   (extension auth, phone attach, session cap) are constants in `docs/PROTOCOL.md`, and
   §5 of that document lists everything the relay may do. The relay is the untrusted
   middle by design: `README.md` and the protocol treat it as carrying ciphertext it
   cannot open.
4. The browser tab opens the sealed frame and fills the form. **It fills; it never
   submits.** The credential is cleared after the fill and the field is re-masked.

The contract for all of this is `docs/PROTOCOL.md`; the per-item mitigations and their
gaps are in `docs/SECURITY_REVIEW_CHECKLIST.md`.

## The phone app

- **CAMERA** — asked for only when you open the scanner, and used only to decode the
  pairing QR code. Camera frames are decoded on the device (frame → luminance → QR);
  no image or video is stored or transmitted.
- **USE_BIOMETRIC** — the on-device gate in front of a fill. Biometric matching happens
  on the phone; the app never sees or stores biometric data.
- **The credential window is `FLAG_SECURE`** — the platform's own exclusion from
  screenshots and the recents screen while a credential is live.
- **The credential is zeroized** after sealing and after every end of a pairing attempt;
  the log row `credential_zeroize` is emitted by the code that does it.
- **The relay address is what you saved.** A release build dials only the address saved
  in the app's settings, over wss only; launch extras that name a different relay are a
  debug-build affordance (`MainActivity.resolveRelay`, `RelaySettings.resolve`).
- **No storage permissions.** Settings live in the app's private SharedPreferences.
- Debug builds additionally allow the QR-text test extra and a keystore probe; both are
  gated behind the debuggable flag and do not exist in a release build (D-STORE-1).

## The browser extension

- **`host_permissions: https://*/*`** — the extension must be able to reach the login
  form on whatever site you are signing into. It reads the page origin and the form
  fields locally, in the tab, to fill them. Nothing about the page is sent anywhere
  except to your relay, sealed.
- **No remote code** (a Manifest V3 requirement this repo already meets): the extension
  bundles everything it runs.
- **No auto-submit.** Filling a form is the whole job; pressing the site's sign-in
  button stays yours.
- The relay URL you configure is stored in the extension's local storage.

## What talks to the network

Pockpass's code contacts exactly one kind of server: **the relay you configured.** The
phone dials it over wss; the extension connects to it over the same URL. There is no
update check, no phone-home, no license server, no CDN. (Store update mechanisms —
Chrome Web Store and Google Play — are the platform's, not the software's.) The
dependency surface backs this up: the app pins androidx, zxing and BouncyCastle; the
relay pins `gorilla/websocket`; the extension pins `ws`. No analytics or telemetry
library appears in any of them.

## Contact

For privacy questions, security reports, or store-listing contact: **[CONTACT_EMAIL]**
(replace with the published address before submission; the placeholder is deliberate so
the page never ships a stale or wrong contact).

## Store-listing answers, drafted from this page

- **Play Store — Data safety:** Collection: none. Sharing: none. Security practices:
  data is encrypted in transit (HPKE end to end; wss to the user's relay); users can
  request deletion — there is nothing server-side held by the project to delete.
- **Chrome Web Store — Privacy tab:** the extension does not collect or use any data
  transferred to anyone outside the user's own relay; single purpose: hand a credential
  from the user's phone to the user's browser tab.
- **Permission justifications:** CAMERA (pairing QR decode), USE_BIOMETRIC (on-device
  fill gate), host permission (fill the login form on the site the user chooses).
