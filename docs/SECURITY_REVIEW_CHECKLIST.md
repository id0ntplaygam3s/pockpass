# Security Review Checklist

For each item below, one paragraph stating the current mitigation, the evidence (test/commit),
and gaps. This is for a future human reviewer; do not invent fixes that change the protocol.
If a gap needs a protocol decision, put the options in `docs/DECISIONS.md`.

## QR interception

**Mitigation:** The QR code is displayed in extension-owned UI (popup or side panel), never
injected into the page DOM. The QR encodes a short-lived session (TTL ≤ 120 s), and an
attacker must intercept the QR within its validity window and reach the relay before the
legitimate phone. The origin is bound into the HPKE `info` field, so even if an attacker
injects a credential, the extension displays the origin and never auto-submits.

**Evidence:** PROTOCOL.md §6.1 (extension UI ownership), §4.8 (TTL in QR), §4.7 (HPKE
info binding). The relay's `session_created` TTL is configurable (default 60 s). The
extension's popup UI renders the QR in an owned canvas element.

**Gaps:** A screen capture of the QR (e.g., another device photographing the screen) allows
an attacker to replay within the TTL window. The TTL is short but not instantaneous. No
anti-screenshot mechanism is implemented (the app uses `FLAG_SECURE` on credential screens,
but the extension side has no equivalent).

## First-phone-wins race

**Mitigation:** The relay tracks session state and rejects additional phone connections once
one has joined (`attachPhone` returns "session already has a phone"). The first phone to
connect wins the session.

**Evidence:** `relay/server.go` `servePhone` checks `sess.phone != nil` and answers with
`phone_attached`/"session already has a phone".

**Gaps:** The race window is the time between the QR being displayed and the legitimate phone
connecting. An attacker who sees the QR and connects first can inject a forged credential.
The extension displays the origin and filled username but does not auto-submit — the user
must see and approve the submission. This is a social engineering risk, not a protocol
break.

## HPKE base mode not authenticating the sender

**Mitigation:** HPKE base mode (RFC 9180) provides confidentiality from the recipient but does
not authenticate the sender. The relay cannot inject arbitrary ciphertexts because it never
sees the extension's public key (the keypair is generated locally by the extension and only
its public key appears in the QR code).

**Evidence:** PROTOCOL.md §3.4 (HPKE suite selection), §4.7 (HPKE seal/open). The extension
generates its own ephemeral keypair per session.

**Gaps:** HPKE base mode does not authenticate the sender. An attacker who intercepts the QR
and connects to the relay first can send a forged credential that the extension will decrypt
and display. This is acknowledged in PROTOCOL.md §2.2. Mitigations (short TTL, origin
display, user approval) reduce but do not eliminate this risk.

## Extension token handling over wss

**Mitigation:** The extension sends its token (`X-Ext-Token` header) only over wss (TLS).
The relay verifies the token against the configured `POCKPASS_EXT_TOKEN`. Over plain HTTP,
the extension refuses to connect (unless a loopback exception is explicitly enabled).

**Evidence:** `extension/background/service-worker.js` uses `fetch` with `X-Ext-Token`
header. The relay's `handleCreateSession` checks the token. The extension's settings
require TLS for non-loopback relays.

**Gaps:** Over plain HTTP (loopback demo mode), the token is sent in cleartext. This is
documented as a development-only exception. A man-in-the-middle on the loopback interface
could intercept the token, but loopback is a local boundary.

## Session expiry

**Mitivation:** Sessions have a configurable TTL (default 60 s, max 120 s). Expired sessions
are reaped by the relay's `reapLoop` and peers receive `session_expired` (1013). The QR
encodes the expiry as a Unix timestamp, and the phone validates it against its own clock
(with a ±30 s tolerance).

**Evidence:** `relay/session.go` `reap()` checks `now >= s.expiresAt`. `Qr.expiryAllowed()`
validates the expiry window. The relay logs `session_expired` on its own `session` channel
for each expiry.

**Gaps:** Clock skew between the phone and the relay is tolerated (±30 s). If the phone's
clock is significantly wrong, it may accept an expired QR or reject a valid one. No NTP
correction is implemented on the phone.

## Origin validation (including cross-origin iframes)

**Mitigation:** The relay checks the `Origin` header against the extension's registered ID
and origin. The HPKE `info` field binds the origin, so a relay cannot replay a credential
to a different origin. The extension re-checks the top-frame tab origin at fill time
(§6.4).

**Evidence:** `relay/server.go` `handleCreateSession` validates `Origin` and `X-Ext-Token`.
`extension/background/service-worker.js` calls `canonicaliseOrigin` and re-checks the
tab origin in `fillLoginForm`.

**Gaps:** If the extension is loaded in an iframe (unlikely for MV3 extensions, but possible
via `chrome.runtime.connect`), the origin check may not catch it. The extension's
`host_permissions` restrict which origins can trigger pairing, but a hostile page on an
allowed origin could attempt session creation (blocked by the relay's Origin + token check).

## Service-worker suspension

**Mitigation:** The service worker is memory-only: state is module scope, and a restart means
a dead pairing. The UI reports "show a new QR" rather than trying to resume. This is by
design — a restarted worker cannot access the ephemeral keypair or WebSocket.

**Evidence:** `extension/background/service-worker.js` comments document this behavior.
PROTOCOL.md §8.6 (service worker restart kills pairing).

**Gaps:** If the worker is suspended during an active pairing (before the phone connects),
the session remains alive on the relay but the extension cannot respond. The user must
show a new QR. The TTL limits the window of exposure. No `chrome.storage.session` fallback
is implemented (would be a protocol decision).

## Phone-side approval + biometric binding

**Mitigation:** The phone shows the origin from the QR and requires biometric approval
before sending any credential. Biometrics are tied to the Android Keystore via a
`CryptoObject`-backed operation (e.g., HMAC over session_id + origin).

**Evidence:** `android/a1-shell/MainActivity.kt` shows origin, requests biometric approval.
`KeystoreProbe.kt` probes Keystore capabilities.

**Gaps:** Biometric approval is a user action, not a cryptographic binding. If the user
approves without reading the origin, the origin display is a UI-only mitigation.
Biometric bypass (e.g., lock screen with no biometrics enrolled) is handled by showing a
clear error, but the exact behavior depends on the Android version and device.

## Relay compromise

**Mitigation:** The relay is self-hosted by the user. Even if compromised, it cannot read
credentials because all payloads are encrypted with HPKE. The relay only sees session IDs,
timestamps, IP addresses, and frame sizes.

**Evidence:** PROTOCOL.md §2.1 (threat model), §5.7 (relay log rules). The relay log
contains only session log references, not credentials or origins.

**Gaps:** A compromised relay can still disrupt sessions (drop frames, delay connections,
inject close frames). The relay can refuse to create sessions or reject valid connections.
This is a DoS risk, not a confidentiality risk.

## Relay logs

**Mitigation:** The relay logs structured JSON lines containing no credential material, no
tokens, no session IDs, and no browser origins. Each session gets a random 8-byte log
reference so you can correlate lines without leaking identifiers.

**Evidence:** `relay/server.go` `handleCreateSession` generates `logRef` from `rand`.
The log format is documented in `docs/DEPLOYMENT.md` ("Self-hosting the relay").

**Gaps:** The relay logs session creation timestamps, active session counts, and peer
connection events. A correlation attack using timestamps and session counts is theoretically
possible but requires access to the relay's logs. The log reference is random and unguessable,
but it does not prevent timestamp-based correlation.
