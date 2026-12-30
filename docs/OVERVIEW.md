# Overview — what pockpass is, and how it works

The one-paragraph version lives in the root `README.md`; this page is the long
version: what the hand-off is and is not, why there is a relay, the four steps
of a session, and the two screens.

## What it is

A credential hand-off between two devices you own:

- **The browser extension** (Manifest V3) shows a QR code for the site you are trying
  to sign in to.
- **The phone app** (Android) scans it, shows you the origin, and asks for your
  fingerprint. On approval it seals one credential — username and/or password — and
  sends it through the relay.
- **Your relay** (a small static Go binary you self-host) carries the sealed bytes
  without being able to read them, and carries the extension's answer back.
- **The extension** decrypts locally and writes the credential into the login form of
  the site the QR was shown for. It fills; it never submits.

What it is **not**: a password manager (it holds nothing after the fill), an autofill
service (the app publishes autofill hints and fills manually, by design — D-AUTOFILL),
or a tunnel to anyone's cloud. The only server in the picture is one you run.

## Why a relay at all

The phone and the browser never talk directly: the phone is on LTE, the browser is
behind a NAT, and a direct connection would require the two to discover each other.
The relay solves discovery and carries bytes, and it must learn nothing:

- it never sees the password, the credential, or the HPKE keys;
- it sees the session id, the role of each connection, and opaque byte counts;
- the browser origin is bound cryptographically into the HPKE `info` field, so the
  relay cannot redirect a credential to a different site.

Everything the relay is allowed to do is listed in `docs/PROTOCOL.md` §5. If the relay
code does something the spec does not allow, the spec wins and the code is wrong.

## How it works

<img src="../assets/flow.svg" alt="Four-step flow: the extension shows a QR code; the phone scans, approves and fingerprints; the relay forwards sealed bytes it cannot read; the extension fills the login form without submitting" width="960">

1. The extension creates an ephemeral session with your relay and renders the QR code
   (120 s lifetime, anchored to the device clock with headroom).
2. The phone scans, shows the origin, and gates the send on a biometric. The camera
   stays off until you tap *Scan*.
3. The credential is sealed with HPKE — the relay's own public key is in the QR — and
   forwarded through the relay as opaque ciphertext. The relay's log lines carry a
   random 8-byte reference per session, never an identifier that links them.
4. The extension decrypts, fills the `autofillHints` fields of the paired origin's
   form, and acknowledges. The phone clears the credential after the fill; the
   extension re-masks the field after 10 s.

The pairing is one phone per session, phone-first, and every deadline in the exchange
is a spec constant with a gate that measures it (`docs/PROTOCOL.md` §5.3.1).

## What you will see

Vector mockups of the two screens (illustrations, not screenshots):

<table>
<tr>
<td width="50%">
  <img src="../assets/mockup-popup.svg" alt="Extension popup mockup: origin example.com wants to sign in, a QR code, waiting-for-phone status, cancel pairing">
</td>
<td width="50%">
  <img src="../assets/mockup-phone.svg" alt="Android approval screen mockup: origin example.com wants to fill your login, masked credential, fingerprint prompt, approve and deny buttons">
</td>
</tr>
</table>

The real screens follow the same dark palette; the approval screen always names the
origin before anything can be sent, and the credential is only ever shown as dots
until you reveal it behind the biometric.