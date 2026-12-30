# Pockpass Protocol Specification

**Version:** 3.3.0-draft
**Last Updated:** 2026-11-30
**Status:** Draft — awaiting review

---

## Table of Contents

1. [Overview](#1-overview)
2. [Threat Model](#2-threat-model)
3. [Library Choices](#3-library-choices)
4. [Encryption (HPKE)](#4-encryption-hpke)
5. [Relay API](#5-relay-api)
6. [Anti-Hijack Design](#6-anti-hijack-design)
7. [Credential Schema](#7-credential-schema)
8. [MV3 Architecture](#8-mv3-architecture)
9. [Failure Modes](#9-failure-modes)
10. [Security Properties](#10-security-properties)
11. [Test Vectors](#11-test-vectors)
12. [Development Gates](#12-development-gates)
13. [Future Hardening](#13-future-hardening)

Appendices: [A — Glossary](#appendix-a-glossary) · [B — References](#appendix-b-references) · [C — Changelog](#appendix-c-changelog)

---

## 1. Overview

Pockpass is a self-hosted, serverless password manager. The encrypted vault lives **only** on the user's Android phone. There is no central server, no account, and no cloud vault.

On a Windows PC running Chromium (Chrome/Edge), a browser extension detects a login form and displays a QR code. The user scans it with the phone, sees the requesting website's origin, approves with biometrics, and **exactly one** credential is sent, end-to-end encrypted, to the extension, which autofills it and immediately discards all session data.

Communication between the phone and the extension is relayed through a small, **untrusted**, stateless relay service (Docker, self-hosted) reachable only over the user's Tailscale network. The relay forwards opaque encrypted frames and stores nothing about their contents.

### Design Decisions

- **HPKE base mode** (RFC 9180) for encryption — standard, well-specified, with verified library support on both Android and JavaScript.
- **Info binding**: the session ID, origin, and expiry are bound into the HPKE `info` parameter via SHA-256, so a relay cannot replay a session to a different origin or expiry.
- **First phone connection wins**: the relay tracks session state and rejects additional phone connections once one has joined.
- **No long-term extension identity keys** in this version (see §12).
- **Session creation is extension-only**: only the extension may call `POST /session`; the phone never calls this endpoint.

---

## 2. Threat Model

### 2.1 Adversaries

| Adversary | Capabilities | Mitigated? |
|-----------|-------------|------------|
| **Relay** | Read, modify, drop, replay any frame. Knows session IDs, timestamps, IP addresses, frame sizes. | **Yes** — all payloads are encrypted end-to-end with HPKE. Relay learns nothing about credentials. |
| **Network eavesdropper** | Passive observer on the network path between phone/extension and relay. | **Yes** — WSS + HPKE encryption. |
| **Hostile web page** (same PC, same browser) | Can create QR codes, can connect to the relay, can observe the extension's UI, can try to trick the user. | **Partially** — see §6. A hostile page cannot read credentials, but it can attempt session creation. The relay's Origin + ext_token check blocks this. |
| **Local malware on PC** | Full control of the browser, extension, and PC. | **No** — explicitly out of scope. If the PC is compromised, no client-side protocol can protect the user. |
| **Phone theft + biometric bypass** | Physical access to the phone and a way to bypass biometrics. | **No** — out of scope. The Android Keystore + biometric prompt is the best practical defence. |
| **Relay DoS** | Blocks or floods the relay. | **Partial** — the user can deploy their own relay. DoS prevents credential retrieval but does not leak data. |

### 2.2 HPKE Base Mode — Sender Authentication Limitation

HPKE base mode provides **confidentiality from the recipient** but does **not authenticate the sender**. The relay cannot inject arbitrary ciphertexts because it never sees the extension's public key (the keypair is generated locally by the extension and only its public key appears in the QR code). The real threat is **anyone who captures the QR code and can reach the relay**: the first injected message wins, and the extension will decrypt and display it.

**The relay is trusted for session authorisation** (acceptable because it is self-hosted by the user). The relay decides who may connect to a session but cannot read or forge encrypted payloads.

**Mitigations:**
1. **QR as bearer secret**: The QR code is displayed on the PC (in the extension UI) and contains a short-lived session. An attacker must intercept the QR within its validity window and reach the relay before the legitimate phone.
2. **Fill-time origin verification**: The extension re-checks the top-frame tab origin at fill time (§6.4).
3. **Credential matching on phone**: The phone only releases credentials for matching origins (§6.6).
4. **Extension NEVER auto-submits**: After filling the credential, the extension displays the filled username and waits for the user to submit. The user sees the filled values and can cancel.

### 2.3 Assumptions

- The user's Tailscale network is trusted for relay access.
- The Android device's hardware security module (StrongBox when available) protects the vault key.
- Biometric authentication requires the user's active presence.
- The browser extension is loaded from the official store or a verified unpacked bundle.

### 2.4 Out of Scope

- Compromised PC browser or malware.
- Loss of both the phone and the recovery key.
- Social engineering that convinces the user to approve a credential release to a malicious origin (mitigated by origin display in §6).

---

## 3. Library Choices

### 3.1 HPKE — Android

| Property | Value |
|----------|-------|
| **Library** | Bouncy Castle (`org.bouncycastle:bcprov-jdk18on`) |
| **Maven** | `org.bouncycastle:bcprov-jdk18on:1.87` |
| **Language** | Java (JVM/Android) |
| **HPKE API** | `org.bouncycastle.crypto.hpke.HPKE` — `setupBaseS(pkR, info)` and `setupBaseR(enc, skR, info)` |
| **KEMs** | `kem_X25519_SHA256`, `kem_X448_SHA512`, `kem_P256_SHA256`, `kem_P384_SHA384`, `kem_P521_SHA512`, plus post-quantum (ML-KEM-512/768/1024, X-Wing) |
| **KDFs** | `kdf_HKDF_SHA256`, `kdf_HKDF_SHA384`, `kdf_HKDF_SHA512` |
| **AEADs** | `aead_AES_GCM128`, `aead_AES_GCM256`, `aead_CHACHA20_POLY1305` |
| **Android API** | The `android.crypto.hpke` **package** was added in **API level 35**, but the app-facing classes needed here — `Hpke`, `Sender`, `Recipient`, `Message` — were added in **API level 37**, so the native API cannot be used on API 35 or 36. Reference: [package summary](https://developer.android.com/reference/android/crypto/hpke/package-summary) (level 35) and [`Hpke` class](https://developer.android.com/reference/android/crypto/hpke/Hpke) (`getInstance`, `seal`, `open` — "Added in API level 37"). Bouncy Castle works on all API levels via pure Java |
| **License** | Bouncy Castle Licence |
| **Audit status** | Widely deployed and maintained; not independently audited as a whole but built on well-studied primitives |
| **Last release** | 1.87, published 2026-11-11 (Maven `lastUpdated 20261111102806`; the jar answers `Last-Modified: Wed, 11 Nov 2026 10:24:46 GMT`). This is the newest release of `bcprov-jdk18on` today, and it is 18 days old at the time of writing, so it satisfies §3.5 |
| **Source** | [GitHub](https://github.com/bcgit/bc-java) · [Maven](https://central.sonatype.com/artifact/org.bouncycastle/bcprov-jdk18on) · [Javadoc](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/) |

**Relationship to Android's built-in Conscrypt:** Android 10+ ships a slimmed copy of Bouncy Castle inside Conscrypt, and Conscrypt does not implement HPKE. This protocol calls the Bouncy Castle **lightweight API** directly (see below), so it never depends on which JCA provider `Security.getProvider("BC")` resolves to and is unaffected by the Conscrypt copy. Whether bundling `bcprov-jdk18on` alongside Conscrypt is problem-free on a given device build is a packaging question rather than a protocol one.

> **UNVERIFIED:** not checked on a physical Android device in this environment. Confirm on target devices that a bundled `bcprov-jdk18on` coexists with Conscrypt before shipping (§12.3 Phase 2 gate).

**Bouncy Castle lightweight API:** Bouncy Castle's `crypto.hpke` package is part of the lightweight API and does not require provider registration via `Security.addProvider()`. It can be used directly as `org.bouncycastle.crypto.hpke.HPKE.setupBaseS(pkR, info)`.

### 3.2 HPKE — JavaScript

| Property | Value |
|----------|-------|
| **Library** | [`hpke-js`](https://github.com/dajiaji/hpke-js) |
| **npm** | `@hpke/core@1.10.1`, `@hpke/dhkem-x25519@1.8.1` |
| **Dependencies** | Transitive: `@hpke/common` (required by `@hpke/core` and `@hpke/dhkem-x25519`; see `node_modules/@hpke/common/package.json`). Direct dependencies: `@hpke/core`, `@hpke/dhkem-x25519`. All use the Web Crypto API where available. |
| **AEAD** | AES-256-GCM is **built into** `@hpke/core` (no separate `@hpke/aes-gcm` package exists) |
| **Mode support** | Base, PSK, Auth, AuthPSK |
| **KEMs** | `DhkemX25519HkdfSha256`, `DhkemX448HkdfSha512`, `DhkemP256HkdfSha256`, `DhkemP384HkdfSha384`, `DhkemP521HkdfSha512` |
| **KDFs** | `HkdfSha256`, `HkdfSha384`, `HkdfSha512` |
| **AEADs** | `Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305` |
| **Browser-compatible** | Yes (browsers, Node.js, Deno, Cloudflare Workers, Bun) |
| **License** | MIT |
| **Maintainer** | Ajitomi Daisuke (`dajiaji`) |
| **Audit status** | **Not formally audited.** Library states: "this library has not been formally audited." Passes official RFC 9180 test vectors for all modes. |
| **Last release** | `@hpke/core@1.10.1` 2026-11-08 · `@hpke/dhkem-x25519@1.8.1` 2026-11-08 · `@hpke/common@1.13.0` 2026-11-07 (npm registry publication dates). All three are the registry's current `latest`; the registry contains no newer version. The dates previously printed here (2026-11-18 and 2026-11-14) were not what the registry says — see §3.5 and DECISIONS.md D28 |
| **Source** | [GitHub](https://github.com/dajiaji/hpke-js) · [npm @hpke/core](https://www.npmjs.com/package/@hpke/core) · [npm @hpke/dhkem-x25519](https://www.npmjs.com/package/@hpke/dhkem-x25519) |

**API details:**
- `suite.kem.deriveKeyPair(ikmBuffer)` — derives a keypair from a seed via RFC 9180 §7.1.3
- `suite.createSenderContext({ recipientPublicKey, info })` — creates sender context for base mode
- `suite.createRecipientContext({ recipientKey, enc, info })` — creates recipient context
- `sender.seal(plaintext)` — encrypts and returns ciphertext
- `recipient.open(ciphertext)` — decrypts and returns plaintext
- `sender.export(context, length)` — exports shared secret; first arg is exporter context, second is output length in bytes
- `sender.enc` — the encapsulated key (32 bytes for X25519; this IS the sender's serialized ephemeral public key)

### 3.3 AEAD — Transport Encryption

Both platforms use AES-256-GCM as specified by the HPKE ciphersuite. The HPKE libraries handle nonce management: the nonce for each encryption operation is `nonce = base_nonce XOR seq_num`, where `seq_num` is a 64-bit big-endian counter starting at 0 and incrementing for each message (RFC 9180, Section 5.3).

### 3.4 Local Vault Encryption (Android)

| Property | Value |
|----------|-------|
| **Library** | Google Tink (`com.google.crypto.tink:tink-android:1.17.0`) |
| **Primitive** | AEAD (AES-256-GCM) |
| **Key storage** | Android Keystore (StrongBox when available) |
| **Key protection** | BiometricPrompt with CryptoObject |
| **Audit status** | Maintained by Google cryptographers; widely deployed |

### 3.5 Dependency Provenance and the 14-Day Rule

No dependency may be pinned from a release published less than **14 days** ago. The purpose is to keep a
same-day supply-chain replacement out of the protocol's cryptographic core: a package version has to survive
two weeks in a public registry before this document is allowed to name it. The rule is a measured gate, not an
intention: `python3 docs/receipts/provenance-summary.py --check` (run by CI, `provenance` job) exits non-zero
if any pin is younger than 14 days, has no verifiable publication date, or if a build file names a pin the
measured record does not date.

The dates below come from the registry that publishes each artifact, recorded on **2026-11-30** in
`docs/receipts/provenance/dates.json`. **Age at pin** is the age of the artifact at the moment this
repository pinned it: whole days between the recorded publication date and the committer date of the
commit that first added that pin to the file which declares it. The anchor commit is recorded per pin
in `dates.json` (`pinned_at_commit`, `pinned_at_commit_date`, `age_at_pin_days`, `pin_declared_in`),
computed by `python3 docs/receipts/provenance/anchor-dates.py` and verified from git history by
`python3 docs/receipts/check-spec-pin-dates.py`, which refuses a pin whose anchor is not an ancestor
of HEAD or is not the commit that introduced it. An age measured this way is a fact about history: it
does not move when the calendar does, and it can only change when a pin changes.

| Pinned item | Published | Age at pin | Measured from |
|---|---|---|---|
| `@hpke/core@1.10.1` | 2026-11-08 | 21 d | registry.npmjs.org `time` map |
| `@hpke/dhkem-x25519@1.8.1` | 2026-11-08 | 21 d | registry.npmjs.org `time` map |
| `@hpke/common@1.13.0` (transitive) | 2026-11-07 | 22 d | registry.npmjs.org `time` map |
| `github.com/gorilla/websocket v1.5.3` (vendored) | 2024-06-14 | 898 d | proxy.golang.org `v1.5.3.info` |
| `org.bouncycastle:bcprov-jdk18on:1.87` | 2026-11-11 | 18 d | repo1.maven.org `maven-metadata.xml` + jar `Last-Modified` |
| `com.google.crypto.tink:tink-android:1.17.0` (§3.4, Phase 2 only, still unused) | 2025-03-13 | 626 d | repo1.maven.org jar `Last-Modified` (Maven publishes no release date for it) |
| Kotlin compiler 2.2.0 (JVM/Kotlin gates only) | 2025-06-23 | 524 d | api.github.com JetBrains/kotlin releases |
| `golang 1.25.14` / `golang:1.25.14-bookworm` | 2026-08-19 | 103 d | go.dev release page; image annotation 2026-08-19 |
| Node 22.23.4 / `node:22.23.4` | 2026-10-20 | 41 d | nodejs.org `dist/index.json`; image created 2026-11-05 |
| Alpine 3.23 branch / `alpine:3.23` (the image is 3.23.8) | 2025-12-03 | 362 d | alpinelinux.org/releases, v3.23 branch; image created 2026-11-05 |
| `tailscale/tailscale:v1.104.7` | 2026-11-12 | 17 d | api.github.com tailscale/tailscale releases (youngest pin in the table) |
| Temurin `jdk-21.0.5+11` / `eclipse-temurin:21.0.5_11-jdk` | 2024-10-16 | 774 d | api.github.com adoptium/temurin21-binaries releases; image created 2025-01-22 |
| `actions/checkout` v7.0.1, pinned as commit `3d3c42e5…` | 2026-07-20 | 132 d | api.github.com actions/checkout releases |

The smallest margin is `tailscale/tailscale:v1.104.7` at 17 d and `bcprov-jdk18on:1.87` at 18 d, both
above the 14-day rule; `docs/receipts/m1-2026-12-02-b12-anchored-pin-age.md` lists the margin for every
row and the anchor each margin is measured from.

**What the rule excludes, measured on the same day.** The rule is not satisfied by accident: the newest
available version of several pinned things is too new to pin. `nodejs.org` lists v27.0.0-alpha.0.2.0
(2026-11-25) and v27.0.0-alpha.0.1.1 (2026-11-16); go.dev currently branches go1.27 (2026-08-19) and go1.26;
alpinelinux.org lists branch 3.24 above 3.23; JetBrains/kotlin currently lists v2.5.0-RC2 and v2.4.21 above
2.2.0. `golang:1.26.11` was considered and rejected for that reason (BLOCKERS.md B6). Nothing in this
document pins a newest-available version.

**Content verification.** Age answers "was this available for two weeks"; it does not answer "are these the
bytes upstream published". Those are separate claims, measured separately by
`python3 docs/receipts/verify-pin-content.py`:

| Pin | Upstream evidence | Result |
|---|---|---|
| `github.com/gorilla/websocket v1.5.3` (19 vendored files) | zip from `proxy.golang.org`, sha256 `dbbd31dd…3a76` (78,401 B); `go.sum` `h1:` against `sum.golang.org` | 19/19 files byte-identical; both `h1:` hashes match |
| `@hpke/core@1.10.1`, `@hpke/dhkem-x25519@1.8.1`, `@hpke/common@1.13.0` | registry `dist.integrity` against `package-lock.json` `integrity` | 3/3 match |
| `org.bouncycastle:bcprov-jdk18on:1.87` | Maven Central `.jar.sha256` `12d2d3dd…b9aa` | matches the jar the JVM gate downloads and hashes |
| Node 22.23.4 tarball (smoke job) | nodejs.org `v22.23.4/SHASUMS256.txt` `1805bcd3…e9ce` | matches the hash recorded in §10.3 and the CI comment |
| Kotlin compiler 2.2.0 zip | JetBrains publishes `kotlin-compiler-2.2.0.zip.sha256` `1adb6f1a…16932` next to the asset | matches the zip the Kotlin gate downloads and the pin in the draft gate script |
| `eclipse-temurin`, `golang`, `node`, `alpine`, `tailscale/tailscale` | registry-reported digest for the tag | 5 DIGEST_MATCH, 0 MISMATCH |
| `com.google.crypto.tink:tink-android:1.17.0` | Maven publishes only `.sha1`/`.md5` and a detached PGP `.asc` for it — no `.sha256` | recorded, not verified: no local copy exists because nothing depends on it yet |

**The limit of these checksums.** Every upstream value above is published by the same party, on the same
channel, that publishes the artifact: JetBrains publishes the `.sha256` next to the zip, Maven Central next to
the jar, nodejs.org next to the tarball. Such a checksum detects a truncated or later-replaced download; it
does **not** survive the publisher itself being compromised, and it is not a signature. The two mechanisms
here that do provide a partly separate trust path are `sum.golang.org` (which signs the Go module hashes) and
the container-registry digests. Maven Central's detached PGP `.asc` for `tink-android` is the strongest
mechanism available in any of these registries — on the one artifact this repository does not use. Whether
this project should require detached signatures, and for which dependencies, is a Phase 0 decision
(BLOCKERS.md B5), not something this version asserts.

**What this section does not claim.** There is no published `pockpass-relay` image, so the relay image has no
digest to pin; `docker build -q` prints a config digest, which is not comparable across rebuilds
(DECISIONS.md D26). Pin digests for the *base* images are pinned in the build files, and the digests of the
generated test artifacts are recorded in §11.4.

---

## 4. Encryption (HPKE)

### 4.1 Ciphersuite

```text
DHKEM_X25519_HKDF_SHA256 / HKDF_SHA256 / AES_256_GCM
```

This ciphersuite is identified by the RFC 9180 algorithm identifiers:

| Component | RFC 9180 ID | Value |
|-----------|-------------|-------|
| **KEM** | `kem_id` | `0x0020` (DHKEM_X25519_HKDF_SHA256) |
| **KDF** | `kdf_id` | `0x0001` (HKDF_SHA256) |
| **AEAD** | `aead_id` | `0x0002` (AES_256_GCM) |

It uses:
- **KEM**: X25519 key encapsulation with HKDF-SHA256
- **KDF**: HKDF-SHA256
- **AEAD**: AES-256-GCM (96-bit nonce, 16-byte tag)

In Bouncy Castle, these correspond to constants `kem_X25519_SHA256`, `kdf_HKDF_SHA256`, `aead_AES_GCM256`.

### 4.2 Mode

**Base mode** (RFC 9180 Section 3.1). The sender encrypts using the recipient's public key. No pre-shared key or sender authentication is used.

### 4.3 Info Parameter

The HPKE `info` parameter binds contextual data into the encryption key schedule. Both sender (phone) and recipient (extension) MUST compute the same `info` value.

**Format:** `info = SHA-256(version_label || len32be(session_id) || session_id || len32be(origin) || origin || len32be(expiry))`

Where:
- `version_label` = `"pockpass-v1"` (ASCII, 11 bytes)
- `len32be(s)` = 4-byte big-endian unsigned integer encoding of `s.length`
- `session_id` = hex-encoded 128-bit session ID (lowercase, 32 ASCII chars)
- `origin` = canonical origin (e.g., `https://example.com`, 18 ASCII chars)
- `expiry` = hex-encoded big-endian unsigned 32-bit Unix timestamp (UTC, 8 ASCII chars)

The output is always exactly **32 bytes** (SHA-256 digest), regardless of input lengths. This fixed-length format avoids variable-length info that could be vulnerable to length-extension-style ambiguities.

**Example raw input (before hashing):**
```text
"pockpass-v1" || len32be("a3a4a5a6a7a8a9aaabacadaeafb0b1b2") || "a3a4a5a6a7a8a9aaabacadaeafb0b1b2" || len32be("https://bank.example.com") || "https://bank.example.com" || len32be("67748580") || "67748580"
```

**Origin canonicalisation:** The origin MUST be the full scheme + host + port (if non-standard). No trailing slash, no path, no query string. E.g., `https://example.com:8443/path` → `https://example.com:8443`.

### 4.4 Message Flow

```text
Extension                        Relay                         Phone
   |                               |                               |
   |  POST /session                |                               |
   |  (session_id, ttl)            |                               |
   |  ----->                       |                               |
   |  <----- 201 Created          |                               |
   |                               |                               |
   |  WS /connect?session_id=...&role=extension                    |
   |  <---- WS open -------------->                               |
   |                               |                               |
   |  [auth frame]                 |                               |
   |  ----->                       |                               |
   |  <----- auth_result           |                               |
   |                               |                               |
   |  [QR displayed in extension   |                               |
   |   popup/side panel]           |                               |
   |                               |                               |
   |                               |  User scans QR on PC screen,  |
   |                               |  phone validates origin &     |
   |                               |  expiry, user approves with   |
   |                               |  biometrics                   |
   |                               |                               |
   |                               |  WS /connect?session_id=...&role=phone
   |                               |  <---- WS open ------------->
   |                               |                               |
   |  [peer_joined]                |  <---- peer_joined --------->
   |  <----- peer_joined ----------                               |
   |                               |                               |
   |                               |  [HPKE encrypted credential]  |
   |                               |  <--- enc || ciphertext -----
   |                               |                               |
   |  [ack (exporter-keyed AES-   |                               |
   |   GCM, not HPKE enc||ct)]    |                               |
   |  <--- nonce||ct||tag --------                               |
   |                               |                               |
   |  WS close                     |  WS close                   | WS close
   |  <---- WS close ------------->                               |
   |                               |                               |
```

**Key rules:**
1. **Only the extension creates sessions** via `POST /session`. The phone never calls this endpoint.
2. **Only the extension connects first** via WebSocket. The phone connects after the user scans the QR and approves with biometrics.
3. **First phone connection wins**: if a second phone attempts to connect to an active session, the relay rejects it.
4. The session does **not** close when the phone joins — it remains open until any side disconnects, TTL expires, or the E2E frame cap is reached.
5. **peer_joined is sent only after the phone is actually bound** to the session (i.e., after the phone's WebSocket is accepted by the relay).
6. The ack is **exporter-keyed AES-256-GCM** (not HPKE `enc||ct`), derived from the HPKE exporter secret before the extension wipes its private key.

### 4.5 Sender (Phone) — Encrypt

1. Construct `info` from QR data using the SHA-256 format (§4.3).
2. Call `createSenderContext({ recipientPublicKey, info })` using the extension's public key from the QR and the computed `info`.
3. Call `sender.seal(plaintext)` to encrypt the credential payload.
4. The `enc` value (32 bytes for X25519) **is the sender's serialized ephemeral public key** — this is defined by RFC 9180 §3.1 for base mode.
5. Send `enc || ciphertext` to the extension via the relay WebSocket.

The ciphertext is AES-256-GCM encrypted payload (variable length + 16-byte tag).

### 4.6 Recipient (Extension) — Decrypt

1. Receive `enc || ciphertext` from the relay WebSocket.
2. Call `createRecipientContext({ recipientKey, enc, info })` using the extension's private key, the received `enc`, and the stored `info`.
3. Call `recipient.open(ciphertext)` to decrypt.
4. **Before wiping keys**, call `recipient.export("pockpass-ack-exporter", 32)` to derive the ack key (see §4.7).
5. **Accept exactly one credential message per session.** Immediately wipe the ephemeral private key from memory and close the session. This is the replay defence: even if the same `enc || ciphertext` is sent again, the private key no longer exists to decrypt it.

### 4.7 Ack Message

The extension sends an acknowledgment back to the phone using the **HPKE exporter secret** (RFC 9180 Section 5.3):

1. Both sides compute `exporterSecret = recipient/exporterSecret("pockpass-ack-exporter", 32)`. The extension calls `export()` on its **recipient** context (created in §4.6) **before** wiping the private key.
2. The ack message is encrypted separately using AES-256-GCM with:
   - Key: first 32 bytes of `exporterSecret`
   - Nonce: random 96-bit value
   - AAD: `"pockpass-ack"` (ASCII)
3. The ack format is: `[nonce (12 bytes)][ciphertext][tag (16 bytes)]`.

> **Note:** The ack is not HPKE-encrypted because the extension does not have a public key to encrypt to (it has the private key). The exporter secret provides a shared symmetric key derived from the same HPKE key schedule, ensuring the ack is bound to the same session.

### 4.8 QR Payload Schema

The QR code encodes a compact binary payload, then base64url-encodes it (no padding). The phone decodes the QR, parses the binary, and validates each field.

**Binary layout:**

| Offset | Field | Size | Description |
|--------|-------|------|-------------|
| 0 | `version` | 1 byte | Always `0x01` |
| 1 | `session_id` | 16 bytes | Raw 128-bit session ID (not hex-encoded) |
| 17 | `public_key` | 32 bytes | Extension's X25519 public key (raw, not hex-encoded) |
| 49 | `origin_len` | 1 byte | Length of origin in UTF-8 bytes (0–255) |
| 50 | `origin` | `origin_len` bytes | Canonical origin (§7.3), UTF-8 encoded |
| 50 + `origin_len` | `expiry` | 4 bytes | Unix timestamp (big-endian uint32) |

**Total size:** 54 + `origin_len` bytes. For a typical origin like `https://example.com` (19 bytes): **73 bytes**.

**Encoding:**
1. Construct the binary payload.
2. Base64url-encode (RFC 4648 §5, no padding).
3. Display as a QR code in **byte mode**. The QR content is the base64url **string**, not the binary payload, so the QR version is chosen by the character count of that string (see the size table below).

**Size table:**

| Origin length | Binary payload | QR content (base64url chars) | Minimum QR version at EC level M |
|---------------|----------------|-----------------------------|----------------------------------|
| 19 bytes (`https://example.com`) | 73 bytes | 98 characters | Version 6 (106 bytes) |
| 24 bytes (`https://bank.example.com`) | 78 bytes | 104 characters | Version 6 (106 bytes) |
| 34 bytes | 88 bytes | 118 characters | Version 7 (122 bytes) |
| 50 bytes | 104 bytes | 139 characters | Version 8 (152 bytes) |
| 255 bytes (maximum, §4.8) | 309 bytes | 412 characters | Version 15 (412 bytes) |

**Note:** ISO/IEC 18004 byte-mode capacity at error correction level M (≈15% recovery) is 62 bytes at Version 4, 84 at Version 5, 106 at Version 6, 122 at Version 7, 152 at Version 8, 251 at Version 11 and 412 at Version 15. The size table takes `binary = 54 + origin_len` and `QR content characters = ceil(binary x 4 / 3)` (base64url, RFC 4648 §5, no padding), then picks the smallest version whose M capacity fits it. ECC level is Medium (M). The scanner library must decode byte-mode QR codes whose content is a base64url string (for example ZXing or ML Kit); `docs/vectors/check-doc-vectors.mjs` recomputes every row of this table in CI (§11.5).

**Phone validation steps (strict parsing):**
1. Decode base64url → raw bytes (reject if invalid base64url characters or incorrect padding).
2. Verify the payload is at least 54 bytes (minimum size with 0-byte origin). Reject if shorter.
3. Verify `version` equals `0x01`. Reject if different.
4. Verify `session_id` is exactly 16 bytes.
5. Verify `public_key` is exactly 32 bytes.
6. Verify `origin_len` is at most 255 and `50 + origin_len + 4` equals the total payload length. Reject if mismatched.
7. Extract `origin` bytes, validate as UTF-8. Canonicalise it (§7.3). Reject if canonicalisation fails.
8. Verify `expiry` is a valid Unix timestamp. **Clock tolerance:** Reject if `now > expiry + 30` (expired with 30s grace) or `expiry > now + 120 + 30` (too far in future: max TTL 120s + 30s tolerance).
9. **Reject any payload with extra bytes** beyond the expected size — no unknown trailing data is allowed.
10. Display the origin to the user and request biometric approval.

**No unknown fields:** The protocol defines all fields. Any payload with extra bytes after the expiry field is rejected. No future-version forward compatibility is assumed — the phone rejects payloads it does not understand.

**Boundary vectors for step 8.** With `max_ttl = 120` and `tolerance = 30`, `expiry` is accepted if and only if `now − 30 ≤ expiry ≤ now + 150`. Vectors around every boundary (each otherwise a well-formed payload: version `0x01`, 16-byte session id, 32-byte key, valid origin, exact length):

| `now` | `expiry` | Reject? | Reason |
|---|---|---|---|
| 1709683200 | 1709683170 | accept | exactly `now − 30`, the past-side tolerance boundary |
| 1709683200 | 1709683169 | **reject** | 1 s older than the tolerance window |
| 1709683200 | 1709683200 | accept | `expiry == now`: no tolerance consumed |
| 1709683200 | 4294967295 | **reject** | maximum uint32 expiry, 40 days past the window (step 8 upper bound) |
| 1709683200 | 1709683350 | accept | exactly `now + max_ttl + tolerance` = `now + 150` |
| 1709683200 | 1709683351 | **reject** | 1 s beyond the maximum lifetime |

**Vector corpus:** the same pairs are recorded in `docs/vectors/vectors.json` under
`qr.expiry_window`, each as a complete base64url payload a phone parser can be handed, together with
`max_ttl_seconds` and `clock_tolerance_seconds`. `docs/vectors/check-doc-vectors.mjs` recomputes every
row's verdict from the rule above, checks the document's pairs against the corpus, and checks that each
corpus payload decodes to `54 + origin_len` bytes with `expiry` in its last four bytes (§11.5).

**Example (before base64url, for `https://bank.example.com`):**

```text
Binary (hex, 78 bytes):
01 a3a4a5a6a7a8a9aaabacadaeafb0b1b2
475a431e5e0f7a19112dc2fa1ffd2371ecd38f54af46814bf0b27e1ebd6a0d58
18 68747470733a2f2f62616e6b2e6578616d706c652e636f6d
67748580
```

```text
Base64url (104 characters):
AaOkpaanqKmqq6ytrq-wsbJHWkMeXg96GREtwvof_SNx7NOPVK9GgUvwsn4evWoNWBhodHRwczovL2JhbmsuZXhhbXBsZS5jb21ndIWA
```

---

## 5. Relay API

### 5.1 Overview

The relay is a stateless, untrusted forwarder. It manages session lifecycle but cannot read or modify encrypted payloads.

**Security requirements:**
- All WebSocket endpoints require **WSS** (WebSocket over TLS). Cleartext WS is rejected, by the mechanism in section 5.1.1.
- The relay runs behind Tailscale; external access is not permitted.
- All state is in-memory; no persistence.

#### 5.1.1 Transport Enforcement and Proxy Headers

The relay normally does not terminate TLS itself: a sidecar (Tailscale Serve, nginx, Caddy) terminates it and forwards to a cleartext listener the relay keeps on a loopback or private-network interface only. That means the relay cannot observe TLS directly, and section 5.1 is enforced as follows.

1. **A forwarded assertion counts only when the peer that sent it is one the operator named.** `TRUSTED_PROXIES` is a comma-separated list of IP addresses and CIDR prefixes: the addresses the operator's proxy really connects from. A request counts as TLS if the relay terminated TLS itself, **or** if the TCP peer address lies inside `TRUSTED_PROXIES` **and** that peer set `X-Forwarded-Proto: https`. Only an exact match on `https` counts (compared in constant time); `HTTPS`, `https,http`, or an absent header do not. A header is an assertion made by whoever sends it, so it is evidence about a peer only when that peer's address was chosen to be believed. With `TRUSTED_PROXIES` empty — the default — no forwarded header is evidence at all.
2. **`TRUSTED_PROXIES` is parsed strictly, and an invalid value stops the relay.** Every entry must parse as an IP address or a CIDR prefix. A bare address means that one address (`/32`, or `/128` for IPv6); prefixes are stored masked; a link-local zone is dropped from an address; and a prefix covering every address (`0.0.0.0/0`, `::/0`) is refused with `would trust every address; name the proxy instead`, because two characters would otherwise turn the rule off while the configuration still claimed a trusted proxy.
3. **`REQUIRE_TLS_HEADER=true` is the enforcement switch.** When set, a request that satisfies neither rule of 1 is refused with HTTP 403 and body `{"error":"tls_required"}`, before session lookup, Origin checks, or rate limiting. A WebSocket upgrade is refused at the HTTP layer, so the client never obtains a WebSocket connection and never sees a close code. Deployments MUST set it.
4. **Cleartext is therefore unreachable.** With the switch set, `ws://` cannot connect to the relay even from the same host, which is what section 5.1 means by rejecting cleartext WS.
5. **`REQUIRE_TLS_HEADER=true` with `TRUSTED_PROXIES` empty is the fail-closed posture, and the relay says so out loud.** Nothing but a genuine TLS connection is accepted, and a sidecar's `X-Forwarded-Proto` is refused as confidently as a hostile client's. At startup the relay logs `no_trusted_proxies_named`, because an operator who lands in this combination usually meant to name a proxy and instead locked it out.
6. **`X-Forwarded-For` is read only from a named proxy**, only its first entry that parses as an IP address, and only as the section 5.6 rate-limit key. It is never used to authorise anything, and it no longer depends on `REQUIRE_TLS_HEADER`: a deployment that terminates TLS on the same host still has to name that proxy before its forwarded addresses mean anything. When no proxy is named, the key is the TCP peer address, so a client cannot widen its own budget by writing a header.
7. **`REQUIRE_TLS_HEADER=false` means development only.** The relay accepts cleartext, logs a warning naming the setting at startup (`tls_header_not_required`), and must not be reachable from any network a hostile peer can reach. `TRUSTED_PROXIES` still governs rule 6.
8. **The proxy MUST forward `Upgrade` and `Connection` unchanged, MUST NOT buffer WebSocket messages**, MUST set `X-Forwarded-Proto` and `X-Forwarded-For`, and MUST be named in `TRUSTED_PROXIES`; a proxy that is not named is, to this relay, an ordinary client. Its read timeout MUST exceed the relay keepalive interval of section 5.3.

The three deployments that follow, each measured by `relay/proxy_test.go` and by the smoke suite's `tls` and `tls-unnamed` groups:

| Deployment | `REQUIRE_TLS_HEADER` | `TRUSTED_PROXIES` |
|------------|----------------------|-------------------|
| relay-only under Tailscale Serve, no HTTP hop in front of it | `false` | unset (Serve terminates TLS on the tailnet; the relay has no forwarded assertion to believe) |
| the shipped `docker-compose.yml`: relay behind the `tailscale` service on the compose network | `true` | that compose network, e.g. `10.220.0.0/24` |
| relay behind nginx or Caddy on the same host | `true` | `127.0.0.1` (and `::1` if the proxy resolves to IPv6 loopback) |

### 5.2 POST /session

Creates a new session. **Only the extension role may call this.** The phone never calls this endpoint.

**Request headers:**
| Header | Required | Value |
|--------|----------|-------|
| `Origin` | Yes | Must equal `chrome-extension://<pinned_extension_id>` |
| `X-Ext-Token` | Yes | The relay access token (see §6.5) |

**Request body:**
```json
{
  "session_id": "hex-encoded 128-bit random",
  "ttl": 60
}
```

| Field | Type | Constraints |
|-------|------|-------------|
| `session_id` | string (hex) | Exactly 32 hex characters (16 bytes) |
| `ttl` | integer | 1–120 seconds, capped by relay |

**Response:**
- `201 Created`: Session created. Body contains `{"session_id": "...", "expires_at": "2026-01-01T00:00:00Z"}`
- `400 Bad Request`: Invalid session_id or ttl
- `401 Unauthorized`: Missing or invalid Origin header, or invalid ext_token
- `409 Conflict`: Session already exists (duplicate creation attempt)

**Relay behavior:**
- Stores `session_id → { extension_ws, phone_ws, created_at, expires_at }` in memory.
- Enforces TTL from relay's own clock (not the client-provided value).
- Rejects `ttl > 120`.

### 5.3 WS /connect

Bidirectional WebSocket endpoint. Both extension and phone connect here, distinguished by the `role` query parameter.

**Query parameters:**
| Parameter | Required | Value |
|-----------|----------|-------|
| `session_id` | Yes | The session ID from POST /session |
| `role` | Yes | `extension` or `phone` |

**WebSocket upgrade Origin checks:**

| Role | Origin check |
|------|-------------|
| **Extension** (`role=extension`) | The HTTP Upgrade request's `Origin` header MUST equal `chrome-extension://<pinned_extension_id>` (the extension's pinned ID from `manifest.json` §6.2b). If the Origin does not match, the relay rejects the upgrade with HTTP 403. |
| **Phone** (`role=phone`) | If the HTTP Upgrade request includes an `Origin` header that looks like a browser Origin (i.e., any `Origin` header present), the relay rejects the upgrade with HTTP 403. This prevents a hostile web page from connecting as a phone. |

**Authentication:**

| Role | Method |
|------|--------|
| **Extension** (`role=extension`) | First frame MUST be `{"type":"auth","token":"<ext_token>"}`. Relay verifies the token and, if valid, binds the connection to the session's extension role. The token is compared using **constant-time comparison** to prevent timing attacks. If the first frame is missing, invalid, or the token does not match, the relay closes the connection immediately. The first auth frame is **never logged**. Row A of §5.3.1: the relay waits **3 s** for that first frame, and an extension that never sends one is answered `auth_result{status:"fail"}` and closed with 1008. |
| **Phone** (`role=phone`) | No authentication frame required. The relay binds a phone only to a session whose extension is authenticated. If the extension is already authenticated the phone is bound immediately; otherwise the relay holds the phone connection open for at most **10 s** (row B of §5.3.1, measured from the phone's connect and capped at the remaining session lifetime) while the extension finishes its auth handshake, then closes the phone connection and the session with a `relay_error` frame whose code is `no_extension_attached`. A phone is never bound to a session with no extension, or to one whose extension fails to authenticate. |

> **Why send the token in the first WebSocket message?** Browsers cannot set custom HTTP headers on WebSocket upgrades — the `WebSocket` constructor does not accept a `headers` option, and the `extraHeaders` option is non-standard and not supported in Chrome. Query strings are logged by proxy servers, load balancers, and relay access logs. Sending the token as the first message after the WebSocket opens avoids both problems.

**Frame forwarding rules:**
- Frames from extension are forwarded to phone and vice versa.
- The relay **does not inspect, modify, or log** E2E frame contents (except for the first-frame auth check on the extension connection, which is never logged).
- Maximum E2E frame size: 10 KB (enforced by relay).

**Frame caps (redefined):**

| Frame type | Per-session cap | Rate limit |
|------------|----------------|------------|
| **Binary E2E frames** (HPKE-encrypted payloads: credential, ack) | **2** per session | N/A |
| **Control frames** (JSON, relay-interpreted) | No hard cap | 10/second per session |
| **Keepalive frames** (application-level text) | No hard cap | 1/5 seconds per peer |
| **Error frames** (JSON text, peer-forwarded) | No hard cap | 10/second per session |

The E2E frame cap of 2 reflects the protocol's design: one credential message (phone → extension) and one ack (extension → phone). Once both have been exchanged, the relay closes the session. Error frames are JSON text frames (not binary) and do not count toward the E2E cap. Control frames and keepalive frames are also exempt.

The keepalive rate limit is measured **per peer**, never shared between the two peers of a session: each peer may send one `{"type":"keepalive"}` frame every 5 s. The relay's own `relay_keepalive` frames are not peer frames and never consume a peer's allowance. A budget shared between the peers would let one live peer spend the other's allowance, which is how a session ends up dropping the peer that was never the problem (§5.3.1, and DECISIONS D27).

#### 5.3.1 Phase Deadlines

Every timeout that ends a pairing is one of these rows. A row deadline is **armed by the protocol event that opens the phase and cancelled by the protocol event that closes it**, and nothing else moves it: not a read, not a text frame, not a keepalive, not the other peer being alive. A deadline is never armed past the session's own expiry, because the §4.8 lifetime is the outer bound of every phase.

| Row | Phase | Anchored at | Deadline | Close code | `relay_error` code | Env override (§12.2) |
|-----|-------|-------------|----------|------------|--------------------|----------------------|
| A | Extension auth | Extension's WebSocket upgrade | **3 s** | 1008 | none: `auth_result{status:"fail"}` (§5.4.5) | none |
| B | Phone waits for an authenticated extension | The **phone's** connect | **10 s**, capped at the remaining session lifetime | 1013 | `no_extension_attached` | none |
| C | Extension waits for a phone | — | **no deadline** (§5.2: an open session may hold an authenticated extension until its lifetime ends) | 1013 | `session_expired` | none |
| D | Phone sends the credential | The phone is bound to an authenticated extension | **10 s**, capped at the remaining session lifetime | 1013 | `phone_send_timeout` | `PHONE_SEND_TIMEOUT_SECONDS` |
| E | Extension sends the ack | — | **no deadline** (bounded by row F) | 1013 | `session_expired` | none |
| F | Extension answers with the ack | The credential is forwarded to the extension | **10 s**, capped at the remaining session lifetime | 1013 | `extension_ack_timeout` | `ACK_TIMEOUT_SECONDS` |
| G | Session lifetime | `POST /session` | `expiry - iat`, **1..120 s** (§4.8) | 1013 | `session_expired` | none (120 s is a spec constant) |
| H | Relay liveness write | Joining the session | a `relay_keepalive` write every **20 s** to each peer; it is not a deadline and closes nothing | — | — | `RELAY_KEEPALIVE_SECONDS` |

Rules:

1. **Silence is not death.** A peer that sends nothing while it is *waiting for the other peer* (rows C and E) is not dropped by any silence deadline. The bound on that wait is the session lifetime, and the answer the client gets is `session_expired` with 1013 — a code that tells the client to regenerate the QR — not 1001. This replaced a read-idle deadline (`IDLE_TIMEOUT_SECONDS`, 45 s at the default settings) that closed such a peer with 1001 and no `relay_error`; see DECISIONS D27 and D31.
2. **A live peer cannot buy silence for a silent one.** Because a deadline is only armed and cancelled by protocol events, the other peer's frames, keepalives and the relay's own `relay_keepalive` writes cannot push a row A/B/D/F deadline out.
3. **The lifetime wins the tie.** When a phase deadline would only have run for as long as the session was going to live anyway, no timer is armed for that phase and the reap loop reports `session_expired` to both peers, so the reason a session ended is not a matter of scheduling (§4.8, §12.2).
4. Every deadline that fires sends the row's `relay_error` code to **both** peers before closing both with the row's close code, and logs one `phase_deadline` WARN line carrying the session's `log_ref` and the row's name (§9, §12.2). No timing, duration or peer identity is logged beyond `log_ref` and the row name.
5. A client MUST NOT rely on the wall-clock length of a deadline; it MUST act on the `relay_error` code and the close code (§5.4.5). Deadlines exist to bound state, not to be a protocol contract.
6. Row A (3 s) and row B (10 s) are spec constants: §5.3.1 lists no env override for either. Rows D and F are configurable within **5..120 s**, and each armed deadline is additionally capped at the remaining session lifetime. Row G's 120 s cap is a spec constant of the relay build, not a setting. A row D or F value outside 5..120 makes the relay refuse to start.
7. Row H is a write, not a deadline: the relay writing to a peer says nothing about that peer's liveness, so it is exempt from the peer frame caps and rate limits of §5.3, and it does not reset any deadline.

**Session lifecycle:**
1. The extension calls `POST /session` to create the session.
2. The extension connects to `WS /connect?session_id=...&role=extension` and sends the auth frame. The relay verifies the token (constant-time comparison) and binds the connection to the session's extension role. The session is now **live with an authenticated extension attached**.
3. The phone connects to `WS /connect?session_id=...&role=phone`. The relay checks that the session exists and is live; an unknown or expired session id is answered with HTTP 403 before the upgrade. If the session has an authenticated extension the phone is bound immediately. If the extension is still inside its 3 s auth window, the phone waits at most 10 s for that handshake to succeed (§5.3 Authentication); when the window expires the relay sends `relay_error` with code `no_extension_attached` and closes both the connection and the session.
4. **First phone connection wins**: if a second phone attempts to connect to an active session, the relay rejects it with a close frame.
5. The session does **not** close when the phone joins — it remains open until: any side disconnecting, TTL expiry, a phase deadline of §5.3.1, or the E2E frame cap (2) is reached.
6. Session state is freed immediately on close.

There is no additional per-connection idle deadline. A connection is only ever closed by one of the events above, by a frame-rule violation of §5.4 (1008), or by the peer's own transport closing.

### 5.4 Relay Framing

The relay distinguishes between **control frames** (JSON strings), **peer-forwarded text frames**, and **E2E frames** (opaque binary payloads).

#### 5.4.1 Relay-Generated Control Frames

These frames are generated by the relay and sent to one or both peers. The relay interprets these and injects them into the frame stream.

| Frame | Direction | Schema |
|-------|-----------|--------|
| `auth_result` | Relay → Extension | `{"type":"auth_result","status":"ok"\|"fail"}` |
| `peer_joined` | Relay → Extension + Phone | `{"type":"peer_joined","role":"phone"\|"extension"}` |
| `relay_error` | Relay → Either peer | `{"type":"relay_error","code":"<relay_code>","message":"<fixed message>"}` |
| `relay_keepalive` | Relay → Either peer | `{"type":"relay_keepalive"}` |

Relay-generated frames use frame types that a peer is **not allowed** to send (§5.4.2), so a peer cannot imitate one. `relay_error` is deliberately distinct from the peer-forwarded `error` frame of §5.4.2: a `relay_error` is always followed by the relay closing that connection or the session, whereas a peer `error` is an untrusted hint that leaves the session open. `relay_keepalive` is the relay's own liveness frame (§5.3); it is not on the peer-forwarded allowlist, and a peer liveness frame is the `{"type":"keepalive"}` frame of §5.4.2.

Every `relay_error` code and message is a fixed string the relay chooses (`extension_attached`, `phone_attached`, `no_extension_attached`, `phone_send_timeout`, `extension_ack_timeout`, `frame_rejected` and its sub-codes, `session_expired`, `auth_failed`, …); nothing a client sent is ever echoed back into a frame or a log.

These frames **do not count** toward the E2E frame cap.

#### 5.4.2 Peer-Forwarded Text Frames

These frames are generated by one peer and forwarded by the relay to the other. The relay does not interpret their content beyond the type field. Both sides treat these as **untrusted hints**.

| Frame | Direction | Schema |
|-------|-----------|--------|
| `error` | Either → Other peer | `{"type":"error","code":"<code>","message":"<msg>"}` |
| `no_match` | Phone → Extension | `{"type":"error","code":"no_match","message":"No credential found for this origin"}` |
| `keepalive` | Either → Other peer | `{"type":"keepalive"}` |

These frames **do not count** toward the E2E frame cap.

#### 5.4.3 Opaque Binary E2E Frames

These frames are opaque binary payloads (ArrayBuffer or binary Blob). They are the HPKE-encrypted credential message and the exporter-keyed ack message. The relay forwards them without parsing.

| Frame | Direction | Schema |
|-------|-----------|--------|
| `credential` | Phone → Extension | `enc || ciphertext` (HPKE-encrypted) |
| `ack` | Extension → Phone | `nonce || ciphertext || tag` (exporter-keyed AES-256-GCM) |

These are the **only** binary E2E frames. They count toward the E2E frame cap of 2 per session.

#### 5.4.4 E2E Frame Cap

The E2E frame cap of 2 reflects the protocol's design: one credential message (phone → extension) and one ack (extension → phone). Once both frames have been exchanged, the relay closes the session.

Control frames (§5.4.1), peer-forwarded text frames (§5.4.2), and error frames (JSON text, also §5.4.2) are exempt from this cap.

#### 5.4.5 Close Codes

The relay closes every WebSocket connection it owns with one of these codes, and the code is the only in-band signal a client has about why a session ended. A client MUST treat the code as normative and never infer a reason from timing.

| Code | Name | Relay uses it when | Client behaviour |
|------|------|--------------------|------------------|
| **1000** | Normal closure | Both E2E frames were exchanged, so the session is complete (§5.4.4) | Close the pairing UI: the credential was delivered |
| **1001** | Going away | A peer disconnected, or either connection was torn down without a frame violation | Pair again with a fresh QR: the session is gone |
| **1008** | Policy violation | The frame rules of §5.4 were broken (frame type not on the allowlist, malformed JSON, oversized frame, empty frame, frame rate limit exceeded), the auth handshake failed (§5.3), or a second phone joined a live session | Show the error, pair again with a fresh QR |
| **1013** | Try again later | A phase deadline of §5.3.1 fired (rows B, D or F), or the session TTL expired (§4.8, row G) before pairing completed | Regenerate the QR and retry |

Rules:

1. A `relay_error` frame (§5.4.1) precedes the close frame for every 1008 and 1013 case, so the client can name the failure to the user. A failed **auth** handshake is announced with `auth_result{status:"fail"}` instead of `relay_error`, then closed with 1008.
2. 1000 and 1001 carry no explanation frame: the session was either complete or abandoned.
3. Close codes and reasons are always chosen by the relay. A close frame or reason supplied by a peer is never forwarded to the other peer and never reused.
4. The relay never closes a connection with 1006 (abnormal closure); a transport failure it observes still ends in the 1001 path for the peer left behind.
5. 1001 is reserved for a peer that went away. A deadline the relay armed for itself (§5.3.1) never closes with 1001: rows B/D/F close with 1013 and their own `relay_error` code, and a session whose lifetime ended closes with 1013 and `session_expired`. A client that sees 1001 therefore knows the other peer's connection is gone, and a client that sees 1013 knows it should try again with a fresh QR.

### 5.5 GET /health

Health check endpoint. No authentication required.

**Response:**
```json
{
  "status": "ok",
  "uptime_seconds": 12345,
  "active_sessions": 3
}
```

### 5.6 Rate Limiting

- Per-client limit on `POST /session`: **10 sessions per minute**.
- Per-client limit on `WS /connect`: **5 connections per minute**.
- Exceeding either limit returns `429 Too Many Requests`.
- Rate limiting uses a sliding window.
- **The client identity is the TCP peer address**, except when that peer is named in `TRUSTED_PROXIES` (§5.1.1 rule 1): then the key is the first `X-Forwarded-For` entry that parses as an IP address, falling back to the peer address when the header is absent or unparseable. A client cannot widen its own budget by writing a header, because the header is consulted only for peers the operator named.
- The forwarded value is a rate-limit key and nothing else: no authorisation, transport, or Origin rule reads it.
- The distinction matters behind a sidecar. Named, each phone gets its own window through the sidecar's `X-Forwarded-For`; unnamed, every peer behind that sidecar shares one address and the published limits apply to it.

### 5.7 Logging

- Relay logs **never** contain payload data, PSKs, tokens, or other cryptographic material.
- The **first auth frame is never logged** (it contains the ext_token), and auth failures are logged as a fixed category only: `auth_timeout`, `auth_token_rejected`, `auth_frame_invalid`, `auth_frame_malformed`, `auth_failed`.
- Relay logs **never** contain a `session_id`, an `Origin` header value, or any byte copied from a client frame (§12.2). No value a client supplied is used as a log field.
- To keep log lines correlatable without exposing the `session_id`, each session gets a random 8-byte **log reference** the relay generates itself, never derives from the `session_id`, and never accepts as input.
- Relay logs MAY contain: that log reference, timestamps, client IP addresses, frame types and byte sizes, connection events, and close reasons.
- The relay keeps no log store of its own: it writes structured records to its own log stream and inherits whatever retention the host or container provides (24 hours is the suggested default for that pipeline, §5.1).

---

## 6. Anti-Hijack Design

### 6.1 Problem Statement

A hostile web page on the user's PC can:
1. Create QR codes claiming any origin.
2. Connect to the relay and attempt to establish sessions.
3. Display fake QR codes to trick the user.

Binding the origin into the HPKE `info` parameter ensures that a relay or MITM attacker cannot replay a session to a different origin — the decrypted `info` will not match what the phone computed. However, a hostile page can still create a valid session with its own origin, and the phone may display it if the user does not notice. The real defenses are layered:

### 6.2 Defense Layers

#### (a) Relay Origin + Token Authentication

The relay requires the `Origin` header and `X-Ext-Token` on `POST /session`. A hostile web page cannot set the `Origin` header to `chrome-extension://<id>` — the browser blocks this. The `X-Ext-Token` is a secret known only to the extension and the relay.

Additionally, on the WebSocket upgrade for `role=extension`, the relay verifies that the `Origin` header equals `chrome-extension://<pinned_extension_id>` (§5.3). For `role=phone`, the relay rejects any request that includes an `Origin` header (§5.3).

**This stops hostile web pages but NOT local malware.**

#### (b) Extension ID Pinning

The extension pins its ID in `manifest.json` using the `"key"` field:

```json
{
  "key": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA..."
}
```

This makes the extension ID stable across updates and installs. The extension code verifies its own ID at startup and rejects operation if it doesn't match.

#### (c) QR in Extension-Owned UI Only

The QR code is rendered **only** in extension-owned UI (popup or side panel), never injected into the page DOM. This prevents a hostile web page from creating a QR that looks like it came from the extension.

#### (d) Phone Relays URL Ignored

The phone app ignores any relay URL embedded in a QR code. It connects only to the relay address configured in the phone app's settings. This prevents a malicious QR from redirecting the phone to a rogue relay.

#### (e) Origin Verification on Phone

The phone displays the origin from the QR prominently (large text, clear visual hierarchy) and only releases credentials saved for that **exact origin** (or its registrable domain match, if the user has opted in). The user must actively approve with biometrics.

### 6.3 QR as Bearer Secret

The QR code is treated as a **bearer secret**:
- **Short TTL**: typically 30–60 seconds, displayed in the QR.
- **Hidden on connect**: the moment the phone connects to the relay, the QR is hidden in the extension UI.
- **First connection wins**: the relay rejects additional phone connections once one has joined.
- **Single use**: after a session completes (credential delivered or session closed), the session ID cannot be reused.

### 6.4 Fill-Time Origin Verification

At fill time, the extension re-checks the top-frame tab origin against the QR origin:
- Compares the exact origin (scheme + host + port).
- Refuses to fill if the origin has changed since the QR was generated.
- **Never fills into cross-origin iframes** — the extension only acts on the top-frame tab.
- Multi-step logins are treated as separate approved requests.

### 6.5 ext_token Provisioning

The `ext_token` is a **relay-access secret** kept on the PC, not a cryptographic vault secret.

**Provisioning:**
1. During relay setup (Docker compose or manual), a random 256-bit token is generated.
2. The token is stored in `.env` as `EXT_TOKEN`.
3. The user enters the token once in the extension's options page.
4. The token is stored in the extension's `chrome.storage.local` in **plaintext**. It is a relay-access secret, not a cryptographic vault secret.

**Rotation:**
- The token can be rotated by changing `EXT_TOKEN` in `.env` and updating the extension's options.
- During rotation, both the old and new tokens are accepted for a grace period (configurable, default 5 minutes).
- The extension must be updated with the new token before the old one expires.

**Security note:** The `ext_token` authenticates the extension to the relay. It does **not** encrypt vault data. If the `ext_token` is stolen (e.g., by malware on the PC), an attacker can create sessions but still needs the phone's biometric approval to deliver credentials.

### 6.6 Credential Matching

**Default behavior: EXACT origin match.** The phone only releases a credential if the origin in the QR matches the stored credential's origin exactly (scheme + host + port).

**Subdomain/registrable-domain matching is an explicit per-credential user opt-in.** When enabled, the phone matches the QR origin against the credential's registrable domain (e.g., `example.com`) using the [Public Suffix List](https://publicsuffix.org/). This allows credentials like `admin@example.com` to be released for `www.example.com` or `app.example.com`, but only if the user has explicitly enabled this option for that credential.

**Phone-side decline message:** If no credential matches the QR origin (even with registrable-domain opt-in), the phone sends an error frame to the extension: `{"type":"error","code":"no_match","message":"No credential found for this origin"}`. This prevents the extension from waiting indefinitely.

---

## 7. Credential Schema

### 7.1 Plaintext Credential Format

The credential is a fixed-size binary structure, HPKE-encrypted by the phone and decrypted by the extension.

The origin is **not** a field of the credential. It is cryptographically bound to the ciphertext through the HPKE `info` parameter (the key schedule authenticates it — see §4.3; the Seal/Open calls carry an empty AAD), and it travels separately as the QR text payload (§4.8). Because the recipient's own origin is an input to decryption, a credential encrypted for one origin fails to authenticate at any other origin, and the extension additionally re-checks the QR origin at fill time (§7.3). Carrying origin inside the plaintext would have been redundant and would have widened the surface a phone can mis-encode.

**Binary layout (512 bytes total):**

| Offset | Field | Size | Description |
|--------|-------|------|-------------|
| 0 | `type` | 1 byte | Credential type. `0x01` = username/password. The byte value `0x01`, not the ASCII character `0x31`. Other values are reserved. |
| 1 | `username_len` | 1 byte | Length of username in UTF-8 bytes (0–127) |
| 2 | `username` | `username_len` bytes | UTF-8 encoded username |
| 2 + `username_len` | `username_pad` | variable | Null bytes (`0x00`) to align to offset 132 |
| 132 | `password_len` | 1 byte | Length of password in UTF-8 bytes (0–127) |
| 133 | `password` | `password_len` bytes | UTF-8 encoded password |
| 133 + `password_len` | `password_pad` | variable | Null bytes (`0x00`) to align to offset 262 |
| 262 | `padding` | 250 bytes | Null bytes (`0x00`) to fill to 512 bytes |

**Encoding rules:**
- Each string field is UTF-8 encoded.
- The length byte limits the maximum string length (127 for username and password each).
- Padding bytes fill the gap between the end of the data and the next field boundary (or end of block).
- When reading, the extension uses the length byte to extract the string, ignoring padding bytes.
- If any length byte exceeds its maximum, the credential is rejected.
- If the total decoded size exceeds 512 bytes, the credential is rejected.

**Example plaintext (before HPKE encryption):**

Generated by `docs/vectors/gen-vectors.js` for `username = "admin"`, `password = "xK9#mP2$vL5nQ8wR"`,
with `origin = "https://bank.example.com"` carried in the QR text payload only (it is not part of this
plaintext, see §7.1):

```text
Offset  Size  Content
0       1     0x01                                    (type)
1       1     0x05                                    (username_len = 5)
2       5     61 64 6d 69 6e                         ("admin")
7       125   00 00 ... 00                            (username_pad to offset 132)
132     1     0x10                                    (password_len = 16)
133     16    78 4b 39 23 6d 50 32 24 76 4c 35 6e 51 38 77 52  ("xK9#mP2$vL5nQ8wR")
149     113   00 00 ... 00                            (password_pad to offset 262)
262     250   00 00 ... 00                            (padding to 512 bytes)
```

Total: 512 bytes.

**Full hex dump of the example plaintext (512 bytes, 16 bytes per line):**

```text
000: 01 05 61 64 6d 69 6e 00 00 00 00 00 00 00 00 00
016: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
032: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
048: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
064: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
080: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
096: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
112: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
128: 00 00 00 00 10 78 4b 39 23 6d 50 32 24 76 4c 35
144: 6e 51 38 77 52 00 00 00 00 00 00 00 00 00 00 00
160: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
176: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
192: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
208: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
224: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
240: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
256: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
272: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
288: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
304: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
320: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
336: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
352: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
368: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
384: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
400: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
416: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
432: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
448: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
464: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
480: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
496: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

The authoritative copy of these bytes is `credential.credential_hex` in `docs/vectors/vectors.json`;
CI regenerates this section from that file and fails if the document and the vectors disagree (§11.5).

### 7.2 Ack Plaintext


The ack message (extension → phone) confirms successful credential decryption. It is not HPKE-encrypted; it uses the exporter-keyed AES-256-GCM key (§4.7).

**Binary layout (31 bytes total):**

| Offset | Field | Size | Description |
|--------|-------|------|-------------|
| 0 | `status` | 1 byte | `0x00` = success, `0x01` = error |
| 1 | `session_id_prefix` | 4 bytes | First 4 bytes of the 16-byte session ID, big-endian. The phone compares it against `session_id[0..3]` from the QR it just scanned (§4.6). |
| 5 | `error_code` | 1 byte | Error code if status != 0 (`0x00` = none) |
| 6 | `reserved` | 25 bytes | Reserved for future use, zeroed |

**Total: 31 bytes.**

**Encrypted ack format:** `[nonce (12 bytes)] [ciphertext (31 bytes)] [tag (16 bytes)]` = 59 bytes total. The relay forwards this frame opaquely; it never inspects it (§5.4.3).

### 7.3 Origin Verification Before Fill

Before filling the credential into the form, the extension MUST:

1. Canonicalise the origin of the tab/frame being filled, using the algorithm in §7.4.
2. Compare it against the QR origin, which travels in the QR text payload (§4.8) and is bound into the HPKE `info` (§4.3). The credential plaintext contains **no** origin (§7.1).
3. **Reject the credential** if the two origins do not match exactly. A mismatch means the QR was replayed on another page or the tab navigated since the QR was rendered (§9): the fill is refused and the session closes.
4. **Display the filled username** in the extension UI and wait for the user to submit — the extension NEVER auto-submits.

Decryption itself already fails if the origin the phone sealed differs from the one in the QR `info` (§11.4 rejection tests). This fill-time check is defence-in-depth: it stops a QR that is still live on the session but no longer valid for the page being filled.

### 7.4 Origin Canonicalisation

The origin in the QR and in the credential MUST be canonicalised consistently. Both Kotlin (Android) and TypeScript (extension) MUST produce identical output for the same input origin.

**Definition:** Canonicalisation follows the [WHATWG URL origin algorithm](https://url.spec.whatwg.org/#origin). It returns the scheme, host, and port (if non-default) as a string — no path, no query, no fragment.

**Rules:**

1. **Parse** the input as a URL. Reject if the URL is not valid.
2. **Reject** if the scheme is not `http` or `https`.
3. **Reject** if the URL contains userinfo (e.g., `https://user:pass@example.com`).
4. **Lowercase** the scheme and host.
5. **Canonicalise only ASCII hosts, and validate every `xn--` label with one shared A-label grammar.** A host label containing a non-ASCII code point is **rejected** by both stacks: the extension reads origins from `location.origin` / `URL.origin`, which browsers already serialise as ASCII punycode, and an IDNA stack applies mappings (U+00DF `ß` maps to `ss`, fullwidth and Katakana/Hangul labels map at all) that the WHATWG URL parser does not. Accepting a non-ASCII host would give Kotlin and TypeScript different origins for the same bytes, so the divergence is closed by rejecting it. An `xn--` label is accepted as-is only when it passes the grammar **both implementations implement themselves** — `docs/vectors/punycode.mjs` on the TypeScript side and the matching block of `docs/vectors/jvm/OriginCanonicalise.java` on the Kotlin side, both reading the pinned table `docs/vectors/unicode-label-classes.tsv`: the label is LDH and satisfies the hyphen-position rule of rule 10; its encoding part matches `[a-z0-9]+(-[a-z0-9]+)*`; RFC 3492 decodes it without overflow to values that are Unicode scalar values (at most U+10FFFF) the pinned table allows; the decoded label is non-empty and has the delimiter neither first, last, nor doubled; and NFC of the decoded label re-encodes to the identical label. That grammar is what closed the two candidates that used to diverge — `https://xn--xah292c.xn--fiqs8s/` decodes to U+009B U+0759 U+0097 (C0 controls) and `https://xn--b0g500b.example/` to U+2AA2 U+20C5 (U+20C5 is unassigned) — so both stacks now reject them for the same reason instead of one accepting a punycode form the other cannot produce. `java.net.IDN` is deliberately used by **neither** stack: measured on JDK 21, `IDN.toASCII` returns ASCII input unchanged and never throws, including on `xn--mnchen3ya` and `xn--b0g500b`, so it cannot apply this grammar.
6. **Strip default ports**: remove `:443` for `https://` and `:80` for `http://`. Non-default ports are preserved (e.g., `https://example.com:8443` stays as-is).
7. **Strip path, query, and fragment**.
8. **Reject trailing dots** in hostnames (e.g., `example.com.`). The WHATWG URL parser preserves the root label, so `example.com.` and `example.com` are distinct origins, and Kotlin and TypeScript normalise them differently; rejecting is the only rule both sides can agree on. A credential stored for `example.com` is never filled on a page served as `example.com.`.
9. **IPv6 handling**: preserve the brackets, lowercase the address, and rewrite the address into the canonical RFC 5952 compressed form (`https://[2001:0db8:0000:0000:0000:0000:0000:0001]` → `https://[2001:db8::1]`), keeping non-default ports (`https://[2001:db8::1]:8443`). **Reject** IPv6 zone identifiers (`%eth0`, `%25eth0`), IPv4-embedded forms such as `[::1.2.3.4]`, which the two stacks serialise differently, and any bracketed literal that is not a valid IPv6 address.
10. **Reject malformed structure** rather than letting a forgiving parser repair it: whitespace or control characters anywhere in the input (WHATWG silently deletes tabs and newlines inside a URL), empty, doubled or leading labels, a label starting or ending with `-`, a label with hyphens in **both the third and fourth position** (`ab--cd` is rejected, `a--b` and `exa--mple` are allowed — the IDNA2008 rule the shared grammar of rule 5 applies to A-labels as well), a label longer than 63 bytes, a percent sign anywhere in the authority (WHATWG would percent-decode `%2E` inside a host), an empty authority, a single-slash separator (`https:/example.com`), and ports outside 1-65535 including `0`. A dotted host such as `999.999.999.999` is not rejected as an IPv4 literal by either stack: both treat it as an ordinary DNS hostname, and the corpus records it as one.

**Test vectors:**

| Input | Canonical Output | Note |
|-------|-----------------|------|
| `https://Bank.EXAMPLE.COM:443/` | `https://bank.example.com` | Default port stripped, host lowercased |
| `https://www.example.com/path?query=1` | `https://www.example.com` | Path and query stripped |
| `https://example.com:8443` | `https://example.com:8443` | Non-default port preserved |
| `https://example.com:80` | `https://example.com:80` | 80 is NOT the https default (443); port preserved |
| `https://[::1]:8443` | `https://[::1]:8443` | IPv6 non-default port preserved |
| `https://[::1]:443/` | `https://[::1]` | Default port stripped |
| `https://[2001:0db8:0000:0000:0000:0000:0000:0001]/` | `https://[2001:db8::1]` | IPv6 rewritten to the RFC 5952 compressed form |
| `HTTPS://EXAMPLE.COM/` | `https://example.com` | Uppercase scheme lowercased |
| `https://example.com:0443/` | `https://example.com` | Zero-padded default port is normalised, then stripped |
| `https://xn--mnchen-3ya.example` | `https://xn--mnchen-3ya.example` | Already-ASCII punycode label kept as-is |
| `https://xn--mnchen-3ya.example:8443/x` | `https://xn--mnchen-3ya.example:8443` | Punycode plus a non-default port |
| `https://xn--fiqs8s.xn--fiqs8s.example` | `https://xn--fiqs8s.xn--fiqs8s.example` | Two punycoded labels |
| `https://xn--80ak6aa92e.com/` | `https://xn--80ak6aa92e.com` | Punycoded Cyrillic label |
| `https://xn--mnchen-3ya.example.com/` | `https://xn--mnchen-3ya.example.com` | Punycode under a second-level domain |
| `https://xn--tda.example/` | `https://xn--tda.example` | U+00FC in its canonical precomposed form: the grammar re-encodes the decoded label to the identical bytes |
| `https://xn--a-ecaa.example/` | `https://xn--a-ecaa.example` | Two U+00A5 currency symbols: the grammar checks code-point **classes**, not scripts or word-ness |
| `https://xn--e28h.example/` | `https://xn--e28h.example` | A-label for U+1F600: a supplementary-plane code point, which only the codec round trip can decide |
| `https://a--b.example/` | `https://a--b.example` | Hyphens in the second and third position: allowed by the IDNA2008 rule of rule 10 |
| `https://exa--mple.com/` | `https://exa--mple.com` | Hyphens in the fourth and fifth position: allowed, and spelling the same host as `xn--exa--mple` is not |

**Negative vectors (must be rejected):**

| Input | Reason |
|-------|--------|
| `https://user:pass@example.com` | Userinfo present (rule 3) |
| `https://example.com:0` | Port 0 is outside 1-65535 (rule 10) |
| `https://example.com: 80` | Space in the input; a forgiving parser would delete it (rule 10) |
| `file:///etc/passwd` | Non-HTTPS scheme, and an empty authority (rules 2, 10) |
| `chrome-extension://abc123` | Non-HTTPS scheme (rule 2) |
| `http://example.com` | Non-HTTPS, rejected by default; per-credential opt-in, §6.6 (rule 2) |
| `https://example.com./path` | Trailing dot (rule 8) |
| `https://1.2.3.4./` | Trailing dot on an IPv4 literal, which the two parsers normalise differently (rule 8) |
| `https://example.com.../` | Empty label (rule 10) |
| `https://-example.com/` | Label starts with `-` (rule 10) |
| `https://ab--cd.example/` | Hyphens in the third and fourth position (rule 10) |
| `https://[2001:db8::1%25eth0]/` | IPv6 zone identifier (rule 9) |
| `https://[::1.2.3.4]/` | IPv4-embedded IPv6, which the two stacks serialise differently (rule 9) |
| `https://xn--/example` | `xn--` with no encoding part (rule 5) |
| `https://xn--mnchen3ya.example/` | Punycode that is not canonical: the same label is spelled `xn--mnchen-3ya` (rule 5) |
| `https://xn--u-ccb.example/` | A-label for U+0075 U+0308: NFC of the decoded label re-encodes differently, so the punycode is not canonical (rule 5) |
| `https://xn--zug.example/` | A-label for U+200B, a format character that the pinned table disallows (rule 5) |
| `https://xn--266c.example/` | A-label for U+FDD0, a Unicode noncharacter (rule 5) |
| `https://xn---a.example/` | Encoding part starts with the punycode delimiter (rule 5) |
| `https://xn--ab--cd.example/` | Encoding part contains a doubled delimiter (rule 5) |
| `https://xn--999999999999999999999999999999.example/` | Encoding part whose decoded value overflows the RFC 3492 accumulator (rule 5) |
| `https://xn--xah292c.xn--fiqs8s/` | A-label that decodes to U+009B U+0759 U+0097: C0 control characters, which the pinned table disallows (rule 5). This input used to be a stack divergence; the shared grammar closed it |
| `https://münchen.example/` | Non-ASCII host label: an IDNA stack would punycode it, a browser origin never contains it (rule 5) |
| `https://ß.example/` | Non-ASCII host label that IDNA2008 maps to `ss` (rule 5) |
| `https://%E2%80%AEexample.com/` | Percent-encoded host: decoding would reintroduce a bidi control, U+202E (rule 10) |
| `https:///example.com/` | Empty authority (rule 10) |
| `https:/example.com/` | Single-slash separator, which WHATWG repairs and `java.net.URI` does not (rule 10) |

**Verification:** the corpus `docs/vectors/origins.json` holds every input above plus the full candidate list in `docs/vectors/origins-candidates.json`: 143 candidates produce 188 cases, 90 accepted (each canonical host is checked under both the default HTTPS-only policy and the §6.6 per-credential HTTP opt-in) and 98 rejected. The corpus is **generated by running both reference implementations** over the same candidates — `docs/vectors/check-origins.mjs` (WHATWG URL, the TypeScript side) and `docs/vectors/jvm/OriginCanonicalise.java` (`java.net.URI`, the Kotlin side) — each applying the shared label grammar of rule 5 in its own language (`docs/vectors/punycode.mjs` and the matching block of the Java reference) over the pinned table `docs/vectors/unicode-label-classes.tsv`, and keeping only the inputs where the two agree byte-for-byte:

```bash
node docs/vectors/gen-origins.mjs --jvm-docker              # regenerates and validates the corpus
node docs/vectors/check-origins.mjs                         # validates the committed corpus
node docs/vectors/gen-unicode-label-classes.mjs --check     # the pinned table is what its generator emits
node docs/vectors/check-punycode.mjs                        # the shared codec against RFC 3492 + WHATWG URL
node docs/vectors/rfc3492-errata.mjs --source docs/receipts/punycode/rfc3492-errata.html --check
node docs/vectors/fuzz-origins.mjs                          # 1518-label differential fuzz of the two grammars
```

The pinned table is pinned on purpose: the Node image used here is Unicode 17.0 while JDK 21 and Android are Unicode 15.0, so the two stacks decide code-point membership from the same committed file (`Unicode 17.0` is recorded in its header) instead of from their own Unicode tables.

CI MUST run the committed corpus through the Kotlin and the TypeScript canonicalisers and assert the results match, including which inputs are rejected. The corpus no longer carries a `divergences` list, and no case carries `reject_via`: the grammar of rule 5 closed both inputs that used to sit in that list, `gen-origins.mjs` reports `stack_disagreements` and **exits non-zero** if a regeneration produces one, so a divergence can never be absorbed by adding it to a list. An implementation MUST produce the recorded `expect` for every accepted case and MUST reject every `expect_reject` case.

---

## 8. MV3 Architecture

### 8.1 WebSocket Ownership: Service Worker

The WebSocket connection to the relay is owned by the **background service worker**, not by a popup, side panel, or offscreen document. This is the recommended pattern for MV3 extensions that need persistent network connections.

**Rationale:**
- Chrome 116+ supports WebSocket connections in service workers. WebSocket activity (open, message, close) resets the 30-second idle timer, keeping the service worker alive for the duration of the session.
- A service worker is a single global instance per extension, so there is exactly one WebSocket per session — no duplicate connections.
- Popup and side panel pages have limited lifetimes (they are torn down when closed), making them unsuitable for persistent connections.
- Offscreen documents are an alternative but are unnecessary solely for WebSocket support.

**Minimum Chrome version:** 116 (required for WebSocket-in-service-worker support).

### 8.2 Messaging Flow

Communication between the service worker and other extension components uses `chrome.runtime` APIs, **not** `postMessage`:

| Sender | Receiver | API |
|--------|----------|-----|
| Content script | Service worker | `chrome.runtime.sendMessage()` |
| Popup / side panel | Service worker | `chrome.runtime.sendMessage()` or `chrome.runtime.connect()` |
| Service worker | Content script | `chrome.tabs.sendMessage(tabId, message)` |
| Service worker | Popup / side panel | `chrome.runtime.connect()` (long-lived port) |

For long-lived communication (e.g., progress updates during a session), use `chrome.runtime.connect()` to open a port between the service worker and the popup/side panel.

### 8.3 Service Worker Lifecycle

```text
[Service worker starts]
       |
       |-- On "activate" or first message handler registration
       |
       |-- WebSocket idle: 30-second timeout
       |
       |-- WebSocket open / message: timer resets
       |
       |-- Session complete (WS close): service worker may sleep
       |
       |-- No pending messages or timers: service worker terminates
       |
       |-- Wakes on: new message, alarm, storage change
```

The service worker is re-activated when:
- A message is sent to the extension (`chrome.runtime.sendMessage`).
- A storage change event fires.
- An alarm fires.

### 8.4 Keepalive

The service worker idle timer resets on **message events** (not on WebSocket ping/pong frames). According to Chrome's documentation: "Active WebSocket connections now extend extension service worker lifetimes. Sending or receiving **messages** across a WebSocket in an extension service worker resets the service worker's idle timer" ([Chrome for Developers: The extension service worker lifecycle](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle)).

WebSocket protocol-level ping/pong frames are invisible to JavaScript — they are handled entirely by the browser's networking stack. The service worker does not receive `message` events for ping or pong frames, so they do **not** reset the idle timer.

**Relay-sent application-level keepalive:** The relay sends application-level text keepalive messages approximately every **20 seconds** to keep the service worker alive. These are delivered as `message` events to the service worker, which resets the idle timer.

```javascript
// Pseudocode — relay sends this every ~20 seconds
{ "type": "keepalive" }
```

```javascript
// Pseudocode — extension service worker handler
webSocket.addEventListener("message", (event) => {
  const data = JSON.parse(event.data);
  if (data.type === "keepalive") {
    // Message event received — idle timer reset by Chrome automatically
    return; // Do nothing; just the message event keeps the worker alive
  }
  // ... handle other frames
});
```

If the relay does not send application-level keepalives (e.g., custom relay implementation), the extension sends them as a fallback:

```javascript
// Pseudocode — fallback keepalive (extension → relay)
let keepaliveInterval = null;

function startKeepalive() {
  keepaliveInterval = setInterval(() => {
    if (webSocket && webSocket.readyState === WebSocket.OPEN) {
      webSocket.send(JSON.stringify({ type: "keepalive" }));
    }
  }, 20_000);
}

function stopKeepalive() {
  if (keepaliveInterval) {
    clearInterval(keepaliveInterval);
    keepaliveInterval = null;
  }
}
```

Keepalive frames are subject to the rate limit of 1 per 5 seconds, measured per peer (§5.3). The extension is not required to send any: a peer that sends nothing while it waits for the other peer is not dropped by a silence deadline (§5.3.1 row C), and the relay's `relay_keepalive` writes to it are not a signal that anything is expected back.

### 8.5 Private Key Storage

The extension's ephemeral X25519 private key is **memory-only**. It is:
- Generated on-demand when a QR is displayed.
- Held in a JavaScript variable in the service worker's heap.
- **Never persisted** to `chrome.storage.local`, IndexedDB, or any disk-backed store.
- Wiped immediately after the session completes (credential delivered or session closed).

### 8.6 Service Worker Termination

If the service worker is terminated (e.g., due to memory pressure or the 5-minute hard limit on a single task), the WebSocket connection is lost and the session fails. The user must:
1. Reopen the extension UI.
2. The service worker restarts and the user regenerates a new QR.
3. The old session has expired on the relay, so no conflict occurs.

**The service worker cannot wake itself to reconnect.** It only wakes in response to external events: messages from other extension components, storage change events, alarms, or extension install/upgrade events.

### 8.7 Offscreen Documents

Offscreen documents are **not needed** for the WebSocket connection. They are only needed if the extension requires APIs not available in service workers. Available offscreen document reasons (Chrome 116+) include:

`BATTERY_STATUS`, `BLOBS`, `CLIPBOARD`, `DISPLAY_MEDIA`, `DOM_PARSER`, `DOM_SCRAPING`, `GEOLOCATION`, `IFRAME_SCRIPTING`, `LOCAL_STORAGE`, `MATCH_MEDIA`, `TESTING`, `USER_MEDIA`, `WEB_RTC`, `WORKERS`.

If future features require any of these (e.g., clipboard access for copy-to-clipboard), an offscreen document would be created with the appropriate reason.

---

## 9. Failure Modes

| Scenario | What Happens | Mitigation |
|----------|-------------|------------|
| **Hostile web page creates fake session** | Relay rejects the request because the `Origin` header cannot be set to `chrome-extension://<id>` by a web page. Returns 401. | Relay Origin + ext_token validation (§6.2a) |
| **Hostile web page creates session with valid ext_token** | Only possible if malware has already compromised the PC (out of scope). The attacker can open sessions and **inject a forged credential**; they still cannot read the phone vault. | Out of scope; requires PC compromise. Injection is not theft: the extension shows the origin and username and never auto-submits (§2.2, §6.4) |
| **Relay MITM or frame injection** | Impossible if WSS is used correctly. The HPKE `info` parameter binds the origin, so even if the relay could MITM, it cannot forge a valid decryption for a different origin. | WSS required; info binding (§4.3) |
| **Relay frame replay** | Each session has a unique session_id and ephemeral keypair. After the extension receives one credential, it wipes its private key, so replayed messages cannot be decrypted. | Single credential + key wipe (§4.6); single-use sessions |
| **QR screenshot or shoulder-surfing** | An attacker who captures the QR can attempt **credential injection**: they connect to the relay before the legitimate phone and inject a forged credential. The extension decrypts and displays it. Biometrics do **not** mitigate this — they only protect the phone's vault, not the injection. Mitigations: the phone shows a loud "session already claimed, possible interception" error when its join is rejected; the extension displays the origin and filled username and never auto-submits. | Short TTL; origin display; user must verify origin before submitting (§2.2, §6.4) |
| **Tab navigation between QR and fill** | The extension re-checks the tab origin at fill time. If the user navigated to a different page, the origin won't match and the fill is refused. | Fill-time origin check (§6.4) |
| **Stolen ext_token** | An attacker can open sessions on the PC and inject forged credentials, but cannot read the phone vault or decrypt any payload. | Token rotation and revocation (§6.5); fill-time origin display (§6.4) |
| **Relay DoS** | Users cannot retrieve credentials. The vault on the phone is unaffected. The user can deploy their own relay. | Self-hosted relay (§5) |
| **Clock skew (expiry)** | The phone validates expiry against **its own clock** with a `CLOCK_TOLERANCE` of 30 seconds: a QR whose expiry is up to 30 s in the past is still accepted. QR generation caps expiry at 120 s ahead (§4.8), so 30 s of skew stays well inside the window. | Phone's own clock; ±30 s tolerance |
| **Phone offline mid-session** | The HPKE encryption is a single operation. If the phone disconnects during transmission, the session is closed and can be retried. | Retry with new QR |
| **User rejects biometrics** | No session is created. No data is transmitted. The user can retry. | User control; no automatic release |
| **No matching credential** | The phone displays "No credential found for this origin" and sends an error frame to the extension. | Explicit error message (§6.6) |
| **Max E2E frame cap reached (2)** | The relay closes the session after 2 binary E2E frames (credential + ack). This is the expected normal termination. If the cap is reached before both frames are delivered (e.g., only credential received), it indicates an abnormal session. | Frame cap logging; normal termination after credential + ack |
| **Extension crashes mid-session** | The WebSocket disconnects, closing the session. The phone's credential is not delivered. The user can retry with a new QR. | Session lifecycle (§5.3) |
| **Phone app crashes mid-session** | Same as above — session closes, user retries. | Session lifecycle (§5.3) |
| **Service worker terminated** | The WebSocket connection is lost. The session fails. The user must regenerate the QR. | §8.6 |
| **One peer waits for the other** | A peer that sends nothing while it waits (a phone holding a confirmation dialog, an extension waiting for a phone that never arrives) is not dropped by any silence deadline. It is closed at the session lifetime with 1013 and `session_expired`, or earlier by the phase deadline of the row that is actually waiting on it (§5.3.1 rows C/E have no timer). The client regenerates the QR. | §5.3.1; row D/F deadlines bound the wait |
| **QR captured + race injection** | An attacker who screenshots the QR can attempt to connect to the relay before the legitimate phone. The first connection wins. If the attacker's message is received first, the extension will decrypt and display it. Mitigated by: short TTL, the phone's loud "session already claimed" error, and origin display with no auto-submit. | §2.2 |
| **Malicious relay** | The relay cannot read encrypted payloads (HPKE). However, it can drop legitimate frames, delay connections, or inject control frames (auth_result, peer_joined). Mitigated by: self-hosted relay (trusted for session authorisation), fill-time origin check, credential origin verification. | §2.2 |
| **Hostile relay operator** | The relay's operator sees metadata only: session ids, creation and join times, which roles connected, frame counts and peer addresses. The page's origin never reaches the relay in plaintext - the session body carries only `session_id` and `ttl` (§5.2), the `Origin` header carries the extension id (§6.2a), and the page origin is bound only into the HPKE `info` field (§4.3). The operator can drop, delay or reorder frames, inject control frames, refuse service, and correlate when a user is pairing; the operator cannot read or decrypt any sealed payload, cannot learn the origin being filled, and cannot make the extension submit a form. An operator who also holds the ext_token can inject forged credentials into sessions it opens - injection is not theft: the extension shows the origin and username and never auto-submits (rows above). | Self-hosted or trusted relay (§5); fill-time origin display with no auto-submit (§6.4); HPKE info binding (§4.3) |

---

## 10. Security Properties

### 10.1 Per-Session Ephemeral Keys

Each session generates a fresh X25519 keypair on the extension side. The sender (phone) also generates a fresh ephemeral keypair for each encryption. The extension's ephemeral private key is discarded after the session ends. This provides per-session confidentiality: compromising one session's keys does not affect other sessions.

### 10.2 End-to-End Encryption

All payload data is encrypted with AES-256-GCM using the HPKE key schedule. The relay sees only the encapsulated key (`enc`, 32 bytes — which is the sender's serialized ephemeral public key) and the ciphertext, and cannot decrypt them.

### 10.3 Origin Binding

The page origin is included in the HPKE `info` parameter and thus bound into the HPKE key schedule. A relay or MITM attacker cannot change the origin without invalidating the decryption.

### 10.4 Single-Use Sessions

Each session delivers exactly one credential. After the extension receives and decrypts one credential, it wipes its private key from memory. The E2E frame cap (2) and TTL provide additional limits. The session does **not** close when the phone joins — it remains open until the credential is delivered, the E2E frame cap is reached, the TTL expires, or any side disconnects.

### 10.5 Replay Defence

The extension accepts **exactly one** credential message per session. Immediately after decryption, the ephemeral private key is wiped from memory. Any subsequent frames with the same `enc` value cannot be decrypted because the private key no longer exists. This is the primary replay defence.

### 10.6 No Persistent Extension Identity

This version does not use long-term extension identity keys. The extension's X25519 keypair in the QR is per-session and discarded after the session ends. This means:
- **Pro:** No long-lived keys to compromise.
- **Con:** No way for the phone to verify the extension's identity beyond the relay's Origin check. See §12 for future hardening.

---

## 11. Test Vectors

### 11.1 Generation Method

Test vectors were generated by running the following script with `hpke-js` (`@hpke/core@1.10.1` + `@hpke/dhkem-x25519@1.8.1`):

```bash
cd docs/vectors
node gen-vectors.js
```

The script prints step-by-step computations and a structured JSON output. The full script is at `docs/vectors/gen-vectors.js` (committed to the repository).

### 11.2 Official RFC 9180 Conformance

Both the Android (Bouncy Castle) and JavaScript (hpke-js) implementations MUST pass the official RFC 9180 test vectors for base mode with DHKEM_X25519_HKDF_SHA256 and AES_256_GCM (kem_id 0x0020, kdf_id 0x0001, aead_id 0x0002). These vectors are published at:

```text
https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/master/test-vectors.json
raw: https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json
```

That repository's default branch is `master`; a `main` link returns 404 (measured 2026-11-30, and recorded as
`source.branch_note` in `docs/vectors/rfc9180-vectors.json`). The machine readable vector set is 5.9 MB, so it
is not committed; its digest is pinned instead:

```text
sha256(test-vectors.json) = 61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6   (128 vectors)
```

**Two independent published sources, not one.** A fixture that comes from a single upstream file is only as
trustworthy as that file. `docs/vectors/rfc9180-extract.mjs` takes the vectors from the machine readable set
above and checks them against RFC 9180 Appendix A.1.1, A.1.1.1 and A.1.1.2 parsed out of the RFC Editor text by
`docs/vectors/rfc9180-rfc-text.mjs`. Both inputs are committed (`docs/receipts/rfc9180/rfc9180.txt`, sha256
`f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6`), `docs/vectors/rfc9180-rfc-text.json` is a
committed product of that parser, and CI re-derives the comparison offline; no value in the fixture was
transcribed by hand. The anchor is Appendix A.1.1 - mode 0, kem_id 32, kdf_id 1, **aead_id 1 (AES-128-GCM)** -
because that is the published base-mode X25519 vector set; the conformance requirement above, aead_id 2, is
measured against the same file's AES-256-GCM section. The comparison covers **51 published values**: 18
key-schedule values from A.1.1 (mode, the three ciphersuite ids, `info`, `ikmE`, `ikmR`, `skEm`, `skRm`, `skSm`,
`pkEm`, `pkRm`, `enc`, the shared secret, the key schedule context, the derived `secret`, `key`, `base_nonce`,
`exporter_secret`), 24 encryption fields (the 6 rows Appendix A.1.1.1 publishes, 4 fields each), and 9 exported
values (the 3 rows of A.1.1.2, context/`L`/value each). `docs/vectors/rfc9180-vectors.json` records the count it
achieved, and `check-doc-vectors.mjs` re-derives it from the parsed RFC text, so a section of the appendix that
stopped being parsed shows up as a count that no longer adds up.

**Erratum 7121 (Verified; reported 2022-09-07, verified 2026-01-28).** Neither published source is the last word
on RFC 9180. The RFC Editor record - committed as `docs/receipts/rfc9180/rfc9180-errata.html`, sha256
`b4676f828846f5683c8a3a31e1a58f480fe63a0b83572f20e43cfac40888251c`, parsed by `docs/vectors/rfc9180-errata.mjs` -
lists 6 Verified and 2 Held-for-Document-Update errata. Erratum 7121 replaces every X25519 `skXm` in Appendix A
with the RFC 7748 clamped form: 30 values across the 12 subsections whose group heading names
`DHKEM(X25519, ...)`, which is exactly the set the erratum covers. Both published sources still print the
unclamped derived scalars, so the fixture keeps what was published and the correction is recorded beside it
rather than folded into the vectors. That was measured, not asserted: clamping reproduces all 30 published
corrections, and for the anchor vector the published scalar and the erratum-corrected scalar derive the **same**
`pkEm` and `pkRm` (measured with `node:crypto` X25519, independent of both target libraries). The erratum changes
how a private key is serialized, not what either implementation computes, so no vector here needed adjusting.

hpke-js explicitly validates these vectors in its test suite. Bouncy Castle's HPKE implementation follows RFC 9180.

### 11.3 CI Cross-Implementation Gate

**Gate: no Android or extension HPKE implementation may proceed until this gate passes.** The gate itself
exists and passes (measured 2026-11-30, `docs/receipts/task2-04-docgates.log`); what is blocked is the client
code on the other side of it (§12.2, B4, B5).

The CI pipeline verifies cross-implementation interoperability between hpke-js (Node) and Bouncy Castle (JVM)
in four steps, in this order:

1. **Node generates the cases.** `docs/vectors/gen-cross-impl.mjs` writes `docs/vectors/cross-impl.json`:
   credential frames, exporter cases, ack frames, frames for the JVM to seal, and the rejection cases. Each
   case carries its inputs, not only its expected output, so the other side can recompute it.
2. **Node opens its own output.** The same generator opens every frame it produced with hpke-js before
   writing the file, so a case that Node cannot round-trip never reaches the JVM.
3. **Bouncy Castle recomputes every case.** `docs/vectors/jvm/run-hpke-interop.sh` compiles
   `docs/vectors/jvm/HpkeInterop.java` inside the digest-pinned JDK image, feeds it `docs/vectors/jvm/hpke-cases.tsv`,
   and writes `docs/vectors/cross-impl-bc.json`. Its own summary reports `{"checks": 67, "failed": 0}`. The
   Bouncy Castle jar is checked against a pinned sha256 and against the checksum Maven Central publishes for it.
4. **Each side opens what the other sealed.** `docs/vectors/verify-cross-impl.mjs` re-derives Node's expected
   values from the case inputs, opens the JVM-sealed frames with hpke-js, and compares the two artifacts byte
   for byte, including the RFC 9180 vectors run in both directions and the Appendix A comparison of §11.2. A
   committed artifact that a library release no longer reproduces fails the drift step (`git diff --exit-code`).

Two facts the gate measures rather than asserts: Bouncy Castle serializes the RFC 7748 clamped X25519 private
scalar where RFC 9180 Appendix A prints the derived scalar (D22, D30), and both sides reject the same nine
malformed frames. The rejection cases are part of the artifact for the same reason the positive cases are: a
gate that only compares successes says nothing about a library that quietly accepts a truncated tag.

### 11.4 Pockpass-Specific Test Vectors

The following vectors use pockpass-specific inputs with fixed keypair seeds for reproducibility. All keys are derived deterministically from seeds via RFC 9180 §7.1.3 `deriveKeyPair()`. The ephemeral key used in encryption is derived from a separate seed and passed to `createSenderContext` as the `ekm` parameter (hpke-js test-only mode). When `ekm` is a `CryptoKeyPair`, hpke-js uses it directly as the ephemeral key, so `enc == serializePublicKey(ekm.publicKey)`.

**Ephemeral key derivation code (hpke-js source, `node_modules/@hpke/common/esm/src/kems/dhkem.js` lines 98–110):**
```javascript
if (params.ekm === undefined) {
    // Normal mode: generate random ephemeral keypair
    ke = await this.deriveKeyPair(ikm);
} else if (isCryptoKeyPair(params.ekm)) {
    // Testing only: use provided CryptoKeyPair directly as ephemeral key
    ke = params.ekm;
} else {
    // Testing only: derive keypair from ArrayBuffer
    ke = await this.deriveKeyPair(params.ekm);
}
```

**Verification in the vector generator (gen-vectors.js lines 194–203):**
```javascript
// Assert enc equals the ephemeral public key derived from the listed seed.
// This check will throw if they differ, preventing a false "true" output.
const encAsHex = bytesToHex(encBytes);
const expectedEncHex = bytesToHex(expectedEnc);
if (encAsHex !== expectedEncHex) {
  throw new Error(
    `ASSERTION FAILED: enc (${encAsHex}) does not equal ephemeral public key (${expectedEncHex})`
  );
}
console.log(`  enc == ephemeral pubkey from seed: true (assertion passed)`);
```

#### 11.4.1 Step-by-Step Computation Log

```text
=== Expiry verification ===
  expiry_unix = 1735689600
  expiry_hex  = 67748580
  Date.utc    = 2025-01-01T00:00:00.000Z

=== Info construction (SHA-256 of length-prefixed fields) ===
  version_label = "pockpass-v1"
  session_id_hex = a3a4a5a6a7a8a9aaabacadaeafb0b1b2
  origin         = https://bank.example.com
  expiry_hex     = 67748580
  info_raw(hex)  = 706f636b706173732d76310000002061336134613561366137613861396161616261636164616561666230623162320000001868747470733a2f2f62616e6b2e6578616d706c652e636f6d000000083637373438353830
  info_raw_length = 87 bytes
  info_hex       = 2789c6ca78f49cdc5d327aba31cf77cb629a2f71b354acc6388542b4c49bcbcd
  info_length    = 32 bytes (SHA-256 output)

=== Keypair derivation (RFC 9180 §7.1.3 deriveKeyPair) ===
  ext_seed(hex) = 7357bc70e6c39c9fb33488b6378c36a628fd5beef3c8b8d9d6e3f35e5f6bb624
  ext_public_key(hex)  = 475a431e5e0f7a19112dc2fa1ffd2371ecd38f54af46814bf0b27e1ebd6a0d58
  ext_private_key(hex) = ac45e978bec534d29a563715efaf69edb1a4f54dd3a8fc324781ec45777c47c6

=== Deterministic ephemeral keypair (hpke-js test-only ekm mode) ===
  ephemeral_seed(hex) = a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2
  ephemeral_public_key(hex) = 0640136b59931c68107808c77123ed540ec38353d436ffbd20f042b063d5de08
  (passed as ekm to createSenderContext; hpke-js uses it directly)

=== HPKE Base mode encryption ===
  enc(hex)                    = 0640136b59931c68107808c77123ed540ec38353d436ffbd20f042b063d5de08
  ciphertext(hex)             = 95a6bfe91f26d1e467dbbcdd3f01c83d9abbaa5f366c38cff2de3e8584811e409e7d4853c8b003d1229d4089447cdbb4e4dc303524351c9b5b227073588de6410147a7873bd8ee3d3f62849a6e298d66f20184232abb2375d00ba5b85c90c88c4c9dec061cda5f8a11a788c80c9a9e53d08c5cb7b6ea5dbce4a720efa37c8ee57b14676b4f4bfa6c8f5eced643dbbd24e58dcfc36f5066d5faf6a35d9116fa740765009ecb3a4901e9469fd8cff1e52a4d23ca54e61b7fc549f2d6b1ddf865160d4d2d86c9d0f6196e2293079154a9c48a95790eb62d75d98024deba8cdabd4f68e4dcdf3a1594dd9000c2b0b9095f00f8c9980e606b2b4162fe799d4dcbea3fe08c178474f4ade3a5ff19493f59172dee423701a946772fa6f432428af5322bfefe89c22ca9fe6ed9bbd6e6fc433e4bebbc4ffd21ee3cb66413c1097345f3b1178d53e26128252037ae083c225ce42e46b4617746ae13a9b542ea0a046be83306a6ad88e3f610340dad961fbc9e93a1e43a0ecad99f8c0a1267e19839a3c8e11e36319787baa1da247247b65098432c0cad8c9defc63043e6954d9ea5115ba4671e68ee436f240872d0efcf4d95efe91fb716a366e2b479fe8f16f56f5b985a689d9fe00f66b2a52ec7d38322e5fb4bcc47c7af12e695e19318ffb52391a1814e227073a4c72971ebdcb1dae73c353e75fe1140dbc95f9f056ed8846204f22682a755f5eb35ef55e40140f562f96438
  full_message(enc||ct)(hex)  = 0640136b59931c68107808c77123ed540ec38353d436ffbd20f042b063d5de0895a6bfe91f26d1e467dbbcdd3f01c83d9abbaa5f366c38cff2de3e8584811e409e7d4853c8b003d1229d4089447cdbb4e4dc303524351c9b5b227073588de6410147a7873bd8ee3d3f62849a6e298d66f20184232abb2375d00ba5b85c90c88c4c9dec061cda5f8a11a788c80c9a9e53d08c5cb7b6ea5dbce4a720efa37c8ee57b14676b4f4bfa6c8f5eced643dbbd24e58dcfc36f5066d5faf6a35d9116fa740765009ecb3a4901e9469fd8cff1e52a4d23ca54e61b7fc549f2d6b1ddf865160d4d2d86c9d0f6196e2293079154a9c48a95790eb62d75d98024deba8cdabd4f68e4dcdf3a1594dd9000c2b0b9095f00f8c9980e606b2b4162fe799d4dcbea3fe08c178474f4ade3a5ff19493f59172dee423701a946772fa6f432428af5322bfefe89c22ca9fe6ed9bbd6e6fc433e4bebbc4ffd21ee3cb66413c1097345f3b1178d53e26128252037ae083c225ce42e46b4617746ae13a9b542ea0a046be83306a6ad88e3f610340dad961fbc9e93a1e43a0ecad99f8c0a1267e19839a3c8e11e36319787baa1da247247b65098432c0cad8c9defc63043e6954d9ea5115ba4671e68ee436f240872d0efcf4d95efe91fb716a366e2b479fe8f16f56f5b985a689d9fe00f66b2a52ec7d38322e5fb4bcc47c7af12e695e19318ffb52391a1814e227073a4c72971ebdcb1dae73c353e75fe1140dbc95f9f056ed8846204f22682a755f5eb35ef55e40140f562f96438
  enc_length                  = 32 bytes
  ciphertext_length           = 528 bytes (includes 16-byte tag)
  enc == ephemeral pubkey from seed: true (assertion passed)

=== HPKE Base mode decryption ===
  decrypted_length = 512 bytes
  matches_credential = true
  decrypted_type = 0x1
  decrypted_username = "admin"
  decrypted_password = "xK9#mP2$vL5nQ8wR"
  (origin is not in the plaintext; it is authenticated through the HPKE key schedule's
   info binding and delivered as the QR text payload, see §4.3, §4.8)

=== Exporter secret ===
  exporter_context(utf8) = "pockpass-ack-exporter"
  exporter_context(hex)  = 706f636b706173732d61636b2d6578706f72746572
  exporter_context_length = 21 bytes
  exporter_length  = 32 bytes
  exporter_secret(hex) = d41438c6a35d03ea6da5fd3dcfd7e0149bf5eecaae44e4d89455e9ac22c8ea9e
  exporter_secret_length = 32 bytes
  (derived from recipient context; extension calls export before wiping key)

=== Ack plaintext (31 bytes) ===
  ack_status     = 0x00 (success)
  ack_session_id = a3a4a5a6 (first 4 bytes of session ID)
  ack_error_code = 0x00 (none)
  ack_reserved   = 00000000000000000000000000000000000000000000000000 (zeroed)
  ack_plaintext(hex) = 00a3a4a5a60000000000000000000000000000000000000000000000000000
  encrypted_ack_format = nonce(12B) || encrypted_31B || tag(16B) = 59 bytes total

=== Credential first 64 bytes (hex) ===
  credential_first_64(hex) = 010561646d696e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000

=== Info mismatch test ===
  Correctly rejected: info mismatch causes decryption failure

=== Wrong key test ===
  Correctly rejected: wrong private key causes decryption failure
```

#### 11.4.2 Structured Test Vectors

| **Ciphersuite** | `DHKEM_X25519_HKDF_SHA256 / HKDF_SHA256 / AES_256_GCM` |
| **kem_id** | `0x0020` |
| **kdf_id** | `0x0001` |
| **aead_id** | `0x0002` |
| **Mode** | Base (RFC 9180 Section 3.1) |
| **Info format** | `SHA-256(version_label \|\| len32be(session_id) \|\| session_id \|\| len32be(origin) \|\| origin \|\| len32be(expiry))` |
| **Session ID (hex)** | `a3a4a5a6a7a8a9aaabacadaeafb0b1b2` |
| **Origin (origin bound via info; QR text payload)** | `https://bank.example.com` |
| **Expiry (Unix)** | `1735689600` |
| **Expiry (hex)** | `67748580` |
| **Info raw (hex)** | `706f636b706173732d76310000002061336134613561366137613861396161616261636164616561666230623162320000001868747470733a2f2f62616e6b2e6578616d706c652e636f6d000000083637373438353830` |
| **Info raw length** | 87 bytes |
| **Info (hex, SHA-256)** | `2789c6ca78f49cdc5d327aba31cf77cb629a2f71b354acc6388542b4c49bcbcd` |
| **Info length** | 32 bytes |
| **Extension public key (hex)** | `475a431e5e0f7a19112dc2fa1ffd2371ecd38f54af46814bf0b27e1ebd6a0d58` |
| **Extension private key (hex)** | `ac45e978bec534d29a563715efaf69edb1a4f54dd3a8fc324781ec45777c47c6` |
| **Extension seed (hex)** | `7357bc70e6c39c9fb33488b6378c36a628fd5beef3c8b8d9d6e3f35e5f6bb624` |
| **Ephemeral seed (hex)** | `a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2` |
| **Ephemeral public key (hex)** | `0640136b59931c68107808c77123ed540ec38353d436ffbd20f042b063d5de08` |
| **Encapsulated key enc (hex)** | `0640136b59931c68107808c77123ed540ec38353d436ffbd20f042b063d5de08` |
| **enc == ephemeral pubkey** | `true` (assertion passed) |
| **Credential format** | 512-byte fixed-size, UTF-8 length-prefixed fields (type 1B + username_len 1B + username + pad + password_len 1B + password + pad + origin_len 1B + pad). Origin is NOT stored in credential; it is bound via HPKE info (§4.3). |
| **Credential total size** | 512 bytes |
| **Credential first 64 bytes (hex)** | `010561646d696e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| **Ciphertext (hex)** | `95a6bfe91f26d1e467dbbcdd3f01c83d9abbaa5f366c38cff2de3e8584811e409e7d4853c8b003d1229d4089447cdbb4e4dc303524351c9b5b227073588de6410147a7873bd8ee3d3f62849a6e298d66f20184232abb2375d00ba5b85c90c88c4c9dec061cda5f8a11a788c80c9a9e53d08c5cb7b6ea5dbce4a720efa37c8ee57b14676b4f4bfa6c8f5eced643dbbd24e58dcfc36f5066d5faf6a35d9116fa740765009ecb3a4901e9469fd8cff1e52a4d23ca54e61b7fc549f2d6b1ddf865160d4d2d86c9d0f6196e2293079154a9c48a95790eb62d75d98024deba8cdabd4f68e4dcdf3a1594dd9000c2b0b9095f00f8c9980e606b2b4162fe799d4dcbea3fe08c178474f4ade3a5ff19493f59172dee423701a946772fa6f432428af5322bfefe89c22ca9fe6ed9bbd6e6fc433e4bebbc4ffd21ee3cb66413c1097345f3b1178d53e26128252037ae083c225ce42e46b4617746ae13a9b542ea0a046be83306a6ad88e3f610340dad961fbc9e93a1e43a0ecad99f8c0a1267e19839a3c8e11e36319787baa1da247247b65098432c0cad8c9defc63043e6954d9ea5115ba4671e68ee436f240872d0efcf4d95efe91fb716a366e2b479fe8f16f56f5b985a689d9fe00f66b2a52ec7d38322e5fb4bcc47c7af12e695e19318ffb52391a1814e227073a4c72971ebdcb1dae73c353e75fe1140dbc95f9f056ed8846204f22682a755f5eb35ef55e40140f562f96438` |
| **Full message enc \|\| ciphertext (hex)** | `0640136b59931c68107808c77123ed540ec38353d436ffbd20f042b063d5de0895a6bfe91f26d1e467dbbcdd3f01c83d9abbaa5f366c38cff2de3e8584811e409e7d4853c8b003d1229d4089447cdbb4e4dc303524351c9b5b227073588de6410147a7873bd8ee3d3f62849a6e298d66f20184232abb2375d00ba5b85c90c88c4c9dec061cda5f8a11a788c80c9a9e53d08c5cb7b6ea5dbce4a720efa37c8ee57b14676b4f4bfa6c8f5eced643dbbd24e58dcfc36f5066d5faf6a35d9116fa740765009ecb3a4901e9469fd8cff1e52a4d23ca54e61b7fc549f2d6b1ddf865160d4d2d86c9d0f6196e2293079154a9c48a95790eb62d75d98024deba8cdabd4f68e4dcdf3a1594dd9000c2b0b9095f00f8c9980e606b2b4162fe799d4dcbea3fe08c178474f4ade3a5ff19493f59172dee423701a946772fa6f432428af5322bfefe89c22ca9fe6ed9bbd6e6fc433e4bebbc4ffd21ee3cb66413c1097345f3b1178d53e26128252037ae083c225ce42e46b4617746ae13a9b542ea0a046be83306a6ad88e3f610340dad961fbc9e93a1e43a0ecad99f8c0a1267e19839a3c8e11e36319787baa1da247247b65098432c0cad8c9defc63043e6954d9ea5115ba4671e68ee436f240872d0efcf4d95efe91fb716a366e2b479fe8f16f56f5b985a689d9fe00f66b2a52ec7d38322e5fb4bcc47c7af12e695e19318ffb52391a1814e227073a4c72971ebdcb1dae73c353e75fe1140dbc95f9f056ed8846204f22682a755f5eb35ef55e40140f562f96438` |
| **Decrypted (type, username, password)** | `0x1`, `"admin"`, `"xK9#mP2$vL5nQ8wR"` |
| **Matches credential** | `true` |
| **Exporter context (utf8)** | `"pockpass-ack-exporter"` |
| **Exporter context (hex)** | `706f636b706173732d61636b2d6578706f72746572` |
| **Exporter secret (hex)** | `d41438c6a35d03ea6da5fd3dcfd7e0149bf5eecaae44e4d89455e9ac22c8ea9e` |
| **Exporter secret length** | 32 bytes |
| **Ack plaintext (hex)** | `00a3a4a5a60000000000000000000000000000000000000000000000000000` |
| **Ack plaintext length** | 31 bytes |
| **Encrypted ack format** | nonce(12B) \|\| encrypted_31B \|\| tag(16B) = 59 bytes total |
| **QR text payload (base64url)** | `AaOkpaanqKmqq6ytrq-wsbJHWkMeXg96GREtwvof_SNx7NOPVK9GgUvwsn4evWoNWBhodHRwczovL2JhbmsuZXhhbXBsZS5jb21ndIWA` |
| **QR binary payload length** | 78 bytes |

#### 11.4.3 Rejection Tests

| Test | Result |
|------|--------|
| Decrypt with wrong `info` (origin changed to `https://evil.com`) | Correctly rejected |
| Decrypt with wrong recipient private key (all 0xFF seed) | Correctly rejected |

### 11.5 CI Requirements

The CI pipeline MUST verify:

1. **RFC 9180 conformance**: Both the Android (Bouncy Castle) and JS (hpke-js) implementations MUST pass the official RFC 9180 Appendix A test vectors for base mode, DHKEM_X25519_HKDF_SHA256, AES_256_GCM (kem_id 0x0020, kdf_id 0x0001, aead_id 0x0002).
2. **Pockpass vector regression**: The pockpass-specific test vectors in §11.4 MUST be reproduced exactly by the JS implementation (run `docs/vectors/gen-vectors.js` and compare JSON output).
3. **Info mismatch rejection**: Decryption MUST fail when the `info` parameter differs from the one used during encryption.
4. **Document/vector consistency**: `node docs/vectors/check-doc-vectors.mjs` MUST pass. It asserts that every worked example in this document — the §4.8 QR binary and base64url payloads and size table, the §7.4 origin vector tables, the §11.4.2 structured vector table — matches `docs/vectors/vectors.json` and `docs/vectors/origins.json` byte for byte. A spec edit that changes an example without regenerating the vectors fails CI.
5. **Origin corpus**: `node docs/vectors/check-origins.mjs` MUST pass, and the Kotlin canonicaliser MUST produce the identical accept/reject result for every case in `docs/vectors/origins.json` (§7.4). The corpus is regenerated by `node docs/vectors/gen-origins.mjs --jvm-docker`, which MUST report `stack_disagreements: 0` and MUST exit non-zero if any candidate produces a cross-stack disagreement: no input is rejected because it appears in a list, and no list of such inputs may exist. `node docs/vectors/gen-unicode-label-classes.mjs --check` MUST reproduce `docs/vectors/unicode-label-classes.tsv` byte for byte, and `node docs/vectors/fuzz-origins.mjs` MUST report 0 disagreements between the TypeScript-side and Kotlin-side A-label grammars over its seeded label set.
6. **Relay behaviour**: the §9 relay failure-mode rows and the §5.4 frame caps and text-frame allowlist MUST each have a relay test, and every row of the §5.3.1 timeout table MUST have a relay test that measures **how long the session survived** as well as the close code and `relay_error` code it produced — a test that only asserts a close code cannot tell a phase deadline from a session expiry. `go vet`, `staticcheck` and `go test -race ./...` MUST pass (§12.2).
7. **Fixture provenance**: `node docs/vectors/rfc9180-rfc-text.mjs --check` and `node docs/vectors/rfc9180-errata.mjs --check` MUST reproduce `docs/vectors/rfc9180-rfc-text.json` and `docs/vectors/rfc9180-errata.json` byte for byte from the committed RFC text and errata record, and `verify-cross-impl.mjs` MUST re-derive the Appendix A comparison and the erratum's effect from them (§11.2). A published source whose digest has moved fails the gate instead of quietly changing what the fixture claims.

---

## 12. Development Gates

### 12.1 Phase 0 — Protocol Specification

Deliver a complete, self-consistent protocol specification with verified test vectors. **Not yet approved.** Phase 0 is complete only after explicit approval from the specification reviewer. The reviewer must verify:

- All test vectors reproduce correctly (`node docs/vectors/gen-vectors.js`).
- The `enc` field equals the ephemeral public key (assertion passes).
- The message flow is internally consistent.
- The threat model matches the actual capabilities of each adversary.
- All library claims are sourced and verified.

### 12.2 Phase 1 — Relay Implementation

Implement the relay service. Must include:
- Constant-time token comparison for `ext_token` verification (`crypto/subtle.ConstantTimeCompare`).
- First auth frame is never logged (§9).
- Max one extension and one phone per session; a phone is accepted only after an authenticated extension is attached.
- E2E binary frame cap enforcement (**2 per session**, §5.4.4) and the frame size limits of §5.4 (binary ≤ 10 KB, text ≤ 1 KB, text allowlist of §5.4.1/§5.4.2 only).
- Role query parameter enforcement (`role=extension` vs `role=phone`).
- Every phase deadline of the §5.3.1 timeout table, each armed at the protocol event that opens its phase and cancelled by the event that closes it: row A (3 s extension auth, `auth_result{status:"fail"}` + 1008), row B (10 s phone attach, capped at the remaining lifetime, 1013 + `no_extension_attached`), rows C and E (no timer: bounded only by the session lifetime), row D (10 s phone send, 1013 + `phone_send_timeout`), row F (10 s extension ack, 1013 + `extension_ack_timeout`), row G (session lifetime, 1013 + `session_expired`), row H (20 s relay liveness write, not a deadline). No deadline may be extended by a read, a text frame, a keepalive, or the other peer being alive; no deadline may be armed past the session's expiry.
- No per-connection idle deadline beyond the socket backstop that keeps a wedged read from outliving the reap loop (§5.3.1 rule 1). `IDLE_TIMEOUT_SECONDS` is not a configuration knob, and a relay configured with it refuses to start.
- Keepalive rate limit measured per peer (§5.3), and the relay's own `relay_keepalive` writes exempt from both the frame caps and the peer budget.
- Origin header check on `POST /session` and on the WebSocket upgrade (§5.3).
- Session TTL capped at 120 s measured on the relay clock (§4.8, §9).
- Transport enforcement (§5.1.1): `REQUIRE_TLS_HEADER` refuses a request that is neither TLS nor forwarded by a peer named in `TRUSTED_PROXIES`; `TRUSTED_PROXIES` accepts addresses and CIDR prefixes only, an empty default trusts nothing, and a prefix covering every address makes the relay refuse to start.
- Per-client rate limits keyed on the TCP peer address, or on `X-Forwarded-For` only for a peer named in `TRUSTED_PROXIES`: 10 sessions and 5 new connections per minute (§5.6, §9).
- Structured logs that never contain payload bytes, tokens, session IDs or origins (§9).
- `GET /health` (§5.5).

CI runs `go vet`, `staticcheck`, `go test -race ./...` and a bounded fuzz pass over frame parsing (§11.5).

### 12.3 Phase 2 Gate — Cross-Implementation Verification (BLOCKED)

**No Android or extension HPKE crypto implementation shall proceed until:**

1. **Cross-implementation test**: hpke-js ciphertext is decrypted by Bouncy Castle (and vice versa) with identical keys, info, and inputs, producing matching plaintext.
2. **RFC vectors pass on both libraries**: Both implementations independently pass the official RFC 9180 Appendix A test vectors.

The mechanics of the gate — which files CI runs, in which order, and what each side asserts — are specified once, in §11.3. Both tests MUST pass before Phase 2 crypto implementation begins; if either fails, the spec is revised rather than the test.

This gate exists because the spec depends on correct interoperability between the Android (Bouncy Castle) and JavaScript (hpke-js) HPKE implementations. Any mismatch in info handling, nonce construction, or KEM serialization would cause runtime failures.

---

## 13. Future Hardening

### 13.1 Long-Term Extension Identity

In a future version, the extension could have a long-term Ed25519 identity key. The QR would be signed by this key, and the phone would verify the signature before proceeding. This would:
- Prevent relay-based impersonation (even if the relay is compromised).
- Allow the phone to cache a trust list of known extensions.
- Require key distribution (e.g., via the Chrome Web Store metadata).

**Not implemented in this version.** The current design relies on the relay's Origin + ext_token check for extension authentication.

### 13.2 Mutual Authentication

Currently, only the extension is authenticated to the relay (via Origin + token). The phone is not authenticated beyond the HPKE encryption. A future version could add phone authentication (e.g., a device certificate) to prevent unauthorized phones from connecting.

### 13.3 Rate Limiting on Phone Side

The phone app could implement rate limiting on session creation to prevent brute-force attempts if the vault key is somehow leaked.

---

## Appendix A: Glossary

| Term | Definition |
|------|------------|
| **Session** | A single-use encrypted channel between phone and extension, identified by `session_id` |
| **ext_token** | A relay access secret provisioned during relay setup, used to authenticate the extension |
| **Registrable domain** | The registered domain (e.g., `example.com` from `www.example.com`); the phone matches credentials against this when subdomain matching is enabled |
| **StrongBox** | Android's dedicated hardware security module for key storage (available on select devices) |
| **Info** | The HPKE `info` parameter that binds contextual data (session ID, origin, expiry) into the encryption via SHA-256 |
| **Exporter secret** | An HPKE-derived shared secret used for the ack message between phone and extension |
| **Seq_num** | A 64-bit big-endian counter, starting at 0, used in HPKE nonce computation (nonce = base_nonce XOR seq_num) |
| **enc** | The encapsulated key produced by HPKE's KEM encapsulation step (32 bytes for X25519); this IS the sender's serialized ephemeral public key |
| **E2E frame** | An opaque binary WebSocket frame containing HPKE-encrypted payload data |
| **Control frame** | A JSON WebSocket frame interpreted by the application logic (auth, peer_joined, error) |

## Appendix B: References

1. [Chrome 116: WebSocket in Service Workers](https://developer.chrome.com/blog/chrome-116-beta-whats-new-for-extensions)
2. [Chrome: Using WebSockets in Service Workers](https://developer.chrome.com/docs/extensions/how-to/web-platform/websockets)
3. [Chrome: Service Worker Lifecycle](https://developer.chrome.com/docs/extensions/mv3/service_workers/service-worker-lifecycle)
4. [hpke-js: GitHub repository](https://github.com/dajiaji/hpke-js)
5. [hpke-js: README — Warnings and Restrictions](https://github.com/dajiaji/hpke-js/blob/main/README.md)
6. [Bouncy Castle Java 1.87 Release](https://www.bouncycastle.org/resources/new-release-bouncy-castle-java-1-87/)
7. [Bouncy Castle: bcprov-jdk18on Maven](https://central.sonatype.com/artifact/org.bouncycastle/bcprov-jdk18on)
8. [Android: Hpke API Reference (API level 37)](https://developer.android.com/reference/android/crypto/hpke/Hpke)
9. [Android: Conscrypt](https://source.android.com/docs/core/ota/modular-system/conscrypt)
10. [Public Suffix List](https://publicsuffix.org/)
11. [RFC 9180 — Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html)
12. [hpke-js: @hpke/core on npm](https://www.npmjs.com/package/@hpke/core)
13. [hpke-js: @hpke/dhkem-x25519 on npm](https://www.npmjs.com/package/@hpke/dhkem-x25519)
14. [hpke-js: @hpke/common constants (INPUT_LENGTH_LIMIT = 8192)](https://github.com/dajiaji/hpke-js/blob/%40hpke%2Fcore%401.10.1/packages/common/src/consts.ts) - permalink at the `@hpke/core@1.10.1` tag. The unversioned path `common/src/consts.ts` is 404: the repository moved its packages under `packages/` (measured 2026-11-30).
15. [CFRG HPKE Test Vectors](https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/master/test-vectors.json) - `master` is that repository's default branch; `main` is 404 (§11.2).
16. [RFC 9180 plain text as published by the RFC Editor](https://www.rfc-editor.org/rfc/rfc9180.txt) - committed as `docs/receipts/rfc9180/rfc9180.txt`, sha256 `f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6`.
17. [RFC 9180 errata record](https://www.rfc-editor.org/errata_search.php?rfc=9180&rec=50) - committed as `docs/receipts/rfc9180/rfc9180-errata.html`, sha256 `b4676f828846f5683c8a3a31e1a58f480fe63a0b83572f20e43cfac40888251c`.

## Appendix C: Changelog

### 3.3.0-draft (2026-11-30)

Spec fixes driven by the reference implementations, so every worked example in
this document now matches generated output (`docs/vectors/check-doc-vectors.mjs`, §11.5).

| Section | Change |
|---------|--------|
| §3.1 | Android native HPKE corrected: the `android.crypto.hpke` **package** is API level 35, the app-facing classes are API level 37. Conscrypt note reworded to describe the lightweight API rather than assert packaging safety. |
| §4.3, §4.6 | Origin is bound into the HPKE `info` (§4.3) and into the exporter context `pockpass-ack-exporter` (§4.6) instead of being stored in the credential plaintext. |
| §4.8 | Origin travels in the QR **text** payload; total size is `54 + origin_len`. Expiry rule restated: TTL ≤ 120 s judged on the relay clock, ±30 s tolerance. Size table recomputed from base64url character counts against ISO/IEC 18004 EC-level M capacities; the two conflicting QR capacity statements were merged into one. |
| §5.3 | Phone attach window stated precisely: a phone is bound only to a session whose extension is authenticated, and it waits at most 10 s for a still-authenticating extension before the relay closes the session with `no_extension_attached`. This reconciles §5.3 with the 10 s `role=phone` timeout of §12.2. |
| §5.4.1 | Relay-generated frames now have their own frame types: `relay_error` (was `{"type":"error"}` in the table) and `relay_keepalive`. Peers are not allowed to send either type, so a peer cannot imitate a relay-generated frame; the peer-forwarded `error` of §5.4.2 stays distinct. |
| §5.7 | Logging rules aligned with §12.2: logs never contain a `session_id`, an `Origin` value or any client-supplied byte; auth failures are logged as fixed categories; a relay-generated random 8-byte log reference replaces the `session_id`; log retention is delegated to the host pipeline instead of promising a relay log store. |
| §5.1.1 | New subsection: how the relay enforces the WSS requirement when a sidecar terminates TLS (`X-Forwarded-Proto`, the 403 `tls_required` refusal), and when `X-Forwarded-For` may be trusted as the section 5.6 rate-limit key. |
| §5.4.5 | New subsection: the four close codes the relay uses (1000, 1001, 1008, 1013), which frame precedes each close, and the rule that close codes and reasons are relay-chosen and never peer-derived. |
| §5.4 | Frame taxonomy split into §5.4.1–§5.4.4. E2E binary frame cap is **2** per session (was 4). Binary frames ≤ 10 KB, text frames ≤ 1 KB and limited to the allowlist in §5.4.1/§5.4.2. Application-level keepalive (~20 s per peer) replaces WebSocket pings. |
| §7.1 | Origin removed from the credential plaintext; the 250-byte `padding` field at offset 262 replaces it. |
| §7.2 | Ack plaintext is 31 bytes (`1 + 4 + 1 + 25`); the encrypted frame is 59 bytes (`nonce 12 + ciphertext 31 + tag 16`). `session_id_prefix` is compared against `session_id[0..3]`. |
| §7.3 | Origin verification rewritten as defence-in-depth over §7.4 canonicalisation, the §4.8 text payload and the §4.3 `info` binding. |
| §7.4 | New numbering (was a duplicated §7.3). Rules 5, 8, 9 and 10 now state what both reference stacks actually do: ASCII-only hosts, reject trailing dots, canonical IPv6 with IPv4-embedded forms rejected, and structural rejects instead of parser repair. Vector tables are generated from the shared corpus with 127 candidates / 166 cases. |
| §9 | Clock skew row uses ±30 s. Hostile-page and stolen-`ext_token` rows rewritten around credential **injection** rather than credential theft, matching §2. |
| §10 | Subsections renumbered 10.1–10.6. |
| §11.2, §11.3, §11.5 | RFC 9180 vector requirements pinned to one ciphersuite; the cross-implementation gate specifies `cross-impl.json` and `cross-impl-bc.json`; CI requirements extended with the document/vector consistency check, the origin corpus check and the relay test suite. |
| §12.2 | Phase 1 requirements extended to match §5 and §9: frame caps and size limits, auth timeouts, TTL cap, per-IP rate limits, log hygiene, `/health`, and the toolchain CI gates. |
| §12.3 | Duplicated CI mechanics deleted; the gate now points at §11.3, which is the single description. |
| Vectors | `docs/vectors/gen-vectors.js` regenerated for v3.3: 78-byte QR payload, 104-character base64url, `encryption.tag_length_bytes: 16`, 31-byte ack plaintext, decryption and rejection tests. |

#### 3.3.0-draft amended 2026-11-30 (run 4): the documentation half of D37

D37 changed how the relay decides that a request came through a proxy: the **TCP peer address**
decides, from a list the operator names in `TRUSTED_PROXIES`, and the header alone decides nothing.
The code moved first (`relay/config.go`, `relay/server.go`, `relay/main.go`, `relay/proxy_test.go`);
this amendment is the text catching up, so the document describes the relay that ships.

| Section | Change |
|---------|--------|
| §5.1.1 | Rules rewritten around `TRUSTED_PROXIES`: a forwarded `X-Forwarded-Proto: https` counts only from a named peer; the setting is parsed strictly (bare address = one address, prefixes stored masked, zones dropped, a prefix covering every address refused at startup); `REQUIRE_TLS_HEADER=true` with `TRUSTED_PROXIES` empty is named as the fail-closed posture and the relay logs `no_trusted_proxies_named`; the three deployment shapes are tabulated. |
| §5.6 | "Per-IP" becomes "per-client", and the key is stated: the TCP peer address, or the first parseable `X-Forwarded-For` entry **only** for a peer named in `TRUSTED_PROXIES`. The old text tied `X-Forwarded-For` trust to `REQUIRE_TLS_HEADER`, which let a same-host deployment rate-limit every client as one address. |
| §12.2 | Phase 1 checklist gains the transport-enforcement row and the keyed rate-limit row above. |

**Version string left at 3.3.0-draft, deliberately.** The version is not a free string: it is
hard-coded in `docs/vectors/cross-impl-lib.mjs`, `docs/vectors/gen-origins.mjs`,
`docs/vectors/gen-vectors.js`, `docs/vectors/jvm/HpkeInterop.java` and `docs/vectors/rfc9180-extract.mjs`,
and it appears in the committed artifacts those generators emit (`vectors.json`, `origins.json`,
`cross-impl.json`, `cross-impl-bc.json`, and the JVM and RFC receipts), all of which the doc gates
compare against regenerated output. A bump therefore has to move the five emitters, regenerate every
artifact, and re-run the cross-implementation harness **in one commit**, and D26 says an image digest is
pinned only after it is published. Raising the version is left as a human decision rather than done
half-way here. What is not left ambiguous: the §5.1.1/§5.6 text above is what the shipped relay does,
and `docs/DECISIONS.md` D37 records the code change it describes and D43 records why the number stayed.

### 3.2.0-draft (2026-11-29)

WHATWG-based origin canonicalisation, UTF-8 credential schema, compact binary QR
payload, application-level keepalive, E2E frame cap of 2, credential-injection
threat model, cross-implementation CI gate, vectors regenerated.

### 3.1.0-draft (2026-11-29)

First review pass: 8 corrections applied to the v3 specification.

### 3.0.0-draft (2026-11-29)

HPKE base mode with DHKEM_X25519_HKDF_SHA256 / HKDF_SHA256 / AES_256_GCM, `info`
format, pockpass-specific test vectors.
