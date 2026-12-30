<p align="center">
  <img src="extension/icons/pockpass-icon.svg" width="96" alt="pockpass logo: a cyan P in the outline of a phone">
</p>

# pockpass

[![Docker Pulls](https://img.shields.io/docker/pulls/id0ntplaygam3s/pockpass-relay)](https://hub.docker.com/r/id0ntplaygam3s/pockpass-relay)
![version](https://img.shields.io/badge/version-0.2.3-blue)
[![license: MIT + Commons Clause](https://img.shields.io/badge/license-MIT_+_Commons_Clause-green)](LICENSE)

**Passwords from your phone to a browser tab, end-to-end encrypted.** The extension
shows a QR code, your phone scans it, and the credential travels through *your own*
relay in a form the relay cannot read. Nothing is stored, nothing is submitted.
Specification-first: [`docs/PROTOCOL.md`](docs/PROTOCOL.md) is the contract; all three
implementations are gated against the same test vectors.

<img src="assets/flow.svg" alt="Four-step flow: the extension shows a QR code; the phone scans, approves and fingerprints; the relay forwards sealed bytes it cannot read; the extension fills the login form without submitting" width="960">

## Features

- **End-to-end encryption** (HPKE, RFC 9180) with vectors shared across three
  implementations — Go, JavaScript, Kotlin — cross-checked against two independent
  corpora.
- **The relay reads nothing**: no password, no keys, no origins in logs.
- **Origin binding**: a credential sealed for `example.com` cannot be filled into
  `examp1e.com`; look-alike hosts, cross-origin iframes and replayed ciphertext are
  measured refusals (negative tests NT1–NT7).
- **Biometric gate** on the phone; the camera stays off until you ask for it.
- **Fail-closed everywhere**: invalid configuration or `0.0.0.0/0` in `TRUSTED_PROXIES`
  makes the relay refuse to start; the release Android build refuses cleartext relays.
- **Evidence, not adjectives**: every claim traces to a gate harness in `docs/receipts/`, a decision in `docs/DECISIONS.md`, or a dated commit.

## Quick start

The relay image is on Docker Hub (<https://hub.docker.com/r/id0ntplaygam3s/pockpass-relay>):
CI publishes `latest` on every gated merge to main and the version tag on each `v*`
release; pin the tag to a digest for production. The root `docker-compose.yml` starts it behind
a digest-pinned Tailscale sidecar on a private bridge network: TLS on your tailnet,
no open ports, no certificates to manage:

```bash
cp .env.example .env
# POCKPASS_EXT_ID    - your unpacked extension ID (extension/EXTENSION_ID)
# POCKPASS_EXT_TOKEN - generate one: openssl rand -base64 48 | tr -d '/+=' | cut -c1-48
# TS_AUTHKEY         - https://login.tailscale.com/admin/settings/keys
docker compose up --build -d
docker compose ps                 # both services "running" and "healthy"
curl -k https://pockpass-relay.<your-tailnet>.ts.net/health
# {"status":"ok","uptime_seconds":7,"active_sessions":0,"ack_timeout_seconds":60}
```

`.env` is git-ignored; the token is the shared secret between extension and relay —
rotate it if it leaks. Then run the clients: the **extension** (`extension/README.md`)
and the **phone app** (`docs/ANDROID_INSTALL.md`). Full guide: [docs/INSTALL.md](docs/INSTALL.md).

## Deployment

The relay is self-hosted on a private network (LAN, Tailscale tailnet, or your own
tunnel); public-internet exposure is out of scope. TLS is terminated by a proxy or
sidecar — the relay itself serves plain HTTP — and `TRUSTED_PROXIES` must name that
proxy. [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) walks every reachability option, the
TLS enforcement rules and the certificates each one needs, with `deploy/compose.yml`
and `deploy/relay-tls.conf` as redacted examples.

## Configuration reference

All settings are environment variables; invalid values make the relay refuse to start.

| Variable | Default | Meaning |
|----------|---------|---------|
| `POCKPASS_EXT_ID` | required | Extension ID allowed to connect (32 chars, `a-z`, `_`) |
| `POCKPASS_EXT_TOKEN` | required | Shared extension<->relay token, 32-256 printable ASCII |
| `REQUIRE_TLS_HEADER` | `false` | Require TLS, or `X-Forwarded-Proto: https` **from a peer named in `TRUSTED_PROXIES`** |
| `TRUSTED_PROXIES` | empty (trusts nothing) | Comma-separated IP addresses / CIDR prefixes whose forwarded `X-Forwarded-Proto` and `X-Forwarded-For` the relay may believe. `0.0.0.0/0` is refused at startup. `10.220.0.0/24` in the shipped compose file names the Tailscale sidecar's network |
| `LISTEN_ADDR` | `127.0.0.1:8080` | Listen address |
| `RELAY_KEEPALIVE_SECONDS` | `20` | Relay liveness write interval (spec 5.3.1 row H), 5-300 |
| `PHONE_SEND_TIMEOUT_SECONDS` | `10` | Row D: how long a bound phone has to send the credential, 5-120 |
| `ACK_TIMEOUT_SECONDS` | `10` | Row F: how long the extension has to answer with the ack, 5-120 |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`; any other value makes the relay refuse to start |

Row A (3 s extension auth), row B (10 s phone attach) and the 120 s session-lifetime cap are spec constants, not settings. `IDLE_TIMEOUT_SECONDS` is **not** a setting either: it was removed in spec 3.3.0 because it closed a peer that was merely waiting; the relay refuses to start if it is set (`docs/DECISIONS.md` D27, D31).

## Status and evidence

**Demonstrated.** The full loop — QR → scan → biometric approval → sealed credential
→ relay forward → fill → ack — runs end to end against a real relay container,
Chromium and the real APK on an emulator (55/55 joint-driver checks; 57/57 negative
tests), and was walked on a real device: the run-16 field test on a Pixel 9 Pro
against the owner's own wss relay. Measured: JVM 200 tests / 0 failures; extension
gates 464 + 589 + 127; Kotlin vectors 514; canaries 101/101; `bash docs/smoke/run-smoke.sh`
passes all 11 groups against a fresh container.

**CI status.** The workflow in `.github/workflows/ci.yml` runs every gate inside a
digest-pinned container and is green on `main` (verified 2026-12-30). The same
commands run locally: `bash docs/receipts/run9-local-ci-mirror.sh` reproduces the
CI-shaped jobs offline, and no gate, floor or pin differs between the two.

**Not demonstrated.** Android instrumented tests, Chrome's host-permission dialog,
or an autofill service (autofill hints are published; fills are manual).
Measurement history lives in the git history and `docs/DECISIONS.md`.

## Documentation

| | |
| --- | --- |
| [Overview](docs/OVERVIEW.md) | What pockpass is and is not, how a session works |
| [Install and run](docs/INSTALL.md) | Relay, extension, pairing, and re-measuring every gate |
| [Deployment](docs/DEPLOYMENT.md) | Reachability options, TLS termination, certificates |
| [Android install](docs/ANDROID_INSTALL.md) | Build and install the phone app |
| [Protocol](docs/PROTOCOL.md) | The specification — the contract all three implementations are gated against |
| [Privacy](docs/PRIVACY.md) | What the software collects (nothing), where the credential travels, the permissions it asks for |
| [Decisions](docs/DECISIONS.md) | Why the spec says what it says (D1...D69) |

## Development

Go 1.25 with vendored dependencies, so a build needs no network:

```bash
cd relay
gofmt -l *.go                      # must print nothing
go vet -mod=vendor ./...
go test -mod=vendor -race -count=1 ./...
staticcheck ./...                  # v0.7.0, the last release that supports Go 1.25
```

Spec and vector consistency (only Node needed):

```bash
node docs/vectors/check-doc-vectors.mjs   # spec worked examples == vectors.json
node docs/vectors/check-origins.mjs       # origin corpus == §7.4 rules
```

CI runs the same commands (`.github/workflows/ci.yml`); house rules: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

**MIT License + Commons Clause License Condition v1.0** (combined text:
[LICENSE](LICENSE)). Business use, modification and redistribution are welcome; the
Clause's one removal is *Selling* pockpass itself. Source-available, not OSI open source.