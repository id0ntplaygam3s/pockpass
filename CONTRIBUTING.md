# Contributing

Pockpass is an end-to-end-encrypted credential hand-off: a phone seals a
credential, a browser tab opens it. Three implementations — the Go relay, the
browser extension, the Android app — are gated against one specification,
`docs/PROTOCOL.md`. Contributions are welcome as pull requests from a branch
off `main`. `AGENTS.md` has the full command list and layout; this page is the
short version for a human opening a PR.

## Build and test

Run the gates for the area you touched, in the pinned toolchains CI uses:

- **Relay (Go):** `cd relay && gofmt -l *.go && go vet -mod=vendor ./... &&
  go test -mod=vendor -race -count=1 ./...` (staticcheck via the pinned
  `v0.7.0`).
- **Spec / vectors (Node):** `node docs/vectors/check-doc-vectors.mjs`,
  `check-origins.mjs`, `check-punycode.mjs`.
- **Extension (Node):** the `extension/test/*.test.mjs` gates plus
  `extension/scripts/check-vendor.mjs`.
- **Android (JDK 21 + SDK):** `cd android/a1-shell && ./gradlew
  assembleDebug testDebugUnitTest` and `assembleRelease`.
- **Docs / repo-wide:** `bash docs/receipts/run-doc-gates.sh` (machine-path,
  secrets, stale-value, citation and vector gates).

CI (`.github/workflows/ci.yml`) runs all of this in digest-pinned containers.
**GitHub Actions is currently billing-blocked**, so the standing rule is that a
change merges only behind a full **local** gate run — reproduce the CI jobs with
`docs/receipts/run9-local-ci-mirror.sh` and keep the output as a receipt. Do not
relabel a LOCAL-ONLY result as CI-verified.

## Repository layout

| Path | What it is | Status |
|------|------------|--------|
| `docs/PROTOCOL.md` | Protocol specification, version `3.3.0-draft` | Draft, Phase 1 gate open |
| `docs/vectors/` | Test vectors and origin corpus the spec and every implementation must agree with | Generated and CI-checked |
| `relay/` | Go relay: the untrusted middleman | Phase 1 |
| `extension/` | Manifest V3 browser extension: session create, QR, HPKE seal, credential decrypt, fill | Gate-covered (protocol/hpke/fill/relay-settings/vendor/id gates) |
| `android/a1-shell/` | Android phone shell APK: relay setting, approval screen, biometric gate, manual fill into two `autofillHints` fields | Demonstrated on emulator and on a real device (run 16); not an autofill service (M2c-1, D-AUTOFILL) |
| `android/crypto-core/` | Kotlin/Android cryptographic core: §7.4 origin grammar, HPKE, credential and ack frames, vector harness | Vector-gated; B5 Phase 0 sign-off open, remains **DRAFT** |
| `docker-compose.yml` | Relay + Tailscale sidecar development deployment (bridge network, explicit subnet) | Phase 1 |
| `deploy/` | Redacted production deployment example: host-network relay + nginx TLS + optional Tailscale sidecar | Example only; the gates parse the root compose file |
| `docs/smoke/` | End-to-end smoke suite against a running relay container | Phase 1 |
| `docs/receipts/` | The gate harnesses and what they printed: Go, doc, CI-mode, canary and minimum-count sweeps, plus the machine-path and committed-secret scans | Gate evidence, checked by CI |

## Conventions

- **Commit subjects:** `<area>: <what>`, or a scoped `<area>(<scope>): <what>`
  (e.g. `docs(receipts): ...`). Imperative mood, max 72 characters. No
  test-run narration, branch or commit hashes, or machine names / IPs /
  hostnames in commit messages. `AGENTS.md` lists the areas in use and the
  merge-commit title convention.
- **The spec wins.** `docs/PROTOCOL.md` is the contract. If code and spec
  disagree, the code is wrong; fix the code, or if the spec must change, change
  it first and record why (see below).
- **Keep the invariants:** the relay reads nothing and logs only a random
  reference; invalid config fails closed at startup; the extension fills but
  never submits and clears the credential after; the release Android build is
  wss-only with no debug bypass.
- **Receipt culture.** Every claim you add to the README or docs should trace to
  a gate harness in `docs/receipts/`, a decision in `docs/DECISIONS.md`, or a
  dated commit. Gates have floors in `docs/gate-minimums.txt`
  (D41); a gate passing means enough ran, not just that nothing failed.
- **Decisions live in docs.** A spec change, a rejected alternative, or a floor
  change belongs in `docs/DECISIONS.md` (design decisions with reasons and
  rejected options, including owner rulings), not only in a
  commit message.
- **No machine paths or secrets.** Receipts and docs print `${HOME}/...`, never
  an expanded home directory. `.env` is gitignored; never commit credential
  material. The committed tree and full history are scanned for both.

## Pull requests

- One logical change per PR, on a branch off `main`.
- The gates for the area you touched must be green; paste the measured gate
  output (or a receipt path) into the PR description. While CI is
  billing-blocked, that means the local mirror, not an Actions run.
- If a gate's measured count moves, say so explicitly and whether the
  `docs/gate-minimums.txt` floor moved with it — a floor change is a decision to
  record in the same commit.
- Update the docs where user-facing behaviour changed; keep `README.md`'s
  current-fact claims (counts, versions) accurate.
- Do not push directly to `main`; open a PR so the gate run is reviewable.