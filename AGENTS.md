# AGENTS.md

Pockpass: end-to-end-encrypted credential hand-off from a phone to a browser
tab. Three implementations gated against one specification: a small static
**Go relay** (`relay/`) that carries sealed bytes it cannot read, a
**Manifest V3 browser extension** (`extension/`) that shows a QR code and fills
the login form, and an **Android app** (`android/`) that scans, gates on a
biometric, and seals the credential. This is a **spec-first** repository:
`docs/PROTOCOL.md` is the contract, and where the code and the spec disagree,
the spec wins and the code is wrong.

CI (`.github/workflows/ci.yml`) runs every gate inside a digest-pinned container
(Go / Node / JDK) so CI and a laptop execute byte-identical toolchains, and is
green on `main` (verified 2026-12-30, after the repository went public).
`docs/receipts/run9-local-ci-mirror.sh` reproduces the CI-shaped jobs offline.
The one outward-facing job publishes the relay image to Docker Hub - `latest` on gated
merges to main, the version tag on `v*` pushes (D69); nothing here deploys.

## Commands

Relay — Go 1.25 with vendored dependencies, so a build needs no network:

```sh
cd relay
gofmt -l *.go                    # must print nothing
go vet -mod=vendor ./...
go test -mod=vendor -race -count=1 ./...
staticcheck ./...                # pinned honnef.co/go/tools/cmd/staticcheck@v0.7.0;
                                 # bumping it is a deliberate, recorded edit (ci.yml, run-go-gates.sh)
go run . -version
```

Invalid configuration makes the relay exit non-zero at startup rather than run
with a weaker default.

Spec / vector consistency — the shared test vectors all three implementations
must agree with (Node):

```sh
node docs/vectors/check-doc-vectors.mjs   # spec worked examples == vectors.json
node docs/vectors/check-origins.mjs       # origin corpus == the §7.4 rules
node docs/vectors/check-punycode.mjs
node docs/vectors/gen-vectors.js          # regenerates; must not drift from what is committed
```

Extension gates — Node; the `ext-gates` job in `.github/workflows/ci.yml` is the
authoritative list:

```sh
node extension/test/protocol.test.mjs       # PROTOCOL_GATE
node extension/test/hpke.test.mjs           # HPKE_GATE
node extension/test/fill.test.mjs           # FILL_GATE
node extension/test/targeted-fill.test.mjs
node extension/test/relay-settings.test.mjs
node extension/scripts/check-vendor.mjs
```

Android — JDK 21 + SDK; `android/a1-shell/` is the Gradle root:

```sh
cd android/a1-shell
./gradlew assembleDebug testDebugUnitTest   # unit tests; count from the build/test-results XML
./gradlew assembleRelease                   # the wss-only build
bash scripts/check-release-build.sh         # release is wss-only, no debug bypass
```

The Kotlin crypto-core vector harness
(`android/crypto-core/scripts/run-kotlin-vectors.sh`) compiles and runs inside a
digest-pinned JDK image, so the host needs no JVM or Kotlin installation.

The repo's own evidence harnesses:

```sh
bash docs/receipts/run-doc-gates.sh          # machine-path, committed-secrets, stale-value,
                                             # proposal-citation, compose-proxy and vector gates
bash docs/smoke/run-smoke.sh                 # end-to-end against a freshly started relay container
bash docs/receipts/run9-local-ci-mirror.sh   # the CI-shaped jobs, offline
```

## Layout

- `docs/PROTOCOL.md` — the specification (`3.3.0-draft`). The contract.
- `docs/vectors/` — test vectors and the origin corpus; `docs/vectors/jvm/`
  holds the Java reference stacks that re-derive the corpus.
- `relay/` — the Go relay (the untrusted middleman). `extension/` — the MV3
  extension. `android/a1-shell/` — the phone app (Gradle root, module
  `:a1-shell`); `android/crypto-core/` — the Kotlin crypto core (§7.4 origin
  grammar, HPKE, credential and ack frames).
- `docs/receipts/` — the gate harnesses and their raw output (the evidence).
  `docs/smoke/` — the end-to-end smoke suite.
- `docker-compose.yml` — relay + Tailscale sidecar development deployment.
  `deploy/` — a redacted production example (the gates parse the root compose
  file, not this one).

## Invariants (do not break)

- **The spec wins.** Behaviour the spec does not allow is a bug in the code, not
  the spec. `docs/PROTOCOL.md` §5 lists everything the relay may do.
- **The relay reads nothing.** No password, no HPKE keys, no browser origin in
  any log line; each session gets a random 8-byte log reference. The browser
  origin is bound cryptographically into the HPKE `info` field.
- **Fail-closed.** Invalid config refuses to start; `0.0.0.0/0` in
  `TRUSTED_PROXIES` is refused at startup; the release Android build refuses
  cleartext relays and has no debug bypass paths.
- **It fills; it never submits.** The credential is cleared after the fill and
  the extension re-masks the field.
- **A green gate means "enough ran", not just "nothing failed".** Every gate
  has a floor in `docs/gate-minimums.txt` (D41): exit status answers "did what
  ran fail?", the floor answers "did enough run?". A count that drops below its
  floor fails the gate; raising a floor or changing a gate's shape is a
  deliberate decision recorded in the same commit.

## Gotchas

- **Commit subjects** follow `<area>: <what>` - see *Commits and pull request
  titles* below. History written before 2026-12-24 uses the older `runNN(area):`
  form; do not imitate it.
- **Receipt culture.** Every claim in the README and docs traces to a gate
  harness in `docs/receipts/`, a decision in `docs/DECISIONS.md`, or a dated
  commit. The raw receipts of the internal development runs were purged from
  the tree on 2026-12-30; the public history does not carry them, and they
  survive only in the owner's pre-publication backup.
  `docs/gate-minimums.txt` (D41) is the floor table behind the invariant
  above; raising a floor is a decision recorded in the same commit.
- **CI runs on the public repository.** The Actions billing block that paused
  CI on the private repository ended when the repository went public; the
  workflow is green on `main` (2026-12-30). The local mirror is still the
  offline path, and a change merges only behind a full local gate run.
- **Decisions live in docs.** `docs/DECISIONS.md` (numbered design decisions,
  each with the reason and the rejected options) also carries the owner
  rulings. A spec change or a rejected alternative belongs there, not
  only in a commit message.
- **Two Android source trees.** Only `android/a1-shell/a1-shell/src` is
  compiled; `android/a1-shell/src` is a duplicate an earlier task left behind.
  Edit the nested module tree, or the change never reaches the APK. CI asserts
  the two are identical (`DUPLICATE_TREE_IDENTICAL`).
- **Pinned images and dependency ages.** `ci.yml` pins Go / Node / JDK by
  digest, and a pin must be at least 14 days old and dated
  (`docs/receipts/provenance/`), checked by the provenance gate. Bumping a pin
  or a dependency is a deliberate, recorded edit.
- **Machine paths and secrets are gated.** Never commit a path that names one
  machine: an expanded home directory, a concrete checkout path, or a volume or
  mount path (`/media/<volume>/...`, `/run/media/<account>/...`). Receipts print
  the portable form - `${HOME}/...`, `<repo>/...` - instead
  (`check-no-machine-paths.py`, D38). The committed tree and the full history
  are scanned for credential material (`check-committed-secrets.py`); `.env` is
  gitignored and the exemption table is `docs/receipts/secrets-exemptions.txt`.

## Commits and pull request titles

- Format: `<area>: <what>` — imperative mood, max 72 characters. A scoped form
  `<area>(<scope>): <what>` is fine where it helps (e.g. `docs(receipts): ...`).
- Areas seen in this repository's history, most common first: `docs`,
  `receipts`, `android`, `extension`, `fix`, `relay`, `vectors`, `chore`, `ci`,
  `secrets`, `e2e`. Use the area the change actually touches.
- Pull request titles follow the same convention. Merge commits are titled
  `Merge <branch> into main: <what>`.
- Commit bodies carry durable detail only — the why, and what a reviewer must
  know. No test-run narration, no counts of temporary state, no branch or
  commit hashes, no machine names / IPs / hostnames. Test evidence belongs in
  the pull request description and in `docs/receipts/`, not in commit messages.
- History written before 2026-12-24 uses `runNN(area):` subjects. That form is
  superseded; do not imitate it in new work.

## Pull request description

Fill in `.github/PULL_REQUEST_TEMPLATE.md`. For behaviour changes give root
cause, fix and verification with concrete numbers. List anything unverified.
Test evidence goes in the pull request description (or a receipt path), not in
commit messages. Gate evidence is the local mirror run before the merge; the
Actions run on `main` after it.

## Documentation routing

Update the docs in the same pull request as the change:

| Change | Update |
| --- | --- |
| Spec-affecting behaviour | `docs/PROTOCOL.md` first; the reason in `docs/DECISIONS.md` |
| A decision or a rejected alternative | `docs/DECISIONS.md`, not only a commit message |
| A gate's shape or floor | `docs/gate-minimums.txt` (D41) and a receipt, in the same commit |
| User-facing behaviour | `README.md` current-fact claims (counts, versions) and the relevant doc page |
| A new doc page | the `docs/README.md` index |
| A version or a release | `CHANGELOG.md` |

## Checks before opening a pull request

- Docs / repo-wide: `bash docs/receipts/run-doc-gates.sh`.
- Per area: the commands under *Commands* above (relay / vectors / extension /
  Android).
- Standing rule: reproduce the CI jobs with
  `bash docs/receipts/run9-local-ci-mirror.sh` and keep the output as a
  receipt. A change merges only behind a full local gate run.

## Releases

- The version number is one shared number carried by three copies:
  `extension/manifest.json`, `extension/package.json` and the Android
  `build.gradle` `versionName`. `check-version-parity.py` (gate G4) fails if
  they drift. Current: 0.2.3, versionCode 3.
- `CHANGELOG.md` (repository root) records released versions and debug
  releases, newest first.
- The README version badge is a fourth copy of the number that
  `check-version-parity.py` does not see: update it in the same change as
  any version bump.
- Debug builds used to ship as GitHub releases tagged `runNN` (`run18`,
  `run19`); they were not versioned releases. Both releases and both tags
  were deleted on 2026-12-30 by owner decision (D-PUBLIC), ahead of the
  repository going public.
- Debug releases are built by `.github/workflows/release.yml` (D68): a manual
  `workflow_dispatch` run uploads the debug APK and the extension bundle as
  workflow artifacts (kept 14 days); a `v*` tag push publishes the same two
  files as a GitHub Release, after checking the tag carries the version the
  manifests agree on. The workflow packages a commit CI has already gated;
  it re-runs only the version-parity check, not the gate suite.
- Tags are never moved, deleted or re-created without an owner decision. The
  2026-12-30 deletion of `run18` / `run19` is that decision; no tag points
  at a debug build any more.

## Hard rules

- Never push to `main` directly and never force-push. Changes land through a
  pull request. (The 2026-12-24 history rewrite was an owner-approved
  exception, not a pattern.)
- No secrets or personal data. `.env` is gitignored; the committed tree and
  the full history are scanned for credential material
  (`check-committed-secrets.py`).
- Pinned toolchains stay pinned: a pin or dependency bump is a deliberate,
  recorded edit, and a pin must be at least 14 days old and dated (provenance
  gate).
- Do not move, delete or re-create git tags without an owner decision.

## Pointers

- Repo: `git@github.com:id0ntplaygam3s/pockpass.git`. Owner identity
  for commits: `id0ntplaygam3s`.
- `.opencode/` and `.openchrome/` are gitignored local agent scratch; they are
  not part of the repo.