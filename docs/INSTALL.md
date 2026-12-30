# Install, run, and re-measure this repository

Every number here is a measurement taken at a commit named next to it, not an intention.
Where a step could not run on the authoring host, the file says which container ran it and
what is still unverified. Provenance of the claims: the receipts named below, readable in
the git history.

## 0. What you need, and what this repository does not assume

| need | used by | measured state on the authoring host |
| --- | --- | --- |
| `git` | every harness | 2.53.0 |
| `node` 22 | extension gates, vector checks, demo, negative tests | 22.22.1 |
| `python3` | `docs/receipts/*.py` gates | 3.14.4 |
| `docker` | the Go, JVM, Kotlin, smoke and pinned-Node halves | client 29.10.1, daemon 29.9.3 |
| `go`, `java`, `kotlinc` | the same gates, run natively | **absent** - the containers carry them |
| a browser that accepts unpacked extensions | `test/browser.test.mjs`, the demo, NT1-NT7 | Chromium 161.0.8196.0 |

`go`, `java` and `kotlinc` are deliberately not installed on the authoring host. Those gates
run in pinned images:

```text
golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437
eclipse-temurin:21.0.5_11-jdk@sha256:d59ca4960a17035592a5c928343ba56862ea6067929da4e776d7a0f4ec26aa44
node:22.23.4@sha256:7702d8aa4d5910871692af4480eb3ba86f23047a6417a44d857d06c95d060d3f
alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
```

`.github/workflows/ci.yml` pins the same tool images by digest, so "it works here" and "CI
says so" are the same claim measured twice. `docs/receipts/check-doc-stale-values.py` rule
R5 fails if a digest named in a document stops matching a digest a harness passes to docker.

## 1. Relay

Two paths, and they are not interchangeable.

**Deployment (what `docker-compose.yml` ships).** Copy `.env.example` to `.env`, set
`POCKPASS_EXT_ID`, `POCKPASS_EXT_TOKEN` and `TS_AUTHKEY`, then `docker compose up --build`.
The relay listens on the compose network only - never on a host port - and the Tailscale
sidecar publishes it as HTTPS. `REQUIRE_TLS_HEADER=true` plus a `TRUSTED_PROXIES` entry that
names that network means reaching the relay around the sidecar answers `403 tls_required`;
the smoke suite's `tls-unnamed` group measures that refusal rather than asserting it. The
full runbook, including the nginx variant and the rule that a `TRUSTED_PROXIES` entry which
no longer names the sidecar fails closed, is `docs/DEPLOYMENT.md` "Self-hosting the relay".

**Development (loopback only).**

```sh
docker build -t pockpass-relay:local -f relay/Dockerfile relay
docker run --rm -p 127.0.0.1:8080:8080 \
  -e LISTEN_ADDR=0.0.0.0:8080 \
  -e REQUIRE_TLS_HEADER=false \
  -e POCKPASS_EXT_ID=fdimhliihoogdmfajjnakhookoecgldh \
  -e POCKPASS_EXT_TOKEN="$(openssl rand -hex 24)" \
  pockpass-relay:local
```

`REQUIRE_TLS_HEADER=false` is the loopback-only exception PROTOCOL.md 5.1.1 rule 7 allows.
It is not a deployment setting, and the extension refuses a non-loopback `http` relay
regardless of it. `POCKPASS_EXT_ID` and `POCKPASS_EXT_TOKEN` have no defaults:
`relay/config.go` exits non-zero without them, and the token must be 32..256 printable ASCII
characters. Invalid configuration makes the relay refuse to start rather than run with a
weaker default.

## 2. Extension

There is no build step, no bundler and no `node_modules`: the manifest loads the files as
they are, and third-party code is vendored by version and digest (`extension/vendor/`,
inventoried by `extension/scripts/check-vendor.mjs`, which prints `CHECK_VENDOR PASS
files=75 rows=75 third_party=73 repo_internal=2`).

1. `chrome://extensions` -> **Developer mode** -> **Load unpacked** -> select `extension/`.
2. The id is fixed by the `key` in `manifest.json`, so it is
`fdimhliihoogdmfajjnakhookoecgldh` on every machine. Recompute it rather than trusting this
line: sha256 the base64-decoded `key`, then map the first 16 bytes nibble-by-nibble, high
nibble first, onto `a..p`. `extension/protocol/ext-id.js` implements that derivation and
`test/browser.test.mjs` checks it against an independently generated key. The relay must be
started with the same `POCKPASS_EXT_ID`, because 6.2b compares them. 3. On a login page,
open the toolbar popup. For a loopback relay, open **Relay settings**, set **Relay URL**,
and untick **Require a TLS-fronted relay** first: 6.6 makes an `http` relay reachable only
after that explicit choice, and only for a loopback host. Then press **Allow this site**
(the host permission, 6.4) and **Start pairing**. **Session seconds (1-120)** is the pairing
TTL; the relay caps it at 120.

Only a browser that accepts unpacked extensions works: Chromium 161 loads this manifest and
registers the module service worker, a branded `google-chrome` 158 refuses unpacked
extensions (`extension/README.md`, measured on the authoring host).

The MV3 service worker is not kept alive by anything in this repository. Measured on
Chromium 161 in six runs: an idle worker terminates 25-30 s after the last activity, and a
pairing that outlives its own window dies with it (8.6). That is a property of the platform,
not a defect to paper over with `chrome.alarms` or a port hold. Evidence:
`docs/receipts/m1-2026-12-02-negative-tests.md` (NT7).

## 3. Pair it without a phone, and know that it is a stand-in

`demo/run-demo.mjs` is a Node.js test client, **not an Android app**. It speaks the real
protocol against the real relay: `POST /session`, the WebSocket upgrade, the QR payload read
out of the extension's own canvas, HPKE decryption, and a real fill into a real page in a
real Chromium.

```sh
POCKPASS_CHROME="<path to the Chromium binary>" \
  bash docs/receipts/probes/run-m1-demo.sh
POCKPASS_CHROME="<path to the Chromium binary>" \
  bash docs/receipts/probes/run-m1-negative-tests.sh
```

`POCKPASS_CHROME` has no default on purpose: a harness that names a browser path is a
harness that cannot run anywhere else. The relay token comes from the running container's
environment, never from a file in this tree. The demo prints lengths, match flags and sha256
digests, not passwords, tokens or QR payloads.

Measured at `2a7381e`: the demo is 39 assertions, 0 failures (`DEMO exit=0`, 78 `[PASS]`
rows, `docs/receipts/m1-2026-12-02-demo-repeat.log`), and the seven security-negative tests
report `NEG_TESTS_PASS=57 NEG_TESTS_FAIL=0`
(`docs/receipts/m1-2026-12-02-negative-tests.log`). Every negative test also asserts that no
credential landed in a page it was not paired to, and that the relay's own container log
carried no credential plaintext for the whole run.

**Phone stand-in: Node.js test client (NOT Android device).** No Android device, emulator or
Keystore-backed client has been measured in this repository.

## 4. Re-measuring the gates

Run one container suite at a time. Each harness prints labelled status rows and exits
non-zero if any of them is red.

| command | what it covers | green looks like |
| --- | --- | --- |
| `bash docs/receipts/run-doc-gates.sh` | every non-Go gate, twice: host Node and the pinned Node image | `DOC_GATES_ALL_GREEN` |
| `bash docs/receipts/run-go-gates.sh 10` | gofmt, vet, staticcheck, `go test -race`, seeded fuzz | `GO_GATES_ALL_GREEN` |
| `bash docs/receipts/run-ci-mode-gates.sh` | the JVM step sequences in CI order (origin corpus, A-label grammar differential) | `CI_MODE_GATES_ALL_GREEN` |
| `bash docs/receipts/run-canary-gates.sh` | plants a false input in front of every gate and checks the failure reaches the exit status | `CANARIES_PASS=101 CANARIES_FAIL=0` |
| `bash docs/smoke/run-smoke.sh <image>` | 11 relay groups plus startup rejection, one container per group | `SMOKE PASS all 11 groups + startup-rejection` |
| `bash android/crypto-core/scripts/run-kotlin-vectors.sh` | the Kotlin core against the regenerated corpus | `KOTLIN VECTORS 514 checks, 0 failed` |
| `bash docs/receipts/run-gate-minimums.sh 10 ci` | the floors in `docs/gate-minimums.txt` over the receipts together | `GATE_MINIMUMS_GATE_GREEN` |
| `python3 docs/receipts/check-doc-stale-values.py` | numbers the docs claim, re-derived from the tree | `STALE_VALUES_FOUND=0` |
| `python3 docs/receipts/check-spec-pin-dates.py` | every pin dated, named in the spec, and 14+ days old **at the commit that pinned it** | `SPEC_PIN_DATES PASS` |
| `python3 docs/receipts/provenance-summary.py --check` | pin completeness, ages, image digest parity | `PIN_DECLARATION_OK`, `PIN_AGE_OK` |
| `bash docs/receipts/provenance-fetch.sh` | refresh the registry caches, trim them, re-anchor them | needs network; see 5 |
| the four `extension/test/*.test.mjs` gates | protocol, HPKE, fill, browser | `PROTOCOL_GATE`, `HPKE_GATE`, `FILL_GATE`, `BROWSER_GATE` = `PASS` |

The exact extension commands, with the flags they need, are the table in
`extension/README.md` "Gates"; their raw output is committed as
`docs/receipts/ext-2026-12-01-gates.log`.

The floors sweep needs help, and the help is part of the contract: four floor groups are not
in its own output, so a fresh canary log, a fresh Kotlin log, a **standalone**
`check-doc-stale-values.py` run and a smoke log must be handed in through `EXTRA_RECEIPTS`:

```sh
EXTRA_RECEIPTS="<canary log> <kotlin log> <stale-check log> <smoke log>" \
  OUT=<where to write the sweep log> \
  bash docs/receipts/run-gate-minimums.sh 10 ci
```

`docs/receipts/run-gate-minimums.sh` says why: those suites start containers and plant
defects in their own worktrees, so they are run separately and their receipts are handed to
the checker. A floor measured only against an old receipt is weaker than one measured
against today's, and a row with no input is reported as `GATE_MINIMUM_COUNT_ABSENT` rather
than ignored.

## 5. Traps found the hard way, in the order they bit

These are the environment facts that made a measurement wrong while looking correct.

1. **`git clone --depth 1 <local path>` is not shallow.** Git answers a local-path clone
with a full-history clone unless you add `--no-local`. The shallow-history defect case
measured nothing until it was written as `git clone --no-local --depth 1`. 2.
**`actions/checkout` truncates history by default.** The pin-age gate walks history (D53),
so the jobs that read history set `fetch-depth: 0`, and the gate refuses a truncated clone
(`PIN_AGE_HISTORY_UNAVAILABLE`) instead of guessing. Read from a real run's log in
`docs/receipts/ci-second-run-anchored.md`. 3. **Raw registry caches are gitignored.** The
fetched blobs under `docs/receipts/provenance/` are not in the tree, so a fresh clone - and
CI's checkout - can only reach `trim-cache.py`'s refusal path. A scratch tree built with
`git archive HEAD | tar -x` is the honest stand-in for what a clone has; a `git worktree
add` tree looks identical and is not, because the archive carries only tracked files. 4.
**Git inside a container needs the checkout named as safe.** The checkout is owned by the
runner uid, so the docker steps pass `GIT_CONFIG_COUNT=1`, `GIT_CONFIG_KEY_0=safe.directory`
and `GIT_CONFIG_VALUE_0=/work`, scoped to that container rather than written into anyone's
global config. 5. **Docker bind mounts on the authoring host are only permitted under
`$HOME`.** That is why every harness's scratch tree lives under `${HOME}/.cache/...` and
copies the tree instead of mounting it in place. Scratch trees are deleted, never merged. 6.
**A receipt is graded by a later gate run, not by the run that wrote it.** The floors
checker reads the receipts that exist when it runs, so the sweep that proves a measurement
has to come after the commit that carries it. 7. **`docs/PROTOCOL.md` line 3 still says
`3.3.0-draft`** while this branch is a 3.5 draft (D43). That is an owner decision, not an
edit to slip through on the way past.

## 6. What is not installed here, and what that means for an Android claim

`android/` is a crypto core, not an application: 10 Kotlin files (`Hpke.kt`,
`Credential.kt`, `QrPayload.kt`, `Origin.kt`, `Ack.kt`, `Info.kt`, `Bytes.kt`,
`Rejection.kt`, plus the TSV reader and the vector runner), a regenerated corpus
(`android/crypto-core/testdata/vectors.tsv`), the pinned compiler digest
(`android/crypto-core/tools/kotlin-compiler-2.2.0.zip.sha256`) and the script that compiles
and runs them in the pinned JDK image. There is no manifest, no Gradle project, no Activity,
no camera, no QR scanner, no Keystore and no TLS client.

So every Android statement in this repository is currently a statement about JVM behaviour.
`docs/proposals/client-roadmap-android-extension.md` Track A is the ordering that closes
that gap; the remaining steps need a physical device and a dependency decision, and stay
open until a person supplies them.
