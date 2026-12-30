## What

<!-- one paragraph: what changes and why -->

## Gates

<!-- Tick the gates you ran for the area(s) you touched and paste the measured
     output or a receipt path. The local mirror is the standing pre-merge rule:
     run docs/receipts/run9-local-ci-mirror.sh before merging; the Actions run
     on main is the post-merge evidence. -->

- [ ] Relay: `gofmt -l` clean, `go vet`, `go test -race`, `staticcheck`
- [ ] Extension: `protocol` / `hpke` / `fill` / `targeted-fill` /
      `relay-settings` / `check-vendor`
- [ ] Android: `assembleDebug testDebugUnitTest` (+ `assembleRelease` if the
      shell or release config changed)
- [ ] Vectors: `check-doc-vectors` / `check-origins` / `check-punycode`
- [ ] Docs / repo files: `bash docs/receipts/run-doc-gates.sh`

## Checks

- [ ] Spec-first: `docs/PROTOCOL.md` unchanged, or changed first with the
      reason recorded in `docs/DECISIONS.md`
- [ ] Invariants intact: relay reads nothing and logs only a random reference;
      invalid config fails closed; the extension fills but never submits and
      clears the credential; the release Android build is wss-only
- [ ] If a gate's measured count moved: the `docs/gate-minimums.txt` (D41)
      floor moved with it, as a decision recorded in this commit
- [ ] Docs updated where user-facing behaviour changed; `README.md`
      current-fact claims (counts, versions) still accurate
- [ ] No machine paths (receipts print `${HOME}/...`) and no committed secrets
- [ ] Commit subjects follow the convention (`<area>: <what>` or scoped
      `<area>(<scope>):`, imperative, ≤72 chars, no hashes / machine names)
