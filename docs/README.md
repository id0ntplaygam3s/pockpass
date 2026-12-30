# Docs index

Every page under `docs/`, grouped by what you are looking for. The repository
entry point is the root `README.md`; this page is the map of the `docs/` tree.

## Overview

- `OVERVIEW.md` - what pockpass is and is not, why there is a relay, the four
  steps of a session, and the two screens.
- `PRIVACY.md` - what the app and extension collect (nothing), where the credential
  travels, and the permissions each surface asks for; the source for the store-listing
  privacy answers.

## The contract

- `PROTOCOL.md` - the specification (`3.3.0-draft`). Where code and spec disagree,
  the spec wins.
- `vectors/` - the test vectors and the origin corpus all three implementations
  must agree with, plus the gates that check the spec's worked examples against
  them; `vectors/jvm/` holds the Java reference stacks that re-derive the corpus.

## Installing and running

- `INSTALL.md` - run the relay and the extension, and re-measure every gate in
  this repository.
- `ANDROID_INSTALL.md` - build and install the phone app.
- `DEPLOYMENT.md` - reachability options, TLS termination, certificate generation.
- `FIRST_REAL_TEST.md` - one-page checklist; no code changes needed, deployment
  and verification only.
- `smoke/` - the end-to-end smoke suite against a freshly started relay container.

## Decisions

- `DECISIONS.md` - numbered design decisions with the reason and the rejected
  options, including the owner rulings that shape the public repository.
- `SECURITY_REVIEW_CHECKLIST.md` - per item: the current mitigation, the evidence
  and the gaps, for a future human reviewer.

## Evidence

- `gate-minimums.txt` - the floor table (D41) behind the "a green gate means
  enough ran" invariant.
- `receipts/` - the gate harnesses and their raw output (the evidence),
  including `run-doc-gates.sh` (the repo-wide docs gates) and
  `run9-local-ci-mirror.sh` (the CI-shaped jobs, runnable offline). The raw
  receipts of earlier internal runs were purged from the tree when the
  repository went public; they remain readable in the git history.

## Proposals

Design proposals kept in the repository:

- `proposals/client-roadmap-android-extension.md`
- `proposals/fill-coverage-and-manual-fill.md`
- `proposals/human-decision-briefs.md`
- `proposals/pairing-design.md`
- `proposals/pairing-window-budget.md`
