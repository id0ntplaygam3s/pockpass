#!/usr/bin/env bash
# Local mirror of the CI `ext-gates` recipe, in the same pinned Node image CI uses.
#
# Why this exists: `ext-gates` is the only CI job that runs the extension's own suites, and it
# went red twice in run 9 - Actions runs 47398573702 (head 653c056) and 47401229306 (head
# 774b383). The run plan says a repeated CI failure must be reproduced locally, so this script
# reproduces it on this machine rather than inferring it. The tree is a `git archive` export,
# which is the closest thing on this host to the runner's checkout, and the image is the digest
# CI pins in .github/workflows/ci.yml (`NODE_IMAGE`), so the recipe, the image and the tree all
# match what the runner did.
#
# The command list below is copied from the `ext-gates` step of .github/workflows/ci.yml. It is
# not a subset: every gate CI runs in that job runs here, in the same order, under the same
# `set -eo pipefail`. Nothing here may be skipped, reordered to hide a failure, or softened.
#
# usage: run-ext-gates-ci-mirror.sh <log path> [ref]
# The log is scrubbed in place before it is left behind, because a committed receipt that names a
# personal home directory fails docs/receipts/check-no-machine-paths.py (D38).
set -u
LOG=${1:?usage: run-ext-gates-ci-mirror.sh <log path> [ref]}
REF=${2:-HEAD}
cd "$(git rev-parse --show-toplevel)" || exit 2
# The image is read out of the workflow rather than copied into this script, so the mirror cannot
# drift from the pin CI uses, and a wrong transcription here cannot quietly run a different image.
NODE_IMAGE="$(sed -n 's/^  NODE_IMAGE: //p' .github/workflows/ci.yml | head -1)"
[ -n "$NODE_IMAGE" ] || exit 2
SCRATCH_ROOT="${HOME}/.cache/pockpass-scratch"
mkdir -p "$SCRATCH_ROOT"
TREE="$(mktemp -d "$SCRATCH_ROOT/ext-gates-XXXXXX")" || exit 2

{
  date -u '+EXT GATES CI MIRROR %Y-%m-%dT%H:%M:%SZ'
  echo "ref: $REF"
  echo "commit: $(git rev-parse "$REF")"
  echo "image: $NODE_IMAGE"
  echo "tree: git archive export to a scratch directory (docker cannot mount /tmp on this host)"
  echo "recipe: the ext-gates step of .github/workflows/ci.yml, copied verbatim"
  git archive "$REF" | tar -x -C "$TREE" || exit 2
  docker run --rm -v "$TREE:/work" -w /work "$NODE_IMAGE" \
    bash -c 'set -eo pipefail
      node --version
      node extension/test/protocol.test.mjs
      node extension/test/hpke.test.mjs
      node extension/test/fill.test.mjs
      node extension/test/relay-settings.test.mjs
      node extension/options/test-validator.mjs
      node extension/scripts/check-vendor.mjs
      node extension/scripts/check-test-only-strings.mjs
      node extension/scripts/gen-ext-id.mjs --check
      node extension/scripts/check-ext-id-hardcoded.mjs
      node extension/scripts/build-test-extension.mjs
      node extension/scripts/build-test-extension.mjs --check'
  printf 'EXTGATES_EXIT=%d\n' "$?"
} > "$LOG" 2>&1

python3 - "$LOG" << 'PY'
import os,sys,re
p=sys.argv[1]
home=os.environ['HOME']
s=open(p).read()
n=s.count(home)
if n:
    s=s.replace(home,'${HOME}')
    open(p,'w').write(s)
print('scrub: home paths in the log before scrubbing:', n)
print('scrub: home paths after scrubbing:', len(re.findall(r'/home/[a-z0-9._-]+', open(p).read())))
PY

RC="$(sed -n 's/^EXTGATES_EXIT=//p' "$LOG" | tail -1)"
rm -r "$TREE"
echo "EXTGATES_EXIT=$RC"
cat "$LOG"
exit "${RC:-2}"
