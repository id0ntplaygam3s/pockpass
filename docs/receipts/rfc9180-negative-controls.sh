#!/usr/bin/env bash
# Negative controls for the RFC 9180 provenance gate (Task 2).
#
# Every control edits a COPY of the committed tree under $HOME/.cache/pockpass-task2-neg. The repository
# is never modified, so a control cannot leave a tampered fixture behind.
set -u
# The repository is located from this script's own path, not from a hard-coded absolute
# checkout path: an absolute path in a committed harness names one machine and is wrong on
# every other one, including the CI runner (D38). REPO= still overrides it.
REPO="${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
NEG="$HOME/.cache/pockpass-task2-neg"

fresh() {
  rm -rf "$NEG/docs"
  ( cd "$REPO" && rsync -a --exclude node_modules --exclude 'receipts/rfc9180/test-vectors.json' docs/ "$NEG/docs/" )
  cp -a "$REPO/docs/vectors/node_modules" "$NEG/docs/vectors/node_modules"
  cd "$NEG" || exit 1
}

# Every control tampers a copy and then runs a gate: the control passes when the gate refuses, so a
# status of 0 is the finding. Without the aggregation below this harness printed "status=0" and still
# exited 0, which meant it could not report a gate that had stopped noticing tampering.
# Every path this script prints is printed in portable form: ${HOME}/... rather than the resolved
# absolute path. This output is committed as a receipt, and an expanded $HOME would bake one
# machine's username into the repository's evidence (D38). The work itself uses the resolved path.
portable() {
  case "$1" in
    "$HOME"/*) printf %s "\${HOME}${1#"$HOME"}" ;;
    *) printf %s "$1" ;;
  esac
}
UNCHALLENGED=""
run() {
  local label="$1"; shift
  echo
  echo "-- $label"
  "$@"
  local status=$?
  echo "status=$status"
  if [ "$status" = 0 ]; then
    UNCHALLENGED="${UNCHALLENGED} | $label"
  fi
}

echo "date: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "repo HEAD: $(cd "$REPO" && git rev-parse --short HEAD)"
echo "host node: $(node -v)"
echo "controls run against copies under $(portable "$NEG"); the repository is not modified"

echo
echo "== N1 a correction in the committed errata record is replaced by another 32-byte value =="
fresh
python3 - "$NEG/docs/vectors/rfc9180-errata.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p))
c=d['appendix_a']['clamp_recomputations'][0]
c['corrected_by_erratum']='00'+c['corrected_by_erratum'][2:]
json.dump(d,open(p,'w'),indent=2,sort_keys=True); print('tampered',c['section'],c['key'])
PY
run "verify-cross-impl.mjs must fail" node docs/vectors/verify-cross-impl.mjs

echo
echo "== N2 erratum 7121 is removed from the errata page =="
fresh
python3 - "$NEG/docs/receipts/rfc9180/rfc9180-errata.html" <<'PY'
import sys
p=sys.argv[1]; h=open(p,encoding='utf-8',errors='replace').read()
i=h.find('7121'); assert i>0
open(p,'w',encoding='utf-8').write(h[:i]+'&#8203;'+h[i+4:]); print('removed id 7121 at offset',i)
PY
run "rfc9180-errata.mjs --check must fail" node docs/vectors/rfc9180-errata.mjs --source docs/receipts/rfc9180/rfc9180-errata.html --check

echo
echo "== N3 the RFC text is truncated so Appendix A.1.1.2 is gone =="
fresh
python3 - "$NEG/docs/receipts/rfc9180/rfc9180.txt" <<'PY'
import sys
p=sys.argv[1]; t=open(p).read()
i=t.find('A.1.1.2'); assert i>0
open(p,'w').write(t[:i-200]); print('bytes kept',i-200,'of',len(t))
PY
run "rfc9180-rfc-text.mjs --check must fail" node docs/vectors/rfc9180-rfc-text.mjs --source docs/receipts/rfc9180/rfc9180.txt --check

echo
echo "== N4 a byte in the committed fixture disagrees with the published ciphertext =="
fresh
python3 - "$NEG/docs/vectors/rfc9180-vectors.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); v=d['vectors'][0]; e=v['encryptions'][0]
e['ct']=e['ct'][:-2]+'00'; e['nonce']=e['nonce'][:-2]+'00'
json.dump(d,open(p,'w'),indent=2,sort_keys=True); print('tampered ct and nonce at seq',e['seq'])
PY
run "verify-cross-impl.mjs must fail" node docs/vectors/verify-cross-impl.mjs

echo
echo "== N5 the fixture's skRm is replaced by another scalar =="
fresh
python3 - "$NEG/docs/vectors/rfc9180-vectors.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d['vectors'][0]['skRm']='ff'+d['vectors'][0]['skRm'][2:]
json.dump(d,open(p,'w'),indent=2,sort_keys=True); print('tampered skRm of',d['vectors'][0]['id'])
PY
run "verify-cross-impl.mjs must fail" node docs/vectors/verify-cross-impl.mjs

echo
echo "== N6 the JVM clamped serialization in cross-impl-bc.json is falsified =="
fresh
python3 - "$NEG/docs/vectors/cross-impl-bc.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); v=d['rfc_vectors'][0]
v['skRm_bc_serialization']='ff'+v['skRm_bc_serialization'][2:]
json.dump(d,open(p,'w'),indent=2,sort_keys=True); print('tampered',v['id'])
PY
run "verify-cross-impl.mjs must fail" node docs/vectors/verify-cross-impl.mjs

echo
echo "== N7 the committed parsed RFC-text fixture drifts from the committed RFC text =="
fresh
python3 - "$NEG/docs/vectors/rfc9180-rfc-text.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d['setup']['skEm']='00'+d['setup']['skEm'][2:]
json.dump(d,open(p,'w'),indent=2,sort_keys=True); print('tampered setup.skEm')
PY
run "rfc9180-rfc-text.mjs --check must fail" node docs/vectors/rfc9180-rfc-text.mjs --source docs/receipts/rfc9180/rfc9180.txt --check

echo
echo "== N8 the digest §11.2 publishes no longer matches the fixture it claims to describe =="
fresh
python3 - "$NEG/docs/PROTOCOL.md" <<'PY'
import sys,re
p=sys.argv[1]; s=open(p).read()
m=re.search(r'sha256\(test-vectors\.json\) = ([0-9a-f]{64})', s); assert m
s=s.replace(m.group(1), '0'*64, 1)
open(p,'w').write(s); print('replaced the CFRG digest in 11.2 with 64 zeros')
PY
run "check-doc-vectors.mjs must fail" node docs/vectors/check-doc-vectors.mjs

echo
echo "== N9 11.3 quotes a JVM gate total the artifact does not report =="
fresh
python3 - "$NEG/docs/PROTOCOL.md" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read(); assert '{"checks": 67, "failed": 0}' in s
open(p,'w').write(s.replace('{"checks": 67, "failed": 0}', '{"checks": 71, "failed": 0}', 1))
print('11.3 now claims 71 JVM checks')
PY
run "check-doc-vectors.mjs must fail" node docs/vectors/check-doc-vectors.mjs

echo
rm -rf "$NEG/docs"
echo "scratch copy removed; repository files are untouched"
cd "$REPO" && git status --porcelain -- docs/vectors docs/receipts/rfc9180

echo
if [ -z "$UNCHALLENGED" ]; then
  echo "NEGATIVE_CONTROLS_ALL_CAUGHT  every control was refused by the gate it targeted"
  exit 0
fi
echo "NEGATIVE_CONTROLS_UNCHALLENGED:${UNCHALLENGED}"
echo "these gates accepted a tampered fixture, so they no longer prove what they claim to prove"
exit 1
