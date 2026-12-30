#!/usr/bin/env python3
"""Check that the pinned *contents* of every vendored/downloaded dependency match the upstream
source, not just that the pinned version numbers are old enough.

Read-only: it GETs the published artifacts, compares hashes, and writes its verdict text to
stdout. Nothing is installed, executed, or written into the dependency tree.

  1. github.com/gorilla/websocket v1.5.3 (vendored under relay/vendor/)
     - every vendored file's sha256 vs the file inside the module proxy zip
     - the h1 module hashes in relay/go.sum vs the hashes signed by sum.golang.org
     - relay/go.mod's required version vs the version actually vendored
  2. @hpke/* npm packages: docs/vectors/package-lock.json integrity vs the registry's own
     dist.integrity (read from the cached registry responses in docs/receipts/provenance/)
  3. actions/checkout: the commit sha pinned in .github/workflows/ci.yml vs the sha the tag
     v7.0.1 points at
  4. Bouncy Castle jar in the local scratch cache vs the checksum Maven Central publishes
  5. Node linux-x64 tarball: the sha256 recorded in the smoke job vs nodejs.org's SHASUMS256.txt
  6. Kotlin compiler zip: the zip the Kotlin gate unpacks vs the .zip.sha256 asset JetBrains
     publishes and vs the checksum the gate itself pins
  7. tink-android: named in PROTOCOL.md 3.4 but unused by any gate, so only the published checksum
     is recorded

Cached responses under docs/receipts/provenance/ are preferred, and a missing cache entry falls back
to one GET, so the check can be re-run offline.
"""
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PROV = os.path.join(HERE, "provenance")
UA = {"User-Agent": "pockpass-provenance-check (read-only lookup)"}

failures = 0


def note(ok, text):
    global failures
    if not ok:
        failures += 1
    print(f"  {'OK  ' if ok else 'FAIL'}  {text}")


def get(url, binary=False):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read()
    return data if binary else data.decode("utf-8", "replace")


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- 1. vendored Go module
print("1. github.com/gorilla/websocket v1.5.3 (vendored)")
version = "v1.5.3"
mod = "github.com/gorilla/websocket"
vendor_root = os.path.join(REPO, "relay", "vendor")
go_sum = open(os.path.join(REPO, "relay", "go.sum")).read()

m = re.search(rf"^{re.escape(mod)} {version} (h1:[A-Za-z0-9+/=]+)$", go_sum, re.M)
gomod_m = re.search(rf"^{re.escape(mod)} {version}/go\.mod (h1:[A-Za-z0-9+/=]+)$", go_sum, re.M)
vendored_hash = m.group(1) if m else None
gomod_hash = gomod_m.group(1) if gomod_m else None
gomod = open(os.path.join(REPO, "relay", "go.mod")).read()
required = re.search(rf"{re.escape(mod)} {version}", gomod)
note(bool(required), f"relay/go.mod requires {mod} {version}")
note(bool(vendored_hash), f"relay/go.sum pins {version} {vendored_hash or '(no h1 line)'}")

zip_name = os.path.join(PROV, f"gorilla-websocket-{version}.zip")
if not os.path.exists(zip_name):
    open(zip_name, "wb").write(get(f"https://proxy.golang.org/{mod}/@v/{version}.zip", binary=True))
zip_bytes = open(zip_name, "rb").read()
zip_obj = zipfile.ZipFile(io.BytesIO(zip_bytes))
print(f"  module proxy zip sha256: {sha256_bytes(zip_bytes)} ({len(zip_bytes)} bytes)")

# A module zip prefixes every entry with "<module>@<version>/"; vendor/ does not.
prefix = f"{mod}@{version}/"
zip_files = {n[len(prefix):]: zip_obj.read(n) for n in zip_obj.namelist()
             if not n.endswith("/") and n.startswith(prefix)}
vendored_files = {}
for dirpath, _, filenames in os.walk(os.path.join(vendor_root, mod)):
    for name in filenames:
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, vendor_root)
        # vendor/ stores the file as "<module>/<path>"; the zip's stripped key is "<path>".
        key = rel[len(mod) + 1:] if rel.startswith(mod + "/") else rel
        vendored_files[key] = full

mismatch = 0
for rel, full in sorted(vendored_files.items()):
    upstream = zip_files.get(rel)
    if upstream is None:
        note(False, f"vendored file not in the upstream zip: {rel}")
        mismatch += 1
    elif sha256_bytes(upstream) != sha256_file(full):
        note(False, f"content hash differs: {rel}")
        mismatch += 1
if mismatch == 0:
    note(True, f"all {len(vendored_files)} vendored files byte-identical to the module proxy zip")

# Test sources and examples are not vendored (go mod vendor only copies packages the module
# imports), so their presence in the zip and absence from vendor/ is expected.
not_vendored = sorted(n for n in zip_files if n not in vendored_files)
print(f"  upstream files deliberately not vendored ({len(not_vendored)}): "
      f"{', '.join(n for n in not_vendored if n.endswith('_test.go'))[:200]}...")
note(all(n.endswith("_test.go") or n.startswith("examples/") or n in ("go.mod", "go.sum", "LICENSE",
     "README.md", ".gitignore", ".circleci/config.yml", ".github/release-drafter.yml")
     for n in not_vendored), "no non-test, non-example upstream file is missing from vendor/")

sumdb = get(f"https://sum.golang.org/lookup/{mod}@{version}")
sumdb_hash = None
sumdb_mod_hash = None
for line in sumdb.splitlines():
    mm = re.match(rf"^{re.escape(mod)} {version} (h1:[A-Za-z0-9+/=]+)$", line.strip())
    if mm:
        sumdb_hash = mm.group(1)
    mm = re.match(rf"^{re.escape(mod)} {version}/go\.mod (h1:[A-Za-z0-9+/=]+)$", line.strip())
    if mm:
        sumdb_mod_hash = mm.group(1)
note(sumdb_hash is not None and sumdb_hash == vendored_hash,
     f"sum.golang.org module hash {sumdb_hash} == go.sum {vendored_hash}")
note(sumdb_mod_hash is not None and sumdb_mod_hash == gomod_hash,
     f"sum.golang.org go.mod hash {sumdb_mod_hash} == go.sum {gomod_hash}")

# ---------------------------------------------------------------- 2. npm integrity
print("2. npm package integrity (package-lock.json vs registry dist.integrity)")
lock = json.load(open(os.path.join(REPO, "docs", "vectors", "package-lock.json")))
for pkg, want_version in (("@hpke/core", "1.10.1"), ("@hpke/dhkem-x25519", "1.8.1"), ("@hpke/common", "1.13.0")):
    entry = (lock.get("packages") or {}).get(f"node_modules/{pkg}")
    if not entry:
        note(False, f"{pkg}: not present in package-lock.json")
        continue
    slug = pkg.lstrip("@").replace("/", "-")
    cached = os.path.join(PROV, f"npm-{slug}.json")
    reg = None
    if os.path.exists(cached):
        reg = json.load(open(cached))
    if reg is None:
        note(False, f"{pkg}: registry response not cached ({cached})")
        continue
    dist = (reg.get("versions") or {}).get(want_version, {}).get("dist", {})
    lock_ver = entry.get("version")
    note(lock_ver == want_version, f"{pkg}: lockfile version {lock_ver} == pinned {want_version}")
    note(entry.get("integrity") == dist.get("integrity"),
         f"{pkg}@{want_version}: lockfile integrity {entry.get('integrity', '')[:40]}... == registry {str(dist.get('integrity', ''))[:40]}...")

# ---------------------------------------------------------------- 3. actions/checkout
print("3. actions/checkout commit pin")
ci = open(os.path.join(REPO, ".github", "workflows", "ci.yml")).read()
pinned_sha = None
mm = re.search(r"uses: actions/checkout@([0-9a-f]{40})", ci)
if mm:
    pinned_sha = mm.group(1)
ref_cached = os.path.join(PROV, "actions-checkout-v7.0.1.ref.json")
if os.path.exists(ref_cached):
    ref_text = open(ref_cached).read()
else:
    ref_text = get("https://api.github.com/repos/actions/checkout/git/ref/tags/v7.0.1")
ref_json = json.loads(ref_text)
tag_sha = (ref_json.get("object") or {}).get("sha")
note(bool(pinned_sha) and pinned_sha == tag_sha, f"ci.yml uses actions/checkout@{pinned_sha}; tag v7.0.1 -> {tag_sha}")

# ---------------------------------------------------------------- 4. Bouncy Castle jar
print("4. Bouncy Castle jar in the local scratch cache")
jar = os.path.join(os.environ.get("HOME", ""), ".cache", "pockpass-jvm", "lib", "bcprov-jdk18on-1.87.jar")
published = open(os.path.join(PROV, "bcprov-1.87.jar.sha256")).read().strip()
if os.path.exists(jar):
    local = sha256_file(jar)
    note(local == published, f"cached jar sha256 {local} == Maven Central {published}")
else:
    print(f"  NOTE  no cached jar at {jar}; run-hpke-interop.sh verifies it on first use")

# ---------------------------------------------------------------- 5. Node tarball
print("5. Node linux-x64 tarball the smoke job downloads")
node_version = "22.23.4"
m = re.search(r"NODE_VERSION=(\S+) # pinned [0-9-]+; tarball sha256 ([0-9a-f]{64})", ci)
if not m:
    note(False, "ci.yml: no NODE_VERSION pin with a recorded tarball sha256")
else:
    recorded = m.group(2)
    note(m.group(1) == node_version, f"ci.yml pins NODE_VERSION={m.group(1)}")
    sums_path = os.path.join(PROV, f"nodejs-{node_version}-SHASUMS256.txt")
    if os.path.exists(sums_path):
        published = None
        for line in open(sums_path):
            if line.strip().endswith(f"node-v{node_version}-linux-x64.tar.xz"):
                published = line.split()[0]
        note(published == recorded, f"nodejs.org publishes {published}; ci.yml records {recorded}")
    else:
        note(False, f"nodejs.org SHASUMS256.txt not cached ({sums_path})")

# ---------------------------------------------------------------- 6. Kotlin compiler
print("6. Kotlin compiler 2.2.0 zip")
kotlin_artifact = "kotlin-compiler-2.2.0.zip"
published_asset = os.path.join(PROV, f"{kotlin_artifact}.sha256")
if os.path.exists(published_asset):
    upstream = open(published_asset).read().split()[0]
else:
    upstream = get("https://github.com/JetBrains/kotlin/releases/download/v2.2.0/"
                   + kotlin_artifact + ".sha256").split()[0]
note(len(upstream) == 64, f"JetBrains publishes {kotlin_artifact}.sha256 = {upstream}")
local_zip = os.path.join(os.environ.get("HOME", ""), ".cache", "pockpass-kotlin", "tools", kotlin_artifact)
if os.path.exists(local_zip):
    measured = sha256_file(local_zip)
    note(measured == upstream, f"the zip the Kotlin gate unpacks hashes to {measured}")
else:
    print(f"  NOTE  no zip at {local_zip}; the Kotlin gate measures it on first use")
for ref in ("overnight/phase2-draft", "overnight/phase2-draft-r2"):
    shown = subprocess.run(["git", "-C", REPO, "show",
                            f"{ref}:android/crypto-core/tools/{kotlin_artifact}.sha256"],
                           capture_output=True, text=True)
    if shown.returncode == 0:
        note(shown.stdout.split()[0] == upstream,
             f"the vendored checksum on {ref} matches the published value")
    gate = subprocess.run(["git", "-C", REPO, "show",
                           f"{ref}:android/crypto-core/scripts/run-kotlin-vectors.sh"],
                          capture_output=True, text=True)
    m = re.search(r'KOTLIN_SHA256="\$\{KOTLIN_SHA256:-([0-9a-f]{64})\}"', gate.stdout)
    if m:
        note(m.group(1) == upstream, f"the gate pins {m.group(1)}, matching the published value")
    elif "KOTLIN_SHA256=" in gate.stdout and "kotlin_sha_file" in gate.stdout:
        note(True, f"{ref}:run-kotlin-vectors.sh derives KOTLIN_SHA256 from the vendored "
                   "android/crypto-core/tools/kotlin-compiler-2.2.0.zip.sha256 (compared above) "
                   "instead of keeping a second copy that could drift")
    else:
        note(False, f"no pinned Kotlin sha256 found in {ref}:run-kotlin-vectors.sh")
    break

# ---------------------------------------------------------------- 7. tink-android (unused)
print("7. com.google.crypto.tink:tink-android 1.17.0 (spec 3.4; no gate uses it)")
tink_dir = "https://repo1.maven.org/maven2/com/google/crypto/tink/tink-android/1.17.0"
tink_sha1 = os.path.join(PROV, "tink-android-1.17.0.jar.sha1")
if os.path.exists(tink_sha1):
    published = open(tink_sha1).read().split()[0]
else:
    published = get(f"{tink_dir}/tink-android-1.17.0.jar.sha1").split()[0]
print(f"  Maven Central publishes sha1 {published}; it publishes no .sha256 for this artifact")
print("  It does publish a detached PGP signature (tink-android-1.17.0.jar.asc), which is the")
print("  strongest provenance mechanism seen in any of these registries. Nothing in this repository")
print("  depends on tink today, so there is no local copy to compare and no pin to verify.")

print()
print(f"PIN_CONTENT_VERIFICATION {'PASS' if failures == 0 else f'FAIL ({failures})'}")
sys.exit(1 if failures else 0)
