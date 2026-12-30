#!/usr/bin/env bash
# Read-only provenance lookups for every pinned dependency.
#
# Nothing here installs or executes anything it downloads: the responses are saved as text
# under docs/receipts/provenance/ and only their version/date fields are read.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/provenance"
mkdir -p "$OUT"

fetch() { # fetch <url> <file>
  local url="$1" file="$2"
  if curl -fsSL --retry 3 --max-time 40 -o "$OUT/$file" "$url"; then
    echo "FETCHED  $file  <-  $url"
  else
    echo "FETCH-FAILED  $file  <-  $url  (curl exit $?)"
  fi
}

echo "== npm registry (versions + publish times)"
fetch "https://registry.npmjs.org/@hpke%2fcore"           npm-hpke-core.json
fetch "https://registry.npmjs.org/@hpke%2fdhkem-x25519"  npm-hpke-dhkem-x25519.json
fetch "https://registry.npmjs.org/@hpke%2fcommon"        npm-hpke-common.json

echo "== Go module proxy"
fetch "https://proxy.golang.org/github.com/gorilla/websocket/@v/v1.5.3.info" gorilla-websocket-1.5.3.info

echo "== Maven Central"
fetch "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/maven-metadata.xml" bcprov-maven-metadata.xml
fetch "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar.sha256" bcprov-1.87.jar.sha256

echo "== Adoptium (Temurin JDK releases)"
fetch "https://api.adoptium.net/v3/assets/latest/21/hotspot?release_name=21.0.5_11&os=linux&architecture=x64&image_type=jdk" adoptium-21.0.5_11.json

echo "== GitHub releases (Kotlin, Tailscale, actions/checkout)"
fetch "https://api.github.com/repos/JetBrains/kotlin/releases?per_page=100"   kotlin-releases.json
fetch "https://api.github.com/repos/tailscale/tailscale/releases?per_page=100" tailscale-releases.json
fetch "https://api.github.com/repos/actions/checkout/releases?per_page=100"    actions-checkout-releases.json

echo "== nodejs.org release index (to date the Node tarball)"
fetch "https://nodejs.org/dist/index.json" nodejs-dist-index.json

echo
echo "== publish dates for the pinned versions"
python3 - "$OUT" <<'PY'
import json, os, sys, datetime
out = sys.argv[1]

def load(name):
    path = os.path.join(out, name)
    if not os.path.exists(path):
        return None
    with open(path) as fh:
        try:
            return json.load(fh)
        except Exception as exc:
            print(f"  {name}: not JSON ({exc})")
            return None

run_date = datetime.datetime.now(datetime.timezone.utc)
def age(iso):
    try:
        dt = datetime.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except Exception:
        return "?"
    return (run_date - dt).days

print("  npm pinned versions")
for name, pkg, versions in (
    ("npm-hpke-core.json", "@hpke/core", ["1.10.1"]),
    ("npm-hpke-dhkem-x25519.json", "@hpke/dhkem-x25519", ["1.8.1"]),
    ("npm-hpke-common.json", "@hpke/common", ["1.13.0"]),
):
    data = load(name)
    if not data:
        print(f"    {pkg}: UNVERIFIED (lookup failed)")
        continue
    times = data.get("time", {})
    for v in versions:
        t = times.get(v)
        print(f"    {pkg}@{v} published {t} -> {age(t)} days old")
    latest = data.get("dist-tags", {}).get("latest")
    print(f"    {pkg} latest tag now: {latest} published {times.get(latest)} -> {age(times.get(latest))} days old")
    newer = [k for k, v2 in times.items() if k != "created" and k != "modified" and v2 > times.get(versions[0], "")]
    print(f"    {pkg} versions published after the pin: {sorted(newer)}")

print("  gorilla/websocket v1.5.3")
info = load("gorilla-websocket-1.5.3.info")
if info:
    print(f"    {json.dumps(info)} -> {age(info.get('Time'))} days old")
else:
    print("    UNVERIFIED (lookup failed)")

meta = load("bcprov-maven-metadata.xml")
if os.path.exists(os.path.join(out, "bcprov-maven-metadata.xml")):
    raw = open(os.path.join(out, "bcprov-maven-metadata.xml")).read()
    import re
    lu = re.search(r"<lastUpdated>([^<]+)</lastUpdated>", raw)
    print("  Bouncy Castle bcprov-jdk18on")
    print(f"    maven-metadata lastUpdated: {lu.group(1) if lu else 'n/a'}")
    for m in re.finditer(r"<version>(1\.8[0-9])</version>", raw):
        pass
    versions = re.findall(r"<version>([^<]+)</version>", raw)
    print(f"    published versions on Maven Central (last 12): {versions[-12:]}")
else:
    print("  Bouncy Castle: UNVERIFIED (metadata lookup failed)")

for name, label in (("kotlin-releases.json", "Kotlin"), ("tailscale-releases.json", "Tailscale"),
                    ("actions-checkout-releases.json", "actions/checkout")):
    rel = load(name)
    if rel is None:
        print(f"  {label}: UNVERIFIED (GitHub API lookup failed)")
        continue
    print(f"  {label} releases")
    for r in rel[:14]:
        print(f"    {r.get('tag_name')} published {r.get('published_at')} -> {age(r.get('published_at') or '')} days old")

idx = load("nodejs-dist-index.json")
if idx is None:
    print("  Node.js: UNVERIFIED (dist index lookup failed)")
else:
    print("  Node.js releases around the pin")
    shown = 0
    for entry in idx:
        ver = entry.get("version", "")
        if ver.startswith("v22.23") or ver.startswith("v22.22"):
            print(f"    {ver} date {entry.get('date')} -> {age(entry.get('date') or '')} days old")
            shown += 1
            if shown > 12:
                break
PY

echo
echo "== compress the cache, then anchor each pin to the commit that introduced it"
# The order matters: trim-cache.py builds the record from the raw responses (and refuses rather
# than publish a thinner one), anchor-dates.py then adds the history-derived fields the age rule
# is measured from. Neither is allowed to touch dates.json unless it can produce it complete.
python3 "$OUT/trim-cache.py" || echo "trim-cache.py refused: committed dates.json left byte-identical"
python3 "$OUT/anchor-dates.py" || echo "anchor-dates.py refused: committed dates.json left unchanged"
