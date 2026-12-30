#!/usr/bin/env python3
"""Compress the cached registry responses into one small committed file.

The raw registry responses (the Kotlin and Adoptium release pages alone are tens of megabytes) are
fetched by docs/receipts/provenance-fetch.sh and are listed in .gitignore: they are re-fetchable,
and committing them would bloat the repository. This script keeps only the fields the provenance
table needs, plus the URL each field came from, into docs/receipts/provenance/dates.json.

docs/receipts/provenance-summary.py then reads dates.json only, so the committed table can be
regenerated offline from a committed file.
"""
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "dates.json")


def load(name):
    path = os.path.join(HERE, name)
    if not os.path.exists(path):
        return None
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return None


def iso_from_http_date(value):
    """Turn an HTTP date header ("Wed, 11 Nov 2026 10:24:46 GMT") into an ISO timestamp."""
    import datetime
    try:
        dt = datetime.datetime.strptime(value.strip(), "%a, %d %b %Y %H:%M:%S %Z")
    except ValueError:
        return value.strip()
    return dt.replace(tzinfo=datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def read_text(name):
    path = os.path.join(HERE, name)
    if not os.path.exists(path):
        return None
    with open(path, errors="replace") as fh:
        return fh.read()


dates = {"generated_by": "docs/receipts/provenance/trim-cache.py",
         "note": "raw registry responses are gitignored and re-fetchable; these are the fields they contain",
         "items": {}}
items = dates["items"]

# npm
for name, pkg, pinned in (("npm-hpke-core.json", "@hpke/core", "1.10.1"),
                          ("npm-hpke-dhkem-x25519.json", "@hpke/dhkem-x25519", "1.8.1"),
                          ("npm-hpke-common.json", "@hpke/common", "1.13.0")):
    data = load(name)
    if not data:
        items[pkg] = {"status": "UNVERIFIED", "reason": f"{name} missing"}
        continue
    times = {k: v for k, v in data.get("time", {}).items() if k not in ("created", "modified")}
    latest = (data.get("dist-tags") or {}).get("latest")
    pin_time = times.get(pinned)
    items[pkg] = {
        "source": f"https://registry.npmjs.org/{pkg.replace('/', '%2f')}",
        "pinned_version": pinned,
        "pinned_published": pin_time,
        "latest_tag": latest,
        "latest_published": times.get(latest),
        "versions_published_after_the_pin": sorted(v for v, t in times.items() if pin_time and t > pin_time),
        "version_count_in_registry": len(times),
        "dist_integrity": (data.get("versions", {}).get(pinned, {}).get("dist", {}) or {}).get("integrity"),
    }

# Go module proxy
info = load("gorilla-websocket-v1.5.3.info") or load("gorilla-websocket-1.5.3.info")
if info:
    items["github.com/gorilla/websocket"] = {
        "source": "https://proxy.golang.org/github.com/gorilla/websocket/@v/v1.5.3.info",
        "pinned_version": info.get("Version"),
        "pinned_published": info.get("Time"),
        "origin": info.get("Origin"),
    }
else:
    items["github.com/gorilla/websocket"] = {"status": "UNVERIFIED", "reason": "module proxy info missing"}

# Maven Central
meta = read_text("bcprov-maven-metadata.xml")
if meta:
    lu = re.search(r"<lastUpdated>(\d{8})(\d{6})</lastUpdated>", meta)
    when = None
    if lu:
        d, t = lu.group(1), lu.group(2)
        when = f"{d[0:4]}-{d[4:6]}-{d[6:8]}T{t[0:2]}:{t[2:4]}:{t[4:6]}Z"
    versions = re.findall(r"<version>([^<]+)</version>", meta)
    items["org.bouncycastle:bcprov-jdk18on"] = {
        "source": "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/maven-metadata.xml",
        "pinned_version": "1.87",
        "pinned_published": when,
        "registry_last_updated": when,
        "versions_in_registry": versions[-8:],
        "published_sha256": read_text("bcprov-1.87.jar.sha256"),
    }
    jar_head = read_text("bcprov-1.87.jar.headers") or ""
    m = re.search(r"(?i)^last-modified:\s*(.+)$", jar_head, re.M)
    if m:
        items["org.bouncycastle:bcprov-jdk18on"]["jar_last_modified_raw"] = m.group(1).strip()
        items["org.bouncycastle:bcprov-jdk18on"]["jar_last_modified"] = iso_from_http_date(m.group(1))
else:
    items["org.bouncycastle:bcprov-jdk18on"] = {"status": "UNVERIFIED", "reason": "maven metadata missing"}

tink_head = read_text("tink-android-1.17.0.headers")
tink_meta = read_text("tink-android-metadata.xml")
if tink_head:
    m = re.search(r"(?i)^last-modified:\s*(.+)$", tink_head, re.M)
    vs = re.findall(r"<version>([^<]+)</version>", tink_meta or "")
    items["com.google.crypto.tink:tink-android"] = {
        "source": "https://repo1.maven.org/maven2/com/google/crypto/tink/tink-android/1.17.0/tink-android-1.17.0.jar",
        "pinned_version": "1.17.0",
        "pinned_published": iso_from_http_date(m.group(1)) if m else None,
        "jar_last_modified_raw": m.group(1).strip() if m else None,
        "registry_latest": vs[-1] if vs else None,
    }
else:
    items["com.google.crypto.tink:tink-android"] = {"status": "UNVERIFIED", "reason": "jar headers not fetched"}

# GitHub release pages
for name, label, pinned_tag, url in (
    ("kotlin-releases.json", "JetBrains/kotlin", "v2.2.0", "https://api.github.com/repos/JetBrains/kotlin/releases"),
    ("tailscale-releases.json", "tailscale/tailscale", "v1.104.7", "https://api.github.com/repos/tailscale/tailscale/releases"),
    ("actions-checkout-releases.json", "actions/checkout", "v7.0.1", "https://api.github.com/repos/actions/checkout/releases"),
    ("adoptium-temurin21-releases.json", "adoptium/temurin21-binaries", "jdk-21.0.5+11",
     "https://api.github.com/repos/adoptium/temurin21-binaries/releases"),
):
    rel = load(name)
    if rel is None:
        items[label] = {"status": "UNVERIFIED", "reason": f"{name} missing"}
        continue
    hit = None
    for r in rel:
        if r.get("tag_name") == pinned_tag or r.get("name") == pinned_tag:
            hit = r
            break
    items[label] = {
        "source": url,
        "pinned_tag": pinned_tag,
        "pinned_published": hit.get("published_at") if hit else None,
        "first_tags_on_the_release_page": [{"tag": r.get("tag_name"), "published": r.get("published_at")} for r in rel[:5]],
    }

# actions/checkout tag -> commit sha
ref = load("actions-checkout-v7.0.1.ref.json")
if ref:
    items["actions/checkout"]["tag_object_sha"] = (ref.get("object") or {}).get("sha")

# nodejs.org
idx = load("nodejs-dist-index.json")
if idx:
    hit = next((e for e in idx if e.get("version") == "v22.23.4"), None)
    items["nodejs.org"] = {
        "source": "https://nodejs.org/dist/index.json",
        "pinned_version": "22.23.4",
        "pinned_published": hit.get("date") if hit else None,
        "first_entries_in_the_index": [{"version": e.get("version"), "date": e.get("date")} for e in idx[:6]],
        "pinned_tarball_sha256_from_SHASUMS256": None,
    }
    sums = read_text("nodejs-22.23.4-SHASUMS256.txt") or ""
    for line in sums.splitlines():
        if "node-v22.23.4-linux-x64.tar.xz" in line:
            items["nodejs.org"]["pinned_tarball_sha256_from_SHASUMS256"] = line.split()[0]
else:
    items["nodejs.org"] = {"status": "UNVERIFIED", "reason": "dist index missing"}

# go.dev release page
go_html = read_text("go-releases.html")
if go_html:
    m = re.search(r'id="go1\.25\.14".*?released (\d{4}-\d{2}-\d{2})', go_html, re.S)
    branches = re.findall(r'<h2 id="(go1\.\d+)\.0">go1\.\d+\.0 \(released (\d{4}-\d{2}-\d{2})\)', go_html)
    patches = sorted({mm.group(0) for mm in re.finditer(r"go1\.25\.\d+", go_html)},
                     key=lambda v: int(v.split(".")[2]))
    items["golang"] = {
        "source": "https://go.dev/doc/devel/release.html",
        "pinned_version": "go1.25.14",
        "pinned_published": m.group(1) if m else None,
        "highest_1_25_patch_on_the_page": patches[-3:],
        "go_branch_lines_on_the_page": [{"branch": b, "released": r} for b, r in branches[:4]],
    }
else:
    items["golang"] = {"status": "UNVERIFIED", "reason": "release page missing"}

# Alpine
alpine_html = read_text("alpine-releases.html")
if alpine_html:
    m = re.search(r'dl-cdn\.alpinelinux\.org/alpine/v3\.23/">v3\.23</a></td>\s*<td nowrap>(\d{4}-\d{2}-\d{2})', alpine_html)
    items["alpinelinux.org"] = {
        "source": "https://alpinelinux.org/releases/",
        "pinned_branch": "3.23",
        "branch_released": m.group(1) if m else None,
        "alpine_branches_listed": re.findall(r'gitlab\.alpinelinux\.org/alpine/aports/-/commits/(3\.\d+)-stable', alpine_html)[:4],
    }
else:
    items["alpinelinux.org"] = {"status": "UNVERIFIED", "reason": "releases page missing"}

# Container registry annotations + digest verdicts
imagetools = read_text("imagetools.txt") or ""
verdicts = read_text("image-digest-verdicts.txt") or ""
cur, annot = None, {}
for line in imagetools.splitlines():
    if line.startswith("checked: "):
        cur = line[len("checked: "):].split("@")[0]
    m = re.search(r"org\.opencontainers\.image\.(created|version)\s*:\s*(\S+)", line)
    if m and cur:
        annot.setdefault(cur, {})[m.group(1)] = m.group(2)
items["container-images"] = {
    "source": "docker buildx imagetools inspect (registry manifest, no layer download)",
    "annotations": annot,
    "verdicts": verdicts.strip().splitlines(),
}

# ---------------------------------------------------------------- B13 guard
#
# This script rewrites a file two committed gates read, and a run whose raw registry cache is
# incomplete used to quietly publish a thinner record: 8 fields over 5 entries disappeared on
# 2026-12-02, check-spec-pin-dates.py raised KeyError, and both date gates went red. Writing is
# now conditional.
#
# Which fields must survive is not a hand-typed list here: it is read from the gate that consumes
# the record (docs/receipts/check-spec-pin-dates.py), so shrinking the requirement means editing
# that gate, which is the thing a canary is meant to catch.

sys.path.insert(0, os.path.join(HERE, ".."))
import importlib.util as _ilu

_spec = _ilu.spec_from_file_location("pin_gate_for_trim", os.path.join(HERE, "..", "check-spec-pin-dates.py"))
_pin_gate = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(_pin_gate)

REQUIRED = {}
for _key, _version_field, _published_field, _label in _pin_gate.PIN_RECORD_FIELDS:
    REQUIRED[_key] = {"source"} | {f for f in (_version_field, _published_field) if f}
    if _key.startswith("@hpke/"):
        REQUIRED[_key].add("versions_published_after_the_pin")
CARRIED = set(_pin_gate.ANCHOR_FIELDS)  # history-derived, written by anchor-dates.py, not by a registry


def carry_forward(prior_items):
    """Anchor fields come from git history, so a registry re-trim must not be the thing that drops
    them; they are copied from the committed record and re-verified by the gate."""
    moved = 0
    for key, it in prior_items.items():
        if not isinstance(it, dict) or key not in items:
            continue
        for field in CARRIED:
            if field in it and items[key].get(field) is None:
                items[key][field] = it[field]
                moved += 1
    return moved


prior_path = OUT
prior_items = {}
if os.path.exists(prior_path):
    try:
        prior_items = json.load(open(prior_path)).get("items", {})
    except Exception as exc:  # a corrupt committed record is not a licence to overwrite it
        print(f"TRIM_PRIOR_UNREADABLE  {prior_path}: {exc}")
        print("TRIM_CACHE_REFUSED=1 TRIM_CACHE_WRITTEN=0")
        sys.exit(1)

carried = carry_forward(prior_items)

lost = []
for key, req in REQUIRED.items():
    new_it = items.get(key)
    if not isinstance(new_it, dict):
        lost.append(f"{key}.<entry>")
        continue
    for field in sorted(req):
        if new_it.get(field) in (None, ""):
            was = "was recorded" if isinstance(prior_items.get(key), dict) and prior_items[key].get(
                field) not in (None, "") else "was never recorded"
            lost.append(f"{key}.{field} ({was})")
missing_raw = [key for key in REQUIRED if isinstance(items.get(key), dict) and items[key].get("status") == "UNVERIFIED"]

if lost or missing_raw:
    print("a complete registry cache is required before the committed record may be rewritten")
    for key in missing_raw:
        print(f"TRIM_CACHE_MISSING  {key}: this run read no registry response for it")
    for entry in lost:
        print(f"TRIM_FIELD_LOST  {entry}")
    print(f"anchors carried forward from the committed record: {carried}")
    print(f"TRIM_CACHE_REFUSED=1 TRIM_CACHE_WRITTEN=0 (committed {os.path.basename(OUT)} left byte-identical)")
    sys.exit(1)

with open(OUT, "w") as fh:
    json.dump(dates, fh, indent=2, sort_keys=True)
    fh.write("\n")
print(f"required fields per entry: {sum(len(v) for v in REQUIRED.values())} over {len(REQUIRED)} entries, all present")
print(f"anchors carried forward from the committed record: {carried}")
print(f"wrote {OUT} ({os.path.getsize(OUT)} bytes)")
print("TRIM_CACHE_REFUSED=0 TRIM_CACHE_WRITTEN=1")
