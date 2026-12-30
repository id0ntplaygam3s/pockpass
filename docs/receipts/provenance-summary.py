#!/usr/bin/env python3
"""Regenerate the dependency-age table in docs/PROTOCOL.md section 3.5 from the committed cache.

Reads only docs/receipts/provenance/dates.json (built by trim-cache.py from the raw registry
responses that provenance-fetch.sh downloads), so this makes no network calls and can be re-run
offline. With --check it exits non-zero if any pin is younger than the 14-day rule or has no
verifiable publication date, which turns the rule into a gate instead of a sentence.
"""
import argparse
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATES = os.path.join(HERE, "provenance", "dates.json")
MIN_AGE_DAYS = 14

RUN_DATE = datetime.datetime.now(datetime.timezone.utc)


def parse_iso(text):
    if not text:
        return None
    text = text.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d",
                "%a, %d %b %Y %H:%M:%S %Z"):
        try:
            dt = datetime.datetime.strptime(text, fmt)
        except ValueError:
            continue
        if text.endswith("Z"):
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        elif fmt.endswith("%Z"):
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt
    if text.endswith("Z"):
        try:
            return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def age_days(text):
    dt = parse_iso(text)
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return (RUN_DATE - dt).days


def verdict(days):
    if days is None:
        return "UNVERIFIED"
    return "OK" if days >= MIN_AGE_DAYS else f"TOO NEW ({days} d < {MIN_AGE_DAYS})"


def age_at_pin(items, key):
    """Age of the artifact at the moment this repository pinned it, from the two recorded dates.

    B12: measured against the wall clock this number changes every day with no change to the
    repository, which is what made the 2026-12-02 gate run red while every pinned artifact stayed
    exactly as old as it had been. The 14-day rule asks whether an artifact was already published
    when it was pinned, so the age is taken from the recorded publication date to the committer date
    of the commit that introduced the pin (docs/receipts/provenance/anchor-dates.py writes those
    fields; docs/receipts/check-spec-pin-dates.py verifies them against git history). A pin with no
    anchor is a finding here rather than a fallback to the clock.
    """
    it = items.get(key) or {}
    published = parse_iso(it.get("pinned_published") or it.get("jar_last_modified")
                          or it.get("branch_released"))
    anchor = parse_iso(it.get("pinned_at_commit_date"))
    if published is None or anchor is None:
        return None
    if published.tzinfo is None:
        published = published.replace(tzinfo=datetime.timezone.utc)
    if anchor.tzinfo is None:
        anchor = anchor.replace(tzinfo=datetime.timezone.utc)
    return (anchor - published).days


REPO = os.path.dirname(os.path.dirname(HERE))

# Every pin that a build file names, mapped to the item in dates.json that must date it. A pin with
# no dated entry is a gate failure: it means something entered the build without being measured.
IMAGE_ITEMS = {
    "golang": ("golang", "golang"),
    "node": ("nodejs.org", "nodejs"),
    "alpine": ("alpinelinux.org", "alpine"),
    "tailscale/tailscale": ("tailscale/tailscale", "github"),
    "eclipse-temurin": ("adoptium/temurin21-binaries", "temurin"),
}
IMAGE_FILES = ("relay/Dockerfile", ".github/workflows/ci.yml", "docker-compose.yml",
               "docs/vectors/jvm/run-hpke-interop.sh",
               "android/crypto-core/scripts/run-kotlin-vectors.sh")


def read(*parts):
    with open(os.path.join(REPO, *parts)) as fh:
        return fh.read()


def declared_image_pins():
    """name@digest pins in the three files that build or run something."""
    pins = {}
    for rel in IMAGE_FILES:
        path = os.path.join(REPO, *rel.split("/"))
        if not os.path.exists(path):
            continue  # the Kotlin gate lives on the phase 2 draft refs only
        text = open(path).read()
        for m in re.finditer(r"(?:([a-z0-9][a-z0-9.-]*/)?)([a-z0-9][a-z0-9._-]*):([A-Za-z0-9._-]+)@sha256:([0-9a-f]{64})", text):
            full, name, tag, digest = m.group(0), m.group(2), m.group(3), m.group(4)
            key = m.group(1) + name if m.group(1) else name
            pins.setdefault(full, {"name": key, "tag": tag, "digest": digest, "files": set()})["files"].add(rel)
    return pins


def npm_pins():
    lock = json.load(open(os.path.join(REPO, "docs", "vectors", "package-lock.json")))
    out = {}
    for path, entry in (lock.get("packages") or {}).items():
        if not path.startswith("node_modules/@hpke/"):
            continue
        out[path[len("node_modules/"):]] = entry.get("version")
    return out


def go_pins():
    out = {}
    for line in read("relay", "go.mod").splitlines():
        m = re.match(r"\s*(?:require|replace)?\s*([a-z0-9.-]+(?:/[^\s]+)?) (v[^\s]+)\s*(?://.*)?$", line)
        if m and "." in m.group(1):
            out[m.group(1)] = m.group(2)
    return out


def check_declared_pins(items, digests):
    """Every pin named by a build file must be dated in dates.json and match the measured version."""
    problems = []

    for pkg, version in sorted(npm_pins().items()):
        it = items.get(pkg)
        if not it:
            problems.append(f"npm pin {pkg}@{version} has no entry in dates.json")
        elif it.get("pinned_version") != version:
            problems.append(f"dates.json says {pkg} {it.get('pinned_version')}, the lockfile pins {version}")

    for mod, version in sorted(go_pins().items()):
        it = items.get(mod)
        if not it:
            problems.append(f"go pin {mod} {version} has no entry in dates.json")
        elif it.get("pinned_version") != version:
            problems.append(f"dates.json says {mod} {it.get('pinned_version')}, relay/go.mod pins {version}")

    measured = {}
    for line in digests.splitlines():
        m = re.match(r"(DIGEST_MATCH|MISMATCH|FAILED)\s+\S+\s+->\s+sha256:([0-9a-f]{64})", line)
        if m:
            measured[m.group(2)] = (m.group(1), line.split()[1])
    for full, info in sorted(declared_image_pins().items()):
        item_name, kind = IMAGE_ITEMS.get(info["name"], (None, None))
        if item_name is None:
            problems.append(f"image {full} ({', '.join(sorted(info['files']))}) is not a measured pin")
            continue
        it = items.get(item_name) or {}
        want = it.get("pinned_tag") or it.get("pinned_version") or it.get("pinned_branch")
        tag = info["tag"]
        normalised = tag.replace("_", "+").split("-")[0]
        want_norm = str(want).replace("jdk-", "").replace("go", "").replace("_", "+")
        if not tag.startswith(str(want)) and normalised != want_norm and want_norm not in tag:
            problems.append(f"image {info['name']}:{tag} does not match the measured version "
                            f"{item_name} {want} ({', '.join(sorted(info['files']))})")
        entry = measured.get(info["digest"])
        if entry is None:
            problems.append(f"image {full} digest is not in image-digest-verdicts.txt "
                            f"({', '.join(sorted(info['files']))})")
        elif entry[0] != "DIGEST_MATCH":
            problems.append(f"image {full} digest verdict is {entry[0]}")

    ci = read(".github", "workflows", "ci.yml")
    for m in re.finditer(r"uses: actions/checkout@([0-9a-f]{40})", ci):
        sha = m.group(1)
        it = items.get("actions/checkout") or {}
        if it.get("tag_object_sha") != sha:
            problems.append(f"ci.yml pins actions/checkout@{sha}, but the measured v7.0.1 tag object is "
                            f"{it.get('tag_object_sha')}")
    m = re.search(r"NODE_VERSION=(\S+)", ci)
    if m:
        it = items.get("nodejs.org") or {}
        if it.get("pinned_version") != m.group(1):
            problems.append(f"ci.yml NODE_VERSION={m.group(1)} but dates.json dates nodejs.org "
                            f"{it.get('pinned_version')}")
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true",
                    help="exit non-zero if any pin violates the 14-day rule")
    ap.add_argument("--markdown", action="store_true", help="also print the spec table as markdown")
    args = ap.parse_args()

    if not os.path.exists(DATES):
        print(f"missing {DATES}; run docs/receipts/provenance-fetch.sh then "
              f"python3 docs/receipts/provenance/trim-cache.py")
        return 2

    items = json.load(open(DATES))["items"]
    cutoff = (RUN_DATE - datetime.timedelta(days=MIN_AGE_DAYS)).date()
    print(f"run date: {RUN_DATE.isoformat(timespec='seconds')}  "
          f"(verdicts below are ages at the commit that introduced each pin, so they do not move with "
          f"this date; a pin published on or after {cutoff} would be too new to pin today)")
    print()

    rows = []
    bad = []

    def add(key, label, published, source, kind):
        today = age_days(published)
        pinned_at = age_at_pin(items, key)
        verd = verdict(pinned_at)
        if pinned_at is None:
            verd = "PIN_AGE_ANCHOR_MISSING"
        rows.append((label, published or "UNVERIFIED", pinned_at, today, verd, source))
        if pinned_at is None or pinned_at < MIN_AGE_DAYS:
            bad.append((label, verd))
        # npm: also flag a pin that the registry itself has superseded
        if kind == "npm":
            after = items[label_key[label]]["versions_published_after_the_pin"]
            if after:
                bad.append((f"{label}: newer versions exist {after}", "SUPERSEDED"))

    label_key = {}
    for pkg in ("@hpke/core", "@hpke/dhkem-x25519", "@hpke/common"):
        it = items.get(pkg) or {}
        label = f"{pkg}@{it.get('pinned_version', '?')}"
        label_key[label] = pkg
        add(pkg, label, it.get("pinned_published"), it.get("source"), "npm")

    it = items.get("github.com/gorilla/websocket") or {}
    add("github.com/gorilla/websocket", "github.com/gorilla/websocket v1.5.3 (vendored)",
        it.get("pinned_published"), it.get("source"), "go")

    it = items.get("org.bouncycastle:bcprov-jdk18on") or {}
    add("org.bouncycastle:bcprov-jdk18on", "org.bouncycastle:bcprov-jdk18on:1.87",
        it.get("jar_last_modified") or it.get("pinned_published"), it.get("source"), "maven")

    it = items.get("com.google.crypto.tink:tink-android") or {}
    add("com.google.crypto.tink:tink-android",
        "com.google.crypto.tink:tink-android:1.17.0 (spec 3.4, unused so far)",
        it.get("pinned_published"), it.get("source"), "maven")

    it = items.get("JetBrains/kotlin") or {}
    add("JetBrains/kotlin", "Kotlin compiler 2.2.0 (JVM/Kotlin gates only)",
        it.get("pinned_published"), it.get("source"), "github")

    it = items.get("tailscale/tailscale") or {}
    add("tailscale/tailscale", "tailscale/tailscale v1.104.7", it.get("pinned_published"),
        it.get("source"), "github")

    it = items.get("actions/checkout") or {}
    add("actions/checkout", "actions/checkout v7.0.1 (pinned by commit sha)",
        it.get("pinned_published"), it.get("source"), "github")

    it = items.get("adoptium/temurin21-binaries") or {}
    add("adoptium/temurin21-binaries", "Temurin jdk-21.0.5+11", it.get("pinned_published"),
        it.get("source"), "github")

    it = items.get("nodejs.org") or {}
    add("nodejs.org", "Node.js 22.23.4", it.get("pinned_published"), it.get("source"), "nodejs")

    it = items.get("golang") or {}
    add("golang", "golang 1.25.14", it.get("pinned_published"), it.get("source"), "go")

    it = items.get("alpinelinux.org") or {}
    add("alpinelinux.org", "Alpine 3.23 branch", it.get("branch_released"), it.get("source"), "distro")

    print(f"{'pinned item':60} {'published':32} {'age at pin':>10} {'days today':>10}  verdict")
    for label, published, pin_age, today, verd, _ in rows:
        print(f"{label:60} {str(published):32} {str(pin_age):>10} {str(today):>10}  {verd}")

    print()
    print("-- newer releases that the 14-day rule keeps out (measured today)")
    node = items.get("nodejs.org") or {}
    for e in node.get("first_entries_in_the_index", [])[:4]:
        print(f"   nodejs.org {e['version']} {e['date']}")
    go = items.get("golang") or {}
    for b in go.get("go_branch_lines_on_the_page", [])[:3]:
        print(f"   go.dev {b['branch']} (released {b['released']})")
    al = items.get("alpinelinux.org") or {}
    print(f"   alpinelinux.org branches listed: {al.get('alpine_branches_listed')}")
    ts = items.get("JetBrains/kotlin") or {}
    print(f"   kotlin tags on the release page: {[t['tag'] for t in ts.get('first_tags_on_the_release_page', [])]}")

    print()
    img = items.get("container-images") or {}
    for line in img.get("verdicts", []):
        print(f"   {line}")
    for tag, vals in sorted((img.get("annotations") or {}).items()):
        print(f"   image {tag:40} created={vals.get('created')} version={vals.get('version')}")

    if args.markdown:
        print()
        print("-- markdown table for PROTOCOL.md 3.5 (Age at pin, anchored to the introducing commit)")
        for label, published, pin_age, _today, _verd, source in rows:
            when = published.split("T")[0] if published != "UNVERIFIED" else "UNVERIFIED"
            print(f"| {label} | {when} | {pin_age if pin_age is not None else '?'} d | {source} |")

    if args.check:
        print()
        print("-- declared pins must each be dated here (no unmeasured pin may enter a build file)")
        digest_text = ""
        vpath = os.path.join(HERE, "provenance", "image-digest-verdicts.txt")
        if os.path.exists(vpath):
            digest_text = open(vpath).read()
        problems = check_declared_pins(items, digest_text)
        for prob in problems:
            print(f"PIN_DECLARATION_FAIL  {prob}")
        if not problems:
            n = len(npm_pins()) + len(go_pins()) + len(declared_image_pins())
            print(f"PIN_DECLARATION_OK  {n} pins named by relay/go.mod, docs/vectors/package-lock.json, "
                  f"relay/Dockerfile, .github/workflows/ci.yml and docker-compose.yml are all dated and "
                  f"match the measured versions")
        bad.extend((p, "undeclared or mismatched pin") for p in problems)

    print()
    if bad:
        for label, why in bad:
            print(f"PIN_AGE_FAIL  {label}: {why}")
    else:
        print(f"PIN_AGE_OK  all {len(rows)} dated pins were at least {MIN_AGE_DAYS} days old when "
              f"this repository pinned them")
    return 1 if (bad and args.check) else 0


if __name__ == "__main__":
    sys.exit(main())
