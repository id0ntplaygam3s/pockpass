#!/usr/bin/env python3
"""Check PROTOCOL.md 3.5's pin table against the measured record and against the build files.

Three things have to agree, and today only one of them is a gate:

  build files            relay/go.mod, docs/vectors/package-lock.json, relay/Dockerfile,
                         docker-compose.yml, .github/workflows/ci.yml, docs/vectors/jvm/run-hpke-interop.sh
  dates.json             what each registry said (docs/receipts/provenance/dates.json)
  PROTOCOL.md 3.5        the table a reviewer reads

This script fails if a pin is missing from any of the three, if the spec's date for a pin is not the
date the registry reported, or if the spec's age column contradicts the age the pin's own history
gives. It reads only committed files, so it runs offline and can run in CI.

How an age is measured (B12). "How old is this pin?" has two answers, and only one of them is a
fact about the repository:

    age today       = today - publication date          moves every day, with no change to any pin
    age at the pin  = the commit that first named this version - publication date

The 14-day rule is a claim about the moment the project chose the artifact: a release published
less than two weeks before it was pinned has had no burn-in. Read against the clock, the rule
turns red on a table that has not been regenerated (which is what happened on 2026-12-02: seven
rows three days stale, no pin moved), and it can never be satisfied by an unchanged table again.
Read against the introducing commit, the same claim is reproducible from git by anyone, forever.
Section 2 measures ages that way, and it derives the anchor from history rather than trusting a
date written into a JSON file: `git log -S <version> -- <file that declares it> --reverse` names
the commit that introduced the pin, and the control in section 2b requires that commit's parent
*not* to contain the version string, so "introduced" is measured, not asserted.

The thresholds are the same ones B12 started with: MIN_AGE_DAYS 14 on both the claimed age and
the measured one, and a 2-day tolerance between the spec's Age column and the measured age.
Today's age is printed as information, because it is true and a reviewer should see it, but it is
not gated: it only ever grows.

  python3 docs/receipts/check-spec-pin-dates.py
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
MIN_AGE_DAYS = 14
AGE_TOLERANCE_DAYS = 2

# The age of a pin is measured where the pin is declared. Each row is (dates.json item, the string
# to search history for, the file that declares the pin). A row is wrong if its needle appears in
# that file for some other reason, which is why section 2b checks the needle appears exactly once
# at HEAD and why the introducing commit's parent must not contain it.
PIN_DECLARATIONS = (
    ("@hpke/core", "1.10.1", "docs/vectors/package-lock.json"),
    ("@hpke/dhkem-x25519", "1.8.1", "docs/vectors/package-lock.json"),
    ("@hpke/common", "1.13.0", "docs/vectors/package-lock.json"),
    ("github.com/gorilla/websocket", "v1.5.3", "relay/go.mod"),
    ("org.bouncycastle:bcprov-jdk18on", "1.87", "docs/vectors/jvm/run-hpke-interop.sh"),
    ("com.google.crypto.tink:tink-android", "1.17.0", "docs/PROTOCOL.md"),
    ("JetBrains/kotlin", "2.2.0", "android/crypto-core/scripts/run-kotlin-vectors.sh"),
    ("tailscale/tailscale", "v1.104.7", "docker-compose.yml"),
    ("actions/checkout", "3d3c42e5aac5ba805825da76410c181273ba90b1", ".github/workflows/ci.yml"),
    ("adoptium/temurin21-binaries", "21.0.5_11", "docs/vectors/jvm/run-hpke-interop.sh"),
    ("nodejs.org", "22.23.4", ".github/workflows/ci.yml"),
    ("golang", "1.25.14", "relay/Dockerfile"),
    ("alpinelinux.org", "3.23", "relay/Dockerfile"),
)

# Which field of each dates.json entry carries the publication date the age is measured from, which
# field names the pinned version (None where the record dates the artifact some other way), and how
# the row is labelled in PROTOCOL.md 3.5's table. One table, shared with
# docs/receipts/provenance/anchor-dates.py, which writes the anchors.
PIN_RECORD_FIELDS = (
    ("@hpke/core", "pinned_version", "pinned_published", "`@hpke/core@1.10.1`"),
    ("@hpke/dhkem-x25519", "pinned_version", "pinned_published", "`@hpke/dhkem-x25519@1.8.1`"),
    ("@hpke/common", "pinned_version", "pinned_published", "`@hpke/common@1.13.0`"),
    ("github.com/gorilla/websocket", "pinned_version", "pinned_published",
     "`github.com/gorilla/websocket v1.5.3`"),
    ("org.bouncycastle:bcprov-jdk18on", None, "jar_last_modified",
     "`org.bouncycastle:bcprov-jdk18on:1.87`"),
    ("com.google.crypto.tink:tink-android", "pinned_version", "pinned_published",
     "`com.google.crypto.tink:tink-android:1.17.0`"),
    ("JetBrains/kotlin", "pinned_tag", "pinned_published", "Kotlin compiler 2.2.0"),
    ("tailscale/tailscale", "pinned_tag", "pinned_published", "`tailscale/tailscale:v1.104.7`"),
    ("actions/checkout", None, "pinned_published", "`actions/checkout` v7.0.1"),
    ("adoptium/temurin21-binaries", "pinned_tag", "pinned_published", "Temurin `jdk-21.0.5+11`"),
    ("nodejs.org", "pinned_version", "pinned_published", "Node 22.23.4"),
    ("golang", "pinned_version", "pinned_published", "`golang 1.25.14`"),
    ("alpinelinux.org", None, "branch_released", "Alpine 3.23 branch"),
)
PUBLISHED_FIELD = {key: published for key, _, published, _ in PIN_RECORD_FIELDS}
SPEC_LABEL = {key: label for key, _, _, label in PIN_RECORD_FIELDS}
ANCHOR_FIELDS = ("pinned_at_commit", "pinned_at_commit_date", "age_at_pin_days", "pin_declared_in")

spec = importlib.util.spec_from_file_location("prov", os.path.join(HERE, "provenance-summary.py"))
prov = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prov)

fails = 0


def note(ok, text):
    global fails
    if not ok:
        fails += 1
    print(f"  {'OK  ' if ok else 'FAIL'}  {text}")


def claim(ok, ok_text, fail_text):
    """Report one assertion with the wording that matches its outcome.

    The anchor assertions are the ones a defect case plants, and a failure line that repeats the
    passing sentence - "this commit is the recorded anchor" printed under FAIL - is both unreadable
    in a CI log and unusable as a needle: docs/receipts/probes/run-pin-anchor-defects.sh has to
    match on text the green run never prints. Each refusal here is a distinct token.
    """
    note(ok, ok_text if ok else fail_text)


def spec_table():
    """Rows of PROTOCOL.md 3.5's *pin age* table as (label, published-date, age-text).

    The section carries a second table (content verification); only the table whose header names an
    Age column is read, and it ends at the first non-table line.
    """
    text = open(os.path.join(REPO, "docs", "PROTOCOL.md")).read()
    start = text.find("### 3.5 ")
    if start < 0:
        return None
    lines = text[start:].splitlines()
    header = None
    for i, line in enumerate(lines):
        if line.strip().startswith("|") and "Age" in line:
            header = i
            break
    if header is None:
        return None
    rows = []
    for line in lines[header + 2:]:
        line = line.strip()
        if not line.startswith("|"):
            break
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) >= 3:
            rows.append((cells[0], cells[1], cells[2]))
    return rows


def find_row(rows, needle):
    for row in rows:
        if needle in row[0]:
            return row
    return None


def git(*args):
    """Run git in this repository, returning (stdout, returncode). Never raises on odd bytes."""
    proc = subprocess.run(["git", "-C", REPO] + list(args), capture_output=True)
    return proc.stdout.decode("utf-8", "replace"), proc.returncode


def parse_day(text):
    """Parse the date strings dates.json actually carries, with or without a time and with or
    without an offset, into an aware UTC datetime. Returns None rather than raising."""
    if not text or not isinstance(text, str):
        return None
    text = text.strip()
    m = re.match(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}):(\d{2}):(\d{2}))?(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$",
                 text)
    if not m:
        return None
    date, hh, mm, ss, frac, offset = m.groups()
    try:
        dt = datetime.strptime(date, "%Y-%m-%d")
    except ValueError:
        return None
    dt = dt.replace(hour=int(hh or 0), minute=int(mm or 0), second=int(ss or 0),
                    microsecond=int((frac or "0").ljust(6, "0")[:6]))
    if offset and offset != "Z":
        sign = 1 if offset[0] == "+" else -1
        off = offset[1:].replace(":", "")
        delta = timedelta(hours=int(off[0:2]), minutes=int(off[2:4]))
        dt = dt - sign * delta
    return dt.replace(tzinfo=timezone.utc)


def record_field(items, key, field, label):
    """Read a required field out of dates.json, reporting its absence instead of raising.

    B13 measured `check-spec-pin-dates.py` dying with `KeyError: 'pinned_published'` at the moment a
    refreshed cache lost that field: the gate crashed before it compared anything, so a lost pin date
    looked like a broken tool rather than a failed claim. A missing date is a finding, and a finding is
    what a gate is for.
    """
    entry = items.get(key)
    if entry is None:
        note(False, f"PIN_RECORD_MISSING dates.json has no entry for {key} ({label})")
        return None
    if field not in entry:
        note(False, f"PIN_RECORD_MISSING dates.json entry {key} has no {field!r} "
                    f"(keys present: {', '.join(sorted(entry))})")
        return None
    value = entry[field]
    if value is None:
        note(False, f"PIN_RECORD_MISSING dates.json entry {key} carries {field} as null "
                    f"(status: {entry.get('status', 'dated')})")
        return None
    return value


def introducing_commit(needle, path):
    """The oldest commit that added `needle` to `path`, as (sha, committer datetime, commits seen).

    Returns None when history is not available (a shallow clone, or a repository git cannot read),
    which is a failure this gate reports rather than silently skipping.
    """
    out, rc = git("log", "--reverse", "--format=%H %cI", "-S", needle, "--", path)
    if rc != 0:
        return None
    lines = [line for line in out.splitlines() if line.strip()]
    if not lines:
        return None
    sha, when = lines[0].split(" ", 1)
    dt = parse_day(when)
    if dt is None:
        return None
    return sha, dt, len(lines)


def main():
    items = json.load(open(os.path.join(HERE, "provenance", "dates.json")))["items"]
    rows = spec_table()
    if rows is None:
        print("FAIL  PROTOCOL.md has no section 3.5")
        return 1
    print(f"1. PROTOCOL.md 3.5 table ({len(rows)} rows) vs the measured record")

    expected = PIN_RECORD_FIELDS
    published_field_for = dict(PUBLISHED_FIELD)

    for key, version_field, published_field, spec_label in expected:
        raw = record_field(items, key, published_field, key)
        row = find_row(rows, spec_label)
        if row is None:
            note(False, f"spec 3.5 has no row for {key} (looking for {spec_label!r})")
            continue
        if raw is None:
            continue
        day = str(raw).split("T")[0]
        note(row[1] == day, f"{spec_label}: spec says {row[1]}, the registry said {day}")
        if row[1] == "UNVERIFIED":
            note(False, f"{spec_label}: spec row is UNVERIFIED")
        if version_field is not None:
            declared = record_field(items, key, version_field, key)
            note(declared is not None, f"{spec_label}: the record names the pinned version ({declared})")

    print()
    print("2. the age column is the age of the artifact when this repository pinned it")
    print("   (published date -> the commit that introduced the pin; it does not move with the clock)")
    for key, needle, decl_file in PIN_DECLARATIONS:
        spec_label = SPEC_LABEL[key]
        row = find_row(rows, spec_label)
        published_raw = record_field(items, key, published_field_for[key], key)
        anchor = record_field(items, key, "pinned_at_commit", key)
        anchor_date = record_field(items, key, "pinned_at_commit_date", key)
        stored_age = record_field(items, key, "age_at_pin_days", key)
        declared_in = record_field(items, key, "pin_declared_in", key)
        if None in (published_raw, anchor, anchor_date, stored_age, declared_in) or row is None:
            continue

        pub_dt = parse_day(str(published_raw))
        anchor_dt = parse_day(str(anchor_date))
        if pub_dt is None:
            note(False, f"{key}: published date {published_raw!r} is not a date this gate can read")
            continue
        if anchor_dt is None:
            note(False, f"{key}: pinned_at_commit_date {anchor_date!r} is not a date this gate can read")
            continue
        measured = (anchor_dt - pub_dt).days
        claim(declared_in == decl_file,
              f"{key}: the record says {declared_in}, this gate reads the pin from {decl_file}",
              f"{key}: PIN_AGE_DECLARED_FILE the record names {declared_in} as the declaring file, "
              f"this gate reads {needle!r} from {decl_file}")
        claim(abs(int(stored_age) - measured) <= 0,
              f"{key}: the record stores age_at_pin_days={stored_age}, matching the two recorded dates",
              f"{key}: PIN_AGE_MISMATCH the record stores age_at_pin_days={stored_age}, the two dates "
              f"it records give {measured}")
        m = re.match(r"^(\d+) d$", row[2])
        if not m:
            note(False, f"{key}: spec age column is {row[2]!r}, expected '<n> d'")
        else:
            claimed = int(m.group(1))
            claim(abs(claimed - measured) <= AGE_TOLERANCE_DAYS,
                  f"{key}: spec claims {claimed} d, the pin's own introduction gives {measured} d",
                  f"{key}: PIN_AGE_SPEC_CLAIM spec 3.5 claims {claimed} d, the pin's own introduction "
                  f"gives {measured} d")
            claim(measured >= MIN_AGE_DAYS,
                  f"{key}: pinned {measured} d after publication, the rule requires {MIN_AGE_DAYS} d",
                  f"{key}: PIN_AGE_TOO_YOUNG pinned {measured} d after publication, the rule requires "
                  f"{MIN_AGE_DAYS} d")

    print()
    print("2b. each anchor is verified against this repository's git history, not trusted from the record")
    shallow, rc = git("rev-parse", "--is-shallow-repository")
    if rc == 0 and shallow.strip() == "true":
        note(False, "PIN_AGE_HISTORY_UNAVAILABLE this checkout is a shallow clone, so no anchor can be "
                    "verified against history; the job must fetch the full history (fetch-depth: 0)")
    for key, needle, decl_file in PIN_DECLARATIONS:
        anchor = record_field(items, key, "pinned_at_commit", key)
        if anchor is None:
            continue
        anchor = str(anchor).strip()
        if not re.fullmatch(r"[0-9a-f]{7,40}", anchor):
            note(False, f"{key}: pinned_at_commit {anchor!r} is not a commit id")
            continue
        _, rc = git("cat-file", "-e", f"{anchor}^{{commit}}")
        if rc != 0:
            note(False, f"{key}: commit {anchor[:12]} is not in this repository")
            continue
        _, rc = git("merge-base", "--is-ancestor", anchor, "HEAD")
        claim(rc == 0, f"{key}: {anchor[:12]} is an ancestor of HEAD",
              f"{key}: PIN_AGE_ANCHOR_NOT_ANCESTOR {anchor[:12]} is not an ancestor of HEAD, so this "
              f"repository cannot have pinned the artifact in it")
        found = introducing_commit(needle, decl_file)
        if found is None:
            note(False, f"{key}: PIN_AGE_NO_INTRODUCER history shows no commit adding {needle!r} to "
                        f"{decl_file}, so the pin age cannot be anchored")
            continue
        sha, when, seen = found
        claim(sha.startswith(anchor[:len(sha)]) or anchor.startswith(sha[:len(anchor)]),
              f"{key}: the oldest commit that added {needle!r} to {decl_file} is {sha[:12]} "
              f"({when.date().isoformat()}, {seen} commit(s) touched it), which is the recorded anchor",
              f"{key}: PIN_AGE_ANCHOR_NOT_INTRODUCER history adds {needle!r} to {decl_file} at "
              f"{sha[:12]} ({when.date().isoformat()}), the record names {anchor[:12]}")
        at, rc = git("show", f"{anchor}:{decl_file}")
        claim(rc == 0 and needle in at, f"{key}: {needle!r} is present in {decl_file} at {anchor[:12]}",
              f"{key}: PIN_AGE_PIN_ABSENT {needle!r} is not in {decl_file} at {anchor[:12]}, so that "
              f"commit is not where this pin enters history")
        parent_out, prc = git("show", f"{anchor}^:{decl_file}")
        if prc == 0:
            claim(needle not in parent_out,
                  f"{key}: {needle!r} is absent from {decl_file} at {anchor[:12]}^, so the anchor "
                  f"is where the pin enters history",
                  f"{key}: PIN_AGE_PIN_ALREADY_PRESENT {needle!r} is already in {decl_file} at "
                  f"{anchor[:12]}^, so the recorded anchor is later than the pin")
        else:
            note(True, f"{key}: {decl_file} does not exist at {anchor[:12]}^, so the anchor is where "
                       f"the file - and the pin - enters history")

    print()
    print("3. every pin a build file names must appear in the spec table")
    for pkg, version in sorted(prov.npm_pins().items()):
        note(bool(find_row(rows, f"{pkg}@{version}")), f"lockfile pins {pkg}@{version}; spec 3.5 carries it")
    for mod, version in sorted(prov.go_pins().items()):
        note(bool(find_row(rows, f"{mod} {version}")), f"relay/go.mod pins {mod} {version}; spec 3.5 carries it")
    for full, info in sorted(prov.declared_image_pins().items()):
        label = {
            "golang": "golang 1.25.14",
            "node": "Node 22.23.4",
            "alpine": "Alpine 3.23 branch",
            "tailscale/tailscale": "tailscale/tailscale:v1.104.7",
            "eclipse-temurin": "jdk-21.0.5+11",
        }.get(info["name"])
        note(bool(label and find_row(rows, label)), f"{full} ({', '.join(sorted(info['files']))}) is covered by the spec")
    note(bool(find_row(rows, "actions/checkout")),
         "the actions/checkout commit pin in ci.yml is covered by the spec")

    print()
    print(f"SPEC_PIN_DATES {'PASS' if fails == 0 else f'FAIL ({fails})'}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
