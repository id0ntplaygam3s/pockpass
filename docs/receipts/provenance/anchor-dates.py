#!/usr/bin/env python3
"""Record, for every pinned dependency, the commit that introduced the pin and the pin's age at that
commit. Writes docs/receipts/provenance/dates.json. No network access.

Why this exists (blocker B12). The 14-day rule asks whether a dependency was already published when
this repository pinned it. Measured against the wall clock, that question changes answer every day
with no change to the repository: at the 2026-12-01 sweep 7 of 13 rows sat at the tolerance limit,
and the first gate run on 2026-12-02 went red while every pinned artifact stayed exactly as old as
it was. Measured against the commit that introduced the pin, the answer is fixed: it is a property of
history, reproducible from a clone, and it can only change when a pin actually changes.

Four fields are written per pin:

  pinned_at_commit        commit id that first adds the pinned version string to the declaring file
  pinned_at_commit_date   that commit's committer date (committer, not author: what history records
                          is when the change landed)
  age_at_pin_days         floor(pinned_at_commit_date - published date), in whole days
  pin_declared_in         the file whose history was searched

The publication date itself is never written here: it comes from a registry and is fetched by
docs/receipts/provenance-fetch.sh. Nothing in this file invents a date. If a publication date is
missing, or git history does not show the pin being introduced, this script reports it and refuses to
write, leaving the committed record byte-identical.

docs/receipts/check-spec-pin-dates.py then re-derives all of it from git and compares; a stale or
edited record is a gate failure rather than an accepted input.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
DATES = os.path.join(HERE, "dates.json")
MIN_AGE_DAYS = 14

# The pin table lives in the gate that reads it, so that there is one list of pins and the writer
# cannot drift from the reader unnoticed: check-spec-pin-dates.py compares pin_declared_in against
# its own copy of the same table.
_spec = importlib.util.spec_from_file_location(
    "pin_gate", os.path.join(os.path.dirname(HERE), "check-spec-pin-dates.py"))
pin_gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pin_gate)

PIN_DECLARATIONS = pin_gate.PIN_DECLARATIONS
PUBLISHED_FIELD = pin_gate.PUBLISHED_FIELD


def git(*args):
    proc = subprocess.run(["git", "-C", REPO] + list(args), capture_output=True)
    return proc.stdout.decode("utf-8", "replace"), proc.returncode


def main():
    if not os.path.exists(DATES):
        print("PIN_ANCHORS_REFUSE dates.json does not exist; run docs/receipts/provenance-fetch.sh "
              "and python3 docs/receipts/provenance/trim-cache.py first")
        return 2

    shallow_out, rc = git("rev-parse", "--is-shallow-repository")
    if rc == 0 and shallow_out.strip() == "true":
        print("PIN_ANCHORS_REFUSE this checkout is a shallow clone: an introducing commit cannot be "
              "found in truncated history, and a guessed anchor is worse than no anchor")
        return 1

    data = json.load(open(DATES))
    items = data["items"]
    original = json.dumps(data, sort_keys=True)

    passed = failed = 0
    print("== pin anchors, computed from git history (committer dates) ==")
    for key, needle, decl_file in PIN_DECLARATIONS:
        entry = items.get(key)
        if entry is None:
            print(f"PIN_ANCHOR_FAIL  {key}: dates.json has no entry for it")
            failed += 1
            continue
        field = PUBLISHED_FIELD.get(key)
        published_raw = entry.get(field)
        published = pin_gate.parse_day(str(published_raw or ""))
        if published is None:
            print(f"PIN_ANCHOR_FAIL  {key}: {field} is {published_raw!r}, which is not a date this "
                  f"script can read, so no age can be computed")
            failed += 1
            continue
        found = pin_gate.introducing_commit(needle, decl_file)
        if found is None:
            print(f"PIN_ANCHOR_FAIL  {key}: git history does not show any commit adding {needle!r} "
                  f"to {decl_file}")
            failed += 1
            continue
        sha, when, seen = found
        _, rc = git("merge-base", "--is-ancestor", sha, "HEAD")
        if rc != 0:
            print(f"PIN_ANCHOR_FAIL  {key}: {sha[:12]} is not an ancestor of HEAD")
            failed += 1
            continue
        age = (when - published).days
        previous = entry.get("pinned_at_commit")
        entry["pinned_at_commit"] = sha
        entry["pinned_at_commit_date"] = when.isoformat().replace("+00:00", "Z")
        entry["age_at_pin_days"] = age
        entry["pin_declared_in"] = decl_file
        flag = "" if age >= MIN_AGE_DAYS else f"  <-- YOUNGER THAN {MIN_AGE_DAYS} d"
        changed = ""
        if previous and previous != sha:
            changed = f"  (anchor moved from {previous[:12]})"
        print(f"PIN_ANCHOR  {key:42} {needle:40} in {decl_file:44} "
              f"{sha[:12]} {when.isoformat(timespec='seconds')} age_at_pin={age} d{changed}{flag}")
        if age < MIN_AGE_DAYS:
            failed += 1
        else:
            passed += 1

    if failed:
        print(f"PIN_ANCHORS_REFUSE {failed} pin(s) could not be anchored; dates.json is left "
              f"byte-identical")
        return 1

    if json.dumps(data, sort_keys=True) == original:
        print(f"PIN_ANCHORS_PASS={passed} PIN_ANCHORS_FAIL=0 (dates.json already carried every anchor)")
        return 0

    tmp = DATES + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, DATES)
    print(f"PIN_ANCHORS_PASS={passed} PIN_ANCHORS_FAIL=0 (wrote {passed} anchors to "
          f"docs/receipts/provenance/dates.json)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
