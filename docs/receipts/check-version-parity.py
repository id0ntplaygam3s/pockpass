#!/usr/bin/env python3
"""The two halves of the app carry one version number, or the gate says so (FINDINGS L5/L9).

extension/manifest.json's "version", extension/package.json's "version" and
android/a1-shell/a1-shell/build.gradle's versionName are three copies of one number. The repo's
stated reason for sharing it is a support promise: a person debugging a report can read the version
off either half and know which build they are talking about. That promise is only real while the
three copies agree. Nothing else enforced it, and it had already broken once - run25 bumped the
manifest to 0.2.1 and left package.json at 0.2.0 (the android side lagged too, until the same
review caught it). A version that drifts between halves is silent: both still install, both still
run, and the one number meant to tie them together simply stops being true.

What this check asserts, measured from the files rather than from a description of them:

  1. extension/manifest.json parses and carries a "version" string.
  2. extension/package.json parses and carries a "version" string.
  3. android/a1-shell/a1-shell/build.gradle carries exactly one versionName "..." and one
     versionCode <int>, and the versionName is a non-empty string.
  4. all three version strings are the same value, and versionCode is a positive integer.

Exit codes: 0 consistent, 1 inconsistent, 2 an input file is unreadable.

Controls: the checker plants one defect per copy - flips each version in turn to a value that does
not match the others - and requires each to be caught, because a consistency check that cannot fail
is not a check (docs/DECISIONS.md D39). The planting is anchored on the value actually parsed out
of the files, so it survives a version bump; if a reformat ever breaks the anchor the surgery is a
no-op and the control fails loudly instead of passing quietly.
"""
import json
import re
import sys

ROOT = "."
MANIFEST = ROOT + "/extension/manifest.json"
PACKAGE = ROOT + "/extension/package.json"
GRADLE = ROOT + "/android/a1-shell/a1-shell/build.gradle"

VERSION_NAME_RE = re.compile(r'versionName\s+"([^"]*)"')
VERSION_CODE_RE = re.compile(r"versionCode\s+(\d+)")


def read(path):
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as exc:
        fail(2, "cannot read %s: %s" % (path, exc))
    if not text.strip():
        fail(2, "%s is empty" % path)
    return text


def fail(code, msg):
    print(msg)
    print("VERSION_PARITY_CHECK_STATUS=%d" % code)
    sys.exit(code)


def json_version(path, text):
    """Return the "version" string from a JSON file, or None if missing/not a string."""
    try:
        doc = json.loads(text)
    except ValueError as exc:
        return None, "%s is not valid JSON: %s" % (path, exc)
    value = doc.get("version")
    if not isinstance(value, str) or not value.strip():
        return None, '%s carries no non-empty "version" string' % path
    return value, None


def assess(manifest_text, package_text, gradle_text):
    """Every assertion in one place, so the planted-defect controls use the same code.

    Problems are returned, not exited: controls() is also run against deliberately defective
    copies of these files, and a defect that ended the process would look like a caught defect.
    Returns (values, problems) where values is (manifest_v, package_v, gradle_v, version_code).
    """
    problems = []
    values = [None, None, None, None]

    values[0], err = json_version(MANIFEST, manifest_text)
    if err:
        problems.append(err)
    values[1], err = json_version(PACKAGE, package_text)
    if err:
        problems.append(err)

    names = VERSION_NAME_RE.findall(gradle_text)
    if len(names) != 1:
        problems.append("build.gradle carries %d versionName lines, want exactly 1" % len(names))
    elif not names[0].strip():
        problems.append("build.gradle versionName is empty")
    else:
        values[2] = names[0]

    codes = VERSION_CODE_RE.findall(gradle_text)
    if len(codes) != 1:
        problems.append("build.gradle carries %d versionCode lines, want exactly 1" % len(codes))
    elif int(codes[0]) <= 0:
        problems.append("build.gradle versionCode %s is not a positive integer" % codes[0])
    else:
        values[3] = int(codes[0])

    strs = [v for v in values[:3] if v is not None]
    if len(strs) == 3 and len(set(strs)) != 1:
        problems.append("version strings disagree: manifest=%r package=%r android=%r"
                        % (values[0], values[1], values[2]))
    return values, problems


def controls():
    """Plant one defect per copy of the version; each must be caught by assess()."""
    manifest = read(MANIFEST)
    package = read(PACKAGE)
    gradle = read(GRADLE)

    values, problems = assess(manifest, package, gradle)
    if problems:
        fail(1, "VERSION_PARITY_INCONSISTENT\n" + "\n".join("  " + p for p in problems))

    shared = values[0]
    bad = "99.0.0" if shared != "99.0.0" else "98.0.0"

    planted = [
        ("manifest version flipped", manifest.replace('"version": "%s"' % shared,
                                                      '"version": "%s"' % bad, 1),
         package, gradle),
        ("package version flipped", manifest,
         package.replace('"version": "%s"' % shared, '"version": "%s"' % bad, 1), gradle),
        ("android versionName flipped", manifest, package,
         gradle.replace('versionName "%s"' % shared, 'versionName "%s"' % bad, 1)),
    ]
    caught = 0
    for name, m2, p2, g2 in planted:
        if name.startswith("manifest") and m2 == manifest:
            print("CONTROL_NOT_CAUGHT  %s (anchor matched nothing; the file was not changed)" % name)
            continue
        if name.startswith("package") and p2 == package:
            print("CONTROL_NOT_CAUGHT  %s (anchor matched nothing; the file was not changed)" % name)
            continue
        if name.startswith("android") and g2 == gradle:
            print("CONTROL_NOT_CAUGHT  %s (anchor matched nothing; the file was not changed)" % name)
            continue
        got = assess(m2, p2, g2)[1]
        if any("disagree" in p for p in got):
            caught += 1
        else:
            print("CONTROL_NOT_CAUGHT  %s (expected a version disagreement, got %r)" % (name, got))
    print("version parity controls: %d/%d" % (caught, len(planted)))
    if caught != len(planted):
        fail(1, "VERSION_PARITY_CONTROLS_FAILED a planted drift survived the check")

    print("shared version: manifest=%s package=%s android=%s (versionCode %d)"
          % (values[0], values[1], values[2], values[3]))
    print("VERSION_PARITY_CHECK_OK the extension manifest, package.json and android versionName agree")
    print("VERSION_PARITY_CHECK_STATUS=0")


if __name__ == "__main__":
    controls()
