#!/usr/bin/env python3
"""§7.4 on the Android side has to be decided by this repository's own grammar, not by whatever the
device's platform parser happens to accept (DECISIONS D32/D33/D44).

Two measured reasons the platform helpers are not usable here:

* The JDK's internationalised-domain helper returns an `xn--` label unchanged, including invalid
  punycode, so it cannot decide an A-label; it also applies IDNA mapping (U+00DF becomes "ss"), which
  the WHATWG URL parser that §7.4 is written against does not apply.
* The JDK's URI/URL parsers are deliberately permissive and are not the same parser on Android and on
  a desktop JDK. §7.4 rule 1 is a parse of a fixed shape, so a parser whose behaviour varies by
  platform cannot be the thing two stacks are cross-verified against.

So the Kotlin core transcribes the shared label grammar itself, over the pinned code point table
(docs/vectors/unicode-label-classes.tsv), and this gate keeps it that way: it reads the *code* of the
Kotlin sources (comments stripped, because a comment may quote a forbidden helper to explain why it is
forbidden) and fails if a platform origin parser appears in it again. It also requires the positive
evidence that the shared grammar is really wired up: the table has to be loaded by the harness, and the
harness has to compare rejection *codes*, not just "did it throw".

Like every other check in docs/receipts (D39), it has to be shown able to fail: banned shapes are
planted as strings here and must be caught, a clean shape must stay clean, and a `"https://..."`
literal must survive comment stripping so the strip is not a blind spot.

Exit 0 clean, exit 1 on a violated claim, exit 2 when the check itself is structurally broken
(no Kotlin sources, missing files, controls that do not work).

Usage: python3 docs/receipts/check-kotlin-origin-grammar.py [ROOT]
"""
import os
import re
import sys

# Assembled from fragments so this file's own source does not contain the tokens it searches for.
BANNED = [
    ("platform-idn-import", re.compile(r"^\s*import\s+java" + r"\.net\." + r"(IDN|IDNException)\b")),
    ("platform-idn-call", re.compile(r"\bIDN\s*\.\s*(to" + r"ASCII|to" + r"Unicode)\b")),
    ("platform-uri-import", re.compile(r"^\s*import\s+java" + r"\.net\." + r"(URI|URL|URISyntaxException)\b")),
    ("platform-uri-parse", re.compile(r"\b(URI|URL)\s*\(")),
    ("platform-host-lookup", re.compile(r"\b(InetAddress|Inet6Address|NetworkInterface)\b")),
    # The shape the old draft used to hold the inputs java.net.URI accepted and §7.4 does not. Keeping
    # a permissive exception list in the core is how a divergence becomes invisible instead of a FAIL.
    ("permissive-divergence-list", re.compile(r"\bDIVERGENT_INPUTS\b")),
]

# Positive evidence that the shared grammar is the thing actually running. Each token is looked for in
# the named file; a missing token is a violation, because "Origin.kt mentions punycode" is not the same
# claim as "the harness loaded the pinned table and compared the rejection codes".
REQUIRED = [
    ("Origin.kt", "loadLabelClasses"),
    ("Origin.kt", "punycodeDecode"),
    ("Origin.kt", "punycodeEncode"),
    ("Origin.kt", "codePointDisallowed"),
    ("Origin.kt", "MAX_LABEL_LENGTH"),
    # The table path is a literal in the harness, not in the parser: Origin.kt takes the Path from its
    # caller so the same parser works in the vector harness and in an app, and the harness is the place
    # that must prove which table it loaded. (Asking Origin.kt to name the file was this gate's first
    # FAIL: the path only appeared in a comment, and comments are not evidence.)
    ("VerifyVectors.kt", "unicode-label-classes.tsv"),
    ("VerifyVectors.kt", "loadLabelClasses"),
    ("VerifyVectors.kt", "rejectionCode"),
]

MIN_KOTLIN_FILES = 8
MIN_REQUIRED_TOKENS = len(REQUIRED)
MIN_CONTROLS = 5

BLOCK_COMMENT = re.compile(r"/\*[\s\S]*?\*/")


def strip_line_comment(line):
    """Cut a line comment, but only where `//` is really a comment.

    Kotlin string literals are single-quoted, so this walks the line with a literal flag rather than
    matching `//` anywhere. Without that, the guard `rest.startsWith("//")` in Origin.kt would delete
    the remainder of its own line, and a banned call written after it would be invisible to this gate.
    Raw (triple-quoted) strings are not in this package; if one is ever added, the control below is the
    thing that would have to grow.
    """
    out = []
    in_string = False
    i = 0
    length = len(line)
    while i < length:
        ch = line[i]
        if in_string:
            if ch == "\\" and i + 1 < length:
                out.append(line[i : i + 2])
                i += 2
                continue
            out.append(ch)
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < length and line[i + 1] == "/":
            break
        out.append(ch)
        i += 1
    return "".join(out)


def strip_comments(text):
    text = BLOCK_COMMENT.sub("", text)
    return "\n".join(strip_line_comment(line) for line in text.split("\n"))


def kotlin_sources(root):
    src = os.path.join(root, "android", "crypto-core", "src")
    if not os.path.isdir(src):
        return None
    files = []
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [d for d in dirnames if d not in {".git", "out"}]
        for name in sorted(filenames):
            if name.endswith(".kt"):
                files.append(os.path.join(dirpath, name))
    return sorted(files)


def scan(code):
    """Returns the (name, line) pairs of every banned shape in already-stripped code text."""
    hits = []
    for lineno, line in enumerate(code.split("\n"), start=1):
        for name, pattern in BANNED:
            if pattern.search(line):
                hits.append((name, lineno, line.strip()[:90]))
    return hits


def controls():
    """Each banned shape is planted, and two shapes that must NOT be flagged must stay clean.

    Returns (caught, total, ok, notes). The last two controls are about the checker's own blindness:
    a scheme literal must survive comment stripping, and a banned call written on a line that already
    contains `"//"` must still be found.
    """
    notes = []
    planted = [
        ("platform-idn-import", "import java." + "net.IDN"),
        ("platform-idn-call", "val host = IDN.to" + "ASCII(label)"),
        ("platform-uri-import", "import java." + "net.URI"),
        ("platform-uri-parse", "val parsed = URI(input)"),
        ("platform-host-lookup", "val addr = InetAddress.getByName(host)"),
        ("permissive-divergence-list", "val DIVERGENT_INPUTS: Set<String> = setOf("),
    ]
    caught = 0
    for name, sample in planted:
        hits = scan(sample)
        if any(hit[0] == name for hit in hits):
            caught += 1
        else:
            notes.append(f"CONTROL_NOT_CAUGHT {name} sample={sample!r}")

    total = len(planted)
    clean = '    return if (port == null) "https://" + host else "https://" + host + ":" + port'
    if scan(clean):
        notes.append(f"CONTROL_FALSE_POSITIVE {scan(clean)}")
    else:
        caught += 1
    total += 1

    kept = strip_comments('val want = "https://xn--mnchen-3ya.example" // an A-label')
    if "https://xn--mnchen-3ya.example" in kept and "an A-label" not in kept:
        caught += 1
    else:
        notes.append(f"CONTROL_STRIP_LOST_INPUT {kept!r}")
    total += 1

    blind = strip_comments('if (!rest.startsWith("//")) { val parsed = URI(input) }')
    if any(hit[0] == "platform-uri-parse" for hit in scan(blind)):
        caught += 1
    else:
        notes.append(f"CONTROL_STRIP_BLIND_SPOT {blind!r}")
    total += 1

    return caught, total, not notes, notes


def main():
    argv = [a for a in sys.argv[1:] if not a.startswith("--")]
    root = argv[0] if argv else os.getcwd()
    files = kotlin_sources(root)
    if files is None:
        print("kotlin-grammar STRUCTURAL android/crypto-core/src is not a directory")
        return 2
    if len(files) < MIN_KOTLIN_FILES:
        print(f"kotlin-grammar STRUCTURAL only {len(files)} Kotlin sources found, at least {MIN_KOTLIN_FILES} expected")
        return 2

    violations = []
    code_lines = 0
    per_file = {}
    for path in files:
        with open(path, encoding="utf-8") as handle:
            raw = handle.read()
        code = strip_comments(raw)
        per_file[path] = code
        code_lines += sum(1 for line in code.split("\n") if line.strip())
        for name, lineno, snippet in scan(code):
            # D38: the report names the file the way the tree names it, relative to the root being
            # scanned, so a FAIL row can be committed as evidence without carrying the checkout it was
            # found in.
            violations.append(f"{os.path.relpath(path, root)}:{lineno} {name} {snippet}")

    required_ok = 0
    for name, token in REQUIRED:
        matches = [p for p, code in per_file.items() if os.path.basename(p) == name]
        if not matches:
            violations.append(f"required-evidence {name} not found under android/crypto-core/src")
            continue
        if not any(token in per_file[p] for p in matches):
            violations.append(f"required-evidence {name} does not contain {token}")
        else:
            required_ok += 1

    caught, total, controls_ok, notes = controls()
    for note in notes:
        print(f"kotlin-grammar CONTROL_FAIL {note}")
    if caught < MIN_CONTROLS or not controls_ok:
        print(f"kotlin-grammar STRUCTURAL detector controls caught={caught}/{total}, at least {MIN_CONTROLS} required and no control may fail")
        return 2

    print(f"kotlin-grammar kotlin files scanned: {len(files)}")
    print(f"kotlin-grammar code lines scanned (comments stripped): {code_lines}")
    print(f"kotlin-grammar banned shapes searched: {len(BANNED)} (platform IDN, platform URI/URL parse, host lookup, permissive divergence list)")
    print(f"kotlin-grammar required grammar evidence: {required_ok}/{len(REQUIRED)}")
    print(f"kotlin-grammar detector controls: {caught}/{total} planted shapes caught, clean shapes stayed clean")
    if violations:
        for v in violations:
            print(f"kotlin-grammar FAIL {v}")
        print(f"kotlin-grammar VIOLATIONS={len(violations)}")
        return 1
    print("kotlin-grammar OK no platform origin parser in the Kotlin core, shared §7.4 grammar wired to the pinned table")
    return 0


if __name__ == "__main__":
    sys.exit(main())
