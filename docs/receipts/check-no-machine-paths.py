#!/usr/bin/env python3
"""Every committed file in this repository is evidence, and evidence that names one machine is
both a privacy leak and a lie about portability: a harness that defaults to a hard-coded checkout
path works here and nowhere else, including on the CI runner (D38).

Three rules, all mechanical:

1. No personal home paths, and no volume or mount path that names one machine's disk layout. An
   expanded home directory names the account that ran the gate; a `/media/<volume>/...` or
   `/run/media/<account>/...` path names the volume and the account that mounted it. Harnesses print
   the portable form instead, so `${HOME}/.cache/...` is fine and the resolved equivalent is not.
2. No absolute path to the checkout this gate is running in. Committed text refers to the repository
   by relative paths (`docs/vectors/gen-vectors.js`), so a concrete checkout path in it is always a
   leftover from a harness echoing `$PWD`. Paths inside the pinned containers (`/work`, `/root/...`)
   are portable by construction and are exempt.
3. A minimum number of files actually scanned. A gate that walks zero files and reports success is
   the same bug class as a fuzz job with no targets: it passes by doing nothing.

The report is written in the portable form it asks for: a FAIL row elides the account segment it
found (`/home/.../`) and the checkout it found, because a receipt that quotes the leak is a second
copy of the leak and no run that found anything could ever be committed. The file and line number
stay exact, the elision is re-checked against the same rules before printing, and the unredacted text
is one command away (`git show` of the pre-scrub blob, or re-running this gate on the tree).

Exit 0 and one OK row when clean; exit 1 and one row per hit otherwise. The scan covers the working
tree minus .git and the tool caches, so it is a superset of the committed text except for the sets SKIP_DIRS
names: `relay/vendor/` (20 committed files: the go.mod-verified vendoring of gorilla/websocket, which includes
`modules.txt`) and `node_modules`. Third-party committed text is therefore in *this* scan's blind spot, and the
count it prints excludes it. docs/receipts/check-committed-secrets.py has no path exclusions at all, so the
credential scan does read those same files, in the tree and in history. B10 in docs/BLOCKERS.md is the open
decision about which of the two should read vendor text. A git worktree has `.git` as a file rather than a
directory, so this scan counts that one pointer file too.

Usage: python3 docs/receipts/check-no-machine-paths.py [ROOT] [--min-files N]
"""
import os
import re
import sys

SKIP_DIRS = {".git", "node_modules", "vendor", ".cache", ".ci-scratch", "__pycache__", ".ci-scratch-old"}
BINARY_EXT = {".jar", ".zip", ".gz", ".xz", ".tgz", ".bundle", ".png", ".jpg", ".pdf", ".woff", ".bin"}

# Written so that this file's own source does not match the patterns it searches for.
RULES = [
    ("personal-home-path", re.compile("/" + "home" + "/([A-Za-z0-9_.-]+)/")),
    ("macos-home-path", re.compile("/" + "Users" + "/([A-Za-z0-9_.-]+)/")),
    ("windows-home-path", re.compile("[A-Za-z]:" + "[\\\\/]+" + "Users" + "[\\\\/]+([A-Za-z0-9_.-]+)")),
    # Volume and mount paths name one machine's disk layout: /media/<volume>/ and /run/media/<account>/
    # are the automount locations, keyed by the volume and the account that mounted them. The run-media
    # rule is listed first so a /run/media/... line is labelled run-media-path rather than caught by the
    # shorter /media/... shape, which would also match it as a substring.
    ("run-media-path", re.compile("/" + "run" + "/" + "media" + "/([A-Za-z0-9_.-]+)/")),
    ("media-volume-path", re.compile("/" + "media" + "/([A-Za-z0-9_.-]+)/")),
]

# A path written as an elision, /home/.../, names nobody, so it is not a hit. Only a segment that
# could actually be an account name counts, which is what keeps a redacted receipt from tripping
# the rule it was redacted for.
DOT_ONLY = re.compile(r"[._/\\\\-]+")

# Absolute paths that mean the same thing on every machine, so naming them is not machine-specific.
PORTABLE_ROOTS = ("/work", "/tmp", "/root", "/usr", "/etc", "/var", "/opt", "/app", "/mnt", "/proc", "/sys", "/dev")

MIN_FILES_DEFAULT = 120


def detector_controls():
    """Every rule is aimed at a string assembled here, and one clean line must stay clean.

    A detector that matches nothing and a detector that matches everything both report success on a
    real tree, so the controls are run on every invocation rather than in a test file nobody runs.
    """
    home_user = "/" + "home" + "/" + "someone" + "/.cache/p"
    macos_user = "/" + "Users" + "/" + "someone" + "/p"
    windows_user = "C:" + chr(92) + "Users" + chr(92) + "someone" + chr(92) + "p"
    nested_user = "/" + "home" + "/" + "someone" + "/" + "home" + "/" + "someone" + "/x"
    elision = "/" + "home" + "/.../.cache/p"
    portable = "${HOME}" + "/.cache/p"
    run_media_user = "/" + "run" + "/" + "media" + "/" + "someone" + "/p"
    media_volume = "/" + "media" + "/" + "someone" + "/p"
    media_elision = "/" + "media" + "/.../p"
    cases = [
        ("personal-home-path", home_user, True),
        ("macos-home-path", macos_user, True),
        ("windows-home-path", windows_user, True),
        ("personal-home-path", nested_user, True),
        ("personal-home-path", elision, False),
        ("personal-home-path", portable, False),
        ("windows-home-path", "/work" + "/relay", False),
        ("run-media-path", run_media_user, True),
        ("media-volume-path", media_volume, True),
        ("media-volume-path", media_elision, False),
    ]
    caught = 0
    total = len(cases)
    for label, text, expect in cases:
        pattern = dict(RULES)[label]
        hit = False
        for match in pattern.finditer(text):
            if not DOT_ONLY.fullmatch(match.group(1)):
                hit = True
                break
        if hit == expect:
            caught += 1
        else:
            print("FAIL  detector control %s expected %s for %r" % (label, "hit" if expect else "no hit", text))

    # The report itself must be publishable: a FAIL row that quotes the leak it found would make the
    # receipt that reports a violation a new violation, so no run that finds anything could ever be
    # committed. A line carrying this run's real home directory is redacted and then re-checked with
    # the rules above, so the elision is measured rather than asserted.
    home = os.path.expanduser("~")
    if home and home != "/":
        # The two elisions have to be applied in sequence, each on the result of the previous one: a
        # second pass written against the original text silently undoes the first. The second line
        # here is what measures that ordering.
        leaks = [
            "FAIL  personal-home-path docs/receipts/x.log:1  wrote " + home + "/.cache/p",
            "FAIL  personal-home-path docs/receipts/x.log:1  wrote " + home + "/.cache/p "
            + "/" + "Users" + "/" + "someone" + "/p",
        ]
        for leak in leaks:
            if redaction_is_sufficient(leak, home):
                caught += 1
            else:
                print("FAIL  redaction control  the redacted form of a real home path still trips a rule")
            total += 1

        # Same guarantee for the Windows shape, which the first two passes of redact() cannot see
        # because they match a leading slash. The separator variant is what a Windows receipt would
        # actually contain, so it gets its own control instead of being assumed.
        win_leak = "FAIL  windows-home-path docs/receipts/x.log:1  wrote " + windows_user
        if redaction_is_sufficient(win_leak, None):
            caught += 1
        else:
            print("FAIL  redaction control  the redacted form of a Windows home path still trips a rule")
        total += 1

        # And for the overlapping shape, which is the one a single pass of redact() got wrong: two home
        # paths sharing a slash, so the first elision hides the second from a one-pass scan.
        nested_leak = "FAIL  personal-home-path docs/receipts/x.log:1  wrote " + home + "/" + home.lstrip("/") + "/x"
        if redaction_is_sufficient(nested_leak, None):
            caught += 1
        else:
            print("FAIL  redaction control  the redacted form of two overlapping home paths still trips a rule")
        total += 1
    return caught, total


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield os.path.join(dirpath, name)


def looks_text(path):
    if os.path.splitext(path)[1] in BINARY_EXT:
        return False
    try:
        with open(path, "rb") as fh:
            return b"\0" not in fh.read(4096)
    except OSError:
        return False


def redact(text, root):
    """Print the finding in the portable form the rules ask for.

    Without this, the report is a second copy of the leak: a receipt that quotes
    `/home/<account>/...` names the machine it is complaining about, so no run that finds a hit could
    ever be committed and the gate could only ever be run offline. The file and line number stay
    exact: they say where the leak is, the elided segment is the only thing withheld, and the full
    text is one command away (`git show` of the pre-scrub blob, or re-running this gate on the tree).

    Each pass is applied to the result of the previous one, and the whole set is repeated until the text
    stops changing. Run 3 measured why neither half is enough on its own. A second pass written against the
    original text undoes the first. And an elision that consumes the slash its leak ended with also consumes
    the slash the next leak starts with, so `/home/<account>/home/<account>/x` came out of a *repeated* pass
    as `/home/.../home/<account>/x`: the second leak had no leading slash left to match, and the gate printed
    a report that still named the account (`docs/receipts/task8-23-redaction-nesting.log`).
    """
    posix_home = re.compile("/home/([A-Za-z0-9_.-]+)(?=/)")
    posix_users = re.compile("/Users/([A-Za-z0-9_.-]+)(?=/)")
    # C:\Users\<account>\ is the same leak with different separators, and the two patterns above
    # cannot see it: they match a leading slash. A measured example
    # (docs/receipts/task8-18-machine-paths.log) showed such a line tripping redaction_is_sufficient,
    # which withheld the whole report. The separators are kept so the elision still reads like the
    # path it came from.
    windows_users = re.compile("([A-Za-z]:)([\\\\/]+)Users([\\\\/]+)([A-Za-z0-9_.-]+)")

    passes = [
        # The trailing slash is a lookahead, not part of the match. Run 3 measured why: an elision that
        # swallows the slash its leak ended with also swallows the slash the *next* leak starts with, so
        # `/home/<account>/home/<account>/x` came out of a repeated pass as `/home/.../home/<account>/x`
        # and the second leak was never seen again (docs/receipts/task8-23-redaction-nesting.log).
        (posix_home, lambda m: "/home/..."),
        (posix_users, lambda m: "/Users/..."),
        (windows_users, lambda m: m.group(1) + m.group(2) + "Users" + m.group(3) + "..."),
    ]

    out = text
    for _ in range(6):
        prev = out
        for pattern, repl in passes:
            out = pattern.sub(repl, out)
        if out == prev:
            break
    if root:
        # The label has to stay portable in both directions. Shortening a checkout to `.../pockpass` is
        # fine; shortening a checkout that *is* somebody's home directory to `.../<account>` would put the
        # account name back into the report the elision exists to keep out.
        home = os.path.expanduser("~")
        if home and (root == home or root.startswith(home + os.sep)):
            out = out.replace(root, ".../checkout")
        else:
            out = out.replace(root, ".../" + os.path.basename(root.rstrip("/")))
    return out


def report_is_clean(text, root):
    """True when every match in this line is an elision rather than an account.

    Checked here, on the text that is about to be printed: a line can carry an elision and a real leak,
    so every match is examined, not just the first one.
    """
    for _, pattern in RULES:
        for match in pattern.finditer(text):
            if not DOT_ONLY.fullmatch(match.group(1)):
                return False
    if root and root in text:
        return False
    return True


def redaction_is_sufficient(text, root):
    """A redaction that still trips the rule is not a redaction. Redact it, then check the result."""
    return report_is_clean(redact(text, root), root)


def main(argv):
    args = [a for a in argv[1:]]
    min_files = MIN_FILES_DEFAULT
    if "--min-files" in args:
        i = args.index("--min-files")
        min_files = int(args[i + 1])
        del args[i:i + 2]
    root = os.path.abspath(args[0]) if args else os.getcwd()

    # Rule 2 is only meaningful outside a container, where the checkout lives at a fixed portable
    # path. In the pinned images the checkout is always /work, and committed CI text legitimately
    # says /work, so there is nothing machine-specific to look for.
    concrete_root = root if not root.startswith(PORTABLE_ROOTS) else None
    home = os.path.expanduser("~")
    if concrete_root and home and (concrete_root == home or concrete_root.startswith(home + os.sep)):
        concrete_root = None  # rule 1 already covers a checkout under the home directory

    hits = []
    scanned = 0

    caught, total = detector_controls()
    print("detector controls: %d/%d" % (caught, total))
    if caught != total:
        print("MACHINE_PATH_SCAN_DEAD  the rules do not react to the strings they exist to catch")
        return 1
    for path in iter_files(root):
        if not looks_text(path):
            continue
        scanned += 1
        rel = os.path.relpath(path, root)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    for label, pattern in RULES:
                        # finditer, not search: a line that starts with an elision can carry a real leak
                        # after it, and the first match would have been the harmless one.
                        for match in pattern.finditer(line):
                            if not DOT_ONLY.fullmatch(match.group(1)):
                                hits.append((label, rel, n, line.strip()[:120]))
                                break
                    if concrete_root and concrete_root in line:
                        hits.append(("checkout-path", rel, n, line.strip()[:120]))
        except OSError as exc:
            hits.append(("unreadable", rel, 0, str(exc)[:80]))

    print("machine paths: %d files scanned, patterns %s"
          % (scanned, ", ".join(label for label, _ in RULES) + (", checkout-path" if concrete_root else "")))

    if scanned < min_files:
        print("MACHINE_PATH_SCAN_TOO_SMALL %d files scanned, at least %d expected "
              "(a scan that looks at almost nothing is not a scan)" % (scanned, min_files))
        return 1

    if hits:
        withheld = 0
        for label, rel, n, text in hits:
            safe = redact(text, concrete_root)
            if not redaction_is_sufficient(safe, concrete_root):
                # Report the finding without quoting it. Withholding the text is the only way this
                # run can both name the file and refuse to publish the leak, and it must not stop the
                # scan: the other findings are still where the work has to be done.
                print("FAIL  %-18s %s:%s  REDACTION_INSUFFICIENT, line text withheld" % (label, rel, n))
                withheld += 1
                continue
            print("FAIL  %-18s %s:%s  %s" % (label, rel, n, safe))
        print("MACHINE_PATH_SCAN_HITS:%d  committed text names one machine (see D38)" % len(hits))
        if withheld:
            print("MACHINE_PATH_REDACTION_INSUFFICIENT:%d  redact() could not make these lines safe to print" % withheld)
        return 1

    print("MACHINE_PATH_SCAN_OK  no personal home paths, no concrete checkout path in %d files" % scanned)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
