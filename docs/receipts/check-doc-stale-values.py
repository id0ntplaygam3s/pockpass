#!/usr/bin/env python3
"""Find stale values in committed documentation: numbers and names a harness contradicts.

Why this exists. A run re-measures the code constantly, and the code is where a wrong number gets
caught. Documentation is where a wrong number survives: `README.md` said the smoke suite has 10
groups for as long as `docs/smoke/run-smoke.sh` listed 11, and it described `docs/DECISIONS.md` as
`D1...D20` while that file ran to D46. The machine-path scan asks "is something suspicious in this
text"; the secrets scan asks "is a credential committed". Neither asks "is this stated number still
true". This script asks that, in five rules, each decidable from committed artifacts without
judgement:

  R1 smoke-groups   A current-state document's smoke-group count must equal the harness array
                    `SMOKE_GROUPS=(...)` in docs/smoke/run-smoke.sh, including inside a quoted pass
                    string. Only README.md is held to it: the append-only logs that once carried
                    their own counts are retired from the tree, and a count inside a log was true
                    when it was written.
  R2 decision-range A `D1...Dn` range claim must match the last `## Dn` heading in docs/DECISIONS.md.
  R3 receipt-refs   Every `taskN-MX-....log` reference must name a file present in docs/receipts/ or
                    committed there at some point in git history. A dangling pointer is a stale
                    value of the most interesting kind: it points at evidence that was never
                    produced. A receipt retired from the tree still resolves against the history
                    that recorded it; where git cannot be consulted (a scratch copy, a tarball) the
                    rule degrades to tree-only rather than reporting every honest pointer as stale.
  R4 stamp-order    A checkpoint stamp ("Updated 2026-12-01T02:20:00Z") must not postdate the commit
                    that carries it. A stamp later than its own commit is a time nobody measured.
  R5 pinned-image   Every pinned image digest named in the docs must equal a digest a harness or a
                    build/deploy path actually pulls. A pin that was mangled or superseded is worse
                    than no pin, because it reads like one. The source set is the four gate harnesses
                    that pull images (Go, CI-mode, Kotlin vectors, canaries) plus `relay/Dockerfile`
                    and `docker-compose.yml`: a docs line naming a sidecar or base-image digest is only
                    decidable against the file that pulls it, and before that set was widened the only
                    tailscale digest in the tree (carried by a morning report since retired) was
                    named by no source at all, so R5 skipped it rather than checking it.

A check that cannot fail is not a check: --self-test plants one defect per rule in a scratch copy
under ${HOME}/.cache, makes that scratch a git repository of its own so R3's history half is
exercised too, and requires each rule to report its own defect - plus, when a receipt could be
retired, that a citation of it resolves against the scratch's history. Scratch copies are never
written into the repository.

Exit codes: 0 clean; 4 stale values found; 5 a control failed; 6 the hunt could not run.
"""

import argparse
import datetime
import os
import re
import shutil
import subprocess
import sys

ROOT_DEFAULT = os.environ.get("POCKPASS_REPO", os.getcwd())
CURRENT_DOCS = ("README.md",)
RANGE_DOCS = ("README.md", "docs/PROTOCOL.md")
LOG_DOCS = ("README.md",)
PIN_SOURCES = ("docs/receipts/run-go-gates.sh", "docs/receipts/run-ci-mode-gates.sh",
               "android/crypto-core/scripts/run-kotlin-vectors.sh", "docs/receipts/run-canary-gates.sh",
               "relay/Dockerfile", "docker-compose.yml")
# The Kotlin entry used to read "docs/receipts/run-kotlin-vectors.sh", a path no branch of this
# repository has ever carried (`git log --all --` that path is empty), so harness_pins silently
# skipped it and one of the four harnesses this rule was written to cover contributed no pins.
PIN_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9./_-]*):([A-Za-z0-9._-]+)@sha256:([0-9a-f]{64})")
RECEIPT_REF_RE = re.compile(r"\b(task\d+-\d{2})-[A-Za-z0-9._-]+\.log\b")
STAMP_RE = re.compile(r"(?:Updated|Checkpoint|updated)[: ]+(20\d\d-\d\d-\d\dT\d\d:\d\d(?::\d\d)?Z)")
SELFTEST_DIR = os.path.expanduser("~/.cache/pockpass-stale-value-selftest")
EXIT_OK, EXIT_STALE, EXIT_CONTROLS, EXIT_UNUSABLE = 0, 4, 5, 6
RULES = ("smoke-groups", "decision-range", "receipt-refs", "stamp-order", "pinned-image")


class Findings:
    def __init__(self):
        self.rows = []

    def add(self, rule, location, detail):
        self.rows.append("STALE  %-14s %s  %s" % (rule, location, detail))

    def rules(self):
        return {re.match(r"STALE\s+([a-z-]+)", r).group(1) for r in self.rows}

    def __len__(self):
        return len(self.rows)

    def dump(self, limit=None):
        for row in (self.rows if limit is None else self.rows[:limit]):
            print(row)


def read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def docs_in_scope(root):
    """Every Markdown file in the repository. The scope is reported as a coverage number; each rule
    applies to its own subset, because only some documents state current facts."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in {".git", "node_modules", "vendor"})
        for name in filenames:
            if name.endswith(".md"):
                out.append(os.path.relpath(os.path.join(dirpath, name), root))
    return sorted(set(out))


def harness_groups(root):
    m = re.search(r"^SMOKE_GROUPS=\(([^)]*)\)", read(os.path.join(root, "docs/smoke/run-smoke.sh")), re.M)
    return m.group(1).split() if m else None


def decision_ids(root):
    return re.findall(r"^## (D\d+)\b", read(os.path.join(root, "docs/DECISIONS.md")), re.M)


def check_smoke_groups(root, findings):
    groups = harness_groups(root)
    if groups is None:
        findings.add("smoke-groups", "docs/smoke/run-smoke.sh", "SMOKE_GROUPS array not found")
        return 0
    seen = 0
    for rel in CURRENT_DOCS:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            continue
        for i, line in enumerate(read(path).splitlines(), 1):
            for m in re.finditer(r"\bSMOKE PASS all (\d+) groups\b|(\d+) groups\b", line):
                seen += 1
                n = int(m.group(1) or m.group(2))
                if n != len(groups):
                    findings.add("smoke-groups", "%s:%d" % (rel, i),
                                 "document says %d groups; docs/smoke/run-smoke.sh lists %d (%s)"
                                 % (n, len(groups), " ".join(groups)))
    return seen


def check_decision_range(root, findings):
    ids = decision_ids(root)
    if not ids:
        findings.add("decision-range", "docs/DECISIONS.md", "no `## Dn` headings found")
        return 0
    last = max(int(x[1:]) for x in ids)
    seen = 0
    for rel in RANGE_DOCS:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            continue
        for i, line in enumerate(read(path).splitlines(), 1):
            for m in re.finditer(r"\bD1\.\.\.D(\d+)\b", line):
                seen += 1
                if int(m.group(1)) != last:
                    findings.add("decision-range", "%s:%d" % (rel, i),
                                 "document says D1...D%s; docs/DECISIONS.md has %d entries, last is D%d"
                                 % (m.group(1), len(ids), last))
    return seen


def history_receipt_names(root):
    """Basenames ever committed under docs/receipts/, or the empty set when git cannot answer.

    A receipt retired from the tree still resolves: a reference in a surviving document points at
    evidence the history recorded. Degrades to tree-only when git is absent, when root is not the
    top of its own repository (a scratch copy under ${HOME}/.cache, or a subdirectory of someone
    else's repo), or when the log cannot be read - every one of those environments must keep
    working rather than fail the hunt.
    """
    def run(*args):
        try:
            return subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True)
        except OSError:
            return None
    top = run("rev-parse", "--show-toplevel")
    if top is None or top.returncode != 0:
        return set()
    if os.path.abspath(top.stdout.strip()) != os.path.abspath(root):
        return set()
    log = run("log", "--all", "--format=", "--name-only", "--", "docs/receipts/")
    if log is None or log.returncode != 0:
        return set()
    return {os.path.basename(line.strip()) for line in log.stdout.splitlines() if line.strip()}


def check_receipt_refs(root, findings):
    present = set()
    rec_dir = os.path.join(root, "docs", "receipts")
    for dirpath, dirnames, filenames in os.walk(rec_dir):
        present.update(filenames)
    tree_count = len(present)
    present |= history_receipt_names(root)
    seen = 0
    here = os.path.abspath(__file__)
    for rel in docs_in_scope(root):
        path = os.path.join(root, rel)
        if not os.path.exists(path) or os.path.abspath(path) == here:
            continue
        for i, line in enumerate(read(path).splitlines(), 1):
            for m in RECEIPT_REF_RE.finditer(line):
                if ".." in m.group(0):  # an abbreviation with an ellipsis names nothing; it is not a pointer
                    continue
                seen += 1
                if m.group(0) not in present:
                    findings.add("receipt-refs", "%s:%d" % (rel, i),
                                 "references %s, which is in neither docs/receipts/ nor the git "
                                 "history of it (%d receipts in the tree)"
                                 % (m.group(0), tree_count))
    return seen


def parse_stamp(text):
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%MZ"):
        try:
            return datetime.datetime.strptime(text, fmt).replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
    return None


def head_commit_time(root):
    out = subprocess.run(["git", "-C", root, "log", "-1", "--format=%cI"], capture_output=True,
                         text=True).stdout.strip()
    return parse_stamp(out.replace("+00:00", "Z")) if out else None


MARKER = r"(?:Updated|updated|Checkpoint|checkpoint|Heartbeat|heartbeat|boundary|HEAD)"
ISO_STAMP = r"(20\d\d-\d\d-\d\dT\d\d:\d\d(?::\d\d)?Z)"
CLAIM_RE = re.compile(MARKER + r"[^.\n]{0,90}?" + ISO_STAMP)


def stamps_in_paragraph(para):
    """Yield (line_in_paragraph, stamp) for every checkpoint stamp in a paragraph.

    A stamp is a checkpoint stamp when a marker word introduces it, and a wrapped line must not
    break that: "Last update: **Phase C post-commit checkpoint, 2026-12-01T02:17:40Z**" is one
    claim split over two lines, which is exactly how the previous version of this check missed every
    stamp in the file it was written to police.
    """
    flat_chars, flat_index_to_line = [], []
    for i, line in enumerate(para.split("\n")):
        flat_chars.append(line)
        flat_index_to_line.extend([i] * (len(line) + 1))
    flat = " ".join(flat_chars)
    out = []
    pos = 0
    while True:
        m = CLAIM_RE.search(flat, pos)
        if not m:
            break
        out.append((flat_index_to_line[min(m.start(1), len(flat_index_to_line) - 1)] + 1, m.group(1)))
        pos = m.end(1)
    return out


def check_stamp_order(root, findings, head=None):
    if head is None:
        head = head_commit_time(root)
    if head is None:
        findings.add("stamp-order", "repository", "no commit time available to compare stamps against")
        return 0
    seen = 0
    for rel in LOG_DOCS:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            continue
        text = read(path)
        offset = 0
        for para in text.split("\n\n"):
            for line_in_para, stamp in stamps_in_paragraph(para):
                seen += 1
                when = parse_stamp(stamp)
                if when and when > head:
                    findings.add("stamp-order", "%s:%d" % (rel, offset + line_in_para + 1),
                                 "stamp %s postdates the commit carrying it (%s)"
                                 % (stamp, head.isoformat().replace("+00:00", "Z")))
            offset += para.count("\n") + 2
    return seen


def harness_pins(root):
    pins = {}
    for rel in PIN_SOURCES:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            continue
        for m in PIN_RE.finditer(read(path)):
            pins.setdefault(m.group(1), set()).add(m.group(3))
    return pins


def check_pinned_images(root, findings):
    pins = harness_pins(root)
    if not pins:
        findings.add("pinned-image", "docs/receipts", "no pinned digest found in the pin sources")
        return 0
    seen = 0
    for rel in docs_in_scope(root):
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            continue
        for i, line in enumerate(read(path).splitlines(), 1):
            for m in re.finditer(r"([A-Za-z0-9][A-Za-z0-9./_-]*):([A-Za-z0-9._-]+)@(?:sha256:)?([0-9a-f]{12,64})", line):
                image, tag, digest = m.group(1), m.group(2), m.group(3)
                if image not in pins:
                    continue
                seen += 1
                if digest not in pins[image]:
                    findings.add("pinned-image", "%s:%d" % (rel, i),
                                 "%s:%s names %.12s...; the harnesses use %s"
                                 % (image, tag, digest, ", ".join(sorted(x[:12] + "..." for x in pins[image]))))
    return seen


def run_checks(root, findings, head=None):
    return {
        "smoke-groups": check_smoke_groups(root, findings),
        "decision-range": check_decision_range(root, findings),
        "receipt-refs": check_receipt_refs(root, findings),
        "stamp-order": check_stamp_order(root, findings, head=head),
        "pinned-image": check_pinned_images(root, findings),
    }


def build_scratch(root, groups, pins):
    """A copy of the checked documents with one planted defect per rule."""
    shutil.rmtree(SELFTEST_DIR, ignore_errors=True)
    scratch = os.path.join(SELFTEST_DIR, "tree")
    for rel in docs_in_scope(root) + ["docs/smoke/run-smoke.sh", "docs/DECISIONS.md"] + list(PIN_SOURCES):
        src = os.path.join(root, rel)
        if os.path.exists(src):
            write(os.path.join(scratch, rel), read(src))
    os.makedirs(os.path.join(scratch, "docs", "receipts"), exist_ok=True)
    # The scratch copy carries the documents, not the receipts they point at. Without a name mirror
    # every honest pointer in every document becomes an R3 finding - 306 findings over 325 claims at
    # one point in this run - and the receipt-refs control then passes because of that noise rather
    # than because the planted claim was caught, since the control only asked "did this rule fire at
    # all". The mirror reproduces names only: a pointer check needs existence, and a name absent from
    # the real tree is still a finding. The mirror is the tree's receipts plus every receipt name git
    # history ever carried under docs/receipts/, so a pointer to a receipt retired from the tree
    # resolves inside the scratch too.
    mirror_paths = []
    for dirpath, dirnames, filenames in os.walk(os.path.join(root, "docs", "receipts")):
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), root)
            write(os.path.join(scratch, rel), "")
            mirror_paths.append(rel)
    mirrored = {os.path.basename(p) for p in mirror_paths}
    for name in sorted(history_receipt_names(root) - mirrored):
        write(os.path.join(scratch, "docs", "receipts", name), "")
        mirror_paths.append(os.path.join("docs", "receipts", name))
    # R3's history path needs a repository to resolve against, so the scratch becomes one: the mirror
    # is committed, then one receipt name is retired from the working tree while the history keeps
    # it - the exact shape a purged receipt leaves behind. A reference to the retired name must
    # resolve against the scratch's own history; the phantom planted below must still fail.
    retired = None
    candidates = sorted(n for n in (os.path.basename(p) for p in mirror_paths)
                        if RECEIPT_REF_RE.fullmatch(n))
    if candidates:
        try:
            git = ["git", "-C", scratch]
            subprocess.run(git + ["init", "-q"], check=True, capture_output=True)
            subprocess.run(git + ["add", "-A"], check=True, capture_output=True)
            subprocess.run(git + ["-c", "user.name=pockpass-selftest",
                                  "-c", "user.email=selftest@invalid",
                                  "-c", "commit.gpgsign=false",
                                  "commit", "-q", "-m", "selftest mirror"], check=True, capture_output=True)
            retire_rel = None
            for dirpath, _dirnames, filenames in os.walk(scratch):
                for name in filenames:
                    if name == candidates[0]:
                        retire_rel = os.path.join(dirpath, name)
                        break
                if retire_rel:
                    break
            os.remove(retire_rel)
            retired = candidates[0]
        except (OSError, subprocess.CalledProcessError):
            retired = None
    if retired:
        print("   scratch git history carries %s; the working tree does not" % retired)
    planted = {}
    markers = {}

    # R1: a group count that disagrees with the harness array by three.
    wrong = len(groups) + 3
    p = os.path.join(scratch, "README.md")
    text = read(p)
    text, n = re.subn(r"(\d+) groups", "%d groups" % wrong, text, count=2)
    write(p, text)  # a plant that is never written back is a control that proves nothing
    planted["smoke-groups"] = "README.md now says %d groups, harness lists %d (%d replacements)" % (wrong, len(groups), n)
    markers["smoke-groups"] = "document says %d groups" % wrong

    # R2: a range claim that disagrees with docs/DECISIONS.md. README is the one document still
    # held to the range rule; the append-only logs that once carried plants of their own are gone.
    p = os.path.join(scratch, "README.md")
    text = read(p)
    if re.search(r"\bD1\.\.\.D\d+\b", text):
        text = re.sub(r"\bD1\.\.\.D\d+\b", "D1...D7", text, count=1)
    else:
        text += "\nDecisions run D1...D7.\n"
    planted["decision-range"] = "README.md claims the range ends at D7"
    markers["decision-range"] = "D1...D7"
    write(p, text)

    # R3: a reference to a receipt that was never produced - and, when the scratch could retire
    # one, a reference to a receipt that left the working tree but whose git history still
    # carries it. The first must be reported; the second must not.
    p = os.path.join(scratch, "README.md")
    text = read(p) + "\nThe run left docs/receipts/task9-99-does-not-exist.log behind.\n"
    if retired:
        text += "The purge's evidence is docs/receipts/%s.\n" % retired
    write(p, text)
    planted["receipt-refs"] = "README.md references task9-99-does-not-exist.log"
    markers["receipt-refs"] = "task9-99-does-not-exist.log"

    # R4: a stamp later than the commit carrying it.
    p = os.path.join(scratch, "README.md")
    text = read(p)
    if re.search(ISO_STAMP, text):
        text = re.sub(ISO_STAMP, "2099-01-01T00:00:00Z", text, count=1)
    else:
        text = "Updated 2099-01-01T00:00:00Z\n" + text
    write(p, text)
    planted["stamp-order"] = "README.md stamped 2099-01-01T00:00:00Z"
    markers["stamp-order"] = "2099-01-01T00:00:00Z"

    # R5: a truncated/wrong digest for an image the harnesses pin.
    image = sorted(pins)[0]
    p = os.path.join(scratch, "README.md")
    write(p, read(p) + "\nThe gates use %s:1.25.14-bookworm@sha256:%s\n" % (image, "0" * 64))
    planted["pinned-image"] = "README.md names %s with an all-zero digest" % image
    markers["pinned-image"] = "names 000000000000"
    return scratch, planted, markers, retired


def selftest(root):
    groups = harness_groups(root)
    pins = harness_pins(root)
    if groups is None or not pins:
        print("STALE_VALUE_HUNT_UNUSABLE the scratch tree cannot be built (groups=%s pins=%d)"
              % (groups, len(pins)))
        return False
    head = head_commit_time(root)
    scratch, planted, markers, retired = build_scratch(root, groups, pins)
    findings = Findings()
    counts = run_checks(scratch, findings, head=head)
    ok = 0
    for rule in RULES:
        rows = [r for r in findings.rows if re.match(r"STALE\s+%s\s" % re.escape(rule), r)]
        hit = next((r for r in rows if markers.get(rule) and markers[rule] in r), None)
        if hit:
            print("CONTROL CAUGHT   %-14s %s" % (rule, hit[len("STALE  %-14s " % rule):][:130]))
            ok += 1
        else:
            print("CONTROL MISSED   %-14s planted: %s (%d findings for this rule, none carrying the plant)"
                  % (rule, planted.get(rule, "?"), len(rows)))
    # The sixth control is the history half of R3 and it runs the other way: the scratch retired
    # one receipt from its working tree while its own git history keeps it, and README cites it.
    # A tree-only hunt reports that citation stale; the history-aware rule must resolve it. Where
    # no receipt could be retired (no git, or no taskN receipt in tree or history) the control is
    # skipped rather than failed - the degradation is the designed behaviour, not a defect.
    total = len(RULES)
    if retired:
        total += 1
        hist_hits = [r for r in findings.rows
                     if re.match(r"STALE\s+receipt-refs\s", r) and retired in r]
        if not hist_hits:
            print("CONTROL CAUGHT   %-14s %s" % ("receipt-refs-history",
                  "the citation of %s resolved against the scratch's own git history after the "
                  "file left the working tree" % retired))
            ok += 1
        else:
            print("CONTROL MISSED   %-14s %s was reported stale although the scratch's git history "
                  "carries it (%d findings)" % ("receipt-refs-history", retired, len(hist_hits)))
    else:
        print("CONTROL SKIPPED  receipt-refs-history no receipt could be retired against the "
              "scratch's git history; the history half degrades to tree-only")
    print("scratch tree: %d claims inspected, %d findings, %d of %d controls confirmed"
          % (sum(counts.values()), len(findings), ok, total))
    print("STALE_VALUE_CONTROLS %d/%d" % (ok, total))
    print("clean half of the control, the real tree under the same rules:")
    real = Findings()
    real_counts = run_checks(root, real, head=head)
    real.dump(limit=12)
    print("real tree: %d claims inspected, %d findings" % (sum(real_counts.values()), len(real)))
    return ok == total


def main():
    ap = argparse.ArgumentParser(description="Stale-value hunt over committed documentation.")
    ap.add_argument("--root", default=ROOT_DEFAULT)
    ap.add_argument("--self-test", action="store_true",
                    help="plant one defect per rule in a scratch copy and require each rule to report its own")
    ap.add_argument("--min-docs", type=int, default=int(os.environ.get("MIN_DOCS_DEFAULT", "10")),
                    help="refuse a clean verdict over fewer documents than this")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    if not os.path.isdir(os.path.join(root, "docs", "receipts")):
        print("STALE_VALUE_HUNT_UNUSABLE %s has no docs/receipts/" % root)
        return EXIT_UNUSABLE

    if args.self_test:
        print("=== self-test: scratch tree %s ===" % os.path.join(SELFTEST_DIR, "tree"))
        good = selftest(root)
        print("STALE_VALUE_HUNT_SELFTEST_OK" if good else "STALE_VALUE_HUNT_SELFTEST_FAIL")
        return EXIT_OK if good else EXIT_CONTROLS

    docs = docs_in_scope(root)
    if len(docs) < args.min_docs:
        print("STALE_VALUE_HUNT_UNUSABLE only %d documents in scope, floor is %d" % (len(docs), args.min_docs))
        return EXIT_UNUSABLE
    findings = Findings()
    counts = run_checks(root, findings)
    for rule in RULES:
        print("stale check %-14s claims inspected: %d" % (rule, counts[rule]))
    print("documents in scope: %d (floor %d)" % (len(docs), args.min_docs))
    findings.dump()
    print("STALE_VALUES_FOUND=%d" % len(findings))
    print("DOC_STALE_VALUES_OK" if not findings else "DOC_STALE_VALUES_FAIL")
    return EXIT_OK if not findings else EXIT_STALE


if __name__ == "__main__":
    sys.exit(main())
