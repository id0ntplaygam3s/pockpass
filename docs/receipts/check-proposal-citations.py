#!/usr/bin/env python3
"""Check that a proposal document's evidence still exists in the tree (D40, D42, D39).

Why this gate exists: docs/proposals/pairing-design.md makes claims about relay code - that row D is
armed in attachPhone, that armPhaseLocked caps a deadline at the session lifetime, that the relay
answers pings but never sends them. A proposal is the kind of text a reviewer acts on, and a claim a
reviewer acts on is exactly the claim that goes stale: someone later edits relay/session.go, the symbol
moves or disappears, and the memo keeps asserting it. D40 says a check must keep the evidence a later
run can audit; this gate is that audit for proposal prose.

What is checked: each proposal carries a machine-readable citation block (an HTML comment of
"file<TAB>symbol" rows). Every symbol must appear in the named file, and the number of citations must
clear a floor, so a gutted block fails as surely as a wrong citation does (D41: a count, not just an
exit status).

A cited file that has left the working tree still resolves. When git is available and the tree is the
top of its own repository, a path the tree no longer carries is read from its latest historical
revision, and the run says which citations were recovered that way. That is what keeps proposals citing
receipts and process docs the 2026-12-30 purge retired: the claim stays evidenced by history. Where git
cannot answer - no git, a tarball export, a scratch copy that is not a repository root - the reader
degrades to tree-only, which is the behaviour this gate had before the purge.

What is deliberately NOT checked: the line numbers in the memo's tables. Gating prose to line numbers
would make every future code edit a document edit - a coupling that costs more than the drift it
prevents. What is gated is the existence of the thing the claim rests on. If a symbol is renamed or a
test is deleted, this gate says so; if a symbol merely moves, the prose's line hint drifts and nothing
pretends otherwise.

Exits: 0 every citation resolves; 1 a citation does not resolve, a proposal's block is below the floor,
or the gate's own self-audit missed a planted defect; 2 the gate could not run at all (no docs/proposals,
no markdown there, a citation block that opens without closing, an unreadable proposal).

The gate audits itself (D39): it plants three defects in its own audit - a symbol deleted from a copy of
the cited file, a citation pointing at a file that is in neither the tree nor the git history, and a
citation block with no rows - and reports every one it failed to catch. Problems are collected and
printed rather than raised, so a defective copy cannot masquerade as a defect that was correctly
caught. Nothing is written to the repository or to disk at all.

One other mode: `--list-paths` prints the distinct paths the citation blocks name, one per line, and exits
with the same structural class (2) if a block cannot be parsed. It is a listing for harnesses that have to
copy a proposal's evidence before they can test the gate that reads it; see the B14 note in
docs/receipts/canary-proposal-citations.sh. It changes nothing about the
audit, and it is not a pass: it never reports whether the paths resolve.
"""
import os
import re
import subprocess
import sys

MARK_BEGIN = "<!-- citations:begin"
MARK_END = "citations:end -->"
MIN_CITATIONS = 30  # 39 citations today; a floor stated as a fraction of the measurement, not a guess


def repo_root():
    return os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def read_file(root, rel):
    try:
        with open(os.path.join(root, rel), "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def git_history_reader(root):
    """A rel -> text-or-None reader for paths the git history still carries, or None when it cannot help.

    Walks the log of a path newest-first and returns the latest revision in which the file exists,
    so a path deleted by a later commit resolves against the revision that still carried it.
    Degrades to None - tree-only reading - when git is absent, when root is not the top of its own
    repository (a scratch copy, a tarball export, a subdirectory of someone else's repo), or when the
    log cannot be read: every one of those environments must keep working rather than fail the gate.
    """
    def run(*args):
        try:
            return subprocess.run(["git", "-C", root] + list(args), capture_output=True,
                                  text=True, errors="replace")
        except OSError:
            return None
    top = run("rev-parse", "--show-toplevel")
    if top is None or top.returncode != 0:
        return None
    if os.path.abspath(top.stdout.strip()) != os.path.abspath(root):
        return None

    def lookup(rel):
        log = run("log", "--format=%H", "--", rel)
        if log is None or log.returncode != 0:
            return None
        for commit in log.stdout.split()[:25]:
            show = run("show", "%s:%s" % (commit, rel))
            if show is not None and show.returncode == 0:
                return show.stdout
        return None

    return lookup


def extract_block(text, name):
    """Return (rows, problems). A block that opens without closing is a broken gate, not a violation."""
    # "STRUCTURAL:" marks a broken *gate*, not a violated claim: those failures exit 2, because a gate
    # that could not parse its own input has not measured anything.
    if MARK_BEGIN not in text:
        return None, ["STRUCTURAL %s: no '%s' block, so none of this document's claims are audited"
                      % (name, MARK_BEGIN)]
    if MARK_END not in text:
        return None, ["STRUCTURAL %s: a citation block opens with '%s' and never closes" % (name, MARK_BEGIN)]
    body = text.split(MARK_BEGIN, 1)[1].split(MARK_END, 1)[0]
    rows, problems = [], []
    for offset, raw in enumerate(body.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            problems.append("%s block line %d: a citation row is 'file<TAB>symbol', got %r" % (name, offset, line))
            continue
        rows.append((parts[0], parts[1].strip()))
    if not rows and not problems:
        problems.append("%s: the citation block has no rows, which is a proposal with no evidence" % name)
    return rows, problems


def audit(rows, reader):
    """Return the citations that do not resolve, using reader(rel) -> text or None."""
    bad = []
    for rel, symbol in rows:
        text = reader(rel)
        if text is None:
            bad.append("%s: no such file, cited for %r" % (rel, symbol))
            continue
        if not re.search(r"(?<![\w])%s(?![\w])" % re.escape(symbol), text):
            bad.append("%s: %r does not appear in it, so the claim that cites it is no longer evidenced"
                       % (rel, symbol))
    return bad


def controls(root, reader):
    """Three planted defects the audit must see. Returns (caught, total, notes)."""
    session_text = read_file(root, "relay/session.go")
    if session_text is None:
        return 0, 3, ["   CONTROL 1 SKIPPED: relay/session.go unreadable, so the self-audit cannot run"]

    caught, notes = 0, []

    # 1. A cited symbol disappears from the cited file.
    mangled = session_text.replace("armPhaseLocked", "removedByALaterRun")

    def mangled_reader(rel):
        return mangled if rel == "relay/session.go" else reader(rel)

    bad = audit([("relay/session.go", "armPhaseLocked")], mangled_reader)
    if any("armPhaseLocked" in item for item in bad):
        caught += 1
        notes.append("   control 1 caught: a citation to armPhaseLocked when armPhaseLocked is gone")
    else:
        notes.append("   CONTROL 1 MISSED: a citation to a deleted symbol passed the audit")

    # 2. A citation points at a file that is in neither the tree nor the history: the history
    #    branch of the reader must not turn it into a pass.
    bad = audit([("relay/notapairing.go", "socketReadDeadline")], reader)
    if any("no such file" in item for item in bad):
        caught += 1
        notes.append("   control 2 caught: a citation to a file that does not exist, in the tree "
                     "or in the history")
    else:
        notes.append("   CONTROL 2 MISSED: a citation to a missing file passed the audit")

    # 3. A proposal whose citation block lost every row.
    _, problems = extract_block("%s\n\n\n%s" % (MARK_BEGIN, MARK_END), "gutted.md")
    if problems:
        caught += 1
        notes.append("   control 3 caught: a citation block with no rows")
    else:
        notes.append("   CONTROL 3 MISSED: an empty citation block was accepted")

    return caught, 3, notes


def proposal_names(proposals_dir):
    if not os.path.isdir(proposals_dir):
        return None
    return sorted(name for name in os.listdir(proposals_dir) if name.endswith(".md"))


def cited_paths(root, proposals):
    """Every path a citation block names, plus the structural reasons it could not be listed.

    --list-paths exists for one consumer: docs/receipts/canary-proposal-citations.sh, which has to copy
    a proposal's evidence into scratch before it can break a copy of it. Hand-listing that set is how B14
    happened - the harness copied seven files while four proposals cited 61, and its baseline probe failed
    on files the harness never copied. The set is derived here, from the same blocks the audit reads, so
    the harness cannot drift from the gate it tests. (B14.)
    """
    paths, structural = [], []
    for name in proposals:
        text = read_file(root, os.path.join("docs", "proposals", name))
        if text is None:
            structural.append("STRUCTURAL %s: unreadable" % name)
            continue
        rows, block_problems = extract_block(text, name)
        structural.extend(p for p in block_problems if p.startswith("STRUCTURAL"))
        if rows is None:
            continue
        for rel, _symbol in rows:
            paths.append(rel)
    return paths, structural


def list_paths_main(root):
    """Print the cited-path set, one per line. Exit 2 if a block could not be parsed at all."""
    proposals_dir = os.path.join(root, "docs", "proposals")
    proposals = proposal_names(proposals_dir)
    if proposals is None or not proposals:
        print("PROPOSAL_CITATIONS_UNUSABLE docs/proposals holds no markdown: no citation set to list",
              file=sys.stderr)
        print("PROPOSAL_CITATIONS_STATUS=2", file=sys.stderr)
        return 2
    paths, structural = cited_paths(root, proposals)
    for item in structural:
        print("PROPOSAL_CITATION_FAIL %s" % item, file=sys.stderr)
    if structural:
        print("PROPOSAL_CITATIONS_STATUS=2", file=sys.stderr)
        return 2
    for rel in sorted(set(paths)):
        print(rel)
    # stdout is the list and nothing else, so a caller can feed it straight to a copy loop. The tally and
    # the status row go to stderr, where they are still readable in a log.
    print("# citation paths: %d rows, %d distinct files, from %d proposals"
          % (len(paths), len(set(paths)), len(proposals)), file=sys.stderr)
    print("PROPOSAL_CITATIONS_STATUS=0", file=sys.stderr)
    return 0


def main():
    root = repo_root()
    if "--list-paths" in sys.argv[1:]:
        return list_paths_main(root)
    proposals_dir = os.path.join(root, "docs", "proposals")
    proposals = proposal_names(proposals_dir)
    if proposals is None:
        print("PROPOSAL_CITATIONS_UNUSABLE docs/proposals does not exist")
        print("PROPOSAL_CITATIONS_STATUS=2")
        return 2
    if not proposals:
        print("PROPOSAL_CITATIONS_UNUSABLE docs/proposals holds no markdown: this gate exists to audit "
              "proposal evidence and there is nothing here to audit")
        print("PROPOSAL_CITATIONS_STATUS=2")
        return 2

    history = git_history_reader(root)
    via_history = {}

    def reader(rel):
        text = read_file(root, rel)
        if text is None and history is not None:
            text = history(rel)
            if text is not None:
                via_history[rel] = True
        return text

    problems, structural, citations, resolved = [], [], 0, 0
    for name in proposals:
        rel = os.path.join("docs", "proposals", name)
        text = read_file(root, rel)
        if text is None:
            structural.append("STRUCTURAL %s: unreadable" % name)
            continue
        rows, block_problems = extract_block(text, name)
        problems.extend(p for p in block_problems if not p.startswith("STRUCTURAL"))
        structural.extend(p for p in block_problems if p.startswith("STRUCTURAL"))
        if rows is None:
            continue
        if len(rows) < MIN_CITATIONS:
            problems.append("%s: %d citations, at least %d required: citations deleted from a proposal are "
                            "the block-deletion failure class this floor exists for" % (name, len(rows),
                                                                                        MIN_CITATIONS))
        citations += len(rows)
        failures = audit(rows, reader)
        resolved += len(rows) - len(failures)
        for item in failures:
            problems.append("%s: %s" % (name, item))

    caught, control_total, notes = controls(root, reader)
    print("citation controls:")
    for note in notes:
        print(note)
    print("citation controls: %d/%d" % (caught, control_total))
    print("proposal citations: %d/%d resolved (%s)" % (resolved, citations, ", ".join(proposals)))
    if via_history:
        names = sorted(via_history)
        print("citations recovered from git history: %d cited path%s left the working tree and %s "
              "read from its latest historical revision (%s)"
              % (len(names), "" if len(names) == 1 else "s",
                 "was" if len(names) == 1 else "were", ", ".join(names)))

    if caught != control_total:
        problems.append("the audit cannot see a defect planted in its own inputs, so its verdict on the "
                        "documents it just read means nothing (D39)")
    for item in problems + structural:
        print("PROPOSAL_CITATION_FAIL %s" % item)
    if problems:
        print("PROPOSAL_CITATIONS_STATUS=1")
        return 1
    if structural:
        print("PROPOSAL_CITATIONS_STATUS=2")
        return 2
    print("PROPOSAL_CITATIONS_OK every claim a proposal makes about the tree is still evidenced")
    print("PROPOSAL_CITATIONS_STATUS=0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
