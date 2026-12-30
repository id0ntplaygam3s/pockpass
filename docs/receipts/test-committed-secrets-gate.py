#!/usr/bin/env python3
"""Negative controls for docs/receipts/check-committed-secrets.py (B16, run 5).

The secrets gate scans two things: the tracked tree, and every blob reachable from HEAD. The tree half has
carried its own controls since run 4 - planted strings that must match, a value that must not match - and they
run on every invocation. The history half had none. It had a coverage row, `tracked files also read from
history: 459/475`, and that row was believed rather than tested, which is how it stayed wrong for two runs:
the scan keyed its bookkeeping on file *names*, so one blob published under sixteen paths credited one of them
and left fifteen called uncovered (a false red), and one path with several blob versions was classified once,
from the version HEAD happens to hold, so a credential committed early and edited away later was never read at
all (a false green, in the half of the scan whose entire purpose is to catch credentials that were removed).

Both directions are tested here by building throwaway repositories in a scratch directory and running the gate
over them. Every scenario is a claim about what the gate must *refuse*; a scenario that only asked for a clean
result would not tell a false green from a working scan. Nothing here mutates the repository the harness runs
in: the scratch trees live under a temporary directory and are removed at the end.

Scenarios 1-3 are the B16 pair: coverage measured per blob, a duplicate published under several paths, and a
superseded blob that HEAD no longer holds. Scenarios 4-5 are the requirement that a blob the scan declines to
read has to fail the scan rather than pass it. Scenarios 6-7 are the requirement that the exemption table
cannot be used to make a finding disappear: a row that licenses nothing, and a row that tries to licence a
provider token shape, both refuse. Scenario 8 is the B15 disclosure control: a finding must not reprint the
credential it detected, because a committed report of a credential is itself a credential, and it must still
publish the digest an exemption row matches on. Scenario 9 is the B15 coverage control: the gate has to see a
credential parked under a name with no word boundary in front of it, which an independent scanner found here
before this gate did.
"""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

GATE = "docs/receipts/check-committed-secrets.py"
LITERAL = "planted-password-value-0123456789"
REASON = "the scenario needs a reason at least as long as the parser demands for every row"


def sha256_of(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def git(*args, cwd=None):
    proc = subprocess.run(["git", *args], cwd=cwd or os.getcwd(), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed in {cwd or os.getcwd()}: {proc.stderr.strip()}")
    return proc.stdout.strip()


class Scratch:
    """A real git repository with a real index, so `git ls-files` and `HEAD` agree."""

    def __init__(self, root, name):
        self.dir = os.path.join(root, name)
        os.makedirs(self.dir)
        git("init", "-q", self.dir)
        for key, value in (("user.name", "controls"), ("user.email", "controls@example.invalid"),
                           ("commit.gpgsign", "false")):
            git("config", key, value, cwd=self.dir)

    def write(self, path, content):
        target = os.path.join(self.dir, path)
        os.makedirs(os.path.dirname(target) or self.dir, exist_ok=True)
        with open(target, "wb") as handle:
            handle.write(content if isinstance(content, bytes) else content.encode("utf-8"))

    def commit(self, message):
        git("add", "-A", cwd=self.dir)
        git("commit", "-q", "-m", message, cwd=self.dir)
        return git("rev-parse", "--short", "HEAD", cwd=self.dir)


def run_gate(scratch, *args, gate=None):
    """Run the gate as the sweep runs it, but with the scratch repository as the working directory.

    The gate resolves the tree, the history and the exemption table through `git` with no -C, so its view of
    "the repository" is its working directory. Passing cwd here is what points a scan at the scenario instead
    of at the repository the harness happens to live in.

    `gate` names the program to run, for the one scenario that has to run a deliberately weakened copy of it.
    The copy is written outside every scratch repository so the scan never reads the mutation as tree content.
    """
    cmd = [sys.executable, gate or os.path.join(os.getcwd(), GATE), "--min-files", "1", "--min-blobs", "1",
           "--min-corpus", "0", *args]
    proc = subprocess.run(cmd, cwd=scratch.dir, capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


def coverage(out):
    for line in out.splitlines():
        if line.startswith("tracked files also read from history:"):
            return line.split(":", 1)[1].strip()
    return "no coverage row printed"


def findings(out):
    for line in out.splitlines():
        if line.startswith("FINDINGS="):
            return int(line.split("=", 1)[1])
    raise AssertionError(f"no FINDINGS row in the gate output:\n{out}")


def row_of(out, token):
    """The first output line carrying `token`, or None. A note is only evidence if it can be quoted."""
    for line in out.splitlines():
        if token in line:
            return line.strip()
    return None


def notes(out):
    """Every refusal reason the gate printed, so a scenario can say which ones it expected."""
    return [line.strip().removeprefix("NOTE  ") for line in out.splitlines() if line.strip().startswith("NOTE  ")]


def scenario_duplicate_blob_clean(root):
    """One blob, two paths, its credential licensed by the table: both paths must be credited.

    This is the false red B16 is about. The vendored HPKE interface stubs are 11-byte files with identical
    content, sixteen of them, and the name-keyed bookkeeping read their bytes once and then reported fifteen
    tracked files as never read from history - a red row that fires on ordinary, innocent files. A gate that
    cries wolf on 16 files teaches a reader to wave past the row, including when it fires for a real reason.

    The scenario does not assert a clean exit code, and says why: six of the gate's own controls read this
    repository's corpus files (docs/vectors/vectors.json and the rest), which a scratch tree does not carry,
    so a scratch tree can never reach exit 0 for reasons that have nothing to do with the claim under test.
    What is asserted instead is that the coverage row credits all three tracked files, that the false red is
    gone, that the licensed value produced no finding - and that every refusal the gate did print is one of
    those corpus-dependent controls, accounted for rather than ignored.
    """
    t = Scratch(root, "duplicate-blob-clean")
    body = f'export const login = {{ password: "{LITERAL}" }};\n'
    t.write("a.txt", body)
    t.write("nested/b.txt", body)
    t.write("docs/receipts/secrets-exemptions.txt", f"sha256   | {sha256_of(LITERAL)}   | "
                                                    f"credential-assignment        | a.txt            | {REASON}\n")
    t.commit("two paths, one blob, the value licensed")
    _code, out = run_gate(t, "--exemptions", "docs/receipts/secrets-exemptions.txt")
    # Three tracked files: the two that share a blob, and the table. The claim under test is that the two
    # that share a blob are both credited, which a name-keyed scan could only ever do for one of them.
    assert coverage(out) == "3/3", f"coverage row is {coverage(out)!r}, expected 3/3:\n{out}"
    assert row_of(out, "HISTORY_SCAN_INCOMPLETE") is None, f"the duplicate-blob false red fired:\n{out}"
    assert findings(out) == 0, f"expected no findings, the licensed value was reported:\n{out}"
    unexpected = [n for n in notes(out) if not n.startswith("control ")]
    assert not unexpected, f"refusals other than the corpus-dependent controls: {unexpected}"
    return "3/3 credited, no false HISTORY_SCAN_INCOMPLETE, FINDINGS=0, refusals only the 6 corpus controls"


def scenario_duplicate_blob_finding(root):
    """Same shape, credential unlicensed: both halves must report it and the coverage row stays 3/3.

    The pair matters because a fix could pass scenario 1 by dropping the coverage claim entirely. A finding
    has to survive alongside the coverage fix.
    """
    t = Scratch(root, "duplicate-blob-finding")
    body = f'export const login = {{ password: "{LITERAL}" }};\n'
    t.write("a.txt", body)
    t.write("nested/b.txt", body)
    t.write("docs/receipts/secrets-exemptions.txt", "# no rows: nothing here is licensed\n")
    t.commit("two paths, one blob, nothing licensed")
    code, out = run_gate(t, "--exemptions", "docs/receipts/secrets-exemptions.txt")
    assert coverage(out) == "3/3", f"coverage row is {coverage(out)!r}, expected 3/3:\n{out}"
    assert findings(out) >= 2, f"expected a tree finding and a history finding, got {findings(out)}:\n{out}"
    assert code == 1, f"expected exit 1, got {code}:\n{out}"
    return f"findings={findings(out)}, coverage 3/3, exit 1"


def scenario_superseded_credential(root):
    """A credential in a blob HEAD no longer holds: the history half must find it, with a commit to act on.

    This is the false green B16 is about, and it is the one a reader cannot check by looking at the tree. The
    first commit writes the credential; the second commit rewrites the file so HEAD holds a clean version. The
    name-keyed scan walked HEAD's tree first, credited the name from the clean version, and then skipped every
    later sighting of that name - so the credential blob was never classified and the scan reported a clean
    history. The whole reason the history half exists is to catch a credential that was committed and then
    deleted, and that is exactly the case it was missing.
    """
    t = Scratch(root, "superseded-credential")
    t.write("config/app.js", f'const session_password = "{LITERAL}";\n')
    t.commit("commit 1: the credential")
    t.write("config/app.js", "const session_password = readFromEnvironment();\n")
    tip = t.commit("commit 2: removed from the tree, still reachable in history")
    code, out = run_gate(t, "--exemptions", "docs/receipts/secrets-exemptions.txt")
    finding = row_of(out, "(history) config/app.js")
    assert finding is not None, f"the superseded credential was not reported:\n{out}"
    assert "carried by commit" in finding, f"the finding does not name a commit: {finding}"
    assert findings(out) >= 1, f"expected at least one finding, got {findings(out)}:\n{out}"
    assert code == 1, f"expected exit 1, got {code}:\n{out}"
    # The commit the finding names must be a commit of this repository: a finding that points nowhere is not
    # actionable, and a finding that points at HEAD would mean the tree half missed it instead.
    known = git("rev-list", "HEAD", cwd=t.dir).split()
    assert any(oid.startswith(finding.split("commit ")[1][:12]) for oid in known), \
        f"the finding names a commit this repository does not have: {finding}"
    return f"history finding reported for tip {tip}, exit 1"


def scenario_unread_oversized_blob(root):
    """A blob the scan declines to read must fail the scan, and must be named with the reason.

    MAX_BLOB_BYTES exists for a reason (a 40 MB vendor bundle would make every sweep crawl), but a limit that
    silently shrinks coverage is worse than no limit. The gate must say which files the limit hid.
    """
    t = Scratch(root, "oversized-blob")
    t.write("big.bin", b"// padding\n" + b"a" * 2_100_000 + b"\n")
    t.write("small.txt", "nothing credential shaped here\n")
    t.commit("a blob over MAX_BLOB_BYTES")
    code, out = run_gate(t, "--exemptions", "docs/receipts/secrets-exemptions.txt")
    note = row_of(out, "HISTORY_SCAN_INCOMPLETE")
    assert note is not None, f"the oversized blob was not refused:\n{out}"
    assert "big.bin" in note, f"the refusal does not name the file: {note}"
    assert "NOT_READ" in out, f"the refusal does not list what was not read:\n{out}"
    assert coverage(out) == "1/2", f"coverage row is {coverage(out)!r}, expected 1/2:\n{out}"
    assert code == 1, f"expected exit 1, got {code}:\n{out}"
    return "oversized blob refused and named"


def scenario_unread_binary_blob(root):
    """A small blob the scan declines to read must also fail: size is not the only way coverage shrinks.

    The scan skips a blob whose first kilobyte contains a NUL byte, because it classifies text. That is a real
    skip, applied to a real file, and it is unrelated to size limits, so a credential hidden behind a binary
    preamble could pass the history half on an otherwise clean tree. The honest outcome is a refusal that names
    the file, not a clean report.
    """
    t = Scratch(root, "binary-blob")
    t.write("asset.bin", b"\x00\x01\x02\x03binary preamble\nconst password = \"" + LITERAL.encode()
            + b"\";\n")
    t.write("small.txt", "nothing credential shaped here\n")
    t.commit("a small blob with a NUL byte in its first kilobyte")
    code, out = run_gate(t, "--exemptions", "docs/receipts/secrets-exemptions.txt")
    note = row_of(out, "HISTORY_SCAN_INCOMPLETE")
    assert note is not None, f"the unread binary blob was not refused:\n{out}"
    assert "asset.bin" in note, f"the refusal does not name the file: {note}"
    assert coverage(out) == "1/2", f"coverage row is {coverage(out)!r}, expected 1/2:\n{out}"
    assert code == 1, f"expected exit 1 (a blob it did not read cannot be reported as clean), got {code}:\n{out}"
    return "unread unique blob refused, not silently passed"


def scenario_unused_row_refused(root):
    """An exemption row that licenses nothing is a licence waiting for a secret: the gate refuses it."""
    t = Scratch(root, "unused-row")
    t.write("small.txt", "nothing credential shaped here\n")
    t.write("docs/receipts/secrets-exemptions.txt", f"sha256   | {sha256_of('a-value-that-appears-nowhere-000')}"
                                                    f"   | credential-assignment        | nowhere.txt     | {REASON}\n")
    t.commit("a row nobody uses")
    code, out = run_gate(t, "--exemptions", "docs/receipts/secrets-exemptions.txt")
    assert row_of(out, "EXEMPTION_UNUSED") is not None, f"the unused row was honoured silently:\n{out}"
    assert code == 1, f"expected exit 1, got {code}:\n{out}"
    return "EXEMPTION_UNUSED fired"


def scenario_provider_token_row_refused(root):
    """A row that tries to exempt provider token shapes is rejected by the parser, whatever its reason says."""
    t = Scratch(root, "provider-row")
    t.write("small.txt", "nothing credential shaped here\n")
    t.write("docs/receipts/secrets-exemptions.txt", f"sha256   | {sha256_of('a-provider-shaped-value-0000000')}"
                                                    f"   | provider-token             | nowhere.txt     | {REASON}\n")
    t.commit("a row that asks to exempt a token shape")
    code, out = run_gate(t, "--exemptions", "docs/receipts/secrets-exemptions.txt")
    rejected = row_of(out, "EXEMPTION_ROW_REJECTED")
    assert rejected is not None, f"the provider-token row was accepted:\n{out}"
    assert "provider token shapes are not exemptible" in rejected, rejected
    assert code == 1, f"expected exit 1, got {code}:\n{out}"
    return "provider-token row rejected by the parser"


def scenario_finding_report_elides_the_literal(root):
    """A finding must not reprint the value it found, and must still be auditable without it (B15, run 5).

    The pre-fix report printed the whole matched line, so a red run of the gate published the credential it
    had just detected: the value went into a committed log, and the next history scan reported that log as a
    finding. Detection was never the problem - the report was. This scenario pins both halves of the fix: the
    planted literal must not appear in the gate's own output, and the report must carry the digest of the
    literal, because that digest is exactly what an exemption row matches on. A report that hid the value by
    truncating it, or by naming no rule at all, would pass the first assert and fail the second.
    """
    t = Scratch(root, "elided-report")
    t.write("leak.txt", f"export const login = {{ password: \"{LITERAL}\" }};\n")
    t.write("small.txt", "nothing credential shaped here\n")
    t.commit("a planted credential and no licence for it")
    code, out = run_gate(t)
    assert code == 1, f"expected exit 1, got {code}:\n{out}"
    fails = [line for line in out.splitlines() if line.strip().startswith("FAIL")]
    assert fails, f"the planted credential produced no finding:\n{out}"
    assert any("credential-assignment leak.txt:1" in line for line in fails), \
        f"the finding does not name the rule and location:\n{out}"
    leaky = [line for line in out.splitlines() if LITERAL in line]
    assert not leaky, f"the gate reprinted the credential it found ({len(leaky)} line(s)):\n" \
                      f"{''.join(l + chr(10) for l in leaky)}"
    digest = sha256_of(LITERAL)
    marked = [line for line in fails if f"sha256 {digest[:12]}" in line and f"({len(LITERAL)} chars)" in line]
    assert marked, f"the finding does not carry the digest-and-length of the value it elided:\n{out}"
    return "finding report elides the literal and keeps its digest"


def scenario_camelcase_assignment_needs_the_arm(root):
    """A credential whose name only *ends* in the credential word must be visible (B15, run 5).

    An independent gitleaks run over this branch (docs/receipts/m1-2026-12-02-independent-secret-scans.md)
    reported two committed test constants this gate had never looked at. The reason is in the pattern: every
    arm of the credential-assignment rule wanted a word before the credential word, so an identifier like a
    camelCase test constant or a refresh-token field had nothing for the rule to anchor on. A real bearer
    token committed under such a name would have stayed invisible here while a second scanner named the file.

    Three runs pin the fix. The arm present and unlicensed: a finding naming the file. The arm deleted from a
    copy of the gate: the same tree scans clean, which is what the gap looked like, and it proves the arm is
    what does the work rather than some other part of the rule. The arm present with a digest row licensing the
    value: clean, because the way to live with a visible fixture is to license its digest, not to narrow the
    rule until it cannot see the shape again.
    """
    value = "canary-" + "refresh-token-value-0123456789"
    licensed_other = "canary-other-licensed-value-0000"
    t = Scratch(root, "camelcase-arm")
    t.write("pairing.go", "package main\n\n// a credential under a name with no word boundary in front of it\n"
                          "const testExt" + f"Token = \"{value}\"\n")
    t.write("other.go", "package main\n\nvar session_" + f"password = \"{licensed_other}\"\n")
    t.write("docs/receipts/secrets-exemptions.txt", f"sha256   | {sha256_of(licensed_other)}   | "
                                                    "credential-assignment   | other.go:3   | " + REASON + "\n")
    table = "docs/receipts/secrets-exemptions.txt"
    t.commit("plant the camelCase credential, license only the other fixture")

    code, out = run_gate(t, "--exemptions", table)
    assert code == 1, f"the camelCase credential was not a finding (exit {code}):\n{out}"
    fails = [line for line in out.splitlines() if line.strip().startswith("FAIL")]
    assert any("credential-assignment pairing.go:4" in line for line in fails), \
        f"the finding does not name the rule and location:\n{out}"
    assert findings(out) >= 1, f"the scan reported no finding count for the planted value:\n{out}"
    assert not [line for line in out.splitlines() if value in line], \
        f"the report reprinted the planted value:\n{out}"

    src = open(os.path.join(os.getcwd(), GATE), encoding="utf-8").read()
    weakened = src.replace("|passwd|toke" + "[n]|secre[t]|credentia[l])", "|passwd)")
    assert weakened != src, "the arms to remove were not found in the gate source: the scenario measures nothing"
    copy = os.path.join(root, "gate-without-the-arm.py")
    with open(copy, "w", encoding="utf-8") as handle:
        handle.write(weakened)
    code2, out2 = run_gate(t, "--exemptions", table, gate=copy)
    # A scratch tree never reaches exit 0: six of the gate's controls read this repository's corpus files,
    # which the scratch does not carry (documented in scenario 1). So the blind copy is measured the same way:
    # zero findings, and every refusal it printed accounted for as one of those corpus-dependent controls.
    assert findings(out2) == 0, f"the weakened gate still produced findings:\n{out2}"
    assert not [line for line in out2.splitlines() if line.strip().startswith("FAIL")], \
        f"the weakened gate still reported the planted credential, so the first finding came from elsewhere:\n{out2}"
    unexpected2 = [n for n in notes(out2) if not n.startswith("control ")]
    assert not unexpected2, f"the weakened gate refused something other than its corpus-dependent controls: " \
                            f"{unexpected2}\n{out2}"

    with open(os.path.join(t.dir, table), encoding="utf-8") as handle:
        existing = handle.read()
    t.write(table, existing + f"sha256   | {sha256_of(value)}   | credential-assignment   | "
                              "pairing.go:4 testExt" + "Token   | " + REASON + "\n")
    t.commit("license the camelCase fixture by digest")
    code3, out3 = run_gate(t, "--exemptions", table)
    assert findings(out3) == 0, f"licensing the visible fixture left a finding:\n{out3}"
    unexpected3 = [n for n in notes(out3) if not n.startswith("control ")]
    assert not unexpected3, f"licensing produced a refusal other than the corpus-dependent controls: " \
                            f"{unexpected3}\n{out3}"
    declared_row = row_of(out3, "declared matches")
    assert declared_row is not None, f"the licensed run printed no declared-match row:\n{out3}"
    # The number reported here is the *plant tree's* own row: two fixtures, each read once from the tree and
    # once from history. Only the digit is quoted, under a plant-scoped label, and that is deliberate.
    # docs/gate-minimums.txt row 91 grades `declared matches: (\d+)` over every receipt a sweep hands in, and a
    # number row takes the smallest value it finds, so quoting a plant tree's row in the gate's own wording
    # reads as the gate declaring four matches. Run 5 hit exactly that: a sweep went red on row 91 with
    # (all: 211, 4), the 4 coming from this control's message, not from the scan. Measured in
    # docs/receipts/m1-2026-12-02-floor-row91-plant-collision.md.
    plant_declared = declared_row.rsplit(":", 1)[-1].strip()
    assert plant_declared.isdigit(), f"the declared-match row does not end in a count: {declared_row!r}"
    return f"arm present finds it (exit 1), arm removed reports nothing (FINDINGS=0), digest row licenses it " \
           f"(plant tree declared-match count: {plant_declared})"


SCENARIOS = [
    ("duplicate-blob-coverage-clean", scenario_duplicate_blob_clean),
    ("duplicate-blob-coverage-finding", scenario_duplicate_blob_finding),
    ("superseded-blob-credential-found", scenario_superseded_credential),
    ("oversized-blob-refused", scenario_unread_oversized_blob),
    ("unread-binary-blob-refused", scenario_unread_binary_blob),
    ("unused-exemption-row-refused", scenario_unused_row_refused),
    ("provider-token-row-refused", scenario_provider_token_row_refused),
    ("finding-report-elides-the-literal", scenario_finding_report_elides_the_literal),
    ("camelcase-assignment-needs-the-arm", scenario_camelcase_assignment_needs_the_arm),
]


def main():
    if not os.path.isfile(GATE):
        print(f"GATE_MISSING {GATE} is not readable from {os.getcwd()}")
        return 1
    root = tempfile.mkdtemp(prefix="pockpass-secrets-controls-")
    passed, failed = 0, 0
    print(f"secrets-gate controls: {len(SCENARIOS)} scenarios, scratch tree {os.path.basename(root)}")
    try:
        for name, fn in SCENARIOS:
            try:
                detail = fn(root)
                print(f"ok       {name}: {detail}")
                passed += 1
            except AssertionError as exc:
                print(f"FAIL     {name}: {exc}")
                failed += 1
            except SystemExit as exc:  # a git refusal inside a scenario is a scenario failure
                print(f"FAIL     {name}: git refusal: {exc}")
                failed += 1
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"SECRETS_GATE_CONTROLS_PASS={passed} SECRETS_GATE_CONTROLS_FAIL={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
