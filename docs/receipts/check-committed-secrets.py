#!/usr/bin/env python3
"""Scan what this repository has committed for credential material, and prove the scanner runs.

    check-committed-secrets.py [--no-history] [--min-files N] [--min-blobs N] [--min-corpus N]
                               [--exemptions PATH] [--list-exemptions]

Three questions, and the script answers all three:

  1. Is there credential material in the committed tree, or anywhere in the committed history?
     A private key outside the test-vector corpus, a provider token, a password assignment with a
     literal value. The tree alone is not enough: run 3 found a username blob that no worktree
     contained, so this reads every blob reachable from the current branch unless --no-history.
  2. Is a match test material or a leak? Only one thing can answer that, and it is a file:
     docs/receipts/secrets-exemptions.txt. Each row names a literal (by sha256, or exactly), or a
     path scope, the rules it applies to, where it comes from, and one line of reason. Nothing is
     exempt because a directory happens to be called `vectors`: a literal the exemptions file does
     not license is a finding even inside the corpus, and provider token shapes have no exemption
     mechanism at all - a row that tries to exempt one is a refusal, not an exemption.
     The corpus is still read (docs/vectors/*.json), but as the *other* side of a cross-check: a
     credential value the corpus declares and the exemptions file does not license is a refusal, so
     the two independent records of "this value is test material" have to agree before a match is
     forgiven. That is the drift this file exists to catch.
  3. Did the scan actually read anything? A scanner given an empty file list prints a clean report,
     so the counts it read are printed, and --min-files/--min-blobs/--min-corpus turn a too-small
     read into a failure rather than a quiet PASS.

Exit code: 0 only if the controls all passed, the exemptions file parsed and was used, the read was
big enough, and there were no findings.

Self-reference: the rule patterns are built so that this file's own source does not match them, the
same way docs/receipts/check-no-machine-paths.py assembles its patterns. Receipts that quote a planted
shape name the rule and elide the value, so committed evidence about a scanner never re-triggers it.
Values are exempted by sha256 rather than by literal where possible, so the exemptions file does not
republish a fixture that the corpus already publishes.
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

# ---------------------------------------------------------------- rules

# D38: an exemption row is committed evidence, so a row may not resolve one machine's home directory - a
# licence nobody else can read is a licence nobody can audit. Assembled in pieces, the way the credential rules
# are, so this file does not match its own check.
MACHINE_PATH_IN_ROW = re.compile("/" + "home" + "/([A-Za-z0-9_.-]+)/|" + "/" + "Users" + "/([A-Za-z0-9_.-]+)/")

# A rule is (name, regex, scope, value_group).  scope "any" means the shape is never acceptable here.
# scope "vector-allowed" means the shape needs an exemption row naming this path scope, and is a
# finding without one.  scope "config-files" means the shape is only searched inside the configuration
# files CONFIG_PATHS names: a rule scoped by *file kind* rather than by directory, so that a shape which
# is noise in prose but decisive in a .env file is checked where it matters.  A path exemption row can
# never widen or narrow a scope - only a value row can forgive a match - so scoping is not an exemption.
# value_group names the capture group holding the literal value, which is what the literal exemptions in
# docs/receipts/secrets-exemptions.txt are compared against.
PEM_KEY = r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
# Written in pieces: this source file therefore contains no string matching PEM_KEY, so a scan that
# reads its own source cannot report itself.
PEM_KEY = PEM_KEY.replace("PRIVATE", "PRI" + "VATE")

# The files where an unquoted `token=value` *is* configuration: an environment file, a Compose file, a
# Java properties file, an INI or TOML file, or a shell script that assigns one.  A shell script belongs
# here because that is how a token is handed to a program, and it is where three such literals already sit
# in this repository (docs/receipts/run-doc-gates.sh 263-272, docs/smoke/run-smoke.sh:19).  Measured at the
# commit this rule was added: 35 tracked files match, plus every historical version of them.
# `.env` and `.env.local` themselves are gitignored (.gitignore 12-13), so the rule guards the case where
# such a file is committed on purpose or by accident, which is what the history scan reads.
CONFIG_PATHS = re.compile(
    r"(^|/)(\.env[\w.-]*|[\w.-]+\.env|[\w.-]*compose[\w.-]*\.(?:ya?ml)|[\w.-]+\.properties"
    r"|[\w.-]+\.ini|[\w.-]+\.toml|[\w.-]+\.(?:sh|bash|zsh))$"
)

RULES = [
    ("private-key-block", re.compile(PEM_KEY), "vector-allowed", None),
    # Provider token shapes. Each alternation arm is assembled from fragments for the same reason the
    # PEM marker is: the scanner must not find its own documentation.
    (
        "provider-token",
        re.compile(
            r"\b" + "gh" + r"p_[A-Za-z0-9]{36}\b"
            + r"|\b" + "gh" + r"(?:o|s|u)_[A-Za-z0-9]{36}\b"
            + r"|\bgithub" + r"_pat_[A-Za-z0-9]{36,}\b"
            + r"|\bxox" + r"[baprs]-[0-9A-Za-z-]{10,}\b"
            + r"|\b" + "AK" + r"IA[0-9A-Z]{16}\b"
            + r"|\bASIA" + r"[0-9A-Z]{16}\b"
            + r"|\btskey" + r"-[a-z]+-[A-Za-z0-9]{12,}\b"
            + r"|\bAIza" + r"[0-9A-Za-z_-]{35}\b"
            + r"|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
        ),
        "any",
        None,
    ),
    (
        "credential-assignment",
        re.compile(
            # No leading word boundary on the credential word, and a bracketed final letter: an environment
            # variable named DATABASE_PASSWORD is exactly the shape this rule exists for (a leading \b would
            # skip it), and the bracket keeps this file's own prose from matching the rule it defines.
            # Run 5 (B15): before this change the arms were compound only - access[_-]token, auth[_-]token,
            # secret[_-]key, client[_-]secret, session[_-]secret - so an identifier that merely *ends* in
            # the credential word was invisible: `extToken: "..."`, `testExtToken = "..."`, a JSON field
            # named secret or shared_secret, a camelCase exporterSecret. An extension test fixture at
            # extension/test/protocol.test.mjs:404 and :612, and the relay test fixture at
            # relay/relay_test.go:32, sat in the tree with this gate reporting FINDINGS=0; the independent
            # gitleaks run (docs/receipts/m1-2026-12-02-independent-secret-scans.md) flagged the
            # protocol.test.mjs pair on its own, which is what made the gap concrete. Every arm is now a
            # bare suffix - toke[n], secre[t], credentia[l] - and the fixtures and published RFC 9180
            # vector fields that became visible are licensed by digest row in
            # docs/receipts/secrets-exemptions.txt rather than left unseen. Scenario 9 of
            # docs/receipts/test-committed-secrets-gate.py, and the two canary cases in
            # docs/receipts/run-canary-gates.sh, prove the arms are load-bearing: with them removed the
            # same planted value produces FINDINGS=0.
            r"(?i)(?:api[ _-]?key|apikey|access[ _-]?token|auth[ _-]?token|secret[ _-]?key"
            r"|client[ _-]?secret|session[ _-]?secret|passwor[d]|passwd|toke[n]|secre[t]|credentia[l])[\"']?"
            # `[:=]{1,2}` so a Go `session_password := "..."` is matched too, and the optional closing
            # quote so a JSON or YAML key is matched: `"password": "..."` is the shape a committed
            # fixture file uses, and the first version of this rule missed it. The planted JSON control
            # in docs/receipts/task9-32-secrets-negative-controls.log is the row that proved it.
            r"\s*[:=]{1,2}\s*[\"']([^\"'\s]{12,})[\"']"
        ),
        "any",
        1,
    ),
    (
        "config-credential-assignment",
        re.compile(
            # Run 5 (B15): the assignment rule above requires a quote around the value, and gitleaks
            # does not - which is why its generic-api-key rule reported `exporter_secret=<64 hex>` in
            # five Kotlin gate logs (docs/receipts/m1-2026-12-02-independent-secret-scans.log 38-53)
            # while this gate reported nothing.  An unquoted `token=value` in an environment file or a shell
            # script is the single most common way a real credential gets committed, so the shape needs a
            # rule.  It is scoped to CONFIG_PATHS, and that scope is a measurement, not a preference: the
            # same pattern over all 494 tracked files reports 137 matches over 70 distinct values, and 132
            # of them are sentences or references - `shared_secret = ComputeDH(dh, kem_context)` in the RFC
            # text, `val credential = base64(...)` in Kotlin, `exporterSecret: this._exporterSecret` in
            # vendored JS, an `"X-Ext-Token": <identifier>` entry in a Go test, "carries no credential: none
            # observed" in a receipt log.  Licensing 67 of those would turn the licence table into a
            # transcript of the tree.  Inside CONFIG_PATHS the same pattern reports 5 matches over 3
            # distinct values, and all three are test material the table now names by digest and reason.
            # `${VAR}` interpolation and a `<placeholder>` cannot match: `$`, `{`, `<` and `?` are outside
            # the value class.  Two limitations follow, recorded rather than hidden: a token made of
            # characters outside that class (`!`, `#`, a space) is not matched, and the same unquoted shape
            # in a file that is not configuration is prose to this rule.  Both halves are held by canary
            # cases in docs/receipts/run-canary-gates.sh, so widening or narrowing the scope silently is
            # something the suite refuses.
            r"(?i)(?:api[ _-]?key|apikey|access[ _-]?token|auth[ _-]?token|secret[ _-]?key"
            r"|client[ _-]?secret|session[ _-]?secret|passwor[d]|passwd|toke[n]|secre[t]|credentia[l])"
            r"[\"']?\s*[:=]{1,2}\s*([A-Za-z0-9+/_=.-]{12,})"
        ),
        "config-files",
        1,
    ),
    (
        "long-hex-secret",
        re.compile(
            r"(?i)\b(?:seed|salt|secre[t]|toke[n]|nonce_key|master_key)\s*[:=]\s*[\"']?([0-9a-f]{48,})[\"']?"
        ),
        "vector-allowed",
        1,
    ),
]

RULE_BY_NAME = {name: (pattern, scope, value_group) for name, pattern, scope, value_group in RULES}
VALUE_RULES = sorted(name for name, _p, _s, vg in RULES if vg is not None)
PATH_RULES = sorted(name for name, _p, scope, _vg in RULES if scope == "vector-allowed")

# The corpus is read for the cross-check, not as an exemption source.
CORPUS_FILES = [
    "docs/vectors/vectors.json",
    "docs/vectors/cross-impl.json",
    "docs/vectors/cross-impl-bc.json",
    "docs/vectors/origins.json",
]
CORPUS_KEY = re.compile(r"(?i)(?:user|passwor[d]|credential|secre[t]|toke[n]|private_key|psk|share)")
EXEMPTIONS_FILE = "docs/receipts/secrets-exemptions.txt"
MAX_BLOB_BYTES = 2_000_000
MIN_REASON_CHARS = 24
# A reason a rendering control can use: the parser demands >= MIN_REASON_CHARS characters on every row.
RENDER_REASON = "the rendering control needs a reason of at least the minimum length"

CORPUS_VALUES = set()
# rule -> set of exact literals, rule -> set of sha256 hex digests, and the path rows.
EXEMPT_LITERALS = {}
EXEMPT_HASHES = {}
EXEMPT_PATHS = []
# Bookkeeping for the "an exemption nobody used is a licence waiting for a secret" check.
PATH_SUPPRESSIONS = {}
USED_VALUE_ROWS = set()


def sha256_of(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def git_show(path):
    proc = subprocess.run(["git", "show", f"HEAD:{path}"], capture_output=True, text=True, errors="replace")
    return None if proc.returncode != 0 else proc.stdout


def git_index_show(path):
    """The staged content of a tracked file, for the window between `git add` and `git commit`.

    `git ls-files` lists the index, so a file that is staged but not yet committed is tracked and must
    still be scanned: a gate that only reads HEAD is blind during exactly the window when a secret is
    about to enter the history. Reading `:path` costs one extra git call for such a file, and the scan
    says which files it read this way rather than letting the two sources look the same.
    """
    proc = subprocess.run(["git", "show", f":{path}"], capture_output=True, text=True, errors="replace")
    return None if proc.returncode != 0 else proc.stdout


def load_corpus_values():
    """Read the credential-shaped literals out of the committed corpus files.

    Only values that sit under a credential-shaped key count: `"password": "..."` declares a fixture,
    a base64 ciphertext that happens to be long does not. These are the corpus's own claim about what
    is test material; the exemptions file is the second, independent claim, and both must say so.
    """
    read = 0
    for path in CORPUS_FILES:
        text = git_show(path)
        if text is None:
            continue
        read += 1
        try:
            json.loads(text)
        except ValueError:
            # Not JSON: scan it as text with the same key-then-value rule.
            for m in re.finditer(CORPUS_KEY.pattern + r"\"\s*[:=]\s*([A-Za-z0-9+/!@#$%^&*()_=.\-]{8,})", text):
                CORPUS_VALUES.add(m.group(1))
            continue
        for m in re.finditer(r'"([^"]{2,40})"\s*:\s*"([^"]{8,})"', text):
            if CORPUS_KEY.fullmatch(m.group(1)):
                CORPUS_VALUES.add(m.group(2))
    return read


# ---------------------------------------------------------------- exemptions

def parse_exemption(row, origin, rules_by_name=None):
    """Parse one pipe-separated row: kind|match|rules|source|reason.

    Returns (entry, None) or (None, reason).  Every refusal names the row and why it cannot be honoured,
    because the failure mode this file exists to prevent is an exemption that quietly stops working.
    kinds:
      sha256  match is the 64-hex sha256 of the exempted literal value (preferred: the file does not
              republish a fixture the corpus already publishes)
      value   match is the exact literal
      path    match is a regex over the file path, exempting scope-"vector-allowed" rules under it
    """
    rules_by_name = rules_by_name or RULE_BY_NAME
    parts = row.split("|")
    if len(parts) != 5:
        return None, f"expected 5 pipe-separated fields, got {len(parts)}"
    # D38: this table is committed evidence. A row whose match or source resolves one machine's home
    # directory makes the licence unreadable on every other machine - and an exemption nobody can read is
    # an exemption nobody can audit. Repository-relative paths only. docs/receipts/check-no-machine-paths.py
    # catches the same shape in the committed text; catching it here too means the gate that depends on the
    # row is the one that refuses it, rather than a later sweep.
    machine = MACHINE_PATH_IN_ROW.search(row)
    if machine is not None:
        return None, ("row names a machine path (%s): an exemption may only name repository-relative paths, "
                      "so that the licence is readable on the machine auditing it (D38)" % machine.group(0))
    kind, match, rules_field, source, reason = (p.strip() for p in parts)
    if kind not in ("sha256", "value", "path"):
        return None, f"kind {kind!r} is not sha256, value or path"
    if not match:
        return None, "no match field"
    if len(reason) < MIN_REASON_CHARS:
        return None, f"reason is {len(reason)} characters, at least {MIN_REASON_CHARS} required (an exemption without a stated reason is not auditable)"
    if not source:
        return None, "no source field: where does this test material come from?"
    rule_names = [r.strip() for r in rules_field.split(",") if r.strip()]
    if not rule_names:
        return None, "no rules named: an exemption has to say which rule it applies to"
    for name in rule_names:
        if name not in rules_by_name:
            return None, f"rule {name!r} is not one of {', '.join(sorted(rules_by_name))}"
        if name == "provider-token":
            return None, "provider token shapes are not exemptible: a token is never test material"
    if kind in ("sha256", "value"):
        if kind == "sha256" and not re.fullmatch(r"[0-9a-f]{64}", match):
            return None, "kind sha256 needs 64 lowercase hex characters"
        for name in rule_names:
            if rules_by_name[name][2] is None:
                return None, f"rule {name!r} matches a shape, not a literal value: it can only be exempted by a path row"
        return {"kind": kind, "match": match, "rules": rule_names, "source": source, "reason": reason}, None
    for name in rule_names:
        if rules_by_name[name][1] != "vector-allowed":
            return None, f"rule {name!r} is never acceptable anywhere, so no path makes it acceptable"
    try:
        pattern = re.compile(match)
    except re.error as exc:
        return None, f"path pattern does not compile: {exc}"
    return {"kind": "path", "pattern": pattern, "rules": rule_names, "source": source, "reason": reason}, None


def load_exemptions(path):
    """Load the exemption table.  Returns (rows, refusals).

    Returns (rows, refusals, rejected_rows). `refusals` is everything that makes the loaded licence something
    other than the table HEAD carries: a row the parser could not honour, and the disclosure that the rows being
    honoured came from the index or the working tree rather than from a commit. Both belong in the same list
    because both have the same consequence in main(): the scan prints the reason and exits 1. They are *counted*
    separately, because `exemption rows loaded: 6/7` is a claim about rows, and a disclosure is not a row - a
    licence read from the wrong place would otherwise look like a licence with a broken line in it. Dropping the
    disclosure was a defect of this function until Phase C: the note was built into a local `notes` list and then
    discarded by the return, so a licence nobody had committed was honoured silently, which is the exact failure
    mode the disclosure was written for (docs/receipts/task9-52-secrets-table-controls.log, and the
    secrets-gate-refuses-a-deleted-table and prefix-shape canaries in docs/receipts/run-canary-gates.sh 5b).
    """
    text = git_show(path)
    source_kind = "COMMITTED"
    if text is None:
        text = git_index_show(path)
        source_kind = "STAGED"
    if text is None:
        # The gate reads the tracked tree, but the table is what a person edits to keep a fixture working,
        # so a table that exists only on disk is honoured - and said so. Silently refusing to read it would
        # look identical to a table that exempts nothing.
        try:
            text = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
            source_kind = "WORKING_TREE"
        except OSError:
            return [], [f"EXEMPTIONS_MISSING {path}: every exemption is a row in that file, so an absent file means nothing is exempt"], 0
    refusals = []
    if source_kind != "COMMITTED":
        # The refusal name is a stable token (a canary matches on it) and the parenthetical is the plain-language
        # version of the same fact. An earlier shape built the token from a prose string, which produced
        # EXEMPTIONS_FROM_WORKING-TREE_CONTENT_(NOT_COMMITTED_YET): readable, but nothing downstream could name it.
        plain = "staged content, not committed" if source_kind == "STAGED" else "working-tree content, not committed yet"
        refusals.append(f"EXEMPTIONS_FROM_{source_kind} {path}: the rows being honoured are {plain}")
    rows, errors = [], []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entry, err = parse_exemption(line, f"{path}:{lineno}")
        if err is None:
            entry["origin"] = f"{path}:{lineno}"
            rows.append(entry)
        else:
            errors.append(f"EXEMPTION_ROW_REJECTED {path}:{lineno}: {err}")
    return rows, refusals + errors, len(errors)


def install_exemptions(rows):
    """Populate the lookup tables used by classify()."""
    for name in VALUE_RULES:
        EXEMPT_LITERALS.setdefault(name, set())
        EXEMPT_HASHES.setdefault(name, set())
    for entry in rows:
        if entry["kind"] == "path":
            EXEMPT_PATHS.append(entry)
        else:
            for name in entry["rules"]:
                if entry["kind"] == "value":
                    EXEMPT_LITERALS[name].add(entry["match"])
                else:
                    EXEMPT_HASHES[name].add(entry["match"])


def exemption_of(rule, literal):
    """Return the row that licenses this literal for this rule, or None."""
    if literal in EXEMPT_LITERALS.get(rule, ()):
        for entry in EXEMPTIONS:
            if entry["kind"] == "value" and entry["match"] == literal and rule in entry["rules"]:
                return entry
        return {"origin": "in-memory control exemption", "kind": "value", "source": "run_controls()", "reason": "control"}
    digest = sha256_of(literal)
    if digest in EXEMPT_HASHES.get(rule, ()):
        for entry in EXEMPTIONS:
            if entry["kind"] == "sha256" and entry["match"] == digest and rule in entry["rules"]:
                return entry
        return {"origin": "in-memory control exemption", "kind": "sha256", "source": "run_controls()", "reason": "control"}
    return None


def path_exemption_of(rule, name):
    for entry in EXEMPT_PATHS:
        if rule in entry["rules"] and entry["pattern"].search(name):
            return entry
    return None


EXEMPTIONS = []


def classify(name, text):
    """Yield (kind, rule, lineno, snippet) for each match in one blob or file.

    kind is "finding" or "declared".  A declared match is a literal the exemptions file licenses.
    """
    # The history scan prefixes a blob's name with "(history) " so a report line says where the match came
    # from.  A path exemption must be searched against the path itself, not against that decorated name:
    # an anchored row like ^docs/receipts/rfc9180/ matches nothing once the prefix is glued on, which is how
    # the 8 long-hex-secret matches in the RFC 9180 document reappeared as findings in the history half of
    # the scan while the tree half was clean.
    path = name[len("(history) "):] if name.startswith("(history) ") else name
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule, pattern, scope, value_group in RULES:
            if scope == "config-files" and not CONFIG_PATHS.search(path):
                # A file-kind scope: the shape is searched where an unquoted value is configuration, and
                # nowhere else.  Nothing in this function can widen it - a value row forgives a match, it
                # does not extend a scope - and a path row naming this rule is refused by parse_exemption.
                continue
            if len(line) > 400 and rule != "provider-token":
                # A base64 or minified wall is not reviewable evidence for an assignment-shaped rule.
                # Token shapes are still searched inside long lines: a token does not care how long the
                # line around it is.
                continue
            m = pattern.search(line)
            if not m:
                continue
            kind = "finding"
            note = None
            if value_group is not None:
                entry = exemption_of(rule, m.group(value_group))
                if entry is not None:
                    kind = "declared"
                    USED_VALUE_ROWS.add(entry["origin"])
                    note = f"exempted by {entry['origin']} ({entry['kind']}, source {entry['source']})"
            if kind == "finding" and scope == "vector-allowed":
                entry = path_exemption_of(rule, path)
                if entry is not None:
                    kind = "clean-path"
                    PATH_SUPPRESSIONS[entry["origin"]] = PATH_SUPPRESSIONS.get(entry["origin"], 0) + 1
                    continue
            if kind == "finding" and value_group is not None and m.group(value_group) in CORPUS_VALUES:
                # The corpus says this is test material and the exemptions file does not. That is the
                # drift this gate exists to catch, so it is reported with the value hidden.
                note = f"corpus declares it but no exemption row licenses it (sha256 {sha256_of(m.group(value_group))[:12]})"
            if kind == "declared":
                # The value is elided even though the corpus publishes it: a receipt that reprints a
                # fixture ends up matching the rule it was written to document, which is how
                # docs/receipts/task9-31-secrets.log and task9-34-secrets-postcommit.log each carry
                # credential-assignment matches of their own. A digest and a length are enough to audit
                # a declared match.
                literal = m.group(value_group)
                yield "declared", rule, lineno, (
                    f"value elided sha256 {sha256_of(literal)[:12]} ({len(literal)} chars) {note}"
                )
                continue
            if kind == "finding":
                snippet = line.strip()
                if value_group is not None and m.group(value_group):
                    # Run 5 (B15 disclosure fix): a finding must not reprint the value it found. The
                    # declared branch above already elides, and the reason it elides is written two lines
                    # above that branch - "a receipt that reprints a fixture ends up matching the rule it
                    # was written to document". The same mechanism bites a *finding*: the pre-fix report of
                    # docs/receipts/m1-2026-12-02-secrets-controls-oldgate.log quoted the planted fixture
                    # literal in full, that log was committed as evidence, and the next scan of that
                    # history reported six findings whose offending line was the gate's own output. A red
                    # run of this gate was therefore self-perpetuating: commit the report, and the report
                    # becomes the finding. Detection is untouched - rule, path, line number, blob and
                    # commit are all still reported, and the exemption machinery matches on the digest of
                    # the value, so a redacted line is still auditable. What changes is that the report is
                    # safe to commit.
                    literal = m.group(value_group)
                    snippet = snippet.replace(
                        literal, f"[value elided sha256 {sha256_of(literal)[:12]} ({len(literal)} chars)]")
                if len(snippet) > 110:
                    snippet = snippet[:110] + "..."
                if note:
                    snippet = f"{snippet}  [{note}]"
                yield "finding", rule, lineno, snippet


# ---------------------------------------------------------------- historical blobs

def tracked_files():
    return [p for p in git("ls-files", "-z").split("\0") if p]


def git(*args):
    proc = subprocess.run(["git", *args], capture_output=True, text=True, errors="replace")
    if proc.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def historical_blobs():
    """Every distinct blob reachable from HEAD, as (oid, name, body), plus what was not read.

    B16: the scan is keyed by blob id. The name key this function used to build credited one path
    per object and then let the caller skip every entry whose name had already been seen, and the two
    shapes that could not be told apart are both secrets cases:
      one blob published under several paths - the vendored HPKE interface stubs are 11-byte files
      with identical content - so 16 tracked files were called uncovered although their bytes had
      been read, a false red that trains a reader to distrust the row; and
      one path with several blob versions, where the first name sighting is the newest version and
      every older version goes unclassified, so a credential committed early and deleted later leaves
      no trace at all - a false green, which is the failure this half of the scan exists to catch.
    Keying by oid reads each version once, and coverage is computed against the same ids. Blobs the
    scan declines to read (over MAX_BLOB_BYTES, or a NUL in the first 4 KB) are returned as a second
    list with the reason, so a skip is stated rather than inferred from an absence.
    """
    objs = git("rev-list", "--objects", "HEAD")
    oids = [line.split(" ", 1)[0] for line in objs.splitlines() if line.strip()]
    names = {}
    for line in objs.splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[0] not in names:
            names[parts[0]] = parts[1]

    # Types are resolved first, with --batch-check, because --batch prints a commit's or tree's own
    # content after its header and that content is not a header. Feeding only blob oids to --batch is
    # what makes the header/body walk below safe.
    check = subprocess.run(
        ["git", "cat-file", "--batch-check"],
        input="\n".join(oids).encode(),
        capture_output=True,
    ).stdout.decode("utf-8", "replace").splitlines()
    blob_ids = [line.split(" ")[0] for line in check if len(line.split(" ")) >= 2 and line.split(" ")[1] == "blob"]

    raw = subprocess.run(
        ["git", "cat-file", "--batch"],
        input="\n".join(blob_ids).encode(),
        capture_output=True,
    ).stdout
    blobs, skipped = [], []
    i = 0
    while i < len(raw):
        nl = raw.index(b"\n", i)
        header = raw[i:nl].decode("utf-8", "replace").split(" ")
        oid, otype = header[0], header[1]
        if otype == "blob":
            size = int(header[2])
            body = raw[nl + 1 : nl + 1 + size]
            i = nl + 1 + size + 1
            if size <= MAX_BLOB_BYTES and b"\0" not in body[:4096]:
                blobs.append((oid, names.get(oid, oid), body.decode("utf-8", "replace")))
            else:
                why = ("not read: %d bytes, over the %d byte limit" % (size, MAX_BLOB_BYTES)) if size > MAX_BLOB_BYTES \
                    else "not read: NUL byte in the first 4 KB"
                skipped.append((oid, names.get(oid, oid), why))
        else:
            i = nl + 1
    return blobs, skipped


def commit_of(oid):
    """Name a commit that carries this blob, so a historical finding can be acted on (B16).

    `git log --find-object` answers "which commit introduced or removed this object", which is the
    question a reader of a historical finding has: the file name alone is not enough when the version
    that matched no longer exists in the tree. Called only for findings, never for every blob.
    """
    out = git("log", "--find-object=" + oid, "--format=%H", "-n1", "HEAD").strip()
    return out.splitlines()[0][:12] if out else "unknown"


def tree_oids():
    """Map every path in HEAD's tree to the blob id it holds: the coverage claim is about commits."""
    out = {}
    for line in git("ls-tree", "-r", "HEAD").splitlines():
        meta, _, path = line.partition("\t")
        fields = meta.split()
        if len(fields) >= 3 and fields[1] == "blob":
            out[path] = fields[2]
    return out


# ---------------------------------------------------------------- controls

# Every invocation plants its own shapes and requires the scan to behave: credential shapes must be
# reported, corpus-scoped shapes must be exempt under an exempted path and reported outside it,
# licensed literals must be recognised as declared, and the near-miss shapes must stay clean. Without
# this block a broken regular expression is indistinguishable from a clean repository, and without the
# parser controls an exemptions file that silently fails to load is indistinguishable from a scanner
# that never exempts anything.
CLEAN_PATH = "notes/scratch.txt"
CORPUS_PATH = "docs/vectors/scratch.json"

CONTROLS = [
    # (label, path, text, expectation) - expectation "finding", "clean", or "declared"
    ("pem outside corpus", "relay/key.pem", "-----BEGIN " + "PRIVATE" + " KEY-----\nZm9v\n-----END " + "PRIVATE" + " KEY-----\n", "finding"),
    ("pem inside corpus", CORPUS_PATH, "-----BEGIN " + "PRIVATE" + " KEY-----\nZm9v\n", "clean"),
    ("github token", CLEAN_PATH, "export GITHUB_TOKEN=\"gh" + "p_" + "a" * 36 + "\"\n", "finding"),
    # A provider token is never corpus material, not even inside the corpus directory.
    ("github token inside corpus path", CORPUS_PATH, "token \"gh" + "p_" + "b" * 36 + "\"\n", "finding"),
    ("slack token", CLEAN_PATH, "url xox" + "b-" + "a" * 12 + " done\n", "finding"),
    ("aws key", CLEAN_PATH, "id " + "AK" + "IA" + "ABCDEFGHIJKLMNOP" + " end\n", "finding"),
    ("tailscale auth key", CLEAN_PATH, "key tskey" + "-auth-" + "a" * 20 + "\n", "finding"),
    ("jwt", CLEAN_PATH, "ey" + "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "d" * 27 + "\n", "finding"),
    ("password assignment, env-var style name", "config.yaml", "database_password: \"hunter2hunter2\"\n", "finding"),
    ("long hex secret outside corpus", "relay/notes.txt", "master_key = \"" + "ab" * 24 + "\"\n", "finding"),
    ("long hex secret inside corpus", CORPUS_PATH, "master_key = \"" + "ab" * 24 + "\"\n", "clean"),
    # A corpus directory is not a blanket exemption: a credential with a value the exemptions file never
    # licenses is a finding there too. This is the shape the first version of the assignment rule missed
    # outright (a quoted key name), and it is the one a committed fixture file would actually use.
    ("json-shaped assignment under a corpus path, unlicensed value", CORPUS_PATH,
     "{\n  \"password\": \"notadeclaredfixtureNOTREAL123\"\n}\n", "finding"),
    # Near misses: these must stay clean, or the scanner is shouting at everything.
    ("clean: protocol prose", "docs/PROTOCOL.md", "the share is the private input to the encapsulation\n", "clean"),
    ("clean: hex digest in a receipt", "docs/receipts/x.log", "sha256 " + "1a" * 32 + "\n", "clean"),
    ("clean: short hex nonce", CORPUS_PATH, "\"nonce\": \"" + "00" * 8 + "\"\n", "clean"),
    ("clean: env var name with no value", "compose.yaml", "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\n", "clean"),
    ("clean: prose naming the rules", "docs/receipts/check-committed-secrets.py", "the secret key rule and the master_key shape\n", "clean"),
    # A path row has to survive the history scan's "(history) " name prefix. The 8 long-hext-secret matches
    # in the RFC 9180 document are scoped by ^docs/receipts/rfc9180/; an earlier version searched the
    # decorated name, so the tree half was clean and the history half reported 8 findings.
    ("path row still scopes a match read from history", "(history) docs/receipts/rfc9180/scratch.txt", "secret: " + "ab" * 30 + "\n", "clean"),
    # The config-file scope (B15).  The first control is the shape the quoted assignment rule above cannot
    # see at all, so it proves the scoped rule is load-bearing and not decoration: gitleaks' generic-api-key
    # rule already flags this shape in five Kotlin gate logs, and this gate did not until the rule was added.
    ("config file unquoted token assignment", ".env", "POCKPASS_EXT_TOKEN=" + "configfixturevalue" + "NOTREAL1\n", "finding"),
    ("config file unquoted password assignment", "relay.properties", "relay.session_password=fixturepassword" + "NOTREAL12\n", "finding"),
    # A shell script is in the scope for the same reason an environment file is: it is how a token is handed
    # to a program, and three such literals already exist in this repository's own scripts.
    ("config shell script unquoted token assignment", "scripts/canary-gate.sh", "POCKPASS_EXT_TOKEN=" + "configfixturevalue" + "NOTREAL1\n", "finding"),
    ("clean: config interpolation is a reference, not a value", ".env", "POCKPASS_EXT_TOKEN: ${POCKPASS_EXT_TOKEN:?set it in .env}\n", "clean"),
    ("clean: config placeholder in angle brackets", ".env.local", "session_password=<change-me-to-a-fresh-token>\n", "clean"),
    # Recorded limitation, held in place by a control so it cannot be widened or quietly dropped later: the
    # same unquoted shape in a file that is not configuration is prose to this gate.
    ("scope limit: the same shape outside a config file stays out of this rule", "docs/receipts/scratch.log", "session_password=proseExpressionValueHere\n", "clean"),
]

# Exemption-table controls: each is (label, row, want_ok).  They run against the row parser, so a
# malformed or over-broad exemption is shown refusing to load before it can silently weaken the scan.
CONTROL_EXEMPTIONS = [
    # Every row below is written in exactly the five-field grammar parse_exemption demands, because a
    # control that is refused for the wrong reason proves nothing: an earlier draft of this list carried a
    # trailing delimiter on all fourteen rows, so all eleven refusal controls passed on field count alone.
    ("row: sha256 form accepted", "sha256|" + sha256_of("controlfixturevalue") + "|credential-assignment|docs/vectors/vectors.json|the protocol worked example password fixture", True),
    ("row: literal form accepted", "value|controlfixturevalue|credential-assignment|docs/vectors/vectors.json|the protocol worked example password fixture", True),
    ("row: path form accepted", "path|^docs/vectors/|private-key-block,long-hex-secret|docs/vectors/vectors.json|the corpus carries HPKE private inputs on purpose", True),
    ("row: four fields", "sha256|" + "0" * 64 + "|credential-assignment|too short a row", False),
    ("row: six fields, delimiter inside the pattern", "path|docs/(vectors|rfc9180)|long-hex-secret|docs/receipts/rfc9180/rfc9180.txt|the delimiter cannot appear inside a pattern, so scope two directories with two rows", False),
    ("row: unknown kind", "literal|" + "0" * 64 + "|credential-assignment|docs/vectors/vectors.json|the kind is not one the scanner understands", False),
    ("row: bad digest", "sha256|" + "0" * 63 + "|credential-assignment|docs/vectors/vectors.json|a digest that is not 64 hex cannot match anything", False),
    ("row: no reason", "value|controlfixturevalue|credential-assignment|docs/vectors/vectors.json|short", False),
    ("row: no source", "value|controlfixturevalue|credential-assignment||an exemption has to say where the material comes from", False),
    ("row: no rules", "value|controlfixturevalue||docs/vectors/vectors.json|an exemption has to name the rule it applies to", False),
    ("row: unknown rule", "value|controlfixturevalue|passphrase_rule|docs/vectors/vectors.json|a rule that does not exist cannot be exempted", False),
    ("row: provider token exemption refused", "value|controlfixturevalue|provider-token|docs/vectors/vectors.json|a token is never test material", False),
    ("row: path exemption for an always-checked rule refused", "path|^docs/vectors/|credential-assignment|docs/vectors/vectors.json|a directory cannot make a credential assignment acceptable, only a value row can", False),
    ("row: literal exemption for a shape-only rule refused", "sha256|" + "0" * 64 + "|private-key-block|docs/vectors/vectors.json|this rule matches no literal value, only a path row can scope it", False),
    ("row: bad path regex", "path|docs/vectors/(|private-key-block|docs/vectors/vectors.json|a pattern that does not compile cannot scope anything", False),
    ("row: names a machine home path", "path|^/" + "home" + "/someone/docs/|long-hex-secret|/" + "home" + "/someone/docs/notes.md|D38 shape: a licence written against one machine's directory cannot be audited on another", False),
    ("row: repository-relative path row accepted", "path|^docs/receipts/rfc9180/|long-hex-secret|docs/receipts/rfc9180/rfc9180.txt|third-party specification text carried in-tree, which is the legitimate shape of a path row", True),
    ("row: path exemption for the file-kind-scoped rule refused", "path|^" + r"\.env" + "|config-credential-assignment|.env.example|the file-kind scope is the rule's own boundary: a path row may not widen or narrow which files a rule reads", False),
]


def render_exemption(entry):
    """One line describing a row, for `--list-exemptions`.

    A licence has to be readable without running a scan, and the listing must not become a way to reprint the
    fixture it is licensing: a `value` row carries a literal, so the listing renders its sha256 and length
    instead of the text. Written as a function rather than inline in main() because the controls below render
    rows they never scan - this code path had a KeyError in it for path rows until Phase C, and a rendering bug
    in a listing nobody runs is exactly the kind of defect a gate should not be able to keep.
    """
    if entry["kind"] == "path":
        return f"path {entry['pattern'].pattern}"
    if entry["kind"] == "sha256":
        return f"sha256 {entry['match'][:16]}..."
    return f"value sha256 {sha256_of(entry['match'])[:16]}... ({len(entry['match'])} chars, literal not echoed)"


def run_exemption_controls():
    """Feed the row parser shapes it must refuse, and the shapes it must accept."""
    notes, matched = [], 0
    for label, row, want_ok in CONTROL_EXEMPTIONS:
        entry, err = parse_exemption(row, "control")
        ok = entry is not None
        if ok == want_ok:
            matched += 1
        else:
            notes.append(f"exemption control '{label}' expected {'accept' if want_ok else 'refuse'}, got {'accept' if ok else 'refuse'} ({err})")

    # Rendering controls: the accepted rows above are parsed but never printed, and `--list-exemptions` is how a
    # person audits the table. Each accepted kind is rendered here, and the literal-shaped one is checked
    # against its own output.
    secret = "controlfixturevalue"
    render_targets = [
        ("render: path row renders its pattern", parse_exemption(f"path|^docs/vectors/|long-hex-secret|docs/vectors/vectors.json|{RENDER_REASON}", "control")[0], "^docs/vectors/"),
        ("render: sha256 row renders a digest prefix", parse_exemption(f"sha256|{sha256_of(secret)}|credential-assignment|docs/vectors/vectors.json|{RENDER_REASON}", "control")[0], sha256_of(secret)[:16]),
        ("render: value row renders without echoing the literal", parse_exemption(f"value|{secret}|credential-assignment|docs/vectors/vectors.json|{RENDER_REASON}", "control")[0], None),
    ]
    for label, entry, want in render_targets:
        if entry is None:
            notes.append(f"exemption control '{label}' could not build its row (parser refused an accepted shape)")
            continue
        try:
            line = render_exemption(entry)
        except Exception as exc:  # a listing that raises is a listing nobody can audit
            notes.append(f"exemption control '{label}' raised {type(exc).__name__}: {exc}")
            continue
        if want is not None and want not in line:
            notes.append(f"exemption control '{label}' rendered {line!r}, expected it to contain {want!r}")
            continue
        if want is None and secret in line:
            notes.append(f"exemption control '{label}' rendered the literal it is licensing: {line!r}")
            continue
        matched += 1

    # Loader controls: the parser refusing a row and the loader *reporting* that refusal are different claims,
    # and Phase C found the difference live - load_exemptions built its "these rows are not HEAD's rows"
    # disclosure into a local list and returned without it, so the disclosure could never reach a report. A
    # licence that is only on disk is the shape that disclosure exists for, so both directions are checked here
    # against a scratch table outside the repository (never inside it: nothing in the tree is touched).
    loader_targets = []
    tmp = None
    try:
        tmp = tempfile.mkdtemp(prefix="pockpass-secrets-loader-control-")
        good = os.path.join(tmp, "good.txt")
        with open(good, "w", encoding="utf-8") as fh:
            fh.write(f"path|^docs/vectors/|long-hex-secret|docs/vectors/vectors.json|{RENDER_REASON}\n")
        loader_targets.append(("load: a table that is not committed is disclosed", good, 1, "EXEMPTIONS_FROM_WORKING_TREE"))
        mixed = os.path.join(tmp, "mixed.txt")
        with open(mixed, "w", encoding="utf-8") as fh:
            fh.write(f"path|^docs/vectors/|long-hex-secret|docs/vectors/vectors.json|{RENDER_REASON}\n")
            fh.write("path|docs/vectors/(|long-hex-secret|docs/vectors/vectors.json|an uncompilable pattern\n")
        loader_targets.append(("load: a rejected row reaches the report", mixed, 1, "EXEMPTION_ROW_REJECTED"))
    except OSError as exc:
        loader_targets = []
        notes.append(f"exemption loader controls could not be built: {exc}")

    for label, table_path, want_rows, want_refusal in loader_targets:
        rows, refusals, _rejected = load_exemptions(table_path)
        if len(rows) != want_rows:
            notes.append(f"exemption control '{label}' loaded {len(rows)} rows, expected {want_rows}")
            continue
        if not any(want_refusal in r for r in refusals):
            notes.append(f"exemption control '{label}' produced no refusal naming {want_refusal}: {refusals}")
            continue
        matched += 1
    if tmp is not None:
        shutil.rmtree(tmp, ignore_errors=True)
    return matched, len(CONTROL_EXEMPTIONS) + len(render_targets) + len(loader_targets), notes


def run_controls():
    """Returns (matched, total, notes).

    The declared-value controls are built from the exemption table and the corpus that is actually in
    force, so they test the mechanism rather than a remembered example - including the negative: a
    value the corpus declares and the table does not license must be a finding.
    """
    controls = list(CONTROLS)
    licensed = [e for e in EXEMPTIONS if e["kind"] in ("value", "sha256")]
    corpus_licensed = [v for v in CORPUS_VALUES if exemption_of("credential-assignment", v)]
    if not licensed:
        return len(controls), len(controls) + 3, ["no value exemptions loaded, so the declared-value controls could not be built"]
    value = corpus_licensed[0] if corpus_licensed else next(
        (e["match"] for e in licensed if e["kind"] == "value"), "controlfixturevalue"
    )
    controls.append(
        ("licensed corpus value outside a corpus path", "docs/PROTOCOL.md", f"password = \"{value}\"\n", "declared")
    )
    controls.append(("licensed corpus value in a relay default", "relay/relay.go", f"session_password := \"{value}\"\n", "declared"))
    controls.append(
        ("licensed corpus value in a quoted-key fixture", CORPUS_PATH, f"  \"password\": \"{value}\"\n", "declared")
    )
    # The negative control of the whole mechanism: with the licence withdrawn, the same literal has to
    # be a finding. Without this row, an exemption set that matches everything is indistinguishable
    # from one that matches the licensed fixtures.
    controls.append(("licensed corpus value with the exemption withdrawn", "docs/PROTOCOL.md", f"password = \"{withdraw(value)}\"\n", "finding"))

    matched = 0
    notes = []
    for label, path, text, want in controls:
        if label.endswith("withdrawn"):
            saved = {name: set(EXEMPT_LITERALS[name]) for name in VALUE_RULES}
            saved_hash = {name: set(EXEMPT_HASHES[name]) for name in VALUE_RULES}
            for name in VALUE_RULES:
                EXEMPT_LITERALS[name].discard(value)
                EXEMPT_HASHES[name].discard(sha256_of(value))
            kinds = [kind for kind, _r, _l, _s in classify(path, text)]
            for name in VALUE_RULES:
                EXEMPT_LITERALS[name] = saved[name]
                EXEMPT_HASHES[name] = saved_hash[name]
            got = "clean" if not kinds else ("declared" if kinds == ["declared"] else "finding")
        else:
            kinds = [kind for kind, _rule, _lineno, _snippet in classify(path, text)]
            got = "clean" if not kinds else ("declared" if kinds == ["declared"] else "finding")
        if got == want:
            matched += 1
        else:
            notes.append(f"control '{label}' expected {want}, got {got} ({kinds})")
    return matched, len(controls), notes


def withdraw(value):
    """The same literal, spelled so it is not licensed: used only by the negative control."""
    return value + "x"


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-history", action="store_true", help="scan the tracked tree only")
    ap.add_argument("--min-files", type=int, default=1)
    ap.add_argument("--min-blobs", type=int, default=1)
    ap.add_argument("--min-corpus", type=int, default=len(CORPUS_FILES))
    ap.add_argument("--exemptions", default=EXEMPTIONS_FILE, help="path of the exemption table")
    ap.add_argument("--list-exemptions", action="store_true", help="print the table and exit 0")
    args = ap.parse_args()

    EXEMPTIONS.extend([])  # keep the module-level list as the single source the lookups walk
    rows, load_errors, rejected_rows = load_exemptions(args.exemptions)
    EXEMPTIONS.extend(rows)
    install_exemptions(rows)

    if args.list_exemptions:
        # A reviewer has to be able to read the licence without running a scan - and read it without the
        # listing becoming a way to reprint a fixture. `value` rows are therefore hashed here too: the table
        # may carry a literal, the listing never echoes it. (This path had never been run before Phase C and
        # crashed on a KeyError for path rows, which is why it is exercised by a receipt rather than by a
        # claim: docs/receipts/task9-52-secrets-table-controls.log.)
        print(f"exemption rows: {len(rows)} loaded from {args.exemptions}")
        for e in rows:
            print(f"   {e['origin']}  {render_exemption(e)}  rules={','.join(e['rules'])}  source={e['source']}")
            print(f"      reason: {e['reason']}")
        for err in load_errors:
            print(f"   NOTE  {err}")
        return 1 if load_errors else 0

    corpus_read = load_corpus_values()
    print(f"corpus files read: {corpus_read}/{len(CORPUS_FILES)}, declared credential values: {len(CORPUS_VALUES)}")
    value_rows = sum(1 for e in rows if e["kind"] in ("value", "sha256"))
    path_rows = sum(1 for e in rows if e["kind"] == "path")
    print(f"exemption rows loaded: {len(rows)}/{len(rows) + rejected_rows} ({value_rows} literal, {path_rows} path)")

    findings, declared = [], []
    notes = list(load_errors)

    caught, total, control_notes = run_controls()
    notes.extend(control_notes)
    ecaught, etotal, e_notes = run_exemption_controls()
    notes.extend(e_notes)
    # The word `secrets` is part of the row on purpose. docs/receipts/check-no-machine-paths.py prints its
    # own `detector controls: 14/14`, and docs/gate-minimums.txt floors both counts separately; two gates
    # sharing one row shape means one gate's floor can be satisfied, or violated, by the other's output.
    print(f"secrets detector controls: {caught + ecaught}/{total + etotal}")

    files = tracked_files()
    print(f"tracked files scanned: {len(files)}")
    committed, staged_only = [], []
    for path in files:
        text = git_show(path)
        if text is None:
            text = git_index_show(path)
            if text is None:
                notes.append(f"TRACKED_FILE_UNREADABLE {path} is in the index but has no committed or staged content")
                continue
            staged_only.append(path)
        else:
            committed.append(path)
        if "\0" in text[:4096]:
            continue
        for kind, rule, lineno, snippet in classify(path, text):
            (findings if kind == "finding" else declared).append(f"{rule} {path}:{lineno} {snippet}")
    if staged_only:
        listed = ", ".join(staged_only[:6]) + (" ..." if len(staged_only) > 6 else "")
        notes.append(f"INDEX_AHEAD_OF_HEAD {len(staged_only)} tracked files were read from the git index "
                     f"rather than HEAD (staged, not committed yet): {listed}")
    if len(files) < args.min_files:
        notes.append(f"scanned {len(files)} tracked files, minimum {args.min_files}")

    if not args.no_history:
        blobs, skipped = historical_blobs()
        print(f"historical blobs scanned: {len(blobs)}")
        # (B16) Distinct blob ids, not distinct names: the count printed here is the count read, and a
        # version of a path that no longer exists in the tree is scanned on the same terms as the version
        # that does. The row below says how many of those readings are of superseded versions, because a
        # reader is entitled to know that "775 blobs" is not "775 files".
        versions_of = {}
        for _, name, _ in blobs:
            versions_of[name] = versions_of.get(name, 0) + 1
        superseded = sum(c - 1 for c in versions_of.values() if c > 1)
        print(f"historical blobs that are superseded versions of a tracked path: {superseded}")
        for oid, name, why in skipped[:8]:
            print(f"   NOT_READ    {name} blob {oid[:12]} {why}")
        if len(skipped) > 8:
            print(f"   NOT_READ    ... {len(skipped) - 8} more")
        read_oids = set()
        for oid, name, body in blobs:
            read_oids.add(oid)
            for kind, rule, lineno, snippet in classify(f"(history) {name}", body):
                if kind == "finding":
                    findings.append(f"{rule} (history) {name}:{lineno} {snippet}  "
                                    f"[blob {oid[:12]}, carried by commit {commit_of(oid)}]")
                else:
                    declared.append(f"{rule} (history) {name}:{lineno} {snippet}")
        if len(blobs) < args.min_blobs:
            notes.append(f"scanned {len(blobs)} historical blobs, minimum {args.min_blobs}")
        # An invariant rather than a remembered number: every file committed at HEAD has its content as a
        # blob reachable from HEAD, so that blob must have been read by the history scan. This is what turns
        # a silent skip into a refusal: a blob over MAX_BLOB_BYTES, or one whose first kilobyte contains a
        # NUL byte, is not read, and a scan that did not read it must not claim it read the tree.
        # docs/receipts/task9-33-secrets-refusals.log shows this firing on a planted 2 MB blob. Coverage is
        # measured by blob id (B16): the old name-keyed check called 16 vendored files uncovered because a
        # blob published under two paths is only ever listed under one of them, which is a false alarm that
        # trains a reader to wave the row past. Files that exist only in the index are named by the
        # INDEX_AHEAD_OF_HEAD note above, so they are neither counted as history coverage nor dropped.
        head_oids = tree_oids()
        skip_reason = {oid: why for oid, _, why in skipped}
        uncovered = []
        for path in committed:
            oid = head_oids.get(path)
            if oid is not None and oid in read_oids:
                continue
            if oid is not None and oid in skip_reason:
                uncovered.append(f"{path} blob {oid[:12]} {skip_reason[oid]}")
            else:
                uncovered.append(f"{path} has no blob read from HEAD (tree entry {str(oid)[:12] if oid else 'none'})")
        print(f"tracked files also read from history: {len(committed) - len(uncovered)}/{len(committed)}")
        if uncovered:
            listed = ", ".join(uncovered[:6]) + (" ..." if len(uncovered) > 6 else "")
            notes.append(f"HISTORY_SCAN_INCOMPLETE {len(uncovered)} tracked files were not read from history: {listed}")

    # Two cross-checks between the exemption table and the corpus, both directions.
    unlicensed = sorted(v for v in CORPUS_VALUES if not any(exemption_of(rule, v) for rule in VALUE_RULES))
    print(f"corpus values licensed by the table: {len(CORPUS_VALUES) - len(unlicensed)}/{len(CORPUS_VALUES)}")
    if unlicensed:
        listed = ", ".join(f"{sha256_of(v)[:12]} ({len(v)} chars)" for v in unlicensed[:8])
        notes.append(f"CORPUS_VALUE_NOT_EXEMPT {len(unlicensed)} credential value(s) the corpus declares have no "
                     f"exemption row: {listed}. Add a row with a reason, or remove the value from the corpus.")
    unused = [e for e in rows if e["kind"] in ("value", "sha256") and e["origin"] not in USED_VALUE_ROWS
              and not any(e["match"] == v or e["match"] == sha256_of(v) for v in CORPUS_VALUES
                           for rule in e["rules"] if e["match"] in EXEMPT_LITERALS.get(rule, ()) or e["match"] in EXEMPT_HASHES.get(rule, ()))]
    if unused:
        notes.append(f"EXEMPTION_UNUSED {len(unused)} literal exemption row(s) licensed nothing in this scan: "
                     + ", ".join(e["origin"] for e in unused[:6]) +
                     ". An exemption nobody uses is a licence waiting for a secret; delete the row.")
    dead_paths = [e for e in rows if e["kind"] == "path" and not any(e["pattern"].search(p) for p in files)]
    if dead_paths:
        notes.append(f"EXEMPTION_PATH_MATCHES_NO_TRACKED_FILE {len(dead_paths)} path exemption row(s) match nothing "
                     "in the tree: " + ", ".join(e["origin"] for e in dead_paths[:6]))

    print(f"path suppressions: {sum(PATH_SUPPRESSIONS.values())}")
    for origin, count in sorted(PATH_SUPPRESSIONS.items(), key=lambda kv: -kv[1])[:8]:
        print(f"   SUPPRESSED  {origin}: {count}")

    print(f"declared matches: {len(declared)}")
    for d in declared[:12]:
        print(f"   DECLARED  {d}")
    if len(declared) > 12:
        print(f"   DECLARED  ... {len(declared) - 12} more")

    if findings:
        print(f"FINDINGS={len(findings)}")
        for f in findings:
            print(f"   FAIL  {f}")
    else:
        print("FINDINGS=0")

    if corpus_read < args.min_corpus:
        notes.append(f"read {corpus_read} corpus files, minimum {args.min_corpus}")
    # Every reason this scan refuses is printed, including the reasons that only become known after the
    # scan has finished. An earlier version collected the too-few-files and too-few-blobs refusals into
    # `notes` and then exited 1 without ever printing them: a refusal with no stated reason is exactly
    # the kind of gate nobody can act on. See docs/receipts/task9-33-secrets-refusals.log.
    for n in notes:
        print(f"   NOTE  {n}")
    if findings or notes or caught + ecaught != total + etotal:
        print("SECRETS_SCAN_FAIL")
        return 1
    scope = "tracked tree only" if args.no_history else "tracked tree plus reachable history"
    print(f"SECRETS_SCAN_OK  no credential material in the {scope}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
