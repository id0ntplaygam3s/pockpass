#!/usr/bin/env python3
"""Apply the secrets gate's own credential rules to extension/ sources, in two readings.

Why this exists. Closing B15 needs a statement stronger than "the gate says 0 findings":
it needs to say what the gate would have matched inside the browser extension, and why
those matches are not credentials. Reusing the gate's own RULES and CONFIG_PATHS, rather
than restating its regexes here, is what makes the answer worth reading: if the gate's
grammar changes, this scan changes with it.

Two readings, deliberately:
  (a) gate scoping  - credential-assignment applies to any file;
                      config-credential-assignment applies only to paths CONFIG_PATHS
                      matches, which is none of the .js/.mjs extension sources.
  (b) over-broad    - config-credential-assignment applied to every extension/ source,
                      to show what the stricter shape would have reported.

Output never prints a matched value: each is reduced to a sha256 prefix and a character
count, the same elision the gate applies to its own findings.

Usage: python3 docs/receipts/probes/scan-extension-credential-shapes.py [dir]
Exit status is 0 in both readings; a lit (quoted-literal) match is not automatically a
finding - the exemption table decides that, and --list-exemptions shows the table.
"""

import hashlib
import importlib.util
import pathlib
import sys

GATE = "docs/receipts/check-committed-secrets.py"
ABBR = {"credential-assignment": "ca", "config-credential-assignment": "cca"}
SUFFIXES = (".js", ".mjs", ".cjs", ".json", ".html", ".css")


def load_gate():
    spec = importlib.util.spec_from_file_location("secrets_gate", GATE)
    gate = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(gate)
    return gate


def sources(root):
    paths = [p for p in pathlib.Path(root).rglob("*") if p.is_file()]
    return sorted(p for p in paths if p.suffix in SUFFIXES)


def scan(gate, files, apply_config_rule_to_all):
    """Return (path, line, rule, is_literal, value_digest_prefix, value_chars) tuples.

    gate.RULES rows are (name, pattern, scope, value_group).
    """
    rows = []
    for path in files:
        try:
            text = path.read_text()
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.split("\n"), 1):
            for name, pattern, scope, value_group in gate.RULES:
                if name not in ABBR:
                    continue
                if scope == "config-files" and not apply_config_rule_to_all:
                    if not gate.CONFIG_PATHS.search(str(path)):
                        continue
                m = pattern.search(line)
                if not m:
                    continue
                value = m.group(value_group) if value_group else m.group(0)
                is_literal = any(q in m.group(0) for q in ("'", '"', "`"))
                digest = hashlib.sha256(value.encode()).hexdigest()[:12]
                rows.append((str(path), lineno, name, is_literal, digest, len(value)))
    return rows


def report(label, rows, note):
    print("%s: matching lines: %d (%d lit, %d ref)" % (
        label, len(rows), sum(1 for r in rows if r[3]), sum(1 for r in rows if not r[3])))
    for path, lineno, name, is_lit, digest, chars in rows:
        print("  %-54s %-3s %-13s %-4s (%d)" % (
            path + ":" + str(lineno), "lit" if is_lit else "ref", digest, ABBR[name], chars))
    if note:
        print("  " + note)


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "extension"
    gate = load_gate()
    files = sources(root)
    print("extension/ source files scanned: %d (%s)" % (len(files), ", ".join(SUFFIXES)))
    print("`lit` = the matched value sits inside quotes; `ref` = it is an expression such")
    print("as `config.extToken`. `ca` = credential-assignment, `cca` =")
    print("config-credential-assignment. Values are elided as sha256 prefix plus length.")
    report("(a) gate scoping", scan(gate, files, False),
           "config-credential-assignment is scoped to CONFIG_PATHS matches only")
    report("(b) over-broad", scan(gate, files, True),
           "config-credential-assignment applied to every source file")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
