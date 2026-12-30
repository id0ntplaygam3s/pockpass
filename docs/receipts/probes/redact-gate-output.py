"""Redact credential-shaped literals out of a committed evidence log.

One-off repair for docs/receipts/m1-2026-12-02-secrets-controls-oldgate.log, which was committed as raw
output of the pre-fix secrets scanner and therefore reprinted the planted fixture literal the control run
had just detected. The scan of that history then reported six findings whose offending line was the gate's
own report.

The replacement is the same marker docs/receipts/check-committed-secrets.py now prints for a finding,
produced by the gate's own RULES rather than by hand, so the redaction cannot drift from the rule that
required it. Values are located by regex and replaced by their digest; nothing else in the file moves.
"""
import hashlib
import importlib.util
import pathlib
import sys

NL = chr(10)
gate_path = pathlib.Path("docs/receipts/check-committed-secrets.py")
spec = importlib.util.spec_from_file_location("gate", gate_path)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

target = pathlib.Path(sys.argv[1])
lines = target.read_text().splitlines()
changed = 0
seen = {}
for index, line in enumerate(lines):
    out = line
    for rule, pattern, _scope, value_group in gate.RULES:
        if value_group is None or (len(line) > 400 and rule != "provider-token"):
            continue
        for match in pattern.finditer(line):
            literal = match.group(value_group)
            if not literal:
                continue
            digest = hashlib.sha256(literal.encode()).hexdigest()
            marker = "[value elided sha256 " + digest[:12] + " (" + str(len(literal)) + " chars)]"
            seen[(digest, len(literal))] = seen.get((digest, len(literal)), 0) + 1
            if literal in out:
                out = out.replace(literal, marker)
    if out != line:
        lines[index] = out
        changed += 1

if changed:
    header = (
        "# REDACTED 2026-12-02 (see docs/receipts/m1-2026-12-02-secrets-evidence-redaction.md): three "
        "FAIL lines below reprinted a planted fixture literal (sha256 "
        + ", ".join(sorted(digest for (digest, _length) in seen))
        + ") because the pre-fix scanner printed the whole matched line. The values are replaced by the "
        "digest-and-length marker the gate now prints for a finding; nothing else in this file moved. The "
        "superseded version is still reachable in git history and is licensed by one row of "
        "docs/receipts/secrets-exemptions.txt."
    )
    target.write_text(header + NL + NL.join(lines) + NL)

print("lines changed: " + str(changed))
for (digest, length), count in sorted(seen.items()):
    print("  value sha256 " + digest + " (" + str(length) + " chars) replaced " + str(count) + " time(s)")
