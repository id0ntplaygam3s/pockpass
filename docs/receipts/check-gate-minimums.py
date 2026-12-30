#!/usr/bin/env python3
"""Check a gate receipt against docs/gate-minimums.txt (D41).

Usage:
    check-gate-minimums.py [--min FILE] [--label NAME] RECEIPT [RECEIPT...]

Why this exists. A gate can be honest about its exit status and still be measuring less than it
did last time: a fuzz stage that finds no targets runs zero times and exits 0, a scanner given an
empty file list prints a clean report, a cross-implementation run that loses a category still
prints PASS, and a harness that lost a canary prints a smaller green total. Exit status answers
"did what ran fail?"; a minimum count answers "did enough run?". Both are needed and neither
implies the other (D39 showed a check that cannot fail is worse than no check).

Exit codes are distinct on purpose, because a canary has to be able to tell them apart:
    0  every row met
    2  the minimums file is unusable: missing, empty, no rows, a malformed row, a bad regex
    3  a measured count is below its floor
    4  a required count is absent from the receipt, or appeared fewer times than min_matches
    5  a receipt is missing or unreadable, or contains no text at all

A missing count is not treated as zero, and it is not treated as "not applicable": it is its own
failure, because the common way a sweep shrinks is by the line that reported it disappearing.
"""
import argparse
import os
import re
import sys

EXIT_OK, EXIT_MINIMUMS, EXIT_FLOOR, EXIT_ABSENT, EXIT_RECEIPT = 0, 2, 3, 4, 5
SEPARATOR = "|"
MAX_FIELD_WIDTH = 4000


def portable(path):
    """Never print a concrete home directory into evidence (D38)."""
    home = os.path.expanduser("~")
    if path.startswith(home):
        return "${HOME}" + path[len(home):]
    return path


def parse_minimums(path):
    """Return (rows, problems). A malformed row is a problem, never a skipped row."""
    rows, problems = [], []
    try:
        text = open(path, "r", encoding="utf-8", errors="replace").read()
    except OSError as exc:
        return [], ["minimums file unreadable: %s" % portable(path)]
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if len(line) > MAX_FIELD_WIDTH:
            problems.append("line %d: absurdly long row (%d characters)" % (lineno, len(line)))
            continue
        fields = line.split(SEPARATOR)
        if len(fields) not in (5, 6):
            problems.append("line %d: expected 5 or 6 %s-separated fields, found %d"
                            % (lineno, SEPARATOR, len(fields)))
            continue
        kind, pattern, value, min_matches, why = (f.strip() for f in fields[:5])
        example = fields[5].strip() if len(fields) == 6 else ""
        if kind not in ("number", "count"):
            problems.append("line %d: kind must be number or count, found %r" % (lineno, kind))
            continue
        if not value.isdigit() or int(value) < 1:
            problems.append("line %d: value must be a positive integer, found %r" % (lineno, value))
            continue
        if not min_matches.isdigit() or int(min_matches) < 1:
            problems.append("line %d: min_matches must be a positive integer, found %r"
                            % (lineno, min_matches))
            continue
        if not why:
            problems.append("line %d: a floor with no reason is not auditable" % lineno)
            continue
        try:
            expr = re.compile(pattern)
        except re.error as exc:
            problems.append("line %d: pattern does not compile: %s" % (lineno, exc))
            continue
        groups = expr.groups
        if kind == "number" and groups != 1:
            problems.append("line %d: kind number needs exactly one capture group around the "
                            "number, pattern has %d" % (lineno, groups))
            continue
        if kind == "count" and groups != 0:
            problems.append("line %d: kind count must not capture a number, pattern has %d group(s)"
                            % (lineno, groups))
            continue
        if example:
            if not expr.search(example):
                problems.append("line %d: the example line does not match its own pattern, so this "
                                "floor would fail every future run for the wrong reason" % lineno)
                continue
            if kind == "number":
                try:
                    if int(expr.search(example).group(1)) < int(value):
                        problems.append("line %d: the example line carries %s, below its own floor %s"
                                        % (lineno, expr.search(example).group(1), value))
                        continue
                except (TypeError, ValueError):
                    problems.append("line %d: the example's captured group is not an integer" % lineno)
                    continue
        elif kind == "number":
            problems.append("line %d: a floor with no example line cannot be shown to match a real "
                            "receipt" % lineno)
            continue
        rows.append({"line": lineno, "kind": kind, "expr": expr, "pattern": pattern,
                     "value": int(value), "min_matches": int(min_matches), "why": why,
                     "example": example})
    if not text.strip():
        problems.append("minimums file is empty: a gate with no floors checks nothing")
    if not rows and not problems:
        problems.append("minimums file has no rows")
    return rows, problems


def check(rows, lines):
    """Return (failures, notes). Each row is evaluated against the whole receipt set.

    `lines` is a list of (receipt, line number, text) triples, in receipt order. The counts and the
    floor arithmetic read only the text, so a row is graded exactly as it was; the receipt and line
    number are used in one place - naming where a number row's smallest value came from. A number row
    takes the smallest value across every receipt handed in, so a red of that kind is otherwise a hunt
    through every log the sweep fed (run 5 measured a plant-tree sub-scan count poisoning a gate
    total: docs/receipts/m1-2026-12-02-floor-row91-plant-collision.md).
    """
    failures, notes = [], []
    for row in rows:
        matches = [entry for entry in lines if row["expr"].search(entry[2])]
        if len(matches) < row["min_matches"]:
            failures.append((EXIT_ABSENT, "row %d (%s %r): matched %d time(s), at least %d required"
                             % (row["line"], row["kind"], row["pattern"],
                                len(matches), row["min_matches"])))
            continue
        if row["kind"] == "count":
            if len(matches) < row["value"]:
                failures.append((EXIT_FLOOR, "row %d (count %r): %d matching lines is below the "
                                 "floor %d" % (row["line"], row["pattern"], len(matches),
                                               row["value"])))
            else:
                notes.append("row %2d  count %-46s %4d >= %d  (%d rows)"
                             % (row["line"], row["pattern"], len(matches), row["value"], len(matches)))
            continue
        values = []
        for receipt, lineno, text in matches:
            found = row["expr"].search(text)
            try:
                values.append((int(found.group(1)), receipt, lineno))
            except (TypeError, ValueError):
                failures.append((EXIT_ABSENT, "row %d: capture group is not an integer in %r (%s line %d)"
                                 % (row["line"], text.strip()[:120], receipt, lineno)))
        if not values:
            continue
        worst, worst_receipt, worst_line = min(values, key=lambda item: item[0])
        if worst < row["value"]:
            failures.append((EXIT_FLOOR, "row %d (%s): smallest value %d is below the floor %d "
                             "(all: %s); smallest read from %s line %d"
                             % (row["line"], row["pattern"], worst, row["value"],
                                ", ".join(str(v[0]) for v in values), worst_receipt, worst_line)))
        else:
            notes.append("row %2d  number %-46s %4d >= %d  (%d matches)"
                         % (row["line"], row["pattern"], worst, row["value"], len(values)))
    return failures, notes


def emit_fixtures(rows, zero_counts=False, shrink_by_one=False):
    """Print a receipt that satisfies every row, built from the rows' own example lines.

    With zero_counts, the captured number of every row is replaced by 0 while the literal text of
    the line is left alone. That is the shape of a sweep that ran but measured nothing; blanking
    every digit instead would also mangle labels (erratum 265 becomes erratum 0) and turn a floor
    violation into a missing-count violation.

    With shrink_by_one, every floor is met by exactly one item less: a captured number loses 1, and
    a `count` row loses one matching line. This is the shape a floor exists for - a sweep that
    silently lost one test, one range, one status row - and it is easy to miss because every gate
    still prints PASS.
    """
    out = ["synthetic receipt generated from docs/gate-minimums.txt"]
    for row in rows:
        repeats = row["min_matches"]
        if row["kind"] == "count":
            repeats = max(row["min_matches"], row["value"])
        if shrink_by_one and row["kind"] == "count":
            repeats = max(0, repeats - 1)
        line = row["example"]
        if row["kind"] == "number":
            found = row["expr"].search(line)
            if found and found.group(1):
                replacement = None
                if zero_counts:
                    replacement = "0"
                elif shrink_by_one:
                    replacement = str(int(found.group(1)) - 1)
                if replacement is not None:
                    line = line[:found.start(1)] + replacement + line[found.end(1):]
        for _ in range(repeats):
            out.append(line)
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--min", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                  "..", "gate-minimums.txt"))
    ap.add_argument("--label", default="receipt")
    ap.add_argument("--emit-fixtures", action="store_true",
                    help="print a fixture receipt built from the rows' example lines and exit 0")
    ap.add_argument("--zero-counts", action="store_true",
                    help="with --emit-fixtures: every captured number becomes 0")
    ap.add_argument("--shrink-by-one", action="store_true",
                    help="with --emit-fixtures: every floor is missed by exactly one item")
    ap.add_argument("receipts", nargs="*")
    args = ap.parse_args()

    rows, problems = parse_minimums(args.min)
    if problems:
        for p in problems:
            print("GATE_MINIMUMS_INVALID %s" % p)
        print("GATE_MINIMUMS_EXIT=%d" % EXIT_MINIMUMS)
        return EXIT_MINIMUMS

    if args.emit_fixtures:
        sys.stdout.write(emit_fixtures(rows, zero_counts=args.zero_counts,
                                       shrink_by_one=args.shrink_by_one))
        return EXIT_OK

    if not args.receipts:
        print("GATE_MINIMUMS_INVALID no receipt given to check")
        print("GATE_MINIMUMS_EXIT=%d" % EXIT_MINIMUMS)
        return EXIT_MINIMUMS

    lines = []
    for path in args.receipts:
        try:
            text = open(path, "r", encoding="utf-8", errors="replace").read()
        except OSError as exc:
            print("GATE_RECEIPT_UNREADABLE %s: %s" % (portable(path), exc.strerror))
            print("GATE_MINIMUMS_EXIT=%d" % EXIT_RECEIPT)
            return EXIT_RECEIPT
        if not text.strip():
            print("GATE_RECEIPT_EMPTY %s: a receipt with no text proves nothing" % portable(path))
            print("GATE_MINIMUMS_EXIT=%d" % EXIT_RECEIPT)
            return EXIT_RECEIPT
        text_lines = text.splitlines()
        lines.extend((portable(path), no, one) for no, one in enumerate(text_lines, 1))
        print("receipt %s: %d lines" % (portable(path), len(text_lines)))

    failures, notes = check(rows, lines)
    for note in notes:
        print("   " + note)
    code = EXIT_OK
    for kind, message in failures:
        print("GATE_MINIMUM_%s" % ("FLOOR_BELOW" if kind == EXIT_FLOOR else "COUNT_ABSENT"), message)
        code = max(code, kind)
    print("gate-minimums: %s rows checked against %s (%d receipt lines), violations %d"
          % (len(rows), args.label, len(lines), len(failures)))
    if code == EXIT_OK:
        print("GATE_MINIMUMS_ALL_MET")
    print("GATE_MINIMUMS_EXIT=%d" % code)
    return code


if __name__ == "__main__":
    sys.exit(main())
