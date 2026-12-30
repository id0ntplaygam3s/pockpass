#!/usr/bin/env python3
"""Reconstruct the pre-fix shape of the committed-secrets scanner, in one line.

Why this file exists. The defect Phase C found in docs/receipts/check-committed-secrets.py was a name-prefix
bug: the history scan labels a blob `(history) docs/receipts/rfc9180/rfc9180.txt` so a report line says where a
match came from, and the path-scoping code searched that decorated name. An anchored exemption row like
`^docs/receipts/rfc9180/` therefore matched every tree file and no history file, and the same table and the same
tree produced 8 findings in the history half while the tree half was clean. Receipts
docs/receipts/task9-48-secrets-mixed-state.log and docs/receipts/task9-49-secrets-prefix-red.log record that
measurement; docs/receipts/task9-51-secrets-green.log records the fixed behaviour.

Why a generator and not a saved copy. D39 says a check has to be shown able to fail, and a check about a *past*
defect fails in a way nobody can re-run: a preserved copy of the broken file could rot into a copy of
something else, and a reader would have no way to tell that it still matches the shape being discussed. This
script instead derives the broken shape from the file that exists now, by replacing the one line that carries the
fix. If that line changes shape in the future, the anchor assertion fails and this script refuses - so the control
cannot survive the thing it measures.

Usage:
  python3 docs/receipts/prefix-shape-control.py                      # write the reconstruction to a scratch file
  python3 docs/receipts/prefix-shape-control.py --check              # report the diff, write nothing
  python3 docs/receipts/prefix-shape-control.py --in-place <path>   # install the pre-fix shape over <path>
The last form is what docs/receipts/run-canary-gates.sh section 5b uses, inside a scratch worktree: the gate has
to be the program that behaves wrongly, not a spare file sitting beside it.

Nothing here writes to the repository by default, and no path it prints is absolute (D38).
"""
import argparse
import difflib
import pathlib
import sys

# The line that carries the fix, and the line that carried the defect. Both are pinned as text so the
# reconstruction is a claim a reader can check against the file, not a procedure only the author understands.
FIXED_ANCHOR = '    path = name[len("(history) "):] if name.startswith("(history) ") else name'
PREFIX_SHAPE = '    path = name  # PRE-FIX SHAPE: the decorated name is searched instead of the path'
CONTEXT_ANCHOR = 'The history scan prefixes a blob'


def reconstruct(lines):
    """Return (reconstructed_lines, note). Refuses if the fix is not where this script thinks it is."""
    hits = [i for i, line in enumerate(lines) if line == FIXED_ANCHOR]
    if len(hits) != 1:
        return None, (f"anchor {FIXED_ANCHOR.strip()!r} occurs {len(hits)} time(s), expected exactly 1: the "
                      "prefix fix has changed shape and this control would silently reconstruct something else")
    context = [i for i, line in enumerate(lines) if CONTEXT_ANCHOR in line]
    if len(context) != 1:
        return None, (f"the comment naming the '(history) ' prefix occurs {len(context)} time(s), expected "
                      "exactly 1: the code this control measures is no longer the code it describes")
    if not (context[0] < hits[0] <= context[0] + 6):
        return None, (f"the fix line is {hits[0] - context[0]} lines from the comment that explains it, expected "
                      "1 to 6: the shape this control was written against has moved")
    out = list(lines)
    out[hits[0]] = PREFIX_SHAPE
    return out, (f"{len(hits)} line(s) replaced at line {hits[0] + 1}: the prefix-stripping assignment became "
                 "the plain assignment, so the history label is searched and the path is not")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default="docs/receipts/check-committed-secrets.py")
    ap.add_argument("--out", default="", help="scratch path to write the reconstruction to")
    ap.add_argument("--in-place", default="", help="overwrite this file with the pre-fix shape")
    ap.add_argument("--check", action="store_true", help="report the diff and write nothing")
    args = ap.parse_args()

    src = pathlib.Path(args.source)
    if not src.is_file():
        print(f"PREFIX_SHAPE_CONTROL_FAIL source {args.source} not found")
        return 1
    lines = src.read_text(encoding="utf-8").splitlines()
    rebuilt, note = reconstruct(lines)
    if rebuilt is None:
        print(f"PREFIX_SHAPE_CONTROL_FAIL {note}")
        return 1
    diff = list(difflib.unified_diff(lines, rebuilt, lineterm="", n=0))
    changed = [l for l in diff if l.startswith(("+", "-")) and not l.startswith(("+++", "---"))]
    if len(changed) != 2:
        print(f"PREFIX_SHAPE_CONTROL_FAIL the reconstruction changes {len(changed)} lines, expected a single "
              "line replaced (one removed, one added)")
        return 1

    target = args.in_place or args.out
    if args.check:
        target = ""
    if target:
        path = pathlib.Path(target)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(rebuilt) + "\n", encoding="utf-8")
    print(f"prefix shape reconstructible from {args.source}: {note}")
    for line in diff:
        print(f"   {line}")
    if target:
        print(f"   written: {target} ({len(rebuilt)} lines)")
    else:
        print("   written: nothing (--check)")
    print("PREFIX_SHAPE_CONTROL_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
