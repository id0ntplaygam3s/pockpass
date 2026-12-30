#!/usr/bin/env python3
"""Fail if a CI step can swallow a gate's exit status.

Why this gate exists: on a GitHub ubuntu runner a `run:` step executes as `bash -e {0}` - errexit
on, but pipefail OFF. So `node docs/vectors/check-origins.mjs | tail -4` reports success whenever
`tail` succeeds, which is always. Run 1's local sweep of the same gates showed exactly this shape:
two rows read non-zero while the harness around them exited 0. A spec gate whose failure can be
turned into a success by adding `| tail` is not a gate.

The rules are deliberately mechanical, because a rule you can run is a rule that survives the next
edit to this workflow:

  1. Any command that pipes and whose left side runs a gate (node, go, javac, java, python3, docker
     build/run, docker compose, npm, git diff) must say how the left side's status survives:
     `pipefail` in the enclosing shell, or `${PIPESTATUS[0]}` in the same command.
  2. Any `sh -c '...'` / `bash -c '...'` block must set `set -e`, and must set `pipefail` too when
     it contains a pipeline.
  3. A container's own exit status must not be hidden by a pipeline that only shortens its output
     (the same rule, seen from the docker side).
  4. A `bash -c '...'` body must still be one body: an apostrophe anywhere inside it - including in
     a comment - closes the quote, and the rest of the block then runs in the runner shell instead of
     inside the pinned image. Only an apostrophe that touches a double quote is legal, because that is
     the `'"$VAR"'` idiom for passing a host variable into the block. This rule found two real cases in
     this repository: a comment about a module vendor tree, and a comment about the name of a test.

Exit 0 means no finding. Exit 1 prints every finding with job, step and line number.

`--shell FILE` runs rule 4 over a standalone shell script instead of the workflow, which is how the
local harnesses (docs/receipts/run-go-gates.sh and friends) are held to the same rule as CI.
"""
import re
import sys

import yaml

CI = ".github/workflows/ci.yml"

GATE = re.compile(
    r"(^|[;&|(\s])(node|go (test|vet|install|mod)|gofmt|staticcheck|javac|java |python3 |docker (build|run|compose)"
    r"|npm (ci|install|version)|git diff|git worktree)(\s|$)"
)
INNER = re.compile(r"""\b([a-z]+) -c ((?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"))""", re.S)
# A single `|`. `||` is a control operator and does not discard anything.
PIPE_RE = re.compile(r"(?<!\|)\|(?!\|)")


def _quotes_open(text):
    """True when a single-quoted string is still open at the end of `text`."""
    n, i = 0, 0
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == "'":
            n += 1
        i += 1
    return n % 2 == 1


def logical_commands(script):
    """Join a command that continues - by a trailing backslash or by an unterminated quote - into
    one piece of text, so `docker run ... sh -c '<many lines>'` is analysed as the single command
    it is, and not as nine unrelated lines.

    Yields (first_line_number, command_text). Comment-only lines are dropped; a comment inside a
    multi-line YAML block is a step comment, not part of a command.
    """
    out = []
    buf = []
    start = 0
    for i, raw in enumerate(script.splitlines(), 1):
        line = raw.rstrip()
        if not buf and (not line.strip() or line.strip().startswith("#")):
            continue
        if not buf:
            start = i
        buf.append(line.rstrip("\\"))
        joined = "\n".join(buf)
        if not line.endswith("\\") and not _quotes_open(joined):
            out.append((start, joined))
            buf = []
    if buf:
        out.append((start, "\n".join(buf)))
    return out


def inner_scripts(command):
    """Return [(shell, script)] for every `X -c '<script>'` in a command."""
    return [(m.group(1), m.group(2)[1:-1]) for m in INNER.finditer(command)]


SHELL_OPEN = re.compile(r"\b(?:ba)?sh -c '")
# What a closing quote is allowed to be followed by: shell syntax, a redirect, a line continuation, or
# one of the presentation commands this repository pipes container output through. Anything else after a
# quote means the quote was not meant to close the body - it closed it too early.
TAIL_OK = re.compile(
    r"""^(?:\s*(?:[|<)\\]|\$[\w{}]+|-?\d+|2?>&?\d?|2?>\s*[\w./\-]+|2?>\s*[\w./\-]+|"[^"]*"|'[^']*'"""
    r"""|\b(?:tail|head|sed|grep|awk|sort|tr|cut|wc|diff|tee)\b)\s*)*$"""
)


def quote_cut_findings(script, where):
    """Rule 4 findings for one block of shell text.

    A `sh -c '...'` body is a single quoted argument, so every line the author meant to be inside it is
    inside it only as long as no apostrophe appears. An apostrophe - even one in a comment - ends the
    argument: the container receives a mangled script and the outer shell runs what is left. Run 2 found
    two of these by reading, and this rule is what stops the third.

    The body is taken to be the opener line plus the following lines indented deeper than it, which is
    how both this workflow and the harness scripts lay a container body out. Inside that region an
    apostrophe is legal in two shapes only: as part of the `'"$VAR"'` splice (it touches a double quote),
    or as the closing quote, judged by what follows it. A comment like "the module's vendor tree" is
    neither.
    """
    findings = []
    lines = script.splitlines()
    for i, line in enumerate(lines):
        m = SHELL_OPEN.search(line)
        if not m or line.lstrip().startswith("#"):
            continue
        ind = len(line) - len(line.lstrip())
        block = []
        for k in range(i + 1, len(lines)):
            if not lines[k].strip():
                block.append(k)
                continue
            if len(lines[k]) - len(lines[k].lstrip()) <= ind:
                break
            block.append(k)
        while block and not lines[block[-1]].strip():
            block.pop()
        if not block:
            continue  # the whole body fits on the opener line; nothing spans a line break here
        scan = [i] + block
        # The closing quote usually sits on the first line at or below the opener's indentation. It is
        # scanned too, so a quote there counts as the closing one instead of going unnoticed.
        for k in range(block[-1] + 1, len(lines)):
            if not lines[k].strip():
                continue
            if lines[k].lstrip().startswith("'"):
                scan.append(k)
            break
        seen = False
        for j in scan:
            segment = line[m.end():] if j == i else lines[j]
            for q in re.finditer(r"'", segment):
                before = segment[q.start() - 1] if q.start() else ""
                after = segment[q.start() + 1] if q.start() + 1 < len(segment) else ""
                if '"' in (before, after):
                    continue
                if TAIL_OK.match(segment[q.start() + 1:]):
                    seen = True
                    continue
                findings.append(
                    f"CRITICAL {where} line {j + 1}: an apostrophe inside a `sh -c '` body ends it, so "
                    f"the container gets a mangled script and the outer shell runs the rest: "
                    f"{lines[j].strip()[:72]}"
                )
        if not seen:
            findings.append(
                f"MINOR {where} line {i + 1}: no closing quote found in the {len(block)} indented lines "
                f"after `sh -c '`; check that the body really ends where the indentation says"
            )
    return findings


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--shell":
        with open(sys.argv[2]) as fh:
            text = fh.read()
        findings = quote_cut_findings(text, sys.argv[2])
        critical = [f for f in findings if f.startswith("CRITICAL")]
        for finding in findings:
            print(finding)
        if critical:
            print(f"CI_STATUS_PROPAGATION_FAIL {len(critical)} critical finding(s) in {sys.argv[2]}")
            return 1
        print(f"CI_STATUS_PROPAGATION_OK  every container body in {sys.argv[2]} is one body")
        return 0

    path = sys.argv[1] if len(sys.argv) > 1 else CI
    with open(path) as fh:
        doc = yaml.safe_load(fh)

    findings = []
    checked_commands = 0
    checked_inner = 0

    for job_id, job in doc["jobs"].items():
        for step in job.get("steps", []) or []:
            script = step.get("run")
            if script is None:
                continue
            step_name = step.get("name") or step.get("uses") or "(unnamed step)"
            # Rule 4 first, because a body cut short by an apostrophe makes every other judgement
            # about this step about a script nobody ran.
            findings.extend(quote_cut_findings(script, f"{job_id} / {step_name}"))
            for line_no, cmd in logical_commands(script):
                checked_commands += 1
                where = f"{job_id} / {step_name} / line {line_no}"

                # Rule 2: every -c block is its own shell, so it needs its own errexit.
                for shell, inner in inner_scripts(cmd):
                    checked_inner += 1
                    if "set -e" not in inner and "set -eo" not in inner:
                        findings.append(
                            f"CRITICAL {where}: `{shell} -c` block has no `set -e`, so a failing "
                            f"command inside the container is not an error: {inner.splitlines()[0][:72]}"
                        )
                    if "pipefail" not in inner:
                        for line in inner.splitlines():
                            if not PIPE_RE.search(line):
                                continue
                            left = PIPE_RE.split(line)[0].strip()
                            if GATE.search(left):
                                findings.append(
                                    f"CRITICAL {where}: `{shell} -c` block pipes a gate without pipefail, so "
                                    f"only the last element's status is kept: {left[:72]}"
                                )

                # Rule 1/3: pipelines in the step's own shell. GitHub's default is `bash -e`,
                # which has no pipefail, so the step must say how the left side survives. Inner
                # `sh -c` blocks are masked out here because rule 2 already judged them with the
                # shell that actually runs them.
                outer = INNER.sub(lambda m_: " CONTAINER_SHELL_BLOCK ", cmd)
                for part in outer.split("\n"):
                    if not PIPE_RE.search(part):
                        continue
                    # `||` and `&&` are control operators, not pipelines: only a single `|` can move
                    # a command's status somewhere it gets lost.
                    left = PIPE_RE.split(part)[0].strip()
                    if not left or left.startswith("#"):
                        continue
                    if not GATE.search(left):
                        continue
                    step_says_pipefail = "pipefail" in script or "PIPESTATUS" in script
                    same_command_pipeline = "PIPESTATUS" in cmd
                    if not (step_says_pipefail or same_command_pipeline):
                        findings.append(
                            f"CRITICAL {where}: gate command piped for presentation only "
                            f"(`{left[:64]} | ...`) in a step with neither pipefail nor PIPESTATUS"
                        )

                # Suppressed stderr is worth listing even when it is legitimate, because "this
                # command cannot fail loudly" is exactly the shape of a swallowed gate. Rule: only
                # a shell that has `set -e` in the same command may discard a gate's stderr.
                if "2>/dev/null" in cmd and "set -e" not in cmd:
                    findings.append(
                        f"MINOR {where}: stderr discarded with 2>/dev/null in a command that does "
                        f"not set `set -e`, so a gate that dies on stderr would look silent"
                    )

    critical = [f for f in findings if f.startswith("CRITICAL")]
    minor = [f for f in findings if f.startswith("MINOR")]
    print(f"CI steps audited: {checked_commands} commands, {checked_inner} container shells, {path}")
    for finding in findings:
        print(finding)
    if critical:
        print(f"CI_STATUS_PROPAGATION_FAIL {len(critical)} critical finding(s), {len(minor)} to review")
        return 1
    print(f"CI_STATUS_PROPAGATION_OK  every gate command in CI can fail its step ({len(minor)} review notes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
