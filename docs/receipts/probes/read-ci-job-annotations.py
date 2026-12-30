#!/usr/bin/env python3
"""Read-only probe: why did an Actions run fail without executing any step?

Usage: read-ci-job-annotations.py <run-id>[:<attempt>] [run-id[:attempt] ...]

For each run-attempt it lists every job with its attempt, conclusion, step count, and
the annotations GitHub attached to the job's check-run. The annotations endpoint is the
part that explains a zero-step failure; `gh run view --log` cannot help because a job
that never started has no log.

Attempt semantics matter: `runs/<run>/jobs` returns the jobs of the MOST RECENT attempt
only. So a plain run read cannot see a green attempt that a later rerun superseded. Pass
`<run>:<attempt>` to read a specific attempt through `runs/<run>/attempts/<n>/jobs`; that
is the only way to compare the green attempt 1 of 47410164611 with the blocked attempt 2.

Field-name gotcha worth recording: an annotation's text is under `message`, not `msg`.
A `--jq 'map(.msg)'` over this endpoint silently returns nothing and looks like "no
annotations", which is how this cause was nearly missed.

Only `gh api` GET calls are made. Nothing is printed that could be a credential.
"""
import json
import subprocess
import sys

REPO = "id0ntplaygam3s/pockpass-private"


def gh_api(path):
    proc = subprocess.run(
        ["gh", "api", path],
        capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0:
        return None, proc.stderr.strip().splitlines()[0] if proc.stderr else "gh api failed"
    return json.loads(proc.stdout), None


def main():
    runs = sys.argv[1:]
    if not runs:
        print(__doc__)
        return 2
    for spec in runs:
        run, _, attempt = spec.partition(":")
        if attempt:
            path = f"repos/{REPO}/actions/runs/{run}/attempts/{attempt}/jobs?per_page=100"
            label = f"run {run} attempt {attempt}"
        else:
            path = f"repos/{REPO}/actions/runs/{run}/jobs?per_page=100"
            label = f"run {run} (latest attempt only)"
        jobs, err = gh_api(path)
        if jobs is None:
            print(f"{spec}: jobs read failed: {err}")
            continue
        rows = jobs.get("jobs", [])
        zero = sum(1 for j in rows if not (j.get("steps") or []))
        steps_total = sum(len(j.get("steps") or []) for j in rows)
        print(f"== {label}: {len(rows)} jobs, {zero} with zero steps, "
              f"{steps_total} steps in total")
        texts_seen = set()
        for j in rows:
            jid = j["id"]
            steps = len(j.get("steps") or [])
            anns, err2 = gh_api(f"repos/{REPO}/check-runs/{jid}/annotations")
            texts = []
            if anns:
                texts = [a.get("message") or "<null message>" for a in anns]
            elif err2:
                texts = [f"annotation read failed: {err2}"]
            print(f"  job {jid} attempt {j.get('run_attempt')} "
                  f"{j.get('name', '')[:38]:38} {j.get('conclusion')} steps={steps} "
                  f"ann={len(texts)}")
            for t in texts:
                texts_seen.add(t[:60])
                print(f"      {t[:170]}")
        print(f"  distinct annotation texts (first 60 chars): {len(texts_seen)}")
        for t in sorted(texts_seen):
            print(f"    - {t}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
