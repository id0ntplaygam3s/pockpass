#!/usr/bin/env python3
"""Sum Actions runner minutes this repository consumed in December 2026, read-only."""
import json, subprocess, datetime, sys

REPO = 'id0ntplaygam3s/pockpass-private'

def gh(path):
    out = subprocess.run(['gh', 'api', path], capture_output=True, text=True)
    if out.returncode:
        print('ERR', path, out.stderr[:160], file=sys.stderr)
        return None
    return json.loads(out.stdout)

def ts(s):
    return datetime.datetime.fromisoformat(s.replace('Z', '+00:00'))

runs = []
page = 1
while True:
    d = gh(f'repos/{REPO}/actions/runs?created=>2026-12-01T00:00:00Z&per_page=100&page={page}')
    if not d:
        break
    got = d.get('workflow_runs', [])
    runs += got
    if len(got) < 100:
        break
    page += 1

runs = [r for r in runs if r.get('name') == 'ci']
print(f'ci runs since 2026-12-01: {len(runs)}')
total = 0.0
per_run = []
zero_step_runs = []
for r in runs:
    j = gh(f'repos/{REPO}/actions/runs/{r["id"]}/jobs?per_page=50')
    if not j:
        continue
    secs = 0.0
    steps = 0
    for job in j.get('jobs', []):
        if job.get('started_at') and job.get('completed_at'):
            secs += (ts(job['completed_at']) - ts(job['started_at'])).total_seconds()
        steps += len(job.get('steps') or [])
    total += secs
    per_run.append((r['id'], r['head_sha'][:7], r['conclusion'], r.get('run_attempt', 1),
                    round(secs / 60, 1), steps, r['run_started_at']))
    if steps == 0:
        zero_step_runs.append((r['id'], r['head_sha'][:7], r['conclusion'], r.get('run_attempt', 1),
                               round(secs / 60, 1), steps, r['run_started_at']))

per_run.sort(key=lambda x: x[6])
zero_step_runs.sort(key=lambda x: x[6])
for row in per_run[-14:]:
    print('run', row[0], row[1], row[2], 'attempt', row[3], f'{row[4]} job-min', 'steps', row[5], row[6])
print(f'TOTAL ci runner-minutes since 2026-12-01: {total/60:.1f}')
print(f'runs in this window that executed zero steps: {len(zero_step_runs)}')
for row in zero_step_runs:
    print('  zero-step run', row[0], row[1], row[2], 'attempt', row[3], f'{row[4]} job-min', row[6])
