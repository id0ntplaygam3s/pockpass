#!/usr/bin/env python3
"""Merge the pairing probe's known values with what the M1 harness published about its own.

Why this exists: the M1 demo harness generates the credential it transfers at run time and,
deliberately, never prints it - demo/run-demo.mjs prints sha256(password) and the account name it
typed into the page. To search the wire capture for *that* credential the sweep needs a handle on
it, and the only handle the harness offers is a fingerprint. So this script:

  - copies the probe's known values and pairing payloads into a scratch corpus file;
  - harvests the account name from the harness's own log line and records it as a
    harness-visible-name, the class that is barred from the wire and the relay log but allowed in
    the harness's own evidence;
  - harvests the sha256 fingerprint of the transferred credential and records it as a digest
    reference, which ws-plaintext-search.py tests by hashing candidate values rather than by
    knowing the credential.

Nothing here prints a harvested value: the account name is written to a mode-600 scratch file and
the fingerprint is a digest. The merged file is never committed, because it carries the provisioned
relay token copied from the probe.

Usage:
  python3 docs/receipts/probes/ws-corpus-merge.py \
    --base <probe secrets json> --demo-log <demo log> [--demo-log <stdout> ...] --out <scratch json>
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

USERNAME_RE = re.compile(rb'username="([^"]{1,80})"')
PASSWORD_SHA_RE = re.compile(rb"(?:pageSha256|expectedSha256)=([0-9a-f]{12,64})")


def read(path: str) -> bytes:
    if not os.path.isfile(path):
        raise SystemExit(f"MERGE_REFUSED: {os.path.basename(path)} is not a file")
    with open(path, "rb") as handle:
        return handle.read()


def main() -> int:
    parser = argparse.ArgumentParser(description="build the sweep corpus for a live pairing run")
    parser.add_argument("--base", required=True, help="scratch JSON written by the pairing probe")
    parser.add_argument("--demo-log", action="append", default=[], help="M1 harness log to harvest from (repeat)")
    parser.add_argument("--out", required=True, help="scratch JSON to write for ws-plaintext-search.py")
    args = parser.parse_args()

    base_raw = read(args.base)
    base = json.loads(base_raw.decode("utf-8"))
    values = [dict(v) for v in base.get("values", [])]
    additions = [dict(v) for v in base.get("corpus_additions", [])]
    digest_refs: dict[str, str] = dict(base.get("digest_refs") or {})

    known_names = {str(v.get("name")) for v in values}
    harvested_name = False
    harvested_digest = False

    for path in args.demo_log:
        body = read(path)
        if not harvested_name:
            match = USERNAME_RE.search(body)
            if match:
                name = match.group(1).decode("utf-8", "replace")
                if name not in known_names:
                    values.append(
                        {
                            "name": "harness-account-name",
                            "kind": "harness-visible-name",
                            "value": name,
                            "note": "account name the harness typed into the login page",
                        }
                    )
                    known_names.add("harness-account-name")
                harvested_name = True
        if not harvested_digest:
            match = PASSWORD_SHA_RE.search(body)
            if match:
                digest_refs["harness-credential-sha256"] = match.group(1).decode("ascii")
                harvested_digest = True

    merged = {
        "label": "ws-sweep-corpus",
        "source_probe": os.path.basename(args.base),
        "harvested_from": [os.path.basename(p) for p in args.demo_log],
        "values": values,
        "corpus_additions": additions,
        "digest_refs": digest_refs,
    }

    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(json.dumps(merged, indent=2).encode("utf-8"))

    print(
        f"corpus merge: values={len(values)} pairing_payloads={len(additions)} "
        f"digest_refs={len(digest_refs)} account_name_harvested={'yes' if harvested_name else 'no'} "
        f"credential_fingerprint_harvested={'yes' if harvested_digest else 'no'}"
    )
    print(f"corpus merge: out={os.path.basename(args.out)} mode={oct(os.stat(args.out).st_mode & 0o777)}")
    if not harvested_name and not harvested_digest:
        print("corpus merge: WARNING the harness logs carried neither handle; the sweep will only know the probe values")
    return 0


if __name__ == "__main__":
    sys.exit(main())
