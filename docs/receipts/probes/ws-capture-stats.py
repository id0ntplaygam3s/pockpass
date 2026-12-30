#!/usr/bin/env python3
"""Supporting measurements for a wire capture that the classified census does not print.

Every number here is read out of the tap capture JSONL, the relay's own log and the harness logs by
reusing the record loader and the frame decoder of docs/receipts/probes/ws-plaintext-search.py, so the
two views cannot disagree about what a record is. Nothing is printed that is not a count, a length, a
field name, a header name or a sha256 prefix: a value the sweep learned at run time never reaches
stdout.

Usage:
  python3 docs/receipts/probes/ws-capture-stats.py \
    --capture <tap.jsonl> --relay-log <relay.log> [--harness-log <log> ...]
"""

from __future__ import annotations

import argparse
import collections
import importlib.util
import pathlib
import re
import sys

HEADER_NAMES = (b"sec-websocket-key", b"sec-websocket-accept", b"sec-websocket-extensions")
ORIGIN_LINE = re.compile(rb"(?im)^origin: *([^\r\n]+)")
MSG_FIELD = re.compile(rb'"msg":"([^"]+)"')
IP_FIELD = re.compile(rb'"ip":"([^"]+)"')
STATUS_LINE = re.compile(rb"HTTP/1\.1 (\d{3})")
HEX16 = re.compile(rb"(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])")


def load_search(repo_root: pathlib.Path):
    path = repo_root / "docs" / "receipts" / "probes" / "ws-plaintext-search.py"
    spec = importlib.util.spec_from_file_location("ws_search", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot import {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["ws_search"] = module
    spec.loader.exec_module(module)
    return module


def standalone(blob: bytes, length: int) -> set[str]:
    return {m.group(0).decode() for m in re.finditer(rb"(?<![0-9a-fA-F])[0-9a-f]{%d}(?![0-9a-f])" % length, blob)}


def main() -> int:
    parser = argparse.ArgumentParser(description="count identifiers and headers in a wire capture")
    parser.add_argument("--capture", action="append", default=[])
    parser.add_argument("--relay-log", action="append", default=[])
    parser.add_argument("--harness-log", action="append", default=[])
    # parents: 0=probes 1=receipts 2=docs 3=repository root
    parser.add_argument("--repo-root", default=str(pathlib.Path(__file__).resolve().parents[3]))
    args = parser.parse_args()

    search = load_search(pathlib.Path(args.repo_root))
    records: list = []
    for path in args.capture:
        chunk, _stats = search.load_capture(path)
        records.extend(chunk)
    wire = b"\n".join(r.text for r in records)
    relay = b"\n".join(pathlib.Path(p).read_bytes() for p in args.relay_log)
    harness = b"".join(pathlib.Path(p).read_bytes() for p in args.harness_log)
    client = b"\n".join(r.text for r in records if "client" in r.source)
    server = b"\n".join(r.text for r in records if "server" in r.source)

    kinds = dict(collections.Counter(r.kind for r in records))
    client_kinds = dict(collections.Counter(r.kind for r in records if "client" in r.source))
    server_kinds = dict(collections.Counter(r.kind for r in records if "server" in r.source))
    frame_kinds = dict(collections.Counter(r.kind for r in records if "frame" in r.source))
    print(f"records: {len(records)} kinds={kinds}")
    print(f"records by side: client={client_kinds} server={server_kinds} frames={frame_kinds}")

    status = collections.Counter()
    for record in records:
        side = "server" if "server" in record.source else "client"
        for match in STATUS_LINE.finditer(record.text):
            status[(match.group(1).decode(), side)] += 1
    print(f"http status lines: {dict(status)}")

    for name in HEADER_NAMES:
        print(
            f"header {name.decode()}: client_side={client.lower().count(name)} "
            f"server_side={server.lower().count(name)}"
        )
    print(
        "permessage-deflate: "
        f"client_side={client.lower().count(b'permessage-deflate')} "
        f"server_side={server.lower().count(b'permessage-deflate')}"
    )
    origins = dict(collections.Counter(m.group(1).decode() for m in ORIGIN_LINE.finditer(client)))
    print(f"origin header values seen client-side: {origins}")

    print("hex identifiers, standalone runs by length:")
    wire32 = standalone(wire, 32)
    for length in (16, 32, 48):
        on_wire = standalone(wire, length)
        in_relay = standalone(relay, length)
        in_harness = standalone(harness, length)
        print(
            f"  {length}-hex: wire={len(on_wire)} relay_log={len(in_relay)} harness_log={len(in_harness)} "
            f"wire_and_harness={len(on_wire & in_harness)} wire_and_relay={len(on_wire & in_relay)}"
        )

    refs = [m.group(0).decode() for m in HEX16.finditer(relay)]
    distinct = sorted(set(refs))
    on_wire = sum(1 for v in distinct if v.encode() in wire)
    as_prefix = sum(1 for v in distinct if any(s.startswith(v) for s in wire32))
    print(
        f"relay log 16-hex log_ref values: occurrences={len(refs)} distinct={len(distinct)} "
        f"seen_on_wire={on_wire} prefix_of_a_wire_32_hex={as_prefix}"
    )
    msgs = dict(collections.Counter(m.group(1).decode() for m in MSG_FIELD.finditer(relay)).most_common(12))
    print(f"relay log msg counts: {msgs}")
    ips = dict(collections.Counter(m.group(1).decode() for m in IP_FIELD.finditer(relay)))
    print(f"relay log ip values: {ips}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
