#!/usr/bin/env python3
"""Build the synthetic corpora the plaintext sweep has to be measured against.

A sweep that reports "nothing found" is only evidence if the same sweep demonstrably finds
something. This script builds the two corpora that establish that, using values it generates
itself (random per run, never committed):

* the leak corpus: every target value planted in every form the sweep claims to search -
  literal, padded base64, unpadded base64, base64url, lower hex, upper hex, percent-encoded -
  inside real WebSocket frames and real HTTP headers, plus one line of a log file and one
  percent-encoded and one base64-wrapped occurrence, i.e. a secret one encoding deep. It also
  carries a second pairing payload whose 32-byte public-key field holds a credential instead of
  a key, which is what proves the rule "a pairing payload must not carry a credential" fires.
* the clean corpus: the same framing carrying only protocol traffic, none of the values, and
  only the pairing payload the protocol would actually issue.

The corpora are written as the tap's own JSONL format, so the sweep's decoder and its HTTP
splitter are exercised on the same code path a live capture uses.

Secrets and corpora go to a scratch directory; the repository never sees them. Usage:

  python3 docs/receipts/probes/ws-plaintext-controls.py --scratch-dir <path>

Writes <scratch-dir>/ctl-secrets.json and ctl-secrets-leak.json (both mode 600), the leak corpus's
secrets file carrying the credential-carrying payload and the value inside it, so the control that
must fail is the only one that can see it. Also writes ctl-capture-leak.jsonl,
ctl-capture-clean.jsonl, ctl-log-leak.txt, ctl-log-clean.txt, ctl-log-relaynamed.txt, and prints
counts and digests only.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import urllib.parse

KEY = b"\x01\x02\x03\x04"


def sha12(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()[:12]


def client_frame(payload: bytes, opcode: int, fin: bool = True) -> bytes:
    head = bytearray([(0x80 if fin else 0x00) | opcode])
    n = len(payload)
    if n < 126:
        head.append(0x80 | n)
    elif n < 65536:
        head.append(0x80 | 126)
        head += n.to_bytes(2, "big")
    else:
        head.append(0x80 | 127)
        head += n.to_bytes(8, "big")
    head += KEY
    return bytes(head) + bytes(b ^ KEY[i % 4] for i, b in enumerate(payload))


def pairing_payload(origin: bytes, session: bytes, public_key: bytes, expiry: int) -> bytes:
    """The pairing payload a QR code carries, laid out per PROTOCOL.md 4.8 and base64url encoded."""
    binary = (
        bytes([1])
        + session
        + public_key
        + bytes([len(origin)])
        + origin
        + expiry.to_bytes(4, "big")
    )
    return base64.urlsafe_b64encode(binary).rstrip(b"=")


def server_frame(payload: bytes, opcode: int, fin: bool = True) -> bytes:
    head = bytearray([(0x80 if fin else 0x00) | opcode])
    n = len(payload)
    if n < 126:
        head.append(n)
    elif n < 65536:
        head.append(126)
        head += n.to_bytes(2, "big")
    else:
        head.append(127)
        head += n.to_bytes(8, "big")
    return bytes(head) + payload


def encode_forms(value: bytes) -> dict[str, str]:
    padded = base64.b64encode(value)
    return {
        "literal": value.decode("ascii"),
        "base64": padded.decode("ascii"),
        "base64-unpadded": padded.rstrip(b"=").decode("ascii"),
        "base64url": base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii"),
        "hex": value.hex(),
        "hex-upper": value.hex().upper(),
        "url-encoded": urllib.parse.quote_from_bytes(value, safe=""),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="build the leak and clean control corpora")
    parser.add_argument("--scratch-dir", required=True)
    args = parser.parse_args()
    scratch = args.scratch_dir
    if not scratch.startswith("/") or "/docs/receipts/" in scratch:
        print("CONTROLS REFUSED: --scratch-dir must be an absolute path outside the repository")
        return 2
    os.makedirs(scratch, exist_ok=True)

    decoys = {
        "probe-password": "ctl-pass-" + secrets.token_hex(18),
        "probe-username": "ctl-user-" + secrets.token_hex(6),
        "probe-ack-exporter-key-hex": secrets.token_hex(32),
        "provisioned-ext-token": secrets.token_hex(24),
        "session-id-hex": secrets.token_hex(16),
        "clean-decoy-never-present": "ctl-decoy-" + secrets.token_hex(12),
        "harness-account-name": "ctl-acct-" + secrets.token_hex(6),
        # Not a secret: 6.2 binds a session to this origin, and 5.7 keeps it out of a relay log. It is
        # in the corpus so the sweep can prove the pairing payload carries it and the relay does not
        # print it.
        "pairing-login-origin": "http://127.0.0.1:8099",
        # A credential the leak corpus hides where a credential must never be: the 32-byte public-key
        # field of a pairing payload. The value is 64 hex characters, so the payload holds it as 32 raw
        # bytes and only the decoded-payload search can name it.
        "payload-carried-credential": secrets.token_hex(32),
    }
    # A credential the sweep is never told: it is testable only through the fingerprint the harness
    # would publish, which is exactly the situation the M1 demo creates (run-demo.mjs prints
    # sha256(password), never the password).
    hidden_credential = "ctl-hidden-" + secrets.token_hex(12)
    digest_refs = {"ctl-hidden-credential-sha256": sha12(hidden_credential.encode("ascii"))}
    # Written as (name, class) pairs rather than a name->class mapping on purpose. A mapping would place
    # a quoted class label directly after a value name that ends in the credential word, and that is the
    # exact shape the credential-assignment rule of docs/receipts/check-committed-secrets.py reports as a
    # finding: the rule cannot tell a class label from a credential, so the file must not contain the
    # shape at all. The pairs keep the same table and the same order without it.
    classes = [
        ("probe-password", "credential-secret"),
        ("probe-username", "credential-table-canary"),
        ("probe-ack-exporter-key-hex", "derived-key-must-stay-derivable"),
        ("provisioned-ext-token", "wire-expected-logs-forbidden"),
        ("session-id-hex", "bearer-identifier"),
        ("clean-decoy-never-present", "credential-secret"),
        ("harness-account-name", "harness-visible-name"),
        ("pairing-login-origin", "origin-binding-value"),
        ("payload-carried-credential", "credential-secret"),
    ]
    class_of = dict(classes)
    values = [{"name": n, "kind": k, "value": decoys[n]} for n, k in classes]

    session_id = decoys["session-id-hex"].encode("ascii")
    token = decoys["provisioned-ext-token"].encode("ascii")
    body = b'{"session_id":"' + session_id + b'","ttl":60}'
    post = (
        b"POST /session HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
        b"Origin: chrome-extension://fdimhliihoogdmfajjnakhookoecgldh\r\nX-Ext-Token: "
        + token
        + b"\r\nContent-Length: "
        + str(len(body)).encode("ascii")
        + b"\r\n\r\n"
        + body
    )
    created = b"HTTP/1.1 201 Created\r\nContent-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body
    upgrade = (
        b"GET /connect?session_id="
        + session_id
        + b"&role=extension HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: chrome-extension://fdimhliihoogdmfajjnakhookoecgldh"
        b"\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: YWJjZGVmZ2hpams=\r\n\r\n"
    )
    switching = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: kb7Z8=\r\n\r\n"

    # The pairing payload a phone would scan: the session bytes and the login origin inside it are the
    # two things the sweep must be able to read out of a base64url blob, so the corpus carries one in
    # the 4.8 layout built from the corpus values.
    qr_text = pairing_payload(
        decoys["pairing-login-origin"].encode("ascii"),
        bytes.fromhex(decoys["session-id-hex"]),
        secrets.token_bytes(32),
        1_800_000_000,
    )
    # The same layout with a credential where the public key belongs. Only the leak corpus is shown
    # this payload, so only the control that is expected to fail can see it, and the failure it has to
    # report is named: a bearer payload carrying a credential.
    qr_credential_text = pairing_payload(
        decoys["pairing-login-origin"].encode("ascii"),
        bytes.fromhex(decoys["session-id-hex"]),
        bytes.fromhex(decoys["payload-carried-credential"]),
        1_800_000_000,
    )

    # The leak corpus: every value, in every form, in a place a leak could actually be.
    leak_records: list[dict] = []
    planted: list[str] = []

    def add(conn: str, direction: str, payload: bytes, form: str, secret: str) -> None:
        leak_records.append({"conn": conn, "dir": direction, "t": "2026-12-02T16:00:00.000Z", "hex": payload.hex()})
        planted.append(f"{secret}/{form}")

    for name in ("probe-password", "probe-username", "probe-ack-exporter-key-hex"):
        for form, text in encode_forms(decoys[name].encode("ascii")).items():
            add(
                "ctl-leak",
                "c2s",
                upgrade + client_frame(f'{{"type":"auth","planted_{form}":"{text}"}}'.encode("ascii"), 0x1),
                form,
                name,
            )
        # one occurrence wrapped one encoding deep, and one in a relay->client frame
        deep = base64.b64encode(decoys[name].encode("ascii"))
        add("ctl-leak", "s2c", switching + server_frame(deep, 0x2), "raw-base64-frame", name)
        pct = urllib.parse.quote_from_bytes(decoys[name].encode("ascii"), safe="").encode("ascii")
        add("ctl-leak", "s2c", server_frame(b"debug note: " + pct, 0x1), "percent-wrapped", name)

    # Protocol traffic on the wire, including the token where the protocol puts it (5.2 header,
    # 5.3 auth frame) and the session id in the query string.
    add("ctl-proto", "c2s", post, "protocol-session-header", "provisioned-ext-token")
    add("ctl-proto", "s2c", created, "protocol-session-response", "session-id-hex")
    add(
        "ctl-proto",
        "c2s",
        upgrade + client_frame(b'{"type":"auth","token":"' + token + b'"}', 0x1),
        "protocol-auth-frame",
        "provisioned-ext-token",
    )
    add("ctl-proto", "s2c", switching + server_frame(b'{"type":"peer_joined","role":"phone"}', 0x1), "protocol-peer-joined", "none")
    add("ctl-proto", "c2s", client_frame(bytes(range(0, 60)), 0x2), "protocol-credential-frame", "none")
    add("ctl-proto", "s2c", server_frame(b'{"type":"keepalive"}', 0x1), "protocol-keepalive", "none")

    # The session id travelling as raw bytes rather than as hex text, which is how 4.8 carries it
    # inside a pairing payload: a sweep that only searched text encodings would miss this.
    add(
        "ctl-raw",
        "c2s",
        upgrade + client_frame(bytes.fromhex(decoys["session-id-hex"]), 0x2),
        "raw-session-bytes-in-binary-frame",
        "session-id-hex",
    )

    # A value split across two frames: only a decoder that reassembles fragments can see it.
    split_value = decoys["probe-username"].encode("ascii")
    leak_records.append({"conn": "ctl-split", "dir": "c2s", "t": "2026-12-02T16:00:00.000Z", "hex": upgrade.hex()})
    leak_records.append(
        {
            "conn": "ctl-split",
            "dir": "c2s",
            "t": "2026-12-02T16:00:00.001Z",
            "hex": (client_frame(split_value[:7], 0x1, fin=False) + client_frame(split_value[7:], 0x0)).hex(),
        }
    )
    leak_records.append({"conn": "ctl-split", "dir": "s2c", "t": "2026-12-02T16:00:00.002Z", "hex": switching.hex()})
    planted.append("probe-username/fragmented-across-frames")

    # The account name on the wire: barred for that class even though the harness may print it.
    add(
        "ctl-acct",
        "c2s",
        upgrade + client_frame(b'{"type":"fill","username":"' + decoys["harness-account-name"].encode("ascii") + b'"}', 0x1),
        "literal-in-text-frame",
        "harness-account-name",
    )
    # The credential the sweep only knows a fingerprint of: planted as an ordinary query parameter.
    add(
        "ctl-hidden",
        "c2s",
        b"GET /search?q="
        + urllib.parse.quote_from_bytes(hidden_credential.encode("ascii"), safe="").encode("ascii")
        + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "percent-encoded-request-target",
        "hidden-credential(by fingerprint)",
    )
    leak_log_extra = [
        f'planted account name in a relay-style log line: user={decoys["harness-account-name"]}',
    ]

    # The clean corpus: the same protocol traffic, none of the planted values.
    clean_records = [
        {"conn": "ctl-clean", "dir": "c2s", "t": "2026-12-02T16:00:00.000Z", "hex": post.hex()},
        {"conn": "ctl-clean", "dir": "s2c", "t": "2026-12-02T16:00:00.000Z", "hex": created.hex()},
        {
            "conn": "ctl-clean",
            "dir": "c2s",
            "t": "2026-12-02T16:00:01.000Z",
            "hex": (upgrade + client_frame(b'{"type":"auth","token":"' + token + b'"}', 0x1) + client_frame(bytes(range(0, 60)), 0x2)).hex(),
        },
        {
            "conn": "ctl-clean",
            "dir": "s2c",
            "t": "2026-12-02T16:00:01.000Z",
            "hex": (switching + server_frame(b'{"type":"peer_joined","role":"phone"}', 0x1) + server_frame(b'{"type":"keepalive"}', 0x1)).hex(),
        },
    ]

    leak_log = [
        f'planted literal in a log line: {decoys["probe-password"]}',
        f'planted hex in a log line: {decoys["probe-username"].encode("ascii").hex()}',
        f'planted url-encoded in a log line: {urllib.parse.quote_from_bytes(decoys["probe-username"].encode("ascii"), safe="")}',
        f'planted base64 wrapped in another base64: {base64.b64encode(base64.b64encode(decoys["probe-ack-exporter-key-hex"].encode("ascii"))).decode("ascii")}',
        f'planted uppercase hex in a log line: {decoys["probe-password"].encode("ascii").hex().upper()}',
    ] + leak_log_extra
    clean_log = [
        "level=INFO msg=relay listening addr=127.0.0.1:8080",
        "level=WARN msg=session_rejected_origin ip=127.0.0.1",
        "level=INFO msg=frame_rejected reason=no_peer session_id_prefix=0123456789abcdef",
        f'filled username="{decoys["harness-account-name"]}" (harness evidence line)',
    ]
    # The same lines, presented as something the relay wrote: the account name, the session id and the
    # login origin are all barred from a relay log by 5.7, so each must be treated as a break.
    relay_named_log = [
        f'user={decoys["harness-account-name"]} msg=auth_ok role=phone',
        f'msg=session_opened session_id={decoys["session-id-hex"]}',
        f'msg=pairing_issued origin={decoys["pairing-login-origin"]}',
    ]

    # Two secrets files, because the credential-carrying payload is itself the leak being measured: the
    # shared file is what the clean corpus and the relay-log corpus are read with, and it contains
    # neither the payload nor the value inside it.
    shared_values = [row for row in values if row["name"] != "payload-carried-credential"]
    corpus_payloads = [{"name": "pairing-qr-text", "value": qr_text.decode("ascii")}]
    leak_payloads = corpus_payloads + [
        {"name": "pairing-qr-credential-payload", "value": qr_credential_text.decode("ascii")}
    ]
    secret_files = (
        ("ctl-secrets.json", shared_values, corpus_payloads),
        ("ctl-secrets-leak.json", values, leak_payloads),
    )
    for name, rows, additions in secret_files:
        with open(os.path.join(scratch, name), "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "values": rows,
                    "corpus_additions": additions,
                    "digest_refs": digest_refs,
                },
                handle,
                indent=2,
            )
            handle.write("\n")
        os.chmod(os.path.join(scratch, name), 0o600)

    for name, records in (("ctl-capture-leak.jsonl", leak_records), ("ctl-capture-clean.jsonl", clean_records)):
        with open(os.path.join(scratch, name), "w", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(record) + "\n")
            handle.write(json.dumps({"dir": "summary", "t": "2026-12-02T16:00:02.000Z", "connections": len({r["conn"] for r in records})}) + "\n")

    for name, lines in (
        ("ctl-log-leak.txt", leak_log),
        ("ctl-log-clean.txt", clean_log),
        ("ctl-log-relaynamed.txt", relay_named_log),
    ):
        with open(os.path.join(scratch, name), "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")

    print(f"controls: secrets={len(values)} shared_secrets={len(shared_values)} planted_forms={len(planted)}")
    print("controls: planted forms:", ", ".join(planted))
    for name, value in decoys.items():
        print(f"controls: value name={name} class={class_of[name]} sha256={sha12(value.encode('ascii'))}")
    print(f"controls: leak capture records={len(leak_records)} clean capture records={len(clean_records)}")
    print(f"controls: leak log lines={len(leak_log)} clean log lines={len(clean_log)}")
    print(f"controls: hidden credential published only as a fingerprint: sha256={digest_refs['ctl-hidden-credential-sha256']}")
    print(f"controls: leak corpus pairing payloads={len(leak_payloads)} (one carries the credential in its public-key field), "
          f"shared pairing payloads={len(corpus_payloads)}")
    print("CONTROLS_WRITTEN")
    return 0


if __name__ == "__main__":
    sys.exit(main())
