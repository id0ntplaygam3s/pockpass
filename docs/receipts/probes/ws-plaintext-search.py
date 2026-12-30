#!/usr/bin/env python3
"""Search WebSocket message and log plaintext for secret values, in four encodings.

Phase 2 item: "search WebSocket message and log plaintext across plaintext, base64, hex and
URL-encoded forms".

What is searched, and why these sources:

* the wire. `ws-byte-tap.mjs` forwards every byte between the harnesses and the relay unchanged
  and records it, so the search runs on the bytes both endpoints put on the wire, not on what one
  endpoint chose to report. WebSocket frames are reassembled from the byte streams here (RFC 6455
  framing, masking, fragmentation, control frames), and the HTTP upgrade requests are searched
  too, because that is where the provisioned token travels for the session request (PROTOCOL.md
  6.5) and where the session id travels as a query parameter (5.2).
* the logs. The relay's own stdout (`docker logs`), the demo harness evidence log, the extension's
  console as the harness captures it, and the pairing probe's stdout.

What is searched for. Values are read from a scratch JSON file the probe wrote at run time
(`--secrets-file`); nothing here carries a literal secret. Each value has a class, and the class
decides what counts as a leak:

* credential-secret / credential-table-canary / derived-key: must appear nowhere, in any encoding.
  The username is the canary for the whole 512-byte credential table, because the password sits at
  a fixed offset 131 bytes after it (extension/protocol/credential.js), so a cleartext username on
  the wire or in a log would mean a cleartext table.
* wire-expected-logs-forbidden: the provisioned token is allowed on the wire (5.3 sends it in the
  auth frame and 6.5 requires the relay to compare it) and forbidden in every log (5.7).
* bearer-identifier: the session id is public by construction (it is in the QR payload), so it is
  reported as a measurement rather than graded.

Forms: literal, base64 (padded and unpadded), base64url, hex lower-case, hex upper-case, and
percent-encoded. A second pass decodes what the corpus itself contains - percent-decoded text,
base64-looking runs, hex runs - and searches the decoded text, which is how a secret hidden one
encoding deep would be caught.

Controls, because a search that finds nothing is only evidence if it can find something:

* decoder control: a synthetic byte stream (upgrade, masked text, fragmented masked binary,
  unmasked binary with a 64-bit length field, ping, pong, close) must decode to exactly the
  messages that were encoded.
* positive control: a synthetic corpus holding each target value in each form must report every
  form.
* negative control: a random decoy of the same shape must report nothing anywhere.
* self-scan: the probe scripts themselves must not contain a target value, which is what keeps
  this file committable.

Output is counts, sources and 12-hex sha256 prefixes. Values are never printed.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import collections
import hashlib
import json
import os
import re
import sys
import urllib.parse
from dataclasses import dataclass, field
from typing import Iterable

HEX_RUN = re.compile(rb"[0-9a-fA-F]{16,}")
B64_RUN = re.compile(rb"[A-Za-z0-9+/_-]{16,}={0,2}")
LONG_TOKEN_MIN = 16
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")


def sha12(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()[:12]


@dataclass
class Record:
    """One searchable piece of plaintext, tagged with where it came from."""

    source: str
    kind: str
    text: bytes
    note: str = ""
    group: str = "wire"  # wire | log | qr | ctl: which class of evidence this record is


@dataclass
class Secret:
    name: str
    klass: str
    value: bytes

    @property
    def allowed_anywhere(self) -> bool:
        return self.klass == "bearer-identifier"

    @property
    def allowed_on_wire(self) -> bool:
        return self.klass in ("bearer-identifier", "wire-expected-logs-forbidden")


def forms(value: bytes) -> list[tuple[str, bytes]]:
    """The encodings a leaking value could hide behind."""
    padded = base64.b64encode(value)
    out = [
        ("literal", value),
        ("base64", padded),
        ("base64-unpadded", padded.rstrip(b"=")),
        ("base64url", base64.urlsafe_b64encode(value).rstrip(b"=")),
        ("hex", value.hex().encode("ascii")),
        ("hex-upper", value.hex().upper().encode("ascii")),
        ("url-encoded", urllib.parse.quote_from_bytes(value, safe="").encode("ascii")),
    ]
    if re.fullmatch(rb"[0-9a-fA-F]{16,}", value):
        # A value the protocol also carries as raw bytes rather than as text (4.8 puts the 16-byte
        # session id in the pairing payload unencoded, and a 32-byte key travels raw inside a sealed
        # frame) has to be searched for in that shape too, or a leak in raw form is invisible.
        out.append(("raw-bytes-of-hex-text", binascii.unhexlify(value)))
    # Two encodings of a safe alphabet are the same bytes; counting them twice would report one
    # appearance as two hits.
    seen: set[bytes] = set()
    unique: list[tuple[str, bytes]] = []
    for name, needle in out:
        if not needle or needle in seen:
            continue
        seen.add(needle)
        unique.append((name, needle))
    return unique


# ---------------------------------------------------------------- WebSocket framing (RFC 6455)


def parse_frames(stream: bytes, source: str, masked_expected: bool) -> list[Record]:
    """Reassemble WebSocket messages out of one direction of one connection."""
    records: list[Record] = []
    pos = 0
    fragment_opcode = None
    fragments: list[bytes] = []
    frame_index = 0
    errors: list[str] = []

    while pos + 2 <= len(stream):
        b0 = stream[pos]
        b1 = stream[pos + 1]
        fin = b0 & 0x80
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        pos += 2

        if length == 126:
            if pos + 2 > len(stream):
                errors.append("truncated 16-bit length")
                break
            length = int.from_bytes(stream[pos : pos + 2], "big")
            pos += 2
        elif length == 127:
            if pos + 8 > len(stream):
                errors.append("truncated 64-bit length")
                break
            length = int.from_bytes(stream[pos : pos + 8], "big")
            pos += 8

        if masked != masked_expected:
            errors.append(f"frame {frame_index} mask bit {int(masked)} != expected {int(masked_expected)}")

        if masked:
            if pos + 4 > len(stream):
                errors.append("truncated mask key")
                break
            key = stream[pos : pos + 4]
            pos += 4

        if pos + length > len(stream):
            errors.append(f"frame {frame_index} payload runs past the capture ({length} bytes)")
            break
        payload = stream[pos : pos + length]
        pos += length
        if masked:
            payload = bytes(b ^ key[i % 4] for i, b in enumerate(payload))

        frame_index += 1
        label = f"{source} frame {frame_index}"

        if opcode == 0x0:
            fragments.append(payload)
            if not fin:
                continue
            body = b"".join(fragments)
            opcode = fragment_opcode if fragment_opcode is not None else 0x1
            fragments = []
            fragment_opcode = None
            records.append(
                Record(
                    source=f"{label} (re-assembled fragment)",
                    kind="text" if opcode == 0x1 else "binary",
                    text=body,
                    note=f"opcode=0x{opcode:x} fragmented bytes={len(body)}",
                )
            )
            continue

        if fin:
            if opcode in (0x1, 0x2):
                records.append(
                    Record(
                        source=label,
                        kind="text" if opcode == 0x1 else "binary",
                        text=payload,
                        note=f"opcode=0x{opcode:x} bytes={length}",
                    )
                )
            else:
                names = {0x8: "close", 0x9: "ping", 0xA: "pong"}
                records.append(
                    Record(
                        source=label,
                        kind=f"control-{names.get(opcode, opcode)}",
                        text=payload,
                        note=f"opcode=0x{opcode:x} bytes={length}",
                    )
                )
            continue

        fragment_opcode = opcode
        fragments.append(payload)

    if fragments:
        errors.append("capture ended inside a fragmented message")
    if errors:
        records.append(Record(source=source, kind="decoder-note", text="\n".join(errors).encode("utf-8")))
    return records


def split_http(stream: bytes, source: str, side: str) -> tuple[list[Record], bytes]:
    """Peel HTTP transactions off the front of a stream; return the leftover WebSocket bytes."""
    records: list[Record] = []
    pos = 0
    while True:
        head = stream[pos : pos + 16]
        is_request = any(head.startswith(m) for m in HTTP_METHODS)
        is_response = head.startswith(b"HTTP/1.")
        if not (is_request or is_response):
            break
        end = stream.find(b"\r\n\r\n", pos)
        if end == -1:
            records.append(Record(source=f"{source} {side}-head", kind="http-partial", text=stream[pos:]))
            return records, b""
        headers = stream[pos : end + 4]
        records.append(Record(source=f"{source} {side}-headers", kind="http-headers", text=headers))
        body_start = end + 4
        body_len = 0
        match = re.search(rb"content-length: (\d+)", headers, re.IGNORECASE)
        if match:
            body_len = int(match.group(1))
        if body_len:
            body = stream[body_start : body_start + body_len]
            records.append(
                Record(source=f"{source} {side}-body", kind="http-body", text=body, note=f"bytes={len(body)}")
            )
            pos = body_start + body_len
        elif b"101" in headers.split(b"\r\n", 1)[0]:
            # Switching protocols: everything after the upgrade response is WebSocket framing.
            return records, stream[body_start:]
        else:
            pos = body_start
    return records, stream[pos:]


def load_capture(path: str) -> tuple[list[Record], dict[str, int]]:
    """Turn the tap's JSONL capture into per-connection streams, then into searchable records."""
    connections: dict[str, dict[str, bytearray]] = {}
    stats = {"lines": 0, "connections": 0, "bytes_to_relay": 0, "bytes_from_relay": 0, "tap_errors": 0}
    with open(path, "rb") as handle:
        for raw in handle:
            raw = raw.strip()
            if not raw:
                continue
            stats["lines"] += 1
            try:
                entry = json.loads(raw)
            except json.JSONDecodeError:
                stats["tap_errors"] += 1
                continue
            if entry.get("dir") == "summary":
                stats["tap_bytes_summary"] = entry
                continue
            if "hex" not in entry:
                if str(entry.get("dir", "")).endswith("error"):
                    stats["tap_errors"] += 1
                continue
            conn = entry.get("conn", "unknown")
            direction = entry["dir"]
            bucket = connections.setdefault(conn, {"c2s": bytearray(), "s2c": bytearray()})
            payload = binascii.unhexlify(entry["hex"])
            if direction not in bucket:
                stats["tap_errors"] += 1
                continue
            bucket[direction].extend(payload)

    records: list[Record] = []
    for conn, streams in sorted(connections.items()):
        stats["connections"] += 1
        up = bytes(streams["c2s"])
        down = bytes(streams["s2c"])
        stats["bytes_to_relay"] += len(up)
        stats["bytes_from_relay"] += len(down)
        up_http, up_rest = split_http(up, conn, "client")
        down_http, down_rest = split_http(down, conn, "server")
        records.extend(up_http)
        records.extend(down_http)
        records.extend(parse_frames(up_rest, f"{conn} client->relay", masked_expected=True))
        records.extend(parse_frames(down_rest, f"{conn} relay->client", masked_expected=False))
    return records, stats


def load_logs(paths: Iterable[str], group: str = "log") -> list[Record]:
    """Read a log file as one record per line.

    The group matters to the verdict: a line the relay wrote (group "relay") is evidence about the
    deployment, a line a local harness wrote about its own page fill (group "log") is not. The two
    are searched the same way and judged by different rules, which is why the caller says which is
    which instead of the script guessing from a file name.
    """
    records: list[Record] = []
    for path in paths:
        if not path:
            continue
        if not os.path.isfile(path):
            records.append(
                Record(source=f"log:{os.path.basename(path)}", kind="missing-file", text=b"", group=group)
            )
            continue
        with open(path, "rb") as handle:
            for number, line in enumerate(handle, start=1):
                line = line.rstrip(b"\n")
                if not line:
                    continue
                records.append(
                    Record(source=f"log:{os.path.basename(path)}:{number}", kind="log-line", text=line, group=group)
                )
    return records


def decoded_variants(text: bytes) -> list[tuple[str, bytes]]:
    """Decode the corpus's own candidate tokens, so a secret one encoding deep is reachable."""
    out: list[tuple[str, bytes]] = [("percent-decoded", urllib.parse.unquote_to_bytes(text))]
    for match in HEX_RUN.findall(text):
        if len(match) % 2 == 0:
            try:
                out.append(("hex-decoded", binascii.unhexlify(match)))
            except binascii.Error:
                pass
    for match in B64_RUN.findall(text):
        for label, alphabet in (("base64-decoded", True), ("base64url-decoded", False)):
            candidate = match
            try:
                if alphabet:
                    out.append((label, base64.b64decode(candidate, validate=False)))
                else:
                    out.append((label, base64.urlsafe_b64decode(candidate + b"=" * (-len(candidate) % 4))))
            except (binascii.Error, ValueError):
                pass
    return [(label, decoded) for label, decoded in out if decoded and decoded != text]


SPLIT_RUN = re.compile(rb"[^A-Za-z0-9+/_=-]{1,}")


def candidate_tokens(text: bytes) -> set[bytes]:
    """Every contiguous value a plaintext secret could be hiding as, in one record.

    Three views of the same bytes: the long token runs themselves, the whole record, and the fields
    between delimiters. The union is what the digest test hashes, so a value that leaked as a JSON
    string, as a query parameter, or as a whole frame body is covered without the sweep having to
    know the value in advance.
    """
    out: set[bytes] = {text} if text else set()
    for pattern in (HEX_RUN, B64_RUN):
        out.update(pattern.findall(text))
    out.update(part for part in SPLIT_RUN.split(text) if len(part) >= 8)
    for _, decoded in decoded_variants(text):
        out.add(decoded)
        for pattern in (HEX_RUN, B64_RUN):
            out.update(pattern.findall(decoded))
    return {item for item in out if item}


def parse_digest_refs(specs: Iterable[str]) -> dict[str, str]:
    """Turn `name=<hex>` arguments into a name -> lowercase hex prefix map."""
    refs: dict[str, str] = {}
    for spec in specs:
        name, _, value = spec.partition("=")
        value = value.strip().lower()
        if not name or not value or not re.fullmatch(r"[0-9a-f]{12,64}", value):
            raise ValueError(f"digest reference {spec!r} must be name=<12..64 hex characters>")
        refs[name] = value
    return refs


def digest_matches(refs: dict[str, str], records: list[Record], say) -> list[str]:
    """Ask: does any record contain a value whose sha256 is the published fingerprint?

    This is how a credential the harness never prints can still be tested for: the M1 harness
    publishes sha256(credential) and never the credential itself, so the sweep hashes every
    candidate value it can find and compares digests. Nothing here prints a candidate, only which
    record groups matched.
    """
    if not refs:
        return []
    hashed: dict[bytes, list[Record]] = {}
    for record in records:
        for token in candidate_tokens(record.text):
            hashed.setdefault(token, []).append(record)
    digests = {token: hashlib.sha256(token).hexdigest() for token in hashed}
    problems: list[str] = []
    for name, prefix in sorted(refs.items()):
        matched = [token for token, digest in digests.items() if digest.startswith(prefix)]
        groups: dict[str, int] = {}
        for token in matched:
            for record in hashed[token]:
                groups[record.group] = groups.get(record.group, 0) + 1
        say(
            f"DIGEST name={name} reference={prefix} candidates_hashed={len(digests)} "
            f"matches={len(matched)} groups={dict(sorted(groups.items()))}"
        )
        if matched:
            sources = sorted({record.source for token in matched for record in hashed[token]})
            problems.append(
                f"a value whose sha256 matches {name} ({prefix}) appears in {len(matched)} "
                f"candidate(s) at {sources}"
            )
    return problems


CONTEXT_LABEL = re.compile(rb"""([A-Za-z0-9_-]{1,32})["']?\s*[:=]""")
CONTEXT_GAP = re.compile(rb"""["' ,;]*$""")
SENSITIVE_CONTEXTS = {
    "authorization",
    "cookie",
    "password",
    "passwd",
    "pass",
    "secret",
    "apikey",
    "api_key",
    "private_key",
    "exporter_secret",
}


def relay_log_hygiene(wire_records: list[Record], log_records: list[Record], say) -> list[str]:
    """Test PROTOCOL.md 5.7 against the relay's own log lines, not against a code reading of it.

    5.7 says a relay log never contains payload data, a token, a `session_id`, an `Origin` value, or
    any byte copied from a client frame, and that the log reference it does print is generated by
    the relay itself, never derived from the session id and never accepted from a client. Each half
    is checked against the captured bytes: values a client put on the wire, values with the shape of
    a session id, and the 8-byte (16 hex) values the relay labels `log_ref`.
    """
    relay_lines = [r for r in log_records if r.group == "relay"]
    if not relay_lines:
        return []
    relay_text = b"\n".join(r.text for r in relay_lines)
    wire_text = b"\n".join(r.text for r in wire_records)

    # Anything a client put on the wire, in runs long enough to be a value rather than a word.
    client_runs: set[bytes] = set()
    for record in wire_records:
        if "client-" not in record.source and "client->relay" not in record.source:
            continue
        for run in re.findall(rb"[A-Za-z0-9+/_-]{12,}", record.text):
            client_runs.add(run)
    copied = sorted(run for run in client_runs if run in relay_text)

    session_shaped = set(m.decode() for m in re.findall(rb"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])", relay_text))
    log_refs = sorted(
        m.decode() for m in re.findall(rb"(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])", relay_text)
    )
    wire_session_ids = set(
        m.decode() for m in re.findall(rb"[0-9a-f]{32}", wire_text)
    )
    on_wire = sum(1 for ref in log_refs if ref.encode("ascii") in wire_text)
    derived = sum(1 for ref in log_refs if any(sid.startswith(ref) for sid in wire_session_ids))
    say(
        f"relay log hygiene: lines={len(relay_lines)} client_supplied_runs={len(client_runs)} "
        f"copied_into_relay_log={len(copied)} session_id_shaped_tokens={len(session_shaped)} "
        f"log_ref_values={len(log_refs)} log_refs_seen_on_wire={on_wire} "
        f"log_refs_that_prefix_a_session_id={derived}"
    )
    failures: list[str] = []
    for run in copied[:8]:
        failures.append(
            f"a client-supplied {len(run)}-byte value appears verbatim in a relay log line, "
            f"which 5.7 forbids"
        )
    if session_shaped:
        failures.append(f"{len(session_shaped)} session-id-shaped token(s) appear in relay logs, which 5.7 forbids")
    if on_wire:
        failures.append(
            f"{on_wire} relay log_ref value(s) also appear on the wire, so a client could have "
            "supplied them, which 5.7 forbids"
        )
    if derived:
        failures.append(
            f"{derived} relay log_ref value(s) are a prefix of a session id, so the reference looks "
            "derived from it, which 5.7 forbids"
        )
    return failures


def qr_payload_fields(text: bytes) -> dict | None:
    """Parse the pairing payload a QR code carries, per PROTOCOL.md 4.8, digesting the key fields.

    The payload is a base64url string of a binary layout (version byte, 16 raw session bytes, 32
    raw public-key bytes, origin length and origin, 4-byte expiry). A substring search over the
    base64url text cannot see those fields, so they are decoded here and reported by digest: the
    session field is returned as hex because the sweep's corpus holds the same 16 bytes as hex, and
    a match proves the pairing blob a phone would scan is the one the relay issued.
    """
    try:
        binary = base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    if len(binary) < 55 or binary[0] != 0x01:
        return None
    origin_len = binary[49]
    if len(binary) != 54 + origin_len:
        return None
    session = binary[1:17]
    public_key = binary[17:49]
    origin = binary[50 : 50 + origin_len]
    expiry = int.from_bytes(binary[50 + origin_len :], "big")
    return {
        "session_hex": session.hex(),
        "session_sha12": sha12(session),
        "public_key_sha12": sha12(public_key),
        "origin_sha12": sha12(origin),
        "origin_bytes": len(origin),
        "expiry": expiry,
        "binary_bytes": len(binary),
        "text_chars": len(text),
    }


def census_tokens(text: bytes) -> set[bytes]:
    """The long opaque runs visible in one record: hex runs and base64-ish runs.

    Whole records and delimited field values are deliberately excluded here (they are included in
    candidate_tokens, which is what the credential-fingerprint test uses). The census is about
    tokens, so it counts tokens.
    """
    out: set[bytes] = set()
    for pattern in (HEX_RUN, B64_RUN):
        for match in pattern.findall(text):
            if len(match) >= LONG_TOKEN_MIN:
                out.add(match)
    return out


def token_context(text: bytes, token: bytes) -> str:
    """Name the field a long token sits in, so the census can say what it is.

    Looks backwards from the first occurrence of the token for the nearest `name:` or `"name":`
    label, and reports header-name matches (the token is followed by a colon) separately from
    header values.
    """
    index = text.find(token)
    if index < 0:
        return "?"
    after = text[index + len(token) : index + len(token) + 2].lstrip(b" ")
    if after.startswith(b":"):
        return "as-field-name"
    window = text[max(0, index - 128) : index]
    direct = None
    any_label = None
    for candidate in CONTEXT_LABEL.finditer(window):
        any_label = candidate
        if CONTEXT_GAP.fullmatch(window[candidate.end() :]):
            direct = candidate  # the label introducing this exact value
    chosen = direct or any_label
    if chosen is None:
        return "unlabeled"
    name = chosen.group(1).decode("ascii", "replace").lower()
    return name if direct is not None else f"under-{name}"


def concat_streams(records: list[Record]) -> dict[str, bytes]:
    """Reassemble each connection's per-direction record chain into one byte string.

    A TCP segment boundary can split a field name from its value, which would leave a token
    nameable only in the reassembled stream. Records are keyed by the connection part of their
    source (the tap writes `<connection> client-headers`, `<connection> server-body`, ...).
    """
    streams: dict[str, bytearray] = {}
    for record in records:
        key = record.source.split(" ", 1)[0]
        streams.setdefault(key, bytearray()).extend(record.text)
    return {key: bytes(value) for key, value in streams.items()}


CONTEXT_NAMES = {
    "as-field-name": "protocol header name (a name, not a value)",
    "sec-websocket-key": "websocket handshake nonce (RFC 6455 4.1, unauthenticated by design)",
    "sec-websocket-accept": "websocket handshake accept (SHA-1 of key plus the RFC 6455 GUID)",
    "sec-websocket-extensions": "websocket extension parameter",
    "accept-encoding": "content-coding advertisement",
    "origin": "extension id in the Origin header (a public id, not a secret)",
    "chrome-extension": "extension id in a scheme/host header (a public id, not a secret)",
    "host": "host authority",
    "user-agent": "client user-agent string fragment",
    "accept": "media type",
    "content-type": "media type",
    "session_id": "relay session identifier (16 random bytes, hex-encoded)",
    "error": "protocol error code",
    "msg": "structured log message name",
    "log_ref": "relay log reference (truncated session id)",
}


def context_meaning(context: str) -> str:
    """Human-readable meaning of a field name, including inherited (under-) contexts."""
    if context in CONTEXT_NAMES:
        return CONTEXT_NAMES[context]
    if context.startswith("under-"):
        base = context[len("under-") :]
        if base in CONTEXT_NAMES:
            return f"{CONTEXT_NAMES[base]} (inside the {base} value)"
    return ""


def token_census(
    records: list[Record], secrets: list[Secret], refs: dict[str, str]
) -> tuple[list[str], list[str], list[str]]:
    """Enumerate the long opaque tokens on the wire and name each one.

    The census prints digests and lengths only, never a token value, so the listing itself is safe
    to commit. A token that cannot be named by context or matched to a known value is reported as
    unclassified: an unnamed bearer value on the wire is exactly what this sweep exists to catch.
    """
    value_of = {sha12(secret.value): secret.name for secret in secrets}
    digest_prefixes = sorted(refs.items(), key=lambda kv: kv[0])
    streams = concat_streams(records)
    table: dict[str, dict] = {}
    for record in records:
        stream_key = record.source.split(" ", 1)[0]
        for token in census_tokens(record.text):
            key = hashlib.sha256(token).hexdigest()
            row = table.setdefault(
                key,
                {
                    "length": len(token),
                    "groups": set(),
                    "kinds": set(),
                    "contexts": collections.Counter(),
                    "records": 0,
                },
            )
            row["groups"].add(record.group)
            row["kinds"].add(record.kind)
            row["records"] += 1
            # Name the token from the record it appears in, and again from the reassembled stream:
            # a segment boundary can separate a field name from its value.
            for text in (record.text, streams.get(stream_key, b"")):
                row["contexts"][token_context(text, token)] += 1
    listed: list[str] = []
    failures: list[str] = []
    notes: list[str] = []
    unnamed = 0
    for digest, row in sorted(table.items(), key=lambda kv: (-kv[1]["length"], kv[0])):
        name = value_of.get(digest[:12])
        klass = "unaccounted"
        label = ""
        if name:
            klass = next(secret.klass for secret in secrets if secret.name == name)
            label = f"known={name}"
        else:
            for ref_name, prefix in digest_prefixes:
                if digest.startswith(prefix):
                    klass = f"matches-digest-ref:{ref_name}"
                    label = "credential-fingerprint-match"
                    failures.append(
                        f"a {row['length']}-byte value whose sha256 matches the published fingerprint "
                        f"{ref_name} ({prefix}) is in the open on {sorted(row['groups'])} record(s)"
                    )
                    break
        if not label:
            counts = row["contexts"]
            named = {c for c in counts if context_meaning(c)}
            if "qr-payload" in row["kinds"] or "qr-payload-bytes" in row["kinds"]:
                label = "pairing payload a QR code encodes (anyone who can see the QR can read it)"
            elif named == {"as-field-name"}:
                label = CONTEXT_NAMES["as-field-name"]
            elif named:
                primary = max(named, key=lambda c: (counts[c], c))
                label = context_meaning(primary)
                if len(named) > 1:
                    label += " (also " + ", ".join(sorted(named - {primary})) + ")"
            elif row["kinds"] == {"control-close"}:
                label = "websocket close-frame reason phrase (RFC 6455 5.5.1)"
            else:
                label = "contexts=" + ",".join(sorted(counts))
                unnamed += 1
            sensitive = sorted(SENSITIVE_CONTEXTS & set(counts))
            if sensitive:
                failures.append(
                    f"a {row['length']}-byte token appears in the field(s) {sensitive} on "
                    f"{sorted(row['groups'])} record(s) with kind {sorted(row['kinds'])}"
                )
        listed.append(
            f"TOKEN sha256={digest[:12]} length={row['length']} class={klass} {label} "
            f"group={sorted(row['groups'])} kinds={sorted(row['kinds'])} records={row['records']}"
        )
    if unnamed:
        notes.append(
            f"{unnamed} long token(s) could not be named from field context; each is still listed "
            "individually by digest and length rather than summarised away"
        )
    return listed, failures, notes


def sweep(secrets: list[Secret], records: list[Record]) -> list[dict]:
    hits: list[dict] = []
    for secret in secrets:
        for form_name, needle in forms(secret.value):
            for record in records:
                if needle in record.text:
                    hits.append(
                        {
                            "secret": secret.name,
                            "class": secret.klass,
                            "form": form_name,
                            "source": record.source,
                            "kind": record.kind,
                            "group": record.group,
                            "needle_sha256": sha12(needle),
                        }
                    )
                for label, decoded in decoded_variants(record.text):
                    if secret.value in decoded:
                        hits.append(
                            {
                                "secret": secret.name,
                                "class": secret.klass,
                                "form": f"{form_name}->{label}" if form_name != "literal" else label,
                                "source": record.source,
                                "kind": record.kind,
                                "group": record.group,
                                "needle_sha256": sha12(secret.value),
                            }
                        )
    return hits


# ---------------------------------------------------------------- controls


def decoder_control() -> tuple[bool, list[str]]:
    """Encode a known frame set, decode it back, and require an exact match."""
    upgrade = b"GET /connect?session_id=00112233445566778899aabbccddeeff&role=phone HTTP/1.1\r\nHost: x\r\n\r\n"
    text = b'{"type":"peer_joined","role":"extension"}'
    binary_first = bytes(range(0, 40))
    binary_second = bytes(range(40, 80))
    big = bytes(range(0, 8)) * 100  # 800 bytes: needs the 64-bit length field on the server side

    def client_frame(payload: bytes, opcode: int, fin: bool = True, mask_key: bytes = b"\x01\x02\x03\x04") -> bytes:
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
        head += mask_key
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        return bytes(head) + masked

    def server_frame(payload: bytes, opcode: int) -> bytes:
        head = bytearray([0x80 | opcode])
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

    client_stream = (
        upgrade
        + client_frame(text, 0x1)
        + client_frame(binary_first, 0x2, fin=False)
        + client_frame(binary_second, 0x0)
        + client_frame(b"ping", 0x9)
        + client_frame(b"", 0x8)
    )
    server_stream = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: z\r\n\r\n" + server_frame(
        text, 0x1
    ) + server_frame(big, 0x2) + server_frame(b"pong", 0xA)

    up_http, up_rest = split_http(client_stream, "ctl", "client")
    down_http, down_rest = split_http(server_stream, "ctl", "server")
    records = (
        up_http
        + down_http
        + parse_frames(up_rest, "ctl client->relay", masked_expected=True)
        + parse_frames(down_rest, "ctl relay->client", masked_expected=False)
    )
    notes = [r for r in records if r.kind == "decoder-note"]
    got = {
        "text": [r.text for r in records if r.kind == "text"],
        "binary": [r.text for r in records if r.kind == "binary"],
        "control": [r.kind for r in records if r.kind.startswith("control-")],
        "http": len([r for r in records if r.kind in ("http-headers", "http-body")]),
    }
    want = {
        "text": [text, text],
        "binary": [binary_first + binary_second, big],
        "control": ["control-ping", "control-close", "control-pong"],
        "http": 2,
    }
    problems: list[str] = []
    if got["text"] != want["text"]:
        problems.append(f"text frames decoded {[len(x) for x in got['text']]} frames, want 2 identical payloads")
    if got["binary"] != want["binary"]:
        problems.append(
            f"binary frames decoded {[len(x) for x in got['binary']]} frames, want a 80-byte reassembly and an 800-byte frame"
        )
    if sorted(got["control"]) != sorted(want["control"]):
        problems.append(f"control frames {got['control']}, want ping, close and pong")
    if got["http"] != want["http"]:
        problems.append(f"http records {got['http']}, want the client request and the 101 response")
    if notes:
        problems.append(f"decoder reported: {notes[0].text.decode('utf-8', 'replace')[:200]}")
    return (not problems, problems)


def encoding_control(secrets: list[Secret]) -> tuple[bool, list[str]]:
    """Every form this sweep looks for must be findable when it is present."""
    problems: list[str] = []
    for secret in secrets:
        corpus: list[Record] = []
        for index, (form_name, needle) in enumerate(forms(secret.value)):
            corpus.append(Record(source=f"ctl:{secret.name}:{form_name}", kind="ctl", text=b"x" + needle + b"y"))
        found = {
            hit["form"].split("->")[0]
            for hit in sweep([secret], corpus)
            if hit["secret"] == secret.name
        }
        missing = sorted({name for name, _ in forms(secret.value)} - found)
        if missing:
            problems.append(f"{secret.name}: forms not found in a corpus that contains them: {', '.join(missing)}")
        if len(corpus) != len(forms(secret.value)):
            problems.append(f"control corpus for {secret.name} built {len(corpus)} of {len(forms(secret.value))} forms")
    return (not problems, problems)


def payload_control() -> tuple[bool, list[str]]:
    """Prove the pairing-payload layout (PROTOCOL.md 4.8) is readable and searchable in raw form.

    The 16 session bytes and the 32 public-key bytes travel inside the payload unencoded, so a
    substring search over the base64url text a QR code carries cannot see them. This control builds a
    payload, reads its fields back, and requires the session id to be found in the decoded bytes and
    not in the encoded text: that is the distinction the live sweep depends on.
    """
    problems: list[str] = []
    session = bytes(range(16))
    public_key = bytes(range(32, 64))
    origin = b"http://127.0.0.1:8099"
    expiry = 1796230103
    binary = b"\x01" + session + public_key + bytes([len(origin)]) + origin + expiry.to_bytes(4, "big")
    text = base64.urlsafe_b64encode(binary).rstrip(b"=")
    fields = qr_payload_fields(text)
    if fields is None:
        return False, ["payload control: the 4.8 payload built by this control was not recognised"]
    want = {
        "session_hex": session.hex(),
        "public_key_sha12": sha12(public_key),
        "origin_sha12": sha12(origin),
        "origin_bytes": len(origin),
        "expiry": expiry,
        "binary_bytes": len(binary),
        "text_chars": len(text),
    }
    for key, value in want.items():
        if fields.get(key) != value:
            problems.append(f"payload control: field {key} read as {fields.get(key)!r}, want {value!r}")
    records = [
        Record(source="ctl:payload-text", kind="qr-payload", text=text, note="control", group="qr"),
        Record(source="ctl:payload-bytes", kind="qr-payload-bytes", text=binary, note="control", group="qr"),
    ]
    control_secrets = [
        Secret("ctl-session", "bearer-identifier", session.hex().encode("ascii")),
        Secret("ctl-origin", "origin-binding-value", origin),
    ]
    hits = sweep(control_secrets, records)
    seen = {(h["secret"], h["kind"], h["form"].split("->")[0]) for h in hits}
    if ("ctl-session", "qr-payload-bytes", "raw-bytes-of-hex-text") not in seen:
        problems.append("payload control: the session id was not found in the decoded payload bytes")
    in_text = [row for row in seen if row[0] == "ctl-session" and row[1] == "qr-payload"]
    if in_text:
        problems.append(
            "payload control: the session id matched the encoded payload text, so the raw-form "
            "control would not prove the decoded search is what finds it"
        )
    if ("ctl-origin", "qr-payload-bytes", "literal") not in seen:
        problems.append("payload control: the origin field was not found in the decoded payload bytes")
    return (not problems, problems)


def negative_control(secrets: list[Secret], records: list[Record]) -> tuple[bool, list[str]]:
    decoy = os.urandom(24)
    secret = Secret("decoy", "credential-secret", decoy)
    hits = sweep([secret], records)
    if hits:
        return False, [f"decoy value of {len(decoy)} random bytes matched {len(hits)} record(s)"]
    return True, []


SELF_SCAN_EXEMPT_CLASSES = {"origin-binding-value"}


def self_scan(secrets: list[Secret], script_paths: list[str]) -> tuple[bool, list[str], list[str]]:
    """Check that no value the sweep learned at run time is baked into a committed script.

    The point is to catch a live token or credential ending up in a file that gets pushed. A login
    origin is deliberately excluded: it is the clear-text URL a pairing payload publishes and 6.2
    binds a session to, so scripts are allowed to name it. The exemption is reported, not silent, and
    the origin class rule still bars it from a relay log.
    """
    problems: list[str] = []
    exempt: list[str] = []
    for path in script_paths:
        if not os.path.isfile(path):
            continue
        with open(path, "rb") as handle:
            body = handle.read()
        for secret in secrets:
            if secret.klass in SELF_SCAN_EXEMPT_CLASSES:
                exempt.append(secret.name)
                continue
            for form_name, needle in forms(secret.value):
                if needle in body:
                    problems.append(f"{path} contains {secret.name} in form {form_name}")
    return (not problems, problems, sorted(set(exempt)))


# ---------------------------------------------------------------- main


def main() -> int:
    parser = argparse.ArgumentParser(description="search wire and log plaintext for secret values")
    parser.add_argument("--capture", action="append", default=[], help="tap capture JSONL (repeat once per run)")
    parser.add_argument("--log", action="append", default=[], help="local harness log to search (repeat)")
    parser.add_argument(
        "--relay-log",
        action="append",
        default=[],
        help="log the relay itself wrote (repeat); judged stricter than a harness log",
    )
    parser.add_argument(
        "--digest",
        action="append",
        default=[],
        help="name=<hex fingerprint> to test candidate values against (repeat)",
    )
    parser.add_argument("--secrets-file", required=True, help="scratch JSON written by the pairing probe")
    parser.add_argument("--self", action="append", default=[], help="script to scan for committed secret values")
    parser.add_argument("--label", default="ws-plaintext-sweep")
    args = parser.parse_args()

    label = args.label
    say = lambda *parts: print(f"{label}: {' '.join(str(p) for p in parts)}")

    if not args.capture:
        say("REFUSED: at least one --capture is required")
        return 2
    for path in args.capture + [args.secrets_file]:
        if not os.path.isfile(path):
            say(f"REFUSED: {path} is not a file")
            return 2

    with open(args.secrets_file, "rb") as handle:
        payload = json.loads(handle.read().decode("utf-8"))
    secrets = [Secret(str(v["name"]), str(v["kind"]), str(v["value"]).encode("utf-8")) for v in payload.get("values", [])]
    if not secrets:
        say("REFUSED: the secrets file carries no values")
        return 2

    wire_records, stats = load_capture(args.capture[0])
    for extra in args.capture[1:]:
        more, more_stats = load_capture(extra)
        wire_records.extend(more)
        for key, value in more_stats.items():
            if isinstance(value, int):
                stats[key] = stats.get(key, 0) + value
        stats["lines"] += more_stats["lines"]
    log_records = load_logs(args.log) + load_logs(args.relay_log, group="relay")
    for addition in payload.get("corpus_additions", []):
        qr_text = str(addition["value"]).encode("utf-8")
        wire_records.append(
            Record(
                source=f"qr:{addition['name']}",
                kind="qr-payload",
                text=qr_text,
                note="the pairing payload a scan would hand the phone",
                group="qr",
            )
        )
        # The payload is a binary layout inside a base64url string (PROTOCOL.md 4.8). Searching only
        # the encoded text would miss a value the protocol carries as raw bytes, and the 16-byte
        # session id is exactly such a value. So the bytes a phone reconstructs are searched too.
        for pad in (b"=" * (-len(qr_text) % 4), b""):
            try:
                decoded = base64.urlsafe_b64decode(qr_text + pad)
            except binascii.Error:
                continue
            if decoded:
                wire_records.append(
                    Record(
                        source=f"qr:{addition['name']}#bytes",
                        kind="qr-payload-bytes",
                        text=decoded,
                        note="the same payload as the raw bytes a phone reconstructs from that text",
                        group="qr",
                    )
                )
                break

    say(
        f"capture lines={stats['lines']} connections={stats['connections']} "
        f"bytes_client_to_relay={stats['bytes_to_relay']} bytes_relay_to_client={stats['bytes_from_relay']} "
        f"tap_errors={stats['tap_errors']}"
    )
    kinds: dict[str, int] = {}
    for record in wire_records:
        kinds[record.kind] = kinds.get(record.kind, 0) + 1
    say("wire records:", len(wire_records), dict(sorted(kinds.items())))
    say("log records:", len(log_records))

    decoder_ok, decoder_problems = decoder_control()
    say("decoder control:", "PASS" if decoder_ok else "FAIL", decoder_problems)

    payload_ok, payload_problems = payload_control()
    say("payload control:", "PASS" if payload_ok else "FAIL", payload_problems)

    encoding_ok, encoding_problems = encoding_control(secrets)
    say("encoding control:", "PASS" if encoding_ok else "FAIL", encoding_problems)

    negative_ok, negative_problems = negative_control(secrets, wire_records + log_records)
    say("negative control:", "PASS" if negative_ok else "FAIL", negative_problems)

    self_ok, self_problems, self_exempt = self_scan(secrets, args.self)
    say("self scan:", "PASS" if self_ok else "FAIL", self_problems)
    if self_exempt:
        say(
            f"self scan exemption: {len(self_exempt)} corpus value(s) of class "
            f"{sorted(SELF_SCAN_EXEMPT_CLASSES)} ({self_exempt}) are not treated as committed-secret "
            "material, because a login origin is published in the clear by design"
        )

    hits = sweep(secrets, wire_records + log_records)
    say("hits:", len(hits))
    for hit in hits:
        say(
            "HIT",
            f"secret={hit['secret']} class={hit['class']} form={hit['form']} "
            f"needle_sha256={hit['needle_sha256']} source={hit['source']} kind={hit['kind']} "
            f"group={hit['group']}",
        )

    failures: list[str] = (
        list(decoder_problems) + list(payload_problems) + list(encoding_problems) + list(negative_problems) + list(self_problems)
    )

    # The pairing payload is a binary layout inside a base64url string, so its fields are read out
    # here rather than searched for: that is the only way to see the 16 raw session bytes and the
    # 32 raw public-key bytes a phone would get from a scan.
    qr_payloads: list[dict] = []
    for record in wire_records:
        if record.group != "qr":
            continue
        if record.kind == "qr-payload-bytes":
            # This record is the decoded form of the record above; parsing it again would report the
            # same payload twice.
            continue
        fields = qr_payload_fields(record.text)
        if fields is None:
            failures.append(f"{record.source} is not a pairing payload in the 4.8 layout")
            continue
        qr_payloads.append(fields)
        say(
            f"QR PAYLOAD source={record.source} version=1 binary_bytes={fields['binary_bytes']} "
            f"text_chars={fields['text_chars']} session_sha256={fields['session_sha12']} "
            f"public_key_sha256={fields['public_key_sha12']} origin_bytes={fields['origin_bytes']} "
            f"origin_sha256={fields['origin_sha12']} expiry_unix={fields['expiry']}"
        )

    failures.extend(relay_log_hygiene(wire_records, log_records, say))

    for secret in secrets:
        mine = [h for h in hits if h["secret"] == secret.name]
        wire_hits = [h for h in mine if h["group"] == "wire"]
        log_hits = [h for h in mine if h["group"] in ("log", "relay")]
        relay_hits = [h for h in mine if h["group"] == "relay"]
        local_hits = [h for h in mine if h["group"] == "log"]
        qr_hits = [h for h in mine if h["group"] == "qr"]
        say(
            f"RESULT secret={secret.name} class={secret.klass} sha256={sha12(secret.value)} "
            f"wire_hits={len(wire_hits)} log_hits={len(log_hits)} relay_log_hits={len(relay_hits)} "
            f"qr_hits={len(qr_hits)} forms={sorted({h['form'] for h in mine})}"
        )
        if secret.klass in ("credential-secret", "credential-table-canary", "derived-key-must-stay-derivable"):
            if mine:
                failures.append(
                    f"{secret.name} ({secret.klass}) appeared in {len(mine)} record(s), "
                    f"first at {mine[0]['source']} in form {mine[0]['form']}"
                )
        elif secret.klass == "wire-expected-logs-forbidden":
            if log_hits:
                failures.append(f"{secret.name} appeared in {len(log_hits)} log record(s): {[h['source'] for h in log_hits]}")
            if not wire_hits:
                failures.append(f"{secret.name} was expected on the wire (5.3 auth frame) and was not seen")
        elif secret.klass == "harness-visible-name":
            # The account name a harness types into a page is not a secret the way a password is: the
            # harness prints it in its own evidence by design. It is still barred from the wire, the
            # pairing payload and the relay's log, which is what PROTOCOL.md 6.1 asks for.
            if wire_hits or qr_hits:
                failures.append(
                    f"{secret.name} (harness-visible name) reached the wire or a pairing payload "
                    f"in {len(wire_hits) + len(qr_hits)} record(s)"
                )
            if relay_hits:
                failures.append(
                    f"{secret.name} appeared in {len(relay_hits)} relay-log record(s): "
                    f"{[h['source'] for h in relay_hits]}"
                )
            if local_hits:
                say(
                    f"note: {secret.name} is named in {len(local_hits)} local harness-evidence "
                    f"record(s); the harness prints the account name it fills, so this is reported "
                    f"rather than treated as a leak"
                )
        elif secret.klass == "origin-binding-value":
            # 6.2: the login origin is what a session is bound to, and it travels inside the pairing
            # payload. 5.7: it must never show up in a relay log. Both halves are measured here.
            digest = sha12(secret.value)
            carried = [fields for fields in qr_payloads if fields["origin_sha12"] == digest]
            if carried:
                say(
                    f"note: {secret.name} is the origin field of {len(carried)} pairing payload(s), "
                    "which is how 6.2 binds a session to one origin"
                )
            if relay_hits:
                failures.append(
                    f"{secret.name} (the login origin) appeared in {len(relay_hits)} relay-log "
                    "record(s), which 5.7 forbids"
                )
            if (wire_hits or relay_hits) and not carried:
                failures.append(
                    f"{secret.name} appeared on the wire or in a log but not as a pairing-payload "
                    "origin field, so the 6.2 binding would not be carried by the QR"
                )
        elif secret.klass == "bearer-identifier":
            # A session id is a bearer identifier: 4.8 puts it in the pairing payload and 5.2 in the
            # /connect URL, so the sweep expects to find it on the wire. 5.7 governs the relay's own
            # log stream, so a relay-log hit is a failure; a test harness printing session ids in its
            # own console output is outside 5.7's scope and is disclosed instead of asserted away.
            if not wire_hits:
                failures.append(
                    f"{secret.name} (session identifier) never reached the wire, so the capture "
                    "missed the pairing this sweep is written about"
                )
            in_payload = [
                fields
                for fields in qr_payloads
                if fields["session_hex"] == secret.value.decode("ascii", "replace").lower()
            ]
            if wire_hits and not in_payload:
                failures.append(
                    f"{secret.name} reached the wire but is not the session field of any pairing "
                    "payload, so the wire session and the QR a phone scanned do not agree"
                )
            if in_payload:
                say(
                    f"note: {secret.name} is the 16-byte session field of {len(in_payload)} pairing "
                    "payload(s), so the pairing blob a phone scans names this session"
                )
            if relay_hits:
                failures.append(
                    f"{secret.name} appeared in {len(relay_hits)} relay-log record(s), which 5.7 "
                    f"forbids: {[h['source'] for h in relay_hits]}"
                )
            if local_hits:
                say(
                    f"note: {secret.name} appears in {len(local_hits)} harness debug-log record(s) "
                    f"({sorted({h['source'] for h in local_hits})}); 5.7 governs the relay's log "
                    "stream, not a test harness's own console output, so this is disclosed here "
                    "rather than asserted away"
                )
        if secret.klass == "credential-secret" and qr_hits:
            failures.append(f"{secret.name} appeared in a pairing payload, which is a bearer string and must not carry it")

    try:
        refs = parse_digest_refs(args.digest)
    except ValueError as error:
        say("REFUSED:", str(error))
        return 2
    for name, value in (payload.get("digest_refs") or {}).items():
        try:
            refs.update(parse_digest_refs([f"{name}={value}"]))
        except ValueError as error:
            say("REFUSED:", str(error))
            return 2
    failures.extend(digest_matches(refs, wire_records + log_records, say))

    # What plaintext does cross the wire, in the open: every long token, each one named.
    census, census_failures, census_notes = token_census(wire_records, secrets, refs)
    known_count = sum(1 for line in census if " known=" in line)
    unnamed = sum(1 for line in census if " contexts=" in line)
    say(
        f"long tokens on the wire: {len(census)} distinct (hex or base64 runs of "
        f"{LONG_TOKEN_MIN} characters or more), matching a known secret: {known_count}, "
        f"named by the field they sit in: {len(census) - known_count - unnamed}, "
        f"not nameable from context: {unnamed}"
    )
    for line in census:
        say(line)
    for advisory in census_notes:
        say("note:", advisory)
    failures.extend(census_failures)

    if failures:
        say("SWEEP_FAIL")
        for problem in failures:
            say("failure:", problem)
        return 1
    say("SWEEP_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
