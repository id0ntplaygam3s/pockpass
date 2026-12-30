#!/usr/bin/env node
// Flattens the shared pockpass vectors into the flat case file the Phase 2 draft Kotlin
// crypto core consumes: android/crypto-core/testdata/vectors.tsv
//
// Everything here is derived from the committed corpora (docs/vectors/vectors.json,
// origins.json, cross-impl.json and cross-impl-bc.json). Nothing new is invented, so the
// Kotlin core is checked against the same bytes the Node and Bouncy Castle halves were
// checked against. The RFC 9180 rows are not duplicated: the Kotlin harness reads
// docs/vectors/jvm/hpke-cases.tsv directly (§11.2).
//
//   node docs/vectors/gen-kotlin-cases.mjs           # writes the case file
//   node docs/vectors/gen-kotlin-cases.mjs --print   # writes it and prints the rows
//
// No secrets, no network, no timestamps: the output is byte-deterministic.

import fs from "node:fs";
import path from "node:path";
import url from "node:url";
import crypto from "node:crypto";

const here = path.dirname(url.fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const outDir = path.join(repoRoot, "android", "crypto-core", "testdata");
const outPath = path.join(outDir, "vectors.tsv");

const readJson = (rel) => JSON.parse(fs.readFileSync(path.join(repoRoot, rel), "utf8"));

const vectors = readJson("docs/vectors/vectors.json");
const origins = readJson("docs/vectors/origins.json");
const nodeCases = readJson("docs/vectors/cross-impl.json");
const bcCases = readJson("docs/vectors/cross-impl-bc.json");

// Drift guard, rewritten for the shared-grammar corpus (DECISIONS D32): the corpus no
// longer carries a `divergences` list, so the guard is no longer a list comparison. Instead every
// rejected input carries, in its `reason` string, what each stack said, including the Kotlin side
// (`kotlin: https=<code> http=<code>`). Those per-case codes become a column of the case file, so the
// Kotlin harness can be held to the *reason* the corpus recorded and not merely to "some rejection".
// If the corpus changes shape and a reason cannot be extracted, that is an error here rather than a
// silently weaker row.
const kotlinReasonFor = (item) => {
  const match = /\bkotlin: https=(\S+) http=(\S+?)\)/.exec(item.reason ?? "");
  if (!match) {
    throw new Error(
      `origins.json case ${JSON.stringify(item.input)} is a reject case whose reason carries no kotlin verdict pair: ${JSON.stringify(item.reason)}`,
    );
  }
  return item.allow_http ? match[2] : match[1];
};

const rows = [];
// TSV fields are single-line, so the origin corpus (which deliberately contains newlines,
// tabs and NULs) is written with backslash escapes. android/crypto-core/src/.../Tsv.kt
// implements the same unescaping, and a field that cannot be represented is an error here
// rather than a silently mangled case.
const escapeField = (value) => {
  let out = "";
  for (const ch of value) {
    const cp = ch.codePointAt(0);
    if (ch === "\\") out += "\\\\";
    else if (ch === "\t") out += "\\t";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (cp < 0x20) out += `\\u${cp.toString(16).padStart(4, "0")}`;
    else out += ch;
  }
  return out;
};
const row = (...fields) => {
  const escaped = fields.map((f) => (f === null || f === undefined ? "" : escapeField(String(f))));
  for (const f of escaped) {
    if (f.includes("\t") || f.includes("\n") || f.includes("\r")) {
      throw new Error(`case field escaped incorrectly: ${JSON.stringify(f)}`);
    }
  }
  rows.push(escaped.join("\t"));
};
const hex = (value) => Buffer.from(value, "hex");
const lowerHex = (value) => String(value).toLowerCase();

// ── inputs shared by the QR and HPKE rows ──────────────────────────────────────
const inputs = vectors.inputs;
const mainQrBinary = hex(vectors.qr.binary_hex);
const mainOriginLen = Number(inputs.origin_length_bytes);
const window = vectors.qr.expiry_window;

// The documented vector's expiry is 1735689600; a scan at the moment the QR was drawn
// (now == expiry) is the neutral "now" for the positive rows.
const MAIN_NOW = Number(inputs.expiry_unix);

// ── QR parser rows (§4.8 steps 1-9) ────────────────────────────────────────────
row(
  "QR",
  "qr_main",
  vectors.qr.base64url,
  MAIN_NOW,
  "accept",
  inputs.session_id_hex,
  vectors.keys.ext_public_key_hex,
  inputs.origin,
  inputs.expiry_hex,
);

for (const v of window.vectors) {
  row(
    "QR",
    `qr_window_${v.now}_${v.expiry}`,
    v.payload_base64url,
    v.now,
    v.expect_reject ? "reject" : "accept",
    inputs.session_id_hex,
    vectors.keys.ext_public_key_hex,
    inputs.origin,
    (v.expiry >>> 0).toString(16).padStart(8, "0"),
  );
}

// Negative payloads: each one is a mutation of the well-formed main payload, so only the
// named defect differs. A parser that skips a validation step accepts one of these.
const mutate = (name, fn) => {
  const buf = Buffer.from(mainQrBinary);
  fn(buf);
  row("QRNEG", `qrneg_${name}`, name, buf.toString("base64url"), MAIN_NOW);
};
const reshape = (name, build) => row("QRNEG", `qrneg_${name}`, name, build().toString("base64url"), MAIN_NOW);

mutate("bad_version", (b) => {
  b[0] = 0x02; // step 3
});
mutate("origin_len_too_large", (b) => {
  b[49] = 200; // step 6: claims 200 origin bytes in a 78 byte payload
});
mutate("origin_len_zero", (b) => {
  b[49] = 0; // step 6: origin_len must account for every remaining byte
});
mutate("non_ascii_origin_bytes", (b) => {
  b[50] = 0xc3; // step 7: not a canonical origin, and not valid UTF-8 on its own
});
mutate("origin_trailing_dot", (b) => {
  b[50 + mainOriginLen - 1] = 0x2e; // step 7 / 7.4 rule 8: trailing dots are rejected, not stripped
});
reshape("short_payload", () => mainQrBinary.subarray(0, 53)); // step 2: below the 54 byte minimum
reshape("extra_trailing_byte", () => Buffer.concat([mainQrBinary, Buffer.from([0x00])])); // step 9

// Base64 encoding defects (§4.8 step 1): padding is not allowed, and the alphabet is
// base64url, not standard base64. A truncated string is also refused because it decodes to
// a payload of the wrong length.
const mainB64 = vectors.qr.base64url;
if (mainB64.length !== Math.ceil(mainQrBinary.length / 3) * 4) {
  throw new Error("unexpected base64url length for the main QR payload");
}
if (!mainB64.includes("-") || !mainB64.includes("_")) {
  throw new Error("the main payload no longer exercises the base64url alphabet");
}
row("QRNEG", "qrneg_base64url_padding", "base64url_padding", `${mainB64}==`, MAIN_NOW);
row("QRNEG", "qrneg_base64url_standard_alphabet", "base64url_standard_alphabet", mainB64.replace(/-/g, "+"), MAIN_NOW);
row("QRNEG", "qrneg_base64url_invalid_char", "base64url_invalid_char", `${mainB64.slice(0, 40)}*${mainB64.slice(41)}`, MAIN_NOW);
row("QRNEG", "qrneg_base64url_truncated", "base64url_truncated", mainB64.slice(0, -4), MAIN_NOW);

// ── info parameter rows (§4.3) ─────────────────────────────────────────────────
row(
  "INFO",
  "info_main",
  inputs.version_label,
  inputs.session_id_hex,
  inputs.origin,
  inputs.expiry_hex,
  inputs.info_raw_hex,
  inputs.info_hex,
);

// ── origin canonicalisation rows (§7.4) ───────────────────────────────────────
origins.cases.forEach((c, i) => {
  // The last field is the rejection code the corpus records for the Kotlin side, which is empty for an
  // accept case. It turns "the Kotlin core rejected something" into "the Kotlin core rejected this input
  // for the reason the corpus says it must be rejected for".
  row(
    "ORI",
    `ori_${String(i + 1).padStart(3, "0")}`,
    c.input,
    c.allow_http ? "1" : "0",
    c.expect_reject ? "reject" : "accept",
    c.expect_reject ? "" : c.expect,
    c.expect_reject ? kotlinReasonFor(c) : "",
  );
});

// ── credential layout rows (§7.1) ─────────────────────────────────────────────
for (const c of nodeCases.cases) {
  row("CRED", `cred_${c.id}`, c.plaintext_hex, c.inputs.username, c.inputs.password, c.id);
}

// Negative credential layouts: mutations of the documented 512-byte credential. Each one
// breaks a rule §7.1 states outright (total size, the reserved type byte, a length byte over
// its maximum, a field that is not valid UTF-8). Non-zero padding is deliberately NOT a case:
// §7.1 says the reader extracts each string with its length byte and ignores padding, so a
// stricter rule would be a spec change rather than a test.
const cred = hex(nodeCases.cases[0].plaintext_hex);
const credMutate = (name, build) => row("CREDNEG", `credneg_${name}`, name, build());
credMutate("truncated_511", () => cred.subarray(0, 511).toString("hex"));
credMutate("oversize_513", () => Buffer.concat([cred, Buffer.from([0x00])]).toString("hex"));
credMutate("bad_type_byte", () => Buffer.from(cred.map((b, i) => (i === 0 ? 0x00 : b))).toString("hex"));
credMutate("username_len_128", () => Buffer.from(cred.map((b, i) => (i === 1 ? 128 : b))).toString("hex"));
credMutate("password_len_128", () => Buffer.from(cred.map((b, i) => (i === 132 ? 128 : b))).toString("hex"));
credMutate("username_len_255", () => Buffer.from(cred.map((b, i) => (i === 1 ? 255 : b))).toString("hex"));
credMutate("username_invalid_utf8", () => Buffer.from(cred.map((b, i) => (i === 2 ? 0xff : b))).toString("hex"));
credMutate("password_invalid_utf8", () => Buffer.from(cred.map((b, i) => (i === 133 ? 0xff : b))).toString("hex"));

// ── HPKE rows (§4.5, §4.6, §4.7, §4.10) ───────────────────────────────────────
const caseById = new Map(nodeCases.cases.map((c) => [c.id, c]));

for (const c of nodeCases.cases) {
  row(
    "OPEN",
    `open_${c.id}`,
    c.skRm,
    c.pkRm,
    c.enc_hex,
    c.inputs.info_hex,
    c.ciphertext_hex,
    c.plaintext_hex,
    c.id,
  );
}

for (const e of nodeCases.export_cases) {
  const c = caseById.get(e.case);
  row(
    "EXPORT",
    `export_${e.id}`,
    c.skRm,
    c.pkRm,
    c.enc_hex,
    c.inputs.info_hex,
    e.exporter_context_hex,
    e.export_length_bytes,
    e.exported_value_hex,
    e.case,
  );
}

for (const a of nodeCases.ack_cases) {
  row(
    "ACK",
    `ack_${a.id}`,
    a.exporter_key_hex,
    a.nonce_hex,
    a.aad_hex,
    a.plaintext_hex,
    `${a.ciphertext_hex}${a.tag_hex}`,
    a.frame_hex,
    a.case,
    caseById.get(a.case).inputs.session_id_hex,
  );
}

const bcSealById = new Map(bcCases.seal_cases.map((s) => [s.id, s]));
for (const s of nodeCases.jvm_seal_cases) {
  const expected = bcSealById.get(s.id);
  if (!expected) {
    throw new Error(`no Bouncy Castle result for seal case ${s.id}`);
  }
  row(
    "SEAL",
    `seal_${s.id}`,
    s.skRm,
    s.pkRm,
    s.ikmE_hex,
    s.info_hex,
    s.plaintext_hex,
    expected.enc_hex,
    expected.ciphertext_hex,
    s.opens_case,
  );
}

for (const n of nodeCases.negative_cases) {
  if (n.variant.startsWith("ack_")) {
    row("NEGACK", `negack_${n.id}`, n.variant, n.key_hex, n.nonce_hex, n.aad_hex, n.pt_hex, n.ct_hex);
  } else {
    row("NEGHPKE", `neghpke_${n.id}`, n.variant, n.skRm, n.pkRm, n.enc_hex, n.info_hex, n.ct_hex);
  }
}

// ── write ──────────────────────────────────────────────────────────────────────
const header = [
  "# pockpass Phase 2 draft Kotlin crypto-core case file, generated by docs/vectors/gen-kotlin-cases.mjs",
  "# every hex field is lowercase hex; empty means not applicable",
  "# text fields escape \\ as \\\\, tab as \\t, newline as \\n, CR as \\r and other control characters as \\u00xx",
  "# RFC 9180 rows are NOT duplicated here: the harness reads docs/vectors/jvm/hpke-cases.tsv",
  "# QR\t<id>\t<payload_base64url>\t<now>\t<accept|reject>\t<session_id_hex>\t<public_key_hex>\t<origin>\t<expiry_hex>",
  "# QRNEG\t<id>\t<variant>\t<payload_base64url>\t<now>",
  "# INFO\t<id>\t<version_label>\t<session_id_hex>\t<origin>\t<expiry_hex>\t<info_raw_hex>\t<info_hex>",
  "# ORI\t<id>\t<input>\t<allow_http>\t<accept|reject>\t<expect>\t<kotlin_reject_code>   (the code the corpus records for the Kotlin side)",
  "# CRED\t<id>\t<credential_hex>\t<username>\t<password>\t<case>",
  "# CREDNEG\t<id>\t<variant>\t<credential_hex>",
  "# OPEN\t<id>\t<skRm>\t<pkRm>\t<enc>\t<info>\t<ct>\t<plaintext>\t<case>",
  "# EXPORT\t<id>\t<skRm>\t<pkRm>\t<enc>\t<info>\t<exporter_context>\t<L>\t<expected>\t<case>",
  "# ACK\t<id>\t<key>\t<nonce>\t<aad>\t<plaintext>\t<ct_with_tag>\t<frame>\t<case>\t<session_id_hex>",
  "# SEAL\t<id>\t<skRm>\t<pkRm>\t<ikmE>\t<info>\t<plaintext>\t<enc_expected>\t<ct_expected>\t<case>   (expected bytes come from Bouncy Castle)",
  "# NEGHPKE\t<id>\t<variant>\t<skRm>\t<pkRm>\t<enc>\t<info>\t<ct>",
  "# NEGACK\t<id>\t<variant>\t<key>\t<nonce>\t<aad>\t<plaintext>\t<ct_with_tag>",
];
const body = `${header.join("\n")}\n${rows.join("\n")}\n`;
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(outPath, body);

const counts = {};
for (const r of rows) {
  const kind = r.split("\t")[0];
  counts[kind] = (counts[kind] ?? 0) + 1;
}
const sha = crypto.createHash("sha256").update(body).digest("hex");
console.log(`wrote ${outPath.slice(repoRoot.length + 1)}: ${rows.length} cases`);
console.log(`  ${Object.entries(counts).map(([k, v]) => `${k}=${v}`).join(" ")}`);
console.log(`  sha256 ${sha}`);

if (process.argv.includes("--print")) {
  for (const r of rows) {
    console.log(r.slice(0, 160));
  }
}
