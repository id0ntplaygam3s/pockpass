/**
 * Shared case construction for the cross-implementation HPKE gate
 * (docs/vectors/gen-cross-impl.mjs and docs/vectors/verify-cross-impl.mjs).
 *
 * The point of this module is that the two consumers cannot disagree: one set of
 * inputs produces one set of expected values, which the Node hpke-js reference
 * computes here and the JVM Bouncy Castle reference recomputes from
 * docs/vectors/jvm/hpke-cases.tsv. Anything that does not match byte for byte is
 * a gate failure, not a documentation difference.
 *
 * Everything in here follows PROTOCOL.md 4.3 (info), 4.5/4.6 (HPKE base mode
 * seal and open), 4.7 (exporter-keyed ack) and 7.1 (512-byte credential).
 */

import crypto from 'node:crypto';
import { Aes128Gcm, Aes256Gcm, CipherSuite, HkdfSha256 } from '@hpke/core';
import { DhkemX25519HkdfSha256 } from '@hpke/dhkem-x25519';

export const PROTOCOL_VERSION = '3.3.0-draft';
export const VERSION_LABEL = 'pockpass-v1';
export const EXPORTER_CONTEXT = 'pockpass-ack-exporter';
export const ACK_AAD = 'pockpass-ack';
export const CREDENTIAL_SIZE = 512;

// The recipient (extension) long-term key seed and the sender (phone) ephemeral
// key seed are the same fixed seeds docs/vectors/gen-vectors.js uses, so the
// cross-implementation gate exercises the same keys as the documented vectors.
export const RECIPIENT_SEEDS = {
  bank: '7357bc70e6c39c9fb33488b6378c36a628fd5beef3c8b8d9d6e3f35e5f6bb624',
  idn: '2f8c1d4b9a0e67c35b1d8f24a6c0e9b7d3f5a8c1e4b709d26f3a8c5e0b1d74f2',
  port: '5b1e9c74d2a60f83c19e4b7d0a53c8f26e91b4d70a3c8f5e2b6901d74a8c3b0f',
  boundary: 'c47f1a9b0d3e86c52a7f0b4d9e1c83a65f0b7d2e9c4a18f30b6d8e5c2a7f0b41',
  empty: '9e2b7c04d1a8f36b5c0e7d4a19f2b8c05e3d7a1c94f0b6d8e2a5c7f10b3d9e64',
};

export const EPHEMERAL_SEEDS = {
  primary: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2',
  alt: 'd2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3',
  boundary: '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0',
};

export const hex = (bytes) =>
  Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
export const unhex = (h) => {
  if (typeof h !== 'string' || h.length % 2 !== 0 || /[^0-9a-f]/.test(h)) {
    throw new Error(`not a lowercase hex string: ${JSON.stringify(h)}`);
  }
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
};
const utf8 = (s) => new TextEncoder().encode(s);

const len32be = (n) => new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
const concat = (...parts) => {
  const total = parts.reduce((n, p) => n + p.byteLength, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.byteLength;
  }
  return out;
};

/** PROTOCOL.md 4.3: info = SHA-256(label || len||session_id || len||origin || len||expiry) */
export async function buildInfo({ sessionIdHex, origin, expiryHex }) {
  const raw = concat(
    utf8(VERSION_LABEL),
    len32be(sessionIdHex.length),
    utf8(sessionIdHex),
    len32be(origin.length),
    utf8(origin),
    len32be(expiryHex.length),
    utf8(expiryHex)
  );
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
  return { raw, info: digest };
}

/** PROTOCOL.md 7.1 fixed 512-byte credential layout. Origin is not a field. */
export function buildCredential({ username, password }) {
  const user = utf8(username);
  const pass = utf8(password);
  if (user.byteLength > 127 || pass.byteLength > 127) {
    throw new Error('username and password are each limited to 127 bytes');
  }
  const cred = new Uint8Array(CREDENTIAL_SIZE); // zero filled: covers both pads
  cred[0] = 0x01; // type = username/password
  cred[1] = user.byteLength;
  cred.set(user, 2);
  cred[132] = pass.byteLength;
  cred.set(pass, 133);
  return cred;
}

/** PROTOCOL.md 4.7 ack plaintext: status, 4-byte session prefix, error code, reserved. */
export function buildAckPlaintext(sessionIdHex, status = 0x00, errorCode = 0x00) {
  const pt = new Uint8Array(31);
  pt[0] = status;
  pt.set(unhex(sessionIdHex).slice(0, 4), 1);
  pt[5] = errorCode;
  return pt;
}

const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));

/** Deterministic ack nonce so the JVM side is given the same value and the case is reproducible. */
async function ackNonce(caseId) {
  const d = await sha256(utf8(`pockpass-ack-nonce|${caseId}`));
  return d.slice(0, 12);
}

export function suite(aeadId = 2) {
  return new CipherSuite({
    kem: new DhkemX25519HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: aeadId === 1 ? new Aes128Gcm() : new Aes256Gcm(),
  });
}

async function keypair(seedHex) {
  const s = suite();
  const kp = await s.kem.deriveKeyPair(unhex(seedHex));
  return {
    kp,
    skRm: hex(new Uint8Array(await s.kem.serializePrivateKey(kp.privateKey))),
    pkRm: hex(new Uint8Array(await s.kem.serializePublicKey(kp.publicKey))),
  };
}

/**
 * The credential cases the JVM must open, the exporter derivations it must
 * reproduce, the ack AEAD frames both sides must produce identically, the cases
 * the JVM seals for Node to open, and the cases both must reject.
 */
export async function buildCases() {
  const s = suite(2);
  const specs = [
    {
      id: 'cred_bank_example',
      note: 'the documented vectors: admin / 16-char password / https origin',
      seedKey: 'bank',
      ephKey: 'primary',
      sessionIdHex: 'a3a4a5a6a7a8a9aaabacadaeafb0b1b2',
      origin: 'https://bank.example.com',
      expiryHex: '67748580',
      username: 'admin',
      password: 'xK9#mP2$vL5nQ8wR',
    },
    {
      id: 'cred_idn_punycode',
      note: 'punycode origin from the accepted half of the origins corpus',
      seedKey: 'idn',
      ephKey: 'alt',
      sessionIdHex: '0b1c2d3e4f5061728394a5b6c7d8e9fa',
      origin: 'https://xn--mnchen-3ya.example',
      expiryHex: '6774859a',
      username: 'm\u00fcller',
      password: 'Sich3r-Pa$$wort-7!',
    },
    {
      id: 'cred_nonstandard_port',
      note: 'scheme + host + non-standard port is what the info binds',
      seedKey: 'port',
      ephKey: 'boundary',
      sessionIdHex: 'f0e1d2c3b4a5968778695a4b3c2d1e0f',
      origin: 'https://example.com:8443',
      expiryHex: '67748610',
      username: 'root',
      password: 'p',
    },
    {
      id: 'cred_field_length_boundary',
      note: '127-byte username and 127-byte password: the 7.1 length maximums',
      seedKey: 'boundary',
      ephKey: 'primary',
      sessionIdHex: '11223344556677889900aabbccddeeff',
      origin: 'https://bank.example.com',
      expiryHex: '67748620',
      username: 'u'.repeat(127),
      password: 'p'.repeat(127),
    },
    {
      id: 'cred_empty_fields',
      note: 'zero-length username and password: pads fill the whole block',
      seedKey: 'empty',
      ephKey: 'alt',
      sessionIdHex: 'deadbeefcafebabe0123456789abcdef',
      origin: 'https://bank.example.com',
      expiryHex: '67748630',
      username: '',
      password: '',
    },
  ];

  const openCases = [];
  const exportCases = [];
  const ackCases = [];

  for (const spec of specs) {
    const recipient = await keypair(RECIPIENT_SEEDS[spec.seedKey]);
    const ephemeral = await keypair(EPHEMERAL_SEEDS[spec.ephKey]);
    const { raw, info } = await buildInfo(spec);
    const plaintext = buildCredential(spec);
    const sender = await s.createSenderContext({
      recipientPublicKey: recipient.kp.publicKey,
      info: info,
      ekm: ephemeral.kp,
    });
    const enc = new Uint8Array(sender.enc);
    const ct = new Uint8Array(await sender.seal(plaintext));

    openCases.push({
      id: spec.id,
      note: spec.note,
      inputs: {
        version_label: VERSION_LABEL,
        session_id_hex: spec.sessionIdHex,
        origin: spec.origin,
        expiry_hex: spec.expiryHex,
        username: spec.username,
        password: spec.password,
        info_raw_hex: hex(raw),
        info_hex: hex(info),
      },
      recipient_seed_hex: RECIPIENT_SEEDS[spec.seedKey],
      ephemeral_seed_hex: EPHEMERAL_SEEDS[spec.ephKey],
      skRm: recipient.skRm,
      pkRm: recipient.pkRm,
      ikmE_hex: EPHEMERAL_SEEDS[spec.ephKey],
      skEm: ephemeral.skRm,
      pkEm: ephemeral.pkRm,
      enc_hex: hex(enc),
      plaintext_hex: hex(plaintext),
      plaintext_length_bytes: plaintext.byteLength,
      ciphertext_hex: hex(ct),
      ciphertext_length_bytes: ct.byteLength,
      tag_length_bytes: ct.byteLength - plaintext.byteLength,
      frame_hex: hex(concat(enc, ct)),
      frame_length_bytes: enc.byteLength + ct.byteLength,
    });

    const recipientCtx = await s.createRecipientContext({
      recipientKey: recipient.kp.privateKey,
      enc: enc,
      info: info,
    });
    for (const ctxLabel of [EXPORTER_CONTEXT, '']) {
      const value = new Uint8Array(await recipientCtx.export(utf8(ctxLabel), 32));
      exportCases.push({
        id: `${spec.id}__export_${ctxLabel === '' ? 'empty_context' : 'ack_key'}`,
        case: spec.id,
        exporter_context_utf8: ctxLabel,
        exporter_context_hex: hex(utf8(ctxLabel)),
        export_length_bytes: 32,
        exported_value_hex: hex(value),
      });
    }

    const ackKey = unhex(
      exportCases.find((e) => e.id === `${spec.id}__export_ack_key`).exported_value_hex
    );
    const ackPt = buildAckPlaintext(spec.sessionIdHex);
    const nonce = await ackNonce(spec.id);
    const cipher = crypto.createCipheriv('aes-256-gcm', ackKey, nonce);
    cipher.setAAD(utf8(ACK_AAD));
    const ackBody = concat(cipher.update(ackPt), cipher.final());
    const ackTag = cipher.getAuthTag();
    ackCases.push({
      id: `${spec.id}__ack`,
      case: spec.id,
      exporter_key_hex: hex(ackKey),
      nonce_hex: hex(nonce),
      nonce_length_bytes: nonce.byteLength,
      aad_utf8: ACK_AAD,
      aad_hex: hex(utf8(ACK_AAD)),
      plaintext_hex: hex(ackPt),
      plaintext_length_bytes: ackPt.byteLength,
      ciphertext_hex: hex(ackBody),
      tag_hex: hex(ackTag),
      frame_hex: hex(concat(nonce, ackBody, ackTag)),
      frame_length_bytes: nonce.byteLength + ackBody.byteLength + ackTag.byteLength,
    });
  }

  // The JVM seals these and Node opens them: the reverse direction of the gate.
  // The JVM seals these with its own ephemeral seed, which is deliberately not
  // any seed Node used above: Bouncy Castle has to produce a frame the Node
  // reference has never seen and Node still has to open it.
  const sealCases = [];
  for (const spec of specs) {
    const recipient = await keypair(RECIPIENT_SEEDS[spec.seedKey]);
    const ephSeed = hex(await sha256(utf8(`pockpass-jvm-seal|${spec.id}`)));
    sealCases.push({
      id: `jvm_seal_${spec.id}`,
      opens_case: spec.id,
      note: 'sealed by Bouncy Castle with deriveKeyPair(ikmE); Node must open the frame it produced',
      info_hex: openCases.find((c) => c.id === spec.id).inputs.info_hex,
      recipient_seed_hex: RECIPIENT_SEEDS[spec.seedKey],
      skRm: recipient.skRm,
      pkRm: recipient.pkRm,
      ikmE_hex: ephSeed,
      plaintext_hex: hex(buildCredential(spec)),
    });
  }

  // Both implementations must refuse all of these.
  const bank = openCases[0];
  const wrongOrigin = await buildInfo({
    sessionIdHex: bank.inputs.session_id_hex,
    origin: 'https://evil.example.com',
    expiryHex: bank.inputs.expiry_hex,
  });
  const wrongKeySeed = 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff';
  const wrongKey = await keypair(wrongKeySeed);
  const otherCase = openCases[1];
  const tampered = unhex(bank.ciphertext_hex);
  tampered[20] ^= 0x01;
  const negativeCases = [
    {
      id: 'neg_wrong_info_origin',
      variant: 'wrong_info',
      reason: 'origin is bound through info, so a credential sealed for one origin must not open at another (4.3, 7.1)',
      recipient_seed_hex: RECIPIENT_SEEDS.bank,
      skRm: bank.skRm,
      pkRm: bank.pkRm,
      enc_hex: bank.enc_hex,
      info_hex: hex(wrongOrigin.info),
      ct_hex: bank.ciphertext_hex,
    },
    {
      id: 'neg_wrong_recipient_key',
      variant: 'wrong_key',
      reason: 'a different recipient private key must not open the credential (4.6)',
      recipient_seed_hex: wrongKeySeed,
      skRm: wrongKey.skRm,
      pkRm: wrongKey.pkRm,
      enc_hex: bank.enc_hex,
      info_hex: bank.inputs.info_hex,
      ct_hex: bank.ciphertext_hex,
    },
    {
      id: 'neg_tampered_ciphertext',
      variant: 'tampered_ct',
      reason: 'one flipped ciphertext byte must fail authentication',
      recipient_seed_hex: RECIPIENT_SEEDS.bank,
      skRm: bank.skRm,
      pkRm: bank.pkRm,
      enc_hex: bank.enc_hex,
      info_hex: bank.inputs.info_hex,
      ct_hex: hex(tampered),
    },
    {
      id: 'neg_truncated_tag',
      variant: 'truncated_ct',
      reason: 'a 15-byte tag is not a valid AEAD frame',
      recipient_seed_hex: RECIPIENT_SEEDS.bank,
      skRm: bank.skRm,
      pkRm: bank.pkRm,
      enc_hex: bank.enc_hex,
      info_hex: bank.inputs.info_hex,
      ct_hex: bank.ciphertext_hex.slice(0, -2),
    },
    {
      id: 'neg_appended_ciphertext',
      variant: 'extended_ct',
      reason: 'extra trailing bytes are not part of the frame',
      recipient_seed_hex: RECIPIENT_SEEDS.bank,
      skRm: bank.skRm,
      pkRm: bank.pkRm,
      enc_hex: bank.enc_hex,
      info_hex: bank.inputs.info_hex,
      ct_hex: bank.ciphertext_hex + '00',
    },
    {
      id: 'neg_foreign_encapsulation',
      variant: 'foreign_enc',
      reason: 'enc from another session must not authenticate this ciphertext',
      recipient_seed_hex: RECIPIENT_SEEDS.bank,
      skRm: bank.skRm,
      pkRm: bank.pkRm,
      enc_hex: otherCase.enc_hex,
      info_hex: bank.inputs.info_hex,
      ct_hex: bank.ciphertext_hex,
    },
    {
      id: 'neg_replay_second_open',
      variant: 'replay_open',
      reason: 'the second open of the same frame on the same context must fail: the 4.6 replay defence',
      recipient_seed_hex: RECIPIENT_SEEDS.bank,
      skRm: bank.skRm,
      pkRm: bank.pkRm,
      enc_hex: bank.enc_hex,
      info_hex: bank.inputs.info_hex,
      ct_hex: bank.ciphertext_hex,
    },
    {
      id: 'neg_ack_wrong_aad',
      variant: 'ack_wrong_aad',
      reason: 'the ack AAD is the literal "pockpass-ack"; anything else must fail (4.7)',
      key_hex: ackCases[0].exporter_key_hex,
      nonce_hex: ackCases[0].nonce_hex,
      aad_hex: hex(utf8('pockpass-ack2')),
      pt_hex: ackCases[0].plaintext_hex,
      ct_hex: ackCases[0].ciphertext_hex + ackCases[0].tag_hex,
    },
    {
      id: 'neg_ack_wrong_key',
      variant: 'ack_wrong_key',
      reason: 'a key from a different exporter context must not authenticate the ack',
      key_hex: exportCases.find((e) => e.id === 'cred_bank_example__export_empty_context').exported_value_hex,
      nonce_hex: ackCases[0].nonce_hex,
      aad_hex: ackCases[0].aad_hex,
      pt_hex: ackCases[0].plaintext_hex,
      ct_hex: ackCases[0].ciphertext_hex + ackCases[0].tag_hex,
    },
  ];

  return { openCases, exportCases, ackCases, sealCases, negativeCases };
}

/** Node-side execution of every case: seals, opens, exports and refusals. */
export async function runNodeCases(cases) {
  const s = suite(2);
  const results = { sealed: [], opened: [], exports: [], acks: [], rejected: [], errors: [] };

  for (const c of cases.openCases) {
    const recipient = await keypair(c.recipient_seed_hex);
    const ephemeral = await keypair(c.ephemeral_seed_hex);
    if (recipient.skRm !== c.skRm || recipient.pkRm !== c.pkRm) {
      results.errors.push(`${c.id}: recipient key mismatch`);
    }
    const sender = await s.createSenderContext({
      recipientPublicKey: recipient.kp.publicKey,
      info: unhex(c.inputs.info_hex),
      ekm: ephemeral.kp,
    });
    const enc = new Uint8Array(sender.enc);
    const ct = new Uint8Array(await sender.seal(unhex(c.plaintext_hex)));
    results.sealed.push({ id: c.id, enc_hex: hex(enc), ct_hex: hex(ct) });

    const recipientCtx = await s.createRecipientContext({
      recipientKey: recipient.kp.privateKey,
      enc: enc,
      info: unhex(c.inputs.info_hex),
    });
    const opened = new Uint8Array(await recipientCtx.open(ct));
    results.opened.push({ id: c.id, pt_hex: hex(opened) });
  }

  for (const e of cases.exportCases) {
    const owner = cases.openCases.find((c) => c.id === e.case);
    const recipient = await keypair(owner.recipient_seed_hex);
    const ctx = await s.createRecipientContext({
      recipientKey: recipient.kp.privateKey,
      enc: unhex(owner.enc_hex),
      info: unhex(owner.inputs.info_hex),
    });
    const value = new Uint8Array(await ctx.export(unhex(e.exporter_context_hex), e.export_length_bytes));
    results.exports.push({ id: e.id, value_hex: hex(value) });
  }

  for (const a of cases.ackCases) {
    const d = crypto.createDecipheriv('aes-256-gcm', unhex(a.exporter_key_hex), unhex(a.nonce_hex));
    d.setAAD(unhex(a.aad_hex));
    d.setAuthTag(unhex(a.tag_hex)); // GCM: the tag must be supplied before final()
    const pt = concat(d.update(unhex(a.ciphertext_hex)), d.final());
    const enc = crypto.createCipheriv('aes-256-gcm', unhex(a.exporter_key_hex), unhex(a.nonce_hex));
    enc.setAAD(unhex(a.aad_hex));
    const ct = concat(enc.update(unhex(a.plaintext_hex)), enc.final(), enc.getAuthTag());
    results.acks.push({ id: a.id, pt_hex: hex(pt), ct_hex: hex(ct) });
  }

  for (const n of cases.negativeCases) {
    const expectRejection = async (fn) => {
      try {
        await fn();
        return false;
      } catch {
        return true;
      }
    };
    let rejected = false;
    if (n.variant === 'ack_wrong_aad' || n.variant === 'ack_wrong_key') {
      rejected = await expectRejection(async () => {
        const d = crypto.createDecipheriv('aes-256-gcm', unhex(n.key_hex), unhex(n.nonce_hex));
        d.setAAD(unhex(n.aad_hex));
        const ct = unhex(n.ct_hex);
        d.update(ct.slice(0, ct.byteLength - 16));
        d.setAuthTag(ct.slice(ct.byteLength - 16));
        d.final();
      });
    } else if (n.variant === 'replay_open') {
      const recipient = await keypair(n.recipient_seed_hex);
      const ctx = await s.createRecipientContext({
        recipientKey: recipient.kp.privateKey,
        enc: unhex(n.enc_hex),
        info: unhex(n.info_hex),
      });
      await ctx.open(unhex(n.ct_hex));
      rejected = await expectRejection(async () => ctx.open(unhex(n.ct_hex)));
    } else {
      rejected = await expectRejection(async () => {
        const recipient = await keypair(n.recipient_seed_hex);
        const ctx = await s.createRecipientContext({
          recipientKey: recipient.kp.privateKey,
          enc: unhex(n.enc_hex),
          info: unhex(n.info_hex),
        });
        await ctx.open(unhex(n.ct_hex));
      });
    }
    results.rejected.push({ id: n.id, rejected });
    if (!rejected) results.errors.push(`${n.id}: Node accepted a frame it must reject`);
  }

  return results;
}
