/**
 * X25519 private-key clamping and public-key derivation, shared by the RFC 9180 gates.
 *
 * RFC 9180 section 7.1.2 requires DHKEM(X25519) SerializePrivateKey to mask the scalar with the
 * operations RFC 7748 section 5 defines. Both target libraries do that inside their own KEM code, so the
 * only place it is observable to this project is the published Appendix A test vectors, where the private
 * keys are printed as the derived scalars rather than as SerializePrivateKey output (RFC 9180 erratum 7121
 * replaces them with the clamped form). These helpers exist so the clamping question is measured instead of
 * argued, and so the same implementation backs both docs/vectors/rfc9180-errata.mjs and
 * docs/vectors/verify-cross-impl.mjs.
 *
 * x25519PublicKey deliberately uses node:crypto, i.e. OpenSSL's X25519, rather than either library under
 * test. A public key checked with the library whose behaviour is being asked about proves nothing.
 */

import crypto from 'node:crypto';

/** RFC 7748 section 5 clamping, applied to a 32 byte little-endian scalar given as hex. */
export function clampX25519(hexStr) {
  const b = Buffer.from(hexStr, 'hex');
  if (b.length !== 32) {
    throw new Error(`X25519 scalars are 32 bytes, got ${b.length}`);
  }
  b[0] &= 0xf8;
  b[31] &= 0x7f;
  b[31] |= 0x40;
  return b.toString('hex');
}

/** Public key of an X25519 private scalar, as the 32 bytes trailing the SPKI DER encoding. */
export function x25519PublicKey(privHexStr) {
  // PKCS8 PrivateKeyInfo for X25519: AlgorithmIdentifier OID 1.3.101.110, then the 32 byte scalar.
  const header = Buffer.from('302e020101300506032b656e04220420', 'hex');
  const key = crypto.createPrivateKey({
    key: Buffer.concat([header, Buffer.from(privHexStr, 'hex')]),
    format: 'der',
    type: 'pkcs8',
  });
  const spki = crypto.createPublicKey(key).export({ format: 'der', type: 'spki' });
  return Buffer.from(spki.subarray(spki.length - 32)).toString('hex');
}
