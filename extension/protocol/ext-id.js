/**
 * The extension's own identity (PROTOCOL.md 6.2b).
 *
 * `extension/manifest.json` pins `chrome.runtime.id` by carrying a fixed `key`: the base64 of the
 * DER SubjectPublicKeyInfo of an RSA-2048 key generated locally. The private half is not in this
 * repository and is not needed to load the unpacked extension, so the id is a predictable constant
 * instead of something derived from an install path.
 *
 * Every handler that touches a credential, a pairing config or an approval first checks
 * `chrome.runtime.id` against this constant. A different id means this code is running under some
 * other extension's identity, and §6.2b requires refusing rather than degrading to "probably fine".
 */

export const EXPECTED_EXTENSION_ID = 'fdimhliihoogdmfajjnakhookoecgldh';

/**
 * The manifest `key` that produces the id above. `extension/scripts/check-vendor.mjs` re-derives
 * the id from these bytes and fails if the manifest and this constant disagree.
 */
export const EXPECTED_MANIFEST_KEY_BASE64 =
  'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApZGnN01S7nDdWS/Z5tsoafofX4ilYlcH'
  + 'PDm4IYdN0+buYaNLgezPmV3RZhaiJGw6Gj1OBsA34f9geBIzZZlEwzPGyrl0D4B6idPvDdQ9zJqJ'
  + 'Qpf5Q3YTfvk7i1/Dvz1PVQkp8wGm12dsEbg7wroBqL8DXCxg8u8rkj1k7wfbTVsNXzOlZnGd0gWU'
  + '8v8ggmL8ppCj0HlTCaAmzhTjasVeytIjf4uiDdnE979dEuovDwLkRdDLUUPe4JoA3t11EXJ8fIy0'
  + 'Y32R/BNiARlfAnmsfvoKqF95jjeU+Iba5XIihO+7JOQFZ65UIiddnQBFUv25K5X/YB9O9jmtRA2G'
  + 'QUajXwIDAQAB';

/**
 * The SHA-256 of the DER bytes above, written down so the probe can assert that the key it is holding
 * is the key the repository records, byte for byte, and not merely a key that happens to derive the
 * same id.
 *
 * This constant was stale for four commits and the probe caught it: `afa053f` rotated the RSA pair to
 * force a fresh service-worker compile, which changed these bytes and therefore this digest, and the
 * fingerprint the probe asserted was left at the pre-rotation value. Run 9 measured the current value
 * and added the assertion that re-derives it from the pinned key below, so a future rotation fails the
 * probe instead of silently stranding a constant (docs/receipts/run9-ext-id-fingerprint-fix.md).
 */
export const EXPECTED_MANIFEST_KEY_SHA256 =
  '538c7b887ee63c5099d0a7eeae426b376762098797a47fa15c6c4d2798eafbf9';

/**
 * Chrome's extension id from a manifest `key`, computed rather than assumed, so the gate can prove
 * the manifest really pins the id this module asserts.
 *
 * The mapping below was measured, not guessed: four unpacked extensions with four different
 * RSA-2048 keys were loaded in Chromium 161 and `chrome.runtime.id` read from inside each service
 * worker. All four agreed with this rule, and between them all 16 four-bit values appeared, with no
 * disagreement about which character any of them maps to.
 */
export async function extensionIdFromKeyBase64(keyBase64) {
  if (typeof keyBase64 !== 'string' || keyBase64.length === 0) throw new Error('manifest key is empty');
  const der = base64ToBytes(keyBase64);
  if (der.length < 100) throw new Error(`manifest key DER is ${der.length} bytes, too short for an RSA-2048 SPKI`);
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', der));
  let id = '';
  for (let i = 0; i < CRX_ID_SOURCE_BYTES; i++) {
    id += CRX_ID_ALPHABET[digest[i] >> 4];
    id += CRX_ID_ALPHABET[digest[i] & 0x0f];
  }
  return { id, derBytes: der.length, digestHex: toHexLower(digest) };
}

const CRX_ID_ALPHABET = 'abcdefghijklmnop'; // measured: nibble n -> the (n + 1)th letter of 'a'..'p'
const CRX_ID_SOURCE_BYTES = 16; // the first 16 bytes of the SHA-256 of the key DER
export const EXTENSION_ID_CHARS = CRX_ID_SOURCE_BYTES * 2; // 32

/** Throws with a fixed message: nothing about what was being verified is echoed. */
export function assertExtensionId(actualId) {
  if (actualId !== EXPECTED_EXTENSION_ID) {
    throw new Error('extension identity mismatch: refusing to handle credentials under an unexpected runtime id');
  }
  return true;
}

/** Base64 decoding without `atob`, so this module runs unchanged in a service worker and in Node. */
function base64ToBytes(text) {
  const clean = text.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) throw new Error('manifest key is not base64');
  const lookup = new Map();
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (const [index, ch] of alphabet.split('').entries()) lookup.set(ch, index);
  const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
  let acc = 0;
  let accBits = 0;
  let written = 0;
  for (const ch of clean) {
    if (ch === '=') break;
    const value = lookup.get(ch);
    if (value === undefined) throw new Error('manifest key is not base64');
    acc = (acc << 6) | value;
    accBits += 6;
    if (accBits >= 8) {
      accBits -= 8;
      out[written++] = (acc >> accBits) & 0xff;
    }
  }
  return out.subarray(0, written);
}

const toHexLower = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
