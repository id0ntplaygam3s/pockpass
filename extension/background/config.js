/**
 * Where the extension talks to, and how loud it is (PROTOCOL.md 6.2, 6.6, 11.4).
 *
 * The relay endpoint is the one setting a user has to supply, and it is also the setting an attacker
 * would like to change, so it is validated here rather than at each call site: `https`/`wss` always,
 * `http`/`ws` only on a loopback host and only when the caller has explicitly asked for a development
 * pairing (§6.6).
 *
 * The config is kept in `chrome.storage.local`, which is what §6.5 step 4 prescribes: "The token is
 * stored in the extension's `chrome.storage.local` in plaintext. It is a relay-access secret, not a
 * cryptographic vault secret." The relay URL belongs with it, so the setting survives a browser
 * restart and the user does not retype an endpoint every session. Nothing that §6.2 forbids
 * persisting is stored here: session key material, sealed credentials and the QR payload live in the
 * worker's memory and are never written to any storage area.
 *
 * Logging is deliberately a no-op by default (§11.4): the extension never logs a credential, a token
 * or a key, and the safest way to guarantee that is to log nothing at all unless a developer turns
 * the switch on.
 *
 * Two more settings live here because they change how a pairing behaves, and a setting that changes a pairing
 * has to be validated in the one place a pairing reads its settings: the offer window (`fillOfferSeconds`,
 * 5.3.1 row F) and `copyPasswordToClipboard`, which is off by default because a value written to the clipboard
 * has left this shell's custody (5.5, and the warning the options page shows before it can be turned on).
 */

import { DEFAULT_SESSION_TTL_SECONDS, LOOPBACK_HOSTS } from '../protocol/relay-client.js';
import { normalizeRelaySetting, RelaySettingError } from '../protocol/relay-settings.js';
import { isPrintableAscii } from '../protocol/bytes.js';

// No built-in relay. An extension that ships a default endpoint ships a host its own §6.6 validator
// would refuse (`http://10.0.2.2:8080` is not a loopback host for a browser on the PC), and a default
// that pre-grants or implies a relay host is exactly the "fixed relay host in the production manifest"
// the owner's Amendment F forbids. An install that has not been configured reads as unconfigured, and
// `startPairing` is what refuses to pair until the user supplies the endpoint.
export const DEFAULT_RELAY_URL = '';
export const STORAGE_KEY = 'pockpassConfig';
export const SESSION_TTL_SECONDS_MIN = 1;
export const SESSION_TTL_SECONDS_MAX = 120;
// The relay's own floor and ceiling for a session token (relay/config.go refuses a shorter one),
// restated here so a too-short token is a config error in the browser instead of a 401 at the relay.
export const EXT_TOKEN_MIN_CHARS = 32;
export const EXT_TOKEN_MAX_CHARS = 256;
/**
 * How long an unclaimed credential stays fillable in the popup (PROTOCOL.md 5.3.1 row F). The range is the
 * relay's own row F range (5..120 s, §5.3.1 rule 6, and `minPhaseTimeoutSeconds`/`maxPhaseTimeoutSeconds` in
 * `relay/config.go`), restated here so a window the relay would refuse is a config error in the browser
 * instead of a pairing that quietly dies at the relay's own row F.
 *
 * The default is the top of that range rather than the relay's 10 s default, because the window is the time a
 * person has to read the popup and press a button, and 10 s is not enough on a staged login where the page has
 * just changed shape under them. This is the extension's local patience only: no frame carries it, no deadline
 * on the wire changes, and §5.3.1 rule 5 still holds — the pairing acts on the frames it receives, and the
 * relay's `ACK_TIMEOUT_SECONDS` is what actually bounds it. A relay left at its 10 s default ends the session
 * first, whatever this setting says.
 */
export const FILL_OFFER_SECONDS_MIN = 5;
export const FILL_OFFER_SECONDS_MAX = 120;
export const FILL_OFFER_SECONDS_DEFAULT = 45;

export class ConfigError extends Error {}

const fail = (reason) => {
  throw new ConfigError(reason);
};

/**
 * @param {object} raw  { relayUrl, sessionTtlSeconds, allowInsecureLoopback, extToken, verboseLogging,
 *                        autoFill, fillOfferSeconds, copyPasswordToClipboard }
 * @returns normalized config, with the approved URL split into its HTTP and WebSocket forms.
 */
export function normalizeConfig(raw = {}) {
  const typedRelayUrl = typeof raw.relayUrl === 'string' && raw.relayUrl.trim().length > 0 ? raw.relayUrl.trim() : DEFAULT_RELAY_URL;
  const allowInsecureLoopback = raw.allowInsecureLoopback === true;
  // An empty relay is not a rejected relay: it is the unconfigured state, and it has to be representable
  // so that `config:get` can report it and the popup can tell the user what is missing. A non-empty
  // relay is validated by the same §6.6 gate a pairing call goes through.
  let approved = null;
  if (typedRelayUrl.length > 0) {
    try {
      approved = normalizeRelaySetting(typedRelayUrl, { allowInsecureLoopback });
    } catch (error) {
      // A rejected relay setting is reported as a ConfigError at every call site, whatever the validator
      // that refused it is called: `config:set` turns a ConfigError into a message the popup can show.
      const reason = error instanceof RelaySettingError ? error.message : `relay_url_rejected: ${error.message}`;
      fail(reason);
    }
  }
  const ttl = raw.sessionTtlSeconds === undefined ? DEFAULT_SESSION_TTL_SECONDS : raw.sessionTtlSeconds;
  if (!Number.isInteger(ttl) || ttl < SESSION_TTL_SECONDS_MIN || ttl > SESSION_TTL_SECONDS_MAX) {
    fail(`sessionTtlSeconds ${ttl} is outside ${SESSION_TTL_SECONDS_MIN}..${SESSION_TTL_SECONDS_MAX}`);
  }
  // Section 6.5: the token is provisioned for the deployment and re-typed on the phone. An extension
  // that invented its own token could never be matched by the phone, so the value has to come from
  // the user. An absent token is legal here - the popup has to be able to read a fresh config - and
  // `startPairing` is what refuses to start a pairing without one.
  const extToken = typeof raw.extToken === 'string' ? raw.extToken : '';
  if (extToken.length > 0) {
    if (!isPrintableAscii(extToken)) fail('extToken must be printable ASCII');
    if (extToken.length < EXT_TOKEN_MIN_CHARS || extToken.length > EXT_TOKEN_MAX_CHARS) {
      fail(`extToken is ${extToken.length} characters; the relay accepts ${EXT_TOKEN_MIN_CHARS}..${EXT_TOKEN_MAX_CHARS}`);
    }
  }
  return {
    relayUrl: approved === null ? '' : approved.relayUrl,
    wsBaseUrl: approved === null ? '' : webSocketBaseUrl(approved.canonicalUrl),
    secure: approved === null ? null : approved.secure,
    // `configured` is what the popup and the pairing path test: a config object is usable for pairing
    // only when it carries a validated relay. It is reported by `publicConfig` so the UI can say why
    // the start button is disabled instead of failing a pairing with an opaque error.
    configured: approved !== null,
    relayHost: approved === null ? '' : approved.host,
    relayPort: approved === null ? '' : approved.port,
    sessionTtlSeconds: ttl,
    allowInsecureLoopback,
    extToken,
    // Filling without a second click in the popup is the protocol's own flow: the approval that gates
    // the credential is the phone's biometric approval (PROTOCOL.md 6.1, 10.6). Turning this off adds a
    // browser-side confirmation step; it never removes the phone's.
    autoFill: raw.autoFill !== false,
    verboseLogging: raw.verboseLogging === true,
    // The popup's offer window (5.3.1 row F). Like the TTL, an out-of-range value is a refused save rather
    // than a quietly coerced one: a setting that says 45 and behaves as 10 is the bug this file exists to avoid.
    fillOfferSeconds: normalizeFillOfferSeconds(raw.fillOfferSeconds),
    // Copying the password to the clipboard leaves Pockpass's custody entirely: the value lands in the
    // browser's and the operating system's clipboard, where other applications can read it and the OS may sync
    // it. So it defaults to off and is never turned on as a side effect of anything else in this file.
    copyPasswordToClipboard: raw.copyPasswordToClipboard === true,
  };
}

/**
 * The offer window, as an integer number of seconds, or the default when nothing was supplied.
 *
 * @param {unknown} value what the options page sent
 * @returns {number} an integer in FILL_OFFER_SECONDS_MIN..FILL_OFFER_SECONDS_MAX
 */
export function normalizeFillOfferSeconds(value) {
  if (value === undefined || value === null || value === '') return FILL_OFFER_SECONDS_DEFAULT;
  if (!Number.isInteger(value) || value < FILL_OFFER_SECONDS_MIN || value > FILL_OFFER_SECONDS_MAX) {
    fail(`fillOfferSeconds ${value} is outside ${FILL_OFFER_SECONDS_MIN}..${FILL_OFFER_SECONDS_MAX}`);
  }
  return value;
}

/** `http://host:port` to `ws://host:port`, preserving path and port (§5.1). */
export function webSocketBaseUrl(httpUrl) {
  const url = new URL(httpUrl.toString());
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  return url.toString();
}

export const isLoopbackHost = (host) => LOOPBACK_HOSTS.includes(host);

/**
 * Read the config from `chrome.storage.local`, falling back to the defaults.
 *
 * `storage` is injected so the module is testable without Chrome, and so a caller can pass a plain
 * object in a Node test.
 *
 * One area only, on purpose. §6.5 step 4 puts the token in `chrome.storage.local`, and docs
 * /SECURITY_REVIEW_CHECKLIST.md records "No `chrome.storage.session` fallback is implemented (would be
 * a protocol decision)", so reading a second area here would be a protocol change, not a bug fix. The
 * builds before this one wrote the config to the memory-only area, which a browser restart already
 * discards: an upgrade therefore loses nothing the user could have expected to keep, and the value that
 * is read is normalized before it is used, so a hand-edited stored object cannot smuggle an unvalidated
 * relay URL or token into a pairing.
 */
export async function loadConfig(storage, overrides = {}) {
  let stored = {};
  if (storage && typeof storage.local === 'object' && typeof storage.local.get === 'function') {
    const got = await storage.local.get([STORAGE_KEY]);
    if (got && typeof got === 'object' && got[STORAGE_KEY] && typeof got[STORAGE_KEY] === 'object') stored = got[STORAGE_KEY];
  }
  return normalizeConfig({ ...stored, ...overrides });
}

/** The stored object, as written, without defaults or validation. */
async function readRawConfig(storage) {
  if (!storage || typeof storage.local !== 'object' || typeof storage.local.get !== 'function') return {};
  const got = await storage.local.get([STORAGE_KEY]);
  if (got && typeof got === 'object' && got[STORAGE_KEY] && typeof got[STORAGE_KEY] === 'object') return got[STORAGE_KEY];
  return {};
}

/**
 * Write the config to `chrome.storage.local` (§6.5 step 4) and return what was written.
 *
 * A save is a patch, not a replacement: the current stored config is read first and merged, so a page
 * that sends only the relay URL and a TTL cannot silently clear a provisioned token. The merged value is
 * validated before anything is written, which is what makes Amendment F true in both directions - the
 * setting a page is allowed to save is the setting `POST /session` is allowed to dial (§6.6), and a
 * refused save leaves the stored setting unchanged.
 */
export async function saveConfig(storage, config) {
  const current = await readRawConfig(storage);
  const patch = config ?? {};
  const merged = { ...current, ...patch };
  // An omitted token means "keep the one on file". A blank or whitespace token says the same thing; a
  // non-string value is dropped rather than coerced, so `extToken: null` cannot be read as "clear".
  const typedToken = typeof patch.extToken === 'string' ? patch.extToken.trim() : '';
  if (typedToken.length === 0) merged.extToken = current.extToken ?? '';
  let normalized;
  try {
    normalized = normalizeConfig(merged);
  } catch (error) {
    if (error instanceof ConfigError) {
      throw new ConfigError(`save_refused: ${error.message}`, {
        code: error.code,
        details: { relayUrl: typeof patch.relayUrl === 'string' ? patch.relayUrl : undefined },
      });
    }
    throw error;
  }
  if (!normalized.relayUrl) throw new ConfigError('save_refused: a relay URL is required before a pairing can start (6.5 step 4)');
  if (normalized.extToken.length > 0 && normalized.extToken.length < EXT_TOKEN_MIN_CHARS) {
    throw new ConfigError('save_refused: the token is shorter than the protocol allows (6.5 step 4)', {
      code: 'token_invalid',
      details: { code: 'token_invalid', tokenLength: normalized.extToken.length },
    });
  }
  if (storage && typeof storage.local === 'object' && typeof storage.local.set === 'function') {
    await storage.local.set({
      [STORAGE_KEY]: {
        relayUrl: normalized.relayUrl,
        sessionTtlSeconds: normalized.sessionTtlSeconds,
        allowInsecureLoopback: normalized.allowInsecureLoopback,
        // The provisioned relay token (§6.5 step 4: stored in `chrome.storage.local` in plaintext; it is
        // a relay-access secret, not vault material). `safeLogFields` has no key for it, so no config
        // value can reach the console, and nothing §6.2 forbids persisting is written here: session ids,
        // session tokens, HPKE key material and sealed credentials are never part of the config object.
        extToken: normalized.extToken,
        autoFill: normalized.autoFill,
        verboseLogging: normalized.verboseLogging,
        // A setting that is not written here is a setting that silently does not persist: `saveConfig` returns
        // the normalized value, so the page that saved it sees it accepted, and the next pairing reads the
        // stored object without it. Both of these belong to a pairing, so both are written.
        fillOfferSeconds: normalized.fillOfferSeconds,
        copyPasswordToClipboard: normalized.copyPasswordToClipboard,
      },
    });
  }
  return normalized;
}

/**
 * Delete the saved relay entry: the endpoint and the access secret that belongs to it.
 *
 * Run 16 (saved-relay list with delete on the options page): the entry the page lists is the relay URL
 * and its token, so those two are what a delete removes. Everything else in the stored object is an
 * install-level or session-level setting - the TTL, the offer window, the diagnostics switch, the
 * clipboard opt-in, the §6.6 development decision - and stays: deleting the endpoint the user named is
 * not deleting the settings the user made. The result is the unconfigured state every fresh install
 * reads as (`configured: false`), which `loadConfig` represents without a stored object at all, so the
 * delete writes an emptied entry only when there was one and never creates an empty key.
 *
 * This is deliberately not `saveConfig` with an empty relay: a save refuses an unconfigured relay (a
 * page must not be able to leave the extension in a state `POST /session` could never reach), and a
 * delete is the one act that is allowed to produce it. The storage model is unchanged - one
 * `STORAGE_KEY` in `chrome.storage.local`, the same shape minus two values.
 */
export async function clearRelaySetting(storage) {
  const current = await readRawConfig(storage);
  if (Object.keys(current).length > 0) {
    await storage.local.set({
      [STORAGE_KEY]: {
        ...current,
        relayUrl: '',
        extToken: '',
      },
    });
  }
  return loadConfig(storage);
}

/**
 * The only logging the extension does, and only when it has been switched on: it takes a fixed label
 * and a fixed set of non-secret fields. There is no path from a credential, token or key to this
 * function, because the objects it is given are built by `safeLogFields` at each call site.
 */
export function createLogger(verbose) {
  if (verbose !== true) return { info: () => {}, warn: () => {} };
  return {
    info: (label, fields = {}) => console.info(`pockpass ${label}`, fields),
    warn: (label, fields = {}) => console.warn(`pockpass ${label}`, fields),
  };
}

/**
 * The worker's logger, decided by the config it loaded instead of by a constant.
 *
 * `service-worker.js` built its logger as `createLogger(false)` until 2026-12-05, so the console copy of every
 * worker line - `relay_session_failed`, `close_code_clamped`, `fill_outcome`, `fill_census` - was unreachable
 * even with the verbose setting the options page saves and `normalizeConfig` (6.5) stores. This is the one
 * place that turns that stored setting into a logger, so the switch has a single owner and
 * `extension/test/logging.test.mjs` can hold it.
 *
 * Reading the console is a deliberate act, and what it can show is still bounded by `safeLogFields`: enabling
 * it prints whitelisted keys and counts, and never a token, a key, an origin beyond its display form or a
 * credential.
 */
export function loggerForConfig(config) {
  return createLogger(config !== null && typeof config === 'object' && config.verboseLogging === true);
}

export const SAFE_LOG_FIELDS = Object.freeze(['phase', 'code', 'status', 'bytes', 'fieldCount', 'ttlSeconds', 'version', 'action', 'reason']);

/** Copies only whitelisted keys with primitive values. Anything else is dropped, not stringified. */
export function safeLogFields(source = {}) {
  const out = {};
  for (const key of SAFE_LOG_FIELDS) {
    const value = source[key];
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') out[key] = value;
  }
  return out;
}
