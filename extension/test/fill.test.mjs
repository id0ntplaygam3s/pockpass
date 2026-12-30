/**
 * Fill gate for extension/content/fill.js (PROTOCOL.md 6.3, 6.7, 10.4).
 *
 * fillLoginForm is the only code in the extension that writes anything to a page, and 10.4 says the
 * submit decision belongs to the user. Both halves of that are measured here against a small stand-in
 * document: the fields that do get written, and the cases that must write nothing at all.
 *
 * The stand-in is not a browser. It is a hand-built document with the handful of DOM facts fill.js
 * actually reads (getAttribute, closest, getBoundingClientRect, the value setter on the prototype,
 * dispatchEvent), which is what makes the refusals testable without one. What it cannot show is real
 * layout, real framework behaviour, or a real Chrome; extension/test/browser.test.mjs and
 * extension/probe/probe.js cover the parts that need the extension context, and the manual steps of
 * extension/README.md cover a real login page.
 *
 * Print-only: no credential is echoed. The values this harness fills with are generated when the
 * harness runs, so no credential-shaped literal sits in this file to be committed, and even then only
 * lengths are reported.
 *
 * Exit 0 and FILL_GATE=PASS only when every suite passes.
 */

import nodeAssert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { fillLoginForm } from '../content/fill.js';

const assert = (condition, message) => {
  measured += 1;
  nodeAssert.ok(condition, message);
};
const assertEqual = (actual, expected, message) => {
  measured += 1;
  nodeAssert.strictEqual(actual, expected, message);
};

const CANONICAL_ORIGIN = 'https://login.example.com';
const USERNAME = 'demo-user';
// Generated for this run (B15). A fixed literal here read as a credential assignment to the
// committed-secrets gate, and the gate is right that a committed literal that looks like a password is
// worth a human reading. Generating it keeps the assertion identical - every comparison below is by
// length - and removes the literal from anything a later commit can publish.
const PASSWORD = `demo-password-${randomBytes(12).toString('hex')}`;

let measured = 0;
const results = [];

// --- the stand-in document ---------------------------------------------------------------------
//
// Enough DOM for fill.js to make its decisions: attributes, visibility by rect, an ancestor chain for
// closest(), a value setter on the prototype (so the property-setter path is the one actually taken),
// and event dispatch that records what was fired, including any attempt to submit.

class FakeInput {
  constructor(attrs = {}) {
    this.tagName = 'INPUT';
    this.attrs = { type: 'text', ...attrs };
    this.disabled = this.attrs.disabled === 'true';
    this.readOnly = this.attrs.readonly === 'true';
    this.hiddenAncestor = attrs.hiddenAncestor === 'true';
    this.displayNone = attrs.displayNone === 'true';
    this.rect = { width: attrs.zeroSize === 'true' ? 0 : 120, height: attrs.zeroSize === 'true' ? 0 : 28 };
    this._value = '';
    this.events = [];
    this.parent = null;
    // The enclosing <form>, as an identity object: the form-context tiebreak compares forms by
    // identity, exactly as it must against the real DOM, where closest('form') returns the element.
    this.formEl = attrs.formEl === undefined ? null : attrs.formEl;
    // A wrapping <label>, when the harness has one: closest('label') returns it, which is how the
    // real DOM associates a label that contains its input rather than pointing at it by id.
    this.labelEl = attrs.labelEl === undefined ? null : attrs.labelEl;
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }

  closest(selector) {
    // fill.js asks for '[hidden], [style*="display: none"]' (the visibility test), 'form' (the
    // form-context tiebreak) and 'label' (a wrapping label). Exact matches first; anything else
    // matches nothing, as before.
    if (selector === 'form') return this.formEl;
    if (selector === 'label') return this.labelEl;
    if (selector.includes('hidden') && this.hiddenAncestor) return { matched: true };
    if (selector.includes('display: none') && this.displayNone) return { matched: true };
    return null;
  }

  getBoundingClientRect() {
    return this.rect;
  }

  dispatchEvent(event) {
    this.events.push(event.type);
    return true;
  }

  get value() {
    return this._value;
  }

  set value(next) {
    this._value = next;
  }
}

const pageEvents = [];

class FakeForm {
  constructor() {
    this.tagName = 'FORM';
    this.submitCalls = 0;
    this.requestSubmitCalls = 0;
  }

  submit() {
    this.submitCalls += 1;
    pageEvents.push('submit');
  }

  requestSubmit() {
    this.requestSubmitCalls += 1;
    pageEvents.push('requestSubmit');
  }
}

/**
 * A <label> stand-in. `text` is what the label says; `for` is the id it points at. Only those two
 * facts are read: the association (`for` against the input's id, or a wrapping label via
 * closest('label')) and the evidence (the label's text joins the keyword haystack).
 */
class FakeLabel {
  constructor(attrs = {}) {
    this.tagName = 'LABEL';
    this.attrs = { ...attrs };
    if (attrs.text !== undefined) this.textContent = attrs.text;
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }
}

/** A shadow root stand-in: enough of the interface for the collection walk and the structure probe. */
class FakeShadowRoot {
  constructor(children) {
    this.children = children;
  }

  querySelectorAll(selector) {
    if (selector === '*') return this.children;
    if (selector === 'input') return this.children.filter((el) => el.tagName === 'INPUT');
    return [];
  }

  querySelector(selector) {
    const found = this.querySelectorAll(selector);
    return found.length > 0 ? found[0] : null;
  }
}

/**
 * A shadow host stand-in. `shadowRoot: null` is a closed root: no walk can enter it, and that is the
 * honest limitation (plan B5), not a gap in the harness - the real DOM gives closed roots the same
 * null `shadowRoot` here.
 */
class FakeHost {
  constructor(attrs = {}) {
    this.tagName = 'DIV';
    this.shadowRoot = attrs.shadowRoot === undefined ? null : attrs.shadowRoot;
  }
}

class FakeDocument {
  constructor(inputs, form, extras = {}) {
    this.inputs = inputs;
    this.forms = form ? [form] : [];
    this.labels = extras.labels ?? [];
    this.hosts = extras.hosts ?? [];
  }

  /**
   * Every element the collection walk visits: the inputs, the labels and the shadow hosts, in the
   * order the harness declared them. The walk collects INPUT elements and enters every open shadow
   * root at the host's position, so '*' has to return the hosts too - that is how the structure
   * probe counts roots and how the traversal reaches a form inside one.
   */
  allElements() {
    return [...this.inputs, ...this.labels, ...this.hosts];
  }

  querySelectorAll(selector) {
    if (selector === 'input') return this.inputs;
    const type = selector.match(/^input\[type="([^"]+)"\]$/);
    if (type) return this.inputs.filter((el) => el.getAttribute('type') === type[1]);
    if (selector === 'form') return this.forms;
    if (selector === 'label') return this.labels;
    if (selector === '*') return this.allElements();
    return [];
  }

  querySelector(selector) {
    const found = this.querySelectorAll(selector);
    return found.length > 0 ? found[0] : null;
  }
}

const installPage = ({ inputs, form = null, labels = [], hosts = [], origin = CANONICAL_ORIGIN, win = null }) => {
  globalThis.document = new FakeDocument(inputs, form, { labels, hosts });
  globalThis.location = { origin, href: `${origin}/signin`, protocol: origin.split(':')[0] + ':' };
  // `win` stands for the frame gate: a `window` whose `top` is a different object than `self` is a
  // frame; `top === self` (or no window at all) is the top frame. Every installPage clears it, so a
  // frame stub can never leak into the next suite.
  if (win === null) delete globalThis.window;
  else globalThis.window = win;
  return { form };
};

const run = (payload) => {
  const before = pageEvents.length;
  const result = fillLoginForm(payload);
  assertEqual(pageEvents.length, before, 'filling fired no submit or requestSubmit event');
  return result;
};

const filledPair = (attrs = {}) => [
  new FakeInput({ name: 'username', autocomplete: 'username' }),
  new FakeInput({ type: 'password', name: 'password', autocomplete: 'current-password' }),
  { attrs },
];

// Suites are async and their checks are counted by measurement: `measured` is the number of assertions
// the harness actually ran, so a suite cannot report a tally it did not earn.
const resultsCase = async (name, fn) => {
  const before = measured;
  try {
    await fn();
    results.push({ name, ok: true, checks: measured - before });
    console.log(`ok   ${name}: ${measured - before} checks`);
  } catch (error) {
    results.push({ name, ok: false, error, checks: measured - before });
    console.log(`FAIL ${name}: ${error && error.message ? error.message : error}`);
  }
};

// --- suites ------------------------------------------------------------------------------------

async function suiteFills() {
  const [user, pass] = [new FakeInput({ name: 'username', autocomplete: 'username' }), new FakeInput({ type: 'password', name: 'password' })];
  const form = new FakeForm();
  installPage({ inputs: [user, pass], form });
  const result = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(result.filled, true, 'a normal login form fills');
  assertEqual(result.fieldCount, 2, 'both fields written');
  assertEqual(result.ambiguousPasswordFields, 1, 'one live password field');
  assertEqual(user.value, USERNAME, 'the username field carries the released username');
  assertEqual(pass.value.length, PASSWORD.length, 'the password field carries the released password (length compared, value never printed)');
  assertEqual(result.usernameField, 'input[type=text][autocomplete=username]', 'the field description is a shape, not page content');
  assertEqual(result.passwordField, 'input[type=password]', 'the password field description');
  assertEqual(result.reason, null, 'a successful fill reports no reason');
  assert(user.events.includes('input'), 'the username field got an input event');
  assert(pass.events.includes('input'), 'the password field got an input event');
  assert(pass.events.includes('change'), 'the password field got a change event');
  assertEqual(form.submitCalls, 0, 'no form.submit() call');
  assertEqual(form.requestSubmitCalls, 0, 'no form.requestSubmit() call');
  // The property setter on the prototype is the path a framework sees. Prove it was the one used:
  // a subclass that records its own setter must have been reached through the prototype chain.
  let setterCalls = 0;
  class ControlledInput extends FakeInput {}
  Object.defineProperty(ControlledInput.prototype, 'value', {
    get() {
      return this._value;
    },
    set(next) {
      setterCalls += 1;
      this._value = next;
    },
    configurable: true,
  });
  const controlled = new ControlledInput({ type: 'password', name: 'password' });
  const user2 = new ControlledInput({ name: 'username', autocomplete: 'username' });
  installPage({ inputs: [user2, controlled] });
  const result2 = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(result2.filled, true, 'a framework-controlled form fills too');
  assertEqual(setterCalls, 2, 'both writes went through the value setter on the prototype');
  return 12;
}

async function suiteRefusals() {
  const cases = [];
  const check = (label, inputs, payload, expectedReason) => {
    installPage({ inputs, origin: payload.originCanonical === CANONICAL_ORIGIN ? CANONICAL_ORIGIN : payload.originCanonical });
    const result = run(payload);
    assertEqual(result.filled, false, `${label}: refused`);
    assertEqual(result.reason, expectedReason, `${label}: reports ${expectedReason}`);
    assertEqual(result.fieldCount, 0, `${label}: wrote nothing`);
    for (const el of inputs) {
      assertEqual(el.value, '', `${label}: ${el.getAttribute('name') || 'field'} stayed empty`);
      assert(!el.events.includes('input'), `${label}: no input event fired on ${el.getAttribute('name') || 'field'}`);
    }
    cases.push(label);
  };

  const goodUser = () => new FakeInput({ name: 'username', autocomplete: 'username' });
  const goodPass = () => new FakeInput({ type: 'password', name: 'password' });

  // The origin refusal needs the page and the paired origin to disagree, which is what the first block
  // below arranges: the document stands on one origin while the QR carried another.
  {
    const inputs = [goodUser(), goodPass()];
    installPage({ inputs, origin: 'https://other.example.com' });
    const result = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
    assertEqual(result.reason, 'origin_changed', 'fill-time origin mismatch is refused (§6.3)');
    assertEqual(result.fieldCount, 0, 'the origin mismatch wrote nothing');
    for (const el of inputs) assertEqual(el.value, '', 'no field was written after an origin mismatch');
  }

  {
    const inputs = [goodUser(), goodPass()];
    installPage({ inputs });
    const result = run({ username: USERNAME, password: PASSWORD, originCanonical: 'https://login.example.com/admin' });
    assertEqual(result.reason, 'origin_shape', 'a paired string with a path is refused rather than matched loosely');
    assertEqual(result.fieldCount, 0, 'the malformed paired origin wrote nothing');
  }

  check('two live password fields', [goodUser(), goodPass(), goodPass()], { username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN }, 'ambiguous_password_fields');
  check('no password field', [goodUser(), new FakeInput({ name: 'search' })], { username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN }, 'no_password_field');
  check('no username field', [goodPass()], { username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN }, 'no_username_field');
  check('password field hidden by layout', [goodUser(), new FakeInput({ type: 'password', zeroSize: 'true' })], { username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN }, 'no_password_field');
  check('password field type=hidden', [goodUser(), new FakeInput({ type: 'hidden', name: 'pw' })], { username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN }, 'no_password_field');
  check('password field disabled', [goodUser(), Object.assign(goodPass(), { disabled: true })], { username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN }, 'no_password_field');
  check('password field readonly', [goodUser(), Object.assign(goodPass(), { readOnly: true })], { username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN }, 'no_password_field');
  check('password field under a hidden ancestor', [goodUser(), new FakeInput({ type: 'password', hiddenAncestor: 'true' })], { username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN }, 'no_password_field');

  // A password-only credential (4.1 type 3) has nothing to put in a username field, and must not
  // refuse over a username field it was never going to use.
  {
    const pass = goodPass();
    installPage({ inputs: [pass] });
    const result = run({ username: '', password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
    assertEqual(result.filled, true, 'a password-only credential fills');
    assertEqual(result.fieldCount, 1, 'only the password field was written');
    assertEqual(result.usernameField, null, 'no username field claimed');
  }

  // Junk payloads must not throw out of the injected function: the worker reads a result object.
  for (const bad of [null, undefined, 'string', 7, {}, { username: 1, password: PASSWORD, originCanonical: CANONICAL_ORIGIN }, { username: USERNAME, password: PASSWORD }]) {
    installPage({ inputs: [goodUser(), goodPass()] });
    const result = run(bad);
    assertEqual(result.filled, false, `payload ${JSON.stringify(bad)} refused`);
    assertEqual(result.fieldCount, 0, `payload ${JSON.stringify(bad)} wrote nothing`);
  }
  return 12 + cases.length * 4 + 4 + 1 + 1 + 7 * 2;
}

async function suiteFieldChoice() {
  // Which field gets the username is a decision with security consequences: a hidden, submit, or
  // new-password field must never receive it.
  const wrong = [
    new FakeInput({ name: 'new-password', autocomplete: 'new-password' }),
    new FakeInput({ type: 'submit', name: 'login' }),
    new FakeInput({ type: 'hidden', name: 'user_id' }),
    new FakeInput({ type: 'button', name: 'user_helper' }),
    new FakeInput({ name: 'zz-bare-off-hint', autocomplete: 'off' }), // the hint alone does not nominate a field
  ];
  const right = new FakeInput({ name: 'account', placeholder: 'Your account' });
  const pass = new FakeInput({ type: 'password', name: 'password' });
  installPage({ inputs: [...wrong, right, pass] });
  const result = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(result.filled, true, 'the right field is found among the wrong ones');
  assertEqual(right.value, USERNAME, 'the username went to the account field');
  for (const el of wrong) assertEqual(el.value, '', `${el.getAttribute('name')} was not written`);
  assertEqual(result.usernameField, 'input[type=text][autocomplete=new-password]'.replace('[autocomplete=new-password]', ''), 'the description reports the tag and type only');

  // autocomplete wins over a noisy name: the field marked username is chosen first.
  const noisy = new FakeInput({ name: 'user_search' });
  const marked = new FakeInput({ name: 'identifier', autocomplete: 'username' });
  const pass2 = new FakeInput({ type: 'password', name: 'password' });
  installPage({ inputs: [noisy, marked, pass2] });
  const result2 = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(result2.filled, true, 'autocomplete-marked forms fill');
  assertEqual(marked.value, USERNAME, 'the autocomplete=username field is the first candidate');
  assertEqual(noisy.value, '', 'the later candidate was left alone');
  return 8 + wrong.length;
}

async function suiteAutocompleteOff() {
  // The shape the phone reported from `https://www.loaded.com` on 2026-12-05, field census included: 12
  // inputs, one live password field (autocomplete=off), one visible email field (autocomplete=off, named,
  // labelled), one visible site-search box (autocomplete=off), one off-screen email field, a hidden
  // session-token input and a zero-sized checkbox. The real page had six more hidden inputs. The census said
  // every one of them was rejected, and the only rule that fired on a field that looked like the identifier
  // was `autocomplete_off`.
  //
  // `autocomplete="off"` is a request addressed to the browser's own autofill and password manager: it is
  // how a site says "do not offer saved values here". It is not a statement that the field is not the
  // identifier field, and the pattern is standard on login pages. This extension is not that browser, and
  // the user released this credential to this origin, so the hint cannot be the reason to refuse. What the
  // refusal has to rest on is evidence about the field: its type, or a word in its name.
  const siteSearch = new FakeInput({ type: 'search', name: 'search', autocomplete: 'off' });
  const emailField = new FakeInput({ type: 'email', name: 'email', autocomplete: 'off' });
  const token = new FakeInput({ type: 'hidden', name: 'session_token' });
  const remember = new FakeInput({ type: 'checkbox', name: 'remember', zeroSize: 'true' });
  const passField = new FakeInput({ type: 'password', name: 'password', autocomplete: 'off' });
  const offscreenEmail = new FakeInput({ type: 'email', name: 'newsletter', autocomplete: 'off', zeroSize: 'true' });
  installPage({ inputs: [siteSearch, emailField, token, remember, passField, offscreenEmail] });
  const result = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(result.filled, true, 'a login whose identifier field asks the browser not to autofill it still fills');
  assertEqual(emailField.value, USERNAME, 'the visible email field is where the username went');
  assertEqual(siteSearch.value, '', 'the site-search box beside it was left alone');
  assertEqual(offscreenEmail.value, '', 'and so was the field that is not on screen');
  assertEqual(result.passwordField, 'input[type=password][autocomplete=off]', 'a password field with autocomplete=off is still the password field');
  assertEqual(result.census.acceptedCandidates, 1, 'the census counts exactly one usable username candidate');
  assertEqual(result.census.rows.find((row) => row.accepted).autocomplete, 'off', 'the census still reports the hint the page gave, it just does not act on it alone');

  // The hint does not manufacture candidacy either. A visible email box with no name, id, placeholder,
  // aria-label or <label> pointing at it is not a field this extension can tell the identifier field from
  // a newsletter box, and a credential is not worth that guess.
  const bare = new FakeInput({ type: 'email', autocomplete: 'off' });
  installPage({ inputs: [bare, new FakeInput({ type: 'password', name: 'password' })] });
  {
    const refused = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
    assertEqual(refused.reason, 'no_username_field', 'a bare type=email field is still refused');
    assertEqual(bare.value, '', 'and written nothing to');
    const row = refused.census.rows.find((r) => r.type === 'email');
    assertEqual(row.autocomplete, 'off', 'the census reports the hint');
    assertEqual(row.named, false, 'and the absence of any name');
    assertEqual(row.rejectedBy, 'no_identifier_keyword', 'which is the fact the refusal rests on');
  }

  // Same for a text box: `autocomplete=off` with nothing else about it was, and stays, a refusal. The rule
  // did not weaken; it stopped being a veto over evidence.
  const bareText = new FakeInput({ type: 'text', name: 'zz-named-nothing', autocomplete: 'off' });
  installPage({ inputs: [bareText, new FakeInput({ type: 'password', name: 'password' })] });
  {
    const refused = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
    assertEqual(refused.reason, 'no_username_field', 'a text field whose only distinguishing feature is autocomplete=off is refused');
    assertEqual(refused.census.rows.find((r) => r.rejectedBy !== null && r.type === 'text').rejectedBy, 'no_identifier_keyword', 'refused for what it is, not for the hint');
  }

  // Evidence is not equally strong, and the order the candidates are tried in is a security decision. A
  // field named after an identifier is a weaker claim than one the page marked, and a field whose *type*
  // is the only claim is the weakest of the three: it is tried last, wherever it sits in the document.
  const typedOnly = new FakeInput({ type: 'email', name: 'zz-subscribe', autocomplete: 'off' });
  const namedIdentifier = new FakeInput({ type: 'text', name: 'account', autocomplete: 'off' });
  installPage({ inputs: [typedOnly, namedIdentifier, new FakeInput({ type: 'password', name: 'password' })] });
  {
    const result2 = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
    assertEqual(result2.filled, true, 'a page with two candidate fields fills');
    assertEqual(namedIdentifier.value, USERNAME, 'the field named like an identifier is the one written');
    assertEqual(typedOnly.value, '', 'the field claimed only by its type is left for later, and here never used');
  }

  const marked = new FakeInput({ type: 'text', name: 'zz-a', autocomplete: 'username' });
  const newsletterEmail = new FakeInput({ type: 'email', name: 'email' });
  installPage({ inputs: [newsletterEmail, marked, new FakeInput({ type: 'password', name: 'password' })] });
  {
    const result3 = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
    assertEqual(result3.filled, true, 'the same page with the page\u2019s own autocomplete=username field fills');
    assertEqual(marked.value, USERNAME, 'the field the page marked still wins, ahead in the document or not');
    assertEqual(newsletterEmail.value, '', 'the email field that only matches on its name is the fallback');
  }

  // A secret-shaped name still outranks everything, hint or no hint.
  const pinField = new FakeInput({ type: 'text', name: 'passcode', autocomplete: 'off' });
  installPage({ inputs: [pinField, new FakeInput({ type: 'password', name: 'password' })] });
  {
    const refused = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
    assertEqual(refused.reason, 'no_username_field', 'a field named like a secret is not the username field');
    assertEqual(pinField.value, '', 'nothing was written to it');
    assertEqual(refused.census.rows.find((r) => r.type === 'text').rejectedBy, 'secret_name', 'and the census says the secret rule fired, not the keyword rule');
  }

  // `type=tel` carries the same kind of evidence as `type=email`.
  const telField = new FakeInput({ type: 'tel', name: 'zz-phone', autocomplete: 'off' });
  installPage({ inputs: [telField, new FakeInput({ type: 'password', name: 'password' })] });
  {
    const result4 = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
    assertEqual(result4.filled, true, 'a phone-number login field fills too');
    assertEqual(telField.value, USERNAME, 'the tel field took the username');
  }

  return 5 + 4 + 3 + 3 + 4 + 3 + 2;
}

// --- driver ------------------------------------------------------------------------------------

/**
 * Partial fill: the mode a staged login needs (docs/proposals/fill-coverage-and-manual-fill.md 5, options
 * A and C, decided by the owner 2026-12-05).
 *
 * `login.yahoo.com` was measured on the owner's phone as a page with a live, named, labelled username
 * field and **no password field at all** — the password field only exists after the page's own *Next*.
 * Today that page cannot be filled in either half, because `fill.js` runs the password gate first and
 * refuses the whole thing. A staged login therefore needs a mode that writes one field, on an explicit
 * instruction, and reports honestly that the password did not land.
 *
 * Two boundaries this suite keeps fixed. (a) The mode is **opt-in**: the default call is still
 * username-and-password with the password gate intact, and a call that asks for anything unexpected gets
 * the default rather than a novel reach. (b) Partial fill is not a licence to skip a gate the page still
 * has: `fields: ['password']` on a page with two live password fields is still `ambiguous_password_fields`.
 * Writing the credential into a field chosen by guesswork is the failure this gate exists to prevent, and
 * asking for one field does not make the guess safer.
 */
async function suitePartialFill() {
  const stageOne = () => [
    new FakeInput({ name: 'username', autocomplete: 'username' }),
    new FakeInput({ type: 'checkbox', name: 'remember' }),
    new FakeInput({ type: 'hidden', name: 'session' }),
  ];
  const stageTwo = () => [
    new FakeInput({ type: 'hidden', name: 'session' }),
    new FakeInput({ type: 'password', name: 'password', autocomplete: 'current-password' }),
  ];

  // (a) stage 1 of a real two-step page: username only, and no password field anywhere.
  installPage({ inputs: stageOne() });
  const userOnly = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: ['username'] });
  assertEqual(userOnly.filled, true, 'a username-only page is fillable in username-only mode');
  assertEqual(userOnly.reason, null, 'and it is not refused for having no password field');
  assertEqual(userOnly.fieldCount, 1, 'exactly one field was written');
  assertEqual(userOnly.passwordLanded, false, 'and the result says plainly that the password did not land');
  assert(userOnly.usernameField !== null, 'the result names the field it wrote');
  assert(userOnly.passwordField === null, 'and names no password field');

  // (b) stage 2: the password half, after the page's own Next button made the field exist.
  installPage({ inputs: stageTwo() });
  const passOnly = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: ['password'] });
  assertEqual(passOnly.filled, true, 'a password-only page is fillable in password-only mode');
  assertEqual(passOnly.fieldCount, 1, 'one field written');
  assertEqual(passOnly.passwordLanded, true, "and the credential's secret half is the one that landed");
  assertEqual(passOnly.reason, null, 'no username field is required when no username was asked for');

  // (c) a normal login page asked for both halves: unchanged behaviour, gate intact.
  const [user, pass] = filledPair();
  installPage({ inputs: [user, pass] });
  const both = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: ['username', 'password'] });
  assertEqual(both.filled, true, 'asking for both halves fills both');
  assertEqual(both.fieldCount, 2, 'two fields written');
  assertEqual(both.passwordLanded, true, 'the password landed, so the ack may report success');

  // (d) the default call is not partial: the password gate still runs, and still refuses.
  installPage({ inputs: stageOne() });
  const defaultRefused = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(defaultRefused.filled, false, 'a username-only page is still refused by default');
  assertEqual(defaultRefused.reason, 'no_password_field', 'with the same reason as before this mode existed');
  assertEqual(defaultRefused.passwordLanded, false, 'and it reports no password landing');

  // (e) a mode that skips a gate the page still has is not a licence to guess.
  installPage({
    inputs: [
      new FakeInput({ type: 'password', name: 'current_password' }),
      new FakeInput({ type: 'password', name: 'confirm_password' }),
    ],
  });
  const twoPasswords = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: ['password'] });
  assertEqual(twoPasswords.reason, 'ambiguous_password_fields', 'two live password fields are still ambiguous in one-field mode');
  assertEqual(twoPasswords.filled, false, 'and nothing was written');

  // (f) the mode comes from the popup, never from the page: an unusable request gets the default, not a
  // new reach. `fields: []` and `fields: ['otp']` are not modes this shell recognises.
  const [user2, pass2] = filledPair();
  installPage({ inputs: [user2, pass2] });
  for (const bogus of [[], ['otp'], ['password', 'otp'], 'username', null, undefined, 7]) {
    const result = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: bogus });
    assertEqual(result.filled, true, `fields=${JSON.stringify(bogus)} is not a mode, so it fills both halves as before`);
    assertEqual(result.fieldCount, 2, `fields=${JSON.stringify(bogus)} did not narrow the write`);
    assertEqual(result.passwordLanded, true, `fields=${JSON.stringify(bogus)} kept the full outcome`);
  }

  // (g) a partial write never touches the field it was not asked for, and never reaches the origin gate.
  installPage({ inputs: stageOne() });
  const orphan = new FakeInput({ type: 'password', name: 'password' });
  globalThis.document.inputs.push(orphan);
  const withHiddenPass = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: ['username'] });
  assertEqual(withHiddenPass.filled, true, 'the username half still fills');
  assertEqual(orphan.value, '', 'and the password field on the page was left alone by a username-only instruction');
  installPage({ inputs: stageOne(), origin: 'https://other.example.com' });
  const moved = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: ['username'] });
  assertEqual(moved.reason, 'origin_changed', 'partial fill is still bound to the paired origin (6.3)');
  assertEqual(moved.filled, false, 'and wrote nothing');

  // (h) the census travels with a partial fill too: the user needs to know the page had no password field.
  installPage({ inputs: stageOne() });
  const censusRun = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: ['username'] });
  assert(censusRun.census !== null && Array.isArray(censusRun.census.rows), 'a partial fill still reports the census');
  assertEqual(censusRun.census.visiblePasswordFields, 0, 'and the census says what the page really offered: no password field');
  assertEqual(censusRun.census.acceptedCandidates, 1, 'with one field it accepted as the identifier');

  // (i) a password-only credential asked for the username half has nothing to write, and says so rather
  // than quietly writing the half it was not asked for.
  installPage({ inputs: stageOne() });
  const noUser = run({ username: '', password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: ['username'] });
  assertEqual(noUser.filled, false, 'a username-only call with an empty username writes nothing');
  assertEqual(noUser.reason, 'no_username_field', 'and names the half it could not place');
  assertEqual(noUser.passwordLanded, false, 'the password was not asked for and did not land');
  assertEqual(noUser.fieldCount, 0, 'no field was touched');
  installPage({ inputs: stageTwo() });
  const passOnlyEmpty = run({ username: '', password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: ['password'] });
  assertEqual(passOnlyEmpty.filled, true, 'a password-only credential fills in password-only mode');
  assertEqual(passOnlyEmpty.passwordLanded, true, 'and the half it holds is the half that landed');
  return 49;
}

/**
 * The ambiguity state (brief §3D): two keyword-tier candidates and no evidence that separates them is
 * its own refusal - `ambiguous_username_fields` - not a coin flip and not `no_username_field`. The
 * badges let a person choose, and the targeted fill consumes the choice (round 1.17); until then the
 * safe answer is to write nothing and say exactly why.
 */
async function suiteAmbiguousUsernames() {
  const pass = () => new FakeInput({ type: 'password', name: 'password' });

  // (a) two keyword candidates sharing the password's form are still tied: the form-context
  // tiebreak narrows, it does not guess.
  const form = new FakeForm();
  const a = new FakeInput({ name: 'user_login', formEl: form });
  const b = new FakeInput({ name: 'account_name', formEl: form });
  const secret = pass();
  secret.formEl = form;
  installPage({ inputs: [a, b, secret], form });
  const tied = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(tied.reason, 'ambiguous_username_fields', 'two candidates the tiebreak cannot separate are refused');
  assertEqual(tied.filled, false, 'and nothing was written');
  assertEqual(tied.fieldCount, 0, 'and no field is counted');
  assertEqual(tied.ambiguousUsernameFields, 2, 'the result names how many stayed tied');
  assertEqual(a.value, '', 'and neither candidate was written');
  assertEqual(b.value, '', 'and neither was the other');
  assertEqual(secret.value, '', 'and the password field stayed empty too');

  // (b) the tiebreak: a candidate sharing a form with the live password field wins.
  const otherForm = new FakeForm();
  const near = new FakeInput({ name: 'user_login', formEl: form });
  const far = new FakeInput({ name: 'account_name', formEl: otherForm });
  const secret2 = pass();
  secret2.formEl = form;
  installPage({ inputs: [near, far, secret2], form });
  const resolved = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(resolved.filled, true, 'a candidate sharing the password form wins the tie');
  assertEqual(near.value, USERNAME, 'the contextualised candidate is the one written');
  assertEqual(far.value, '', 'and the one in another form was left alone');

  // (c) null === null is not a shared form: two candidates with no form and a password with no form
  // stay tied - the identity comparison must not treat "no form" as "the same form".
  const c = new FakeInput({ name: 'user_login' });
  const d = new FakeInput({ name: 'account_name' });
  installPage({ inputs: [c, d, pass()] });
  const uncontext = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(uncontext.reason, 'ambiguous_username_fields', 'no form context is no context: still refused');
  assertEqual(uncontext.ambiguousUsernameFields, 2, 'and still two tied candidates');

  // (d) tiers before context: an explicit candidate wins over a keyword candidate even when the
  // keyword one sits in the password's form.
  const marked = new FakeInput({ name: 'zz-login', autocomplete: 'username' });
  const contextual = new FakeInput({ name: 'account_name', formEl: form });
  const secret4 = pass();
  secret4.formEl = form;
  installPage({ inputs: [marked, contextual, secret4], form });
  const tiered = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(tiered.filled, true, 'a page with an explicit and a keyword candidate fills');
  assertEqual(marked.value, USERNAME, 'the explicit candidate wins, form context or no');
  assertEqual(contextual.value, '', 'the keyword candidate was not needed');

  // (e) the gate is about the write, not the page: a password-only credential fills past tied
  // username candidates, and a username-only mode still refuses the tie.
  installPage({ inputs: [new FakeInput({ name: 'user_login' }), new FakeInput({ name: 'account_name' }), pass()] });
  const passOnly = run({ username: '', password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(passOnly.filled, true, 'a password-only credential fills past tied username candidates');
  installPage({ inputs: [new FakeInput({ name: 'user_login' }), new FakeInput({ name: 'account_name' }), pass()] });
  const tiedPartial = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, fields: ['username'] });
  assertEqual(tiedPartial.reason, 'ambiguous_username_fields', 'a username-only mode still refuses the tie');
  assertEqual(tiedPartial.filled, false, 'and wrote nothing');

  // (f) the type tier refuses ties too: two named email fields with no keyword and no form context.
  const mailA = new FakeInput({ type: 'email', name: 'zz-mail-one' });
  const mailB = new FakeInput({ type: 'email', name: 'zz-mail-two' });
  installPage({ inputs: [mailA, mailB, pass()] });
  const typeTie = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(typeTie.reason, 'ambiguous_username_fields', 'two type-tier candidates are refused, not first-wins');
  assertEqual(typeTie.fieldCount, 0, 'and nothing was written');
  assertEqual(typeTie.census.acceptedCandidates, 2, 'the census still reports both as candidates: the refusal is about the choice, not the classification');
  return 24;
}

/**
 * Negative evidence (brief §3B, the evidence table): a field whose name/id/placeholder/aria-label
 * reads like a newsletter, search or contact box is rejected by `negative_keyword` before the keyword
 * rule can promote it - but the page's own `autocomplete="username"` still outranks it, because
 * explicit evidence is what the page says about the field, not a word in it.
 */
async function suiteNegativeKeyword() {
  const pass = () => new FakeInput({ type: 'password', name: 'password' });

  // (a) the search box beside the login is rejected by the negative rule, and the login still fills.
  const search = new FakeInput({ type: 'search', name: 'search' });
  const email = new FakeInput({ type: 'email', name: 'email' });
  installPage({ inputs: [search, email, pass()] });
  const filled = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(filled.filled, true, 'the login beside a search box fills');
  assertEqual(search.value, '', 'the search box was left alone');
  assertEqual(email.value, USERNAME, 'the username went to the field the page named by keyword');
  const searchRow = filled.census.rows.find((row) => row.type === 'search');
  assertEqual(searchRow.rejectedBy, 'negative_keyword', 'the census says the search box was refused as negative evidence');

  // (b) a name carrying both a keyword and a negative token: the negative token wins.
  const both = new FakeInput({ name: 'account_search' });
  installPage({ inputs: [both, pass()] });
  const mixed = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(mixed.reason, 'no_username_field', 'a field named after both an identifier and a search box has no evidence left');
  assertEqual(mixed.census.rows.find((row) => row.rejectedBy !== null && row.type === 'text').rejectedBy, 'negative_keyword', 'negative beats keyword in the same haystack');

  // (c) explicit outranks negative: the page's own marking wins over any word in the field.
  const marked = new FakeInput({ name: 'user_search', autocomplete: 'username' });
  installPage({ inputs: [marked, pass()] });
  const explicitWins = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(explicitWins.filled, true, 'an explicitly marked field fills even with a negative word in its name');
  assertEqual(marked.value, USERNAME, 'and the mark is what won');

  // (d) the negative token in a placeholder is the same evidence as in a name.
  const subscribe = new FakeInput({ placeholder: 'Subscribe to our newsletter' });
  installPage({ inputs: [subscribe, pass()] });
  const placed = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(placed.reason, 'no_username_field', 'a subscribe box is not an identifier field');
  assertEqual(placed.census.rows.find((row) => row.rejectedBy !== null && row.type === 'text').rejectedBy, 'negative_keyword', 'the placeholder carries the same evidence as the name');
  return 11;
}

/**
 * Keyword evidence (brief §2A): names reading like identifier, account, customer, member or handle
 * are keyword evidence - in every attribute the haystack reads and in label text.
 */
async function suiteKeywordGrowth() {
  const pass = () => new FakeInput({ type: 'password', name: 'password' });
  for (const name of ['customer_id', 'member_name', 'handle', 'account']) {
    const field = new FakeInput({ name });
    installPage({ inputs: [field, pass()] });
    const result = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
    assertEqual(result.filled, true, `a field named ${name} is a username candidate`);
    assertEqual(field.value, USERNAME, `the ${name} field took the username`);
  }
  const labelled = new FakeInput({ 'aria-label': 'Your member handle' });
  installPage({ inputs: [labelled, pass()] });
  const viaAria = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(viaAria.filled, true, 'the same words in an aria-label are the same evidence');
  assertEqual(labelled.value, USERNAME, 'and the field took the username');
  return 10;
}

/**
 * Label evidence (brief §3B/§3C): a <label> pointing at a field (for= against the id, or wrapping
 * the field) contributes its text to the evidence haystack. The census keeps its meaning: `named`
 * stays attribute-based and `labelled` stays "a label points at it" - only the evidence itself gains
 * a source, so census rows from before this change read the same afterwards.
 */
async function suiteLabelText() {
  const pass = () => new FakeInput({ type: 'password', name: 'password' });

  // (a) <label for>: the id carries no keyword, so the acceptance can only come from the label text.
  const label = new FakeLabel({ for: 'zz-field', text: 'Email address' });
  const field = new FakeInput({ id: 'zz-field', type: 'text' });
  installPage({ inputs: [field, pass()], labels: [label] });
  const viaFor = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(viaFor.filled, true, 'a field whose only identifier-shaped evidence is its label text fills');
  assertEqual(field.value, USERNAME, 'and the username went there');
  const row = viaFor.census.rows.find((row) => row.type === 'text');
  assertEqual(row.named, true, 'the census still counts the id as named: census semantics are unchanged');
  assertEqual(row.labelled, true, 'and the label association is reported as before');

  // (b) a wrapping label: no attributes at all, the evidence is the label element itself.
  const wrap = new FakeLabel({ text: 'Username' });
  const bare = new FakeInput({ labelEl: wrap });
  installPage({ inputs: [bare, pass()], labels: [wrap] });
  const viaWrap = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(viaWrap.filled, true, 'a wrapping label is evidence too');
  assertEqual(bare.value, USERNAME, 'and the field took the username');
  const bareRow = viaWrap.census.rows.find((row) => row.accepted);
  assertEqual(bareRow.named, false, 'no attribute names it: the census says so honestly');
  assertEqual(bareRow.labelled, true, 'but it is labelled');

  // (c) a label naming a secret vetoes exactly like the attribute haystack does.
  const secretLabel = new FakeLabel({ for: 'zz-secret', text: 'Your passcode' });
  const secretField = new FakeInput({ id: 'zz-secret', type: 'text' });
  installPage({ inputs: [secretField, pass()], labels: [secretLabel] });
  const secretRefused = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(secretRefused.reason, 'no_username_field', 'a field whose label names a secret is not the username field');
  assertEqual(secretRefused.census.rows.find((row) => row.type === 'text').rejectedBy, 'secret_name', 'the label text joins the secret haystack');

  // (d) a newsletter label vetoes like the attribute haystack does.
  const newsLabel = new FakeLabel({ for: 'zz-news', text: 'Subscribe to our newsletter' });
  const newsField = new FakeInput({ id: 'zz-news', type: 'text' });
  installPage({ inputs: [newsField, pass()], labels: [newsLabel] });
  const newsRefused = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(newsRefused.census.rows.find((row) => row.type === 'text').rejectedBy, 'negative_keyword', 'the label text joins the negative haystack');
  return 13;
}

/**
 * Shadow traversal (plan decision 3): the collection walk enters open shadow roots at the host's
 * position, bounded. A closed root stays invisible - that is recorded as a limitation, never papered
 * over: the census counts nothing inside it and the fill refuses the page.
 */
async function suiteShadow() {
  const pass = () => new FakeInput({ type: 'password', name: 'password' });

  // (a) a whole login inside one open shadow root fills like any other.
  const user = new FakeInput({ name: 'username', autocomplete: 'username' });
  const secret = pass();
  const host = new FakeHost({ shadowRoot: new FakeShadowRoot([user, secret]) });
  installPage({ inputs: [], hosts: [host] });
  const filled = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(filled.filled, true, 'a login inside an open shadow root fills');
  assertEqual(user.value, USERNAME, 'the username went to the shadow field');
  assertEqual(secret.value.length, PASSWORD.length, 'the password went to the shadow field (length compared, value never printed)');
  assertEqual(filled.census.structure.openShadowRoots, 1, 'the structure probe counts the root');
  assertEqual(filled.census.structure.shadowInputs, 2, 'and the inputs inside it');

  // (b) a closed shadow root is invisible: nothing is written, and the census says the page has no
  // password field - the honest limitation (plan B5).
  const closedUser = new FakeInput({ name: 'username', autocomplete: 'username' });
  const closedRoot = new FakeShadowRoot([closedUser, pass()]);
  const closedHost = new FakeHost({ shadowRoot: null }); // closed: the walk cannot enter
  installPage({ inputs: [], hosts: [closedHost] });
  const closed = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(closed.filled, false, 'a closed shadow root is not reached');
  assertEqual(closed.reason, 'no_password_field', 'and the page is refused for the password half it cannot see');
  assertEqual(closedUser.value, '', 'nothing was written inside the closed root');
  assertEqual(closed.census.structure.openShadowRoots, 0, 'and the census counts no open root: it never claims reach it does not have');

  // (c) a host inside a shadow root is walked too: nesting is entered at the host position.
  const innerUser = new FakeInput({ name: 'identifier' });
  const innerSecret = pass();
  const innerHost = new FakeHost({ shadowRoot: new FakeShadowRoot([innerUser, innerSecret]) });
  const outerHost = new FakeHost({ shadowRoot: new FakeShadowRoot([innerHost]) });
  installPage({ inputs: [], hosts: [outerHost] });
  const nested = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(nested.filled, true, 'a nested open root is walked');
  assertEqual(innerUser.value, USERNAME, 'the nested username field took the username');

  // (d) the walk is bounded: a chain far deeper than the cap is not walked, the run completes, and
  // the fill refuses honestly rather than hanging. The cap is a safety stop, not a reach promise.
  let deepest = new FakeShadowRoot([pass()]);
  for (let level = 0; level < 15; level += 1) deepest = new FakeShadowRoot([new FakeHost({ shadowRoot: deepest })]);
  const deepHost = new FakeHost({ shadowRoot: deepest });
  installPage({ inputs: [], hosts: [deepHost] });
  const deep = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(deep.filled, false, 'a chain deeper than the bound is not filled');
  return 12;
}

/**
 * Write verification (brief §8, plan decision 5): `filled: true` has to mean the value is in the
 * field now, not that it was assigned once. A field that drops the write, detaches mid-write or
 * snaps the value back produces `write_failed` - found-but-write-failed is its own state, never a
 * success - and the ack switch (`passwordLanded`) stays off, because a verification-failed fill must
 * never report success.
 */
async function suiteWriteFailed() {
  const pass = () => new FakeInput({ type: 'password', name: 'password' });

  // (a) the page's own field drops what it is given (a controlled component that refuses
  // programmatic writes): the fill must not claim success.
  class DroppingInput extends FakeInput {
    set value(next) {
      this._dropped = (this._dropped ?? 0) + 1; // the old value stays: nothing is stored
    }
  }
  const dropper = new DroppingInput({ name: 'username', autocomplete: 'username' });
  const secret = pass();
  installPage({ inputs: [dropper, secret] });
  const dropped = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(dropped.filled, false, 'a fill whose username did not take is not a success');
  assertEqual(dropped.reason, 'write_failed', 'and it says the write failed, not that the field was missing');
  assertEqual(dropped.fieldCount, 1, 'only the half that landed is counted');
  assertEqual(secret.value.length, PASSWORD.length, 'the password half did land');
  assertEqual(dropped.passwordLanded, false, 'a verification-failed fill never turns the ack switch on');
  assertEqual(dropped.usernameField, null, 'no field is claimed for the half that did not land');
  assert(dropped.passwordField !== null, 'and the half that landed is still described');

  // (b) the field detaches mid-write (the page re-renders and replaces the node): the re-check sees
  // a disconnected element and refuses to report a write into nothing.
  class DetachingInput extends FakeInput {
    dispatchEvent(event) {
      const landed = super.dispatchEvent(event);
      if (event.type === 'input') this.isConnected = false; // gone by the time of the re-check
      return landed;
    }
  }
  const detach = new DetachingInput({ name: 'username', autocomplete: 'username' });
  installPage({ inputs: [detach, pass()] });
  const detached = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(detached.reason, 'write_failed', 'a field that detached during the write is a write failure');
  assertEqual(detached.filled, false, 'and not a success');
  assertEqual(detached.fieldCount, 1, 'the landed half is still counted');
  assertEqual(detached.passwordLanded, false, 'and the ack switch stays off');

  // (c) a controlled component that snaps the value back on the input event (the immediate clear,
  // plan D3): the value is gone at the re-check, and the fill says so.
  class SnappingInput extends FakeInput {
    dispatchEvent(event) {
      const landed = super.dispatchEvent(event);
      if (event.type === 'input') this._value = ''; // the framework's own re-render wins
      return landed;
    }
  }
  const snap = new SnappingInput({ name: 'username', autocomplete: 'username' });
  installPage({ inputs: [snap, pass()] });
  const snapped = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(snapped.reason, 'write_failed', 'a value cleared right after the write is caught by the re-check');
  assertEqual(snapped.filled, false, 'and not a success');
  assertEqual(snapped.fieldCount, 1, 'the half that stayed is counted');

  // (d) the regression guard: a normal form still fills - the new verification must not invent
  // failures where the value is accepted and stays.
  installPage({ inputs: [new FakeInput({ name: 'username', autocomplete: 'username' }), pass()] });
  const normal = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(normal.filled, true, 'a normal form still fills under the new verification');
  assertEqual(normal.reason, null, 'with no reason');
  return 18;
}

/**
 * The frame gate (plan decision 4, widened by owner decision D-SAME-SITE-FRAMES 2026-12-11): the
 * worker injects into every frame, and the injected function's first act after the origin-shape check
 * is to say which kind of mismatch it is looking at. A frame whose origin is not the paired one gets
 * `frame_origin_mismatch` - no census, no discovery, no listeners - while the top frame keeps
 * `origin_changed` (§6.3 unchanged, and never relaxed). A same-origin frame proceeds and fills like
 * the top frame, and so does a frame on a first-party auth subdomain of the paired site: the gog.com
 * sign-in modal is a login.gog.com frame inside a paired www.gog.com tab, and the frozen exact-origin
 * rule left it unfilled. Every shape the pinned site model is unsure about keeps the frozen refusal.
 */
async function suiteFrameOrigin() {
  const user = () => new FakeInput({ name: 'username', autocomplete: 'username' });
  const pass = () => new FakeInput({ type: 'password', name: 'password' });
  const frameWin = { top: {}, self: {} };

  // (a) a frame on a genuinely cross-site origin: refused as a frame mismatch, and the page is not
  // described at all. The same-site widening must not reach a different registrable domain.
  installPage({ inputs: [user(), pass()], origin: 'https://frame.otherplace.org', win: frameWin });
  const framed = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(framed.reason, 'frame_origin_mismatch', 'a cross-site frame gets its own reason, not origin_changed');
  assertEqual(framed.filled, false, 'and nothing was written');
  assertEqual(framed.census, null, 'a mismatched frame is not described: no census');

  // (a2) the gog.com shape: a frame on a first-party auth subdomain of the paired origin is filled.
  installPage({ inputs: [user(), pass()], origin: 'https://auth.example.com', win: frameWin });
  const subdomain = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(subdomain.filled, true, 'a same-site subdomain frame fills like the paired frame');
  assertEqual(subdomain.fieldCount, 2, 'both halves');
  assert(subdomain.census !== null, 'a same-site frame is described: the census exists');

  // (a3) the same host on a different port is not a relaxation: hosts identical, frozen refusal.
  installPage({ inputs: [user(), pass()], origin: 'https://login.example.com:8443', win: frameWin });
  const portTwin = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(portTwin.reason, 'frame_origin_mismatch', 'same host different port stays refused');

  // (a4) a TLD absent from the public suffix list fails closed, even with matching labels. (ntldtest
  // is genuinely unregistered; .xyz is a real TLD and the site model now resolves it.)
  installPage({ inputs: [user(), pass()], origin: 'https://auth.example.ntldtest', win: frameWin });
  const absentTld = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(absentTld.reason, 'frame_origin_mismatch', 'a TLD absent from the list fails closed');

  // (a5) multi-label public suffixes resolve to the registrable domain, not the last two labels:
  // a sibling under a different registrable domain stays refused, a real subdomain fills.
  const UK = 'https://www.bbc.co.uk';
  installPage({ inputs: [user(), pass()], origin: 'https://evil.co.uk', win: frameWin });
  const sibling = run({ username: USERNAME, password: PASSWORD, originCanonical: UK });
  assertEqual(sibling.reason, 'frame_origin_mismatch', 'a different registrable domain under co.uk stays refused');
  installPage({ inputs: [user(), pass()], origin: 'https://login.bbc.co.uk', win: frameWin });
  const sub = run({ username: USERNAME, password: PASSWORD, originCanonical: UK });
  assertEqual(sub.filled, true, 'a real subdomain under a multi-label suffix fills');

  // (a6) IP literals never relax: same host on a different port stays refused.
  installPage({ inputs: [user(), pass()], origin: 'https://127.0.0.1:8002', win: frameWin });
  const ipFrame = run({ username: USERNAME, password: PASSWORD, originCanonical: 'https://127.0.0.1:8001' });
  assertEqual(ipFrame.reason, 'frame_origin_mismatch', 'an IP literal frame never relaxes');

  // (a7) the scheme must match: no upgrade or downgrade reach through the widening.
  installPage({ inputs: [user(), pass()], origin: 'https://auth.example.com', win: frameWin });
  const scheme = run({ username: USERNAME, password: PASSWORD, originCanonical: 'http://login.example.com' });
  assertEqual(scheme.reason, 'frame_origin_mismatch', 'a scheme mismatch stays refused');

  // (b) the top frame on a different origin keeps the old reason - and never takes the widening, even
  // when the two origins are same-site.
  const same = {};
  installPage({ inputs: [user(), pass()], origin: 'https://other.example.com', win: { top: same, self: same } });
  const top = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(top.reason, 'origin_changed', 'the top frame still reports origin_changed (§6.3)');
  assertEqual(top.filled, false, 'and wrote nothing');

  // (c) a same-origin frame fills normally: the frame gate passes when the origins match.
  installPage({ inputs: [user(), pass()], win: frameWin });
  const sameOriginFrame = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(sameOriginFrame.filled, true, 'a same-origin frame fills like the top frame');
  assertEqual(sameOriginFrame.fieldCount, 2, 'both halves');

  // (d) no window at all (the harness shape before this option existed): treated as the top frame.
  installPage({ inputs: [user(), pass()], origin: 'https://elsewhere.example.com' });
  const noWindow = run({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(noWindow.reason, 'origin_changed', 'without a window stub the frame gate sees the top frame');
  return 28; // 17 explicit assertions plus one per run() call; the harness measures the same tally
}

/**
 * The site model itself (D66, 2026-12-25, closing B20): the frame gate's same-site test runs against
 * the full pinned public suffix list, embedded in the injected function's body. Every rule the list
 * carries is a rule; a domain no rule matches is not a valid domain and keeps the frozen refusal.
 *
 * The old hand-pinned subset leaked: its single-label-TLD fallback made every tenant of a shared
 * suffix (alice.github.io next to bob.github.io, and the seven other platforms below) look same-site,
 * because github.io, appspot.com and friends resolved to their last two labels instead of being the
 * public suffix they are. Under the full list each tenant's own name IS the registrable domain, so
 * distinct tenants are distinct sites. The legitimate shapes the widening exists for - a first-party
 * auth subdomain (gog.com), a multi-label suffix (bbc.co.uk) - keep passing, and the exception rules
 * (*.ck with !www.ck) and the punycode form of the Unicode rules (公司.cn serialises as
 * xn--55qx5d.cn, the shape location.origin carries) get pinned here too.
 */
async function suitePslSiteModel() {
  const user = () => new FakeInput({ name: 'username', autocomplete: 'username' });
  const pass = () => new FakeInput({ type: 'password', name: 'password' });
  const frameWin = { top: {}, self: {} };

  // (p1) the eight tenant platforms: two unrelated tenants under one shared suffix are two sites.
  // These pairs are the B20 leak itself - the subset model filled them, the full list refuses them.
  const PLATFORMS = ['github.io', 'appspot.com', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'blogspot.com', 'web.app'];
  for (const platform of PLATFORMS) {
    installPage({ inputs: [user(), pass()], origin: `https://alice.${platform}`, win: frameWin });
    const tenant = run({ username: USERNAME, password: PASSWORD, originCanonical: `https://bob.${platform}` });
    assertEqual(tenant.reason, 'frame_origin_mismatch', `alice vs bob under ${platform} is two sites, not one`);
    assertEqual(tenant.filled, false, `nothing is written for a different tenant under ${platform}`);
  }

  // (p2) the bare suffix host has no registrable domain of its own: a tenant frame next to it is refused.
  installPage({ inputs: [user(), pass()], origin: 'https://alice.github.io', win: frameWin });
  const bare = run({ username: USERNAME, password: PASSWORD, originCanonical: 'https://github.io' });
  assertEqual(bare.reason, 'frame_origin_mismatch', 'the suffix itself is not a site a tenant can share');
  assertEqual(bare.filled, false, 'and nothing is written');

  // (p3) the legitimate control: subdomains of ONE tenant stay same-site (the gog.com widening still works).
  installPage({ inputs: [user(), pass()], origin: 'https://login.shop.alice.github.io', win: frameWin });
  const deep = run({ username: USERNAME, password: PASSWORD, originCanonical: 'https://shop.alice.github.io' });
  assertEqual(deep.filled, true, 'a subdomain of one tenant fills');

  // (p4) exception rules: !www.ck makes www.ck registrable, so x.www.ck and bar.www.ck are its
  // subdomains and fill; the exception strips its own leftmost label when the suffix is taken.
  installPage({ inputs: [user(), pass()], origin: 'https://x.www.ck', win: frameWin });
  const exception = run({ username: USERNAME, password: PASSWORD, originCanonical: 'https://www.ck' });
  assertEqual(exception.filled, true, 'an exception host and its subdomain are same-site');
  installPage({ inputs: [user(), pass()], origin: 'https://bar.www.ck', win: frameWin });
  const exceptionDeep = run({ username: USERNAME, password: PASSWORD, originCanonical: 'https://www.ck' });
  assertEqual(exceptionDeep.filled, true, 'depth under the exception host does not change the site');

  // (p5) foo.ck matches *.ck and is itself a public suffix: no registrable domain, refused.
  installPage({ inputs: [user(), pass()], origin: 'https://foo.ck', win: frameWin });
  const suffixHost = run({ username: USERNAME, password: PASSWORD, originCanonical: 'https://www.ck' });
  assertEqual(suffixHost.reason, 'frame_origin_mismatch', 'a host that is itself a suffix has no registrable domain');

  // (p6) the Unicode rules reach the runtime as punycode (公司.cn -> xn--55qx5d.cn), the shape
  // location.origin serialises: two tenants under it are refused, one tenant's subdomain fills.
  installPage({ inputs: [user(), pass()], origin: 'https://foo.xn--55qx5d.cn', win: frameWin });
  const pcTenant = run({ username: USERNAME, password: PASSWORD, originCanonical: 'https://bar.xn--55qx5d.cn' });
  assertEqual(pcTenant.reason, 'frame_origin_mismatch', 'punycode tenants under a Unicode rule are distinct sites');
  installPage({ inputs: [user(), pass()], origin: 'https://shop.foo.xn--55qx5d.cn', win: frameWin });
  const pcSub = run({ username: USERNAME, password: PASSWORD, originCanonical: 'https://foo.xn--55qx5d.cn' });
  assertEqual(pcSub.filled, true, 'and one tenant\'s subdomain still fills');

  // (p7) fail-closed shapes keep the frozen refusal under the full list: a TLD the list does not
  // carry, an unparseable paired origin, a trailing-dot host, an IPv6 literal, a single-label host.
  const FAIL_CLOSED = [
    ['https://auth.example.ntldtest', CANONICAL_ORIGIN, 'a TLD the list does not carry'],
    ['https://login.example.com', 'not-an-origin', 'an unparseable paired origin'],
    ['https://login.example.com.', CANONICAL_ORIGIN, 'a trailing-dot host'],
    ['https://[::1]:8002', 'https://[::1]:8001', 'an IPv6 literal'],
    ['https://intranet', CANONICAL_ORIGIN, 'a single-label host'],
  ];
  for (const [origin, originCanonical, what] of FAIL_CLOSED) {
    installPage({ inputs: [user(), pass()], origin, win: frameWin });
    const refused = run({ username: USERNAME, password: PASSWORD, originCanonical });
    assertEqual(refused.reason, 'frame_origin_mismatch', `${what} keeps the frozen refusal`);
  }

  return 49; // 29 explicit assertions plus one per run() call; the harness measures the same tally
}

const suites = [
  ['fills', suiteFills],
  ['refusals', suiteRefusals],
  ['field-choice', suiteFieldChoice],
  ['autocomplete-off', suiteAutocompleteOff],
  ['partial-fill', suitePartialFill],
  ['ambiguous-usernames', suiteAmbiguousUsernames],
  ['negative-keyword', suiteNegativeKeyword],
  ['keyword-growth', suiteKeywordGrowth],
  ['label-text', suiteLabelText],
  ['shadow', suiteShadow],
  ['write-failed', suiteWriteFailed],
  ['frame-origin', suiteFrameOrigin],
  ['psl-site-model', suitePslSiteModel],
];

for (const [name, fn] of suites) await resultsCase(name, fn);

const failed = results.filter((r) => !r.ok);
console.log('');
console.log(`suites: ${results.length - failed.length}/${results.length} ok, checks: ${measured}`);
if (failed.length > 0) {
  for (const f of failed) console.log(`FAILED ${f.name}: ${f.error && f.error.stack ? f.error.stack.split('\n').slice(0, 4).join('\n') : ''}`);
  console.log('FILL_GATE=FAIL');
  process.exitCode = 1;
} else {
  console.log('FILL_GATE=PASS');
}
