#!/usr/bin/env node
/**
 * Field-census gate for `extension/content/fill.js` (docs/proposals/fill-coverage-and-manual-fill.md 2, 6).
 *
 * The reason this exists is a measurement, not a theory: on 2026-12-05 the phone reported
 * `fill_refused` for `https://www.loaded.com` and the popup reported `no_username_field`, while the same
 * build filled `https://discord.com`. `fill.js` checks the password field before the username field, so
 * that refusal already proves a live password field was found and that only the username search failed —
 * and nothing in the product said *which* of its rules rejected the field, or how many fields the page had
 * offered. A refusal that cannot say which rule fired is a refusal the user cannot fix.
 *
 * So `fillLoginForm` reports a census alongside its decision: one row per input in the document it was
 * allowed to read, each row carrying shape facts and the id of the rule that rejected it. The invariant
 * that makes this publishable to a UI is that a census row contains no attribute value and no page text:
 * a `placeholder` or `name` on a real login page can hold the account name someone has already typed, and
 * a diagnostic that quotes it would put the credential in the log it was meant to explain. Suite
 * `values-free` plants distinctive values in every free-form attribute and asserts none of them survive
 * into the census.
 *
 * The rule ids are the gates as `fill.js` actually applies them, not a second matcher invented for the
 * report: `invisible`, `not_input`, `type_excluded`, `autocomplete_names_password`, `secret_name`,
 * `no_identifier_keyword`. `autocomplete_off` was in that list until the census built to produce this one
 * was read off `https://www.loaded.com`: the only rule that refused a live, named, labelled
 * `input[type=email]` was the page's `autocomplete="off"`, which is a note to the browser's password
 * manager rather than a fact about the field. The census still *reports* `autocomplete=off` as a token on
 * the row; it is no longer a rule, because a report that explains a refusal the product should not have
 * made is only half a diagnostic. `rules` below asserts both halves.
 * A census that disagreed with the decision would be worse than
 * no census, so the same `verdict()` answers both questions, and the suites assert the census agrees with
 * the fill outcome on the same fixture (candidate accepted ⇔ the fill wrote it).
 *
 * Print-only, and the credential values are generated when this file runs (B15), as fill.test.mjs does.
 *
 * Run: node extension/test/fill-census.test.mjs
 */

import nodeAssert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { fillLoginForm, censusSummary } from '../content/fill.js';

const CANONICAL_ORIGIN = 'https://census.example.com';
const USERNAME = `census-user-${randomBytes(6).toString('hex')}`;
const PASSWORD = `census-pass-${randomBytes(12).toString('hex')}`;

// Distinctive per-run values for every free-form attribute a census row could ever be tempted to quote.
// The tokens avoid every word the matcher knows (`acct-id-…` would match `\bid\b`, which is a fixture bug,
// not a product one) so a suite that expects a rejection cannot be beaten by its own strings.
const MARK = randomBytes(8).toString('hex');
const FREE_FORM = {
  name: `zz-${MARK}-a`,
  id: `zz-${MARK}-b`,
  placeholder: `zz-${MARK}-c`,
  'aria-label': `zz-${MARK}-d`,
  'data-testid': `zz-${MARK}-e`,
};

let measured = 0;
const results = [];

const assert = (condition, message) => {
  measured += 1;
  nodeAssert.ok(condition, message);
};
const assertEqual = (actual, expected, message) => {
  measured += 1;
  nodeAssert.strictEqual(actual, expected, message);
};

// --- the stand-in document ---------------------------------------------------------------------
//
// The same shape fill.test.mjs uses (attributes, visibility by rect, an ancestor chain for closest(), a
// rect that can be zero), plus `<label for=…>` elements, because `labelled` is a fact the census reports
// and the matcher cannot see it today.

class FakeInput {
  constructor(attrs = {}) {
    this.tagName = 'INPUT';
    this.attrs = { type: 'text', ...attrs };
    this.disabled = this.attrs.disabled === 'true';
    this.readOnly = this.attrs.readonly === 'true';
    this.hiddenAncestor = this.attrs.hiddenAncestor === 'true';
    this.displayNone = this.attrs.displayNone === 'true';
    this.labelAncestor = this.attrs.labelAncestor === 'true';
    this.formAncestor = this.attrs.formAncestor === 'true';
    this.rect = { width: this.attrs.zeroSize === 'true' ? 0 : 120, height: this.attrs.zeroSize === 'true' ? 0 : 28 };
    this._value = '';
    this.events = [];
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }

  closest(selector) {
    if (selector.includes('hidden') && this.hiddenAncestor) return { matched: true };
    if (selector.includes('display: none') && this.displayNone) return { matched: true };
    if (selector.includes('label') && this.labelAncestor) return { matched: true };
    if (selector.includes('form') && this.formAncestor) return { matched: true };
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

class FakeLabel {
  constructor(forId) {
    this.tagName = 'LABEL';
    this.attrs = { for: forId };
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }
}

/** A `<form>` and a `<iframe>`, as far as the structure probe can see them: a tag and a `src`. */
class FakeForm {
  constructor() {
    this.tagName = 'FORM';
    this.attrs = {};
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }
}

class FakeFrame {
  constructor(src) {
    this.tagName = 'IFRAME';
    this.attrs = src === undefined ? {} : { src };
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }
}

/**
 * An element with a shadow root attached the way an *open* one is: `el.shadowRoot` readable, and a
 * `querySelectorAll` inside it. A closed one is the same host with `shadowRoot: null`, which is what real
 * Chrome gives any script for a closed root.
 */
class FakeHost {
  constructor(inputs, open = true) {
    this.tagName = 'CUSTOM-LOGIN';
    this.attrs = {};
    // The collection walk asks an open root for `*` (it enters every element, collects the INPUT ones
    // and looks for nested hosts); the structure probe asks for `input`. Both get the fields.
    this.shadowRoot = open ? { querySelectorAll: (selector) => (selector === '*' || selector === 'input' ? inputs : []) } : null;
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }
}

class FakeDocument {
  constructor(inputs, labels = [], forms = [], frames = [], hosts = [], frameset = []) {
    this.inputs = inputs;
    this.labels = labels;
    this.forms = forms;
    this.frames = frames;
    this.hosts = hosts;
    this.frameset = frameset;
  }

  querySelectorAll(selector) {
    if (selector === 'input') return this.inputs;
    const type = selector.match(/^input\[type="([^"]+)"\]$/);
    if (type) return this.inputs.filter((el) => el.getAttribute('type') === type[1]);
    if (selector === 'label') return this.labels;
    if (selector === 'form') return this.forms;
    // The probe asks for `iframe` and `frame` separately, and for `*` only to look for shadow roots.
    if (selector === 'iframe') return this.frames;
    if (selector === 'frame') return this.frameset;
    if (selector === '*') return [...this.inputs, ...this.hosts];
    return [];
  }

  querySelector(selector) {
    const found = this.querySelectorAll(selector);
    return found.length > 0 ? found[0] : null;
  }
}

const installPage = ({ inputs, labels = [], forms = [], frames = [], hosts = [], origin = CANONICAL_ORIGIN }) => {
  globalThis.document = new FakeDocument(inputs, labels, forms, frames, hosts);
  globalThis.location = { origin, href: `${origin}/signin`, protocol: origin.split(':')[0] + ':' };
};

const fill = (payload = {}) => fillLoginForm({
  username: payload.username ?? USERNAME,
  password: payload.password ?? PASSWORD,
  originCanonical: payload.originCanonical ?? CANONICAL_ORIGIN,
});

// Every free-form value planted in a fixture, for the values-free assertion.
const plantedValues = () => Object.values(FREE_FORM);

/** The fixture candidate in a census: the row that is not the page's password field. */
const census_candidate = (census) => census.rows.find((row) => row.type !== 'password');

const describe = (row) => JSON.stringify(row);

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

async function suiteCensusExists() {
  const user = new FakeInput({ type: 'email', name: FREE_FORM.name, autocomplete: 'username' });
  const pass = new FakeInput({ type: 'password', name: 'password', autocomplete: 'current-password' });
  installPage({ inputs: [user, pass] });
  const result = fill();
  assertEqual(result.filled, true, 'the form fills, so the census describes a fill that happened');
  assert(result.census !== null && typeof result.census === 'object', 'a decision is reported with a census');
  assertEqual(result.census.totalInputs, 2, 'the census counts every input in the document, not just the ones it used');
  assertEqual(result.census.visiblePasswordFields, 1, 'the census counts the live password fields');
  assertEqual(result.census.totalPasswordFields, 1, 'and the password fields it did not filter');
  assertEqual(result.census.rows.length, 2, 'one row per input');
  const accepted = result.census.rows.filter((row) => row.accepted);
  assertEqual(accepted.length, 1, 'exactly one accepted username candidate');
  assertEqual(accepted[0].type, 'email', 'the row reports the field type');
  assertEqual(accepted[0].explicit, true, 'and that the page marked it as the username');
  assertEqual(accepted[0].rejectedBy, null, 'an accepted field reports no rejecting rule');
  assertEqual(result.census.truncated, false, 'a two-field page is not truncated');
  return 9;
}

async function suiteRules() {
  // Each rule `fill.js` applies, seen from the census, on a page whose password gate passes so the
  // refusal is the username half — which is the loaded.com shape.
  const pass = () => new FakeInput({ type: 'password', name: 'password' });
  const cases = [
    ['autocomplete_off_on_a_text_field', [new FakeInput({ type: 'text', name: FREE_FORM.name, autocomplete: 'off' })], 'no_identifier_keyword'],
    ['autocomplete_off_on_a_bare_email_field', [new FakeInput({ type: 'email', autocomplete: 'off' })], 'no_identifier_keyword'],
    ['autocomplete_names_password', [new FakeInput({ type: 'text', name: FREE_FORM.name, autocomplete: 'new-password' })], 'autocomplete_names_password'],
    ['secret_name', [new FakeInput({ type: 'text', name: `user_${'pin'}` })], 'secret_name'],
    ['secret_name_with_off', [new FakeInput({ type: 'email', name: 'zz-passcode' })], 'secret_name'],
    ['negative_keyword_search_box', [new FakeInput({ type: 'search', name: 'search' })], 'negative_keyword'],
    ['negative_keyword_newsletter_placeholder', [new FakeInput({ type: 'text', placeholder: 'Subscribe to our newsletter' })], 'negative_keyword'],
    ['type_excluded', [new FakeInput({ type: 'hidden', name: FREE_FORM.name })], 'type_excluded'],
    ['invisible_zero_size', [new FakeInput({ type: 'text', name: FREE_FORM.name, zeroSize: 'true' })], 'invisible'],
    ['invisible_readonly', [new FakeInput({ type: 'text', name: FREE_FORM.name, readonly: 'true' })], 'invisible'],
    ['invisible_hidden_ancestor', [new FakeInput({ type: 'text', name: FREE_FORM.name, hiddenAncestor: 'true' })], 'invisible'],
    ['no_identifier_keyword', [new FakeInput({ type: 'text', placeholder: FREE_FORM.placeholder })], 'no_identifier_keyword'],
  ];
  for (const [label, inputs, expectedRule] of cases) {
    installPage({ inputs: [...inputs, pass()] });
    const result = fill();
    assertEqual(result.filled, false, `${label}: the page refuses`);
    assertEqual(result.reason, 'no_username_field', `${label}: the refusal names the username half`);
    assert(result.census !== null, `${label}: a refusal still reports the census that explains it`);
    // The fixture's candidate is the field that is not the page's password field. Which row comes first in
    // the census is the ranking working (an invisible field ranks below a live one), so the row is chosen
    // by what it is, not by position.
    const row = census_candidate(result.census);
    assertEqual(row.accepted, false, `${label}: the candidate was rejected`);
    assertEqual(row.rejectedBy, expectedRule, `${label}: the census names rule ${expectedRule}, got ${describe(row)}`);
    // The ordering is part of the report's usefulness: the rows a person reads first are the ones the
    // fill could actually have used.
    const candidateIndex = result.census.rows.indexOf(row);
    const passwordIndex = result.census.rows.findIndex((r) => r.type === 'password');
    if (!row.visible) assert(passwordIndex < candidateIndex, `${label}: a live field outranks an off-screen one in the rows`);
    else assert(candidateIndex < passwordIndex, `${label}: a field on screen is reported before the page's password field`);
    for (const el of inputs) assertEqual(el.value, '', `${label}: nothing was written`);
  }

  // The loaded.com case, kept as a test because it is the measurement that changed the matcher: a live,
  // named, labelled `input[type=email]` whose only unusual feature is `autocomplete="off"` is the username
  // field, and a refusal that says `no_username_field` about that page is the bug this whole round was
  // built to find. `autocomplete=off` is still reported on the row: it is a fact about the page, it is
  // just not sufficient reason to refuse.
  for (const usernameType of ['email', 'tel']) {
    const candidate = new FakeInput({ type: usernameType, name: FREE_FORM.name, autocomplete: 'off' });
    installPage({ inputs: [candidate, pass()] });
    const accepted = fill();
    assertEqual(accepted.filled, true, `a visible type=${usernameType} field with autocomplete=off is usable`);
    assertEqual(candidate.value, USERNAME, `the type=${usernameType} field is the one written`);
    assertEqual(accepted.census.acceptedCandidates, 1, 'and the census counts exactly one candidate');
    const row = census_candidate(accepted.census);
    assertEqual(row.autocomplete, 'off', 'while still reporting the hint the page gave');
    assertEqual(row.accepted, true, 'and calling the field accepted');
    assertEqual(row.rejectedBy, null, 'with no rule fired against it');
  }

  // A field the page labels only with <label for=…>: labelled=true is the fact the census adds. Label
  // *text* now joins the evidence haystack (fill.test.mjs suite `label-text` holds that half), but this
  // fixture's label carries no text, and an association with nothing said through it is not evidence of
  // what the field holds.
  const labelled = new FakeInput({ type: 'text', id: FREE_FORM.id });
  installPage({ inputs: [labelled, pass()], labels: [new FakeLabel(FREE_FORM.id)] });
  const labelledResult = fill();
  assertEqual(labelledResult.reason, 'no_username_field', 'a label-only field with no label text is still refused');
  const row = census_candidate(labelledResult.census);
  assertEqual(row.labelled, true, 'the census knows a <label for=…> points at it');
  assertEqual(row.named, true, 'the field does carry an attribute, so the report is not saying it is blank');
  assertEqual(row.rejectedBy, 'no_identifier_keyword', 'and nothing in the attributes or the empty label reads as an identifier');

  // A wrapper <label> counts too.
  const wrapped = new FakeInput({ type: 'text', name: FREE_FORM.name, labelAncestor: 'true' });
  installPage({ inputs: [wrapped, pass()] });
  assertEqual(census_candidate(fill().census).labelled, true, 'a field inside a <label> is labelled');

  // The census agrees with the decision: an accepted candidate is a written field.
  const good = new FakeInput({ type: 'text', name: `login-${MARK}` });
  installPage({ inputs: [good, pass()] });
  const agreed = fill();
  assertEqual(agreed.filled, true, 'a keyword-named field fills');
  assertEqual(agreed.census.rows.filter((r) => r.accepted).length, 1, 'and the census called it accepted');
  assertEqual(good.value, USERNAME, 'the accepted candidate is the field that was written');
  return cases.length * 5 + 2 * 6 + 5 + 1 + 3;
}

async function suiteValuesFree() {
  const inputs = [
    new FakeInput({ type: 'text', name: FREE_FORM.name, id: FREE_FORM.id, placeholder: FREE_FORM.placeholder, 'aria-label': FREE_FORM['aria-label'], 'data-testid': FREE_FORM['data-testid'] }),
    new FakeInput({ type: 'password', name: `pass-${MARK}`, id: `pw-${MARK}`, placeholder: `pw-ph-${MARK}` }),
  ];
  installPage({ inputs, labels: [new FakeLabel(FREE_FORM.id)] });
  const census = fill().census;
  const text = JSON.stringify(census);
  for (const value of plantedValues()) {
    assert(!text.includes(value), `the census never quotes the attribute value ${value.slice(0, 12)}…`);
    assert(!text.includes(MARK), 'the census carries no marker that only appears in attribute values');
  }
  const allowed = new Set(['type', 'autocomplete', 'named', 'labelled', 'explicit', 'visible', 'accepted', 'rejectedBy']);
  for (const row of census.rows) {
    for (const key of Object.keys(row)) assert(allowed.has(key), `a census row carries only the key ${key}, which is a fact about shape`);
    assert(typeof row.named === 'boolean' && typeof row.labelled === 'boolean' && typeof row.visible === 'boolean', 'its labelling facts are booleans');
    assert(typeof row.accepted === 'boolean', 'its verdict is a boolean');
    assert(row.rejectedBy === null || typeof row.rejectedBy === 'string', 'its rule id is a name or null');
  }
  // `autocomplete` is a free-form attribute on real pages: the census reports a class, never the string.
  const odd = new FakeInput({ type: 'text', name: FREE_FORM.name, autocomplete: `off-${MARK}` });
  installPage({ inputs: [odd, new FakeInput({ type: 'password', name: 'password' })] });
  const oddRow = fill().census.rows[0];
  assert(!JSON.stringify(oddRow).includes(MARK), 'an unusual autocomplete value is classified, not quoted');
  assertEqual(oddRow.autocomplete, 'other', 'and the class is a name from a fixed vocabulary');
  return plantedValues().length * 2 + census.rows.length * 4 + 2;
}

async function suiteBounds() {
  const inputs = [];
  for (let i = 0; i < 60; i += 1) inputs.push(new FakeInput({ type: 'text', name: `field-${i}` }));
  inputs.push(new FakeInput({ type: 'password', name: 'password' }));
  installPage({ inputs });
  const census = fill().census;
  assertEqual(census.totalInputs, 61, 'the count is the true count even when the rows are capped');
  assert(census.rows.length <= 40, `rows are capped (${census.rows.length} <= 40), so the census cannot become a page dump`);
  assertEqual(census.truncated, true, 'and a capped census says it was capped');
  assertEqual(census.totalPasswordFields, 1, 'the password totals survive truncation');
  return 4;
}

async function suiteOnlyThePairedFrame() {
  // §6.3: a census describes the page the pairing is bound to. On a frame whose origin is not the paired
  // one there is no census at all, because describing a foreign document is how a diagnostic leaks one.
  installPage({ inputs: [new FakeInput({ type: 'text', name: FREE_FORM.name }), new FakeInput({ type: 'password', name: 'password' })], origin: CANONICAL_ORIGIN });
  const moved = fill({ originCanonical: 'https://other.example.com' });
  assertEqual(moved.reason, 'origin_changed', 'the origin refusal still fires');
  assertEqual(moved.census, null, 'and it reports no census of the document it refused');

  installPage({ inputs: [new FakeInput({ type: 'text', name: FREE_FORM.name })] });
  const noPassword = fill();
  assertEqual(noPassword.reason, 'no_password_field', 'the password gate still runs first');
  assertEqual(noPassword.census.totalInputs, 1, 'the census still counts the fields that were there');
  assertEqual(noPassword.census.visiblePasswordFields, 0, 'and says there was no live password field');
  assertEqual(noPassword.census.totalPasswordFields, 0, 'or a hidden one');

  installPage({ inputs: [new FakeInput({ type: 'password', name: 'one' }), new FakeInput({ type: 'password', name: 'two' })] });
  const ambiguous = fill();
  assertEqual(ambiguous.reason, 'ambiguous_password_fields', 'two live password fields refuse');
  assertEqual(ambiguous.census.visiblePasswordFields, 2, 'and the census counts both');
  return 7;
}

/**
 * The structure probe: the counts that say *where* a page's fields are, because `querySelectorAll` reaches
 * the top document and open shadow roots only.
 *
 * The measurement this is a reply to is from the owner's phone on 2026-12-05: `www.gog.com` and
 * `login.yahoo.com` both refused with `no_password_field` and reported `0 live password field(s) of 0`,
 * on pages the owner can see password fields on. Those two readings and a page that genuinely has no
 * password field look identical in every count the census had before this probe. Open shadow roots are
 * now collected (the login inside one fills), but frames are not: a probe or a fill that reached into a
 * frame would be a permission change wearing a diagnostic, so the frame counts below stay what they were.
 */
async function suiteStructureProbe() {
  // (a) a page the fill can do today: one form, both fields inside it, nothing else.
  const user = new FakeInput({ type: 'text', name: 'username', formAncestor: 'true' });
  const pass = new FakeInput({ type: 'password', name: 'password', formAncestor: 'true' });
  installPage({ inputs: [user, pass], forms: [new FakeForm()] });
  const plain = fill();
  assertEqual(plain.filled, true, 'a normal login form still fills');
  const plainShape = plain.census.structure;
  assert(plainShape !== null && typeof plainShape === 'object', 'a decision carries the page structure too');
  assertEqual(plainShape.forms, 1, 'one form');
  assertEqual(plainShape.inputsInsideForm, 2, 'both fields sit inside it');
  assertEqual(plainShape.frames, 0, 'no frames');
  assertEqual(plainShape.openShadowRoots, 0, 'no shadow roots');
  assertEqual(plainShape.shadowInputs, 0, 'and no fields hidden in one');

  // (b) frames, classified by origin without ever quoting one.
  const frameSrcs = [`${CANONICAL_ORIGIN}/embed`, `https://zz-${MARK}.invalid/embed`, 'data:text/html,x', undefined];
  installPage({
    inputs: [new FakeInput({ type: 'text', name: 'username' }), new FakeInput({ type: 'password', name: 'password' })],
    frames: frameSrcs.map((src) => new FakeFrame(src)),
  });
  const framed = fill();
  const frameShape = framed.census.structure;
  assertEqual(frameShape.frames, 4, 'every frame element is counted');
  assertEqual(frameShape.framesSameOrigin, 2, 'the page-same frame, and a src-less one: an empty src resolves to the page, which is what Chrome gives it');
  assertEqual(frameShape.framesCrossOrigin, 1, 'a frame on another origin is named as cross-origin, not as a URL');
  assertEqual(frameShape.framesOpaque, 1, 'and a data: frame is called opaque, which is the honest word for unreachable');
  assert(!JSON.stringify(framed.census).includes(MARK), 'no frame URL survives into the census, only its bucket');

  // (c) the reading the owner's phone could not explain: a login form built inside an open shadow root.
  // The collection walk now enters open roots, so this page fills — and the search box in the second root
  // is refused by the negative rule, which is the census proving it read inside the root honestly rather
  // than only counting what is in there.
  const shadowFields = [
    [new FakeInput({ type: 'text', name: 'username' }), new FakeInput({ type: 'password', name: 'password' }), new FakeInput({ type: 'checkbox', name: 'remember' })],
    [new FakeInput({ type: 'text', name: 'search' })],
  ];
  installPage({
    inputs: [],
    hosts: [new FakeHost(shadowFields[0]), new FakeHost(shadowFields[1]), new FakeHost([new FakeInput({ type: 'password', name: 'closed' })], false)],
  });
  const shadowed = fill();
  assertEqual(shadowed.filled, true, 'the collection walk reaches an open shadow root, so the login fills');
  assertEqual(shadowFields[0][0].value, USERNAME, 'the username went to the field inside the root');
  assertEqual(shadowFields[1][0].value, '', 'and the search box in the second root was left alone');
  assertEqual(shadowed.census.totalInputs, 4, 'the census counts the fields it walked, the ones inside the roots included');
  const searchRow = shadowed.census.rows.find((row) => row.rejectedBy === 'negative_keyword');
  assert(searchRow !== undefined, 'the search box was refused by the negative rule: the census read inside the root');
  const shadowShape = shadowed.census.structure;
  assertEqual(shadowShape.openShadowRoots, 2, 'two roots were open to reading');
  assertEqual(shadowShape.shadowInputs, 4, 'and four fields lived inside them');
  assertEqual(shadowShape.shadowPasswordInputs, 1, 'one of them a password field: the one the fill used');
  assertEqual(shadowShape.frames, 0, 'it is not a frame, which is the other explanation this rules out');

  // (d) a closed shadow root is invisible to any extension script: the probe reports nothing, which is the
  // documented limit rather than a probe that failed.
  installPage({ inputs: [], hosts: [new FakeHost([new FakeInput({ type: 'password', name: 'closed' })], false)] });
  const closed = fill().census.structure;
  assertEqual(closed.openShadowRoots, 0, 'a closed root is not open, so it is not counted');
  assertEqual(closed.shadowInputs, 0, 'and its fields are not counted either');

  // (e) the probe is numbers: it cannot carry a value even by accident, and it prints.
  const summary = censusSummary(shadowed.census);
  assert(summary.includes('shadow_roots=2'), 'the console line says roots were open');
  assert(summary.includes('shadow_passwords=1'), 'and that a password field was one of them');
  assert(summary.includes('frames=0(same=0 cross=0 opaque=0)'), 'and that no frame was involved');
  for (const [key, value] of Object.entries(shadowShape)) {
    assert(typeof value === 'number', `structure.${key} is a count, the only kind of fact a values-free probe may report`);
  }

  // (f) no census, no structure.
  installPage({ inputs: [new FakeInput({ type: 'password', name: 'password' })] });
  const moved = fill({ originCanonical: 'https://other.example.com' });
  assertEqual(moved.census, null, 'a refused document is not described');
  assertEqual(censusSummary(moved.census), null, 'and nothing about it is printed');
  return 25;
}

// --- driver ------------------------------------------------------------------------------------

const suites = [
  ['census-present', suiteCensusExists],
  ['rules', suiteRules],
  ['values-free', suiteValuesFree],
  ['bounds', suiteBounds],
  ['only-the-paired-frame', suiteOnlyThePairedFrame],
  ['structure-probe', suiteStructureProbe],
];

for (const [name, fn] of suites) await resultsCase(name, fn);

const failed = results.filter((r) => !r.ok);
console.log('');
console.log(`suites: ${results.length - failed.length}/${results.length} ok, checks: ${measured}`);
if (failed.length > 0) {
  for (const f of failed) console.log(`FAILED ${f.name}: ${f.error && f.error.stack ? f.error.stack.split('\n').slice(0, 4).join('\n') : ''}`);
  console.log('FILL_CENSUS_GATE=FAIL');
  process.exitCode = 1;
} else {
  console.log('FILL_CENSUS_GATE=PASS');
}
