/**
 * Targeted-fill gate for extension/content/fill.js: the badge pass and the write it makes possible
 * (PROTOCOL.md 6.3, 6.7, 10.4; round 1.17).
 *
 * Two things are measured here, and they are the two halves of one idea.
 *
 *   1. The badge pass draws a marker on exactly the fields `fillLoginForm` would be willing to write, writes
 *      nothing itself, and tells nobody anything about the page except counts. A badge that leaked a field's
 *      name, its placeholder, or a value the user had typed would be a second channel out of the page, next to
 *      the one this shell already treats as secret.
 *   2. A click on one of those markers can override the ambiguity gate, because a person named the field. What
 *      makes that safe is the count the badges were drawn against: an ordinal is a position in a list, so a
 *      page that no longer has that many candidates is refused (`target_changed`) instead of being written
 *      into whatever now happens to sit at that position.
 *
 * The stand-in document is not a browser, for the same reason `fill.test.mjs` uses one: the decisions under
 * test are made from DOM facts (attributes, rects, ancestry, the value setter), and a real Chrome is needed
 * for layout and for the extension context, not for these. What this harness *does* add over `fill.test.mjs`
 * is a body, `createElement`, a queryable attribute, and event dispatch with `isTrusted` on both sides,
 * because badges are DOM nodes and a click is the message.
 *
 * Print-only: no credential is echoed. The values this harness fills with are generated when it runs (B15), so
 * no credential-shaped literal sits in a file a later commit can publish, and even then only lengths are
 * reported.
 *
 * Exit 0 and TARGETED_FILL_GATE=PASS only when every suite passes.
 */

import { randomBytes } from 'node:crypto';
import { fillLoginForm, removeLoginBadges, BADGE_ATTR } from '../content/fill.js';

const assert = (condition, message) => {
  measured += 1;
  if (condition !== true) throw new Error(message);
};
const assertEqual = (actual, expected, message) => {
  measured += 1;
  if (actual !== expected) throw new Error(`${message}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
};

const CANONICAL_ORIGIN = 'https://login.example.com';
const USERNAME = 'demo-user';
const PASSWORD = `demo-password-${randomBytes(12).toString('hex')}`;
const TARGET_ATTR = BADGE_ATTR;

let measured = 0;
const results = [];

// --- the stand-in document ---------------------------------------------------------------------
//
// The same handful of DOM facts `fill.js` reads, plus the parts a badge needs: a body to attach to, a style
// object, an attribute a query can find, and listeners that can be fired with a chosen `isTrusted`.

class FakeInput {
  constructor(attrs = {}) {
    this.tagName = 'INPUT';
    this.attrs = { type: 'text', ...attrs };
    this.disabled = this.attrs.disabled === 'true';
    this.readOnly = this.attrs.readonly === 'true';
    this.hiddenAncestor = attrs.hiddenAncestor === 'true';
    this.rect = { width: attrs.zeroSize === 'true' ? 0 : 120, height: attrs.zeroSize === 'true' ? 0 : 28, right: 240, top: 100 };
    this._value = '';
    this.events = [];
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }

  closest(selector) {
    if (selector.includes('hidden') && this.hiddenAncestor) return { matched: true };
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

class FakeNode {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.attrs = {};
    this.style = {};
    this.children = [];
    this.listeners = {};
    this.textContent = '';
    this.parentNode = null;
    this.detached = false;
  }

  setAttribute(name, value) {
    this.attrs[name] = String(value);
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }

  appendChild(child) {
    this.children.push(child);
    child.parentNode = this;
    return child;
  }

  remove() {
    this.detached = true;
    if (this.parentNode !== null) this.parentNode.children = this.parentNode.children.filter((node) => node !== this);
  }

  addEventListener(type, handler) {
    if (!Array.isArray(this.listeners[type])) this.listeners[type] = [];
    this.listeners[type].push(handler);
  }

  /** Fires the handlers a listener call would receive, with the trust the test chooses. */
  fire(type, event) {
    for (const handler of this.listeners[type] ?? []) handler(event);
  }
}

class FakeDocument {
  constructor(inputs) {
    this.inputs = inputs;
    this.created = [];
    this.body = new FakeNode('body');
    this.documentElement = this.body;
  }

  createElement(tagName) {
    const node = new FakeNode(tagName);
    this.created.push(node);
    return node;
  }

  querySelectorAll(selector) {
    if (selector === 'input') return this.inputs;
    // The collection walk asks for every element and keeps the INPUT ones: with no shadow hosts on this
    // page the inputs are the whole answer, and the walk's budget stops at the same list.
    if (selector === '*') return this.inputs;
    const attr = selector.match(/^\[([^=\]]+)\]$/);
    if (attr) return this.created.filter((node) => !node.detached && node.getAttribute(attr[1]) !== null);
    return [];
  }

  /** Every badge currently in the document, in creation order. */
  badges() {
    return this.querySelectorAll(`[${TARGET_ATTR}]`);
  }

  /** A badge's whole public surface: what a script on the page could read about it. */
  badgeView(node) {
    return { attrs: node.attrs, style: node.style, text: node.textContent };
  }
}

const sentMessages = [];

const installPage = ({ inputs, origin = CANONICAL_ORIGIN }) => {
  globalThis.document = new FakeDocument(inputs);
  globalThis.location = { origin, href: `${origin}/signin` };
  globalThis.chrome = {
    runtime: {
      sendMessage: (message) => {
        sentMessages.push(message);
        return Promise.resolve({ ok: true });
      },
    },
  };
  return globalThis.document;
};

const user = () => new FakeInput({ name: 'username', autocomplete: 'username' });
const pass = (attrs = {}) => new FakeInput({ type: 'password', name: 'password', ...attrs });
const annotate = (extra = {}) => fillLoginForm({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, annotate: true, ...extra });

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

/** The badge pass is a read and a drawing. It is not a write, and it must never become one. */
async function suiteAnnotateWritesNothing() {
  const inputs = [user(), pass(), pass()];
  const doc = installPage({ inputs });
  const result = annotate();
  assertEqual(result.annotated, true, 'the annotate pass reports itself');
  assertEqual(result.filled, false, 'the annotate pass filled nothing');
  assertEqual(result.fieldCount, 0, 'the annotate pass wrote no field');
  assertEqual(result.passwordLanded, false, 'the annotate pass landed no secret');
  assertEqual(result.reason, null, 'the annotate pass reported no refusal');
  for (const el of inputs) {
    assertEqual(el.value, '', 'a field stayed empty through the badge pass');
    assertEqual(el.events.length, 0, 'no input or change event fired during the badge pass');
  }
  assertEqual(doc.badges().length, 3, 'two password fields and one username field draw three badges');
  assertEqual(result.census !== null, true, 'the annotate pass still reports the census it classified with');
  assertEqual(result.ambiguousPasswordFields, 0, 'the annotate pass ran no gate, so it reports no ambiguity count');
}

/** The counts are the whole report, and a re-draw replaces the badges rather than stacking them. */
async function suiteBadgeCounts() {
  const doc = installPage({ inputs: [user(), pass(), pass(), new FakeInput({ name: 'search' })] });
  const first = annotate();
  assertEqual(first.badges.password, 2, 'two password badges');
  assertEqual(first.badges.username, 1, 'one username badge');
  assertEqual(first.badges.placed, 3, 'three badges placed');
  assertEqual(first.badges.removed, 0, 'nothing to remove on a clean page');
  assertEqual(first.badges.failed, 0, 'no badge failed to draw');
  const second = annotate();
  assertEqual(second.badges.removed, 3, 'a re-draw removes the badges already on the page');
  assertEqual(second.badges.placed, 3, 'and places the same three again');
  assertEqual(doc.badges().length, 3, 'badges do not pile up across redraws');
  // Ordinals are positions in document order, which is what a targeted fill resolves them against.
  assertEqual(doc.badges().map((node) => node.getAttribute(TARGET_ATTR)).join(' '), 'password:0 password:1 username:0', 'badge identities are kind and position');
}

/** A badge is `P` or `U` and a fixed title. Nothing on it came from the page. */
async function suiteBadgeLabelsCarryNoPageValue() {
  const doc = installPage({ inputs: [user(), pass({ name: 'current_password', placeholder: USERNAME })] });
  annotate();
  const view = JSON.stringify(doc.badges().map((node) => doc.badgeView(node)));
  assertEqual(view.includes(PASSWORD), false, 'no badge carries the credential the pairing holds');
  assertEqual(view.includes(USERNAME), false, 'no badge carries the username, not even one a page put in a placeholder');
  assertEqual(view.includes('current_password'), false, 'no badge carries a field name from the page');
  for (const node of doc.badges()) {
    assert(['P', 'U'].includes(node.textContent), 'a badge shows one letter');
    assertEqual(Object.keys(node.attrs).sort().join(','), [TARGET_ATTR, 'role', 'tabindex', 'title'].sort().join(','), 'a badge carries only its own identity and accessibility attributes');
    assert(node.getAttribute('title').startsWith('Pockpass: '), 'the title is ours, not the page\'s');
  }
  // CSSOM, not a style attribute: a strict page CSP inspects inline style attributes and would drop the badge.
  assertEqual(doc.badges().every((node) => node.getAttribute('style') === null), true, 'no badge carries a style attribute');
  assertEqual(doc.badges().every((node) => Object.keys(node.style).length > 0), true, 'and every badge is styled through the CSSOM');
  assertEqual(doc.badges().every((node) => node.style.position === 'fixed'), true, 'badges are positioned from the viewport');
}

/** A badge on a field this pairing could not write would promise something it cannot do. */
async function suiteBadgeRespectsTheCredential() {
  const inputs = [user(), pass()];
  const passwordless = installPage({ inputs });
  const noPassword = annotate({ hasPassword: false });
  assertEqual(noPassword.badges.password, 0, 'a credential with no password half draws no password badge');
  assertEqual(noPassword.badges.username, 1, 'and still draws the half it holds');
  assertEqual(passwordless.badges().length, 1, 'one badge on the page');

  const usernameless = installPage({ inputs: [user(), pass()] });
  const noUsername = annotate({ hasUsername: false });
  assertEqual(noUsername.badges.username, 0, 'a credential with no username half draws no username badge');
  assertEqual(noUsername.badges.password, 1, 'and still draws the half it holds');
  assertEqual(usernameless.badges().length, 1, 'one badge on the page');
}

/** A field `fill.js` cannot write gets no badge: the drawing and the write read the same page. */
async function suiteBadgeSkipsUnreachableFields() {
  const hiddenTypes = [
    new FakeInput({ type: 'password', zeroSize: 'true' }),
    new FakeInput({ type: 'hidden', name: 'pw' }),
    new FakeInput({ type: 'password', disabled: 'true' }),
    new FakeInput({ type: 'password', readonly: 'true' }),
    new FakeInput({ type: 'password', hiddenAncestor: 'true' }),
  ];
  const doc = installPage({ inputs: [user(), ...hiddenTypes] });
  const result = annotate();
  assertEqual(result.badges.password, 0, 'no badge on a field the fill would refuse');
  assertEqual(result.badges.username, 1, 'the one writable field is marked');
  assertEqual(result.census.totalPasswordFields, 4, 'the census still counts the four fields whose type says password');
  assertEqual(result.census.visiblePasswordFields, 0, 'and counts none of them as reachable');
  assertEqual(doc.badges().length, 1, 'so the page carries one badge, not six');
}

/** A click on a badge is a request to the worker. A click the page made for us is not. */
async function suiteBadgeClickTrust() {
  const doc = installPage({ inputs: [user(), pass(), pass()] });
  annotate();
  const [firstPassword, secondPassword] = doc.badges().filter((node) => node.getAttribute(TARGET_ATTR).startsWith('password:'));

  sentMessages.length = 0;
  secondPassword.fire('click', { isTrusted: false });
  assertEqual(sentMessages.length, 0, 'a synthetic click dispatches nothing to the worker');

  secondPassword.fire('keydown', { isTrusted: true, key: 'a' });
  assertEqual(sentMessages.length, 0, 'typing into a focused badge dispatches nothing');

  firstPassword.fire('click', { isTrusted: true });
  secondPassword.fire('keydown', { isTrusted: true, key: 'Enter' });
  assertEqual(sentMessages.length, 2, 'a real click and a real Enter both report to the worker');
  assertEqual(sentMessages.map((message) => Object.keys(message).sort().join(',')).join(' '), 'kind,ordinal,type kind,ordinal,type', 'the message carries the badge and nothing else');
  assertEqual(sentMessages.map((message) => `${message.kind}:${message.ordinal}`).join(' '), 'password:0 password:1', 'the ordinals are the badge\'s own');
  assertEqual(sentMessages[0].type, 'pockpass:badge-select', 'the message names itself');
  assertEqual(JSON.stringify(sentMessages).includes(PASSWORD), false, 'no value travels with a badge click');

  const runtimeLess = installPage({ inputs: [user(), pass()] });
  annotate();
  delete globalThis.chrome;
  runtimeLess.badges()[0].fire('click', { isTrusted: true });
  assertEqual(runtimeLess.badges().length, 2, 'a badge with no runtime to report to is still a badge (no throw)');
  assertEqual(sentMessages.length, 2, 'and a click with nowhere to send still sent nothing');
  globalThis.chrome = { runtime: { sendMessage: (message) => { sentMessages.push(message); return Promise.resolve({ ok: true }); } } };
}

/** A badge pass on a page that is not the paired one draws nothing: §6.3 applies to a read too. */
async function suiteBadgesOffTheWrongPage() {
  const doc = installPage({ inputs: [user(), pass()], origin: 'https://other.example.com' });
  const result = annotate();
  assertEqual(result.reason, 'origin_changed', 'the annotate pass re-checks the origin (§6.3)');
  assertEqual(result.annotated, false, 'and does not report a badge pass it did not run');
  assertEqual(doc.badges().length, 0, 'a navigated tab carries no badges');
  assertEqual(result.census, null, 'a page that is not the paired one is not described at all');
}

/** The point of the badges: two password fields, and the person picked one. */
async function suiteTargetedPasswordFill() {
  const inputs = [user(), pass({ name: 'first' }), pass({ name: 'second' })];
  installPage({ inputs });
  const untargeted = fillLoginForm({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN });
  assertEqual(untargeted.reason, 'ambiguous_password_fields', 'the same page is refused without a target');
  assertEqual(untargeted.ambiguousPasswordFields, 2, 'and the refusal counts the two fields');
  for (const el of inputs) assertEqual(el.value, '', 'the refused write left every field empty');

  const result = fillLoginForm({
    username: USERNAME,
    password: PASSWORD,
    originCanonical: CANONICAL_ORIGIN,
    targetKind: 'password',
    targetOrdinal: 1,
    expectedFieldCount: 2,
  });
  assertEqual(result.filled, true, 'a page a person chose from fills');
  assertEqual(result.fieldCount, 2, 'both halves are written');
  assertEqual(result.passwordLanded, true, 'the secret landed');
  assertEqual(result.reason, null, 'a targeted fill reports no refusal');
  assertEqual(result.targetKind, 'password', 'the fill records that a person chose the secret field');
  assertEqual(result.targetOrdinal, 1, 'and which badge they chose');
  assertEqual(inputs[0].value, USERNAME, 'the username went to the field the ladder accepts');
  assertEqual(inputs[1].value, '', 'the password field that was not chosen stayed empty');
  assertEqual(inputs[2].value.length, PASSWORD.length, 'the chosen password field carries the password (length compared, value never printed)');
  assert(inputs[2].events.includes('input'), 'the chosen field got an input event');
  assertEqual(result.ambiguousPasswordFields, 2, 'the page still reports that it had two password fields');
}

/** An ordinal is a position in a list. A list that changed has a different field at that position. */
async function suiteTargetStaleness() {
  const check = (label, inputs, target, expectedReason) => {
    const installed = installPage({ inputs });
    const result = fillLoginForm({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, ...target });
    assertEqual(result.filled, false, `${label}: refused`);
    assertEqual(result.reason, expectedReason, `${label}: reports ${expectedReason}`);
    assertEqual(result.fieldCount, 0, `${label}: wrote nothing`);
    for (const el of installed.inputs) {
      assertEqual(el.value, '', `${label}: a field stayed empty`);
      assert(!el.events.includes('input'), `${label}: no input event fired`);
    }
  };

  check('the page gained a password field', [user(), pass(), pass(), pass()], { targetKind: 'password', targetOrdinal: 1, expectedFieldCount: 2 }, 'target_changed');
  check('the page lost the chosen field', [user(), pass()], { targetKind: 'password', targetOrdinal: 1, expectedFieldCount: 2 }, 'target_changed');
  check('the chosen position is past the end', [user(), pass(), pass()], { targetKind: 'password', targetOrdinal: 2, expectedFieldCount: 2 }, 'target_changed');
  check('the username list changed', [user(), new FakeInput({ name: 'email' }), pass()], { targetKind: 'username', targetOrdinal: 1, expectedFieldCount: 1 }, 'target_changed');

  // Which refusal wins when two things are wrong. The password gate runs first, because it is a fact about
  // the page the person can do something about; `target_changed` only says the choice went stale, and on a
  // page that has no password field at all the choice was never the problem.
  {
    const doc = installPage({ inputs: [user(), new FakeInput({ name: 'email' })] });
    const result = fillLoginForm({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, targetKind: 'username', targetOrdinal: 1, expectedFieldCount: 1 });
    assertEqual(result.reason, 'no_password_field', 'a page with no password field says so before it says the choice went stale');
    assertEqual(doc.inputs[1].value, '', 'and the chosen username field stayed empty');
  }

  // A stale username choice is refused even though the password half would have filled cleanly: a half-named
  // target is a half-understood request, and the credential is not written into a field nobody picked.
  const doc = installPage({ inputs: [user(), pass()] });
  const result = fillLoginForm({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, targetKind: 'username', targetOrdinal: 0, expectedFieldCount: 5 });
  assertEqual(result.reason, 'target_changed', 'a username target checked against the wrong count is refused');
  assertEqual(doc.inputs[0].value, '', 'the username field stayed empty');
  assertEqual(doc.inputs[1].value, '', 'and so did the password field that was not the problem');
}

/** A half-named target is not a choice anybody could honour. */
async function suiteTargetShape() {
  const cases = [
    ['a position with no kind', { targetOrdinal: 1, expectedFieldCount: 2 }],
    ['a kind with no position', { targetKind: 'password', expectedFieldCount: 2 }],
    ['a kind and position with no count to check them against', { targetKind: 'password', targetOrdinal: 1 }],
    ['a negative position', { targetKind: 'password', targetOrdinal: -1, expectedFieldCount: 2 }],
    ['a position that is not a whole number', { targetKind: 'password', targetOrdinal: '1', expectedFieldCount: 2 }],
    ['a count of zero, which is a page with nothing to choose', { targetKind: 'password', targetOrdinal: 0, expectedFieldCount: 0 }],
    ['a kind this shell does not know, which is a position with no kind', { targetKind: 'otp', targetOrdinal: 0, expectedFieldCount: 1 }],
  ];
  for (const [label, target] of cases) {
    const doc = installPage({ inputs: [user(), pass()] });
    const result = fillLoginForm({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, ...target });
    assertEqual(result.reason, 'target_shape', `${label}: refused as target_shape`);
    assertEqual(result.filled, false, `${label}: not filled`);
    assertEqual(result.fieldCount, 0, `${label}: wrote nothing`);
    assertEqual(doc.badges().length, 0, `${label}`);
    for (const el of doc.inputs) assertEqual(el.value, '', `${label}: a field stayed empty`);
  }

  // A target naming the half the request forbids: the two options disagree about where the credential goes.
  const doc = installPage({ inputs: [user(), pass()] });
  const usernameOnly = fillLoginForm({
    username: USERNAME,
    password: PASSWORD,
    originCanonical: CANONICAL_ORIGIN,
    fields: ['username'],
    targetKind: 'password',
    targetOrdinal: 0,
    expectedFieldCount: 1,
  });
  assertEqual(usernameOnly.reason, 'target_shape', 'a password target on a username-only request is refused');
  assertEqual(usernameOnly.fieldCount, 0, 'and nothing was written');
  assertEqual(doc.inputs[0].value, '', 'not even the half it could have written');
}

/** A badge can name the identifier half too, and naming it does not unlock the secret half. */
async function suiteTargetedUsername() {
  const doc = installPage({ inputs: [user(), new FakeInput({ name: 'email' }), pass(), pass()] });
  const result = fillLoginForm({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, targetKind: 'username', targetOrdinal: 1, expectedFieldCount: 2 });
  assertEqual(result.reason, 'ambiguous_password_fields', 'choosing the username field does not answer where the password goes');
  assertEqual(result.fieldCount, 0, 'so nothing was written, not even the half that was chosen');
  assertEqual(doc.inputs[1].value, '', 'the chosen username field stayed empty');
  assertEqual(doc.inputs[0].value, '', 'and so did the one the ladder would have taken');

  const clean = installPage({ inputs: [user(), new FakeInput({ name: 'email' }), pass()] });
  const both = fillLoginForm({ username: USERNAME, password: PASSWORD, originCanonical: CANONICAL_ORIGIN, targetKind: 'username', targetOrdinal: 1, expectedFieldCount: 2 });
  assertEqual(both.filled, true, 'the same choice on a page with one password field fills');
  assertEqual(both.fieldCount, 2, 'both halves');
  assertEqual(clean.inputs[1].value, USERNAME, 'into the field that was picked, not the one the ladder prefers');
  assertEqual(clean.inputs[0].value, '', 'the field that was not picked stayed empty');
  assertEqual(clean.inputs[2].value.length, PASSWORD.length, 'the password went to the only password field');
}

/** A targeted fill and a staged half are the same request, and the half rule wins over the gate. */
async function suiteTargetWithMode() {
  const doc = installPage({ inputs: [user(), pass({ name: 'first' }), pass({ name: 'second' })] });
  const result = fillLoginForm({
    username: USERNAME,
    password: PASSWORD,
    originCanonical: CANONICAL_ORIGIN,
    fields: ['password'],
    targetKind: 'password',
    targetOrdinal: 0,
    expectedFieldCount: 2,
  });
  assertEqual(result.filled, true, 'a password-only write into a chosen field fills');
  assertEqual(result.fieldCount, 1, 'one field written');
  assertEqual(result.passwordLanded, true, 'and it was the secret half');
  assertEqual(result.usernameField, null, 'the identifier half was not written');
  assertEqual(doc.inputs[0].value, '', 'the username field stayed empty');
  assertEqual(doc.inputs[1].value.length, PASSWORD.length, 'the chosen password field carries it (length compared)');
  assertEqual(doc.inputs[2].value, '', 'the other password field stayed empty');
  assertEqual(result.reason, null, 'no refusal: `fields` is what was asked for, and the target is where it goes');
}

/** Closing a pairing has to take the drawing off the page, and only the drawing. */
async function suiteRemoveBadges() {
  const doc = installPage({ inputs: [user(), pass(), pass()] });
  annotate();
  assertEqual(doc.badges().length, 3, 'three badges on the page');
  // A page element that is not ours: same shape, no badge attribute.
  const theirs = doc.createElement('span');
  theirs.setAttribute('data-something-else', 'password:0');
  theirs.textContent = 'X';
  doc.body.appendChild(theirs);

  const removed = removeLoginBadges();
  assertEqual(removed.ok, true, 'the removal pass reports it ran');
  assertEqual(removed.removed, 3, 'it removed the three badges');
  assertEqual(doc.badges().length, 0, 'no badge is left on the page');
  assertEqual(theirs.detached, false, 'a page element that is not ours is left alone');
  assertEqual(removeLoginBadges().removed, 0, 'removing twice reports nothing the second time');

  const again = installPage({ inputs: [user(), pass()] });
  annotate();
  assertEqual(again.badges().length, 2, 'a new pairing draws a new badge on each writable field');
  assertEqual(removeLoginBadges('data-pockpass-badge').removed, 2, 'the attribute is a parameter, and the default is the same string');
  assertEqual(BADGE_ATTR, 'data-pockpass-badge', 'the exported attribute is the one the injected default uses');
}

// --- run ---------------------------------------------------------------------------------------

const suites = [
  ['the badge pass writes nothing', suiteAnnotateWritesNothing],
  ['badges count the writable fields and redraw cleanly', suiteBadgeCounts],
  ['a badge carries no value from the page', suiteBadgeLabelsCarryNoPageValue],
  ['a badge only marks a half this pairing holds', suiteBadgeRespectsTheCredential],
  ['a field the fill cannot reach gets no badge', suiteBadgeSkipsUnreachableFields],
  ['a badge click is reported only when the person made it', suiteBadgeClickTrust],
  ['a badge pass on a page that moved draws nothing', suiteBadgesOffTheWrongPage],
  ['a chosen password field fills', suiteTargetedPasswordFill],
  ['a target checked against a changed page is refused', suiteTargetStaleness],
  ['a half-named target is refused', suiteTargetShape],
  ['a chosen username field does not unlock the secret half', suiteTargetedUsername],
  ['a target and a staged half are the same request', suiteTargetWithMode],
  ['closing removes the drawing and only the drawing', suiteRemoveBadges],
];

for (const [name, suite] of suites) await resultsCase(name, suite);

const failed = results.filter((entry) => entry.ok !== true);
const checks = results.reduce((total, entry) => total + entry.checks, 0);
console.log(`suites: ${results.length - failed.length}/${results.length} ok, checks: ${checks}`);
if (failed.length > 0) {
  for (const entry of failed) console.log(`FAILED ${entry.name}: ${entry.error && entry.error.message ? entry.error.message : entry}`);
  console.log('TARGETED_FILL_GATE=FAIL');
  process.exit(1);
}
console.log('TARGETED_FILL_GATE=PASS');
