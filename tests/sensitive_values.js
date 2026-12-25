// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sensitive_values.js
//
// ===========================================================================
// SENSITIVE VALUES MASKED ON THE CONSOLE AND THE PORTAL (ASVS 5.0.0 14.2.6,
// 2026-11-30). `common/sensitive_values.ts` is the mark and the carrier,
// `common/web_mask.ts` the one renderer.
//
//   A. The mask itself: the last two characters of a value of six or more,
//      a date and a short value wholly masked, every mask one length, an
//      empty value nothing.
//   B. The mark: the model's defaults (telephone numbers, a home address,
//      a date and place of birth, identity evidence) and never a name, a
//      username or an address; a realm's custom attribute marked masked
//      joins them; `security.maskSensitiveValues` off answers `on: false`.
//   C. The renderers draw a masked attribute's value masked behind a Show
//      button with the value hidden, and every other attribute exactly as
//      before: the console's attribute table (a person's Directory entry
//      tab), the directory pages' values, the field grid (the field stays
//      in the form), and the portal's Overview and custom attributes. With
//      masking off they draw everything plainly.
//   D. The Show: the console's (asked first, shown on yes, kept hidden on
//      no), the portal's (shown at once), and Hide.
//   E. The console's audited reveal: another person's entry writes
//      `directory.value-revealed` naming who, the entry and the attribute
//      and never the value; the administrator's own entry writes nothing;
//      no entry, an attribute nobody masks, an unknown entry are refused
//      with their codes and write nothing.
//   F. The APIs still answer the whole value: the person editor (what the
//      console's user page is drawn from) carries the telephone number in
//      full.
//
// In process: each claim is a module contract or a drawing, and the
// reveal's row is read back from the audit log here. The realm is a
// throwaway, removed in a `finally`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'sensitive_values',
  level: process.env.LOG_LEVEL || 'info' });

const realms = require('../common/realms');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const audit = require('../common/audit');
const attributePolicy = require('../common/attribute_policy');
const SensitiveValues = require('../common/sensitive_values');
const WebMask = require('../common/web_mask');
const ldap = require('../ldap/ldap_server');
const personEditor = require('../ldap/person_editor');

const DOT = '•';

function codeOf(result) {
  log.debug('Entering codeOf().');
  log.debug('Leaving codeOf().');
  return errorCodes.codeOf(result) || '';
}

// A document just big enough for `onPress()`: an element with the few
// methods it calls.
function element(attrs) {
  log.debug('Entering element().');
  const el = {
    attributes: Object.assign({}, attrs || {}), hidden: false,
    children: [], textContent: '', disabled: false, parentNode: null,
    getAttribute: function getAttribute(name) {
      log.debug('Entering getAttribute().');
      log.debug('Leaving getAttribute().');
      return Object.prototype.hasOwnProperty.call(this.attributes, name)
        ? this.attributes[name] : null;
    },
    setAttribute: function setAttribute(name, value) {
      log.debug('Entering setAttribute().');
      this.attributes[name] = String(value);
      log.debug('Leaving setAttribute().');
    },
    appendChild: function appendChild(child) {
      log.debug('Entering appendChild().');
      child.parentNode = this;
      this.children.push(child);
      log.debug('Leaving appendChild().');
      return child;
    },
    removeChild: function removeChild(child) {
      log.debug('Entering removeChild().');
      this.children = this.children.filter(function (one) {
        return one !== child;
      });
      log.debug('Leaving removeChild().');
    }
  };
  log.debug('Leaving element().');
  return el;
}

// One masked box as `cell()` draws it, built by hand: the text, the
// button and the hidden value.
function maskedBox(entry, attribute) {
  log.debug('Entering maskedBox().');
  const box = element({ 'data-sts-masked': attribute,
                        'data-sts-entry': entry });
  const text = element({});
  const button = element({ 'data-sts-reveal': 'show',
                           'aria-expanded': 'false' });
  const value = element({});
  value.hidden = true;
  const byClass = {
    '.sts-mask-text': text, '.sts-mask-value': value,
    '[data-sts-reveal]': button
  };
  box.querySelector = function (selector) {
    if (selector === '.sts-mask-error') {
      return box.children.filter(function (one) {
        return one.className === 'sts-mask-error';
      })[0] || null;
    }
    return byClass[selector] || null;
  };
  button.closest = function (selector) {
    return selector === '[data-sts-reveal]' ? button
      : (selector === '.sts-masked' ? box : null);
  };
  log.debug('Leaving maskedBox().');
  return { box: box, text: text, button: button, value: value };
}

const doc = {
  createElement: function createElement() {
    log.debug('Entering createElement().');
    log.debug('Leaving createElement().');
    return element({});
  }
};

function sectionA(t) {
  log.debug('Entering sectionA().');
  t.equal(WebMask.maskText('+1 555 123 4521'),
          DOT + DOT + DOT + DOT + ' ' + DOT + DOT + '21',
          'A1. a telephone number keeps its last two digits');
  t.equal(WebMask.maskText('19700101'), DOT.repeat(4) + ' ' + DOT.repeat(4),
          'A2. a SCHAC date of birth is wholly masked');
  t.equal(WebMask.maskText('1970-01-01'), DOT.repeat(4) + ' ' + DOT.repeat(4),
          'A3. an ISO date is wholly masked');
  t.equal(WebMask.maskText('12345'), DOT.repeat(4) + ' ' + DOT.repeat(4),
          'A4. a value of fewer than six letters and digits is wholly masked');
  t.equal(WebMask.maskText(''), '', 'A5. an empty value masks to nothing');
  t.equal(WebMask.maskText(null), '', 'A6. no value masks to nothing');
  t.check(WebMask.maskText('+44 20 7946 0958').length ===
          WebMask.maskText('555 0101 0202 0303 0404 0505').length,
          'A7. two masks of different values are one length');
  t.check(WebMask.maskText('Flat 4, 12 High Street').indexOf('High') < 0,
          'A8. nothing but the last two characters survives');
  log.debug('Leaving sectionA().');
}

function sectionB(t, tag) {
  log.debug('Entering sectionB().');
  const defaults = SensitiveValues.defaults();
  ['telephonenumber', 'mobile', 'homephone', 'pager',
   'facsimiletelephonenumber', 'homepostaladdress', 'schacdateofbirth',
   'placeofbirthcountry', 'stsidaverification'].forEach(function (one) {
    t.check(defaults.indexOf(one) >= 0, 'B1. the model masks ' + one,
            JSON.stringify(defaults));
  });
  ['cn', 'sn', 'givenname', 'displayname', 'uid', 'mail']
    .forEach(function (one) {
      t.check(!SensitiveValues.isMasked(one), 'B2. ' + one + ' is not masked');
    });
  t.check(SensitiveValues.isMasked('telephoneNumber') &&
          SensitiveValues.isMasked('MOBILE'),
          'B3. the mark is read in any case');
  const badge = attributePolicy.define({ name: 'badgeNumber' + tag,
    label: 'Badge', syntax: 'string', masked: true });
  const desk = attributePolicy.define({ name: 'deskNumber' + tag,
    label: 'Desk', syntax: 'string' });
  t.check(badge.ok && desk.ok, 'B4. two custom attributes are defined',
          JSON.stringify([badge.errors, desk.errors]));
  t.check(badge.definition && badge.definition.masked === true &&
          desk.definition && desk.definition.masked === false,
          'B5. the masked flag is stored, and off by default',
          JSON.stringify([badge.definition, desk.definition]));
  t.check(SensitiveValues.isMasked('badgeNumber' + tag) &&
          !SensitiveValues.isMasked('deskNumber' + tag),
          'B6. a custom attribute marked masked joins the list');
  const unmark = attributePolicy.redefine({ name: 'badgeNumber' + tag,
                                            masked: false });
  t.check(unmark.ok && !SensitiveValues.isMasked('badgeNumber' + tag),
          'B7. update-person-attribute takes the mark off',
          JSON.stringify(unmark.errors));
  const remark = attributePolicy.redefine({ name: 'badgeNumber' + tag,
                                            masked: true });
  const kept = attributePolicy.redefine({ name: 'badgeNumber' + tag,
                                          label: 'Badge again' });
  t.check(remark.ok && kept.ok &&
          SensitiveValues.isMasked('badgeNumber' + tag),
          'B8. and puts it back; a change not sending it keeps it');
  const bad = attributePolicy.define({ name: 'okName' + tag, label: 'x',
                                       masked: 'maybe' });
  t.check(bad.ok === false && codeOf(bad) === 'STS-LDAP-0169',
          'B9. a masked flag that is neither yes nor no is refused');
  const policy = SensitiveValues.policy();
  t.check(policy.on === true &&
          policy.attributes.indexOf('telephonenumber') >= 0 &&
          policy.attributes.indexOf(('badgeNumber' + tag).toLowerCase()) >= 0,
          'B10. the policy /me answers is on, with both kinds of name',
          JSON.stringify(policy));
  config.setOverride('security.maskSensitiveValues', 'false');
  try {
    t.check(SensitiveValues.policy().on === false,
            'B11. security.maskSensitiveValues off answers on: false');
  } finally {
    config.clearOverride('security.maskSensitiveValues');
  }
  log.debug('Leaving sectionB().');
}

function sectionC(t, tag) {
  log.debug('Entering sectionC().');
  const t2 = require('../common/web_messages').WebTranslator.fallback();
  const GroupsPage = require('../admin-ui/web_groups');
  const WebKit = require('../admin-ui/web_kit');
  const OverviewPages = require('../portal/web_overview');
  WebMask.setPolicy(SensitiveValues.policy());
  const entry = { dn: 'uid=ada,ou=users,dc=example,dc=com',
    attributes: { cn: ['Ada Lovelace'], telephoneNumber: ['+1 555 123 4521'],
                  mail: ['ada@example.test'] },
    operational: [] };
  const table = GroupsPage.attributeTable(entry, t2);
  t.check(table.indexOf('data-sts-masked="telephoneNumber"') >= 0 &&
          table.indexOf('data-sts-reveal="show"') >= 0 &&
          table.indexOf('<span class="sts-mask-value" hidden><code>+1 555 ' +
                        '123 4521</code></span>') >= 0 &&
          table.indexOf(DOT + DOT + '21') >= 0,
          'C1. the attribute table draws a telephone number masked, with ' +
          'Show and the value hidden');
  t.check(table.indexOf('data-sts-entry="uid=ada,ou=users,dc=example,' +
                        'dc=com"') >= 0,
          'C2. the masked box names the entry, for the audited Show');
  t.check(table.indexOf('<td><code>Ada Lovelace</code></td>') >= 0 &&
          table.indexOf('<td><code>ada@example.test</code></td>') >= 0,
          'C3. a name and an address are drawn plainly');
  const values = WebKit.maskedValues('mobile', ['+44 7700 900123'],
                                     entry.dn, t2);
  t.check(values.indexOf('sts-masked') >= 0 &&
          values.indexOf(DOT + DOT + '23') >= 0,
          'C4. the directory pages\' values are masked by the same helper');
  t.equal(WebKit.maskedValues('cn', ['Ada'], entry.dn, t2),
          WebKit.clippedValues(['Ada'], undefined, t2),
          'C5. and an attribute nobody masks is drawn exactly as before');
  const cell = WebKit.fieldGridCell({ attribute: 'homePhone',
    type: 'string', what: 'Home phone', families: [], everyFamily: true },
    { homePhone: ['020 7946 0958'] }, { entry: entry.dn }, t2);
  t.check(cell.indexOf('sts-masked') >= 0 &&
          /<span class="sts-mask-value" hidden><input [^>]*name="field\.homePhone"[^>]*value="020 7946 0958"/
            .test(cell),
          'C6. a field-grid field is behind Show and still in the form');
  const empty = WebKit.fieldGridCell({ attribute: 'homePhone',
    type: 'string', what: 'Home phone', families: [], everyFamily: true },
    { homePhone: [] }, {}, t2);
  t.check(empty.indexOf('sts-masked') < 0,
          'C7. an empty masked field is drawn as an ordinary box');
  const view = { directory: { held: 2, total: 2, classes: [{ id: 'person',
    name: 'person', rfc: 'RFC 4519', oid: '2.5.6.6', what: 'x', held: 2,
    total: 2, rows: [
      { ldap: 'cn', label: 'Common name', rfc: 'r', present: true,
        count: 1, values: ['Ada'] },
      { ldap: 'telephoneNumber', label: 'Telephone', rfc: 'r',
        present: true, count: 1, values: ['+1 555 123 4521'] }] }] } };
  const block = OverviewPages.directoryBlock(view, t2);
  t.check(block.indexOf('data-sts-masked="telephoneNumber"') >= 0 &&
          block.indexOf('data-sts-entry') < 0 &&
          block.indexOf('>Ada<') >= 0,
          'C8. the portal\'s Overview masks the person\'s own telephone ' +
          'number and names no entry; a name is plain');
  const custom = OverviewPages.customCard([
    { name: 'badgeNumber' + tag, label: 'Badge', syntax: 'string',
      multi: false, values: ['BADGE-7781'], editable: false },
    { name: 'deskNumber' + tag, label: 'Desk', syntax: 'string',
      multi: false, values: ['D-12'], editable: true }], t2);
  t.check(custom.indexOf('data-sts-masked="badgeNumber' + tag + '"') >= 0 &&
          custom.indexOf('data-sts-masked="deskNumber' + tag + '"') < 0 &&
          custom.indexOf('value="D-12"') >= 0,
          'C9. a custom attribute marked masked is masked on the portal; ' +
          'another is not');
  WebMask.setPolicy({ on: false, attributes: ['telephonenumber'] });
  t.check(GroupsPage.attributeTable(entry, t2).indexOf('sts-masked') < 0 &&
          OverviewPages.directoryBlock(view, t2).indexOf('sts-masked') < 0,
          'C10. with masking off every value is drawn plainly');
  WebMask.setPolicy(null);
  t.check(GroupsPage.attributeTable(entry, t2).indexOf('sts-masked') < 0,
          'C11. with no policy nothing is masked');
  log.debug('Leaving sectionC().');
}

async function sectionD(t) {
  log.debug('Entering sectionD().');
  const t2 = null;
  const asked = [];
  const yes = maskedBox('uid=bob,ou=users,dc=x', 'mobile');
  await WebMask.onPress({ document: doc }, { target: yes.button,
    preventDefault: function () {} }, t2, function (entry, attribute) {
    asked.push(entry + ' ' + attribute);
    return Promise.resolve(true);
  });
  t.check(asked[0] === 'uid=bob,ou=users,dc=x mobile' &&
          yes.value.hidden === false && yes.text.hidden === true &&
          yes.button.getAttribute('aria-expanded') === 'true' &&
          yes.button.textContent === 'Hide',
          'D1. the console asks first, then shows the value',
          JSON.stringify(asked));
  await WebMask.onPress({ document: doc }, { target: yes.button,
    preventDefault: function () {} }, t2, function () {
    asked.push('again');
    return Promise.resolve(true);
  });
  t.check(yes.value.hidden === true && asked.length === 1 &&
          yes.button.textContent === 'Show',
          'D2. Hide masks it again and asks nothing');
  const no = maskedBox('uid=bob,ou=users,dc=x', 'mobile');
  await WebMask.onPress({ document: doc }, { target: no.button,
    preventDefault: function () {} }, t2, function () {
    return Promise.resolve(false);
  });
  t.check(no.value.hidden === true && no.box.children.length === 1 &&
          no.box.children[0].getAttribute('role') === 'alert',
          'D3. a reveal the console could not record stays hidden, and ' +
          'says so');
  const failed = maskedBox('uid=bob,ou=users,dc=x', 'mobile');
  await WebMask.onPress({ document: doc }, { target: failed.button,
    preventDefault: function () {} }, t2, function () {
    return Promise.reject(new Error('offline'));
  });
  t.check(failed.value.hidden === true,
          'D4. and so does one whose request failed');
  const own = maskedBox('', 'mobile');
  await WebMask.onPress({ document: doc }, { target: own.button,
    preventDefault: function () {} }, t2);
  t.check(own.value.hidden === false,
          'D5. the portal shows its person\'s own value at once');
  log.debug('Leaving sectionD().');
}

function sectionE(t, tag) {
  log.debug('Entering sectionE().');
  const ada = 'svm-ada-' + tag;
  const bob = 'svm-bob-' + tag;
  const a = ldap.createUser(ada, { invent: false,
    attributes: { givenName: 'Ada', sn: 'Lovelace' } });
  const b = ldap.createUser(bob, { invent: false,
    attributes: { givenName: 'Bob', sn: 'Smith' } });
  const phone = personEditor.update(bob,
    { attribute: 'telephoneNumber', mode: 'set', value: '+1 555 123 4521' },
    { actor: 'sensitive_values', via: 'test' });
  t.check(a.ok && b.ok && phone.ok, 'E0. two people, one with a telephone',
          JSON.stringify([a.errors, b.errors, phone.errors]));
  const bobDn = ldap.locateEntry(bob).dn;
  const admin = { username: ada, sub: '', realm: realms.currentId() };
  const before = audit.list().length;
  const other = SensitiveValues.reveal({ entry: bobDn,
    attribute: 'telephoneNumber' }, { actor: ada, via: 'api', admin: admin });
  const rows = audit.list().filter(function (row) {
    return row.action === 'directory.value-revealed' && row.target === bobDn;
  });
  t.check(other.ok === true && other.audited === true && rows.length === 1,
          'E1. revealing another person\'s value writes one audit row',
          JSON.stringify(other));
  t.check(rows.length === 1 && rows[0].actor === ada &&
          rows[0].detail && rows[0].detail.attribute === 'telephoneNumber' &&
          // The whole value, never a fragment of it: the row's `at`
          // (1797495557190 on 2026-12-17) can hold "555" by itself.
          // The space keeps it out of any number in the row.
          JSON.stringify(rows[0]).indexOf('123 4521') < 0,
          'E2. the row names who, the entry and the attribute, never the ' +
          'value', JSON.stringify(rows[0]));
  const mine = SensitiveValues.reveal({ entry: ada,
    attribute: 'telephoneNumber' }, { actor: ada, via: 'api', admin: admin });
  t.check(mine.ok === true && mine.audited === false && mine.own === true,
          'E3. the administrator\'s own entry is not recorded',
          JSON.stringify(mine));
  const nothing = SensitiveValues.reveal({ entry: '', attribute: '' },
                                         { actor: ada, admin: admin });
  const unmasked = SensitiveValues.reveal({ entry: bobDn, attribute: 'cn' },
                                          { actor: ada, admin: admin });
  const nobody = SensitiveValues.reveal({ entry: 'svm-nobody-' + tag,
    attribute: 'mobile' }, { actor: ada, admin: admin });
  t.check(codeOf(nothing) === 'STS-ADMIN-0995' &&
          codeOf(unmasked) === 'STS-ADMIN-0996' &&
          codeOf(nobody) === 'STS-ADMIN-0997' &&
          !nothing.ok && !unmasked.ok && !nobody.ok,
          'E4. no entry, an attribute nobody masks and an unknown entry ' +
          'are refused with their codes',
          JSON.stringify([nothing, unmasked, nobody]));
  const after = audit.list().filter(function (row) {
    return row.action === 'directory.value-revealed';
  }).length;
  t.check(after === rows.length,
          'E5. and only the one reveal of another person was recorded',
          (audit.list().length - before) + ' row(s) since');
  const unsaid = SensitiveValues.reveal({ entry: ada,
    attribute: 'telephoneNumber' }, { actor: ada, via: 'api',
                                      admin: { username: ada, sub: '' } });
  t.check(unsaid.ok === true && unsaid.audited === true,
          'E6. and the reveal of a caller that carries no realm is',
          JSON.stringify(unsaid));

  // F.
  const editor = personEditor.editorFor(bob);
  const held = editor && editor.attributes.filter(function (row) {
    return row.name === 'telephoneNumber';
  })[0];
  t.check(held && held.values.indexOf('+1 555 123 4521') >= 0,
          'F1. the person editor (the console\'s API answer) carries the ' +
          'whole value');
  log.debug('Leaving sectionE().');
}

async function run(t) {
  log.debug('Entering run().');
  sectionA(t);
  const tag = require('crypto').randomBytes(3).toString('hex');
  const made = realms.create({ id: 'svm-' + tag, name: 'svm-' + tag,
                               description: 'Created by ' + __filename });
  // THE REALM GOES IN A finally: this file shares one process with every
  // other in-process test.
  try {
    t.check(made.ok !== false, 'a realm was made',
            JSON.stringify(made.errors));
    realms.run(made.realm, function () {
      log.debug('Entering run() in the realm.');
      sectionB(t, tag);
      sectionC(t, tag);
      sectionE(t, tag);
      log.debug('Leaving run() in the realm.');
    });
    await sectionD(t);
  } finally {
    WebMask.setPolicy(null);
    realms.remove(made.realm ? made.realm.id : 'svm-' + tag);
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'sensitive_values',
  describe: 'sensitive values masked on the console and the portal, the ' +
            'Show control and its audited reveal (ASVS 5.0.0 14.2.6)',
  run: run
};
