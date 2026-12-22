// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: portal_overview_attributes.js
//
// ===========================================================================
// OVERVIEW EDITS DIRECTORY ATTRIBUTES ONLY WHEN ASKED (#2452, #2484).
//
// Both switches are off by default (#2484). This test pins them off, then
// turns each one on. Core is an attribute the account is required to
// hold, except uid, dn and cn. Extended is every other text attribute
// Overview shows. A password, a binary value and mail stay locked, and
// so does every attribute something decides on — the fixed list, an
// attribute a stored policy names, one behind a verified claim — with
// both switches on (E). A custom attribute is editable only where its
// definition says so. The write is one replace, compared against the
// token the page drew when the body carries it and last-write-wins when it
// does not, as in 1.1 (F); parallel writers on one entry are held to one
// winner per round with the token, and to one writer's whole list without
// it (G).
// ===========================================================================

delete process.env.CONFIG_FILE;

const realms = require('../common/realms');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const attributePolicy = require('../common/attribute_policy');
const ldap = require('../ldap/ldap_server');
const accountOverview = require('../portal/account_overview');

const log = require('bunyan').createLogger({
  name: 'portal_overview_attributes',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

function attributeOf(name, attribute) {
  log.debug('Entering attributeOf().');
  const view = ldap.objectFor(name);
  const attributes = (view && view.entry && view.entry.attributes) || {};
  const key = Object.keys(attributes).filter(function (one) {
    return one.toLowerCase() === attribute.toLowerCase();
  })[0];
  const out = key ? [].concat(attributes[key]).map(String).sort() : [];
  log.debug('Leaving attributeOf().');
  return out;
}

function contextStub() {
  log.debug('Entering contextStub().');
  const ctx = {
    PORTAL: '/portal',
    errorCodes: errorCodes,
    translatorFor: function translatorFor() {
      log.debug('Entering translatorFor().');
      log.debug('Leaving translatorFor().');
      return { text: function text(key) {
        log.debug('Entering text().');
        log.debug('Leaving text().');
        return key;
      } };
    },
    json: function json(res, status, body) {
      log.debug('Entering json().');
      res.status = status;
      res.body = body;
      log.debug('Leaving json().');
      return res;
    },
    refuse: function refuse(res, status, code, errors) {
      log.debug('Entering refuse().');
      res.status = status;
      res.code = code;
      res.body = { ok: false, errors: [].concat(errors) };
      log.debug('Leaving refuse().');
      return res;
    }
  };
  log.debug('Leaving contextStub().');
  return ctx;
}

function callerFor(username) {
  log.debug('Entering callerFor().');
  const caller = { username: username, sub: 'urn:uuid:test-' + username,
                   session: { user: {}, expires: Date.now() + 60000 },
                   signOn: {} };
  log.debug('Leaving callerFor().');
  return caller;
}

function rowOf(view, name) {
  log.debug('Entering rowOf(). ' + name);
  let found = null;
  const classes = (view.directory && view.directory.classes) || [];
  classes.forEach(function (klass) {
    (klass.rows || []).forEach(function (one) {
      if (String(one.ldap || '').toLowerCase() === name.toLowerCase()) {
        found = one;
      }
    });
  });
  log.debug('Leaving rowOf(). ' + !!found);
  return found;
}

function customOf(view, name) {
  log.debug('Entering customOf(). ' + name);
  const found = (view.customAttributes || []).filter(function (one) {
    return one.name === name;
  })[0] || null;
  log.debug('Leaving customOf(). ' + !!found);
  return found;
}

// The row's token, as the page drew it.
function seenOf(overview, caller, name) {
  log.debug('Entering seenOf(). ' + name);
  const row = rowOf(overview.overview(caller), name);
  log.debug('Leaving seenOf().');
  return row ? String(row.seen || '') : '';
}

async function run(t) {
  log.debug('Entering run().');
  const tag = require('crypto').randomBytes(3).toString('hex');
  const product = realms.create({ id: 'poa-' + tag, name: 'poa-' + tag,
    description: 'Created by ' + __filename,
    overrides: { 'global.mode': 'product' } });
  const touched = [];
  try {
    t.check(product.ok !== false, 'a product realm was made',
            JSON.stringify(product.errors));
    await realms.run(product.realm, async function () {
      log.debug('Entering run() in the product realm.');
      try {
        await checks(t, tag, touched);
      } finally {
        touched.forEach(function (key) {
          config.clearOverride(key);
        });
        attributePolicy.reset('default');
      }
      log.debug('Leaving run() in the product realm.');
    });
  } finally {
    realms.remove(product.realm ? product.realm.id : 'poa-' + tag);
  }
  log.debug('Leaving run().');
}

function turn(touched, key, value) {
  log.debug('Entering turn(). ' + key);
  if (touched.indexOf(key) < 0) {
    touched.push(key);
  }
  const written = config.setOverride(key, value);
  log.debug('Leaving turn().');
  return written;
}

async function checks(t, tag, touched) {
  log.debug('Entering checks().');
  const overview = new accountOverview.AccountOverview(
    accountOverview.AccountOverview.defaultDeps());
  const kind = function (name) {
    log.debug('Entering kind().');
    const out = overview.editKind(name);
    log.debug('Leaving kind().');
    return out;
  };
  t.check(config.value('portalPages.overview.updateCore') === false &&
          config.value('portalPages.overview.updateExtended') === false,
          'A. both switches ship off (#2484)');
  t.check(kind('sn') === 'locked' && kind('givenName') === 'core' &&
          kind('roomNumber') === 'extended' && kind('displayName') ===
            'extended' && kind('title') === 'locked' &&
          kind('uid') === 'locked' && kind('dn') === 'locked' &&
          kind('cn') === 'locked' && kind('mail') === 'locked' &&
          kind('userPassword') === 'locked' &&
          kind('jpegPhoto') === 'locked' && kind('noSuchAttr') === 'none',
          'A. core is a required attribute except uid, dn, cn and sn ' +
          '(a person\'s protected fields, #2971); the ' +
          'rest Overview shows is extended; a secret, a binary value, ' +
          'mail and title are locked',
          [kind('sn'), kind('roomNumber'), kind('title'), kind('mail'),
           kind('jpegPhoto')].join(','));

  const nick = attributePolicy.define({ name: 'nickName',
    label: 'Nicknames', multiValued: true, portalEditable: true });
  const colour = attributePolicy.define({ name: 'badgeColour',
    label: 'Badge colour', portalVisible: 'true' });
  t.check(nick.ok === true && colour.ok === true &&
          kind('badgeColour') === 'locked' &&
          kind('nickName') === 'extended',
          'A. a custom attribute its definition lets the person edit is ' +
          'extended; one shown but not editable is locked (#2484)',
          JSON.stringify([nick.errors, colour.errors, kind('badgeColour')]));
  const marked = attributePolicy.save('default', { requiredAttributes:
    ['givenName', 'sn', 'mail', 'roomNumber'] });
  t.check(marked.ok === true && kind('roomNumber') === 'core',
          'A. an attribute the policy requires moves from extended to core',
          JSON.stringify([marked.errors, kind('roomNumber')]));
  attributePolicy.reset('default');
  t.check(kind('roomNumber') === 'extended',
          'A. and resetting the policy puts it back', kind('roomNumber'));

  const person = 'poa-' + tag;
  const made = ldap.createUser(person, { invent: false,
    attributes: { givenName: 'Ada', sn: 'Lovelace',
                  mail: 'ada@poa.example.test' } });
  t.check(made.ok === true, 'a person is created',
          JSON.stringify(made.errors));
  const ctx = contextStub();
  const caller = callerFor(person);
  // EVERY WRITE SENDS THE TOKEN THE PAGE WOULD HAVE DRAWN, unless the
  // body names its own, as the portal always does; F holds a body
  // without it.
  const editor = require('../ldap/person_editor');
  const postDir = function (body) {
    log.debug('Entering postDir().');
    const sent = Object.assign({
      seen: editor.valuesToken(attributeOf(person, body.attribute))
    }, body);
    const out = overview.setDirectoryAttribute(ctx, {}, caller, sent);
    log.debug('Leaving postDir().');
    return out;
  };
  const postCustom = function (body) {
    log.debug('Entering postCustom().');
    const out = overview.setCustomAttribute(ctx, {}, caller, body);
    log.debug('Leaving postCustom().');
    return out;
  };

  const coreOff = turn(touched, 'portalPages.overview.updateCore', false);
  const extendedOff = turn(touched,
    'portalPages.overview.updateExtended', false);
  t.check(coreOff.ok === true && extendedOff.ok === true,
          'B. both switches are pinned off',
          JSON.stringify([coreOff.errors, extendedOff.errors]));
  const offSn = await postDir({ attribute: 'givenName', values: ['Augusta'] });
  const offTitle = await postDir({ attribute: 'roomNumber', values: ['12'] });
  t.check(offSn.status === HttpStatus.FORBIDDEN && offSn
    .code === 'STS-PORTAL-0640' &&
          offTitle.status === HttpStatus.FORBIDDEN && offTitle
            .code === 'STS-PORTAL-0640' &&
          JSON.stringify(attributeOf(person, 'givenName')) === '["Ada"]' &&
          attributeOf(person, 'roomNumber').length === 0,
          'B. both switches off, a core write and an extended write are ' +
          '0640 and nothing is written',
          JSON.stringify([offSn.code, offTitle.code]));
  const offView = overview.overview(caller);
  const badge = customOf(offView, 'badgeColour');
  const nickRow = customOf(offView, 'nickName');
  const nickWrite = postCustom({ attribute: 'nickName', values: ['Ada'] });
  const badgeWrite = postCustom({ attribute: 'badgeColour',
                                  values: ['blue'] });
  t.check(badge && badge.editable === false &&
          nickRow && nickRow.editable === true &&
          nickWrite.status === HttpStatus.OK &&
          badgeWrite.status === HttpStatus.FORBIDDEN &&
          badgeWrite.code === 'STS-PORTAL-0628',
          'B. a custom attribute the definition lets them edit still ' +
          'writes; one it does not stays 0628',
          JSON.stringify([badge, nickWrite.status, badgeWrite.code]));
  t.check(!rowOf(offView, 'givenName').editable &&
          !rowOf(offView, 'roomNumber').editable &&
          rowOf(offView, 'givenName').seen === undefined,
          'B. and the directory table stays read-only, with no token',
          JSON.stringify([rowOf(offView, 'givenName').editable,
                          rowOf(offView, 'roomNumber').editable]));

  const coreOn = turn(touched, 'portalPages.overview.updateCore', true);
  const snWrite = await postDir({ attribute: 'givenName',
                                  values: ['Augusta'] });
  const cnWrite = await postDir({ attribute: 'cn', values: ['Ada Byron'] });
  const surnameWrite = await postDir({ attribute: 'sn', values: ['Byron'] });
  const mailWrite = await postDir({ attribute: 'mail',
                                    values: ['other@poa.example.test'] });
  const secretWrite = await postDir({ attribute: 'userPassword',
                                      values: ['secret'] });
  const binaryWrite = await postDir({ attribute: 'jpegPhoto',
                                      values: ['abcd'] });
  const titleOff = await postDir({ attribute: 'roomNumber', values: ['12'] });
  const customDoor = await postDir({ attribute: 'badgeColour',
                                     values: ['red'] });
  const coreView = overview.overview(caller);
  t.check(coreOn.ok === true && snWrite.status === HttpStatus.OK &&
          JSON.stringify(attributeOf(person, 'givenName')) === '["Augusta"]' &&
          cnWrite.status === HttpStatus.BAD_REQUEST && cnWrite
            .code === 'STS-PORTAL-0641' &&
          surnameWrite.code === 'STS-PORTAL-0641' &&
          JSON.stringify(attributeOf(person, 'sn')) === '["Lovelace"]' &&
          !rowOf(coreView, 'sn').editable &&
          mailWrite.code === 'STS-PORTAL-0641' &&
          secretWrite.code === 'STS-PORTAL-0641' &&
          binaryWrite.code === 'STS-PORTAL-0641' &&
          titleOff.code === 'STS-PORTAL-0640' &&
          customDoor.code === 'STS-PORTAL-0641' &&
          rowOf(coreView, 'givenName').editable === true &&
          !rowOf(coreView, 'cn').editable &&
          typeof rowOf(coreView, 'givenName').seen === 'string' &&
          rowOf(coreView, 'givenName').seen.length > 20 &&
          !rowOf(coreView, 'roomNumber').editable &&
          attributeOf(person, 'roomNumber').length === 0,
          'C. core on writes givenName, refuses cn, sn (#2971), mail, a ' +
          'secret, a binary value, an extended attribute and a custom ' +
          'name',
          JSON.stringify([snWrite.status, cnWrite.code, surnameWrite.code,
                          mailWrite.code, titleOff.code, customDoor.code]));

  const coreBack = turn(touched, 'portalPages.overview.updateCore', false);
  const extendedOn = turn(touched,
    'portalPages.overview.updateExtended', true);
  const titleWrite = await postDir({ attribute: 'roomNumber', values: ['12'] });
  const snOff = await postDir({ attribute: 'givenName', values: ['Grace'] });
  const extendedView = overview.overview(caller);
  const badgeOn = customOf(extendedView, 'badgeColour');
  const badgeNow = postCustom({ attribute: 'badgeColour',
                                values: ['blue'] });
  t.check(coreBack.ok === true && extendedOn.ok === true &&
          titleWrite.status === HttpStatus.OK &&
          JSON.stringify(attributeOf(person, 'roomNumber')) === '["12"]' &&
          snOff.status === HttpStatus.FORBIDDEN && snOff
            .code === 'STS-PORTAL-0640' &&
          JSON.stringify(attributeOf(person, 'givenName')) === '["Augusta"]' &&
          rowOf(extendedView, 'roomNumber').editable === true &&
          !rowOf(extendedView, 'givenName').editable &&
          badgeOn && badgeOn.editable === false &&
          badgeNow.status === HttpStatus.FORBIDDEN && badgeNow
            .code === 'STS-PORTAL-0628' &&
          attributeOf(person, 'badgeColour').length === 0,
          'D. extended on writes roomNumber; a custom attribute its ' +
          'definition does not let the person edit stays 0628, and a ' +
          'core attribute stays 0640',
          JSON.stringify([titleWrite.status, snOff.code, badgeNow.status,
                          badgeNow.body]));

  await lockedChecks(t, person, overview, caller, postDir, touched);
  await compareChecks(t, person, overview, caller, ctx, touched);
  log.debug('Leaving checks().');
}

// E. WHAT SOMETHING DECIDES ON IS NEVER OFFERED, BOTH SWITCHES ON (#2484).
async function lockedChecks(t, person, overview, caller, postDir, touched) {
  log.debug('Entering lockedChecks().');
  turn(touched, 'portalPages.overview.updateCore', true);
  turn(touched, 'portalPages.overview.updateExtended', true);
  const fixed = ['employeeType', 'departmentNumber', 'ou', 'o',
                 'employeeNumber', 'title', 'manager',
                 'x500UniqueIdentifier', 'birthFamilyName',
                 'birthGivenName', 'placeOfBirthCountry',
                 'placeOfBirthLocality', 'schacCountryOfCitizenship',
                 'businessCategory', 'seeAlso', 'secretary',
                 'preferredLanguage'];
  const view = overview.overview(caller);
  // "Written nowhere" is the entry's values unchanged, not absent: a
  // person is created holding some of these (a preferredLanguage).
  // One at a time: each write is awaited (#2503), and each is checked
  // against the entry as it stood before it.
  const refused = [];
  for (const name of fixed) {
    const before = JSON.stringify(attributeOf(person, name));
    const out = await postDir({ attribute: name,
                                values: [name === 'manager' ||
                                         name === 'seeAlso' ||
                                         name === 'secretary'
                                  ? 'uid=boss,ou=users,dc=example,dc=test'
                                  : 'X1'] });
    const row = rowOf(view, name);
    if (out.status === HttpStatus.BAD_REQUEST && out
      .code === 'STS-PORTAL-0641' &&
        JSON.stringify(attributeOf(person, name)) === before &&
        (!row || !row.editable)) {
      refused.push(name);
    }
  }
  t.check(refused.length === fixed.length,
          'E. with both switches on, every attribute authorization, ' +
          'policy or identity assurance relies on is refused (0641), ' +
          'written nowhere and drawn read-only',
          JSON.stringify(fixed.filter(function (one) {
            return refused.indexOf(one) < 0;
          })));

  // The two derived sources, through the module's own seams: a stored
  // policy naming carLicense, and a verified claim resting on mobile.
  const base = accountOverview.AccountOverview.defaultDeps();
  const derived = new accountOverview.AccountOverview(Object.assign({},
    base, {
      policyAttributes: function policyAttributes() {
        log.debug('Entering policyAttributes() (stub).');
        log.debug('Leaving policyAttributes() (stub).');
        return ['carlicense'];
      },
      verifiedAttributes: function verifiedAttributes(username) {
        log.debug('Entering verifiedAttributes() (stub).');
        log.debug('Leaving verifiedAttributes() (stub).');
        return username === person ? ['mobile'] : [];
      }
    }));
  t.check(derived.editKind('carLicense', person) === 'locked' &&
          derived.editKind('mobile', person) === 'locked' &&
          derived.editKind('mobile', 'somebody-else') === 'extended' &&
          derived.editKind('pager', person) === 'extended',
          'E. an attribute a stored policy names is locked for everybody, ' +
          'and one behind a person\'s verified claim for that person',
          [derived.editKind('carLicense', person),
           derived.editKind('mobile', person),
           derived.editKind('mobile', 'somebody-else')].join(','));
  const closed = new accountOverview.AccountOverview(Object.assign({},
    base, {
      policyAttributes: function policyAttributes() {
        log.debug('Entering policyAttributes() (throws).');
        throw new Error('the policy store cannot be read');
      }
    }));
  const closedView = closed.overview(caller);
  const anyEditable = ((closedView.directory || {}).classes || [])
    .some(function (klass) {
      return (klass.rows || []).some(function (one) {
        return one.editable === true;
      });
    });
  t.check(closed.editKind('pager', person) === 'locked' && !anyEditable,
          'E. a source that cannot be read locks every attribute ' +
          '(fails closed)', closed.editKind('pager', person));
  // And the real sources answer: the realm's own policies and records
  // lock nothing the fixed list does not, so pager is still offered.
  t.check(overview.editKind('pager', person) === 'extended',
          'E. the real policy store and identity-assurance register are ' +
          'readable here', overview.editKind('pager', person));
  log.debug('Leaving lockedChecks().');
}

// F AND G. ONE WRITE, COMPARED; AND PARALLEL WRITERS ON ONE ENTRY (#2484).
async function compareChecks(t, person, overview, caller, ctx, touched) {
  log.debug('Entering compareChecks().');
  turn(touched, 'portalPages.overview.updateExtended', true);
  const write = function (body) {
    log.debug('Entering write().');
    const out = overview.setDirectoryAttribute(ctx, {}, caller, body);
    log.debug('Leaving write().');
    return out;
  };
  const first = seenOf(overview, caller, 'telephoneNumber');
  const several = await write({ attribute: 'telephoneNumber',
                               values: ['+1 555 0100', '+1 555 0101',
                                        '+1 555 0102'],
                               seen: first });
  const stale = await write({ attribute: 'telephoneNumber',
                              values: ['+1 555 0199'], seen: first });
  const empty = await write({ attribute: 'telephoneNumber',
                              values: ['+1 555 0197'], seen: '' });
  t.check(several.status === HttpStatus.OK &&
          stale.status === HttpStatus.CONFLICT && stale
            .code === 'STS-LDAP-0303' &&
          empty.status === HttpStatus.CONFLICT && empty
            .code === 'STS-LDAP-0303' &&
          JSON.stringify(attributeOf(person, 'telephoneNumber')) ===
            JSON.stringify(['+1 555 0100', '+1 555 0101', '+1 555 0102']),
          'F. three values are replaced in one write; a token from before ' +
          'that write, or an empty one, is 409 STS-LDAP-0303 and writes ' +
          'nothing',
          JSON.stringify([several.status, stale.status, stale.code,
                          empty.status, empty.code]));
  // WITHOUT `seen` (1.1's body, back-compat): no comparison, so even after
  // the values changed under the caller the write is made, last write
  // winning, and it is still one replace of the whole list.
  const none = await write({ attribute: 'telephoneNumber',
                             values: ['+1 555 0198', '+1 555 0199'] });
  t.check(none.status === HttpStatus.OK &&
          JSON.stringify(attributeOf(person, 'telephoneNumber')) ===
            JSON.stringify(['+1 555 0198', '+1 555 0199']),
          'F. a body without seen is written as in 1.1: last write wins, ' +
          'the whole list replaced',
          JSON.stringify([none.status, none.code, none.body,
                          attributeOf(person, 'telephoneNumber')]));
  const now = seenOf(overview, caller, 'telephoneNumber');
  const replaced = await write({ attribute: 'telephoneNumber',
                                 values: ['+1 555 0101'], seen: now });
  t.check(replaced.status === HttpStatus.OK &&
          JSON.stringify(attributeOf(person, 'telephoneNumber')) ===
            '["+1 555 0101"]',
          'F. the current token replaces the list',
          JSON.stringify([replaced.status, replaced.body]));

  // G. BARRIER-STARTED PARALLEL WRITERS, MANY ROUNDS. Each round every
  // writer holds the token of the same drawn page and asks for a value of
  // its own; exactly one may win, every other is 409 and the entry holds
  // the winner's value alone.
  const ROUNDS = 25;
  const WRITERS = 8;
  let bad = 0;
  let detail = '';
  for (let round = 0; round < ROUNDS; round++) {
    const token = seenOf(overview, caller, 'pager');
    let open;
    const barrier = new Promise(function (resolve) {
      open = resolve;
    });
    const writers = [];
    for (let w = 0; w < WRITERS; w++) {
      writers.push(barrier.then(function () {
        return new Promise(function (resolve) {
          setImmediate(function () {
            resolve(write({ attribute: 'pager',
                            values: ['r' + round + 'w' + w],
                            seen: token }));
          });
        });
      }));
    }
    open();
    const answers = await Promise.all(writers);
    const won = answers.filter(function (one) {
      return one.status === HttpStatus.OK;
    });
    const lost = answers.filter(function (one) {
      return one.status === HttpStatus.CONFLICT && one.code === 'STS-LDAP-0303';
    });
    const held = attributeOf(person, 'pager');
    const winner = won.length === 1
      ? answers.indexOf(won[0]) : -1;
    if (won.length !== 1 || lost.length !== WRITERS - 1 ||
        JSON.stringify(held) !==
          JSON.stringify(['r' + round + 'w' + winner])) {
      bad++;
      detail = JSON.stringify({ round: round, won: won.length,
                                lost: lost.length, held: held });
    }
  }
  t.check(bad === 0,
          'G. ' + ROUNDS + ' rounds of ' + WRITERS + ' parallel writers ' +
          'on one entry: one winner each round, every other 409, and ' +
          'the entry holds the winner\'s value alone', detail);

  // G, WITHOUT `seen`. Each round every writer asks for a two-value list
  // of its own and carries no token: every one is written (last write
  // wins, as in 1.1), and the entry holds ONE writer's whole list, never
  // a mix of two, because each is one replace.
  let mixed = 0;
  let mixedDetail = '';
  for (let round = 0; round < ROUNDS; round++) {
    let open;
    const barrier = new Promise(function (resolve) {
      open = resolve;
    });
    const writers = [];
    for (let w = 0; w < WRITERS; w++) {
      writers.push(barrier.then(function () {
        return new Promise(function (resolve) {
          setImmediate(function () {
            resolve(write({ attribute: 'pager',
                            values: ['n' + round + 'w' + w + 'a',
                                     'n' + round + 'w' + w + 'b'] }));
          });
        });
      }));
    }
    open();
    const answers = await Promise.all(writers);
    const ok = answers.filter(function (one) {
      return one.status === HttpStatus.OK;
    });
    const held = attributeOf(person, 'pager').slice().sort();
    const owner = held.length === 2 ? held[0].slice(0, -1) : '';
    if (ok.length !== WRITERS || held.length !== 2 ||
        held[0] !== owner + 'a' || held[1] !== owner + 'b' ||
        owner.indexOf('n' + round + 'w') !== 0) {
      mixed++;
      mixedDetail = JSON.stringify({ round: round, ok: ok.length,
                                     held: held });
    }
  }
  t.check(mixed === 0,
          'G. ' + ROUNDS + ' rounds of ' + WRITERS + ' parallel writers ' +
          'without seen: every one written, and the entry holds one ' +
          'writer\'s whole list', mixedDetail);
  log.debug('Leaving compareChecks().');
}

module.exports = {
  name: 'portal_overview_attributes',
  describe: 'Overview edits core and extended directory attributes only ' +
            'while the matching switch is on (#2452).',
  run: run
};
