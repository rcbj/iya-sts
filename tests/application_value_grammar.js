// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: application_value_grammar.js
//
// ===========================================================================
// AN APPLICATION'S SUBJECT TYPE AND STEP-UP REQUIREMENT TAKE THE SAME VALUES
// OVER LDAP AS ON THE CONSOLE.
//
// For `oauthSubjectType`, `oauthStepUpAcrValues` and `oauthStepUpMaxAge`:
//
//   V1. an LDAP add carrying a wrong value, or two values, is refused
//       (constraintViolation, STS-REG-0395, no code in the answer) and stores
//       no entry; every right one is stored as it was written;
//   V2. a replace and a modify add with a wrong value, and an add of a second
//       value, are refused and leave the held value; a replace with nothing
//       and a delete clear it;
//   V3. on an entry that HOLDS a wrong value: another attribute changes, the
//       same value written again is accepted, another wrong one is refused,
//       and it can be deleted, replaced and cleared;
//   V4. the console's door and the LDAP one give the same answer to the same
//       value and store the same text, and a create refuses what an update
//       does.
//
//   V8. an add naming the attribute twice, in one spelling or two, is refused;
//   V9. so is a write giving it a value under an attribute option, and one held
//       that way can be taken off;
//   V10. on an entry holding several values, a replace may keep some of them
//       in their order, and not begin with a wrong one or change the order;
//       a delete and a clear are always taken;
//   V11. a refusal quotes the start of a long value and not the whole;
//   V12. an add naming the attribute with a value and again with none stores
//        the value.
//
// And once each: a modify mixing a wrong value with another change changes
// nothing (V5); the sector rule, which is about several attributes, is not
// asked of an LDIF, in either order, while the console asks it (V6); and what
// is not asked — the service's own writer, an entry that is no application
// (V7).
//
// IN PROCESS, through `performOperation()`, the handler the socket calls, so
// that V3 and V10 can start from an entry that holds a wrong value.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const realms = require('../common/realms');
const audit = require('../common/audit');
const errorCodes = require('../common/error_codes');
require('../common/app');
const applications = require('../common/applications');
const ldap = require('../ldap/ldap_server');

const log = require('bunyan').createLogger({
  name: 'application_value_grammar',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = process.pid + '-' + Date.now().toString(36);
const REFUSED = 'ConstraintViolationError';
const CODE = 'STS-REG-0395';
const LONGEST_ACR = 'a'.repeat(256);

// Each attribute's right values, the first two unlike each other, and its
// wrong ones; and the code the console's own refusal carries.
const CASES = [
  { attribute: 'oauthSubjectType', consoleCode: 'STS-REG-0168',
    right: ['pairwise', 'public', 'ephemeral', ' pairwise '],
    wrong: ['pairwize', 'Pairwise', 'PUBLIC', 'pairwise public'] },
  { attribute: 'oauthStepUpAcrValues', consoleCode: 'STS-REG-0140',
    right: ['mfa', 'phr mfa', 'urn:example:acr:gold', ' mfa  1 ', LONGEST_ACR],
    wrong: ['mf"a', 'mfa back\\slash', 'mfa caf\u00e9', LONGEST_ACR + 'a'] },
  { attribute: 'oauthStepUpMaxAge', consoleCode: 'STS-REG-0141',
    right: ['600', '0', ' 600 ', '0600'],
    wrong: ['10m', '-5', '6.5', '600 seconds', '999999999', '1e3'] }
];

function appDn(name) {
  log.debug("Entering appDn().");
  log.debug("Leaving appDn().");
  return 'cn=' + name + ',' + ldap.applicationsDn();
}

// `more` are [type, values] pairs after the entry's own, which may name an
// attribute again.
function add(dn, attributes, more) {
  log.debug("Entering add(). " + dn);
  log.debug("Leaving add().");
  return ldap.performOperation('add', {
    dn: dn, boundDn: '', channel: 'ldaps',
    attributes: Object.entries(attributes).concat(more || [])
      .map(function (one) {
        return { type: one[0], values: [].concat(one[1]) };
      })
  });
}

// `changes` are [operation, type, values].
function modify(dn, changes) {
  log.debug("Entering modify(). " + dn);
  log.debug("Leaving modify().");
  return ldap.performOperation('modify', {
    dn: dn, boundDn: '', channel: 'ldaps',
    changes: changes.map(function (one) {
      return { operation: one[0],
               modification: { type: one[1], values: [].concat(one[2]) } };
    })
  });
}

// What the entry holds, read back over LDAP; null for no entry.
function held(dn, type) {
  log.debug("Entering held(). " + type);
  const r = ldap.performOperation('search', {
    dn: dn, boundDn: '', channel: 'ldaps', scope: 0,
    filter: '(objectclass=*)', attributes: ['*'], sizeLimit: 0 });
  const entry = r.ok ? (r.entries || [])[0] : null;
  if (!entry) {
    log.debug("Leaving held(). No entry.");
    return null;
  }
  const row = entry.attributes.filter(function (one) {
    return String(one.type).toLowerCase() === type.toLowerCase();
  })[0];
  log.debug("Leaving held().");
  return row ? [].concat(row.values || row.vals).map(String) : [];
}

function same(a, b) {
  log.debug("Entering same().");
  log.debug("Leaving same().");
  return JSON.stringify(a) === JSON.stringify(b);
}

function newestCodeOn(dn) {
  log.debug("Entering newestCodeOn().");
  const row = audit.list({}).filter(function (event) {
    return event.target === dn && event.errorCode;
  })[0];
  log.debug("Leaving newestCodeOn().");
  return row ? row.errorCode : '';
}

function appEntry(name, extra) {
  log.debug("Entering appEntry().");
  log.debug("Leaving appEntry().");
  return Object.assign({ objectClass: ['top', 'applicationProcess'],
                         cn: name, appIdentifier: name,
                         appAllowedProtocol: ['oauth2', 'oidc'] },
                       extra || {});
}

// A value, or several, put on an entry past the check, through the slot the
// registry itself writes with.
function plant(name, attribute, value) {
  log.debug("Entering plant(). " + attribute);
  const directory = applications.directoryInstalled();
  const attributes = Object.assign({},
    directory.readApplication(name).attributes);
  Object.keys(attributes).forEach(function (key) {
    if (key.toLowerCase() === attribute.toLowerCase()) {
      delete attributes[key];
    }
  });
  attributes[attribute] = [].concat(value);
  const written = directory.writeApplication(name, attributes);
  log.debug("Leaving plant().");
  return written;
}

function refusedWith(r, dn) {
  log.debug("Entering refusedWith().");
  log.debug("Leaving refusedWith().");
  return r.ok === false && r.errorName === REFUSED &&
         newestCodeOn(dn) === CODE && !/STS-[A-Z]/.test(String(r.error));
}

// V1.
function onAnAdd(t, row, index) {
  log.debug("Entering onAnAdd(). " + row.attribute);
  row.wrong.concat([row.right.slice(0, 2)], [['', row.right[0]]])
    .forEach(function (value, n) {
      const name = 'avg-bad-' + index + '-' + n + '-' + STAMP;
      const r = add(appDn(name), appEntry(name, { [row.attribute]: value }));
      t.check(refusedWith(r, appDn(name)) && held(appDn(name), 'cn') === null,
              'V1. ' + row.attribute + ': an add of ' +
              JSON.stringify(value).slice(0, 40) + ' is refused ' + CODE +
              ' and stores nothing',
              JSON.stringify([r, newestCodeOn(appDn(name))]));
    });
  row.right.forEach(function (value, n) {
    const name = 'avg-good-' + index + '-' + n + '-' + STAMP;
    const r = add(appDn(name), appEntry(name, { [row.attribute]: value }));
    t.check(r.ok === true && same(held(appDn(name), row.attribute), [value]),
            'V1. ' + row.attribute + ': an add of ' +
            JSON.stringify(value).slice(0, 40) + ' is stored as written',
            JSON.stringify([r, held(appDn(name), row.attribute)]));
  });
  log.debug("Leaving onAnAdd().");
}

// V2 and V3, on one entry.
function onAModify(t, row, index) {
  log.debug("Entering onAModify(). " + row.attribute);
  const attribute = row.attribute;
  const [first, second] = row.right;
  const [wrong, other] = row.wrong;
  const name = 'avg-' + index + '-' + STAMP;
  const dn = appDn(name);
  const say = function (ok, what, r) {
    t.check(ok, attribute + ': ' + what,
            JSON.stringify([r, held(dn, attribute), newestCodeOn(dn)]));
  };
  let r = add(dn, appEntry(name, { [attribute]: first }));
  say(r.ok === true, 'precondition: an entry', r);
  r = modify(dn, [['replace', attribute.toLowerCase(), wrong]]);
  say(refusedWith(r, dn) && same(held(dn, attribute), [first]),
      'V2. a wrong value on a replace is refused', r);
  r = modify(dn, [['add', attribute, second]]);
  say(refusedWith(r, dn) && same(held(dn, attribute), [first]),
      'V2. a second value is refused and leaves the first', r);
  r = modify(dn, [['replace', attribute, ['', second]]]);
  say(refusedWith(r, dn) && same(held(dn, attribute), [first]),
      'V2. so is one behind an empty value', r);
  r = modify(dn, [['add', attribute, first]]);
  say(r.ok === true && same(held(dn, attribute), [first]),
      'V2. an add of the value held changes nothing', r);
  r = modify(dn, [['replace', attribute, second]]);
  say(r.ok === true && same(held(dn, attribute), [second]),
      'V2. a right value on a replace is stored', r);
  r = modify(dn, [['delete', attribute, second], ['add', attribute, first]]);
  say(r.ok === true && same(held(dn, attribute), [first]),
      'V2. a delete and an add in one modify', r);
  r = modify(dn, [['replace', attribute, []]]);
  say(r.ok === true && same(held(dn, attribute), []),
      'V2. a replace with nothing clears it', r);
  r = modify(dn, [['add', attribute, wrong]]);
  say(refusedWith(r, dn) && same(held(dn, attribute), []),
      'V2. a wrong value on a modify add is refused', r);
  r = modify(dn, [['add', attribute, first]]);
  say(r.ok === true && same(held(dn, attribute), [first]),
      'V2. a right value on a modify add is stored', r);
  r = modify(dn, [['delete', attribute, []]]);
  say(r.ok === true && same(held(dn, attribute), []),
      'V2. a delete clears it', r);

  plant(name, attribute, wrong);
  say(same(held(dn, attribute), [wrong]),
      'V7. the service\'s own writer is not asked', null);
  r = modify(dn, [['replace', 'appName', 'renamed']]);
  say(r.ok === true && same(held(dn, 'appName'), ['renamed']) &&
      same(held(dn, attribute), [wrong]),
      'V3. beside a held wrong value another attribute changes', r);
  r = modify(dn, [['replace', attribute, wrong]]);
  say(r.ok === true && same(held(dn, attribute), [wrong]),
      'V3. the held value can be written again', r);
  r = modify(dn, [['replace', attribute, other]]);
  say(refusedWith(r, dn) && same(held(dn, attribute), [wrong]),
      'V3. another wrong value is refused', r);
  r = modify(dn, [['add', attribute, first]]);
  say(refusedWith(r, dn) && same(held(dn, attribute), [wrong]),
      'V3. a right value beside it is refused', r);
  r = modify(dn, [['delete', attribute, wrong]]);
  say(r.ok === true && same(held(dn, attribute), []),
      'V3. it can be deleted', r);
  plant(name, attribute, wrong);
  r = modify(dn, [['replace', attribute, first]]);
  say(r.ok === true && same(held(dn, attribute), [first]),
      'V3. it can be replaced', r);
  plant(name, attribute, wrong);
  r = modify(dn, [['replace', attribute, []]]);
  say(r.ok === true && same(held(dn, attribute), []),
      'V3. it can be cleared', r);
  log.debug("Leaving onAModify().");
}

// V8, V9 and V11's adds.
function twiceAndOptions(t, row, index) {
  log.debug("Entering twiceAndOptions(). " + row.attribute);
  const attribute = row.attribute;
  const [first, second] = row.right;
  const [wrong] = row.wrong;
  const upper = attribute.toUpperCase();
  [['V8. named twice', [[attribute, first], [attribute, second]]],
   ['V8. named twice, the wrong one first',
    [[attribute, wrong], [attribute, first]]],
   ['V8. named twice in two spellings', [[attribute, first], [upper, second]]],
   ['V8. named twice in two spellings, the wrong one first',
    [[upper, wrong], [attribute, first]]],
   ['V9. under ;binary', [[attribute + ';binary', first]]],
   ['V9. under ;lang-en, a wrong value', [[attribute + ';lang-en', wrong]]],
   ['V9. under an option beside its own name',
    [[attribute, first], [upper + ';BINARY', second]]]
  ].forEach(function (one, n) {
    const name = 'avg-twice-' + index + '-' + n + '-' + STAMP;
    const r = add(appDn(name), appEntry(name), one[1]);
    t.check(refusedWith(r, appDn(name)) && held(appDn(name), 'cn') === null,
            attribute + ': ' + one[0] + ', an add is refused',
            JSON.stringify([r, held(appDn(name), attribute)]));
  });

  // Sent with a value and again with none: what is stored is the value.
  [[[attribute, first], [attribute, []]],
   [[attribute, first], [upper, []]],
   [[upper, []], [attribute, first]],
   [[attribute, []]]].forEach(function (rows, n) {
    const name = 'avg-empty-' + index + '-' + n + '-' + STAMP;
    const r = add(appDn(name), appEntry(name), rows);
    t.check(r.ok === true && same(held(appDn(name), attribute),
                                  rows.length > 1 ? [first] : []),
            'V12. ' + JSON.stringify(rows).slice(0, 90) + ', an add stores ' +
            'the value that was checked',
            JSON.stringify([r, held(appDn(name), attribute)]));
  });

  const name = 'avg-option-' + index + '-' + STAMP;
  const dn = appDn(name);
  const option = attribute + ';binary';
  add(dn, appEntry(name, { [attribute]: first }));
  ['add', 'replace'].forEach(function (operation) {
    const r = modify(dn, [[operation, option, second]]);
    t.check(refusedWith(r, dn) && same(held(dn, option), []) &&
            same(held(dn, attribute), [first]),
            attribute + ': V9. a modify ' + operation + ' under ;binary is ' +
            'refused', JSON.stringify([r, held(dn, option)]));
  });
  // Under ;lang-en, because a search answers a ;binary value as octets.
  const tagged = attribute + ';lang-en';
  plant(name, tagged, wrong);
  const planted = held(dn, tagged);
  const other = modify(dn, [['replace', 'appName', 'renamed']]);
  const gone = modify(dn, [['delete', tagged, []]]);
  t.check(same(planted, [wrong]) && other.ok === true && gone.ok === true &&
          same(held(dn, tagged), []) && same(held(dn, attribute), [first]),
          attribute + ': V9. one held under an option stays through another ' +
          'change and can be deleted', JSON.stringify([planted, other, gone]));

  const long = 'x"'.repeat(2500);
  const many = 'a"'.concat(' b"'.repeat(1500));
  [long, many].forEach(function (value) {
    const r = modify(dn, [['replace', attribute, value]]);
    t.check(refusedWith(r, dn) && String(r.error).length < 700,
            attribute + ': V11. the refusal of a value of ' + value.length +
            ' characters is short', String(r.error).length);
  });
  log.debug("Leaving twiceAndOptions().");
}

// V10.
function severalHeld(t, row, index) {
  log.debug("Entering severalHeld(). " + row.attribute);
  const attribute = row.attribute;
  const [first, second, third] = row.right;
  const [wrong] = row.wrong;
  const name = 'avg-several-' + index + '-' + STAMP;
  const dn = appDn(name);
  add(dn, appEntry(name));
  [[[first, wrong], ['replace', wrong], null],
   [[first, wrong], ['replace', [wrong, first]], null],
   [[first, second], ['replace', [second, first]], null],
   [[first, second], ['replace', [first, first]], null],
   [[first, second], ['add', third], null],
   [[first, wrong, second], ['replace', [wrong, second]], null],
   [[first, second], ['replace', [first, second]], [first, second]],
   [[first, second, third], ['replace', [first, third]], [first, third]],
   [[first, second], ['replace', second], [second]],
   [[wrong, first], ['replace', wrong], [wrong]],
   [[wrong, first], ['replace', first], [first]],
   [[first, wrong], ['delete', first], [wrong]],
   [[first, wrong], ['delete', wrong], [first]],
   [[first, wrong], ['delete', []], []],
   [[first, wrong], ['replace', []], []]
  ].forEach(function (one) {
    plant(name, attribute, one[0]);
    const before = held(dn, attribute);
    const r = modify(dn, [[one[1][0], attribute, one[1][1]]]);
    t.check(same(before, one[0]) && (one[2] ? r.ok === true
                                            : refusedWith(r, dn)) &&
            same(held(dn, attribute), one[2] || one[0]),
            'V10. ' + attribute + ' holding ' + JSON.stringify(one[0]) +
            ', a ' + one[1][0] + ' of ' + JSON.stringify(one[1][1]) + ' is ' +
            (one[2] ? 'taken' : 'refused'),
            JSON.stringify([before, r, held(dn, attribute)]));
  });
  log.debug("Leaving severalHeld().");
}

// V4: one value at a time, from no value, at each door.
function doorsAgree(t, row, id, dn) {
  log.debug("Entering doorsAgree(). " + row.attribute);
  row.right.concat(row.wrong, ['  ']).forEach(function (value, n) {
    const right = row.wrong.indexOf(value) < 0;
    modify(dn, [['replace', row.attribute, []]]);
    const console_ = applications.updateApplication(id,
      { mode: 'set', attribute: row.attribute, value: value });
    const stored = held(dn, row.attribute);
    modify(dn, [['replace', row.attribute, []]]);
    const wire = modify(dn, [['replace', row.attribute, value]]);
    const made = applications.createApplication({
      identifier: 'avg-made-' + n + '-' + row.attribute + '-' + STAMP,
      protocols: ['oauth2', 'oidc'], fields: { [row.attribute]: value } });
    t.check(console_.ok === right && wire.ok === right && made.ok === right &&
            same(stored, right ? [value] : []) &&
            same(held(dn, row.attribute), stored) &&
            (right || (errorCodes.codeOf(console_) === row.consoleCode &&
                       errorCodes.codeOf(made) === row.consoleCode)),
            'V4. ' + row.attribute + ' ' +
            JSON.stringify(value).slice(0, 40) + ': the console\'s update ' +
            'and create, and LDAP, all ' + (right ? 'take' : 'refuse') + ' it',
            JSON.stringify([console_.errors, stored, wire, made.errors,
                            held(dn, row.attribute)]));
  });
  modify(dn, [['replace', row.attribute, []]]);
  log.debug("Leaving doorsAgree().");
}

function theRest(t, id, dn) {
  log.debug("Entering theRest().");
  let r = modify(dn, [['replace', 'appName', 'half'],
                      ['replace', 'oauthSubjectType', 'pairwize']]);
  t.check(refusedWith(r, dn) && !same(held(dn, 'appName'), ['half']),
          'V5. a modify mixing a wrong value with another change changes ' +
          'nothing', JSON.stringify([r, held(dn, 'appName')]));

  const uris = ['https://one.example/cb', 'https://two.example/cb'];
  const sector = 'https://one.example/sector.json';
  r = modify(dn, [['replace', 'oauthRedirectUri', uris]]);
  const asked = applications.updateApplication(id,
    { mode: 'set', attribute: 'oauthSubjectType', value: 'pairwise' });
  const before = modify(dn, [['replace', 'oauthSubjectType', 'pairwise']]);
  const after = modify(dn, [['replace', 'oauthSectorIdentifierUri', sector]]);
  t.check(r.ok === true && asked.ok === false && before.ok === true &&
          after.ok === true &&
          same(held(dn, 'oauthSubjectType'), ['pairwise']),
          'V6. the subject type may be written over LDAP before the sector ' +
          'URI it needs, where the console asks for that first',
          JSON.stringify([r, asked, before, after]));
  const name = 'avg-ldif-' + STAMP;
  r = add(appDn(name), appEntry(name, { oauthRedirectUri: uris,
    oauthSubjectType: 'pairwise', oauthSectorIdentifierUri: sector }));
  t.check(r.ok === true && same(held(appDn(name), 'oauthSubjectType'),
                                ['pairwise']),
          'V6. and in one add with it', JSON.stringify(r));

  const group = 'cn=avg-group-' + STAMP + ',' + ldap.groupsDn();
  r = add(group, { objectClass: ['top', 'groupOfNames'],
                   oauthSubjectType: 'pairwize' });
  t.check(r.ok === true && same(held(group, 'oauthSubjectType'),
                                ['pairwize']),
          'V7. an entry that is no application is not asked',
          JSON.stringify(r));
  log.debug("Leaving theRest().");
}

function run(t) {
  log.debug("Entering run().");
  const id = 'avg' + Date.now().toString(36);
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug("Leaving run().");
    return undefined;
  }
  try {
    realms.run(made.realm, function () {
      config.setOverride('global.mode', 'development');
      const name = 'avg-both-' + STAMP;
      const both = add(appDn(name), appEntry(name));
      t.check(both.ok === true && !!applications.get(name),
              'precondition: an application', JSON.stringify(both));
      CASES.forEach(function (row, index) {
        onAnAdd(t, row, index);
        onAModify(t, row, index);
        twiceAndOptions(t, row, index);
        severalHeld(t, row, index);
        doorsAgree(t, row, name, appDn(name));
      });
      theRest(t, name, appDn(name));
    });
  } finally {
    realms.run(made.realm, function () {
      config.clearOverride('global.mode');
    });
    realms.remove(id);
  }
  log.debug("Leaving run().");
  return undefined;
}

module.exports = {
  name: 'application_value_grammar',
  describe: 'an application\'s subject type and step-up requirement take ' +
            'the same values over LDAP as on the console (STS-REG-0395), ' +
            'and a held value can stay',
  run: run
};
