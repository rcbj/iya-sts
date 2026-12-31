// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: application_flag_grammar.js
//
// ===========================================================================
// AN APPLICATION'S TRUE-OR-FALSE ATTRIBUTE IS CHECKED AT EVERY DOOR (#3619).
//
// An LDAP add or modify stored any text in a flag, and the registry read a
// misspelt one as not set. For every attribute in
// `applications.BOOLEAN_ATTRIBUTES`:
//
//   F1. an LDAP add carrying a wrong value is refused (constraintViolation,
//       STS-REG-0394) and stores no entry; one in lower case is stored as it
//       was written;
//   F2. a replace with a wrong value, and an add of a second value, are
//       refused and leave the held value; a right value is stored; a replace
//       with nothing and a delete clear it;
//   F3. on an entry that HOLDS a wrong value: another attribute changes, the
//       same value written again is accepted, another wrong one is refused,
//       and it can be deleted and replaced;
//   F4. the console's door and the LDAP one give the same answer to the same
//       value, and a value LDAP refuses is one the console refuses.
//
// And once each: a modify mixing a wrong flag with another change changes
// nothing (F5); a create through the registry is refused (F6); the
// attributes overriding a bool setting outside that list, and the words a
// setting takes (F7); what is not asked — the service's own writer, an entry
// that is no application, `oauthConfidential` (F8).
//
// IN PROCESS, through `performOperation()`, the handler the socket calls:
// nothing outside the process can store a wrong value to start F3 from any
// more. `tests/protocol/sts_ldap_application_flags.js` asks F1 and F2 of a
// running service.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const realms = require('../common/realms');
const audit = require('../common/audit');
const errorCodes = require('../common/error_codes');
require('../common/app');
const applications = require('../common/applications');
const ldap = require('../ldap/ldap_server');
const adminRbac = require('../admin-ui/admin_rbac');

const log = require('bunyan').createLogger({
  name: 'application_flag_grammar',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = process.pid + '-' + Date.now().toString(36);
const WRONG = 'maybe';
const REFUSED = 'ConstraintViolationError';
const CODE = 'STS-REG-0394';
const ADMIN = 'afg-admin-' + STAMP;
// Who every write is bound as: some of these flags are protected fields, which
// only an administrator may change on an entry that is there.
let adminDn = '';

function appDn(name) {
  log.debug("Entering appDn().");
  log.debug("Leaving appDn().");
  return 'cn=' + name + ',' + ldap.applicationsDn();
}

function add(dn, attributes) {
  log.debug("Entering add(). " + dn);
  log.debug("Leaving add().");
  return ldap.performOperation('add', {
    dn: dn, boundDn: adminDn, channel: 'ldaps',
    attributes: Object.keys(attributes).map(function (type) {
      return { type: type, values: [].concat(attributes[type]) };
    })
  });
}

// `changes` are [operation, type, values].
function modify(dn, changes) {
  log.debug("Entering modify(). " + dn);
  log.debug("Leaving modify().");
  return ldap.performOperation('modify', {
    dn: dn, boundDn: adminDn, channel: 'ldaps',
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
    dn: dn, boundDn: adminDn, channel: 'ldaps', scope: 0,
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
                         cn: name, appIdentifier: name }, extra || {});
}

// A wrong value put on an entry past the check, as an entry written before
// it holds one: through the slot the registry itself writes with.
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

// F1 and F2, gathered so that one row reports one flag.
function overLdap(flag, index) {
  log.debug("Entering overLdap(). " + flag);
  const wrong = [];
  const note = function (what, ok, got) {
    if (!ok) {
      wrong.push(what + ': ' + JSON.stringify(got));
    }
  };
  const bad = 'afg-bad-' + index + '-' + STAMP;
  let r = add(appDn(bad), appEntry(bad, { [flag]: WRONG }));
  note('F1 a wrong value on an add is refused',
       r.ok === false && r.errorName === REFUSED, r);
  note('F1 under its code', newestCodeOn(appDn(bad)) === CODE,
       newestCodeOn(appDn(bad)));
  note('F1 the answer carries no code', !/STS-/.test(String(r.error)), r);
  note('F1 nothing was stored', held(appDn(bad), 'cn') === null,
       held(appDn(bad), 'cn'));
  const name = 'afg-' + index + '-' + STAMP;
  const dn = appDn(name);
  r = add(dn, appEntry(name, { [flag]: 'true' }));
  note('F1 lower case on an add', r.ok === true &&
       same(held(dn, flag), ['true']), [r, held(dn, flag)]);
  r = modify(dn, [['replace', flag.toLowerCase(), WRONG]]);
  note('F2 a wrong value on a replace is refused', r.ok === false &&
       r.errorName === REFUSED && newestCodeOn(dn) === CODE &&
       same(held(dn, flag), ['true']), [r, held(dn, flag)]);
  r = modify(dn, [['add', flag, 'FALSE']]);
  note('F2 a second value is refused', r.ok === false &&
       r.errorName === REFUSED && same(held(dn, flag), ['true']),
       [r, held(dn, flag)]);
  r = modify(dn, [['replace', flag, 'false']]);
  note('F2 lower case on a replace', r.ok === true &&
       same(held(dn, flag), ['false']), [r, held(dn, flag)]);
  r = modify(dn, [['replace', flag, []]]);
  note('F2 a replace with nothing clears it', r.ok === true &&
       same(held(dn, flag), []), [r, held(dn, flag)]);
  r = modify(dn, [['add', flag, WRONG]]);
  note('F2 a wrong value on a modify add is refused', r.ok === false &&
       r.errorName === REFUSED && same(held(dn, flag), []),
       [r, held(dn, flag)]);
  r = modify(dn, [['add', flag, 'TRUE']]);
  note('F2 TRUE on a modify add', r.ok === true &&
       same(held(dn, flag), ['TRUE']), [r, held(dn, flag)]);
  r = modify(dn, [['delete', flag, 'TRUE'], ['add', flag, 'FALSE']]);
  note('F2 a delete and an add in one modify', r.ok === true &&
       same(held(dn, flag), ['FALSE']), [r, held(dn, flag)]);
  r = modify(dn, [['delete', flag, []]]);
  note('F2 a delete clears it', r.ok === true && same(held(dn, flag), []),
       [r, held(dn, flag)]);

  // F3.
  note('precondition: a wrong value planted', plant(name, flag, WRONG) ===
       true && same(held(dn, flag), [WRONG]), held(dn, flag));
  r = modify(dn, [['replace', 'appName', 'renamed']]);
  note('F3 another attribute changes', r.ok === true &&
       same(held(dn, 'appName'), ['renamed']) &&
       same(held(dn, flag), [WRONG]), [r, held(dn, flag)]);
  r = modify(dn, [['replace', flag, WRONG]]);
  note('F3 the held value written again', r.ok === true &&
       same(held(dn, flag), [WRONG]), [r, held(dn, flag)]);
  r = modify(dn, [['replace', flag, 'perhaps']]);
  note('F3 another wrong value is refused', r.ok === false &&
       r.errorName === REFUSED && same(held(dn, flag), [WRONG]),
       [r, held(dn, flag)]);
  r = modify(dn, [['delete', flag, WRONG]]);
  note('F3 it can be deleted', r.ok === true && same(held(dn, flag), []),
       [r, held(dn, flag)]);
  plant(name, flag, WRONG);
  r = modify(dn, [['replace', flag, 'TRUE']]);
  note('F3 it can be replaced', r.ok === true &&
       same(held(dn, flag), ['TRUE']), [r, held(dn, flag)]);
  log.debug("Leaving overLdap(). " + wrong.length);
  return wrong;
}

// F9: an empty value beside another. The registry reads the first value, so
// `''` before `TRUE` would be a flag that is written and reads as not set.
function emptyBeside(flag, index) {
  log.debug("Entering emptyBeside(). " + flag);
  const wrong = [];
  const note = function (what, ok, got) {
    if (!ok) {
      wrong.push(what + ': ' + JSON.stringify(got));
    }
  };
  const refused = function (r) {
    return r.ok === false && r.errorName === REFUSED;
  };
  const name = 'afg-pair-' + index + '-' + STAMP;
  const dn = appDn(name);
  let r;
  [['', 'TRUE'], ['TRUE', '']].forEach(function (pair) {
    r = add(dn, appEntry(name, { [flag]: pair }));
    note('an add of ' + JSON.stringify(pair), refused(r) &&
         newestCodeOn(dn) === CODE && held(dn, 'cn') === null, r);
  });
  r = add(dn, appEntry(name, { [flag]: 'TRUE' }));
  note('an add of one value', r.ok === true, r);
  [['', 'TRUE'], ['TRUE', ''], ['TRUE', 'TRUE']].forEach(function (pair) {
    r = modify(dn, [['replace', flag, pair]]);
    note('a replace with ' + JSON.stringify(pair), refused(r) &&
         newestCodeOn(dn) === CODE && same(held(dn, flag), ['TRUE']),
         [r, held(dn, flag)]);
  });
  r = modify(dn, [['add', flag, '']]);
  note('an add of an empty value beside TRUE', refused(r) &&
       same(held(dn, flag), ['TRUE']), [r, held(dn, flag)]);
  // The clears: a lone empty value, then nothing at all.
  r = modify(dn, [['replace', flag, '']]);
  note('a replace with one empty value clears it', r.ok === true &&
       !held(dn, flag).join(''), [r, held(dn, flag)]);
  plant(name, flag, '');
  r = modify(dn, [['add', flag, 'TRUE']]);
  note('an add of TRUE beside a held empty value',
       same(held(dn, flag), ['']) ? refused(r) : r.ok === true &&
         same(held(dn, flag), ['TRUE']), [r, held(dn, flag)]);
  r = modify(dn, [['replace', flag, []]]);
  note('a replace with nothing clears it', r.ok === true &&
       same(held(dn, flag), []), [r, held(dn, flag)]);

  // An entry holding such a pair already, written before the check.
  const PAIR = ['', 'TRUE'];
  plant(name, flag, PAIR);
  note('the pair is held', same(held(dn, flag), PAIR), held(dn, flag));
  r = modify(dn, [['replace', 'appName', 'renamed ' + index]]);
  note('another attribute can change', r.ok === true &&
       same(held(dn, 'appName'), ['renamed ' + index]) &&
       same(held(dn, flag), PAIR), [r, held(dn, flag)]);
  r = modify(dn, [['replace', flag, PAIR]]);
  note('the pair can be written back', r.ok === true &&
       same(held(dn, flag), PAIR), [r, held(dn, flag)]);
  r = modify(dn, [['replace', flag, ['TRUE', '']]]);
  note('not in another order', refused(r) && same(held(dn, flag), PAIR),
       [r, held(dn, flag)]);
  r = modify(dn, [['add', flag, 'FALSE']]);
  note('no third value', refused(r) && same(held(dn, flag), PAIR),
       [r, held(dn, flag)]);
  r = modify(dn, [['replace', flag, 'TRUE']]);
  note('one value replaces it', r.ok === true &&
       same(held(dn, flag), ['TRUE']), [r, held(dn, flag)]);
  plant(name, flag, PAIR);
  r = modify(dn, [['replace', flag, []]]);
  note('it can be cleared', r.ok === true && same(held(dn, flag), []),
       [r, held(dn, flag)]);
  log.debug("Leaving emptyBeside(). " + wrong.length);
  return wrong;
}

// F10: what the values of one attribute are, however the write spells it: an
// add naming it twice, an attribute option, and a first value a replace
// changes among several held.
function oneAttribute(flag, index) {
  log.debug("Entering oneAttribute(). " + flag);
  const wrong = [];
  const refused = function (what, r, dn, kept) {
    if (r.ok !== false || r.errorName !== REFUSED ||
        newestCodeOn(dn) !== CODE || !same(held(dn, flag), kept)) {
      wrong.push(what + ': ' + JSON.stringify([r, held(dn, flag)]));
    }
  };
  const bad = 'afg-twice-' + index + '-' + STAMP;
  [[[flag, 'TRUE'], [flag, 'FALSE']],
   [[flag, 'TRUE'], [flag.toUpperCase(), 'FALSE']],
   [[flag + ';binary', 'TRUE']]].forEach(function (rows) {
    refused('an add of ' + JSON.stringify(rows),
            ldap.performOperation('add', { dn: appDn(bad), boundDn: adminDn,
              channel: 'ldaps',
              attributes: Object.entries(appEntry(bad)).concat(rows)
                .map(function (one) {
                  return { type: one[0], values: [].concat(one[1]) };
                }) }), appDn(bad), null);
  });
  [[[flag, 'TRUE'], [flag, []]],
   [[flag, 'TRUE'], [flag.toUpperCase(), []]]].forEach(function (rows, n) {
    const twice = 'afg-empty-' + index + '-' + n + '-' + STAMP;
    const r = ldap.performOperation('add', { dn: appDn(twice),
      boundDn: adminDn, channel: 'ldaps',
      attributes: Object.entries(appEntry(twice)).concat(rows)
        .map(function (one) {
          return { type: one[0], values: [].concat(one[1]) };
        }) });
    if (r.ok !== true || !same(held(appDn(twice), flag), ['TRUE'])) {
      wrong.push('an add of ' + JSON.stringify(rows) + ': ' +
                 JSON.stringify([r, held(appDn(twice), flag)]));
    }
  });
  const name = 'afg-one-' + index + '-' + STAMP;
  const dn = appDn(name);
  add(dn, appEntry(name, { [flag]: 'TRUE' }));
  refused('a replace under an option',
          modify(dn, [['replace', flag + ';binary', 'FALSE']]), dn, ['TRUE']);
  plant(name, flag, ['TRUE', WRONG]);
  refused('a replace beginning with a held wrong value',
          modify(dn, [['replace', flag, WRONG]]), dn, ['TRUE', WRONG]);
  const long = modify(dn, [['replace', flag, 'x'.repeat(5000)]]);
  refused('a long value', long, dn, ['TRUE', WRONG]);
  if (String(long.error).length > 400) {
    wrong.push('a long refusal: ' + String(long.error).length);
  }
  const r = modify(dn, [['delete', flag, 'TRUE']]);
  if (r.ok !== true || !same(held(dn, flag), [WRONG])) {
    wrong.push('a delete is taken: ' + JSON.stringify([r, held(dn, flag)]));
  }
  log.debug("Leaving oneAttribute(). " + wrong.length);
  return wrong;
}

// F4: one value at a time, from no value, at each door.
function agreement(flag, id, dn) {
  log.debug("Entering agreement(). " + flag);
  const wrong = [];
  ['TRUE', 'true', 'False', 'yes', 'OFF', '1', '0', WRONG, 'TREU', 'T',
   ' TRUE', 'TRUE '].forEach(function (value) {
    modify(dn, [['replace', flag, []]]);
    const console_ = applications.updateApplication(id,
      { mode: 'set', attribute: flag, value: value });
    const stored = held(dn, flag);
    modify(dn, [['replace', flag, []]]);
    const wire = modify(dn, [['replace', flag, value]]);
    if (console_.ok !== wire.ok || !same(stored, held(dn, flag)) ||
        !same(stored, wire.ok ? [value] : [])) {
      wrong.push([value, console_.ok, console_.errors, stored, wire.ok,
                  held(dn, flag)]);
    }
  });
  modify(dn, [['replace', flag, []]]);
  log.debug("Leaving agreement(). " + wrong.length);
  return wrong;
}

function theRest(t, id, dn) {
  log.debug("Entering theRest().");
  let r = modify(dn, [['replace', 'appName', 'half'],
                      ['replace', 'oauthSealOriginClients', WRONG]]);
  t.check(r.ok === false && r.errorName === REFUSED &&
          !same(held(dn, 'appName'), ['half']),
          'F5. a modify mixing a wrong flag with another change changes ' +
          'nothing', JSON.stringify([r, held(dn, 'appName')]));

  const made = 'afg-create-' + STAMP;
  const create = function (fields) {
    return applications.createApplication({ identifier: made,
      protocols: ['oauth2', 'scim'], fields: fields });
  };
  r = create({ scimClientEnabled: WRONG });
  t.check(r.ok === false && errorCodes.codeOf(r) === CODE &&
          applications.get(made) === null,
          'F6. a create through the registry with a wrong flag is refused ' +
          CODE, JSON.stringify(r));

  const outside = ['wstrustSignRequest', 'estBasicAuthentication',
                   'appGroupsClaimFromMemberOf'];
  const taken = outside.concat('saml2SignResponse',
                               'appFederationAutoRedirect')
    .map(function (flag) {
      const no = modify(dn, [['replace', flag, WRONG]]);
      const yes = modify(dn, [['replace', flag, 'yes']]);
      const got = held(dn, flag);
      modify(dn, [['replace', flag, []]]);
      return no.ok === false && yes.ok === true && same(got, ['yes']);
    });
  t.check(taken.every(Boolean),
          'F7. a flag read as a setting is takes a setting\'s words, the ' +
          'ones outside BOOLEAN_ATTRIBUTES are asked too, and a wrong ' +
          'value is refused', JSON.stringify(taken));
  modify(dn, [['replace', 'saml2SignResponse', 'no']]);
  const off = applications.settingFor(id, 'saml2.signResponse', config);
  modify(dn, [['replace', 'saml2SignResponse', 'yes']]);
  const on = applications.settingFor(id, 'saml2.signResponse', config);
  modify(dn, [['replace', 'saml2SignResponse', []]]);
  t.check(off === false && on === true,
          'F7b. and those words are honoured where the flag is read',
          JSON.stringify([off, on]));

  const group = 'cn=afg-group-' + STAMP + ',' + ldap.groupsDn();
  r = add(group, { objectClass: ['top', 'groupOfNames'],
                   appNotDelegated: WRONG });
  t.check(r.ok === true && same(held(group, 'appNotDelegated'), [WRONG]),
          'F8. an entry that is no application is not asked',
          JSON.stringify([r, held(group, 'appNotDelegated')]));
  t.check(applications.flagProblem('oauthConfidential', WRONG) === '' &&
          applications.flagProblem('appName', WRONG) === '',
          'F8b. oauthConfidential, which is derived, is not a flag here');
  log.debug("Leaving theRest().");
}

function run(t) {
  log.debug("Entering run().");
  const id = 'afg' + Date.now().toString(36);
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
      ldap.createUser(ADMIN, { invent: false });
      adminDn = ldap.objectFor(ADMIN).entry.dn;
      const granted = adminRbac.grant(ADMIN, 'write',
                                      { via: 'test', realm: id });
      t.check(!!granted && granted.ok !== false,
              'precondition: Admin Write on the realm\'s own roster',
              JSON.stringify(granted));
      const flags = applications.BOOLEAN_ATTRIBUTES;
      t.check(flags.length >= 40, 'precondition: the flags are listed',
              String(flags.length));
      const name = 'afg-both-' + STAMP;
      const both = add(appDn(name), appEntry(name, {
        appAllowedProtocol: applications.PROTOCOLS.map(function (row) {
          return row.id;
        }) }));
      t.check(both.ok === true && !!applications.get(name),
              'precondition: an application of every family',
              JSON.stringify(both));
      flags.forEach(function (flag, index) {
        const wire = overLdap(flag, index);
        t.check(!wire.length, 'F1-F3. ' + flag + ' over LDAP: wrong ' +
                'refused, lower case stored, cleared, and a held wrong ' +
                'value left alone', wire.join('; '));
        const pairs = emptyBeside(flag, index);
        t.check(!pairs.length, 'F9. ' + flag + ': an empty value beside ' +
                'another is refused as a second one, a clear is taken, and ' +
                'a held pair can be changed', pairs.join('; '));
        const names = oneAttribute(flag, index);
        t.check(!names.length, 'F10. ' + flag + ': named twice, under an ' +
                'option, or with a held wrong value put first is refused, ' +
                'and a delete is taken', names.join('; '));
        const doors = agreement(flag, name, appDn(name));
        t.check(!doors.length, 'F4. ' + flag + ': the console and LDAP ' +
                'answer alike', JSON.stringify(doors));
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
  name: 'application_flag_grammar',
  describe: 'an application\'s true-or-false attribute takes the same ' +
            'values over LDAP as on the console: a wrong one is refused ' +
            'STS-REG-0394, a held one can stay (#3619)',
  run: run
};
