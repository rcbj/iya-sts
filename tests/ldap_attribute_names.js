// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ldap_attribute_names.js
//
// ===========================================================================
// THE NAMES THE DIRECTORY TAKES FOR AN ATTRIBUTE, AND THE ONES IT LOOKS UP.
//
// An entry is an object with a member per attribute, so a name every object
// answers to (`constructor`, `__proto__`) is not taken for an attribute, and
// every lookup by a name a client chose is of the entry's own members:
//
//   N1. an LDAP add, modify or rename giving such a name, in any case, with or
//       without an option, with or without values, as an attribute or in the
//       new RDN, is refused (undefinedAttributeType, STS-LDAP-0313, no code in
//       the answer) and changes nothing;
//   N2. on an entry that does not hold one, a compare and a modify delete
//       answer noSuchAttribute, a filter matches nothing and does not fail,
//       and an entry comes back under its own names;
//   N3. on an entry that HOLDS one, a search and the console give it by its
//       name, a filter and a compare match it, another attribute changes, a
//       rename to or from it works, and it can be deleted;
//   N4. two processes' writes of an entry holding one merge as for any other
//       name;
//   N5. no name of the schemas and no name a seeded entry holds is refused,
//       and a custom attribute cannot be called by one.
//
// The search of a windowed directory is `ldap_filter_matching.js`'s C.
//
// IN PROCESS, through `performOperation()`, the handler the socket calls, so
// that N3 can start from an entry holding one. Over the socket:
// `tests/protocol/sts_ldap_application_values.js`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const realms = require('../common/realms');
const audit = require('../common/audit');
require('../common/app');
const applications = require('../common/applications');
const attributePolicy = require('../common/attribute_policy');
const inetOrgPerson = require('../common/inetorgperson');
const ModelTables = require('../common/model_tables');
const vcClaims = require('../oid4vc/vc_claims');
const ldap = require('../ldap/ldap_server');
const merge = require('../persistence/directory_merge');

const log = require('bunyan').createLogger({
  name: 'ldap_attribute_names',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = process.pid + '-' + Date.now().toString(36);
const NAMES = ['constructor', '__proto__'];
const CODE = 'STS-LDAP-0313';

function same(a, b) {
  log.debug("Entering same().");
  log.debug("Leaving same().");
  return JSON.stringify(a) === JSON.stringify(b);
}

// One operation's outcome, a throw included.
function perform(operation, shape) {
  log.debug("Entering perform(). " + operation);
  try {
    const out = ldap.performOperation(operation,
      Object.assign({ boundDn: '', channel: 'ldaps' }, shape));
    log.debug("Leaving perform().");
    return out;
  } catch (e) {
    log.debug("Caught in perform(): " + ((e && e.message) || e));
    log.debug("Leaving perform(). It threw.");
    return { ok: null, thrown: String((e && e.message) || e) };
  }
}

// Under the realm's base, where no field is protected, so that a rename needs
// no administrator.
function dnOf(name) {
  log.debug("Entering dnOf().");
  log.debug("Leaving dnOf().");
  return 'cn=' + name + ',' + ldap.baseDn();
}

// `more` are [type, values] pairs after the entry's own.
function add(dn, name, more) {
  log.debug("Entering add(). " + dn);
  log.debug("Leaving add().");
  return perform('add', { dn: dn,
    attributes: [['objectClass', ['top', 'applicationProcess']],
                 ['cn', [name]], ['appIdentifier', [name]],
                 ['appAllowedProtocol', ['oauth2']]].concat(more || [])
      .map(function (one) {
        return { type: one[0], values: one[1] };
      }) });
}

// `changes` are [operation, type, values].
function modify(dn, changes) {
  log.debug("Entering modify(). " + dn);
  log.debug("Leaving modify().");
  return perform('modify', { dn: dn, changes: changes.map(function (one) {
    return { operation: one[0],
             modification: { type: one[1], values: one[2] } };
  }) });
}

function rename(dn, newRdn, deleteOldRdn) {
  log.debug("Entering rename(). " + dn);
  log.debug("Leaving rename().");
  return perform('modifyDN', { dn: dn, newRdn: newRdn,
                               deleteOldRdn: deleteOldRdn !== false });
}

// The entry read back over LDAP, as [type, values] rows; null for none.
function read(dn, filter) {
  log.debug("Entering read(). " + dn);
  const r = perform('search', { dn: dn, scope: 0,
    filter: filter || '(objectclass=*)', attributes: ['*'], sizeLimit: 0 });
  const entry = r.ok ? (r.entries || [])[0] : null;
  log.debug("Leaving read().");
  return entry ? entry.attributes.map(function (one) {
    return [String(one.type), [].concat(one.values || one.vals).map(String)];
  }) : null;
}

function held(dn, type) {
  log.debug("Entering held(). " + type);
  const row = (read(dn) || []).filter(function (one) {
    return one[0] === type;
  })[0];
  log.debug("Leaving held().");
  return row ? row[1] : [];
}

function newestCodeOn(dn) {
  log.debug("Entering newestCodeOn().");
  const row = audit.list({}).filter(function (event) {
    return event.target === dn && event.errorCode;
  })[0];
  log.debug("Leaving newestCodeOn().");
  return row ? row.errorCode : '';
}

function refused(r, dn) {
  log.debug("Entering refused().");
  log.debug("Leaving refused().");
  return r.ok === false && r.errorName === 'UndefinedAttributeTypeError' &&
         newestCodeOn(dn) === CODE && !/STS-[A-Z]/.test(String(r.error));
}

// Puts a value on a stored entry past the handlers, as a store written before
// this rule holds one.
function plant(dn, type, values) {
  log.debug("Entering plant(). " + type);
  const stored = ldap.entries.get(ldap.normalizeDn(dn));
  const attributes = Object.assign(Object.create(null), stored.attributes);
  attributes[type] = values;
  // As a store gives it back.
  stored.attributes = JSON.parse(JSON.stringify(attributes));
  log.debug("Leaving plant().");
}

// N1.
function notTaken(t) {
  log.debug("Entering notTaken().");
  const name = 'lan-plain-' + STAMP;
  const dn = dnOf(name);
  let r = add(dn, name);
  t.check(r.ok === true, 'precondition: an entry', JSON.stringify(r));
  const before = JSON.stringify(read(dn));
  ['constructor', 'Constructor', 'CONSTRUCTOR;lang-en', 'constructor;binary',
   '__proto__', '__PROTO__', '__proto__;lang-en'].forEach(function (type, n) {
    [['one'], []].forEach(function (values) {
      const badName = 'lan-bad-' + n + '-' + values.length + '-' + STAMP;
      r = add(dnOf(badName), badName, [[type, values]]);
      t.check(refused(r, dnOf(badName)) && read(dnOf(badName)) === null,
              'N1. an add giving ' + type + ' with ' + values.length +
              ' value(s) is refused and stores no entry', JSON.stringify(r));
    });
    ['add', 'replace'].forEach(function (operation) {
      r = modify(dn, [['replace', 'appName', ['half']],
                      [operation, type, ['one']]]);
      t.check(refused(r, dn) && JSON.stringify(read(dn)) === before,
              'N1. a modify ' + operation + ' giving ' + type + ' beside ' +
              'another change is refused and changes nothing',
              JSON.stringify(r));
    });
  });
  const named = 'constructor=' + name + ',' + ldap.baseDn();
  r = add(named, name + '-r');
  t.check(refused(r, named) && read(named) === null,
          'N1. so is an add whose own RDN names one', JSON.stringify(r));
  ['constructor=' + name, 'Constructor=' + name, '__proto__=' + name,
   'cn=' + name + '-n+constructor=x'].forEach(function (newRdn) {
    r = rename(dn, newRdn);
    t.check(refused(r, dn) && JSON.stringify(read(dn)) === before,
            'N1. a rename to ' + newRdn.replace(name, '…') + ' is refused ' +
            'and the entry stays', JSON.stringify(r));
  });
  const quoted = 'cn=' + name + '\\+constructor\\=x';
  r = rename(dn, quoted);
  t.check(r.ok === true,
          'N1. a rename to a value that only quotes the name is taken',
          JSON.stringify(r));
  log.debug("Leaving notTaken().");
}

// N2.
function notHeld(t) {
  log.debug("Entering notHeld().");
  const name = 'lan-other-' + STAMP;
  const dn = dnOf(name);
  add(dn, name);
  NAMES.forEach(function (type) {
    let r = perform('compare', { dn: dn, attribute: type, value: 'one' });
    t.check(r.ok === false && r.errorName === 'NoSuchAttributeError',
            'N2. a compare of ' + type + ', not held, is noSuchAttribute',
            JSON.stringify(r));
    [['delete', []], ['delete', ['one']]].forEach(function (one) {
      r = modify(dn, [[one[0], type, one[1]]]);
      t.check(r.ok === false && r.errorName === 'NoSuchAttributeError',
              'N2. so is a modify delete of it, with ' + one[1].length +
              ' value(s)', JSON.stringify(r));
    });
    ['(' + type + '=one)', '(' + type + '=*)', '(' + type + '=o*)',
     '(&(objectClass=*)(' + type + '=one))',
     '(|(' + type + '=one)(uid=nobody-' + STAMP + '))'
    ].forEach(function (filter) {
      r = perform('search', { dn: dn, scope: 0, filter: filter,
                              attributes: ['*'], sizeLimit: 0 });
      t.check(r.ok === true && r.entries.length === 0,
              'N2. ' + filter + ' matches nothing and does not fail',
              JSON.stringify(r).slice(0, 300));
    });
    t.check((read(dn, '(!(' + type + '=one))') || []).length > 0,
            'N2. and its NOT matches the entry');
    r = perform('search', { dn: dn, scope: 0, filter: '(objectclass=*)',
                            attributes: [type], sizeLimit: 0 });
    t.check(r.ok === true && r.entries.length === 1 &&
            r.entries[0].attributes.length === 0,
            'N2. a search asking for ' + type + ' alone gets the entry with ' +
            'no attributes', JSON.stringify(r).slice(0, 300));
  });
  log.debug("Leaving notHeld().");
}

// N3.
function alreadyHeld(t) {
  log.debug("Entering alreadyHeld().");
  NAMES.forEach(function (type, n) {
    const name = 'lan-held-' + n + '-' + STAMP;
    const dn = dnOf(name);
    add(dn, name);
    plant(dn, type, ['one', 'two']);
    const types = (read(dn) || []).map(function (one) {
      return one[0];
    });
    t.check(same(held(dn, type), ['one', 'two']) &&
            types.every(function (one) {
              return /^[A-Za-z_][A-Za-z0-9_-]*$/.test(one);
            }), 'N3. a search gives a held ' + type + ' by its name',
            JSON.stringify(types));
    ['(' + type + '=one)', '(' + type + '=*)'].forEach(function (filter) {
      t.check(read(dn, filter) !== null, 'N3. ' + filter + ' matches it');
    });
    t.check(read(dn, '(' + type + '=three)') === null,
            'N3. and a value it does not hold does not match');
    [['one', true], ['three', false]].forEach(function (one) {
      const r = perform('compare', { dn: dn, attribute: type,
                                     value: one[0] });
      t.check(r.ok === true && r.endArg === one[1],
              'N3. a compare of a held ' + type + ' with "' + one[0] +
              '" answers ' + one[1], JSON.stringify(r));
    });
    let r = modify(dn, [['replace', 'appName', ['changed']]]);
    t.check(r.ok === true && same(held(dn, 'appName'), ['changed']) &&
            same(held(dn, type), ['one', 'two']),
            'N3. another attribute changes and it stays', JSON.stringify(r));
    r = rename(dn, 'cn=' + name + '-moved');
    const moved = dnOf(name + '-moved');
    t.check(r.ok === true && same(held(moved, type), ['one', 'two']),
            'N3. a rename keeps it', JSON.stringify(r));
    r = modify(moved, [['delete', type, ['one']]]);
    t.check(r.ok === true && same(held(moved, type), ['two']),
            'N3. one value of it can be deleted', JSON.stringify(r));
    r = modify(moved, [[n ? 'delete' : 'replace', type, []]]);
    t.check(r.ok === true && same(held(moved, type), []),
            'N3. and the attribute, by a ' + (n ? 'delete' : 'replace') +
            ' with no values', JSON.stringify(r));
  });

  // An entry whose own RDN names one, holding it as an attribute or not.
  [[], ['named']].forEach(function (values) {
    const name = 'lan-rdn-' + values.length + '-' + STAMP;
    add(dnOf(name), name);
    const stored = ldap.entries.get(ldap.normalizeDn(dnOf(name)));
    const dn = 'constructor=named,' + ldap.baseDn();
    ldap.entries.delete(ldap.normalizeDn(dnOf(name)));
    stored.dn = dn;
    ldap.entries.set(ldap.normalizeDn(dn), stored);
    if (values.length) {
      plant(dn, 'constructor', values);
    }
    const r = rename(dn, 'cn=' + name + '-back');
    const back = dnOf(name + '-back');
    t.check(r.ok === true && read(dn) === null &&
            same(held(back, 'constructor'), []) &&
            held(back, 'cn').indexOf(name + '-back') >= 0,
            'N3. a rename from an RDN of that type, the entry holding ' +
            values.length + ' value(s) of it, is taken', JSON.stringify(r));
  });

  const person = 'lan-person-' + STAMP;
  ldap.autoCreateUser({ username: person, key: person, protocol: 'test' });
  const dn = ldap.objectFor(person).dn;
  plant(dn, 'constructor', ['one']);
  const shown = ldap.objectFor(person).entry.attributes;
  t.check(Object.keys(shown).indexOf('constructor') >= 0 &&
          Object.keys(shown).every(function (one) {
            return !/\s/.test(one);
          }), 'N3. the console names a held one by its name too',
          JSON.stringify(Object.keys(shown)));
  log.debug("Leaving alreadyHeld().");
}

// N4.
function merged(t) {
  log.debug("Entering merged().");
  const entry = function (uuid, attributes) {
    log.debug("Entering entry().");
    log.debug("Leaving entry().");
    // As a store gives one back.
    return JSON.parse('{"dn":"cn=x","modifiedAt":"1","attributes":{' +
      '"entryuuid":["' + uuid + '"]' + attributes.map(function (one) {
      return ',' + JSON.stringify(one[0]) + ':' + JSON.stringify(one[1]);
    }).join('') + '}}');
  };
  const rows = function (out) {
    log.debug("Entering rows().");
    const attributes = (out.entry || {}).attributes || {};
    log.debug("Leaving rows().");
    return Object.keys(attributes).filter(function (name) {
      return name !== 'entryuuid';
    }).map(function (name) {
      return [name, attributes[name]];
    }).sort();
  };
  const cn = ['cn', ['x']];
  const sn = ['sn', ['y']];
  const base = entry('u1', [cn]);
  NAMES.concat(['title']).forEach(function (type) {
    const with_ = [type, ['one']];
    let out = merge.mergeEntry(base, entry('u1', [cn, sn]),
                               entry('u1', [cn, with_]));
    t.check(same(rows(out), [cn, sn, with_].sort()),
            'N4. ' + type + ' added by another process survives this ' +
            'one\'s write', JSON.stringify(rows(out)));
    out = merge.mergeEntry(base, entry('u1', [cn, with_]),
                           entry('u1', [cn, sn]));
    t.check(same(rows(out), [cn, sn, with_].sort()),
            'N4. and added by this one, another\'s',
            JSON.stringify(rows(out)));
    out = merge.mergeEntry(entry('u1', [cn, with_]), entry('u1', [cn, sn]),
                           entry('u1', [cn, with_]));
    t.check(same(rows(out), [cn, sn]),
            'N4. deleted by this one, it is gone', JSON.stringify(rows(out)));
    out = merge.mergeEntry(null, entry('u2', [cn, with_]),
                           entry('u1', [cn, sn]));
    t.check(same(rows(out), [cn, sn, with_].sort()),
            'N4. and two creations of one entry keep it',
            JSON.stringify(rows(out)));
  });
  log.debug("Leaving merged().");
}

// N5.
function known(t) {
  log.debug("Entering known().");
  const lists = ModelTables.names();
  const names = lists.standard.concat(lists.own,
    Object.keys(inetOrgPerson.CANONICAL_NAMES),
    Object.keys(vcClaims.CANONICAL_NAMES),
    Object.keys(applications.SCHEMA || {}));
  ldap.entries.forEach(function (stored) {
    Object.keys(stored.attributes).forEach(function (name) {
      names.push(name);
    });
  });
  const taken = names.filter(function (name) {
    return String(name).toLowerCase() in Object.prototype;
  });
  t.check(names.length > 200 && taken.length === 0,
          'N5. none of the ' + names.length + ' names of the schemas and of ' +
          'a new realm\'s entries is one of them', JSON.stringify(taken));
  const defined = attributePolicy.define({ name: 'constructor',
                                           label: 'A label' });
  t.check(defined.ok === false &&
          !/function/.test(JSON.stringify(defined.errors)),
          'N5. a custom attribute cannot be called constructor',
          JSON.stringify(defined));
  log.debug("Leaving known().");
}

function run(t) {
  log.debug("Entering run().");
  merged(t);
  const id = 'lan' + Date.now().toString(36);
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
      known(t);
      notTaken(t);
      notHeld(t);
      alreadyHeld(t);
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
  name: 'ldap_attribute_names',
  describe: 'a name every object answers to is not taken for an attribute ' +
            'over LDAP (STS-LDAP-0313), and a lookup by a client\'s name is ' +
            'of the entry\'s own',
  run: run
};
