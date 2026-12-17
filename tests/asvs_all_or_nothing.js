// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/asvs_all_or_nothing.js
//
// A business operation that is refused in part leaves nothing behind.
//
// The person's save is held twice: outside a unit, and INSIDE one, as
// every HTTP request runs (#1590 P7). In process the store is memory,
// whose directory keeps no before-image, so the save's savepoint undoes
// nothing there and the field save must put the title back by hand. That
// it did not, and answered "Nothing was saved" over a changed title, is
// what sts_unit_atomicity found against a running service. The last case
// opens twenty units at once, every other save refused.

// The composition root first: a module this file reaches would otherwise
// install its own default instance, and a later file's load of the stack
// would refuse to install a second (unit_field_grid, run after this one).
require('../common/protocol_stack');
const applications = require('../common/applications');
require('../ldap/ldap_server');
const ldap = require('../ldap/ldap_server');
const credentials = require('../common/credentials');
const adminActions = require('../admin-core/admin_actions');
const personEditor = require('../ldap/person_editor');
const writeScope = require('../persistence/write_scope');

function valueOf(who, name) {
  const row = personEditor.editorFor(who).attributes.filter(function (one) {
    return one.name === name;
  })[0];
  return row ? row.values.map(String).join(',') : '';
}

function makePerson(who) {
  ldap.createUser(who, { invent: false, attributes: { cn: who, sn: 'before',
    title: 'before', givenName: who, mail: who + '@example.com' } });
}

// A save refused in part: the title written, then two values for a
// single-valued attribute refused.
function refusedSave(who) {
  return adminActions.usersAction({ action: 'update-fields', user: who,
    fields: { title: 'after', displayName: ['one', 'two'] } },
                                  { actor: 'tester', via: 'test' });
}

function acceptedSave(who) {
  return adminActions.usersAction({ action: 'update-fields', user: who,
    fields: { title: 'after' } }, { actor: 'tester', via: 'test' });
}

// `fn` inside a unit of its own, committed as a request that answered.
function inUnit(name, fn) {
  const u = writeScope.begin(name, null);
  const out = writeScope.run(u, fn);
  writeScope.end(u, 'commit', 'the test');
  return out;
}

function inUnitCase(t) {
  const who = 'aon-unit-' + Date.now();
  makePerson(who);
  const saved = inUnit('the test request', function () {
    return refusedSave(who);
  });
  t.equal(saved && saved.ok, false, 'inside a unit, a partly refused save ' +
          'is refused', JSON.stringify(saved));
  t.equal(valueOf(who, 'title'), 'before',
          'and its title is put back (STS-ADMIN-0839 tells the truth)');
  t.equal(JSON.stringify(saved.changed), '[]', 'and nothing is reported ' +
          'changed', JSON.stringify(saved));
}

function concurrentCase(t) {
  const stamp = Date.now();
  const people = [];
  for (let i = 0; i < 20; i += 1) {
    people.push('aon-many-' + stamp + '-' + i);
  }
  people.forEach(makePerson);
  // Twenty units open at once, each saving its own person, ended in the
  // reverse order: every other one refused.
  const units = people.map(function (who) {
    return writeScope.begin('save ' + who, null);
  });
  const answers = people.map(function (who, i) {
    return writeScope.run(units[i], function () {
      return i % 2 ? refusedSave(who) : acceptedSave(who);
    });
  });
  units.slice().reverse().forEach(function (u) {
    writeScope.end(u, 'commit', 'the test');
  });
  const wrong = people.filter(function (who, i) {
    const refused = i % 2 === 1;
    return answers[i].ok === refused ||
      valueOf(who, 'title') !== (refused ? 'before' : 'after');
  });
  t.equal(wrong.length, 0, 'twenty units at once: each refused person ' +
          'untouched, each accepted one saved', JSON.stringify(wrong));
}

function run(t) {
  const id = 'aon-app-' + Date.now();
  const made = adminActions.applicationsAction({ action: 'create',
    identifier: id, 'field.samlSpMetadata': 'this is not metadata',
    present: 'samlSpMetadata' }, ['saml2']);
  t.equal(made && made.ok, false,
          'a create whose metadata is refused is refused', JSON.stringify(made));
  t.equal(applications.get(id), null, 'and leaves no application behind');

  const who = 'aon-person-' + Date.now();
  ldap.createUser(who, { invent: false, attributes: { cn: who, sn: 'before', title: 'before',
    givenName: who, mail: who + '@example.com' } });
  void credentials;
  const before = valueOf(who, 'title');
  const saved = adminActions.usersAction({ action: 'update-fields', user: who,
    fields: { title: 'after', c: 'zz' } },
                                         { actor: 'tester', via: 'test' });
  t.equal(saved && saved.ok, false, 'a partly refused save is refused',
          JSON.stringify(saved));
  t.equal(valueOf(who, 'title'), before, 'and what it had changed is put back');
  t.check(/Nothing was saved/.test(JSON.stringify(saved.errors)),
          'and it says so', JSON.stringify(saved));
  inUnitCase(t);
  concurrentCase(t);
}

module.exports = {
  name: 'asvs_all_or_nothing',
  describe: 'a partly refused business operation leaves nothing behind',
  run: run
};
