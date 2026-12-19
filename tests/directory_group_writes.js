// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: directory_group_writes.js
//
// ===========================================================================
// CREATING A GROUP BY HAND, AND PUTTING SOMEBODY IN ONE.
//
// `createGroup()` and `addGroupMember()` arrived on 2026-09-06 and are what
// `createUser()` is to a person. Until that day there was no by-hand door onto
// a group at all: `/admin/groups` and `/admin-api/groups` were both READS, so
// the only two ways to put a group in this directory were an `ldapadd` on the
// raw socket and `POST /scim/v2/Groups`.
//
// **WHY IN PROCESS, when the console and the API both drive these over HTTP.**
// What is asserted here is the REFUSALS and the idempotence — the decisions
// that live in `ldap_server.js` rather than in either door — and three of them
// cannot be made over HTTP without leaving the damage behind or arranging a
// second realm to hold it. `tests/CLAUDE.md` carries the rule and this is the
// exception it names: a module contract, no port, under a second.
//
// The two doors are covered where they live:
// `tests/protocol/sts_admin_console.js` presses both controls in a browser and
// reads the membership back as a resolved DN, and
// `tests/protocol/sts_directory_bulk_load_api.js` drives the two operations
// five thousand times. Neither of those can assert what a refusal SAYS.
// ===========================================================================

// Deleted rather than set, for the reason config_realm_layer.js gives.
delete process.env.CONFIG_FILE;

const realms = require('../common/realms');
const dir = require('../ldap/ldap_server');
const errorCodes = require('../common/error_codes');

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'directory_group_writes',
  level: process.env.LOG_LEVEL || 'info' });

// Create a realm, hand it to `fn`, and remove it however that goes. The realm
// table is process-wide and a realm left behind changes what a later test
// resolves — the same shape `realm_directory_lookups.js` uses, and the reason
// these writes are not made in the default realm at all.
function withRealm(t, id, fn) {
  log.debug("Entering withRealm().");
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug("Leaving withRealm().");
    return undefined;
  }
  try {
    log.debug("Leaving withRealm().");
    return realms.run(made.realm, function () { return fn(made.realm); });
  } finally {
    realms.remove(id);
  }
}

// ---------------------------------------------------------------------------
// 1. WHAT A GROUP MAY BE CALLED.
//
// The name becomes the `cn` AND the RDN, so the rules are the ones a DN
// imposes — and they are `createUser()`'s rules read from the one place they
// are written, `nameUsableInDn()`, rather than a second list that could drift.
// ---------------------------------------------------------------------------
function checkTheNameRules(t) {
  log.debug("Entering checkTheNameRules().");
  t.log.info('what a group may be called');

  withRealm(t, 'dgw-names', function () {
    // NOT `developers`, WHICH IS SEEDED IN EVERY REALM. The first version of
    // this file used it and failed, which is the seed doing its job: in
    // development mode (`mode.seedsDemoData()`) every realm gets
    // `cn=developers` and `cn=directory-admins` at creation, so a test that
    // picks either is asserting against a group it did not make.
    const made = dir.createGroup('dgw-developers', { origin: 'test' });
    t.equal(made.ok, true, 'an ordinary name is accepted');
    t.check(String(made.dn).indexOf('cn=dgw-developers,ou=groups') === 0,
            'and it goes to cn=<name>,ou=groups', made.dn);

    const again = dir.createGroup('dgw-developers', { origin: 'test' });
    t.equal(again.ok, false, 'creating it twice is refused');
    t.check(String((again.errors || []).join(' ')).indexOf(made.dn) >= 0,
            'and the refusal NAMES the entry that is already there — a ' +
            'caller that gets it looks for what it collided with');

    const seeded = dir.createGroup('developers', { origin: 'test' });
    t.equal(seeded.ok, false,
            'and a group the realm seeds is refused by the same rule, which ' +
            'is how this file found out it was seeded');

    // A DN, which is the refusal worth having: a caller pasting
    // `cn=developers,ou=groups,…` MEANS that group, and what they would get
    // without this is a second group whose name is the first one's DN.
    const dn = dir.createGroup('cn=developers,ou=groups,dc=example,dc=com',
                               { origin: 'test' });
    t.equal(dn.ok, false, 'a DN is refused rather than escaped into a name');

    const comma = dir.createGroup('two,parts', { origin: 'test' });
    t.equal(comma.ok, false,
            'and so is a name carrying a character RFC 4514 reserves in a DN');
    t.check(String((comma.errors || []).join(' ')).indexOf('4514') > 0,
            'the refusal says which rule it is, so it is not read as a bug');

    const empty = dir.createGroup('   ', { origin: 'test' });
    t.equal(empty.ok, false, 'and an empty name is refused');
  });
  log.debug("Leaving checkTheNameRules().");
}

// ---------------------------------------------------------------------------
// 2. AN EMPTY GROUP, WHICH RFC 4519 SAYS SHOULD NOT EXIST.
//
// `member` is MUST on a `groupOfNames`. This directory is schemaless and SCIM
// already creates one, so this door does too — a console stricter than SCIM
// about the same store would be two doors disagreeing about what is in it.
// Asserted rather than assumed, because it is the sort of "obviously wrong"
// behaviour somebody would helpfully fix.
// ---------------------------------------------------------------------------
function checkTheEmptyGroup(t) {
  log.debug("Entering checkTheEmptyGroup().");
  t.log.info('an empty group');

  withRealm(t, 'dgw-empty', function () {
    const made = dir.createGroup('nobody-in-here', { origin: 'test' });
    t.equal(made.ok, true, 'a group with no members is created');
    t.equal(made.members.length, 0, 'and it holds no membership values');

    const read = dir.readGroupEntry(made.dn);
    t.check(!!read, 'it reads back as a group', made.dn);
    t.equal((read.members || []).length, 0, 'with nobody in it');
    t.check((read.attributes.objectClass || read.attributes.objectclass || [])
              .join(',').toLowerCase().indexOf('groupofnames') >= 0,
            'and it is a groupOfNames, so it counts as a group by BOTH of ' +
            'groupRuleFor()\'s rules rather than by placement alone');
  });
  log.debug("Leaving checkTheEmptyGroup().");
}

// ---------------------------------------------------------------------------
// 3. WHERE A MEMBERSHIP VALUE POINTS.
//
// The person's OWN entry wherever it is. A grant that wrote the `uid=` form
// beside an entry created under some other RDN would dangle next to the person
// it was meant to name — which is the bug `admin_rbac.ts`'s `memberValueFor()`
// exists to avoid, and this is the same rule at a second door.
// ---------------------------------------------------------------------------
function checkWhereTheValuePoints(t) {
  log.debug("Entering checkWhereTheValuePoints().");
  t.log.info('where a membership value points');

  withRealm(t, 'dgw-members', function () {
    const person = dir.createUser('dgw-alice', { origin: 'test' });
    t.equal(person.ok, true, 'a person to put in it');

    const group = dir.createGroup('dgw-team', { origin: 'test' });
    const added = dir.addGroupMember('dgw-team', 'dgw-alice',
                                     { origin: 'test' });
    t.equal(added.ok, true, 'adding them by NAME is accepted');
    t.equal(added.changed, true, 'and it changed something');
    t.equal(added.member, person.dn,
            'and the value written is their own entry DN rather than the ' +
            'name that was typed');
    t.equal(added.present, true, 'so it RESOLVES');
    t.equal(added.attribute, 'member',
            'written onto `member`, which is what this service\'s group ' +
            'claim, the console and RFC 4519 all read first');

    // THE GROUP BY DN AS WELL AS BY cn, because the two callers arrive with
    // different things in hand: the console's form is on a page whose rows are
    // DNs, and a script has the name it just created them under.
    dir.createUser('dgw-bob', { origin: 'test' });
    const byDn = dir.addGroupMember(group.dn, 'dgw-bob', { origin: 'test' });
    t.equal(byDn.ok, true, 'the group may be named by its whole DN too');

    // A MEMBER THAT NAMES NOTHING IS REFUSED since 2026-11-10 (rcbj): a group
    // lists only what is there (`ldap_server.js` membersNamingNothing()).
    const nobody = dir.addGroupMember(group.dn, 'dgw-nobody',
                                      { origin: 'test' });
    t.check(nobody.ok === false &&
            errorCodes.codeOf(nobody) === 'STS-LDAP-0212' &&
            /Nothing is stored at/.test((nobody.errors || []).join(' ')),
            'somebody with no entry is REFUSED, by name and with its code',
            JSON.stringify(nobody));

    const read = dir.readGroupEntry(group.dn);
    t.equal((read.members || []).length, 2, 'the group holds the two people');
    t.equal(read.members.filter(function (m) { return m.present; }).length, 2,
            'and both of them resolve');

    const made = dir.createGroup('dgw-with-nobody',
                                 { origin: 'test', members: ['dgw-nobody'] });
    t.check(made.ok === false &&
            errorCodes.codeOf(made) === 'STS-LDAP-0212' &&
            !dir.readGroupEntry(dir.groupDnFor('dgw-with-nobody')),
            'a group created listing somebody who is not there is refused, ' +
            'and nothing is stored', JSON.stringify(made));

    // THE ONE DOOR SCIM WRITES THROUGH: a value it adds is asked about...
    const attrs = JSON.parse(JSON.stringify(read.attributes || {}));
    ['createtimestamp', 'modifytimestamp', 'entrydn', 'entryuuid']
      .forEach(function (one) { delete attrs[one]; });
    const ghost = 'uid=dgw-ghost,' + dir.usersDn();
    const withGhost = Object.assign({}, attrs,
      { member: (attrs.member || []).concat([ghost]) });
    const refused = dir.writeGroupEntry(group.dn, withGhost, 'test');
    t.check(refused.ok === false && refused.reason === 'danglingMember' &&
            (refused.members || []).join() === ghost,
            'writeGroupEntry() refuses a member it would add that names ' +
            'nothing', JSON.stringify(refused));
    // ...and the values it already held are not: the same group, rewritten
    // with only its own members, is written.
    const same = dir.writeGroupEntry(group.dn, Object.assign({}, attrs,
      { description: ['rewritten with its own members'] }), 'test');
    t.check(same.ok === true,
            'a rewrite that adds no member is written', JSON.stringify(same));
  });
  log.debug("Leaving checkWhereTheValuePoints().");
}

// ---------------------------------------------------------------------------
// 4. IDEMPOTENCE, AND THE THINGS IT MUST NOT DO.
//
// `admin_rbac.ts`'s `grant()` rule: adding somebody already in the group is
// the state the caller wanted, so it answers ok with `changed: false`. A 400
// would make a script that adds on every run fail on its second one — and the
// bulk-load jobs are exactly such a script.
// ---------------------------------------------------------------------------
function checkIdempotenceAndRefusals(t) {
  log.debug("Entering checkIdempotenceAndRefusals().");
  t.log.info('idempotence, and what it refuses');

  withRealm(t, 'dgw-again', function () {
    dir.createUser('dgw-carol', { origin: 'test' });
    const group = dir.createGroup('dgw-twice', { origin: 'test' });

    const first = dir.addGroupMember('dgw-twice', 'dgw-carol',
                                     { origin: 'test' });
    const second = dir.addGroupMember('dgw-twice', 'dgw-carol',
                                      { origin: 'test' });
    t.equal(first.changed, true, 'the first add changes something');
    t.equal(second.ok, true, 'the second is NOT an error');
    t.equal(second.changed, false, 'and reports that it changed nothing');
    t.equal((dir.readGroupEntry(group.dn).members || []).length, 1,
            'and the group still holds ONE value — two would be one ' +
            'membership written twice');

    // IT DOES NOT CREATE THE GROUP AS A SIDE EFFECT. A typo in a name would
    // then be a new group rather than an error, which is the worst shape this
    // operation could take: the caller sees success and the person is in
    // nothing anybody will look at.
    const missing = dir.addGroupMember('dgw-no-such-group', 'dgw-carol',
                                       { origin: 'test' });
    t.equal(missing.ok, false, 'adding to a group that does not exist is ' +
                               'refused');
    t.check(dir.readGroupEntry(dir.groupDnFor('dgw-no-such-group')) === null,
            'and it did NOT create it on the way past');

    // AN ENTRY THAT IS NOT A GROUP. `groupRuleFor()` decides, and an entry
    // under ou=users is not one however it is named.
    const person = dir.createUser('dgw-dave', { origin: 'test' });
    const notAGroup = dir.addGroupMember(person.dn, 'dgw-carol',
                                         { origin: 'test' });
    t.equal(notAGroup.ok, false,
            'and so is adding a member to something that is not a group');

    t.equal(dir.addGroupMember('dgw-twice', '', { origin: 'test' }).ok, false,
            'naming no member is refused');
    t.equal(dir.addGroupMember('', 'dgw-carol', { origin: 'test' }).ok, false,
            'and so is naming no group');
  });
  log.debug("Leaving checkIdempotenceAndRefusals().");
}

// ---------------------------------------------------------------------------
// 5. THE PERSON GAINS ITS BACK-LINK, AND THE ENTRY KEEPS ITS SHAPE.
//
// Until #1622 `memberOf` was maintained by nothing here, and this asserted the
// person gained none. Since then the directory keeps it from the group's list
// (`ldap/back_links.ts`), so an add writes the group's DN onto the person, and
// `tests/directory_back_links.js` holds the rest. And `entryDN` is SYNTHESISED
// by `entryObject()` rather than stored,
// so writing a read object straight back would turn it into a real attribute:
// the one thing every door onto this directory is told never to do.
// ---------------------------------------------------------------------------
function checkWhatIsNotWritten(t) {
  log.debug("Entering checkWhatIsNotWritten().");
  t.log.info('what is written onto the person, and what is not');

  withRealm(t, 'dgw-untouched', function () {
    const person = dir.createUser('dgw-erin', { origin: 'test' });
    const group = dir.createGroup('dgw-clean', { origin: 'test' });
    dir.addGroupMember('dgw-clean', 'dgw-erin', { origin: 'test' });

    // `objectFor()` answers the entry under `.entry`; this read `.attributes`
    // off the answer itself until #1622, which held nothing, so the old
    // "gained no memberOf" assertion could not fail.
    const view = dir.objectFor('dgw-erin');
    const entry = (view && view.entry) || null;
    const held = {};
    Object.keys((entry && entry.attributes) || {}).forEach(function (name) {
      held[name.toLowerCase()] = (entry.attributes[name] || []).map(
        function (value) {
          return String(value).toLowerCase();
        });
    });
    t.check(JSON.stringify(held.memberof || []) ===
              JSON.stringify([String(group.dn).toLowerCase()]),
            'the PERSON gained memberOf naming the group, and only it — the ' +
            'directory keeps the back-link since #1622',
            person.dn + ' ' + JSON.stringify(held.memberof || []));

    // Read the stored group back and look for the synthesised attribute having
    // become a real one. It is asserted after an ADD rather than after a
    // create, because the add is the operation that reads the whole entry and
    // writes it back — which is exactly where this goes wrong.
    const stored = dir.readGroupEntry(group.dn);
    const names = Object.keys(stored.attributes).map(function (n) {
      return n.toLowerCase();
    });
    t.check(names.indexOf('entrydn') < 0 ||
            (stored.attributes.entryDN || []).length === 1,
            'and the group did not gain a stored entryDN from being read and ' +
            'written back');
  });
  log.debug("Leaving checkWhatIsNotWritten().");
}

// ---------------------------------------------------------------------------
// 6. THE GROUP'S OWN EMAIL ADDRESS (#989).
//
// `mail` on the group entry, where a report definition shared with the
// group sends its result notices: given at the create, or set and cleared
// through `setGroupMail()`, which the group page's form and
// `POST /admin-api/groups/set-mail` both reach. The shape rule and the
// refusals are the directory's.
// ---------------------------------------------------------------------------
function checkTheGroupMail(t) {
  log.debug("Entering checkTheGroupMail().");
  t.log.info('the group\'s own email address');

  withRealm(t, 'dgw-mail', function () {
    const made = dir.createGroup('dgw-reporters',
      { origin: 'test', mail: 'reporters@example.com' });
    t.equal(made.ok, true, '6a. a create may give the address');
    const read = dir.readGroupEntry(made.dn);
    t.equal(((read.attributes.mail || [])[0]) || '', 'reporters@example.com',
      '6b. and the entry carries it as mail');

    const bad = dir.createGroup('dgw-bad-mail',
      { origin: 'test', mail: 'not an address' });
    t.equal(bad.ok, false, '6c. a value that is not an address is refused');
    t.equal(errorCodes.codeOf(bad), 'STS-LDAP-0177',
      '6d. with its own code');
    t.equal(dir.readGroupEntry(dir.groupDnFor('dgw-bad-mail')), null,
      '6e. and nothing was created');

    const plain = dir.createGroup('dgw-plain', { origin: 'test' });
    const set = dir.setGroupMail('dgw-plain', 'plain@example.com',
      { origin: 'test' });
    t.equal(set.ok && set.changed, true,
      '6f. setGroupMail() writes the address by cn');
    t.equal(((dir.readGroupEntry(plain.dn).attributes.mail || [])[0]) || '',
      'plain@example.com', '6g. and it reads back');
    const again = dir.setGroupMail(plain.dn, 'plain@example.com',
      { origin: 'test' });
    t.check(again.ok && again.changed === false,
      '6h. the same address again changes nothing, by DN');
    const replaced = dir.setGroupMail(plain.dn, 'other@example.com',
      { origin: 'test' });
    t.equal(replaced.changed, true, '6i. another address replaces it');
    const members = dir.readGroupEntry(plain.dn).attributes;
    t.equal(((members.mail || [])[0]) || '', 'other@example.com',
      '6j. one value, the new one');
    t.check((members.objectClass || members.objectclass || []).length > 0 &&
      (members.description || []).length > 0,
      '6k. the rest of the entry is untouched');
    const cleared = dir.setGroupMail(plain.dn, '', { origin: 'test' });
    t.equal(cleared.ok && cleared.changed, true, '6l. an empty value clears it');
    t.equal(Object.prototype.hasOwnProperty.call(
      dir.readGroupEntry(plain.dn).attributes, 'mail'), false,
      '6m. and the attribute is gone');
    const refused = dir.setGroupMail('dgw-plain', 'nope', { origin: 'test' });
    t.equal(errorCodes.codeOf(refused), 'STS-LDAP-0177',
      '6n. a bad address is refused at the setter too');
    const missing = dir.setGroupMail('dgw-no-such', 'x@example.com',
      { origin: 'test' });
    t.equal(errorCodes.codeOf(missing), 'STS-LDAP-0050',
      '6o. a group that is not there is refused');
  });
  log.debug("Leaving checkTheGroupMail().");
}

// A NUL in a value is not an LDAP string, and PostgreSQL rejects the byte
// (`invalid byte sequence for encoding "UTF8": 0x00`). Until #1391 that row
// stayed in the flush batch and every later write answered 503. The refusal
// is at `putEntry()`, so the group is not stored at all.
function checkANul(t) {
  log.debug("Entering checkANul().");
  t.log.info('a value carrying a NUL');

  withRealm(t, 'dgw-nul', function () {
    const note = dir.createGroup('dgw-nul-note',
      { origin: 'test', note: 'hello\u0000there' });
    t.equal(note.ok, false, 'a note carrying a NUL is refused');
    t.equal(errorCodes.codeOf(note), 'STS-LDAP-0008',
      'and the refusal is STS-LDAP-0008');
    t.check(String((note.errors || []).join(' ')).indexOf('NUL') >= 0,
      'and it says the value carries a NUL');
    const stored = dir.allGroupEntries().some(function (group) {
      return String(group.dn).indexOf('cn=dgw-nul-note,') === 0;
    });
    t.equal(stored, false, 'and nothing was stored under that name');
  });
  log.debug("Leaving checkANul().");
}

function run(t) {
  log.debug("Entering run().");
  checkTheNameRules(t);
  checkTheEmptyGroup(t);
  checkANul(t);
  checkWhereTheValuePoints(t);
  checkIdempotenceAndRefusals(t);
  checkWhatIsNotWritten(t);
  checkTheGroupMail(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'directory_group_writes',
  describe: 'createGroup() and addGroupMember(): the names they refuse, the ' +
            'member that names nothing they refuse (2026-11-10), and the ' +
            'person they never touch',
  run: run
};
