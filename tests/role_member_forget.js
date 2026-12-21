// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: role_member_forget.js
//
// ===========================================================================
// A DELETED MEMBER HOLDS NOTHING, AND NEITHER DOES ITS NAMESAKE (2026-11-10).
//
// A role names its members by username, group name and application
// identifier, and deleting the thing a name named left the name on the role:
// the next application made under a forgotten client's identifier held its
// ADMIN_READ from its first request. `roles.forgetMember()` takes the name out
// wherever each is deleted.
//
//   A. AN APPLICATION forgotten through the console's action leaves its
//      configured role and ADMIN_READ; one made again under its identifier
//      holds neither; another application on the same role keeps it.
//   B. AN APPLICATION deleted through `applications.deleteApplication()`
//      directly, the other door to the same entry, does the same.
//   C. A PERSON deleted (the SCIM door, `deletePerson()`) leaves the role, and
//      somebody made again under the username does not hold it.
//   D. A GROUP deleted (`deleteGroupEntry()`) leaves the role.
//   E. The failure has its code in the table.
//   F. GROUPS TOO (rcbj, 2026-11-10: "It all has to be readded"): a deleted
//      person leaves every group that listed them, and somebody made again
//      under the username is in none of them (so holds no role through one);
//      a deleted group leaves the group it was nested in; a deleted
//      application leaves a group that listed its entry. A device and a
//      SPIFFE registration leave theirs too (#2767), and a registration
//      made again under its id is in none.
//   G. OVER LDAP, A GROUP LISTS ONLY WHAT IS THERE: an add of a group naming
//      a member nobody stored, and a modify adding one, are refused with
//      constraintViolation (19) and change nothing.
//   H. A RENAME CARRIES THE MEMBERSHIPS: a person renamed by modifyDN is
//      listed by the new DN in their group and by the new username in their
//      role, and nothing names the old ones.
//
// IN A THROWAWAY REALM, removed at the end (app_roles.js's arrangement).
// ===========================================================================
delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const realms = require('../common/realms');
const applications = require('../common/applications');
const ldap = require('../ldap/ldap_server');
const roles = require('../common/roles');
const adminActions = require('../admin-core/admin_actions');
const errorCodes = require('../common/error_codes');
const credentials = require('../common/credentials');
const spiffeRegistry = require('../spiffe/spiffe_registry');

const log = require('bunyan').createLogger({ name: 'role_member_forget',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(3).toString('hex');
const ROLE = 'rmf-role-' + RUN;
const APP = 'rmf-app-' + RUN;
const OTHER = 'rmf-other-' + RUN;
const DIRECT = 'rmf-direct-' + RUN;
const PERSON = 'rmf-person-' + RUN;
const GROUP = 'rmf-group-' + RUN;
const OUTER = 'rmf-outer-' + RUN;
const INNER = 'rmf-inner-' + RUN;
const MEMBER = 'rmf-member-' + RUN;
const GROUPED_APP = 'rmf-grouped-app-' + RUN;

function rolesAction(body) {
  log.debug("Entering rolesAction(). " + body.action);
  log.debug("Leaving rolesAction().");
  return adminActions.rolesAction(body, { actor: 'test', via: 'test' });
}

function makeApplication(id) {
  log.debug("Entering makeApplication(). " + id);
  const made = applications.createApplication({ identifier: id,
    protocols: ['oauth2'], fields: { oauthClientId: id } });
  log.debug("Leaving makeApplication().");
  return made;
}

// The role's three member lists, lower-cased, as one string per list.
function members(name) {
  log.debug("Entering members(). " + name);
  const row = roles.read(name) || {};
  const one = function (list) {
    log.debug("Entering one().");
    log.debug("Leaving one().");
    return (list || []).map(function (x) {
      return String(x).toLowerCase();
    });
  };
  log.debug("Leaving members().");
  return { users: one(row.users), groups: one(row.groups),
           applications: one(row.applications) };
}

function setUp(t) {
  log.debug("Entering setUp().");
  const apps = [APP, OTHER, DIRECT].map(makeApplication);
  const person = ldap.createUser(PERSON, { invent: false, attributes: {} });
  const group = ldap.createGroup(GROUP, { members: [] });
  const role = rolesAction({ action: 'create-role', role: ROLE });
  const adds = [
    { kind: 'application', member: APP },
    { kind: 'application', member: OTHER },
    { kind: 'application', member: DIRECT },
    { kind: 'user', member: PERSON },
    { kind: 'group', member: GROUP }
  ].map(function (one) {
    return rolesAction({ action: 'add-member', role: ROLE, kind: one.kind,
                         member: one.member });
  });
  const console = rolesAction({ action: 'add-member', role: 'ADMIN_READ',
                                kind: 'application', member: APP });
  t.check(apps.every(function (one) {
    return one && one.ok;
  }) && !!person && group && group.ok && role.ok &&
          adds.every(function (one) {
            return one.ok;
          }) && console.ok,
          'precondition: three applications, a person and a group hold the ' +
          'role, and the first application holds ADMIN_READ too',
          JSON.stringify({ apps: apps, group: group, role: role, adds: adds,
                           console: console }));
  log.debug("Leaving setUp().");
  return { personDn: typeof person === 'string' ? person
                                                : (person && person.dn),
           groupDn: group && group.dn };
}

function anApplication(t) {
  log.debug("Entering anApplication().");
  t.log.info('=== A. an application forgotten through the console ===');
  const forgot = adminActions.applicationsAction({ action: 'forget',
    application: APP }, ['oauth2'], { actor: 'test' });
  t.check(forgot && forgot.ok, 'A1. the application is forgotten',
          JSON.stringify(forgot));
  t.check(members(ROLE).applications.indexOf(APP) < 0 &&
          members('ADMIN_READ').applications.indexOf(APP) < 0,
          'A2. it is out of its configured role and out of ADMIN_READ',
          JSON.stringify([members(ROLE), members('ADMIN_READ')]));
  t.check(members(ROLE).applications.indexOf(OTHER) >= 0,
          'A3. the other application on the role keeps it',
          JSON.stringify(members(ROLE)));
  const again = makeApplication(APP);
  t.check(again && again.ok && members(ROLE).applications.indexOf(APP) < 0 &&
          members('ADMIN_READ').applications.indexOf(APP) < 0,
          'A4. one made again under its identifier holds neither',
          JSON.stringify([again, members(ROLE), members('ADMIN_READ')]));
  log.debug("Leaving anApplication().");
}

function theOtherDoor(t) {
  log.debug("Entering theOtherDoor().");
  t.log.info('=== B. an application deleted through the registry ===');
  const gone = applications.deleteApplication(DIRECT, { actor: 'test' });
  t.check(gone && gone.ok && members(ROLE).applications.indexOf(DIRECT) < 0,
          'B1. deleteApplication() takes it out of the role as well',
          JSON.stringify([gone, members(ROLE)]));
  log.debug("Leaving theOtherDoor().");
}

function aPerson(t, made) {
  log.debug("Entering aPerson().");
  t.log.info('=== C. a person deleted ===');
  const gone = ldap.deletePerson(made.personDn, { door: 'the test' });
  t.check(gone && gone.ok && members(ROLE).users.indexOf(PERSON) < 0,
          'C1. a deleted person is out of the role',
          JSON.stringify([gone, members(ROLE)]));
  const again = ldap.createUser(PERSON, { invent: false, attributes: {} });
  t.check(!!again && members(ROLE).users.indexOf(PERSON) < 0,
          'C2. somebody made again under the username does not hold it',
          JSON.stringify(members(ROLE)));
  log.debug("Leaving aPerson().");
}

function aGroup(t, made) {
  log.debug("Entering aGroup().");
  t.log.info('=== D. a group deleted ===');
  const gone = ldap.deleteGroupEntry(made.groupDn);
  t.check(gone && gone.ok && members(ROLE).groups.indexOf(GROUP) < 0,
          'D1. a deleted group is out of the role',
          JSON.stringify([gone, members(ROLE)]));
  log.debug("Leaving aGroup().");
}

// The DNs a group lists, normalised for comparison.
function listedBy(group) {
  log.debug("Entering listedBy(). " + group);
  const found = ldap.readGroupEntry(ldap.groupDnFor(group));
  log.debug("Leaving listedBy().");
  return ((found && found.members) || []).map(function (one) {
    return String(one.dn || one.value || '').toLowerCase();
  });
}

function groups(t) {
  log.debug("Entering groups().");
  t.log.info('=== F. groups too ===');
  const outer = ldap.createGroup(OUTER, { members: [] });
  const inner = ldap.createGroup(INNER, { members: [] });
  const person = ldap.createUser(MEMBER, { invent: false, attributes: {} });
  const app = makeApplication(GROUPED_APP);
  const appDn = 'cn=' + GROUPED_APP + ',' + ldap.applicationsDn();
  const personDn = typeof person === 'string' ? person
                                              : (person && person.dn);
  const adds = [ldap.addGroupMember(OUTER, MEMBER),
                ldap.addGroupMember(OUTER, ldap.groupDnFor(INNER)),
                ldap.addGroupMember(OUTER, appDn)];
  const before = listedBy(OUTER);
  t.check(outer.ok && inner.ok && !!personDn && app.ok &&
          adds.every(function (one) {
            return one.ok;
          }) && before.length === 3,
          'precondition: the outer group lists a person, a group and an ' +
          'application', JSON.stringify([adds, before]));
  const gonePerson = ldap.deletePerson(personDn, { door: 'the test' });
  t.check(gonePerson.ok &&
          listedBy(OUTER).indexOf(personDn.toLowerCase()) < 0 &&
          listedBy(OUTER).length === 2,
          'F1. a deleted person is out of the group that listed them',
          JSON.stringify(listedBy(OUTER)));
  ldap.createUser(MEMBER, { invent: false, attributes: {} });
  const theirs = ldap.groupsOfUser(MEMBER).groups.map(function (one) {
    return one.cn;
  });
  t.check(theirs.indexOf(OUTER) < 0,
          'F2. somebody made again under the username is in no group',
          JSON.stringify(theirs));
  const goneInner = ldap.deleteGroupEntry(ldap.groupDnFor(INNER));
  t.check(goneInner.ok && listedBy(OUTER).length === 1,
          'F3. a deleted group is out of the group it was nested in',
          JSON.stringify(listedBy(OUTER)));
  const goneApp = applications.deleteApplication(GROUPED_APP,
                                                 { actor: 'test' });
  t.check(goneApp.ok && listedBy(OUTER).length === 0,
          'F4. a deleted application is out of the group that listed it',
          JSON.stringify(listedBy(OUTER)));
  otherEntries(t);
  log.debug("Leaving groups().");
}

// The entries the directory keeps for a register of its own (#2767): any
// entry may be listed in a group, and these two deletes left the DN there.
function otherEntries(t) {
  log.debug("Entering otherEntries().");
  const deviceId = nodeCrypto.randomUUID();
  const wrote = credentials.deviceStore('writeDeviceEntry', [deviceId, {
    objectclass: ['device', 'stsDevice'], cn: [deviceId] }]);
  const deviceDn = String((credentials.deviceStore('listDeviceEntries', [])
    .filter(function (one) {
      return one.dn.indexOf(deviceId) >= 0;
    })[0] || {}).dn || '');
  const trustDomain = 'rmf.example.test';
  const register = function () {
    return spiffeRegistry.createEntry({ id: 'rmf-' + RUN,
      spiffeId: 'spiffe://' + trustDomain + '/rmf-' + RUN,
      parentId: 'spiffe://' + trustDomain + '/spire/server',
      selectors: [{ type: 'unix', value: 'uid:2767' }] }, 'test',
      trustDomain, 'test');
  };
  const made = register();
  const entryDn = (spiffeRegistry.entryById('rmf-' + RUN) || {}).dn || '';
  const adds = [ldap.addGroupMember(OUTER, deviceDn),
                ldap.addGroupMember(OUTER, entryDn)];
  t.check(wrote === true && !!deviceDn && made.ok && !!entryDn &&
          adds.every(function (one) {
            return one.ok;
          }) && listedBy(OUTER).length === 2,
          'precondition: the outer group lists a device and a SPIFFE ' +
          'registration', JSON.stringify([made, adds, listedBy(OUTER)]));
  const goneDevice = credentials.deviceStore('deleteDeviceEntry',
                                             [deviceId]);
  t.check(goneDevice === true && listedBy(OUTER).length === 1 &&
          listedBy(OUTER).indexOf(deviceDn.toLowerCase()) < 0,
          'F5. a deleted device is out of the group that listed it',
          JSON.stringify(listedBy(OUTER)));
  spiffeRegistry.deleteEntry('rmf-' + RUN, 'test');
  t.check(listedBy(OUTER).length === 0,
          'F6. a deleted SPIFFE registration is out of the group that ' +
          'listed it', JSON.stringify(listedBy(OUTER)));
  const again = register();
  t.check(again.ok && listedBy(OUTER).length === 0,
          'F7. and one made again under its id is in no group',
          JSON.stringify([again, listedBy(OUTER)]));
  log.debug("Leaving otherEntries().");
}

// The DN the LDAP operations below are bound as: an operator holding Admin
// Write, because a group's members and an entry's name are protected fields
// an LDAP connection changes only as one, in development too (#2971).
let operatorDn = 'cn=rmf-test';

function makeOperator(t) {
  log.debug("Entering makeOperator().");
  const uid = 'rmf-operator-' + RUN;
  ldap.createUser(uid, { invent: false, origin: 'test',
    attributes: { cn: uid, givenName: 'Op', sn: uid,
                  mail: uid + '@example.test' } });
  const granted = require('../admin-ui/admin_rbac').grant(uid, 'write',
    { via: 'test', actor: 'test', realm: realms.currentId() });
  t.check(!!granted && granted.ok !== false,
          'the LDAP operator holds Admin Write', JSON.stringify(granted));
  operatorDn = 'uid=' + uid + ',' + ldap.usersDn();
  log.debug("Leaving makeOperator().");
}

// One LDAP operation as the socket would hand it to the directory.
async function ldapOp(operation, fields) {
  log.debug("Entering ldapOp(). " + operation);
  const out = await Promise.resolve(ldap.performOperation(operation,
    Object.assign({ boundDn: operatorDn, channel: 'ldaps' }, fields)));
  log.debug("Leaving ldapOp().");
  return out || {};
}

async function overLdap(t) {
  log.debug("Entering overLdap().");
  t.log.info('=== G. over LDAP, a group lists only what is there ===');
  makeOperator(t);
  const ghost = 'uid=rmf-ghost-' + RUN + ',' + ldap.usersDn();
  const groupDn = ldap.groupDnFor('rmf-ldap-' + RUN);
  const added = await ldapOp('add', { dn: groupDn, attributes: [
    { type: 'objectClass', values: ['top', 'groupOfNames'] },
    { type: 'cn', values: ['rmf-ldap-' + RUN] },
    { type: 'member', values: [ghost] }] });
  // constraintViolation is result code 19; the answer names the error.
  t.check(added.ok === false &&
          added.errorName === 'ConstraintViolationError' &&
          !ldap.readGroupEntry(groupDn),
          'G1. an LDAP add of a group naming a member nobody stored is ' +
          'refused (19), and nothing is stored', JSON.stringify(added));
  const made = await ldapOp('add', { dn: groupDn, attributes: [
    { type: 'objectClass', values: ['top', 'groupOfNames'] },
    { type: 'cn', values: ['rmf-ldap-' + RUN] }] });
  const modified = await ldapOp('modify', { dn: groupDn, changes: [
    { operation: 'add', modification: { type: 'member', values: [ghost] } }] });
  t.check(made.ok === true && modified.ok === false &&
          modified.errorName === 'ConstraintViolationError' &&
          listedBy('rmf-ldap-' + RUN).length === 0,
          'G2. an LDAP modify adding one is refused (19), and the group is ' +
          'as it was', JSON.stringify([made, modified]));

  t.log.info('=== H. a rename carries the memberships ===');
  const before = 'rmf-before-' + RUN;
  const after = 'rmf-after-' + RUN;
  const role = 'rmf-renamed-role-' + RUN;
  const person = ldap.createUser(before, { invent: false, attributes: {} });
  const personDn = typeof person === 'string' ? person
                                              : (person && person.dn);
  const inGroup = ldap.addGroupMember('rmf-ldap-' + RUN, before);
  const roleMade = rolesAction({ action: 'create-role', role: role });
  const inRole = rolesAction({ action: 'add-member', role: role,
                               kind: 'user', member: before });
  // deleteOldRdn, so the old `uid` goes and the username really changes
  // (RFC 4511 section 4.9): without it the person keeps the old name too,
  // and the role naming it is still right.
  const renamed = await ldapOp('modifyDN', { dn: personDn,
    newRdn: 'uid=' + after, newSuperior: '', deleteOldRdn: true });
  const newDn = 'uid=' + after + ',' + ldap.usersDn();
  const listed = listedBy('rmf-ldap-' + RUN);
  t.check(inGroup.ok && roleMade.ok && inRole.ok && renamed.ok === true &&
          listed.length === 1 && listed[0] === newDn.toLowerCase(),
          'H1. the renamed person is listed by their new DN in their group, ' +
          'and the old DN is nowhere', JSON.stringify([renamed, listed]));
  t.check(members(role).users.indexOf(after) >= 0 &&
          members(role).users.indexOf(before) < 0,
          'H2. and by their new username in their role', JSON.stringify(
            members(role)));
  // WITHOUT deleteOldRdn the old name stays on the entry, so the role keeps
  // naming the person by it, and is right to.
  const kept = 'rmf-kept-' + RUN;
  const keptPerson = ldap.createUser(kept, { invent: false, attributes: {} });
  rolesAction({ action: 'add-member', role: role, kind: 'user',
                member: kept });
  const keptRenamed = await ldapOp('modifyDN', {
    dn: typeof keptPerson === 'string' ? keptPerson : keptPerson.dn,
    newRdn: 'uid=' + kept + '-moved', newSuperior: '' });
  t.check(keptRenamed.ok === true && members(role).users.indexOf(kept) >= 0,
          'H3. a rename that keeps the old uid keeps the role on that name, ' +
          'which the person still holds', JSON.stringify(members(role)));
  log.debug("Leaving overLdap().");
}

function theCode(t) {
  log.debug("Entering theCode().");
  t.check(errorCodes.lookup ? !!errorCodes.lookup('STS-ADMIN-0919')
    : errorCodes.CODES.some(function (one) {
      return one.code === 'STS-ADMIN-0919';
    }), 'E1. STS-ADMIN-0919 is in the table');
  log.debug("Leaving theCode().");
}

async function run(t) {
  log.debug("Entering run().");
  const realm = realms.create({ id: 'rmf-' + RUN,
                                name: 'role member forget ' + RUN }).realm;
  try {
    await realms.run(realm, async function () {
      const made = setUp(t);
      anApplication(t);
      theOtherDoor(t);
      aPerson(t, made);
      aGroup(t, made);
      groups(t);
      await overLdap(t);
      theCode(t);
    });
  } finally {
    realms.remove(realm.id);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'role_member_forget',
  describe: 'a deleted application, person or group is taken out of every ' +
            'role and every group that named it, so nothing made again ' +
            'under its name inherits either (2026-11-10, #1612)',
  run: run
};
