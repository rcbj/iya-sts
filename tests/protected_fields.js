// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// tests/protected_fields.js — THE PROTECTED DIRECTORY FIELDS (#2971).
//
// rcbj, 2026-12-19: an update to a protected field of a directory entry (a
// group's or a role's members, a person's uid, cn and sn, the name of an
// entry) needs a principal holding ADMIN_WRITE in the realm, or a token
// carrying admin:write, IN EVERY MODE; creating an entry stays under each
// door's own rule. What this holds, in development and in product:
//
//   A. the list is the model's, and a write that changes no value set is
//      not an update;
//   B. the LDAP door: an anonymous connection and a non-administrator's
//      bind are refused a member added to a group and a rename of it
//      (STS-LDAP-0309), an administrator's bind is not, an ordinary
//      attribute and an add stay open in development;
//   C. SCIM's principal: development's unauthenticated caller and an
//      application outside ADMIN_WRITE are refused a member (STS-LDAP-0308
//      at the directory), an application that is a member of ADMIN_WRITE
//      is not, and an ordinary field and a create stay open;
//   D. the management API's principal: an owner's token, a Security
//      Administrator's and the open API hold nothing; a Security
//      Administrator's admin:security changes SECURITY_ADMIN's own members
//      (the role entry's, and the roster's Security Administrator group's)
//      and no other role or group, and an owner's is refused those too;
//   E. the account API's principal: a person changing their own cn holds
//      ADMIN_WRITE only as an administrator;
//   F. A ROLE REVOKED MID-REQUEST: the principal is asked at the write, so
//      a membership of ADMIN_WRITE taken away while a request waits is
//      taken away for its write, and twenty writes around one revoke are
//      each answered by the role as it stood when each wrote;
//   G. a consequence is the directory's own write: a person deleted by a
//      caller that may delete them leaves every group, and the service's
//      own write is not asked.
//
// In process because `global.mode` is a runtime override here; the HTTP
// halves of SCIM, `/admin-api` and `/account-api` are each one call
// (`ProtectedFields.as()`) away from what is held here.

'use strict';

delete process.env.CONFIG_FILE;

const realms = require('../common/realms');
const ldap = require('../ldap/ldap_server');
const roles = require('../common/roles');
const config = require('../common/config');
const adminRbac = require('../admin-ui/admin_rbac');
const errorCodes = require('../common/error_codes');
const audit = require('../common/audit');
const SecurityRoster = require('../common/security_roster');
const credentials = require('../common/credentials');
const ProtectedFields = require('../common/protected_fields');
const scim = require('../scim/scim');
const adminApi = require('../mgmt-api/admin_api');
const accountApi = require('../account-api/account_api');

const log = require('bunyan').createLogger({ name: 'protected_fields',
  level: process.env.LOG_LEVEL || 'info' });

async function withRealm(t, id, fn) {
  log.debug("Entering withRealm(). " + id);
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug("Leaving withRealm(). Not created.");
    return undefined;
  }
  try {
    const out = await realms.run(made.realm, function () {
      return fn(made.realm);
    });
    log.debug("Leaving withRealm().");
    return out;
  } finally {
    realms.remove(id);
  }
}

function plain(dn) {
  log.debug("Entering plain().");
  log.debug("Leaving plain().");
  return String(dn || '').trim().toLowerCase().replace(/,\s+/g, ',');
}

function personDn(uid) {
  log.debug("Entering personDn().");
  log.debug("Leaving personDn().");
  return 'uid=' + uid + ',' + ldap.usersDn();
}

function groupDn(cn) {
  log.debug("Entering groupDn().");
  log.debug("Leaving groupDn().");
  return 'cn=' + cn + ',' + ldap.groupsDn();
}

function person(t, uid) {
  log.debug("Entering person(). " + uid);
  const made = ldap.createUser(uid, { invent: false, origin: 'test',
                                      attributes: {
                                        cn: uid, givenName: 'Test', sn: uid,
                                        mail: uid + '@example.test' } });
  t.check(!!(made && made.ok !== false), 'created ' + uid,
          JSON.stringify(made));
  log.debug("Leaving person().");
  return personDn(uid);
}

// A group's attributes as a writer hands them over: its own, copied.
function groupAttributes(dn) {
  log.debug("Entering groupAttributes().");
  const held = ldap.entries.get(ldap.normalizeDn(dn));
  const out = {};
  Object.keys((held && held.attributes) || {}).forEach(function (name) {
    if (['createtimestamp', 'modifytimestamp', 'entryuuid', 'memberof',
         'stsmemberofrole'].indexOf(name) >= 0) {
      return;
    }
    out[name] = held.attributes[name].slice(0);
  });
  log.debug("Leaving groupAttributes().");
  return out;
}

function membersOf(dn) {
  log.debug("Entering membersOf().");
  const held = ldap.entries.get(ldap.normalizeDn(dn));
  log.debug("Leaving membersOf().");
  return ((held && held.attributes.member) || []).map(plain).sort();
}

function modify(boundDn, dn, changes) {
  log.debug("Entering modify(). " + dn);
  log.debug("Leaving modify().");
  return ldap.performOperation('modify', {
    dn: dn, boundDn: boundDn, channel: 'ldaps',
    changes: changes.map(function (one) {
      return { operation: one[0],
               modification: { type: one[1], values: one.slice(2) } };
    })
  });
}

function rename(boundDn, dn, newRdn) {
  log.debug("Entering rename(). " + dn);
  log.debug("Leaving rename().");
  return ldap.performOperation('modifyDN', {
    dn: dn, boundDn: boundDn, channel: 'ldaps', newRdn: newRdn,
    newSuperior: ''
  });
}

function add(boundDn, dn, attributes) {
  log.debug("Entering add(). " + dn);
  log.debug("Leaving add().");
  return ldap.performOperation('add', {
    dn: dn, boundDn: boundDn, channel: 'ldaps',
    attributes: Object.keys(attributes).map(function (type) {
      return { type: type, values: [].concat(attributes[type]) };
    })
  });
}

// An LDAP operation's answer, as text for a failure's detail.
function said(answer) {
  log.debug("Entering said().");
  log.debug("Leaving said().");
  return JSON.stringify(answer);
}

// The code on the newest audit row about an entry.
function lastCodeFor(target) {
  log.debug("Entering lastCodeFor().");
  const row = audit.list().filter(function (event) {
    return plain(event.target) === plain(target) && event.errorCode;
  })[0];
  log.debug("Leaving lastCodeFor().");
  return row ? row.errorCode : '';
}

// The application principal SCIM states for a caller, through its own
// method: `writePrincipal()` is the door's, so the test asks it.
function scimPrincipal(decision) {
  log.debug("Entering scimPrincipal().");
  const instance = new scim.Scim(scim.Scim.defaultDeps());
  log.debug("Leaving scimPrincipal().");
  return instance.writePrincipal({ scimAuth: decision });
}

function setApplicationRole(name, holds) {
  log.debug("Entering setApplicationRole(). " + name + " " + holds);
  const record = roles.read('ADMIN_WRITE') || {};
  const apps = (record.applications || []).filter(function (one) {
    return String(one).toLowerCase() !== name.toLowerCase();
  });
  if (holds) {
    apps.push(name);
  }
  // The record the console's add-member writes (`admin_actions.ts`):
  // `roles.write()` replaces the entry.
  const written = roles.write('ADMIN_WRITE', {
    description: record.description, users: (record.users || []).slice(),
    groups: (record.groups || []).slice(), applications: apps,
    permissions: record.permissions, application: record.application,
    displayName: record.displayName, memberTypes: record.memberTypes });
  log.debug("Leaving setApplicationRole().");
  return written;
}

function holdsAsApplication(name) {
  log.debug("Entering holdsAsApplication().");
  log.debug("Leaving holdsAsApplication().");
  return roles.rolesOf({ kind: 'application', name: name,
                         authenticated: true }).indexOf('ADMIN_WRITE') >= 0;
}

// ---------------------------------------------------------------------------
// A. THE LIST IS THE MODEL'S.
// ---------------------------------------------------------------------------
function sectionA(t) {
  log.debug("Entering sectionA().");
  t.log.info('=== A. the list is the model\'s ===');
  const group = ProtectedFields.namesOfObject('group');
  t.check(['cn', 'member', 'uniquemember', 'memberuid'].every(function (n) {
    return group.indexOf(n) >= 0;
  }) && group.indexOf('description') < 0,
  'A1. a group\'s name and its three member lists are protected, its ' +
  'description is not', JSON.stringify(group));
  const personNames = ProtectedFields.namesOfObject('person');
  t.check(['uid', 'cn', 'sn'].every(function (n) {
    return personNames.indexOf(n) >= 0;
  }) && personNames.indexOf('mail') < 0 &&
    personNames.indexOf('telephonenumber') < 0,
  'A2. a person\'s uid, cn and sn are protected, mail and a telephone ' +
  'number are not', JSON.stringify(personNames));
  const role = ProtectedFields.namesOfObject('role');
  t.check(['rolename', 'rolememberuser', 'rolemembergroup',
           'rolememberapplication'].every(function (n) {
    return role.indexOf(n) >= 0;
  }), 'A3. a role\'s name and its three member lists are protected',
  JSON.stringify(role));
  t.check(ProtectedFields.isProtected('uid=x,ou=users,dc=example,dc=com',
                                      'memberOf') &&
    ProtectedFields.isProtected('cn=g,ou=groups,dc=example,dc=com',
                                'stsMemberOfRole'),
  'A4. the back-links are protected on every entry');
  t.check(ProtectedFields.isProtected('cn=a\\,b,ou=groups,dc=example,dc=com',
                                      'member'),
  'A5. a name holding an escaped comma is filed under its real container');
  const dn = 'cn=g,ou=groups,dc=example,dc=com';
  t.check(ProtectedFields.changed(dn,
    { member: ['uid=a,ou=users,dc=x', 'uid=b,ou=users,dc=x'] },
    { member: ['UID=B, ou=users,dc=x', 'uid=a,ou=users,dc=x'],
      description: ['new'] }).length === 0,
  'A6. the same members in another order, case and spacing, beside a new ' +
  'description, change no protected field');
  t.check(JSON.stringify(ProtectedFields.changed(dn,
    { member: ['uid=a,ou=users,dc=x'] },
    { member: ['uid=a,ou=users,dc=x', 'uid=b,ou=users,dc=x'] })) ===
    '["member"]',
  'A7. a member added is a change to member');
  t.check(ProtectedFields.refusal(dn, { member: ['a'] }, { member: ['b'] }) ===
          null, 'A8. a write with no principal is the service\'s own');
  log.debug("Leaving sectionA().");
}

// ---------------------------------------------------------------------------
// B–E, per mode.
// ---------------------------------------------------------------------------
async function sectionsIn(t, mode) {
  log.debug("Entering sectionsIn(). " + mode);
  await withRealm(t, 'pf-' + mode, async function (realm) {
    const realmId = typeof realm === 'string' ? realm : realm.id;
    const adm = person(t, 'pf-adm-' + mode);
    const joe = person(t, 'pf-joe-' + mode);
    const sue = person(t, 'pf-sue-' + mode);
    const granted = adminRbac.grant('pf-adm-' + mode, 'write',
                                    { via: 'test', actor: 'test',
                                      realm: realmId });
    t.check(!!granted && granted.ok !== false &&
            adminRbac.rolesOf('pf-adm-' + mode, realmId).write === true,
            'B0. (' + mode + ') the control holds Admin Write',
            JSON.stringify(granted));
    const created = ldap.createGroup('pf-team-' + mode, { members: [joe] });
    t.check(!!created && created.ok !== false, 'B0. (' + mode + ') the ' +
            'group was created', JSON.stringify(created));
    const team = groupDn('pf-team-' + mode);

    t.log.info('=== B. (' + mode + ') the LDAP door ===');
    const anonymous = await modify('', team, [['add', 'member', sue]]);
    const anonymousCode = lastCodeFor(team);
    t.check(anonymous.ok === false &&
            membersOf(team).indexOf(plain(sue)) < 0,
            'B1. (' + mode + ') an anonymous connection may not add a member',
            said(anonymous));
    const byJoe = await modify(joe, team, [['add', 'member', sue]]);
    const joeCode = lastCodeFor(team);
    t.check(byJoe.ok === false && membersOf(team).indexOf(plain(sue)) < 0,
            'B2. (' + mode + ') nor a bind as somebody without Admin Write',
            said(byJoe));
    if (mode === 'development') {
      t.check(anonymousCode === 'STS-LDAP-0309' &&
              joeCode === 'STS-LDAP-0309',
              'B3. (development) each is the protected field\'s refusal, ' +
              'STS-LDAP-0309', anonymousCode + ' ' + joeCode);
      const described = await modify('', team,
        [['replace', 'description', 'anybody may write this']]);
      t.check(described.ok !== false,
              'B4. (development) an ordinary attribute stays open to an ' +
              'anonymous connection', said(described));
      const same = await modify('', team,
        [['replace', 'member', joe.toUpperCase()]]);
      t.check(same.ok !== false,
              'B5. (development) replacing the members with the ones the ' +
              'group already lists, in another case, is not refused',
              said(same));
      const made = await add('', groupDn('pf-new-' + mode),
        { objectClass: ['top', 'groupOfNames'], cn: 'pf-new-' + mode,
          member: [joe] });
      t.check(made.ok !== false,
              'B6. (development) an add is a create, and stays open',
              said(made));
      const renamed = await rename('', team, 'cn=pf-renamed-' + mode);
      t.check(renamed.ok === false &&
              lastCodeFor(team) === 'STS-LDAP-0309' &&
              !!ldap.entries.get(ldap.normalizeDn(team)),
              'B7. (development) an anonymous rename of a group is a change ' +
              'to its cn, and refused', said(renamed));
    }
    const byAdm = await modify(adm, team, [['add', 'member', sue]]);
    t.check(byAdm.ok !== false && membersOf(team).indexOf(plain(sue)) >= 0,
            'B8. (' + mode + ') an administrator\'s bind adds the member',
            said(byAdm));

    t.log.info('=== C. (' + mode + ') SCIM\'s principal ===');
    const app = 'pf-prov-' + mode;
    const outside = scimPrincipal({ ok: true, principal: app,
                                    isClient: true });
    const nobody = scimPrincipal({ ok: true, anonymous: true });
    const tryWrite = function (principal, attributes) {
      return ProtectedFields.as(principal, function () {
        return ldap.writeGroupEntry(team, attributes, 'scim');
      });
    };
    const withoutSue = groupAttributes(team);
    withoutSue.member = withoutSue.member.filter(function (one) {
      return plain(one) !== plain(sue);
    });
    const anon = tryWrite(nobody, withoutSue);
    t.check(anon.ok === false && anon.reason === 'protected-field' &&
            errorCodes.codeOf(anon) === 'STS-LDAP-0308' &&
            membersOf(team).indexOf(plain(sue)) >= 0,
            'C1. (' + mode + ') an unauthenticated SCIM caller may not take ' +
            'a member out (STS-LDAP-0308)', JSON.stringify(anon));
    const notMember = tryWrite(outside, withoutSue);
    t.check(notMember.ok === false && notMember.reason === 'protected-field',
            'C2. (' + mode + ') nor an application outside ADMIN_WRITE',
            JSON.stringify(notMember));
    const ordinary = groupAttributes(team);
    ordinary.description = ['provisioned'];
    const plainEdit = tryWrite(nobody, ordinary);
    t.check(plainEdit.ok === true,
            'C3. (' + mode + ') an ordinary field stays open to it',
            JSON.stringify(plainEdit));
    const fresh = ProtectedFields.as(nobody, function () {
      return ldap.writeGroupEntry(groupDn('pf-scim-new-' + mode),
        { objectClass: ['top', 'groupOfNames'], cn: ['pf-scim-new-' + mode],
          member: [joe] }, 'scim');
    });
    t.check(fresh.ok === true && fresh.created === true,
            'C4. (' + mode + ') and so does a create with members',
            JSON.stringify(fresh));
    const set = setApplicationRole(app, true);
    t.check(set.ok !== false && holdsAsApplication(app),
            'C5. (' + mode + ') the application is made a member of ' +
            'ADMIN_WRITE', JSON.stringify(set));
    const member = tryWrite(outside, withoutSue);
    t.check(member.ok === true && membersOf(team).indexOf(plain(sue)) < 0,
            'C6. (' + mode + ') a member of ADMIN_WRITE takes the member ' +
            'out', JSON.stringify(member));
    setApplicationRole(app, false);

    t.log.info('=== D. (' + mode + ') the management API\'s principal ===');
    const api = new adminApi.AdminApi(adminApi.AdminApi.defaultDeps());
    const asked = function (scopes) {
      return api.writePrincipalFor({ locals: { apiCaller: {
        name: 'pf-adm-' + mode, realm: realmId, scopes: scopes } } },
        { sub: 'pf-adm-' + mode }, realmId);
    };
    t.check(!ProtectedFields.holds(asked(['owner:write'])) &&
            !ProtectedFields.holds(asked(['admin:security'])) &&
            !ProtectedFields.holds(asked([])),
            'D1. (' + mode + ') an owner\'s token, a Security ' +
            'Administrator\'s and a token with no admin:write hold nothing, ' +
            'even for an administrator');
    const ownerWrite = tryWrite(asked(['owner:write']), groupAttributes(team)
      .member ? Object.assign(groupAttributes(team),
                              { member: [joe, sue] }) : {});
    t.check(ownerWrite.ok === false && ownerWrite.reason === 'protected-field',
            'D2. (' + mode + ') and an owner\'s token is refused a member',
            JSON.stringify(ownerWrite));

    // D3–D7. THE SECURITY ADMINISTRATOR'S ONE GRANT (rcbj, 2026-12-19, on
    // #2978): admin:security whose subject holds SECURITY_ADMIN may add and
    // remove SECURITY_ADMIN's own members, and nothing else protected.
    const sec = 'pf-sec-' + mode;
    person(t, sec);
    const secGranted = adminRbac.grant(sec, 'security',
                                       { via: 'test', actor: 'test',
                                         realm: realmId });
    t.check(!!secGranted && secGranted.ok !== false,
            'D3. (' + mode + ') the Security Administrator holds the role',
            JSON.stringify(secGranted));
    const securityToken = function (scopes, subject) {
      return api.writePrincipalFor({ locals: { apiCaller: {
        name: subject, realm: realmId, scopes: scopes } } },
        { sub: subject }, realmId);
    };
    const roleMembers = function (name, kind, member, holds) {
      const record = roles.read(name) || {};
      const list = (record[kind] || []).filter(function (one) {
        return String(one).toLowerCase() !== member.toLowerCase();
      });
      if (holds) {
        list.push(member);
      }
      const next = { description: record.description,
        users: (record.users || []).slice(),
        groups: (record.groups || []).slice(),
        applications: (record.applications || []).slice(),
        permissions: record.permissions, application: record.application,
        displayName: record.displayName, memberTypes: record.memberTypes };
      next[kind] = list;
      return roles.write(name, next);
    };
    // SECURITY_ADMIN is a console role: its PEOPLE are the roster's
    // (`roles.write()` refuses a person), so its entry's members a Security
    // Administrator changes here are applications.
    const inRole = function (name, member) {
      return ((roles.read(name) || {}).applications || []).some(
        function (one) {
          return String(one).toLowerCase() === member.toLowerCase();
        });
    };
    const secApp = 'pf-secapp-' + mode;
    const asSec = securityToken(['admin:security'], sec);
    const secAdd = ProtectedFields.as(asSec, function () {
      return roleMembers('SECURITY_ADMIN', 'applications', secApp, true);
    });
    t.check(!!secAdd && secAdd.ok !== false &&
            inRole('SECURITY_ADMIN', secApp),
            'D4. (' + mode + ') admin:security adds a member to ' +
            'SECURITY_ADMIN', JSON.stringify(secAdd));
    const secRemove = ProtectedFields.as(asSec, function () {
      return roleMembers('SECURITY_ADMIN', 'applications', secApp, false);
    });
    t.check(!!secRemove && secRemove.ok !== false &&
            !inRole('SECURITY_ADMIN', secApp),
            'D5. (' + mode + ') and takes one out', JSON.stringify(secRemove));
    const secOther = ProtectedFields.as(asSec, function () {
      return roleMembers('ADMIN_WRITE', 'applications', secApp, true);
    });
    const secGroup = tryWrite(asSec, Object.assign(groupAttributes(team),
      { member: membersOf(team).concat([plain(joe)]) }));
    t.check(!!secOther && secOther.ok === false &&
            secOther.reason === 'protected-field' &&
            errorCodes.codeOf(secOther) === 'STS-LDAP-0308' &&
            !inRole('ADMIN_WRITE', secApp) &&
            secGroup.ok === false && secGroup.reason === 'protected-field',
            'D6. (' + mode + ') admin:security is refused any other role ' +
            'and any group', JSON.stringify([secOther, secGroup]));
    const ownerSec = ProtectedFields.as(securityToken(['owner:write'], sec),
      function () {
        return roleMembers('SECURITY_ADMIN', 'applications', secApp, true);
      });
    const notSec = ProtectedFields.as(securityToken(['admin:security'],
                                                    'pf-adm-' + mode),
      function () {
        return roleMembers('SECURITY_ADMIN', 'applications', secApp, true);
      });
    t.check(!!ownerSec && ownerSec.ok === false &&
            ownerSec.reason === 'protected-field' &&
            !!notSec && notSec.ok === false &&
            notSec.reason === 'protected-field' &&
            !inRole('SECURITY_ADMIN', secApp),
            'D7. (' + mode + ') an owner\'s token is refused ' +
            'SECURITY_ADMIN\'s members, and so is admin:security whose ' +
            'subject does not hold SECURITY_ADMIN',
            JSON.stringify([ownerSec, notSec]));
    // D8. SECURITY_ADMIN's PEOPLE are the roster's Security Administrator
    // group: a grant there is the other half of its members, and the Admin
    // Write group is another group.
    const grantAs = function (principal, roleId) {
      return ProtectedFields.as(principal, function () {
        return adminRbac.grant('pf-joe-' + mode, roleId,
                               { via: 'api', actor: sec, realm: realmId });
      });
    };
    const secGrant = grantAs(asSec, 'security');
    const writeGrant = grantAs(asSec, 'write');
    t.check(!!secGrant && secGrant.ok === true &&
            adminRbac.rolesOf('pf-joe-' + mode, realmId).security === true &&
            !!writeGrant && writeGrant.ok === false &&
            writeGrant.reason === 'protected-field' &&
            adminRbac.rolesOf('pf-joe-' + mode, realmId).write !== true,
            'D8. (' + mode + ') admin:security grants a person the ' +
            'Security Administrator\'s role on the roster, and is refused ' +
            'the Admin Write group', JSON.stringify([secGrant, writeGrant]));
    const secRevoke = await ProtectedFields.as(asSec, function () {
      return adminRbac.revokeOnce('pf-joe-' + mode, 'security',
                                  { via: 'api', actor: sec, realm: realmId });
    });
    const ownerGrant = grantAs(securityToken(['owner:write'], sec),
                               'security');
    t.check(!!secRevoke && secRevoke.ok === true &&
            !!ownerGrant && ownerGrant.ok === false &&
            ownerGrant.reason === 'protected-field' &&
            adminRbac.rolesOf('pf-joe-' + mode, realmId).security !== true,
            'D9. (' + mode + ') admin:security revokes it, and an ' +
            'owner\'s token may not grant it', JSON.stringify([ownerGrant,
                                                         secRevoke]));

    // D10–D15. AN OWNER'S MEMBERS OF A ROLE THEY OWN (rcbj, 2026-12-19,
    // after #2978): `owner:write` may add and remove the members of a role
    // its subject owns and that is open to its owners; SECURITY_ADMIN stays
    // Admin Write's for everyone, an owner of it included; ownership is
    // asked at the write.
    const own = 'pf-own-' + mode;
    person(t, own);
    const owned = 'pf-owned-' + mode;
    const ownedMade = roles.write(owned, { description: 'owned',
      users: [], groups: [], applications: [], permissions: [] });
    const ownerAdded = roles.addOwner(owned, own);
    const secOwnerAdded = roles.addOwner('SECURITY_ADMIN', own);
    t.check(!!ownedMade && ownedMade.ok !== false && ownerAdded.ok === true &&
            secOwnerAdded.ok === true,
            'D10. (' + mode + ') a person owns an ordinary role and ' +
            'SECURITY_ADMIN', JSON.stringify([ownedMade, ownerAdded,
                                              secOwnerAdded]));
    const ownerToken = function (subject) {
      return api.writePrincipalFor({ locals: { apiCaller: {
        kind: 'person', name: subject, realm: realmId,
        scopes: ['owner:read', 'owner:write'] } } },
        { sub: subject }, realmId);
    };
    const holdsUser = function (name, user) {
      return ((roles.read(name) || {}).users || []).some(function (one) {
        return String(one).toLowerCase() === user.toLowerCase();
      });
    };
    const joeName = 'pf-joe-' + mode;
    const ownAdd = ProtectedFields.as(ownerToken(own), function () {
      return roleMembers(owned, 'users', joeName, true);
    });
    const afterAdd = holdsUser(owned, joeName);
    const ownRemove = ProtectedFields.as(ownerToken(own), function () {
      return roleMembers(owned, 'users', joeName, false);
    });
    t.check(!!ownAdd && ownAdd.ok !== false && afterAdd &&
            !!ownRemove && ownRemove.ok !== false &&
            !holdsUser(owned, joeName),
            'D11. (' + mode + ') the owner adds a member to the role they ' +
            'own, and takes it out', JSON.stringify([ownAdd, ownRemove]));
    const ownSec = ProtectedFields.as(ownerToken(own), function () {
      return roleMembers('SECURITY_ADMIN', 'applications', secApp, true);
    });
    t.check(!!ownSec && ownSec.ok === false &&
            ownSec.reason === 'protected-field' &&
            !inRole('SECURITY_ADMIN', secApp),
            'D12. (' + mode + ') an owner of SECURITY_ADMIN is refused its ' +
            'members', JSON.stringify(ownSec));
    const stranger = ProtectedFields.as(ownerToken('pf-sue-' + mode),
      function () {
        return roleMembers(owned, 'users', joeName, true);
      });
    t.check(!!stranger && stranger.ok === false &&
            stranger.reason === 'protected-field' &&
            !holdsUser(owned, joeName),
            'D13. (' + mode + ') a person who does not own the role is ' +
            'refused its members', JSON.stringify(stranger));
    const marked = roles.setOwnerProtected(owned, true);
    const ownMarked = ProtectedFields.as(ownerToken(own), function () {
      return roleMembers(owned, 'users', joeName, true);
    });
    roles.setOwnerProtected(owned, false);
    t.check(!!marked && marked.ok !== false && !!ownMarked &&
            ownMarked.ok === false &&
            ownMarked.reason === 'protected-field' &&
            !holdsUser(owned, joeName),
            'D14. (' + mode + ') a role an administrator closed to its ' +
            'owners refuses its owner', JSON.stringify([marked, ownMarked]));
    // An owner taken off while the request waits: the principal was made,
    // and the request admitted, while they owned it; the write is asked
    // after the owner is gone.
    const waiting = ownerToken(own);
    const ownerDn = (roles.ownersOf(roles.read(owned)) || [])[0];
    const ownerRemoved = roles.removeOwner(owned,
                                           ownerDn ? ownerDn.dn : '');
    const ownGone = ProtectedFields.as(waiting, function () {
      return roleMembers(owned, 'users', joeName, true);
    });
    t.check(ownerRemoved.ok === true && !!ownGone && ownGone.ok === false &&
            ownGone.reason === 'protected-field' &&
            !holdsUser(owned, joeName),
            'D15. (' + mode + ') an owner taken off before the write is ' +
            'refused it', JSON.stringify([ownerRemoved, ownGone]));
    roles.removeOwner('SECURITY_ADMIN', ownerDn ? ownerDn.dn : '');
    roles.remove(owned);

    // D16–D17. AND A GROUP THEY OWN (rcbj, 2026-12-19): an owner changes
    // its members; the Security Administrator's roster group stays closed
    // to its owners.
    const teamOwner = ldap.addGroupOwner(team, own, { actor: 'test' });
    const withSue = Object.assign(groupAttributes(team),
      { member: membersOf(team).filter(function (one) {
        return one !== plain(sue);
      }).concat([plain(sue)]) });
    const ownGroup = tryWrite(ownerToken(own), withSue);
    const strangerGroup = tryWrite(ownerToken('pf-sue-' + mode),
      Object.assign(groupAttributes(team), { member: membersOf(team)
        .filter(function (one) {
          return one !== plain(sue);
        }) }));
    t.check(!!teamOwner && teamOwner.ok !== false &&
            ownGroup.ok !== false &&
            membersOf(team).indexOf(plain(sue)) >= 0 &&
            strangerGroup.ok === false &&
            strangerGroup.reason === 'protected-field' &&
            membersOf(team).indexOf(plain(sue)) >= 0,
            'D16. (' + mode + ') the owner of a group changes its members, ' +
            'and somebody who does not own it is refused',
            JSON.stringify([teamOwner, ownGroup, strangerGroup]));
    // Back as section F expects it: sue is not a member.
    ProtectedFields.asDirectory(function () {
      return ldap.writeGroupEntry(team, Object.assign(groupAttributes(team),
        { member: membersOf(team).filter(function (one) {
          return one !== plain(sue);
        }) }), 'test');
    });
    // The roster's group in this realm's tree, made by the service if the
    // grant above did not make it here.
    const rosterDn = groupDn(adminRbac.rosterFor('security').cn);
    if (!ldap.entries.get(ldap.normalizeDn(rosterDn))) {
      ldap.writeGroupEntry(rosterDn, { objectClass: ['top', 'groupOfNames'],
        cn: adminRbac.rosterFor('security').cn, member: [plain(sue)] },
                           'test');
    }
    const secRoster = { dn: rosterDn };
    const rosterOwner = ldap.addGroupOwner(rosterDn, own, { actor: 'test' });
    const rosterWrite = ProtectedFields.as(ownerToken(own), function () {
      return ldap.writeGroupEntry(rosterDn, Object.assign(
        groupAttributes(rosterDn),
        { member: membersOf(rosterDn).concat([plain(joe)]) }), 'scim');
    });
    t.check(!!rosterOwner && rosterOwner.ok !== false && !!rosterWrite &&
            rosterWrite.ok === false &&
            rosterWrite.reason === 'protected-field',
            'D17. (' + mode + ') an owner of the Security Administrator ' +
            'group is refused its members',
            JSON.stringify([secRoster, rosterOwner, rosterWrite]));

    // D18–D20. WHO ADDS A SECURITY ADMINISTRATOR (rcbj, 2026-12-19: "the
    // security administrator should be able to add other security
    // administrators"). The roster's group is the source of a person's
    // SECURITY_ADMIN; D8 is the add by a Security Administrator who holds
    // no Admin Write, D9 the removal, unchanged.
    const other = 'pf-sec2-' + mode;
    person(t, other);
    // A person of its own, so no roster state below repeats one this
    // removal claimed (the claim lives a short while, `security_roster.ts`).
    const fourth = 'pf-sec4-' + mode;
    person(t, fourth);
    const addedFourth = ProtectedFields.as(asSec, function () {
      return adminRbac.grant(fourth, 'security',
                             { via: 'api', actor: sec, realm: realmId });
    });
    const fourthHolds = adminRbac.rolesOf(fourth, realmId).security === true;
    const removedFourth = await ProtectedFields.as(asSec, function () {
      return adminRbac.revokeOnce(fourth, 'security',
                                  { via: 'api', actor: sec, realm: realmId });
    });
    const grantRow = audit.list().filter(function (event) {
      return event.action === 'admin.role.change' &&
        String(event.actor || '') === sec &&
        JSON.stringify([event.summary, event.detail]).indexOf(fourth) >= 0;
    });
    t.check(!!addedFourth && addedFourth.ok === true && fourthHolds &&
            !!removedFourth && removedFourth.ok === true &&
            adminRbac.rolesOf(fourth, realmId).security !== true &&
            grantRow.length >= 2,
            'D18. (' + mode + ') a Security Administrator without Admin ' +
            'Write adds another and removes one, each audited as who ' +
            'changed whom', JSON.stringify([addedFourth, removedFourth,
                                             grantRow.length]));
    // Another realm, whose own Security Administrator is somebody else.
    const ELSEWHERE = 'pf-elsewhere-' + mode;
    const apart = realms.create({ id: ELSEWHERE, name: ELSEWHERE });
    const theirs = realms.run(apart.realm, function () {
      ldap.createUser('pf-theirs', { invent: false, origin: 'test',
        attributes: { cn: 'pf-theirs', givenName: 'Test', sn: 'pf-theirs',
                      mail: 'pf-theirs@example.test' } });
      return adminRbac.grant('pf-theirs', 'security', { via: 'test',
        actor: 'test', realm: ELSEWHERE });
    });
    t.check(apart.ok && !!theirs && theirs.ok === true, 'D19. precondition: (' +
            mode + ') another realm with a Security Administrator of its own',
            JSON.stringify([apart.errors, theirs]));
    const elsewhere = api.writePrincipalFor({ locals: { apiCaller: {
      name: sec, realm: ELSEWHERE, scopes: ['admin:security'] } } },
      { sub: sec }, ELSEWHERE);
    const fromElsewhere = ProtectedFields.as(elsewhere, function () {
      return adminRbac.grant(other, 'security',
                             { via: 'api', actor: sec, realm: realmId });
    });
    t.check(!!fromElsewhere && fromElsewhere.ok === false &&
            fromElsewhere.reason === 'protected-field' &&
            adminRbac.rolesOf(other, realmId).security !== true,
            'D19. (' + mode + ') a token of another realm adds nobody to ' +
            'this realm\'s Security Administrators',
            JSON.stringify(fromElsewhere));
    realms.remove(ELSEWHERE);
    const ownerOfRoster = grantAs(ownerToken(own), 'security');
    t.check(!!ownerOfRoster && ownerOfRoster.ok === false &&
            ownerOfRoster.reason === 'protected-field' &&
            adminRbac.rolesOf('pf-joe-' + mode, realmId).security !== true,
            'D20. (' + mode + ') an owner of the roster group who is not a ' +
            'Security Administrator adds nobody to it',
            JSON.stringify(ownerOfRoster));

    // D21–D24. THE LAST SECURITY ADMINISTRATOR (rcbj, 2026-12-19): never
    // removed, by anybody, and two removals of the last two from one roster
    // cannot both pass, here or across nodes.
    const holders = function () {
      return (adminRbac.rosterFor('security', realmId).members || [])
        .filter(function (one) {
          return one.present;
        }).length;
    };
    const lastBySec = await ProtectedFields.as(asSec, function () {
      return adminRbac.revokeOnce(sec, 'security',
                                  { via: 'api', actor: sec, realm: realmId });
    });
    const lastByService = adminRbac.revoke(sec, 'security',
      { via: 'test', actor: 'test', realm: realmId });
    t.check(holders() === 1 && lastBySec.ok === false &&
            errorCodes.codeOf(lastBySec) === 'STS-ADMIN-1135' &&
            lastByService.ok === false &&
            errorCodes.codeOf(lastByService) === 'STS-ADMIN-1135' &&
            adminRbac.rolesOf(sec, realmId).security === true,
            'D21. (' + mode + ') the realm\'s last Security Administrator ' +
            'is not removed, by a Security Administrator or by anybody, ' +
            'STS-ADMIN-1135', JSON.stringify([lastBySec, lastByService]));
    const again = ProtectedFields.as(asSec, function () {
      return adminRbac.grant(other, 'security',
                             { via: 'api', actor: sec, realm: realmId });
    });
    const asOther = securityToken(['admin:security'], other);
    const both = await Promise.all([
      ProtectedFields.as(asSec, function () {
        return adminRbac.revokeOnce(other, 'security',
          { via: 'api', actor: sec, realm: realmId });
      }),
      ProtectedFields.as(asOther, function () {
        return adminRbac.revokeOnce(sec, 'security',
          { via: 'api', actor: other, realm: realmId });
      })
    ]);
    const won = both.filter(function (one) {
      return one.ok === true;
    });
    const lost = both.filter(function (one) {
      return one.ok === false;
    });
    t.check(again.ok === true && won.length === 1 && lost.length === 1 &&
            ['STS-ADMIN-1135', 'STS-ADMIN-1136']
              .indexOf(errorCodes.codeOf(lost[0])) >= 0 &&
            holders() === 1,
            'D22. (' + mode + ') two removals of the last two at once: ' +
            'exactly one is made, and one Security Administrator is left',
            JSON.stringify(both));
    // Whoever is left, and two more Security Administrators, for D23: a
    // roster D22's claim did not see.
    const left = adminRbac.rolesOf(sec, realmId).security === true
      ? sec : other;
    const leftToken = left === sec ? asSec : asOther;
    const removedName = left === sec ? other : sec;
    const third = 'pf-sec3-' + mode;
    person(t, third);
    [removedName, third].forEach(function (one) {
      ProtectedFields.as(leftToken, function () {
        return adminRbac.grant(one, 'security',
                               { via: 'api', actor: left, realm: realmId });
      });
    });
    const byOwner = await ProtectedFields.as(ownerToken(own), function () {
      return adminRbac.revokeOnce(removedName, 'security',
        { via: 'api', actor: own, realm: realmId });
    });
    t.check(holders() === 3 && byOwner.ok === false &&
            byOwner.reason === 'protected-field' &&
            adminRbac.rolesOf(removedName, realmId).security === true,
            'D23. (' + mode + ') an owner of the roster group who is not a ' +
            'Security Administrator removes nobody from it',
            JSON.stringify(byOwner));
    const lastRow = audit.list().filter(function (event) {
      return event.action === 'admin.role.change' &&
        String(event.actor || '') === (won[0] && both[0] === won[0]
          ? sec : other) &&
        String(event.summary || '').indexOf('stripped') >= 0;
    });
    t.check(lastRow.length >= 1,
            'D24. (' + mode + ') the removal that was made is audited, ' +
            'naming who removed whom', JSON.stringify(lastRow[0] || null));

    // D25–D28. THE SAME RULE OVER THE SOCKET (#3072): an LDAP modify of the
    // roster group takes the roster's claim, and one that would leave
    // nobody present, or a delete of the group or of its last person, is
    // constraintViolation, STS-ADMIN-1135. The bind holds Admin Write (the
    // protected field) and the Security Administrator's role (#645).
    adminRbac.grant('pf-adm-' + mode, 'security',
                    { via: 'test', actor: 'test', realm: realmId });
    const thirdDn = personDn(third);
    const byLdap = await modify(adm, rosterDn,
                                [['delete', 'member', thirdDn]]);
    t.check(byLdap.ok !== false &&
            membersOf(rosterDn).indexOf(plain(thirdDn)) < 0 &&
            holders() === 3,
            'D25. (' + mode + ') an LDAP modify takes one Security ' +
            'Administrator off, through the roster\'s claim', said(byLdap));
    const emptied = await modify(adm, rosterDn,
                                 [['replace', 'member', team]]);
    t.check(emptied.ok === false &&
            lastCodeFor(rosterDn) === 'STS-ADMIN-1135' &&
            /constraint/i.test(JSON.stringify(emptied)) &&
            holders() === 3,
            'D26. (' + mode + ') an LDAP modify leaving no Security ' +
            'Administrator is constraintViolation, STS-ADMIN-1135',
            said(emptied));
    const dropped = await ldap.performOperation('del', {
      dn: rosterDn, boundDn: adm, channel: 'ldaps' });
    t.check(dropped.ok === false && holders() === 3 &&
            !!ldap.entries.get(ldap.normalizeDn(rosterDn)),
            'D27. (' + mode + ') an LDAP delete of the roster group is ' +
            'refused, and it stays', said(dropped));
    // Down to one, then the person delete: by the directory's own delete
    // (what SCIM's and LDAP's person deletes reach) it is refused too.
    for (const one of [removedName, 'pf-adm-' + mode]) {
      await adminRbac.revokeOnce(one, 'security', { via: 'test',
                                                    actor: 'test',
                                                    realm: realmId });
    }
    const onlyOne = (adminRbac.rosterFor('security', realmId).members || [])
      .filter(function (one) {
        return one.present;
      });
    const lastPerson = onlyOne.length === 1
      ? ldap.deletePerson(onlyOne[0].dn) : null;
    const lastByLdap = onlyOne.length === 1
      ? await ldap.performOperation('del', {
        dn: onlyOne[0].dn, boundDn: adm, channel: 'ldaps' }) : null;
    t.check(!!lastPerson && lastPerson.ok === false &&
            errorCodes.codeOf(lastPerson) === 'STS-ADMIN-1135' &&
            !!lastByLdap && lastByLdap.ok === false && holders() === 1,
            'D28. (' + mode + ') the last Security Administrator\'s own ' +
            'entry is not deleted, by the directory or over LDAP',
            JSON.stringify([lastPerson, said(lastByLdap)]));

    // D29–D30. AND THE LAST ONE CLOSING THEIR OWN ACCOUNT (#3345): refused
    // as a removal is, and with a second holder who can sign in the
    // roster's claim is asked for first. A disabled holder does not count.
    const lastName = onlyOne.length === 1 ? onlyOne[0].username : '';
    const closing = ldap.securityRosterClosingRefusal(lastName);
    t.check(!!closing && errorCodes.codeOf(closing) === 'STS-ADMIN-1135' &&
            ldap.securityRosterClosingRefusal('pf-joe-' + mode) === null,
            'D29. (' + mode + ') the last Security Administrator does not ' +
            'close their own account, and nobody else is asked',
            JSON.stringify([lastName, closing]));
    adminRbac.grant(removedName, 'security',
                    { via: 'test', actor: 'test', realm: realmId });
    const beside = ldap.securityRosterClosingRefusal(lastName);
    credentials.setAccountDisabled(removedName, true);
    const besideDisabled = ldap.securityRosterClosingRefusal(lastName);
    credentials.setAccountDisabled(removedName, false);
    t.check(!!beside && beside.reason === 'security-roster-claim' &&
            !!beside.claimKey &&
            SecurityRoster.withClaim(beside.claimKey, function () {
              return ldap.securityRosterClosingRefusal(lastName);
            }) === null && !!besideDisabled &&
            errorCodes.codeOf(besideDisabled) === 'STS-ADMIN-1135',
            'D30. (' + mode + ') beside another holder the claim is asked ' +
            'for, and a disabled one is not somebody who is left',
            JSON.stringify([beside, besideDisabled]));

    t.log.info('=== E. (' + mode + ') the account API\'s principal ===');
    const account = new accountApi.AccountApi(
      accountApi.AccountApi.defaultDeps());
    const asJoe = account.writePrincipalFor({ username: 'pf-joe-' + mode,
                                              realm: realmId });
    const asAdm = account.writePrincipalFor({ username: 'pf-adm-' + mode,
                                              realm: realmId });
    const joeAttributes = ldap.readPerson(joe).attributes;
    const renamedJoe = Object.assign({}, joeAttributes, { cn: ['Joseph'] });
    const joeWrote = ProtectedFields.as(asJoe, function () {
      return ldap.writePerson(joe, renamedJoe, {});
    });
    t.check(joeWrote.ok === false && joeWrote.reason === 'protected-field',
            'E1. (' + mode + ') a person may not change their own cn',
            JSON.stringify(joeWrote));
    const admAttributes = Object.assign({}, ldap.readPerson(adm).attributes,
                                        { cn: ['The Administrator'] });
    const admWrote = ProtectedFields.as(asAdm, function () {
      return ldap.writePerson(adm, admAttributes, {});
    });
    t.check(admWrote.ok === true,
            'E2. (' + mode + ') an administrator may change their own',
            JSON.stringify(admWrote));
    const titled = Object.assign({}, ldap.readPerson(joe).attributes,
                                 { title: ['Engineer'] });
    const titleWrote = ProtectedFields.as(asJoe, function () {
      return ldap.writePerson(joe, titled, {});
    });
    t.check(titleWrote.ok === true,
            'E3. (' + mode + ') and a person changes an ordinary field of ' +
            'their own', JSON.stringify(titleWrote));

    await sectionF(t, mode, team, joe, sue, app, outside);
    sectionG(t, mode, team, nobody);
  });
  log.debug("Leaving sectionsIn().");
}

// ---------------------------------------------------------------------------
// F. A ROLE REVOKED MID-REQUEST.
// ---------------------------------------------------------------------------
async function sectionF(t, mode, team, joe, sue, app, principal) {
  log.debug("Entering sectionF(). " + mode);
  t.log.info('=== F. (' + mode + ') a role revoked mid-request ===');
  setApplicationRole(app, true);
  let release = null;
  const gate = new Promise(function (resolve) {
    release = resolve;
  });
  const request = ProtectedFields.as(principal, async function () {
    // The request has been admitted, and waits, as a SCIM request waits
    // on its store or its authentication's round trip.
    await gate;
    const attributes = groupAttributes(team);
    attributes.member = [joe, sue];
    return ldap.writeGroupEntry(team, attributes, 'scim');
  });
  setApplicationRole(app, false);
  release();
  const answer = await request;
  t.check(answer.ok === false && answer.reason === 'protected-field' &&
          membersOf(team).indexOf(plain(sue)) < 0,
          'F1. (' + mode + ') the application held ADMIN_WRITE when the ' +
          'request started and not when it wrote: refused',
          JSON.stringify(answer));
  // Twenty requests around one revoke: each is answered by the role as it
  // stood when that request wrote, never by when it started.
  setApplicationRole(app, true);
  const outcomes = [];
  const writers = [];
  for (let i = 0; i < 20; i += 1) {
    writers.push(ProtectedFields.as(principal, async function () {
      await Promise.resolve();
      for (let spin = 0; spin < i; spin += 1) {
        await Promise.resolve();
      }
      const held = holdsAsApplication(app);
      const attributes = groupAttributes(team);
      attributes.member = i % 2 ? [joe] : [joe, sue];
      const wrote = ldap.writeGroupEntry(team, attributes, 'scim');
      outcomes.push({ held: held, ok: wrote.ok === true,
                      changed: wrote.ok !== true &&
                               wrote.reason === 'protected-field' });
    }));
  }
  const revoker = (async function () {
    for (let spin = 0; spin < 10; spin += 1) {
      await Promise.resolve();
    }
    setApplicationRole(app, false);
  })();
  await Promise.all(writers.concat([revoker]));
  const wrong = outcomes.filter(function (one) {
    // A write made while the role was held succeeds; one made after it was
    // taken away is refused, unless it changed nothing.
    return one.held ? !one.ok : (one.ok && one.changed);
  });
  t.check(outcomes.length === 20 && wrong.length === 0 &&
          outcomes.some(function (one) {
            return one.held;
          }) && outcomes.some(function (one) {
            return !one.held;
          }),
          'F2. (' + mode + ') twenty writes around one revoke are each ' +
          'answered by the role when they wrote',
          JSON.stringify(outcomes));
  log.debug("Leaving sectionF().");
}

// ---------------------------------------------------------------------------
// G. A CONSEQUENCE IS THE DIRECTORY'S OWN WRITE.
// ---------------------------------------------------------------------------
function sectionG(t, mode, team, principal) {
  log.debug("Entering sectionG(). " + mode);
  t.log.info('=== G. (' + mode + ') a consequence is the directory\'s ===');
  const gone = person(t, 'pf-gone-' + mode);
  const listed = groupAttributes(team);
  listed.member = (listed.member || []).concat([gone]);
  const own = ldap.writeGroupEntry(team, listed, 'test');
  t.check(own.ok === true && membersOf(team).indexOf(plain(gone)) >= 0,
          'G1. (' + mode + ') the service\'s own write, with no principal, ' +
          'adds a member', JSON.stringify(own));
  const deleted = ProtectedFields.as(principal, function () {
    return ldap.deletePerson(gone);
  });
  t.check(!!deleted && deleted.ok !== false &&
          membersOf(team).indexOf(plain(gone)) < 0,
          'G2. (' + mode + ') a delete by a caller that may delete takes ' +
          'the DN out of the group, though that caller may not change a ' +
          'member', JSON.stringify(deleted));
  log.debug("Leaving sectionG().");
}

async function run(t) {
  log.debug("Entering run().");
  sectionA(t);
  for (const mode of ['development', 'product']) {
    config.setOverride('global.mode', mode);
    try {
      await sectionsIn(t, mode);
    } finally {
      config.clearOverride('global.mode');
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'protected_fields',
  describe: 'the protected directory fields (#2971): the model\'s list, the ' +
            'LDAP, SCIM, management API and account API doors in ' +
            'development and product, a role revoked mid-request, and a ' +
            'consequence written as the directory',
  run: run
};
