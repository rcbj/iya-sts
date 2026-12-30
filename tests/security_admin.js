// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: security_admin.js
//
// ---------------------------------------------------------------------------
// THE SECURITY ADMINISTRATOR (#645, 2026-11-02), IN PROCESS.
//
// rcbj: "only a security administrator can modify policy object". What this
// file holds, each section against the module that decides it:
//
//   A. the role tables — the roster's third role implies read and not write
//      (`admin-ui/admin_rbac.ts`), SECURITY_ADMIN authorizes admin:security
//      (`common/roles.js`), and admin:security is a protected admin scope
//      (`common/scope_policy.ts`);
//   B. the classifier, `common/security_operations.ts`, over stub hooks: the
//      four kinds of change, and what is NOT one — a reference posted
//      unchanged, a GET, Admin Write's ordinary writes;
//   C. the roster in a throwaway realm: a holder holds read and security and
//      not write, the open window in a trust realm hands out read and write
//      only, a realm's bootstrap administrator is not seeded into the role,
//      and the two readers the gate asks;
//   D. issuance: held ∩ carried — a holder's token carrying admin:security is
//      SECURITY_ADMIN, an Admin Write holder's is not;
//   E. the directory's own door: a write that makes or changes a group of
//      the role's name, wherever it sits, is refused to Admin Write.
//
// The HTTP half — the gate refusing Admin Write a policy save, with
// xacml.enforceAccess off too — is `tests/protocol/sts_security_admin.js`.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const realms = require('../common/realms');
const ldap = require('../ldap/ldap_server');
const roles = require('../common/roles');
const adminRbac = require('../admin-ui/admin_rbac');
const rolePermissions = require('../common/role_permissions');
const scopePolicy = require('../common/scope_policy');
const config = require('../common/config');
const SecurityOperations = require('../common/security_operations');
const PolicyKinds = require('../admin-core/policy_kinds');

const log = require('bunyan').createLogger({ name: 'security_admin',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(3).toString('hex');

// THE STUB THE CLASSIFIER READS THROUGH: who holds the role, and what each
// object holds now. Named so a reader can see every fixture in one place.
const HOLDER = 'sa-holder';
// An application that is a member of the role (#3283).
const HOLDER_APP = 'sa-holder-app';
const ORDINARY = 'sa-ordinary';
const APP = 'sa-app';
const GROUP = 'sa-group';
const NAMED = 'strict';

function hooks() {
  log.debug("Entering hooks().");
  log.debug("Leaving hooks().");
  return {
    securityGroup: function () {
      return 'security-admin';
    },
    isSecurityGroup: function (name) {
      return /^cn=security-admin,/i.test(name);
    },
    holdsSecurity: function (name) {
      return name === HOLDER;
    },
    applicationHoldsSecurity: function (identifier) {
      return identifier === HOLDER_APP;
    },
    applicationValues: function (identifier, attribute) {
      return identifier === APP && /^apppasswordpolicy$/i.test(attribute)
        ? [NAMED] : [];
    },
    personValues: function (name, attribute) {
      return /^stsserviceaccountpolicy$/i.test(attribute) ? [NAMED] : [];
    },
    groupValues: function (group, attribute) {
      return group === GROUP && /^stspasswordpolicy$/i.test(attribute)
        ? [NAMED] : [];
    },
    changesStanding: function (body) {
      return body.action === 'delete' && body.name === 'agent-approval';
    },
    fieldsCoveredBy: function (body) {
      return Object.keys(body || {}).filter(function (key) {
        return key.indexOf('field.') === 0;
      }).map(function (key) {
        return key.slice('field.'.length).replace(/\.\d+$/, '');
      });
    }
  };
}

function kindOf(method, path, action, body) {
  log.debug("Entering kindOf(). " + path + " " + action);
  const change = SecurityOperations.classify(
    { method: method, path: path, action: action, body: body || {} },
    hooks());
  log.debug("Leaving kindOf().");
  return change ? change.kind : null;
}

function tables(t) {
  log.debug("Entering tables().");
  t.log.info('=== A. the role tables ===');
  const role = adminRbac.ROLES.filter(function (row) {
    return row.id === 'security';
  })[0];
  t.check(!!role && role.setting === 'admin.securityGroup' &&
          role.implies.join() === 'read',
          'A1. the roster\'s third role is Security Administrator, over ' +
          'admin.securityGroup, implying read and NOT write',
          JSON.stringify(role));
  const registered = roles.CONSOLE_ROLES.filter(function (row) {
    return row.name === 'SECURITY_ADMIN';
  })[0];
  const reader = roles.CONSOLE_ROLES.filter(function (row) {
    return row.name === 'ADMIN_READ';
  })[0];
  t.check(!!registered && registered.permission === 'admin:security' &&
          registered.consoleRole === 'security' &&
          registered.groupSettings.join() === 'admin.securityGroup' &&
          registered.seedApplications.indexOf('sts-api-client') >= 0,
          'A2. SECURITY_ADMIN authorizes admin:security, is held through ' +
          'the role\'s group, and seeds sts-api-client (rcbj\'s decision)',
          JSON.stringify(registered));
  t.check(reader.groupSettings.indexOf('admin.securityGroup') >= 0,
          'A3. ADMIN_READ is held through the security group too, because ' +
          'the role implies read', JSON.stringify(reader.groupSettings));
  t.check(scopePolicy.ADMIN_SCOPES.indexOf('admin:security') >= 0,
          'A4. admin:security is a protected admin scope, held to the ' +
          'client that declares it', scopePolicy.ADMIN_SCOPES.join(' '));
  t.equal(String(config.value('admin.securityGroup')), 'security-admin',
          'A5. the group is security-admin by default');
  log.debug("Leaving tables().");
}

function classifier(t) {
  log.debug("Entering classifier().");
  t.log.info('=== B. the classifier ===');
  const password = PolicyKinds.byId('password');
  const save = PolicyKinds.saveAction(password);
  const reset = PolicyKinds.resetAction(password);
  t.equal(kindOf('POST', '/admin/policies', save), 'policy',
          'B1. a Directory → Policies save is a policy change');
  t.equal(kindOf('POST', '/admin/policies', reset), 'policy',
          'B2. and a reset');
  t.equal(kindOf('GET', '/admin/policies', save), null,
          'B3. a GET is never one');
  t.equal(kindOf('POST', '/admin/policies', 'no-such-action'), null,
          'B4. an action no kind answers is not one');
  t.equal(kindOf('POST', '/admin/agent-standing', 'revoke'), null,
          'B5. revoking an agent\'s standing approval is Admin Write\'s ' +
          '(#3028)');
  t.equal(kindOf('POST', '/admin/agent-platforms', 'register'), 'platform',
          'B6. registering an agent platform is one (#3028)');
  t.equal(kindOf('GET', '/admin/agent-platforms', ''), null,
          'B7. and reading the registrations is not');
  t.equal(kindOf('POST', '/admin/agent-risk', 'clearCompromise'), 'risk',
          'B7a. taking the compromise mark off an agent is one (#3028)');
  t.equal(kindOf('POST', '/admin/agent-risk', 'compromise'), null,
          'B7b. and putting it on is not');
  // A page `classify()` knows and PATHS does not is never asked about, so its
  // changes were Admin Write's at the API: `/admin/agent-risk` was one.
  const known = (fs.readFileSync(path.join(__dirname, '..', 'common',
    'security_operations.js'), 'utf8').match(/case ['"]\/admin\/[^'"]+/g) ||
    []).map(function (one) {
    return one.slice(6);
  });
  t.check(known.length > 10 && known.every(function (one) {
    return SecurityOperations.PATHS.indexOf(one) >= 0;
  }), 'B7c. every page the classifier knows is one it is asked about',
          known.filter(function (one) {
            return SecurityOperations.PATHS.indexOf(one) < 0;
          }).join(', '));
  // EVERY KIND, so a kind registered tomorrow is covered with no edit.
  const uncovered = PolicyKinds.list().filter(function (kind) {
    return kindOf('POST', '/admin/policies',
                  PolicyKinds.saveAction(kind)) !== 'policy';
  });
  t.check(uncovered.length === 0,
          'B5. every registered kind\'s save is covered',
          uncovered.map(function (kind) { return kind.id; }).join(', '));

  t.equal(kindOf('POST', '/admin/config', 'set',
                 { key: 'admin.securityGroup', value: 'x' }), 'role',
          'B6. setting admin.securityGroup grants the role');
  t.equal(kindOf('POST', '/admin/config', 'set-many',
                 { 'admin.securityGroup': 'x' }), 'role',
          'B7. in a set-many too');
  t.equal(kindOf('POST', '/admin/config', 'set',
                 { key: 'admin.writeGroup', value: 'x' }), null,
          'B8. another setting is Admin Write\'s');
  // #3175: a reset is a change, by whichever member names the setting.
  t.equal(kindOf('POST', '/admin/config', 'reset',
                 { key: 'admin.securityGroup' }), 'role',
          'B8a. a reset by `key`');
  t.equal(kindOf('POST', '/admin/config', 'reset',
                 { reset: 'admin.securityGroup' }), 'role',
          'B8b. a reset by `reset`');
  t.equal(kindOf('POST', '/admin/config', 'set',
                 { key: 'admin.writeGroup', value: 'x',
                   reset: ' admin.securityGroup ' }), 'role',
          'B8c. `reset` beside a set of another setting');
  t.equal(kindOf('POST', '/admin/config', 'reset',
                 { reset: 'admin.writeGroup' }), null,
          'B8d. a reset of another setting is Admin Write\'s');
  const all = function (clears) {
    const given = hooks();
    given.resetAllClears = clears;
    const change = SecurityOperations.classify({ method: 'POST',
      path: '/admin/config', action: 'reset-all', body: {} }, given);
    return change ? change.kind : null;
  };
  t.equal(all(function (setting) {
    return setting === 'admin.securityGroup';
  }), 'role', 'B8e. a reset of everything that would clear it');
  t.equal(all(function () {
    return false;
  }), null, 'B8f. a reset of everything where it is not set');
  t.equal(all(undefined), 'role',
          'B8g. a reset of everything where nothing says');
  // What an agent nobody assessed counts as (#3028), by every write of it.
  const RISK = 'agents.unassessedRisk';
  [['/admin/config', 'set', { key: RISK, value: 'LOW' }],
   ['/admin/config', 'reset', { key: RISK }],
   ['/admin/config', 'reset', { reset: RISK }],
   ['/admin/config', 'set-many', { 'admin.writeGroup': 'x', [RISK]: 'LOW' }],
   ['/admin/config', 'set', { key: 'admin.writeGroup', value: 'x',
                              reset: RISK }],
   ['/admin/realms', 'set', { id: 'r', key: RISK, value: 'LOW' }],
   ['/admin/realms', 'unset', { id: 'r', key: RISK }],
   ['/admin/realms', 'create', { id: 'r', overrides: { [RISK]: 'LOW' } }],
   ['/admin/agents', 'setUnassessedRisk', { id: 'a', risk: 'LOW' }]
  ].forEach(function (row) {
    t.equal(kindOf('POST', row[0], row[1], row[2]), 'risk',
            'B8h. ' + row[0] + ' ' + row[1] + ' ' + JSON.stringify(row[2]));
  });
  t.equal(all(function (setting) {
    return setting === RISK;
  }), 'risk', 'B8i. a reset of everything that would clear it');
  t.equal(kindOf('POST', '/admin/agents', 'setOnwardOnly',
                 { id: 'a', onwardOnly: true }), 'onward',
          'B8h. whether a person may delegate to an agent directly (#3676)');
  t.equal(kindOf('POST', '/admin/agents', 'update', { id: 'a' }), null,
          'B8j. another act on an agent is Admin Write\'s');
  t.equal(kindOf('POST', '/admin/rbac', 'grant',
                 { username: 'x', role: 'security' }), 'role',
          'B9. a roster grant of the role');
  t.equal(kindOf('POST', '/admin/rbac', 'revoke',
                 { username: 'x', role: 'security' }), 'role',
          'B10. and a revoke');
  t.equal(kindOf('POST', '/admin/rbac', 'grant',
                 { username: 'x', role: 'write' }), null,
          'B11. a grant of Admin Write is Admin Write\'s');
  t.equal(kindOf('POST', '/admin/roles', 'add-member',
                 { role: 'SECURITY_ADMIN', member: 'x' }), 'role',
          'B12. a member added to SECURITY_ADMIN');
  t.equal(kindOf('POST', '/admin/roles', 'add-member',
                 { role: 'ADMIN_WRITE', member: 'x' }), null,
          'B13. to another role, not');
  t.equal(kindOf('POST', '/admin/groups', 'add-member',
                 { group: 'Security-Admin', member: 'x' }), 'role',
          'B14. a member added to the role\'s group, in any case');
  t.equal(kindOf('POST', '/admin/groups', 'add-member',
                 { group: 'developers', member: 'x' }), null,
          'B15. to another group, not');
  ['add-member', 'add-owner', 'remove-owner', 'set-mail'].forEach(
    function (action) {
      t.equal(kindOf('POST', '/admin/groups', action,
                     { group: 'cn=security-admin,ou=groups,dc=x',
                       member: 'x', owner: 'x' }), 'role',
              'B15a. ' + action + ' on the role\'s group named by its DN');
    });
  t.equal(kindOf('POST', '/admin/groups', 'add-member',
                 { group: 'cn=developers,ou=groups,dc=x', member: 'x' }),
          null, 'B15b. on another group by its DN, not');
  t.equal(JSON.stringify([
    SecurityOperations.rdnNames('CN = a\\2cb\\+c+ou=z,cn=d', 'cn'),
    SecurityOperations.rdnNames('cn=Jos\\c3\\a9', 'cn'),
    SecurityOperations.rdnNames('uid=a,cn=b', 'cn')]),
          JSON.stringify([[' a,b+c'], ['Jos\u00e9'], []]),
          'B15c. rdnNames() reads the first RDN\'s value, unescaped');

  t.equal(kindOf('POST', '/admin/groups', 'set-policy',
                 { group: GROUP, attribute: 'stsPasswordPolicy',
                   policy: 'other' }), 'reference',
          'B16. a group naming another password policy');
  t.equal(kindOf('POST', '/admin/groups', 'set-policy',
                 { group: GROUP, attribute: 'stsPasswordPolicy',
                   policy: NAMED.toUpperCase() }), null,
          'B17. naming the one it names already changes nothing');
  t.equal(kindOf('POST', '/admin/applications', 'set',
                 { application: APP, attribute: 'appPasswordPolicy',
                   value: 'other' }), 'reference',
          'B18. an application naming another password policy');
  t.equal(kindOf('POST', '/admin/applications', 'set',
                 { application: 'sa-plain', attribute: 'appPasswordPolicy',
                   value: 'default' }), null,
          'B19. `default` where it names none is no change');
  t.equal(kindOf('POST', '/admin/applications', 'update-fields',
                 { application: APP, 'field.appPasswordPolicy': NAMED,
                   'field.appHomePageUrl': 'https://x.example/' }), null,
          'B20. a grid Save that posts the reference unchanged is Admin ' +
          'Write\'s — the grid posts every field');
  t.equal(kindOf('POST', '/admin/applications', 'update-fields',
                 { application: APP, 'field.appPasswordPolicy': '' }),
          'reference', 'B21. clearing it is a change');
  t.equal(kindOf('POST', '/admin/applications', 'import-ldif',
                 { file: 'dn: cn=x,ou=applications,dc=x\n' +
                         'appIdentifier: x\nappPasswordPolicy: strict\n' }),
          'reference', 'B22. an LDIF file naming a policy');
  t.equal(kindOf('POST', '/admin/applications', 'import-ldif',
                 { file: 'dn: cn=x,ou=applications,dc=x\n' +
                         'appIdentifier: x\n' }), null,
          'B23. one naming none is not');

  t.equal(kindOf('POST', '/admin/users', 'create',
                 { username: 'new', 'field.stsServiceAccountPolicy': '' }),
          null, 'B24. a create posting the field empty names nothing');
  t.equal(kindOf('POST', '/admin/users', 'create',
                 { username: 'new', 'field.stsServiceAccountPolicy': NAMED }),
          'reference', 'B25. a create naming a policy');
  t.equal(kindOf('POST', '/admin/users', 'update-fields',
                 { user: ORDINARY, 'field.stsServiceAccountPolicy': NAMED,
                   'field.mail': 'x@example.com' }), null,
          'B26. a person Save posting the reference unchanged is Admin ' +
          'Write\'s');
  t.equal(kindOf('POST', '/admin/users', 'reset-password',
                 { user: HOLDER }), 'holder',
          'B27. a holder\'s password reset');
  t.equal(kindOf('POST', '/admin/users', 'reset-password',
                 { user: ORDINARY }), null,
          'B28. anybody else\'s is Admin Write\'s');
  t.equal(kindOf('POST', '/admin/mfa', 'clear-totp', { user: HOLDER }),
          'holder', 'B29. a holder\'s cleared factor');
  t.equal(kindOf('POST', '/admin/pki', 'issue',
                 { target: 'person', identifier: HOLDER }), 'holder',
          'B30. a certificate issued in a holder\'s name');
  t.equal(kindOf('POST', '/admin/pki', 'issue',
                 { target: 'application', identifier: HOLDER }), null,
          'B31. nor is it an application\'s of the same name');
  // AN APPLICATION THAT HOLDS THE ROLE (#3283): what it authenticates with.
  const onApp = function (action, body, app) {
    return kindOf('POST', '/admin/applications', action,
                  Object.assign({ application: app || HOLDER_APP }, body));
  };
  t.equal(kindOf('POST', '/admin/pki', 'issue',
                 { target: 'application', identifier: HOLDER_APP }), 'holder',
          'B36. a certificate for an application that holds the role');
  ['regenerate-secret', 'rotate-secret', 'add-secret', 'remove-secret',
   'reveal-secret', 'issue-tls-client-certificate', 'add-certificate',
   'issue-signing-certificate', 'generate-did-key', 'forget', 'create']
    .forEach(function (action) {
      t.check(onApp(action, {}) === 'holder' &&
              onApp(action, {}, 'sa-other-app') === null,
              'B37. ' + action + ' of its is, and of another\'s is not');
    });
  t.check(onApp('set', { attribute: 'oauthJwksUri', value: 'x' }) ===
            'holder' &&
          onApp('set', { attribute: 'oauthJwksUri', value: 'x' },
                'sa-other-app') === null &&
          onApp('set', { attribute: 'appDescription', value: 'x' }) === null,
          'B38. setting where its keys are is, and its description is not');
  t.check(onApp('update-fields', { 'field.oauthJwksUri': '',
                                   'field.appDescription': 'x' }) === null &&
          onApp('update-fields', { 'field.oauthJwksUri': 'x' }) === 'holder' &&
          onApp('update-fields', { fields: { oauthJwks: '{}' } }) === 'holder',
          'B39. a grid Save that leaves its credentials as they are is not, ' +
          'and one that changes one is');
  t.check(onApp('set', { attribute: 'oauthClientId', value: HOLDER_APP },
                'sa-other-app') === 'holder' &&
          kindOf('POST', '/admin/applications', 'import-ldif',
                 { ldif: 'dn: cn=a,ou=applications\ncn: a\n' +
                         'appIdentifier: ' + HOLDER_APP + '\n' }) ===
            'holder' &&
          kindOf('POST', '/admin/applications', 'import-ldif',
                 { ldif: 'dn: cn=a,ou=applications\ncn: a\n' }) === null,
          'B40. giving another application its name is, by a Set or a file');
  t.equal(kindOf('POST', '/admin/xacml', 'save-policy', {}), null,
          'B32. an XACML policy stays Admin Write\'s (rcbj\'s decision)');
  t.equal(kindOf('POST', '/admin/xacml', 'delete', { name: 'agent-approval' }),
          'standing', 'B33. but one that decides standing approvals (#3028)');
  t.equal(kindOf('POST', '/admin/xacml/authzen', 'delete',
                 { name: 'agent-approval' }), null,
          'B34. and AuthZEN\'s acts are not XACML\'s');
  log.debug("Leaving classifier().");
}

function roster(t, realm) {
  log.debug("Entering roster().");
  t.log.info('=== C. the roster ===');
  const ownWindow = adminRbac.rolesOf('sa-anybody-' + RUN, realm.id);
  t.check(ownWindow.open !== true ||
          ownWindow.roles.indexOf('security') < 0,
          'C1. a trust realm\'s open window hands out read and write, and ' +
          'not the Security Administrator\'s role',
          JSON.stringify(ownWindow.roles));
  const holder = 'sa-holder-' + RUN;
  const writer = 'sa-writer-' + RUN;
  realms.run(realm, function () {
    ldap.createUser(holder, { invent: false, attributes: {} });
    ldap.createUser(writer, { invent: false, attributes: {} });
  });
  const granted = adminRbac.grant(holder, 'security',
                                  { via: 'test', realm: realm.id });
  const alone = adminRbac.rolesOf('sa-anybody-' + RUN, realm.id);
  t.check(ownWindow.empty === true && ownWindow.open === true &&
          alone.empty === false && alone.open === false &&
          !alone.roles.length,
          'C1b. one Security Administrator, and nobody else, closes the ' +
          'console to everybody as a holder of any other role does',
          JSON.stringify([ownWindow, alone]));
  adminRbac.grant(writer, 'write', { via: 'test', realm: realm.id });
  t.check(granted.ok, 'precondition: the role was granted',
          JSON.stringify(granted));
  const held = adminRbac.rolesOf(holder, realm.id);
  t.check(held.security === true && held.read === true &&
          held.write === false &&
          held.roles.indexOf('security') >= 0 &&
          held.roles.indexOf('write') < 0,
          'C2. a holder holds read and security, and not write',
          JSON.stringify(held));
  t.check(adminRbac.holdsSecurity(holder, realm.id) === true &&
          adminRbac.holdsSecurity(writer, realm.id) === false,
          'C3. holdsSecurity() answers for the holder and not for Admin ' +
          'Write');
  t.check(adminRbac.holdsSecurity(holder, realms.DEFAULT_ID) === false,
          'C4. and only in the realm whose roster holds it');
  const seeded = adminRbac.seedBootstrapAdministrator(realm.id);
  const boot = adminRbac.rolesOf(
    String(config.value('admin.bootstrapUsername')), realm.id);
  t.check(seeded.securitySeeded !== true && boot.security !== true &&
          boot.write === true,
          'C5. a realm\'s bootstrap administrator gets Admin Read and ' +
          'Admin Write and NOT the Security Administrator\'s role ' +
          '(rcbj\'s decision)', JSON.stringify({ seeded: seeded,
                                                  roles: boot.roles }));
  realms.run(realm, function () {
    ldap.createUser('sa-named-' + RUN, { invent: false,
      attributes: { description: ['one'] } });
  });
  t.equal(adminRbac.personValues('sa-named-' + RUN, 'DESCRIPTION',
                                 realm.id).join(), 'one',
          'C6. personValues() reads an attribute, its name in any case');
  const groupDn = adminRbac.rosterFor('security', realm.id).dn;
  t.check(adminRbac.groupValues('security-admin', 'cn', realm.id)
            .join().toLowerCase() === 'security-admin',
          'C7. groupValues() reads the role\'s group', groupDn);
  t.check(adminRbac.groupValues(groupDn, 'cn', realm.id)
            .join().toLowerCase() === 'security-admin',
          'C8. by its DN too, as the group writers take either');
  const other = realms.run(realm, function () {
    ldap.createGroup('sa-other-' + RUN, {});
    return ldap.groupDnFor('sa-other-' + RUN);
  });
  const spelled = groupDn.toUpperCase().replace(/,/g, ', ');
  const asked = ['security-admin', ' Security-Admin ', groupDn, spelled,
                 'sa-other-' + RUN, other, 'cn=nobody,' + groupDn, ''];
  t.equal(asked.map(function (name) {
    return adminRbac.isSecurityGroup(name, realm.id);
  }).join(), 'true,true,true,true,false,false,false,false',
          'C9. isSecurityGroup() answers for the role\'s group by cn and ' +
          'by DN, in any spelling, and for no other', JSON.stringify(asked));
  log.debug("Leaving roster().");
  return { holder: holder, writer: writer };
}

function issuance(t, realm, names) {
  log.debug("Entering issuance().");
  t.log.info('=== D. held ∩ carried ===');
  const person = function (name) {
    return { sub: 'urn:uuid:' + name, username: name,
             client_id: 'sts-admin-console' };
  };
  const fromDefault = function (fn) {
    return realms.run(realms.get(realms.DEFAULT_ID), fn);
  };
  const holder = fromDefault(function () {
    return rolePermissions.effectiveRoles(person(names.holder),
      ['admin:read', 'admin:security'], realm.id);
  });
  t.check(holder.roles.indexOf('SECURITY_ADMIN') >= 0 &&
          holder.roles.indexOf('ADMIN_READ') >= 0 &&
          holder.withdrawn.length === 0,
          'D1. a holder\'s token carrying admin:security is SECURITY_ADMIN, ' +
          'and admin:read stands', JSON.stringify(holder));
  const writer = fromDefault(function () {
    return rolePermissions.effectiveRoles(person(names.writer),
      ['admin:write', 'admin:security'], realm.id);
  });
  t.check(writer.roles.indexOf('SECURITY_ADMIN') < 0 &&
          writer.withdrawn.indexOf('admin:security') >= 0 &&
          writer.roles.indexOf('ADMIN_WRITE') >= 0,
          'D2. Admin Write\'s token is not SECURITY_ADMIN: admin:security ' +
          'is withdrawn', JSON.stringify(writer));
  log.debug("Leaving issuance().");
}

// B33-B35. A HARDWARE TOKEN REPORTED LOST (#1955 P1) clears its holder's
// factors, so it is a holder change as `/admin/mfa`'s are — the holder read
// from the register, never from the body.
function hardwareTokens(t) {
  log.debug("Entering hardwareTokens().");
  t.log.info('=== B33-B35. a hardware token reported lost ===');
  const tokens = require('../common/hardware_tokens');
  [HOLDER, ORDINARY].forEach(function (name) {
    ldap.createUser(name, { invent: false, attributes: {} });
  });
  const made = [HOLDER, ORDINARY].map(function (name) {
    return tokens.recordAttested({ username: name, vendor: 'yubico',
      serial: 'sa-' + name + '-' + RUN,
      credential: { kind: 'fido', ref: 'sa-cred-' + name + '-' + RUN },
      evidence: { source: 'fido-enterprise-attestation' } });
  });
  t.check(made.every(function (one) {
    return one.ok;
  }), 'precondition: a token held by each', JSON.stringify(made));
  t.equal(kindOf('POST', '/admin/hardware-tokens', 'lost',
                 { key: 'yubico/sa-' + HOLDER + '-' + RUN }), 'holder',
          'B33. reporting a Security Administrator\'s token lost is a ' +
          'holder change (admin:security)');
  t.equal(kindOf('POST', '/admin/hardware-tokens', 'lost',
                 { key: 'yubico/sa-' + ORDINARY + '-' + RUN,
                   user: HOLDER }), null,
          'B34. anybody else\'s is Admin Write\'s, whatever the body names');
  t.check(SecurityOperations.PATHS.indexOf('/admin/hardware-tokens') >= 0,
          'B35. the page is one the gate reads the body of');
  log.debug("Leaving hardwareTokens().");
}

// F. AN LDIF IMPORT is read by the importer's parser: folded, base64 and
// with an option.
function imports(t) {
  log.debug("Entering imports().");
  const names = SecurityOperations.referenceAttributes('person');
  const attribute = names[0];
  const dn = 'dn: uid=sa-ldif,ou=users,dc=example,dc=com\n';
  const kind = function (path, text) {
    log.debug("Entering kind().");
    const answer = SecurityOperations.classify({ method: 'POST', path: path,
      action: 'import-ldif', body: { ldif: text } }, hooks());
    log.debug("Leaving kind().");
    return answer && answer.kind;
  };
  [['plain', attribute + ': weak\n'],
   ['folded', attribute.slice(0, 3) + '\n ' + attribute.slice(3) +
     ': weak\n'],
   ['base64', attribute + ':: ' + Buffer.from('weak').toString('base64') +
     '\n'],
   ['with an option', attribute + ';x: weak\n']].forEach(function (row, i) {
    t.equal(kind('/admin/users', dn + row[1]), 'reference',
            'F' + (i + 1) + '. an import naming a policy, ' + row[0]);
  });
  t.equal(kind('/admin/users', dn + 'cn: a\n'), null,
          'F5. one naming none is not');
  const app = SecurityOperations.referenceAttributes('application')[0];
  t.equal(kind('/admin/applications', 'dn: cn=a,ou=applications\n' +
               app.slice(0, 3) + '\n ' + app.slice(3) + ': weak\n'),
          'reference', 'F6. nor an application\'s, folded');
  log.debug("Leaving imports().");
}

// E. THE DIRECTORY'S OWN DOOR, in product mode: every write that would make
// or change a group of the role's name is a Security Administrator's,
// wherever the group sits, because the roster reads a group by its cn.
function socket(t) {
  log.debug("Entering socket().");
  t.log.info('=== E. the LDAP door ===');
  const writer = 'sa-ldap-writer-' + RUN;
  const keeper = 'sa-ldap-keeper-' + RUN;
  const cn = String(config.value('admin.securityGroup'));
  const plainDn = ldap.groupDnFor('sa-plain-' + RUN);
  // The realm's own base: a group by its objectClass, outside ou=groups.
  const base = ldap.usersDn().replace(/^[^,]+,/, '');
  const elsewhere = 'cn=' + cn + ',' + base;
  ldap.createUser(writer, { invent: false, attributes: {} });
  ldap.createUser(keeper, { invent: false, attributes: {} });
  const writerDn = ldap.objectFor(writer).entry.dn;
  const keeperDn = ldap.objectFor(keeper).entry.dn;
  adminRbac.grant(writer, 'write', { via: 'test' });
  adminRbac.grant(keeper, 'write', { via: 'test' });
  adminRbac.grant(keeper, 'security', { via: 'test' });
  const ask = function (operation, spec, as) {
    log.debug("Entering ask(). " + operation);
    const out = ldap.performOperation(operation, Object.assign({
      boundDn: as || writerDn, channel: 'ldaps' }, spec));
    log.debug("Leaving ask().");
    return out;
  };
  const group = function (name, member) {
    log.debug("Entering group().");
    log.debug("Leaving group().");
    return [{ type: 'objectClass', values: ['top', 'groupOfNames'] },
            { type: 'cn', values: [name] },
            { type: 'member', values: [member || writerDn] }];
  };
  const refused = function (out) {
    log.debug("Entering refused().");
    log.debug("Leaving refused().");
    return !!out && out.ok === false &&
      out.errorName === 'InsufficientAccessRightsError' &&
      adminRbac.holdsSecurity(writer, realms.DEFAULT_ID) === false;
  };
  config.setOverride('global.mode', 'product');
  try {
    const add = ask('add', { dn: elsewhere, attributes: group(cn) });
    t.check(refused(add), 'E1. Admin Write may not add a group of the ' +
            'role\'s name outside ou=groups', JSON.stringify(add));
    const named = ask('add', { dn: 'cn=sa-cover-' + RUN + ',' + base,
                               attributes: group(cn) });
    t.check(refused(named), 'E2. nor one whose cn value is that name under ' +
            'another DN', JSON.stringify(named));
    const plain = ask('add', { dn: plainDn,
                               attributes: group('sa-plain-' + RUN) });
    t.check(plain.ok === true, 'E3. it may add an ordinary group (the ' +
            'control)', JSON.stringify(plain));
    [cn, cn.toUpperCase(), cn.replace('s', '\\73')].forEach(
      function (name) {
        const renamed = ask('modifyDN', { dn: plainDn,
          newRdn: 'cn=' + name, newSuperior: base,
          deleteOldRdn: true });
        t.check(refused(renamed), 'E4. it may not rename that group to cn=' +
                name, JSON.stringify(renamed));
      });
    const modified = ask('modify', { dn: plainDn, changes: [
      { operation: 'replace', modification: { type: 'cn',
        values: [cn] } }] });
    t.check(refused(modified), 'E5. nor give it that cn by a modify',
            JSON.stringify(modified));
    const allowed = ask('add', { dn: elsewhere,
                                 attributes: group(cn, keeperDn) }, keeperDn);
    t.check(allowed.ok === true, 'E6. a Security Administrator may',
            JSON.stringify(allowed));
    const later = ask('modify', { dn: elsewhere, changes: [
      { operation: 'add', modification: { type: 'member',
        values: [writerDn] } }] });
    t.check(refused(later), 'E7. and Admin Write may not ' +
            'change its members', JSON.stringify(later));
    // A GROUP KEPT UNDER THE ROLE'S GROUP IS NOT IT, whether it has no cn
    // or an empty one, and moving one there makes nobody anything.
    const roleDn = ldap.groupDnFor(cn);
    const holds = function () {
      log.debug("Entering holds().");
      log.debug("Leaving holds().");
      return adminRbac.holdsSecurity(writer, realms.DEFAULT_ID);
    };
    ask('add', { dn: 'ou=sa-a,' + roleDn, attributes: [
      { type: 'objectClass', values: ['top', 'groupOfNames'] },
      { type: 'member', values: [writerDn] }] });
    t.check(!holds(), 'E8. a member of a group with no cn under the role\'s ' +
            'group holds nothing');
    ask('add', { dn: 'ou=sa-b,' + roleDn, attributes: [
      { type: 'objectClass', values: ['top', 'groupOfNames'] },
      { type: 'cn', values: [''] },
      { type: 'member', values: [writerDn] }] });
    t.check(!holds(), 'E9. nor of one with an empty cn');
    ask('modifyDN', { dn: plainDn, newRdn: 'ou=sa-c', newSuperior: roleDn,
                      deleteOldRdn: true });
    t.check(!holds(), 'E10. nor of one moved there');
    t.equal(adminRbac.isSecurityGroup('ou=sa-a,' + roleDn), false,
            'E11. and the management API reads it as the directory does');
    // THE ROLE'S ENTRY IN THE REGISTER, by each of its names.
    const register = 'ou=roles,' + base;
    [['add', { dn: 'cn=security_admin,' + register, attributes: [
        { type: 'objectClass', values: ['top', 'stsRole'] },
        { type: 'roleMemberApplication', values: ['sa-app'] }] }],
     ['add', { dn: 'cn=sa-role,' + register, attributes: [
        { type: 'objectClass', values: ['top', 'stsRole'] },
        { type: 'cn', values: ['SECURITY_ADMIN'] },
        { type: 'roleMemberApplication', values: ['sa-app'] }] }],
     ['modify', { dn: 'cn=SECURITY_ADMIN,' + register, changes: [
        { operation: 'add', modification: { type: 'roleMemberApplication',
          values: ['sa-app'] } }] }],
     ['modifyDN', { dn: plainDn, newRdn: 'cn=SECURITY_ADMIN',
                    newSuperior: register, deleteOldRdn: true }]
    ].forEach(function (row, i) {
      const out = ask(row[0], row[1]);
      t.check(refused(out), 'E' + (12 + i) + '. Admin Write may not ' +
              row[0] + ' the register\'s SECURITY_ADMIN', JSON.stringify(out));
    });
    // A MOVE INTO A POLICY CONTAINER makes a policy, as an add there does.
    // A ROLE IS AN ENTRY'S, NOT A NAME'S: nobody takes a holder's name, and
    // an entry carrying one outside ou=users holds nothing by it.
    const replaceUid = function (dn, uid, as) {
      log.debug("Entering replaceUid().");
      const out = ask('modify', { dn: dn, changes: [{ operation: 'replace',
        modification: { type: 'uid', values: [uid] } }] }, as);
      log.debug("Leaving replaceUid().");
      return out;
    };
    const taken = function (out) {
      log.debug("Entering taken().");
      log.debug("Leaving taken().");
      return !!out && out.ok === false &&
        out.errorName === 'EntryAlreadyExistsError';
    };
    [keeper, keeper.toUpperCase()].forEach(function (name) {
      const borrowed = replaceUid(writerDn, name);
      t.check(taken(borrowed), 'E17. Admin Write may not take the uid ' + name,
              JSON.stringify(borrowed));
    });
    const other = 'uid=sa-other-' + RUN + ',' + base;
    ask('add', { dn: other, attributes: [
      { type: 'objectClass', values: ['top', 'account'] },
      { type: 'uid', values: [keeper] }] });
    const byName = ask('add', { dn: 'cn=sa-by-name,ou=passwordPolicies,' +
      base, attributes: [{ type: 'objectClass', values: ['top'] }] }, other);
    t.check(byName.ok === false &&
            byName.errorName === 'InsufficientAccessRightsError',
            'E18. an entry elsewhere carrying a holder\'s uid holds nothing',
            JSON.stringify(byName));
    const movedIn = ask('modifyDN', { dn: other, newRdn: 'uid=sa-in-' + RUN,
      newSuperior: ldap.usersDn(), deleteOldRdn: false });
    t.check(taken(movedIn), 'E19. nor may it be moved among the people',
            JSON.stringify(movedIn));
    const own = replaceUid(writerDn, writer);
    t.check(own.ok === true, 'E20. a person keeps their own uid (the control)',
            JSON.stringify(own));
    ldap.performOperation('del', { dn: other, boundDn: keeperDn,
                                   channel: 'ldaps' });
    const moved = ask('modifyDN', { dn: plainDn, newRdn: 'cn=sa-policy',
      newSuperior: 'ou=passwordPolicies,' + base, deleteOldRdn: true });
    t.check(refused(moved), 'E16. nor move an entry into a policy container',
            JSON.stringify(moved));
  } finally {
    config.setOverride('global.mode', 'development');
    const under = ',' + ldap.groupDnFor(cn);
    ['ou=sa-a' + under, 'ou=sa-b' + under, 'ou=sa-c' + under, elsewhere,
     plainDn].forEach(function (dn) {
      ldap.performOperation('del', { dn: dn, boundDn: keeperDn,
                                     channel: 'ldaps' });
    });
    config.clearOverride('global.mode');
    adminRbac.revoke(writer, 'write', { via: 'test' });
    adminRbac.revoke(keeper, 'security', { via: 'test' });
    adminRbac.revoke(keeper, 'write', { via: 'test' });
  }
  log.debug("Leaving socket().");
}

async function run(t) {
  log.debug("Entering run().");
  tables(t);
  classifier(t);
  hardwareTokens(t);
  imports(t);
  socket(t);
  const realm = realms.create({ id: 'sa-' + RUN,
                                name: 'security admin ' + RUN }).realm;
  try {
    const names = roster(t, realm);
    issuance(t, realm, names);
  } finally {
    // The throwaway realm goes with the file, as role_permissions.js's does.
    realms.remove(realm.id);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'security_admin',
  describe: 'the Security Administrator (#645): the role tables, the ' +
            'classifier of security changes, the roster and held ∩ carried',
  run: run
};
