// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/dual_control_doors.js
//
// ===========================================================================
// TWO-PERSON APPROVAL: ITS TABLE IS COMPLETE (#3279).
//
// `tests/dual_control.js` holds how an act is held and decided. This file
// holds WHICH: every way the management API can make somebody hold a console
// role is a row of `admin-core/dual_control.ts`'s table, or is refused, or is
// named below with why it is neither.
//
//   A. a create of a role's group with members in it is refused, under either
//      name its body takes, because adding a member is held; without members,
//      or of another group, it is not
//   B. a change of the setting that names a role's group is held at every
//      operation that writes a setting, and no realm can carry one
//   C. an approved act is judged again: one whose group, members or setting
//      changed since is not run, and its approver holds what it needs
//   D. the doors that need no row refuse, or give nobody a role
//   F. LDAP and SCIM, which nobody can approve at, refuse whatever would make
//      somebody hold a console role, in each shape a write has, and nothing
//      else; with the control off they do what they did. And no door that
//      makes a person or an application makes one a console role names
//      already: the console, an import, a registration, a first sign-in
//   H. the group of Agent Supervisors (#3271), a realm's own setting, is held
//      by the realm's control, inside the realm and from outside it
//   E. every caller of what writes a membership or a setting, and every
//      management API operation whose body names a group, a role or a
//      setting, is listed here: a new one fails until it is judged
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'dual_control_doors',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ldap = require('../ldap/ldap_server');
const audit = require('../common/audit');
const config = require('../common/config');
const realms = require('../common/realms');
const roles = require('../common/roles');
const rbac = require('../admin-ui/admin_rbac');
const adminApi = require('../mgmt-api/admin_api');
const adminActions = require('../admin-core/admin_actions');
const dualControl = require('../admin-core/dual_control');

const ROOT = path.join(__dirname, '..');

const GROUP_SETTINGS = roles.CONSOLE_GROUP_SETTINGS;

// ---------------------------------------------------------------------------
// E1. WHO CALLS WHAT WRITES A MEMBERSHIP OR A SETTING, with how many calls.
// ---------------------------------------------------------------------------
const WRITERS = {
  'addGroupMember': {
    'admin-core/admin_actions.ts': [1, 'addGroupMember, a row'],
    'authn/registration.ts': [2, 'the registration policy\'s default ' +
      'groups and roles, which may not be a console role\'s (D4)'],
    'authzen/authzen_admin.ts': [0, 'through addMember, refused for a ' +
      'console role\'s group (D5)'],
    'common/cell_rehome.ts': [1, 'a person moved between cells with the ' +
      'groups they are in already'],
    'ldap/ldap_server.js': [3, 'the hook D5 is about, and federated groups, ' +
      'which `Ownership.GRANTING_GROUP_SETTINGS` closes']
  },
  'writeGroupEntry': {
    'admin-ui/admin_rbac.ts': [2, 'grantAdminRole and revokeAdminRole, rows'],
    'ldap/ldap_server.js': [8, 'createGroup and addGroupMember (rows), a ' +
      'group\'s policy, mail and owners; an LDAP write is refused by ' +
      'roleHolderLdapRefusal() (F)'],
    'scim/scim.ts': [1, 'SCIM, refused in putEntry() (F)']
  },
  // WHERE THE TWO DOORS ASK (F): each LDAP write handler, and the one store.
  'roleHolderLdapRefusal': {
    'ldap/ldap_server.js': [3, 'add, modify and modifyDN']
  },
  'roleHolderAdded': {
    'ldap/ldap_server.js': [2, 'roleHolderLdapRefusal(), and putEntry() for ' +
      'SCIM']
  },
  'entryNamedByRole': {
    'ldap/ldap_server.js': [1, 'putEntry() for every other door that makes ' +
      'a person or an application; roleHolderAdded() asks ' +
      'entryNamedByRoleWhy(), the same question whatever the mode (#3670)']
  },
  'adoptEntry': {
    'common/cell_rehome.ts': [2, 'a person and their devices, moved']
  },
  'roles.write': {
    'admin-core/admin_actions.ts': [6, 'the role register: a member is a ' +
      'row, and `write()` refuses a person, a group or a client on a ' +
      'console role (D3)'],
    'authn/registration.ts': [1, 'as addGroupMember above (D4)'],
    'xacml/role_eligibility.ts': [1, 'a dynamic role\'s policy; a console ' +
      'role is never dynamic']
  },
  'rbac.grant': {
    'admin-core/admin_actions.ts': [1, 'grantAdminRole, a row']
  },
  'setOverride|clearOverride|clearAllOverrides': {
    'admin-core/admin_actions.ts': [14, 'set, set-many, reset and reset-all, ' +
      'and a realm\'s set and unset, rows; the others write settings they ' +
      'name themselves'],
    'admin-ui/listeners_admin.ts': [2, 'the listeners\' own settings'],
    'common/branding.ts': [2, 'the branding\'s own settings']
  }
};

// ---------------------------------------------------------------------------
// E2. THE OPERATIONS WHOSE BODY NAMES A GROUP, A ROLE, A MEMBER, A SETTING OR
// A WHOLE ENTRY, and that the table does not hold.
// ---------------------------------------------------------------------------
const NOT_HELD = {
  // A key that is not a setting's.
  createDevice: 'a key', removeDeviceKey: 'a key', exportKey: 'a key',
  revokeSession: 'a key', revokeIssuedArtifact: 'a key',
  restoreIssuedArtifact: 'a key', testAttributeSource: 'a key',
  reportHardwareTokenLost: 'a key', unblockHardwareToken: 'a key',
  mergeHardwareTokens: 'a key', assignOathToken: 'a key',
  nameHardwareTokenMaker: 'a key', nameOathTokenMaker: 'a key',
  removeOathToken: 'a key',
  // An agent's (#3028): the words a host is described by, which nothing reads
  // as a role, and the group asked to approve what an agent asks for.
  grantAgentDelegation: 'who is asked to approve, not who is in the group',
  // A person: `memberOf` is the directory's and no door writes it (D1, D2).
  createUser: 'no membership', setUserAttribute: 'no membership',
  addUserAttributeValue: 'no membership',
  removeUserAttributeValue: 'no membership',
  updateUserFields: 'no membership', importUserLdif: 'no membership',
  beginUserPasskeyEnrolment: 'the passkey\'s use',
  // A group, but not who is in it.
  setGroupMail: 'its address', setGroupPolicy: 'its policy',
  addGroupOwner: 'an owner of a granting group changes nothing in it',
  removeGroupOwner: 'takes away',
  // A role, but not who holds it.
  createRole: 'a console role exists already, and a new one is not one',
  deleteRole: 'takes away', describeRole: 'its text',
  removeRoleMember: 'takes away', removeRoleConferringClient: 'takes away',
  addRolePermission: 'fixed for a console role',
  removeRolePermission: 'fixed for a console role',
  setRoleMembershipMode: 'a console role is never dynamic',
  setRoleSelection: 'a console role is never dynamic',
  setRoleEligibilityPolicy: 'a console role is never dynamic',
  addRoleOwner: 'an owner of a console role changes nothing in it',
  removeRoleOwner: 'takes away',
  // An application: a role's members are the role's.
  createApplication: 'no membership', setApplicationAttribute: 'no membership',
  addApplicationValue: 'no membership',
  removeApplicationValue: 'no membership',
  updateApplicationFields: 'no membership',
  importApplicationLdif: 'no membership',
  confirmApplicationReturnAddress: 'no membership',
  discardApplicationReturnAddress: 'no membership',
  setApplicationCustomClaim: 'a claim',
  setApplicationClaimAttributes: 'a claim',
  setApplicationPermissionClaims: 'a claim',
  setApplicationAccessType: 'an access type',
  setApplicationAccessTypeRow: 'an access type',
  // Claims, credentials, metadata, policies, partners and proxies: a word in
  // common, and no group or role of the realm.
  addAttributeClaim: 'a claim', setClaimAttributes: 'a claim',
  addUserInfoAttributeClaim: 'a claim', setUserInfoClaimAttributes: 'a claim',
  addSamlDirectoryAttributeClaim: 'a claim',
  setSamlDirectoryAttributes: 'a claim',
  addKerberosPacAttributeClaim: 'a claim',
  setKerberosPacClaimAttributes: 'a claim',
  selectCredentialClaims: 'a claim', addCredentialClaim: 'a claim',
  removeCredentialClaim: 'a claim',
  createFederationRelationship: 'which side of a relationship',
  setAuthorizationServerMember: 'a metadata member',
  removeAuthorizationServerMember: 'a metadata member',
  resetAuthorizationServerMember: 'a metadata member',
  editXacmlMatch: 'a policy', addXacmlTargetClause: 'a policy',
  addXacmlAlternative: 'a policy', addXacmlMatch: 'a policy',
  setXacmlDesignator: 'a policy', editXacmlDesignator: 'a policy',
  editXacmlAssignment: 'a policy', setAuthzenAttribute: 'a policy',
  setXacmlPepListener: 'a proxy', setXacmlPepEnvironmentTuning: 'a proxy',
  setXacmlPepRoute: 'a proxy', setXacmlPepClusterListener: 'a proxy',
  addKerberosTrust: 'a trust', updateKerberosTrust: 'a trust',
  pairKerberosTrust: 'a trust',
  saveAuthnPolicy: 'a remembered browser',
  savePostLoginPolicy: 'who is asked for a passkey',
  startPostLoginActivity: 'whom an activity is for',
  addScimClient: 'what is sent out', updateScimClient: 'what is sent out'
};

const NAMES_ONE = /group|role|member|^key$|ldif|^fields$|^attribute/i;

function entryFor(operationId) {
  log.debug("Entering entryFor(). " + operationId);
  const found = (adminApi.ROUTES || []).filter(function (entry) {
    return entry.method === 'POST' && (entry.actions || []).some(
      function (one) {
        return one.operationId === operationId;
      });
  })[0];
  log.debug("Leaving entryFor(). " + !!found);
  return found;
}

// An administrator as the gate names one.
function callerOf(name, realm) {
  log.debug("Entering callerOf(). " + name);
  const held = rbac.rolesOf(name, realm || 'default');
  log.debug("Leaving callerOf().");
  return { kind: 'person', name: name, sub: name,
           clientId: 'sts-admin-console', realm: realm || 'default',
           authTime: Math.floor(Date.now() / 1000),
           scopes: ['admin:write', 'admin:security'],
           roles: held.write && held.security
             ? ['ADMIN_WRITE', 'SECURITY_ADMIN'] : ['ADMIN_WRITE'] };
}

function requestOf(route, action, payload) {
  log.debug("Entering requestOf(). " + action);
  const url = route.replace(':action', action);
  log.debug("Leaving requestOf().");
  return { method: 'POST', params: { action: action }, query: {},
           headers: { 'content-type': 'application/json' },
           body: JSON.stringify(payload), path: url, url: url,
           originalUrl: url, __adminApiRoute: route };
}

function responseFor(req, caller) {
  log.debug("Entering responseFor().");
  const captured = { status: 0, text: '' };
  const res = { req: req, locals: { apiCaller: caller }, headersSent: false };
  ['type', 'set', 'vary'].forEach(function (name) {
    res[name] = function () {
      return res;
    };
  });
  res.status = function (code) {
    captured.status = code;
    return res;
  };
  res.send = function (text) {
    captured.text = String(text);
    return res;
  };
  log.debug("Leaving responseFor().");
  return { res: res, captured: captured };
}

// Asks for one act as `name` does: `{ held, id }`.
function ask(name, operationId, payload, realm) {
  log.debug("Entering ask(). " + operationId);
  const entry = entryFor(operationId);
  const route = String(entry.route || entry.path);
  const action = entry.actions.filter(function (one) {
    return one.operationId === operationId;
  })[0].action;
  const req = requestOf(route, action, payload);
  const got = responseFor(req, callerOf(name, realm));
  const held = adminApi.holdForSecondAdministrator(entry, route, req, got.res);
  let answer = {};
  try {
    answer = JSON.parse(got.captured.text || '{}');
  } catch (e) {
    log.debug("Caught in ask(): " + ((e && e.message) || e));
  }
  log.debug("Leaving ask(). " + held);
  return { refused: held === true &&
             got.captured.status === HttpStatus.BAD_REQUEST &&
             /then add each member/.test(got.captured.text),
           split: held === true &&
             got.captured.status === HttpStatus.BAD_REQUEST &&
             /in separate requests/.test(got.captured.text),
           held: held === true &&
             got.captured.status === HttpStatus.ACCEPTED,
           id: (answer.approval && answer.approval.id) || '' };
}

async function approve(name, id) {
  log.debug("Entering approve(). " + id);
  const req = requestOf('/admin-api/approvals/:action', 'approve', { id: id });
  const built = responseFor(req, callerOf(name));
  const out = await adminApi.decideHeld(req, built.res,
                                        { action: 'approve', id: id });
  log.debug("Leaving approve(). " + (out && out.status));
  return out || {};
}

function rolesHeld(name, realm) {
  log.debug("Entering rolesHeld(). " + name);
  const out = rbac.rolesOf(name, realm).groups.map(function (one) {
    return one.role;
  }).sort().join(' ');
  log.debug("Leaving rolesHeld(). " + out);
  return out;
}

function recorded(code) {
  log.debug("Entering recorded(). " + code);
  const out = audit.list().filter(function (row) {
    return row.errorCode === code;
  }).length;
  log.debug("Leaving recorded(). " + out);
  return out;
}

// A setting as it is written here, whatever holds it, and put back after.
function name(key, value) {
  log.debug("Entering name(). " + key);
  const out = config.setOverride(key, value);
  if (!out.ok) {
    throw new Error(key + ': ' + out.errors.join(' '));
  }
  log.debug("Leaving name().");
}

// One LDAP operation in the ambient realm, by an administrator: its result.
function overLdap(operation, shape, by) {
  log.debug("Entering overLdap(). " + operation);
  const wire = Object.assign({ boundDn: by, channel: 'ldaps' }, shape);
  if (shape.changes) {
    wire.changes = shape.changes.map(function (one) {
      return { operation: one.operation,
               modification: { type: one.type, values: one.values } };
    });
  }
  if (operation === 'add') {
    wire.attributes = Object.keys(shape.attributes).map(function (type) {
      return { type: type, values: shape.attributes[type] };
    });
  }
  const out = ldap.performOperation(operation, wire);
  log.debug("Leaving overLdap(). " + out.ok);
  return out;
}

// What F asks of each: refused as this rule does, or the reason it was not.
function otherThan(out, shape) {
  log.debug("Entering otherThan().");
  const as = out.ok ? 'done' : out.errorName + ': ' + out.error;
  log.debug("Leaving otherThan(). " + as);
  return !out.ok && /held for a second administrator/.test(String(
    out.error)) && !/STS-/.test(String(out.error))
    ? [] : [shape + ' -> ' + as];
}

// Every source file of the service: the `.ts` where there is one.
function sources(dir, out) {
  log.debug("Entering sources().");
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (entry) {
    const full = path.join(dir, entry.name);
    const rel = path.relative(ROOT, full).split(path.sep).join('/');
    if (/(^|\/)(node_modules|\.git|embedded|generated)$/.test(rel) ||
        /^(tests|docs|companion|sdk|rust|deploy|node-ldapjs|xacml-pep)$/
          .test(rel)) {
      return;
    }
    if (entry.isDirectory()) {
      sources(full, out);
    } else if (/\.(js|ts)$/.test(entry.name) &&
               !/\.d\.ts$/.test(entry.name) &&
               !/bundle/.test(entry.name) &&
               !(/\.js$/.test(entry.name) &&
                 fs.existsSync(full.replace(/\.js$/, '.ts')))) {
      out.push(rel);
    }
  });
  log.debug("Leaving sources().");
  return out;
}

// How often a source calls each of `names`, its comments, its log lines and
// the functions' own declarations left out.
function callsIn(text, names) {
  log.debug("Entering callsIn().");
  const call = new RegExp('(^|[^\\w$])(' + names.replace(/\./g, '\\.') +
                          ')\\(', 'g');
  const code = text.split('\n').map(function (line) {
    return line.replace(/^\s*\/\/.*$/, '').replace(/\s\/\/ .*$/, '')
      .replace(/'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"/g, "''")
      .replace(/^\s*(async )?function .*$/, '');
  }).join('\n').replace(/\/\*[\s\S]*?\*\//g, '');
  const count = (code.match(call) || []).length;
  log.debug("Leaving callsIn(). " + count);
  return count;
}

function membersOfSchema(doc, schema, depth) {
  log.debug("Entering membersOfSchema().");
  let out = [];
  if (schema && depth < 7) {
    if (schema.$ref) {
      out = membersOfSchema(doc, schema.$ref.split('/').slice(1).reduce(
        function (at, key) {
          return at[key];
        }, doc), depth + 1);
    } else {
      out = Object.keys(schema.properties || {});
      ['allOf', 'anyOf', 'oneOf'].forEach(function (kind) {
        (schema[kind] || []).forEach(function (one) {
          out = out.concat(membersOfSchema(doc, one, depth + 1));
        });
      });
    }
  }
  log.debug("Leaving membersOfSchema().");
  return out;
}

// H. THE GROUP OF AGENT SUPERVISORS (#3271), who release from quarantine: a
// realm's own setting, so it is held where the realm's control is on, inside
// the realm and from outside it.
async function supervisors(t, id, ann, ben) {
  log.debug("Entering supervisors(). " + id);
  const key = 'roles.agentSupervisorGroup';
  let passed = false;
  realms.create({ id: id, domain: id + '.example.net',
                  name: 'two-person supervisors' });
  try {
    config.setOverride('admin.dualControl', false);
    const open = ask(ann, 'setRealmSetting',
                     { id: id, key: key, value: 'dcd-watch' }).held;
    realms.setOverride(id, 'admin.dualControl', true);
    const outside = [
      ['setRealmSetting', { id: id, key: key, value: 'dcd-watch' }],
      ['setRealmSetting', { id: id, key: key, value: '' }],
      ['unsetRealmSetting', { id: id, key: key }]
    ].map(function (one) {
      return ask(ann, one[0], one[1]).held;
    });
    t.equal(JSON.stringify([open].concat(outside)),
            JSON.stringify([false, true, false, true]),
            'H1. from outside the realm, naming the group is held by the ' +
            'realm\'s own control, and a reset of it; writing the value it ' +
            'has is not');
    let held = ask(ann, 'setRealmSetting',
                   { id: id, key: key, value: 'dcd-watch' });
    await realms.run(realms.get(id), async function () {
      ldap.createUser('kim', { invent: false });
      const doors = [['setSetting', { key: key, value: 'dcd-watch' }],
        ['setSettings', { [key]: 'dcd-watch', 'saml.organizationName': 'X' }],
        ['addGroupMember', { group: 'dcd-watch', member: 'kim' }],
        ['createGroup', { group: 'dcd-watch', members: ['kim'] }]];
      const before = doors.map(function (one) {
        return ask(ann, one[0], one[1]).held;
      });
      ldap.createGroup('dcd-watch', { members: ['kim'] });
      const late = await approve(ben, held.id);
      t.check(before.join() === 'true,true,false,false' && !late.ok &&
              late.status === HttpStatus.CONFLICT && !config.value(key),
              'H2. inside it too; and one whose group was given a member ' +
              'since is not run', JSON.stringify([before, late]));
      config.setOverride(key, 'dcd-watch');
      const after = doors.slice(2).concat([
        ['createGroup', { group: 'dcd-watch' }],
        ['resetSetting', { key: key }],
        ['setSetting', { key: key, value: 'dcd-watch' }]
      ]).map(function (one) {
        const got = ask(ann, one[0], one[1]);
        return got.held ? 'held' : (got.refused ? 'refused' : 'runs');
      });
      t.equal(after.join(), 'held,refused,runs,held,runs',
              'H3. with the group named, a member of it and a reset are ' +
              'held, and a create of it with members is refused; a create ' +
              'without members and the same value are neither');
    });
    // The two settings different administrators decide, in one save.
    const wide = 'workers.requestCount';
    config.setOverride('admin.dualControl', true);
    const splits = realms.run(realms.get(id), function () {
      return [{ [key]: 'dcd-other', [wide]: 2 }, { [key]: 'dcd-other' },
              { [wide]: 2 }].map(function (body) {
        return ask(ann, 'setSettings', body).split;
      });
    });
    config.setOverride('admin.dualControl', false);
    t.check(config.isProcessWide(wide) &&
            splits.join() === 'true,false,false',
            'H5. in one save with a setting of the whole service it is ' +
            'asked for apart, and either alone is not', splits.join());
    realms.setOverride(id, key, 'dcd-watch');
    held = ask(ann, 'unsetRealmSetting', { id: id, key: key });
    const out = await approve(ben, held.id);
    t.check(held.held && out.ok === true &&
            !(realms.get(id).overrides || {})[key],
            'H4. and an approved one, with nothing changed since, is made',
            JSON.stringify(out));
    passed = true;
  } finally {
    dualControl.resetForTests();
    if (passed) {
      realms.remove(id);
    }
  }
  log.debug("Leaving supervisors().");
}

async function run(t) {
  log.debug("Entering run().");
  const stamp = crypto.randomBytes(3).toString('hex');
  const ann = 'dcda' + stamp;
  const ben = 'dcdb' + stamp;
  const kim = 'dcdk' + stamp;
  const wes = 'dcdw' + stamp;
  const id = 'dcd' + stamp;
  [ann, ben, kim, wes].forEach(function (one) {
    ldap.createUser(one, { invent: false });
  });
  ['write', 'security'].forEach(function (role) {
    rbac.grant(ann, role, { via: 'test' });
    rbac.grant(ben, role, { via: 'test' });
  });
  const names = {};
  GROUP_SETTINGS.forEach(function (key) {
    names[key] = String(config.value(key));
  });
  // What a caller of this process had set, which is put back.
  const before = GROUP_SETTINGS.concat('admin.dualControl')
    .map(function (key) {
      return { key: key, set: config.sourceOf(key) === 'override',
               value: config.value(key) };
    });
  // The groups of the default realm this file may make, those not there yet.
  const made = ['dcd-staff-', 'dcd-nobody-', 'dcd-ops-'].map(function (one) {
    return one + stamp;
  }).concat(GROUP_SETTINGS.map(function (key) {
    return names[key];
  })).filter(function (cn) {
    return !ldap.readGroupEntry(ldap.groupDnFor(cn));
  });
  const defaults = GROUP_SETTINGS.map(function (key) {
    return names[key];
  }).join(' ');
  realms.create({ id: id, domain: id + '.example.net',
                  name: 'two-person doors' });
  try {
    dualControl.resetForTests();
    config.setOverride('admin.dualControl', true);

    // A. CREATING A ROLE'S GROUP. In a realm, where the read and the security
    // group are made by nobody; the write group is given a name of its own.
    const realm = realms.get(id);
    await realms.run(realm, async function () {
      ldap.createUser('kim', { invent: false });
      config.setOverride('admin.dualControl', true);
      const missing = [];
      GROUP_SETTINGS.forEach(function (key) {
        const cn = names[key];
        const there = ldap.readGroupEntry(ldap.groupDnFor(cn));
        if (there) {
          return;
        }
        missing.push(cn);
      });
      t.check(missing.length > 0,
              'A0. a new realm lacks at least one role\'s group', defaults);
      const wrong = [];
      missing.forEach(function (cn) {
        [{ group: cn, members: ['kim'] },
         { group: cn, members: 'kim' },
         { group: ' ' + cn.toUpperCase() + ' ', members: ['kim'] },
         { group: '', displayName: cn, members: ['kim'] },
         { group: ldap.groupDnFor(cn), members: ['kim'] }
        ].forEach(function (body) {
          if (!ask(ann, 'createGroup', body).refused) {
            wrong.push(JSON.stringify(body));
          }
        });
      });
      t.check(wrong.length === 0 && rolesHeld('kim', id) === '',
              'A1. creating a role\'s group with members in it is refused, ' +
              'by `group` or `displayName`, in any case, with a list or ' +
              'one text, and nobody holds the role', wrong.join(' '));
      const free = [{ group: missing[0] }, { group: missing[0], members: [] },
                    { group: missing[0], members: ' , \n' },
                    { group: 'dcd-crew', members: ['kim'] }]
        .filter(function (body) {
          const got = ask(ann, 'createGroup', body);
          return got.held || got.refused;
        });
      t.check(free.length === 0,
              'A2. with nobody in it, or of another name, it is not',
              JSON.stringify(free));
      // What the refusal says to do.
      const empty = await adminActions.groupsAction(
        { action: 'create', group: missing[0] }, { via: 'api', actor: ann });
      const joins = ask(ann, 'addGroupMember',
                        { group: missing[0], member: 'kim' });
      const waits = rolesHeld('kim', id);
      const joined = await approve(ben, joins.id);
      t.check(empty.ok === true && joins.held && waits === '' &&
              joined.ok === true && rolesHeld('kim', id) !== '',
              'A3. the empty group is made at once, and its first member ' +
              'waits for a second administrator and joins on the approval',
              JSON.stringify([empty.errors, joins, waits, joined.errors]));
      GROUP_SETTINGS.forEach(function (key) {
        if (names[key] === missing[0]) {
          rbac.revoke('kim', key.slice(6, -5), { via: 'test', realm: id });
        }
      });
      // The control of the realm alone, with the service's off.
      realms.run(realms.get(realms.DEFAULT_ID), function () {
        config.setOverride('admin.dualControl', false);
      });
      const own = missing.every(function (cn) {
        return ask(ann, 'createGroup', { group: cn, members: ['kim'] })
          .refused;
      });
      config.setOverride('admin.dualControl', false);
      const off = ask(ann, 'createGroup',
                      { group: missing[0], members: ['kim'] });
      config.setOverride('admin.dualControl', true);
      realms.run(realms.get(realms.DEFAULT_ID), function () {
        config.setOverride('admin.dualControl', true);
      });
      t.check(own && !off.refused && !off.held,
              'A4. the realm\'s own control refuses it as well, and with ' +
              'both off it runs', JSON.stringify([own, off]));
      dualControl.resetForTests();
    });

    // B. WHICH GROUP HOLDS A ROLE
    ldap.createGroup('dcd-staff-' + stamp, { members: [kim] });
    const staff = 'dcd-staff-' + stamp;
    const nobody = 'dcd-nobody-' + stamp;
    const doors = [];
    GROUP_SETTINGS.forEach(function (key) {
      const many = { 'saml.organizationName': 'X' };
      many[key] = nobody;
      [['setSetting', { key: key, value: staff }],
       ['setSetting', { key: key, value: nobody }],
       ['setSetting', { reset: key }],
       ['setSettings', many],
       ['setSettings', { reset: key }],
       ['resetSetting', { key: key }],
       ['resetSetting', { reset: key }]].forEach(function (one) {
        if (!ask(ann, one[0], one[1]).held) {
          doors.push(one[0] + ' ' + JSON.stringify(one[1]));
        }
        realms.run(realm, function () {
          if (!ask(ann, one[0], one[1]).held) {
            doors.push('at the realm ' + one[0] + ' ' +
                       JSON.stringify(one[1]));
          }
        });
        dualControl.resetForTests();
      });
    });
    t.check(ask(ann, 'resetAllSettings', {}).held && doors.length === 0 &&
            defaults === GROUP_SETTINGS.map(function (key) {
              return String(config.value(key));
            }).join(' '),
            'B1. a change of the group that holds a role is held at set, ' +
            'set-many, reset and reset-all, at the service\'s address and at ' +
            'a realm\'s, for a group with members, for one with none and for ' +
            'one that is not there', doors.join('; '));
    const same = { 'saml.organizationName': 'X' };
    GROUP_SETTINGS.forEach(function (key) {
      same[key] = names[key];
    });
    t.check(!ask(ann, 'setSettings', same).held &&
            !ask(ann, 'setSetting', { key: 'admin.writeGroup',
                                      value: names['admin.writeGroup'] }).held,
            'B2. a section saved with those settings as they are is not');
    const carried = GROUP_SETTINGS.filter(function (key) {
      return realms.setOverride(id, key, staff).ok ||
        realms.create({ id: id + 'x', domain: id + 'x.example.net',
                        name: 'x', overrides: { [key]: staff } }).ok;
    });
    t.check(carried.length === 0 && !realms.get(id + 'x'),
            'B3. no realm carries one of them, set on it or created with it',
            carried.join(' '));
    dualControl.resetForTests();

    // C. JUDGED AGAIN WHEN IT IS APPROVED
    const cn = 'dcd-ops-' + stamp;
    ldap.createGroup(cn, { members: [] });
    const change = { key: 'admin.readGroup', value: cn };
    let held = ask(ann, 'setSetting', change);
    let out = await approve(ben, held.id);
    t.check(held.held && out.ok === true &&
            config.value('admin.readGroup') === cn,
            'C1. with nothing changed the approved change is made',
            JSON.stringify(out));
    name('admin.readGroup', names['admin.readGroup']);

    held = ask(ann, 'setSetting', change);
    ldap.addGroupMember(cn, kim, {});
    const before = recorded('STS-ADMIN-1140');
    out = await approve(ben, held.id);
    t.check(held.held && out.ok === false &&
            out.status === HttpStatus.CONFLICT &&
            config.value('admin.readGroup') === names['admin.readGroup'] &&
            rolesHeld(kim) === '' && recorded('STS-ADMIN-1140') > before &&
            dualControl.get(held.id).status === 'failed',
            'C2. somebody added to the group while it waited: it is not ' +
            'made, and is recorded as failed, STS-ADMIN-1140',
            JSON.stringify(out));

    held = ask(ann, 'setSettings', Object.assign({
      'admin.dualControlLifetimeHours': '12' }, same));
    name('admin.readGroup', nobody);
    out = await approve(ben, held.id);
    t.check(held.held && out.ok === false &&
            config.value('admin.readGroup') === nobody,
            'C3. a section held for another change does not put back a ' +
            'role\'s group that changed while it waited', JSON.stringify(out));
    name('admin.readGroup', names['admin.readGroup']);

    held = ask(ann, 'addGroupMember',
               { group: names['admin.writeGroup'], member: kim });
    name('admin.readGroup', names['admin.writeGroup']);
    name('admin.writeGroup', nobody);
    rbac.grant(ann, 'write', { via: 'test' });
    out = await approve(ben, held.id);
    t.check(held.held && out.ok === false && rolesHeld(kim) === '',
            'C4. a member is not added to a group that holds another role by ' +
            'then', JSON.stringify(out));
    GROUP_SETTINGS.forEach(function (key) {
      name(key, names[key]);
    });

    // A row an earlier release held says nothing of what it would do.
    const read = names['admin.readGroup'];
    if (!ldap.readGroupEntry(ldap.groupDnFor(read))) {
      ldap.createGroup(read, { members: [] });
    }
    const early = async function (between) {
      const one = ask(ann, 'addGroupMember',
                      { group: read, member: kim });
      delete dualControl.get(one.id).basis;
      between();
      const answer = await approve(ben, one.id);
      const now = [].concat(rbac.membersOfGroupNamed(
        read)).filter(function (dn) {
        return dn.indexOf(kim) >= 0;
      }).length;
      return { held: one.held, ok: answer.ok, joined: now,
               why: String((answer.errors || [])[0] || '') };
    };
    const codes = function () {
      return [recorded('STS-ADMIN-1140'), recorded('STS-ADMIN-0980')];
    };
    const was = codes();
    const other = await early(function () {
      name('admin.securityGroup', read);
    });
    const since = codes().map(function (count, i) {
      return count - was[i];
    }).join(' ');
    name('admin.securityGroup', names['admin.securityGroup']);
    const plain = await early(function () {});
    rbac.revoke(kim, 'read', { via: 'test' });
    t.check(other.held && /Security Administrator/.test(other.why) &&
            other.joined === 0 && since === '1 0' &&
            plain.held && plain.ok === true && plain.joined === 1,
            'C5. one an earlier release held is run as before, and not on ' +
            'Admin Write where it needs a Security Administrator by now, ' +
            'which its one audit row records as STS-ADMIN-1140',
            JSON.stringify([other, plain, since]));
    dualControl.resetForTests();

    // C6. THE AUTHORITY IT NEEDS is the approver's too.
    rbac.grant(wes, 'write', { via: 'test' });
    const grant = ask(ann, 'grantAdminRole', { username: kim,
                                               role: 'security' });
    const needs = (dualControl.get(grant.id) || {}).authority;
    const lesser = await approve(wes, grant.id);
    const still = rolesHeld(kim);
    const equal = await approve(ben, grant.id);
    t.check(grant.held && needs === 'SECURITY_ADMIN' &&
            lesser.ok === false &&
            lesser.status === HttpStatus.FORBIDDEN && still === '' &&
            equal.ok === true && rolesHeld(kim) === 'security',
            'C6. a grant of Security Administrator is approved by one, and ' +
            'not by somebody who holds Admin Write alone',
            JSON.stringify([needs, lesser.errors, equal.errors]));
    rbac.revoke(kim, 'security', { via: 'test' });
    rbac.revoke(wes, 'write', { via: 'test' });
    dualControl.resetForTests();

    // D. THE DOORS WITHOUT A ROW
    await realms.run(realm, async function () {
      const by = { via: 'api', actor: ann };
      const base = ldap.usersDn().split(',').slice(1).join(',');
      const group = names['admin.writeGroup'];
      const ldif = ['dn: uid=liz,ou=users,' + base,
                    'objectClass: inetOrgPerson', 'uid: liz', 'cn: Liz',
                    'sn: Liz', 'memberOf: ' + ldap.groupDnFor(group), '']
        .join('\n');
      const imported = await adminActions.usersAction(
        { action: 'import-ldif', ldif: ldif }, by);
      const set = await adminActions.usersAction(
        { action: 'set-attribute', username: 'kim', attribute: 'memberOf',
          value: ldap.groupDnFor(group) }, by);
      t.check(imported.ok === false && set.ok === false &&
              !ldap.existingUserEntry('liz') && rolesHeld('kim', id) === '',
              'D1. a person is neither imported with a membership nor given ' +
              'one as an attribute', JSON.stringify([imported, set])
                .slice(0, 400));

      // Two, because the last holder of the role is never deleted.
      ldap.createUser('kay', { invent: false });
      rbac.grant('kay', 'write', { via: 'test', realm: id });
      rbac.grant('kim', 'write', { via: 'test', realm: id });
      const was = rolesHeld('kim', id);
      const gone = await adminActions.usersAction(
        { action: 'delete', username: 'kim' }, by);
      ldap.createUser('kim', { invent: false });
      t.check(/write/.test(was) && gone.ok && rolesHeld('kim', id) === '',
              'D2. somebody made under a deleted administrator\'s name holds ' +
              'nothing', was + ' / ' + rolesHeld('kim', id));

      const row = roles.read('ADMIN_WRITE');
      const person = roles.write('ADMIN_WRITE', Object.assign({}, row,
        { users: ['kim'], conferredBy: undefined }));
      const other = roles.write('ADMIN_WRITE', Object.assign({}, row,
        { groups: ['dcd-crew'], conferredBy: undefined }));
      const client = roles.write('ADMIN_WRITE', Object.assign({}, row,
        { conferredBy: ['sts-user-portal'] }));
      t.check(!person.ok && !other.ok && !client.ok,
              'D3. the role register takes no person, no other group and no ' +
              'conferring client for a console role',
              JSON.stringify([person.ok, other.ok, client.ok]));

      const policy = require('../common/registration_policy');
      const refused = GROUP_SETTINGS.filter(function (key) {
        return policy.refusedDefaults({ roles: [], groups: [names[key]],
          facts: { liveGroups: policy.liveGroupNames(), seedGroups: [],
                   roles: [], creatable: null } }).ok === false;
      });
      t.equal(refused.length, GROUP_SETTINGS.length,
              'D4. registration gives nobody a console role\'s group');

      // The remote PEPs an enable of fine-grained authorization grants.
      ldap.createGroup('dcd-peps', { members: ['kim'] });
      if (!ldap.readGroupEntry(ldap.groupDnFor(group))) {
        ldap.createGroup(group, { members: [] });
      }
      config.setOverride('roles.remotePepGroup', 'dcd-peps');
      config.setOverride('roles.authzenPepGroup', group);
      const granted = require('../authzen/authzen_admin')
        .grantRemotePeps('sts-user-portal', by);
      config.clearOverride('roles.authzenPepGroup');
      const usual = require('../authzen/authzen_admin')
        .grantRemotePeps('sts-user-portal', by);
      t.check(granted.granted.length === 0 && granted.failed.length === 1 &&
              rolesHeld('kim', id) === '' && usual.total === 1,
              'D5. enabling fine-grained authorization adds nobody to a ' +
              'console role\'s group', JSON.stringify(granted));
    });

    // F. LDAP AND SCIM
    await realms.run(realm, async function () {
      config.setOverride('admin.dualControl', true);
      const ProtectedFields = require('../common/protected_fields');
      const by = 'uid=kay,' + ldap.usersDn();
      const kimDn = 'uid=kim,' + ldap.usersDn();
      const base = ldap.usersDn().split(',').slice(1).join(',');
      const apps = 'ou=applications,' + base;
      const roleDn = 'cn=ADMIN_WRITE,ou=roles,' + base;
      const crew = ldap.groupDnFor('dcd-crew');
      const groupOf = function (dn, cns, attribute, member) {
        const attributes = { objectClass: ['top', 'groupOfNames'], cn: cns };
        attributes[attribute] = [member];
        return { dn: dn, attributes: attributes };
      };
      const change = function (dn, operation, type, values) {
        return { dn: dn, changes: [{ operation: operation, type: type,
                                     values: values }] };
      };
      ldap.createUser('kim', { invent: false });
      ldap.createGroup('dcd-crew', { members: ['kim'] });
      overLdap('add', { dn: 'cn=dcd-app,' + apps, attributes: {
        objectClass: ['top'], cn: ['dcd-app'],
        appIdentifier: ['dcd-app'] } }, by);
      GROUP_SETTINGS.forEach(function (key) {
        if (!ldap.readGroupEntry(ldap.groupDnFor(names[key]))) {
          ldap.createGroup(names[key], { members: [] });
        }
      });
      const free = GROUP_SETTINGS.map(function (key) {
        return names[key];
      }).filter(function (cn) {
        return (ldap.readGroupEntry(ldap.groupDnFor(cn)).members || [])
          .length === 0;
      })[0];
      const wrong = [];
      const refusedAll = function (operation, shapes) {
        shapes.forEach(function (one) {
          otherThan(overLdap(operation, one, by), operation + ' ' +
                    JSON.stringify(one)).forEach(function (why) {
            wrong.push(why);
          });
        });
      };
      const before310 = recorded('STS-LDAP-0310');
      GROUP_SETTINGS.forEach(function (key) {
        const dn = ldap.groupDnFor(names[key]);
        const now = (ldap.readGroupEntry(dn).members || []).map(
          function (one) {
            return one.dn;
          });
        refusedAll('modify', [
          change(dn, 'add', 'member', [kimDn]),
          change(dn, 'add', 'uniqueMember', [kimDn]),
          change(dn, 'add', 'memberUid', ['kim']),
          change(dn, 'add', 'member', [crew]),
          change(dn, 'replace', 'member', now.concat(kimDn)),
          change(dn, 'replace', 'member', [kimDn])]);
      });
      // The group made, or a group that takes its name or its place.
      ldap.deleteGroupEntry(ldap.groupDnFor(free));
      refusedAll('add', [
        groupOf(ldap.groupDnFor(free), [free], 'member', kimDn),
        groupOf(ldap.groupDnFor(free.toUpperCase()), [free], 'memberUid',
                'kim'),
        groupOf('cn=' + free + ',' + ldap.usersDn(), [free], 'member', kimDn),
        groupOf(ldap.groupDnFor('dcd-other'), [free], 'member', kimDn),
        groupOf(ldap.groupDnFor('dcd-other'), ['dcd-other', free], 'member',
                kimDn)]);
      refusedAll('modify', [change(crew, 'replace', 'cn', [free]),
                            change(crew, 'add', 'cn', [free])]);
      refusedAll('modifyDN', [
        { dn: crew, newRdn: 'cn=' + free, deleteOldRdn: true },
        { dn: crew, newRdn: 'cn=' + free, deleteOldRdn: false }]);
      // The role's own entry, and one that carries its name.
      refusedAll('modify', [
        change(roleDn, 'add', 'roleMemberApplication', ['dcd-app']),
        change(roleDn, 'add', 'roleConferredBy', ['dcd-app'])]);
      refusedAll('add', [{ dn: 'cn=dcd-role,ou=roles,' + base, attributes: {
        objectClass: ['top'], cn: ['ADMIN_WRITE'],
        roleMemberApplication: ['dcd-app'] } }]);
      // An application given a name the role lists.
      const listed = roles.read('ADMIN_WRITE').applications[0];
      refusedAll('modify', [
        change('cn=dcd-app,' + apps, 'add', 'oauthClientId', [listed])]);
      refusedAll('add', [{ dn: 'cn=dcd-two,' + apps, attributes: {
        objectClass: ['top'], cn: ['dcd-two'], appIdentifier: ['dcd-two'],
        oauthClientId: [listed] } }]);
      t.check(wrong.length === 0 && listed && rolesHeld('kim', id) === '' &&
              recorded('STS-LDAP-0310') > before310,
              'F1. over LDAP nobody is made to hold a console role: a member ' +
              'added by any attribute or a replace, a group made with ' +
              'members or given a role group\'s name or place, an ' +
              'application on the role or given a name it lists; the text ' +
              'says where it is done and carries no code',
              wrong.join('; ') || rolesHeld('kim', id));

      const bySim = function (fn) {
        return ProtectedFields.as({ door: 'scim', who: 'kay',
          holdsAdminWrite: function () {
            return true;
          } }, fn);
      };
      const free403 = bySim(function () {
        return [
          ldap.writeGroupEntry(ldap.groupDnFor(free), { cn: [free],
            objectClass: ['top', 'groupOfNames'], member: [kimDn] }),
          ldap.writeGroupEntry(crew, { cn: [free],
            objectClass: ['top', 'groupOfNames'], member: [kimDn] }),
          ldap.writeGroupEntry(ldap.groupDnFor(names['admin.writeGroup']), {
            cn: [names['admin.writeGroup']],
            objectClass: ['top', 'groupOfNames'], member: [by, kimDn] })];
      });
      t.check(free403.every(function (one) {
        return one.ok === false && one.reason === 'two-person-approval' &&
          /held for a second administrator/.test(one.errors[0]);
      }) && rolesHeld('kim', id) === '',
              'F2. nor over SCIM', JSON.stringify(free403));

      // A NAME A ROLE'S GROUP HOLDS FOR NOBODY (a store written before
      // 2026-11-10 can): the entry made there would hold the role.
      ldap.createGroup(free, { members: [] });
      const ghost = 'uid=dcd-ghost,' + ldap.usersDn();
      const kept = ldap.readGroupEntry(ldap.groupDnFor(free));
      const direct = ldap.adoptEntry(kept.dn, Object.assign({},
        kept.attributes, { member: [ghost] }), 'test');
      const made = overLdap('add', { dn: ghost, attributes: {
        objectClass: ['top', 'inetOrgPerson'], uid: ['dcd-ghost'],
        cn: ['G'], sn: ['G'] } }, by);
      const moved = overLdap('modifyDN', { dn: kimDn, newRdn: 'uid=dcd-ghost',
                                           deleteOldRdn: true }, by);
      const scimMade = bySim(function () {
        return ldap.createUser('dcd-ghost', { invent: false });
      });
      t.check(direct && otherThan(made, 'add').length === 0 &&
              otherThan(moved, 'modifyDN').length === 0 &&
              scimMade.ok === false && !ldap.existingUserEntry('dcd-ghost') &&
              !!ldap.existingUserEntry('kim'),
              'F3. nor is an entry made at, or moved to, a name a role\'s ' +
              'group holds already',
              JSON.stringify([direct, made, moved, scimMade]).slice(0, 900));

      // THE OTHER DOORS THAT MAKE ONE, each with its own answer.
      const applications = require('../common/applications');
      const scimAuth = require('../scim/scim_auth');
      const stats = require('../common/admin_stats');
      const taken = 'dcd-listed';
      const pem = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
        .publicKey.export({ type: 'spki', format: 'pem' });
      const before311 = recorded('STS-LDAP-0311');
      const signIn = { id: 'dcd-partner', create: true, attributes: {
        cn: 'G', sn: 'G' } };
      const console1 = await adminActions.usersAction({ action: 'create',
        username: 'dcd-ghost', invent: false,
        attributes: { cn: 'G', sn: 'G' } }, { via: 'api', actor: ann });
      const doors = {
        console: console1,
        import: await adminActions.usersAction({ action: 'import-ldif',
          ldif: ['dn: ' + ghost, 'objectClass: inetOrgPerson',
                 'uid: dcd-ghost', 'cn: G', 'sn: G', ''].join('\n') },
          { via: 'api', actor: ann }),
        registration: ldap.createUser('dcd-ghost', { invent: false,
          origin: 'self-registration', provisionedBy: 'self-registration' }),
        hoba: scimAuth.registerHobaKey({ method: 'POST', headers: {
          'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ pub: pem, username: 'dcd-ghost',
                                      kid: 'dcd-kid' }).toString() })
      };
      stats.recordAuthentication({ presented: 'dcd-ghost',
        protocol: 'OpenID Connect', federation: signIn });
      const saidNo = Object.keys(doors).filter(function (door) {
        const one = doors[door];
        const text = String((one.errors || [one.detail]).join(' '));
        return one.ok !== false || !/already names/.test(text) ||
          /STS-/.test(text) || (one.status || 400) !== 400;
      });
      t.check(saidNo.length === 0 && !ldap.existingUserEntry('dcd-ghost') &&
              signIn.refusedWith === 'STS-LDAP-0311' &&
              recorded('STS-LDAP-0311') >= before311 + 5,
              'F3a. nor by the console, an import, a registration, a HOBA ' +
              'key or a first federated sign-in, each recorded and answered',
              saidNo.join(' ') + ' ' + signIn.refusedWith + ' ' +
              JSON.stringify(doors).slice(0, 900));

      const role = roles.read('ADMIN_WRITE');
      const wrote = roles.write('ADMIN_WRITE', Object.assign({}, role, {
        applications: role.applications.concat(taken),
        conferredBy: undefined }));
      const byHand = applications.createApplication({ identifier: taken,
        kind: 'oauth2-client' });
      const registered = applications.register(taken, {
        client_name: 'Listed', redirect_uris: ['https://dcd.example/cb'] });
      applications.createApplication({ identifier: 'dcd-plain',
        kind: 'oauth2-client' });
      const renamed = applications.updateApplication('dcd-plain', {
        attribute: 'oauthClientId', value: taken, mode: 'set' });
      t.check(wrote.ok && byHand.ok === false &&
              /already names/.test(byHand.errors.join(' ')) &&
              registered === null && renamed.ok === false &&
              !applications.get(taken),
              'F3b. nor is an application made, registered or renamed onto ' +
              'an identifier a console role lists',
              JSON.stringify([wrote.errors, byHand, registered, renamed])
                .slice(0, 900));
      roles.write('ADMIN_WRITE', Object.assign({}, role, {
        conferredBy: undefined }));
      const afterwards = applications.createApplication({ identifier: taken,
        kind: 'oauth2-client' });

      // LET THROUGH: an entry that arrives from the store or another cell,
      // and the service's own bootstrap administrator.
      const arrived = ldap.adoptEntry(ghost, { objectClass: ['top',
        'inetOrgPerson'], uid: ['dcd-ghost'], cn: ['G'], sn: ['G'] }, 'test');
      ldap.deletePerson(ghost, { undo: true });
      const again311 = ldap.readGroupEntry(ldap.groupDnFor(free));
      ldap.adoptEntry(again311.dn, Object.assign({}, again311.attributes,
        { member: [ghost] }), 'test');
      const own = ldap.createUser('dcd-ghost', { invent: false,
                                                 byService: true });
      ldap.deletePerson(ghost, { undo: true });
      t.check(afterwards.ok && arrived && own.ok,
              'F3c. the application is made once the role does not list it; ' +
              'an entry from the store or another cell, and the service\'s ' +
              'own administrator, are not refused',
              JSON.stringify([afterwards.errors, !!arrived, own.errors]));

      // WHAT GIVES NOBODY A ROLE IS UNCHANGED.
      const write = ldap.groupDnFor(names['admin.writeGroup']);
      rbac.grant('kim', 'write', { via: 'test', realm: id });
      const two = [by, kimDn];
      const done = [
        ['modify', change(write, 'replace', 'member', two)],
        ['modify', change(write, 'replace', 'member',
                          two.slice(0).reverse())],
        ['modify', change(write, 'add', 'description', ['x'])],
        ['modify', change(write, 'delete', 'member', [kimDn])],
        ['modify', change(crew, 'add', 'member', [by])],
        ['modifyDN', { dn: crew, newRdn: 'cn=dcd-crew2',
                       deleteOldRdn: true }],
        ['add', groupOf(ldap.groupDnFor('dcd-three'), ['dcd-three'],
                        'member', kimDn)],
        ['modify', change('cn=dcd-app,' + apps, 'add', 'oauthClientId',
                          ['dcd-client'])],
        ['modify', change(roleDn, 'delete', 'roleMemberApplication',
                          [listed])]
      ].map(function (one) {
        const out = overLdap(one[0], one[1], by);
        return out.ok ? '' : JSON.stringify(one[1]) + ' -> ' + out.error;
      }).filter(Boolean);
      t.check(done.length === 0,
              'F4. a role\'s members as they are, one taken away, and any ' +
              'other group, role or application, are written as before',
              done.join('; '));

      config.setOverride('admin.dualControl', false);
      const off = [
        ['modify', change(write, 'add', 'member', [kimDn])],
        ['modify', change(roleDn, 'add', 'roleMemberApplication', [listed])]
      ].filter(function (one) {
        return !overLdap(one[0], one[1], by).ok;
      });
      const offScim = bySim(function () {
        return ldap.writeGroupEntry(write, { cn: [names['admin.writeGroup']],
          objectClass: ['top', 'groupOfNames'], member: [by, kimDn] });
      });
      t.check(off.length === 0 && offScim.ok === true &&
              /write/.test(rolesHeld('kim', id)),
              'F5. with two-person approval off both are as they were',
              JSON.stringify([off, offScim.errors]));
      config.setOverride('admin.dualControl', true);

      // G. THE SWITCH THAT KEEPS SCIM FROM ADMINISTRATORS
      const key = 'scim.protectAdministrators';
      const many = { 'saml.organizationName': 'X' };
      many[key] = 'false';
      const same = Object.assign({}, many);
      same[key] = 'true';
      const offs = [['setSetting', { key: key, value: 'false' }],
                    ['setSetting', { key: key, value: 'off' }],
                    ['setSettings', many]];
      const heldAll = offs.every(function (one) {
        return ask(ann, one[0], one[1]).held;
      });
      const atService = realms.run(realms.get(realms.DEFAULT_ID),
        function () {
          return ask(ann, 'setRealmSetting',
                     { id: id, key: key, value: 'false' }).held;
        });
      const on = [['setSetting', { key: key, value: 'true' }],
                  ['setSettings', same],
                  ['resetSetting', { key: key }]].some(function (one) {
        return ask(ann, one[0], one[1]).held;
      });
      config.setOverride(key, 'false');
      const again = ask(ann, 'setSettings', many).held;
      config.setOverride(key, 'true');
      // A reset, where the service's own value is off.
      let back = false;
      let unset = false;
      realms.run(realms.get(realms.DEFAULT_ID), function () {
        config.setOverride(key, 'false');
      });
      try {
        back = ask(ann, 'resetSetting', { key: key }).held;
        unset = realms.run(realms.get(realms.DEFAULT_ID), function () {
          return ask(ann, 'unsetRealmSetting', { id: id, key: key }).held;
        });
      } finally {
        realms.run(realms.get(realms.DEFAULT_ID), function () {
          config.clearOverride(key);
        });
      }
      const stray = ask(ann, 'resetSetting', { key: 'admin.writeGroup',
        value: config.value('admin.writeGroup') }).held;
      t.check(stray, 'G0. a reset of a role\'s group setting waits whatever ' +
              'value is sent beside its name');
      t.check(heldAll && atService && !on && !again && back && unset,
              'G1. scim.protectAdministrators switched off waits, set, saved ' +
              'with others, reset or unset, in the realm and from the ' +
              'service\'s address; switched on, or saved as it is, it does ' +
              'not', JSON.stringify([heldAll, atService, on, again, back,
                                     unset]));
      dualControl.resetForTests();
    });
    // While ann and ben still hold Admin Write. The finally below removes
    // them, and with one administrator an act runs at once.
    await supervisors(t, 'dcs' + stamp, ann, ben);
  } finally {
    before.forEach(function (one) {
      if (one.set) {
        config.setOverride(one.key, one.value);
      } else {
        config.clearOverride(one.key);
      }
    });
    dualControl.resetForTests();
    // Whatever failed, nobody made here goes on administering the service
    // for the files that run after this one. `undo`: the last Security
    // Administrator is not kept, since nobody was one before.
    [ann, ben, kim, wes].forEach(function (one) {
      ldap.deletePerson('uid=' + one + ',' + ldap.usersDn(), { undo: true });
    });
    made.forEach(function (cn) {
      if (ldap.readGroupEntry(ldap.groupDnFor(cn))) {
        ldap.deleteGroupEntry(ldap.groupDnFor(cn));
      }
    });
    if (!t.failures || t.failures().length === 0) {
      realms.remove(id);
    }
  }

  const left = [ann, ben, kim, wes].filter(function (one) {
    return ldap.existingUserEntry(one) || rolesHeld(one) !== '';
  }).concat(made.filter(function (cn) {
    return ldap.readGroupEntry(ldap.groupDnFor(cn));
  }), before.filter(function (one) {
    return (config.sourceOf(one.key) === 'override') !== one.set ||
      config.value(one.key) !== one.value;
  }).map(function (one) {
    return one.key;
  }));
  t.check(left.length === 0, 'D6. the people, groups and settings of the ' +
          'default realm are as they were', left.join(' '));

  // E. NOTHING NEW GOES UNJUDGED
  const files = sources(ROOT, []);
  const unjudged = [];
  Object.keys(WRITERS).forEach(function (writer) {
    const listed = WRITERS[writer];
    files.forEach(function (rel) {
      if (rel === 'common/config.js' || rel === 'common/realms.js') {
        return;
      }
      const names = writer.split('|').map(function (one) {
        return one.indexOf('verride') >= 0
          ? '(?:config|realms)\'?\\)?.' + one : '(?:\\w+\\.)?' + one;
      }).join('|');
      const calls = callsIn(fs.readFileSync(path.join(ROOT, rel), 'utf8'),
                            names);
      const wanted = listed[rel] ? listed[rel][0] : 0;
      if (calls !== wanted) {
        unjudged.push(rel + ' calls ' + writer + ' ' + calls + ' times, ' +
                      'and ' + wanted + ' are judged here');
      }
    });
  });
  t.check(files.length > 300 && unjudged.length === 0,
          'E1. every caller of what writes a membership or a setting is ' +
          'judged in this file', unjudged.join('; '));

  const doc = require('../models/generated/openapi.management.json');
  const rows = dualControl.HELD.concat(dualControl.REFUSED).map(function (row) {
    return row.operationId;
  });
  const naming = [];
  Object.keys(doc.paths).forEach(function (one) {
    const post = doc.paths[one].post;
    const body = post && post.requestBody && post.requestBody.content &&
      post.requestBody.content['application/json'];
    if (body && membersOfSchema(doc, body.schema, 0).some(function (member) {
      return NAMES_ONE.test(member);
    })) {
      naming.push(post.operationId);
    }
  });
  const open = naming.filter(function (one) {
    return rows.indexOf(one) < 0 && !NOT_HELD[one];
  });
  const stale = Object.keys(NOT_HELD).filter(function (one) {
    return naming.indexOf(one) < 0 || rows.indexOf(one) >= 0;
  });
  t.check(naming.length > 50 && open.length === 0 && stale.length === 0,
          'E2. every management API operation whose body names a group, a ' +
          'role, a member, a setting or a whole entry is a row of the table ' +
          'or is listed here with why not',
          JSON.stringify({ open: open, stale: stale }));
  log.debug("Leaving run().");
}

// ASKED AS PRODUCT ASKS IT (#3670): development asks no second
// administrator (`dual_control_kit.js`).
module.exports = {
  name: 'dual_control_doors',
  describe: 'two-person approval holds every management API act that can ' +
            'make somebody hold a console role, and judges it again when it ' +
            'is approved (#3279)',
  run: function (t) {
    return require('./dual_control_kit').inProduct(t, run);
  }
};
