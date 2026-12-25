// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing_policy_doors.js
//
// ===========================================================================
// WHO WRITES A POLICY THAT DECIDES STANDING APPROVALS (#3028, section 13).
//
// A security administrator, at every door that writes `ou=policies`, and
// Admin Write every other XACML policy there. Over the real gate of the
// management API, actions, policy store and directory handlers, in a realm of
// its own. The gate is asked what a request needs; `sts_agent_standing.js`
// has the tokens.
//
//   A  /admin-api/xacml: each act on such an entry, before and after
//   B  and each act on another entry, which stays Admin Write's
//   C  the store, behind every door that does not ask
//   D  the directory's socket, in both modes
//   E  a policy of another kind decides nothing, and no agent names one
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');
const adminActions = require('../admin-core/admin_actions');
const adminApi = require('../mgmt-api/admin_api');
const adminRbac = require('../admin-ui/admin_rbac');
const agents = require('../common/agents');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const model = require('../xacml/xacml_model');
const roleEligibility = require('../xacml/role_eligibility');
const roles = require('../common/roles');
const standing = require('../common/agent_standing');
require('../xacml/xacml_admin');

const log = require('bunyan').createLogger({
  name: 'agent_standing_policy_doors',
  level: process.env.LOG_LEVEL || 'info' });

const ENTRY = 'agent-approval';
const REPEATS = 'repeats';
const PLAIN = 'plain';
const CODE = 'STS-API-0138';
const SECURITY = Object.freeze({ security: true });

function text(k, template, name) {
  log.debug('Entering text(). ' + template);
  const built = world.must(k.templates.build(template,
    template === ENTRY ? { personChooses: 'yes', maxRuns: '7' } : {},
    { name: name }),
  'template');
  log.debug('Leaving text().');
  return k.xml.writePolicy(built.policy);
}

// Puts the three entries there: the default one, one an agent may name, and
// an ordinary one.
function reset(k) {
  log.debug('Entering reset().');
  [ENTRY, REPEATS].forEach(function (name) {
    world.must(k.store.write(name, text(k, ENTRY, name),
      Object.assign({ enabled: true }, SECURITY)), name);
  });
  world.must(k.store.write(PLAIN, text(k, k.policy.POLICY_NAME, PLAIN),
    Object.assign({ enabled: true }, SECURITY)), PLAIN);
  log.debug('Leaving reset().');
}

// What the management API's gate asks for a request.
function gate(api, action, body) {
  log.debug('Entering gate(). ' + action);
  const change = api.securityChangeOf({ method: 'POST', query: {},
    path: '/xacml/' + action, headers: { 'content-type':
      'application/json' }, body: JSON.stringify(body) });
  log.debug('Leaving gate().');
  return change ? change.kind : null;
}

function act(action, body, context) {
  log.debug('Entering act(). ' + action);
  log.debug('Leaving act().');
  return adminActions.xacmlAction(Object.assign({ action: action }, body),
                                  context);
}

function held(k) {
  log.debug('Entering held().');
  log.debug('Leaving held().');
  return JSON.stringify(k.store.all().map(function (row) {
    return [row.name, row.document, row.enabled];
  }));
}

// The path of the first advice of an entry, as the editor addresses it.
function editing(k, document, name) {
  log.debug('Entering editing().');
  const alfa = require('../xacml/xacml_alfa');
  log.debug('Leaving editing().');
  return { alfa: alfa.write(k.store.parseDocument(document)), name: name };
}

function api(t, k) {
  log.debug('Entering api().');
  const door = new adminApi.AdminApi(adminApi.AdminApi.defaultDeps());
  const template = { template: ENTRY, p_personChooses: 'yes' };
  const other = { template: k.policy.POLICY_NAME };
  const limits = k.templates.AGENT_REPEAT_ADVICE.LIMITS;
  const own = editing(k, text(k, ENTRY, 'copy'), 'copy');
  const theirs = [
    ['create-from-template', template, 'with no name'],
    ['create-from-template', Object.assign({ name: 'fresh' }, template),
     'under a name of its own'],
    ['create-from-template', Object.assign({ name: PLAIN }, template),
     'over an ordinary one'],
    ['create-from-template', Object.assign({ name: ENTRY }, other),
     'another template under its name'],
    ['create-from-template', Object.assign({ name: 'Agent-Approval' },
      other), 'its name in another case'],
    ['create-from-template', Object.assign({ name: 'REPEATS' }, other),
     'over one, its name in another case'],
    ['import-alfa', own, 'the same policy in ALFA'],
    ['import-alfa', Object.assign({}, own, { name: '' }),
     'and with no name'],
    ['import-alfa', editing(k, text(k, k.policy.POLICY_NAME, REPEATS),
      REPEATS), 'an ordinary one over it'],
    ['disable', { name: REPEATS }, 'one an agent may name'],
    ['enable', { name: ENTRY }, 'the default one'],
    ['disable', { name: ENTRY }, 'the default one'],
    ['set-root', { name: ENTRY }, 'the default one'],
    ['delete', { name: ENTRY }, 'the default one'],
    ['delete', { name: REPEATS }, 'one an agent may name'],
    ['add-rule', { policy: REPEATS, path: '' }, 'one an agent may name'],
    ['remove', { policy: ENTRY, path: 'rules.0' }, 'the default one']
  ];
  theirs.forEach(function (row) {
    reset(k);
    if (row[0] === 'enable') {
      world.must(act('disable', row[1], SECURITY), 'disable');
    }
    const before = held(k);
    const what = 'A. ' + row[0] + ', ' + row[2];
    t.equal(gate(door, row[0], row[1]), 'standing',
            what + ': the gate asks for a security administrator');
    const refused = act(row[0], row[1]);
    if (row[0] === 'set-root') {
      // Behind the gate the store lets a root be marked: it decides nothing.
      t.equal(held(k), before, what + ': and what decides is as it was');
      return;
    }
    t.check(refused.ok === false && errorCodes.codeOf(refused) === CODE &&
      JSON.stringify(refused).indexOf('STS-') < 0 && held(k) === before,
    what + ': without one it is refused and nothing changes',
    JSON.stringify(refused) + ' ' + errorCodes.codeOf(refused));
  });
  // THE CONTROL: each act is one that a security administrator can do.
  theirs.filter(function (row) {
    return row[0] !== 'set-root';
  }).forEach(function (row) {
    reset(k);
    const done = act(row[0], row[1], SECURITY);
    t.check(done.ok === true, 'A. ' + row[0] + ', ' + row[2] +
      ': a security administrator does it', JSON.stringify(done));
    ['fresh', 'copy', 'imported'].forEach(function (name) {
      k.store.remove(name, SECURITY);
    });
  });

  reset(k);
  // The advice an editor adds becomes the limits only when it is named so.
  const added = act('add-policy-advice', { policy: PLAIN, path: '' });
  const at = added.ok && 'advice.0';
  t.check(added.ok === true && gate(door, 'edit-obligation',
    { policy: PLAIN, path: at, id: 'urn:example:note' }) === null,
  'B. an ordinary policy\'s advice is Admin Write\'s', JSON.stringify(added));
  t.equal(gate(door, 'edit-obligation', { policy: PLAIN, path: at,
                                          id: limits }), 'standing',
          'A. an edit that gives an ordinary policy the limits is not');
  const slipped = act('edit-obligation', { policy: PLAIN, path: at,
                                           id: limits });
  t.equal(errorCodes.codeOf(slipped), CODE, 'A. and is refused without one');

  [['create-from-template', Object.assign({ name: 'another' }, other)],
   ['import-alfa', editing(k, text(k, k.policy.POLICY_NAME, 'another'),
     'another')],
   ['disable', { name: 'another' }], ['enable', { name: 'another' }],
   ['add-rule', { policy: 'another', path: '' }],
   ['delete', { name: 'another' }]].forEach(function (row) {
    const asked = gate(door, row[0], row[1]);
    const done = act(row[0], row[1]);
    t.check(asked === null && done.ok === true,
      'B. ' + row[0] + ' of an ordinary policy is Admin Write\'s',
      asked + ' ' + JSON.stringify(done));
  });
  t.equal(gate(door, 'delete', { name: 'nobody-made-this' }), null,
          'B. nor does one that is not there need more');
  log.debug('Leaving api().');
}

// A door that writes a policy of its own never says a security administrator
// asked, so the store refuses it one of these.
function store(t, k) {
  log.debug('Entering store().');
  reset(k);
  const before = held(k);
  const written = k.store.write(ENTRY, text(k, k.policy.POLICY_NAME, ENTRY),
                                { enabled: true });
  t.check(written.ok === false && errorCodes.codeOf(written) === CODE,
          'C. a write that does not say so is refused',
          JSON.stringify(written));
  t.equal(k.store.remove(REPEATS), false, 'C. and a removal');
  t.equal(held(k), before, 'C. and nothing changed');
  world.must(roles.write('dynamic-3028', { membershipMode: 'dynamic-selectable',
    selection: 'optional', description: 'test' }), 'role');
  const eligible = roleEligibility.setPolicy('dynamic-3028',
    { document: text(k, ENTRY, 'role') });
  t.check(eligible.ok === false && errorCodes.codeOf(eligible) === CODE,
    'C. a role\'s eligibility policy cannot be one', JSON.stringify(eligible));
  const ordinary = roleEligibility.setPolicy('dynamic-3028',
    { document: text(k, k.policy.POLICY_NAME, 'role') });
  t.check(ordinary.ok === true, 'C. and may be any other',
          JSON.stringify(ordinary));
  world.must(k.store.write(REPEATS, k.store.read(REPEATS).document,
    { enabled: true, isRoot: false }), 'unchanged');
  t.equal(held(k).split('"' + REPEATS + '"').length, 2,
          'C. a write that changes nothing passes, as another root needs');
  log.debug('Leaving store().');
}

function socket(t, k, realm) {
  log.debug('Entering socket(). ' + realm.id);
  const writer = world.person(k, 'doors-writer');
  const keeper = world.person(k, 'doors-keeper');
  adminRbac.grant(writer.name, 'write', { via: 'test', realm: realm.id });
  adminRbac.grant(keeper.name, 'security',
                  { via: 'test', realm: realm.id });
  const base = k.ldap.usersDn().replace(/^[^,]+,/, '');
  const at = function (name) {
    log.debug('Entering at().');
    log.debug('Leaving at().');
    return 'cn=' + name + ',ou=policies,' + base;
  };
  const ask = function (operation, spec, as) {
    log.debug('Entering ask(). ' + operation);
    const out = k.ldap.performOperation(operation, Object.assign({
      boundDn: as, channel: 'ldaps' }, spec));
    log.debug('Leaving ask().');
    return out;
  };
  const attributes = function (name, document) {
    log.debug('Entering attributes().');
    log.debug('Leaving attributes().');
    return [{ type: 'objectClass', values: ['top', 'xacmlPolicy'] },
            { type: 'cn', values: [name] },
            { type: 'xacmlEnabled', values: ['TRUE'] },
            { type: 'xacmlPolicyDocument', values: [document] }];
  };
  const replace = function (dn, type, value) {
    log.debug('Entering replace().');
    log.debug('Leaving replace().');
    return { dn: dn, changes: [{ operation: 'replace',
      modification: { type: type, values: [value] } }] };
  };
  const one = text(k, ENTRY, 'x');
  const plain = text(k, k.policy.POLICY_NAME, 'x');
  const parked = 'cn=parked,ou=applications,' + base;
  const rows = [
    ['add', { dn: at('added'), attributes: attributes('added', one) },
     'one under a new name'],
    ['add', { dn: at('added'), attributes: attributes(ENTRY, plain) },
     'one whose cn is the default\'s'],
    ['modify', replace(at(ENTRY), 'xacmlPolicyDocument', plain),
     'the default one\'s document'],
    ['modify', replace(at(REPEATS), 'xacmlEnabled', 'FALSE'),
     'whether one is enabled'],
    ['modify', replace(at(PLAIN), 'xacmlPolicyDocument', one),
     'an ordinary one into one'],
    ['modify', replace(at(PLAIN), 'cn', ENTRY),
     'an ordinary one\'s cn to the default\'s'],
    ['modifyDN', { dn: at(REPEATS), newRdn: 'cn=elsewhere',
                   deleteOldRdn: true }, 'one to another name'],
    ['modifyDN', { dn: at(PLAIN), newRdn: 'cn=' + ENTRY.toUpperCase(),
                   deleteOldRdn: true }, 'an ordinary one to the default\'s'],
    ['modifyDN', { dn: parked, newRdn: 'cn=parked',
                   newSuperior: 'ou=policies,' + base, deleteOldRdn: true },
     'one from elsewhere into the repository'],
    ['del', { dn: at(ENTRY) }, 'the default one'],
    ['del', { dn: at(REPEATS) }, 'one an agent may name']];
  const refused = function (out) {
    log.debug('Entering refused().');
    log.debug('Leaving refused().');
    return !!out && out.ok === false &&
      out.errorName === 'InsufficientAccessRightsError' &&
      /standing approvals/.test(JSON.stringify(out));
  };
  ['development', 'product'].forEach(function (mode) {
    reset(k);
    ask('add', { dn: parked, attributes: attributes('parked', one) },
        keeper.dn);
    config.setOverride('global.mode', mode);
    try {
      const before = held(k);
      rows.forEach(function (row) {
        const out = ask(row[0], row[1], writer.dn);
        t.check(refused(out) && held(k) === before, 'D. ' + mode +
          ': Admin Write may not ' + row[0] + ' ' + row[2],
        JSON.stringify(out));
      });
      const nobody = ask('del', { dn: at(ENTRY) }, '');
      t.check(nobody.ok === false && held(k) === before,
              'D. ' + mode + ': nor may nobody', JSON.stringify(nobody));
      [['add', { dn: at('ordinary'), attributes: attributes('ordinary',
        plain) }],
       ['modify', replace(at('ordinary'), 'xacmlEnabled', 'FALSE')],
       ['modifyDN', { dn: at('ordinary'), newRdn: 'cn=renamed',
                      deleteOldRdn: true }],
       ['del', { dn: at('renamed') }]].forEach(function (row) {
        const out = ask(row[0], row[1], writer.dn);
        t.check(out.ok === true, 'D. ' + mode + ': it may ' + row[0] +
                ' an ordinary one', JSON.stringify(out));
      });
      [['modify', replace(at(REPEATS), 'xacmlEnabled', 'FALSE')],
       ['add', { dn: at('added'), attributes: attributes('added', one) }],
       ['del', { dn: at('added') }]
      ].forEach(function (row) {
        const out = ask(row[0], row[1], keeper.dn);
        t.check(out.ok === true, 'D. ' + mode +
          ': a security administrator may ' + row[0], JSON.stringify(out));
      });
    } finally {
      config.setOverride('global.mode', 'development');
      config.clearOverride('global.mode');
    }
  });
  log.debug('Leaving socket().');
}

function kinds(t, k) {
  log.debug('Entering kinds().');
  reset(k);
  const w = world.ready(k, { approval: 'ciba', operations: ['export'] });
  const offered = function () {
    log.debug('Entering offered().');
    log.debug('Leaving offered().');
    return !!standing.offer({ agentId: w.agent.urn,
      relationshipId: w.relationship, audiences: [world.RESOURCE],
      transaction: { actions: ['export'], identifier: world.RESOURCE } });
  };
  const name = function (policy) {
    log.debug('Entering name().');
    log.debug('Leaving name().');
    return agents.act('setApprovalPolicy', { id: w.agent.id,
      policy: policy }, 'the-admin');
  };
  const other = name(PLAIN);
  t.check(other.ok === false && errorCodes.codeOf(other) ===
    'STS-AGENT-0513', 'E. an agent cannot name a policy of another kind',
  JSON.stringify(other));
  t.check(name(REPEATS).ok === true && offered(),
          'E. it names one, and that one decides');
  // The same policy inside a set, which could take in entries that are Admin
  // Write's to change.
  const inner = k.store.parseDocument(text(k, ENTRY, 'inner'));
  world.must(k.store.write(REPEATS, k.xml.writePolicy({ kind: 'PolicySet',
    id: 'urn:example:set', version: '1.0', description: '', target: null,
    combiningAlgId: model.POLICY_ALG.DENY_OVERRIDES, children: [inner],
    obligations: [], advice: [] }),
  Object.assign({ enabled: true }, SECURITY)), 'set');
  t.equal(offered(), false, 'E. become a policy set, it decides nothing');
  t.equal(errorCodes.codeOf(name(REPEATS)), 'STS-AGENT-0513',
          'E. and is not named again');
  const again = k.store.write(REPEATS, text(k, k.policy.POLICY_NAME, REPEATS),
                              { enabled: true });
  t.equal(errorCodes.codeOf(again), CODE,
          'E. while it says the limits it stays the security ' +
          'administrator\'s');
  log.debug('Leaving kinds().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'doorapi', function () {
    api(t, k);
    store(t, k);
  });
  await world.inRealm(k, 'doorldap', function (realm) {
    socket(t, k, realm);
  });
  await world.inRealm(k, 'doorkind', function () {
    kinds(t, k);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_standing_policy_doors',
  describe: 'a policy that decides standing approvals is a security ' +
            'administrator\'s at every door, and every other XACML policy ' +
            'is Admin Write\'s (#3028)',
  run: run
};
