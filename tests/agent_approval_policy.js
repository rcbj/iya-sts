// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approval_policy.js
//
// ===========================================================================
// THE POLICY THAT LETS A PERSON REPEAT AN APPROVAL (#3028, section 13).
//
// An entry of `ou=policies`, over the real directory, registers and engine, in
// a realm of its own.
//
//   A  nothing may be repeated until the realm has the policy, and only the
//      policy decides it
//   B  a fact the policy reads changes the answer
//   C  an agent has the policy it names, and none where that one is gone
//   D  how strong an approval is does not depend on what a realm stores. It
//      guards that behavior: it passed before the rule was the policy's, too
//   E  who names an agent's policy, and that it is a security change
//   F  a realm advertises `agent_transaction` once an agent has a client
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');
const agents = require('../common/agents');
const approvals = require('../common/agent_approvals');
const details = require('../oauth-oidc/authorization_details');
const errorCodes = require('../common/error_codes');
const security = require('../common/security_operations');
const standing = require('../common/agent_standing');
const boundary = require('../xacml/agent_boundary');

const log = require('bunyan').createLogger({ name: 'agent_approval_policy',
  level: process.env.LOG_LEVEL || 'info' });

const ACTOR = 'policy-3028-admin';
const DAYS = 30;
const RUNS = 5;

// Writes an entry from the template.
function write(k, entry, answers, options) {
  log.debug('Entering write().');
  const built = world.must(k.templates.build('agent-approval',
    Object.assign({ personChooses: 'yes', maxDays: DAYS, maxRuns: RUNS },
      answers || {}), { name: entry }), 'template');
  world.must(k.store.write(entry, k.xml.writePolicy(built.policy),
    Object.assign({ enabled: true, isRoot: false, security: true },
                  options || {})), 'policy');
  log.debug('Leaving write().');
}

function name(id, which, actor) {
  log.debug('Entering name().');
  log.debug('Leaving name().');
  return agents.act('setApprovalPolicy', { id: id, policy: which },
    actor || ACTOR);
}

function refused(t, answer, code, what) {
  log.debug('Entering refused().');
  t.check(answer && answer.ok === false &&
    errorCodes.codeOf(answer) === code &&
    JSON.stringify(answer).indexOf('STS-') < 0, what,
  JSON.stringify(answer) + ' ' + errorCodes.codeOf(answer));
  log.debug('Leaving refused().');
}

function inRealm(t, k) {
  log.debug('Entering inRealm().');
  const w = world.ready(k, { approval: 'ciba', operations: ['export'] });
  const id = w.agent.id;
  const offer = function () {
    log.debug('Entering offer().');
    log.debug('Leaving offer().');
    return standing.offer({ agentId: w.agent.urn,
      relationshipId: w.relationship, audiences: [world.RESOURCE],
      transaction: { actions: ['export'], identifier: world.RESOURCE } });
  };
  const runs = function (expected, what) {
    log.debug('Entering runs().');
    const got = offer();
    t.check(got ? got.runs === expected : expected === 0, what,
            JSON.stringify(got));
    log.debug('Leaving runs().');
    return got;
  };
  runs(0, 'A. a new realm has no such policy, and nothing is offered');
  write(k, 'agent-approval');
  const got = runs(RUNS, 'A. the policy alone makes it possible');
  t.check(got && got.days === DAYS && got.choose === true,
    'A. within its own limits', JSON.stringify(got));
  write(k, 'agent-approval', { personChooses: 'no' });
  t.equal((offer() || {}).choose, false,
    'A. it says whether the person chooses');
  write(k, 'agent-approval', { personChooses: 'of course' });
  t.equal((offer() || {}).choose, false,
    'A. and what is not a plain yes lets nobody choose');
  write(k, 'agent-approval', {}, { enabled: false });
  runs(0, 'A. disabled, nothing is offered');
  write(k, 'agent-approval', { maxRuns: '1001' });
  runs(0, 'A. nor with a limit beyond what there may be');
  write(k, 'agent-approval');
  world.editPolicy(k, { deniedOperations: 'export' });
  runs(0, 'A. nor where the realm\'s own agent policy denies the action');
  world.editPolicy(k, {});
  runs(RUNS, 'A. put back, it is offered again');
  t.equal(standing.offer({ agentId: w.agent.urn, relationshipId:
    w.relationship, audiences: [world.RESOURCE], operation: 'shred',
    resource: world.RESOURCE }), null,
  'B. only the operation is another, and nothing is offered');

  write(k, 'monthly', { maxRuns: '3' });
  const given = name(id, 'monthly');
  t.check(given.ok === true, 'C. an agent names an entry',
          JSON.stringify(given));
  runs(3, 'C. and has the policy it names');
  refused(t, name(id, 'weekly'), 'STS-AGENT-0513',
    'C. it cannot name a policy the realm does not hold');
  t.equal(agents.approvalPolicyOf(id), 'monthly', 'C. and keeps its own');
  world.must(k.store.remove('monthly', { security: true }), 'remove');
  runs(0, 'C. deleted, the agent has none, and not the default one');
  t.check(name(id, 'default').ok === true, 'C. until it is put back on it');
  runs(RUNS, 'C. which is then its policy');

  world.editPolicy(k, { refuseRisk: 'none' });
  runs(RUNS, 'B. a realm that lets any risk act still offers it');
  world.must(k.facts.record({ subject: w.agent.urn, score: 1000,
    realm: k.realms.currentId() }), 'risk');
  runs(0, 'B. until the agent\'s risk alone becomes HIGH');

  refused(t, name(id, 'default', { name: w.owner.name, steward: true }),
    'STS-AGENT-0514', 'E. the agent\'s owner does not name its policy');
  refused(t, name(id, 'default', { name: world.agent(k, w.owner).urn }),
    'STS-AGENT-0004', 'E. nor does an agent');
  const change = function (action) {
    return security.PATHS.indexOf('/admin/agents') >= 0 &&
      security.classify({ method: 'POST', path: '/admin/agents',
        action: action, body: { id: id } }, {});
  };
  t.check(change('setApprovalPolicy') &&
    change('setApprovalPolicy').kind === 'reference',
  'E. naming one is a security change',
  JSON.stringify(change('setApprovalPolicy')));
  t.check(!change('update'), 'E. and updating an agent is not');

  log.debug('Leaving inRealm().');
}

// The realm holds policies from before the rule `approval-strength`, and ones
// an administrator changed. The boundary is this service's own and is asked
// beside them.
async function strength(t, k) {
  log.debug('Entering strength().');
  const w = world.ready(k, { approval: 'ciba' });
  const older = boundary.build();
  older.rules = older.rules.filter(function (rule) {
    return !/:rule:approval(-strength)?$/.test(rule.id);
  });
  const permits = Object.assign({}, older, {
    rules: older.rules.slice(-1) });
  const named = function (policy, id) {
    log.debug('Entering named().');
    log.debug('Leaving named().');
    return k.xml.writePolicy(Object.assign({}, policy, { id: id }));
  };
  const own = older.id;
  const authz = k.store.read(k.policy.POLICY_NAME);
  // What each case stores: an entry's name, its text and whether it is a root.
  const cases = {
    'as the realm was made': [],
    'the boundary of an older version, under its own id':
      [['agent-boundary', named(older, own), true]],
    'one that permits everything, under that id':
      [['agent-boundary', named(permits, own), true]],
    'an agent policy that permits everything':
      [[k.policy.POLICY_NAME, named(permits, own + '-edited'), false]]
  };
  for (const what of Object.keys(cases)) {
    cases[what].forEach(function (one) {
      world.must(k.store.write(one[0], one[1], { enabled: true,
        isRoot: one[2], security: true }), 'policy');
    });
    const before = cases[what].map(function (one) {
      return k.store.read(one[0]).document;
    });
    const settle = function (id, kind) {
      log.debug('Entering settle().');
      log.debug('Leaving settle().');
      return approvals.settle({ agentId: w.agent.urn,
        relationshipId: w.relationship, sessionId: w.session,
        scopes: ['openid'], audiences: [world.RESOURCE],
        transaction: { transaction_id: id, actions: ['read'],
          identifier: world.RESOURCE },
        approval: kind, subject: w.owner.dn, risk: 'LOW',
        refusal: function () {
          return null;
        } });
    };
    const id = 'strength-' + what;
    await settle(id, 'ciba');
    const waits = approvals.waitingFor(w.owner.name)[0] || {};
    const given = await approvals.answer(waits.id, w.owner.name, true, {});
    t.equal(given.state, 'approved', 'D. ' + what + ': it is approved');
    refused(t, await settle(id, 'webauthn'), 'STS-AGENT-0745',
      'D. ' + what + ': given as ciba, it is not spent as webauthn');
    t.equal((await settle(id, 'ciba')).ok, true,
      'D. ' + what + ': and is spent as what it is');
    t.equal(JSON.stringify(cases[what].map(function (one) {
      return k.store.read(one[0]).document;
    })), JSON.stringify(before), 'D. ' + what + ': which rewrote nothing');
    // The next case begins from the realm as it was made.
    cases[what].forEach(function (one) {
      if (one[0] !== k.policy.POLICY_NAME) {
        world.must(k.store.remove(one[0], { security: true }), 'remove');
      }
    });
    world.must(k.store.write(k.policy.POLICY_NAME, authz.document,
      { enabled: true, isRoot: false, security: true }), 'policy');
  }
  log.debug('Leaving strength().');
}

function advertised(t, k) {
  log.debug('Entering advertised().');
  const before = details.typesSupported();
  t.check(before.indexOf('agent_transaction') < 0,
    'F. a realm with no agent advertises nothing', before.join());
  const owner = world.person(k, 'owner-types');
  world.agent(k, owner, { client: false });
  t.check(details.typesSupported().indexOf('agent_transaction') < 0,
    'F. nor does an agent with no client');
  world.agent(k, owner);
  t.equal(JSON.stringify(details.typesSupported()),
    JSON.stringify(before.concat(['agent_transaction'])),
    'F. with one it is advertised, after the others');
  log.debug('Leaving advertised().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'polstand', function () {
    inRealm(t, k);
  });
  await world.inRealm(k, 'polstrength', function () {
    return strength(t, k);
  });
  await world.inRealm(k, 'poltypes', function () {
    advertised(t, k);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_approval_policy',
  describe: 'the policy that lets a person repeat an approval, who names ' +
            'it for an agent, and what a realm advertises (#3028)',
  run: run
};
