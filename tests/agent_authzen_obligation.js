// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_obligation.js
//
// ===========================================================================
// "ASK A PERSON" IS NOT "NEVER" (#3028, use case 14.2): the obligation an
// AuthZEN denial about an agent has beside it when a person's approval is all
// that is missing.
//
// The real surface, decision, policies and registers. Only the realm's own
// policy for everybody is a stand-in, because section 4 changes its answer.
//
//   1. an operation whose class needs an approval, and a delegation that asks
//      for one, say so, with who is asked and how
//   2. only to a caller that declared it, and not with the profile off
//   3. no other denial says anything: a policy that refuses it as well, an
//      operation nobody delegated, one no agent may do, a suspended agent
//   4. nor where the realm's own policy would refuse it afterwards
//   5. nor where nobody can be asked; a group alone is named by nobody
//   6. it is the policy's: one that does not attach it does not say it
//   7. once approved it is a permit, with nothing beside it
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');
const transactions = require('./tools/agent_transaction');

const log = require('bunyan').createLogger({
  name: 'agent_authzen_obligation', level: process.env.LOG_LEVEL || 'info' });

const CALLER = { kind: 'application', name: 'a-pep', door: 'bearer',
                 identifier: '', clientId: '', roles: ['AUTHZEN_PEPS'] };
const APPROVAL = 'urn:sts:xacml:obligation:agent-approval';
const BOTH = Object.freeze({ operations: ['read', 'pay'] });

function surfaceOf(realm) {
  log.debug('Entering surfaceOf().');
  const authzen = require('../authzen/authzen');
  const deps = authzen.AuthzenSurface.defaultDeps();
  const surface = new authzen.AuthzenSurface(Object.assign({}, deps, {
    caller: Object.assign(Object.create(deps.caller), {
      applicationOf: function () {
        return { application: 'app' };
      } }) }));
  surface.decideEvaluation = function () {
    realm.asked += 1;
    return { outcome: { fault: false, decision: realm.permits, why: '',
      xacmlDecision: realm.permits ? 'Permit' : 'Deny', discharged: [],
      undischargeable: [], obligations: [], obligationProblems: [],
      advice: [] }, faultCode: '', decidedBy: null };
  };
  log.debug('Leaving surfaceOf().');
  return surface;
}

function asker(surface) {
  log.debug('Entering asker().');
  log.debug('Leaving asker().');
  return function (w, over) {
    const o = over || {};
    const got = surface.evaluateOne({
      subject: { type: 'agent', id: w.agent.urn },
      action: { name: o.operation || 'pay' },
      resource: { type: 'api', id: world.RESOURCE },
      context: Object.assign({}, o.supports === null ? {}
        : { supported_obligations: o.supports || ['custom'] },
      o.named ? { sts_agent: o.named } : {}) }, CALLER, surface.rows(),
    'request-1', 'POST /access/v1/evaluation');
    return { decision: got.decision, context: got.context || {},
             all: got };
  };
}

function silent(t, got, what) {
  log.debug('Entering silent().');
  t.check(got.decision === false && !got.all.error &&
    Object.keys(got.context).join() === 'sts_agent', what,
  JSON.stringify(got.all));
  log.debug('Leaving silent().');
}

function subjectOf(w) {
  log.debug('Entering subjectOf().');
  log.debug('Leaving subjectOf().');
  return require('../common/helpers').subjectForName(w.owner.name);
}

function says(t, got, w, approval, what) {
  log.debug('Entering says().');
  t.equal(JSON.stringify([got.decision, got.context.obligations]),
    JSON.stringify([false, [{ id: 'obligation-1', type: 'custom',
      properties: { xacml_obligation: APPROVAL,
        authorization_details_type: 'agent_transaction', approval: approval,
        approver: subjectOf(w) } }]]), what);
  log.debug('Leaving says().');
}

function said(t, k, ask, realm) {
  log.debug('Entering said().');
  t.log.info('=== 1. what a person can approve ===');
  const w = world.ready(k, BOTH);
  t.check(/^urn:uuid:/.test(subjectOf(w)), 'fixture: she has a subject');
  t.check(ask(w, { operation: 'read' }).decision === true,
    'fixture: reading needs nobody');
  says(t, ask(w), w, 'ciba', '1. the class of the operation');
  ['ciba', 'webauthn'].forEach(function (kind) {
    const careful = world.ready(k, { approval: kind });
    says(t, ask(careful, { operation: 'read' }), careful, kind,
      '1. a delegation that asks for ' + kind);
  });
  t.log.info('=== 2. to whom ===');
  silent(t, ask(w, { supports: null }), '2. not to one that declares none');
  silent(t, ask(w, { supports: ['step-up'] }), '2. nor another type alone');
  const config = require('../common/config');
  config.setOverride('authzen.obligationsProfile', false);
  silent(t, ask(w), '2. nor with the profile off');
  config.setOverride('authzen.obligationsProfile', true);
  t.log.info('=== 4. the realm\'s own policy ===');
  realm.permits = false;
  silent(t, ask(w), '4. which would refuse it once approved');
  realm.permits = true;
  says(t, ask(w), w, 'ciba', '4. and the other way round');
  log.debug('Leaving said().');
  return w;
}

function never(t, k, ask, w) {
  log.debug('Entering never().');
  t.log.info('=== 3. what nobody can approve ===');
  world.editPolicy(k, { deniedOperations: 'pay' });
  silent(t, ask(w), '3. the policy refuses it as well');
  world.editPolicy(k);
  says(t, ask(w), w, 'ciba', '3. and the other way round');
  // Here the rule that asks for a person is met first, in another policy.
  const careful = world.ready(k, { approval: 'webauthn' });
  world.editPolicy(k, { deniedOperations: 'read' });
  silent(t, ask(careful, { operation: 'read' }),
         '3. and where the approval is asked for first');
  world.editPolicy(k);
  says(t, ask(careful, { operation: 'read' }), careful, 'webauthn',
       '3. and the other way round');
  silent(t, ask(w, { operation: 'erase' }), '3. nobody delegated it');
  const config = require('../common/config');
  config.setOverride('agents.neverOperations', 'pay');
  silent(t, ask(w), '3. no agent may do it');
  config.setOverride('agents.neverOperations', '');
  const stopped = world.ready(k, BOTH);
  says(t, ask(stopped), stopped, 'ciba', '3. fixture: it could');
  world.must(k.agents.act('suspend', { id: stopped.agent.id }, 'the-admin'),
    'suspend');
  silent(t, ask(stopped), '3. a suspended agent');
  log.debug('Leaving never().');
}

function nobody(t, k, w) {
  log.debug('Entering nobody().');
  t.log.info('=== 5. who is asked ===');
  const { AgentDecision } = k.decision;
  const by = function (person, group) {
    const decision = new AgentDecision(Object.assign(
      AgentDecision.defaultDeps(), { approvers: function () {
        return { of: function () {
          return { person: w.owner.name, group: group };
        }, available: function () {
          return person;
        } };
      } }));
    return decision.decide({ subject: { type: 'agent', id: w.agent.urn },
      action: { name: 'pay' }, resource: { type: 'api',
        id: world.RESOURCE }, agent: null }, CALLER).approval;
  };
  t.check(by(false, '') === null, '5. nobody can be asked');
  const names = function (approval) {
    return (approval ? approval.assignments : []).map(function (one) {
      return String(one.attributeId).replace(/^.*:/, '');
    }).join();
  };
  t.equal(names(by(false, 'cn=backup')),
    'authorization_details_type,approval', '5. a group, and no person');
  t.equal(names(by(true, 'cn=backup')),
    'authorization_details_type,approval,approver', '5. the person');
  log.debug('Leaving nobody().');
}

function attached(t, k, ask, w) {
  log.debug('Entering attached().');
  t.log.info('=== 6. whose it is ===');
  const built = world.must(k.templates.build(k.policy.POLICY_NAME, {},
    { name: k.policy.POLICY_NAME }), 'template');
  let taken = 0;
  built.policy.rules.forEach(function (rule) {
    const kept = (rule.obligations || []).filter(function (one) {
      return one.id !== APPROVAL;
    });
    taken += (rule.obligations || []).length - kept.length;
    rule.obligations = kept;
  });
  t.equal(taken, 1, 'fixture: the policy has it once');
  world.must(k.store.write(k.policy.POLICY_NAME,
    k.xml.writePolicy(built.policy), { enabled: true, isRoot: false }),
  'policy');
  silent(t, ask(w), '6. a policy without it does not say so');
  world.editPolicy(k);
  says(t, ask(w), w, 'ciba', '6. and with it again, it does');
  log.debug('Leaving attached().');
}

async function approved(t, k, ask) {
  log.debug('Entering approved().');
  t.log.info('=== 7. approved ===');
  const approvals = require('../common/agent_approvals');
  const w = world.ready(k, BOTH);
  const one = transactions.whole('inv-1', 'pay', world.RESOURCE);
  const named = { session: w.session, transaction: one, scopes: ['openid'],
                  audiences: [world.RESOURCE] };
  says(t, ask(w, { named: named }), w, 'ciba', '7. nobody was asked');
  await approvals.settle({ agentId: w.agent.urn,
    relationshipId: w.relationship, sessionId: w.session,
    scopes: ['openid'], audiences: [world.RESOURCE], transaction: one,
    approval: 'ciba', subject: w.owner.dn, risk: 'LOW',
    refusal: function () {
      return null;
    } });
  says(t, ask(w, { named: named }), w, 'ciba', '7. nor answered yet');
  await approvals.answer(approvals.waitingFor(w.owner.name)[0].id,
    w.owner.name, true, { amr: ['pwd'] });
  const yes = ask(w, { named: named });
  t.check(yes.decision === true && !yes.context.obligations,
    '7. a permit, and nothing beside it', JSON.stringify(yes.all));
  log.debug('Leaving approved().');
}

function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  return world.inRealm(k, 'aob', async function () {
    const realm = { permits: true, asked: 0 };
    const ask = asker(surfaceOf(realm));
    const w = said(t, k, ask, realm);
    never(t, k, ask, w);
    nobody(t, k, w);
    attached(t, k, ask, w);
    await approved(t, k, ask);
  });
}

module.exports = {
  name: 'agent_authzen_obligation',
  describe: 'an AuthZEN denial about an agent says that a person can ' +
            'approve the action only when that is all that is missing ' +
            '(#3028)',
  run: run
};
