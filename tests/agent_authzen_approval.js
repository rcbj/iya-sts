// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_approval.js
//
// ===========================================================================
// THE APPROVAL AN AUTHZEN QUESTION READS (#3028, sections 10 and 12).
//
// The real decision over the real registers. Sections 1 to 5 ask a stand-in
// for the approvals, which records what it was asked; section 6 asks
// `common/agent_approvals.ts` itself.
//
//   1. a delegation that asks for no approval asks no question
//   2. one that does is refused without a transaction, with a transaction
//      that is not whole, and with one nobody approved
//   3. what is asked is the agent, the delegation, and the hash of the
//      session, the scopes, the audiences and the transaction
//   4. the decision never spends: `settle` and `answer` are not called
//   5. an approvals store that throws refuses
//   6. with the real approvals: a request nobody answered refuses, the
//      person's approval permits, again and again, and the exchange can
//      still spend it once
//   7. a permission approved by its identifier is the same one by the bare
//      name a token has, at its own API and at no other
//   8. once spent, it is found by its transaction for a token a gateway
//      exchanged the approved one for, and a changed transaction is not
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');
const transactions = require('./tools/agent_transaction');

const log = require('bunyan').createLogger({ name: 'agent_authzen_approval',
  level: process.env.LOG_LEVEL || 'info' });

const ASKED = Object.freeze(transactions.whole('inv-1', 'read',
  world.RESOURCE));
const OTHER = Object.freeze(transactions.other('inv-1', 'read',
  world.RESOURCE));
const PARTIAL = Object.freeze(transactions.partial('inv-1', 'read',
  world.RESOURCE));

function hashOf(transaction) {
  log.debug('Entering hashOf().');
  log.debug('Leaving hashOf().');
  return 'hash-of-' + JSON.stringify(transaction);
}

function standIn(k, state) {
  log.debug('Entering standIn().');
  const real = require('../common/agent_approvals');
  const spend = function () {
    state.spent += 1;
    return { ok: true };
  };
  const approvals = {
    requiresApproval: function (relationship) {
      return real.requiresApproval(relationship);
    },
    readTransaction: function (detail) {
      return detail && detail !== PARTIAL ? { transaction: detail }
        : { error: 'not whole' };
    },
    transactionHash: function (bound) {
      state.hashed.push(bound);
      return hashOf(bound.transaction);
    },
    isApproved: function (query) {
      state.asked.push(query);
      if (state.broken) {
        throw new Error('the store is down');
      }
      return query.transactionHash === state.approved;
    },
    evidence: function () {
      return null;
    },
    settle: spend, answer: spend, redeem: spend
  };
  const decision = new k.decision.AgentDecision(Object.assign(
    k.decision.AgentDecision.defaultDeps(), { approvals: function () {
      return approvals;
    } }));
  log.debug('Leaving standIn().');
  return decision;
}

function says(t, got, code, what) {
  log.debug('Entering says(). ' + code);
  t.check(!!got && got.permit === !code && got.code === code,
    what + (code ? ' (' + code + ')' : ''), JSON.stringify(got));
  log.debug('Leaving says().');
}

async function realApprovals(t, k) {
  log.debug('Entering realApprovals().');
  const approvals = require('../common/agent_approvals');
  const w = world.ready(k, { approval: 'ciba' });
  const named = { transaction: ASKED, scopes: ['openid'],
                  audiences: [world.RESOURCE] };
  const settle = function () {
    return approvals.settle({ agentId: w.agent.urn,
      relationshipId: w.relationship, sessionId: w.session,
      scopes: named.scopes, audiences: named.audiences,
      transaction: ASKED, approval: 'ciba', subject: w.owner.dn,
      risk: 'LOW', refusal: function () {
        return null;
      } });
  };
  says(t, world.ask(k, w.agent.urn, { named: named }), 'STS-AGENT-0443',
    '6. nobody was asked');
  const asked = await settle();
  t.equal(k.errorCodes.codeOf(asked), 'STS-AGENT-0492',
    '6. the exchange waits');
  says(t, world.ask(k, w.agent.urn, { named: named }), 'STS-AGENT-0443',
    '6. asked, and not answered');
  const row = approvals.waitingFor(w.owner.name)[0];
  const said = await approvals.answer(row && row.id, w.owner.name, true,
                                      { amr: ['pwd'] });
  t.check(said.ok === true, '6. the owner approves', JSON.stringify(said));
  for (const again of ['once', 'and again']) {
    const yes = world.ask(k, w.agent.urn, { named: named });
    t.check(yes.permit && yes.facts.approval === 'approved',
      '6. permitted ' + again, JSON.stringify(yes));
  }
  says(t, world.ask(k, w.agent.urn, { named: Object.assign({}, named, {
    transaction: OTHER }) }),
  'STS-AGENT-0443', '6. one that says something else is not approved');
  says(t, world.ask(k, w.agent.urn, { named: Object.assign({}, named, {
    audiences: ['https://payroll-behind.example/'] }) }),
  'STS-AGENT-0443', '6. approved and not spent, no token was exchanged');
  const spent = await settle();
  t.check(spent && spent.ok !== false, '6. and the exchange can spend it',
    JSON.stringify(spent));
  t.equal(k.errorCodes.codeOf(await settle()), 'STS-AGENT-0495',
    '6. once');
  // A gateway exchanged the approved token: the service reads another
  // audience and fewer scopes, and the transaction as it was approved.
  const onward = { scopes: ['payroll.pay'],
                   audiences: ['https://payroll-behind.example/'] };
  const passed = world.ask(k, w.agent.urn, { named: Object.assign({}, named,
    onward) });
  t.check(passed.permit && passed.facts.approval === 'approved',
    '8. the exchanged token\'s transaction is approved',
    JSON.stringify(passed));
  says(t, world.ask(k, w.agent.urn, { named: Object.assign({}, named, onward,
    { transaction: Object.assign({}, ASKED, { details:
      { invoice: 'changed' } }) }) }),
  'STS-AGENT-0443', '8. and one with a member changed is not');
  says(t, world.ask(k, w.agent.urn, { named: Object.assign({}, named, onward,
    { transaction: OTHER }) }),
  'STS-AGENT-0443', '8. nor is another one');
  log.debug('Leaving realApprovals().');
}

// A permission of an API is asked for, and approved, by its identifier, and
// the token that an enforcement point reads has its bare name.
async function permission(t, k) {
  log.debug('Entering permission().');
  const applications = require('../common/applications');
  const approvals = require('../common/agent_approvals');
  const API = 'https://approval-permission.example/';
  const ELSE = 'https://approval-elsewhere.example/';
  for (const at of [API, ELSE]) {
    const made = applications.createApplication({ identifier: at,
      protocols: ['oauth2'], fields: { oauthPermissionBaseUri: at,
        oauthPermission: ['settle|Settle'] } });
    t.check(made.ok === true, '7. fixture: the permission of ' + at,
      JSON.stringify(made));
  }
  const w = world.ready(k, { approval: 'ciba' });
  const asked = await approvals.settle({ agentId: w.agent.urn,
    relationshipId: w.relationship, sessionId: w.session,
    scopes: [API + 'settle'], audiences: [API], transaction: ASKED,
    approval: 'ciba', subject: w.owner.dn, risk: 'LOW',
    refusal: function () {
      return null;
    } });
  t.equal(k.errorCodes.codeOf(asked), 'STS-AGENT-0492', '7. it waits');
  const row = approvals.waitingFor(w.owner.name)[0];
  const decide = function (scopes, audience) {
    return world.ask(k, w.agent.urn, { named: { transaction: ASKED,
      scopes: scopes, audiences: [audience] } });
  };
  says(t, decide(['settle'], API), 'STS-AGENT-0443',
    '7. nobody has answered');
  const said = await approvals.answer(row && row.id, w.owner.name, true,
                                      { amr: ['pwd'] });
  t.check(said.ok === true, '7. the owner approves', JSON.stringify(said));
  says(t, decide(['settle'], API), '', '7. the token\'s bare name');
  says(t, decide([API + 'settle'], API), '', '7. and the identifier');
  says(t, decide(['settle'], ELSE), 'STS-AGENT-0443',
    '7. the same name at another API is not approved');
  says(t, decide([ELSE + 'settle'], API), 'STS-AGENT-0443',
    '7. nor is the other API\'s identifier');
  says(t, decide(['settle', 'openid'], API), 'STS-AGENT-0443',
    '7. nor is more than was approved');
  for (const both of [[API, ELSE], [ELSE, API]]) {
    says(t, world.ask(k, w.agent.urn, { named: { transaction: ASKED,
      scopes: ['settle'], audiences: both } }), 'STS-AGENT-0443',
    '7. nor a token that is for both APIs');
  }
  log.debug('Leaving permission().');
}

function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  return world.inRealm(k, 'aap', async function () {
    const state = { asked: [], hashed: [], spent: 0, approved: '' };
    const decision = standIn(k, state);
    const ask = function (w, named) {
      return world.ask(k, w.agent.urn, { decision: decision, named: named });
    };
    const plain = world.ready(k);
    const free = ask(plain);
    t.check(free.permit && free.facts.approval === 'not-required' &&
      !state.asked.length, '1. none asked for, none looked for',
    JSON.stringify(free));
    ['ciba', 'webauthn'].forEach(function (kind) {
      const w = world.ready(k, { approval: kind });
      const named = { transaction: ASKED, scopes: ['pay'],
                      audiences: [world.RESOURCE] };
      state.approved = '';
      state.asked = [];
      says(t, ask(w), 'STS-AGENT-0443', '2. ' + kind + ', no transaction');
      says(t, ask(w, { transaction: PARTIAL }), 'STS-AGENT-0443',
        '2. ' + kind + ', half of one');
      t.equal(state.asked.length, 0, '2. and nothing was looked up');
      says(t, ask(w, named), 'STS-AGENT-0443',
        '2. ' + kind + ', one nobody approved');
      state.approved = hashOf(ASKED);
      const yes = ask(w, named);
      t.check(yes.permit && yes.facts.approval === 'approved',
        '3. ' + kind + ', approved', JSON.stringify(yes));
      const asked = state.asked[state.asked.length - 1];
      const bound = state.hashed[state.hashed.length - 1];
      t.check(asked.agentId === w.agent.urn &&
        asked.relationshipId === w.relationship &&
        bound.sessionId === w.session && bound.agentId === w.agent.urn &&
        bound.relationshipId === w.relationship &&
        bound.scopes.join() === 'pay' &&
        bound.audiences.join() === world.RESOURCE &&
        bound.transaction === ASKED,
      '3. and what is asked is bound to all of it',
      JSON.stringify([asked, bound]));
      says(t, ask(w, Object.assign({}, named, { transaction:
        OTHER })),
      'STS-AGENT-0443', '3. one that says something else is another');
      state.broken = true;
      says(t, ask(w, named), 'STS-AGENT-0442', '5. a store that throws');
      state.broken = false;
    });
    t.equal(state.spent, 0, '4. nothing was spent');
    await realApprovals(t, k);
    await permission(t, k);
  });
}

module.exports = {
  name: 'agent_authzen_approval',
  describe: 'an AuthZEN decision reads an agent\'s approval for one ' +
            'transaction and never spends it (#3028)',
  run: run
};
