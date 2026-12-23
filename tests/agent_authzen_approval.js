// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_approval.js
//
// ===========================================================================
// THE APPROVAL AN AUTHZEN QUESTION READS (#3028, sections 10 and 12).
//
// The real decision over the real registers. The approvals are
// `common/agent_approvals.ts`'s where the last section needs the real
// ones; before it, a stand-in that records what it was asked.
//
//   1. a delegation that asks for no approval asks no question
//   2. one that does is refused without a transaction, with a transaction
//      that is not whole, and with one nobody approved
//   3. what is asked is the agent, the delegation, and the hash of the
//      session, the scopes, the audiences and the transaction
//   4. the decision never spends: `settle` and `answer` are not called
//   5. an approvals store that throws refuses
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_authzen_approval',
  level: process.env.LOG_LEVEL || 'info' });

const PAYMENT = Object.freeze({ type: 'agent_transaction',
  payment_id: 'inv-1', payee: 'Acme Ltd', amount: '10.00',
  currency: 'USD' });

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
      return detail && detail.payment_id ? { transaction: detail }
        : { error: 'not whole' };
    },
    transactionHash: function (bound) {
      state.hashed.push(bound);
      return 'hash-of-' + bound.transaction.amount;
    },
    isApproved: function (query) {
      state.asked.push(query);
      if (state.broken) {
        throw new Error('the store is down');
      }
      return query.transactionHash === state.approved;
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

function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  return world.inRealm(k, 'aap', function () {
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
      const named = { transaction: PAYMENT, scopes: ['pay'],
                      audiences: [world.RESOURCE] };
      state.approved = '';
      state.asked = [];
      says(t, ask(w), 'STS-AGENT-0443', '2. ' + kind + ', no transaction');
      says(t, ask(w, { transaction: { payee: 'x' } }), 'STS-AGENT-0443',
        '2. ' + kind + ', half of one');
      t.equal(state.asked.length, 0, '2. and nothing was looked up');
      says(t, ask(w, named), 'STS-AGENT-0443',
        '2. ' + kind + ', one nobody approved');
      state.approved = 'hash-of-10.00';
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
        bound.transaction.payment_id === 'inv-1',
      '3. and what is asked is bound to all of it',
      JSON.stringify([asked, bound]));
      says(t, ask(w, Object.assign({}, named, { transaction:
        Object.assign({}, PAYMENT, { amount: '99.00' }) })),
      'STS-AGENT-0443', '3. another amount is another transaction');
      state.broken = true;
      says(t, ask(w, named), 'STS-AGENT-0442', '5. a store that throws');
      state.broken = false;
    });
    t.equal(state.spent, 0, '4. nothing was spent');
  });
}

module.exports = {
  name: 'agent_authzen_approval',
  describe: 'an AuthZEN decision reads an agent\'s approval for one ' +
            'transaction and never spends it (#3028)',
  run: run
};
