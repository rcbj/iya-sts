// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_issuance_risk.js
//
// ===========================================================================
// EVERY DOOR ASKS THE RISK OF THE AGENT (#3028), in process.
//
// The registers, the policies and the doors are real. Only the risk register
// is replaced, by one that notes what it was asked.
//
// 1. Token exchange, GNAP, WS-Trust, a refresh and a use each ask about the
//    agent on the delegation, in this realm, and say nothing else: no level,
//    score or host the caller could have named.
// 2. A register that refuses to answer, or throws, refuses the token.
// 3. A request with no agent in it asks nothing.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_issuance_risk',
  level: process.env.LOG_LEVEL || 'info' });

const CODE = 'STS-AGENT-0153';

async function cases(t, k, asked, state) {
  log.debug('Entering cases().');
  const w = world.ready(k);
  const doors = world.doorsOf(w);
  for (const name of Object.keys(doors)) {
    asked.length = 0;
    state.answer = function () {
      return { ok: true, level: 'LOW', sequence: null, assessmentId: '',
               compromised: false, now: 1 };
    };
    t.equal(await doors[name](), '', '1. ' + name + ' with a LOW risk');
    t.check(asked.length > 0 && asked.every(function (one) {
      return one.length === 1 && one[0].subject === w.agent.urn &&
        one[0].own === '' && one[0].noted === false &&
        one[0].relationshipId === w.relationship &&
        Object.keys(one[0]).sort().join() ===
          'noted,own,relationshipId,sessionId,subject';
    }), '1. ' + name + ' asks about the agent, and says nothing of its risk',
    JSON.stringify(asked));
    state.answer = function () {
      return k.errorCodes.mark({ ok: false, errors: ['No.'] }, CODE);
    };
    t.check(!!await doors[name](), '2. ' + name + ' where the register ' +
      'refuses to answer');
    state.answer = function () {
      throw new Error('the risk register is away');
    };
    t.check(!!await doors[name](), '2. ' + name + ' where it throws');
  }
  asked.length = 0;
  const plain = 'plain-' + nodeCrypto.randomBytes(3).toString('hex');
  world.application(k, plain);
  const other = world.doorsOf(Object.assign({}, w, {
    agent: Object.assign({}, w.agent, { client: plain }) }));
  for (const name of ['token exchange', 'GNAP', 'WS-Trust']) {
    t.equal(await other[name](), '', '3. ' + name + ' by a client that is ' +
      'no agent\'s');
  }
  t.equal(asked.length, 0, '3. and nobody\'s risk was asked for');
  log.debug('Leaving cases().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  const real = k.facts.evaluate;
  const asked = [];
  const state = { answer: null };
  k.facts.evaluate = function () {
    asked.push(Array.prototype.slice.call(arguments));
    return state.answer();
  };
  try {
    await world.inRealm(k, 'risk', function () {
      return cases(t, k, asked, state);
    });
  } finally {
    k.facts.evaluate = real;
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_issuance_risk',
  describe: 'every door that issues to an agent, and every use of its ' +
    'token, asks its risk and refuses when there is no answer (#3028)',
  run: run
};
