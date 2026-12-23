// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authz.js
//
// ===========================================================================
// AN AGENT'S ACTION: THE DELEGATION, THEN THE POLICY (#3028, section 10).
//
// The real `xacml/agent_authorization.ts` over a policy that permits, or
// refuses, everything. So what is held here is what no policy can change:
//
//   1. the delegation has to name the operation and the resource, exactly
//   2. a capability is not a permission, and neither is a gateway's word
//   3. every fact a decision needs is needed: without one, a policy that
//      permits everything is not even asked
//   4. a policy's refusal is the answer, with its code and its document
// ===========================================================================

delete process.env.CONFIG_FILE;

const authorization = require('../xacml/agent_authorization');

const log = require('bunyan').createLogger({ name: 'agent_authz',
  level: process.env.LOG_LEVEL || 'info' });

const POLICY = { name: 'p', id: 'urn:p', revision: 3, digest: 'd' };

const FACTS = Object.freeze({
  agentId: 'urn:uuid:11111111-2222-4333-8444-555555555555',
  operation: 'read', resource: 'https://payroll.example/api',
  owner: 'uid=alice', sponsor: 'uid=bob', lifecycle: 'active',
  capabilities: ['payroll.pay'], workloads: [], relationshipId: 'rel-1',
  delegator: 'uid=alice', principal: 'uid=alice', depth: 1,
  sessionId: 'session-1', hostIds: ['host-1'], risk: 'LOW',
  approval: 'not-required' });

const NAMES = Object.freeze({ id: 'rel-1', operations: ['read'],
                              resources: ['https://payroll.example/api'] });

function decider(answer) {
  log.debug('Entering decider().');
  const asked = [];
  const out = new authorization.AgentAuthorization({ log: log, policy: {
    judge: function (facts) {
      asked.push(facts);
      return Object.assign({ permit: true, code: '', why: 'yes',
                             policy: POLICY }, answer || {});
    } } });
  log.debug('Leaving decider().');
  return { decide: function (relationship, facts) {
    return out.decide(relationship, Object.assign({}, FACTS, facts || {}));
  }, asked: asked };
}

function refused(t, d, relationship, facts, code, what) {
  log.debug('Entering refused(). ' + code);
  const before = d.asked.length;
  const got = d.decide(relationship, facts);
  t.check(got.permit === false && got.code === code && !!got.why &&
    got.policy.id === '' && d.asked.length === before,
  what + ' (' + code + ')', JSON.stringify(got));
  log.debug('Leaving refused().');
}

function run(t) {
  log.debug('Entering run().');
  const d = decider();
  const yes = d.decide(NAMES);
  t.check(yes.permit === true && yes.code === '' && yes.policy === POLICY &&
    d.asked.length === 1, 'both named, and the policy permits',
  JSON.stringify(yes));
  t.log.info('=== 1. what the delegation names ===');
  refused(t, d, null, {}, 'STS-AGENT-0124', '1. no delegation');
  refused(t, d, NAMES, { operation: 'pay' }, 'STS-AGENT-0121',
    '1. an operation it does not name');
  refused(t, d, NAMES, { resource: 'https://payroll.example/api/x' },
    'STS-AGENT-0121', '1. a resource under one it names');
  refused(t, d, NAMES, { operation: 'READ' }, 'STS-AGENT-0121',
    '1. another spelling');
  refused(t, d, { id: 'rel-1', resources: NAMES.resources }, {},
    'STS-AGENT-0121', '1. a delegation with no operations');
  refused(t, d, { id: 'rel-1', operations: ['read'] }, {},
    'STS-AGENT-0121', '1. and one with no resources');
  refused(t, d, { id: 'rel-1', operations: 'read',
    resources: NAMES.resources }, {}, 'STS-AGENT-0121',
  '1. a list that is not a list names nothing');
  refused(t, d, NAMES, { operation: '' }, 'STS-AGENT-0121',
    '1. no operation at all');
  t.log.info('=== 2. what grants nothing ===');
  refused(t, d, NAMES, { operation: 'payroll.pay' }, 'STS-AGENT-0121',
    '2. a capability');
  refused(t, d, { id: 'rel-1', operations: [], resources: [],
    gateway: NAMES, relationship: NAMES }, {}, 'STS-AGENT-0121',
  '2. a relationship a gateway supplies');
  t.log.info('=== 3. a fact that is missing ===');
  Object.keys(FACTS).filter(function (name) {
    return ['operation', 'resource', 'capabilities', 'workloads']
      .indexOf(name) < 0;
  }).forEach(function (name) {
    const none = {};
    none[name] = Array.isArray(FACTS[name]) ? []
      : (typeof FACTS[name] === 'number' ? 0 : '');
    refused(t, d, NAMES, none, 'STS-AGENT-0123', '3. no ' + name);
    none[name] = undefined;
    refused(t, d, NAMES, none, 'STS-AGENT-0123', '3. ' + name + ' unread');
  });
  t.check(d.decide(NAMES, { capabilities: [], workloads: [] }).permit,
    '3. an agent may have no capability and no workload');
  t.log.info('=== 4. the policy refuses ===');
  const no = decider({ permit: false, code: 'STS-AGENT-0122', why: 'no' })
    .decide(NAMES);
  t.check(no.permit === false && no.code === 'STS-AGENT-0122' &&
    no.policy === POLICY, '4. its refusal is the answer',
  JSON.stringify(no));
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authz',
  describe: 'an agent may do what its delegation names and its realm\'s ' +
            'policy permits, and nothing with a fact missing (#3028)',
  run: run
};
