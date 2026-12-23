// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_stored_policy.js
//
// ===========================================================================
// AN AGENT'S DECISION THROUGH THE AUTHZEN SURFACE (#3028, section 10).
//
// `AuthzenSurface.evaluateOne()` with the real registers and the realm's
// policy; who may ask, and about which application, is
// `tests/protocol/sts_agent_authz.js`'s.
//
//   1. a permit carries the decision's id, the policy with its revision,
//      the delegation and the session, and the row says why
//   2. a change to the stored policy turns the same question to a denial,
//      and the earlier row still says what it said
//   3. an answer carries no reason and no code
//   4. a permit that cannot be recorded is an error; a denial still denies
//   5. a subject that is not an agent carries none of it
//   6. another realm reads none of the rows
// ===========================================================================

delete process.env.CONFIG_FILE;

const HttpStatus = require('../common/http_status');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({
  name: 'agent_authzen_stored_policy',
  level: process.env.LOG_LEVEL || 'info' });

const CALLER = { kind: 'application', name: 'a-pep', door: 'bearer',
                 identifier: '', clientId: '', roles: ['AUTHZEN_PEPS'] };

// The surface, with the caller scoped to an application that does not exist
// anywhere else, and a realm policy that permits.
function surfaceOf(over) {
  log.debug('Entering surfaceOf().');
  const authzen = require('../authzen/authzen');
  const deps = authzen.AuthzenSurface.defaultDeps();
  const surface = new authzen.AuthzenSurface(Object.assign({}, deps, {
    caller: Object.assign(Object.create(deps.caller), {
      applicationOf: function () {
        return { application: 'app' };
      } }) }, over || {}));
  surface.decideEvaluation = function () {
    return { outcome: { fault: false, decision: true, why: '',
      xacmlDecision: 'Permit', discharged: [], undischargeable: [],
      obligations: [], obligationProblems: [], advice: [] },
    faultCode: '', decidedBy: null };
  };
  log.debug('Leaving surfaceOf().');
  return surface;
}

function ask(surface, subject) {
  log.debug('Entering ask().');
  const got = surface.evaluateOne({ subject: { type: 'agent', id: subject },
    action: { name: 'read' }, resource: { type: 'api',
      id: world.RESOURCE } }, CALLER, surface.rows(), 'request-1',
  'POST /access/v1/evaluation');
  log.debug('Leaving ask().');
  return got;
}

async function numbered(k) {
  log.debug('Entering numbered().');
  await k.store.settleForAnswer();
  log.debug('Leaving numbered().');
}

async function edit(t, k, surface, w, explanations) {
  log.debug('Entering edit().');
  t.log.info('=== 1. a permit ===');
  await numbered(k);
  const yes = ask(surface, w.agent.urn);
  const says = (yes.context || {}).sts_agent || {};
  t.check(yes.decision === true && !!says.decision_id &&
    !!says.policy && says.policy_revision >= 1 && says.max_age === 0 &&
    says.delegation === w.relationship && says.session === w.session,
  '1. the answer names what decided', JSON.stringify(yes));
  const read = function (id) {
    return explanations.find({ id: id }).decision || {};
  };
  const row = read(says.decision_id);
  t.check(row.decision === 'permit' && row.outcome === 'permit' &&
    row.agentId === w.agent.urn && row.operation === 'read' &&
    row.resource === world.RESOURCE && row.delegator === w.owner.dn &&
    row.principal === w.owner.dn && row.depth === 1 &&
    row.sessionId === w.session && row.risk === 'LOW' &&
    row.lifecycle === 'active' && row.approval === 'not-required' &&
    row.hostIds.join() === w.agent.host && row.requestId === 'request-1' &&
    row.policy.name === 'agent-authorization' &&
    row.policy.id === says.policy &&
    row.policy.revision === says.policy_revision && !!row.why,
  '1. and the row says why', JSON.stringify(row));
  t.log.info('=== 2. the policy is edited ===');
  world.editPolicy(k, { deniedOperations: 'read' });
  await numbered(k);
  const no = ask(surface, w.agent.urn);
  const then = (no.context || {}).sts_agent || {};
  t.check(no.status === HttpStatus.OK && no.decision === false && !no.error &&
    then.policy_revision > says.policy_revision &&
    then.decision_id !== says.decision_id, '2. the same question is denied',
  JSON.stringify(no));
  t.check(read(then.decision_id).decision === 'deny' &&
    JSON.stringify(read(says.decision_id)) === JSON.stringify(row),
  '2. and the earlier row is unchanged');
  t.log.info('=== 3. what an answer says ===');
  t.check(JSON.stringify([yes.context, no.context]).indexOf('STS-') < 0,
    '3. no code in either');
  t.check(JSON.stringify(no.context).indexOf(
    read(then.decision_id).why) < 0, '3. and not why', JSON.stringify(no));
  world.editPolicy(k);
  log.debug('Leaving edit().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  const explanations = require('../xacml/agent_explanations');
  await world.inRealm(k, 'asp', async function () {
    const surface = surfaceOf();
    const w = world.ready(k);
    await edit(t, k, surface, w, explanations);
    t.log.info('=== 4. a row that cannot be written ===');
    const real = explanations.record;
    explanations.record = function () {
      throw new Error('the store is down');
    };
    try {
      const lost = ask(surface, w.agent.urn);
      t.check(lost.decision === false &&
        lost.status === HttpStatus.INTERNAL_SERVER_ERROR &&
        lost.code === 'STS-AGENT-0447', '4. a permit is an error',
      JSON.stringify(lost));
      world.editPolicy(k, { deniedOperations: 'read' });
      const no = ask(surface, w.agent.urn);
      t.check(no.decision === false &&
        no.status === HttpStatus.OK, '4. a denial is ' +
        'a denial', JSON.stringify(no));
    } finally {
      explanations.record = real;
      world.editPolicy(k);
    }
    const plain = surface.evaluateOne({ subject: { type: 'user',
      id: w.owner.name }, action: { name: 'read' }, resource: { type: 'api',
      id: world.RESOURCE } }, CALLER, surface.rows(), '', 'x');
    t.check(plain.decision === true && !(plain.context || {}).sts_agent,
      '5. a person\'s answer carries none of it', JSON.stringify(plain));
    const total = explanations.find({}).total;
    t.check(total >= 2, 'fixture: this realm has rows', String(total));
    await world.inRealm(k, 'asq', function () {
      t.equal(explanations.find({}).total, 0, '6. another realm has none');
      t.equal(explanations.find({ agent: w.agent.id }).total, 0,
        '6. nor any of this agent');
    });
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authzen_stored_policy',
  describe: 'the AuthZEN answer about an agent follows the stored policy ' +
            'and names the decision, which is kept (#3028)',
  run: run
};
