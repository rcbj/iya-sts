// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_risk_policy.js
//
// ===========================================================================
// WHAT THE POLICIES MAKE OF AN AGENT'S RISK (#3028, section 15). The
// registers, the policies and the embedded PDP are the real ones, in a realm
// of the test's own. `tests/protocol/sts_agent_risk.js` asks over HTTP.
//
//   1. only the risk changes, and the answer changes with it
//   2. only the policy changes, and the answer changes with it
//   3. a low risk beside a Deny is a Deny, and beside no delegation it is
//      still a refusal
//   4. an agent nobody assessed: the realm's setting, the agent's own, and
//      never an exception from anything else
//   5. a live session ends where the policy says so, and not otherwise; what
//      denies an operation does not end one
//   6. a compromise mark is above any level
//   7. the assessment is on the decision, the session's record and the audit
//      rows
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_risk_policy',
  level: process.env.LOG_LEVEL || 'info' });

const DENIED = 'STS-AGENT-0122';
const UNASSESSED = 'STS-AGENT-0537';
const SETTING = 'agents.unassessedRisk';

function assess(k, w, score) {
  log.debug('Entering assess().');
  const out = world.must(k.facts.record({ subject: w.agent.urn, score: score,
    source: 'administrator', settles: true, by: 'a-tester' }), 'risk');
  log.debug('Leaving assess().');
  return out;
}

function set(k, value) {
  log.debug('Entering set(). ' + value);
  require('../common/config').setOverride(SETTING, value);
  log.debug('Leaving set().');
}

async function levels(t, k, w) {
  log.debug('Entering levels().');
  t.log.info('=== 1 and 2. the risk, and the policy ===');
  t.equal(world.ask(k, w.agent.urn).permit, true, '1. LOW is permitted');
  const high = assess(k, w, 10);
  const got = world.ask(k, w.agent.urn);
  t.check(!got.permit && got.code === DENIED &&
    got.facts.assessmentId === high.assessmentId,
  '1. HIGH is denied, by that assessment', JSON.stringify(got));
  const issued = await world.exchange(w);
  t.equal(issued.code, DENIED, '1. and is issued nothing');
  world.editPolicy(k, { refuseRisk: 'none' });
  t.equal(world.ask(k, w.agent.urn).permit, true,
    '2. a policy that says nothing of the risk permits it');
  world.editPolicy(k, { refuseRisk: 'MEDIUM, HIGH' });
  assess(k, w, 3);
  t.equal(world.ask(k, w.agent.urn).code, DENIED,
    '2. MEDIUM is denied where the policy names it');
  world.editPolicy(k);
  t.equal(world.ask(k, w.agent.urn).permit, true,
    '2. and permitted where it does not');
  assess(k, w, 1);
  t.equal((await world.exchange(w)).refused, false,
    '1. assessed as LOW again, it has its token');
  log.debug('Leaving levels().');
}

async function never(t, k, w) {
  log.debug('Entering never().');
  t.log.info('=== 3. a low risk permits nothing ===');
  assess(k, w, 0);
  world.editPolicy(k, { deniedOperations: 'read' });
  t.equal(world.ask(k, w.agent.urn).code, DENIED, '3. beside a Deny');
  world.editPolicy(k);
  const alone = world.agent(k, w.owner);
  world.must(k.facts.record({ subject: alone.urn, score: 0,
    source: 'administrator', settles: true }), 'risk');
  const got = world.ask(k, alone.urn);
  t.check(got.permit === false && got.code !== DENIED,
    '3. beside no delegation', JSON.stringify(got));
  const issued = await world.exchange(Object.assign({}, w,
    { agent: alone }));
  t.check(issued.refused === true, '3. where nothing is issued either',
    JSON.stringify(issued));
  log.debug('Leaving never().');
}

function nobody(t, k) {
  log.debug('Entering nobody().');
  t.log.info('=== 4. nobody assessed it ===');
  const w = world.ready(k);
  const code = function () {
    const got = world.ask(k, w.agent.urn);
    return got.permit ? '' : got.code;
  };
  const own = function (risk, actor) {
    return k.agents.act('setUnassessedRisk', { id: w.agent.id, risk: risk },
                        actor || 'the-admin');
  };
  const each = [['LOW', ''], ['MEDIUM', ''], ['HIGH', DENIED],
                ['refuse', UNASSESSED]];
  each.forEach(function (row) {
    set(k, row[0]);
    t.equal(code(), row[1], '4. the realm says ' + row[0]);
  });
  world.must(own('LOW'), 'its own');
  t.equal(code(), '', '4. the agent\'s own is in place of refuse');
  world.editPolicy(k, { deniedOperations: 'read' });
  t.equal(code(), DENIED, '4. and is no exception from a policy');
  world.editPolicy(k);
  set(k, 'LOW');
  world.must(own('refuse'), 'its own');
  t.equal(code(), UNASSESSED, '4. it can be the stricter one');
  const real = k.facts.evaluate;
  k.facts.evaluate = function () {
    throw new Error('the records are away');
  };
  try {
    world.must(own('LOW'), 'its own');
    t.check(!!code(), '4. records that cannot be read are refused all the ' +
      'same');
  } finally {
    k.facts.evaluate = real;
  }
  world.must(own('refuse'), 'its own');
  assess(k, w, 1);
  t.equal(code(), '', '4. once somebody assessed it, the score counts');
  t.equal(k.errorCodes.codeOf(own('SEVERE')), 'STS-AGENT-0538',
    '4. a word that is no level');
  t.equal(k.errorCodes.codeOf(own('LOW', { name: w.owner.name,
    steward: true })), 'STS-AGENT-0514', '4. its owner does not say it');
  t.equal(k.errorCodes.codeOf(k.agents.act('update', { id: w.agent.id,
    unassessedRisk: 'LOW' }, 'the-admin')), 'STS-AGENT-0007',
  '4. nor does an ordinary change');
  t.equal(k.errorCodes.codeOf(k.agents.act('update', { id: w.agent.id,
    authorizationTier: '0.9' }, 'the-admin')), 'STS-AGENT-0007',
  '4. nor does one raise its authorization tier (#3625)');
  t.equal(world.must(own('default'), 'default').agent.unassessedRisk, null,
    '4. and it can be given back to the realm');
  log.debug('Leaving nobody().');
}

function sessions(t, k) {
  log.debug('Entering sessions().');
  t.log.info('=== 5. the session ===');
  const w = world.ready(k);
  const renewal = require('../oauth-oidc/agent_renewal');
  const live = () => k.sessions.get(w.session).session;
  assess(k, w, 10);
  t.equal(live().live, true, '5. the shipped policy ends no session');
  assess(k, w, 1);
  world.editPolicy(k, { endSessionRisk: 'HIGH',
                        deniedOperations: 'continue, read' });
  assess(k, w, 3);
  t.equal(live().live, true, '5. nor does a level it does not name, or an ' +
    'operation it denies');
  world.editPolicy(k, { endSessionRisk: 'HIGH' });
  const high = assess(k, w, 10);
  t.check(live().live === false && live().endReason === 'risk',
    '5. HIGH ends it where the policy says so', JSON.stringify(live()));
  assess(k, w, 1);
  t.check(!!renewal.ended({ relationshipId: w.relationship,
    sessionId: w.session, sts_agent: w.agent.urn, scope: 'openid',
    aud: world.RESOURCE }),
  '5. and what was issued in it stays refused after the risk is LOW again');
  world.editPolicy(k);
  const row = require('../common/audit').list().find((one) => one.action === 'agent.risk.assessed' &&
    one.detail.assessment === high.assessmentId);
  t.check(row && row.detail.level === 'HIGH' &&
    row.detail.sessionsEnded === w.session && row.actor === 'a-tester',
  '7. the audit row names the assessment, who gave it and what it ended',
  JSON.stringify(row));
  log.debug('Leaving sessions().');
}

function compromised(t, k) {
  log.debug('Entering compromised().');
  t.log.info('=== 6. a compromise mark ===');
  const w = world.ready(k);
  assess(k, w, 0);
  world.must(k.facts.compromise({ subject: w.agent.urn }), 'mark');
  world.editPolicy(k, { refuseRisk: 'none' });
  t.equal(world.ask(k, w.agent.urn).permit, false,
    '6. it is refused at a risk of nothing, whatever the realm\'s policy');
  // What a development realm has after a restart: the directory, and no
  // shared record.
  k.facts.deps.marks.remove(w.agent.id);
  t.equal(world.ask(k, w.agent.urn).permit, false,
    '6. it is refused after a restart that kept only the directory');
  world.must(k.facts.clearCompromise({ subject: w.agent.urn }), 'clear');
  t.equal(world.ask(k, w.agent.urn).permit, true, '6. until it is taken off');
  const other = world.ready(k).agent;
  world.must(k.agents.compromised(other.urn, { actor: 'x' }), 'report');
  k.facts.deps.marks.remove(other.id);
  world.must(k.agents.act('resume', { id: other.id }, 'the-admin'), 'resume');
  world.must(k.agents.act('update', { id: other.id, purpose: 'another' },
                          'the-admin'), 'update');
  t.check(k.facts.compromised(other.urn) &&
    k.agents.one(other.id).lifecycle === 'active',
  '6. neither resuming nor editing an agent takes the mark off');
  world.editPolicy(k);
  log.debug('Leaving compromised().');
}

async function recorded(t, k) {
  log.debug('Entering recorded().');
  t.log.info('=== 7. where the assessment is named ===');
  const w = world.ready(k);
  const given = assess(k, w, 2);
  const issued = await world.exchange(w);
  t.equal(issued.refused, false, 'fixture: a token', JSON.stringify(issued));
  const events = [].concat.apply([], k.sessions.forAgent(w.agent.urn).sessions
    .map((one) => require('../common/agent_correlation')
      .retrieve(one.id).events || []));
  t.check(events.some((one) => one.kind === 'risk' &&
    one.ref === 'LOW ' + given.assessmentId),
  '7. the session it was issued in', JSON.stringify(events));
  log.debug('Leaving recorded().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'riskpol', async function () {
    const w = world.ready(k);
    await levels(t, k, w);
    await never(t, k, w);
    nobody(t, k);
    sessions(t, k);
    compromised(t, k);
    await recorded(t, k);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_risk_policy',
  describe: 'what the policies make of an agent\'s risk (#3028): HIGH is ' +
    'denied and may end a session, LOW permits nothing by itself, and an ' +
    'agent nobody assessed is the realm\'s or its own setting',
  run: run
};
