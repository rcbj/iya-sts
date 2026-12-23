// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_explanations.js
//
// ===========================================================================
// WHY AN AGENT WAS PERMITTED OR REFUSED, KEPT (#3028, section 10).
//
// The real `xacml/agent_explanations.ts`. Two instances over the directory
// of change rows are two processes: what one writes the other reads.
//
//   1. a row written by one is read by the other, by its id, its agent and
//      its session
//   2. a query with two filters, or one that is not a string, is refused;
//      an id nobody has is not found; an agent nobody asked about is an
//      empty list
//   3. newest first, one page, and the whole count
//   4. past the cap the oldest go and the newest is always kept, and what
//      went before its time is counted once, audited and shown
//   5. a row is read until the realm's period ends and not after it, whether
//      or not it was swept
//   6. a text of the caller's is bounded
//   7. the store is one the persistence layer knows
// ===========================================================================

delete process.env.CONFIG_FILE;

const explanations = require('../xacml/agent_explanations');
const AgentStore = require('../common/agent_store');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_explanations',
  level: process.env.LOG_LEVEL || 'info' });

const AGENT = 'urn:uuid:11111111-2222-4333-8444-555555555555';
const OTHER = 'urn:uuid:11111111-2222-4333-8444-666666666666';

const VERDICT = { permit: true, code: '', why: 'it may',
  policy: { name: 'agent-authorization', id: 'urn:p', revision: 2,
            digest: 'd' } };

function facts(over) {
  log.debug('Entering facts().');
  log.debug('Leaving facts().');
  return Object.assign({ agentId: AGENT, operation: 'read', resource: 'r',
    relationshipId: 'rel', delegator: 'uid=a', principal: 'uid=a', depth: 1,
    sessionId: 'session-1', hostIds: ['h'], lifecycle: 'active',
    risk: 'LOW', approval: 'not-required' }, over || {});
}

function run(t) {
  log.debug('Entering run().');
  const Explanations = explanations.AgentExplanations;
  const clock = { at: 1000000 };
  const store = AgentStore.local(Explanations.ROWS);
  const drops = AgentStore.local(Explanations.DROPS);
  const told = [];
  const period = { days: 184 };
  const build = function (cap) {
    return new Explanations({ store: store, drops: drops,
      audit: { record: function (event) {
        told.push(event);
      } },
      cap: function () {
        return cap || 100;
      },
      days: function () {
        return period.days;
      },
      now: function () {
        return clock.at;
      } });
  };
  const one = build();
  const two = build();
  t.log.info('=== 1, 2. what is read ===');
  one.record('d-1', facts(), VERDICT, 'permit', 'req');
  clock.at += 1;
  two.record('d-2', facts({ agentId: OTHER, sessionId: 'session-2' }),
    Object.assign({}, VERDICT, { permit: false, why: 'no' }), 'deny', '');
  const got = two.find({ id: 'd-1' });
  t.check(got.ok && got.decision.agentId === AGENT &&
    got.decision.policy.revision === 2 && got.decision.requestId === 'req',
  '1. by its id', JSON.stringify(got));
  const ids = function (query) {
    return (one.find(query).decisions || []).map(function (row) {
      return row.id;
    }).join();
  };
  t.equal(ids({ agent: OTHER }), 'd-2', '1. by its agent');
  t.equal(ids({ agent: OTHER.slice(9).toUpperCase() }), 'd-2',
    '1. as the register spells it');
  t.equal(ids({ session: 'session-1' }), 'd-1', '1. by its session');
  t.equal(ids({}), 'd-2,d-1', '3. newest first');
  t.equal(ids({ agent: 'nobody' }), '', '2. an agent nobody asked about');
  [{ id: 'd-1', agent: AGENT }, { id: ['d-1', 'd-2'] }]
    .forEach(function (query) {
      t.equal(errorCodes.codeOf(one.find(query)), 'STS-AGENT-0448',
        '2. refused: ' + JSON.stringify(query));
    });
  t.equal(errorCodes.codeOf(one.find({ id: 'd-9' })), 'STS-AGENT-0449',
    '2. an id nobody has');
  t.log.info('=== 6. a long text ===');
  one.record('d-3', facts({ resource: 'x'.repeat(5000) }), VERDICT, 'permit',
    '');
  t.check(one.find({ id: 'd-3' }).decision.resource.length === 1024,
    '6. is cut');
  t.log.info('=== 3, 4. the cap ===');
  const small = build(250);
  for (let i = 0; i < 400; i += 1) {
    clock.at += 1;
    small.record('n-' + i, facts(), VERDICT, 'permit', '');
  }
  const page = small.find({});
  t.check(page.total <= 250 && page.total >= 225 &&
    page.decisions.length === 200 && page.decisions[0].id === 'n-399',
  '4. bounded, and the newest is there', page.total + ' ' +
    page.decisions.length + ' ' + page.decisions[0].id);
  t.check(!small.find({ id: 'd-1' }).ok, '4. the oldest are not');
  const kept = small.find({}).retention;
  t.check(kept.droppedEarly > 0 && kept.droppedEarly + page.total === 403 &&
    kept.days === 184 && kept.kept === 250,
  '4. every one that went early is counted', JSON.stringify(kept));
  t.check(told.length > 0 && told.every(function (event) {
    return event.errorCode === 'STS-AGENT-0718' &&
      event.action === 'agent.decisions.dropped';
  }), '4. and audited', JSON.stringify(told[0]));
  const last = drops.all().sort(function (a, b) {
    return b.to - a.to;
  })[0];
  drops.put('again', Object.assign({}, last, { id: 'again',
    count: last.count - 1 }));
  t.equal(two.find({}).retention.droppedEarly, kept.droppedEarly,
    '4. one removal that two processes made at once is counted once');
  t.log.info('=== 5. time ===');
  const day = 24 * 60 * 60 * 1000;
  clock.at += 184 * day - 1;
  t.check(small.find({ id: 'n-399' }).ok,
    '5. at the end of the period a decision is read');
  clock.at += 1;
  t.check(small.find({}).total === 0 && !small.find({ id: 'n-399' }).ok,
    '5. past its time a row is not read');
  t.check(small.sweep() > 0 && store.size() === 0 && drops.size() === 0,
    '5. and is swept', String(store.size()));
  period.days = 1;
  small.record('s-1', facts(), VERDICT, 'permit', '');
  clock.at += day;
  t.check(!small.find({ id: 's-1' }).ok, '5. the realm sets the period');
  const rows = require('../persistence/tiers');
  t.check(JSON.stringify(rows.CELL_MINTED || []).indexOf(
    'agents.explanations') >= 0, '7. the store is a tier\'s');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_explanations',
  describe: 'the decisions about agents are kept where every process reads ' +
            'them, bounded and for a time (#3028)',
  run: run
};
