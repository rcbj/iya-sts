// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_facts_retention.js
//
// ===========================================================================
// HOW MANY ASSESSMENTS OF AN AGENT ARE KEPT, AND FOR HOW LONG (#3028,
// section 15). The cap is held at the insert and the age by the scheduler's
// job (`common/agent_retention.ts`), so:
//
//   1. after more than 128 the risk still moves, up and down
//   2. what still counts is not what makes room, and a row another request
//      may be committing is left until there are twice as many
//   3. another agent's are untouched, and a refusal makes no room
//   4. the job deletes what is old and no longer counts, and all of an agent
//      that is gone; no answer about another changes
//   5. the scheduler's own sweep runs it (`agent_sessions_nodes.js` holds
//      that the job is there)
// ===========================================================================

delete process.env.CONFIG_FILE;

const agentFacts = require('../risk/agent_facts');

const log = require('bunyan').createLogger({ name: 'agent_facts_retention',
  level: process.env.LOG_LEVEL || 'info' });

const CAP = agentFacts.constructor.FACT_CAP;
const DAY_MS = 86400000;
const START = Date.UTC(2030, 0, 1);

// One instance whose clock the test moves.
function world(gone) {
  log.debug('Entering world().');
  const rows = agentFacts.constructor.localStores();
  const clock = { at: START };
  const quiet = function () {
    log.debug('Entering quiet(). Nothing follows.');
  };
  const facts = new agentFacts.constructor(Object.assign({
    now: () => clock.at,
    setting: (key) => ({ 'risk.mediumScorePercent': 300,
      'risk.highScorePercent': 1000 })[key] || 'LOW',
    agents: () => ({ one: () => ({}), noteCompromised: () => true,
      lifecycleOf: (urn) =>
      ((gone || []).indexOf(urn) >= 0 ? 'missing' : 'active') }),
    metrics: () => ({ record: quiet }),
    response: () => ({ assessed: quiet, marked: quiet }) }, rows));
  log.debug('Leaving world().');
  return { facts: facts, rows: rows, clock: clock };
}

// `count` assessments, `gap` milliseconds apart.
function many(w, subject, count, score, gap) {
  log.debug('Entering many().');
  let last = null;
  for (let i = 0; i < count; i += 1) {
    w.clock.at += gap;
    last = w.facts.record({ subject: subject, score: score,
                            source: 'service' });
  }
  log.debug('Leaving many().');
  return last;
}

function kept(w, subject) {
  log.debug('Entering kept().');
  log.debug('Leaving kept().');
  return w.facts.history(subject).length;
}

function moves(t) {
  log.debug('Entering moves().');
  t.log.info('=== 1. the risk still moves ===');
  const w = world();
  many(w, 'other', 1, 3, 1);
  many(w, 'one', CAP + 60, 1, 120000);
  t.check(kept(w, 'one') === CAP, '1. the cap is held', kept(w, 'one'));
  const high = many(w, 'one', 1, 10, 120000);
  t.check(w.facts.standing('one').level === 'HIGH' &&
    w.facts.standing('one').assessmentId === high.assessmentId,
  '1. the one after them is what counts');
  many(w, 'one', 1, 1, 120000);
  t.equal(w.facts.standing('one').level, 'LOW', '1. and so is the next');
  t.check(kept(w, 'other') === 1 &&
    w.facts.standing('other').level === 'MEDIUM',
  '3. another agent\'s are its own');
  w.facts.record({ subject: 'one' });
  t.equal(kept(w, 'one'), CAP, '3. a refused one makes no room');
  log.debug('Leaving moves().');
}

function room(t) {
  log.debug('Entering room().');
  t.log.info('=== 2. what makes room ===');
  const w = world();
  // The oldest of all, and the newest of its source.
  w.facts.record({ subject: 'one', score: 10, source: 'federation:p' });
  many(w, 'one', CAP + 20, 1, 120000);
  t.check(kept(w, 'one') === CAP &&
    w.facts.standing('one').level === 'HIGH',
  '2. what counts stays, however old', JSON.stringify(
    w.facts.standing('one')));
  const low = world();
  // Lower than all that no longer count, and the highest that does.
  low.facts.record({ subject: 'one', score: 3, source: 'federation:p' });
  many(low, 'one', CAP + 20, 10, 120000);
  many(low, 'one', 1, 1, 120000);
  t.equal(low.facts.standing('one').level, 'MEDIUM',
    '2. nor does a higher score that no longer counts push it out');
  const fast = world();
  many(fast, 'one', CAP + 30, 1, 1);
  t.equal(kept(fast, 'one'), CAP + 30, '2. new ones are left');
  many(fast, 'one', 3 * CAP, 1, 1);
  t.check(kept(fast, 'one') <= 2 * CAP, '2. up to twice as many',
          kept(fast, 'one'));
  log.debug('Leaving room().');
}

function swept(t) {
  log.debug('Entering swept().');
  t.log.info('=== 4. the retention job ===');
  const w = world(['urn:uuid:gone']);
  many(w, 'one', 5, 1, 1000);
  many(w, 'gone', 3, 10, 1000);
  w.facts.compromise({ subject: 'gone' });
  w.facts.compromise({ subject: 'one' });
  w.facts.compromise({ subject: 'cleared' });
  w.facts.clearCompromise({ subject: 'cleared' });
  t.equal(w.facts.sweep(), 0, '4. nothing is old');
  const before = w.facts.standing('one');
  w.clock.at += 40 * DAY_MS;
  t.equal(w.facts.sweep(), 4 + 3 + 2, '4. four that no longer count, all ' +
    'of the agent that is gone with its mark, and a mark taken off');
  t.equal(JSON.stringify(w.facts.standing('one')), JSON.stringify(before),
    '4. the agent stands as it stood, its mark included');
  t.equal(w.facts.sweep(), 0, '4. a second run finds nothing');
  const retention = require('../common/agent_retention');
  const real = agentFacts.sweep;
  agentFacts.sweep = () => 7;
  try {
    t.equal(retention.sweep().riskRemoved, 7,
      '5. the scheduler\'s job runs it');
  } finally {
    agentFacts.sweep = real;
  }
  log.debug('Leaving swept().');
}

function run(t) {
  log.debug('Entering run().');
  moves(t);
  room(t);
  swept(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_facts_retention',
  describe: 'the assessments of an agent that are kept (#3028): past 128 ' +
    'the risk still moves, what counts does not make room, and the ' +
    'scheduler deletes the rest',
  run: run
};
