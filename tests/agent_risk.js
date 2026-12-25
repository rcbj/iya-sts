// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_risk.js
//
// ===========================================================================
// WHAT IS KNOWN OF AN AGENT'S RISK (#3028, section 15): the real
// `risk/agent_facts.ts`, over rows of its own. Two instances given the same
// rows are two processes over one store.
//
//   1. the level is the score's, by the realm's two lines, and never a word
//      of the caller's
//   2. the newest is by a sequence kept in the rows: a clock that went back,
//      a restart and a second process do not change which it is
//   3. the newest of each source counts, and the highest of these is the
//      level; an administrator's takes the place of what came before it
//   4. nobody assessed the agent: the realm's setting, or its own entry
//   5. the delegation and the session have to be named, and the time is the
//      server's
//   6. records that cannot be read are an error, never a level
//   7. a compromise mark is in the rows, and a race does not clear one
//   8. what a level leads to is told once for each assessment
//   9. a question costs one indexed read of the assessments and one of the
//      mark, however many agents were assessed
//
// `agent_facts_retention.js` is the cap and the retention job, and
// `agent_risk_nodes.js` two nodes over one database.
// ===========================================================================

delete process.env.CONFIG_FILE;

const agentFacts = require('../risk/agent_facts');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_risk',
  level: process.env.LOG_LEVEL || 'info' });

const AGENT = '11111111-2222-4333-8444-555555555555';

// An instance over `rows`, its clock and its realm's settings.
function make(rows, over) {
  log.debug('Entering make().');
  const o = over || {};
  const settings = Object.assign({ 'risk.mediumScorePercent': 300,
    'risk.highScorePercent': 1000, 'agents.unassessedRisk': 'LOW' },
  o.settings || {});
  const told = o.told || [];
  const made = new agentFacts.constructor(Object.assign({
    setting: (key) => settings[key],
    now: o.now || Date.now,
    agents: () => ({ one: () => (o.entry === undefined ? {} : o.entry),
                     noteCompromised: function (id, marked) {
                       if (o.entry && o.entry.away) {
                         return false;
                       }
                       if (o.entry) {
                         o.entry.compromised = marked ? 'TRUE' : '';
                       }
                       return true;
                     },
                     lifecycleOf: () => 'active' }),
    metrics: () => ({ record: function () {
      log.debug('Entering record(). Nothing is counted.');
    } }),
    response: () => ({
      assessed: (id, before, after, row) => told.push(
        ['assessed', id, before.level, after.level, row.id]),
      marked: (id, marked) => told.push(['marked', id, marked]) })
  }, rows || agentFacts.constructor.localStores()));
  log.debug('Leaving make().');
  return made;
}

function stores() {
  log.debug('Entering stores().');
  log.debug('Leaving stores().');
  return agentFacts.constructor.localStores();
}

function say(facts, score, source, more) {
  log.debug('Entering say().');
  log.debug('Leaving say().');
  return facts.record(Object.assign({ subject: AGENT, score: score,
                                      source: source || 'service' }, more));
}

function refused(t, result, code, what) {
  log.debug('Entering refused().');
  t.check(result.ok === false && errorCodes.codeOf(result) === code &&
    result.errors.length === 1 && JSON.stringify(result).indexOf('STS-') < 0,
  what, JSON.stringify([errorCodes.codeOf(result), result]));
  log.debug('Leaving refused().');
}

function thrown(run) {
  log.debug('Entering thrown().');
  let out = '';
  try {
    out = 'answered ' + JSON.stringify(run());
  } catch (e) {
    log.debug('Caught in thrown(): ' + ((e && e.message) || e));
    out = 'thrown';
  }
  log.debug('Leaving thrown().');
  return out;
}

function levels(t) {
  log.debug('Entering levels().');
  t.log.info('=== 1. the level is the score\'s ===');
  const facts = make();
  [[2.9, 'LOW'], [3, 'MEDIUM'], [9.9, 'MEDIUM'], [10, 'HIGH']].forEach(
    function (row) {
      const got = say(facts, row[0], 'service',
        { level: 'LOW', highScore: 5000, at: 1 });
      t.check(got.level === row[1] && facts.standing(AGENT).level === row[1],
        '1. ' + row[0] + ' is ' + row[1], JSON.stringify(got));
    });
  const strict = make(null, { settings: { 'risk.highScorePercent': 400 } });
  t.equal(say(strict, 4).level, 'HIGH', '1. by the realm\'s own line');
  refused(t, facts.record({ subject: AGENT, level: 'LOW' }),
    'STS-AGENT-0151', '1. a level without a score');
  [-1, NaN, Infinity, 1000001, '10', null].forEach(function (score) {
    refused(t, say(facts, score), 'STS-AGENT-0151',
      '1. ' + JSON.stringify(score) + ' is no score');
  });
  refused(t, facts.record({ score: 1 }), 'STS-AGENT-0150', '1. nobody');
  log.debug('Leaving levels().');
}

function order(t) {
  log.debug('Entering order().');
  t.log.info('=== 2. which is the newest ===');
  const rows = stores();
  const first = say(make(rows, { now: () => 5000000 }), 1);
  // Another process, whose clock is behind.
  const late = make(rows, { now: () => 1000 });
  const second = say(late, 10);
  t.check(second.sequence > first.sequence &&
    late.newest(AGENT) === second.sequence &&
    late.standing(AGENT).level === 'HIGH',
  '2. a clock that is behind does not make the newer one older',
  JSON.stringify([first, second]));
  const third = say(make(rows, { now: () => 2000 }), 1);
  const restarted = make(rows, { now: () => 3000 });
  t.check(third.sequence > second.sequence &&
    restarted.standing(AGENT).assessmentId === third.assessmentId &&
    restarted.standing(AGENT).level === 'LOW',
  '2. nor does a restart start it again', JSON.stringify(third));
  // Two that were written at once, neither having seen the other.
  const tie = stores();
  const row = { agent: AGENT, source: 'service', signals: [], reason: '',
    by: '', sessionId: '', settles: false, sequence: 7, at: 7 };
  tie.store.put('a', Object.assign({ id: 'a', score: 10 }, row));
  tie.store.put('b', Object.assign({ id: 'b', score: 1 }, row));
  t.equal(make(tie).standing(AGENT).level, 'HIGH',
    '2. of two at the same instant the higher counts');
  ['urn:uuid:' + AGENT, 'cn=' + AGENT + ',ou=agents,dc=example,dc=net',
    AGENT.toUpperCase()].forEach(function (name) {
    t.equal(restarted.standing(name).assessmentId, third.assessmentId,
      '2. ' + name.slice(0, 12) + '... is the same agent');
  });
  t.equal(thrown(() => restarted.standing('')), 'thrown',
    '2. and no name is nobody');
  log.debug('Leaving order().');
}

function sources(t) {
  log.debug('Entering sources().');
  t.log.info('=== 3. what counts ===');
  const facts = make();
  const signal = say(facts, 10, 'federation:partner');
  say(facts, 1, 'service');
  let now = facts.standing(AGENT);
  t.check(now.level === 'HIGH' && now.assessmentId === signal.assessmentId &&
    now.sources.length === 2,
  '3. a low score of one source does not hide a high one of another',
  JSON.stringify(now));
  const settled = say(facts, 1, 'administrator', { settles: true });
  now = facts.standing(AGENT);
  t.check(now.level === 'LOW' && now.assessmentId === settled.assessmentId &&
    now.sources.join() === 'administrator',
  '3. an administrator\'s takes the place of both', JSON.stringify(now));
  say(facts, 3, 'service');
  t.equal(facts.standing(AGENT).level, 'MEDIUM',
    '3. and what is seen after it counts again');
  t.equal(facts.history(AGENT).filter((one) => one.counts).length, 2,
    '3. the list says which count');
  log.debug('Leaving sources().');
}

function unassessed(t) {
  log.debug('Entering unassessed().');
  t.log.info('=== 4. nobody assessed it ===');
  const at = function (setting, entry, own) {
    return make(null, { settings: { 'agents.unassessedRisk': setting },
      entry: entry }).standing(AGENT, own);
  };
  [['LOW', 'LOW'], ['MEDIUM', 'MEDIUM'], ['HIGH', 'HIGH'],
    ['refuse', 'REFUSE'], ['', 'REFUSE'], ['minor', 'REFUSE']].forEach(
    function (row) {
      const got = at(row[0]);
      t.check(got.level === row[1] && got.unassessed === true &&
        got.assessmentId === '' && got.sequence === null,
      '4. ' + JSON.stringify(row[0]) + ' gives ' + row[1],
      JSON.stringify(got));
    });
  t.equal(at('refuse', { unassessedRisk: 'MEDIUM' }).level, 'MEDIUM',
    '4. the agent\'s own takes the place of the realm\'s');
  t.equal(at('LOW', undefined, 'refuse').level, 'REFUSE',
    '4. and is read from the question where that has it');
  const facts = make(null, { settings: { 'agents.unassessedRisk': 'refuse' } });
  say(facts, 1);
  t.equal(facts.standing(AGENT).level, 'LOW',
    '4. one that was assessed has the level of its score');
  log.debug('Leaving unassessed().');
}

function named(t) {
  log.debug('Entering named().');
  t.log.info('=== 5. what has to be named ===');
  const facts = make();
  say(facts, 10);
  const ask = function (over) {
    return facts.evaluate(Object.assign({ subject: AGENT,
      relationshipId: 'r', sessionId: 's' }, over));
  };
  refused(t, ask({ subject: '' }), 'STS-AGENT-0150', '5. nobody');
  ['', '  ', undefined].forEach(function (gone) {
    refused(t, ask({ relationshipId: gone }), 'STS-AGENT-0152',
      '5. no delegation: ' + JSON.stringify(gone));
    refused(t, ask({ sessionId: gone }), 'STS-AGENT-0153',
      '5. no session: ' + JSON.stringify(gone));
  });
  const before = Date.now();
  const got = ask({ now: 1, bound: 1, at: 1, level: 'LOW', score: 0 });
  t.check(got.ok && got.level === 'HIGH' && got.now >= before &&
    got.compromised === false && !!got.assessmentId,
  '5. the caller\'s time, bound and level are not read',
  JSON.stringify(got));
  log.debug('Leaving named().');
}

function unreadable(t) {
  log.debug('Entering unreadable().');
  t.log.info('=== 6. records that cannot be read ===');
  const down = function () {
    throw new Error('the rows are away');
  };
  const question = { subject: AGENT, relationshipId: 'r', sessionId: 's' };
  const broken = function (name) {
    const rows = stores();
    rows[name] = Object.assign(Object.create(rows[name]), { get: down,
      keys: down, put: down });
    // The settings do not help: this is not an agent nobody assessed.
    return make(rows, { entry: { unassessedRisk: 'LOW' } });
  };
  ['store', 'marks'].forEach(function (name) {
    t.equal(thrown(() => broken(name).evaluate(question)), 'thrown',
      '6. ' + name + ': a question has no answer');
    t.equal(thrown(() => broken(name).standing(AGENT, 'LOW')), 'thrown',
      '6. ' + name + ': nor has how it stands');
  });
  t.equal(thrown(() => broken('marks').compromised(AGENT)), 'thrown',
    '6. marks that are away are not "not marked"');
  // What the register answers for an entry it cannot read.
  const blank = stores();
  const none = make(blank, { entry: null });
  t.equal(thrown(() => none.compromised(AGENT)), 'thrown',
    '6. nor is an entry that cannot be read');
  t.equal(thrown(() => none.standing(AGENT)), 'thrown',
    '6. nor does it say what the agent counts as');
  t.equal(thrown(() => none.compromised('')), 'thrown',
    '6. and nobody is not an unmarked agent');
  t.check(none.compromise({ subject: AGENT }).ok === true &&
    make(blank).compromised(AGENT), '6. though it can still be marked');
  refused(t, say(broken('store'), 1), 'STS-AGENT-0533',
    '6. an assessment that cannot be stored');
  refused(t, broken('marks').compromise({ subject: AGENT }),
    'STS-AGENT-0154', '6. a mark that cannot be stored');
  const rows = stores();
  rows.store.put('x', { id: 'x', agent: AGENT, source: 'service',
    signals: [], reason: '', by: '', sessionId: '', settles: false,
    sequence: 1, at: 1 });
  t.equal(thrown(() => make(rows).standing(AGENT)), 'thrown',
    '6. a row without a score is not LOW');
  log.debug('Leaving unreadable().');
}

function marks(t) {
  log.debug('Entering marks().');
  t.log.info('=== 7. the compromise mark ===');
  const rows = stores();
  const told = [];
  const one = make(rows, { told: told });
  const two = make(rows);
  t.equal(two.compromised(AGENT), false, '7. an agent starts unmarked');
  t.check(one.compromise({ subject: 'urn:uuid:' + AGENT }).marked === true &&
    two.compromised(AGENT) && two.standing(AGENT).compromised,
  '7. another process sees it');
  t.equal(one.compromise({ subject: AGENT }).marked, false,
    '7. it is put on once');
  t.equal(two.compromised('99999999-2222-4333-8444-555555555555'), false,
    '7. and on that agent');
  say(two, 0, 'administrator', { settles: true });
  t.equal(two.compromised(AGENT), true, '7. a low score does not take it off');
  t.equal(two.clearCompromise({ subject: AGENT }).ok, true, '7. an act does');
  t.equal(one.compromised(AGENT), false, '7. and every process sees that');
  refused(t, one.clearCompromise({ subject: AGENT }), 'STS-AGENT-0535',
    '7. there is none to take off');
  refused(t, one.compromise({}), 'STS-AGENT-0150', '7. nobody');
  t.equal(told.length, 1, '7. what follows was asked for once');

  // A start that finds the directory and no shared record.
  const entry = {};
  const before = make(null, { entry: entry });
  before.compromise({ subject: AGENT });
  const after = make(null, { entry: entry });
  t.check(after.compromised(AGENT) && after.standing(AGENT).compromised &&
    after.standing(AGENT, '', true).compromised,
  '7. a restart that lost the shared records leaves it marked');
  t.equal(after.clearCompromise({ subject: AGENT }).ok, true,
    '7. and there is still a way to take it off');
  t.equal([after, make(null, { entry: entry })].some((one) =>
    one.compromised(AGENT)), false, '7. which the next restart leaves off');
  // The entry of a node that lost a race does not speak for the record.
  before.deps.marks.put(AGENT, Object.assign({},
    before.deps.marks.get(AGENT)));
  t.equal(before.standing(AGENT, '', false).compromised, true,
    '7. the shared record decides while there is one');
  const away = make(null, { entry: { away: true } });
  refused(t, away.compromise({ subject: AGENT }), 'STS-AGENT-0154',
    '7. an entry that cannot be stored is said');
  t.equal(away.compromised(AGENT), true, '7. and the agent is marked');
  refused(t, away.clearCompromise({ subject: AGENT }), 'STS-AGENT-0154',
    '7. a mark that cannot come off the entry');
  t.equal(away.compromised(AGENT), true, '7. stays on');
  log.debug('Leaving marks().');
}

// What another service reports raises a level and never lowers one.
function partners(t) {
  log.debug('Entering partners().');
  t.log.info('=== 7b. a partner\'s word ===');
  const PARTNER = 'federation:partner';
  const told = [];
  const facts = make(null, { told: told });
  const says = (level, source, one) => (one || facts).reported({
    subject: AGENT, level: level, source: source || PARTNER });
  const level = (one) => (one || facts).standing(AGENT).level;
  say(facts, 1);
  t.check(says('MEDIUM').changed === true && level() === 'MEDIUM',
    '7b. MEDIUM raises a LOW agent');
  t.check(says('high').changed === true && level() === 'HIGH',
    '7b. and HIGH raises it further');
  t.equal(told.filter((one) => one[2] !== one[3]).map((one) => one[3]).join(),
    'MEDIUM,HIGH', '7b. each change of the level is told');
  const rows = facts.history(AGENT).length;
  t.check(says('LOW').changed === false && says('MEDIUM').changed === false &&
    says('HIGH').changed === false && level() === 'HIGH' &&
    facts.history(AGENT).length === rows,
  '7b. its later LOW or MEDIUM changes nothing, and is not kept');
  // Two of its events at once: the lower one has the later sequence.
  facts.deps.store.put('late', { id: 'late', agent: AGENT, source: PARTNER,
    signals: [], reason: '', by: '', sessionId: '', settles: false,
    reported: true, score: 3, at: 1,
    sequence: facts.newest(AGENT) + 1 });
  t.equal(level(), 'HIGH', '7b. nor when both arrive at once');
  say(facts, 0, 'administrator', { settles: true });
  t.equal(level(), 'LOW', '7b. an administrator settles it');
  t.check(says('MEDIUM').changed === true && level() === 'MEDIUM',
    '7b. and what it reports after that counts');
  ['MEDIUM', 'HIGH', 'refuse'].forEach(function (setting) {
    const nobody = make(null, { settings: { 'agents.unassessedRisk':
      setting } });
    says('LOW', PARTNER, nobody);
    says('MEDIUM', PARTNER, nobody);
    t.equal(level(nobody), setting.toUpperCase(),
      '7b. it makes no agent assessed: ' + setting + ' stands');
  });
  const low = make();
  says('HIGH', PARTNER, low);
  t.equal(level(low), 'HIGH', '7b. where it is worse, it counts');
  refused(t, says('SEVERE'), 'STS-AGENT-0534', '7b. a word that is no level');
  log.debug('Leaving partners().');
}

function followed(t) {
  log.debug('Entering followed().');
  t.log.info('=== 8. what follows ===');
  const told = [];
  const facts = make(null, { told: told });
  const got = say(facts, 10);
  t.equal(JSON.stringify(told), JSON.stringify(
    [['assessed', AGENT, 'LOW', 'HIGH', got.assessmentId]]),
  '8. the assessment, how the agent stood and how it stands');
  say(facts, NaN);
  t.equal(told.length, 1, '8. a refused one leads to nothing');
  log.debug('Leaving followed().');
}

function cost(t) {
  log.debug('Entering cost().');
  t.log.info('=== 9. what a question reads ===');
  const rows = stores();
  const facts = make(rows);
  for (let i = 0; i < 50; i += 1) {
    facts.record({ subject: 'agent-' + i, score: 1, source: 'service' });
  }
  const asked = [];
  const counted = {};
  ['store', 'marks'].forEach(function (name) {
    counted[name] = Object.create(rows[name]);
    ['keys', 'all', 'get'].forEach(function (one) {
      counted[name][one] = function (key) {
        asked.push(name + '.' + one + ' ' + (one === 'get' && name === 'store'
          ? '' : key));
        return rows[name][one](key);
      };
    });
  });
  make(counted).evaluate({ subject: 'agent-7', relationshipId: 'r',
                           sessionId: 's' });
  t.equal(asked.join(), 'store.keys agent:agent-7,store.get ,' +
    'marks.get agent-7', '9. its own assessment and its own mark');
  log.debug('Leaving cost().');
}

function run(t) {
  log.debug('Entering run().');
  levels(t);
  order(t);
  sources(t);
  unassessed(t);
  named(t);
  unreadable(t);
  marks(t);
  partners(t);
  followed(t);
  cost(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_risk',
  describe: 'what is known of an agent\'s risk (#3028): the level of a ' +
    'score, the newest by a stored sequence, what counts, an agent nobody ' +
    'assessed, records that cannot be read, and the compromise mark',
  run: run
};
