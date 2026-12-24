// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_risk_events.js
//
// ===========================================================================
// WHAT THIS SERVICE SEES OF AN AGENT, SCORED (#3028, section 15): the real
// `risk/agent_events.ts`, over the real register of refusals, the real
// factors and rows of its own. The address and the lists are the test's.
//
//   1. nothing seen is no assessment
//   2. refused credentials raise it to MEDIUM and no further, whatever
//      address they came from: whoever they came from is not the agent
//   3. the address an agent itself opens a session from counts
//   4. a lower score waits an hour
//   5. refusals of an agent are no evidence about people
//   6. the realm can switch it off, and a fault reaches nobody
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({ name: 'agent_risk_events',
  level: process.env.LOG_LEVEL || 'info' });

const HOUR_MS = 3600000;
const ADDRESS = '203.0.113.9';
const PREFIX = '203.0.113.0/24';

function world(over) {
  log.debug('Entering world().');
  const o = over || {};
  const Facts = require('../risk/agent_facts').constructor;
  const Events = require('../risk/agent_events').constructor;
  const clock = { ahead: 0 };
  const now = () => Date.now() + clock.ahead;
  const quiet = function () {
    log.debug('Entering quiet(). Nothing follows.');
  };
  const facts = new Facts(Object.assign({ now: now,
    agents: () => ({ one: () => ({}), noteCompromised: () => true }),
    metrics: () => ({ record: quiet }),
    response: () => ({ assessed: quiet, marked: quiet }) },
  Facts.localStores()));
  const lists = { rows: [] };
  const real = Events.defaultDeps();
  const events = new Events(Object.assign({}, real, { now: now,
    facts: () => facts, address: () => ADDRESS,
    datasets: () => ({ lookup: async () => ({ prefix: PREFIX,
      lists: lists.rows }) }),
    setting: (key) => (o.off && key === 'risk.assessSignIns' ? false
      : real.setting(key)) }, o.deps));
  const out = { events: events, facts: facts, clock: clock, lists: lists,
                agent: nodeCrypto.randomUUID() };
  log.debug('Leaving world().');
  return out;
}

async function refusals(w, count) {
  log.debug('Entering refusals().');
  for (let i = 0; i < count; i += 1) {
    await w.events.answered(w.agent, HttpStatus.UNAUTHORIZED,
                            'STS-HTTP-0002');
  }
  log.debug('Leaving refusals().');
}

async function seen(t) {
  log.debug('Entering seen().');
  const w = world();
  await w.events.opened(w.agent, 'session-1');
  await w.events.answered(w.agent, HttpStatus.OK);
  await refusals(w, 4);
  t.equal(w.facts.standing(w.agent).unassessed, true,
    '1. a session and four refusals say nothing');
  w.lists.rows = [{ category: 'operator-deny', dataset: 'd' }];
  await refusals(w, 1);
  let now = w.facts.standing(w.agent);
  t.check(now.level === 'MEDIUM' && now.sources.join() === 'service' &&
    now.signals.join() === 'account-failures',
  '2. the fifth in an hour is MEDIUM, and its address is not counted',
  JSON.stringify(now));
  await refusals(w, 30);
  t.check(w.facts.standing(w.agent).level === 'MEDIUM' &&
    w.facts.history(w.agent).length === 1,
  '2. thirty more are neither HIGH nor thirty more rows');
  await w.events.opened(w.agent, 'session-2');
  now = w.facts.standing(w.agent);
  t.check(now.level === 'HIGH' &&
    now.signals.indexOf('operator-deny') >= 0 &&
    w.facts.history(w.agent)[0].sessionId === 'session-2',
  '3. a session the agent opened from an address the realm denies is HIGH',
  JSON.stringify(now));
  w.lists.rows = [];
  await w.events.answered(w.agent, HttpStatus.OK);
  t.equal(w.facts.standing(w.agent).level, 'HIGH',
    '4. a quiet request at once takes nothing back');
  w.clock.ahead = 2 * HOUR_MS;
  await w.events.answered(w.agent, HttpStatus.OK);
  t.equal(w.facts.standing(w.agent).level, 'LOW', '4. one two hours on does');
  log.debug('Leaving seen().');
}

async function people(t) {
  log.debug('Entering people().');
  const failures = require('../risk/risk_failures');
  const engine = require('../risk/risk_engine');
  t.check(engine.NOT_PASSWORD_DOORS.indexOf(failures.AGENT_DOOR) >= 0,
    '5. the signals about people leave the door out');
  const w = world();
  await refusals(w, 1);
  const store = require('../risk/risk_store');
  const count = async (about) => (await store.listFailures(
    require('../common/realms').currentId(), Object.assign({ since: 0,
      subject: 'urn:uuid:' + w.agent }, about), failures.sealing())).total;
  t.equal(await count({}), 1, '5. the refusal is kept');
  t.equal(await count({ excludeDoor: engine.NOT_PASSWORD_DOORS }), 0,
    '5. and is not found among refused passwords');
  log.debug('Leaving people().');
}

async function faults(t) {
  log.debug('Entering faults().');
  const off = world({ off: true });
  await refusals(off, 9);
  t.equal(off.facts.standing(off.agent).unassessed, true,
    '6. switched off, nothing is scored');
  const broken = world({ deps: { engine: function () {
    throw new Error('the engine is away');
  } } });
  let got = 'rejected';
  try {
    got = await broken.events.opened(broken.agent, 's');
  } catch (e) {
    log.debug('Caught in faults(): ' + ((e && e.message) || e));
  }
  t.equal(got, null, '6. a fault rejects nothing');
  t.equal(await broken.events.answered('', HttpStatus.UNAUTHORIZED), null,
    '6. a client that is no agent\'s is not looked at');
  log.debug('Leaving faults().');
}

// Every change of a level is told, whoever scored it, and nothing else is.
function told(t) {
  log.debug('Entering told().');
  const Response = require('../risk/agent_risk_response').constructor;
  const Facts = require('../risk/agent_facts').constructor;
  const sent = [];
  const quiet = function () {
    log.debug('Entering quiet(). Nothing follows.');
  };
  const response = new Response(Object.assign(Response.defaultDeps(), {
    audit: () => ({ audit: quiet }),
    sessions: () => ({ forAgent: () => ({ sessions: [] }) }),
    signals: () => ({ emit: (event) => sent.push(event) }) }));
  const facts = new Facts(Object.assign({ response: () => response,
    agents: () => ({ one: () => ({}) }),
    metrics: () => ({ record: quiet }) }, Facts.localStores()));
  const agent = nodeCrypto.randomUUID();
  [[1, 'service'], [1, 'service'], [3, 'service'], [10, 'service']].forEach(
    (row) => facts.record({ subject: agent, score: row[0], source: row[1] }));
  facts.reported({ subject: agent, level: 'HIGH', source: 'federation:p' });
  facts.record({ subject: agent, score: 0, source: 'administrator',
                 settles: true });
  t.equal(sent.map((one) => (one.previous || '-') + '>' + one.current)
    .join(), 'LOW>MEDIUM,MEDIUM>HIGH,HIGH>LOW',
  '7. each change of the level is told, once, and a first LOW is none');
  t.check(sent.every((one) => one.type === 'risk-level' &&
    one.subject === agent), '7. about that agent', JSON.stringify(sent));
  // An agent nobody assessed: its entry says what it counts as.
  const other = nodeCrypto.randomUUID();
  const entry = { unassessedRisk: '' };
  const stated = new Facts(Object.assign({ response: () => response,
    agents: () => ({ one: () => entry }),
    metrics: () => ({ record: quiet }) }, Facts.localStores()));
  const says = function (risk) {
    const was = entry.unassessedRisk;
    entry.unassessedRisk = risk;
    stated.restated(other, was);
  };
  const from = sent.length;
  ['LOW', 'HIGH', 'refuse', 'MEDIUM', ''].forEach(says);
  t.equal(sent.slice(from).map((one) => one.previous + '>' + one.current)
    .join(), 'LOW>HIGH,HIGH>MEDIUM,MEDIUM>LOW',
  '7. and so is one of what an agent nobody assessed counts as');
  entry.unassessedRisk = 'refuse';
  stated.record({ subject: other, score: 1, source: 'service' });
  says('HIGH');
  t.equal(sent.slice(from + 3).map((one) => one.previous + '>' + one.current)
    .join(), 'HIGH>LOW', '7. a first score from there is told with where it ' +
    'was, and after it the entry changes no level');
  log.debug('Leaving told().');
}

async function run(t) {
  log.debug('Entering run().');
  require('../common/app');
  await seen(t);
  await people(t);
  await faults(t);
  told(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_risk_events',
  describe: 'refused credentials and opened sessions of an agent are ' +
    'scored by the realm\'s factors, and refusals alone are never HIGH ' +
    '(#3028)',
  run: run
};
