// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_risk.js
//
// ===========================================================================
// AGENT RISK FACTS (#3028, section 15), in process.
//
// The module stores facts and derives a level. It decides nothing, and
// this file does not stub it. A caller cannot supply the level. The
// newest fact is the highest sequence, so a back-dated `at` does not
// reorder it. The 129th fact still moves newest. A missing session is
// refused. A compromise mark lives on the store, so a second instance
// given that object sees it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const agentFacts = require('../risk/agent_facts');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_risk',
  level: process.env.LOG_LEVEL || 'info' });

const NO_SUBJECT = 'Name the subject.';
const NO_LEVEL = 'A caller cannot supply a risk level. It is derived ' +
  'from the score.';
const NO_RELATIONSHIP = 'Name the delegation relationship.';
const NO_SESSION = 'Name the execution session.';
const NO_MARK = 'The compromise mark could not be stored.';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function make(options) {
  log.debug('Entering make().');
  const AgentFacts = agentFacts.constructor;
  const made = new AgentFacts(options || {});
  log.debug('Leaving make().');
  return made;
}

function run(t) {
  log.debug('Entering run().');
  callerLevel(t);
  sequenceOrder(t);
  cap(t);
  missingSession(t);
  compromiseSeen(t);
  log.debug('Leaving run().');
}

function callerLevel(t) {
  log.debug('Entering callerLevel().');
  t.log.info('=== 1. the level is derived ===');
  const viaModule = agentFacts.record({
    subject: 'module-subject', score: 10, realm: 'module-realm',
    level: 'LOW', highScore: 0
  });
  t.check(viaModule.ok === true && viaModule.level === 'HIGH' &&
    viaModule.score === 10 && clean(viaModule),
    '1a. the module is one instance and ignores a caller level',
    JSON.stringify(viaModule));
  const facts = make({});
  const under = facts.record({
    subject: 'line', score: 9, realm: 'r', level: 'HIGH', at: 1
  });
  t.check(under.ok === true && under.level === 'LOW',
    '1b. a score under the default line is LOW, whatever the caller ' +
    'named', JSON.stringify(under));
  const named = facts.record({
    subject: 'only-level', realm: 'r', level: 'HIGH'
  });
  expect(t, named, 'STS-AGENT-0151', NO_LEVEL,
    '1c. a level with no score is refused');
  expect(t, facts.record({ score: 10, realm: 'r', level: 'LOW' }),
    'STS-AGENT-0150', NO_SUBJECT,
    '1d. a missing subject is refused before the level');
  const strict = make({ highScore: 4 });
  const atLine = strict.record({
    subject: 'strict', score: 4, realm: 'r', level: 'LOW'
  });
  const below = strict.record({
    subject: 'strict-under', score: 3, realm: 'r', level: 'HIGH'
  });
  t.check(atLine.ok === true && atLine.level === 'HIGH' &&
    below.ok === true && below.level === 'LOW',
    '1e. the constructor line is the line, not a body field',
    JSON.stringify([atLine, below]));
  log.debug('Leaving callerLevel().');
}

function sequenceOrder(t) {
  log.debug('Entering sequenceOrder().');
  t.log.info('=== 2. sequence beats a back-dated at ===');
  const store = {};
  const one = make({ store: store });
  const two = make({ store: store });
  const subject = 'agent-order';
  const realm = 'realm-a';
  const first = one.record({
    subject: subject, score: 10, realm: realm,
    at: Date.now() + 86400000, level: 'LOW'
  });
  const second = two.record({
    subject: subject, score: 1, realm: realm, at: 1, level: 'HIGH'
  });
  t.check(first.ok === true && first.level === 'HIGH' &&
    second.ok === true && second.level === 'LOW' &&
    second.sequence > first.sequence &&
    one.newest(subject, realm) === second.sequence &&
    two.newest(subject, realm) === second.sequence,
    '2. a back-dated at does not become newest',
    JSON.stringify([first, second, one.newest(subject, realm)]));
  const before = Date.now();
  const evaluated = two.evaluate({
    subject: subject, relationshipId: 'rel-1', sessionId: 'ses-1',
    realm: realm, now: 1, level: 'HIGH', at: 1
  });
  t.check(evaluated.ok === true && evaluated.level === 'LOW' &&
    evaluated.sequence === second.sequence && evaluated.now !== 1 &&
    evaluated.now >= before && clean(evaluated),
    '2b. evaluate reads the newest fact and the server clock',
    JSON.stringify(evaluated));
  const other = one.evaluate({
    subject: subject, relationshipId: 'rel-1', sessionId: 'ses-1',
    realm: 'realm-b'
  });
  t.check(other.ok === true && other.level === 'LOW' &&
    other.sequence === null && one.newest(subject, 'realm-b') === null,
    '2c. another realm has no facts', JSON.stringify(other));
  expect(t, one.newest('', realm), 'STS-AGENT-0150', NO_SUBJECT,
    '2d. newest without a subject is refused');
  log.debug('Leaving sequenceOrder().');
}

function cap(t) {
  log.debug('Entering cap().');
  t.log.info('=== 3. the 129th fact still moves newest ===');
  const store = {};
  const facts = make({ store: store });
  const subject = 'agent-cap';
  const realm = 'realm-a';
  let previous = null;
  let i = 0;
  while (i < 128) {
    const recorded = facts.record({
      subject: subject, score: 1, realm: realm, at: 1, bound: 1,
      cap: 1
    });
    previous = recorded.sequence;
    i += 1;
  }
  const extra = facts.record({
    subject: subject, score: 10, realm: realm, at: 1, bound: 1,
    level: 'LOW'
  });
  const lists = store.facts || {};
  const keys = Object.keys(lists);
  const kept = keys.length === 1 ? lists[keys[0]] : [];
  const seen = facts.evaluate({
    subject: subject, relationshipId: 'rel-1', sessionId: 'ses-1',
    realm: realm, now: 0
  });
  t.check(extra.ok === true && extra.level === 'HIGH' &&
    extra.sequence > previous &&
    facts.newest(subject, realm) === extra.sequence &&
    kept.length === 128 && kept[0].sequence === 2 &&
    seen.ok === true && seen.level === 'HIGH' &&
    seen.sequence === extra.sequence && seen.now !== 0,
    '3. the 129th fact is kept, the oldest is evicted, and newest moves',
    JSON.stringify({ extra: extra, previous: previous,
      length: kept.length, first: kept[0] && kept[0].sequence,
      seen: seen }));
  log.debug('Leaving cap().');
}

function missingSession(t) {
  log.debug('Entering missingSession().');
  t.log.info('=== 4. a missing session is refused ===');
  const facts = make({});
  facts.record({ subject: 'agent-eval', score: 10, realm: 'realm-a' });
  expect(t, facts.evaluate({
    subject: 'agent-eval', relationshipId: 'rel-1', realm: 'realm-a'
  }), 'STS-AGENT-0153', NO_SESSION,
    '4. a missing session is refused');
  expect(t, facts.evaluate({
    subject: 'agent-eval', sessionId: 'ses-1', realm: 'realm-a'
  }), 'STS-AGENT-0152', NO_RELATIONSHIP,
    '4b. a missing relationship is refused, and before the session');
  expect(t, facts.evaluate({
    subject: 'agent-eval', relationshipId: '   ', sessionId: 'ses-1',
    realm: 'realm-a'
  }), 'STS-AGENT-0152', NO_RELATIONSHIP,
    '4c. a blank relationship is missing');
  expect(t, facts.evaluate({
    subject: 'agent-eval', relationshipId: 'rel-1', sessionId: '  ',
    realm: 'realm-a'
  }), 'STS-AGENT-0153', NO_SESSION,
    '4d. a blank session is missing');
  expect(t, facts.evaluate({
    relationshipId: 'rel-1', sessionId: 'ses-1', realm: 'realm-a'
  }), 'STS-AGENT-0150', NO_SUBJECT,
    '4e. a missing subject is refused before the relationship');
  log.debug('Leaving missingSession().');
}

function compromiseSeen(t) {
  log.debug('Entering compromiseSeen().');
  t.log.info('=== 5. a compromise mark crosses instances ===');
  const store = {};
  const one = make({ store: store });
  const two = make({ store: store });
  t.equal(two.compromised('agent-1', 'realm-a'), false,
    '5a. a subject starts unmarked');
  const marked = one.compromise({ subject: 'agent-1', realm: 'realm-a' });
  t.check(marked.ok === true && clean(marked) &&
    one.compromised('agent-1', 'realm-a') === true &&
    two.compromised('agent-1', 'realm-a') === true,
    '5b. the mark is visible to the second instance',
    JSON.stringify(marked));
  t.equal(two.compromised('agent-1', 'realm-b'), false,
    '5c. another realm does not see the mark');
  const three = make({});
  t.equal(three.compromised('agent-1', 'realm-a'), false,
    '5d. the default store is on the instance');
  expect(t, one.compromise({ realm: 'realm-a' }), 'STS-AGENT-0150',
    NO_SUBJECT, '5e. a compromise without a subject is refused');
  t.equal(one.compromised('', 'realm-a'), false,
    '5f. a missing subject is not marked');
  const blocked = {
    sequence: 0,
    facts: {},
    compromised: new Proxy({}, {
      set: function (_target, _key, _value) {
        throw new Error('the mark could not be written');
      }
    })
  };
  const fourth = make({ store: blocked });
  expect(t, fourth.compromise({ subject: 'agent-1', realm: 'realm-a' }),
    'STS-AGENT-0154', NO_MARK,
    '5g. a mark that cannot be stored is refused');
  t.equal(fourth.compromised('agent-1', 'realm-a'), false,
    '5h. a refused mark is not visible');
  const away = make({ store: { sequence: 0, facts: {},
    compromised: new Proxy({}, { get: function () {
      throw new Error('the marks are away');
    } }) } });
  let said = '';
  try {
    said = String(away.compromised('agent-1', 'realm-a'));
  } catch (e) {
    log.debug('Caught in compromiseSeen(): ' + ((e && e.message) || e));
    said = 'thrown';
  }
  t.equal(said, 'thrown', '5i. marks that cannot be read are not "none"');
  log.debug('Leaving compromiseSeen().');
}

module.exports = {
  name: 'agent_risk',
  describe: 'Agent risk facts (#3028 section 15): a derived level, a ' +
    'sequence that beats a back-dated at, a cap that still moves ' +
    'newest, a missing session refused, and a compromise mark a ' +
    'second instance can see',
  run: run
};
