// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_facts_retention.js
//
// ===========================================================================
// AGENT FACT RETENTION (#3028, section 15).
//
// A fresh instance, not the module singleton. 128 facts at score 1
// are LOW. The 129th, score 10, is HIGH even when the body says LOW,
// and it is newest. Subject B, recorded once before that fact, stays
// LOW at its own sequence. Realm 'other' is not the default realm. A
// bound of 1 does not shrink the list below 128. A missing score
// (STS-AGENT-0151) and a missing subject (STS-AGENT-0150) do not
// evict. evaluate without a relationship or a session is refused and
// does not read the caller's now. A second instance with its own
// store does not see these facts. Compromise is not part of
// retention, and this file does not mark one.
// ===========================================================================

delete process.env.CONFIG_FILE;

const agentFacts = require('../risk/agent_facts');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_facts_retention',
  level: process.env.LOG_LEVEL || 'info'
});

const SUBJECT_A = 'subject-a';
const SUBJECT_B = 'subject-b';
const REL = 'rel-retention';
const SESSION = 'ses-retention';
const CALLER_NOW = -1;

const NO_SUBJECT = 'Name the subject.';
const NO_LEVEL = 'A caller cannot supply a risk level. It is derived ' +
  'from the score.';
const NO_RELATIONSHIP = 'Name the delegation relationship.';
const NO_SESSION = 'Name the execution session.';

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

function detail(value) {
  log.debug('Entering detail().');
  const text = JSON.stringify(value);
  log.debug('Leaving detail().');
  return text;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, detail(result));
  log.debug('Leaving expect().');
}

function fresh(options) {
  log.debug('Entering fresh().');
  const made = new agentFacts.constructor(options || {});
  log.debug('Leaving fresh().');
  return made;
}

function copyFields(base) {
  log.debug('Entering copyFields().');
  const body = {};
  const source = base || {};
  const keys = Object.keys(source);
  let i = 0;
  while (i < keys.length) {
    body[keys[i]] = source[keys[i]];
    i += 1;
  }
  log.debug('Leaving copyFields().');
  return body;
}

function trapNow(base, flag) {
  log.debug('Entering trapNow().');
  const body = copyFields(base);
  Object.defineProperty(body, 'now', {
    enumerable: true,
    configurable: true,
    get: function () {
      flag.read = true;
      return CALLER_NOW;
    }
  });
  log.debug('Leaving trapNow().');
  return body;
}

function readNow(facts, body) {
  log.debug('Entering readNow().');
  const flag = { read: false };
  const result = facts.evaluate(trapNow(body, flag));
  const out = { result: result, read: flag.read };
  log.debug('Leaving readNow().');
  return out;
}

function hasSequence(list, sequence) {
  log.debug('Entering hasSequence().');
  let found = false;
  const rows = Array.isArray(list) ? list : [];
  let i = 0;
  while (i < rows.length) {
    const fact = rows[i];
    if (fact && fact.sequence === sequence) {
      found = true;
    }
    i += 1;
  }
  log.debug('Leaving hasSequence().');
  return found;
}

function holding(store, sequence) {
  log.debug('Entering holding().');
  const facts = store && store.facts;
  let found = null;
  if (facts && typeof facts === 'object' && !Array.isArray(facts)) {
    const keys = Object.keys(facts);
    let i = 0;
    while (i < keys.length) {
      const list = facts[keys[i]];
      if (hasSequence(list, sequence)) {
        found = list;
      }
      i += 1;
    }
  }
  log.debug('Leaving holding().');
  return found;
}

function rememberOldest(state) {
  log.debug('Entering rememberOldest().');
  const highSeq = state.high && state.high.sequence;
  const kept = holding(state.store, highSeq);
  if (kept && kept.length > 0 &&
      typeof kept[0].sequence === 'number') {
    state.oldest = kept[0].sequence;
  } else {
    state.oldest = null;
  }
  log.debug('Leaving rememberOldest().');
}

function holdDetail(state) {
  log.debug('Entering holdDetail().');
  const highSeq = state.high && state.high.sequence;
  const kept = holding(state.store, highSeq);
  const text = detail({
    length: kept ? kept.length : null,
    oldest: state.oldest,
    newest: state.facts.newest(SUBJECT_A),
    b: state.facts.newest(SUBJECT_B),
    high: highSeq
  });
  log.debug('Leaving holdDetail().');
  return text;
}

function stillHeld(state) {
  log.debug('Entering stillHeld().');
  const highSeq = state.high && state.high.sequence;
  const kept = holding(state.store, highSeq);
  const bList = holding(state.store, state.bSeq);
  const seen = state.facts.evaluate({
    subject: SUBJECT_A,
    relationshipId: REL,
    sessionId: SESSION,
    realm: ''
  });
  const held = kept !== null && kept.length === 128 &&
    hasSequence(kept, highSeq) &&
    !hasSequence(kept, state.firstSeq) &&
    kept[0] && kept[0].sequence === state.oldest &&
    bList !== null && bList.length === 1 &&
    hasSequence(bList, state.bSeq) &&
    state.facts.newest(SUBJECT_A) === highSeq &&
    state.facts.newest(SUBJECT_B) === state.bSeq &&
    seen.ok === true && seen.level === 'HIGH' &&
    seen.sequence === highSeq && clean(seen);
  log.debug('Leaving stillHeld().');
  return held;
}

function derivedHigh(t, state) {
  log.debug('Entering derivedHigh().');
  t.log.info('=== 1. the 129th fact is HIGH and newest ===');
  const recordedB = state.facts.record({
    subject: SUBJECT_B,
    score: 1,
    realm: '',
    bound: 1
  });
  state.bSeq = recordedB.sequence;
  let lows = 0;
  let lowDetail = '';
  let i = 0;
  while (i < 128) {
    const recorded = state.facts.record({
      subject: SUBJECT_A,
      score: 1,
      realm: '',
      bound: 1
    });
    if (state.firstSeq === null &&
        typeof recorded.sequence === 'number') {
      state.firstSeq = recorded.sequence;
    }
    if (recorded && recorded.ok === true &&
        recorded.level === 'LOW' && clean(recorded)) {
      lows += 1;
    } else {
      lowDetail = detail(recorded);
    }
    i += 1;
  }
  state.beforeB = state.facts.evaluate({
    subject: SUBJECT_B,
    relationshipId: REL,
    sessionId: SESSION,
    realm: ''
  });
  const high = state.facts.record({
    subject: SUBJECT_A,
    score: 10,
    realm: '',
    bound: 1,
    level: 'LOW'
  });
  state.high = high;
  const flag = { read: false };
  const seen = state.facts.evaluate(trapNow({
    subject: SUBJECT_A,
    relationshipId: REL,
    sessionId: SESSION,
    realm: ''
  }, flag));
  t.check(recordedB.ok === true && recordedB.level === 'LOW' &&
    lows === 128 && lowDetail === '' &&
    high.ok === true && high.level === 'HIGH' &&
    high.score === 10 && clean(high) &&
    seen.ok === true && seen.level === 'HIGH' &&
    seen.sequence === high.sequence && clean(seen) &&
    state.facts.newest(SUBJECT_A) === high.sequence &&
    state.facts.newest(SUBJECT_A, '') === high.sequence &&
    flag.read === false && seen.now !== CALLER_NOW &&
    typeof seen.now === 'number',
    '1. the 129th is HIGH and newest; a caller level is ignored',
    detail({
      b: recordedB,
      high: high,
      seen: seen,
      lows: lows,
      lowDetail: lowDetail,
      read: flag.read
    }));
  log.debug('Leaving derivedHigh().');
}

function otherSubject(t, state) {
  log.debug('Entering otherSubject().');
  t.log.info('=== 2. another subject and another realm stay ===');
  const beforeSeq = state.beforeB && state.beforeB.sequence;
  const beforeLevel = state.beforeB && state.beforeB.level;
  const seen = state.facts.evaluate({
    subject: SUBJECT_B,
    relationshipId: REL,
    sessionId: SESSION,
    realm: ''
  });
  const home = state.facts.evaluate({
    subject: SUBJECT_A,
    relationshipId: REL,
    sessionId: SESSION,
    realm: ''
  });
  const away = state.facts.evaluate({
    subject: SUBJECT_A,
    relationshipId: REL,
    sessionId: SESSION,
    realm: 'other'
  });
  const homeNewest = state.facts.newest(SUBJECT_A, '');
  const awayNewest = state.facts.newest(SUBJECT_A, 'other');
  t.check(beforeLevel === 'LOW' && beforeSeq === state.bSeq &&
    seen.ok === true && seen.level === 'LOW' &&
    seen.sequence === beforeSeq &&
    state.facts.newest(SUBJECT_B) === beforeSeq &&
    state.facts.newest(SUBJECT_B, '') === beforeSeq &&
    clean(seen) &&
    home.ok === true && home.level === 'HIGH' &&
    home.sequence === state.high.sequence &&
    away.ok === true && away.level === 'LOW' &&
    away.sequence === null && awayNewest === null &&
    awayNewest !== homeNewest && clean(home) && clean(away),
    '2. B stays LOW, and realm other is not the default realm',
    detail({
      seen: seen,
      beforeSeq: beforeSeq,
      home: home,
      away: away,
      homeNewest: homeNewest,
      awayNewest: awayNewest
    }));
  log.debug('Leaving otherSubject().');
}

function capLength(t, state) {
  log.debug('Entering capLength().');
  t.log.info('=== 3. a bound of 1 does not lower the cap ===');
  // The instance does not publish the list. The store passed to this
  // fresh instance does, and that is the retention record.
  const highSeq = state.high && state.high.sequence;
  const kept = holding(state.store, highSeq);
  const bList = holding(state.store, state.bSeq);
  const newest = state.facts.newest(SUBJECT_A);
  const seen = state.facts.evaluate({
    subject: SUBJECT_A,
    relationshipId: REL,
    sessionId: SESSION,
    realm: ''
  });
  const lengthOk = kept !== null && kept.length === 128 &&
    !hasSequence(kept, state.firstSeq);
  const behaviorOk = newest === highSeq &&
    newest !== state.firstSeq &&
    seen.ok === true && seen.level === 'HIGH' &&
    seen.sequence === highSeq;
  t.check(lengthOk && behaviorOk &&
    bList !== null && bList.length === 1 && bList !== kept,
    '3. 129 facts leave 128; the oldest sequence is not newest',
    detail({
      length: kept ? kept.length : null,
      oldest: state.firstSeq,
      newest: newest,
      seen: seen.sequence,
      bLength: bList ? bList.length : null
    }));
  log.debug('Leaving capLength().');
}

function refused(t, state) {
  log.debug('Entering refused().');
  t.log.info('=== 4. a refusal does not evict ===');
  rememberOldest(state);
  const missingScore = state.facts.record({
    subject: SUBJECT_A,
    realm: '',
    level: 'HIGH',
    bound: 1
  });
  expect(t, missingScore, 'STS-AGENT-0151', NO_LEVEL,
    '4a. a missing score is refused');
  t.check(stillHeld(state),
    '4a. a missing score does not evict', holdDetail(state));
  const missingSubject = state.facts.record({
    score: 10,
    realm: '',
    level: 'LOW',
    bound: 1
  });
  expect(t, missingSubject, 'STS-AGENT-0150', NO_SUBJECT,
    '4b. a missing subject is refused');
  t.check(stillHeld(state),
    '4b. a missing subject does not evict', holdDetail(state));
  const noRel = readNow(state.facts, {
    subject: SUBJECT_A,
    sessionId: SESSION,
    realm: ''
  });
  expect(t, noRel.result, 'STS-AGENT-0152', NO_RELATIONSHIP,
    '4c. evaluate without a relationship is refused');
  t.check(noRel.read === false && noRel.result.now !== CALLER_NOW,
    '4c. that refusal does not read the caller now',
    detail({ read: noRel.read, result: noRel.result }));
  t.check(stillHeld(state),
    '4c. that refusal does not evict', holdDetail(state));
  const noSes = readNow(state.facts, {
    subject: SUBJECT_A,
    relationshipId: REL,
    realm: ''
  });
  expect(t, noSes.result, 'STS-AGENT-0153', NO_SESSION,
    '4d. evaluate without a session is refused');
  t.check(noSes.read === false && noSes.result.now !== CALLER_NOW,
    '4d. that refusal does not read the caller now',
    detail({ read: noSes.read, result: noSes.result }));
  t.check(stillHeld(state),
    '4d. that refusal does not evict', holdDetail(state));
  log.debug('Leaving refused().');
}

function secondStore(t, state) {
  log.debug('Entering secondStore().');
  t.log.info('=== 4e. a second store does not see A ===');
  const second = fresh({});
  const seen = second.evaluate({
    subject: SUBJECT_A,
    relationshipId: REL,
    sessionId: SESSION,
    realm: ''
  });
  const highSeq = state.high && state.high.sequence;
  const still = state.facts.newest(SUBJECT_A);
  t.check(seen.ok === true && seen.level === 'LOW' &&
    seen.sequence === null && clean(seen) &&
    second.newest(SUBJECT_A) === null &&
    second.newest(SUBJECT_A, '') === null &&
    still === highSeq,
    '4e. a second instance with its own store does not see A',
    detail({ seen: seen, still: still }));
  log.debug('Leaving secondStore().');
}

function run(t) {
  log.debug('Entering run().');
  const state = {
    store: {},
    facts: null,
    bSeq: null,
    firstSeq: null,
    high: null,
    beforeB: null,
    oldest: null
  };
  state.facts = fresh({ store: state.store });
  derivedHigh(t, state);
  otherSubject(t, state);
  capLength(t, state);
  refused(t, state);
  secondStore(t, state);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_facts_retention',
  describe: 'Agent fact retention (#3028 section 15): the 129th ' +
    'stays newest, another subject is kept, and bound 1 does not ' +
    'shrink the list below 128',
  run: run
};
