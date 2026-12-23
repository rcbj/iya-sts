// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_correlation.js
//
// ===========================================================================
// AGENT CORRELATION (#3028, section 11), in process.
//
// One id returns the facts the caller supplied. A missing, blank or
// unknown id is refused without the code in the JSON. Tokens in a
// tool call are redacted and a name is not. Mutating the answer does
// not change the next retrieve. The cap drops the oldest. Two instances
// over one store see each other's rows, as two processes do. Events are
// kept once each, the newest thousand, each as a row of its own. Any session of a run answers its whole trail, and a signal
// is in the sessions it is about. A replacement drops a field that held a
// token. Authority is not a fact. The store source does not name the audit
// module.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const correlation = require('../common/agent_correlation');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_correlation',
  level: process.env.LOG_LEVEL || 'info'
});

const SENTENCE = 'Name the correlation.';
const CODE = 'STS-AGENT-0301';
const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturevalue';
const OPAQUE = 'inbound-human-token-value';
const DOTTED = 'aaaaaaaa.bbbbbbbb.cccccccc';
const HOST = 'payroll.example.com';
const URN = 'urn:uuid:11111111-2222-4333-8444-555555555551';
const BARE_UUID = '11111111-2222-4333-8444-555555555552';
const ID = 'corr-alice-correlation-id';
const URL = 'https://tool.example/call?access_token=short&scope=read';
const REDACTED_URL = 'https://tool.example/call?access_token=' +
  '[redacted]&scope=read';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function fresh(max, over) {
  log.debug('Entering fresh().');
  const deps = Object.assign({
    store: correlation.constructor.localStore() }, over || {});
  if (max) {
    deps.max = max;
  }
  const store = new correlation.constructor(deps);
  log.debug('Leaving fresh().');
  return store;
}

function refused(result) {
  log.debug('Entering refused().');
  const errors = result && result.errors;
  const text = JSON.stringify(result);
  const yes = codeOf(result) === CODE && result &&
    result.ok === false && errors && errors.length === 1 &&
    errors[0] === SENTENCE && text.indexOf(CODE) < 0;
  log.debug('Leaving refused().');
  return yes;
}

function owns(record, key) {
  log.debug('Entering owns().');
  const yes = !!record &&
    Object.prototype.hasOwnProperty.call(record, key);
  log.debug('Leaving owns().');
  return yes;
}

function sentence() {
  log.debug('Entering sentence().');
  const text = [
    'Bearer', OPAQUE, JWT, URL, DOTTED, 'alice', ID,
    'payroll.read', HOST, 'Access_Token=short',
    'The next call is stopped.'
  ].join(' ');
  log.debug('Leaving sentence().');
  return text;
}

function expectedSentence() {
  log.debug('Entering expectedSentence().');
  const text = [
    'Bearer', '[redacted]', '[redacted]', REDACTED_URL,
    '[redacted]', 'alice', ID, 'payroll.read', HOST,
    'Access_Token=short', 'The next call is stopped.'
  ].join(' ');
  log.debug('Leaving expectedSentence().');
  return text;
}

function supplied(t) {
  log.debug('Entering supplied().');
  const store = fresh();
  const chain = ['person-1', 'agent-1'];
  const approval = { id: 'approval-1' };
  const signals = { name: 'session-revoked' };
  const issuances = ['issue-1'];
  const input = {
    correlationId: '  corr-3028  ',
    person: 'alice',
    agent: 'agent-1',
    workload: 'workload-1',
    sponsor: 'sponsor-1',
    chain: chain,
    policyRevision: 'rev-3',
    approval: approval,
    issuances: issuances,
    toolCall: 'payroll.read',
    signals: signals,
    authority: true,
    token: OPAQUE
  };
  const ack = store.record(input);
  chain.push('mutated-input');
  approval.id = 'changed-input';
  signals.name = 'changed-input';
  issuances.push('mutated-input');
  input.person = 'eve';
  const got = store.retrieve('corr-3028');
  const record = got && got.record;
  const ackKeys = ack ? Object.keys(ack).sort() : [];
  t.check(ack && ack.ok === true && ack.id === 'corr-3028' &&
    ackKeys.length === 2 && ackKeys[0] === 'id' &&
    ackKeys[1] === 'ok' && ack.authority !== true &&
    ack.token === undefined && ack.scopes === undefined &&
    JSON.stringify(ack).indexOf(OPAQUE) < 0 &&
    got && got.ok === true && got.id === 'corr-3028' &&
    record && record.person === 'alice' &&
    record.agent === 'agent-1' &&
    record.workload === 'workload-1' &&
    record.sponsor === 'sponsor-1' &&
    JSON.stringify(record.chain) ===
      JSON.stringify(['person-1', 'agent-1']) &&
    record.policyRevision === 'rev-3' &&
    record.approval && record.approval.id === 'approval-1' &&
    JSON.stringify(record.issuances) ===
      JSON.stringify(['issue-1']) &&
    record.toolCall === 'payroll.read' &&
    record.signals && record.signals.name === 'session-revoked' &&
    owns(record, 'authority') === false &&
    owns(record, 'token') === false,
    '1. one id returns the supplied facts and not the caller object',
    JSON.stringify({ ack: ack, got: got }));
  const odd = 'odd !@#';
  const padded = store.record({
    correlationId: '  ' + odd + '  ',
    person: 'alice'
  });
  const direct = store.retrieve(odd);
  const spaced = store.retrieve('  ' + odd + '  ');
  t.check(padded && padded.ok === true && padded.id === odd &&
    direct && direct.ok === true && direct.id === odd &&
    direct.record && direct.record.person === 'alice' &&
    spaced && spaced.ok === true && spaced.id === odd,
    '1b. a trimmed id is returned unchanged, odd characters ' +
      'included',
    JSON.stringify({ padded: padded, direct: direct,
      spaced: spaced }));
  log.debug('Leaving supplied().');
}

function missing(t) {
  log.debug('Entering missing().');
  const store = fresh();
  const results = [
    store.record(undefined),
    store.record(null),
    store.record('corr'),
    store.record([]),
    store.record({}),
    store.record({ correlationId: '' }),
    store.record({ correlationId: '   ' }),
    store.record({ correlationId: '\n\t' }),
    store.record({ correlationId: 12 }),
    store.retrieve(undefined),
    store.retrieve(null),
    store.retrieve(''),
    store.retrieve('   '),
    store.retrieve('\t')
  ];
  let ok = results.length > 0;
  for (let i = 0; i < results.length; i += 1) {
    if (!refused(results[i])) {
      ok = false;
    }
  }
  t.check(ok,
    '2. a missing or blank id is refused without the code',
    JSON.stringify(results));
  log.debug('Leaving missing().');
}

function unknown(t) {
  log.debug('Entering unknown().');
  const store = fresh();
  const ack = store.record({
    correlationId: 'known',
    person: 'alice'
  });
  const got = store.retrieve('unknown');
  t.check(ack && ack.ok === true && refused(got),
    '3. an unknown id is the same refusal',
    JSON.stringify(got));
  log.debug('Leaving unknown().');
}

function redacted(t) {
  log.debug('Entering redacted().');
  const store = fresh();
  const call = sentence();
  const ack = store.record({
    correlationId: '  ' + ID + '  ',
    person: 'alice',
    agent: 'agent-1',
    workload: HOST,
    sponsor: 'sponsor-1',
    chain: [URN, BARE_UUID, HOST],
    policyRevision: 'rev-9',
    approval: { note: 'The next call is stopped.' },
    issuances: ['issue-1', 'saw ' + OPAQUE],
    toolCall: call,
    signals: {
      note: 'payroll.read',
      bearer: 'Bearer ' + OPAQUE,
      query: 'prefix access_token=ab'
    }
  });
  const got = store.retrieve(ID);
  const record = got && got.record;
  const text = JSON.stringify(got);
  const callOk = record && record.toolCall === expectedSentence();
  t.check(JWT.length >= 20 && OPAQUE.length >= 20 &&
    DOTTED.length >= 20 && HOST.length === 19 &&
    ID.length >= 20 &&
    ack && ack.ok === true && ack.id === ID &&
    JSON.stringify(ack).indexOf(OPAQUE) < 0 &&
    JSON.stringify(ack).indexOf(JWT) < 0 &&
    got && got.ok === true && got.id === ID &&
    record && record.person === 'alice' &&
    record.agent === 'agent-1' && record.workload === HOST &&
    record.sponsor === 'sponsor-1' &&
    record.chain && record.chain[0] === URN &&
    record.chain[1] === BARE_UUID && record.chain[2] === HOST &&
    record.policyRevision === 'rev-9' &&
    record.approval &&
    record.approval.note === 'The next call is stopped.' &&
    record.issuances && record.issuances[0] === 'issue-1' &&
    record.issuances[1] === 'saw [redacted]' &&
    callOk === true &&
    record.signals && record.signals.note === 'payroll.read' &&
    record.signals.bearer === 'Bearer [redacted]' &&
    record.signals.query === 'prefix access_token=[redacted]' &&
    text.indexOf(OPAQUE) < 0 && text.indexOf(JWT) < 0 &&
    text.indexOf(DOTTED) < 0 &&
    text.indexOf('access_token=short') < 0 &&
    text.indexOf('access_token=ab') < 0 &&
    text.indexOf('scope=read') >= 0 &&
    text.indexOf('payroll.read') >= 0,
    '4. a tool call redacts tokens and keeps the name and the id',
    JSON.stringify({ ack: ack, got: got, want: expectedSentence() }));
  log.debug('Leaving redacted().');
}

function mutated(t) {
  log.debug('Entering mutated().');
  const store = fresh();
  store.record({
    correlationId: 'corr-mut',
    person: 'alice',
    chain: ['one'],
    approval: { note: 'The next call is stopped.' },
    signals: { name: 'payroll.read' }
  });
  const first = store.retrieve('corr-mut');
  if (first && first.ok === true && first.record) {
    first.record.person = 'eve';
    first.id = 'nope';
    if (Array.isArray(first.record.chain)) {
      first.record.chain.push('two');
    }
    if (first.record.approval) {
      first.record.approval.note = 'changed';
    }
    if (first.record.signals) {
      first.record.signals.name = 'other';
    }
  }
  const second = store.retrieve('corr-mut');
  const record = second && second.record;
  t.check(second && second.ok === true && second.id === 'corr-mut' &&
    record && record.person === 'alice' &&
    JSON.stringify(record.chain) === JSON.stringify(['one']) &&
    record.approval &&
    record.approval.note === 'The next call is stopped.' &&
    record.signals && record.signals.name === 'payroll.read',
    '5. mutating the retrieved record does not change the next ' +
      'retrieve',
    JSON.stringify({ first: first, second: second }));
  log.debug('Leaving mutated().');
}

function capped(t) {
  log.debug('Entering capped().');
  const store = fresh(3);
  const first = store.record({ correlationId: 'a', person: 'a' });
  const second = store.record({ correlationId: 'b', person: 'b' });
  const third = store.record({ correlationId: 'c', person: 'c' });
  const again = store.record({ correlationId: 'b', person: 'b2' });
  const stillA = store.retrieve('a');
  const stillB = store.retrieve('b');
  const stillC = store.retrieve('c');
  const fourth = store.record({ correlationId: 'd', person: 'd' });
  const gone = store.retrieve('a');
  const keptB = store.retrieve('b');
  const keptC = store.retrieve('c');
  const keptD = store.retrieve('d');
  t.check(first && first.ok === true && second && second.ok === true &&
    third && third.ok === true && again && again.ok === true &&
    fourth && fourth.ok === true &&
    stillA && stillA.ok === true && stillA.record &&
    stillA.record.person === 'a' &&
    stillB && stillB.ok === true && stillB.record &&
    stillB.record.person === 'b2' &&
    stillC && stillC.ok === true && stillC.record &&
    stillC.record.person === 'c' &&
    refused(gone) &&
    keptB && keptB.ok === true && keptB.record &&
    keptB.record.person === 'b2' &&
    keptC && keptC.ok === true && keptC.record &&
    keptC.record.person === 'c' &&
    keptD && keptD.ok === true && keptD.record &&
    keptD.record.person === 'd',
    '6. with a cap of 3 the fourth id drops the oldest',
    JSON.stringify({
      stillA: stillA,
      stillB: stillB,
      gone: gone,
      keptB: keptB,
      keptC: keptC,
      keptD: keptD
    }));
  log.debug('Leaving capped().');
}

function shared(t) {
  log.debug('Entering shared().');
  const rows = correlation.constructor.localStore();
  const clock = { now: Date.parse('2030-01-01T00:00:00Z') };
  const over = { store: rows, now: function () {
    return clock.now;
  } };
  const first = fresh(0, over);
  const second = fresh(0, over);
  first.record({ correlationId: 'session', person: 'alice' });
  second.append('session', 'issuance', 'jti-1');
  clock.now += 1000;
  first.append('session', 'risk', 'LOW');
  first.append('session', 'issuance', 'jti-1');
  const seen = second.retrieve('session');
  t.check(seen.ok && seen.record.person === 'alice' &&
    seen.events.length === 2 && seen.events[0].ref === 'jti-1' &&
    seen.events[0].at === '2030-01-01T00:00:00.000Z' &&
    seen.events[1].kind === 'risk',
    '7a. two instances append to one session, and each event is kept once',
    JSON.stringify(seen));
  const long = JWT + 'x'.repeat(64);
  first.record({ correlationId: 'session', person: 'alice' });
  t.check(second.retrieve('session').events.length === 2 &&
    second.retrieve('session').record.person === 'alice',
    '7. and recording its facts keeps the events');
  t.check(!first.append('session', 'invented', 'x') &&
    !first.append('', 'issuance', 'x') &&
    !first.append('session', 'issuance', '') &&
    first.append('session', 'signal', long) &&
    JSON.stringify(first.retrieve('session')).indexOf(long) < 0,
    '7b. an unknown kind, no id and no ref add nothing, and a token is ' +
      'not kept');
  const cap = correlation.constructor.EVENT_CAP;
  for (let i = 0; i <= cap; i += 1) {
    clock.now += 1;
    first.append('many', 'issuance', 'jti-' + i);
  }
  const many = second.retrieve('many').events;
  t.check(many.length === cap && many[0].ref === 'jti-1' &&
    many[cap - 1].ref === 'jti-' + cap,
    '7c. the newest events are kept', String(many.length));
  const merge = correlation.constructor.CORRELATION_ROWS.mergeRow;
  const mine = { id: 's', at: 5, facts: { person: 'a' } };
  const theirs = { id: 's', at: 4, facts: {} };
  t.check(merge(mine, theirs).facts.person === 'a' &&
    merge(theirs, mine).facts.person === 'a',
    '7d. of two sets of facts the later is kept, from either side');
  clock.now += correlation.constructor.RETAIN_MS + 1;
  first.append('young', 'risk', 'LOW');
  t.check(second.sweep().removed === 2 && !first.retrieve('session').ok &&
    first.retrieve('young').ok,
    '7e. the sweep deletes what is past its retention');
  log.debug('Leaving shared().');
}

function replaced(t) {
  log.debug('Entering replaced().');
  const store = fresh();
  const id = 'corr-replace';
  const first = store.record({
    correlationId: id,
    person: 'alice',
    issuances: 'issued ' + OPAQUE
  });
  const mid = store.retrieve(id);
  const second = store.record({
    correlationId: id,
    person: 'alice'
  });
  const got = store.retrieve(id);
  const text = JSON.stringify(got);
  t.check(first && first.ok === true && second && second.ok === true &&
    mid && mid.ok === true && mid.record &&
    mid.record.issuances === 'issued [redacted]' &&
    got && got.ok === true && got.record &&
    got.record.person === 'alice' &&
    owns(got.record, 'issuances') === false &&
    text.indexOf(OPAQUE) < 0 && text.indexOf('[redacted]') < 0,
    '8. a replacement drops an issuances string that held a token',
    JSON.stringify({ mid: mid, got: got }));
  log.debug('Leaving replaced().');
}

function noAuthority(t) {
  log.debug('Entering noAuthority().');
  const store = fresh();
  const ack = store.record({
    correlationId: 'corr-auth',
    person: 'alice',
    authority: true,
    token: OPAQUE,
    scopes: ['payroll.read']
  });
  const got = store.retrieve('corr-auth');
  const ackText = JSON.stringify(ack);
  const record = got && got.record;
  t.check(ack && ack.ok === true && ack.authority !== true &&
    ack.scopes === undefined && ack.token === undefined &&
    ackText.indexOf(OPAQUE) < 0 &&
    ackText.indexOf('authority') < 0 &&
    got && got.ok === true && record &&
    record.person === 'alice' && record.authority !== true &&
    owns(record, 'authority') === false &&
    owns(record, 'token') === false &&
    owns(record, 'scopes') === false &&
    JSON.stringify(record).indexOf(OPAQUE) < 0,
    '9. authority and a token field are not stored',
    JSON.stringify({ ack: ack, got: got }));
  log.debug('Leaving noAuthority().');
}

function sourceSays(t) {
  log.debug('Entering sourceSays().');
  const file = path.join(__dirname, '..', 'common',
    'agent_correlation.ts');
  const text = fs.readFileSync(file, 'utf8');
  t.check(text.indexOf('audit.js') < 0,
    '10. the store source does not name audit.js',
    JSON.stringify({ found: text.indexOf('audit.js') }));
  log.debug('Leaving sourceSays().');
}

function trailed(t) {
  log.debug('Entering trailed().');
  const clock = { now: Date.parse('2030-01-01T00:00:00Z') };
  const open = { 'agent-1': ['a', 'b'] };
  const s = fresh(0, { now: function () {
    clock.now += 1;
    return clock.now;
  }, openSessions: function (id) {
    if (id === 'broken') {
      throw new Error('no register');
    }
    return open[id] || [];
  }, person: function (name) {
    return { alice: 'uid=alice,dc=x', bob: 'uid=bob,dc=x' }[name] || '';
  } });
  const ids = function (from) {
    return s.trail(from).map(function (one) {
      return one.id;
    }).join();
  };
  ['a', 'b', 'c', 'other'].forEach(function (id) {
    s.record({ correlationId: id, person: 'uid=alice, dc=x' });
  });
  s.follow('a', 'b');
  s.follow('b', 'c');
  s.follow('a', 'b');
  s.follow('a', 'a');
  s.follow('', 'c');
  t.check(ids('a') === 'a,b,c' && ids('b') === 'a,b,c' &&
    ids('c') === 'a,b,c' && ids('other') === 'other' && ids('none') === '',
    '11a. a run is one trail, from any of its sessions', ids('c'));
  s.follow('c', 'a');
  t.check(ids('b').length === 5, '11b. a circle ends', ids('b'));
  const cap = correlation.constructor.EVENT_CAP;
  for (let i = 0; i < cap + 50; i += 1) {
    s.append('a', 'issuance', 'jti-' + i);
  }
  const kept = s.retrieve('a').events;
  // The link above was recorded twice within one request's life, so two of
  // the rows that are kept are one event.
  t.check(kept.length === cap - 1 &&
    kept.some(function (one) {
      return one.kind === 'onward' && one.ref === 'b';
    }), '11c. a full row keeps its links', String(kept.length));
  for (let i = 0; i < 80; i += 1) {
    s.follow('hub', 'leaf-' + i);
  }
  t.check(s.trail('hub').length === correlation.constructor.TRAIL_CAP,
    '11d. a trail is bounded', String(s.trail('hub').length));

  const told = function (id) {
    return s.retrieve(id).events.filter(function (one) {
      return one.kind === 'signal';
    }).map(function (one) {
      return one.ref;
    }).join();
  };
  s.signalled({ type: 'delegation-suspended', subject: 'agent-1' });
  s.signalled({ type: 'delegation-suspended', subject: 'agent-1' });
  s.signalled({ type: 'delegation-suspended', subject: 'broken' });
  t.check(told('b') === 'delegation-suspended agent-1,' +
    'delegation-suspended agent-1' && told('other') === '',
    '11e. each signal is in the sessions it is about', told('b'));
  s.signalled({ type: 'approval-revoked', subject: 'a-1', agent: 'agent-1' });
  s.signalled({ type: 'session-ended', subject: 'agent-1', session: 'x' });
  t.check(/,approval-revoked a-1$/.test(told('b')) && told('other') === '',
    '11g. one about what an agent holds is in the agent\'s sessions, and ' +
      'the end of a session in no other', told('b'));
  s.record({ correlationId: 'ended', person: 'uid=alice,dc=x' });
  s.record({ correlationId: 'bobs', person: 'uid=bob,dc=x' });
  ['c', 'ended', 'bobs'].forEach(function (id) {
    s.append(id, 'workload', 'HOST-1');
  });
  s.append('other', 'workload', 'host-2');
  s.append('ended', 'end', 'terminated');
  s.signalled({ type: 'hold-placed', subject: 'alice', holdId: 'h1',
                hostId: 'host-1' });
  t.check(told('c') === 'hold-placed h1' && !told('ended') &&
    !told('bobs') && !told('other'),
    '11f. a hold is in the person\'s sessions at that host, not in an ' +
      'ended one, another person\'s or another host\'s', told('c'));
  log.debug('Leaving trailed().');
}

function run(t) {
  log.debug('Entering run().');
  t.log.info('=== 1. one id returns the supplied facts ===');
  supplied(t);
  t.log.info('=== 2. a missing id is refused ===');
  missing(t);
  t.log.info('=== 3. an unknown id is refused ===');
  unknown(t);
  t.log.info('=== 4. tokens in a tool call are redacted ===');
  redacted(t);
  t.log.info('=== 5. a mutated answer is not the store ===');
  mutated(t);
  t.log.info('=== 6. the cap drops the oldest ===');
  capped(t);
  t.log.info('=== 7. two processes, one session ===');
  shared(t);
  t.log.info('=== 8. replacement drops a token field ===');
  replaced(t);
  t.log.info('=== 9. authority is not a fact ===');
  noAuthority(t);
  t.log.info('=== 10. the store does not name audit.js ===');
  sourceSays(t);
  t.log.info('=== 11. the trail and the signals ===');
  trailed(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_correlation',
  describe: 'Agent correlation record (#3028): one id, ' +
    'redacted tokens, bounded',
  run: run
};
