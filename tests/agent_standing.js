// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing.js
//
// ===========================================================================
// STANDING APPROVAL (#3028, section 13), in process.
//
// The real claim store and the real risk-fact store. Off until a
// security administrator passes true. A later run matches on the
// agent, the relationship, the operation, the resource and the
// limits, with a different session and transaction. Runs 1..100
// proceed and the 101st is refused, including two runs at once at
// the boundary. An omitted end is 90 days. A new error class, HIGH
// risk and a revoke each stop the next run. A field left off the
// run does not turn a stored limit off. chosenBy is the caller's
// name.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const errorCodes = require('../common/error_codes');
const claims = require('../cluster/cluster_claims');
const facts = require('../risk/agent_facts');
const standing = require('../common/agent_standing');

const log = require('bunyan').createLogger({ name: 'agent-standing',
  level: process.env.LOG_LEVEL || 'info' });

const OFF = 'STS-AGENT-0201';
const ROLE = 'STS-AGENT-0202';
const NAME = 'STS-AGENT-0203';
const LONG = 'STS-AGENT-0204';
const END = 'STS-AGENT-0205';
const ABSENT = 'STS-AGENT-0206';
const OUTSIDE = 'STS-AGENT-0207';
const RUNS = 'STS-AGENT-0208';
const PAST = 'STS-AGENT-0209';
const CLASS = 'STS-AGENT-0210';
const RISK = 'STS-AGENT-0211';
const REVOKED = 'STS-AGENT-0212';
const CLAIM = 'STS-AGENT-0213';
const LIMIT = 'STS-AGENT-0214';

const OFF_TEXT = 'Standing approval is off.';
const ROLE_TEXT = 'Only a security administrator can set standing ' +
  'approval.';
const SAY_ON = 'Standing approval is set with true or false.';
const NAME_CALLER = 'Name the caller.';
const NAME_APPROVAL = 'Name the approval.';
const NAME_AGENT = 'Name the agent.';
const NAME_RELATIONSHIP = 'Name the relationship.';
const NAME_OPERATION = 'Name the operation.';
const NAME_RESOURCE = 'Name the resource.';
const NAME_CLASS = 'Name the error class.';
const LONG_TEXT = 'The schedule is longer than 90 days.';
const END_TEXT = 'The end must be an ISO-8601 instant in UTC, ' +
  'and it must be after now.';
const EXISTS = 'That standing approval already exists.';
const NO_APPROVAL = 'No such standing approval.';
const FULL = 'The list of standing approvals is full.';
const OUTSIDE_TEXT = 'That run is outside the standing approval. ' +
  'A one-transaction approval is required.';
const RUNS_TEXT = 'That run is past the run limit. ' +
  'A one-transaction approval is required.';
const PAST_TEXT = 'That run is past the end of the standing ' +
  'approval. A one-transaction approval is required.';
const CLASS_TEXT = 'A new error class ended the standing approval.';
const HIGH_TEXT = 'Risk level HIGH ended the standing approval.';
const REVOKED_TEXT = 'The standing approval was revoked.';
const UNCOUNTED = 'The run could not be counted.';
const WIDEN = 'A stored limit cannot be turned off or raised.';

const DAY = 24 * 60 * 60 * 1000;
const SPAN = 90 * DAY;
const SECURITY = {
  name: 'sec-admin',
  role: 'security-administrator'
};
const REALM_ADMIN = {
  name: 'realm-admin',
  role: 'realm-administrator'
};
const CONSOLE = { name: 'console-admin', role: 'SECURITY_ADMIN' };
const USER = { name: 'ada', role: 'end-user' };

let seq = 0;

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
  t.check(codeOf(result) === code && result && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function nid(prefix) {
  log.debug('Entering nid().');
  seq += 1;
  const out = prefix + '-' + seq + '-' +
    nodeCrypto.randomBytes(3).toString('hex');
  log.debug('Leaving nid().');
  return out;
}

function iso(ms) {
  log.debug('Entering iso().');
  const text = new Date(ms).toISOString();
  log.debug('Leaving iso().');
  return text;
}

function clockAt(ms) {
  log.debug('Entering clockAt().');
  const clock = { at: ms };
  log.debug('Leaving clockAt().');
  return clock;
}

function make(clock, claimStore) {
  log.debug('Entering make().');
  const Type = standing.constructor;
  const deps = Type.defaultDeps();
  deps.now = function () {
    return clock.at;
  };
  if (claimStore) {
    deps.claims = claimStore;
  }
  const store = new Type(deps);
  log.debug('Leaving make().');
  return store;
}

function activity(over) {
  log.debug('Entering activity().');
  const body = {
    approvalId: nid('ap'),
    agentId: nid('agent'),
    relationshipId: nid('rel'),
    operation: 'payroll.pay',
    resource: 'contractor-weekly'
  };
  const out = Object.assign(body, over || {});
  log.debug('Leaving activity().');
  return out;
}

function enable(store) {
  log.debug('Entering enable().');
  const turned = store.setEnabled(SECURITY, true);
  log.debug('Leaving enable().');
  return turned;
}

function opened(t, store, actor, input, what) {
  log.debug('Entering opened().');
  const granted = store.grant(actor, input);
  t.check(granted.ok === true && clean(granted), what,
    JSON.stringify(granted));
  log.debug('Leaving opened().');
  return granted;
}

async function once(store, actor, input) {
  log.debug('Entering once().');
  const result = await store.run(actor, input);
  log.debug('Leaving once().');
  return result;
}

async function gate(t) {
  log.debug('Entering gate().');
  const clock = clockAt(Date.UTC(2026, 0, 1));
  const store = make(clock);
  const input = activity({ enabled: true });
  expect(t, store.grant(USER, input), OFF, OFF_TEXT,
    '1. standing approval is off until it is set');
  expect(t, store.setEnabled(REALM_ADMIN, true), ROLE, ROLE_TEXT,
    '1. a realm administrator cannot turn it on');
  expect(t, store.setEnabled(CONSOLE, true), ROLE, ROLE_TEXT,
    '1. SECURITY_ADMIN is not the standing-approval role');
  expect(t, store.grant(USER, input), OFF, OFF_TEXT,
    '1. the refused roles left standing approval off');
  expect(t, store.setEnabled(SECURITY, 'true'), ROLE, SAY_ON,
    '1. the string true does not enable it');
  expect(t, store.grant(USER, input), OFF, OFF_TEXT,
    '1. a body flag and a string do not enable it');
  const turned = enable(store);
  t.check(turned.ok === true && turned.enabled === true &&
    clean(turned),
    '1. a security administrator turns it on',
    JSON.stringify(turned));
  const granted = opened(t, store, USER, input,
    '1. a grant proceeds once it is on');
  t.equal(granted.chosenBy, USER.name,
    '1. the grant is chosen by the caller');
  const ran = await once(store, USER, input);
  t.check(ran.ok === true && ran.run === 1 && clean(ran),
    '1. a run proceeds once it is on', JSON.stringify(ran));
  const off = store.setEnabled(SECURITY, false);
  t.check(off.ok === true && off.enabled === false && clean(off),
    '1. a security administrator turns it off',
    JSON.stringify(off));
  expect(t, await once(store, USER, input), OFF, OFF_TEXT,
    '1. a run is refused again once it is off');
  enable(store);
  const again = await once(store, USER, input);
  t.check(again.ok === true && again.run === 2 && clean(again),
    '1. turning it back on keeps the approval and the count',
    JSON.stringify(again));
  log.debug('Leaving gate().');
}

async function chosen(t) {
  log.debug('Entering chosen().');
  const store = make(clockAt(Date.UTC(2026, 0, 2)));
  enable(store);
  const input = activity({ chosenBy: 'mallory' });
  const granted = opened(t, store, USER, input,
    '2. the approval with a body chosenBy is stored');
  t.equal(granted.chosenBy, 'ada',
    '2. chosenBy is the caller, not the body');
  t.check(JSON.stringify(granted).indexOf('mallory') < 0,
    '2. the body chosenBy is not stored',
    JSON.stringify(granted));
  expect(t, store.grant({ role: 'end-user' }, activity()),
    NAME, NAME_CALLER,
    '2. a caller with no name is refused');
  log.debug('Leaving chosen().');
}

async function schedule(t) {
  log.debug('Entering schedule().');
  const clock = clockAt(Date.UTC(2026, 0, 3));
  const store = make(clock);
  enable(store);
  const omitted = activity({ now: clock.at + (365 * DAY) });
  const granted = opened(t, store, USER, omitted,
    '3. a grant with no end is stored');
  t.equal(granted.endsAt, clock.at + SPAN,
    '3. an omitted end is 90 days from the server clock');
  t.equal(granted.maxRuns, 100,
    '3. an omitted run limit is 100');
  const exact = activity({ endsAt: iso(clock.at + SPAN) });
  const onTheDay = opened(t, store, USER, exact,
    '3. an end of exactly 90 days is stored');
  t.equal(onTheDay.endsAt, clock.at + SPAN,
    '3. exactly 90 days is the bound, not past it');
  expect(t, store.grant(USER, activity({
    endsAt: iso(clock.at + SPAN + 1)
  })), LONG, LONG_TEXT,
    '3. one millisecond past 90 days is refused');
  expect(t, store.grant(USER, activity({
    endsAt: iso(clock.at + (91 * DAY))
  })), LONG, LONG_TEXT,
    '3. a schedule of 91 days is refused');
  expect(t, store.grant(USER, activity({ endsAt: 'tomorrow' })),
    END, END_TEXT, '3. an end that is not an instant is refused');
  expect(t, store.grant(USER, activity({ endsAt: null })),
    END, END_TEXT, '3. a null end is not an omitted end');
  expect(t, store.grant(USER, activity({
    endsAt: iso(clock.at)
  })), END, END_TEXT, '3. an end of now is refused');
  const short = activity({
    endsAt: iso(clock.at + (2 * DAY))
  });
  opened(t, store, USER, short, '3. a two-day end is stored');
  clock.at += (2 * DAY) - 1;
  const early = await once(store, USER, Object.assign({}, short, {
    now: clock.at - DAY
  }));
  t.check(early.ok === true && early.run === 1 && clean(early),
    '3. a run before the end proceeds, ignoring a body clock',
    JSON.stringify(early));
  clock.at += 1;
  expect(t, await once(store, USER, Object.assign({}, short, {
    now: clock.at - (3 * DAY)
  })), PAST, PAST_TEXT,
    '3. a run at the end is refused from the server clock');
  log.debug('Leaving schedule().');
}

async function binding(t) {
  log.debug('Entering binding().');
  const store = make(clockAt(Date.UTC(2026, 0, 4)));
  enable(store);
  const input = activity({
    maxAmount: 400,
    payee: 'contractor',
    session: 's1',
    transaction: 't1',
    paymentId: 'pay-1'
  });
  opened(t, store, USER, input,
    '4. the bounded approval is stored');
  const again = activity({
    agentId: input.agentId,
    relationshipId: input.relationshipId,
    operation: input.operation,
    resource: input.resource,
    maxAmount: 400,
    payee: 'contractor',
    session: 's2',
    transaction: 't2',
    paymentId: 'pay-2'
  });
  expect(t, store.grant(USER, again), ABSENT, EXISTS,
    '4. a different session and transaction are the same binding');
  const other = opened(t, store, USER, activity({
    agentId: input.agentId,
    relationshipId: input.relationshipId,
    operation: 'payroll.pay',
    resource: input.resource,
    maxAmount: 500,
    payee: 'contractor'
  }), '4. a different amount limit is a different binding');
  t.check(other.ok === true, '4. the other limit was stored',
    JSON.stringify(other));
  const first = await once(store, USER, Object.assign({}, input, {
    amount: 400,
    session: 'session-a',
    transaction: 'txn-a',
    paymentId: 'payment-a'
  }));
  t.check(first.ok === true && first.run === 1 && clean(first),
    '4. a matching run ignores session and transaction',
    JSON.stringify(first));
  expect(t, await once(store, USER, Object.assign({}, input, {
    amount: 401
  })), OUTSIDE, OUTSIDE_TEXT,
    '4. an amount over the limit needs a one-transaction approval');
  const omittedAmount = Object.assign({}, input, { payee: 'contractor' });
  delete omittedAmount.amount;
  expect(t, await once(store, USER, omittedAmount), OUTSIDE,
    OUTSIDE_TEXT,
    '4. leaving the amount off does not remove the ceiling');
  expect(t, await once(store, USER, Object.assign({}, input, {
    amount: 400,
    payee: 'someone-else'
  })), OUTSIDE, OUTSIDE_TEXT,
    '4. a different payee is outside the standing approval');
  const omittedPayee = Object.assign({}, input, { amount: 400 });
  delete omittedPayee.payee;
  expect(t, await once(store, USER, omittedPayee), OUTSIDE,
    OUTSIDE_TEXT,
    '4. leaving the payee off does not remove that limit');
  expect(t, await once(store, USER, Object.assign({}, input, {
    amount: 400,
    operation: 'payroll.read'
  })), OUTSIDE, OUTSIDE_TEXT,
    '4. a different operation does not match');
  expect(t, await once(store, USER, Object.assign({}, input, {
    amount: 400,
    resource: 'other-resource'
  })), OUTSIDE, OUTSIDE_TEXT,
    '4. a different resource does not match');
  expect(t, await once(store, USER, Object.assign({}, input, {
    amount: 400,
    agentId: nid('agent')
  })), OUTSIDE, OUTSIDE_TEXT,
    '4. a different agent does not match');
  const second = await once(store, USER, Object.assign({}, input, {
    amount: 399,
    payee: 'contractor',
    session: 'session-b',
    transaction: 'txn-b',
    paymentId: 'payment-b'
  }));
  t.check(second.ok === true && second.run === 2 && clean(second),
    '4. the refused runs did not consume a run number',
    JSON.stringify(second));
  log.debug('Leaving binding().');
}

async function errorClass(t) {
  log.debug('Entering errorClass().');
  const store = make(clockAt(Date.UTC(2026, 0, 5)));
  enable(store);
  const input = activity();
  const noted = store.noteError({
    agentId: input.agentId,
    relationshipId: input.relationshipId,
    errorClass: 'timeout'
  });
  t.check(noted.ok === true && clean(noted),
    '5. an error class already seen is recorded',
    JSON.stringify(noted));
  opened(t, store, USER, input,
    '5. the approval is stored after that class');
  const kept = await once(store, USER, Object.assign({}, input, {
    errorClass: 'brand-new',
    endOnNewErrorClass: false
  }));
  t.check(kept.ok === true && kept.run === 1 && clean(kept),
    '5. a known class, and a class on the body, do not end it',
    JSON.stringify(kept));
  const repeat = store.noteError({
    agentId: input.agentId,
    relationshipId: input.relationshipId,
    errorClass: 'timeout'
  });
  t.check(repeat.ok === true && clean(repeat),
    '5. noting the same class again changes nothing',
    JSON.stringify(repeat));
  const still = await once(store, USER, input);
  t.check(still.ok === true && still.run === 2 && clean(still),
    '5. the repeated class is not a new class',
    JSON.stringify(still));
  const fresh = store.noteError({
    agentId: input.agentId,
    relationshipId: input.relationshipId,
    errorClass: 'refused'
  });
  t.check(fresh.ok === true && clean(fresh),
    '5. a new error class is recorded by the server',
    JSON.stringify(fresh));
  expect(t, await once(store, USER, input), CLASS, CLASS_TEXT,
    '5. the first new error class ends the approval');
  expect(t, await once(store, USER, Object.assign({}, input, {
    endOnNewErrorClass: false
  })), CLASS, CLASS_TEXT,
    '5. leaving the end condition off the run does not clear it');
  const claimed = await claims.claim({
    scope: 'agent-standing',
    value: input.approvalId + ':3',
    ttlMs: 60000,
    realm: 'default'
  });
  t.check(claimed.ok === true,
    '5. the ended run did not take the next number',
    JSON.stringify(claimed));
  expect(t, store.noteError({
    relationshipId: input.relationshipId,
    errorClass: 'timeout'
  }), NAME, NAME_AGENT, '5. an error class with no agent is refused');
  expect(t, store.noteError({
    agentId: input.agentId,
    errorClass: 'timeout'
  }), NAME, NAME_RELATIONSHIP,
    '5. an error class with no relationship is refused');
  expect(t, store.noteError({
    agentId: input.agentId,
    relationshipId: input.relationshipId
  }), NAME, NAME_CLASS,
    '5. a missing error class is refused');
  log.debug('Leaving errorClass().');
}

async function risk(t) {
  log.debug('Entering risk().');
  const store = make(clockAt(Date.UTC(2026, 0, 6)));
  enable(store);
  const input = activity();
  const realmBody = { subject: input.agentId, realm: 'default' };
  facts.record(Object.assign({ score: 3 }, realmBody));
  opened(t, store, USER, input, '6. the approval is stored at score 3');
  const lied = await once(store, USER, Object.assign({}, input, {
    level: 'HIGH',
    risk: 'HIGH',
    endOnHighRisk: false
  }));
  t.check(lied.ok === true && lied.run === 1 && clean(lied),
    '6. a HIGH on the body is not the stored risk',
    JSON.stringify(lied));
  facts.record(Object.assign({ score: 9 }, realmBody));
  const under = await once(store, USER, input);
  t.check(under.ok === true && under.run === 2 && clean(under),
    '6. a score under the HIGH line does not end it',
    JSON.stringify(under));
  facts.record({
    subject: nid('other'),
    score: 10,
    realm: 'default'
  });
  const other = await once(store, USER, input);
  t.check(other.ok === true && other.run === 3 && clean(other),
    '6. another subject at HIGH does not end this approval',
    JSON.stringify(other));
  facts.record(Object.assign({ score: 10, realm: 'other-realm' }, {
    subject: input.agentId
  }));
  const wrongRealm = await once(store, USER, input);
  t.check(wrongRealm.ok === true && wrongRealm.run === 4 &&
    clean(wrongRealm),
    '6. HIGH in another realm is not this realm\'s fact',
    JSON.stringify(wrongRealm));
  facts.record(Object.assign({ score: 10 }, realmBody));
  expect(t, await once(store, USER, Object.assign({}, input, {
    level: 'LOW'
  })), RISK, HIGH_TEXT,
    '6. stored HIGH ends the approval');
  facts.record(Object.assign({ score: 1 }, realmBody));
  expect(t, await once(store, USER, input), RISK, HIGH_TEXT,
    '6. a later low score does not revive it');
  const claimed = await claims.claim({
    scope: 'agent-standing',
    value: input.approvalId + ':5',
    ttlMs: 60000,
    realm: 'default'
  });
  t.check(claimed.ok === true,
    '6. the HIGH run did not take the next number',
    JSON.stringify(claimed));
  log.debug('Leaving risk().');
}

async function revoke(t) {
  log.debug('Entering revoke().');
  const store = make(clockAt(Date.UTC(2026, 0, 7)));
  enable(store);
  const input = activity();
  opened(t, store, USER, input, '7. the approval to revoke is stored');
  const ran = await once(store, USER, input);
  t.check(ran.ok === true && ran.run === 1 && clean(ran),
    '7. the first run proceeds', JSON.stringify(ran));
  const marked = store.revoke(USER, input.approvalId);
  t.check(marked.ok === true && clean(marked),
    '7. revoke accepts the caller', JSON.stringify(marked));
  expect(t, await once(store, USER, input), REVOKED, REVOKED_TEXT,
    '7. revoke stops the next run');
  const claimed = await claims.claim({
    scope: 'agent-standing',
    value: input.approvalId + ':2',
    ttlMs: 60000,
    realm: 'default'
  });
  t.check(claimed.ok === true,
    '7. the revoked run did not take the next number',
    JSON.stringify(claimed));
  expect(t, store.revoke(USER, nid('missing')), ABSENT, NO_APPROVAL,
    '7. revoking an unknown approval is refused');
  log.debug('Leaving revoke().');
}

async function countRuns(store, actor, input, count) {
  log.debug('Entering countRuns().');
  let failed = null;
  for (let i = 1; i <= count; i++) {
    const ran = await store.run(actor, input);
    if (!(ran.ok === true && ran.run === i)) {
      failed = ran;
      break;
    }
  }
  log.debug('Leaving countRuns().');
  return failed;
}

function numbersOf(list) {
  log.debug('Entering numbersOf().');
  const nums = list.map(function (one) {
    return one.run;
  });
  nums.sort(function (a, b) {
    return a - b;
  });
  let sequence = nums.length === 100;
  for (let i = 0; i < nums.length; i++) {
    if (nums[i] !== i + 1) {
      sequence = false;
    }
  }
  log.debug('Leaving numbersOf().');
  return sequence;
}

async function runs(t) {
  log.debug('Entering runs().');
  const store = make(clockAt(Date.UTC(2026, 0, 8)));
  enable(store);
  const input = activity();
  const granted = opened(t, store, USER, input,
    '8. the hundred-run approval is stored');
  const failed = await countRuns(store, USER, input, 100);
  t.check(failed === null,
    '8. runs 1 through 100 proceed', JSON.stringify(failed));
  expect(t, await once(store, USER, Object.assign({}, input, {
    maxRuns: null,
    endOnHighRisk: false,
    endOnNewErrorClass: false
  })), RUNS, RUNS_TEXT,
    '8. the 101st is refused, and a body limit does not raise it');
  const other = activity({ operation: 'payroll.read' });
  opened(t, store, USER, other,
    '8. a second approval does not share the count');
  const separate = await once(store, USER, other);
  t.check(separate.ok === true && separate.run === 1 &&
    clean(separate),
    '8. the second approval starts at run 1',
    JSON.stringify(separate));
  const used = await claims.claim({
    scope: 'agent-standing',
    value: granted.approvalId + ':1',
    ttlMs: 60000,
    realm: granted.realm
  });
  t.check(used.ok === false && used.reason === 'used',
    '8. run 1 claimed approvalId:1', JSON.stringify(used));
  const parallelInput = activity();
  opened(t, store, USER, parallelInput,
    '8. the parallel approval is stored');
  const calls = [];
  for (let i = 0; i < 101; i++) {
    calls.push(store.run(USER, parallelInput));
  }
  const both = await Promise.all(calls);
  const oks = both.filter(function (one) {
    return one.ok === true;
  });
  const nos = both.filter(function (one) {
    return one.ok !== true;
  });
  t.check(oks.length === 100 && nos.length === 1 &&
    numbersOf(oks) && codeOf(nos[0]) === RUNS &&
    nos[0].errors && nos[0].errors[0] === RUNS_TEXT &&
    clean(nos[0]),
    '8. one hundred and one runs at once yield one hundred',
    JSON.stringify(nos));
  const edge = activity();
  opened(t, store, USER, edge, '8. the edge approval is stored');
  const early = await countRuns(store, USER, edge, 99);
  t.check(early === null, '8. ninety-nine runs proceed',
    JSON.stringify(early));
  const pair = await Promise.all([
    store.run(USER, edge),
    store.run(USER, edge)
  ]);
  const won = pair.filter(function (one) {
    return one.ok === true;
  });
  const lost = pair.filter(function (one) {
    return one.ok !== true;
  });
  t.check(won.length === 1 && won[0].run === 100 &&
    lost.length === 1 && codeOf(lost[0]) === RUNS &&
    lost[0].errors && lost[0].errors[0] === RUNS_TEXT,
    '8. two runs at the boundary cannot both pass 100',
    JSON.stringify(pair));
  expect(t, store.grant(USER, activity({ maxRuns: 101 })),
    LIMIT, WIDEN, '8. a run limit above 100 is refused');
  expect(t, store.grant(USER, activity({ maxRuns: 0 })),
    LIMIT, WIDEN, '8. a run limit of zero is refused');
  expect(t, store.grant(USER, activity({ maxRuns: null })),
    LIMIT, WIDEN, '8. a null run limit does not mean unlimited');
  const tight = activity({ maxRuns: 2 });
  opened(t, store, USER, tight, '8. a tighter run limit is stored');
  const two = await countRuns(store, USER, tight, 2);
  t.check(two === null, '8. the tighter limit allows its two runs',
    JSON.stringify(two));
  expect(t, await once(store, USER, tight), RUNS, RUNS_TEXT,
    '8. the run past the tighter limit is refused');
  expect(t, store.grant(USER, activity({ endOnHighRisk: false })),
    LIMIT, WIDEN, '8. HIGH cannot be turned off at the grant');
  expect(t, store.grant(USER, activity({
    endOnNewErrorClass: false
  })), LIMIT, WIDEN,
    '8. the error-class end cannot be turned off at the grant');
  log.debug('Leaving runs().');
}

async function missing(t) {
  log.debug('Entering missing().');
  const store = make(clockAt(Date.UTC(2026, 0, 9)));
  enable(store);
  const fields = [
    ['approvalId', NAME_APPROVAL],
    ['agentId', NAME_AGENT],
    ['relationshipId', NAME_RELATIONSHIP],
    ['operation', NAME_OPERATION],
    ['resource', NAME_RESOURCE]
  ];
  for (let i = 0; i < fields.length; i++) {
    const copy = activity();
    delete copy[fields[i][0]];
    expect(t, store.grant(USER, copy), NAME, fields[i][1],
      '9. a grant without ' + fields[i][0] + ' is refused');
  }
  const input = activity();
  opened(t, store, USER, input, '9. the run target is stored');
  const bare = Object.assign({}, input);
  delete bare.operation;
  expect(t, await once(store, USER, bare), NAME, NAME_OPERATION,
    '9. a run without an operation is refused');
  expect(t, await once(store, USER, activity()), ABSENT, NO_APPROVAL,
    '9. a run of an unknown approval is refused');
  log.debug('Leaving missing().');
}

async function storeDown(t) {
  log.debug('Entering storeDown().');
  let failed = false;
  const flaky = {
    claim: function (opts) {
      log.debug('Entering claim().');
      if (!failed) {
        failed = true;
        log.debug('Leaving claim(). Store down.');
        return Promise.resolve({ ok: false, reason: 'store' });
      }
      const out = claims.claim(opts);
      log.debug('Leaving claim().');
      return out;
    }
  };
  const store = make(clockAt(Date.UTC(2026, 0, 10)), flaky);
  enable(store);
  const input = activity();
  opened(t, store, USER, input, '10. the approval is stored');
  expect(t, await once(store, USER, input), CLAIM, UNCOUNTED,
    '10. a claim store failure does not count as a run');
  const ran = await once(store, USER, input);
  t.check(ran.ok === true && ran.run === 1 && clean(ran),
    '10. the next run takes run 1 from the real claim store',
    JSON.stringify(ran));
  log.debug('Leaving storeDown().');
}

async function cap(t) {
  log.debug('Entering cap().');
  const Type = standing.constructor;
  const clock = clockAt(Date.UTC(2026, 0, 11));
  const store = make(clock);
  enable(store);
  let stored = 0;
  for (let i = 0; i < Type.ROW_CAP; i++) {
    const granted = store.grant(USER, activity({
      endsAt: iso(clock.at + 60000)
    }));
    if (granted.ok === true) {
      stored += 1;
    }
  }
  t.equal(stored, Type.ROW_CAP,
    '11. the cap holds that many live approvals');
  expect(t, store.grant(USER, activity({
    endsAt: iso(clock.at + 60000)
  })), ABSENT, FULL, '11. the next live grant is refused');
  clock.at += 120000;
  const later = store.grant(USER, activity({
    endsAt: iso(clock.at + DAY)
  }));
  t.check(later.ok === true && clean(later),
    '11. expired rows are dropped so a new grant proceeds',
    JSON.stringify(later));
  log.debug('Leaving cap().');
}

async function run(t) {
  log.debug('Entering run().');
  await gate(t);
  await chosen(t);
  await schedule(t);
  await binding(t);
  await errorClass(t);
  await risk(t);
  await revoke(t);
  await runs(t);
  await missing(t);
  await storeDown(t);
  await cap(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent-standing',
  describe: 'Standing approval of one recurring activity (#3028): ' +
    'the bounds, the count, and what ends it',
  run: run
};
