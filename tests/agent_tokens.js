// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_tokens.js
//
// ===========================================================================
// TOKEN ISSUANCE IS THE INTERSECTION (#3028, section 9), in process.
//
// The real projection and the real boundary policy, over delegations
// written here (`tools/agent_facts_kit.js`).
// `payroll.pay` against `payroll.read` is refused, and the refusal is
// not the requested set. The 257th exchange succeeds, and so does the one
// past an agent's cap, at the cost of that agent's own soonest to expire
// and of no other agent's. A later accept of the same exchange with a
// different agent, session or audience is refused, in another process too. The act chain is not authority. A human token is refused
// at the tool. OnBehalfOf needs impersonation. A workload grant of
// `write` on `read` is refused, and a wider request is not what is
// issued.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const projection = require('../common/agent_projection');
const kit = require('./tools/agent_facts_kit');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_tokens',
  level: process.env.LOG_LEVEL || 'info' });

const NO_RELATIONSHIP = 'Name the relationship.';
const REFUSED = 'The agent may not do this now.';
const EMPTY = 'The intersection of the request and the relationship ' +
  'is empty.';
const NAME_AGENT = 'Name the agent.';
const NOT_DELEGATE = 'That agent is not the delegate.';
const WRONG_AGENT = 'That agent is not the agent of this exchange.';
const WRONG_SESSION =
  'That session is not the session of this exchange.';
const NAME_AUDIENCE = 'Name the audience.';
const WRONG_AUDIENCE =
  'That audience is not the audience of this exchange.';
const ACT = 'The act chain is not the grant.';
const HUMAN = 'A human token is not accepted at the tool.';
const ON_BEHALF = 'The delegation does not allow impersonation.';
const NO_REL = 'STS-AGENT-0105';
const NO_HIT = 'STS-AGENT-0106';
const BAD_AGENT = 'STS-AGENT-0107';
const BAD_SESSION = 'STS-AGENT-0108';
const BAD_AUDIENCE = 'STS-AGENT-0109';
const BAD_ACT = 'STS-AGENT-0110';
const BAD_HUMAN = 'STS-AGENT-0111';
const BAD_BEHALF = 'STS-AGENT-0112';
const NOT_LIVE = 'STS-AGENT-0072';
const ENDED = 'STS-AGENT-0077';
const FUTURE = '2099-01-01T00:00:00Z';
const PAST = '2000-01-01T00:00:00Z';
const AUDIENCE = 'https://pay.example/';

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
    clean(result) && result.scopes === undefined,
    what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

// What the doors ask, about one relationship. The session is the one the
// request names, else the token's own, else `session-1`: `agent_sessions.js`
// holds the real `resolve()`.
function issue(relationship, over) {
  log.debug('Entering issue().');
  const made = kit.issuance(new Map([['rel-1', relationship]])).issue(
    Object.assign({ agentId: 'agent-1', relationshipId: 'rel-1',
      audience: AUDIENCE, audiences: [AUDIENCE], hostIds: ['host-1'],
      scopes: ['payroll.read'] }, over || {}));
  log.debug('Leaving issue().');
  return made;
}

function fresh(now, rows) {
  log.debug('Entering fresh().');
  const deps = {
    exchanges: rows || projection.constructor.localStore()
  };
  if (now) {
    deps.now = now;
  }
  const store = new projection.constructor(deps);
  log.debug('Leaving fresh().');
  return store;
}

function relation(over) {
  log.debug('Entering relation().');
  const body = {
    delegator: 'urn:uuid:person-1',
    delegate: 'urn:uuid:agent-1',
    scopes: ['payroll.read', 'payroll.list'],
    audiences: [AUDIENCE],
    resources: ['https://pay.example/payroll'],
    operations: ['read'],
    semantics: ['delegation'],
    status: 'active',
    expiresAt: FUTURE
  };
  const extra = over || {};
  Object.keys(extra).forEach(function (key) {
    body[key] = extra[key];
  });
  log.debug('Leaving relation().');
  return body;
}

function requested(over) {
  log.debug('Entering requested().');
  const body = {
    scopes: ['payroll.read', 'payroll.pay'],
    audiences: [AUDIENCE, 'https://evil.example/'],
    resources: ['https://pay.example/payroll', 'https://evil.example/x'],
    operations: ['read', 'pay']
  };
  const extra = over || {};
  Object.keys(extra).forEach(function (key) {
    body[key] = extra[key];
  });
  log.debug('Leaving requested().');
  return body;
}

function accept(store, over) {
  log.debug('Entering accept().');
  const extra = over || {};
  const body = {
    exchangeId: 'exchange-1',
    agentId: 'agent-1',
    sessionId: 'session-1',
    audience: AUDIENCE,
    relationship: relation(extra.relationship)
  };
  if (Object.prototype.hasOwnProperty.call(extra, 'exchangeId')) {
    body.exchangeId = extra.exchangeId;
  }
  ['expiresAt', 'priorSessionId'].forEach(function (name) {
    body[name] = extra[name];
  });
  if (Object.prototype.hasOwnProperty.call(extra, 'agentId')) {
    body.agentId = extra.agentId;
  }
  if (Object.prototype.hasOwnProperty.call(extra, 'sessionId')) {
    body.sessionId = extra.sessionId;
  }
  if (Object.prototype.hasOwnProperty.call(extra, 'audience')) {
    body.audience = extra.audience;
  }
  if (Object.prototype.hasOwnProperty.call(extra, 'relationship') &&
      extra.relationship === null) {
    delete body.relationship;
  }
  body.issue = extra.issue || function (at) {
    return issue(relation(extra.relationship), Object.assign({
      agentId: body.agentId, audience: body.audience },
    extra.requested ? Object.assign({ audiences: [body.audience] },
                                    extra.requested) : requested(), at));
  };
  const made = store.accept(body);
  log.debug('Leaving accept().');
  return made;
}

function lists(result) {
  log.debug('Entering lists().');
  const scopes = (result && result.scopes || []).join(',');
  const audiences = (result && result.audiences || []).join(',');
  const resources = (result && result.resources || []).join(',');
  const operations = (result && result.operations || []).join(',');
  const text = [scopes, audiences, resources, operations].join('|');
  log.debug('Leaving lists().');
  return text;
}

function intersection(t) {
  log.debug('Entering intersection().');
  const store = fresh();
  const made = accept(store);
  const again = accept(store);
  const shape = lists(made);
  t.check(made.ok === true && again.ok === true && clean(made) &&
    shape === 'payroll.read|' + AUDIENCE +
      '|https://pay.example/payroll|read' &&
    made.scopes.indexOf('payroll.pay') < 0 &&
    made.scopes.indexOf('payroll.list') < 0 &&
    made.audiences.indexOf('https://evil.example/') < 0 &&
    made.operations.indexOf('pay') < 0,
    '1a. the issued set is the intersection, not the request and ' +
      'not the relationship',
    JSON.stringify(made));
  expect(t, accept(store, {
    exchangeId: 'pay-only',
    requested: { scopes: ['payroll.pay'] }
  }), NO_HIT, EMPTY,
    '1b. payroll.pay against payroll.read is refused');
  const missed = accept(store, {
    exchangeId: 'pay-only-2',
    requested: { scopes: ['payroll.pay'] }
  });
  t.check(missed.ok === false && missed.scopes === undefined &&
    JSON.stringify(missed).indexOf('payroll.pay') < 0 &&
    JSON.stringify(missed).indexOf('payroll.read') < 0,
    '1c. an empty intersection is not the requested set and not ' +
      'the relationship',
    JSON.stringify(missed));
  expect(t, store.accept({
    exchangeId: 'none',
    agentId: 'agent-1',
    sessionId: 'session-1',
    audience: AUDIENCE,
    requested: requested()
  }), NO_REL, NO_RELATIONSHIP,
    '1d. a missing relationship is refused');
  expect(t, accept(store, {
    exchangeId: 'idle',
    relationship: { status: 'suspended' }
  }), NOT_LIVE, REFUSED,
    '1e. a relationship that is not active is refused');
  expect(t, accept(store, {
    exchangeId: 'past',
    relationship: { expiresAt: PAST }
  }), ENDED, REFUSED,
    '1f. an expired relationship is refused');
  expect(t, accept(store, {
    exchangeId: 'named',
    agentId: ''
  }), BAD_AGENT, NAME_AGENT, '1g. a missing agent is refused');
  const elsewhere = 'https://evil.example/';
  expect(t, accept(store, {
    exchangeId: 'elsewhere',
    audience: elsewhere,
    requested: { scopes: ['payroll.read'], audiences: [elsewhere] }
  }), NO_HIT, EMPTY,
    '1h. an audience the relationship does not name is refused');
  expect(t, accept(store, {
    exchangeId: 'beside',
    audience: elsewhere,
    requested: { scopes: ['payroll.read'],
      audiences: [AUDIENCE, elsewhere] }
  }), NO_HIT, EMPTY,
    '1i. and so is one asked for beside an audience it does name');
  log.debug('Leaving intersection().');
}

function delegate(t) {
  log.debug('Entering delegate().');
  const store = fresh();
  const urn = accept(store, { exchangeId: 'urn' });
  const named = accept(store, {
    exchangeId: 'dn',
    agentId: 'cn=agent-1,ou=agents,dc=example,dc=com',
    relationship: {
      delegate: 'cn=agent-1,ou=agents,dc=example,dc=com'
    }
  });
  const folded = accept(store, {
    exchangeId: 'folded',
    relationship: {
      delegate: 'cn=agent-1,OU=Agents,dc=example,dc=com'
    }
  });
  const escaped = accept(store, {
    exchangeId: 'escaped',
    agentId: 'agent,1',
    relationship: {
      delegate: 'cn=agent\\,1,ou=agents,dc=example,dc=com'
    }
  });
  const under = accept(store, {
    exchangeId: 'under',
    relationship: {
      delegate: 'cn=agent-1,ou=agents,ou=secret-agents,dc=example,dc=com'
    }
  });
  t.check(urn.ok === true && named.ok === true && folded.ok === true &&
    escaped.ok === true && escaped.scopes.join(',') === 'payroll.read' &&
    under.ok === true,
    '2a. urn:uuid and a DN parented by ou=agents are the delegate',
    JSON.stringify([urn.ok, named.ok, folded.ok, escaped.ok, under.ok]));
  expect(t, accept(store, {
    exchangeId: 'secret',
    relationship: {
      delegate: 'cn=agent-1,ou=secret-agents,dc=example,dc=com'
    }
  }), BAD_AGENT, NOT_DELEGATE,
    '2b. an OU whose name contains agents is not ou=agents');
  expect(t, accept(store, {
    exchangeId: 'people',
    relationship: {
      delegate: 'cn=agent-1,ou=people,ou=agents,dc=example,dc=com'
    }
  }), BAD_AGENT, NOT_DELEGATE,
    '2c. ou=agents as an ancestor is not the parent');
  expect(t, accept(store, {
    exchangeId: 'bare',
    relationship: { delegate: 'agent-1' }
  }), BAD_AGENT, NOT_DELEGATE,
    '2d. a bare id is not a delegate');
  expect(t, accept(store, {
    exchangeId: 'other',
    agentId: 'agent-2'
  }), BAD_AGENT, NOT_DELEGATE,
    '2e. a different agent is not the delegate');
  const other = fresh();
  expect(t, accept(other, {
    exchangeId: 'urn',
    agentId: 'agent-2'
  }), BAD_AGENT, NOT_DELEGATE,
    '2f. a second store does not keep the first store\'s exchange');
  log.debug('Leaving delegate().');
}

function exchanges(t) {
  log.debug('Entering exchanges().');
  const rows = projection.constructor.localStore();
  const store = fresh(null, rows);
  const there = fresh(null, rows);
  let failedAt = -1;
  let last = null;
  let i = 0;
  while (i < 257) {
    last = accept(store, { exchangeId: 'bulk-' + i });
    if (!last || last.ok !== true ||
        lists(last).indexOf('payroll.read') !== 0) {
      failedAt = i;
      break;
    }
    i += 1;
  }
  const swappedAgent = accept(there, {
    exchangeId: 'bulk-0',
    agentId: 'agent-2'
  });
  const swappedSession = accept(store, {
    exchangeId: 'bulk-1',
    sessionId: 'session-2'
  });
  const swappedAudience = accept(store, {
    exchangeId: 'bulk-2',
    audience: 'https://other.example/'
  });
  const kept = accept(store, { exchangeId: 'bulk-0' });
  t.check(failedAt < 0 && last && last.ok === true && i === 257,
    '3a. the 257th exchange succeeds',
    JSON.stringify({ failedAt: failedAt, i: i, last: last && last.ok }));
  expect(t, swappedAgent, BAD_AGENT, WRONG_AGENT,
    '3b. a different agent on the same exchange is refused');
  expect(t, swappedSession, BAD_SESSION, WRONG_SESSION,
    '3c. a different session on the same exchange is refused');
  expect(t, swappedAudience, BAD_AUDIENCE, WRONG_AUDIENCE,
    '3d. a different audience on the same exchange is refused');
  t.check(kept.ok === true && lists(kept).indexOf('payroll.read') === 0,
    '3e. the first of the 257 is still that exchange',
    JSON.stringify(kept));
  const unnamed = accept(there, { exchangeId: 'bulk-3', sessionId: ' ' });
  t.check(unnamed.ok === true && unnamed.sessionId === 'session-1',
    '3f. with no session named, the exchange stays in its own',
    JSON.stringify(unnamed));
  expect(t, accept(store, {
    exchangeId: 'fresh-token',
    sessionId: 'session-2',
    priorSessionId: 'session-1'
  }), BAD_SESSION, WRONG_SESSION,
    '3h. a token issued in one session is refused in another');
  const stopped = { ok: false, errors: ['Stopped.'] };
  t.check(accept(store, { exchangeId: 'gated', issue: function () {
    return stopped;
  } }) === stopped && !rows.get('gated'),
    '3i. an agent the policies stop binds nothing');
  expect(t, accept(store, {
    exchangeId: 'bulk-4',
    audience: ''
  }), BAD_AUDIENCE, NAME_AUDIENCE, '3g. a blank audience is refused');
  log.debug('Leaving exchanges().');
}

const FULL_AT = Date.parse('2030-01-01T00:00:00Z');

// `count` bindings of an agent's, the first the soonest to expire.
function filled(rows, count, agent, from) {
  log.debug('Entering filled().');
  for (let i = 0; i < count; i += 1) {
    rows.put(agent + '-' + i, { id: agent + '-' + i, agentId: agent,
      sessionId: 'session-1', audience: AUDIENCE, boundAt: FULL_AT,
      expiresAt: from + i });
  }
  log.debug('Leaving filled().');
}

function full(t) {
  log.debug('Entering full().');
  const cap = projection.constructor.CAP;
  const rows = projection.constructor.localStore();
  const store = fresh(function () {
    return FULL_AT;
  }, rows);
  filled(rows, cap, 'agent-1', FULL_AT + 1000);
  filled(rows, 10, 'agent-2', FULL_AT + 1);
  const extra = accept(store, { exchangeId: 'cap-extra' });
  t.check(extra.ok === true && !!rows.get('cap-extra'),
    '4a. an agent at its cap is issued the next', JSON.stringify(extra));
  t.check(!rows.get('agent-1-0') && !!rows.get('agent-1-' + (cap - 1)) &&
    rows.keys('agent:agent-1').length <= cap,
    '4b. at the cost of its own soonest to expire',
    String(rows.keys('agent:agent-1').length));
  t.check(rows.keys('agent:agent-2').length === 10,
    '4c. and of no other agent\'s');
  log.debug('Leaving full().');
}

function retention(t) {
  log.debug('Entering retention().');
  let clock = FULL_AT;
  const rows = projection.constructor.localStore();
  const store = fresh(function () {
    return clock;
  }, rows);
  const token = Math.floor(FULL_AT / 1000) + 600;
  accept(store, { exchangeId: 'short', expiresAt: token });
  accept(store, { exchangeId: 'unsaid' });
  clock = (token + 1) * 1000;
  t.check(store.sweep() === 0 && !!rows.get('short'),
    '5a. a binding outlives its token by the clock allowance');
  clock = (token + 11 * 60) * 1000;
  t.check(store.sweep() === 1 && !rows.get('short') &&
    !!rows.get('unsaid'),
    '5b. and is deleted after it; one with no expiry said is kept');
  clock = FULL_AT + 91 * 24 * 60 * 60 * 1000;
  t.check(store.sweep() === 1 && rows.size() === 0,
    '5c. for ninety days at the most', String(rows.size()));
  const merge = projection.constructor.EXCHANGE_ROWS.mergeRow;
  const mine = { id: 'x', agentId: 'agent-1', sessionId: 's1',
    audience: AUDIENCE, boundAt: 1, expiresAt: 5 };
  const theirs = Object.assign({}, mine, { agentId: 'agent-2', boundAt: 2,
    expiresAt: 9 });
  const both = JSON.stringify(merge(mine, theirs));
  t.check(both === JSON.stringify(merge(theirs, mine)) &&
    both === JSON.stringify(merge(JSON.parse(both), theirs)) &&
    JSON.parse(both).agentId === 'agent-1' &&
    JSON.parse(both).expiresAt === 9,
    '5d. two processes\' bindings of one token become the first', both);
  log.debug('Leaving retention().');
}

function actChain(t) {
  log.debug('Entering actChain().');
  const nested = {
    sub: 'urn:uuid:person-1',
    act: {
      sub: 'urn:uuid:middle',
      act: { sub: 'urn:uuid:agent-1' }
    }
  };
  const matched = projection.actChainIsAuthority({
    agentId: 'agent-1',
    presentedAct: nested
  });
  const other = projection.actChainIsAuthority({
    agentId: 'agent-9',
    presentedAct: {
      sub: 'urn:uuid:agent-9',
      act: { sub: 'urn:uuid:privileged' }
    }
  });
  const bare = projection.actChainIsAuthority(nested);
  expect(t, matched, BAD_ACT, ACT,
    '6a. an act chain whose innermost subject is the agent is refused');
  expect(t, other, BAD_ACT, ACT,
    '6b. an act chain is refused for a different presenter too');
  expect(t, bare, BAD_ACT, ACT,
    '6c. the act itself is not the presenter');
  log.debug('Leaving actChain().');
}

function tool(t) {
  log.debug('Entering tool().');
  const human = projection.toolAccept({ presentedKind: 'human' });
  const spaced = projection.toolAccept({ presentedKind: ' human ' });
  const agent = projection.toolAccept({ presentedKind: 'agent' });
  const workload = projection.toolAccept({ presentedKind: 'workload' });
  expect(t, human, BAD_HUMAN, HUMAN,
    '7a. a human token is refused at the tool');
  expect(t, spaced, BAD_HUMAN, HUMAN,
    '7b. a human token with surrounding space is the same refusal');
  t.check(agent.ok === true && workload.ok === true && clean(agent) &&
    clean(workload) && agent.errors === undefined,
    '7c. an agent token and a workload token are not a human token',
    JSON.stringify([agent, workload]));
  log.debug('Leaving tool().');
}

function behalf(t) {
  log.debug('Entering behalf().');
  const as = function (over) {
    return issue(relation(over), { semantics: ['impersonation'] });
  };
  const delegated = as({ semantics: ['delegation'] });
  const impersonated = as({ semantics: ['delegation', 'impersonation'] });
  const only = as({ semantics: ['impersonation'] });
  expect(t, delegated, BAD_BEHALF, ON_BEHALF,
    '8a. OnBehalfOf without impersonation is refused');
  t.check(impersonated.ok === true && only.ok === true &&
    clean(impersonated) && clean(only),
    '8b. impersonation allows OnBehalfOf',
    JSON.stringify([impersonated, only]));
  expect(t, issue({}, { semantics: ['impersonation'], relationshipId: '' }),
    NO_REL, NO_RELATIONSHIP,
    '8c. OnBehalfOf without a relationship is refused');
  expect(t, as({ status: 'revoked', semantics: ['impersonation'] }), ENDED,
    REFUSED, '8d. OnBehalfOf on a relationship that has ended is refused');
  log.debug('Leaving behalf().');
}

function workload(t) {
  log.debug('Entering workload().');
  const ask = function (held, scopes) {
    return issue(relation({ scopes: held }), { scopes: scopes });
  };
  const write = ask(['read'], ['write']);
  const wider = ask(['read'], ['read', 'write']);
  const listed = ask(['read', 'admin'], ['read', 'write']);
  const relationshipSet = ask(['read', 'write'], ['read']);
  expect(t, write, NO_HIT, EMPTY,
    '9a. write on a relationship of read is refused');
  t.check(JSON.stringify(write).indexOf('write') < 0 &&
    JSON.stringify(write).indexOf('read') < 0,
    '9b. the refusal is not the requested scope and not the ' +
      'relationship',
    JSON.stringify(write));
  t.check(wider.ok === true && wider.scopes.join(',') === 'read' &&
    clean(wider),
    '9c. a wider request issues the intersection, not the request',
    JSON.stringify(wider));
  t.check(listed.ok === true && listed.scopes.join(',') === 'read' &&
    relationshipSet.ok === true &&
    relationshipSet.scopes.join(',') === 'read',
    '9d. the relationship\'s other scopes are not issued',
    JSON.stringify([listed, relationshipSet]));
  expect(t, issue(relation({ operations: [] })), 'STS-AGENT-0420', REFUSED,
    '9e. a relationship that lists no operations issues nothing');
  log.debug('Leaving workload().');
}

function run(t) {
  log.debug('Entering run().');
  t.log.info('=== 1. the intersection is the grant ===');
  intersection(t);
  t.log.info('=== 2. the delegate is the agent ===');
  delegate(t);
  t.log.info('=== 3. the 257th exchange, and substitution ===');
  exchanges(t);
  t.log.info('=== 4. an agent at its cap ===');
  full(t);
  t.log.info('=== 5. retention ===');
  retention(t);
  t.log.info('=== 6. the act chain is not authority ===');
  actChain(t);
  t.log.info('=== 7. a human token at the tool ===');
  tool(t);
  t.log.info('=== 8. OnBehalfOf ===');
  behalf(t);
  t.log.info('=== 9. the workload grant ===');
  workload(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_tokens',
  describe: 'Agent token projection (#3028): the intersection, the ' +
    '257th exchange, substitution, the act chain, a human token, ' +
    'OnBehalfOf, and a workload grant',
  run: require('./tools/operation_classes').during('read=read',
    run)
};
