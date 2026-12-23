// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_exchange.js
//
// ===========================================================================
// ONE PROJECTION FOR THREE DOORS (#3028, section 9), in process.
//
// The real adapter, calling the real projection. Not a stub and not a
// scan of its source. The four situations differ by subject, actor and
// relationship. A client id is not an agent id. The same agent, session
// and audience are allowed or refused the same way through RFC 8693,
// GNAP and WS-Trust. The act chain is not authority. A human token is
// refused at the tool. OnBehalfOf needs impersonation. A workload grant
// is the intersection. An agent acceptance with no host is the
// missing-host refusal. A call with no agent party is not checked.
// ===========================================================================

delete process.env.CONFIG_FILE;

const exchange = require('../oauth-oidc/agent_exchange');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_exchange',
  level: process.env.LOG_LEVEL || 'info' });

const NO_RELATIONSHIP = 'Name the relationship.';
const NOT_ACTIVE = 'The relationship is not active.';
const EMPTY = 'The intersection of the request and the relationship ' +
  'is empty.';
const NAME_AGENT = 'Name the agent.';
const NOT_DELEGATE = 'That agent is not the delegate.';
const WRONG_AGENT = 'That agent is not the agent of this exchange.';
const WRONG_SESSION =
  'That session is not the session of this exchange.';
const WRONG_AUDIENCE =
  'That audience is not the audience of this exchange.';
const ACT = 'The act chain is not the grant.';
const HUMAN = 'A human token is not accepted at the tool.';
const ON_BEHALF = 'OnBehalfOf requires impersonation.';
const SCOPE = 'The requested scope is outside the relationship.';
const NO_REL = 'STS-AGENT-0105';
const NO_HIT = 'STS-AGENT-0106';
const BAD_AGENT = 'STS-AGENT-0107';
const BAD_SESSION = 'STS-AGENT-0108';
const BAD_AUDIENCE = 'STS-AGENT-0109';
const BAD_ACT = 'STS-AGENT-0110';
const BAD_HUMAN = 'STS-AGENT-0111';
const BAD_BEHALF = 'STS-AGENT-0112';
const BAD_SCOPE = 'STS-AGENT-0113';
const NO_HOST = 'STS-AGENT-0215';
const NAME_HOST = 'Name the agent host.';
const FUTURE = '2099-01-01T00:00:00Z';
const AUDIENCE = 'https://pay.example/';
const OTHER = 'https://other.example/';
const PERSON = 'uid=alice,ou=users,dc=example,dc=com';
const SPONSOR = 'uid=sponsor,ou=users,dc=example,dc=com';
const AGENT = 'urn:uuid:agent-1';
const CHILD = 'urn:uuid:child-1';
const PARENT = 'urn:uuid:parent-1';
const AGENT_DN = 'cn=agent-1,ou=agents,dc=example,dc=com';
const SECRET_DN = 'cn=agent-1,ou=secret-agents,dc=example,dc=com';
const NESTED_DN = 'cn=agent-1,ou=people,ou=agents,dc=example,dc=com';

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
    result.applies === true && errors && errors.length === 1 &&
    errors[0] === sentence && clean(result) &&
    result.scopes === undefined,
    what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function held(t, result, what) {
  log.debug('Entering held().');
  expect(t, result, NO_HOST, NAME_HOST, what);
  log.debug('Leaving held().');
}

function issued(t, result, scopes, what) {
  log.debug('Entering issued().');
  const got = (result && result.scopes || []).join(',');
  t.check(result && result.ok === true && result.applies === true &&
    clean(result) && result.errors === undefined && got === scopes,
    what, JSON.stringify(result));
  log.debug('Leaving issued().');
}

function personOf(t, result, subject, what) {
  log.debug('Entering personOf().');
  t.check(result && result.ok === true && result.applies === false &&
    result.situation === 'person' && result.subject === subject &&
    result.actor === null && result.relationshipId === null &&
    result.scopes === undefined && codeOf(result) === '' &&
    clean(result),
    what, JSON.stringify(result));
  log.debug('Leaving personOf().');
}

function open(t, result, what) {
  log.debug('Entering open().');
  t.check(result && result.ok === true && result.applies === false &&
    result.situation === 'person' && result.actor === null &&
    result.relationshipId === null && result.scopes === undefined &&
    codeOf(result) === '' && clean(result),
    what, JSON.stringify(result));
  log.debug('Leaving open().');
}

function stamp(result) {
  log.debug('Entering stamp().');
  const actor = result && result.actor ? result.actor : null;
  const text = JSON.stringify({
    situation: result && result.situation,
    subject: result && result.subject,
    actor: actor,
    relationshipId: result && result.relationshipId
  });
  log.debug('Leaving stamp().');
  return text;
}

function relation(over) {
  log.debug('Entering relation().');
  const body = {
    delegator: 'urn:uuid:person-1',
    delegate: AGENT,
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

function distinct(t, rows) {
  log.debug('Entering distinct().');
  let ok = rows.length === 4;
  let i = 0;
  while (i < rows.length) {
    let j = i + 1;
    while (j < rows.length) {
      if (rows[i] === rows[j]) {
        ok = false;
      }
      j += 1;
    }
    i += 1;
  }
  t.check(ok, '1e. the four situations differ', JSON.stringify(rows));
  log.debug('Leaving distinct().');
}

function situations(t) {
  log.debug('Entering situations().');
  t.log.info('=== 1. the four situations ===');
  const direct = exchange.evaluate({
    protocol: 'rfc8693',
    clientId: 'portal',
    subject: PERSON,
    sessionId: 's-person',
    audience: AUDIENCE
  });
  const gnapPerson = exchange.evaluate({
    protocol: 'gnap',
    client: { instance_id: 'portal' },
    existing_access_token: { sub: PERSON },
    sessionId: 's-person'
  });
  const trustPerson = exchange.evaluate({
    protocol: 'wstrust',
    element: 'ActAs',
    ActAs: PERSON,
    requester: 'portal',
    sessionId: 's-person',
    appliesTo: AUDIENCE
  });
  personOf(t, direct, PERSON,
    '1a. a person acting directly is not a projection');
  personOf(t, gnapPerson, PERSON,
    '1a. GNAP with no agent is the same person');
  personOf(t, trustPerson, PERSON,
    '1a. WS-Trust ActAs of a person is the same person');
  const ignored = exchange.evaluate({
    clientId: 'portal',
    subject: PERSON,
    sessionId: 's-person',
    audience: AUDIENCE,
    scope: 'payroll.read payroll.pay',
    relationship: relation({ id: 'rel-ignore' })
  });
  personOf(t, ignored, PERSON,
    '1a. a relationship on a person does not become a grant');
  t.check(JSON.stringify(ignored).indexOf('payroll') < 0,
    '1a. that call issues no scope', JSON.stringify(ignored));
  open(t, exchange.evaluate({}),
    '1a. a call with no party is not a refusal');
  open(t, exchange.evaluate({
    clientId: 'portal',
    subject: 'portal'
  }), '1a. the client id as the subject is not an agent');
  open(t, exchange.evaluate({
    clientId: 'portal',
    subject: PERSON,
    act: { sub: PERSON }
  }), '1a. an act chain that names no agent is unchanged');
  const forPerson = exchange.evaluate({
    protocol: 'rfc8693',
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-h2a',
    audience: AUDIENCE,
    scope: 'payroll.read payroll.pay',
    relationship: relation({ id: 'rel-h2a' }),
    exchangeId: 'ax-sit-h2a'
  });
  held(t, forPerson,
    '1b. an agent acting for a person needs a host');
  t.check(forPerson.situation === 'agent-for-person' &&
    forPerson.subject === PERSON && forPerson.actor &&
    forPerson.actor.sub === AGENT &&
    forPerson.relationshipId === 'rel-h2a' &&
    forPerson.scopes === undefined,
    '1b. the actor is the agent and the subject is the person',
    JSON.stringify(forPerson));
  const sponsored = exchange.evaluate({
    protocol: 'rfc8693',
    clientId: 'agent-client',
    agentId: AGENT,
    subject: AGENT,
    sponsor: SPONSOR,
    sessionId: 's-sponsor',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-s2a' }),
    exchangeId: 'ax-sit-sponsor'
  });
  held(t, sponsored,
    '1c. an agent acting for its sponsor needs a host');
  t.check(sponsored.situation === 'agent-for-sponsor' &&
    sponsored.subject === AGENT && sponsored.actor &&
    sponsored.actor.sub === SPONSOR &&
    sponsored.relationshipId === 'rel-s2a',
    '1c. the subject is the agent and the actor is the sponsor',
    JSON.stringify(sponsored));
  const alone = exchange.evaluate({
    protocol: 'rfc8693',
    clientId: 'agent-client',
    agentId: AGENT,
    subject: AGENT,
    sessionId: 's-sponsor-none',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-s2a-none' }),
    exchangeId: 'ax-sit-sponsor-none'
  });
  held(t, alone,
    '1c. an agent with no named sponsor still needs a host');
  t.check(alone.ok === false &&
    alone.situation === 'agent-for-sponsor' &&
    alone.subject === AGENT && alone.actor === null &&
    alone.relationshipId === 'rel-s2a-none',
    '1c. a sponsor who is not named is no actor',
    JSON.stringify(alone));
  const chain = {
    sub: CHILD,
    token: 'secret-token',
    act: { sub: PARENT, raw: 'nope' }
  };
  const nested = exchange.evaluate({
    protocol: 'rfc8693',
    clientId: 'agent-client',
    agentId: CHILD,
    subject: PERSON,
    act: chain,
    sessionId: 's-a2a',
    audience: AUDIENCE,
    scope: 'payroll.read payroll.pay',
    relationship: relation({ id: 'rel-leaf', delegate: CHILD }),
    exchangeId: 'ax-sit-a2a'
  });
  held(t, nested,
    '1d. an agent acting for an agent needs a host');
  t.check(nested.situation === 'agent-for-agent' &&
    nested.subject === PERSON && nested.actor &&
    nested.actor.sub === CHILD && nested.actor.act &&
    nested.actor.act.sub === PARENT &&
    nested.relationshipId === 'rel-leaf' &&
    JSON.stringify(nested).indexOf('secret-token') < 0,
    '1d. the actor is the nested chain and the subject is original',
    JSON.stringify(nested));
  const urnAlone = exchange.evaluate({
    clientId: 'agent-client',
    subject: { sub: AGENT, kind: 'person' },
    sessionId: 's-urn',
    audience: AUDIENCE,
    scope: 'payroll.read',
    exchangeId: 'ax-urn-sub'
  });
  expect(t, urnAlone, NO_REL, NO_RELATIONSHIP,
    '1d. a urn:uuid subject with no relationship is refused');
  t.check(urnAlone.situation !== 'person',
    '1d. kind person does not make a urn:uuid subject a person',
    JSON.stringify(urnAlone));
  distinct(t, [
    stamp(direct), stamp(forPerson), stamp(sponsored), stamp(nested)
  ]);
  log.debug('Leaving situations().');
}

function clientNotAgent(t) {
  log.debug('Entering clientNotAgent().');
  t.log.info('=== 2. a client id is not an agent id ===');
  const missing = exchange.evaluate({
    protocol: 'rfc8693',
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's1',
    audience: AUDIENCE,
    scope: 'payroll.read',
    exchangeId: 'ax-nore'
  });
  expect(t, missing, NO_REL, NO_RELATIONSHIP,
    '2a. client id plus the agent urn still needs a relationship');
  const hole = exchange.evaluate({
    clientId: 'agent-client',
    agentId: 'agent-client',
    subject: PERSON,
    sessionId: 's1',
    audience: AUDIENCE,
    relationship: relation({
      id: 'rel-hole',
      delegate: 'urn:uuid:agent-client'
    }),
    exchangeId: 'ax-hole'
  });
  expect(t, hole, BAD_AGENT, NAME_AGENT,
    '2b. the client id in the agent slot is not the delegate');
  const sameUrn = exchange.evaluate({
    clientId: AGENT,
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-eq',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-eq' }),
    exchangeId: 'ax-eq-urn'
  });
  expect(t, sameUrn, BAD_AGENT, NAME_AGENT,
    '2c. an agent urn passed as the client id is still not the agent');
  const named = exchange.evaluate({
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-named',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-named' }),
    exchangeId: 'ax-named'
  });
  held(t, named,
    '2d. the urn, not the client id, is the agent, and it needs a host');
  t.check(named.actor && named.actor.sub === AGENT &&
    named.actor.sub !== 'agent-client',
    '2d. the actor is the urn', JSON.stringify(named));
  log.debug('Leaving clientNotAgent().');
}

// What an exchange of this token id was issued as. Its host is not known
// here, so nothing is issued and nothing would be bound.
function bind(id, session) {
  log.debug('Entering bind().');
  require('../common/agent_projection').deps.exchanges.put(id, { id: id,
    agentId: 'agent-1', sessionId: session, audience: AUDIENCE,
    boundAt: Date.now(), expiresAt: Date.now() + 60000 });
  log.debug('Leaving bind().');
}

function sameDoor(t) {
  log.debug('Entering sameDoor().');
  t.log.info('=== 3. the three doors share one projection ===');
  const relationship = relation({ id: 'rel-same' });
  const rfc = exchange.evaluate({
    protocol: 'rfc8693',
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-same',
    audience: AUDIENCE,
    scope: 'payroll.read payroll.pay',
    relationship: relationship,
    exchangeId: 'ax-same'
  });
  const gnap = exchange.evaluate({
    protocol: 'gnap',
    client: { instance_id: 'agent-client' },
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-same',
    access: [{
      actions: ['payroll.read', 'payroll.pay'],
      locations: [AUDIENCE]
    }],
    relationship: relationship,
    exchangeId: 'ax-same'
  });
  const trust = exchange.evaluate({
    protocol: 'wstrust',
    element: 'ActAs',
    ActAs: PERSON,
    requester: 'agent-client',
    agentId: AGENT,
    sessionId: 's-same',
    appliesTo: AUDIENCE,
    scope: 'payroll.read payroll.pay',
    relationship: relationship,
    exchangeId: 'ax-same'
  });
  held(t, rfc, '3a. RFC 8693 with an agent needs a host');
  held(t, gnap, '3a. GNAP with an agent needs a host');
  held(t, trust, '3a. WS-Trust ActAs with an agent needs a host');
  t.check(stamp(rfc) === stamp(gnap) && stamp(rfc) === stamp(trust) &&
    rfc.scopes === undefined,
    '3a. the three doors record the same situation',
    JSON.stringify([stamp(rfc), stamp(gnap), stamp(trust)]));
  bind('ax-same', 's-same');
  const otherAgent = exchange.evaluate({
    protocol: 'gnap',
    client: { instance_id: 'agent-client' },
    agentId: 'urn:uuid:agent-2',
    subject: PERSON,
    sessionId: 's-same',
    access: [{
      actions: ['payroll.read'],
      locations: [AUDIENCE]
    }],
    relationship: relationship,
    exchangeId: 'ax-same'
  });
  expect(t, otherAgent, BAD_AGENT, WRONG_AGENT,
    '3b. GNAP at another agent is the exchange refusal');
  const otherSession = exchange.evaluate({
    protocol: 'wstrust',
    element: 'ActAs',
    ActAs: PERSON,
    requester: 'agent-client',
    agentId: AGENT,
    sessionId: 's2',
    appliesTo: AUDIENCE,
    scope: 'payroll.read',
    relationship: relationship,
    exchangeId: 'ax-same'
  });
  expect(t, otherSession, BAD_SESSION, WRONG_SESSION,
    '3c. WS-Trust at another session is the exchange refusal');
  const otherAudience = exchange.evaluate({
    protocol: 'rfc8693',
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-same',
    audience: OTHER,
    scope: 'payroll.read',
    relationship: relationship,
    exchangeId: 'ax-same'
  });
  expect(t, otherAudience, BAD_AUDIENCE, WRONG_AUDIENCE,
    '3d. another audience is the exchange refusal, not the empty set');
  const payRfc = exchange.evaluate({
    protocol: 'rfc8693',
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-pay',
    audience: AUDIENCE,
    scope: 'payroll.pay',
    relationship: relation({ id: 'rel-pay-rfc' }),
    exchangeId: 'ax-pay-rfc'
  });
  const payGnap = exchange.evaluate({
    protocol: 'gnap',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-pay-g',
    access: [{ actions: ['payroll.pay'], locations: [AUDIENCE] }],
    relationship: relation({ id: 'rel-pay-gnap' }),
    exchangeId: 'ax-pay-gnap'
  });
  expect(t, payRfc, NO_HIT, EMPTY,
    '3e. payroll.pay through RFC 8693 is empty');
  expect(t, payGnap, NO_HIT, EMPTY,
    '3e. payroll.pay through GNAP is empty');
  t.check(JSON.stringify(payRfc).indexOf('payroll.pay') < 0 &&
    JSON.stringify(payRfc).indexOf('payroll.read') < 0 &&
    JSON.stringify(payGnap).indexOf('payroll.pay') < 0 &&
    JSON.stringify(payGnap).indexOf('payroll.read') < 0,
    '3e. the refusal is not the request and not the relationship',
    JSON.stringify([payRfc, payGnap]));
  const noRfc = exchange.evaluate({
    protocol: 'rfc8693',
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-miss',
    audience: AUDIENCE
  });
  const noGnap = exchange.evaluate({
    protocol: 'gnap',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-miss',
    access: [{ actions: ['payroll.read'], locations: [AUDIENCE] }]
  });
  const noTrust = exchange.evaluate({
    protocol: 'wstrust',
    element: 'ActAs',
    ActAs: PERSON,
    agentId: AGENT,
    sessionId: 's-miss',
    appliesTo: AUDIENCE
  });
  expect(t, noRfc, NO_REL, NO_RELATIONSHIP,
    '3f. RFC 8693 without a relationship is refused');
  expect(t, noGnap, NO_REL, NO_RELATIONSHIP,
    '3f. GNAP without a relationship is the same refusal');
  expect(t, noTrust, NO_REL, NO_RELATIONSHIP,
    '3f. WS-Trust without a relationship is the same refusal');
  const byResource = exchange.evaluate({
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-res',
    resource: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-res' }),
    exchangeId: 'ax-res'
  });
  held(t, byResource,
    '3g. naming the audience by resource still needs a host');
  log.debug('Leaving sameDoor().');
}

function chain(t) {
  log.debug('Entering chain().');
  t.log.info('=== 4. the act chain is not authority ===');
  const inner = exchange.evaluate({
    clientId: 'agent-client',
    subject: PERSON,
    act: { sub: CHILD, act: { sub: PARENT } },
    sessionId: 's-chain',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-parent', delegate: PARENT }),
    exchangeId: 'ax-chain-inner'
  });
  expect(t, inner, BAD_ACT, ACT,
    '4a. the innermost act is not the agent');
  const switched = exchange.evaluate({
    clientId: 'agent-client',
    agentId: CHILD,
    subject: PERSON,
    act: { sub: CHILD, act: { sub: PARENT } },
    sessionId: 's-chain-2',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-parent-2', delegate: PARENT }),
    exchangeId: 'ax-chain-child'
  });
  expect(t, switched, BAD_AGENT, NOT_DELEGATE,
    '4b. the chain does not switch the agent to its parent');
  log.debug('Leaving chain().');
}

function human(t) {
  log.debug('Entering human().');
  t.log.info('=== 5. a human token at the tool ===');
  const live = relation({ id: 'rel-human' });
  const refused = exchange.evaluate({
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-human',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: live,
    exchangeId: 'ax-human',
    presentedKind: 'human'
  });
  const spaced = exchange.evaluate({
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-human',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: live,
    exchangeId: 'ax-human-2',
    presentedKind: ' human '
  });
  expect(t, refused, BAD_HUMAN, HUMAN,
    '5a. a human token is refused at the tool');
  expect(t, spaced, BAD_HUMAN, HUMAN,
    '5b. surrounding space is the same human token');
  const later = exchange.evaluate({
    clientId: 'agent-client',
    agentId: 'urn:uuid:agent-2',
    subject: PERSON,
    sessionId: 's-human',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: live,
    exchangeId: 'ax-human'
  });
  expect(t, later, BAD_AGENT, NOT_DELEGATE,
    '5c. the human refusal did not store the exchange');
  const agentKind = exchange.evaluate({
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-kind',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-kind' }),
    exchangeId: 'ax-kind-agent',
    presentedKind: 'agent'
  });
  held(t, agentKind,
    '5d. an agent token is not a human token, and it needs a host');
  log.debug('Leaving human().');
}

function behalf(t) {
  log.debug('Entering behalf().');
  t.log.info('=== 6. OnBehalfOf ===');
  const delegated = exchange.evaluate({
    protocol: 'wstrust',
    element: 'OnBehalfOf',
    OnBehalfOf: PERSON,
    requester: 'agent-client',
    agentId: AGENT,
    sessionId: 's-obo',
    appliesTo: AUDIENCE,
    scope: 'payroll.read payroll.pay',
    relationship: relation({
      id: 'rel-obo',
      semantics: ['delegation']
    }),
    exchangeId: 'ax-obo'
  });
  expect(t, delegated, BAD_BEHALF, ON_BEHALF,
    '6a. OnBehalfOf without impersonation is refused');
  t.check(delegated.scopes === undefined,
    '6a. the intersection is not issued beside the refusal',
    JSON.stringify(delegated));
  const allowed = exchange.evaluate({
    protocol: 'wstrust',
    element: 'OnBehalfOf',
    OnBehalfOf: PERSON,
    requester: 'agent-client',
    agentId: AGENT,
    sessionId: 's-obo-ok',
    appliesTo: AUDIENCE,
    scope: 'payroll.read payroll.pay',
    relationship: relation({
      id: 'rel-obo-ok',
      semantics: ['delegation', 'impersonation']
    }),
    exchangeId: 'ax-obo-ok'
  });
  held(t, allowed,
    '6b. impersonation allows OnBehalfOf, and the agent needs a host');
  const missing = exchange.evaluate({
    protocol: 'wstrust',
    element: 'OnBehalfOf',
    OnBehalfOf: PERSON,
    agentId: AGENT,
    sessionId: 's-obo-miss',
    appliesTo: AUDIENCE,
    exchangeId: 'ax-obo-miss'
  });
  expect(t, missing, NO_REL, NO_RELATIONSHIP,
    '6c. OnBehalfOf without a relationship is refused');
  const personBehalf = exchange.evaluate({
    protocol: 'wstrust',
    element: 'OnBehalfOf',
    OnBehalfOf: PERSON,
    requester: 'portal',
    sessionId: 's-obo-person'
  });
  personOf(t, personBehalf, PERSON,
    '6d. OnBehalfOf of a person is not an agent impersonation');
  const actAs = exchange.evaluate({
    protocol: 'wstrust',
    element: 'ActAs',
    ActAs: PERSON,
    requester: 'agent-client',
    agentId: AGENT,
    sessionId: 's-actas',
    appliesTo: AUDIENCE,
    scope: 'payroll.read payroll.pay',
    relationship: relation({
      id: 'rel-actas',
      semantics: ['delegation']
    }),
    exchangeId: 'ax-actas-fresh'
  });
  held(t, actAs,
    '6e. ActAs does not require impersonation, and it needs a host');
  log.debug('Leaving behalf().');
}

function workload(t) {
  log.debug('Entering workload().');
  t.log.info('=== 7. the workload grant is the intersection ===');
  const write = exchange.evaluate({
    relationship: relation({ id: 'rel-w', scopes: ['read'] }),
    requestedScope: 'write'
  });
  const wider = exchange.evaluate({
    relationship: relation({ id: 'rel-wider', scopes: ['read'] }),
    requestedScope: 'read write'
  });
  const kept = exchange.evaluate({
    relationship: relation({
      id: 'rel-kept',
      scopes: ['read', 'write']
    }),
    requestedScope: 'read'
  });
  const missing = exchange.evaluate({ requestedScope: 'read' });
  expect(t, write, BAD_SCOPE, SCOPE,
    '7a. write on a relationship of read is refused');
  t.check(JSON.stringify(write).indexOf('write') < 0 &&
    JSON.stringify(write).indexOf('read') < 0,
    '7b. the refusal is not the requested scope and not the ' +
      'relationship',
    JSON.stringify(write));
  issued(t, wider, 'read',
    '7c. a wider request issues the intersection');
  t.check(wider.scopes.indexOf('write') < 0 &&
    kept.ok === true && kept.scopes.join(',') === 'read' &&
    kept.scopes.indexOf('write') < 0,
    '7d. the relationship\'s other scopes are not issued',
    JSON.stringify([wider, kept]));
  expect(t, missing, NO_REL, NO_RELATIONSHIP,
    '7e. a workload grant without a relationship is refused');
  const client = exchange.evaluate({
    clientId: 'c',
    agentId: 'c',
    requestedScope: 'read',
    relationship: relation({ id: 'rel-wc', scopes: ['read'] })
  });
  expect(t, client, BAD_AGENT, NAME_AGENT,
    '7f. a client id is not granted the workload scope');
  const clientWrite = exchange.evaluate({
    clientId: 'c',
    agentId: 'c',
    requestedScope: 'write',
    relationship: relation({ id: 'rel-wc2', scopes: ['read'] })
  });
  expect(t, clientWrite, BAD_SCOPE, SCOPE,
    '7f. a scope outside the relationship is still that refusal');
  const bound = exchange.evaluate({
    protocol: 'wag',
    clientId: 'agent-client',
    agentId: AGENT,
    subject: AGENT,
    sessionId: 's-wag',
    audience: AUDIENCE,
    requestedScope: 'read write',
    relationship: relation({ id: 'rel-wag', scopes: ['read'] }),
    exchangeId: 'ax-wag'
  });
  held(t, bound,
    '7g. a workload grant for an agent needs a host');
  t.check(bound.scopes === undefined,
    '7g. the wider scope is not copied out', JSON.stringify(bound));
  bind('ax-wag', 's-wag');
  const swapped = exchange.evaluate({
    protocol: 'rfc8693',
    clientId: 'agent-client',
    agentId: 'urn:uuid:agent-2',
    subject: PERSON,
    sessionId: 's-wag',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-wag', scopes: ['read'] }),
    exchangeId: 'ax-wag'
  });
  expect(t, swapped, BAD_AGENT, WRONG_AGENT,
    '7h. the workload exchange is the same store as token exchange');
  log.debug('Leaving workload().');
}

function subjectForm(t) {
  log.debug('Entering subjectForm().');
  t.log.info('=== 8. which names are agents ===');
  const secret = exchange.evaluate({
    clientId: 'agent-client',
    agentId: SECRET_DN,
    subject: PERSON,
    sessionId: 's-sec',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({}),
    exchangeId: 'ax-sec'
  });
  expect(t, secret, BAD_AGENT, NAME_AGENT,
    '8a. ou=secret-agents is not an agent');
  const nested = exchange.evaluate({
    clientId: 'agent-client',
    agentId: NESTED_DN,
    subject: PERSON,
    sessionId: 's-nested',
    audience: AUDIENCE,
    relationship: relation({}),
    exchangeId: 'ax-nested'
  });
  expect(t, nested, BAD_AGENT, NAME_AGENT,
    '8b. ou=agents as an ancestor is not the agent OU');
  open(t, exchange.evaluate({
    clientId: 'portal',
    subject: SECRET_DN
  }), '8c. that DN as a subject is not an agent party');
  const unnamed = exchange.evaluate({
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-noid',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({}),
    exchangeId: 'ax-noid'
  });
  expect(t, unnamed, NO_REL, NO_RELATIONSHIP,
    '8d. a relationship with no id is not named');
  const idle = exchange.evaluate({
    clientId: 'agent-client',
    agentId: AGENT,
    subject: PERSON,
    sessionId: 's-idle',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-idle', status: 'revoked' }),
    exchangeId: 'ax-idle'
  });
  expect(t, idle, NO_REL, NOT_ACTIVE,
    '8e. a relationship that is not active is refused');
  const byDn = exchange.evaluate({
    clientId: 'agent-client',
    agentId: AGENT_DN,
    subject: PERSON,
    sessionId: 's-dn',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-dn' }),
    exchangeId: 'ax-dn'
  });
  held(t, byDn,
    '8f. a DN under ou=agents is the delegate, and it needs a host');
  const folded = exchange.evaluate({
    clientId: 'agent-client',
    agentId: 'cn=agent-1,OU=Agents,dc=example,dc=com',
    subject: PERSON,
    sessionId: 's-dn-2',
    audience: AUDIENCE,
    scope: 'payroll.read',
    relationship: relation({ id: 'rel-dn-2' }),
    exchangeId: 'ax-dn-case'
  });
  held(t, folded,
    '8f. the agent OU is compared folded, and it needs a host');
  const subjectDn = exchange.evaluate({
    clientId: 'agent-client',
    subject: AGENT_DN,
    sessionId: 's-sub-dn',
    audience: AUDIENCE,
    scope: 'payroll.read'
  });
  expect(t, subjectDn, NO_REL, NO_RELATIONSHIP,
    '8g. an ou=agents subject with no relationship is refused');
  log.debug('Leaving subjectForm().');
}

function run(t) {
  log.debug('Entering run().');
  situations(t);
  clientNotAgent(t);
  sameDoor(t);
  chain(t);
  human(t);
  behalf(t);
  workload(t);
  subjectForm(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_exchange',
  describe: 'Agent token exchange (#3028 section 9): one projection ' +
    'for RFC 8693, GNAP and WS-Trust, the four situations, and the ' +
    'client id not being an agent',
  run: run
};
