// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_grants.js
//
// ===========================================================================
// WAG AND ID-JAG, THE PURE CHECKS (#3028, section 20), in process.
//
// The real modules, not a stub and not a scan of their source.
// payroll.write against payroll.read is refused, and the refusal is
// not the requested scope. A wider ask is not what is issued. A future
// nbf or iat is refused. A missing holder confirmation is refused.
// An identity assertion's client id is a credential: equalling the
// delegate, the delegator, or the relationship id does not select the
// agent. The agent is agentId, on a live human-to-agent relationship.
// ===========================================================================

delete process.env.CONFIG_FILE;

const grant = require('../oauth-oidc/agent_workload_grant');
const assertion = require('../oauth-oidc/agent_identity_assertion');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_grants',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const PERSON = 'uid=alice,ou=users,' + BASE;
const PERSON_FOLD = 'UID=Alice,OU=Users,DC=Example,DC=Com';
const NESTED = 'uid=carol,ou=users,ou=agents,' + BASE;
const GROUP = 'cn=staff,ou=groups,' + BASE;
const APP = 'cn=payroll,ou=applications,' + BASE;
const SECRET = 'cn=carol,ou=secret-agents,' + BASE;
const SMITH = 'cn=carol,ou=agentsmith,' + BASE;
const AGENT = 'urn:uuid:00000000-0000-4000-8000-00000000000a';
const AGENT_FOLD = 'URN:UUID:00000000-0000-4000-8000-00000000000A';
const OTHER = 'urn:uuid:00000000-0000-4000-8000-00000000000b';
const AGENT_DN = 'cn=00000000-0000-4000-8000-00000000000a,ou=agents,' +
  BASE;
const NAMED_DN = 'cn=payroll-bot,ou=agents,' + BASE;
const PREFIX = 'cn=00000000-0000-4000-8000-00000000000a,';
const CLIENT = 'payroll-client';
const READ = 'payroll.read';
const WRITE = 'payroll.write';
const ADMIN = 'payroll.admin';
const PAY = 'https://payroll.example/api';
const OTHER_AUD = 'https://other.example/api';
const EVIL = 'https://evil.example/api';
const JKT = 'holder-thumbprint-abc';
const NOW = Date.parse('2026-06-01T00:00:00Z');
const NOW_MS = 1766000000000;
const FUTURE_S = 1800000000;
const PAST_S = 1700000000;
const FUTURE = '2099-01-01T00:00:00Z';
const PAST = '2000-01-01T00:00:00Z';
const FUTURE_AT = '2099-01-01T00:00:00Z';

const NAME_RELATIONSHIP = 'Name the relationship.';
const NOT_LIVE = 'The relationship is not live.';
const SCOPE = 'The requested scope is outside the relationship.';
const AUDIENCE = 'The requested audience is outside the relationship.';
const JKT_SENTENCE = 'Name the holder confirmation.';
const NBF_FUTURE = 'The not-before time is in the future.';
const NBF_BAD = 'The not-before time cannot be read.';
const IAT_FUTURE = 'The issued-at time is in the future.';
const IAT_BAD = 'The issued-at time cannot be read.';
const DELEGATE = 'Name the agent the grant is for.';
const CLIENT_SENTENCE = 'Name the client credential.';
const AGENT_SENTENCE = 'Name the agent.';
const MATCH = 'The named agent is not the delegate.';
const PERSON_SENTENCE = 'The delegator is not a person.';
const NOT_AGENT = 'The delegate is not an agent.';

const MISSING_RELATIONSHIP = 'STS-AGENT-0275';
const NOT_LIVE_CODE = 'STS-AGENT-0276';
const SCOPE_CODE = 'STS-AGENT-0277';
const AUDIENCE_CODE = 'STS-AGENT-0278';
const JKT_CODE = 'STS-AGENT-0279';
const NBF_CODE = 'STS-AGENT-0280';
const IAT_CODE = 'STS-AGENT-0281';
const DELEGATE_CODE = 'STS-AGENT-0282';
const CLIENT_CODE = 'STS-AGENT-0283';
const AGENT_CODE = 'STS-AGENT-0284';
const RELATIONSHIP_CODE = 'STS-AGENT-0285';
const MATCH_CODE = 'STS-AGENT-0286';
const ASSERTION_JKT = 'STS-AGENT-0287';
const PERSON_CODE = 'STS-AGENT-0288';
const NOT_AGENT_CODE = 'STS-AGENT-0289';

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
    clean(result) && result.scopes === undefined &&
    result.audiences === undefined && result.stsAgent === undefined &&
    result.agentId === undefined && result.authority !== true,
    what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function relationship(extra) {
  log.debug('Entering relationship().');
  const row = {
    id: 'rel-1',
    delegator: PERSON,
    delegate: AGENT,
    sponsor: 'uid=bob,ou=users,' + BASE,
    scopes: [READ],
    audiences: [PAY],
    status: 'active',
    expiresAt: FUTURE
  };
  const over = extra || {};
  Object.keys(over).forEach(function (key) {
    row[key] = over[key];
  });
  log.debug('Leaving relationship().');
  return row;
}

function issue(extra) {
  log.debug('Entering issue().');
  const body = {
    relationship: relationship(),
    requestedScope: READ,
    requestedAudience: PAY,
    holderJkt: JKT,
    now: NOW
  };
  const over = extra || {};
  Object.keys(over).forEach(function (key) {
    body[key] = over[key];
  });
  const result = grant.issue(body);
  log.debug('Leaving issue().');
  return result;
}

function map(extra) {
  log.debug('Entering map().');
  const body = {
    clientId: CLIENT,
    agentId: AGENT,
    relationship: relationship(),
    holderJkt: JKT,
    now: NOW
  };
  const over = extra || {};
  Object.keys(over).forEach(function (key) {
    body[key] = over[key];
  });
  const result = assertion.map(body);
  log.debug('Leaving map().');
  return result;
}

function workload(t) {
  log.debug('Entering workload().');
  const write = issue({ requestedScope: WRITE });
  const wider = issue({ requestedScope: READ + ' ' + WRITE });
  const listed = issue({
    relationship: relationship({ scopes: [READ, ADMIN] }),
    requestedScope: [READ, WRITE]
  });
  const kept = issue({
    relationship: relationship({ scopes: [READ, WRITE] }),
    requestedScope: READ
  });
  const order = issue({
    relationship: relationship({
      scopes: [ADMIN, READ],
      audiences: [OTHER_AUD, PAY]
    }),
    requestedScope: [READ, ADMIN],
    requestedAudience: [PAY, OTHER_AUD]
  });
  const shared = relationship({ scopes: [READ, ADMIN] });
  const copied = issue({
    relationship: shared,
    requestedScope: READ + ' ' + ADMIN
  });
  const caseFold = issue({ requestedScope: 'Payroll.Read' });
  const prefix = issue({ requestedScope: 'payroll' });
  const missingScope = issue({ requestedScope: undefined });
  const missingAudience = issue({
    requestedAudience: undefined,
    relationship: relationship({ audiences: [PAY, OTHER_AUD] })
  });
  const otherAudience = issue({ requestedAudience: EVIL });
  const partialAudience = issue({
    relationship: relationship({ audiences: [PAY, OTHER_AUD] }),
    requestedAudience: PAY + ' ' + EVIL
  });
  const noJkt = issue({ holderJkt: undefined });
  const blankJkt = issue({ holderJkt: '   ' });
  const futureNbf = issue({ nbf: FUTURE_AT });
  const futureIat = issue({ iat: FUTURE_AT, nbf: PAST });
  const futureSeconds = issue({
    now: NOW_MS,
    nbf: FUTURE_S,
    relationship: relationship({ expiresAt: FUTURE_AT })
  });
  const pastSeconds = issue({
    now: NOW_MS,
    nbf: PAST_S,
    iat: PAST_S,
    relationship: relationship({ expiresAt: FUTURE_AT })
  });
  const badNbf = issue({ nbf: 'tomorrow' });
  const badIat = issue({ iat: 'tomorrow' });
  const equalNow = issue({ nbf: NOW, iat: NOW });
  const idle = issue({
    relationship: relationship({ status: 'revoked' })
  });
  const suspended = issue({
    relationship: relationship({ status: 'suspended' })
  });
  const expired = issue({
    relationship: relationship({ expiresAt: PAST })
  });
  const noExpiry = issue({
    relationship: relationship({ expiresAt: undefined })
  });
  const noDelegate = issue({
    relationship: relationship({ delegate: '' })
  });
  const planted = issue({ agentId: OTHER });
  const absent = grant.issue({
    requestedScope: READ,
    holderJkt: JKT,
    now: NOW
  });
  const none = grant.issue(null);

  expect(t, write, SCOPE_CODE, SCOPE,
    '1a. payroll.write on payroll.read is refused');
  t.check(JSON.stringify(write).indexOf(WRITE) < 0 &&
    JSON.stringify(write).indexOf(READ) < 0,
    '1b. the refusal is not the requested scope and not the ' +
      'relationship',
    JSON.stringify(write));
  t.check(wider.ok === true && wider.scopes.join(' ') === READ &&
    wider.scopes.indexOf(WRITE) < 0 && wider.authority !== true,
    '1c. a wider request issues the intersection, not the request',
    JSON.stringify(wider));
  t.check(listed.ok === true && listed.scopes.join(' ') === READ &&
    kept.ok === true && kept.scopes.join(' ') === READ &&
    kept.scopes.indexOf(WRITE) < 0,
    '1d. the relationship\'s other scopes are not issued',
    JSON.stringify([listed, kept]));
  t.check(order.ok === true && order.scopes.join(',') ===
    ADMIN + ',' + READ &&
    order.audiences.join(',') === OTHER_AUD + ',' + PAY,
    '1e. the intersection keeps the relationship\'s order',
    JSON.stringify(order));
  if (copied.ok === true) {
    copied.scopes.push(WRITE);
  }
  t.check(copied.ok === true && shared.scopes.join(',') ===
    READ + ',' + ADMIN && shared.scopes.indexOf(WRITE) < 0 &&
    copied.scopes.indexOf(WRITE) >= 0,
    '1f. the issued list is not the relationship\'s array',
    JSON.stringify({
      issued: copied.scopes,
      stored: shared.scopes
    }));
  expect(t, caseFold, SCOPE_CODE, SCOPE,
    '1g. a scope compared in another case is outside');
  expect(t, prefix, SCOPE_CODE, SCOPE,
    '1h. a prefix of a scope is outside');
  expect(t, missingScope, SCOPE_CODE, SCOPE,
    '1i. a missing requested scope is not the relationship\'s list');
  expect(t, missingAudience, AUDIENCE_CODE, AUDIENCE,
    '1j. a missing requested audience is not the relationship\'s list');
  expect(t, otherAudience, AUDIENCE_CODE, AUDIENCE,
    '1k. an audience the relationship does not name is refused');
  t.check(JSON.stringify(otherAudience).indexOf(EVIL) < 0,
    '1l. the refused audience is not copied onto the result',
    JSON.stringify(otherAudience));
  t.check(partialAudience.ok === true &&
    partialAudience.audiences.join(' ') === PAY &&
    partialAudience.audiences.indexOf(EVIL) < 0,
    '1m. a wider audience issues the intersection',
    JSON.stringify(partialAudience));
  expect(t, noJkt, JKT_CODE, JKT_SENTENCE,
    '1n. a missing holder confirmation is refused');
  expect(t, blankJkt, JKT_CODE, JKT_SENTENCE,
    '1o. a blank holder confirmation is refused');
  expect(t, futureNbf, NBF_CODE, NBF_FUTURE,
    '1p. a not-before time in the future is refused');
  expect(t, futureIat, IAT_CODE, IAT_FUTURE,
    '1q. an issued-at time in the future is refused');
  expect(t, futureSeconds, NBF_CODE, NBF_FUTURE,
    '1r. a future not-before in seconds is refused against a ' +
      'millisecond clock');
  t.check(pastSeconds.ok === true && pastSeconds.scopes.join(' ') === READ,
    '1s. a past not-before in seconds is not a future time',
    JSON.stringify(pastSeconds));
  expect(t, badNbf, NBF_CODE, NBF_BAD,
    '1t. an unreadable not-before time is refused');
  expect(t, badIat, IAT_CODE, IAT_BAD,
    '1u. an unreadable issued-at time is refused');
  t.check(equalNow.ok === true && equalNow.stsAgent === AGENT &&
    equalNow.holderJkt === undefined && equalNow.requestedScope === undefined,
    '1v. a time equal to now is usable, and the ask is not copied',
    JSON.stringify(equalNow));
  expect(t, idle, NOT_LIVE_CODE, NOT_LIVE,
    '1w. a revoked relationship is refused');
  expect(t, suspended, NOT_LIVE_CODE, NOT_LIVE,
    '1x. a suspended relationship is refused');
  expect(t, expired, NOT_LIVE_CODE, NOT_LIVE,
    '1y. an expired relationship is refused');
  expect(t, noExpiry, NOT_LIVE_CODE, NOT_LIVE,
    '1z. a relationship with no expiry is refused');
  expect(t, noDelegate, DELEGATE_CODE, DELEGATE,
    '1aa. a relationship with no delegate is refused');
  t.check(planted.ok === true && planted.stsAgent === AGENT &&
    planted.stsAgent !== OTHER && planted.scopes.join(' ') === READ &&
    planted.audiences.join(' ') === PAY,
    '1ab. stsAgent is the delegate, not a request field',
    JSON.stringify(planted));
  expect(t, absent, MISSING_RELATIONSHIP, NAME_RELATIONSHIP,
    '1ac. a workload grant without a relationship is refused');
  expect(t, none, MISSING_RELATIONSHIP, NAME_RELATIONSHIP,
    '1ad. a workload grant without an input is refused');
  const optional = issue({
    holderJkt: undefined,
    holderRequired: false
  });
  const stillRequired = issue({
    holderJkt: undefined,
    holderRequired: true
  });
  const blankOptional = issue({
    holderJkt: '   ',
    holderRequired: false
  });
  const futureUnbound = issue({
    holderJkt: undefined,
    holderRequired: false,
    nbf: FUTURE_AT
  });
  const widerUnbound = issue({
    holderJkt: undefined,
    holderRequired: false,
    requestedScope: READ + ' ' + WRITE
  });
  t.check(optional.ok === true && optional.scopes.join(' ') === READ &&
    optional.audiences.join(' ') === PAY &&
    optional.stsAgent === AGENT && optional.holderJkt === undefined,
    '1ae. a realm that does not require a proof does not refuse a ' +
      'missing confirmation',
    JSON.stringify(optional));
  expect(t, stillRequired, JKT_CODE, JKT_SENTENCE,
    '1af. holderRequired true still refuses a missing confirmation');
  t.check(blankOptional.ok === true &&
    blankOptional.scopes.join(' ') === READ,
    '1ag. a blank confirmation is not required when the realm does ' +
      'not require a proof',
    JSON.stringify(blankOptional));
  expect(t, futureUnbound, NBF_CODE, NBF_FUTURE,
    '1ah. a missing confirmation does not skip a future not-before');
  t.check(widerUnbound.ok === true &&
    widerUnbound.scopes.join(' ') === READ &&
    widerUnbound.scopes.indexOf(WRITE) < 0,
    '1ai. a missing confirmation does not widen the scope',
    JSON.stringify(widerUnbound));
  log.debug('Leaving workload().');
}

function identity(t) {
  log.debug('Entering identity().');
  const mapped = map();
  const otherClient = map({ clientId: 'other-client' });
  const clientIsDelegate = map({
    clientId: AGENT,
    agentId: OTHER
  });
  const clientIsPerson = map({
    clientId: PERSON,
    agentId: undefined
  });
  const clientIsScope = map({
    clientId: READ,
    agentId: ''
  });
  const clientIsId = map({ clientId: 'rel-1', agentId: OTHER });
  const clientIsIdAndAgent = map({ clientId: 'rel-1' });
  const clientEqualsAgent = map({ clientId: AGENT, agentId: AGENT });
  const folded = map({ agentId: AGENT_FOLD });
  const byDn = map({
    agentId: AGENT,
    relationship: relationship({ delegate: AGENT_DN })
  });
  const named = map({
    agentId: NAMED_DN,
    relationship: relationship({ delegate: NAMED_DN })
  });
  const prefix = map({
    agentId: PREFIX,
    relationship: relationship({ delegate: AGENT_DN })
  });
  const nested = map({
    relationship: relationship({ delegator: NESTED })
  });
  const foldedPerson = map({
    relationship: relationship({ delegator: PERSON_FOLD })
  });
  const agentDelegator = map({
    relationship: relationship({ delegator: OTHER, delegate: AGENT })
  });
  const group = map({
    relationship: relationship({ delegator: GROUP })
  });
  const application = map({
    relationship: relationship({ delegate: APP })
  });
  const secret = map({
    relationship: relationship({ delegate: SECRET })
  });
  const smith = map({
    relationship: relationship({ delegate: SMITH })
  });
  const noJkt = map({ holderJkt: undefined });
  const blankJkt = map({ holderJkt: '  ' });
  const noClient = map({ clientId: undefined });
  const noAgent = map({ agentId: undefined, clientId: AGENT });
  const idle = map({
    relationship: relationship({ status: 'suspended' })
  });
  const expired = map({
    relationship: relationship({ expiresAt: PAST })
  });
  const noExpiry = map({
    relationship: relationship({ expiresAt: null })
  });
  const missing = assertion.map({
    clientId: CLIENT,
    agentId: AGENT,
    holderJkt: JKT,
    now: NOW
  });
  const reversed = map({
    agentId: AGENT,
    relationship: relationship({ delegator: AGENT, delegate: PERSON })
  });

  t.check(mapped.ok === true && mapped.agentId === AGENT &&
    mapped.stsAgent === AGENT && mapped.clientId === CLIENT &&
    mapped.agentId !== mapped.clientId && mapped.scopes === undefined &&
    mapped.audiences === undefined && mapped.authority !== true,
    '2a. the agent is the delegate, and the client is only echoed',
    JSON.stringify(mapped));
  t.check(otherClient.ok === true && otherClient.stsAgent === AGENT &&
    otherClient.clientId === 'other-client' &&
    otherClient.scopes === undefined,
    '2b. a client id that matches nothing on the relationship still ' +
      'maps when the agent does',
    JSON.stringify(otherClient));
  expect(t, clientIsDelegate, MATCH_CODE, MATCH,
    '2c. a client id equal to the delegate is not the agent');
  expect(t, clientIsPerson, AGENT_CODE, AGENT_SENTENCE,
    '2d. a client id equal to the delegator does not fill in the agent');
  expect(t, clientIsScope, AGENT_CODE, AGENT_SENTENCE,
    '2e. a client id equal to a scope does not fill in the agent');
  expect(t, clientIsId, MATCH_CODE, MATCH,
    '2f. a client id equal to the relationship id is not the agent');
  t.check(clientIsIdAndAgent.ok === true &&
    clientIsIdAndAgent.stsAgent === AGENT &&
    clientIsIdAndAgent.clientId === 'rel-1',
    '2g. equalling the relationship id is not what selects the agent',
    JSON.stringify(clientIsIdAndAgent));
  t.check(clientEqualsAgent.ok === true &&
    clientEqualsAgent.stsAgent === AGENT &&
    clientEqualsAgent.agentId === AGENT,
    '2h. the agent id is used even when the client id is the same text',
    JSON.stringify(clientEqualsAgent));
  t.check(folded.ok === true && folded.stsAgent === AGENT,
    '2i. the agent urn matches in either case',
    JSON.stringify(folded));
  t.check(byDn.ok === true && byDn.stsAgent === AGENT_DN &&
    byDn.stsAgent !== CLIENT,
    '2j. a urn and the agent DN of that uuid are the same delegate',
    JSON.stringify(byDn));
  t.check(named.ok === true && named.stsAgent === NAMED_DN,
    '2k. an agent DN whose name is not a uuid matches exactly',
    JSON.stringify(named));
  expect(t, prefix, MATCH_CODE, MATCH,
    '2l. a cn= prefix is not the delegate');
  t.check(nested.ok === true && nested.stsAgent === AGENT,
    '2m. a person under ou=users stays a person when a later RDN is ' +
      'ou=agents',
    JSON.stringify(nested));
  t.check(foldedPerson.ok === true && foldedPerson.agentId === AGENT,
    '2n. a person DN matches in either case',
    JSON.stringify(foldedPerson));
  expect(t, agentDelegator, PERSON_CODE, PERSON_SENTENCE,
    '2o. an agent-to-agent relationship is not this grant');
  expect(t, group, PERSON_CODE, PERSON_SENTENCE,
    '2p. a group delegator is not a person');
  expect(t, application, NOT_AGENT_CODE, NOT_AGENT,
    '2q. an application delegate is not an agent');
  expect(t, secret, NOT_AGENT_CODE, NOT_AGENT,
    '2r. ou=secret-agents is not an agent');
  expect(t, smith, NOT_AGENT_CODE, NOT_AGENT,
    '2s. ou=agentsmith is not an agent');
  expect(t, noJkt, ASSERTION_JKT, JKT_SENTENCE,
    '2t. a missing holder confirmation is refused');
  expect(t, blankJkt, ASSERTION_JKT, JKT_SENTENCE,
    '2u. a blank holder confirmation is refused');
  expect(t, noClient, CLIENT_CODE, CLIENT_SENTENCE,
    '2v. a missing client credential is refused');
  expect(t, noAgent, AGENT_CODE, AGENT_SENTENCE,
    '2w. a missing agent id is not filled from the client id');
  expect(t, idle, RELATIONSHIP_CODE, NOT_LIVE,
    '2x. a suspended relationship is refused');
  expect(t, expired, RELATIONSHIP_CODE, NOT_LIVE,
    '2y. an expired relationship is refused');
  expect(t, noExpiry, RELATIONSHIP_CODE, NOT_LIVE,
    '2z. a relationship with no expiry is refused');
  expect(t, missing, RELATIONSHIP_CODE, NAME_RELATIONSHIP,
    '2aa. an assertion without a relationship is refused');
  expect(t, reversed, PERSON_CODE, PERSON_SENTENCE,
    '2ab. the reverse direction, agent to person, is not this grant');
  const optional = map({
    holderJkt: undefined,
    holderRequired: false
  });
  const stillRequired = map({
    holderJkt: '',
    holderRequired: true
  });
  const clientStill = map({
    clientId: AGENT,
    agentId: OTHER,
    holderRequired: false,
    holderJkt: undefined
  });
  t.check(optional.ok === true && optional.agentId === AGENT &&
    optional.stsAgent === AGENT && optional.clientId === CLIENT &&
    optional.scopes === undefined && optional.holderJkt === undefined,
    '2ac. a realm that does not require a proof still names the agent',
    JSON.stringify(optional));
  expect(t, stillRequired, ASSERTION_JKT, JKT_SENTENCE,
    '2ad. holderRequired true still refuses a missing confirmation');
  expect(t, clientStill, MATCH_CODE, MATCH,
    '2ae. dropping the proof does not let the client id select the ' +
      'agent');
  log.debug('Leaving identity().');
}

function run(t) {
  log.debug('Entering run().');
  t.check(typeof grant.issue === 'function' &&
    typeof assertion.map === 'function',
    'the workload grant and the identity assertion are exported');
  t.log.info('=== 1. the workload grant is the intersection ===');
  workload(t);
  t.log.info('=== 2. the identity assertion names the agent ===');
  identity(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_grants',
  describe: 'Workload and identity-assertion grants (#3028): the ' +
    'intersection, the holder confirmation, and the client as a ' +
    'credential only',
  run: run
};
