// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_grants.js
//
// ===========================================================================
// WAG AND ID-JAG (#3028, section 20), in process.
//
// The real modules, not a stub and not a scan of their source. A future
// nbf or iat is refused, and so is a missing holder confirmation. An
// identity assertion's client id is a credential: it never selects the
// agent. What the delegation allows is the boundary policy's to answer, and
// section 3 asks the real one.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const grant = require('../oauth-oidc/agent_workload_grant');
const assertion = require('../oauth-oidc/agent_identity_assertion');
const errorCodes = require('../common/error_codes');
const kit = require('./tools/agent_facts_kit');

const log = require('bunyan').createLogger({
  name: 'agent_grants',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const PERSON = 'uid=alice,ou=users,' + BASE;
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
const JKT = 'holder-thumbprint-abc';
const NOW = Date.parse('2026-06-01T00:00:00Z');
const NOW_MS = 1766000000000;
const FUTURE_S = 1800000000;
const PAST_S = 1700000000;
const FUTURE = '2099-01-01T00:00:00Z';
const PAST = '2000-01-01T00:00:00Z';
const FUTURE_AT = '2099-01-01T00:00:00Z';

const NAME_RELATIONSHIP = 'Name the relationship.';
const JKT_SENTENCE = 'Name the holder confirmation.';
const NBF_FUTURE = 'The not-before time is in the future.';
const NBF_BAD = 'The not-before time cannot be read.';
const IAT_FUTURE = 'The issued-at time is in the future.';
const IAT_BAD = 'The issued-at time cannot be read.';
const CLIENT_SENTENCE = 'Name the client credential.';
const AGENT_SENTENCE = 'Name the agent.';

const MISSING_RELATIONSHIP = 'STS-AGENT-0275';
const EMPTY_CODE = 'STS-AGENT-0106';
const EMPTY = 'The intersection of the request and the relationship ' +
  'is empty.';
const JKT_CODE = 'STS-AGENT-0279';
const NBF_CODE = 'STS-AGENT-0280';
const IAT_CODE = 'STS-AGENT-0281';
const CLIENT_CODE = 'STS-AGENT-0283';
const AGENT_CODE = 'STS-AGENT-0284';
const RELATIONSHIP_CODE = 'STS-AGENT-0285';
const ASSERTION_JKT = 'STS-AGENT-0287';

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

// What the delegation allows is the policies' to answer, after this
// (`agent_tokens.js`): the grant says what was asked for.
function workload(t) {
  log.debug('Entering workload().');
  const wider = issue({ requestedScope: READ + ' ' + WRITE + ' ' + READ });
  const listed = issue({ requestedScope: [READ, ADMIN],
    requestedAudience: [PAY, OTHER_AUD] });
  const seconds = { now: NOW_MS, relationship: relationship({
    expiresAt: FUTURE_AT }) };
  t.check(wider.ok === true && wider.scopes.join(' ') === READ + ' ' +
    WRITE && wider.audiences.join(' ') === PAY && wider.authority !== true,
    '1a. the scopes asked for are answered, each once',
    JSON.stringify(wider));
  t.check(listed.ok === true && listed.scopes.join(' ') === READ + ' ' +
    ADMIN && listed.audiences.join(' ') === PAY + ' ' + OTHER_AUD,
    '1b. and a list is read as a list', JSON.stringify(listed));
  expect(t, issue({ requestedScope: undefined }), EMPTY_CODE, EMPTY,
    '1c. a request that names no scope is refused');
  expect(t, issue({ requestedAudience: undefined }), EMPTY_CODE, EMPTY,
    '1d. a request that names no audience is refused');
  expect(t, issue({ holderJkt: undefined }), JKT_CODE, JKT_SENTENCE,
    '1e. a missing holder confirmation is refused');
  expect(t, issue({ holderJkt: '   ' }), JKT_CODE, JKT_SENTENCE,
    '1f. a blank holder confirmation is refused');
  expect(t, issue({ nbf: FUTURE_AT }), NBF_CODE, NBF_FUTURE,
    '1g. a not-before time in the future is refused');
  expect(t, issue({ iat: FUTURE_AT, nbf: PAST }), IAT_CODE, IAT_FUTURE,
    '1h. an issued-at time in the future is refused');
  expect(t, issue(Object.assign({ nbf: FUTURE_S }, seconds)), NBF_CODE,
    NBF_FUTURE, '1i. a future not-before in seconds is refused against a ' +
      'millisecond clock');
  t.check(issue(Object.assign({ nbf: PAST_S, iat: PAST_S }, seconds))
    .ok === true, '1j. a past not-before in seconds is not a future time');
  expect(t, issue({ nbf: 'tomorrow' }), NBF_CODE, NBF_BAD,
    '1k. an unreadable not-before time is refused');
  expect(t, issue({ iat: 'tomorrow' }), IAT_CODE, IAT_BAD,
    '1l. an unreadable issued-at time is refused');
  const equalNow = issue({ nbf: NOW, iat: NOW, agentId: OTHER });
  t.check(equalNow.ok === true && equalNow.stsAgent === AGENT &&
    equalNow.holderJkt === undefined &&
    equalNow.requestedScope === undefined,
    '1m. a time equal to now is usable, the agent is the delegate and not ' +
      'a request field, and the ask is not copied',
    JSON.stringify(equalNow));
  expect(t, grant.issue({ requestedScope: READ, holderJkt: JKT, now: NOW }),
    MISSING_RELATIONSHIP, NAME_RELATIONSHIP,
    '1n. a workload grant without a relationship is refused');
  expect(t, grant.issue(null), MISSING_RELATIONSHIP, NAME_RELATIONSHIP,
    '1o. a workload grant without an input is refused');
  const unbound = { holderJkt: undefined, holderRequired: false };
  t.check(issue(unbound).ok === true &&
    issue({ holderJkt: '  ', holderRequired: false }).ok === true,
    '1p. a realm that does not require a proof does not refuse a missing ' +
      'confirmation');
  expect(t, issue({ holderJkt: undefined, holderRequired: true }), JKT_CODE,
    JKT_SENTENCE, '1q. holderRequired true still refuses it');
  expect(t, issue(Object.assign({ nbf: FUTURE_AT }, unbound)), NBF_CODE,
    NBF_FUTURE,
    '1r. a missing confirmation does not skip a future not-before');
  log.debug('Leaving workload().');
}

// Whether the named agent IS the delegate, and the delegator a person, is
// the policies' to answer: section 3.
function identity(t) {
  log.debug('Entering identity().');
  const mapped = map();
  const other = map({ clientId: 'other-client' });
  const same = map({ clientId: AGENT, agentId: OTHER });
  t.check(mapped.ok === true && mapped.agentId === AGENT &&
    mapped.stsAgent === AGENT && mapped.clientId === CLIENT &&
    mapped.scopes === undefined && mapped.audiences === undefined &&
    mapped.authority !== true && mapped.holderJkt === undefined,
    '2a. the agent is the one named, and the client is only echoed',
    JSON.stringify(mapped));
  t.check(other.ok === true && other.agentId === AGENT &&
    same.ok === true && same.agentId === OTHER,
    '2b. the client id never decides which agent it is',
    JSON.stringify([other, same]));
  expect(t, map({ clientId: AGENT, agentId: undefined }), AGENT_CODE,
    AGENT_SENTENCE, '2c. a missing agent is not filled from the client id');
  expect(t, map({ clientId: READ, agentId: '' }), AGENT_CODE,
    AGENT_SENTENCE, '2d. nor a blank one');
  expect(t, map({ clientId: undefined }), CLIENT_CODE, CLIENT_SENTENCE,
    '2e. a missing client credential is refused');
  expect(t, map({ holderJkt: undefined }), ASSERTION_JKT, JKT_SENTENCE,
    '2f. a missing holder confirmation is refused');
  expect(t, map({ holderJkt: '  ' }), ASSERTION_JKT, JKT_SENTENCE,
    '2g. a blank holder confirmation is refused');
  expect(t, map({ relationship: undefined }), RELATIONSHIP_CODE,
    NAME_RELATIONSHIP, '2h. an assertion without a relationship is refused');
  const optional = map({ holderJkt: undefined, holderRequired: false });
  t.check(optional.ok === true && optional.agentId === AGENT &&
    optional.holderJkt === undefined,
    '2i. a realm that does not require a proof still names the agent',
    JSON.stringify(optional));
  expect(t, map({ holderJkt: '', holderRequired: true }), ASSERTION_JKT,
    JKT_SENTENCE,
    '2j. holderRequired true still refuses a missing confirmation');
  log.debug('Leaving identity().');
}

// THE POLICY'S HALF: the delegate, the person, and what ended.
function decided(t) {
  log.debug('Entering decided().');
  const ask = function (over, asked) {
    return kit.issuance(new Map([['rel-1', relationship(Object.assign({
      operations: ['read'] }, over))]])).issue(Object.assign({
      agentId: AGENT, relationshipId: 'rel-1', audience: PAY,
      audiences: [PAY], scopes: [READ], hostIds: ['host-1'],
      grant: 'id-jag' }, asked || {}));
  };
  const no = function (over, asked, code, what) {
    const got = ask(over, asked);
    t.check(got.ok === false && codeOf(got) === code && clean(got), what,
            codeOf(got) + ' ' + JSON.stringify(got));
  };
  t.check(ask().ok === true, '3a. the person\'s own agent is issued a token',
          JSON.stringify(ask()));
  t.check(ask({}, { agentId: AGENT_FOLD }).ok === true &&
    ask({ delegate: AGENT_DN }).ok === true &&
    ask({ delegate: NAMED_DN }, { agentId: NAMED_DN }).ok === true,
    '3b. a urn in either case and the agent\'s DN are one delegate');
  no({}, { agentId: OTHER }, 'STS-AGENT-0107',
     '3c. another agent is not the delegate');
  no({ delegate: AGENT_DN }, { agentId: PREFIX }, 'STS-AGENT-0107',
     '3d. nor is a part of its name');
  [APP, SECRET, SMITH, ''].forEach(function (one) {
    no({ delegate: one }, {}, 'STS-AGENT-0107',
       '3e. a delegate that is no agent: ' + (one || 'none'));
  });
  no({ principalKind: 'agent', delegator: OTHER }, {}, 'STS-AGENT-0288',
     '3f. a delegation that does not start at a person');
  [{ status: 'revoked' }, { status: 'suspended' }, { expiresAt: PAST },
   { expiresAt: undefined }].forEach(function (one) {
    const got = ask(one);
    t.check(got.ok === false && /^STS-AGENT-007[278]$/.test(codeOf(got)),
      '3g. one that is not live: ' + JSON.stringify(one), codeOf(got));
  });
  no({ scopes: [ADMIN] }, {}, 'STS-AGENT-0106',
     '3h. a scope it does not hold');
  no({}, { scopes: ['Payroll.Read'] }, 'STS-AGENT-0106',
     '3i. a scope is compared in its own case');
  no({}, { scopes: ['payroll'] }, 'STS-AGENT-0106',
     '3j. and whole');
  log.debug('Leaving decided().');
}

function run(t) {
  log.debug('Entering run().');
  t.check(typeof grant.issue === 'function' &&
    typeof assertion.map === 'function',
    'the workload grant and the identity assertion are exported');
  t.log.info('=== 1. what the workload grant asks for ===');
  workload(t);
  t.log.info('=== 2. the identity assertion names the agent ===');
  identity(t);
  t.log.info('=== 3. what the policy decides about them ===');
  decided(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_grants',
  describe: 'Workload and identity-assertion grants (#3028): the ' +
    'intersection, the holder confirmation, and the client as a ' +
    'credential only',
  run: require('./tools/operation_classes').during('read=read',
    run)
};
