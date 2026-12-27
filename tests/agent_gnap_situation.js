// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_situation.js
//
// ===========================================================================
// GNAP DERIVATION SITUATION (#3028).
//
// projectDerived is the real method, called the way
// agent_issuance_risk.js calls it. evaluate is stubbed. A pass
// keeps situation, subject, actor and relationshipId when each is
// already a non-empty string, and it keeps the scopes. A skip and a
// refusal omit the four. An object and a blank are omitted, not
// copied as ''. A derivation with no agent does not ask
// hostForClient. record and compromise throw if called, and are
// not. The four stay on this result. Reversing a control fails the
// check that names it.
// ===========================================================================

delete process.env.CONFIG_FILE;

// The delegation's person is read in the directory.
require('../ldap/ldap_server');
const { GnapGrants } = require('../gnap/gnap_grants');
const hosts = require('../common/agent_hosts');
const agents = require('../common/agents');
const exchange = require('../oauth-oidc/agent_exchange');
const facts = require('../risk/agent_facts');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_gnap_situation',
  level: process.env.LOG_LEVEL || 'info'
});

const AGENT_ID = '00000000-0000-4000-8000-000000003028';
const AGENT_URN = 'urn:uuid:' + AGENT_ID;
const CLIENT = 'gnap-situation-3028';
const SCOPE = 'pay.read';
const SITUATION = 'agent-for-person';
const SUBJECT = 'urn:sts:subject:gnap-situation';
const ACTOR = 'urn:sts:actor:gnap-situation';
const REL = 'rel-from-evaluate';
const ROW_ID = 'rel-from-row';
const SESSION = 'ses-gnap-situation';
const OBJECT_MARK = 'actor-object';
const PROJECTION_CODE = 'STS-AGENT-0105';
const PASS_KEYS = 'actor,applies,code,kept,ok,relationshipId,' +
  'situation,subject,why';
const BASE_KEYS = 'applies,code,kept,ok,why';

const state = { mode: 'kept' };

function row() {
  log.debug('Entering row().');
  const held = {
    id: ROW_ID,
    status: 'active',
    delegate: AGENT_URN,
    delegator: 'uid=ada,ou=users,dc=example,dc=com',
    authority: true,
    scopes: ['should-not-copy']
  };
  log.debug('Leaving row().');
  return held;
}

function answerFor() {
  log.debug('Entering answerFor().');
  const body = {
    ok: true,
    applies: true,
    scopes: [SCOPE],
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  };
  if (state.mode === 'skip') {
    body.applies = false;
  } else if (state.mode === 'refuse') {
    body.ok = false;
    body.errors = ['the projection refused it'];
    errorCodes.mark(body, PROJECTION_CODE);
  } else if (state.mode === 'blank') {
    body.situation = '';
    body.subject = '';
    body.actor = { id: OBJECT_MARK };
    body.relationshipId = '';
  }
  log.debug('Leaving answerFor().');
  return body;
}

function engine() {
  log.debug('Entering engine().');
  const grants = new GnapGrants(GnapGrants.defaultDeps());
  log.debug('Leaving engine().');
  return grants;
}

function has(obj, name) {
  log.debug('Entering has().');
  const present = !!(obj &&
    Object.prototype.hasOwnProperty.call(obj, name));
  log.debug('Leaving has().');
  return present;
}

function absent(result) {
  log.debug('Entering absent().');
  const gone = !has(result, 'situation') &&
    !has(result, 'subject') &&
    !has(result, 'actor') &&
    !has(result, 'relationshipId');
  log.debug('Leaving absent().');
  return gone;
}

function keyList(result) {
  log.debug('Entering keyList().');
  const keys = Object.keys(result || {}).sort().join(',');
  log.debug('Leaving keyList().');
  return keys;
}

function project(grants, sub) {
  log.debug('Entering project().');
  const grant = {
    id: 'derived-situation',
    client: {
      instanceId: CLIENT,
      identifier: 'not-the-client'
    }
  };
  const existing = {
    sub: sub,
    username: '',
    instanceId: 'other-client'
  };
  const app = { identifier: 'rs-app' };
  const original = { sessionId: SESSION };
  const tokens = [{ access: [] }];
  let failed = '';
  let projected = null;
  try {
    projected = grants.projectDerived(grant, app, existing, tokens,
      original);
  } catch (e) {
    // A throw is not a projection. The case records it, including
    // a host lookup the no-agent path must not ask.
    log.debug('Caught in project(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving project().');
  return { failed: failed, projected: projected };
}

function capture() {
  log.debug('Entering capture().');
  const saved = {
    evaluate: exchange.evaluate,
    factsEvaluate: facts.evaluate,
    record: facts.record,
    compromise: facts.compromise,
    list: agents.list,
    person: agents.person,
    hostForClient: hosts.hostForClient,
    delegatorsOf: delegations.delegatorsOf
  };
  log.debug('Leaving capture().');
  return saved;
}

function restore(saved) {
  log.debug('Entering restore().');
  exchange.evaluate = saved.evaluate;
  facts.evaluate = saved.factsEvaluate;
  facts.record = saved.record;
  facts.compromise = saved.compromise;
  agents.list = saved.list;
  agents.person = saved.person;
  hosts.hostForClient = saved.hostForClient;
  delegations.delegatorsOf = saved.delegatorsOf;
  log.debug('Leaving restore().');
}

function install(calls) {
  log.debug('Entering install().');
  exchange.evaluate = function () {
    return answerFor();
  };
  facts.evaluate = function () {
    return { ok: true, level: 'LOW', sequence: null, assessmentId: '',
             compromised: false, now: 1 };
  };
  facts.record = function () {
    calls.record += 1;
    throw new Error('record');
  };
  facts.compromise = function () {
    calls.compromise += 1;
    throw new Error('compromise');
  };
  agents.list = function (query) {
    const asked = String((query && query.agent) || '');
    if (asked === AGENT_ID) {
      return {
        kind: 'one',
        found: true,
        agent: { id: AGENT_ID }
      };
    }
    return { kind: 'missing', found: false };
  };
  agents.person = function () {
    return { kind: 'none', dn: '' };
  };
  delegations.delegatorsOf = function () {
    return {
      ok: true,
      authority: false,
      relationships: [row()]
    };
  };
  log.debug('Leaving install().');
}

function kept(t, grants) {
  log.debug('Entering kept().');
  state.mode = 'kept';
  const call = project(grants, AGENT_URN);
  const result = call.projected;
  const scopes = result && result.kept && result.kept.scopes;
  t.check(!call.failed && result && result.applies === true &&
    result.ok === true && result.situation === SITUATION &&
    result.subject === SUBJECT && result.actor === ACTOR &&
    result.relationshipId === REL &&
    result.relationshipId !== ROW_ID &&
    Array.isArray(scopes) && scopes.length === 1 &&
    scopes[0] === SCOPE && keyList(result) === PASS_KEYS &&
    JSON.stringify(result).indexOf('should-not-copy') < 0 &&
    result.authority !== true,
    '1. a pass keeps the four strings and the scopes',
    JSON.stringify(result));
  log.debug('Leaving kept().');
}

function skipped(t, grants) {
  log.debug('Entering skipped().');
  state.mode = 'skip';
  const call = project(grants, AGENT_URN);
  const result = call.projected;
  t.check(!call.failed && result && result.applies === false &&
    result.ok === true && absent(result) &&
    keyList(result) === BASE_KEYS &&
    JSON.stringify(result).indexOf(SITUATION) < 0,
    '2. a projection that does not apply omits the four',
    JSON.stringify(result));
  log.debug('Leaving skipped().');
}

function refused(t, grants) {
  log.debug('Entering refused().');
  state.mode = 'refuse';
  const call = project(grants, AGENT_URN);
  const result = call.projected;
  t.check(!call.failed && result && result.applies === true &&
    result.ok === false && absent(result) &&
    keyList(result) === BASE_KEYS &&
    JSON.stringify(result).indexOf(SITUATION) < 0,
    '2. a projection that did not pass omits the four',
    JSON.stringify(result));
  log.debug('Leaving refused().');
}

function blanks(t, grants) {
  log.debug('Entering blanks().');
  state.mode = 'blank';
  const call = project(grants, AGENT_URN);
  const result = call.projected;
  const scopes = result && result.kept && result.kept.scopes;
  t.check(!call.failed && result && result.applies === true &&
    result.ok === true && absent(result) &&
    keyList(result) === BASE_KEYS &&
    Array.isArray(scopes) && scopes[0] === SCOPE &&
    JSON.stringify(result).indexOf(OBJECT_MARK) < 0,
    '3. an object and blank strings are omitted',
    JSON.stringify(result));
  log.debug('Leaving blanks().');
}

function noAgent(t, grants) {
  log.debug('Entering noAgent().');
  const previous = hosts.hostForClient;
  let looked = 0;
  hosts.hostForClient = function () {
    looked += 1;
    throw new Error('hostForClient');
  };
  let call = null;
  try {
    state.mode = 'skip';
    call = project(grants, '');
  } finally {
    hosts.hostForClient = previous;
  }
  t.check(looked === 0 && call && !call.failed &&
    call.projected && call.projected.ok === true,
    '4. a derivation with no agent does not ask hostForClient',
    JSON.stringify({
      looked: looked,
      failed: call && call.failed
    }));
  log.debug('Leaving noAgent().');
}

function run(t) {
  log.debug('Entering run().');
  const saved = capture();
  const calls = { record: 0, compromise: 0 };
  const grants = engine();
  try {
    install(calls);
    t.check(typeof grants.projectDerived === 'function',
      'fixture: projectDerived is on the instance',
      typeof grants.projectDerived);
    kept(t, grants);
    skipped(t, grants);
    refused(t, grants);
    blanks(t, grants);
    noAgent(t, grants);
    t.check(calls.record === 0 && calls.compromise === 0,
      'record and compromise are not called',
      calls.record + ' ' + calls.compromise);
  } finally {
    restore(saved);
  }
  t.check(exchange.evaluate === saved.evaluate &&
    facts.evaluate === saved.factsEvaluate &&
    facts.record === saved.record &&
    facts.compromise === saved.compromise &&
    agents.list === saved.list &&
    agents.person === saved.person &&
    hosts.hostForClient === saved.hostForClient &&
    delegations.delegatorsOf === saved.delegatorsOf,
    'evaluate, the facts, list, person, hostForClient and ' +
      'delegatorsOf are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_situation',
  describe: 'A passed GNAP derivation keeps situation, subject, ' +
    'actor and relationshipId only as non-empty strings (#3028)',
  run: run
};
