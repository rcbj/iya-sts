// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_issuance_risk.js
//
// ===========================================================================
// AGENT RISK FACTS ON ISSUANCE (#3028, section 15).
//
// GNAP's projectDerived and WS-Trust's projectDelegation are the real
// methods. The projection and the facts module are stubbed. Reversing
// a control fails the check that names it.
//
// 1. The projection applies and passed, and the method already has an
//    agent, a relationship id and a session id. facts.evaluate is
//    called with those three and the realm, and not with a score.
//    The scopes stay when it returns ok.
// 2. The same projection, with the session id or the relationship id
//    missing. facts.evaluate is not called, and the result stays ok.
// 3. facts.evaluate returns ok false. The derivation is refused with
//    that code. The scopes are not a success.
// 4. No agent party. facts.evaluate throws if called, and is not.
//    hostForClient is not called either.
// 5. A score, a level or a hostId on the grant, the RST or the token
//    is not passed to facts.evaluate.
// 6. record and compromise throw if called, and are not called.
// A projection that does not apply, or that did not pass, does not
// ask. A throw from facts.evaluate refuses the agent derivation and
// does not escape.
// ===========================================================================

delete process.env.CONFIG_FILE;

// The register's index is the directory's, and without one no client can
// be told from an agent's, which refuses.
require('../ldap/ldap_server');
const { GnapGrants } = require('../gnap/gnap_grants');
const wstrust = require('../ws-trust/wstrust');
const hosts = require('../common/agent_hosts');
const agents = require('../common/agents');
const exchange = require('../oauth-oidc/agent_exchange');
const facts = require('../risk/agent_facts');
const delegations = require('../common/agent_delegations');
const sessions = require('../common/agent_sessions');
const realms = require('../common/realms');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_issuance_risk',
  level: process.env.LOG_LEVEL || 'info'
});

const AGENT_ID = '00000000-0000-4000-8000-000000003028';
const AGENT_URN = 'urn:uuid:' + AGENT_ID;
const AGENT_DN = 'cn=' + AGENT_ID + ',ou=agents,dc=example,dc=com';
const PERSON = 'uid=risk-ada,ou=users,dc=example,dc=com';
const CLIENT = 'issuance-risk-3028';
const APP = 'issuance-risk-app';
const REL = 'rel-issuance-risk';
const SESSION = 'ses-issuance-risk';
const SCOPE = 'pay.read';
const AUDIENCE = 'aud-tool';
const RESOURCE = 'res-tool';
const OPERATION = 'op-use';
const EVIL_HOST = 'evil-host';
const EVIL_LEVEL = 'HIGH';
const EVIL_SCORE = 17;
const FACTS_CODE = 'STS-AGENT-0153';
const PROJECTION_CODE = 'STS-AGENT-0105';

const state = {
  relationship: true,
  session: true,
  exchangeOk: true,
  exchangeApplies: true,
  factsOk: true,
  factsCode: FACTS_CODE,
  throwFacts: false
};

function evil() {
  log.debug('Entering evil().');
  const fields = {
    hostId: EVIL_HOST,
    score: EVIL_SCORE,
    level: EVIL_LEVEL,
    now: 5,
    bound: 9,
    risk: EVIL_LEVEL
  };
  log.debug('Leaving evil().');
  return fields;
}

function row() {
  log.debug('Entering row().');
  const held = evil();
  held.id = REL;
  held.status = 'active';
  held.delegate = AGENT_URN;
  held.delegator = PERSON;
  held.authority = true;
  held.scopes = ['should-not-copy'];
  log.debug('Leaving row().');
  return held;
}

function grantsEngine() {
  log.debug('Entering grantsEngine().');
  const grants = new GnapGrants(GnapGrants.defaultDeps());
  log.debug('Leaving grantsEngine().');
  return grants;
}

function trustEngine() {
  log.debug('Entering trustEngine().');
  const deps = wstrust.WsTrust.defaultDeps();
  deps.applications = {
    get: function (name) {
      if (name === APP) {
        return {
          identifier: APP,
          fields: { oauthClientId: CLIENT }
        };
      }
      return null;
    },
    forClientId: function () {
      return null;
    }
  };
  const engine = new wstrust.WsTrust(deps);
  log.debug('Leaving trustEngine().');
  return engine;
}

function prepare(seen, opts) {
  log.debug('Entering prepare().');
  const asked = opts || {};
  state.relationship = asked.relationship !== false;
  state.session = asked.session !== false;
  state.exchangeOk = asked.exchangeOk !== false;
  state.exchangeApplies = asked.exchangeApplies !== false;
  state.factsOk = asked.factsOk !== false;
  state.factsCode = asked.factsCode || FACTS_CODE;
  state.throwFacts = asked.throwFacts === true;
  seen.length = 0;
  log.debug('Leaving prepare().');
}

function gnapOf(grants, sub) {
  log.debug('Entering gnapOf().');
  const grant = evil();
  grant.id = 'derived-risk';
  grant.client = evil();
  grant.client.instanceId = CLIENT;
  grant.client.identifier = 'not-the-client';
  const existing = evil();
  existing.sub = sub;
  existing.username = '';
  existing.instanceId = 'other-client';
  const app = evil();
  app.identifier = 'rs-app';
  const original = evil();
  if (state.session) {
    original.sessionId = SESSION;
  } else {
    original.sessionId = '';
  }
  const tokens = [evil()];
  tokens[0].access = [];
  let failed = '';
  let projected = null;
  try {
    projected = grants.projectDerived(grant, app, existing, tokens,
      original);
  } catch (e) {
    // A throw is not a facts answer. The case records it, including
    // a no-agent lookup that the method must not ask.
    log.debug('Caught in gnapOf(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving gnapOf().');
  return { failed: failed, projected: projected };
}

function trustOf(trust, subject) {
  log.debug('Entering trustOf().');
  const auth = evil();
  auth.subject = subject;
  auth.delegation = evil();
  auth.delegation.element = 'ActAs';
  auth.delegation.requester = APP;
  auth.delegation.tokenId = 'rst-risk';
  let failed = '';
  let projected = null;
  try {
    projected = trust.projectDelegation(auth, '', '');
  } catch (e) {
    // The method catches a lookup throw. A facts throw must not
    // escape either, and the case still records one that does.
    log.debug('Caught in trustOf(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving trustOf().');
  return { failed: failed, projected: projected };
}

function bodyOk(call, subject, realm) {
  log.debug('Entering bodyOk().');
  const body = call && call.body;
  const extra = call && call.extra;
  const keys = body && typeof body === 'object' ?
    Object.keys(body).sort() : [];
  let clean = false;
  if (extra && extra.length === 0 && keys.length === 4 &&
      keys[0] === 'realm' && keys[1] === 'relationshipId' &&
      keys[2] === 'sessionId' && keys[3] === 'subject') {
    clean = body.subject === subject &&
      body.relationshipId === REL &&
      body.sessionId === SESSION &&
      body.realm === realm &&
      body.score === undefined &&
      body.level === undefined &&
      body.hostId === undefined &&
      body.now === undefined &&
      body.bound === undefined &&
      body.risk === undefined &&
      JSON.stringify(body).indexOf(EVIL_HOST) < 0 &&
      JSON.stringify(body).indexOf('should-not-copy') < 0;
  }
  log.debug('Leaving bodyOk().');
  return clean;
}

function sameScopes(result) {
  log.debug('Entering sameScopes().');
  const scopes = result && result.scopes;
  const same = !!(result && result.ok === true &&
    result.applies === true && result.code === '' &&
    Array.isArray(scopes) && scopes.length === 1 &&
    scopes[0] === SCOPE &&
    JSON.stringify(result).indexOf('should-not-copy') < 0 &&
    result.authority !== true);
  log.debug('Leaving sameScopes().');
  return same;
}

function sameConfirmation(result) {
  log.debug('Entering sameConfirmation().');
  const held = result && result.confirmation;
  let same = false;
  if (result && result.ok === true && result.applies === true &&
      result.errorCode === '' && held && result.authority !== true) {
    same = held.scopes.length === 1 && held.scopes[0] === SCOPE &&
      held.audiences.length === 1 && held.audiences[0] === AUDIENCE &&
      held.resources.length === 1 && held.resources[0] === RESOURCE &&
      held.operations.length === 1 &&
      held.operations[0] === OPERATION &&
      held.scopes.indexOf('should-not-copy') < 0;
  }
  log.debug('Leaving sameConfirmation().');
  return same;
}

function refusedGnap(result, code) {
  log.debug('Entering refusedGnap().');
  const issued = !!(result && result.ok === true &&
    Array.isArray(result.scopes) &&
    result.scopes.indexOf(SCOPE) >= 0);
  const refused = !!(result && result.ok === false &&
    result.applies === true && result.code === code && !issued);
  log.debug('Leaving refusedGnap().');
  return refused;
}

function refusedTrust(result, code) {
  log.debug('Entering refusedTrust().');
  const held = result && result.confirmation;
  const issued = !!(result && result.ok === true && held &&
    Array.isArray(held.scopes) && held.scopes.length > 0);
  const refused = !!(result && result.ok === false &&
    result.applies === true && result.errorCode === code &&
    !result.confirmation && !issued);
  log.debug('Leaving refusedTrust().');
  return refused;
}

function unchanged(result) {
  log.debug('Entering unchanged().');
  const gnap = !!(result && result.ok === true &&
    result.applies === false &&
    Array.isArray(result.scopes) && result.scopes[0] === SCOPE);
  log.debug('Leaving unchanged().');
  return gnap;
}

function unchangedTrust(result) {
  log.debug('Entering unchangedTrust().');
  const trust = !!(result && result.ok === true &&
    result.applies === false && !result.confirmation);
  log.debug('Leaving unchangedTrust().');
  return trust;
}

function passed(t, grants, trust, seen, realm) {
  log.debug('Entering passed().');
  prepare(seen, {});
  const gnap = gnapOf(grants, AGENT_URN);
  t.check(!gnap.failed && sameScopes(gnap.projected) &&
    seen.length === 1 && bodyOk(seen[0], AGENT_URN, realm),
    '1. GNAP asks the facts with the agent, the relationship, the ' +
      'session and the realm, and keeps the scopes',
    JSON.stringify(seen[0] && seen[0].body));
  t.check(bodyOk(seen[0], AGENT_URN, realm),
    '5. a GNAP score, level or hostId is not passed to the facts',
    JSON.stringify(seen[0] && seen[0].body));
  seen.length = 0;
  const trustCall = trustOf(trust, AGENT_DN);
  t.check(!trustCall.failed &&
    sameConfirmation(trustCall.projected) &&
    seen.length === 1 && bodyOk(seen[0], AGENT_DN, realm),
    '1. WS-Trust asks the facts with the agent, the relationship, ' +
      'the session and the realm, and keeps the intersection',
    JSON.stringify(seen[0] && seen[0].body));
  t.check(bodyOk(seen[0], AGENT_DN, realm),
    '5. a WS-Trust score, level or hostId is not passed to the facts',
    JSON.stringify(seen[0] && seen[0].body));
  log.debug('Leaving passed().');
}

function missing(t, grants, trust, seen) {
  log.debug('Entering missing().');
  prepare(seen, { session: false });
  const gnapSession = gnapOf(grants, AGENT_URN);
  const trustSession = trustOf(trust, AGENT_DN);
  t.check(!gnapSession.failed && !trustSession.failed &&
    seen.length === 0 && sameScopes(gnapSession.projected) &&
    sameConfirmation(trustSession.projected),
    '2. a missing session id does not ask the facts, and the ' +
      'projection stays ok',
    String(seen.length));
  prepare(seen, { relationship: false });
  const gnapRel = gnapOf(grants, AGENT_URN);
  const trustRel = trustOf(trust, AGENT_DN);
  t.check(!gnapRel.failed && !trustRel.failed &&
    seen.length === 0 && sameScopes(gnapRel.projected) &&
    sameConfirmation(trustRel.projected),
    '2. a missing relationship id does not ask the facts, and the ' +
      'projection stays ok',
    String(seen.length));
  log.debug('Leaving missing().');
}

function refused(t, grants, trust, seen) {
  log.debug('Entering refused().');
  prepare(seen, { factsOk: false, factsCode: FACTS_CODE });
  const gnap = gnapOf(grants, AGENT_URN);
  t.check(!gnap.failed && seen.length === 1 &&
    refusedGnap(gnap.projected, FACTS_CODE),
    '3. GNAP refuses with the facts code and does not issue the ' +
      'scopes',
    JSON.stringify(gnap.projected));
  seen.length = 0;
  const trustCall = trustOf(trust, AGENT_DN);
  t.check(!trustCall.failed && seen.length === 1 &&
    refusedTrust(trustCall.projected, FACTS_CODE),
    '3. WS-Trust refuses with the facts code and does not issue ' +
      'the scopes',
    JSON.stringify(trustCall.projected));
  log.debug('Leaving refused().');
}

function notYet(t, grants, trust, seen) {
  log.debug('Entering notYet().');
  prepare(seen, { exchangeApplies: false });
  const gnapIdle = gnapOf(grants, AGENT_URN);
  const trustIdle = trustOf(trust, AGENT_DN);
  t.check(!gnapIdle.failed && !trustIdle.failed &&
    seen.length === 0 && unchanged(gnapIdle.projected) &&
    unchangedTrust(trustIdle.projected),
    'a projection that does not apply does not ask the facts',
    String(seen.length));
  prepare(seen, { exchangeOk: false });
  const gnapHeld = gnapOf(grants, AGENT_URN);
  const trustHeld = trustOf(trust, AGENT_DN);
  t.check(!gnapHeld.failed && !trustHeld.failed &&
    seen.length === 0 &&
    refusedGnap(gnapHeld.projected, PROJECTION_CODE) &&
    refusedTrust(trustHeld.projected, PROJECTION_CODE),
    'a projection that did not pass does not ask the facts',
    JSON.stringify({
      gnap: gnapHeld.projected && gnapHeld.projected.code,
      trust: trustHeld.projected && trustHeld.projected.errorCode
    }));
  log.debug('Leaving notYet().');
}

function thrown(t, grants, trust, seen) {
  log.debug('Entering thrown().');
  prepare(seen, { throwFacts: true });
  const gnap = gnapOf(grants, AGENT_URN);
  const trustCall = trustOf(trust, AGENT_DN);
  t.check(!gnap.failed && !trustCall.failed && seen.length === 2 &&
    refusedGnap(gnap.projected, PROJECTION_CODE) &&
    refusedTrust(trustCall.projected, PROJECTION_CODE),
    'a throw from the facts refuses the agent derivation and does ' +
      'not escape',
    JSON.stringify({
      gnap: gnap.failed, trust: trustCall.failed, calls: seen.length
    }));
  log.debug('Leaving thrown().');
}

function noParty(t, grants, trust, seen) {
  log.debug('Entering noParty().');
  prepare(seen, { throwFacts: true });
  const previous = hosts.hostForClient;
  let looked = 0;
  hosts.hostForClient = function () {
    looked += 1;
    throw new Error('hostForClient');
  };
  let gnap = null;
  let trustCall = null;
  try {
    gnap = gnapOf(grants, '');
    trustCall = trustOf(trust, PERSON);
  } finally {
    hosts.hostForClient = previous;
  }
  t.check(looked === 0 && seen.length === 0 && gnap &&
    trustCall && !gnap.failed && !trustCall.failed &&
    gnap.projected && gnap.projected.ok === true &&
    trustCall.projected && trustCall.projected.ok === true,
    '4. no agent party does not ask the facts or for a host',
    JSON.stringify({
      looked: looked, calls: seen.length,
      gnap: gnap && gnap.failed, trust: trustCall && trustCall.failed
    }));
  log.debug('Leaving noParty().');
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
    delegatorsOf: delegations.delegatorsOf,
    liveById: delegations.liveById,
    live: delegations.live,
    forAgent: sessions.forAgent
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
  delegations.liveById = saved.liveById;
  delegations.live = saved.live;
  sessions.forAgent = saved.forAgent;
  log.debug('Leaving restore().');
}

function install(seen, calls) {
  log.debug('Entering install().');
  exchange.evaluate = function () {
    const answer = {
      ok: state.exchangeOk,
      applies: state.exchangeApplies,
      scopes: [SCOPE],
      audiences: [AUDIENCE],
      resources: [RESOURCE],
      operations: [OPERATION],
      errors: state.exchangeOk ? [] : ['the hold refused it']
    };
    if (!state.exchangeOk) {
      errorCodes.mark(answer, PROJECTION_CODE);
    }
    return answer;
  };
  facts.evaluate = function (body) {
    const extra = [];
    let i = 1;
    while (i < arguments.length) {
      extra.push(arguments[i]);
      i += 1;
    }
    seen.push({ body: body, extra: extra });
    if (state.throwFacts) {
      throw new Error('facts.evaluate');
    }
    if (!state.factsOk) {
      const refused = {
        ok: false,
        errors: ['Name the execution session.']
      };
      errorCodes.mark(refused, state.factsCode);
      return refused;
    }
    return { ok: true, level: 'LOW', sequence: null, now: 1 };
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
      return { kind: 'one', found: true, agent: { id: AGENT_ID } };
    }
    return { kind: 'missing', found: false };
  };
  agents.person = function () {
    return { kind: 'none', dn: '' };
  };
  delegations.delegatorsOf = function () {
    if (!state.relationship) {
      return { ok: true, authority: false, relationships: [] };
    }
    return { ok: true, authority: false, relationships: [row()] };
  };
  delegations.liveById = function () {
    return { ok: true, authority: false, relationship: row() };
  };
  delegations.live = function () {
    if (!state.relationship) {
      return { ok: false, errors: ['none'] };
    }
    return { ok: true, authority: false, relationship: row() };
  };
  // The row spells the agent as its urn while WS-Trust asks with the
  // DN: one agent, so the session is still found and the facts asked.
  sessions.forAgent = function () {
    if (!state.session) {
      return { ok: true, sessions: [] };
    }
    return {
      ok: true,
      sessions: [{
        id: SESSION,
        agentId: AGENT_URN,
        delegationId: REL,
        audience: AUDIENCE,
        live: true,
        score: EVIL_SCORE,
        level: EVIL_LEVEL,
        hostId: EVIL_HOST
      }]
    };
  };
  log.debug('Leaving install().');
}

function run(t) {
  log.debug('Entering run().');
  const saved = capture();
  const seen = [];
  const calls = { record: 0, compromise: 0 };
  const grants = grantsEngine();
  const trust = trustEngine();
  const realm = realms.currentId();
  try {
    install(seen, calls);
    t.check(typeof grants.projectDerived === 'function' &&
      typeof trust.projectDelegation === 'function' &&
      typeof facts.record === 'function' &&
      typeof facts.compromise === 'function',
      'fixture: the projection methods are on the instances',
      typeof grants.projectDerived);
    passed(t, grants, trust, seen, realm);
    missing(t, grants, trust, seen);
    refused(t, grants, trust, seen);
    notYet(t, grants, trust, seen);
    thrown(t, grants, trust, seen);
    noParty(t, grants, trust, seen);
    t.check(calls.record === 0 && calls.compromise === 0,
      '6. record and compromise are not called',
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
    delegations.delegatorsOf === saved.delegatorsOf &&
    delegations.live === saved.live &&
    sessions.forAgent === saved.forAgent,
    'evaluate, the facts, list, person, hostForClient, the ' +
      'relationship lookups and the session list are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_issuance_risk',
  describe: 'GNAP and WS-Trust read agent risk facts after a passed ' +
    'projection, and a facts refusal issues nothing (#3028)',
  run: run
};
