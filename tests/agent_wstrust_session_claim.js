// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_wstrust_session_claim.js
//
// ===========================================================================
// WS-TRUST CORRELATES THE TOKEN TO THE EXECUTION SESSION (#3028).
//
// projectDelegation and jwtDraft are the real methods. A live
// session is opened on the agent_sessions singleton and ended in
// finally. agentSessionId is not stubbed: it reads forAgent. list()
// answers a decoy for these agents, so a scan of that answer cannot
// be the claim. evaluate is stubbed to pass, and hostForClient
// returns '', so the call has no host and STS-AGENT-0215 is not a
// success. Nothing is signed. The stubs are restored.
//
// 1. One live session is copied onto the confirmation and onto
//    claims.sessionId. sub and name stay the person. sid is absent.
//    The four situation strings are copied when they are non-empty.
//    The projection's own sessionId, the list decoy and the
//    AppliesTo are not the claim. The facts read is not required.
// 2. A skip and a refusal have no confirmation. A draft with no
//    confirmation has no sessionId. A blank, an object and a missing
//    sessionId set none either, and spaces are not trimmed.
// 3. A passed projection whose agent has no live session omits
//    sessionId on the confirmation and on the claims. A planted id
//    is not invented in its place.
// 4. An id planted on the RST and on the auth object is not the
//    claim. The claim is the id the store opened.
// ===========================================================================

delete process.env.CONFIG_FILE;

const wstrust = require('../ws-trust/wstrust');
const sessions = require('../common/agent_sessions');
const hosts = require('../common/agent_hosts');
const exchange = require('../oauth-oidc/agent_exchange');
const facts = require('../risk/agent_facts');

const log = require('bunyan').createLogger({
  name: 'agent_wstrust_session_claim',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const LIVE_ID = 'c3028201-1111-4111-8111-000000000021';
const QUIET_ID = 'c3028202-2222-4222-8222-000000000022';
const LIVE_DN = 'cn=' + LIVE_ID + ',ou=agents,' + BASE;
const QUIET_DN = 'cn=' + QUIET_ID + ',ou=agents,' + BASE;
const PERSON = 'wstrust-claim-ada';
const APP = 'wstrust-claim-app';
const CLIENT = 'wstrust-claim-3028';
const SITUATION = 'agent-for-person';
const SUBJECT = 'urn:sts:subject:wstrust-claim-ada';
const ACTOR = 'urn:sts:actor:wstrust-claim-bot';
const REL = ' rel-wstrust-claim ';
const SPACES = '   ';
const SCOPE = 'pay.read';
const AUDIENCE = 'https://tools.example/wstrust-claim';
const SESSION_AUD = 'https://tools.example/wstrust-claim-session';
const RESOURCE = 'res-wstrust-claim';
const OPERATION = 'op-use';
const ISSUER = 'https://idp.example/wstrust-claim';
const DEL = 'delegation-wstrust-claim';
const DECOY = 'list-scan-not-the-claim';
const PLANTED = 'rst-session-not-the-store';
const ANSWER_SESSION = 'answer-session-not-the-store';
const NO_HOST = 'STS-AGENT-0215';

const state = {
  answer: null,
  hostCalls: [],
  evalArgs: 0,
  seenSession: '',
  factCalls: 0,
  listCalls: 0
};

function detail(value) {
  log.debug('Entering detail().');
  const text = JSON.stringify(value);
  log.debug('Leaving detail().');
  return text;
}

function hasClaim(obj, name) {
  log.debug('Entering hasClaim().');
  const present = !!(obj &&
    Object.prototype.hasOwnProperty.call(obj, name));
  log.debug('Leaving hasClaim().');
  return present;
}

function fourAbsent(obj) {
  log.debug('Entering fourAbsent().');
  const absent = !hasClaim(obj, 'situation') &&
    !hasClaim(obj, 'subject') &&
    !hasClaim(obj, 'actor') &&
    !hasClaim(obj, 'relationshipId');
  log.debug('Leaving fourAbsent().');
  return absent;
}

function fourMatch(obj) {
  log.debug('Entering fourMatch().');
  const match = !!(obj && obj.situation === SITUATION &&
    obj.subject === SUBJECT && obj.actor === ACTOR &&
    obj.relationshipId === REL);
  log.debug('Leaving fourMatch().');
  return match;
}

function noSessionId(obj) {
  log.debug('Entering noSessionId().');
  const absent = !hasClaim(obj, 'sessionId') && !hasClaim(obj, 'sid');
  log.debug('Leaving noSessionId().');
  return absent;
}

function isStore(obj, id) {
  log.debug('Entering isStore().');
  const yes = !!(obj && id && obj.sessionId === id &&
    obj.sessionId !== DECOY &&
    obj.sessionId !== PLANTED &&
    obj.sessionId !== ANSWER_SESSION &&
    obj.sessionId !== SESSION_AUD &&
    obj.sessionId !== AUDIENCE &&
    !hasClaim(obj, 'sid'));
  log.debug('Leaving isStore().');
  return yes;
}

function leaks(value, text) {
  log.debug('Entering leaks().');
  const raw = detail(value);
  const yes = raw.indexOf(text) >= 0;
  log.debug('Leaving leaks().');
  return yes;
}

function leaksForeign(value) {
  log.debug('Entering leaksForeign().');
  const yes = leaks(value, PLANTED) || leaks(value, ANSWER_SESSION) ||
    leaks(value, DECOY) || leaks(value, SESSION_AUD);
  log.debug('Leaving leaksForeign().');
  return yes;
}

function lists() {
  log.debug('Entering lists().');
  const held = {
    scopes: [SCOPE],
    audiences: [AUDIENCE],
    resources: [RESOURCE],
    operations: [OPERATION]
  };
  log.debug('Leaving lists().');
  return held;
}

function withFields(extra) {
  log.debug('Entering withFields().');
  const held = lists();
  const over = extra || {};
  Object.keys(over).forEach(function (key) {
    held[key] = over[key];
  });
  log.debug('Leaving withFields().');
  return held;
}

function sameLists(held) {
  log.debug('Entering sameLists().');
  const scopes = held && held.scopes;
  const audiences = held && held.audiences;
  const resources = held && held.resources;
  const operations = held && held.operations;
  const same = !!(scopes && scopes.length === 1 &&
    scopes[0] === SCOPE &&
    audiences && audiences.length === 1 &&
    audiences[0] === AUDIENCE &&
    resources && resources.length === 1 &&
    resources[0] === RESOURCE &&
    operations && operations.length === 1 &&
    operations[0] === OPERATION);
  log.debug('Leaving sameLists().');
  return same;
}

function samePerson(plain, carried) {
  log.debug('Entering samePerson().');
  const same = !!(plain && carried && plain.sub &&
    plain.name === PERSON &&
    carried.sub === plain.sub &&
    carried.name === plain.name &&
    carried.name === PERSON);
  log.debug('Leaving samePerson().');
  return same;
}

function askedOnce() {
  log.debug('Entering askedOnce().');
  const yes = state.hostCalls.length === 1 &&
    state.hostCalls[0] === CLIENT &&
    state.evalArgs === 1 &&
    state.factCalls === 0 &&
    state.listCalls === 0;
  log.debug('Leaving askedOnce().');
  return yes;
}

function engineOf() {
  log.debug('Entering engineOf().');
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
    },
    forAppliesTo: function () {
      return null;
    }
  };
  const engine = new wstrust.WsTrust(deps);
  log.debug('Leaving engineOf().');
  return engine;
}

function draft(engine, confirmation) {
  log.debug('Entering draft().');
  let failed = '';
  let payload = null;
  try {
    const built = engine.jwtDraft(PERSON, AUDIENCE, 5, [], '', '',
      ISSUER, [], confirmation);
    payload = built && built.payload;
  } catch (e) {
    // jwtDraft has to return the claims. A throw is not a payload,
    // so the case records it and the check fails it.
    log.debug('Caught in draft(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving draft().');
  return { failed: failed, payload: payload };
}

function authFor(subject) {
  log.debug('Entering authFor().');
  const auth = {
    subject: subject,
    delegation: {
      element: 'ActAs',
      requester: APP,
      tokenId: 'rst-claim'
    }
  };
  log.debug('Leaving authFor().');
  return auth;
}

function plantedAuth(subject) {
  log.debug('Entering plantedAuth().');
  const auth = authFor(subject);
  auth.sessionId = PLANTED;
  auth.delegation.sessionId = PLANTED;
  auth.delegation.AppliesTo = PLANTED;
  auth.rst = { sessionId: PLANTED };
  auth.Body = { RequestSecurityToken: { sessionId: PLANTED } };
  log.debug('Leaving plantedAuth().');
  return auth;
}

function passedAnswer(extra) {
  log.debug('Entering passedAnswer().');
  const answer = {
    ok: true,
    applies: true,
    scopes: [SCOPE],
    audiences: [AUDIENCE],
    resources: [RESOURCE],
    operations: [OPERATION],
    sessionId: ANSWER_SESSION
  };
  const over = extra || {};
  Object.keys(over).forEach(function (key) {
    answer[key] = over[key];
  });
  log.debug('Leaving passedAnswer().');
  return answer;
}

function project(engine, subject, auth) {
  log.debug('Entering project().');
  state.hostCalls.length = 0;
  state.evalArgs = 0;
  state.seenSession = '';
  state.factCalls = 0;
  let failed = '';
  let projected = null;
  try {
    const given = auth || authFor(subject);
    projected = engine.projectDelegation(given, SESSION_AUD, '');
  } catch (e) {
    // The method catches a lookup throw. One that escapes is not a
    // confirmation, and the case still records it.
    log.debug('Caught in project(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving project().');
  return { failed: failed, projected: projected };
}

function openId(agentId, delegationId, audience, ids) {
  log.debug('Entering openId().');
  const opened = sessions.open({
    agentId: agentId,
    delegationId: delegationId,
    audience: audience
  });
  const id = opened && opened.ok === true && opened.session ?
    opened.session.id : '';
  if (id) {
    ids.push(id);
  }
  log.debug('Leaving openId().');
  return id;
}

function end(id) {
  log.debug('Entering end().');
  if (id) {
    const row = sessions.get(id);
    const live = row && row.ok === true && row.session &&
      row.session.live === true;
    if (live) {
      sessions.terminate(id);
    }
  }
  log.debug('Leaving end().');
}

function countingList() {
  log.debug('Entering countingList().');
  state.listCalls += 1;
  const rows = [];
  [LIVE_DN, QUIET_DN].forEach(function (agentId) {
    rows.push({
      id: DECOY,
      agentId: agentId,
      delegationId: DEL,
      audience: SESSION_AUD,
      live: true
    });
  });
  log.debug('Leaving countingList().');
  return { ok: true, sessions: rows };
}

function liveClaim(t, engine, liveId) {
  log.debug('Entering liveClaim().');
  t.log.info('=== 1. one live session ===');
  state.answer = passedAnswer({
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  });
  const passed = project(engine, LIVE_DN);
  const answered = passed.projected;
  const confirmation = answered && answered.confirmation;
  const plain = draft(engine, null);
  const full = draft(engine, confirmation);
  const payload = full.payload;
  t.check(!passed.failed && !plain.failed && !full.failed &&
    answered && answered.ok === true &&
    answered.applies === true &&
    answered.errorCode === '' &&
    answered.errorCode !== NO_HOST &&
    state.seenSession === liveId &&
    fourMatch(confirmation) && sameLists(confirmation) &&
    isStore(confirmation, liveId) &&
    fourAbsent(answered) && noSessionId(answered) &&
    !leaksForeign(confirmation) &&
    fourMatch(payload) && isStore(payload, liveId) &&
    payload.sessionId !== payload.sub &&
    payload.sessionId !== payload.name &&
    payload.scope === SCOPE &&
    samePerson(plain.payload, payload) &&
    noSessionId(plain.payload) &&
    askedOnce(),
    '1. the live session is on the confirmation and on ' +
      'claims.sessionId, the person is unchanged, and sid is absent',
    detail({
      failed: passed.failed || plain.failed || full.failed,
      seen: state.seenSession,
      id: liveId,
      sessionId: payload && payload.sessionId,
      sub: payload && payload.sub,
      name: payload && payload.name,
      sid: payload && payload.sid,
      hosts: state.hostCalls.slice(),
      evalArgs: state.evalArgs,
      facts: state.factCalls,
      lists: state.listCalls,
      code: answered && answered.errorCode
    }));
  log.debug('Leaving liveClaim().');
}

function skipped(t, engine, liveId) {
  log.debug('Entering skipped().');
  t.log.info('=== 2. a skip, a refusal, and no confirmation ===');
  state.answer = {
    ok: true,
    applies: false,
    scopes: [SCOPE],
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL,
    sessionId: ANSWER_SESSION
  };
  const skip = project(engine, LIVE_DN);
  const skipAnswer = skip.projected;
  const plain = draft(engine, null);
  t.check(!skip.failed && !plain.failed && skipAnswer &&
    skipAnswer.ok === true && skipAnswer.applies === false &&
    !skipAnswer.confirmation &&
    fourAbsent(skipAnswer) && noSessionId(skipAnswer) &&
    !leaks(skipAnswer, liveId) && !leaksForeign(skipAnswer) &&
    !leaks(skipAnswer, SITUATION) &&
    noSessionId(plain.payload) &&
    state.seenSession === liveId &&
    askedOnce(),
    '2. a skip has no confirmation, and a draft without one has ' +
      'no sessionId',
    detail({
      failed: skip.failed || plain.failed,
      seen: state.seenSession,
      answer: skipAnswer,
      lists: state.listCalls
    }));
  state.answer = {
    ok: false,
    applies: true,
    errors: ['refused'],
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL,
    sessionId: ANSWER_SESSION
  };
  const refused = project(engine, LIVE_DN);
  const refusedAnswer = refused.projected;
  t.check(!refused.failed && refusedAnswer &&
    refusedAnswer.ok === false &&
    refusedAnswer.applies === true &&
    refusedAnswer.why === 'refused' &&
    refusedAnswer.errorCode !== NO_HOST &&
    !refusedAnswer.confirmation &&
    fourAbsent(refusedAnswer) && noSessionId(refusedAnswer) &&
    !leaks(refusedAnswer, liveId) && !leaksForeign(refusedAnswer) &&
    state.seenSession === liveId &&
    askedOnce(),
    '2. a refusal has no confirmation and no sessionId',
    detail({
      failed: refused.failed,
      seen: state.seenSession,
      code: refusedAnswer && refusedAnswer.errorCode,
      answer: refusedAnswer
    }));
  const blank = draft(engine, withFields({ sessionId: '' }));
  const object = draft(engine, withFields({
    sessionId: { id: PLANTED }
  }));
  const missing = draft(engine, lists());
  const spaces = draft(engine, withFields({ sessionId: SPACES }));
  const objectText = detail(object.payload);
  t.check(!blank.failed && !object.failed && !missing.failed &&
    !spaces.failed &&
    noSessionId(blank.payload) && noSessionId(object.payload) &&
    noSessionId(missing.payload) &&
    spaces.payload && spaces.payload.sessionId === SPACES &&
    !hasClaim(spaces.payload, 'sid') &&
    objectText.indexOf(PLANTED) < 0 &&
    objectText.indexOf('[object Object]') < 0 &&
    samePerson(plain.payload, blank.payload) &&
    samePerson(plain.payload, object.payload) &&
    samePerson(plain.payload, missing.payload) &&
    samePerson(plain.payload, spaces.payload),
    '2. a blank, an object and a missing sessionId set no claim, ' +
      'and spaces are not trimmed',
    detail({
      failed: blank.failed || object.failed || missing.failed ||
        spaces.failed,
      spaces: spaces.payload && spaces.payload.sessionId
    }));
  log.debug('Leaving skipped().');
}

function noSession(t, engine) {
  log.debug('Entering noSession().');
  t.log.info('=== 3. no live session ===');
  state.answer = passedAnswer({
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  });
  const passed = project(engine, QUIET_DN, plantedAuth(QUIET_DN));
  const answered = passed.projected;
  const confirmation = answered && answered.confirmation;
  const plain = draft(engine, null);
  const full = draft(engine, confirmation);
  const payload = full.payload;
  t.check(!passed.failed && !plain.failed && !full.failed &&
    answered && answered.ok === true &&
    answered.applies === true &&
    answered.errorCode === '' &&
    answered.errorCode !== NO_HOST &&
    state.seenSession === '' &&
    fourMatch(confirmation) && sameLists(confirmation) &&
    noSessionId(confirmation) &&
    !leaks(confirmation, PLANTED) &&
    !leaks(confirmation, ANSWER_SESSION) &&
    !leaks(confirmation, DECOY) &&
    fourMatch(payload) && noSessionId(payload) &&
    samePerson(plain.payload, payload) &&
    payload.scope === SCOPE &&
    askedOnce(),
    '3. no live session omits sessionId, and a planted id is not ' +
      'invented',
    detail({
      failed: passed.failed || plain.failed || full.failed,
      seen: state.seenSession,
      sessionId: confirmation && confirmation.sessionId,
      claim: payload && payload.sessionId,
      lists: state.listCalls,
      code: answered && answered.errorCode
    }));
  log.debug('Leaving noSession().');
}

function planted(t, engine, liveId) {
  log.debug('Entering planted().');
  t.log.info('=== 4. a planted RST session id ===');
  state.answer = passedAnswer({
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  });
  const passed = project(engine, LIVE_DN, plantedAuth(LIVE_DN));
  const answered = passed.projected;
  const confirmation = answered && answered.confirmation;
  const plain = draft(engine, null);
  const full = draft(engine, confirmation);
  const payload = full.payload;
  t.check(!passed.failed && !plain.failed && !full.failed &&
    answered && answered.ok === true &&
    answered.applies === true &&
    answered.errorCode === '' &&
    answered.errorCode !== NO_HOST &&
    state.seenSession === liveId &&
    fourMatch(confirmation) && isStore(confirmation, liveId) &&
    !leaksForeign(confirmation) &&
    fourMatch(payload) && isStore(payload, liveId) &&
    payload.sessionId !== payload.sub &&
    samePerson(plain.payload, payload) &&
    noSessionId(plain.payload) &&
    askedOnce(),
    '4. the claim is the store id, not the id planted on the RST',
    detail({
      failed: passed.failed || plain.failed || full.failed,
      seen: state.seenSession,
      id: liveId,
      sessionId: payload && payload.sessionId,
      lists: state.listCalls
    }));
  log.debug('Leaving planted().');
}

function install() {
  log.debug('Entering install().');
  exchange.evaluate = function (input) {
    state.evalArgs = arguments.length;
    let seen = '';
    if (input && typeof input.sessionId === 'string') {
      seen = input.sessionId;
    }
    state.seenSession = seen;
    return state.answer;
  };
  hosts.hostForClient = function (clientId) {
    state.hostCalls.push(clientId);
    return '';
  };
  facts.evaluate = function () {
    state.factCalls += 1;
    return { ok: true };
  };
  log.debug('Leaving install().');
}

function run(t) {
  log.debug('Entering run().');
  const previousEvaluate = exchange.evaluate;
  const previousHost = hosts.hostForClient;
  const previousFacts = facts.evaluate;
  const previousList = sessions.list;
  const ids = [];
  state.listCalls = 0;
  state.factCalls = 0;
  const engine = engineOf();
  try {
    install();
    sessions.list = countingList;
    t.check(typeof engine.jwtDraft === 'function' &&
      typeof engine.projectDelegation === 'function' &&
      typeof previousEvaluate === 'function' &&
      typeof previousHost === 'function' &&
      typeof previousFacts === 'function' &&
      typeof previousList === 'function',
      'fixture: jwtDraft and projectDelegation are on the instance',
      typeof engine.jwtDraft);
    const liveId = openId(LIVE_DN, DEL, SESSION_AUD, ids);
    t.check(!!liveId && liveId !== DECOY && state.listCalls === 0,
      'fixture: a live session opened, and the store was not listed',
      detail({ id: liveId, lists: state.listCalls }));
    liveClaim(t, engine, liveId);
    skipped(t, engine, liveId);
    noSession(t, engine);
    planted(t, engine, liveId);
  } finally {
    exchange.evaluate = previousEvaluate;
    hosts.hostForClient = previousHost;
    facts.evaluate = previousFacts;
    sessions.list = previousList;
    ids.forEach(function (id) {
      end(id);
    });
  }
  t.check(exchange.evaluate === previousEvaluate &&
    hosts.hostForClient === previousHost &&
    facts.evaluate === previousFacts &&
    sessions.list === previousList,
    'evaluate, hostForClient, the facts read and list are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_wstrust_session_claim',
  describe: 'WS-Trust copies the execution session onto the JWT ' +
    'only from the session already resolved (#3028)',
  run: run
};
