// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_oauth_session_claim.js
//
// ===========================================================================
// RFC 8693 COPIES THE EXECUTION SESSION (#3028).
//
// projectTokenExchange, accessTokenUnsigned and introspectionAnswer
// are the real methods. The session is the one the projection settled:
// `agent_sessions.resolve()` decides it, and this door carries it.
// hostForClient, evaluate and delegations.live are stubbed. The subject
// token's sid stays the facts argument. STS-AGENT-0215 is not a success.
// The stubs are restored.
//
// 1. The settled session is on the acceptance. The facts read still
//    receives the subject token's sid. sub is not the session, and
//    sid is not set from it. A planted body session id and
//    subject.session_id are not the claim.
// 2. The access-token plan and introspection copy that id only when
//    it is a non-empty string. Spaces are not trimmed. A blank, an
//    object and a missing id set none. A client-credentials token
//    with no session id gains none.
// 3. The `agent_session` the request names is what the projection is
//    asked about, and what it settles is what is copied.
// 4. No session settled omits sessionId. The four situation strings
//    are still copied.
// 5. A skip does not copy.
// 6. Nor does a projection refusal or a facts refusal.
// 7. A session named where no agent is a party is refused.
// ===========================================================================

delete process.env.CONFIG_FILE;

const oauth2 = require('../oauth-oidc/oauth2');
const hosts = require('../common/agent_hosts');
const exchange = require('../oauth-oidc/agent_exchange');
const facts = require('../risk/agent_facts');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_oauth_session_claim',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const LIVE_ID = 'c3028301-1111-4111-8111-000000000031';
const QUIET_ID = 'c3028302-2222-4222-8222-000000000032';
const LIVE_DN = 'cn=' + LIVE_ID + ',ou=agents,' + BASE;
const QUIET_DN = 'cn=' + QUIET_ID + ',ou=agents,' + BASE;
const CLIENT = 'oauth-session-3028';
const HOST = 'host-oauth-session';
const TOKEN_SID = 'token-sid-oauth-session';
const PLANTED_BODY = 'body-session-not-the-store';
const PLANTED_SUBJECT = 'subject-session-id-not-the-store';
const NAMED = 'session-the-request-names';
const SETTLED = 'session-the-projection-settled';
const NO_AGENT = 'STS-AGENT-0396';
const SITUATION = 'agent-for-person';
const SUBJECT = 'urn:sts:subject:oauth-session-ada';
const ACTOR = 'urn:sts:actor:oauth-session-bot';
const REL = 'rel-oauth-session-row';
const CLAIM_REL = 'claim-rel-oauth-session';
const PAY = 'https://api.example/oauth-session';
const EVIL = 'evil-host';
const NO_HOST = 'STS-AGENT-0215';
const FACTS_CODE = 'STS-AGENT-0153';
const PROJECTION_CODE = 'STS-AGENT-0152';
const SPACES = '   ';
const SCOPE = 'read';
const ISSUER = 'https://sts.example';
const JTI = 'jti-oauth-session-3028';
const CLIENT_SUB = 'urn:sts:client:' + CLIENT;

const state = {
  applies: true,
  exchangeOk: true,
  factsMode: 'low',
  settled: SETTLED,
  hostCalls: [],
  factBodies: [],
  seenSession: '',
  evalHost: '',
  evalCalls: 0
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
    obj.relationshipId === CLAIM_REL);
  log.debug('Leaving fourMatch().');
  return match;
}

function leaks(value, text) {
  log.debug('Entering leaks().');
  let yes = false;
  if (text) {
    yes = detail(value).indexOf(text) >= 0;
  }
  log.debug('Leaving leaks().');
  return yes;
}

function foreign(value) {
  log.debug('Entering foreign().');
  const yes = leaks(value, PLANTED_BODY) ||
    leaks(value, PLANTED_SUBJECT) ||
    leaks(value, TOKEN_SID) ||
    leaks(value, EVIL);
  log.debug('Leaving foreign().');
  return yes;
}

function isStore(obj, id) {
  log.debug('Entering isStore().');
  const yes = !!(obj && id && obj.sessionId === id &&
    obj.sessionId !== PLANTED_BODY &&
    obj.sessionId !== PLANTED_SUBJECT &&
    obj.sessionId !== TOKEN_SID &&
    obj.sessionId !== PAY &&
    !hasClaim(obj, 'sid') &&
    !hasClaim(obj, 'sub'));
  log.debug('Leaving isStore().');
  return yes;
}

function withExtra(body, extra) {
  log.debug('Entering withExtra().');
  const add = extra || {};
  Object.keys(add).forEach(function (key) {
    body[key] = add[key];
  });
  log.debug('Leaving withExtra().');
  return body;
}

function subjectFor(agentId) {
  log.debug('Entering subjectFor().');
  const subject = {
    sub: agentId,
    username: '',
    sid: TOKEN_SID,
    session_id: PLANTED_SUBJECT,
    hostId: EVIL
  };
  log.debug('Leaving subjectFor().');
  return subject;
}

function prepare(opts) {
  log.debug('Entering prepare().');
  const asked = opts || {};
  state.applies = asked.applies !== false;
  state.exchangeOk = asked.exchangeOk !== false;
  state.factsMode = asked.factsMode || 'low';
  state.settled = asked.settled === undefined ? SETTLED : asked.settled;
  state.hostCalls.length = 0;
  state.factBodies.length = 0;
  state.seenSession = '';
  state.evalHost = '';
  state.evalCalls = 0;
  log.debug('Leaving prepare().');
}

function exchangeInput(extra) {
  log.debug('Entering exchangeInput().');
  const body = {
    grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
    clientId: CLIENT,
    subject: subjectFor(LIVE_DN),
    scope: 'read wider',
    audiences: [PAY, EVIL],
    sessionId: PLANTED_BODY,
    hostId: EVIL,
    host: EVIL
  };
  const out = withExtra(body, extra);
  log.debug('Leaving exchangeInput().');
  return out;
}

function serverOf() {
  log.debug('Entering serverOf().');
  const server = new oauth2.OAuth2Server(
    oauth2.OAuth2Server.defaultDeps());
  log.debug('Leaving serverOf().');
  return server;
}

function attempt(fn) {
  log.debug('Entering attempt().');
  let thrown = '';
  let result = null;
  try {
    result = fn();
  } catch (e) {
    // A lookup throw must not escape the projection. The case
    // records a message that did.
    log.debug('Caught in attempt(): ' + ((e && e.message) || e));
    thrown = (e && e.message) || String(e);
  }
  log.debug('Leaving attempt().');
  return { thrown: thrown, result: result };
}

function project(server, extra) {
  log.debug('Entering project().');
  const out = attempt(function () {
    return server.projectTokenExchange(exchangeInput(extra));
  });
  log.debug('Leaving project().');
  return out;
}

function passedAnswer() {
  log.debug('Entering passedAnswer().');
  const answer = {
    ok: true,
    applies: true,
    scopes: [SCOPE],
    audiences: [PAY],
    resources: ['res-oauth-session'],
    operations: ['use'],
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: CLAIM_REL,
    sessionId: state.settled
  };
  log.debug('Leaving passedAnswer().');
  return answer;
}

function exchangeAnswer(input) {
  log.debug('Entering exchangeAnswer().');
  let answer = null;
  if (!input || !input.agentId || state.applies === false) {
    answer = {
      ok: true,
      applies: false,
      situation: SITUATION,
      subject: SUBJECT,
      actor: ACTOR,
      relationshipId: CLAIM_REL,
      sessionId: state.settled
    };
  } else if (state.exchangeOk === false) {
    answer = {
      ok: false,
      applies: true,
      errors: ['held'],
      situation: SITUATION,
      subject: SUBJECT,
      actor: ACTOR,
      relationshipId: CLAIM_REL,
      sessionId: state.settled
    };
    errorCodes.mark(answer, PROJECTION_CODE);
  } else {
    answer = passedAnswer();
  }
  log.debug('Leaving exchangeAnswer().');
  return answer;
}

function factsSeen(agentId, storeId, asked) {
  log.debug('Entering factsSeen().');
  const body = state.factBodies[0];
  const yes = state.factBodies.length === 1 && !!body &&
    body.subject === agentId &&
    body.relationshipId === REL &&
    body.sessionId === TOKEN_SID &&
    body.sessionId !== storeId &&
    body.sessionId !== PLANTED_BODY &&
    body.sessionId !== PLANTED_SUBJECT &&
    state.seenSession === (asked || '') &&
    state.evalCalls === 1 &&
    state.evalHost === HOST &&
    state.hostCalls.length === 1 &&
    state.hostCalls[0] === CLIENT;
  log.debug('Leaving factsSeen().');
  return yes;
}

function success(obj) {
  log.debug('Entering success().');
  const yes = !!(obj && obj.skip === false && obj.refused === false &&
    obj.code !== NO_HOST && obj.scope === SCOPE && fourMatch(obj));
  log.debug('Leaving success().');
  return yes;
}

function capture() {
  log.debug('Entering capture().');
  const saved = {
    hostForClient: hosts.hostForClient,
    evaluate: exchange.evaluate,
    factsEvaluate: facts.evaluate,
    live: delegations.live
  };
  log.debug('Leaving capture().');
  return saved;
}

function restore(saved) {
  log.debug('Entering restore().');
  hosts.hostForClient = saved.hostForClient;
  exchange.evaluate = saved.evaluate;
  facts.evaluate = saved.factsEvaluate;
  delegations.live = saved.live;
  log.debug('Leaving restore().');
}

function install() {
  log.debug('Entering install().');
  hosts.hostForClient = function (clientId) {
    state.hostCalls.push(clientId);
    return HOST;
  };
  exchange.evaluate = function (input) {
    state.evalCalls += 1;
    let host = '';
    if (arguments.length > 1 && typeof arguments[1] === 'string') {
      host = arguments[1];
    }
    state.evalHost = host;
    if (input && typeof input.sessionId === 'string') {
      state.seenSession = input.sessionId;
    } else {
      state.seenSession = '';
    }
    return exchangeAnswer(input);
  };
  delegations.live = function () {
    return {
      ok: true,
      relationship: { id: REL }
    };
  };
  facts.evaluate = function (body) {
    state.factBodies.push(body);
    if (state.factsMode === 'refuse') {
      const refused = { ok: false, errors: ['no'] };
      errorCodes.mark(refused, FACTS_CODE);
      return refused;
    }
    return { ok: true, level: 'LOW' };
  };
  log.debug('Leaving install().');
}

function tokenOpts(extra) {
  log.debug('Entering tokenOpts().');
  const opts = {
    grant: 'client_credentials',
    client_id: CLIENT,
    sub: CLIENT_SUB,
    user: {
      sub: CLIENT_SUB,
      username: CLIENT
    },
    access_jti: JTI,
    status_ref: { idx: 7, uri: ISSUER + '/status' },
    scope: ''
  };
  const out = withExtra(opts, extra);
  log.debug('Leaving tokenOpts().');
  return out;
}

function planOf(server, extra) {
  log.debug('Entering planOf().');
  const out = attempt(function () {
    return server.accessTokenUnsigned(ISSUER, tokenOpts(extra));
  });
  log.debug('Leaving planOf().');
  return out;
}

function payload(plan) {
  log.debug('Entering payload().');
  const body = plan && plan.result && plan.result.payload;
  log.debug('Leaving payload().');
  return body || null;
}

function introOf(server, claims) {
  log.debug('Entering introOf().');
  const out = attempt(function () {
    return server.introspectionAnswer(claims || {});
  });
  log.debug('Leaving introOf().');
  return out;
}

function sidUntouched(plain, carried, storeId) {
  log.debug('Entering sidUntouched().');
  const plainHas = hasClaim(plain, 'sid');
  const carriedHas = hasClaim(carried, 'sid');
  const plainSid = plain && plain.sid;
  const carriedSid = carried && carried.sid;
  const yes = plainHas === carriedHas && plainSid === carriedSid &&
    carriedSid !== storeId;
  log.debug('Leaving sidUntouched().');
  return yes;
}

function subUntouched(plain, carried, storeId) {
  log.debug('Entering subUntouched().');
  const yes = !!(plain && carried && plain.sub === CLIENT_SUB &&
    carried.sub === plain.sub && carried.sub !== storeId &&
    carried.sub !== SUBJECT &&
    carried.sessionId !== carried.sub);
  log.debug('Leaving subUntouched().');
  return yes;
}

function oneLive(t, server, liveId) {
  log.debug('Entering oneLive().');
  t.log.info('=== 1. the settled session ===');
  prepare({});
  const passed = project(server);
  const result = passed.result;
  t.check(passed.thrown === '' && success(result) &&
    isStore(result, liveId) && fourMatch(result) &&
    factsSeen(LIVE_DN, liveId) && !foreign(result) &&
    result.subject === SUBJECT && result.subject !== liveId,
    '1. the live session is the acceptance, and the facts read ' +
      'still receives the subject token sid',
    detail({
      thrown: passed.thrown,
      sessionId: result && result.sessionId,
      id: liveId,
      seen: state.seenSession,
      facts: state.factBodies[0],
      code: result && result.code
    }));
  log.debug('Leaving oneLive().');
}

function payloadOf(t, server, liveId) {
  log.debug('Entering payloadOf().');
  t.log.info('=== 2. the access token and introspection ===');
  const four = {
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: CLAIM_REL
  };
  const plain = planOf(server);
  const carried = planOf(server, withExtra({
    sessionId: liveId
  }, four));
  const plainPayload = payload(plain);
  const carriedPayload = payload(carried);
  const blanks = planOf(server, withExtra({
    sessionId: ''
  }, four));
  const blankPayload = payload(blanks);
  const objectPlan = planOf(server, {
    sessionId: { id: PLANTED_BODY }
  });
  const objectPayload = payload(objectPlan);
  const spaces = planOf(server, { sessionId: SPACES });
  const spacesPayload = payload(spaces);
  const objectText = detail(objectPayload);
  t.check(!plain.thrown && !carried.thrown && !blanks.thrown &&
    !objectPlan.thrown && !spaces.thrown &&
    plainPayload && carriedPayload && blankPayload &&
    objectPayload && spacesPayload &&
    fourAbsent(plainPayload) && !hasClaim(plainPayload, 'sessionId') &&
    fourMatch(carriedPayload) &&
    carriedPayload.sessionId === liveId &&
    subUntouched(plainPayload, carriedPayload, liveId) &&
    sidUntouched(plainPayload, carriedPayload, liveId) &&
    fourMatch(blankPayload) &&
    !hasClaim(blankPayload, 'sessionId') &&
    !hasClaim(objectPayload, 'sessionId') &&
    objectText.indexOf(PLANTED_BODY) < 0 &&
    spacesPayload.sessionId === SPACES &&
    sidUntouched(plainPayload, spacesPayload, liveId) &&
    spacesPayload.sub === CLIENT_SUB,
    '2. the payload copies sessionId only when it is a non-empty ' +
      'string, and sid and sub stay',
    detail({
      plain: plain.thrown, carried: carried.thrown,
      sessionId: carriedPayload && carriedPayload.sessionId,
      sub: carriedPayload && carriedPayload.sub,
      sid: carriedPayload && carriedPayload.sid,
      spaces: spacesPayload && spacesPayload.sessionId
    }));
  const introPlain = introOf(server, plainPayload);
  const introFull = introOf(server, carriedPayload);
  const introBlank = introOf(server, {
    typ: 'Bearer',
    sub: CLIENT_SUB,
    client_id: CLIENT,
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: CLAIM_REL,
    sessionId: ''
  });
  const introObject = introOf(server, {
    typ: 'Bearer',
    sub: CLIENT_SUB,
    sessionId: { id: PLANTED_BODY }
  });
  const introSpaces = introOf(server, {
    typ: 'Bearer',
    sub: CLIENT_SUB,
    sessionId: SPACES
  });
  const full = introFull.result;
  const blank = introBlank.result;
  const objectAnswer = introObject.result;
  const spacesAnswer = introSpaces.result;
  const objectAnswerText = detail(objectAnswer);
  t.check(!introPlain.thrown && !introFull.thrown &&
    !introBlank.thrown && !introObject.thrown &&
    !introSpaces.thrown &&
    introPlain.result && full && blank && objectAnswer &&
    spacesAnswer &&
    !hasClaim(introPlain.result, 'sessionId') &&
    fourAbsent(introPlain.result) &&
    fourMatch(full) && full.sessionId === liveId &&
    full.sub === CLIENT_SUB && full.sub !== liveId &&
    !hasClaim(full, 'sid') &&
    fourMatch(blank) && !hasClaim(blank, 'sessionId') &&
    !hasClaim(objectAnswer, 'sessionId') &&
    objectAnswerText.indexOf(PLANTED_BODY) < 0 &&
    spacesAnswer.sessionId === SPACES &&
    spacesAnswer.sub === CLIENT_SUB &&
    !hasClaim(spacesAnswer, 'sid'),
    '2. introspection copies sessionId only when the token claim ' +
      'is that non-empty string',
    detail({
      thrown: introFull.thrown,
      sessionId: full && full.sessionId,
      sub: full && full.sub,
      blank: blank && blank.sessionId,
      spaces: spacesAnswer && spacesAnswer.sessionId
    }));
  log.debug('Leaving payloadOf().');
}

function named(t, server) {
  log.debug('Entering named().');
  t.log.info('=== 3. a session the request names ===');
  prepare({});
  const passed = project(server, { agentSession: NAMED });
  const result = passed.result;
  t.check(passed.thrown === '' && success(result) &&
    isStore(result, SETTLED) && !foreign(result) &&
    factsSeen(LIVE_DN, SETTLED, NAMED),
    '3. the projection is asked about the named session, and what it ' +
      'settles is copied',
    detail({ thrown: passed.thrown, seen: state.seenSession,
      sessionId: result && result.sessionId }));
  prepare({ applies: false });
  const unowned = project(server, { agentSession: NAMED }).result;
  t.check(unowned && unowned.refused === true && unowned.code === NO_AGENT,
    '7. a session named where no agent is a party is refused',
    detail(unowned));
  log.debug('Leaving named().');
}

function none(t, server) {
  log.debug('Entering none().');
  t.log.info('=== 4. no session settled ===');
  prepare({ settled: '' });
  const passed = project(server, { subject: subjectFor(QUIET_DN) });
  const result = passed.result;
  t.check(passed.thrown === '' && success(result) &&
    !hasClaim(result, 'sessionId') && !hasClaim(result, 'sid') &&
    !hasClaim(result, 'sub') && fourMatch(result) &&
    factsSeen(QUIET_DN, SETTLED) && !foreign(result) &&
    result.subject === SUBJECT,
    '4. no session settled omits sessionId, and the four strings ' +
      'are still copied',
    detail({
      thrown: passed.thrown,
      sessionId: result && result.sessionId,
      facts: state.factBodies[0] && state.factBodies[0].sessionId,
      code: result && result.code
    }));
  log.debug('Leaving none().');
}

function skipped(t, server, liveId) {
  log.debug('Entering skipped().');
  t.log.info('=== 5. a skip ===');
  prepare({ applies: false });
  const passed = project(server);
  const result = passed.result;
  t.check(passed.thrown === '' && result && result.skip === true &&
    detail(result) === '{"skip":true}' &&
    fourAbsent(result) && !hasClaim(result, 'sessionId') &&
    !hasClaim(result, 'sid') && state.seenSession === '' &&
    state.factBodies.length === 0 &&
    !leaks(result, liveId) &&
    !foreign(result),
    '5. a skip does not copy the execution session',
    detail({
      thrown: passed.thrown,
      result: result,
      seen: state.seenSession
    }));
  log.debug('Leaving skipped().');
}

function projectionRefused(t, server, liveId) {
  log.debug('Entering projectionRefused().');
  t.log.info('=== 6. a projection refusal ===');
  prepare({ exchangeOk: false });
  const passed = project(server);
  const result = passed.result;
  t.check(passed.thrown === '' && result &&
    result.skip === false && result.refused === true &&
    result.code === PROJECTION_CODE && result.code !== NO_HOST &&
    result.sentence === 'held' && fourAbsent(result) &&
    !hasClaim(result, 'sessionId') && !hasClaim(result, 'scope') &&
    state.factBodies.length === 0 &&
    state.seenSession === '' &&
    !leaks(result, liveId) && !foreign(result),
    '6. a projection refusal does not copy',
    detail({
      thrown: passed.thrown,
      result: result
    }));
  log.debug('Leaving projectionRefused().');
}

function factsRefused(t, server, liveId) {
  log.debug('Entering factsRefused().');
  t.log.info('=== 6. a facts refusal ===');
  prepare({ factsMode: 'refuse' });
  const passed = project(server);
  const result = passed.result;
  t.check(passed.thrown === '' && result &&
    result.skip === false && result.refused === true &&
    result.code === FACTS_CODE && result.code !== NO_HOST &&
    result.sentence === 'no' && fourAbsent(result) &&
    !hasClaim(result, 'sessionId') && !hasClaim(result, 'scope') &&
    factsSeen(LIVE_DN, liveId) &&
    !leaks(result, liveId) && !foreign(result),
    '6. a facts refusal does not copy',
    detail({
      thrown: passed.thrown,
      result: result,
      facts: state.factBodies.length
    }));
  log.debug('Leaving factsRefused().');
}

function run(t) {
  log.debug('Entering run().');
  const saved = capture();
  const server = serverOf();
  try {
    install();
    t.check(typeof server.projectTokenExchange === 'function' &&
      typeof server.accessTokenUnsigned === 'function' &&
      typeof server.introspectionAnswer === 'function',
      'fixture: the exchange and the token helpers are on the ' +
        'instance',
      typeof server.projectTokenExchange);
    oneLive(t, server, SETTLED);
    named(t, server);
    none(t, server);
    skipped(t, server, SETTLED);
    projectionRefused(t, server, SETTLED);
    factsRefused(t, server, SETTLED);
    payloadOf(t, server, SETTLED);
  } finally {
    restore(saved);
  }
  t.check(hosts.hostForClient === saved.hostForClient &&
    exchange.evaluate === saved.evaluate &&
    facts.evaluate === saved.factsEvaluate &&
    delegations.live === saved.live,
    'hostForClient, the projection, the facts and the relationship ' +
      'are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_oauth_session_claim',
  describe: 'OAuth exchange copies the execution session the ' +
    'projection settled, not one from the subject token (#3028)',
  run: run
};
