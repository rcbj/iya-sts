// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_session_claim.js
//
// ===========================================================================
// GNAP NAMES THE EXECUTION SESSION ON THE ACCESS TOKEN (#3028).
//
// deriveToken is the real method. The session is the one the projection
// settled: `agent_sessions.resolve()` decides it, and this door carries it.
// evaluate is stubbed to pass and to settle one. The sign-on id stays what
// the facts read is given. hostForClient returns '', so the call has no
// host and STS-AGENT-0215 is not a success. Nothing is signed. The stubs
// are restored.
//
// 1. The settled session is on the JWT model and not on the HTTP token
//    or the continuation. sub is unchanged. sid is absent.
// 2. The `agent_session` the request names is what the projection is
//    asked about, and what it settles is still what is copied.
// 3. No session settled omits sessionId and still issues.
// 4. A skip and a refusal stash no sessionId.
// 5. A session id planted on the grant, the request, the relationship and
//    the original grant is not the claim.
// ===========================================================================

delete process.env.CONFIG_FILE;

// The register's index is the directory's, and without one no client can
// be told from an agent's, which refuses.
require('../ldap/ldap_server');
const { GnapGrants } = require('../gnap/gnap_grants');
const { GnapTokens } = require('../gnap/gnap_tokens');
const hosts = require('../common/agent_hosts');
const agents = require('../common/agents');
const exchange = require('../oauth-oidc/agent_exchange');
const facts = require('../risk/agent_facts');
const delegations = require('../common/agent_delegations');

const log = require('bunyan').createLogger({
  name: 'agent_gnap_session_claim',
  level: process.env.LOG_LEVEL || 'info'
});

const LIVE_ID = '6f0a1c84-91d2-4e37-8b55-3028aa1100a1';
const QUIET_ID = '6f0a1c84-91d2-4e37-8b55-3028aa1100a2';
const LIVE_URN = 'urn:uuid:' + LIVE_ID;
const QUIET_URN = 'urn:uuid:' + QUIET_ID;
const CLIENT = 'gnap-session-instance';
const IDENTIFIER = 'gnap-session-client';
const SCOPE = 'pay.read';
const SITUATION = 'agent-for-person-gnap-session';
const SUBJECT = 'urn:sts:subject:gnap-session-claim';
const ACTOR = 'urn:sts:actor:gnap-session-claim';
const REL = 'rel-from-evaluate-gnap-session';
const ROW_ID = 'rel-row-gnap-session-claim';
const SIGNON = 'signon-gnap-session-claim';
const PERSON_SUB = 'urn:sts:person:gnap-session-claim';
const ACT_SUB = 'urn:sts:client:gnap-session-rs';
const SPACED = '  kept  ';
const AUD_OLD = 'https://tools.example/gnap-session-old';
const AUD_NEW = 'https://tools.example/gnap-session-new';
const SETTLED = 'session-the-projection-settled';
const NAMED = 'session-the-request-names';
const PLANTED_GRANT = 'grant-body-session-not-the-claim';
const PLANTED_BODY = 'request-session-not-the-claim';
const PLANTED_ROW = 'relationship-session-not-the-claim';
const PLANTED_ORIGINAL = 'original-grant-session-not-the-claim';
const NO_HOST = 'STS-AGENT-0215';

const state = {
  mode: 'pass',
  sub: LIVE_URN,
  evalArgs: 0,
  evalSession: '',
  factCalls: 0,
  factSession: '',
  named: '',
  settled: SETTLED
};

function has(obj, name) {
  log.debug('Entering has().');
  const present = !!(obj &&
    Object.prototype.hasOwnProperty.call(obj, name));
  log.debug('Leaving has().');
  return present;
}

function detail(value) {
  log.debug('Entering detail().');
  const text = JSON.stringify(value);
  log.debug('Leaving detail().');
  return text;
}

function reset(mode, sub) {
  log.debug('Entering reset().');
  state.mode = mode;
  state.sub = sub;
  state.evalArgs = 0;
  state.evalSession = '';
  state.factCalls = 0;
  state.factSession = '';
  state.named = '';
  state.settled = SETTLED;
  log.debug('Leaving reset().');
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
    relationshipId: REL,
    sessionId: state.settled
  };
  if (state.mode === 'skip') {
    body.applies = false;
  } else if (state.mode === 'refuse') {
    body.ok = false;
    body.errors = ['the projection refused it'];
  }
  log.debug('Leaving answerFor().');
  return body;
}

function rowFor(agentId) {
  log.debug('Entering rowFor().');
  const held = {
    id: ROW_ID,
    status: 'active',
    delegate: String(agentId || ''),
    delegator: 'uid=ada,ou=users,dc=example,dc=com',
    authority: true,
    sessionId: PLANTED_ROW,
    scopes: ['should-not-copy']
  };
  log.debug('Leaving rowFor().');
  return held;
}

function passedCode(result) {
  log.debug('Entering passedCode().');
  const code = result ? String(result.errorCode || '') : NO_HOST;
  const ok = !!(result && result.ok === true && code !== NO_HOST);
  log.debug('Leaving passedCode().');
  return ok;
}

function isStore(value, id) {
  log.debug('Entering isStore().');
  const yes = !!(id && value === id && value !== PLANTED_GRANT &&
    value !== PLANTED_BODY && value !== PLANTED_ROW &&
    value !== PLANTED_ORIGINAL && value !== SIGNON &&
    value !== AUD_OLD && value !== AUD_NEW);
  log.debug('Leaving isStore().');
  return yes;
}

function factsKept() {
  log.debug('Entering factsKept().');
  const ok = state.evalArgs === 1 && state.evalSession === state.named &&
    state.factCalls === 1 && state.factSession === SIGNON;
  log.debug('Leaving factsKept().');
  return ok;
}

function tokenOk(token) {
  log.debug('Entering tokenOk().');
  const allowed = {
    value: true,
    access: true,
    expires_in: true,
    label: true,
    flags: true,
    manage: true
  };
  const names = Object.keys(token || {});
  let ok = !!(token && typeof token.value === 'string' &&
    token.value && !has(token, 'sessionId') && !has(token, 'sid'));
  for (let i = 0; i < names.length; i++) {
    if (!allowed[names[i]]) {
      ok = false;
    }
  }
  log.debug('Leaving tokenOk().');
  return ok;
}

function continuationOk(member) {
  log.debug('Entering continuationOk().');
  const keys = Object.keys(member || {}).sort().join(',');
  const access = member && member.access_token;
  const accessKeys = Object.keys(access || {}).sort().join(',');
  const ok = keys === 'access_token,uri,wait' &&
    accessKeys === 'value' && !has(member, 'sessionId') &&
    !has(member, 'sid') && !has(access, 'sessionId');
  log.debug('Leaving continuationOk().');
  return ok;
}

function requestsOk(tokens) {
  log.debug('Entering requestsOk().');
  let ok = Array.isArray(tokens) && tokens.length > 0;
  const list = ok ? tokens : [];
  for (let i = 0; i < list.length; i++) {
    if (has(list[i], 'sessionId') || has(list[i], 'sid')) {
      ok = false;
    }
  }
  log.debug('Leaving requestsOk().');
  return ok;
}

function mentions(value, texts) {
  log.debug('Entering mentions().');
  const raw = JSON.stringify(value || null);
  let found = raw.indexOf('"sessionId"') >= 0 ||
    raw.indexOf('"sid"') >= 0;
  for (let i = 0; i < texts.length; i++) {
    if (texts[i] && raw.indexOf(texts[i]) >= 0) {
      found = true;
    }
  }
  log.debug('Leaving mentions().');
  return found;
}

function surfaceClean(grants, grant, body, banned) {
  log.debug('Entering surfaceClean().');
  const token = body && body.access_token;
  const member = grants.continueMember({}, grant);
  const requests = grant && grant.decision && grant.decision.tokens;
  const clean = tokenOk(token) && continuationOk(member) &&
    requestsOk(requests) && !mentions(body, banned) &&
    !mentions(member, banned) && !mentions(requests, banned) &&
    !mentions(token, banned);
  log.debug('Leaving surfaceClean().');
  return clean;
}

function claimEngine() {
  log.debug('Entering claimEngine().');
  const tokens = new GnapTokens({
    helpers: { log: log },
    stats: {}
  });
  log.debug('Leaving claimEngine().');
  return tokens;
}

function copiesSession(t, grants) {
  log.debug('Entering copiesSession().');
  const tokens = claimEngine();
  const claims = tokens.claimsOf({
    sub: PERSON_SUB,
    instanceId: IDENTIFIER,
    sessionId: SPACED,
    situation: SITUATION
  });
  const blank = tokens.claimsOf({
    sub: PERSON_SUB,
    instanceId: IDENTIFIER,
    sessionId: ''
  });
  const numbered = tokens.claimsOf({
    sub: PERSON_SUB,
    instanceId: IDENTIFIER,
    sessionId: 4
  });
  const objectClaim = tokens.claimsOf({
    sub: PERSON_SUB,
    instanceId: IDENTIFIER,
    sessionId: { id: PLANTED_GRANT }
  });
  const target = { sub: PERSON_SUB };
  const copied = grants.copyAgentClaims({
    sessionId: SPACED,
    situation: ''
  }, target);
  const rotated = {};
  grants.copyAgentClaims({
    sub: PERSON_SUB,
    sessionId: SPACED
  }, rotated);
  const text = JSON.stringify(objectClaim);
  t.check(claims.sessionId === SPACED && claims.sub === PERSON_SUB &&
    claims.client_id === IDENTIFIER &&
    claims.situation === SITUATION && claims.subject !== claims.sub &&
    !has(claims, 'sid') && !has(blank, 'sessionId') &&
    blank.sub === PERSON_SUB && !has(numbered, 'sessionId') &&
    !has(objectClaim, 'sessionId') &&
    text.indexOf(PLANTED_GRANT) < 0 && copied === true &&
    target.sessionId === SPACED && target.sub === PERSON_SUB &&
    !has(target, 'sid') && !has(target, 'situation') &&
    rotated.sessionId === SPACED && !has(rotated, 'sid'),
    'sessionId is copied untrimmed onto the JWT and a stored ' +
      'record, and it is not sid',
    detail({
      claim: claims.sessionId,
      sub: claims.sub,
      rotated: rotated.sessionId
    }));
  log.debug('Leaving copiesSession().');
}

function existing() {
  log.debug('Entering existing().');
  const token = {
    revoked: false,
    exp: 4102444800,
    aud: [],
    key: null,
    username: '',
    sub: state.sub,
    grantId: 'original-grant',
    instanceId: 'other-client',
    jti: 'existing-jti-gnap-session',
    access: [SCOPE],
    act: null,
    iat: 1700000000
  };
  log.debug('Leaving existing().');
  return token;
}

function asked() {
  log.debug('Entering asked().');
  const body = {
    existingAccessToken: 'existing-value',
    sessionId: PLANTED_BODY,
    agentSession: state.named,
    tokens: [{ label: 'one', bearer: true, access: [SCOPE] }]
  };
  log.debug('Leaving asked().');
  return body;
}

function resourceServer() {
  log.debug('Entering resourceServer().');
  const app = { identifier: 'rs-app', fields: {} };
  log.debug('Leaving resourceServer().');
  return app;
}

function freshGrant() {
  log.debug('Entering freshGrant().');
  const grant = {
    id: 'grant-gnap-session-claim',
    as: '',
    sessionId: PLANTED_GRANT,
    client: {
      instanceId: CLIENT,
      identifier: IDENTIFIER,
      key: null
    },
    grantEndpoint: 'https://idp.example/gnap-session',
    tokens: []
  };
  log.debug('Leaving freshGrant().');
  return grant;
}

function storeStub() {
  log.debug('Entering storeStub().');
  const store = {
    tokenByValue: function () {
      return existing();
    },
    getGrant: function () {
      return {
        sessionId: PLANTED_ORIGINAL,
        ro: { sessionId: SIGNON }
      };
    },
    decide: function (grant, decision) {
      grant.decision = decision;
      return decision;
    },
    handle: function () {
      return 'jti-gnap-session';
    },
    putToken: function (record) {
      return Object.assign({ manageHandle: 'mh-session' }, record);
    },
    resourceByReference: function () {
      return null;
    },
    issueManagement: function () {
      return 'manage-token';
    },
    saveToken: function () {},
    saveGrant: function () {},
    endedSince: function () {
      return false;
    },
    issueContinuation: function () {
      return 'continue-value';
    }
  };
  log.debug('Leaving storeStub().');
  return store;
}

function engine(minted) {
  log.debug('Entering engine().');
  const grants = new GnapGrants(GnapGrants.defaultDeps());
  grants.deps.store = storeStub();
  grants.deps.tokens = {
    FORMATS: GnapTokens.FORMATS.slice(),
    isRevokedJti: function () {
      return false;
    },
    mint: function (format, model) {
      minted.push({ format: format, model: model });
      return Promise.resolve({
        value: 'minted-value',
        statusIdx: 1
      });
    }
  };
  grants.deps.delegation = {
    derivationWidens: function () {
      return null;
    },
    actorChainFor: function () {
      return { ok: true, act: { sub: ACT_SUB } };
    },
    decide: function () {
      return { ok: true, decided: {} };
    },
    record: function () {}
  };
  grants.deps.revocation = {
    tokenProblem: function () {
      return null;
    }
  };
  grants.deps.gate = {
    ISSUANCE: { ACCESS_TOKEN: 'issue-access-token' },
    check: function () {
      return { allowed: true };
    }
  };
  grants.deps.audit = {
    audit: function () {},
    failure: function () {}
  };
  grants.deps.monitor = { record: function () {} };
  grants.realmBase = function () {
    log.debug('Entering realmBase().');
    log.debug('Leaving realmBase().');
    return 'https://idp.example/gnap-session';
  };
  grants.judgeRequested = function () {
    log.debug('Entering judgeRequested().');
    const judged = {
      ok: true,
      tokens: [{ label: 'one', bearer: true, access: [SCOPE] }],
      requirement: { always: [], acr: [] },
      narrowed: []
    };
    log.debug('Leaving judgeRequested().');
    return Promise.resolve(judged);
  };
  grants.release = async function (req, grant) {
    log.debug('Entering release().');
    const issued = await grants.issueTokens(req, grant,
      grant.decision.tokens, false);
    log.debug('Leaving release().');
    return { access_token: issued };
  };
  log.debug('Leaving engine().');
  return grants;
}

function capture() {
  log.debug('Entering capture().');
  const saved = {
    evaluate: exchange.evaluate,
    factsEvaluate: facts.evaluate,
    list: agents.list,
    person: agents.person,
    hostForClient: hosts.hostForClient,
    delegatorsOf: delegations.delegatorsOf,
    liveById: delegations.liveById,
    live: delegations.live
  };
  log.debug('Leaving capture().');
  return saved;
}

function restore(saved) {
  log.debug('Entering restore().');
  exchange.evaluate = saved.evaluate;
  facts.evaluate = saved.factsEvaluate;
  agents.list = saved.list;
  agents.person = saved.person;
  hosts.hostForClient = saved.hostForClient;
  delegations.delegatorsOf = saved.delegatorsOf;
  delegations.liveById = saved.liveById;
  delegations.live = saved.live;
  log.debug('Leaving restore().');
}

function install() {
  log.debug('Entering install().');
  exchange.evaluate = function (input) {
    state.evalArgs = arguments.length;
    state.evalSession = '';
    if (input && typeof input.sessionId === 'string') {
      state.evalSession = input.sessionId;
    }
    return answerFor();
  };
  facts.evaluate = function (body) {
    state.factCalls += 1;
    state.factSession = '';
    if (body && typeof body.sessionId === 'string') {
      state.factSession = body.sessionId;
    }
    return { ok: true, level: 'LOW', sequence: null, now: 1 };
  };
  agents.list = function (query) {
    const asked = String((query && query.agent) || '');
    if (asked === LIVE_ID || asked === QUIET_ID) {
      return { kind: 'one', found: true, agent: { id: asked } };
    }
    return { kind: 'missing', found: false };
  };
  agents.person = function () {
    return { kind: 'none', dn: '' };
  };
  hosts.hostForClient = function () {
    return '';
  };
  delegations.live = function (delegator, delegate) {
    return { ok: true, relationship: rowFor(delegate) };
  };
  delegations.delegatorsOf = function (agentId) {
    return {
      ok: true,
      authority: false,
      relationships: [rowFor(agentId)]
    };
  };
  delegations.liveById = function (id) {
    const agentId = [LIVE_URN, QUIET_URN].filter(function (one) {
      return rowFor(one).id === id;
    })[0];
    return { ok: true, authority: false, relationship: rowFor(agentId) };
  };
  log.debug('Leaving install().');
}

async function derive(grants) {
  log.debug('Entering derive().');
  const grant = freshGrant();
  let failed = '';
  let result = null;
  try {
    result = await grants.deriveToken({}, grant, resourceServer(),
      asked());
  } catch (e) {
    log.debug('Caught in derive(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving derive().');
  return { failed: failed, result: result, grant: grant };
}

function bannedFor(ids) {
  log.debug('Entering bannedFor().');
  const texts = [
    PLANTED_GRANT, PLANTED_BODY, PLANTED_ROW,
    PLANTED_ORIGINAL, SIGNON, SITUATION, SUBJECT, ACTOR, REL, ROW_ID
  ].concat(ids);
  log.debug('Leaving bannedFor().');
  return texts;
}

function onModel(model, stash, id) {
  log.debug('Entering onModel().');
  const ok = !!(model && stash && isStore(model.sessionId, id) &&
    isStore(stash.sessionId, id) &&
    model.situation === SITUATION && model.subject === SUBJECT &&
    model.actor === ACTOR && model.relationshipId === REL &&
    model.relationshipId !== ROW_ID && model.sub === null &&
    model.instanceId === IDENTIFIER &&
    model.subject !== model.sub && model.sessionId !== model.sub &&
    !has(model, 'sid') && !has(stash, 'sid') &&
    model.act && model.act.sub === ACT_SUB);
  log.debug('Leaving onModel().');
  return ok;
}

async function oneLive(t, grants, minted, liveId) {
  log.debug('Entering oneLive().');
  t.log.info('=== 1. one live session ===');
  reset('pass', LIVE_URN);
  minted.length = 0;
  const call = await derive(grants);
  const result = call.result;
  const body = result && result.body;
  const model = minted[0] && minted[0].model;
  const stash = call.grant.agentClaims;
  const banned = bannedFor([liveId]);
  t.check(!call.failed && passedCode(result) && minted.length === 1 &&
    factsKept() && onModel(model, stash, liveId) &&
    surfaceClean(grants, call.grant, body, banned),
    '1. one live session is on the JWT model and not on the HTTP ' +
      'token or the continuation',
    call.failed || detail({
      ok: result && result.ok,
      code: result && result.errorCode,
      id: liveId,
      sessionId: model && model.sessionId,
      facts: state.factCalls,
      factSession: state.factSession,
      evalSession: state.evalSession,
      evalArgs: state.evalArgs
    }));
  t.check(!call.failed && model && isStore(model.sessionId, liveId) &&
    model.sessionId !== PLANTED_GRANT &&
    model.sessionId !== PLANTED_BODY &&
    model.sessionId !== PLANTED_ROW &&
    model.sessionId !== PLANTED_ORIGINAL &&
    model.sessionId !== SIGNON &&
    stash && stash.sessionId === model.sessionId,
    '5. a planted session id is not the claim',
    detail({
      sessionId: model && model.sessionId,
      eval: state.evalSession
    }));
  t.check(!call.failed && model && model.sub === null &&
    model.subject === SUBJECT && model.subject !== model.sub &&
    model.sessionId !== model.sub && !has(model, 'sid') &&
    !has(stash, 'sid') && model.instanceId === IDENTIFIER,
    '6. sub is unchanged and sessionId is not sid',
    detail({
      sub: model && model.sub,
      subject: model && model.subject,
      sid: model && model.sid
    }));
  log.debug('Leaving oneLive().');
}

async function named(t, grants, minted) {
  log.debug('Entering named().');
  t.log.info('=== 2. a session the request names ===');
  reset('pass', LIVE_URN);
  state.named = NAMED;
  minted.length = 0;
  const call = await derive(grants);
  const model = minted[0] && minted[0].model;
  t.check(!call.failed && passedCode(call.result) &&
    minted.length === 1 && factsKept() &&
    onModel(model, call.grant.agentClaims, SETTLED) &&
    surfaceClean(grants, call.grant, call.result.body,
      bannedFor([SETTLED, NAMED])),
    '2. the named session is what the projection is asked about',
    call.failed || detail({
      code: call.result && call.result.errorCode,
      asked: state.evalSession,
      sessionId: model && model.sessionId
    }));
  log.debug('Leaving named().');
}

async function noLive(t, grants, minted) {
  log.debug('Entering noLive().');
  t.log.info('=== 3. no session settled ===');
  reset('pass', QUIET_URN);
  state.settled = '';
  minted.length = 0;
  const call = await derive(grants);
  const result = call.result;
  const body = result && result.body;
  const model = minted[0] && minted[0].model;
  const stash = call.grant.agentClaims;
  const banned = bannedFor([]);
  t.check(!call.failed && passedCode(result) && minted.length === 1 &&
    factsKept() && model && stash &&
    model.situation === SITUATION && model.subject === SUBJECT &&
    model.actor === ACTOR && model.relationshipId === REL &&
    model.sub === null && !has(model, 'sessionId') &&
    !has(model, 'sid') && !has(stash, 'sessionId') &&
    !has(stash, 'sid') && model.instanceId === IDENTIFIER &&
    surfaceClean(grants, call.grant, body, banned),
    '3. no session settled omits sessionId and still issues',
    call.failed || detail({
      ok: result && result.ok,
      code: result && result.errorCode,
      sessionId: model && model.sessionId,
      stash: stash && stash.sessionId,
      facts: state.factCalls,
      factSession: state.factSession
    }));
  log.debug('Leaving noLive().');
}

async function skipped(t, grants, minted, liveId) {
  log.debug('Entering skipped().');
  t.log.info('=== 4. a skip ===');
  reset('skip', LIVE_URN);
  minted.length = 0;
  const call = await derive(grants);
  const result = call.result;
  const body = result && result.body;
  const model = minted[0] && minted[0].model;
  const banned = bannedFor([liveId]);
  t.check(!call.failed && passedCode(result) && minted.length === 1 &&
    state.evalArgs === 1 && state.evalSession === '' &&
    state.factCalls === 0 &&
    !has(call.grant, 'agentClaims') && model &&
    model.sub === null && !has(model, 'sessionId') &&
    !has(model, 'sid') && !has(model, 'situation') &&
    model.instanceId === IDENTIFIER &&
    surfaceClean(grants, call.grant, body, banned),
    '4. a skip does not stash sessionId',
    call.failed || detail({
      ok: result && result.ok,
      stash: call.grant.agentClaims,
      sessionId: model && model.sessionId,
      facts: state.factCalls
    }));
  log.debug('Leaving skipped().');
}

async function refused(t, grants, minted, liveId) {
  log.debug('Entering refused().');
  t.log.info('=== 4. a refusal ===');
  reset('refuse', LIVE_URN);
  minted.length = 0;
  const call = await derive(grants);
  const result = call.result;
  const raw = detail(result);
  t.check(!call.failed && result && result.ok === false &&
    result.errorCode !== NO_HOST && minted.length === 0 &&
    state.evalArgs === 1 && state.evalSession === '' &&
    state.factCalls === 0 &&
    !has(call.grant, 'agentClaims') &&
    raw.indexOf(liveId) < 0 && raw.indexOf(SIGNON) < 0,
    '4. a refusal does not stash sessionId',
    call.failed || detail({
      ok: result && result.ok,
      code: result && result.errorCode,
      stash: call.grant.agentClaims,
      minted: minted.length,
      facts: state.factCalls
    }));
  log.debug('Leaving refused().');
}

async function run(t) {
  log.debug('Entering run().');
  const saved = capture();
  const minted = [];
  let grants = null;
  try {
    grants = engine(minted);
    install();
    copiesSession(t, grants);
    await oneLive(t, grants, minted, SETTLED);
    await named(t, grants, minted);
    await noLive(t, grants, minted);
    await skipped(t, grants, minted, SETTLED);
    await refused(t, grants, minted, SETTLED);
  } finally {
    restore(saved);
    if (grants) {
      delete grants.judgeRequested;
      delete grants.release;
      delete grants.realmBase;
    }
  }
  t.check(exchange.evaluate === saved.evaluate &&
    facts.evaluate === saved.factsEvaluate &&
    agents.list === saved.list && agents.person === saved.person &&
    hosts.hostForClient === saved.hostForClient &&
    delegations.delegatorsOf === saved.delegatorsOf,
    'evaluate, the facts, list, person, hostForClient and ' +
      'delegatorsOf are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_session_claim',
  describe: 'A passed GNAP derivation copies the execution session ' +
    'onto the access-token JWT as sessionId (#3028)',
  run: run
};
