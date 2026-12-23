// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_session_claim.js
//
// ===========================================================================
// GNAP NAMES THE EXECUTION SESSION ON THE ACCESS TOKEN (#3028).
//
// deriveToken is the real method. A live session is opened on the
// agent_sessions singleton, with the urn projectDerived looks up,
// and ended in finally. list() answers a decoy, so a scan of that
// answer cannot be the claim. forAgent is the real method. evaluate
// passes and also returns a sessionId, which is not the claim. The
// sign-on id stays what the facts read is given. hostForClient
// returns '', so the call has no host and STS-AGENT-0215 is not a
// success. Nothing is signed. The stubs are restored.
//
// 1. One live session is on the JWT model and not on the HTTP token
//    or the continuation. sub is unchanged. sid is absent.
// 2. A second, newer live session is the one copied, and the
//    derivation still succeeds.
// 3. No live session omits sessionId and still issues.
// 4. A skip and a refusal stash no sessionId.
// 5. A session id planted on evaluate and on the grant body is not
//    the claim.
// ===========================================================================

delete process.env.CONFIG_FILE;

// The register's index is the directory's, and without one no client can
// be told from an agent's, which refuses.
require('../ldap/ldap_server');
const { GnapGrants } = require('../gnap/gnap_grants');
const { GnapTokens } = require('../gnap/gnap_tokens');
const sessions = require('../common/agent_sessions');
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
const DEL_OLD = 'delegation-gnap-session-old';
const DEL_NEW = 'delegation-gnap-session-new';
const DECOY = 'list-decoy-gnap-session-claim';
const PLANTED_EVAL = 'evaluate-session-not-the-claim';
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
  listCalls: 0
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
    sessionId: PLANTED_EVAL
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
  const yes = !!(id && value === id && value !== DECOY &&
    value !== PLANTED_EVAL && value !== PLANTED_GRANT &&
    value !== PLANTED_BODY && value !== PLANTED_ROW &&
    value !== PLANTED_ORIGINAL && value !== SIGNON &&
    value !== AUD_OLD && value !== AUD_NEW);
  log.debug('Leaving isStore().');
  return yes;
}

function factsKept() {
  log.debug('Entering factsKept().');
  const ok = state.evalArgs === 1 && state.evalSession === SIGNON &&
    state.factCalls === 1 && state.factSession === SIGNON &&
    state.listCalls === 0;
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
    sessionId: { id: PLANTED_EVAL }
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
    text.indexOf(PLANTED_EVAL) < 0 && copied === true &&
    target.sessionId === SPACED && target.sub === PERSON_SUB &&
    !has(target, 'sid') && !has(target, 'situation') &&
    rotated.sessionId === SPACED && !has(rotated, 'sid') &&
    state.listCalls === 0,
    'sessionId is copied untrimmed onto the JWT and a stored ' +
      'record, and it is not sid',
    detail({
      claim: claims.sessionId,
      sub: claims.sub,
      rotated: rotated.sessionId,
      lists: state.listCalls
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
    live: delegations.live,
    sessionsList: sessions.list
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
  sessions.list = saved.sessionsList;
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

function countingList() {
  log.debug('Entering countingList().');
  state.listCalls += 1;
  const rows = [];
  [LIVE_URN, QUIET_URN].forEach(function (agentId) {
    rows.push({
      id: DECOY,
      agentId: agentId,
      delegationId: DEL_NEW,
      audience: AUD_NEW,
      live: true
    });
  });
  log.debug('Leaving countingList().');
  return { ok: true, sessions: rows };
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
    DECOY, PLANTED_EVAL, PLANTED_GRANT, PLANTED_BODY, PLANTED_ROW,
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
      lists: state.listCalls,
      facts: state.factCalls,
      factSession: state.factSession,
      evalSession: state.evalSession,
      evalArgs: state.evalArgs
    }));
  t.check(!call.failed && model && isStore(model.sessionId, liveId) &&
    model.sessionId !== PLANTED_EVAL &&
    model.sessionId !== PLANTED_GRANT &&
    model.sessionId !== PLANTED_BODY &&
    model.sessionId !== PLANTED_ROW &&
    model.sessionId !== PLANTED_ORIGINAL &&
    model.sessionId !== SIGNON && model.sessionId !== DECOY &&
    stash && stash.sessionId === model.sessionId,
    '5. a planted session id is not the claim',
    detail({
      sessionId: model && model.sessionId,
      eval: state.evalSession,
      planted: PLANTED_EVAL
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

async function newerLive(t, grants, minted, olderId, newerId) {
  log.debug('Entering newerLive().');
  t.log.info('=== 2. a newer live session ===');
  reset('pass', LIVE_URN);
  minted.length = 0;
  const call = await derive(grants);
  const result = call.result;
  const body = result && result.body;
  const model = minted[0] && minted[0].model;
  const stash = call.grant.agentClaims;
  const banned = bannedFor([olderId, newerId]);
  t.check(!call.failed && passedCode(result) && minted.length === 1 &&
    factsKept() && onModel(model, stash, newerId) &&
    model.sessionId !== olderId && stash.sessionId !== olderId &&
    surfaceClean(grants, call.grant, body, banned),
    '2. the newer live session is copied, and two sessions still ' +
      'succeed',
    call.failed || detail({
      ok: result && result.ok,
      code: result && result.errorCode,
      older: olderId,
      newer: newerId,
      sessionId: model && model.sessionId,
      lists: state.listCalls,
      facts: state.factCalls
    }));
  log.debug('Leaving newerLive().');
}

async function noLive(t, grants, minted, endedId) {
  log.debug('Entering noLive().');
  t.log.info('=== 3. no live session ===');
  reset('pass', QUIET_URN);
  minted.length = 0;
  const call = await derive(grants);
  const result = call.result;
  const body = result && result.body;
  const model = minted[0] && minted[0].model;
  const stash = call.grant.agentClaims;
  const banned = bannedFor([endedId]);
  t.check(!call.failed && passedCode(result) && minted.length === 1 &&
    factsKept() && model && stash &&
    model.situation === SITUATION && model.subject === SUBJECT &&
    model.actor === ACTOR && model.relationshipId === REL &&
    model.sub === null && !has(model, 'sessionId') &&
    !has(model, 'sid') && !has(stash, 'sessionId') &&
    !has(stash, 'sid') && model.instanceId === IDENTIFIER &&
    surfaceClean(grants, call.grant, body, banned),
    '3. no live session omits sessionId and still issues',
    call.failed || detail({
      ok: result && result.ok,
      code: result && result.errorCode,
      sessionId: model && model.sessionId,
      ended: endedId,
      stash: stash && stash.sessionId,
      lists: state.listCalls,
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
    state.evalArgs === 1 && state.evalSession === SIGNON &&
    state.factCalls === 0 && state.listCalls === 0 &&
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
      facts: state.factCalls,
      lists: state.listCalls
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
    state.evalArgs === 1 && state.evalSession === SIGNON &&
    state.factCalls === 0 && state.listCalls === 0 &&
    !has(call.grant, 'agentClaims') &&
    raw.indexOf(liveId) < 0 && raw.indexOf(DECOY) < 0 &&
    raw.indexOf(PLANTED_EVAL) < 0 && raw.indexOf(SIGNON) < 0,
    '4. a refusal does not stash sessionId',
    call.failed || detail({
      ok: result && result.ok,
      code: result && result.errorCode,
      stash: call.grant.agentClaims,
      minted: minted.length,
      facts: state.factCalls,
      lists: state.listCalls
    }));
  log.debug('Leaving refused().');
}

async function run(t) {
  log.debug('Entering run().');
  const saved = capture();
  const ids = [];
  const minted = [];
  let grants = null;
  try {
    grants = engine(minted);
    install();
    sessions.list = countingList;
    copiesSession(t, grants);
    const liveId = openId(LIVE_URN, DEL_OLD, AUD_OLD, ids);
    const endedId = openId(QUIET_URN, DEL_OLD, AUD_OLD, ids);
    end(endedId);
    t.check(!!liveId && !!endedId && liveId !== endedId &&
      liveId !== DECOY && endedId !== DECOY && state.listCalls === 0,
      'fixture: sessions opened through the store, and list was ' +
        'not read',
      detail({ live: liveId, ended: endedId, lists: state.listCalls }));
    await oneLive(t, grants, minted, liveId);
    const newerId = openId(LIVE_URN, DEL_NEW, AUD_NEW, ids);
    t.check(!!newerId && newerId !== liveId && newerId !== DECOY &&
      state.listCalls === 0,
      'fixture: a newer live session opened',
      detail({ newer: newerId, lists: state.listCalls }));
    await newerLive(t, grants, minted, liveId, newerId);
    await noLive(t, grants, minted, endedId);
    await skipped(t, grants, minted, liveId);
    await refused(t, grants, minted, liveId);
  } finally {
    ids.forEach(function (id) {
      end(id);
    });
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
    delegations.delegatorsOf === saved.delegatorsOf &&
    sessions.list === saved.sessionsList,
    'evaluate, the facts, list, person, hostForClient, ' +
      'delegatorsOf and sessions.list are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_session_claim',
  describe: 'A passed GNAP derivation copies the execution session ' +
    'onto the access-token JWT as sessionId (#3028)',
  run: run
};
