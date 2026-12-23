// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_claims.js
//
// ===========================================================================
// GNAP JWT SITUATION CLAIMS (#3028).
//
// A passed derivation already returns situation, subject, actor and
// relationshipId when each is a non-empty string. deriveToken stashes
// those strings on the grant for the access token's JWT. claimsOf
// copies them onto the JWT the way it copies act. They are not
// members of the object issueTokens pushes, of the continuation, or
// of the token requests scopesOnly rewrites. A skip and a refusal
// stash nothing. An object, '', null, a number and a missing field
// are omitted, and '' is not written. A whitespace-only string is
// kept, untrimmed. subject does not replace sub, and client_id stays
// the client instance. modelOfClaims does not read the four back, and
// a token that lacks them still verifies. Mint puts them back onto
// the validated model, which drops any member it does not name.
// Nothing is invented from the relationship row. Reversing a control
// fails the check that names it.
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
  name: 'agent_gnap_claims',
  level: process.env.LOG_LEVEL || 'info'
});

const AGENT_ID = '00000000-0000-4000-8000-000000003028';
const AGENT_URN = 'urn:uuid:' + AGENT_ID;
const CLIENT = 'gnap-claims-instance';
const IDENTIFIER = 'gnap-claims-client';
const SCOPE = 'pay.read';
const SITUATION = 'agent-for-person';
const SUBJECT = 'urn:sts:subject:gnap-claims';
const ACTOR = 'urn:sts:actor:gnap-claims';
const REL = 'rel-from-evaluate';
const ROW_ID = 'rel-from-row';
const SESSION = 'ses-gnap-claims';
const PERSON_SUB = 'urn:sts:person:gnap-claims';
const ACT_SUB = 'urn:sts:client:rs-app';
const OBJECT_MARK = 'actor-object';
const SPACE = ' \t';
const NAMES = ['situation', 'subject', 'actor', 'relationshipId'];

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
  } else if (state.mode === 'blank') {
    body.situation = '';
    body.subject = '';
    body.actor = { id: OBJECT_MARK };
    body.relationshipId = '';
  } else if (state.mode === 'space') {
    body.situation = SPACE;
    body.subject = null;
    body.actor = { id: OBJECT_MARK };
    body.relationshipId = 4;
  }
  log.debug('Leaving answerFor().');
  return body;
}

function has(obj, name) {
  log.debug('Entering has().');
  const present = !!(obj &&
    Object.prototype.hasOwnProperty.call(obj, name));
  log.debug('Leaving has().');
  return present;
}

function absentClaims(obj) {
  log.debug('Entering absentClaims().');
  let gone = true;
  for (let i = 0; i < NAMES.length; i++) {
    if (has(obj, NAMES[i])) {
      gone = false;
    }
  }
  log.debug('Leaving absentClaims().');
  return gone;
}

function responseKeys(token) {
  log.debug('Entering responseKeys().');
  const allowed = {
    value: true,
    access: true,
    expires_in: true,
    label: true,
    flags: true,
    manage: true
  };
  const names = Object.keys(token || {});
  let ok = !!(token && typeof token.value === 'string' && token.value &&
    Array.isArray(token.access) &&
    typeof token.expires_in === 'number' && absentClaims(token));
  for (let i = 0; i < names.length; i++) {
    if (!allowed[names[i]]) {
      ok = false;
    }
  }
  const text = JSON.stringify(token || null);
  if (text.indexOf('"situation"') >= 0 ||
      text.indexOf('"subject"') >= 0 ||
      text.indexOf('"actor"') >= 0 ||
      text.indexOf('"relationshipId"') >= 0 ||
      text.indexOf('"agentClaims"') >= 0) {
    ok = false;
  }
  log.debug('Leaving responseKeys().');
  return ok;
}

function sameAsStash(stash, model) {
  log.debug('Entering sameAsStash().');
  let ok = !!model;
  for (let i = 0; i < NAMES.length; i++) {
    const name = NAMES[i];
    if (has(stash, name)) {
      if (!model || model[name] !== stash[name]) {
        ok = false;
      }
    } else if (has(model, name)) {
      ok = false;
    }
  }
  log.debug('Leaving sameAsStash().');
  return ok;
}

function requestsClean(grant) {
  log.debug('Entering requestsClean().');
  const tokens = grant && grant.decision && grant.decision.tokens;
  let ok = Array.isArray(tokens) && tokens.length > 0;
  const list = ok ? tokens : [];
  for (let i = 0; i < list.length; i++) {
    if (!absentClaims(list[i])) {
      ok = false;
    }
  }
  log.debug('Leaving requestsClean().');
  return ok;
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

function copiesFour(t) {
  log.debug('Entering copiesFour().');
  const claims = claimEngine().claimsOf({
    sub: PERSON_SUB,
    instanceId: IDENTIFIER,
    act: { sub: ACT_SUB },
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  });
  t.check(claims.situation === SITUATION &&
    claims.subject === SUBJECT && claims.actor === ACTOR &&
    claims.relationshipId === REL && claims.sub === PERSON_SUB &&
    claims.client_id === IDENTIFIER && claims.subject !== claims.sub &&
    claims.act && claims.act.sub === ACT_SUB,
    '1. claimsOf copies four strings and leaves sub and client_id',
    JSON.stringify({
      situation: claims.situation,
      subject: claims.subject,
      sub: claims.sub,
      client_id: claims.client_id,
      act: claims.act
    }));
  log.debug('Leaving copiesFour().');
}

function omitsBad(t) {
  log.debug('Entering omitsBad().');
  const tokens = claimEngine();
  const mixed = tokens.claimsOf({
    sub: PERSON_SUB,
    instanceId: IDENTIFIER,
    situation: SPACE,
    subject: '',
    actor: null,
    relationshipId: { id: OBJECT_MARK }
  });
  const numbered = tokens.claimsOf({
    sub: PERSON_SUB,
    instanceId: IDENTIFIER,
    situation: 4,
    subject: undefined
  });
  t.check(mixed.situation === SPACE && mixed.situation.length === 2 &&
    !has(mixed, 'subject') && !has(mixed, 'actor') &&
    !has(mixed, 'relationshipId') && mixed.sub === PERSON_SUB &&
    mixed.client_id === IDENTIFIER && !has(numbered, 'situation') &&
    !has(numbered, 'subject') && numbered.sub === PERSON_SUB &&
    numbered.client_id === IDENTIFIER &&
    JSON.stringify(mixed).indexOf(OBJECT_MARK) < 0,
    '2. claimsOf omits a blank, null, an object, a number and a ' +
      'missing field, and keeps whitespace',
    JSON.stringify({ mixed: mixed, numbered: numbered }));
  log.debug('Leaving omitsBad().');
}

function doesNotRoundTrip(t) {
  log.debug('Entering doesNotRoundTrip().');
  const tokens = claimEngine();
  const claims = tokens.claimsOf({
    sub: PERSON_SUB,
    instanceId: IDENTIFIER,
    jti: 'jti-1',
    iss: 'https://idp.example/gnap',
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  });
  const back = tokens.modelOfClaims(claims);
  const bare = tokens.modelOfClaims({
    jti: 'jti-2',
    iss: 'https://idp.example/gnap',
    sub: PERSON_SUB,
    client_id: IDENTIFIER
  });
  t.check(back && back.sub === PERSON_SUB &&
    back.instanceId === IDENTIFIER && absentClaims(back) &&
    bare && bare.sub === PERSON_SUB &&
    bare.instanceId === IDENTIFIER && absentClaims(bare),
    '3. modelOfClaims does not round-trip the four and does not ' +
      'require them',
    JSON.stringify({ back: back, bare: bare }));
  log.debug('Leaving doesNotRoundTrip().');
}

function sectionModel(model) {
  log.debug('Entering sectionModel().');
  const kept = {
    jti: model.jti,
    iss: model.iss,
    sub: model.sub,
    aud: model.aud,
    instanceId: model.instanceId,
    access: model.access,
    flags: model.flags,
    cnf: model.cnf,
    iat: model.iat,
    nbf: model.nbf,
    exp: model.exp,
    label: model.label,
    act: model.act,
    grant: model.grant
  };
  log.debug('Leaving sectionModel().');
  return kept;
}

async function reattachesOnMint(t) {
  log.debug('Entering reattachesOnMint().');
  const seen = {};
  const tokens = new GnapTokens({
    helpers: {
      log: log,
      signJwtOffLoop: function (claims) {
        seen.claims = claims;
        return Promise.resolve('aaa.bbb.ccc');
      },
      signJwtAsync: function () {
        return Promise.reject(new Error('signJwtAsync'));
      }
    },
    stats: {},
    config: {
      value: function () {
        return 'default';
      }
    },
    stsCrypto: {
      isPqJwsAlg: function () {
        return false;
      }
    },
    errorCodes: {
      mark: function (err) {
        return err;
      },
      tag: function (code) {
        return code + ' ';
      }
    },
    access: {
      validateModel: function (model) {
        return { ok: true, model: sectionModel(model) };
      }
    },
    loadStatusList: function () {
      return {
        allocate: function () {
          return Promise.resolve({
            idx: 1,
            uri: 'https://idp.example/status'
          });
        }
      };
    }
  });
  let minted = null;
  let failed = '';
  try {
    minted = await tokens.mint('jwt-signed', {
      jti: 'jti-mint',
      iss: 'https://idp.example/gnap',
      sub: PERSON_SUB,
      aud: [],
      instanceId: IDENTIFIER,
      access: [SCOPE],
      flags: ['bearer'],
      cnf: null,
      iat: 10,
      nbf: 10,
      exp: 20,
      label: 'one',
      act: { sub: ACT_SUB },
      grant: 'grant-claims-3028',
      situation: SITUATION,
      subject: SUBJECT,
      actor: ACTOR,
      relationshipId: REL
    }, { base: 'https://idp.example' });
  } catch (e) {
    log.debug('Caught in reattachesOnMint(): ' +
      ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  const claims = seen.claims || {};
  t.check(!failed && minted && minted.value === 'aaa.bbb.ccc' &&
    claims.situation === SITUATION && claims.subject === SUBJECT &&
    claims.actor === ACTOR && claims.relationshipId === REL &&
    claims.sub === PERSON_SUB && claims.client_id === IDENTIFIER &&
    claims.subject !== claims.sub && claims.act &&
    claims.act.sub === ACT_SUB,
    '4. mint puts the four back after validation drops them',
    failed || JSON.stringify({
      sub: claims.sub,
      client_id: claims.client_id,
      situation: claims.situation,
      subject: claims.subject
    }));
  log.debug('Leaving reattachesOnMint().');
}

function existing() {
  log.debug('Entering existing().');
  const token = {
    revoked: false,
    exp: 4102444800,
    aud: [],
    key: null,
    username: '',
    sub: AGENT_URN,
    grantId: 'original-grant',
    instanceId: 'other-client',
    jti: 'existing-jti',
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
    id: 'grant-claims-3028',
    as: '',
    client: {
      instanceId: CLIENT,
      identifier: IDENTIFIER,
      key: null
    },
    grantEndpoint: 'https://idp.example/gnap',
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
      return { ro: { sessionId: SESSION } };
    },
    decide: function (grant, decision) {
      grant.decision = decision;
      return decision;
    },
    handle: function () {
      return 'jti-claims-3028';
    },
    putToken: function (record) {
      return Object.assign({ manageHandle: 'mh-3028' }, record);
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
    return 'https://idp.example';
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
    record: facts.record,
    compromise: facts.compromise,
    list: agents.list,
    person: agents.person,
    hostForClient: hosts.hostForClient,
    liveById: delegations.liveById,
    delegatorsOf: delegations.delegatorsOf,
    live: delegations.live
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
  log.debug('Leaving restore().');
}

function install(calls) {
  log.debug('Entering install().');
  exchange.evaluate = function () {
    return answerFor();
  };
  facts.evaluate = function () {
    calls.facts += 1;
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
    const askedFor = String((query && query.agent) || '');
    if (askedFor === AGENT_ID) {
      return { kind: 'one', found: true, agent: { id: AGENT_ID } };
    }
    return { kind: 'missing', found: false };
  };
  agents.person = function () {
    return { kind: 'none', dn: '' };
  };
  hosts.hostForClient = function () {
    calls.host += 1;
    return '';
  };
  delegations.live = function () {
    return { ok: true, relationship: row() };
  };
  delegations.delegatorsOf = function () {
    return { ok: true, authority: false, relationships: [row()] };
  };
  delegations.liveById = function () {
    return { ok: true, authority: false, relationship: row() };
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

function continuationClean(grants, grant) {
  log.debug('Entering continuationClean().');
  const member = grants.continueMember({}, grant);
  const keys = Object.keys(member || {}).sort().join(',');
  const access = member && member.access_token;
  const accessKeys = Object.keys(access || {}).sort().join(',');
  const text = JSON.stringify(member);
  const clean = keys === 'access_token,uri,wait' &&
    accessKeys === 'value' && absentClaims(member) &&
    text.indexOf(SITUATION) < 0 && text.indexOf(SUBJECT) < 0 &&
    text.indexOf(ACTOR) < 0 && text.indexOf(REL) < 0 &&
    text.indexOf(ROW_ID) < 0 && text.indexOf(OBJECT_MARK) < 0;
  log.debug('Leaving continuationClean().');
  return clean;
}

function copiesOntoModel(t, grants) {
  log.debug('Entering copiesOntoModel().');
  const target = { sub: PERSON_SUB };
  const copied = grants.copyAgentClaims({
    situation: SPACE,
    subject: '',
    actor: { id: OBJECT_MARK },
    relationshipId: 4
  }, target);
  const none = grants.copyAgentClaims(null, target);
  t.check(copied === true && target.situation === SPACE &&
    !has(target, 'subject') && !has(target, 'actor') &&
    !has(target, 'relationshipId') && target.sub === PERSON_SUB &&
    none === false,
    '5. a stored model keeps only a non-empty situation string',
    JSON.stringify(target));
  log.debug('Leaving copiesOntoModel().');
}

async function passed(t, grants, minted, calls) {
  log.debug('Entering passed().');
  state.mode = 'kept';
  minted.length = 0;
  calls.facts = 0;
  const call = await derive(grants);
  const result = call.result;
  const token = result && result.body && result.body.access_token;
  const model = minted[0] && minted[0].model;
  const stash = call.grant.agentClaims;
  const stashKeys = stash ? Object.keys(stash).sort().join(',') : '';
  const bodyKeys = Object.keys((result && result.body) || {}).join(',');
  const text = JSON.stringify(token || null);
  t.check(!call.failed && result && result.ok === true &&
    minted.length === 1 && calls.facts === 1 &&
    stashKeys === 'actor,relationshipId,situation,subject' &&
    stash.situation === SITUATION && stash.subject === SUBJECT &&
    stash.actor === ACTOR && stash.relationshipId === REL &&
    stash.relationshipId !== ROW_ID && sameAsStash(stash, model) &&
    model.sub === null && model.instanceId === IDENTIFIER &&
    model.subject !== model.sub && model.act &&
    model.act.sub === ACT_SUB && bodyKeys === 'access_token' &&
    responseKeys(token) && requestsClean(call.grant) &&
    text.indexOf(SITUATION) < 0 && text.indexOf(SUBJECT) < 0 &&
    text.indexOf(ACTOR) < 0 && text.indexOf(REL) < 0 &&
    text.indexOf(ROW_ID) < 0 &&
    continuationClean(grants, call.grant),
    '6. a pass stashes the four on the model and not on the response',
    call.failed || JSON.stringify({
      ok: result && result.ok,
      stash: stash,
      sub: model && model.sub,
      instanceId: model && model.instanceId,
      body: result && result.body
    }));
  log.debug('Leaving passed().');
}

async function skipped(t, grants, minted, calls) {
  log.debug('Entering skipped().');
  state.mode = 'skip';
  minted.length = 0;
  calls.facts = 0;
  const call = await derive(grants);
  const result = call.result;
  const token = result && result.body && result.body.access_token;
  const model = minted[0] && minted[0].model;
  t.check(!call.failed && result && result.ok === true &&
    !has(call.grant, 'agentClaims') && minted.length === 1 &&
    calls.facts === 0 && sameAsStash(null, model) &&
    model.sub === null && model.instanceId === IDENTIFIER &&
    responseKeys(token) && requestsClean(call.grant),
    '7. a projection that does not apply stashes nothing',
    call.failed || JSON.stringify({
      stash: call.grant.agentClaims,
      model: model,
      facts: calls.facts
    }));
  log.debug('Leaving skipped().');
}

async function refused(t, grants, minted, calls) {
  log.debug('Entering refused().');
  state.mode = 'refuse';
  minted.length = 0;
  calls.facts = 0;
  const call = await derive(grants);
  const result = call.result;
  t.check(!call.failed && result && result.ok === false &&
    !has(call.grant, 'agentClaims') && minted.length === 0 &&
    calls.facts === 0,
    '8. a projection that did not pass stashes nothing and mints ' +
      'nothing',
    call.failed || JSON.stringify({
      ok: result && result.ok,
      stash: call.grant.agentClaims,
      minted: minted.length,
      facts: calls.facts
    }));
  log.debug('Leaving refused().');
}

async function blanks(t, grants, minted) {
  log.debug('Entering blanks().');
  state.mode = 'blank';
  minted.length = 0;
  const call = await derive(grants);
  const result = call.result;
  const token = result && result.body && result.body.access_token;
  const model = minted[0] && minted[0].model;
  t.check(!call.failed && result && result.ok === true &&
    !has(call.grant, 'agentClaims') && minted.length === 1 &&
    sameAsStash(null, model) && model.sub === null &&
    responseKeys(token) &&
    JSON.stringify(token || null).indexOf(OBJECT_MARK) < 0 &&
    JSON.stringify((result && result.body) || null).indexOf(ROW_ID) < 0,
    '9. an object and blank strings are not stashed or minted',
    call.failed || JSON.stringify({
      stash: call.grant.agentClaims,
      model: model
    }));
  log.debug('Leaving blanks().');
}

async function spaced(t, grants, minted) {
  log.debug('Entering spaced().');
  state.mode = 'space';
  minted.length = 0;
  const call = await derive(grants);
  const result = call.result;
  const token = result && result.body && result.body.access_token;
  const model = minted[0] && minted[0].model;
  const stash = call.grant.agentClaims;
  const keys = stash ? Object.keys(stash).sort().join(',') : '';
  t.check(!call.failed && result && result.ok === true &&
    keys === 'situation' && stash.situation === SPACE &&
    sameAsStash(stash, model) && model.sub === null &&
    model.instanceId === IDENTIFIER && !has(model, 'subject') &&
    !has(model, 'actor') && !has(model, 'relationshipId') &&
    responseKeys(token) &&
    JSON.stringify(token || null).indexOf(OBJECT_MARK) < 0,
    '10. only a whitespace situation is stashed, and not trimmed',
    call.failed || JSON.stringify({
      keys: keys,
      situation: stash && stash.situation,
      model: model
    }));
  log.debug('Leaving spaced().');
}

async function run(t) {
  log.debug('Entering run().');
  const saved = capture();
  const calls = { facts: 0, record: 0, compromise: 0, host: 0 };
  const minted = [];
  let grants = null;
  try {
    copiesFour(t);
    omitsBad(t);
    doesNotRoundTrip(t);
    await reattachesOnMint(t);
    grants = engine(minted);
    install(calls);
    copiesOntoModel(t, grants);
    await passed(t, grants, minted, calls);
    await skipped(t, grants, minted, calls);
    await refused(t, grants, minted, calls);
    await blanks(t, grants, minted);
    await spaced(t, grants, minted);
    t.check(calls.record === 0 && calls.compromise === 0,
      'record and compromise are not called',
      calls.record + ' ' + calls.compromise);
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
  name: 'agent_gnap_claims',
  describe: 'A passed GNAP derivation puts situation, subject, actor ' +
    'and relationshipId on the JWT only, as non-empty strings (#3028)',
  run: run
};
