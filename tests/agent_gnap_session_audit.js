// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_session_audit.js
//
// ===========================================================================
// GNAP AUDITS THE EXECUTION SESSION ALREADY ON THE TOKEN (#3028).
//
// issueTokens and manageVerified are the real methods. The stash is
// planted on the grant, and the rotation record is planted on the
// store, so the audit copy does not depend on a live session.
// forAgent and list answer nothing and are counted. grant.ro.sessionId
// is the sign-on session. On a derived grant it is null, and
// applications.seen is still given that value, not the execution
// session. A session id on the request is not the audit member.
// The HTTP access token does not carry sessionId. Nothing is signed.
// The stubs are restored.
//
// 1. A non-empty stored sessionId is on gnap.token.issue and not on
//    the HTTP access token.
// 2. A whitespace-only sessionId is kept, untrimmed.
// 3. A missing or blank sessionId omits the member, and the issue
//    still succeeds.
// 4. A session id planted on the request or on grant.ro is not the
//    audit member. grant.ro.sessionId stays what it was.
// 5. detail.sid is absent. sub is not replaced.
// 6. Rotation of a record that already has sessionId puts that
//    string on gnap.token.rotate and does not call forAgent or list.
// ===========================================================================

delete process.env.CONFIG_FILE;

// The register's index is the directory's, and without one no client can
// be told from an agent's, which refuses.
require('../ldap/ldap_server');
const { GnapGrants } = require('../gnap/gnap_grants');
const { GnapTokens } = require('../gnap/gnap_tokens');
const AgentRenewal = require('../oauth-oidc/agent_renewal');
const sessions = require('../common/agent_sessions');

const log = require('bunyan').createLogger({
  name: 'agent_gnap_session_audit',
  level: process.env.LOG_LEVEL || 'info'
});

const EXEC_ID = 'a4e8c0d2-7b19-4f63-9c21-3028bb2200b1';
const ROTATE_ID = 'b7d1e9aa-3c44-4a18-8e77-3028bb2200b2';
const SPACE = ' \t ';
const PLANTED_BODY = 'req-body-session-gnap-audit';
const PLANTED_GRANT = 'grant-field-session-gnap-audit';
const PLANTED_RO = 'ro-session-gnap-audit';
const SITUATION = 'agent-for-person-gnap-audit';
const SUBJECT = 'urn:sts:subject:gnap-audit';
const ACTOR = 'urn:sts:actor:gnap-audit';
const REL = 'rel-gnap-audit';
const CLIENT = 'gnap-audit-instance';
const IDENTIFIER = 'gnap-audit-client';
const SCOPE = 'pay.read';
const REFUSAL = AgentRenewal.refusal;

const state = {
  audits: [],
  failures: [],
  minted: [],
  stored: [],
  seen: [],
  forAgent: 0,
  list: 0,
  seq: 0,
  rotating: null
};

function has(obj, name) {
  log.debug('Entering has().');
  const present = !!(obj &&
    Object.prototype.hasOwnProperty.call(obj, name));
  log.debug('Leaving has().');
  return present;
}

function show(call) {
  log.debug('Entering show().');
  const row = call && call.row;
  const detail = row && row.detail;
  const text = JSON.stringify({
    failed: call && call.failed,
    code: call && call.result && call.result.errorCode,
    why: call && call.result && call.result.why,
    sessionId: detail && detail.sessionId,
    sid: detail && detail.sid,
    sub: call && call.model && call.model.sub,
    subject: call && call.model && call.model.subject,
    ro: call && call.grant && call.grant.ro &&
      call.grant.ro.sessionId,
    seen: state.seen.map(function (one) {
      return one && one.sessionId;
    }),
    stored: call && call.stored && call.stored.sessionId,
    looked: call && call.looked,
    forAgent: state.forAgent,
    list: state.list,
    failures: state.failures
  });
  log.debug('Leaving show().');
  return text;
}

function resetCapture() {
  log.debug('Entering resetCapture().');
  state.audits = [];
  state.failures = [];
  state.minted = [];
  state.stored = [];
  state.seen = [];
  log.debug('Leaving resetCapture().');
}

function rowsFor(action) {
  log.debug('Entering rowsFor().');
  const rows = state.audits.filter(function (row) {
    return row && row.action === action;
  });
  log.debug('Leaving rowsFor().');
  return rows;
}

function oneRow(action) {
  log.debug('Entering oneRow().');
  const rows = rowsFor(action);
  const row = rows.length === 1 ? rows[0] : null;
  log.debug('Leaving oneRow().');
  return row;
}

function claimsFor(sessionId, present) {
  log.debug('Entering claimsFor().');
  const held = {
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  };
  if (present) {
    held.sessionId = sessionId;
  }
  log.debug('Leaving claimsFor().');
  return held;
}

function grantFor(sessionId, present, roSession) {
  log.debug('Entering grantFor().');
  state.seq += 1;
  const grant = {
    id: 'grant-gnap-audit-' + state.seq,
    as: '',
    sessionId: PLANTED_GRANT,
    client: {
      instanceId: CLIENT,
      identifier: IDENTIFIER,
      key: null
    },
    grantEndpoint: 'https://idp.example/gnap-audit',
    tokens: [],
    ro: {
      username: null,
      sessionId: roSession,
      amr: [],
      acr: ''
    },
    agentClaims: claimsFor(sessionId, present)
  };
  log.debug('Leaving grantFor().');
  return grant;
}

function requestFor() {
  log.debug('Entering requestFor().');
  const req = {
    method: 'POST',
    body: { sessionId: PLANTED_BODY },
    sessionId: PLANTED_BODY
  };
  log.debug('Leaving requestFor().');
  return req;
}

function asked() {
  log.debug('Entering asked().');
  const requests = [{
    label: 'one',
    bearer: true,
    access: [SCOPE]
  }];
  log.debug('Leaving asked().');
  return requests;
}

function recordFor(sessionId, present) {
  log.debug('Entering recordFor().');
  const now = Math.floor(Date.now() / 1000);
  state.seq += 1;
  const record = {
    jti: 'jti-rotate-from-' + state.seq,
    grantId: 'grant-rotate-' + state.seq,
    format: 'macaroon',
    key: { proof: 'httpsig' },
    access: [SCOPE],
    iat: now,
    exp: now + 600,
    iss: 'https://idp.example/gnap-audit',
    sub: null,
    aud: [],
    instanceId: IDENTIFIER,
    flags: [],
    cnf: null,
    label: null,
    act: null,
    grant: 'grant-rotate-' + state.seq,
    revoked: false,
    rsIdentifiers: [],
    username: '',
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  };
  if (present) {
    record.sessionId = sessionId;
  }
  log.debug('Leaving recordFor().');
  return record;
}

function httpClean(token, id) {
  log.debug('Entering httpClean().');
  const manage = token && token.manage;
  const nested = manage && manage.access_token;
  let leaked = false;
  if (id) {
    leaked = JSON.stringify(token).indexOf(id) >= 0;
  }
  const clean = !!(token && token.value &&
    !has(token, 'sessionId') && !has(token, 'sid') &&
    (!manage || (!has(manage, 'sessionId') &&
      !has(manage, 'sid'))) &&
    (!nested || (!has(nested, 'sessionId') &&
      !has(nested, 'sid'))) &&
    !leaked);
  log.debug('Leaving httpClean().');
  return clean;
}

function lookedSince(beforeAgent, beforeList) {
  log.debug('Entering lookedSince().');
  const looked = state.forAgent !== beforeAgent ||
    state.list !== beforeList;
  log.debug('Leaving lookedSince().');
  return looked;
}

function engine() {
  log.debug('Entering engine().');
  const grants = new GnapGrants(GnapGrants.defaultDeps());
  grants.deps.store = {
    handle: function () {
      state.seq += 1;
      return 'jti-gnap-audit-' + state.seq;
    },
    resourceByReference: function () {
      return null;
    },
    putToken: function (record) {
      state.stored.push(record);
      return record;
    },
    issueManagement: function () {
      return 'manage-gnap-audit';
    },
    saveToken: function () {},
    tokenByManagement: function () {
      return state.rotating;
    },
    tokenByJti: function (jti) {
      if (state.rotating && state.rotating.jti === jti) {
        return state.rotating;
      }
      return null;
    },
    getGrant: function () {
      return null;
    },
    spend: function () {
      return Promise.resolve({ ok: true, handle: 'spent-audit' });
    },
    unspend: function () {
      return Promise.resolve(null);
    },
    unspendOnRollback: function () {},
    moveManagement: function () {},
    endedSince: function () {
      return false;
    },
    saveGrant: function () {},
    saveContinued: function () {}
  };
  grants.deps.tokens = {
    FORMATS: GnapTokens.FORMATS.slice(),
    isRevokedJti: function () {
      return false;
    },
    mint: function (format, model) {
      state.minted.push({ format: format, model: model });
      return Promise.resolve({
        value: 'minted-gnap-audit',
        statusIdx: null
      });
    }
  };
  grants.deps.gate = {
    ISSUANCE: grants.deps.gate.ISSUANCE,
    check: function () {
      return { allowed: true };
    }
  };
  grants.deps.audit = {
    audit: function (row) {
      state.audits.push(JSON.parse(JSON.stringify(row)));
    },
    failure: function (code, row) {
      state.failures.push({ code: code, row: row });
    }
  };
  grants.realmBase = function () {
    log.debug('Entering realmBase().');
    log.debug('Leaving realmBase().');
    return 'https://idp.example/gnap-audit';
  };
  log.debug('Leaving engine().');
  return grants;
}

function capture(grants) {
  log.debug('Entering capture().');
  const saved = {
    forAgent: sessions.forAgent,
    list: sessions.list,
    get: grants.deps.applications.get,
    seen: grants.deps.applications.seen,
    describe: grants.deps.keys.describe,
    presentedToken: grants.deps.proof.presentedToken,
    readBody: grants.deps.proof.readBody,
    verifyRequestOnce: grants.deps.proof.verifyRequestOnce,
    parseRotation: grants.deps.request.parseRotation,
    tokenProblem: grants.deps.revocation.tokenProblem
  };
  log.debug('Leaving capture().');
  return saved;
}

function install(grants, saved) {
  log.debug('Entering install().');
  const applications = grants.deps.applications;
  applications.get = function (id) {
    if (id === IDENTIFIER) {
      return { identifier: IDENTIFIER, fields: {} };
    }
    return saved.get.apply(applications, arguments);
  };
  applications.seen = function (body) {
    state.seen.push(body);
  };
  grants.deps.keys.describe = function () {
    return { ok: true, proof: { method: 'httpsig' } };
  };
  grants.deps.proof.presentedToken = function () {
    return 'management-gnap-audit';
  };
  grants.deps.proof.readBody = function () {
    return {
      ok: true,
      json: { sessionId: PLANTED_BODY },
      hadContent: true
    };
  };
  grants.deps.proof.verifyRequestOnce = function () {
    return Promise.resolve({ ok: true });
  };
  grants.deps.request.parseRotation = function () {
    return { ok: true, key: null };
  };
  // Whether the delegation still allows the rotation is
  // agent_lifecycle_issuance.js's; this record names one nobody stored.
  AgentRenewal.refusal = function () {
    return null;
  };
  grants.deps.revocation.tokenProblem = function () {
    return null;
  };
  sessions.forAgent = function () {
    state.forAgent += 1;
    return { ok: true, authority: false, sessions: [] };
  };
  sessions.list = function () {
    state.list += 1;
    return { ok: true, sessions: [] };
  };
  log.debug('Leaving install().');
}

function restore(grants, saved) {
  log.debug('Entering restore().');
  grants.deps.applications.get = saved.get;
  grants.deps.applications.seen = saved.seen;
  grants.deps.keys.describe = saved.describe;
  grants.deps.proof.presentedToken = saved.presentedToken;
  grants.deps.proof.readBody = saved.readBody;
  grants.deps.proof.verifyRequestOnce = saved.verifyRequestOnce;
  grants.deps.request.parseRotation = saved.parseRotation;
  grants.deps.revocation.tokenProblem = saved.tokenProblem;
  AgentRenewal.refusal = REFUSAL;
  sessions.forAgent = saved.forAgent;
  sessions.list = saved.list;
  log.debug('Leaving restore().');
}

function restored(grants, saved) {
  log.debug('Entering restored().');
  const ok = sessions.forAgent === saved.forAgent &&
    sessions.list === saved.list &&
    grants.deps.applications.get === saved.get &&
    grants.deps.applications.seen === saved.seen &&
    grants.deps.keys.describe === saved.describe &&
    grants.deps.proof.presentedToken === saved.presentedToken &&
    grants.deps.proof.readBody === saved.readBody &&
    grants.deps.proof.verifyRequestOnce ===
      saved.verifyRequestOnce &&
    grants.deps.request.parseRotation === saved.parseRotation &&
    grants.deps.revocation.tokenProblem === saved.tokenProblem;
  log.debug('Leaving restored().');
  return ok;
}

async function issue(grants, sessionId, present, roSession, bare) {
  log.debug('Entering issue().');
  resetCapture();
  const beforeAgent = state.forAgent;
  const beforeList = state.list;
  const grant = grantFor(sessionId, present, roSession);
  if (bare) {
    delete grant.agentClaims;
  }
  const roBefore = grant.ro.sessionId;
  let failed = '';
  let token = null;
  try {
    token = await grants.issueTokens(requestFor(), grant, asked(),
      false);
  } catch (e) {
    log.debug('Caught in issue(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  const call = {
    failed: failed,
    token: token,
    row: oneRow('gnap.token.issue'),
    model: state.minted[0] && state.minted[0].model,
    stored: state.stored[0],
    grant: grant,
    roBefore: roBefore,
    looked: lookedSince(beforeAgent, beforeList),
    seen: state.seen.length === 1 ? state.seen[0] : null
  };
  log.debug('Leaving issue().');
  return call;
}

async function rotate(grants, sessionId, present) {
  log.debug('Entering rotate().');
  resetCapture();
  const beforeAgent = state.forAgent;
  const beforeList = state.list;
  state.rotating = recordFor(sessionId, present);
  let failed = '';
  let result = null;
  try {
    result = await grants.manageVerified(requestFor(),
      'handle-gnap-audit', { handle: null });
  } catch (e) {
    log.debug('Caught in rotate(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  const call = {
    failed: failed,
    result: result,
    row: oneRow('gnap.token.rotate'),
    stored: state.stored[0],
    looked: lookedSince(beforeAgent, beforeList)
  };
  state.rotating = null;
  log.debug('Leaving rotate().');
  return call;
}

async function passed(t, grants) {
  log.debug('Entering passed().');
  t.log.info('=== 1. a stored session id ===');
  const call = await issue(grants, EXEC_ID, true, null, false);
  const detail = call.row && call.row.detail;
  t.check(!call.failed && !call.looked &&
    call.model && call.model.sessionId === EXEC_ID &&
    call.stored && call.stored.sessionId === EXEC_ID &&
    detail && detail.sessionId === EXEC_ID &&
    detail.sessionId !== PLANTED_BODY &&
    detail.sessionId !== PLANTED_GRANT &&
    detail.sessionId !== PLANTED_RO &&
    httpClean(call.token, EXEC_ID) &&
    call.seen && call.seen.sessionId === null &&
    call.grant.ro.sessionId === null,
    '1. the stored session id is on gnap.token.issue and not ' +
      'on the HTTP access token',
    call.failed || show(call));
  log.debug('Leaving passed().');
}

async function whitespace(t, grants) {
  log.debug('Entering whitespace().');
  t.log.info('=== 2. whitespace is kept ===');
  const call = await issue(grants, SPACE, true, null, false);
  const detail = call.row && call.row.detail;
  const turned = await rotate(grants, SPACE, true);
  const rotated = turned.row && turned.row.detail;
  t.check(!call.failed && call.token && detail &&
    detail.sessionId === SPACE && detail.sessionId !== SPACE.trim() &&
    call.stored && call.stored.sessionId === SPACE &&
    call.model && call.model.sessionId === SPACE &&
    !has(call.token, 'sessionId') &&
    !turned.failed && turned.result && turned.result.ok === true &&
    rotated && rotated.sessionId === SPACE &&
    rotated.sessionId !== SPACE.trim() &&
    turned.stored && turned.stored.sessionId === SPACE &&
    !turned.looked,
    '2. a whitespace-only sessionId is kept untrimmed',
    call.failed || turned.failed || show(turned.failed ? turned :
      call));
  log.debug('Leaving whitespace().');
}

async function omitted(t, grants) {
  log.debug('Entering omitted().');
  t.log.info('=== 3. a missing or blank session id ===');
  const missing = await issue(grants, undefined, false, null, false);
  const blank = await issue(grants, '', true, null, false);
  const numbered = await issue(grants, 4, true, null, false);
  const objectId = await issue(grants, { id: EXEC_ID }, true, null,
    false);
  const nulled = await issue(grants, null, true, null, false);
  const bare = await issue(grants, EXEC_ID, true, null, true);
  const quiet = await rotate(grants, '', true);
  const calls = [missing, blank, numbered, objectId, nulled, bare];
  let issued = true;
  let i = 0;
  while (i < calls.length) {
    const call = calls[i];
    const detail = call.row && call.row.detail;
    if (call.failed || !call.token || !detail ||
        has(detail, 'sessionId') || detail.sessionId === '' ||
        has(call.token, 'sessionId')) {
      issued = false;
    }
    i += 1;
  }
  const quietDetail = quiet.row && quiet.row.detail;
  t.check(issued && !quiet.failed && quiet.result &&
    quiet.result.ok === true && quietDetail &&
    !has(quietDetail, 'sessionId') && !quiet.looked,
    '3. a missing or blank sessionId omits the member and the ' +
      'issue still succeeds',
    show(bare.failed ? bare : (quiet.failed ? quiet : missing)));
  log.debug('Leaving omitted().');
}

async function planted(t, grants) {
  log.debug('Entering planted().');
  t.log.info('=== 4. a planted session id is not the member ===');
  const derived = await issue(grants, EXEC_ID, true, null, false);
  const swapped = await issue(grants, EXEC_ID, true, PLANTED_RO,
    false);
  const derivedDetail = derived.row && derived.row.detail;
  const swappedDetail = swapped.row && swapped.row.detail;
  t.check(!derived.failed && !swapped.failed &&
    derivedDetail && derivedDetail.sessionId === EXEC_ID &&
    derivedDetail.sessionId !== PLANTED_BODY &&
    derivedDetail.sessionId !== PLANTED_GRANT &&
    derived.roBefore === null &&
    derived.grant.ro.sessionId === null &&
    derived.seen && derived.seen.sessionId === null &&
    derived.seen.sessionId !== EXEC_ID &&
    swappedDetail && swappedDetail.sessionId === EXEC_ID &&
    swappedDetail.sessionId !== PLANTED_RO &&
    swappedDetail.sessionId !== PLANTED_BODY &&
    swapped.roBefore === PLANTED_RO &&
    swapped.grant.ro.sessionId === PLANTED_RO &&
    swapped.seen && swapped.seen.sessionId === PLANTED_RO &&
    swapped.seen.sessionId !== EXEC_ID,
    '4. a planted request or grant.ro session id is not the ' +
      'audit member, and grant.ro.sessionId stays what it was',
    derived.failed || swapped.failed || show(swapped));
  log.debug('Leaving planted().');
}

async function notSid(t, grants) {
  log.debug('Entering notSid().');
  t.log.info('=== 5. sid is absent and sub is not replaced ===');
  const call = await issue(grants, EXEC_ID, true, null, false);
  const detail = call.row && call.row.detail;
  const model = call.model;
  t.check(!call.failed && detail && model &&
    !has(detail, 'sid') && !has(model, 'sid') &&
    !has(detail, 'sub') && !has(detail, 'situation') &&
    !has(detail, 'subject') && !has(detail, 'actor') &&
    !has(detail, 'relationshipId') &&
    model.sub === null && model.subject === SUBJECT &&
    model.subject !== model.sub && model.sessionId === EXEC_ID &&
    model.sessionId !== model.sub &&
    detail.sessionId === EXEC_ID,
    '5. detail.sid is absent and sub is not replaced',
    call.failed || show(call));
  log.debug('Leaving notSid().');
}

async function rotated(t, grants) {
  log.debug('Entering rotated().');
  t.log.info('=== 6. rotation keeps the stored session id ===');
  const call = await rotate(grants, ROTATE_ID, true);
  const detail = call.row && call.row.detail;
  const body = call.result && call.result.body;
  const access = body && body.access_token;
  t.check(!call.failed && !call.looked &&
    state.forAgent === 0 && state.list === 0 &&
    call.result && call.result.ok === true &&
    detail && detail.sessionId === ROTATE_ID &&
    detail.sessionId !== PLANTED_BODY &&
    detail.sessionId !== PLANTED_RO &&
    !has(detail, 'sid') && !has(detail, 'subject') &&
    !has(detail, 'situation') && !has(detail, 'actor') &&
    !has(detail, 'relationshipId') &&
    call.stored && call.stored.sessionId === ROTATE_ID &&
    call.stored.jti === detail.to && detail.from !== detail.to &&
    httpClean(access, ROTATE_ID),
    '6. rotation puts the stored session id on ' +
      'gnap.token.rotate and does not call forAgent or list',
    call.failed || show(call));
  log.debug('Leaving rotated().');
}

async function run(t) {
  log.debug('Entering run().');
  const grants = engine();
  const saved = capture(grants);
  try {
    install(grants, saved);
    await passed(t, grants);
    await whitespace(t, grants);
    await omitted(t, grants);
    await planted(t, grants);
    await notSid(t, grants);
    await rotated(t, grants);
  } finally {
    restore(grants, saved);
    delete grants.realmBase;
  }
  t.check(restored(grants, saved),
    'forAgent, list, get, seen, describe, the proof, ' +
      'parseRotation and tokenProblem are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_session_audit',
  describe: 'GNAP issue and rotation audit the execution session ' +
    'already stored on the token (#3028)',
  run: run
};
