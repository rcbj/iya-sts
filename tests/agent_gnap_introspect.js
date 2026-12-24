// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_introspect.js
//
// ===========================================================================
// GNAP INTROSPECTION SITUATION (#3028).
//
// introspect is the real method. The resource server's key proof is
// stubbed, the way a grant engine stubs identifyCaller, and the token
// is the one putToken stored. An active answer copies situation,
// subject, actor, relationshipId and sessionId when each is a
// non-empty string on that record. sub is not replaced. sessionId is
// not sid. '', null, an object, a number and a missing field are
// omitted, and '' is not written. A whitespace-only string is kept,
// untrimmed. An inactive token stays { active: false }. A record with
// none of the four gains no situation members; a sessionId it still
// holds is copied. A value planted only on the request body is not
// the answer. sts_agent is not copied. Nothing is read from the proof
// or invented. A right loses what the delegation no longer passes on, and
// a token with none left is inactive. Reversing a control fails the check
// that names it. STS-AGENT-0215 is not a pass.
// ===========================================================================

delete process.env.CONFIG_FILE;

// The delegations of case 9 are kept in the directory.
require('../ldap/ldap_server');
const rs = require('../gnap/gnap_rs');
const grants = require('../gnap/gnap_grants');
const store = require('../gnap/gnap_store');
const renewal = require('../oauth-oidc/agent_renewal');
const delegations = require('../common/agent_delegations');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({
  name: 'agent_gnap_introspect',
  level: process.env.LOG_LEVEL || 'info'
});

const PERSON = 'urn:sts:person:gnap-introspect';
const SUBJECT = 'urn:sts:subject:gnap-introspect';
const ACTOR = 'urn:sts:actor:gnap-introspect';
const ACT = 'urn:sts:client:rs-app';
const SITUATION = 'agent-for-person';
const REL = 'rel-from-record';
const ISSUER = 'https://idp.example/gnap';
const GRANT = 'grant-from-record';
const RS = 'agi-rs';
const SPACE = ' \t';
const SPACE_SUBJECT = ' ';
const SPACE_ACTOR = '\t';
const SPACE_REL = ' \t ';
const OBJECT_MARK = 'actor-object';
const SESSION = 'ses-gnap-introspect';
const AGENT_MARK = 'sts-agent-not-copied';
const PLANTED_SITUATION = 'planted-situation';
const PLANTED_SUBJECT = 'planted-subject';
const PLANTED_ACTOR = 'planted-actor';
const PLANTED_REL = 'planted-relationship';
const PLANTED_SESSION = 'planted-session';
const SPACE_SESSION = ' \t\t';
const SESSION_MARK = 'session-object';
const SESSION_NUM = 9;
const HOLD = 'STS-AGENT-0215';
const NAMES = ['situation', 'subject', 'actor', 'relationshipId'];
const VALUE_FOUR = 'agi.four';
const VALUE_BAD = 'agi.bad';
const VALUE_MISS = 'agi.miss';
const VALUE_SPACE = 'agi.space';
const VALUE_NONE = 'agi.none';
const VALUE_LESS = 'agi.less';
const VALUE_DEAD = 'agi.dead';
const VALUE_SID_EMPTY = 'agi.sidempty';
const VALUE_SID_NULL = 'agi.sidnull';
const VALUE_SID_OBJ = 'agi.sidobj';
const VALUE_SID_NUM = 'agi.sidnum';
const VALUE_SID_MISS = 'agi.sidmiss';

function has(obj, name) {
  log.debug('Entering has().');
  const present = !!(obj &&
    Object.prototype.hasOwnProperty.call(obj, name));
  log.debug('Leaving has().');
  return present;
}

function absent(obj) {
  log.debug('Entering absent().');
  let gone = true;
  for (let i = 0; i < NAMES.length; i++) {
    if (has(obj, NAMES[i])) {
      gone = false;
    }
  }
  log.debug('Leaving absent().');
  return gone;
}

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = (result && result.errorCode) ||
    (result && result.body && result.body.errorCode) || '';
  log.debug('Leaving codeOf().');
  return code;
}

function active(result) {
  log.debug('Entering active().');
  const body = result && result.body;
  const ok = !!(result && result.ok === true &&
    result.status === HttpStatus.OK && body && body.active === true &&
    codeOf(result) !== HOLD);
  log.debug('Leaving active().');
  return ok;
}

function shape(body) {
  log.debug('Entering shape().');
  const text = JSON.stringify(body || null);
  const ok = !!(body && body.sub === PERSON && body.iss === ISSUER &&
    body.format === 'macaroon' && body.instance_id === null &&
    body.grant_id === GRANT && body.act && body.act.sub === ACT &&
    Array.isArray(body.access) && body.access.length === 1 &&
    body.access[0] === 'read' && body.flags &&
    body.flags[0] === 'bearer' && !has(body, 'sid') &&
    !has(body, 'sts_agent') && text.indexOf(AGENT_MARK) < 0 &&
    text.indexOf(PLANTED_SITUATION) < 0 &&
    text.indexOf(PLANTED_SUBJECT) < 0 &&
    text.indexOf(PLANTED_ACTOR) < 0 && text.indexOf(PLANTED_REL) < 0 &&
    text.indexOf(PLANTED_SESSION) < 0);
  log.debug('Leaving shape().');
  return ok;
}

function fourOf(body) {
  log.debug('Entering fourOf().');
  const act = body && body.act && body.act.sub;
  const ok = !!(body && body.situation === SITUATION &&
    body.subject === SUBJECT && body.actor === ACTOR &&
    body.relationshipId === REL && body.sub === PERSON &&
    body.subject !== body.sub && body.actor !== act);
  log.debug('Leaving fourOf().');
  return ok;
}

function kept(body, value) {
  log.debug('Entering kept().');
  const ok = !!(body && typeof body.sessionId === 'string' &&
    body.sessionId === value &&
    body.sessionId.length === value.length &&
    body.sub === PERSON && !has(body, 'sid'));
  log.debug('Leaving kept().');
  return ok;
}

function omittedSession(body) {
  log.debug('Entering omittedSession().');
  const text = JSON.stringify(body || null);
  const ok = !!(body && !has(body, 'sessionId') && !has(body, 'sid') &&
    body.sub === PERSON && text.indexOf(SESSION) < 0 &&
    text.indexOf(SESSION_MARK) < 0 &&
    text.indexOf('"sessionId"') < 0 &&
    text.indexOf(PLANTED_SESSION) < 0);
  log.debug('Leaving omittedSession().');
  return ok;
}

function requestFor(value, planted) {
  log.debug('Entering requestFor().');
  const json = {
    access_token: value,
    resource_server: RS
  };
  // Planted members are a different source. The answer must not
  // take them, including a sessionId the record does not hold.
  if (planted) {
    json.situation = PLANTED_SITUATION;
    json.subject = PLANTED_SUBJECT;
    json.actor = PLANTED_ACTOR;
    json.relationshipId = PLANTED_REL;
    json.sessionId = PLANTED_SESSION;
  }
  const req = {
    headers: { 'content-type': 'application/json' },
    rawBody: Buffer.from(JSON.stringify(json), 'utf8')
  };
  log.debug('Leaving requestFor().');
  return req;
}

function put(value, extra) {
  log.debug('Entering put().');
  const row = {
    jti: 'agi-' + value,
    iss: ISSUER,
    sub: PERSON,
    aud: [],
    instanceId: null,
    access: ['read'],
    flags: ['bearer'],
    act: { sub: ACT },
    format: 'macaroon',
    grant: GRANT,
    iat: 1700000000,
    nbf: 1700000000,
    exp: 4000000000,
    revoked: false,
    label: null,
    sessionId: SESSION,
    sts_agent: { id: AGENT_MARK }
  };
  // extra overwrites a base field, including sessionId. `drop`
  // names base fields this case must not store: a missing
  // sessionId is the key removed, not a value the answer could
  // copy. `drop` itself is not a token field.
  const given = extra || {};
  const names = Object.keys(given);
  for (let i = 0; i < names.length; i++) {
    if (names[i] !== 'drop') {
      row[names[i]] = given[names[i]];
    }
  }
  const drop = given.drop;
  if (Array.isArray(drop)) {
    for (let j = 0; j < drop.length; j++) {
      delete row[drop[j]];
    }
  }
  store.putToken(row, value);
  log.debug('Leaving put().');
}

function storeAll() {
  log.debug('Entering storeAll().');
  put(VALUE_FOUR, {
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  });
  put(VALUE_BAD, {
    situation: '',
    subject: null,
    actor: { id: OBJECT_MARK },
    relationshipId: 4
  });
  put(VALUE_MISS, {
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR
  });
  put(VALUE_SPACE, {
    situation: SPACE,
    subject: SPACE_SUBJECT,
    actor: SPACE_ACTOR,
    relationshipId: SPACE_REL,
    sessionId: SPACE_SESSION
  });
  put(VALUE_NONE, {});
  put(VALUE_DEAD, {
    revoked: true,
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  });
  put(VALUE_SID_EMPTY, {
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL,
    sessionId: ''
  });
  put(VALUE_SID_NULL, {
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL,
    sessionId: null
  });
  put(VALUE_SID_OBJ, {
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL,
    sessionId: { id: SESSION_MARK }
  });
  put(VALUE_SID_NUM, {
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL,
    sessionId: SESSION_NUM
  });
  put(VALUE_SID_MISS, {
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL,
    drop: ['sessionId']
  });
  log.debug('Leaving storeAll().');
}

async function ask(value, planted) {
  log.debug('Entering ask().');
  let failed = '';
  let result = null;
  try {
    result = await rs.introspect(requestFor(value, planted));
  } catch (e) {
    log.debug('Caught in ask(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving ask().');
  return { failed: failed, result: result };
}

function capture() {
  log.debug('Entering capture().');
  const saved = { identifyCaller: grants.identifyCaller,
    ended: renewal.ended, use: renewal.use };
  log.debug('Leaving capture().');
  return saved;
}

function restore(saved) {
  log.debug('Entering restore().');
  grants.identifyCaller = saved.identifyCaller;
  renewal.ended = saved.ended;
  renewal.use = saved.use;
  log.debug('Leaving restore().');
}

function install() {
  log.debug('Entering install().');
  // What these records rest on is in no register. Whether a real token's
  // still stands is asked in sts_agent_gnap.js.
  renewal.ended = function () {
    return null;
  };
  renewal.use = function () {
    return { scopes: ['read'], targets: [] };
  };
  grants.identifyCaller = function () {
    return { ok: true, app: { identifier: RS, fields: {} } };
  };
  log.debug('Leaving install().');
}

async function four(t) {
  log.debug('Entering four().');
  const stored = store.tokenByValue(VALUE_FOUR);
  const call = await ask(VALUE_FOUR, true);
  const body = call.result && call.result.body;
  t.check(!call.failed && active(call.result) && shape(body) &&
    fourOf(body) && kept(body, SESSION) &&
    stored && stored.situation === SITUATION &&
    stored.subject === SUBJECT && stored.actor === ACTOR &&
    stored.relationshipId === REL && stored.sessionId === SESSION &&
    body.sessionId === stored.sessionId &&
    body.sessionId !== PLANTED_SESSION &&
    stored.sts_agent && stored.sts_agent.id === AGENT_MARK &&
    !has(body, 'sts_agent') && !has(body, 'sid') &&
    body.sub === PERSON,
    '1. the four strings and sessionId are on the active answer, ' +
      'sub is unchanged, and a planted sessionId is not',
    call.failed || JSON.stringify({
      situation: body && body.situation,
      subject: body && body.subject,
      sub: body && body.sub,
      actor: body && body.actor,
      act: body && body.act,
      relationshipId: body && body.relationshipId,
      sessionId: body && body.sessionId,
      sid: body && body.sid
    }));
  log.debug('Leaving four().');
}

async function omitted(t) {
  log.debug('Entering omitted().');
  const badStored = store.tokenByValue(VALUE_BAD);
  const missStored = store.tokenByValue(VALUE_MISS);
  const bad = await ask(VALUE_BAD, false);
  const missing = await ask(VALUE_MISS, false);
  const badBody = bad.result && bad.result.body;
  const missBody = missing.result && missing.result.body;
  const badText = JSON.stringify(badBody || null);
  t.check(!bad.failed && active(bad.result) && shape(badBody) &&
    absent(badBody) && kept(badBody, SESSION) &&
    badStored && badStored.sessionId === SESSION &&
    badBody.sub === PERSON &&
    badText.indexOf(OBJECT_MARK) < 0 && badText.indexOf('""') < 0 &&
    !missing.failed && active(missing.result) && shape(missBody) &&
    missBody.situation === SITUATION && missBody.subject === SUBJECT &&
    missBody.actor === ACTOR && !has(missBody, 'relationshipId') &&
    kept(missBody, SESSION) && missStored &&
    missStored.sessionId === SESSION &&
    !has(missStored, 'relationshipId') && missBody.sub === PERSON,
    '2. a blank, null, an object, a number and a missing field ' +
      'are omitted, and a stored sessionId is still copied',
    bad.failed || missing.failed || JSON.stringify({
      bad: badBody && badBody.sessionId,
      missing: missBody && missBody.sessionId
    }));
  log.debug('Leaving omitted().');
}

async function sessionOmitted(t) {
  log.debug('Entering sessionOmitted().');
  const emptyStored = store.tokenByValue(VALUE_SID_EMPTY);
  const nullStored = store.tokenByValue(VALUE_SID_NULL);
  const objStored = store.tokenByValue(VALUE_SID_OBJ);
  const numStored = store.tokenByValue(VALUE_SID_NUM);
  const missStored = store.tokenByValue(VALUE_SID_MISS);
  const empty = await ask(VALUE_SID_EMPTY, true);
  const nulled = await ask(VALUE_SID_NULL, true);
  const objectRow = await ask(VALUE_SID_OBJ, true);
  const numbered = await ask(VALUE_SID_NUM, true);
  const missing = await ask(VALUE_SID_MISS, true);
  const emptyBody = empty.result && empty.result.body;
  const nullBody = nulled.result && nulled.result.body;
  const objBody = objectRow.result && objectRow.result.body;
  const numBody = numbered.result && numbered.result.body;
  const missBody = missing.result && missing.result.body;
  t.check(!empty.failed && active(empty.result) && shape(emptyBody) &&
    fourOf(emptyBody) && omittedSession(emptyBody) &&
    emptyStored && emptyStored.sessionId === '' &&
    !nulled.failed && active(nulled.result) && shape(nullBody) &&
    fourOf(nullBody) && omittedSession(nullBody) &&
    nullStored && nullStored.sessionId === null &&
    !objectRow.failed && active(objectRow.result) &&
    shape(objBody) && fourOf(objBody) && omittedSession(objBody) &&
    objStored && objStored.sessionId &&
    objStored.sessionId.id === SESSION_MARK &&
    !numbered.failed && active(numbered.result) && shape(numBody) &&
    fourOf(numBody) && omittedSession(numBody) &&
    numStored && numStored.sessionId === SESSION_NUM &&
    !missing.failed && active(missing.result) && shape(missBody) &&
    fourOf(missBody) && omittedSession(missBody) &&
    missStored && !has(missStored, 'sessionId') &&
    !has(missStored, 'drop') && !has(missBody, 'drop') &&
    !has(emptyBody, 'sts_agent') && !has(missBody, 'sts_agent'),
    '3. an empty, null, object, number and missing sessionId are ' +
      'omitted, and the four strings stay',
    empty.failed || nulled.failed || objectRow.failed ||
      numbered.failed || missing.failed || JSON.stringify({
      empty: emptyBody && emptyBody.sessionId,
      nullSession: nullBody && nullBody.sessionId,
      object: objBody && objBody.sessionId,
      number: numBody && numBody.sessionId,
      missing: missBody && missBody.sessionId
    }));
  log.debug('Leaving sessionOmitted().');
}

async function whitespace(t) {
  log.debug('Entering whitespace().');
  const stored = store.tokenByValue(VALUE_SPACE);
  const call = await ask(VALUE_SPACE, false);
  const body = call.result && call.result.body;
  t.check(!call.failed && active(call.result) && shape(body) &&
    body.situation === SPACE && body.situation !== SPACE.trim() &&
    body.situation.length === SPACE.length &&
    body.subject === SPACE_SUBJECT &&
    body.subject !== SPACE_SUBJECT.trim() &&
    body.actor === SPACE_ACTOR && body.actor !== SPACE_ACTOR.trim() &&
    body.relationshipId === SPACE_REL &&
    body.relationshipId !== SPACE_REL.trim() &&
    kept(body, SPACE_SESSION) &&
    body.sessionId !== SPACE_SESSION.trim() &&
    stored && stored.sessionId === SPACE_SESSION &&
    body.sub === PERSON && body.subject !== body.sub,
    '4. a whitespace string, including sessionId, is kept untrimmed',
    call.failed || JSON.stringify({
      situation: body && body.situation,
      subject: body && body.subject,
      actor: body && body.actor,
      relationshipId: body && body.relationshipId,
      sessionId: body && body.sessionId
    }));
  log.debug('Leaving whitespace().');
}

async function inactive(t) {
  log.debug('Entering inactive().');
  const stored = store.tokenByValue(VALUE_DEAD);
  const call = await ask(VALUE_DEAD, true);
  const body = call.result && call.result.body;
  const text = JSON.stringify(body || null);
  t.check(!call.failed && call.result && call.result.ok === true &&
    call.result.status === HttpStatus.OK && body &&
    body.active === false && Object.keys(body).join(',') === 'active' &&
    text === '{"active":false}' && absent(body) &&
    codeOf(call.result) !== HOLD && stored &&
    stored.revoked === true && stored.situation === SITUATION &&
    stored.subject === SUBJECT && stored.actor === ACTOR &&
    stored.relationshipId === REL && stored.sessionId === SESSION &&
    stored.sts_agent && stored.sts_agent.id === AGENT_MARK &&
    text.indexOf(SITUATION) < 0 && text.indexOf(SESSION) < 0 &&
    text.indexOf(AGENT_MARK) < 0 &&
    text.indexOf(PLANTED_SITUATION) < 0 &&
    text.indexOf(PLANTED_SESSION) < 0 &&
    !has(body, 'sessionId') && !has(body, 'sid') &&
    !has(body, 'sts_agent'),
    '5. an inactive token that still holds sessionId and the four ' +
      'stays exactly inactive',
    call.failed || text);
  log.debug('Leaving inactive().');
}

async function none(t) {
  log.debug('Entering none().');
  const stored = store.tokenByValue(VALUE_NONE);
  const call = await ask(VALUE_NONE, false);
  const body = call.result && call.result.body;
  t.check(!call.failed && active(call.result) && shape(body) &&
    absent(body) && kept(body, SESSION) && stored &&
    !has(stored, 'situation') && !has(stored, 'subject') &&
    !has(stored, 'actor') && !has(stored, 'relationshipId') &&
    stored.sessionId === SESSION && body.sessionId === stored.sessionId &&
    body.sub === PERSON &&
    JSON.stringify(body).indexOf(SITUATION) < 0 &&
    !has(body, 'sts_agent'),
    '6. a record with none of the four does not gain them, and ' +
      'its sessionId is still copied',
    call.failed || JSON.stringify(body));
  log.debug('Leaving none().');
}

async function planted(t) {
  log.debug('Entering planted().');
  const stored = store.tokenByValue(VALUE_NONE);
  const call = await ask(VALUE_NONE, true);
  const body = call.result && call.result.body;
  const text = JSON.stringify(body || null);
  t.check(!call.failed && active(call.result) && shape(body) &&
    absent(body) && kept(body, SESSION) && stored &&
    !has(stored, 'situation') && stored.sessionId === SESSION &&
    body.sessionId === stored.sessionId &&
    body.sessionId !== PLANTED_SESSION &&
    body.sub === PERSON && body.subject !== PLANTED_SUBJECT &&
    text.indexOf(PLANTED_SITUATION) < 0 &&
    text.indexOf(PLANTED_SUBJECT) < 0 &&
    text.indexOf(PLANTED_ACTOR) < 0 &&
    text.indexOf(PLANTED_REL) < 0 &&
    text.indexOf(PLANTED_SESSION) < 0 &&
    !has(body, 'sts_agent') && !has(body, 'sid'),
    '7. a value planted only on the request body is not the answer',
    call.failed || text);
  log.debug('Leaving planted().');
}

async function narrowed(t) {
  log.debug('Entering narrowed().');
  const right = { type: 'agi', actions: ['read', 'pay'],
                  locations: ['https://agi.example'] };
  put(VALUE_LESS, { situation: SITUATION, relationshipId: REL,
                    access: [right] });
  const seen = [];
  for (const left of [['read', 'pay'], ['read'], []]) {
    renewal.use = function (token) {
      return { scopes: token.relationshipId === REL ? left
        : ['read', 'pay'], targets: ['https://agi.example'] };
    };
    const call = await ask(VALUE_LESS, false);
    const body = (call.result && call.result.body) || {};
    seen.push(body.active === true ? body.access[0].actions.join() :
      JSON.stringify(body));
  }
  t.check(seen.join(' ') === 'read,pay read {"active":false}',
    '8. a right has the actions the delegation still passes on, and a ' +
      'token with none is inactive', seen.join(' '));
  t.check(store.tokenByValue(VALUE_LESS).access[0].actions.length === 2,
    '8. and the stored token is unchanged');
  log.debug('Leaving narrowed().');
}

// The delegations above the token's own, from the register.
async function above(t) {
  log.debug('Entering above().');
  const person = 'uid=gnap-introspect,ou=users,dc=example,dc=com';
  const one = 'urn:uuid:00000000-0000-4000-8000-00000000c328';
  const two = 'urn:uuid:00000000-0000-4000-8000-00000000c428';
  const chainOf = function (from, to, more) {
    const made = delegations.grant(Object.assign({ delegator: from,
      delegate: to, sponsor: person, operations: ['read'],
      scopes: ['read'], expiresAt: '2099-01-01T00:00:00Z' }, more));
    t.check(made.ok === true, 'fixture: a delegation', JSON.stringify(made));
    return made.ok ? made.relationship.id : '';
  };
  const top = chainOf(person, one, { depth: 2, delegates: [two] });
  const below = chainOf(one, two, { parent: top });
  const said = [];
  for (const id of [below, top]) {
    put(VALUE_FOUR + id, { relationshipId: id });
    const got = await ask(VALUE_FOUR + id, false);
    said.push(got.failed || got.result.body.relationshipAncestors);
  }
  t.check(JSON.stringify(said[0]) === JSON.stringify([top]) &&
    said[1] === undefined, '9. and the delegations above the token\'s own',
  JSON.stringify(said));
  [below, top].forEach(function (id) {
    delegations.revoke(id);
  });
  log.debug('Leaving above().');
}

async function run(t) {
  log.debug('Entering run().');
  const saved = capture();
  try {
    t.check(typeof rs.introspect === 'function',
      'fixture: introspect is the real method',
      typeof rs.introspect);
    storeAll();
    grants.identifyCaller = function () {
      return { ok: true, app: { identifier: RS, fields: {} } };
    };
    const gone = await ask(VALUE_FOUR, false);
    t.check(!gone.failed && gone.result.body.active === false,
      '0. a token whose delegation no register holds is inactive',
      gone.failed || JSON.stringify(gone.result));
    install();
    await four(t);
    await omitted(t);
    await sessionOmitted(t);
    await whitespace(t);
    await inactive(t);
    await none(t);
    await planted(t);
    await narrowed(t);
    await above(t);
  } finally {
    restore(saved);
  }
  t.check(grants.identifyCaller === saved.identifyCaller,
    'identifyCaller is restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_introspect',
  describe: 'GNAP introspection copies situation, subject, actor, ' +
    'relationshipId and sessionId from the stored token only, as ' +
    'non-empty strings (#3028)',
  run: require('./tools/delegators_hold_all').during(
      require('./tools/agents_all_registered').during(run))
};
