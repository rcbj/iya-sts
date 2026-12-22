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
// subject, actor and relationshipId when each is a non-empty string
// on that record. sub is not replaced. '', null, an object, a number
// and a missing field are omitted, and '' is not written. A
// whitespace-only string is kept, untrimmed. An inactive token stays
// { active: false }. A record with none of them gains no members. A
// value planted only on the request body is not the answer. Nothing
// is read from the proof or invented. Reversing a control fails the
// check that names it. STS-AGENT-0215 is not a pass.
// ===========================================================================

delete process.env.CONFIG_FILE;

const rs = require('../gnap/gnap_rs');
const grants = require('../gnap/gnap_grants');
const store = require('../gnap/gnap_store');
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
const HOLD = 'STS-AGENT-0215';
const NAMES = ['situation', 'subject', 'actor', 'relationshipId'];
const VALUE_FOUR = 'agi.four';
const VALUE_BAD = 'agi.bad';
const VALUE_MISS = 'agi.miss';
const VALUE_SPACE = 'agi.space';
const VALUE_NONE = 'agi.none';
const VALUE_DEAD = 'agi.dead';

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
    body.flags[0] === 'bearer' && !has(body, 'sessionId') &&
    !has(body, 'sts_agent') && text.indexOf(SESSION) < 0 &&
    text.indexOf(AGENT_MARK) < 0 && text.indexOf(PLANTED_SITUATION) < 0 &&
    text.indexOf(PLANTED_SUBJECT) < 0 &&
    text.indexOf(PLANTED_ACTOR) < 0 && text.indexOf(PLANTED_REL) < 0);
  log.debug('Leaving shape().');
  return ok;
}

function requestFor(value, planted) {
  log.debug('Entering requestFor().');
  const json = {
    access_token: value,
    resource_server: RS
  };
  if (planted) {
    json.situation = PLANTED_SITUATION;
    json.subject = PLANTED_SUBJECT;
    json.actor = PLANTED_ACTOR;
    json.relationshipId = PLANTED_REL;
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
  const names = Object.keys(extra || {});
  for (let i = 0; i < names.length; i++) {
    row[names[i]] = extra[names[i]];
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
    relationshipId: SPACE_REL
  });
  put(VALUE_NONE, {});
  put(VALUE_DEAD, {
    revoked: true,
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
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
  const saved = { identifyCaller: grants.identifyCaller };
  log.debug('Leaving capture().');
  return saved;
}

function restore(saved) {
  log.debug('Entering restore().');
  grants.identifyCaller = saved.identifyCaller;
  log.debug('Leaving restore().');
}

function install() {
  log.debug('Entering install().');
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
    stored && stored.situation === SITUATION &&
    stored.subject === SUBJECT && stored.actor === ACTOR &&
    stored.relationshipId === REL && body.situation === SITUATION &&
    body.subject === SUBJECT && body.actor === ACTOR &&
    body.relationshipId === REL && body.sub === PERSON &&
    body.subject !== body.sub && body.actor !== body.act.sub,
    '1. four non-empty strings are on the active answer and sub ' +
      'is unchanged',
    call.failed || JSON.stringify({
      situation: body && body.situation,
      subject: body && body.subject,
      sub: body && body.sub,
      actor: body && body.actor,
      act: body && body.act,
      relationshipId: body && body.relationshipId
    }));
  log.debug('Leaving four().');
}

async function omitted(t) {
  log.debug('Entering omitted().');
  const bad = await ask(VALUE_BAD, false);
  const missing = await ask(VALUE_MISS, false);
  const badBody = bad.result && bad.result.body;
  const missBody = missing.result && missing.result.body;
  const badText = JSON.stringify(badBody || null);
  t.check(!bad.failed && active(bad.result) && shape(badBody) &&
    absent(badBody) && badBody.sub === PERSON &&
    badText.indexOf(OBJECT_MARK) < 0 && badText.indexOf('""') < 0 &&
    !missing.failed && active(missing.result) && shape(missBody) &&
    missBody.situation === SITUATION && missBody.subject === SUBJECT &&
    missBody.actor === ACTOR && !has(missBody, 'relationshipId') &&
    missBody.sub === PERSON,
    '2. a blank, null, an object, a number and a missing field ' +
      'are omitted',
    bad.failed || missing.failed || JSON.stringify({
      bad: badBody,
      missing: missBody
    }));
  log.debug('Leaving omitted().');
}

async function whitespace(t) {
  log.debug('Entering whitespace().');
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
    body.sub === PERSON && body.subject !== body.sub,
    '3. a whitespace string is kept untrimmed',
    call.failed || JSON.stringify({
      situation: body && body.situation,
      subject: body && body.subject,
      actor: body && body.actor,
      relationshipId: body && body.relationshipId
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
    stored.relationshipId === REL && text.indexOf(SITUATION) < 0 &&
    text.indexOf(PLANTED_SITUATION) < 0,
    '4. an inactive token does not gain the four',
    call.failed || text);
  log.debug('Leaving inactive().');
}

async function none(t) {
  log.debug('Entering none().');
  const stored = store.tokenByValue(VALUE_NONE);
  const call = await ask(VALUE_NONE, false);
  const body = call.result && call.result.body;
  t.check(!call.failed && active(call.result) && shape(body) &&
    absent(body) && stored && !has(stored, 'situation') &&
    !has(stored, 'subject') && !has(stored, 'actor') &&
    !has(stored, 'relationshipId') && body.sub === PERSON &&
    JSON.stringify(body).indexOf(SITUATION) < 0,
    '5. a record with none of them does not gain the members',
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
    absent(body) && stored && !has(stored, 'situation') &&
    body.sub === PERSON && body.subject !== PLANTED_SUBJECT &&
    text.indexOf(PLANTED_SITUATION) < 0 &&
    text.indexOf(PLANTED_SUBJECT) < 0 &&
    text.indexOf(PLANTED_ACTOR) < 0 &&
    text.indexOf(PLANTED_REL) < 0,
    '6. a value planted only on the request body is not the answer',
    call.failed || text);
  log.debug('Leaving planted().');
}

async function run(t) {
  log.debug('Entering run().');
  const saved = capture();
  try {
    t.check(typeof rs.introspect === 'function',
      'fixture: introspect is the real method',
      typeof rs.introspect);
    install();
    storeAll();
    await four(t);
    await omitted(t);
    await whitespace(t);
    await inactive(t);
    await none(t);
    await planted(t);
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
  describe: 'GNAP introspection copies situation, subject, actor and ' +
    'relationshipId from the stored token only, as non-empty strings ' +
    '(#3028)',
  run: run
};
