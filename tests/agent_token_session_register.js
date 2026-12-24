// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_token_session_register.js
//
// ===========================================================================
// THE ISSUED-TOKEN REGISTER AND THE EXECUTION SESSION (#3028).
//
// recordJwt is the real recorder. The record is read back through
// tokenRecordOf, which returns the register row, not a view. The
// view is viewOfTokenRecord and the tokens-page copy is issuedList.
// Reversing a control fails the check that names it.
//
// record.sessionId stays the issuance context: the browser sign-on
// session. payload.sessionId, when it is a non-empty string, is the
// agent execution session and is kept as agentSessionId, untrimmed.
// It is not sid. A missing claim, '' and a non-string set no key.
// The view and the tokens-page copy do not carry agentSessionId.
// situation, subject, actor, relationshipId and sts_agent are not
// copied. Records inserted here are removed through the register's
// own delete.
//
// 1. A claim and a different context session: sessionId is the
//    sign-on id and agentSessionId is the claim.
// 2. Three spaces are kept as those three spaces.
// 3. A missing claim, '' and a non-string set no agentSessionId.
//    sessionId stays the context value.
// 4. No claim and no context session: no agentSessionId, and
//    sessionId is empty.
// 5. The issued view, the holding view and the tokens-page row for
//    case 1 do not have agentSessionId.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({
  name: 'agent_token_session_register',
  level: process.env.LOG_LEVEL || 'info'
});

const SIGNON = 'signon-session-register-3028';
const EXEC = 'exec-session-register-3028';
const SPACES = '   ';
const SID = 'sid-asr-3028';
const SITUATION = 'situation-asr-3028';
const SUBJECT = 'subject-asr-3028';
const ACTOR = 'actor-asr-3028';
const REL = 'relationship-asr-3028';
const AGENT = 'sts-agent-asr-3028';
const JTI_CLAIM = 'jti-asr-3028-claim';
const JTI_SPACES = 'jti-asr-3028-spaces';
const JTI_MISSING = 'jti-asr-3028-missing';
const JTI_EMPTY = 'jti-asr-3028-empty';
const JTI_OTHER = 'jti-asr-3028-other';
const JTI_NONE = 'jti-asr-3028-none';
const COPIED = ['situation', 'subject', 'actor', 'relationshipId',
  'sts_agent', 'sid'];

const kept = [];

function detail(value) {
  log.debug('Entering detail().');
  const text = JSON.stringify(value);
  log.debug('Leaving detail().');
  return text;
}

function hasKey(obj, name) {
  log.debug('Entering hasKey().');
  const present = !!(obj &&
    Object.prototype.hasOwnProperty.call(obj, name));
  log.debug('Leaving hasKey().');
  return present;
}

function copiedNames(record) {
  log.debug('Entering copiedNames().');
  const names = COPIED.filter(function (name) {
    return hasKey(record, name);
  });
  log.debug('Leaving copiedNames().');
  return names;
}

function payload(jti, extra) {
  log.debug('Entering payload().');
  const body = {
    jti: jti,
    typ: 'Bearer',
    sub: 'urn:sts:subject:asr-3028',
    sid: SID,
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL,
    sts_agent: AGENT
  };
  const add = extra || {};
  Object.keys(add).forEach(function (key) {
    body[key] = add[key];
  });
  log.debug('Leaving payload().');
  return body;
}

function issue(stats, body, context) {
  log.debug('Entering issue().');
  stats.recordJwt(body, 'h.p.s', context);
  kept.push(body.jti);
  const record = stats.tokenRecordOf(body.jti);
  log.debug('Leaving issue().');
  return record;
}

function dropRecorded(realms) {
  log.debug('Entering dropRecorded().');
  const handle = realms.handleFor('admin_stats.tokens');
  kept.forEach(function (jti) {
    if (handle && typeof handle.remove === 'function') {
      handle.remove('default', jti);
    }
  });
  log.debug('Leaving dropRecorded().');
}

function claimed(t, stats) {
  log.debug('Entering claimed().');
  const record = issue(stats, payload(JTI_CLAIM, {
    sessionId: EXEC
  }), { sessionId: SIGNON });
  const copied = copiedNames(record);
  t.check(!!record && record.sessionId === SIGNON &&
    record.agentSessionId === EXEC && copied.length === 0,
    '1. sessionId is the sign-on session and agentSessionId is ' +
      'the execution-session claim',
    detail({
      sessionId: record && record.sessionId,
      agentSessionId: record && record.agentSessionId,
      copied: copied
    }));
  log.debug('Leaving claimed().');
}

function spaces(t, stats) {
  log.debug('Entering spaces().');
  const record = issue(stats, payload(JTI_SPACES, {
    sessionId: SPACES
  }), { sessionId: SIGNON });
  t.check(!!record && record.sessionId === SIGNON &&
    hasKey(record, 'agentSessionId') &&
    record.agentSessionId === SPACES,
    '2. a claim of three spaces is kept untrimmed',
    detail({
      sessionId: record && record.sessionId,
      agentSessionId: record && record.agentSessionId,
      length: record && record.agentSessionId &&
        record.agentSessionId.length
    }));
  log.debug('Leaving spaces().');
}

function absentOne(t, stats, label, jti, claim) {
  log.debug('Entering absentOne().');
  const extra = {};
  if (claim !== undefined) {
    extra.sessionId = claim;
  }
  const record = issue(stats, payload(jti, extra), {
    sessionId: SIGNON
  });
  t.check(!!record && record.sessionId === SIGNON &&
    !hasKey(record, 'agentSessionId'),
    label,
    detail({
      sessionId: record && record.sessionId,
      agentSessionId: record && record.agentSessionId,
      claim: claim
    }));
  log.debug('Leaving absentOne().');
}

function absent(t, stats) {
  log.debug('Entering absent().');
  absentOne(t, stats,
    '3. a missing claim sets no agentSessionId and keeps the ' +
      'context session',
    JTI_MISSING, undefined);
  absentOne(t, stats,
    '3. an empty claim sets no agentSessionId and keeps the ' +
      'context session',
    JTI_EMPTY, '');
  absentOne(t, stats,
    '3. a non-string claim sets no agentSessionId and keeps the ' +
      'context session',
    JTI_OTHER, 7);
  log.debug('Leaving absent().');
}

function none(t, stats) {
  log.debug('Entering none().');
  const record = issue(stats, payload(JTI_NONE), {});
  const copied = copiedNames(record);
  t.check(!!record && record.sessionId === '' &&
    !hasKey(record, 'agentSessionId') && copied.length === 0,
    '4. no claim and no context session leave sessionId empty ' +
      'and set no agentSessionId',
    detail({
      sessionId: record && record.sessionId,
      agentSessionId: record && record.agentSessionId,
      copied: copied
    }));
  log.debug('Leaving none().');
}

function viewOf(t, stats) {
  log.debug('Entering viewOf().');
  const record = stats.tokenRecordOf(JTI_CLAIM);
  const issued = stats.viewOfTokenRecord(record, 'issued');
  const holding = stats.viewOfTokenRecord(record, 'holding');
  const row = stats.issuedList().filter(function (one) {
    return one.jti === JTI_CLAIM;
  })[0];
  const allowed = stats.tokenViewAllowed();
  const fallback = stats.TOKEN_VIEW_FALLBACK;
  t.check(!!record && record.agentSessionId === EXEC &&
    !hasKey(issued, 'agentSessionId') &&
    !hasKey(holding, 'agentSessionId') &&
    !!row && row.sessionId === SIGNON &&
    !hasKey(row, 'agentSessionId') &&
    allowed.issued.indexOf('agentSessionId') < 0 &&
    allowed.holding.indexOf('agentSessionId') < 0 &&
    fallback.issued.indexOf('agentSessionId') < 0 &&
    fallback.holding.indexOf('agentSessionId') < 0,
    '5. the issued view, the holding view and the tokens-page ' +
      'row do not carry agentSessionId',
    detail({
      issued: issued && hasKey(issued, 'agentSessionId'),
      holding: holding && hasKey(holding, 'agentSessionId'),
      row: row && hasKey(row, 'agentSessionId'),
      rowSession: row && row.sessionId,
      allowedIssued: allowed.issued.indexOf('agentSessionId'),
      allowedHolding: allowed.holding.indexOf('agentSessionId')
    }));
  log.debug('Leaving viewOf().');
}

function stillHeld(stats) {
  log.debug('Entering stillHeld().');
  const left = kept.filter(function (jti) {
    return !!stats.tokenRecordOf(jti);
  });
  log.debug('Leaving stillHeld().');
  return left;
}

function run(t) {
  log.debug('Entering run().');
  const stats = require('../common/admin_stats');
  const realms = require('../common/realms');
  try {
    claimed(t, stats);
    spaces(t, stats);
    absent(t, stats);
    none(t, stats);
    viewOf(t, stats);
  } finally {
    dropRecorded(realms);
  }
  const left = stillHeld(stats);
  t.check(left.length === 0,
    'the register delete removed the records this test inserted',
    detail(left));
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_token_session_register',
  describe: 'the issued-token register keeps an agent execution ' +
    'session off the JWT claim, apart from the sign-on session ' +
    '(#3028)',
  run: run
};
