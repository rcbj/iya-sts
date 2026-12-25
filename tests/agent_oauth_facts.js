// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_oauth_facts.js
//
// ===========================================================================
// WHAT AN RFC 8693 PROJECTION KEEPS OF THE DECISION (#3028), in process.
//
// projectTokenExchange is the real method. The decision, which is where the
// risk is asked for (`agent_issuance_risk.js`), is a stub here, so that this
// is about what the token endpoint makes of its answer.
//
// 1. An acceptance has the scopes, the audiences and the four strings of the
//    decision, and no score, level or host that the request named.
// 2. A refusal keeps the decision's code and sentence, and none of the four.
// 3. A decision that throws issues nothing.
// 4. No agent party stays { skip: true }.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'use=read';

// The register's index is the directory's, and without one no client can
// be told from an agent's, which refuses.
require('../ldap/ldap_server');
const oauth2 = require('../oauth-oidc/oauth2');
const hosts = require('../common/agent_hosts');
const exchange = require('../oauth-oidc/agent_exchange');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_oauth_facts',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const AGENT = 'cn=oauth-facts-bot,ou=agents,' + BASE;
const PERSON = 'uid=oauth-facts-ada,ou=users,' + BASE;
const CLIENT = 'oauth-facts-3028';
const HOST = 'host-oauth-facts';
const REL = ' rel-oauth-facts ';
const SESSION = ' sid-oauth-facts ';
const DECOY_SESSION = 'decoy-session';
const SITUATION = 'agent-for-person';
const SUBJECT = 'urn:sts:subject:oauth-facts-ada';
const ACTOR = 'urn:sts:actor:oauth-facts-bot';
const CLAIM_REL = 'claim-rel-oauth-facts';
const PAY = 'https://api.example/oauth-facts';
const EVIL = 'evil-host';
const EVIL_SCORE = 17;
const PROJECTION_CODE = 'STS-AGENT-0152';
const NO_HOST = 'STS-AGENT-0215';

const state = { applies: true, exchangeOk: true, throws: false };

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

function withExtra(body, extra) {
  log.debug('Entering withExtra().');
  const add = extra || {};
  Object.keys(add).forEach(function (key) {
    body[key] = add[key];
  });
  log.debug('Leaving withExtra().');
  return body;
}

function prepare(opts) {
  log.debug('Entering prepare().');
  state.exchangeOk = opts.exchangeOk !== false;
  state.throws = opts.throws === true;
  log.debug('Leaving prepare().');
}

function exchangeInput(extra) {
  log.debug('Entering exchangeInput().');
  const body = {
    grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
    clientId: CLIENT,
    subject: {
      sub: AGENT,
      username: '',
      sid: SESSION,
      hostId: EVIL,
      score: EVIL_SCORE,
      level: 'HIGH'
    },
    scope: 'read wider',
    audiences: [PAY, EVIL],
    sessionId: DECOY_SESSION,
    hostId: EVIL,
    score: EVIL_SCORE,
    level: 'HIGH',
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
    // A throw is not an answer. The case records its message.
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
    scopes: ['read'],
    audiences: [PAY],
    resources: ['res-oauth-facts'],
    operations: ['use'],
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: CLAIM_REL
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
      relationshipId: CLAIM_REL
    };
  } else if (state.exchangeOk === false) {
    answer = {
      ok: false,
      applies: true,
      errors: ['held'],
      situation: SITUATION,
      subject: SUBJECT,
      actor: ACTOR,
      relationshipId: CLAIM_REL
    };
    errorCodes.mark(answer, PROJECTION_CODE);
  } else {
    answer = passedAnswer();
  }
  log.debug('Leaving exchangeAnswer().');
  return answer;
}

function accepted(obj) {
  log.debug('Entering accepted().');
  const audiences = obj && obj.audiences;
  const lists = !!(obj && Array.isArray(audiences) &&
    audiences.length === 1 && audiences[0] === PAY);
  const ok = !!(obj && obj.skip === false && obj.refused === false &&
    obj.scope === 'read' && obj.code !== NO_HOST && lists &&
    fourMatch(obj) && !hasClaim(obj, 'score') &&
    !hasClaim(obj, 'level') && !hasClaim(obj, 'hostId'));
  log.debug('Leaving accepted().');
  return ok;
}

function refusedShape(obj, code, sentence) {
  log.debug('Entering refusedShape().');
  const ok = !!(obj && obj.skip === false && obj.refused === true &&
    obj.code === code && obj.sentence === sentence &&
    obj.code !== NO_HOST && fourAbsent(obj) &&
    !hasClaim(obj, 'scope') && !hasClaim(obj, 'audiences') &&
    !hasClaim(obj, 'resources') && !hasClaim(obj, 'operations') &&
    !hasClaim(obj, 'score') && !hasClaim(obj, 'level'));
  log.debug('Leaving refusedShape().');
  return ok;
}

function personSubject() {
  log.debug('Entering personSubject().');
  const subject = {
    sub: PERSON,
    username: 'ada',
    sid: SESSION,
    hostId: EVIL
  };
  log.debug('Leaving personSubject().');
  return subject;
}

function install() {
  log.debug('Entering install().');
  hosts.hostForClient = function () {
    return HOST;
  };
  exchange.evaluate = function (input) {
    if (state.throws) {
      throw new Error('evaluate');
    }
    return exchangeAnswer(input);
  };
  delegations.live = function () {
    return { ok: true, relationship: { id: REL, score: EVIL_SCORE,
                                       level: 'HIGH', hostId: EVIL } };
  };
  log.debug('Leaving install().');
}

function cases(t, server) {
  log.debug('Entering cases().');
  prepare({});
  const passed = project(server);
  t.check(!passed.thrown && accepted(passed.result),
    '1. an acceptance is the decision\'s, with the four strings',
    detail(passed));
  prepare({ exchangeOk: false });
  const held = project(server);
  t.check(!held.thrown && refusedShape(held.result, PROJECTION_CODE, 'held'),
    '2. a refusal keeps its code and sentence, and not the four',
    detail(held));
  prepare({ throws: true });
  const thrown = project(server);
  t.check(thrown.thrown === 'evaluate' && thrown.result === null,
    '3. a decision that throws issues nothing',
    detail(thrown));
  prepare({});
  const skipped = project(server, { subject: personSubject(),
    decision: { relationship: { id: REL, level: 'HIGH', hostId: EVIL } } });
  t.check(!skipped.thrown && detail(skipped.result) === '{"skip":true}',
    '4. no agent party stays skip', detail(skipped));
  log.debug('Leaving cases().');
}

function run(t) {
  log.debug('Entering run().');
  const saved = { host: hosts.hostForClient, evaluate: exchange.evaluate,
                  live: delegations.live };
  const server = serverOf();
  try {
    install();
    cases(t, server);
  } finally {
    hosts.hostForClient = saved.host;
    exchange.evaluate = saved.evaluate;
    delegations.live = saved.live;
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_oauth_facts',
  describe: 'OAuth token exchange issues what the agent decision ' +
    'answered, and nothing the request said of it (#3028)',
  run: require('./tools/operation_classes').during('use=read',
    run)
};
