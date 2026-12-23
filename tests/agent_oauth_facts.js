// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_oauth_facts.js
//
// ===========================================================================
// AGENT RISK FACTS ON AN RFC 8693 PROJECTION (#3028, section 15).
//
// projectTokenExchange is the real method. hostForClient, the
// projection and the relationship lookup are stubbed, so the facts
// call is what the test records. A host id on the input is not that
// argument. record and compromise throw if called. Reversing a
// control fails the check that names it.
//
// 1. A passed projection that already has an agent, a relationship
//    id and a session id calls facts.evaluate with those three and
//    the realm, and not with a score. { ok: true, level: 'LOW' }
//    still returns the acceptance, including the four strings the
//    exchange supplied. The relationship id and the session id are
//    passed untrimmed.
// 2. { ok: true, level: 'HIGH' } does not refuse.
// 3. { ok: false, errors: ['no'] } with a marked code refuses, and
//    the four strings are not kept.
// 4. A throw from facts.evaluate while an agent is named does not
//    issue and does not escape.
// 5. A blank session id, a blank relationship id, or no relationship
//    is still asked about: missing input is no reason to skip the read,
//    and one that cannot answer does not issue.
// 6. No agent party does not call facts.evaluate. The result stays
//    { skip: true }.
// 7. A projection that did not pass does not ask the facts.
// 8. record and compromise are not called. STS-AGENT-0215 is not a
//    success.
// ===========================================================================

delete process.env.CONFIG_FILE;

// The register's index is the directory's, and without one no client can
// be told from an agent's, which refuses.
require('../ldap/ldap_server');
const oauth2 = require('../oauth-oidc/oauth2');
const hosts = require('../common/agent_hosts');
const exchange = require('../oauth-oidc/agent_exchange');
const facts = require('../risk/agent_facts');
const delegations = require('../common/agent_delegations');
const realms = require('../common/realms');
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
const BLANK = '   ';
const DECOY_SESSION = 'decoy-session';
const SITUATION = 'agent-for-person';
const SUBJECT = 'urn:sts:subject:oauth-facts-ada';
const ACTOR = 'urn:sts:actor:oauth-facts-bot';
const CLAIM_REL = 'claim-rel-oauth-facts';
const PAY = 'https://api.example/oauth-facts';
const EVIL = 'evil-host';
const EVIL_SCORE = 17;
const FACTS_CODE = 'STS-AGENT-0153';
const PROJECTION_CODE = 'STS-AGENT-0152';
const FALLBACK = 'STS-AGENT-0105';
const NO_HOST = 'STS-AGENT-0215';
const HELD = 'The exchange is outside the delegation.';

const state = {
  applies: true,
  exchangeOk: true,
  factsMode: 'low',
  relationshipId: REL,
  live: true,
  factsCalls: [],
  record: 0,
  compromise: 0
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
  const asked = opts || {};
  state.applies = asked.applies !== false;
  state.exchangeOk = asked.exchangeOk !== false;
  state.factsMode = asked.factsMode || 'low';
  state.live = asked.live !== false;
  if (Object.prototype.hasOwnProperty.call(asked,
      'relationshipId')) {
    state.relationshipId = asked.relationshipId;
  } else {
    state.relationshipId = REL;
  }
  state.factsCalls.length = 0;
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
    // A facts throw must not escape the projection. The case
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

function bodyOk(call) {
  log.debug('Entering bodyOk().');
  const body = call && call.body;
  const extra = call && call.extra;
  const keys = body && typeof body === 'object' ?
    Object.keys(body).sort() : [];
  let clean = false;
  if (extra && extra.length === 0 && keys.length === 4 &&
      keys[0] === 'realm' && keys[1] === 'relationshipId' &&
      keys[2] === 'sessionId' && keys[3] === 'subject') {
    const encoded = JSON.stringify(body);
    clean = body.subject === AGENT &&
      body.relationshipId === REL &&
      body.sessionId === SESSION &&
      body.realm === realms.currentId() &&
      body.score === undefined &&
      body.level === undefined &&
      body.hostId === undefined &&
      body.relationshipId !== CLAIM_REL &&
      body.sessionId !== DECOY_SESSION &&
      encoded.indexOf(EVIL) < 0 &&
      encoded.indexOf(String(EVIL_SCORE)) < 0 &&
      encoded.indexOf('HIGH') < 0;
  }
  log.debug('Leaving bodyOk().');
  return clean;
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

function blankSubject() {
  log.debug('Entering blankSubject().');
  const subject = {
    sub: AGENT,
    username: '',
    sid: BLANK,
    hostId: EVIL,
    score: EVIL_SCORE,
    level: 'HIGH'
  };
  log.debug('Leaving blankSubject().');
  return subject;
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

function capture() {
  log.debug('Entering capture().');
  const saved = {
    hostForClient: hosts.hostForClient,
    evaluate: exchange.evaluate,
    factsEvaluate: facts.evaluate,
    record: facts.record,
    compromise: facts.compromise,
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
  facts.record = saved.record;
  facts.compromise = saved.compromise;
  delegations.live = saved.live;
  log.debug('Leaving restore().');
}

function install() {
  log.debug('Entering install().');
  hosts.hostForClient = function () {
    return HOST;
  };
  exchange.evaluate = function (input) {
    return exchangeAnswer(input);
  };
  delegations.live = function () {
    if (!state.live) {
      return { ok: false, errors: ['none'] };
    }
    return {
      ok: true,
      relationship: {
        id: state.relationshipId,
        score: EVIL_SCORE,
        level: 'HIGH',
        hostId: EVIL
      }
    };
  };
  facts.evaluate = function (body) {
    const extra = [];
    let i = 1;
    while (i < arguments.length) {
      extra.push(arguments[i]);
      i += 1;
    }
    state.factsCalls.push({ body: body, extra: extra });
    if (state.factsMode === 'throw') {
      throw new Error('facts.evaluate');
    }
    if (state.factsMode === 'refuse') {
      const refused = { ok: false, errors: ['no'] };
      errorCodes.mark(refused, FACTS_CODE);
      return refused;
    }
    if (state.factsMode === 'high') {
      return { ok: true, level: 'HIGH', score: EVIL_SCORE };
    }
    return { ok: true, level: 'LOW' };
  };
  facts.record = function () {
    state.record += 1;
    throw new Error('record');
  };
  facts.compromise = function () {
    state.compromise += 1;
    throw new Error('compromise');
  };
  log.debug('Leaving install().');
}

function passed(t, server) {
  log.debug('Entering passed().');
  prepare({});
  const low = project(server);
  const call = state.factsCalls[0];
  t.check(!low.thrown && accepted(low.result) &&
    state.factsCalls.length === 1 && bodyOk(call),
    '1. a passed projection asks the facts with the agent, the ' +
      'relationship, the session and the realm, and keeps the four',
    detail({
      thrown: low.thrown,
      calls: state.factsCalls.length,
      body: call && call.body,
      result: low.result
    }));
  prepare({ factsMode: 'high' });
  const high = project(server);
  t.check(!high.thrown && accepted(high.result) &&
    state.factsCalls.length === 1 &&
    bodyOk(state.factsCalls[0]) &&
    high.result && high.result.level !== 'HIGH',
    '2. a HIGH level with ok true does not refuse',
    detail({
      thrown: high.thrown,
      calls: state.factsCalls.length,
      result: high.result
    }));
  log.debug('Leaving passed().');
}

function refused(t, server) {
  log.debug('Entering refused().');
  prepare({ factsMode: 'refuse' });
  const held = project(server);
  t.check(!held.thrown && state.factsCalls.length === 1 &&
    bodyOk(state.factsCalls[0]) &&
    refusedShape(held.result, FACTS_CODE, 'no'),
    '3. a facts refusal keeps the marked code and does not keep ' +
      'the four strings',
    detail({
      thrown: held.thrown,
      calls: state.factsCalls.length,
      result: held.result
    }));
  log.debug('Leaving refused().');
}

function thrown(t, server) {
  log.debug('Entering thrown().');
  prepare({ factsMode: 'throw' });
  const held = project(server);
  t.check(held.thrown === '' && state.factsCalls.length === 1 &&
    refusedShape(held.result, FALLBACK, HELD),
    '4. a throw from the facts does not issue and does not escape',
    detail({
      thrown: held.thrown,
      calls: state.factsCalls.length,
      result: held.result
    }));
  log.debug('Leaving thrown().');
}

function missing(t, server) {
  log.debug('Entering missing().');
  prepare({ factsMode: 'throw' });
  const session = project(server, { subject: blankSubject() });
  t.check(session.thrown === '' && state.factsCalls.length === 1 &&
    session.result.refused === true && session.result.code === 'STS-AGENT-0105',
    '5. a blank session id still asks the facts, and a ' +
      'read that fails does not issue',
    detail({
      thrown: session.thrown,
      calls: state.factsCalls.length,
      result: session.result
    }));
  prepare({ factsMode: 'throw', relationshipId: BLANK });
  const spaced = project(server);
  t.check(spaced.thrown === '' && state.factsCalls.length === 1 &&
    spaced.result.refused === true && spaced.result.code === 'STS-AGENT-0105',
    '5. a blank relationship id still asks the facts, and a ' +
      'read that fails does not issue',
    detail({
      thrown: spaced.thrown,
      calls: state.factsCalls.length,
      result: spaced.result
    }));
  prepare({ factsMode: 'throw', live: false });
  const gone = project(server);
  t.check(gone.thrown === '' && state.factsCalls.length === 1 &&
    gone.result.refused === true && gone.result.code === 'STS-AGENT-0105',
    '5. no relationship still asks the facts, and a ' +
      'read that fails does not issue',
    detail({
      thrown: gone.thrown,
      calls: state.factsCalls.length,
      result: gone.result
    }));
  log.debug('Leaving missing().');
}

function noParty(t, server) {
  log.debug('Entering noParty().');
  prepare({ factsMode: 'throw' });
  const skipped = project(server, {
    subject: personSubject(),
    decision: {
      relationship: {
        id: REL,
        score: EVIL_SCORE,
        level: 'HIGH',
        hostId: EVIL
      }
    }
  });
  const result = skipped.result;
  t.check(skipped.thrown === '' && state.factsCalls.length === 0 &&
    result && detail(result) === '{"skip":true}' &&
    fourAbsent(result),
    '6. no agent party does not ask the facts, and the result ' +
      'stays skip',
    detail({
      thrown: skipped.thrown,
      calls: state.factsCalls.length,
      result: result
    }));
  log.debug('Leaving noParty().');
}

function notPassed(t, server) {
  log.debug('Entering notPassed().');
  prepare({ exchangeOk: false, factsMode: 'throw' });
  const held = project(server);
  t.check(held.thrown === '' && state.factsCalls.length === 0 &&
    refusedShape(held.result, PROJECTION_CODE, 'held'),
    '7. a projection that did not pass does not ask the facts',
    detail({
      thrown: held.thrown,
      calls: state.factsCalls.length,
      result: held.result
    }));
  log.debug('Leaving notPassed().');
}

function run(t) {
  log.debug('Entering run().');
  const saved = capture();
  const server = serverOf();
  try {
    install();
    t.check(typeof server.projectTokenExchange === 'function' &&
      typeof facts.record === 'function' &&
      typeof facts.compromise === 'function' &&
      hosts.hostForClient() === HOST,
      'fixture: projectTokenExchange is on the instance, and the ' +
        'host stub returns the one host',
      typeof server.projectTokenExchange);
    passed(t, server);
    refused(t, server);
    thrown(t, server);
    missing(t, server);
    noParty(t, server);
    notPassed(t, server);
    t.check(state.record === 0 && state.compromise === 0,
      '8. record and compromise are not called',
      state.record + ' ' + state.compromise);
  } finally {
    restore(saved);
  }
  t.check(hosts.hostForClient === saved.hostForClient &&
    exchange.evaluate === saved.evaluate &&
    facts.evaluate === saved.factsEvaluate &&
    facts.record === saved.record &&
    facts.compromise === saved.compromise &&
    delegations.live === saved.live,
    'hostForClient, the projection, the facts and the relationship ' +
      'lookup are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_oauth_facts',
  describe: 'OAuth token exchange reads agent risk facts after a ' +
    'passed projection, and a facts refusal issues nothing (#3028)',
  run: run
};
