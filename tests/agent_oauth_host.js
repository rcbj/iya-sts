// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_oauth_host.js
//
// ===========================================================================
// THE OAUTH HOST ALREADY BOUND TO THE CLIENT (#3028).
//
// applyAgentGrant and projectTokenExchange are the real methods.
// hostForClient, the hold, evaluate and the pure workload issue are
// stubbed, so the test records the argument and does not mint a
// token. A host id on the input is not that argument. An omitted
// second argument looks the client up. An explicit second argument
// is used and is not looked up. No agent party does not look a host
// up. A lookup that returns '' still asks the hold, and the
// missing-host refusal is not a success. A projection that applied
// keeps situation, subject, actor and relationshipId when each is
// already a non-empty string. A skip does not. The access-token
// plan copies those four only from opts. Reversing a control fails
// the check that names it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const oauth2 = require('../oauth-oidc/oauth2');
const agents = require('../common/agents');
const ldap = require('../ldap/ldap_server');
const hosts = require('../common/agent_hosts');
const exchange = require('../oauth-oidc/agent_exchange');
const workload = require('../oauth-oidc/agent_workload_grant');
const renewal = require('../oauth-oidc/agent_renewal');
const delegations = require('../common/agent_delegations');

const log = require('bunyan').createLogger({
  name: 'agent_oauth_host',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const PERSON = 'uid=oauth-host-ada,ou=users,' + BASE;
// Registered by register(): an agent the register does not hold, or that
// is not active, is issued nothing (STS-AGENT-0302).
let AGENT = '';
// The stored delegation from PERSON to AGENT.
let STORED = null;
const CLIENT = 'oauth-host-3028';
const HOST = 'host-oauth-3028';
const EVIL = 'evil';
const EXPLICIT = 'explicit-host';
const SITUATION = 'agent-for-person';
const SUBJECT = 'urn:sts:subject:oauth-host-ada';
const ACTOR = 'urn:sts:actor:oauth-host-bot';
const REL = 'rel-oauth-host-3028';
const PAY = 'https://api.example/oauth-host';
const NO_HOST = 'STS-AGENT-0215';
const NAME_HOST = 'Name the agent host.';
const ISSUER = 'https://sts.example';
const JTI = 'jti-oauth-host-3028';

const state = {
  answer: '',
  throwOnLookup: false,
  evalAnswer: { ok: true, applies: false },
  hostCalls: [],
  holdCalls: [],
  evalCalls: []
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
    obj.relationshipId === REL);
  log.debug('Leaving fourMatch().');
  return match;
}

function argsOf(fnArgs) {
  log.debug('Entering argsOf().');
  const args = [];
  let i = 0;
  while (i < fnArgs.length) {
    args.push(fnArgs[i]);
    i += 1;
  }
  log.debug('Leaving argsOf().');
  return args;
}

function clearSeen() {
  log.debug('Entering clearSeen().');
  state.hostCalls.length = 0;
  state.holdCalls.length = 0;
  state.evalCalls.length = 0;
  log.debug('Leaving clearSeen().');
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

function grantBody(extra) {
  log.debug('Entering grantBody().');
  const body = {
    kind: 'wag',
    clientId: CLIENT,
    parties: [AGENT, PERSON, CLIENT],
    delegators: [PERSON, CLIENT],
    scope: 'read',
    audiences: [PAY],
    holderJkt: 'jkt-oauth-host-3028'
  };
  const out = withExtra(body, extra);
  log.debug('Leaving grantBody().');
  return out;
}

function exchangeInput(extra) {
  log.debug('Entering exchangeInput().');
  const body = {
    grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
    clientId: CLIENT,
    subject: {
      sub: AGENT,
      username: '',
      sid: 'sid-oauth-host',
      hostId: EVIL
    },
    scope: 'read',
    audiences: [PAY],
    decision: { relationship: STORED },
    hostId: EVIL,
    host: EVIL,
    hosts: [{ id: EVIL }]
  };
  const out = withExtra(body, extra);
  log.debug('Leaving exchangeInput().');
  return out;
}

function tokenOpts(extra) {
  log.debug('Entering tokenOpts().');
  const opts = {
    grant: 'client_credentials',
    client_id: CLIENT,
    sub: 'urn:sts:client:' + CLIENT,
    user: {
      sub: 'urn:sts:client:' + CLIENT,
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
    // A lookup throw while an agent is already named is a failure,
    // not a token. The case records the message.
    log.debug('Caught in attempt(): ' + ((e && e.message) || e));
    thrown = (e && e.message) || String(e);
  }
  log.debug('Leaving attempt().');
  return { thrown: thrown, result: result };
}

function install(previousHold) {
  log.debug('Entering install().');
  hosts.hostForClient = function (clientId) {
    state.hostCalls.push(clientId);
    if (state.throwOnLookup) {
      throw new Error('hostForClient');
    }
    return state.answer;
  };
  // A non-empty host is recorded and is not a missing-host refusal.
  // No host still runs the real hold, so
  // STS-AGENT-0215 stays a refusal.
  renewal.hold = function () {
    const args = argsOf(arguments);
    state.holdCalls.push(args);
    const named = typeof args[2] === 'string' && args[2].trim();
    if (named) {
      return null;
    }
    return previousHold.apply(renewal, args);
  };
  exchange.evaluate = function () {
    const args = argsOf(arguments);
    state.evalCalls.push(args);
    return state.evalAnswer;
  };
  workload.issue = function () {
    return {
      ok: true,
      scopes: ['read'],
      audiences: [PAY],
      stsAgent: AGENT
    };
  };
  log.debug('Leaving install().');
}

function oneHost(t, server) {
  log.debug('Entering oneHost().');
  state.throwOnLookup = false;
  state.answer = HOST;
  state.evalAnswer = {
    ok: true,
    applies: true,
    scopes: ['read'],
    audiences: [PAY],
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  };
  clearSeen();
  const granted = attempt(function () {
    return server.applyAgentGrant(grantBody({
      hostId: EVIL,
      host: EVIL,
      hosts: [{ id: EVIL }]
    }));
  });
  const hold = state.holdCalls[0] || [];
  const grantedResult = granted.result;
  t.check(!granted.thrown && state.hostCalls.length === 1 &&
    state.hostCalls[0] === CLIENT &&
    state.hostCalls.indexOf(EVIL) < 0 &&
    state.hostCalls.indexOf(AGENT) < 0 &&
    hold.length === 3 && hold[0] === AGENT && hold[1] === STORED.id &&
    hold[2] === HOST && grantedResult &&
    grantedResult.applies === true &&
    grantedResult.refused === false &&
    grantedResult.code !== NO_HOST &&
    fourAbsent(grantedResult),
    '1. the one host is what the hold receives, and a workload ' +
      'grant grows no situation',
    detail({
      hosts: state.hostCalls, hold: hold, granted: granted
    }));
  clearSeen();
  const projected = attempt(function () {
    return server.projectTokenExchange(exchangeInput());
  });
  const call = state.evalCalls[0] || [];
  const input = call[0] || {};
  const projectedResult = projected.result;
  t.check(!projected.thrown && state.hostCalls.length === 1 &&
    state.hostCalls[0] === CLIENT && call.length === 2 &&
    call[1] === HOST && call[1] !== EVIL &&
    !hasClaim(input, 'hostId') && input.clientId === CLIENT &&
    input.agentId === AGENT && projectedResult &&
    projectedResult.skip === false &&
    projectedResult.refused === false &&
    fourMatch(projectedResult),
    '1. evaluate receives that host, and 6. the four claims are ' +
      'on the projection',
    detail({
      hosts: state.hostCalls, args: call.length, host: call[1],
      projected: projected
    }));
  t.check(hold[2] === HOST && call[1] === HOST &&
    !hasClaim(input, 'hostId'),
    '4. a hostId on the grant and the exchange is not the argument',
    detail({ hold: hold[2], evaluate: call[1] }));
  log.debug('Leaving oneHost().');
}

function noneHost(t, server) {
  log.debug('Entering noneHost().');
  state.throwOnLookup = false;
  state.answer = '';
  state.evalAnswer = {
    ok: false,
    applies: true,
    errors: [NAME_HOST],
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  };
  clearSeen();
  const granted = attempt(function () {
    return server.applyAgentGrant(grantBody({ hostId: EVIL }));
  });
  const hold = state.holdCalls[0] || [];
  const grantedResult = granted.result;
  t.check(!granted.thrown && state.hostCalls.length === 1 &&
    state.hostCalls[0] === CLIENT && hold.length === 3 &&
    hold[0] === AGENT && hold[2] === '' &&
    grantedResult && grantedResult.applies === true &&
    grantedResult.refused === true &&
    grantedResult.code === NO_HOST &&
    grantedResult.sentence === NAME_HOST &&
    fourAbsent(grantedResult),
    '2. no bound host is still asked, and the missing host is ' +
      'not a success',
    detail({
      hosts: state.hostCalls, hold: hold, granted: granted
    }));
  clearSeen();
  const projected = attempt(function () {
    return server.projectTokenExchange(exchangeInput());
  });
  const call = state.evalCalls[0] || [];
  const input = call[0] || {};
  const projectedResult = projected.result;
  t.check(!projected.thrown && state.hostCalls.length === 1 &&
    state.hostCalls[0] === CLIENT && call.length === 1 &&
    call[1] === undefined && !hasClaim(input, 'hostId') &&
    projectedResult && projectedResult.refused === true &&
    projectedResult.skip === false &&
    fourAbsent(projectedResult),
    '2. two or none is evaluate with one argument, and a refusal ' +
      'does not keep the situation',
    detail({
      hosts: state.hostCalls, args: call.length, projected: projected
    }));
  log.debug('Leaving noneHost().');
}

function noParty(t, server) {
  log.debug('Entering noParty().');
  state.throwOnLookup = true;
  state.answer = HOST;
  state.evalAnswer = {
    ok: true,
    applies: false,
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  };
  clearSeen();
  const granted = attempt(function () {
    return server.applyAgentGrant({
      kind: 'wag',
      clientId: CLIENT,
      parties: [PERSON, 'ada', CLIENT],
      delegators: [PERSON],
      scope: 'read',
      audiences: [PAY],
      hostId: EVIL
    });
  });
  const projected = attempt(function () {
    return server.projectTokenExchange({
      clientId: CLIENT,
      subject: { sub: PERSON, username: 'ada', hostId: EVIL },
      scope: 'read',
      audiences: [PAY],
      hostId: EVIL
    });
  });
  const call = state.evalCalls[0] || [];
  const input = call[0] || {};
  const grantedResult = granted.result;
  const projectedResult = projected.result;
  t.check(!granted.thrown && !projected.thrown &&
    state.hostCalls.length === 0 && state.holdCalls.length === 0 &&
    detail(grantedResult) === '{"applies":false}' &&
    detail(projectedResult) === '{"skip":true}' &&
    call.length === 1 && call[1] === undefined &&
    !hasClaim(input, 'hostId') && !input.agentId &&
    fourAbsent(grantedResult) && fourAbsent(projectedResult),
    '3. no agent party does not ask for a host, and the result ' +
      'stays applies false or skip',
    detail({
      hosts: state.hostCalls.length, holds: state.holdCalls.length,
      granted: granted, projected: projected, args: call.length
    }));
  log.debug('Leaving noParty().');
}

function explicitHost(t, server) {
  log.debug('Entering explicitHost().');
  state.throwOnLookup = true;
  state.answer = HOST;
  clearSeen();
  const named = attempt(function () {
    return server.applyAgentGrant(grantBody({ hostId: EVIL }),
      EXPLICIT);
  });
  const namedHold = state.holdCalls[0] || [];
  const namedResult = named.result;
  t.check(!named.thrown && state.hostCalls.length === 0 &&
    namedHold.length === 3 && namedHold[2] === EXPLICIT &&
    namedResult && namedResult.applies === true &&
    namedResult.refused === false,
    '5. an explicit host is used, and hostForClient is not called',
    detail({
      hosts: state.hostCalls, hold: namedHold, named: named
    }));
  clearSeen();
  const blank = attempt(function () {
    return server.applyAgentGrant(grantBody({ hostId: EVIL }), '');
  });
  const blankHold = state.holdCalls[0] || [];
  const blankResult = blank.result;
  t.check(!blank.thrown && state.hostCalls.length === 0 &&
    blankHold.length === 3 && blankHold[2] === '' &&
    blankResult && blankResult.applies === true &&
    blankResult.refused === true &&
    blankResult.code === NO_HOST &&
    blankResult.sentence === NAME_HOST,
    '5. an explicit empty host is used, and it is not a success',
    detail({
      hosts: state.hostCalls, hold: blankHold, blank: blank
    }));
  log.debug('Leaving explicitHost().');
}

function situationOf(t, server) {
  log.debug('Entering situationOf().');
  state.throwOnLookup = false;
  state.answer = HOST;
  state.evalAnswer = {
    ok: true,
    applies: false,
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  };
  clearSeen();
  const skipped = attempt(function () {
    return server.projectTokenExchange(exchangeInput());
  });
  const skippedResult = skipped.result;
  t.check(!skipped.thrown && skippedResult &&
    skippedResult.skip === true && fourAbsent(skippedResult) &&
    detail(skippedResult) === '{"skip":true}',
    '6. a skip does not include the four claims',
    detail(skipped));
  state.evalAnswer = {
    ok: true,
    applies: true,
    scopes: ['read'],
    audiences: [PAY],
    situation: '',
    subject: '',
    actor: { id: ACTOR },
    relationshipId: ''
  };
  clearSeen();
  const blanks = attempt(function () {
    return server.projectTokenExchange(exchangeInput());
  });
  const blanksResult = blanks.result;
  t.check(!blanks.thrown && blanksResult &&
    blanksResult.skip === false && blanksResult.refused === false &&
    fourAbsent(blanksResult) &&
    blanksResult.scope === 'read',
    '6. a blank or an object is not copied onto the projection',
    detail(blanks));
  log.debug('Leaving situationOf().');
}

function payloadOf(t, server) {
  log.debug('Entering payloadOf().');
  const plain = attempt(function () {
    return server.accessTokenUnsigned(ISSUER, tokenOpts());
  });
  const plainPlan = plain.result;
  const plainPayload = plainPlan && plainPlan.payload;
  const carried = attempt(function () {
    return server.accessTokenUnsigned(ISSUER, tokenOpts({
      situation: SITUATION,
      subject: SUBJECT,
      actor: ACTOR,
      relationshipId: REL
    }));
  });
  const carriedPlan = carried.result;
  const carriedPayload = carriedPlan && carriedPlan.payload;
  const blanks = attempt(function () {
    return server.accessTokenUnsigned(ISSUER, tokenOpts({
      grant: 'authorization_code',
      user: { sub: PERSON, username: 'ada' },
      sub: PERSON,
      situation: '',
      subject: '',
      actor: { sub: ACTOR },
      relationshipId: ''
    }));
  });
  const blankPlan = blanks.result;
  const blankPayload = blankPlan && blankPlan.payload;
  const carriedSub = carriedPayload && carriedPayload.sub;
  const carriedSubject = carriedPayload && carriedPayload.subject;
  t.check(!plain.thrown && !carried.thrown && !blanks.thrown &&
    fourAbsent(plainPayload) && fourMatch(carriedPayload) &&
    carriedSub === 'urn:sts:client:' + CLIENT &&
    carriedSubject === SUBJECT &&
    carriedSub !== carriedSubject &&
    fourAbsent(blankPayload),
    '7. the payload copies the four only when opts carries them',
    detail({
      plain: plain.thrown, carried: carried.thrown,
      blanks: blanks.thrown,
      plainPayload: plainPayload,
      carriedActor: carriedPayload && carriedPayload.actor,
      blankActor: blankPayload && blankPayload.actor
    }));
  const intro = attempt(function () {
    return {
      plain: server.introspectionAnswer(plainPayload || {}),
      full: server.introspectionAnswer(carriedPayload || {}),
      blank: server.introspectionAnswer({
        typ: 'Bearer',
        client_id: CLIENT,
        sub: 'urn:sts:client:' + CLIENT,
        situation: '',
        subject: '',
        actor: { sub: ACTOR },
        relationshipId: ''
      })
    };
  });
  const introResult = intro.result || {};
  const introFull = introResult.full;
  const introSub = introFull && introFull.sub;
  const introSubject = introFull && introFull.subject;
  t.check(!intro.thrown && plainPayload && carriedPayload &&
    introFull && fourAbsent(introResult.plain) &&
    fourMatch(introFull) && introSub === carriedSub &&
    introSubject === SUBJECT && fourAbsent(introResult.blank),
    '7. introspection copies the four only when the token has them',
    detail({ thrown: intro.thrown, intro: introResult }));
  log.debug('Leaving payloadOf().');
}

function faultClosed(t, server) {
  log.debug('Entering faultClosed().');
  state.throwOnLookup = true;
  state.answer = HOST;
  clearSeen();
  const granted = attempt(function () {
    return server.applyAgentGrant(grantBody());
  });
  const projected = attempt(function () {
    return server.projectTokenExchange(exchangeInput());
  });
  t.check(!granted.thrown && granted.result.applies === true &&
    granted.result.refused === true &&
    projected.thrown === 'hostForClient' && projected.result === null &&
    state.hostCalls.length === 2 && state.holdCalls.length === 0 &&
    state.evalCalls.length === 0,
    'a lookup throw while an agent is named does not issue',
    detail({
      granted: granted.thrown, projected: projected.thrown,
      hosts: state.hostCalls.length
    }));
  log.debug('Leaving faultClosed().');
}

function register(t) {
  log.debug('Entering register().');
  ldap.createUser('oauth-host-ada', { invent: false, attributes: {
    cn: 'Agent Owner', sn: 'Owner' } });
  const made = agents.act('create', { owner: 'oauth-host-ada',
    sponsor: 'oauth-host-ada', purpose: 'oauth-host-ada agent' }, 'the-admin');
  const id = made && made.agent ? made.agent.id : '';
  const on = agents.act('activate', { id: id }, 'the-admin');
  AGENT = 'cn=' + id + ',ou=agents,' + BASE;
  t.check(on && on.ok === true && agents.lifecycleOf(AGENT) === 'active',
    'fixture: the agent is registered and active', JSON.stringify(on));
  const granted = delegations.grant({ delegator: PERSON, delegate: AGENT,
    sponsor: PERSON,
    operations: ['read'], scopes: ['read'], heldScopes: ['read'],
    audiences: [PAY], expiresAt: '2099-01-01T00:00:00Z' });
  STORED = granted.relationship;
  t.check(granted.ok === true, 'fixture: the delegation is stored',
    JSON.stringify(granted));
  log.debug('Leaving register().');
}

function run(t) {
  log.debug('Entering run().');
  register(t);
  const previousHost = hosts.hostForClient;
  const previousEvaluate = exchange.evaluate;
  const previousIssue = workload.issue;
  const server = serverOf();
  const previousHold = renewal.hold;
  try {
    install(previousHold);
    oneHost(t, server);
    noneHost(t, server);
    noParty(t, server);
    explicitHost(t, server);
    situationOf(t, server);
    payloadOf(t, server);
    faultClosed(t, server);
  } finally {
    hosts.hostForClient = previousHost;
    exchange.evaluate = previousEvaluate;
    workload.issue = previousIssue;
    renewal.hold = previousHold;
  }
  t.check(hosts.hostForClient === previousHost &&
    exchange.evaluate === previousEvaluate &&
    workload.issue === previousIssue &&
    renewal.hold === previousHold,
    '8. hostForClient, evaluate, issue and the hold are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_oauth_host',
  describe: 'OAuth grants pass the host bound to the authenticated ' +
    'client, and an exchange keeps the situation on the token (#3028)',
  run: run
};
