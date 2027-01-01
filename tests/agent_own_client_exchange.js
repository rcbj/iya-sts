// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_own_client_exchange.js
//
// ===========================================================================
// AN AGENT'S OWN OAUTH CLIENT STILL NEEDS A LIVE RELATIONSHIP (#3028).
//
// projectTokenExchange, the agent register, grant, live, evaluate
// and the host store are the real modules. Nothing here replaces
// evaluate, live, directHop, agentForOauthClient or hostForClient.
//
// With no actor token, the one agent that stores the authenticated
// client is the actor. A person subject and no relationship is a
// refusal, and that refusal is the missing relationship, reached
// before any hold. STS-AGENT-0215 would mean the relationship was
// skipped and only the hold ran. A client id nobody stores is still
// today's exchange. Two agents storing one client are a refusal, not
// a choice. An actor token does not change who authenticated: one that
// names a person, another client or another agent is refused, and only
// the agent's own is accepted. A skip on the first case would mean the
// client was ignored. A client nobody stores, presenting a token whose act
// chain names the agent, is refused: the chain is not the grant, unless the
// agent's application names that client as a gateway in front of it, which
// then stands in for the agent on the agent's own delegation.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const applications = require('../common/applications');
const agents = require('../common/agents');
const delegations = require('../common/agent_delegations');
const hosts = require('../common/agent_hosts');
const credentials = require('../common/credentials');
const oauth2 = require('../oauth-oidc/oauth2');

const log = require('bunyan').createLogger({
  name: 'agent_own_client_exchange',
  level: process.env.LOG_LEVEL || 'info'
});

const CLIENT = 'own-client-3028';
const CLIENT_B = 'own-client-3028-b';
const CLIENT_NONE = 'own-client-3028-none';
const CLIENT_GW = 'own-client-3028-gateway';
const CLIENT_GW2 = 'own-client-3028-gateway-two';
const CLIENT_ALIAS = 'own-client-3028-alias';
const CLIENT_TWIN = 'own-client-3028-twin';
const HOST_NAME = 'host-own-client-3028';
const HOST_NAME_B = 'host-own-client-3028-b';
const AUDIENCE = 'https://api.example/own-3028';
const SCOPE = 'own.read';
const ELSEWHERE = 'https://api.example/not-delegated-3028';
const EXTRA = 'own.extra';
const SID = 'sid-own-client-3028';
const FUTURE = '2099-01-01T00:00:00Z';
const GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const CODE = 'STS-AGENT-0105';
const BAD_ACT = 'STS-AGENT-0110';
const HOLD = 'STS-AGENT-0215';
const NAME_REL = 'Name the relationship.';
const OUTSIDE = 'The exchange is outside the delegation.';
const ACTOR = 'own-client-3028-admin';

function detail(value) {
  log.debug('Entering detail().');
  const text = JSON.stringify(value);
  log.debug('Leaving detail().');
  return text;
}

function attempt(fn) {
  log.debug('Entering attempt().');
  let thrown = '';
  let result = null;
  try {
    result = fn();
  } catch (e) {
    // One case that throws is that case's failure. The later cases
    // still run, and the message is the detail.
    log.debug('Caught in attempt(): ' + ((e && e.message) || e));
    thrown = (e && e.message) || String(e);
  }
  log.debug('Leaving attempt().');
  return { thrown: thrown, result: result };
}

function serverOf() {
  log.debug('Entering serverOf().');
  const server = new oauth2.OAuth2Server(
    oauth2.OAuth2Server.defaultDeps());
  log.debug('Leaving serverOf().');
  return server;
}

function personOf(name) {
  log.debug('Entering personOf().');
  const made = ldap.createUser(name, {
    invent: false,
    attributes: {
      givenName: 'Own',
      sn: 'Client',
      mail: name + '@example.test',
      cn: 'Own Client'
    }
  });
  log.debug('Leaving personOf().');
  return made;
}

function agentOf(owner, sponsor, purpose) {
  log.debug('Entering agentOf().');
  const made = agents.act('create', {
    owner: owner,
    sponsor: sponsor,
    purpose: purpose,
    displayName: purpose
  }, ACTOR);
  log.debug('Leaving agentOf().');
  return made;
}

function activate(id) {
  log.debug('Entering activate().');
  const made = agents.act('activate', { id: id }, ACTOR);
  log.debug('Leaving activate().');
  return made;
}

function issueClient(id, clientId) {
  log.debug('Entering issueClient().');
  const made = agents.act('issueCredential', {
    id: id,
    kind: 'oauth-client',
    ref: clientId
  }, ACTOR);
  log.debug('Leaving issueClient().');
  return made;
}

function activeClient(agent, clientId) {
  log.debug('Entering activeClient().');
  const rows = (agent && agent.credentials) || [];
  let found = false;
  rows.forEach(function (row) {
    if (row && row.kind === 'oauth-client' &&
        row.ref === clientId && row.status === 'active') {
      found = true;
    }
  });
  log.debug('Leaving activeClient().');
  return found;
}

function grantTo(personDn, urn, sponsorDn) {
  log.debug('Entering grantTo().');
  const made = delegations.grant({
    delegator: personDn,
    delegate: urn,
    sponsor: sponsorDn,
    operations: ['read'],
    scopes: [SCOPE],
    heldScopes: [SCOPE],
    audiences: [AUDIENCE],
    expiresAt: FUTURE,
    approval: 'none'
  });
  log.debug('Leaving grantTo().');
  return made;
}

function hostFor(clientId, ownerDn, displayName) {
  log.debug('Entering hostFor().');
  const made = hosts.create({
    administrator: true,
    name: ACTOR,
    realm: 'example'
  }, {
    displayName: displayName,
    owners: [ownerDn],
    clientId: clientId
  });
  log.debug('Leaving hostFor().');
  return made;
}

function credentialText(attributes) {
  log.debug('Entering credentialText().');
  let text = '';
  Object.keys(attributes || {}).forEach(function (name) {
    if (name.toLowerCase() === 'stsagentcredential') {
      const values = attributes[name];
      if (Array.isArray(values) && values.length) {
        text = String(values[0] || '');
      }
    }
  });
  log.debug('Leaving credentialText().');
  return text;
}

function copyCredential(fromId, toId) {
  log.debug('Entering copyCredential().');
  const source = credentials.agentStore('readAgentEntry', [fromId]);
  const target = credentials.agentStore('readAgentEntry', [toId]);
  const sourceAttrs = (source && source.attributes) || {};
  const targetAttrs = (target && target.attributes) || {};
  const text = credentialText(sourceAttrs);
  const next = {};
  Object.keys(targetAttrs).forEach(function (name) {
    const values = targetAttrs[name];
    if (Array.isArray(values)) {
      next[name] = values.slice();
    }
  });
  let wrote = false;
  if (text) {
    next.stsagentcredential = [text];
    wrote = !!credentials.agentStore('writeAgentEntry', [toId, next]);
  }
  log.debug('Leaving copyCredential().');
  return wrote;
}

function exchangeOf(spec) {
  log.debug('Entering exchangeOf().');
  const subject = { sub: spec.personDn,
    username: /^uid=([^,]+)/.exec(spec.personDn)[1] };
  if (spec.sid) {
    subject.sid = spec.sid;
  }
  const body = {
    grant: GRANT,
    clientId: spec.clientId,
    subject: subject,
    scope: SCOPE + ' ' + EXTRA,
    audiences: spec.audiences || [AUDIENCE]
  };
  if (Object.prototype.hasOwnProperty.call(spec, 'actorClaims')) {
    body.actorClaims = spec.actorClaims;
  }
  if (spec.act) {
    body.act = spec.act;
  }
  if (spec.issued) {
    // A token this realm issued to the agent's client, on a delegation.
    // `foreign` is the same claims in a token another realm issued.
    Object.assign(subject, spec.issued);
    body.ownSubject = spec.foreign !== true;
  }
  log.debug('Leaving exchangeOf().');
  return body;
}

function project(server, spec) {
  log.debug('Entering project().');
  const watched = attempt(function () {
    return server.projectTokenExchange(exchangeOf(spec));
  });
  log.debug('Leaving project().');
  return watched;
}

function prepare(t) {
  log.debug('Entering prepare().');
  const stamp = String(process.pid) + 'x' +
    nodeCrypto.randomBytes(3).toString('hex');
  const ada = 'own3028a' + stamp;
  const bob = 'own3028b' + stamp;
  const madeAda = personOf(ada);
  const madeBob = personOf(bob);
  const personDn = madeAda && madeAda.dn ? madeAda.dn : '';
  const sponsorDn = madeBob && madeBob.dn ? madeBob.dn : '';
  // The application registers its client id, which is what finds the
  // agent's host (#3521).
  const app = applications.createApplication({ identifier: CLIENT,
    fields: { oauthClientId: [CLIENT] } });
  const made = agentOf(ada, bob, 'own-client-3028 primary');
  const agentId = made && made.agent ? made.agent.id : '';
  const turned = agentId ? activate(agentId) : null;
  const issued = agentId ? issueClient(agentId, CLIENT) : null;
  const urn = agentId ? 'urn:uuid:' + agentId : '';
  t.check(madeAda && madeAda.ok === true &&
    personDn.indexOf('ou=users') > 0 &&
    madeBob && madeBob.ok === true &&
    sponsorDn.indexOf('ou=users') > 0 &&
    app && app.ok === true &&
    made && made.ok === true && !!agentId &&
    turned && turned.ok === true &&
    issued && issued.ok === true &&
    activeClient(issued.agent, CLIENT) &&
    urn.indexOf(CLIENT) < 0,
    'the person, the sponsor, the client and the one agent exist',
    detail({
      ada: madeAda, bob: madeBob, app: app, made: made,
      turned: turned, issued: issued
    }));
  log.debug('Leaving prepare().');
  return {
    server: serverOf(),
    personDn: personDn,
    sponsorDn: sponsorDn,
    sponsorName: bob,
    agentId: agentId,
    urn: urn
  };
}

function missingRelationship(t, ctx) {
  log.debug('Entering missingRelationship().');
  const watched = project(ctx.server, {
    clientId: CLIENT,
    personDn: ctx.personDn
  });
  const result = watched.result;
  t.check(!watched.thrown && result &&
    result.refused === true && result.skip !== true &&
    result.code === CODE && result.code !== HOLD &&
    result.sentence === NAME_REL &&
    result.sentence !== OUTSIDE,
    '1. the agent\'s own client, with no relationship, is refused ' +
      'before the hold',
    detail(watched));
  log.debug('Leaving missingRelationship().');
}

function liveOverlap(t, ctx) {
  log.debug('Entering liveOverlap().');
  const made = grantTo(ctx.personDn, ctx.urn, ctx.sponsorDn);
  const hop = delegations.live(ctx.personDn, ctx.urn);
  const bound = hostFor(CLIENT, ctx.personDn, HOST_NAME);
  const hostId = bound && bound.host ? bound.host.id : '';
  const found = hosts.hostForClient(CLIENT);
  t.check(made && made.ok === true && hop && hop.ok === true &&
    bound && bound.ok === true &&
    typeof found === 'string' && found === hostId && !!found,
    'the relationship is live and exactly one host stores the client',
    detail({ made: made, hop: hop, bound: bound, found: found }));
  const watched = project(ctx.server, {
    clientId: CLIENT,
    personDn: ctx.personDn,
    sid: SID
  });
  const result = watched.result;
  const scope = result && result.scope;
  t.check(!watched.thrown && result &&
    result.skip === false && result.refused === false &&
    result.code !== HOLD && scope === SCOPE &&
    String(scope).indexOf(EXTRA) < 0 &&
    ctx.personDn.indexOf('uid=' + result.subject + ',') === 0 &&
    result.subject !== ctx.urn &&
    result.subject !== CLIENT &&
    result.agentId !== CLIENT &&
    result.actor !== CLIENT &&
    result.situation === 'agent-for-person',
    '2. a live grant issues the overlap, and the subject stays ' +
      'the person',
    detail(watched));
  log.debug('Leaving liveOverlap().');
}

function unboundClient(t, ctx) {
  log.debug('Entering unboundClient().');
  const owner = agents.agentForOauthClient(CLIENT_NONE);
  const watched = project(ctx.server, {
    clientId: CLIENT_NONE,
    personDn: ctx.personDn,
    actorClaims: null
  });
  const result = watched.result;
  const keys = result ? Object.keys(result) : [];
  t.check(owner && owner.ok === true && owner.agentId === '' &&
    !watched.thrown && result && result.skip === true &&
    result.refused !== true && keys.length === 1 &&
    keys[0] === 'skip',
    '3. a client id no agent stores is today\'s exchange',
    detail({ owner: owner, watched: watched }));
  log.debug('Leaving unboundClient().');
}

// A CLIENT THAT IS NO AGENT, PRESENTING A TOKEN WHOSE `act` NAMES ONE, IS
// STILL THE PROJECTION'S QUESTION (2026-12-28). The chain is a record, not
// the grant: a skip here re-issued the agent's token to any registered
// client with no delegation, hold or lifecycle read.
function chainFromAnotherClient(t, ctx) {
  log.debug('Entering chainFromAnotherClient().');
  const watched = project(ctx.server, {
    clientId: CLIENT_NONE,
    personDn: ctx.personDn,
    actorClaims: null,
    act: { sub: ctx.urn }
  });
  const result = watched.result;
  t.check(!!ctx.urn && !watched.thrown && result &&
    result.refused === true && result.skip !== true &&
    result.code === BAD_ACT,
    '9. a client that is no agent, with an act chain naming the agent, ' +
      'is refused: the chain is not the grant', detail(watched));
  log.debug('Leaving chainFromAnotherClient().');
}

// A write the register refuses since #3586, where it names a name another
// application answers to: made as a registration from before that rule,
// with the lookup the refusal asks stubbed for the moment.
function writtenBefore3586(applications, write) {
  log.debug('Entering writtenBefore3586().');
  const real = { name: applications.everyForName,
                 client: applications.everyForClientId };
  applications.everyForName = function () {
    return [];
  };
  applications.everyForClientId = function () {
    return [];
  };
  try {
    const out = write();
    log.debug('Leaving writtenBefore3586().');
    return out;
  } finally {
    applications.everyForName = real.name;
    applications.everyForClientId = real.client;
  }
}

// A GATEWAY IN FRONT OF THE AGENT IS AN APPLICATION (rcbj, 2026-12-28):
// presenting the agent's own token, it stands in for the agent only when the
// agent's application names it in `oauthDownstreamDelegationActor` and the
// token is
// addressed to it, and then gets the agent's delegation and nothing wider.
// A target the agent's application lists in `appAllowedToDelegateTo` is no
// gateway because of it. A token from another delegation, one not issued to
// the agent's client, and one another realm issued are refused.
function standsIn(t, ctx) {
  log.debug('Entering standsIn().');
  const hop = delegations.live(ctx.personDn, ctx.urn);
  const id = hop && hop.ok === true ? String(hop.relationship.id) : '';
  const issued = { client_id: CLIENT, relationshipId: id,
    act: { sub: ctx.urn }, aud: [AUDIENCE, CLIENT_GW] };
  const ask = function (extra) {
    return project(ctx.server, Object.assign({ clientId: CLIENT_GW,
      personDn: ctx.personDn, actorClaims: null, sid: SID,
      act: { sub: ctx.urn }, issued: issued }, extra || {}));
  };
  const refusedAsChain = function (watched) {
    return !watched.thrown && watched.result &&
      watched.result.refused === true && watched.result.code === BAD_ACT &&
      watched.result.standIn !== CLIENT_GW;
  };
  const gw = applications.createApplication({ identifier: CLIENT_GW });
  const before = ask();
  t.check(!!id && gw && gw.ok === true && refusedAsChain(before),
    '10. a gateway the agent\'s application does not name is refused ' +
      '(the chain is not the grant)', detail(before));
  const target = applications.updateApplication(CLIENT, { attribute:
    'appAllowedToDelegateTo', mode: 'add', value: CLIENT_GW,
    actor: ACTOR });
  const asTarget = ask();
  t.check(target && target.ok === true && refusedAsChain(asTarget),
    '10. a client the agent\'s application lists only as a target it may ' +
      'get a token for does not stand in for the agent',
    detail({ target: target, asTarget: asTarget }));
  applications.updateApplication(CLIENT, { attribute:
    'appAllowedToDelegateTo', mode: 'remove', value: CLIENT_GW,
    actor: ACTOR });
  // The agent's application and the gateway's are found by client_id. The
  // agent's lists its client_id from the start, which finds its host
  // (#3521).
  applications.updateApplication(CLIENT_GW, { attribute: 'oauthClientId',
    mode: 'add', value: CLIENT_GW, actor: ACTOR });
  const named = applications.updateApplication(CLIENT, { attribute:
    'oauthDownstreamDelegationActor', mode: 'add', value: CLIENT_GW,
    actor: ACTOR });
  const after = ask();
  const got = after.result || {};
  t.check(named && named.ok === true && !after.thrown &&
    got.skip === false && got.refused === false &&
    got.standIn === CLIENT_GW && got.scope === SCOPE &&
    String(got.scope).indexOf(EXTRA) < 0 &&
    got.relationshipId === id &&
    got.agentId === ctx.urn && got.actor === ctx.urn,
    '11. a gateway the agent\'s application names stands in for the agent ' +
      'on the person\'s delegation, and is issued no more than it',
    detail({ named: named, after: after }));
  const elsewhere = ask({ issued: Object.assign({}, issued,
    { aud: [AUDIENCE] }) });
  t.check(refusedAsChain(elsewhere),
    '11. a named gateway does not stand in on a token not addressed to it',
    detail(elsewhere));
  const foreign = ask({ foreign: true });
  t.check(refusedAsChain(foreign),
    '11. nor on a token another realm issued', detail(foreign));
  const otherRel = ask({ issued: Object.assign({}, issued,
    { relationshipId: '00000000-0000-4000-8000-000000000000' }) });
  t.check(!otherRel.thrown && otherRel.result &&
    otherRel.result.refused === true && otherRel.result.standIn !== CLIENT_GW,
    '12. a token from another delegation is not stood in on',
    detail(otherRel));
  const notAgents = ask({ issued: Object.assign({}, issued,
    { client_id: CLIENT_NONE }) });
  t.check(refusedAsChain(notAgents),
    '13. a token not issued to the agent\'s own client is refused',
    detail(notAgents));
  // THE DELEGATION'S LIMITS HOLD THROUGH THE GATEWAY (rcbj, 2026-12-28):
  // the gateway is no agent, and what it is issued is never wider than
  // the agent's delegation, nor issued while that delegation, or the
  // agent, is stopped.
  const wider = ask({ audiences: [AUDIENCE, ELSEWHERE] });
  const widerGot = wider.result || {};
  t.check(!wider.thrown && (widerGot.refused === true ||
      (JSON.stringify(widerGot.audiences || []) ===
        JSON.stringify([AUDIENCE]) &&
       String(widerGot.scope).indexOf(EXTRA) < 0)),
    '11. a stand-in that asks for an audience outside the delegation is ' +
      'not issued it', detail(wider));
  const paused = delegations.suspend(id);
  const whilePaused = ask();
  delegations.resume(id);
  t.check(paused && paused.ok === true && !whilePaused.thrown &&
    whilePaused.result && whilePaused.result.refused === true,
    '11. no stand-in while the agent\'s delegation is suspended',
    detail({ paused: paused, whilePaused: whilePaused }));
  const again = ask();
  const againGot = again.result || {};
  t.check(!again.thrown && againGot.refused === false &&
    againGot.scope === SCOPE && againGot.relationshipId === id,
    '11. after the delegation resumes, the stand-in is again issued ' +
      'exactly the delegation', detail(again));
  // Two gateways listed: neither presents a token addressed to the other.
  const gw2 = applications.createApplication({ identifier: CLIENT_GW2,
    fields: { oauthClientId: [CLIENT_GW2] } });
  const both = applications.updateApplication(CLIENT, { attribute:
    'oauthDownstreamDelegationActor', mode: 'add', value: CLIENT_GW2,
    actor: ACTOR });
  const crossed = ask({ clientId: CLIENT_GW2 });
  t.check(gw2 && gw2.ok === true && both && both.ok === true &&
    refusedAsChain(crossed),
    '11. of two gateways the agent\'s application names, one does not ' +
      'stand in on a token addressed to the other', detail(crossed));
  applications.updateApplication(CLIENT, { attribute:
    'oauthDownstreamDelegationActor', mode: 'remove', value: CLIENT_GW2,
    actor: ACTOR });
  // An entry merely NAMED like the agent's client_id decides nothing: the
  // agent's application is the one registration that LISTS the client_id.
  // Here the entry named CLIENT names the gateway but no longer lists the
  // client_id, and the registration that does names no gateway.
  const unlisted = applications.updateApplication(CLIENT, { attribute:
    'oauthClientId', mode: 'remove', value: CLIENT, actor: ACTOR });
  // An application whose client id is another's identifier is refused
  // since #3586; this one is from before.
  const alias = writtenBefore3586(applications, function () {
    return applications.createApplication({ identifier: CLIENT_ALIAS,
      fields: { oauthClientId: [CLIENT] } });
  });
  const aliased = ask();
  t.check(unlisted && unlisted.ok === true && alias && alias.ok === true &&
    refusedAsChain(aliased),
    '11. an entry named like the agent\'s client_id and carrying ' +
      'oauthDownstreamDelegationActor gives no stand-in',
    detail({ unlisted: unlisted, alias: alias, aliased: aliased }));
  applications.deleteApplication(CLIENT_ALIAS);
  applications.updateApplication(CLIENT, { attribute:
    'oauthClientId', mode: 'add', value: CLIENT, actor: ACTOR });
  // Two registrations listing the agent's client_id leave it nobody's.
  const twin = writtenBefore3586(applications, function () {
    return applications.createApplication({ identifier: CLIENT_TWIN,
      fields: { oauthClientId: [CLIENT],
        oauthDownstreamDelegationActor: [CLIENT_GW] } });
  });
  const twinned = ask();
  t.check(twin && twin.ok === true && refusedAsChain(twinned),
    '11. two applications listing the agent\'s client_id give no stand-in',
    detail({ twin: twin, twinned: twinned }));
  applications.deleteApplication(CLIENT_TWIN);
  applications.deleteApplication(CLIENT_ALIAS);
  applications.deleteApplication(CLIENT_GW2);
  applications.updateApplication(CLIENT, { attribute:
    'oauthDownstreamDelegationActor', mode: 'remove', value: CLIENT_GW,
    actor: ACTOR });
  log.debug('Leaving standsIn().');
}

// A FAULT WHILE AN EXCHANGE IS JUDGED (#3028): with no agent named, an
// exchange carrying an `act` chain is refused as the chain used as the
// grant, and one carrying none is left to the token endpoint as before.
function faultWithChain(t, ctx) {
  log.debug('Entering faultWithChain().');
  const judge = require('../oauth-oidc/agent_exchange');
  const real = judge.evaluate;
  judge.evaluate = function () {
    throw new Error('fixture: the store could not be read');
  };
  let withChain = null;
  let without = null;
  try {
    withChain = project(ctx.server, { clientId: CLIENT_NONE,
      personDn: ctx.personDn, actorClaims: null,
      act: { sub: ctx.urn } });
    without = project(ctx.server, { clientId: CLIENT_NONE,
      personDn: ctx.personDn, actorClaims: null });
  } finally {
    judge.evaluate = real;
  }
  t.check(!withChain.thrown && withChain.result &&
    withChain.result.refused === true && withChain.result.code === BAD_ACT,
    '14. a fault while judging an exchange that carries an act chain ' +
      'refuses it', detail(withChain));
  t.check(!without.thrown && without.result &&
    without.result.skip === true,
    '14. and one with no act chain is left to the token endpoint',
    detail(without));
  log.debug('Leaving faultWithChain().');
}

function twoAgents(t, ctx) {
  log.debug('Entering twoAgents().');
  const app = applications.createApplication({
    identifier: CLIENT_B,
    fields: { oauthClientId: [CLIENT_B] }
  });
  const left = agentOf(ctx.sponsorName, ctx.sponsorName,
    'own-client-3028 left');
  const right = agentOf(ctx.sponsorName, ctx.sponsorName,
    'own-client-3028 right');
  const leftId = left && left.agent ? left.agent.id : '';
  const rightId = right && right.agent ? right.agent.id : '';
  const leftOn = leftId ? activate(leftId) : null;
  const rightOn = rightId ? activate(rightId) : null;
  const issued = leftId ? issueClient(leftId, CLIENT_B) : null;
  const copied = (issued && issued.ok === true && rightId) ?
    copyCredential(leftId, rightId) : false;
  const owner = agents.agentForOauthClient(CLIENT_B);
  const urn = leftId ? 'urn:uuid:' + leftId : '';
  const made = (leftId && copied) ?
    grantTo(ctx.personDn, urn, ctx.sponsorDn) : null;
  const hop = made && made.ok === true ?
    delegations.live(ctx.personDn, urn) : null;
  const bound = hostFor(CLIENT_B, ctx.personDn, HOST_NAME_B);
  const hostId = bound && bound.host ? bound.host.id : '';
  const found = hosts.hostForClient(CLIENT_B);
  t.check(app && app.ok === true &&
    leftOn && leftOn.ok === true &&
    rightOn && rightOn.ok === true &&
    issued && issued.ok === true &&
    activeClient(issued.agent, CLIENT_B) &&
    copied === true && owner && owner.ok === false &&
    made && made.ok === true && hop && hop.ok === true &&
    bound && bound.ok === true && found === hostId && !!found,
    'two agents store the second client, and one live grant and ' +
      'one host would otherwise accept',
    detail({
      app: app, left: left, right: right, issued: issued,
      copied: copied, owner: owner, made: made, hop: hop,
      bound: bound, found: found
    }));
  const watched = project(ctx.server, {
    clientId: CLIENT_B,
    personDn: ctx.personDn,
    sid: SID
  });
  const result = watched.result;
  t.check(!watched.thrown && result &&
    result.refused === true && result.skip !== true &&
    result.code === CODE && result.code !== HOLD &&
    result.sentence === OUTSIDE &&
    result.sentence !== NAME_REL,
    '4. two agents storing the client are refused, not skipped',
    detail(watched));
  log.debug('Leaving twoAgents().');
}

function refusedOutside(watched) {
  log.debug('Entering refusedOutside().');
  const result = watched.result;
  const refused = !watched.thrown && !!result &&
    result.refused === true && result.skip !== true &&
    result.code === CODE && result.sentence === OUTSIDE;
  log.debug('Leaving refusedOutside().');
  return refused;
}

function actorToken(t, ctx) {
  log.debug('Entering actorToken().');
  const other = agentOf(ctx.sponsorName, ctx.sponsorName,
    'own-client-3028 other');
  const otherId = other && other.agent ? other.agent.id : '';
  const shown = function (actorClaims) {
    return project(ctx.server, {
      clientId: CLIENT,
      personDn: ctx.personDn,
      sid: SID,
      actorClaims: actorClaims
    });
  };
  // The relationship from step 2 is live, so only the actor token can
  // be what refuses these.
  const person = shown({ sub: ctx.sponsorDn, username: ctx.sponsorName });
  t.check(refusedOutside(person),
    '5. an actor token that names a person does not make the ' +
      'agent\'s client an ordinary one', detail(person));
  const client = shown({ sub: CLIENT_NONE });
  t.check(refusedOutside(client),
    '6. nor does one that names another client', detail(client));
  const second = shown({ sub: 'urn:uuid:' + otherId });
  t.check(!!otherId && refusedOutside(second),
    '7. an actor token that names another agent is refused',
    detail(second));
  [
    ['its agent id', ctx.urn],
    ['its own client id', CLIENT],
    ['its own client subject', 'urn:sts:client:' + CLIENT]
  ].forEach(function (row) {
    const own = shown({ sub: row[1] });
    const result = own.result;
    t.check(!own.thrown && result && result.skip === false &&
      result.refused === false && result.scope === SCOPE &&
      result.situation === 'agent-for-person',
      '8. the agent\'s own actor token, naming ' + row[0] +
        ', issues the overlap', detail(own));
  });
  log.debug('Leaving actorToken().');
}

// A SUSPENDED AGENT HAS NO GATEWAY TO STAND IN FOR IT (rcbj, 2026-12-28).
// Last, because resuming an agent does not give its client credential
// back, and every row above needs that client.
function agentStopped(t, ctx) {
  log.debug('Entering agentStopped().');
  const hop = delegations.live(ctx.personDn, ctx.urn);
  const id = hop && hop.ok === true ? String(hop.relationship.id) : '';
  const named = applications.updateApplication(CLIENT, { attribute:
    'oauthDownstreamDelegationActor', mode: 'add', value: CLIENT_GW,
    actor: ACTOR });
  const ask = function () {
    return project(ctx.server, { clientId: CLIENT_GW,
      personDn: ctx.personDn, actorClaims: null, sid: SID,
      act: { sub: ctx.urn }, issued: { client_id: CLIENT,
        relationshipId: id, act: { sub: ctx.urn },
        aud: [AUDIENCE, CLIENT_GW] } });
  };
  const before = ask();
  const stopped = agents.act('suspend', { id: ctx.agentId }, ACTOR);
  const whileStopped = ask();
  t.check(!!id && named && named.ok === true && before.result &&
    before.result.refused === false && stopped && stopped.ok === true &&
    !whileStopped.thrown && whileStopped.result &&
    whileStopped.result.refused === true,
    '11. no stand-in while the agent itself is suspended',
    detail({ before: before, stopped: stopped,
      whileStopped: whileStopped }));
  applications.updateApplication(CLIENT, { attribute:
    'oauthDownstreamDelegationActor', mode: 'remove', value: CLIENT_GW,
    actor: ACTOR });
  log.debug('Leaving agentStopped().');
}

function run(t) {
  log.debug('Entering run().');
  const ctx = prepare(t);
  missingRelationship(t, ctx);
  liveOverlap(t, ctx);
  unboundClient(t, ctx);
  chainFromAnotherClient(t, ctx);
  standsIn(t, ctx);
  faultWithChain(t, ctx);
  twoAgents(t, ctx);
  actorToken(t, ctx);
  agentStopped(t, ctx);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_own_client_exchange',
  describe: 'An agent authenticating as its own OAuth client, with ' +
    'or without an actor token, still needs a live relationship (#3028)',
  run: require('./tools/operation_classes').during('read=read',
    run)
};
