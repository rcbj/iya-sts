// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_lifecycle_issuance.js
//
// ===========================================================================
// AN AGENT THAT IS NOT ACTIVE IS ISSUED NOTHING (#3028).
//
// The register, the relationships, the hosts, the holds and
// projectTokenExchange are the real modules. Nothing is replaced but the
// clock, and only to expire an agent: time has no act to cascade from, so
// that agent's relationship is still stored as active and the refusal can
// come from nowhere but the lifecycle read at issuance.
//
// 1. Active issues, and a restricted agent still acts.
// 2. Past its expiry, the same agent is refused while its row is active.
// 3. An expired agent ABOVE it on the chain refuses the child too.
// 4. A grant from or to an agent that is ended is refused, one to a pending
//    agent is not, and a relationship of a suspended agent is not resumed.
// 5. Every other way to a token asks the same: the workload grant, the
//    identity assertion, a GNAP derivation, a WS-Trust request and a
//    renewal. Each issues to the active agent and refuses it past its
//    expiry. Suspending the agent also suspends its client credential, so
//    each protocol's own question about the client that asked is what
//    refuses then; the relationship is put back to active first, so the
//    refusal is not the relationship's.
// 6. Nor does any of them issue on a relationship that has not begun.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read,life.read=read';

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const applications = require('../common/applications');
const agents = require('../common/agents');
const delegations = require('../common/agent_delegations');
const hosts = require('../common/agent_hosts');
const sessions = require('../common/agent_sessions');
const errorCodes = require('../common/error_codes');
const oauth2 = require('../oauth-oidc/oauth2');
const AgentRenewal = require('../oauth-oidc/agent_renewal');
const { GnapGrants } = require('../gnap/gnap_grants');
const wstrust = require('../ws-trust/wstrust');
const WsModel = require('../ws-trust/ws_model');
const delegationsApi = require('../mgmt-api/agent_delegations_api');

const log = require('bunyan').createLogger({
  name: 'agent_lifecycle_issuance',
  level: process.env.LOG_LEVEL || 'info'
});

const ACTOR = 'lifecycle-3028-admin';
const AUDIENCE = 'https://api.example/lifecycle-3028';
const SCOPE = 'life.read';
const CODE = 'STS-AGENT-0302';
const SUSPENDED = 'STS-AGENT-0161';
const HOUR = 3600 * 1000;
const FUTURE = '2099-01-01T00:00:00Z';
const STAMP = process.pid + 'x' + nodeCrypto.randomBytes(3).toString('hex');

function personOf(name) {
  log.debug('Entering personOf().');
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Life', sn: 'Cycle', cn: 'Life Cycle',
    mail: name + '@example.test'
  } });
  log.debug('Leaving personOf().');
  return made && made.dn ? made.dn : '';
}

function agentOf(owner, purpose, extra) {
  log.debug('Entering agentOf().');
  const made = agents.act('create', Object.assign({
    owner: owner, sponsor: owner, purpose: purpose, displayName: purpose
  }, extra || {}), ACTOR);
  const id = made && made.agent ? made.agent.id : '';
  log.debug('Leaving agentOf().');
  return { id: id, urn: 'urn:uuid:' + id };
}

function act(action, agent) {
  log.debug('Entering act().');
  const done = agents.act(action, { id: agent.id }, ACTOR);
  log.debug('Leaving act().');
  return !!done && done.ok === true;
}

function clientFor(agent, clientId, ownerDn) {
  log.debug('Entering clientFor().');
  // The application registers its client id, which is what finds its host
  // (#3521). One a case made already keeps what it registers.
  applications.createApplication({ identifier: clientId,
    protocols: ['oauth2'], fields: { oauthClientId: [clientId] } });
  const issued = agents.act('issueCredential', {
    id: agent.id, kind: 'oauth-client', ref: clientId }, ACTOR);
  const host = hosts.create({ administrator: true, name: ACTOR,
    realm: 'example' }, { displayName: 'host ' + clientId,
    owners: [ownerDn], clientId: clientId });
  log.debug('Leaving clientFor().');
  return !!issued && issued.ok === true && !!host && host.ok === true;
}

function grantBody(from, to, sponsor, extra) {
  log.debug('Entering grantBody().');
  const body = Object.assign({ delegator: from, delegate: to,
    sponsor: sponsor,
    operations: ['read'], scopes: [SCOPE], heldScopes: [SCOPE],
    audiences: [AUDIENCE], expiresAt: FUTURE }, extra || {});
  log.debug('Leaving grantBody().');
  return body;
}

function exchange(server, clientId, subject, username) {
  log.debug('Entering exchange().');
  let out = null;
  try {
    out = server.projectTokenExchange({
      grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
      clientId: clientId, scope: SCOPE,
      subject: { sub: subject, username: username, sid: 'sid-' + STAMP },
      audiences: [AUDIENCE] });
  } catch (e) {
    // A throw is neither a token nor the refusal asked for here.
    log.debug('Caught in exchange(): ' + ((e && e.message) || e));
    out = { threw: (e && e.message) || String(e) };
  }
  log.debug('Leaving exchange().');
  return out;
}

function issued(result) {
  log.debug('Entering issued().');
  const yes = !!result && result.skip === false &&
    result.refused === false && result.scope === SCOPE;
  log.debug('Leaving issued().');
  return yes;
}

function later(ms, fn) {
  log.debug('Entering later().');
  const now = Date.now;
  let out = null;
  Date.now = function () {
    return now() + ms;
  };
  try {
    out = fn();
  } finally {
    Date.now = now;
  }
  log.debug('Leaving later().');
  return out;
}

function issuance(t, ctx) {
  log.debug('Entering issuance().');
  const soon = new Date(Date.now() + HOUR).toISOString();
  const agent = agentOf(ctx.name, 'expires', { expiresAt: soon });
  const client = 'life-a-' + STAMP;
  const ready = act('activate', agent) && clientFor(agent, client, ctx.dn);
  const row = delegations.grant(grantBody(ctx.dn, agent.urn, ctx.dn));
  t.check(ready && row.ok === true, 'fixture: the agent, its client, its ' +
    'host and its relationship exist', JSON.stringify(row));
  const first = exchange(ctx.server, client, ctx.dn, ctx.name);
  t.check(issued(first), '1. an active agent is issued the overlap',
    JSON.stringify(first));
  const past = later(2 * HOUR, function () {
    return { result: exchange(ctx.server, client, ctx.dn, ctx.name),
             hop: delegations.live(ctx.dn, agent.urn) };
  });
  t.check(past.hop.ok === true && past.result.refused === true &&
    past.result.code === CODE,
    '2. past its expiry it is refused, though its relationship is live',
    JSON.stringify(past));
  t.check(act('restrict', agent), 'fixture: the agent is restricted');
  const restricted = exchange(ctx.server, client, ctx.dn, ctx.name);
  t.check(issued(restricted), '1. a restricted agent still acts',
    JSON.stringify(restricted));
  log.debug('Leaving issuance().');
}

function chain(t, ctx) {
  log.debug('Entering chain().');
  const soon = new Date(Date.now() + HOUR).toISOString();
  const parent = agentOf(ctx.name, 'parent', { expiresAt: soon });
  const child = agentOf(ctx.name, 'child');
  const client = 'life-b-' + STAMP;
  const ready = act('activate', parent) && act('activate', child) &&
    clientFor(child, client, ctx.dn);
  const root = delegations.grant(grantBody(ctx.dn, parent.urn, ctx.dn,
    { depth: 2, delegates: [child.urn] }));
  const hop = delegations.grant(grantBody(parent.urn, child.urn, ctx.dn,
    { depth: 1, parent: root.ok ? root.relationship.id : '' }));
  t.check(ready && root.ok === true && hop.ok === true,
    'fixture: the parent delegated to the child',
    JSON.stringify([root, hop]));
  const first = exchange(ctx.server, client, parent.urn);
  t.check(issued(first), '3. the child is issued while its parent is active',
    JSON.stringify(first));
  const renewable = AgentRenewal.refusal({ agentId: child.urn,
    relationshipId: hop.relationship.id }, [client]);
  const past = later(2 * HOUR, function () {
    return { child: agents.lifecycleOf(child.urn),
             parent: agents.lifecycleOf(parent.urn),
             result: exchange(ctx.server, client, parent.urn),
             renewal: AgentRenewal.refusal({ agentId: child.urn,
               relationshipId: hop.relationship.id }, [client]) };
  });
  t.check(renewable === null && (past.renewal || {}).code === CODE,
    '3. and the child\'s token is no longer renewed',
    JSON.stringify([renewable, past.renewal]));
  t.check(past.child === 'active' && past.parent === 'expired' &&
    past.result.refused === true && past.result.code === CODE,
    '3. an expired agent above it on the chain refuses the child',
    JSON.stringify(past));
  log.debug('Leaving chain().');
}

function writes(t, ctx) {
  log.debug('Entering writes().');
  const api = new delegationsApi.AgentDelegationsApi(
    delegationsApi.AgentDelegationsApi.defaultDeps());
  const pending = agentOf(ctx.name, 'pending');
  const ended = agentOf(ctx.name, 'ended');
  const missing = 'urn:uuid:' + nodeCrypto.randomUUID();
  t.check(act('activate', ended) && act('revoke', ended),
    'fixture: one agent is revoked');
  const early = api.perform('grant', grantBody(ctx.dn, pending.urn, ctx.dn));
  t.check(early.ok === true, '4. a pending agent may be given a delegation',
    JSON.stringify(early));
  [['revoked', ended.urn], ['unregistered', missing]].forEach(function (row) {
    const refused = api.perform('grant', grantBody(ctx.dn, row[1], ctx.dn));
    t.check(refused.ok === false && errorCodes.codeOf(refused) === CODE,
      '4. a grant to a ' + row[0] + ' agent is refused',
      JSON.stringify(refused));
  });
  t.check(act('activate', pending) && act('suspend', pending),
    'fixture: the agent and so its relationship are suspended');
  const id = early.ok ? early.relationship.id : '';
  const held = api.perform('resume', { id: id });
  t.check(held.ok === false && errorCodes.codeOf(held) === CODE,
    '4. a suspended agent\'s relationship is not resumed',
    JSON.stringify(held));
  t.check(act('resume', pending), 'fixture: the agent is resumed');
  const row = delegations.read(id);
  t.check(row.ok === true && row.relationship.status === 'suspended',
    '4. resuming the agent leaves the relationship suspended',
    JSON.stringify(row));
  const resumed = api.perform('resume', { id: id });
  t.check(resumed.ok === true && resumed.relationship.status === 'active',
    '4. and it is then resumed by its own act', JSON.stringify(resumed));
  log.debug('Leaving writes().');
}

// One way to a token, as `{ ok, code }`. A throw is a failure of the check.
function doorsOf(ctx, client, agent, relationshipId) {
  log.debug('Entering doorsOf().');
  const assertion = function (kind) {
    const out = ctx.server.applyAgentGrant({ kind: kind, clientId: client,
      parties: [ctx.name], person: ctx.name, scope: [SCOPE],
      audiences: [AUDIENCE], holderJkt: 'jkt-' + STAMP });
    return { ok: out.applies === true && out.refused === false,
             code: out.code };
  };
  const doors = {
    'the workload grant': function () {
      return assertion('wag');
    },
    'the identity assertion': function () {
      return assertion('id-jag');
    },
    'a GNAP derivation': function () {
      const out = ctx.gnap.projectDerived(
        { id: client + '-gnap', client: { instanceId: client } },
        { identifier: 'life-rs-' + STAMP },
        { sub: ctx.dn, username: ctx.name },
        [{ access: [{ actions: [SCOPE], locations: [AUDIENCE] }] }],
        { sessionId: 'sid-' + STAMP });
      return { ok: out.ok === true && out.applies === true, code: out.code };
    },
    'a WS-Trust request': function () {
      const out = ctx.wst.projectDelegation({ subject: ctx.dn,
        delegation: { element: 'ActAs', requester: client,
          tokenId: client + '-wst' } }, AUDIENCE,
      WsModel.term('wst.tokenType', 'jwt'));
      return { ok: out.ok === true && out.applies === true,
               code: out.errorCode };
    },
    'a renewal': function () {
      const out = AgentRenewal.refusal({ agentId: agent.urn,
        relationshipId: relationshipId }, [client]);
      return { ok: out === null, code: out && out.code };
    }
  };
  log.debug('Leaving doorsOf().');
  return doors;
}

function everyDoor(t, ctx) {
  log.debug('Entering everyDoor().');
  const soon = new Date(Date.now() + HOUR).toISOString();
  const agent = agentOf(ctx.name, 'doors', { expiresAt: soon });
  const client = 'life-d-' + STAMP;
  const app = applications.createApplication({ identifier: client,
    protocols: ['oauth2', 'wstrust'],
    fields: { oauthClientId: [client], oauthAllowedScope: [SCOPE],
      wstrustJwtScope: [SCOPE], wstrustAppliesTo: [AUDIENCE] } });
  const ready = act('activate', agent) && clientFor(agent, client, ctx.dn);
  const row = delegations.grant(grantBody(ctx.dn, agent.urn, ctx.dn));
  const id = row.ok ? row.relationship.id : '';
  t.check(app.ok === true && ready && !!id,
    'fixture: an agent with a client every grant can use',
    JSON.stringify([app, row]));
  sessions.open({ agentId: agent.urn, delegationId: id,
    audience: AUDIENCE });
  const doors = doorsOf(ctx, client, agent, id);
  const ask = function (when, wanted) {
    Object.keys(doors).forEach(function (name) {
      const got = attempt(doors[name]);
      t.check(wanted ? got.ok === false && got.code === wanted
        : got.ok === true, '5. ' + name + ', ' + when,
      JSON.stringify(got));
    });
  };
  ask('an active agent is issued it', '');
  later(2 * HOUR, function () {
    ask('an expired agent is refused', CODE);
    t.equal(ctx.server.agentClientRefusal(client).code, CODE,
      '5. an expired agent\'s client does not authenticate');
  });
  const held = act('suspend', agent);
  const creds = agents.list({ agent: agent.id }).agent.credentials;
  const cascaded = delegations.read(id).relationship.status;
  const back = delegations.resume(id);
  t.check(held && creds[0].status === 'suspended' &&
    cascaded === 'suspended' && back.ok === true &&
    delegations.live(ctx.dn, agent.urn).ok === true,
  'fixture: the agent is suspended and its relationship is live',
  JSON.stringify([creds, cascaded, back]));
  const clients = {
    'an OAuth grant': function () {
      return ctx.server.agentClientRefusal(client);
    },
    'a GNAP grant': function () {
      return ctx.gnap.agentRefusal({ client: { instanceId: client } }, app);
    },
    'a WS-Trust request': function () {
      const out = ctx.wst.agentItself([client], AUDIENCE, '', null);
      return out && { code: out.errorCode };
    },
    'a renewal': function () {
      return AgentRenewal.refusal({ relationshipId: id }, [client]);
    }
  };
  Object.keys(clients).forEach(function (name) {
    const got = attempt(clients[name]) || {};
    t.check((got.code || got.errorCode) === SUSPENDED,
      '5. ' + name + ' by a suspended agent\'s client is refused',
      JSON.stringify(got));
  });
  log.debug('Leaving everyDoor().');
}

// 6. A relationship that is stored active and has not begun.
function notBegun(t, ctx) {
  log.debug('Entering notBegun().');
  const agent = agentOf(ctx.name, 'early');
  const client = 'life-e-' + STAMP;
  applications.createApplication({ identifier: client,
    protocols: ['oauth2', 'wstrust'],
    fields: { oauthClientId: [client], oauthAllowedScope: [SCOPE],
      wstrustJwtScope: [SCOPE], wstrustAppliesTo: [AUDIENCE] } });
  const ready = act('activate', agent) && clientFor(agent, client, ctx.dn);
  const row = delegations.grant(grantBody(ctx.dn, agent.urn, ctx.dn,
    { notBefore: new Date(Date.now() + HOUR).toISOString() }));
  const id = row.ok ? row.relationship.id : '';
  sessions.open({ agentId: agent.urn, delegationId: id,
    audience: AUDIENCE });
  t.check(ready && !!id && row.relationship.status === 'active',
    'fixture: a relationship that begins in an hour', JSON.stringify(row));
  const doors = doorsOf(ctx, client, agent, id);
  Object.keys(doors).forEach(function (name) {
    const got = attempt(doors[name]);
    t.check(got.ok === false, '6. ' + name + ' on a relationship that has ' +
      'not begun is refused', JSON.stringify(got));
  });
  log.debug('Leaving notBegun().');
}

function attempt(fn) {
  log.debug('Entering attempt().');
  let out = null;
  try {
    out = fn();
  } catch (e) {
    log.debug('Caught in attempt(): ' + ((e && e.message) || e));
    out = { ok: null, code: 'threw: ' + ((e && e.message) || e) };
  }
  log.debug('Leaving attempt().');
  return out;
}

function run(t) {
  log.debug('Entering run().');
  const name = 'life3028' + STAMP;
  const ctx = { name: name, dn: personOf(name),
    server: new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps()),
    gnap: new GnapGrants(GnapGrants.defaultDeps()),
    wst: new wstrust.WsTrust(wstrust.WsTrust.defaultDeps()) };
  issuance(t, ctx);
  chain(t, ctx);
  writes(t, ctx);
  everyDoor(t, ctx);
  notBegun(t, ctx);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_lifecycle_issuance',
  describe: 'An agent that is expired, suspended or ended is issued ' +
    'nothing, and neither is one below it (#3028)',
  run: require('./tools/operation_classes').during('read=read,life.read=read',
    run)
};
