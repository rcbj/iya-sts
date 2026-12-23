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
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const applications = require('../common/applications');
const agents = require('../common/agents');
const delegations = require('../common/agent_delegations');
const hosts = require('../common/agent_hosts');
const errorCodes = require('../common/error_codes');
const oauth2 = require('../oauth-oidc/oauth2');
const delegationsApi = require('../mgmt-api/agent_delegations_api');

const log = require('bunyan').createLogger({
  name: 'agent_lifecycle_issuance',
  level: process.env.LOG_LEVEL || 'info'
});

const ACTOR = 'lifecycle-3028-admin';
const AUDIENCE = 'https://api.example/lifecycle-3028';
const SCOPE = 'life.read';
const CODE = 'STS-AGENT-0302';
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
  applications.createApplication({ identifier: clientId });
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
    sponsor: sponsor, scopes: [SCOPE], heldScopes: [SCOPE],
    audiences: [AUDIENCE], expiresAt: FUTURE }, extra || {});
  log.debug('Leaving grantBody().');
  return body;
}

function exchange(server, clientId, subject) {
  log.debug('Entering exchange().');
  let out = null;
  try {
    out = server.projectTokenExchange({
      grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
      clientId: clientId, scope: SCOPE,
      subject: { sub: subject, sid: 'sid-' + STAMP },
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
  const first = exchange(ctx.server, client, ctx.dn);
  t.check(issued(first), '1. an active agent is issued the overlap',
    JSON.stringify(first));
  const past = later(2 * HOUR, function () {
    return { result: exchange(ctx.server, client, ctx.dn),
             hop: delegations.live(ctx.dn, agent.urn) };
  });
  t.check(past.hop.ok === true && past.result.refused === true &&
    past.result.code === CODE,
    '2. past its expiry it is refused, though its relationship is live',
    JSON.stringify(past));
  t.check(act('restrict', agent), 'fixture: the agent is restricted');
  const restricted = exchange(ctx.server, client, ctx.dn);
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
  const past = later(2 * HOUR, function () {
    return { child: agents.lifecycleOf(child.urn),
             parent: agents.lifecycleOf(parent.urn),
             result: exchange(ctx.server, client, parent.urn) };
  });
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

function run(t) {
  log.debug('Entering run().');
  const name = 'life3028' + STAMP;
  const ctx = { name: name, dn: personOf(name),
    server: new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps()) };
  issuance(t, ctx);
  chain(t, ctx);
  writes(t, ctx);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_lifecycle_issuance',
  describe: 'An agent that is expired, suspended or ended is issued ' +
    'nothing, and neither is one below it (#3028)',
  run: run
};
