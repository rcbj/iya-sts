// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_names_host.js
//
// ===========================================================================
// AN AGENT NAMES ITS HOST, AND THE HOST'S APPLICATION STANDS IN FOR IT
// (#3695, a round of #3597), in process.
//
// The real registers (`tools/agent_authz_world.js`) in a throwaway realm that
// pins its public base URL and its issuer, so its SPIFFE authority's
// JWT-SVIDs are addressed to it.
//
//  1. INHERIT, ONE AGENT. An agent that names a host and has no OAuth client
//     of its own: its view says the host and no credential; the host's
//     client is that agent (`agentForOauthClient()`, `holderOfClient()`,
//     `recordsClient()`, `actorIsAgent()`), its client is the host's
//     (`clientOf()`), its evidence carries the host's client, `agentOf()`
//     with no proof is it `alone` on the host, and `AgentQuestion.hostsOf()`
//     places it there. The host's client's tokens were revoked when the
//     client became the agent's.
//  2. INHERIT, SEVERAL. A second agent naming the host: the client is
//     nobody's (`ok: false`), no proof is STS-AGENT-1039, and an SVID each
//     tells them apart.
//  3. SUSPENDED. An inheriting agent suspended: its client is refused at
//     every door a client authenticates at (STS-AGENT-0302), no proof is
//     1041; resumed, it acts again; with the host taken off it, the client
//     is an ordinary one again.
//  4. THE OVERRIDE. An agent naming the host with a client of its own, of
//     another application no host names: that client is it, on the host it
//     names (`hostForClient()`, `agentOf()` `own-client`); the host's client
//     is still the inheriting agent's alone. Its own client revoked, it does
//     not fall back to the host's application: 1061 with its own client,
//     and the host's client is still the other agent's.
//  5. A STORED AGENT WITH ONLY A BINDING, as before #3695: no `host`, on its
//     host by its client, `alone`, and no `host:` slot.
//  6. REFUSALS. A host that is not there, and one of another realm, are
//     STS-AGENT-1060 on create and on update, and the agent is unchanged.
//     An agent's owner names a host whose application they do not own: the
//     binding rule refuses it.
//  7. CONCURRENT WRITES. Two agents named on one host in one turn are both
//     counted; the merge keeps a host one node added beside one another
//     removed (`directory_merge.js`).
//  8. EVERY DOOR. An inheriting agent with a delegation is issued at the
//     token exchange, the identity assertion and workload grants, a GNAP
//     derivation, a WS-Trust request and a renewal, and is the agent of the
//     AuthZEN subject `urn:sts:client:` and its host's client; suspended,
//     the token endpoint's client check, GNAP, WS-Trust and the renewal
//     refuse it.
//  9. RE-POINTING. A host with an inheriting agent pointed at another
//     application: by the host's owner, who does not own that application,
//     it is refused as binding it would be, and the host is unchanged; by
//     an administrator it is done, the agent's client is the new one, and
//     what the new client was issued as an ordinary one is revoked.
//
// The revert passes are in this file's row of `tests/CLAUDE.md`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const world = require('./tools/agent_authz_world');
const proofs = require('../common/agent_proof');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_names_host',
  level: process.env.LOG_LEVEL || 'info' });

const ADMIN = 'the-admin';
const CALLER = { administrator: true, name: ADMIN };
const PUBLIC_BASE = 'https://names-host.example';
const ISSUER = 'https://issuer.names-host.example/as';
const SCOPE = 'host.read';
const AUDIENCE = 'https://api.example/names-host';
const FUTURE = '2099-01-01T00:00:00Z';

function stamp() {
  log.debug('Entering stamp().');
  log.debug('Leaving stamp().');
  return nodeCrypto.randomBytes(3).toString('hex');
}

function setRealm(k, key, value) {
  log.debug('Entering setRealm(). ' + key);
  const id = k.realms.currentId();
  world.must(k.realms.setOverride(id, key, value), 'realm setting ' + key);
  log.debug('Leaving setRealm().');
}

// An application of one client id, for every grant a door asks of it, and a
// host that names it.
function hostOf(k, owner, name) {
  log.debug('Entering hostOf(). ' + name);
  application(k, name);
  const id = world.must(k.hosts.create(CALLER, { displayName: name,
    owners: [owner.dn], application: name }), 'host ' + name).host.id;
  log.debug('Leaving hostOf().');
  return id;
}

function application(k, name) {
  log.debug('Entering application(). ' + name);
  world.must(k.applications.createApplication({ identifier: name,
    protocols: ['oauth2', 'wstrust'], name: name, fields: {
      oauthClientId: [name], oauthAllowedScope: [SCOPE],
      wstrustJwtScope: [SCOPE], wstrustAppliesTo: [AUDIENCE] } }),
  'application ' + name);
  log.debug('Leaving application().');
}

// An active agent that names these hosts and has no client of its own.
function namer(k, owner, hosts) {
  log.debug('Entering namer().');
  const made = world.must(k.agents.act('create', { owner: owner.name,
    sponsor: owner.name, purpose: 'names its host', host: hosts }, ADMIN),
  'agent');
  world.must(k.agents.act('activate', { id: made.agent.id }, ADMIN),
    'activate');
  log.debug('Leaving namer().');
  return { id: made.agent.id, urn: 'urn:uuid:' + made.agent.id,
           made: made };
}

function viewOf(k, agent) {
  log.debug('Entering viewOf().');
  log.debug('Leaving viewOf().');
  return k.agents.viewOf(k.agents.one(agent.id));
}

function refusedWith(t, got, code, what) {
  log.debug('Entering refusedWith(). ' + code);
  t.check(!!got && got.ok === false && errorCodes.codeOf(got) === code,
    what + ' (' + code + ')', JSON.stringify(got));
  log.debug('Leaving refusedWith().');
}

async function mint(w, spiffeId) {
  log.debug('Entering mint().');
  const made = await w.ca.mintJwtSvid(spiffeId, [w.token],
    { realm: w.k.realms.currentId() });
  log.debug('Leaving mint().');
  return made.token;
}

function bindSpiffe(w, agent, name) {
  log.debug('Entering bindSpiffe(). ' + name);
  const id = 'spiffe://' + w.ca.trustDomain(w.k.realms.currentId()) +
    '/agent/' + name + '-' + stamp();
  world.must(w.k.agents.act('issueCredential', { id: agent.id,
    kind: 'spiffe', ref: id }, ADMIN), 'spiffe credential');
  log.debug('Leaving bindSpiffe().');
  return id;
}

// 1.
async function inheritOne(t, w) {
  log.debug('Entering inheritOne().');
  const k = w.k;
  const host = hostOf(k, w.owner, 'anh-one-' + stamp());
  const client = k.hosts.clientIdsOf(k.hosts.get(host).host)[0];
  const revoked = [];
  const revocation = require('../oauth-oidc/authorization_revocation');
  const was = revocation.clientBound;
  revocation.clientBound = function (names, id) {
    revoked.push({ names: names, id: id });
    return was.call(this, names, id);
  };
  let agent;
  try {
    agent = namer(k, w.owner, [host]);
  } finally {
    revocation.clientBound = was;
  }
  const view = viewOf(k, agent);
  t.check(Array.isArray(view.host) && view.host.length === 1 &&
    view.host[0] === host && view.credentials.length === 0,
  '1. the agent names its host and holds no credential of its own',
  JSON.stringify({ host: view.host, credentials: view.credentials }));
  t.check(revoked.length === 1 && revoked[0].id === agent.id &&
    revoked[0].names.indexOf(client) >= 0,
  '1. the host\'s client stopped being an ordinary one: its tokens were ' +
    'revoked as for a binding', JSON.stringify(revoked));
  const owner = k.agents.agentForOauthClient(client);
  t.check(owner.ok === true && owner.agentId === agent.urn,
    '1. the host\'s client is the agent', JSON.stringify(owner));
  t.check(k.agents.oauthClientBlock(client) === null &&
    k.agents.holderOfClient(client) === agent.id &&
    k.agents.recordsClient(client) === true,
  '1. and it may authenticate, and is held and recorded as the agent\'s');
  t.check(k.agents.actorIsAgent({ name: 'someone', kind: 'person', sub: '',
    clientId: client, realm: k.realms.currentId() }) === true,
  '1. a caller of the host\'s client is an agent, and administers nothing');
  t.equal(k.agents.clientOf(agent.id), client,
    '1. the agent\'s client is the host\'s');
  const evidence = k.agents.evidenceOf(k.agents.one(agent.id));
  t.check(!!evidence && evidence.credentials.some(function (one) {
    return one.kind === 'oauth-client' && one.ref === client &&
      one.status === 'active' && one.host === host;
  }), '1. its evidence carries the host\'s client',
  JSON.stringify(evidence && evidence.credentials));
  const alone = await proofs.agentOf(null, client);
  t.check(alone.ok === true && alone.agent === agent.urn &&
    alone.host === host && alone.via === 'alone' &&
    alone.credential === 'host:' + host,
  '1. with no proof it is the host\'s one agent, alone',
  JSON.stringify(alone));
  t.equal(k.hosts.hostForClient(client), host,
    '1. the host is found by its application, as before');
  const { AgentQuestion } = require('../common/agent_question');
  const question = new AgentQuestion(AgentQuestion.defaultDeps());
  const places = question.hostsOf(agent.id) || [];
  t.check(places.indexOf(host) >= 0, '1. the question places it on the host',
    JSON.stringify(places));
  t.check(k.agents.namingHost(host).length === 1,
    '1. it is filed under the host');
  log.debug('Leaving inheritOne().');
  return { host: host, client: client, agent: agent };
}

// 2.
async function inheritSeveral(t, w, one) {
  log.debug('Entering inheritSeveral().');
  const k = w.k;
  const second = namer(k, w.owner, [one.host]);
  const owner = k.agents.agentForOauthClient(one.client);
  t.check(owner.ok === false, '2. with two agents on the host, its client ' +
    'is neither of them', JSON.stringify(owner));
  refusedWith(t, await proofs.agentOf(null, one.client), 'STS-AGENT-1039',
    '2. and no proof is refused');
  const sa = bindSpiffe(w, one.agent, 'first');
  const sb = bindSpiffe(w, second, 'second');
  const a = await proofs.agentOf({ kind: 'jwt-svid',
    svid: await mint(w, sa) }, one.client);
  const b = await proofs.agentOf({ kind: 'jwt-svid',
    svid: await mint(w, sb) }, one.client);
  t.check(a.ok === true && a.agent === one.agent.urn && a.host === one.host &&
    b.ok === true && b.agent === second.urn && b.host === one.host,
  '2. an SVID each tells them apart, each on the host',
  JSON.stringify([a, b]));
  t.check(k.agents.namingHost(one.host).length === 2,
    '2. both are filed under the host');
  world.must(k.agents.act('update', { id: second.id, host: [] }, ADMIN),
    'take the host off the second');
  const back = await proofs.agentOf(null, one.client);
  t.check(back.ok === true && back.agent === one.agent.urn,
    '2. with the second taken off, the first is alone again',
    JSON.stringify(back));
  log.debug('Leaving inheritSeveral().');
}

// 3.
async function suspended(t, w) {
  log.debug('Entering suspended().');
  const k = w.k;
  const host = hostOf(k, w.owner, 'anh-susp-' + stamp());
  const client = k.hosts.clientIdsOf(k.hosts.get(host).host)[0];
  const agent = namer(k, w.owner, [host]);
  world.must(k.agents.act('suspend', { id: agent.id }, ADMIN), 'suspend');
  refusedWith(t, k.agents.oauthClientBlock(client), 'STS-AGENT-0302',
    '3. a suspended inheriting agent\'s client may not authenticate');
  refusedWith(t, await proofs.agentOf(null, client), 'STS-AGENT-1041',
    '3. and with no proof it may not act');
  world.must(k.agents.act('resume', { id: agent.id }, ADMIN), 'resume');
  t.check(k.agents.oauthClientBlock(client) === null,
    '3. resumed, its client authenticates again');
  world.must(k.agents.act('update', { id: agent.id, host: [] }, ADMIN),
    'take the host off');
  const none = k.agents.agentForOauthClient(client);
  t.check(none.ok === true && none.agentId === '' &&
    k.agents.oauthClientBlock(client) === null,
  '3. with the host taken off the agent, the client is an ordinary one',
  JSON.stringify(none));
  log.debug('Leaving suspended().');
}

// 4.
async function override(t, w) {
  log.debug('Entering override().');
  const k = w.k;
  const host = hostOf(k, w.owner, 'anh-ovr-' + stamp());
  const client = k.hosts.clientIdsOf(k.hosts.get(host).host)[0];
  const heir = namer(k, w.owner, [host]);
  const own = 'anh-own-' + stamp();
  application(k, own);
  const agent = namer(k, w.owner, [host]);
  world.must(k.agents.act('issueCredential', { id: agent.id,
    kind: 'oauth-client', ref: own }, ADMIN), 'own client');
  const mine = k.agents.agentForOauthClient(own);
  t.check(mine.ok === true && mine.agentId === agent.urn,
    '4. the agent\'s own client, of an application no host names, is it',
    JSON.stringify(mine));
  t.equal(k.hosts.hostForClient(own), host,
    '4. and its host is found by the host it names');
  const theirs = k.agents.agentForOauthClient(client);
  t.check(theirs.ok === true && theirs.agentId === heir.urn,
    '4. the host\'s client is still the inheriting agent\'s alone',
    JSON.stringify(theirs));
  const proved = await proofs.agentOf(null, own);
  t.check(proved.ok === true && proved.agent === agent.urn &&
    proved.host === host && proved.via === 'own-client',
  '4. with no proof its own client is it, on its host',
  JSON.stringify(proved));
  const alone = await proofs.agentOf(null, client);
  t.check(alone.ok === true && alone.agent === heir.urn,
    '4. and the host\'s client is the inheriting agent, alone',
    JSON.stringify(alone));
  const credential = viewOf(k, agent).credentials.filter(function (one) {
    return one.kind === 'oauth-client';
  })[0];
  world.must(k.agents.act('revokeCredential', { id: agent.id,
    credential: credential.id }, ADMIN), 'revoke own client');
  t.check(k.agents.inheritedOf(k.agents.one(agent.id)).length === 0 &&
    k.agents.clientOf(agent.id) !== client,
  '4. revoked, its own client is still its own: it does not inherit');
  refusedWith(t, await proofs.agentOf(null, own), 'STS-AGENT-1061',
    '4. and its own client may not act');
  const still = k.agents.agentForOauthClient(client);
  t.check(still.ok === true && still.agentId === heir.urn,
    '4. and the host\'s client is still the other agent\'s',
    JSON.stringify(still));
  log.debug('Leaving override().');
}

// 5.
async function stored(t, w) {
  log.debug('Entering stored().');
  const k = w.k;
  const legacy = world.agent(k, w.owner);
  const view = viewOf(k, legacy);
  t.check(Array.isArray(view.host) && view.host.length === 0,
    '5. an agent with only a binding names no host', JSON.stringify(view.host));
  const alone = await proofs.agentOf(null, legacy.client);
  t.check(alone.ok === true && alone.agent === legacy.urn &&
    alone.host === legacy.host && alone.via === 'alone',
  '5. it is alone on its host by its client, as before',
  JSON.stringify(alone));
  t.equal(k.hosts.hostForClient(legacy.client), legacy.host,
    '5. and its host is its client\'s');
  t.check(k.agents.namingHost(legacy.host).length === 0 &&
    k.agents.inheritedOf(k.agents.one(legacy.id)).length === 0,
  '5. it is filed under no host and inherits nothing');
  log.debug('Leaving stored().');
}

// 6.
async function refusals(t, w) {
  log.debug('Entering refusals().');
  const k = w.k;
  refusedWith(t, k.agents.act('create', { owner: w.owner.name,
    sponsor: w.owner.name, host: ['no-such-host-' + stamp()] }, ADMIN),
  'STS-AGENT-1060', '6. a create naming a host that is not there');
  refusedWith(t, k.agents.act('create', { owner: w.owner.name,
    sponsor: w.owner.name, host: [w.elsewhere] }, ADMIN),
  'STS-AGENT-1060', '6. a create naming a host of another realm');
  const host = hostOf(k, w.owner, 'anh-ref-' + stamp());
  const agent = namer(k, w.owner, [host]);
  refusedWith(t, k.agents.act('update', { id: agent.id,
    host: [host, w.elsewhere] }, ADMIN), 'STS-AGENT-1060',
  '6. an update adding a host of another realm');
  const view = viewOf(k, agent);
  t.check(view.host.length === 1 && view.host[0] === host,
    '6. and the agent is unchanged', JSON.stringify(view.host));
  refusedWith(t, k.agents.act('update', { id: agent.id, host: 'x'.repeat(200)
  }, ADMIN), 'STS-AGENT-0007', '6. a host id too long is rejected');

  const steward = world.person(k, 'anh-steward-' + stamp());
  const mine = world.must(k.agents.act('create', { owner: steward.name,
    sponsor: steward.name, purpose: 'owned' }, ADMIN), 'owned agent');
  const other = hostOf(k, w.owner, 'anh-not-theirs-' + stamp());
  const refused = k.agents.act('update', { id: mine.agent.id,
    host: [other] }, { name: steward.dn, kind: 'person', sub: steward.sub,
    steward: true, realm: k.realms.currentId() });
  t.check(!!refused && refused.ok === false &&
    viewOf(k, { id: mine.agent.id }).host.length === 0,
  '6. an owner may not name a host whose application they do not own',
  JSON.stringify(refused));
  log.debug('Leaving refusals().');
}

// 7.
async function concurrent(t, w) {
  log.debug('Entering concurrent().');
  const k = w.k;
  const host = hostOf(k, w.owner, 'anh-conc-' + stamp());
  const both = await Promise.all([0, 1].map(function () {
    return Promise.resolve().then(function () {
      return namer(k, w.owner, [host]);
    });
  }));
  t.check(both.length === 2 && k.agents.namingHost(host).length === 2,
    '7. two agents named on one host at once are both on it');
  const merge = require('../persistence/directory_merge');
  t.check(merge.MULTI.indexOf('stsagenthost') >= 0,
    '7. the hosts are merged by value');
  const merged = merge.mergeValues(['h1'], ['h1', 'h2'], []);
  t.check(JSON.stringify(merged) === JSON.stringify(['h2']),
    '7. one node adding a host and another removing one keeps both acts',
    JSON.stringify(merged));
  log.debug('Leaving concurrent().');
}

// 8. One way to a token, as `{ ok, code }`.
function doorsOf(w, client, agent, relationshipId) {
  log.debug('Entering doorsOf().');
  const renewal = require('../oauth-oidc/agent_renewal');
  const WsModel = require('../ws-trust/ws_model');
  const name = w.owner.name;
  const assertion = function (kind) {
    const out = w.server.applyAgentGrant({ kind: kind, clientId: client,
      parties: [name], person: name, scope: [SCOPE],
      audiences: [AUDIENCE], holderJkt: 'jkt-' + stamp() });
    return { ok: out.applies === true && out.refused === false,
             code: out.code };
  };
  const out = {
    'the token exchange': function () {
      const got = w.server.projectTokenExchange({
        grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
        clientId: client, scope: SCOPE,
        subject: { sub: w.owner.dn, username: name, sid: 'sid-' + stamp() },
        audiences: [AUDIENCE] });
      return { ok: got.refused === false && got.scope === SCOPE,
               code: got.code };
    },
    'the identity assertion grant': function () {
      return assertion('id-jag');
    },
    'the workload grant': function () {
      return assertion('wag');
    },
    'a GNAP derivation': function () {
      const got = w.gnap.projectDerived(
        { id: client + '-gnap', client: { instanceId: client } },
        { identifier: 'anh-rs-' + stamp() },
        { sub: w.owner.dn, username: name },
        [{ access: [{ actions: [SCOPE], locations: [AUDIENCE] }] }],
        { sessionId: 'sid-' + stamp() });
      return { ok: got.ok === true && got.applies === true, code: got.code };
    },
    'a WS-Trust request': function () {
      const got = w.wst.projectDelegation({ subject: w.owner.dn,
        delegation: { element: 'ActAs', requester: client,
          tokenId: client + '-wst' } }, AUDIENCE,
      WsModel.term('wst.tokenType', 'jwt'));
      return { ok: got.ok === true && got.applies === true,
               code: got.errorCode };
    },
    'a renewal': function () {
      const got = renewal.refusal({ agentId: agent.urn,
        relationshipId: relationshipId }, [client]);
      return { ok: got === null, code: got && got.code };
    }
  };
  log.debug('Leaving doorsOf().');
  return out;
}

function attempt(fn) {
  log.debug('Entering attempt().');
  let out;
  try {
    out = fn();
  } catch (e) {
    log.debug('Caught in attempt(): ' + ((e && e.message) || e));
    out = { ok: null, code: 'threw: ' + ((e && e.message) || e) };
  }
  log.debug('Leaving attempt().');
  return out;
}

async function everyDoor(t, w) {
  log.debug('Entering everyDoor().');
  const k = w.k;
  const host = hostOf(k, w.owner, 'anh-door-' + stamp());
  const client = k.hosts.clientIdsOf(k.hosts.get(host).host)[0];
  const agent = namer(k, w.owner, [host]);
  const row = world.must(k.delegations.grant({ delegator: w.owner.dn,
    delegate: agent.urn, sponsor: w.owner.dn, operations: ['read'],
    scopes: [SCOPE], heldScopes: [SCOPE], audiences: [AUDIENCE],
    expiresAt: FUTURE }), 'delegation');
  const id = row.relationship.id;
  k.sessions.open({ agentId: agent.urn, delegationId: id,
    audience: AUDIENCE });
  const doors = doorsOf(w, client, agent, id);
  Object.keys(doors).forEach(function (name) {
    const got = attempt(doors[name]);
    t.check(got.ok === true, '8. ' + name + ' issues to the inheriting agent',
      JSON.stringify(got));
  });
  t.check(w.server.agentClientRefusal(client) === null,
    '8. the token endpoint authenticates its host\'s client');
  const answer = world.ask(k, { type: 'agent',
    id: 'urn:sts:client:' + client }, { operation: 'read',
    resource: AUDIENCE });
  t.check(!!answer && !!answer.facts &&
    String(answer.facts.agentId || '') === agent.urn,
  '8. AuthZEN\'s agent subject by the host\'s client is the agent',
  JSON.stringify(answer && answer.facts && answer.facts.agentId));
  world.must(k.agents.act('suspend', { id: agent.id }, ADMIN), 'suspend');
  world.must(k.delegations.resume(id), 'relationship live again');
  const clients = {
    'the token endpoint\'s client check': function () {
      return w.server.agentClientRefusal(client);
    },
    'a GNAP grant': function () {
      return w.gnap.agentRefusal({ client: { instanceId: client } },
        k.applications.get(client));
    },
    'a WS-Trust request': function () {
      const got = w.wst.agentItself([client], AUDIENCE, '', null);
      return got && { code: got.errorCode };
    },
    'a renewal': function () {
      return require('../oauth-oidc/agent_renewal').refusal(
        { relationshipId: id }, [client]);
    }
  };
  Object.keys(clients).forEach(function (name) {
    const got = attempt(clients[name]) || {};
    t.check((got.code || got.errorCode) === 'STS-AGENT-0302',
      '8. ' + name + ' refuses a suspended inheriting agent',
      JSON.stringify(got));
  });
  log.debug('Leaving everyDoor().');
}

// 9.
async function repointed(t, w) {
  log.debug('Entering repointed().');
  const k = w.k;
  const keeper = world.person(k, 'anh-keeper-' + stamp());
  const host = hostOf(k, keeper, 'anh-from-' + stamp());
  const agent = namer(k, w.owner, [host]);
  const target = 'anh-to-' + stamp();
  application(k, target);
  const asKeeper = { name: keeper.dn, kind: 'person', sub: keeper.sub,
                     steward: true, realm: k.realms.currentId() };
  const refused = k.hosts.update(asKeeper, host, { application: target });
  t.check(!!refused && refused.ok === false &&
    k.hosts.get(host).host.application !== target,
  '9. the host\'s owner may not point it at an application its agent ' +
    'would then act as', JSON.stringify(refused));
  const revoked = [];
  const revocation = require('../oauth-oidc/authorization_revocation');
  const was = revocation.clientBound;
  revocation.clientBound = function (names, id) {
    revoked.push({ names: names, id: id });
    return was.call(this, names, id);
  };
  let moved;
  try {
    moved = k.hosts.update(CALLER, host, { application: target });
  } finally {
    revocation.clientBound = was;
  }
  t.check(!!moved && moved.ok === true && k.agents.clientOf(agent.id) ===
    target, '9. an administrator re-points it, and the agent\'s client ' +
    'is the new one', JSON.stringify(moved));
  t.check(revoked.length === 1 && revoked[0].names.indexOf(target) >= 0 &&
    revoked[0].id === agent.id,
  '9. and what the new client was issued as an ordinary one is revoked',
  JSON.stringify(revoked));
  log.debug('Leaving repointed().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  const ca = require('../spiffe/spiffe_ca');
  const oauth2 = require('../oauth-oidc/oauth2');
  const { GnapGrants } = require('../gnap/gnap_grants');
  const wstrust = require('../ws-trust/wstrust');
  const otherRealm = 'anhz' + stamp();
  const far = world.must(k.realms.create({ id: otherRealm, name: otherRealm,
    domain: otherRealm + '.example', description: 'Created by a test' }),
  'other realm');
  let elsewhere = '';
  try {
    elsewhere = await k.realms.run(far.realm,
      function () {
        const owner = world.person(k, 'anh-far-' + stamp());
        return hostOf(k, owner, 'anh-far-' + stamp());
      });
    await world.inRealm(k, 'anh', async function (realm) {
      await ca.ready(realm.id);
      setRealm(k, 'global.publicBaseUrl', PUBLIC_BASE);
      setRealm(k, 'oauth2.issuer', ISSUER);
      world.must(require('../common/config').setOverride(
        'agents.operationClasses', 'read=read,' + SCOPE + '=read'),
      'classes');
      const owner = world.person(k, 'anh-owner-' + stamp());
      const w = { k: k, ca: ca, owner: owner, elsewhere: elsewhere,
        token: PUBLIC_BASE + k.realms.currentPrefix() + '/oauth2/token',
        server: new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps()),
        gnap: new GnapGrants(GnapGrants.defaultDeps()),
        wst: new wstrust.WsTrust(wstrust.WsTrust.defaultDeps()) };
      const one = await inheritOne(t, w);
      await inheritSeveral(t, w, one);
      await suspended(t, w);
      await override(t, w);
      await stored(t, w);
      await refusals(t, w);
      await concurrent(t, w);
      await everyDoor(t, w);
      await repointed(t, w);
    });
  } finally {
    k.realms.remove(otherRealm);
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_names_host',
  describe: 'an agent names its agent host, and with no OAuth client of its ' +
            'own the host\'s application stands in for it; one with a ' +
            'client of its own keeps it, and an agent stored with only a ' +
            'binding is placed as before (#3695)',
  run: run
};
