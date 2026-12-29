// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_host_lookup.js
//
// ===========================================================================
// AN AGENT THAT USES ONLY GNAP IS FOUND ON ITS HOST THROUGH ITS
// APPLICATION'S IDENTIFIER (#3586; rcbj, 2026-12-29: "an application object
// must be registered in the directory and it has a unique identifier").
//
// A GNAP client is an application with an identifier and a GNAP instance
// identifier and no OAuth client id. Its agent's credential names the
// application by its identifier. The real registers, in a realm of their
// own; the doors are the real methods each door calls.
//
// 1. The agent's host is found by the application's identifier and by its
//    instance identifier, for the credential, the agent and the host.
// 2. The host's own supervisors supervise the agent, and the realm's do not.
// 3. A hold at the host stops the agent at every door: GNAP's derivation,
//    a renewal, a token in use (introspection) and AuthZEN. Lifted, all
//    four are good again.
// 4. A second application naming the first one's identifier is refused;
//    one written before #3586 that does is both hosts: a hold at either
//    counts, and neither is the one host.
// 5. Under a hold, the instance identifier changed and then the application
//    deleted: the agent stays held, and where it ran was kept first.
// 6. Where it ran that cannot be written refuses the change, and the
//    application deleted refuses too.
// 7. An agent on an OAuth client is found and held as before.
// 8. A client id taken off an application whose identifier is the same name
//    has not left it: with where it ran unable to be written, the change
//    goes through, and the agent is still held at every door.
// ===========================================================================

const nodeCrypto = require('crypto');
const kit = require('./tools/agent_authz_world');
const { ownProcess } = require('./tools/own_process');

const log = require('bunyan').createLogger({
  name: 'agent_gnap_host_lookup', level: process.env.LOG_LEVEL || 'info' });

const ADMIN = { administrator: true, name: 'the-admin' };
const NOT_KEPT = 'STS-AGENT-1006';
// A hold in force at a host of the agent.
const HELD = 'STS-AGENT-0223';

function hex() {
  log.debug('Entering hex().');
  log.debug('Leaving hex().');
  return nodeCrypto.randomBytes(4).toString('hex');
}

function same(left, right) {
  log.debug('Entering same().');
  const out = JSON.stringify((left || []).slice().sort()) ===
    JSON.stringify((right || []).slice().sort());
  log.debug('Leaving same().');
  return out;
}

// A GNAP client that registers no OAuth client id, its agent and its host.
function gnapWorld(k, owner, extra) {
  log.debug('Entering gnapWorld().');
  const o = extra || {};
  const identifier = 'gnap-app-' + hex();
  const instance = 'gnap-inst-' + hex();
  kit.must(k.applications.createApplication({ identifier: identifier,
    kind: 'gnap-client', name: identifier, protocols: ['gnap'],
    fields: { gnapInstanceId: [instance] } }), 'the GNAP application');
  const id = kit.must(k.agents.act('create', { owner: owner.name,
    sponsor: owner.name, purpose: 'test' }, 'the-admin'), 'agent').agent.id;
  kit.must(k.agents.act('activate', { id: id }, 'the-admin'), 'activate');
  kit.must(k.agents.act('issueCredential', { id: id, kind: 'oauth-client',
    ref: identifier }, 'the-admin'), 'the credential');
  const host = kit.must(k.hosts.create(ADMIN, Object.assign({
    displayName: 'gnap host', owners: [owner.dn], application: identifier },
  o.supervisors ? { supervisors: o.supervisors } : {})), 'the host')
    .host.id;
  const urn = 'urn:uuid:' + id;
  const relationship = kit.grant(k, owner.dn, urn).id;
  const out = { owner: owner, identifier: identifier, instance: instance,
    agent: { id: id, urn: urn, host: host }, relationship: relationship,
    session: kit.session(k, urn, relationship) };
  log.debug('Leaving gnapWorld().');
  return out;
}

// The doors, each answering the code it refused with, or '' for a pass.
function doorsOf(k, w) {
  log.debug('Entering doorsOf().');
  const renewal = require('../oauth-oidc/agent_renewal');
  const gnap = require('../gnap/gnap_grants');
  const claims = { agentId: w.agent.urn, relationshipId: w.relationship,
                   sessionId: w.session };
  const out = {
    'GNAP': async function () {
      const got = new gnap.GnapGrants(gnap.GnapGrants.defaultDeps())
        .projectDerived({ client: { identifier: w.identifier,
          instanceId: w.instance } }, k.applications.get(w.identifier) ||
          { identifier: w.identifier, fields: {} },
        { sub: w.owner.name, username: w.owner.name,
          jti: 'jti-' + nodeCrypto.randomUUID() },
        [{ access: [{ type: 'api', actions: ['openid'],
                      locations: [kit.RESOURCE] }] }], {}, '');
      return got.ok ? '' : got.code;
    },
    'refresh': async function () {
      const got = renewal.refusal(Object.assign({ renews: {
        scopes: ['openid'], targets: [kit.RESOURCE] } }, claims),
      [w.identifier, w.instance]);
      return got ? got.code : '';
    },
    'use': async function () {
      return renewal.ended(Object.assign({ scope: 'openid',
        aud: kit.RESOURCE, sts_agent: w.agent.urn }, claims)) || '';
    },
    'AuthZEN': async function () {
      const got = kit.ask(k, w.agent.urn, { named: { session: w.session,
        delegation: w.relationship } });
      return !got ? 'none' : got.permit ? '' : String(got.code || 'denied');
    }
  };
  log.debug('Leaving doorsOf().');
  return out;
}

async function everyDoor(t, k, w, held, what) {
  log.debug('Entering everyDoor(). ' + what);
  const doors = doorsOf(k, w);
  for (const name of Object.keys(doors)) {
    const got = await doors[name]();
    t.check(held ? got === HELD : got === '', what + ': ' + name +
      (held ? ' refuses it as held' : ' passes'), got);
  }
  log.debug('Leaving everyDoor().');
}

async function place(k, w, hostId) {
  log.debug('Entering place().');
  const placed = kit.must(await k.holds.place({ userId: w.owner.dn,
    hostId: hostId, hosts: [{ id: hostId }], reason: 'gnap host lookup' },
  'the-admin'), 'a hold');
  log.debug('Leaving place().');
  return placed.hold.id;
}

async function lift(k, holdId, hostId) {
  log.debug('Entering lift().');
  kit.must(await k.holds.restore({ holdId: holdId, hosts: [{ id: hostId }] },
    'the-admin'), 'the hold lifted');
  log.debug('Leaving lift().');
}

function found(t, k) {
  log.debug('Entering found().');
  const question = require('../common/agent_question');
  const owner = kit.person(k, 'gh-owner-' + hex());
  const w = gnapWorld(k, owner);
  const app = k.applications.get(w.identifier);
  t.check(!!app && ![].concat((app.fields || {}).oauthClientId || []).length,
    '1. fixture: the application registers no OAuth client id',
    JSON.stringify(app && app.fields));
  t.check(same(k.hosts.hostsOfClient(w.identifier), [w.agent.host]),
    '1. the host is found by the application\'s identifier',
    JSON.stringify(k.hosts.hostsOfClient(w.identifier)));
  t.check(same(k.hosts.hostsOfClient(w.instance), [w.agent.host]),
    '1. and by its GNAP instance identifier',
    JSON.stringify(k.hosts.hostsOfClient(w.instance)));
  t.equal(k.hosts.hostForClient(w.identifier), w.agent.host,
    '1. it is the one host of the identifier');
  t.equal(k.hosts.hostForClient(w.instance), w.agent.host,
    '1. and of the instance identifier');
  t.check(same(question.hostsOf(w.agent.urn), [w.agent.host]),
    '1. the agent runs on it', JSON.stringify(question.hostsOf(w.agent.urn)));
  const places = question.placesOf(w.agent.id) || [];
  t.check(places.length === 1 && places[0].ref === w.identifier &&
    same(places[0].hosts.map((one) => one.id), [w.agent.host]),
  '1. its credential is placed on it', JSON.stringify(places));
  const view = kit.must(k.hosts.get(w.agent.host, false), 'the host').host;
  const names = k.hosts.namesOf(view);
  t.check(names.indexOf(w.identifier) >= 0 && names.indexOf(w.instance) >= 0,
    '1. and the host lists the names its agents use', JSON.stringify(names));
  t.check(k.hosts.hostsOfClient('gnap-nobody-' + hex()).length === 0,
    '1. a name no application answers to is on no host');
  log.debug('Leaving found().');
}

function supervised(t, k) {
  log.debug('Entering supervised().');
  const supervisors = require('../common/agent_supervisors');
  const ownership = require('../common/ownership');
  const owner = kit.person(k, 'gh-owner-' + hex());
  const watcher = kit.person(k, 'gh-watcher-' + hex());
  const w = gnapWorld(k, owner, { supervisors: [watcher.dn] });
  const own = { keys: [ownership.dnKey(watcher.dn)], realmSupervisor: false };
  const realm = { keys: [], realmSupervisor: true };
  t.check(supervisors.supervisesAgent(own, w.agent.urn) === true,
    '2. the host\'s own supervisor supervises its GNAP agent');
  t.check(supervisors.supervisesAgent(realm, w.agent.urn) === false,
    '2. and the realm\'s, whom the host replaces, does not');
  log.debug('Leaving supervised().');
}

async function held(t, k) {
  log.debug('Entering held().');
  const owner = kit.person(k, 'gh-owner-' + hex());
  const w = gnapWorld(k, owner);
  await everyDoor(t, k, w, false, '3. before a hold');
  const hold = await place(k, w, w.agent.host);
  await everyDoor(t, k, w, true, '3. a hold at the GNAP agent\'s host');
  await lift(k, hold, w.agent.host);
  await everyDoor(t, k, w, false, '3. the hold lifted');
  log.debug('Leaving held().');
}

async function shared(t, k) {
  log.debug('Entering shared().');
  const owner = kit.person(k, 'gh-owner-' + hex());
  const w = gnapWorld(k, owner);
  // A second application that lists the first one's identifier as its
  // instance identifier is refused since #3586 (agent_application_names.js
  // holds every door); one written before, which the registry did not see
  // for the moment, lists it on a host of its own.
  const other = 'gnap-other-' + hex();
  const make = function () {
    return k.applications.createApplication({ identifier: other,
      kind: 'gnap-client', name: other, protocols: ['gnap'],
      fields: { gnapInstanceId: [w.identifier] } });
  };
  const refused = make();
  t.check(!!refused && refused.ok === false &&
    k.errorCodes.codeOf(refused) === 'STS-AGENT-1030',
  '4. a second application naming the first one\'s identifier is refused',
  JSON.stringify(refused));
  const real = { name: k.applications.everyForName,
                 client: k.applications.everyForClientId };
  k.applications.everyForName = function () {
    return [];
  };
  k.applications.everyForClientId = function () {
    return [];
  };
  try {
    kit.must(make(), 'the other application, written before #3586');
  } finally {
    k.applications.everyForName = real.name;
    k.applications.everyForClientId = real.client;
  }
  const second = kit.must(k.hosts.create(ADMIN, { displayName: 'other host',
    owners: [owner.dn], application: other }), 'the other host').host.id;
  t.check(same(k.hosts.hostsOfClient(w.identifier), [w.agent.host, second]),
    '4. a name two applications answer to is on both hosts',
    JSON.stringify(k.hosts.hostsOfClient(w.identifier)));
  t.equal(k.hosts.hostForClient(w.identifier), '',
    '4. and on neither as the one host');
  const hold = await place(k, w, second);
  const doors = doorsOf(k, w);
  for (const name of ['refresh', 'use']) {
    t.equal(await doors[name](), HELD, '4. a hold at the other host stops ' +
      'it: ' + name);
  }
  // The decision asks for the one host first, and two are none.
  const said = await doors.AuthZEN();
  t.check(!!said && said !== 'none', '4. and the AuthZEN decision is a ' +
    'denial', said);
  await lift(k, hold, second);
  log.debug('Leaving shared().');
}

async function moved(t, k) {
  log.debug('Entering moved().');
  const bound = require('../common/agent_bound_hosts');
  const owner = kit.person(k, 'gh-owner-' + hex());
  const w = gnapWorld(k, owner);
  const hold = await place(k, w, w.agent.host);
  const before = w.instance;
  const changed = k.applications.updateApplication(w.identifier, {
    attribute: 'gnapInstanceId', mode: 'set', value: 'gnap-next-' + hex(),
    actor: 'the-admin' });
  t.check(changed && changed.ok === true, '5. fixture: the instance ' +
    'identifier is changed under the hold', JSON.stringify(changed));
  t.check(same(bound.clientHostsOf(before), [w.agent.host]),
    '5. where the old instance identifier ran was kept first',
    JSON.stringify(bound.clientHostsOf(before)));
  t.equal(k.hosts.hostsOfClient(before).length, 0,
    '5. fixture: the old instance identifier is on no host now');
  await everyDoor(t, k, w, true, '5. the instance identifier changed');
  const gone = k.applications.deleteApplication(w.identifier,
    { actor: 'the-admin' });
  t.check(gone && gone.ok === true, '5. fixture: the application is ' +
    'deleted under the hold', JSON.stringify(gone));
  t.equal(k.hosts.hostsOfClient(w.identifier).length, 0,
    '5. fixture: its identifier is on no host now');
  t.check(same(bound.clientHostsOf(w.identifier), [w.agent.host]),
    '5. where its identifier ran was kept first',
    JSON.stringify(bound.clientHostsOf(w.identifier)));
  const doors = doorsOf(k, w);
  t.equal(await doors.use(), HELD, '5. the application deleted, a token ' +
    'in use is still held');
  // With no application its agent is on no host now, which refuses before
  // a hold is asked.
  for (const name of ['refresh', 'AuthZEN']) {
    const got = await doors[name]();
    t.check(!!got && got !== 'none', '5. and ' + name + ' refuses', got);
  }
  await lift(k, hold, w.agent.host);
  log.debug('Leaving moved().');
}

function notKept(t, k) {
  log.debug('Entering notKept().');
  const bound = require('../common/agent_bound_hosts');
  const errorCodes = require('../common/error_codes');
  const owner = kit.person(k, 'gh-owner-' + hex());
  const w = gnapWorld(k, owner);
  const real = bound.keepClients;
  bound.keepClients = function () {
    throw new Error('the store is away');
  };
  try {
    const changed = k.applications.updateApplication(w.identifier, {
      attribute: 'gnapInstanceId', mode: 'set', value: 'gnap-next-' + hex(),
      actor: 'the-admin' });
    t.check(!changed || changed.ok !== true, '6. a changed instance ' +
      'identifier whose hosts cannot be kept is refused',
    JSON.stringify(changed));
    t.check(!changed || changed.ok === true ||
      errorCodes.codeOf(changed) === NOT_KEPT, '6. under ' + NOT_KEPT,
    errorCodes.codeOf(changed));
    const app = k.applications.get(w.identifier);
    t.check(!!app && [].concat((app.fields || {}).gnapInstanceId || [])
      .indexOf(w.instance) >= 0, '6. and the instance identifier stays',
    JSON.stringify(app && app.fields));
    const gone = k.applications.deleteApplication(w.identifier,
      { actor: 'the-admin' });
    t.check(!gone || gone.ok !== true, '6. the application deleted is ' +
      'refused too', JSON.stringify(gone));
    t.check(!!k.applications.get(w.identifier), '6. and it stays');
  } finally {
    bound.keepClients = real;
  }
  log.debug('Leaving notKept().');
}

async function oauth(t, k) {
  log.debug('Entering oauth().');
  const w = kit.ready(k);
  t.check(same(k.hosts.hostsOfClient(w.agent.client), [w.agent.host]),
    '7. an OAuth client\'s host is found by its client id',
    JSON.stringify(k.hosts.hostsOfClient(w.agent.client)));
  t.equal(k.hosts.hostForClient(w.agent.client), w.agent.host,
    '7. and is its one host');
  const doors = kit.doorsOf(w);
  for (const name of Object.keys(doors)) {
    t.equal(await doors[name](), '', '7. before a hold: ' + name);
  }
  const hold = await place(k, { owner: w.owner }, w.agent.host);
  for (const name of Object.keys(doors)) {
    const got = await doors[name]();
    t.check(!!got, '7. a hold at the OAuth client\'s host: ' + name +
      ' refuses', got);
  }
  await lift(k, hold, w.agent.host);
  for (const name of Object.keys(doors)) {
    t.equal(await doors[name](), '', '7. the hold lifted: ' + name);
  }
  log.debug('Leaving oauth().');
}

async function sameName(t, k) {
  log.debug('Entering sameName().');
  const bound = require('../common/agent_bound_hosts');
  const w = kit.ready(k);
  const client = w.agent.client;
  t.check(!!k.applications.get(client), '8. fixture: the application is ' +
    'named like its client id');
  const hold = await place(k, { owner: w.owner }, w.agent.host);
  const real = bound.keepClients;
  let asked = 0;
  bound.keepClients = function (names) {
    asked += (names || []).length;
    throw new Error('the store is away');
  };
  let off = null;
  try {
    off = k.applications.updateApplication(client, { attribute:
      'oauthClientId', mode: 'remove', value: client, actor: 'the-admin' });
  } finally {
    bound.keepClients = real;
  }
  t.check(off && off.ok === true && asked === 0, '8. the client id taken ' +
    'off goes through, and nothing had to be kept',
  JSON.stringify(off).slice(0, 300) + ' ' + asked);
  const app = k.applications.get(client);
  t.check(!!app && ![].concat((app.fields || {}).oauthClientId || [])
    .length, '8. fixture: the application lists no client id now',
  JSON.stringify(app && app.fields));
  t.check(same(k.hosts.hostsOfClient(client), [w.agent.host]),
    '8. the name is still on the host, through the identifier',
    JSON.stringify(k.hosts.hostsOfClient(client)));
  const doors = kit.doorsOf(w);
  for (const name of ['refresh', 'use']) {
    t.equal(await doors[name](), HELD, '8. the agent\'s token is still ' +
      'held: ' + name);
  }
  const said = kit.ask(k, w.agent.urn, { named: { session: w.session,
    delegation: w.relationship } });
  t.check(!!said && said.permit === false && said.code === HELD,
    '8. and the AuthZEN decision is a denial as held', JSON.stringify(said));
  for (const name of ['token exchange', 'GNAP', 'WS-Trust']) {
    const got = await doors[name]();
    t.check(!!got, '8. and ' + name + ' refuses', got);
  }
  await lift(k, hold, w.agent.host);
  log.debug('Leaving sameName().');
}

async function inside(t) {
  log.debug('Entering inside().');
  require('../common/protocol_stack');
  const k = kit.registers();
  await kit.inRealm(k, 'gnaphost', async function () {
    for (const part of [found, supervised, held, shared, moved, notKept,
                        oauth, sameName]) {
      try {
        await part(t, k);
      } catch (e) {
        log.debug('Caught in inside(): ' + ((e && e.message) || e));
        t.check(false, part.name + ' ran to its end', e && e.stack);
      }
    }
  });
  log.debug('Leaving inside().');
}

function run(t) {
  log.debug('Entering run().');
  ownProcess(t, __filename, 50);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_host_lookup',
  describe: 'An agent that uses only GNAP is found on its host through its ' +
    'application\'s identifier (#3586)',
  run: run,
  inside: inside
};
