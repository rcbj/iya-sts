// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_accepted_host.js
//
// ===========================================================================
// THE HOST A DOOR ALREADY ACCEPTED (#3028, sections 9 and 14).
//
// hostForClient is the real index. GNAP's projectDerived and
// WS-Trust's projectDelegation are the real methods. evaluate is
// stubbed, and so is the agent register's list, only so a urn names
// an agent without writing one. relationshipFor is not replaced.
// Reversing a control fails the check that names it.
//
// 1. One host whose client id is the authenticated client.
//    hostForClient returns that host's id, and evaluate receives it
//    as the second argument. The input has no hostId. A different
//    case is not that client. No session is opened.
// 2. Two hosts with that client id. hostForClient returns ''.
//    evaluate is called with one argument. Since #3521 a host names an
//    application and the client id is the application's, so "two hosts"
//    is two that name one application (two nodes at the same moment), or
//    two applications that register one client id, each with a host.
// 3. hostId: 'evil' on the grant, the token, the resource server,
//    the resource owner, or the RST does not become that argument.
// 4. No agent party. hostForClient throws if it is called. It is
//    not called, and evaluate still has one argument.
// 5. The stubs are the real functions again.
// ===========================================================================

delete process.env.CONFIG_FILE;

// The register's index is the directory's, and without one no client can
// be told from an agent's, which refuses.
require('../ldap/ldap_server');
const { GnapGrants } = require('../gnap/gnap_grants');
const wstrust = require('../ws-trust/wstrust');
const hosts = require('../common/agent_hosts');
const agents = require('../common/agents');
const exchange = require('../oauth-oidc/agent_exchange');

const log = require('bunyan').createLogger({
  name: 'agent_accepted_host',
  level: process.env.LOG_LEVEL || 'info'
});

const ALICE = 'uid=accepted-alice,ou=users,dc=example,dc=com';
const ADMIN = 'cn=Admin,ou=people,dc=example,dc=com';
const CLIENT = 'accepted-host-3028';
const OTHER = 'accepted-host-other';
const APP = 'accepted-host-app';
const AGENT_ID = '00000000-0000-4000-8000-000000000a28';
const AGENT_URN = 'urn:uuid:' + AGENT_ID;
const AGENT_DN = 'cn=' + AGENT_ID + ',ou=agents,dc=example,dc=com';
const PERSON = 'uid=accepted-ada,ou=users,dc=example,dc=com';
const MOVED = 'accepted-host-moved';
const THIRD = 'accepted-host-third';
// One client id two applications register (#3521).
const SHARED = 'accepted-host-shared';
const SHARED_APPS = ['accepted-host-shared-a', 'accepted-host-shared-b'];

// The application register the hosts read (#3521): every identifier is an
// application whose client id is the same string, except SHARED, which two
// applications register and none is named.
function register() {
  log.debug('Entering register().');
  const namesake = hosts.constructor.namesakeApplications();
  const shared = function (name) {
    return { identifier: name, fields: { oauthClientId: [SHARED] } };
  };
  const out = {
    get: function (name) {
      if (name === SHARED) {
        return null;
      }
      if (SHARED_APPS.indexOf(name) >= 0) {
        return shared(name);
      }
      return namesake.get(name);
    },
    everyForClientId: function (clientId) {
      if (String(clientId || '').trim() === SHARED) {
        return SHARED_APPS.map(shared);
      }
      return namesake.everyForClientId(clientId);
    }
  };
  log.debug('Leaving register().');
  return out;
}

function admin() {
  log.debug('Entering admin().');
  const caller = {
    dn: ADMIN,
    name: 'admin',
    sub: '',
    administrator: true,
    groups: [],
    realm: 'example'
  };
  log.debug('Leaving admin().');
  return caller;
}

function fresh() {
  log.debug('Entering fresh().');
  const store = new hosts.constructor(Object.assign(
    hosts.constructor.localStores(), { applications: register }));
  log.debug('Leaving fresh().');
  return store;
}

function make(store, clientId, name) {
  log.debug('Entering make().');
  const made = store.create(admin(), {
    displayName: name,
    owners: [ALICE],
    clientId: clientId
  });
  log.debug('Leaving make().');
  return made;
}

// A second host with an application another one has (the client id's own,
// #3521). A create is refused; two nodes that each made one at the same
// moment leave this.
function twin(store, clientId, name) {
  log.debug('Entering twin().');
  const made = make(store, 'for-a-moment', name);
  store.deps.hosts.change(made.host.id, function (row) {
    row.application = clientId;
    row.clientId = clientId;
  });
  log.debug('Leaving twin().');
  return made;
}

function release(ids, id) {
  log.debug('Entering release().');
  let removed = false;
  try {
    const deleted = hosts.delete(admin(), id);
    removed = !!(deleted && deleted.ok === true);
  } catch (e) {
    // A failed delete must not hide the assertion that failed, and
    // it must not leave the singleton holding the client id.
    log.debug('Caught in release(): ' + ((e && e.message) || e));
    removed = false;
  }
  if (removed) {
    const at = ids.indexOf(id);
    if (at >= 0) {
      ids.splice(at, 1);
    }
  }
  log.debug('Leaving release().');
}

function grantsEngine() {
  log.debug('Entering grantsEngine().');
  const grants = new GnapGrants(GnapGrants.defaultDeps());
  log.debug('Leaving grantsEngine().');
  return grants;
}

function trustEngine() {
  log.debug('Entering trustEngine().');
  const deps = wstrust.WsTrust.defaultDeps();
  deps.applications = {
    get: function (name) {
      if (name === APP) {
        return {
          identifier: APP,
          fields: { oauthClientId: CLIENT }
        };
      }
      return null;
    },
    forClientId: function () {
      return null;
    }
  };
  const engine = new wstrust.WsTrust(deps);
  log.debug('Leaving trustEngine().');
  return engine;
}

function taken(calls) {
  log.debug('Entering taken().');
  const call = calls.length === 1 ? calls[0] : [];
  const input = call.length ? call[0] : null;
  let host;
  if (call.length > 1) {
    host = call[1];
  }
  let clean = false;
  if (input && typeof input === 'object') {
    clean = !Object.prototype.hasOwnProperty.call(input, 'hostId');
  }
  log.debug('Leaving taken().');
  return { call: call, input: input, host: host, clean: clean };
}

function gnapOf(grants, seen, sub) {
  log.debug('Entering gnapOf().');
  seen.length = 0;
  const grant = {
    id: 'derived-accepted',
    hostId: 'evil',
    client: {
      instanceId: CLIENT,
      identifier: 'not-the-client',
      hostId: 'evil'
    }
  };
  const existing = {
    sub: sub,
    username: '',
    hostId: 'evil',
    instanceId: 'other-client'
  };
  const app = { identifier: 'rs-app', hostId: 'evil' };
  const original = { hostId: 'evil', sessionId: '' };
  let failed = '';
  let projected = null;
  try {
    projected = grants.projectDerived(grant, app, existing, [],
      original);
  } catch (e) {
    // A throw is not a host id. The case records it and the check
    // fails, including the no-agent case if the lookup is asked.
    log.debug('Caught in gnapOf(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  const calls = seen.slice();
  log.debug('Leaving gnapOf().');
  return { failed: failed, projected: projected, calls: calls };
}

function trustOf(trust, seen, subject) {
  log.debug('Entering trustOf().');
  seen.length = 0;
  const auth = {
    subject: subject,
    hostId: 'evil',
    delegation: {
      element: 'ActAs',
      requester: APP,
      tokenId: 'rst-accepted',
      hostId: 'evil'
    }
  };
  let failed = '';
  let projected = null;
  try {
    projected = trust.projectDelegation(auth, '', '');
  } catch (e) {
    // The WS-Trust method catches a lookup throw and would otherwise
    // look like a request with no agent. The case still records it.
    log.debug('Caught in trustOf(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  const calls = seen.slice();
  log.debug('Leaving trustOf().');
  return { failed: failed, projected: projected, calls: calls };
}

function indexChecks(t) {
  log.debug('Entering indexChecks().');
  const store = fresh();
  t.check(store.hostForClient('') === '' &&
    store.hostForClient('   ') === '' &&
    store.hostForClient(null) === '' &&
    store.hostForClient(undefined) === '',
    'an empty client id is not a host',
    store.hostForClient('missing'));
  const made = make(store, '  ' + CLIENT + '  ', 'One');
  const id = made && made.host ? made.host.id : '';
  const looked = store.hostForClient(CLIENT);
  const spaced = store.hostForClient('  ' + CLIENT + '  ');
  const folded = store.hostForClient(CLIENT.toUpperCase());
  const live = id ? store.report(id) : null;
  t.check(made && made.ok === true && !!id && looked === id &&
    spaced === id && folded === '' && live && live.ok === true &&
    live.host.live === 0 && live.host.unique === 0,
    'one host is that id, the match is exact, and no session opens',
    JSON.stringify({
      looked: looked, id: id, folded: folded,
      live: live && live.host
    }));
  const other = make(store, OTHER, 'Other');
  const otherId = other && other.host ? other.host.id : '';
  t.check(other && other.ok === true && otherId !== id &&
    store.hostForClient(OTHER) === otherId &&
    store.hostForClient(CLIENT) === id,
    'a second client id does not hide the first',
    store.hostForClient(CLIENT) + ' ' + store.hostForClient(OTHER));
  const again = twin(store, CLIENT, 'Two');
  const againId = again && again.host ? again.host.id : '';
  t.check(again && again.ok === true && againId !== id &&
    store.hostForClient(CLIENT) === '' &&
    store.hostForClient(OTHER) === otherId,
    'two hosts with one client id are not a host',
    store.hostForClient(CLIENT));
  const removed = store.delete(admin(), againId);
  t.check(removed && removed.ok === true &&
    store.hostForClient(CLIENT) === id,
    'deleting one of two leaves the other',
    store.hostForClient(CLIENT));
  const moved = store.update(admin(), id, { clientId: MOVED });
  t.check(moved && moved.ok === true &&
    store.hostForClient(CLIENT) === '' &&
    store.hostForClient(MOVED) === id,
    'updating the client id moves the index',
    store.hostForClient(MOVED));
  // The host names its application (#3521): clearing the client id leaves
  // the host found by the client ids its application registers, and moving
  // it to another application is what drops the old index.
  const cleared = store.update(admin(), id, { clientId: '' });
  t.check(cleared && cleared.ok === true &&
    cleared.host.application === MOVED && cleared.host.clientId === '' &&
    store.hostForClient(MOVED) === id &&
    store.hostForClient('') === '',
    'clearing the client id keeps the application\'s index',
    JSON.stringify([store.hostForClient(MOVED), cleared && cleared.host]));
  const elsewhere = store.update(admin(), id, { application: THIRD });
  t.check(elsewhere && elsewhere.ok === true &&
    store.hostForClient(MOVED) === '' &&
    store.hostForClient(THIRD) === id,
    'moving the host to another application drops the old index',
    store.hostForClient(MOVED) + ' ' + store.hostForClient(THIRD));
  const left = store.create(admin(), { displayName: 'Shared A',
    owners: [ALICE], application: SHARED_APPS[0] });
  const right = store.create(admin(), { displayName: 'Shared B',
    owners: [ALICE], application: SHARED_APPS[1] });
  const alone = store.create(admin(), { displayName: 'Shared',
    owners: [ALICE], clientId: SHARED });
  t.check(left && left.ok === true && right && right.ok === true &&
    left.host.id !== right.host.id &&
    store.hostForClient(SHARED) === '' &&
    store.hostsOfClient(SHARED).length === 2 &&
    alone && alone.ok === false,
    'two applications that register one client id, each with a host, ' +
      'are not a host, and that client id alone names no application',
    JSON.stringify([store.hostForClient(SHARED),
      store.hostsOfClient(SHARED), alone]));
  const gone = store.delete(admin(), otherId);
  t.check(gone && gone.ok === true &&
    store.hostForClient(OTHER) === '',
    'deleting the host drops its client id',
    store.hostForClient(OTHER));
  log.debug('Leaving indexChecks().');
}

function oneHost(t, grants, trust, ids, seen) {
  log.debug('Entering oneHost().');
  const made = make(hosts, CLIENT, 'Gateway');
  const id = made && made.host ? made.host.id : '';
  if (id) {
    ids.push(id);
  }
  const looked = hosts.hostForClient(CLIENT);
  const gnap = gnapOf(grants, seen, AGENT_URN);
  const g = taken(gnap.calls);
  const gnapAgent = g.input && g.input.agentId;
  const gnapClient = g.input && g.input.client &&
    g.input.client.instance_id;
  const gnapProtocol = g.input && g.input.protocol;
  t.check(!gnap.failed && looked === id && g.call.length === 2 &&
    g.host === id && g.host !== 'evil' && g.clean &&
    gnapAgent === AGENT_URN && gnapClient === CLIENT &&
    gnapProtocol === 'gnap',
    '1. GNAP passes the one host bound to the instance id, and ' +
      'the input has no hostId',
    JSON.stringify({
      looked: looked, id: id, args: g.call.length, host: g.host,
      failed: gnap.failed, agent: gnapAgent, client: gnapClient
    }));
  t.check(g.host !== 'evil' && g.clean && g.call.length === 2,
    '3. a GNAP hostId of evil is not the second argument',
    String(g.host));
  const trustCall = trustOf(trust, seen, AGENT_DN);
  const w = taken(trustCall.calls);
  const trustAgent = w.input && w.input.agentId;
  const requester = w.input && w.input.requester;
  const trustProtocol = w.input && w.input.protocol;
  t.check(!trustCall.failed && hosts.hostForClient(CLIENT) === id &&
    w.call.length === 2 && w.host === id && w.host !== 'evil' &&
    w.clean && trustAgent === AGENT_DN && requester === CLIENT &&
    trustProtocol === 'wstrust',
    '1. WS-Trust passes the one host bound to the client id, and ' +
      'the input has no hostId',
    JSON.stringify({
      host: w.host, failed: trustCall.failed, requester: requester,
      agent: trustAgent
    }));
  t.check(w.host !== 'evil' && w.clean && w.call.length === 2,
    '3. a SOAP hostId of evil is not the second argument',
    String(w.host));
  const report = id ? hosts.report(id) : null;
  t.check(report && report.ok === true && report.host.live === 1 &&
    report.host.unique === 1,
    'GNAP, whose client proved its key, opened one session, and WS-Trust, ' +
      'where no credential is checked in development, opened none',
    JSON.stringify(report && report.host));
  if (id) {
    release(ids, id);
  }
  log.debug('Leaving oneHost().');
}

function twoHosts(t, grants, trust, ids, seen) {
  log.debug('Entering twoHosts().');
  const first = make(hosts, CLIENT, 'Left');
  const second = twin(hosts, CLIENT, 'Right');
  const left = first && first.host ? first.host.id : '';
  const right = second && second.host ? second.host.id : '';
  if (left) {
    ids.push(left);
  }
  if (right) {
    ids.push(right);
  }
  const looked = hosts.hostForClient(CLIENT);
  const gnap = gnapOf(grants, seen, AGENT_URN);
  const g = taken(gnap.calls);
  const gnapAgent = g.input && g.input.agentId;
  t.check(!gnap.failed && looked === '' && left !== right &&
    g.call.length === 1 && g.host === undefined && g.clean &&
    gnapAgent === AGENT_URN,
    '2. two hosts for the GNAP client pass no host id',
    JSON.stringify({
      looked: looked, args: g.call.length, host: g.host,
      failed: gnap.failed
    }));
  const trustCall = trustOf(trust, seen, AGENT_DN);
  const w = taken(trustCall.calls);
  const trustAgent = w.input && w.input.agentId;
  t.check(!trustCall.failed && hosts.hostForClient(CLIENT) === '' &&
    w.call.length === 1 && w.host === undefined && w.clean &&
    trustAgent === AGENT_DN,
    '2. two hosts for the WS-Trust client pass no host id',
    JSON.stringify({
      args: w.call.length, host: w.host, failed: trustCall.failed
    }));
  t.check(g.host !== 'evil' && w.host !== 'evil' &&
    g.call.length === 1 && w.call.length === 1,
    '3. evil is not passed when the client id is ambiguous',
    String(g.host) + ' ' + String(w.host));
  if (left) {
    release(ids, left);
  }
  if (right) {
    release(ids, right);
  }
  log.debug('Leaving twoHosts().');
}

function noParty(t, grants, trust, seen) {
  log.debug('Entering noParty().');
  let looked = 0;
  hosts.hostForClient = function () {
    looked += 1;
    throw new Error('hostForClient');
  };
  const gnap = gnapOf(grants, seen, '');
  const g = taken(gnap.calls);
  const trustCall = trustOf(trust, seen, PERSON);
  const w = taken(trustCall.calls);
  const gnapAgent = g.input && g.input.agentId;
  const trustAgent = w.input && w.input.agentId;
  t.check(looked === 0 && !gnap.failed && !trustCall.failed &&
    g.call.length === 1 && w.call.length === 1 &&
    g.clean && w.clean && !gnapAgent && !trustAgent &&
    g.host !== 'evil' && w.host !== 'evil',
    '4. no agent party does not ask for a host',
    JSON.stringify({
      looked: looked, gnap: gnap.failed, trust: trustCall.failed,
      gnapArgs: g.call.length, trustArgs: w.call.length,
      gnapAgent: gnapAgent, trustAgent: trustAgent
    }));
  log.debug('Leaving noParty().');
}

function run(t) {
  log.debug('Entering run().');
  const ids = [];
  const seen = [];
  const previousEvaluate = exchange.evaluate;
  const previousList = agents.list;
  const previousHost = hosts.hostForClient;
  const previousRegister = hosts.deps.applications;
  // The hosts here name the application of their client id (#3521); the
  // shared instance reads the register below until the test ends.
  hosts.deps.applications = register;
  const grants = grantsEngine();
  const trust = trustEngine();
  try {
    exchange.evaluate = function (input) {
      const args = [input];
      for (let i = 1; i < arguments.length; i += 1) {
        args.push(arguments[i]);
      }
      seen.push(args);
      return { ok: true, applies: false, scopes: [] };
    };
    agents.list = function (query) {
      const asked = String((query && query.agent) || '');
      if (asked === AGENT_ID) {
        return {
          kind: 'one',
          found: true,
          agent: { id: AGENT_ID }
        };
      }
      return { kind: 'missing', found: false };
    };
    t.check(typeof grants.projectDerived === 'function' &&
      typeof trust.projectDelegation === 'function' &&
      typeof grants.relationshipFor === 'function',
      'fixture: the projection methods are on the instances',
      typeof grants.projectDerived + ' ' +
        typeof trust.projectDelegation);
    // Somebody of the directory: a host names who has the DN.
    require('../ldap/ldap_server').createUser('accepted-alice', {
      invent: false, attributes: { cn: 'accepted-alice', givenName: 'Alice',
        sn: 'Accepted', mail: 'accepted-alice@example.test' } });
    indexChecks(t);
    oneHost(t, grants, trust, ids, seen);
    twoHosts(t, grants, trust, ids, seen);
    noParty(t, grants, trust, seen);
  } finally {
    exchange.evaluate = previousEvaluate;
    agents.list = previousList;
    hosts.hostForClient = previousHost;
    const left = ids.slice();
    for (let i = 0; i < left.length; i += 1) {
      release(ids, left[i]);
    }
    hosts.deps.applications = previousRegister;
  }
  t.check(exchange.evaluate === previousEvaluate &&
    agents.list === previousList &&
    hosts.hostForClient === previousHost && ids.length === 0,
    '5. evaluate, list and hostForClient are restored',
    'ids=' + ids.length);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_accepted_host',
  describe: 'GNAP and WS-Trust pass the host already bound to the ' +
    'authenticated client, and only when one host has that client ' +
    '(#3028)',
  run: run
};
