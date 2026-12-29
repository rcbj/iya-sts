// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hosts_nodes.js
//
// ===========================================================================
// AGENT HOSTS, HOLDS AND EVIDENCE LINKS, SEEN FROM TWO NODES (#3028).
//
// This process and another node, over the real minted store. Each register
// was a Map in one process: a host made in one worker did not exist in the
// next, and a hold stopped an agent in one of them.
//
//   A  the merges: the same from either side, and settled after one
//   B  a host made here is in the store; two nodes editing two fields of it
//      keep both; an edit at the other node changes what a client id finds
//   C  a session ended at the other node is ended here, and still counted
//   D  a hold placed at the other node stops the agent here; one restored
//      there lets it proceed; a restore here does not lift a place there
//      that it had not seen; of a restore here and one there at once, one
//      is made; of a place at each at once, people are told of one
//   H  a notice recorded at the other node is the person's here, and one
//      swept there does not come back; an operator set at the other node
//      is one here
//   E  an evidence link's row holds no token, and one spent at the other
//      node is spent here
//   F  a deleted host does not come back with the other node's late edit
//   A  (too) the hosts an agent was issued on merge as their union
//
// The stores are declared when the service loads, which is what makes
// persistence restore them after a restart (G).
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'agent_hosts_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HOSTS = 'agents.hosts';
const SESSIONS = 'agents.hostSessions';
const HOLDS = 'agents.holds';
const BOUND = 'agents.boundHosts';
const LINKS = 'agents.evidence';
const NOTICES = 'agents.notices';
const ASSERTIONS = 33;

const ADMIN = { dn: 'uid=root,ou=users,dc=example', name: 'root',
                administrator: true, groups: [] };
// Two people of the directory (`people()`).
const ALICE = 'uid=alice,ou=users,dc=example,dc=com';
const BOB = 'uid=bob,ou=users,dc=example,dc=com';

// The same from either side, and the same again after either side again.
function settles(t, merge, rows, what) {
  log.debug("Entering settles().");
  const sorted = function (value) {
    return JSON.stringify(value, function (key, one) {
      return one && typeof one === 'object' && !Array.isArray(one)
        ? Object.fromEntries(Object.entries(one).sort()) : one;
    });
  };
  const bad = [];
  rows.forEach(function (a, i) {
    rows.forEach(function (b, j) {
      const ab = sorted(merge(a, b));
      if (sorted(merge(b, a)) !== ab ||
          sorted(merge(JSON.parse(ab), b)) !== ab ||
          sorted(merge(a, JSON.parse(ab))) !== ab) {
        bad.push(i + '/' + j);
      }
    });
  });
  t.check(!bad.length, 'A. ' + what + ' merge the same from either side, ' +
          'and settle', bad.join(' '));
  log.debug("Leaving settles().");
}

function people(t) {
  log.debug("Entering people().");
  const ldap = require('../ldap/ldap_server');
  const made = ['alice', 'bob'].map(function (name) {
    return ldap.createUser(name, { invent: false, attributes: { cn: name,
      givenName: name, sn: 'Holds', mail: name + '@example.test' } }).dn;
  });
  t.check(made.join(' ') === ALICE + ' ' + BOB, 'fixture: two people',
          made.join(' '));
  log.debug("Leaving people().");
}

async function hostCases(t, node) {
  log.debug("Entering hostCases().");
  const hosts = require('../common/agent_hosts');
  const Hosts = hosts.constructor;
  // Each client id is its own application's (#3521).
  hosts.deps.applications = Hosts.namesakeApplications;
  const made = hosts.create(ADMIN, { displayName: 'Gateway',
    owners: [ALICE], clientId: 'gateway' });
  await node.minted.flush();
  const id = made.host.id;
  t.check(node.stored(HOSTS, id).displayName === 'Gateway',
          'B. a host made here is in the store', JSON.stringify(made));

  // The other node: a register of its own over the row as stored.
  const local = Hosts.localStores();
  const other = new Hosts(local);
  local.hosts.put(id, node.stored(HOSTS, id));
  const there = other.update(ADMIN, id, { displayName: 'Gateway West',
                                          clientId: 'gateway-2' });
  const here = hosts.update(ADMIN, id, { operators: [BOB] });
  node.write(HOSTS, id, local.hosts.get(id));
  await node.minted.flush();
  await node.arrives(HOSTS, id);
  const both = hosts.get(id).host;
  const kept = node.stored(HOSTS, id);
  t.check(there.ok && here.ok && both.displayName === 'Gateway West' &&
          both.operators[0] === BOB,
          'B. two nodes editing two fields keep both here',
          JSON.stringify(both));
  t.check(kept.displayName === 'Gateway West' &&
          kept.operators[0].endsWith('+' + BOB),
          'B. and in the store', JSON.stringify(kept));
  t.check(hosts.hostForClient('gateway-2') === id &&
          hosts.hostForClient('gateway') === '',
          'B. a client id moved there is what a token request finds here');

  // C.
  const opened = hosts.openSession(id, { authenticated: true,
    mechanism: 'client-credentials', sessionId: 'session-1',
    clientId: 'gateway-2' });
  await node.minted.flush();
  const key = id + ' session-1';
  const row = node.stored(SESSIONS, key);
  local.sessions.put(key, row);
  local.hosts.put(id, kept);
  const ended = other.endSession(id, 'session-1');
  node.write(SESSIONS, key, local.sessions.get(key));
  await node.arrives(SESSIONS, key);
  const after = hosts.get(id).host;
  t.check(opened.ok === true && ended.ok === true && after.live === 0 &&
          after.unique === 1,
          'C. a session ended at the other node is ended here, and stays ' +
          'in the unique count', JSON.stringify([opened, ended, after]));
  settles(t, Hosts.SESSION_ROWS.mergeRow, [row, local.sessions.get(key),
    Object.assign({}, row, { rev: row.rev + 9 })], 'two session rows');
  settles(t, Hosts.HOST_ROWS.mergeRow, [node.stored(HOSTS, id),
    local.hosts.get(id), kept], 'two host rows');
  log.debug("Leaving hostCases().");
  return id;
}

async function holdCases(t, node, hostId) {
  log.debug("Entering holdCases().");
  const holds = require('../common/agent_holds');
  const Holds = holds.constructor;
  const alice = ALICE;
  const list = [{ id: hostId }];
  let told = 0;
  const quiet = { notify: function () {
    told += 1;
  },
                  signals: { emit: function () {} } };
  const mine = new Holds(quiet);
  const asked = { userId: alice, hostId: hostId, hosts: list };
  const passes = function () {
    return holds.check({ agentId: 'agent-1', userId: alice, hostId: hostId,
                         hosts: list }).ok;
  };
  const placed = await mine.place(asked, 'root');
  await node.minted.flush();
  const id = placed.hold.id;
  t.check(node.stored(HOLDS, id).places.length === 1 && !passes(),
          'D. a hold placed here is in the store, and holds');

  const rows = Holds.localStore();
  const other = new Holds(Object.assign({ holds: rows }, quiet));
  rows.put(id, node.stored(HOLDS, id));
  const same = await other.place(asked, 'root');
  const lone = rows.get(id);
  t.check(same.hold.id === id, 'D. the other node\'s hold on that user ' +
          'and host is the same row');

  await other.restore({ holdId: id, hosts: list }, 'root');
  node.write(HOLDS, id, rows.get(id));
  await node.arrives(HOLDS, id);
  t.check(passes(), 'D. restored at the other node, the agent proceeds here');

  await other.place(asked, 'root');
  node.write(HOLDS, id, rows.get(id));
  t.check(passes(), 'D. (before it arrives, this node has not heard of it)');
  await node.arrives(HOLDS, id);
  t.check(!passes(), 'D. placed at the other node, the agent is stopped here');

  // Both at once: a restore here, and a place there it has not seen.
  await other.place(asked, 'root');
  const late = rows.get(id);
  await mine.restore({ holdId: id, hosts: list }, 'root');
  const lifted = passes();
  node.write(HOLDS, id, late);
  await node.minted.flush();
  await node.arrives(HOLDS, id);
  t.check(lifted && !passes() && node.stored(HOLDS, id).places.length === 1,
          'D. a restore does not lift a hold placed at the same moment',
          JSON.stringify(node.stored(HOLDS, id).places));
  // Both nodes hold the row as it is now, and both restore it.
  const now = node.stored(HOLDS, id);
  rows.put(id, now);
  const both = await Promise.all([
    mine.restore({ holdId: id, hosts: list }, 'root'),
    other.restore({ holdId: id, hosts: list }, 'root')]);
  t.check(both.filter(function (one) {
    return one.ok;
  }).length === 1, 'D. of two restores at two nodes one is made',
  JSON.stringify(both));
  // Both have the row as that restore left it, and both place it.
  await node.minted.flush();
  rows.put(id, node.stored(HOLDS, id));
  told = 0;
  const twice = await Promise.all([mine.place(asked, 'root'),
    other.place(asked, 'root')]);
  t.check(told === 1 && twice.every(function (one) {
    return one.ok;
  }) && !passes(), 'D. of one hold placed at two nodes at once, people are ' +
    'told once', told + ' ' + JSON.stringify(twice));
  settles(t, Holds.HOLD_ROWS.mergeRow,
          [lone, late, node.stored(HOLDS, id)], 'two hold rows');
  // F deletes the host, which a hold in force at it keeps: lifted here, a
  // restore that did not take shows there as a refused delete.
  await mine.restore({ holdId: id, hosts: list }, 'root');
  await node.minted.flush();
  log.debug("Leaving holdCases().");
}

async function noticeCases(t, node, hostId) {
  log.debug("Entering noticeCases().");
  const notices = require('../common/agent_notices');
  const Notices = notices.constructor;
  const known = { person: function (name) {
    return name;
  } };
  const here = new Notices(known);
  const local = Notices.localStore();
  const other = new Notices(Object.assign({ store: local }, known));
  const mine = here.record({ person: ALICE, kind: 'hold-restored',
                             ref: 'here' });
  await node.minted.flush();
  t.check(!!node.stored(NOTICES, mine.id),
          'H. a notice recorded here is in the store');
  const made = other.record({ person: ALICE, kind: 'hold-placed',
                              ref: 'there' });
  node.write(NOTICES, made.id, local.get(made.id));
  await node.arrives(NOTICES, made.id);
  t.check(here.list(ALICE).length === 2 && here.list(BOB).length === 0,
          'H. and one recorded at the other node is read here',
          JSON.stringify([made, here.list(ALICE)]));
  const late = node.stored(NOTICES, mine.id);
  here.forgetPerson(ALICE);
  await node.minted.flush();
  node.write(NOTICES, mine.id, late);
  await node.arrives(NOTICES, mine.id);
  t.check(here.list(ALICE).length === 0,
          'H. one removed does not come back with a late write');
  const hosts = require('../common/agent_hosts');
  t.check(hosts.ownsAny([BOB.toUpperCase()]) === true &&
          hosts.ownsAny(['uid=eve,ou=users,dc=example']) === false &&
          hosts.ownership(hostId).owners.indexOf(BOB) >= 0,
          'H. the host\'s operators are found from the index');
  log.debug("Leaving noticeCases().");
}

async function linkCases(t, node) {
  log.debug("Entering linkCases().");
  const links = require('../common/agent_evidence_mail');
  const Links = links.constructor;
  const sent = [];
  // The register is not what crosses the nodes here, and this child has no
  // agent: `tests/agent_evidence_mail.js` asks the real one.
  let recorded = 0;
  const here = new Links({ mail: { send: function (req) {
    sent.push(req.links.link);
    return { ok: true, queued: [{}], refused: [] };
  } }, agents: function () {
    return {
      evidenceSubject: function (id) {
        return { ok: true, agent: id, name: '', credentials: [] };
      },
      evidenceRefusal: function () {
        return null;
      },
      person: function (dn) {
        return { kind: 'person', dn: dn, username: 'alice' };
      },
      list: function () {
        return { kind: 'one', agent: { owner: ALICE, operators: [] } };
      },
      act: function () {
        recorded += 1;
        return { ok: true };
      }
    };
  }, ownership: function () {
    return {
      identityOf: function () {
        return { keys: [ALICE] };
      },
      dnKey: String
    };
  } });
  const offered = here.offer({ agentId: 'agent-1', addresseeDn: ALICE });
  await node.minted.flush();
  const id = offered.offerId;
  const token = decodeURIComponent(
    sent[0].slice(sent[0].lastIndexOf('=') + 1));
  const row = node.stored(LINKS, id);
  t.check(token.length > 20 && row.tokenHash.length > 20 &&
          JSON.stringify(row).indexOf(token) < 0,
          'E. a link\'s row holds a hash and not the token');
  node.write(LINKS, id, Object.assign({}, row, { spent: true }));
  await node.arrives(LINKS, id);
  const again = await here.submit({ token: token, text: 'x',
                                    actorDn: ALICE });
  t.check(again.ok === false && recorded === 0, 'E. a link spent at the ' +
          'other node is spent here', JSON.stringify(again));
  // The other node has claimed this one and its row is not here yet, so
  // only the claim can say that it was used.
  const second = here.offer({ agentId: 'agent-1', addresseeDn: ALICE });
  const claimed = await require('../cluster/cluster_claims').claim({
    scope: Links.CLAIM_SCOPE, value: here.stored(second.offerId).tokenHash,
    ttlMs: Links.LIFETIME_MS, realm: here.stored(second.offerId).realm });
  const late = await here.submit({ token: decodeURIComponent(
    sent[1].slice(sent[1].lastIndexOf('=') + 1)), text: 'x',
                                   actorDn: ALICE });
  t.check(claimed.ok === true && late.ok === false && recorded === 0,
          'E. and one the other node has claimed, before its row arrives',
          JSON.stringify([claimed, late]));
  settles(t, Links.LINK_ROWS.mergeRow, [row,
    Object.assign({}, row, { spent: true })], 'two link rows');
  log.debug("Leaving linkCases().");
}

async function body(t, node) {
  log.debug("Entering body().");
  // G. Nothing here has asked for one of the five modules yet.
  require('../common/protocol_stack');
  const declared = require('../common/realms').handles()
    .map(function (row) {
      return row.handle;
    });
  [HOSTS, SESSIONS, HOLDS, LINKS, NOTICES, BOUND].forEach(function (handle) {
    t.check(declared.indexOf(handle) >= 0, 'G. ' + handle +
            ' is declared when the service loads, so a restart restores it');
  });
  people(t);
  const id = await hostCases(t, node);
  await holdCases(t, node, id);
  await noticeCases(t, node, id);
  await linkCases(t, node);
  // A. The hosts an agent was issued on only grow, from either node.
  const Bound = require('../common/agent_bound_hosts').constructor;
  const one = { agent: 'urn:uuid:a', hosts: ['h1', 'h2'] };
  settles(t, Bound.BOUND_ROWS.mergeRow, [one,
    { agent: 'urn:uuid:a', hosts: ['h3'] },
    { agent: 'urn:uuid:a', hosts: ['h2', 'h1', 'h4'] }],
  'two bound-host rows');

  // F.
  const hosts = require('../common/agent_hosts');
  const late = node.stored(HOSTS, id);
  const gone = hosts.delete(ADMIN, id);
  await node.minted.flush();
  node.write(HOSTS, id, late);
  const found = hosts.hostForClient('gateway-2');
  t.check(gone.ok && found === '' && hosts.get(id).ok === false,
          'F. a deleted host is no host, and its client id finds none',
          JSON.stringify([gone, found]));
  log.debug("Leaving body().");
}

function run(t) {
  log.debug("Entering run().");
  harness.runInChild(t, __filename, ASSERTIONS);
  log.debug("Leaving run().");
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
}

module.exports = {
  name: 'agent_hosts_nodes',
  describe: 'agent hosts, holds and workload-evidence links are one set of ' +
            'rows for every node (#3028)',
  run: run
};
