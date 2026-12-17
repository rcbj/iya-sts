// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authorization_server_nodes.js
//
// ===========================================================================
// WHAT TWO NODES CHANGE ON ONE NAMED AUTHORIZATION SERVER (#1590).
//
// A profile is one row, and every change writes the whole of it from the copy
// a node holds.
//
//   A  the merge: the same in any order, the copy with more changes whatever
//      the clocks say, a row a caller's URL made, an older build's rows
//   B  the rows as the store and this process hold them: another node's
//      configured profile behind a row made here, a deletion behind an older
//      copy, and the profile made again
//   C  two changes at once at two nodes: both are made, the second on top of
//      the first; a change behind a deletion finds no profile; one create
//   D  a change that is rolled back can be made at another node
//   E  the claim store cannot be asked, and a node that cannot read the
//      change it waits for: refused, nothing changed
//   F  CONCURRENCY: twelve members set at once from two nodes, all kept
//   G  a deletion's marker: nowhere to be seen, not counted, dropped a day
//      after the deletion and after a client last asked for the name
//   H  a change is claimed for every cell
// ===========================================================================

const harness = require('./tools/two_node_store');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({
  name: 'authorization_server_nodes', level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'authorization_servers.profiles';
const ASSERTIONS = 18;
const DAY_MS = 24 * 60 * 60 * 1000;

function row(fields) {
  log.debug("Entering row().");
  log.debug("Leaving row().");
  return Object.assign({ id: 'p', label: '', description: '', overrides: {},
    removed: [], at: 0, rev: 0, createdAt: 1, seenAt: 0, seen: 0,
    autoCreated: false }, fields);
}

function sectionA(t, merge) {
  log.debug("Entering sectionA().");
  const rows = [row({ rev: 2, at: 5, overrides: { fapi: '2-security' } }),
    row({ rev: 1, at: 900 }), row({ autoCreated: true, createdAt: 99 }),
    row({ rev: 3, at: 1, deleted: true }), row({ rev: 2, at: 7 }),
    row({ rev: undefined, at: 700, label: 'old build' }),
    row({ rev: undefined, at: 800, label: 'old build, later' })];
  const bad = [];
  rows.forEach(function (a, i) {
    rows.forEach(function (b, j) {
      const ab = merge(a, b);
      if (JSON.stringify(merge(b, a)) !== JSON.stringify(ab) ||
          merge(ab, a) !== ab || merge(ab, b) !== ab) {
        bad.push(i + '/' + j);
      }
      rows.forEach(function (c, k) {
        if (JSON.stringify(merge(ab, c)) !==
            JSON.stringify(merge(a, merge(b, c)))) {
          bad.push(i + '/' + j + '/' + k);
        }
      });
    });
  });
  t.check(!bad.length, 'A1. the merge is the same in any order',
          bad.join(' '));
  t.check(merge(rows[0], rows[1]) === rows[0] &&
          merge(rows[2], rows[1]) === rows[1] &&
          merge(rows[2], rows[5]) === rows[5] &&
          merge(rows[0], rows[3]) === rows[3] &&
          merge(rows[5], rows[6]) === rows[6],
          'A2. the copy with more changes stands whatever the clocks say, ' +
          'over a row a caller\'s URL made, and an older build\'s by time');
  log.debug("Leaving sectionA().");
}

// Two instances with rows of their own over one claim table. `heard` is what
// reading the change log does for each.
function pair(Servers, heard) {
  log.debug("Entering pair().");
  const maps = [new Map(), new Map()];
  const nodes = maps.map(function (mine, i) {
    return new Servers(Object.assign(Servers.defaultDeps(), {
      profiles: mine,
      loadPersistence: function () {
        return { syncNow: async function () {
          if (heard === false) {
            throw new Error('the change log cannot be read');
          }
          sync(Servers, maps[1 - i], mine);
        } };
      } }));
  });
  nodes.sync = function () {
    sync(Servers, maps[0], maps[1]);
    sync(Servers, maps[1], maps[0]);
  };
  nodes.maps = maps;
  log.debug("Leaving pair().");
  return nodes;
}

function sync(Servers, from, to) {
  log.debug("Entering sync().");
  from.forEach(function (value, key) {
    to.set(key, Servers.mergeProfiles(to.get(key), structuredClone(value)));
  });
  log.debug("Leaving sync().");
}

function create(node, id) {
  log.debug("Entering create().");
  log.debug("Leaving create().");
  return node.change(id, function () {
    return node.create({ id: id, label: id });
  });
}

function set(node, id, member, value) {
  log.debug("Entering set().");
  log.debug("Leaving set().");
  return node.change(id, function () {
    return node.setMember(id, member, value);
  });
}

function drop(node, id) {
  log.debug("Entering drop().");
  log.debug("Leaving drop().");
  return node.change(id, function () {
    return node.remove(id);
  });
}

async function doors(t, Servers) {
  log.debug("Entering doors().");
  const persistence = require('../persistence/persistence');
  const claims = require('../cluster/cluster_claims');
  const scope = require('../persistence/write_scope');
  const errorCodes = require('../common/error_codes');
  const shared = require('./cluster_single_use_credentials').sharedStore();
  const real = persistence.clusterStore;
  persistence.clusterStore = function () { return shared; };
  claims.reset();
  try {
    const n = pair(Servers);
    const [a, b] = n;
    await create(a, 'p');
    n.sync();
    const both = await Promise.all([set(a, 'p', 'fapi', '2-security'),
      set(b, 'p', 'service_documentation', 'https://d.example/')]);
    n.sync();
    t.check(both[0].ok && both[1].ok &&
            a.view('p').overrides.fapi === '2-security' &&
            a.view('p').overrides.service_documentation &&
            JSON.stringify(a.view('p')) === JSON.stringify(b.view('p')),
            'C1. two members set at once at two nodes are both kept',
            JSON.stringify([both, a.view('p'), b.view('p')]));
    const first = drop(a, 'p');
    const second = set(b, 'p', 'fapi', '2-security');
    const gone = await Promise.all([first, second]);
    n.sync();
    t.check(gone[0].ok && !gone[1].ok &&
            /no authorization server profile/.test(gone[1].errors[0]) &&
            !a.has('p') && !b.has('p'),
            'C2. a member set behind a deletion is told the profile is gone, ' +
            'and it is', JSON.stringify(gone));
    const made = await Promise.all([create(a, 'q'), create(b, 'q')]);
    n.sync();
    t.check(made.filter(function (x) { return x.ok; }).length === 1 &&
            made.some(function (x) { return /already/.test(x.errors); }) &&
            a.has('q') && b.has('q'),
            'C3. one profile created at once at two nodes is created once',
            JSON.stringify(made));
    // D.
    const unit = scope.begin('authorization_server_nodes', null);
    await scope.run(unit, function () {
      return set(a, 'q', 'fapi', '2-security');
    });
    scope.end(unit, 'abort', 'the test');
    n.maps[0].set('q', structuredClone(n.maps[1].get('q')));
    const again = await set(b, 'q', 'fapi', '2-security');
    t.check(again.ok, 'D. a change that is rolled back can be made at ' +
            'another node', JSON.stringify(again));
    n.sync();
    // E.
    shared.failing = true;
    const none = await set(a, 'q', 'scopes_supported', 'openid');
    shared.failing = false;
    t.check(!none.ok && none.status === HttpStatus.SERVICE_UNAVAILABLE &&
            errorCodes.codeOf(none) === 'STS-ADMIN-0990' &&
            !a.view('q').overrides.scopes_supported,
            'E1. with no claim store a change is refused and not made',
            JSON.stringify(none));
    const deaf = pair(Servers, false);
    await create(deaf[0], 'z');
    const late = await create(deaf[1], 'z');
    t.check(!late.ok && late.status === HttpStatus.CONFLICT &&
            !deaf[1].has('z') &&
            errorCodes.codeOf(late) === 'STS-ADMIN-0989',
            'E2. a node that cannot read the change it waits for refuses its ' +
            'own', JSON.stringify(late));
    // F.
    claims.reset();
    const many = pair(Servers);
    await create(many[0], 'm');
    many.sync();
    const members = [];
    for (let i = 0; i < 12; i += 1) {
      members.push('member_' + i);
    }
    const out = await Promise.all(members.map(function (name, i) {
      return set(many[i % 2], 'm', name, 'v' + i);
    }));
    many.sync();
    const held = many[0].view('m').overrides;
    const lost = members.filter(function (name, i) {
      return out[i].ok !== (held[name] === 'v' + i);
    });
    t.check(!lost.length && out.filter(function (x) { return x.ok; })
      .length === 12, 'F. twelve members set at once from two nodes are all ' +
            'kept', JSON.stringify([lost, out.map(function (x) {
              return x.ok || x.status;
            })]));
    // G.
    const [g] = pair(Servers);
    await create(g, 'old');
    await drop(g, 'old');
    g.deps.profiles.get('old').at -= 2 * DAY_MS;
    await create(g, 'new');
    await drop(g, 'new');
    t.equal(Array.from(g.deps.profiles.keys()).join(' ') + ' ' + g.count() +
            ' ' + g.list().length, 'new 0 0',
            'G1. a deleted profile is not listed or counted, and its marker ' +
            'goes after a day');
    t.check(g.ensure('new', { autoCreated: true }) === null && !g.has('new') &&
            g.ensure('never', { autoCreated: true }) !== null,
            'G2. a client asking for a deleted name does not make it again');
    // G3: a deleted name a client keeps asking for keeps its marker past a
    // day, and only once nobody has asked for a day is it dropped.
    await create(g, 'asked');
    await drop(g, 'asked');
    g.deps.profiles.get('asked').at -= 2 * DAY_MS;
    g.ensure('asked', { autoCreated: true, seen: true });
    await create(g, 'other');
    await drop(g, 'other');
    const kept = g.deps.profiles.has('asked') && !g.has('asked') &&
      g.ensure('asked', { autoCreated: true }) === null;
    g.deps.profiles.set('asked', Object.assign({},
      g.deps.profiles.get('asked'), { askedAt: Date.now() - 2 * DAY_MS }));
    await create(g, 'third');
    await drop(g, 'third');
    t.check(kept && !g.deps.profiles.has('asked'),
            'G3. a deleted name a client still asks for keeps its marker ' +
            'past a day, and is dropped a day after the last asking',
            JSON.stringify(Array.from(g.deps.profiles.keys())));
  } finally {
    persistence.clusterStore = real;
    claims.reset();
  }
  log.debug("Leaving doors().");
}

async function body(t, node) {
  log.debug("Entering body().");
  const own = require('../oauth-oidc/authorization_servers');
  sectionA(t, own.mergeProfiles);
  const there = function (key, fields) {
    node.write(HANDLE, key, Object.assign({}, node.stored(HANDLE, key),
                                          fields));
  };
  // B.
  own.ensure('b1', { autoCreated: true });
  await node.minted.flush();
  there('b1', { rev: 2, at: 5, autoCreated: false, label: 'theirs',
                overrides: { fapi: '2-security' } });
  await node.arrives(HANDLE, 'b1');
  t.equal((own.get('b1').overrides.fapi || '') + ' ' + own.get('b1').label,
          '2-security theirs', 'B1. a configured profile replaces the row a ' +
          'caller\'s URL made here');
  own.ensure('b2', { autoCreated: true });
  await node.minted.flush();
  own.setMember('b2', 'fapi', '2-security');
  there('b2', { rev: 5, at: 1, deleted: true, overrides: {} });
  await node.minted.flush();
  t.check(node.stored(HANDLE, 'b2').deleted && !own.has('b2'),
          'B2. an older copy saved here does not undo a deletion, in the ' +
          'store or here', JSON.stringify(node.stored(HANDLE, 'b2')));
  const back = own.create({ id: 'b2', label: 'again' });
  await node.minted.flush();
  t.check(back.ok && own.get('b2').label === 'again' &&
          node.stored(HANDLE, 'b2').rev === 6 &&
          !node.stored(HANDLE, 'b2').deleted,
          'B3. a deleted profile can be created again',
          JSON.stringify(node.stored(HANDLE, 'b2')));
  there('b2', { rev: 2, at: 9e12, label: 'stale' });
  await node.arrives(HANDLE, 'b2');
  t.equal(own.get('b2').label, 'again',
          'B4. a copy with fewer changes that arrives later changes nothing');
  await doors(t, own.AuthorizationServers);
  const asAction = require('../admin-core/admin_actions').asAction;
  const acted = await asAction({ action: 'create', id: 'door' });
  const twice = await asAction({ action: 'create', id: 'door' });
  t.check(acted.ok && !twice.ok && !twice.status,
          'H1. the administrator\'s act goes through the claim',
          JSON.stringify([acted, twice]));
  t.equal(require('../persistence/tiers').claimTierOf(
    'oauth2.authorization-server-change'), 'global',
          'H2. a change is claimed for every cell, as the profile is every ' +
          'cell\'s');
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
  name: 'authorization_server_nodes',
  describe: 'two nodes changing one named authorization server lose ' +
            'neither change, and a deleted one stays deleted (#1590)',
  run: run
};
