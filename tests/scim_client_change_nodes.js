// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: scim_client_change_nodes.js
//
// ===========================================================================
// A CHANGE QUEUED AT ONE NODE WHILE ANOTHER SENDS THE ROW (#1906).
//
// An outbound SCIM delivery row carries no data: the send reads the entry.
// A node marking the row changed while another node was sending it lost its
// mark when the two copies merged, because the queue's rank kept the
// sender's copy whole. The row read `sent` and the change was never
// delivered. Two ScimClients instances, each with stores of its own over one
// claim register, stand for the nodes; a row reaches the other node through
// the merge the store is declared with. The entry is a number per node, and
// what a send read of it is recorded.
//
//   A  the change reaches the sender only after it has recorded `sent`: the
//      next sweep sends it, and one more sweep sends nothing
//   B  the change reaches the sender during the send: queued again at once
//   C  the changing node's clock is an hour behind: the same
//   D  an attempt covers only what was on the row before the read barrier,
//      but always what its own process queued; while the barrier fails a row
//      owing only another process's change waits, under one log line
//   E  an attempt taken over: what the first sender had covered is not taken
//      for what the second one read
//   F  a dead letter: a change queued at the other node shows as waiting, and
//      an operator's retry sends it once
//   G  a landed row past its retention that owes a change is sent, not
//      removed; one whose client is gone is removed
//   H  a row from a build before `changes` is judged by its times
//   I  a seeded fuzz: any three copies merge the same in any grouping and
//      either order, settled after one; the bound on sources drops no owed
//      change
//   J  the store is declared with the merge (`mergeRow`, `mergeOnApply`)
//   K  CONCURRENCY: thirty resources changed at both nodes while both sweep,
//      rows exchanged in a random order: each ends with its last change sent
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'scim_client_change_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const realms = require('../common/realms');
const HttpStatus = require('../common/http_status');
const outbound = require('../oauth-oidc/outbound_delivery');
const { ScimClients } = require('../scim/scim_client');

const CLIENT = { identifier: 'c1906', name: 'c1906',
                 baseUrl: 'https://sp.invalid/scim/v2' };

function canon(v) {
  log.debug("Entering canon().");
  log.debug("Leaving canon().");
  return JSON.stringify(v, function (_k, x) {
    if (x && typeof x === 'object' && !Array.isArray(x)) {
      const sorted = {};
      Object.keys(x).sort().forEach(function (k) {
        sorted[k] = x[k];
      });
      return sorted;
    }
    return x;
  });
}

// A seeded generator, so a failure is the same failure next time.
function seeded(seed) {
  log.debug("Entering seeded().");
  let x = seed >>> 0;
  log.debug("Leaving seeded().");
  return function (n) {
    x = (x * 1103515245 + 12345) >>> 0;
    return (x >>> 8) % n;
  };
}

// What the nodes share: the clock, the claims, and what was sent.
function world() {
  log.debug("Entering world().");
  const w = { ms: Date.now(), claims: new Map(), sent: [], client: CLIENT };
  w.claim = function (asked) {
    log.debug("Entering claim().");
    const key = asked.scope + '|' + asked.realm + '|' + asked.value;
    if (Number(w.claims.get(key)) > w.ms) {
      log.debug("Leaving claim(). Held.");
      return Promise.resolve({ ok: false, reason: 'held' });
    }
    w.claims.set(key, w.ms + asked.ttlMs);
    log.debug("Leaving claim().");
    return Promise.resolve({ ok: true, claimedAt: w.ms });
  };
  log.debug("Leaving world().");
  return w;
}

// One node: stores and entries of its own, over the shared claims. `skew` is
// how far its clock is from the store's.
function node(w, name, skew) {
  log.debug("Entering node(). " + name);
  const stores = { deliveries: realms.map(), links: realms.map(),
                   states: realms.map(), pauses: realms.map(),
                   keptOut: realms.map() };
  const n = { name: name, stores: stores, entries: {}, during: null,
              barrier: null, fail: null };
  n.clients = new ScimClients(Object.assign(ScimClients.defaultDeps(), {
    stores: stores,
    source: name,
    now: function () {
      return w.ms + (skew || 0);
    },
    catchUp: function () {
      return n.barrier ? n.barrier() : Promise.resolve(null);
    },
    cells: function () {
      return { isMulti: function () {
        return false;
      }, id: function () {
        return '';
      } };
    },
    audit: { audit: function () {
      return undefined;
    } },
    deliveryDeps: { claims: { claim: w.claim },
                    beforeSend: function () {
                      return Promise.resolve(null);
                    } }
  }));
  n.clients.get = function () {
    return w.client;
  };
  // The send: the entry is read, then the request takes a while.
  n.clients.sendRow = async function (row) {
    const read = n.entries[row.uuid];
    if (n.during) {
      await n.during(row);
    }
    if (n.fail) {
      return { ok: false, status: HttpStatus.BAD_REQUEST,
               judgement: n.fail };
    }
    w.sent.push({ node: name, uuid: row.uuid, value: read });
    return { ok: true, status: HttpStatus.OK, judgement: { ok: true } };
  };
  log.debug("Leaving node().");
  return n;
}

function rows(n) {
  log.debug("Entering rows().");
  log.debug("Leaving rows().");
  return n.stores.deliveries.realmMap(realms.currentId());
}

function rowId(uuid) {
  log.debug("Entering rowId().");
  log.debug("Leaving rowId().");
  return CLIENT.identifier + '|User|' + uuid;
}

function held(n, uuid) {
  log.debug("Entering held().");
  const row = rows(n).get(rowId(uuid));
  log.debug("Leaving held().");
  return row ? JSON.parse(JSON.stringify(row)) : null;
}

// Everything one node holds of a resource arriving at the other: the entry
// first, as the writer commits it, then the row through the store's merge.
function arrive(from, to, uuid) {
  log.debug("Entering arrive().");
  if (from.entries[uuid] !== undefined) {
    to.entries[uuid] = Math.max(Number(to.entries[uuid]) || 0,
                                from.entries[uuid]);
  }
  const row = held(from, uuid);
  if (row) {
    const merge = realms.handleFor('scimClient.deliveries').mergeRow;
    rows(to).set(row.id, merge(rows(to).get(row.id) || null, row));
  }
  log.debug("Leaving arrive().");
}

function change(n, uuid, value) {
  log.debug("Entering change().");
  n.entries[uuid] = value;
  n.clients.enqueue(CLIENT, 'User', uuid, uuid);
  log.debug("Leaving change().");
}

function valuesOf(w, uuid) {
  log.debug("Entering valuesOf().");
  log.debug("Leaving valuesOf().");
  return w.sent.filter(function (one) {
    return one.uuid === uuid;
  }).map(function (one) {
    return one.value;
  });
}

// A row queued at A and known at B, which will send it.
function queuedAtBoth(w, a, b, uuid) {
  log.debug("Entering queuedAtBoth().");
  change(a, uuid, 1);
  arrive(a, b, uuid);
  w.ms += 10;
  log.debug("Leaving queuedAtBoth().");
}

async function changeDuringSend(skew, early) {
  log.debug("Entering changeDuringSend().");
  const w = world();
  const a = node(w, 'node-a', skew);
  const b = node(w, 'node-b', 0);
  queuedAtBoth(w, a, b, 'u1');
  b.during = function () {
    b.during = null;
    w.ms += 5;
    change(a, 'u1', 2);
    if (early) {
      arrive(a, b, 'u1');
    }
    w.ms += 5;
    return Promise.resolve();
  };
  await b.clients.delivery.sweep();
  const landed = held(b, 'u1');
  arrive(a, b, 'u1');
  arrive(b, a, 'u1');
  w.ms += 10;
  await b.clients.delivery.sweep();
  const settled = held(b, 'u1');
  w.ms += 10;
  await b.clients.delivery.sweep();
  arrive(b, a, 'u1');
  await a.clients.delivery.sweep();
  log.debug("Leaving changeDuringSend().");
  return { landed: landed, settled: settled, sent: valuesOf(w, 'u1') };
}

async function sectionsABC(t) {
  log.debug("Entering sectionsABC().");
  const late = await changeDuringSend(0, false);
  t.check(late.landed.state === 'sent' && canon(late.sent) === '[1,2]' &&
          late.settled.state === 'sent' && !ScimClients.owes(late.settled),
          'A1. a change queued at another node during the send, arriving ' +
          'after `sent` was recorded, is sent by the next sweep, once',
          canon(late));
  const early = await changeDuringSend(0, true);
  t.check(early.landed.state === 'pending' && canon(early.sent) === '[1,2]',
          'B1. one that arrives during the send queues the row again as the ' +
          'attempt ends, and is sent once', canon(early));
  const behind = await changeDuringSend(-3600000, false);
  t.check(canon(behind.sent) === '[1,2]',
          'C1. the changing node\'s clock an hour behind the sender\'s: the ' +
          'same', canon(behind));
  log.debug("Leaving sectionsABC().");
}

async function sectionD(t) {
  log.debug("Entering sectionD().");
  const w = world();
  const a = node(w, 'node-a', 0);
  const b = node(w, 'node-b', 0);
  queuedAtBoth(w, a, b, 'd1');
  // The row's change arrives with the barrier, its entry does not: the row
  // must not claim to have covered it.
  b.barrier = function () {
    b.barrier = null;
    change(a, 'd1', 2);
    const entry = b.entries.d1;
    arrive(a, b, 'd1');
    b.entries.d1 = entry;
    return Promise.resolve({ caughtUp: true });
  };
  await b.clients.delivery.sweep();
  const after = held(b, 'd1');
  arrive(a, b, 'd1');
  w.ms += 10;
  await b.clients.delivery.sweep();
  t.check(after.state === 'pending' && canon(valuesOf(w, 'd1')) === '[1,2]',
          'D1. a change that reached the row after the sweep read it is not ' +
          'taken for covered', canon([after, w.sent]));
  const lines = [];
  b.clients.delivery.deps.log = Object.assign(Object.create(log), {
    warn: function (line) {
      lines.push(String(line));
    } });
  change(a, 'd2', 1);
  arrive(a, b, 'd2');
  // A row owing a change of B's own beside A's goes, once, and then waits.
  change(a, 'd4', 1);
  arrive(a, b, 'd4');
  change(b, 'd4', 2);
  b.barrier = function () {
    return Promise.resolve({ caughtUp: false, coordinating: true });
  };
  for (let i = 0; i < 6; i++) {
    w.ms += 10;
    await b.clients.delivery.sweep();
  }
  const waited = held(b, 'd2');
  const behind = lines.filter(function (line) {
    return line.indexOf('STS-SCIMC-0039') >= 0;
  });
  t.check(waited.state === 'pending' && waited.attempts === 0 &&
          valuesOf(w, 'd2').length === 0 && valuesOf(w, 'd4').length === 1,
          'D2. a barrier that keeps failing: a row owing only another ' +
          'process\'s change waits, and one owing its own is sent once, not ' +
          'at every sweep', canon([waited, w.sent]));
  t.check(behind.length === 1, 'D4. and six such sweeps are one log line ' +
          'with its code', canon(lines));
  b.barrier = function () {
    return Promise.resolve({ caughtUp: true, coordinating: true });
  };
  w.ms += 10;
  await b.clients.delivery.sweep();
  w.ms += 10;
  await b.clients.delivery.sweep();
  t.check(canon(valuesOf(w, 'd2')) === '[1]' &&
          valuesOf(w, 'd4').length === 2 &&
          ['d2', 'd4'].every(function (id) {
            return held(b, id).state === 'sent' &&
              !ScimClients.owes(held(b, id));
          }), 'D5. once it catches up, what waited is sent, once',
          canon(w.sent));
  change(a, 'd6', 1);
  arrive(a, b, 'd6');
  w.ms += 10;
  b.barrier = function () {
    return Promise.resolve({ caughtUp: false, coordinating: false });
  };
  await b.clients.delivery.sweep();
  t.check(held(b, 'd6').state === 'sent' &&
          !ScimClients.owes(held(b, 'd6')),
          'D6. a process that shares no store is never behind',
          canon(held(b, 'd6')));
  change(b, 'd3', 1);
  w.ms += 10;
  b.barrier = function () {
    b.barrier = null;
    change(b, 'd3', 2);
    return Promise.resolve({ caughtUp: true });
  };
  await b.clients.delivery.sweep();
  const own = held(b, 'd3');
  w.ms += 10;
  await b.clients.delivery.sweep();
  t.check(own.state === 'sent' && canon(valuesOf(w, 'd3')) === '[2]',
          'D3. a change the sending process queued itself before the ' +
          'attempt is covered by it, and not sent twice',
          canon([own, valuesOf(w, 'd3')]));
  log.debug("Leaving sectionD().");
}

async function sectionE(t) {
  log.debug("Entering sectionE().");
  const w = world();
  const a = node(w, 'node-a', 0);
  const b = node(w, 'node-b', 0);
  // A sends its second change and stalls past its lease; B, which has seen
  // only the first, takes the attempt over.
  queuedAtBoth(w, a, b, 'e1');
  change(a, 'e1', 2);
  let release = null;
  let started = null;
  const sending = new Promise(function (resolve) {
    started = resolve;
  });
  a.during = function () {
    started();
    return new Promise(function (resolve) {
      release = resolve;
    });
  };
  const stalled = a.clients.delivery.sweep();
  await sending;
  w.ms += a.clients.delivery.leaseMs() + 1000;
  await b.clients.delivery.sweep();
  const first = valuesOf(w, 'e1').slice();
  arrive(a, b, 'e1');
  const merged = held(b, 'e1');
  w.ms += 10;
  await b.clients.delivery.sweep();
  const all = valuesOf(w, 'e1').slice();
  release();
  await stalled;
  t.check(canon(first) === '[1]' && merged.state === 'sent' &&
          ScimClients.owes(merged) && canon(all) === '[1,2]',
          'E1. an attempt taken over by a node that had not seen the ' +
          'change: the first sender\'s record of it is not believed, and ' +
          'the change is sent', canon([first, merged, all]));
  log.debug("Leaving sectionE().");
}

async function sectionF(t) {
  log.debug("Entering sectionF().");
  const w = world();
  const a = node(w, 'node-a', 0);
  const b = node(w, 'node-b', 0);
  queuedAtBoth(w, a, b, 'f1');
  b.fail = { ok: false, retry: false, code: 'STS-SCIMC-0007', why: 'no' };
  b.during = function () {
    b.during = null;
    change(a, 'f1', 2);
    return Promise.resolve();
  };
  await b.clients.delivery.sweep();
  const plain = b.clients.delivery.view(rows(b).get(rowId('f1')));
  arrive(a, b, 'f1');
  const dead = held(b, 'f1');
  const waiting = b.clients.delivery.view(rows(b).get(rowId('f1')));
  b.fail = null;
  w.ms += 10;
  const retried = b.clients.delivery.retry(rowId('f1'), 'tester', 'SCIM');
  // The retry dispatches by itself; a sweep beside it settles the row.
  for (let i = 0; i < 20 && held(b, 'f1').state === 'pending'; i++) {
    await new Promise(function (resolve) {
      setImmediate(resolve);
    });
  }
  w.ms += 10;
  await b.clients.delivery.sweep();
  t.check(plain.pendingChange === false && dead.state === 'dead' &&
          waiting.pendingChange === true && retried.ok === true &&
          canon(valuesOf(w, 'f1')) === '[2]' &&
          held(b, 'f1').state === 'sent',
          'F1. a dead letter changed at the other node says a change is ' +
          'waiting, stays dead, and an operator\'s retry sends it once',
          canon([plain, waiting, retried, w.sent]));
  log.debug("Leaving sectionF().");
}

async function sectionG(t) {
  log.debug("Entering sectionG().");
  const w = world();
  const a = node(w, 'node-a', 0);
  const old = function (uuid, owed) {
    const row = Object.assign(outbound.freshFields(1000), {
      id: rowId(uuid), realm: realms.currentId(),
      clientId: CLIENT.identifier, type: 'User', uuid: uuid, name: uuid,
      state: 'sent', attempts: 1, fenceAt: 1000, lastAttemptAt: 1000,
      changes: { 'node-x': owed ? 2000 : 900 },
      covered: { 'node-x': 900 } });
    rows(a).set(row.id, row);
    a.entries[uuid] = 7;
  };
  old('g1', true);
  old('g2', false);
  await a.clients.delivery.sweep();
  t.check(canon(valuesOf(w, 'g1')) === '[7]' &&
          held(a, 'g1').state === 'sent' && held(a, 'g2') === null &&
          valuesOf(w, 'g2').length === 0,
          'G1. a landed row past its retention is sent when it owes a ' +
          'change, and removed when it owes none',
          canon([held(a, 'g1'), held(a, 'g2')]));
  old('g3', true);
  w.client = null;
  await a.clients.delivery.sweep();
  t.check(held(a, 'g3') === null && valuesOf(w, 'g3').length === 0,
          'G2. and removed, whatever it owes, once its client is gone',
          canon(held(a, 'g3')));
  log.debug("Leaving sectionG().");
}

function sectionH(t) {
  log.debug("Entering sectionH().");
  const older = { state: 'sent', changedAt: 50, lastAttemptAt: 40 };
  const landed = { state: 'sent', changedAt: 30, lastAttemptAt: 40 };
  t.check(ScimClients.owes(older) && !ScimClients.owes(landed),
          'H1. a row from a build before `changes` is judged by its times',
          canon([older, landed]));
  log.debug("Leaving sectionH().");
}

function fuzzed(pick, i) {
  log.debug("Entering fuzzed().");
  const c = { generation: 1 + pick(2), attempts: pick(3), fenceAt: pick(3),
              state: ['pending', 'sent', 'dead'][pick(3)],
              // Unique, as two writes of one row in practice are.
              updatedAt: 100 + i };
  if (pick(5)) {
    c.changes = {};
    c.covered = {};
    ['p', 'q', 'r'].forEach(function (s) {
      if (pick(3)) {
        c.changes[s] = 1 + pick(5);
      }
      if (pick(2)) {
        c.covered[s] = 1 + pick(5);
      }
    });
    c.changedAt = pick(9);
  }
  log.debug("Leaving fuzzed().");
  return c;
}

function sectionI(t) {
  log.debug("Entering sectionI().");
  const merge = ScimClients.mergeDelivery;
  const pick = seeded(1906);
  const plain = function (r) {
    // A row with no `changes` is left as it was, its `changedAt` with it.
    const copy = Object.assign({}, r);
    if (!copy.changes) {
      delete copy.changedAt;
    }
    return canon(copy);
  };
  const failures = { assoc: 0, commute: 0, settled: 0, lost: 0 };
  for (let i = 0; i < 20000; i++) {
    const a = fuzzed(pick, 3 * i);
    const b = fuzzed(pick, 3 * i + 1);
    const c = fuzzed(pick, 3 * i + 2);
    if (plain(merge(merge(a, b), c)) !== plain(merge(a, merge(b, c)))) {
      failures.assoc += 1;
    }
    const ab = merge(a, b);
    if (plain(ab) !== plain(merge(b, a))) {
      failures.commute += 1;
    }
    if (plain(merge(ab, ab)) !== plain(ab) ||
        plain(merge(a, ab)) !== plain(ab) ||
        plain(merge(ab, b)) !== plain(ab)) {
      failures.settled += 1;
    }
    [a, b].forEach(function (one) {
      Object.keys(one.changes || {}).forEach(function (s) {
        if (!(ab.changes[s] >= one.changes[s])) {
          failures.lost += 1;
        }
      });
    });
  }
  t.check(canon(failures) ===
          canon({ assoc: 0, commute: 0, settled: 0, lost: 0 }),
          'I1. twenty thousand triples of copies: the merge is associative, ' +
          'the same from either side, settled after one, and drops no ' +
          'change', canon(failures));
  const many = { generation: 1, attempts: 1, fenceAt: 5, state: 'sent',
                 updatedAt: 5, changes: {}, covered: {} };
  for (let i = 0; i < 90; i++) {
    many.changes['s' + i] = 1000 + i;
    many.covered['s' + i] = i < 3 ? 1 : 1000 + i;
  }
  const bounded = merge(many, { generation: 1, attempts: 0, fenceAt: 0,
                                state: 'pending', updatedAt: 1,
                                changes: { late: 9 } });
  t.check(Object.keys(bounded.changes).length === 64 &&
          ['s0', 's1', 's2', 'late', 's89'].every(function (s) {
            return bounded.changes[s] > 0;
          }) && ScimClients.owes(bounded),
          'I2. past the bound on sources the oldest covered ones go, never ' +
          'one still owed', canon(Object.keys(bounded.changes)));
  log.debug("Leaving sectionI().");
}

function sectionJ(t) {
  log.debug("Entering sectionJ().");
  const handle = realms.handleFor('scimClient.deliveries') || {};
  const sent = { generation: 1, attempts: 1, fenceAt: 9, state: 'sent',
                 updatedAt: 9, changes: { a: 1 }, covered: { a: 1 } };
  const changed = { generation: 1, attempts: 0, fenceAt: 0, updatedAt: 5,
                    state: 'pending', changes: { a: 2 } };
  const merged = typeof handle.mergeRow === 'function'
    ? handle.mergeRow(sent, changed) : {};
  t.check(handle.mergeOnApply === true && merged.state === 'sent' &&
          ScimClients.owes(merged),
          'J1. the deliveries are declared with the merge, and merge what ' +
          'arrives into what is held', canon(merged));
  log.debug("Leaving sectionJ().");
}

async function sectionK(t) {
  log.debug("Entering sectionK().");
  const w = world();
  const a = node(w, 'node-a', 0);
  const b = node(w, 'node-b', -700);
  const pick = seeded(19060);
  const last = {};
  const ids = [];
  let value = 0;
  for (let i = 0; i < 30; i++) {
    ids.push('k' + i);
  }
  const step = async function (uuid) {
    const at = pick(2) ? a : b;
    if (pick(3) === 0) {
      // A write at either node is of the one entry, so it is the newest.
      value += 1;
      last[uuid] = value;
      change(at, uuid, value);
    }
    if (pick(2)) {
      arrive(at, at === a ? b : a, uuid);
    }
    w.ms += pick(4);
    await Promise.resolve();
  };
  a.during = b.during = function () {
    return step(ids[pick(ids.length)]);
  };
  for (let round = 0; round < 40; round++) {
    for (let i = 0; i < 10; i++) {
      await step(ids[pick(ids.length)]);
    }
    await Promise.all([a.clients.delivery.sweep(),
                       b.clients.delivery.sweep()]);
    w.ms += 50;
  }
  a.during = b.during = null;
  let rounds = 0;
  const unsettled = function () {
    return ids.filter(function (id) {
      const row = held(a, id);
      return row && (row.state !== 'sent' || ScimClients.owes(row));
    });
  };
  do {
    ids.forEach(function (id) {
      arrive(a, b, id);
      arrive(b, a, id);
    });
    w.ms += a.clients.delivery.leaseMs() + 1000;
    await Promise.all([a.clients.delivery.sweep(),
                       b.clients.delivery.sweep()]);
    ids.forEach(function (id) {
      arrive(a, b, id);
      arrive(b, a, id);
    });
    rounds += 1;
  } while (unsettled().length && rounds < 20);
  const wrong = Object.keys(last).filter(function (id) {
    return valuesOf(w, id).pop() !== last[id];
  });
  t.check(value > 50 && Object.keys(last).length > 20 &&
          wrong.length === 0 && unsettled().length === 0,
          'K1. thirty resources changed at both nodes while both sweep: ' +
          'each one\'s last change is the last thing sent, and the queue ' +
          'settles', canon({ changes: value, sent: w.sent.length,
                             rounds: rounds, wrong: wrong,
                             unsettled: unsettled() }));
  log.debug("Leaving sectionK().");
}

async function run(t) {
  log.debug("Entering run().");
  await sectionsABC(t);
  await sectionD(t);
  await sectionE(t);
  await sectionF(t);
  await sectionG(t);
  sectionH(t);
  sectionI(t);
  sectionJ(t);
  await sectionK(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'scim_client_change_nodes',
  describe: 'an outbound SCIM delivery changed at one node while another ' +
            'sends it: the change is sent, whenever and in whatever order ' +
            'the two copies meet (#1906)',
  run: run
};
