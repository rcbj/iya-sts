// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: scim_client_pause_nodes.js
//
// ===========================================================================
// AN OUTBOUND SCIM CLIENT'S PAUSE, RECORDED AT TWO NODES (#2881, #1590).
//
// `scim/scim_client.ts` read the pause (`failures`, `pausedUntil`, `probe`),
// changed it and wrote it back whole, in `scimClient.pause` (a service
// deployed as cells) and on `scimClient.state` (a service of one cell,
// beside the last reconciliation). Two nodes recording a failure and a
// success at once each wrote its copy over the other's: a success undone by
// a failure counted on a copy from before it, or a failure count lost.
// Two ScimClients instances, each with stores of its own, stand for the
// nodes; a row reaches the other node through the stores' `mergeRow`.
//
//   A  one cell: the probe's success at one node and a failure at the other
//      on a copy from before it: the success stands, merged either way, and
//      neither node holds a delivery
//   B  one run, two nodes failing: the larger count and the later end stand
//   C  the state row: a reconciliation at one node and a failure at the
//      other both stand; the later reconciliation is kept
//   D  cells: the same as A on the shared `scimClient.pause` row
//   E  a seeded fuzz: any three copies merge the same in any grouping,
//      either order, and settled after one
//   F  both stores are declared with the merge (`mergeRow`, `mergeOnApply`)
//   G  CONCURRENCY: twenty clients, a success at one node and a failure at
//      the other for each, merged in a random order: none left paused
//   H  the console's deliver-now lifts the pause by ending its run, as the
//      probe's success does: merged with the stored row either way round,
//      and with a failure the other node counted on its older copy, the
//      pause is lifted, in one cell and in cells
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'scim_client_pause_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const realms = require('../common/realms');
const { ScimClients } = require('../scim/scim_client');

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

// One node: stores of its own, a shared clock, and whether the service is
// deployed as cells.
function node(clock, multi, cellId) {
  log.debug("Entering node().");
  const stores = { deliveries: realms.map(), links: realms.map(),
                   states: realms.map(), pauses: realms.map(),
                   keptOut: realms.map() };
  const clients = new ScimClients(Object.assign(ScimClients.defaultDeps(), {
    stores: stores,
    now: function () {
      return clock.ms;
    },
    cells: function () {
      return { isMulti: function () {
        return multi;
      }, id: function () {
        return multi ? cellId : '';
      } };
    }
  }));
  log.debug("Leaving node().");
  return { clients: clients, stores: stores, multi: multi };
}

// The store a node keeps the pause in.
function pauseStore(n) {
  log.debug("Entering pauseStore().");
  log.debug("Leaving pauseStore().");
  return (n.multi ? n.stores.pauses : n.stores.states)
    .realmMap(realms.currentId());
}

// What a node holds for a client, as a plain copy.
function held(n, clientId) {
  log.debug("Entering held().");
  const row = pauseStore(n).get(clientId);
  log.debug("Leaving held().");
  return row ? JSON.parse(JSON.stringify(row)) : null;
}

// A row arriving from the other node, merged into what this one holds, as
// the store's `mergeOnApply` does.
function arrive(n, clientId, row) {
  log.debug("Entering arrive().");
  const map = pauseStore(n);
  map.set(clientId, ScimClients.mergePause(map.get(clientId) || null, row));
  log.debug("Leaving arrive().");
}

function row(clientId, id) {
  log.debug("Entering row().");
  log.debug("Leaving row().");
  return { realm: realms.currentId(), clientId: clientId, id: id };
}

// A client paused by two failures at A, the row copied to B.
function pausedAtBoth(a, b, clock, clientId) {
  log.debug("Entering pausedAtBoth().");
  a.clients.notePause(row(clientId, 'r1'), true, false, 0);
  clock.ms += 10;
  a.clients.notePause(row(clientId, 'r1'), true, false, 0);
  arrive(b, clientId, held(a, clientId));
  clock.ms += 10;
  log.debug("Leaving pausedAtBoth().");
}

// The probe's success at A; a failure at B on its copy from before it.
function successBesideFailure(a, b, clock, clientId) {
  log.debug("Entering successBesideFailure().");
  a.clients.notePause(row(clientId, 'r1'), false, true, 0);
  clock.ms += 5;
  b.clients.notePause(row(clientId, 'r2'), true, false, 0);
  log.debug("Leaving successBesideFailure().");
}

function sectionA(t) {
  log.debug("Entering sectionA().");
  const clock = { ms: Date.now() };
  const a = node(clock, false, '');
  const b = node(clock, false, '');
  pausedAtBoth(a, b, clock, 'a1');
  const before = held(b, 'a1');
  successBesideFailure(a, b, clock, 'a1');
  const atA = held(a, 'a1');
  const atB = held(b, 'a1');
  const merged = [ScimClients.mergePause(atA, atB),
                  ScimClients.mergePause(atB, atA)];
  arrive(a, 'a1', atB);
  arrive(b, 'a1', atA);
  const holds = [a.clients.holdUntil(row('a1', 'r3'), clock.ms),
                 b.clients.holdUntil(row('a1', 'r3'), clock.ms)];
  t.check(before.failures === 2 && atB.failures === 3 &&
          merged.every(function (m) {
            return m.failures === 0 && m.pausedUntil === 0 && m.run === 1;
          }) && canon(merged[0]) === canon(merged[1]) &&
          holds[0] === 0 && holds[1] === 0,
          'A1. one cell: the probe\'s success at one node and a failure ' +
          'counted at the other on a copy from before it: the success ' +
          'stands, merged either way, and neither node holds a delivery',
          canon([merged, holds]));
  log.debug("Leaving sectionA().");
}

function sectionB(t) {
  log.debug("Entering sectionB().");
  const clock = { ms: Date.now() };
  const a = node(clock, false, '');
  const b = node(clock, false, '');
  pausedAtBoth(a, b, clock, 'b1');
  // A counts two more failures, B one, each on its own copy.
  a.clients.notePause(row('b1', 'r1'), true, false, 0);
  a.clients.notePause(row('b1', 'r1'), true, false, 60000);
  clock.ms += 10;
  b.clients.notePause(row('b1', 'r2'), true, false, 3600000);
  const atA = held(a, 'b1');
  const atB = held(b, 'b1');
  const m = ScimClients.mergePause(atA, atB);
  const n = ScimClients.mergePause(atB, atA);
  t.check(atA.failures === 4 && atB.failures === 3 && m.failures === 4 &&
          m.pausedUntil === Math.max(atA.pausedUntil, atB.pausedUntil) &&
          m.pausedUntil === atB.pausedUntil && m.probe === atB.probe &&
          canon(m) === canon(n),
          'B1. one run, two nodes failing: the larger count, the later end ' +
          'and the later probe stand, either way', canon([atA, atB, m]));
  log.debug("Leaving sectionB().");
}

function sectionC(t) {
  log.debug("Entering sectionC().");
  const clock = { ms: Date.now() };
  const a = node(clock, false, '');
  const b = node(clock, false, '');
  pausedAtBoth(a, b, clock, 'c1');
  // A reconciles, writing its state row whole; B counts a failure.
  a.clients.writeState(realms.currentId(), 'c1',
                       { lastReconcileAt: clock.ms,
                         lastReconcile: { ok: true, n: 1 } });
  clock.ms += 5;
  b.clients.notePause(row('c1', 'r2'), true, false, 0);
  const atA = held(a, 'c1');
  const atB = held(b, 'c1');
  const m = ScimClients.mergePause(atA, atB);
  const n = ScimClients.mergePause(atB, atA);
  // A later reconciliation at B is the one kept.
  clock.ms += 5;
  b.clients.writeState(realms.currentId(), 'c1',
                       { lastReconcileAt: clock.ms,
                         lastReconcile: { ok: false, n: 2 } });
  const later = ScimClients.mergePause(held(a, 'c1'), held(b, 'c1'));
  t.check(m.failures === 3 && m.lastReconcile && m.lastReconcile.n === 1 &&
          m.lastReconcileAt === atA.lastReconcileAt &&
          canon(m) === canon(n) && later.lastReconcile.n === 2,
          'C1. the state row: a reconciliation at one node and a failure ' +
          'at the other both stand; the later reconciliation is kept',
          canon([m, later]));
  log.debug("Leaving sectionC().");
}

function sectionD(t) {
  log.debug("Entering sectionD().");
  const clock = { ms: Date.now() };
  const a = node(clock, true, 'cell-a');
  const b = node(clock, true, 'cell-b');
  pausedAtBoth(a, b, clock, 'd1');
  successBesideFailure(a, b, clock, 'd1');
  const atA = held(a, 'd1');
  const atB = held(b, 'd1');
  const m = ScimClients.mergePause(atA, atB);
  const n = ScimClients.mergePause(atB, atA);
  t.check(atB.failures === 3 && m.failures === 0 && m.pausedUntil === 0 &&
          m.probe === '' && canon(m) === canon(n) &&
          !b.stores.states.realmMap(realms.currentId()).get('d1'),
          'D1. cells: the same on the shared scimClient.pause row',
          canon([atA, atB, m]));
  log.debug("Leaving sectionD().");
}

function sectionE(t) {
  log.debug("Entering sectionE().");
  const merge = ScimClients.mergePause;
  const pick = seeded(2881);
  const copy = function () {
    const c = {};
    if (pick(4)) {
      c.run = pick(3);
    }
    if (pick(4)) {
      c.failures = pick(5);
    }
    if (pick(4)) {
      c.pausedUntil = pick(3) ? 1000 + pick(4) : 0;
    }
    if (pick(3)) {
      c.probe = ['', 'r1', 'r2', 'x#r1'][pick(4)];
      c.probeAt = pick(3) ? 500 + pick(3) : 0;
    }
    if (pick(2)) {
      c.lastReconcileAt = pick(3) ? 700 + pick(3) : 0;
      c.lastReconcile = pick(3) ? { n: pick(3) } : null;
    }
    return c;
  };
  const failures = { assoc: 0, commute: 0, settled: 0 };
  for (let i = 0; i < 20000; i++) {
    const a = copy();
    const b = copy();
    const c = copy();
    if (canon(merge(merge(a, b), c)) !== canon(merge(a, merge(b, c)))) {
      failures.assoc += 1;
    }
    if (canon(merge(a, b)) !== canon(merge(b, a))) {
      failures.commute += 1;
    }
    const ab = merge(a, b);
    if (canon(merge(ab, ab)) !== canon(ab) ||
        canon(merge(a, ab)) !== canon(ab) ||
        canon(merge(b, ab)) !== canon(ab)) {
      failures.settled += 1;
    }
  }
  t.check(failures.assoc === 0 && failures.commute === 0 &&
          failures.settled === 0,
          'E1. twenty thousand triples of copies, older builds\' rows with ' +
          'no run among them: the merge is associative, the same from ' +
          'either side, and settled after one', JSON.stringify(failures));
  log.debug("Leaving sectionE().");
}

function sectionF(t) {
  log.debug("Entering sectionF().");
  const older = { failures: 3, pausedUntil: 9000, probe: 'r2', probeAt: 50,
                  run: 0 };
  const newer = { failures: 0, pausedUntil: 0, probe: '', probeAt: 0,
                  run: 1 };
  const declared = ['scimClient.state', 'scimClient.pause'].map(
    function (name) {
      const handle = realms.handleFor(name) || {};
      const merged = typeof handle.mergeRow === 'function'
        ? handle.mergeRow(newer, older) : null;
      return { name: name, mergeOnApply: handle.mergeOnApply === true,
               merged: merged && merged.failures === 0 && merged.run === 1 };
    });
  t.check(declared.every(function (d) {
    return d.mergeOnApply && d.merged;
  }), 'F1. both pause stores are declared with the merge, and merge what ' +
      'arrives into what is held', canon(declared));
  log.debug("Leaving sectionF().");
}

function sectionG(t) {
  log.debug("Entering sectionG().");
  const clock = { ms: Date.now() };
  const a = node(clock, false, '');
  const b = node(clock, false, '');
  const pick = seeded(1590);
  const ids = [];
  for (let i = 0; i < 20; i++) {
    ids.push('g' + i);
    pausedAtBoth(a, b, clock, 'g' + i);
  }
  ids.forEach(function (id) {
    successBesideFailure(a, b, clock, id);
  });
  // Each node hears of the other's row, in an order of its own.
  const order = ids.slice().sort(function () {
    return pick(3) - 1;
  });
  order.forEach(function (id) {
    arrive(a, id, held(b, id));
  });
  ids.forEach(function (id) {
    arrive(b, id, held(a, id));
  });
  const paused = ids.filter(function (id) {
    return held(a, id).failures || held(b, id).failures ||
      canon(held(a, id)) !== canon(held(b, id));
  });
  t.check(paused.length === 0,
          'G1. twenty clients, a success at one node and a failure at the ' +
          'other for each: none is left paused, and both nodes agree',
          canon(paused));
  log.debug("Leaving sectionG().");
}

async function sectionH(t) {
  log.debug("Entering sectionH().");
  for (const multi of [false, true]) {
    const clock = { ms: Date.now() };
    const a = node(clock, multi, 'cell-a');
    const b = node(clock, multi, 'cell-b');
    // The console's act at A, on a client the test stands in for.
    a.clients.get = function (id) {
      return { identifier: id, name: id };
    };
    a.clients.deliverSoon = function () {
      return undefined;
    };
    pausedAtBoth(a, b, clock, 'h1');
    const stored = held(a, 'h1');
    const answer = await a.clients.actHere({ action: 'deliver-now',
                                             id: 'h1' });
    const lifted = held(a, 'h1');
    // B goes on failing on its copy from before the lift.
    b.clients.notePause(row('h1', 'r2'), true, false, 0);
    const atB = held(b, 'h1');
    const merged = [ScimClients.mergePause(lifted, stored),
                    ScimClients.mergePause(stored, lifted),
                    ScimClients.mergePause(lifted, atB),
                    ScimClients.mergePause(atB, lifted)];
    arrive(a, 'h1', atB);
    arrive(b, 'h1', lifted);
    const holds = [a.clients.holdUntil(row('h1', 'r3'), clock.ms),
                   b.clients.holdUntil(row('h1', 'r3'), clock.ms)];
    t.check(answer.ok === true && stored.failures === 2 &&
            atB.failures === 3 && merged.every(function (m) {
              return m.failures === 0 && m.pausedUntil === 0 &&
                     m.run === Number(stored.run || 0) + 1;
            }) && holds[0] === 0 && holds[1] === 0,
            'H' + (multi ? '2' : '1') + '. ' +
            (multi ? 'cells' : 'one cell') + ': the console\'s ' +
            'deliver-now lifts the pause, merged with the stored row ' +
            'either way round and with a failure the other node counted ' +
            'on its older copy, and neither node holds a delivery',
            canon([answer.ok, stored, lifted, atB, merged, holds]));
  }
  log.debug("Leaving sectionH().");
}

async function run(t) {
  log.debug("Entering run().");
  sectionA(t);
  sectionB(t);
  sectionC(t);
  sectionD(t);
  sectionE(t);
  sectionF(t);
  sectionG(t);
  await sectionH(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'scim_client_pause_nodes',
  describe: 'an outbound SCIM client\'s pause recorded at two nodes: a ' +
            'success is not undone by a failure counted on an older copy, ' +
            'no failure count is lost, and the last reconciliation beside ' +
            'it stands (#2881, #1590)',
  run: run
};
