// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: conditional_access_nodes.js
//
// ===========================================================================
// WHAT TWO NODES WRITE ABOUT ONE PERSON'S CONDITIONAL ACCESS ALL STANDS
// (#1396).
//
// A person's signals and their stored session caps are rows two nodes both
// write: one records a CAEP or RISC type while the other records another or
// an administrator clears them, one stores a cap while the other lifts it.
// So both rows are MERGED (`CaStore.mergeSignals()`,
// `CaStore.mergeRestrictions()`), on a generation counter rather than a
// clock, and the merge is the same from either side.
//
//   A  the merges: the same from either side, settled after one, a clear
//      wiping what came before it, a lift outranking a cap of its
//      generation
//   B  a signal here beside another type at the other node: both kept, here
//      and in the store
//   C  a clear at the other node beside a signal here recorded before it:
//      the clear stands; one recorded after it is kept
//   C2 SKEWED CLOCKS: the other node's clock is ahead, so its clear
//      carries a later instant than a signal this node records after
//      seeing it; the signal is kept, because a clear is a generation
//      and not an instant (#1396 re-review)
//   D  a lift at the other node beside a stale cap stored here: the lift
//      stands
//   E  CONCURRENCY: twenty people, each signalled here while the other node
//      records another type: no type is lost
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'conditional_access_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const SIGNALS = 'conditionalAccess.signals';
const RESTRICTIONS = 'conditionalAccess.restrictions';
const ASSERTIONS = 12;

function text(row) {
  log.debug("Entering text().");
  log.debug("Leaving text().");
  return JSON.stringify(row);
}

function settled(merge, copies) {
  log.debug("Entering settled().");
  const bad = [];
  copies.forEach(function (a, i) {
    copies.forEach(function (b, j) {
      const ab = merge(a, b);
      if (text(merge(b, a)) !== text(ab) || text(merge(ab, a)) !== text(ab) ||
          text(merge(b, ab)) !== text(ab) || ab === a || ab === b) {
        bad.push(i + '/' + j);
      }
    });
  });
  log.debug("Leaving settled().");
  return bad;
}

function sectionA(t, store) {
  log.debug("Entering sectionA().");
  const at = function (when, epoch) {
    return { at: when, epoch: epoch };
  };
  const signalCopies = [
    { types: { x: at(10, 0) }, epoch: 0, gen: 1 },
    { types: { y: at(20, 0) }, epoch: 0, gen: 1 },
    { types: { x: at(30, 0), y: at(5, 0) }, epoch: 0, gen: 2 },
    { types: {}, epoch: 1, gen: 3, changedAt: 25 },
    // Recorded under the clear, at an instant BEFORE the clear's own.
    { types: { z: at(4, 1) }, epoch: 1, gen: 4 },
    // A row written before epochs.
    { types: { x: 10 }, clearedAt: 0, gen: 1 },
    {}];
  const bad = settled(store.mergeSignals, signalCopies);
  t.check(!bad.length, 'A. the signal merge is the same from either side ' +
          'and settled after one', bad.join(' '));
  const cleared = store.mergeSignals(
    store.mergeSignals(signalCopies[2], signalCopies[3]), signalCopies[4]);
  t.equal(Object.keys(cleared.types).sort().join(), 'z',
          'A. a clear wipes every type recorded before it and keeps one ' +
          'recorded under it, whatever the instants say');
  const capCopies = [
    { maxAgeSeconds: 50, policies: [{ id: 'p', revision: 'r1' }], gen: 1,
      at: 1 },
    { maxAgeSeconds: 30, policies: [{ id: 'p', revision: 'r1' }], gen: 1,
      at: 2 },
    { cleared: true, gen: 1, at: 3 },
    { cleared: true, gen: 2, at: 1 },
    { maxAgeSeconds: 10, policies: [], gen: 3, at: 0 }];
  const capBad = settled(store.mergeRestrictions, capCopies);
  t.check(!capBad.length, 'A. the restriction merge is the same from either ' +
          'side and settled after one', capBad.join(' '));
  t.check(store.mergeRestrictions(capCopies[0], capCopies[2]).cleared ===
            true &&
          store.mergeRestrictions(capCopies[4], capCopies[3])
            .maxAgeSeconds === 10,
          'A. a lift outranks a cap of its generation, and a later cap ' +
          'outranks the lift');
  log.debug("Leaving sectionA().");
}

async function body(t, node) {
  log.debug("Entering body().");
  const store = require('../conditional-access/ca_store');
  sectionA(t, store);
  const now = Date.now();
  const DAY = 86400000;
  let made = 0;
  const person = function () {
    made += 1;
    return 'uuid-node-' + made;
  };
  // What the other node commits over the row as it is stored.
  const there = function (handle, key, change) {
    node.write(handle, key, change(node.stored(handle, key)));
  };

  // B.
  const both = person();
  store.noteSignal(both, 'session-revoked', now);
  await node.minted.flush();
  there(SIGNALS, both, function (row) {
    row.types['credential-change'] = { at: now + 1, epoch: row.epoch };
    row.gen = row.gen + 1;
    return row;
  });
  await node.arrives(SIGNALS, both);
  store.noteSignal(both, 'token-claims-change', now + 2);
  await node.minted.flush();
  const kept = Object.keys(node.stored(SIGNALS, both).types).sort().join();
  t.equal(kept, 'credential-change,session-revoked,token-claims-change',
          'B. a signal here beside another type at the other node: both ' +
          'kept in the store');
  t.equal(store.signals(both, now + 3, DAY).types.slice().sort().join(),
          kept, 'B. and here');

  // C.
  const wiped = person();
  store.noteSignal(wiped, 'session-revoked', now);
  await node.minted.flush();
  there(SIGNALS, wiped, function (row) {
    return { types: {}, epoch: row.epoch + 1, gen: row.gen + 1,
             changedAt: now + 5 };
  });
  // Recorded here from the copy read before the clear arrived.
  store.noteSignal(wiped, 'account-disabled', now + 1);
  await node.minted.flush();
  await node.arrives(SIGNALS, wiped);
  t.equal(store.signals(wiped, now + 6, DAY).types.length, 0,
          'C. a clear at the other node stands over signals recorded ' +
          'before it here');
  store.noteSignal(wiped, 'credential-change', now + 7);
  await node.minted.flush();
  t.equal(Object.keys(node.stored(SIGNALS, wiped).types).join(),
          'credential-change', 'C. and one recorded after it is kept');

  // C2.
  const skewed = person();
  store.noteSignal(skewed, 'session-revoked', now);
  await node.minted.flush();
  // The other node's clock is 5 ms ahead of this one's.
  there(SIGNALS, skewed, function (row) {
    return { types: {}, epoch: row.epoch + 1, gen: row.gen + 1,
             changedAt: now + 5 };
  });
  await node.arrives(SIGNALS, skewed);
  // Seen the clear; this node's clock says it is still earlier.
  store.noteSignal(skewed, 'credential-change', now + 1);
  await node.minted.flush();
  t.equal(store.signals(skewed, now + 2, DAY).types.join(),
          'credential-change', 'C2. a signal recorded after a clear this ' +
          'node had seen is kept, though the clear\'s clock was ahead');
  t.equal(Object.keys(node.stored(SIGNALS, skewed).types).join(),
          'credential-change', 'C2. in the store as well');

  // D.
  const key = store.restrictionKey(person(), 'user', 'app:wiki');
  store.setRestriction(key, { maxAgeSeconds: 50,
    policies: [{ id: 'p', revision: 'r1' }] }, now);
  await node.minted.flush();
  there(RESTRICTIONS, key, function (row) {
    return { cleared: true, gen: row.gen + 1, at: now + 1 };
  });
  // Stored here from the copy read before the lift arrived.
  store.setRestriction(key, { maxAgeSeconds: 40,
    policies: [{ id: 'p', revision: 'r1' }] }, now + 2);
  await node.minted.flush();
  await node.arrives(RESTRICTIONS, key);
  t.check(store.restriction(key) === null &&
          node.stored(RESTRICTIONS, key).cleared === true,
          'D. a lift at the other node stands over a stale cap stored here',
          JSON.stringify([store.restriction(key),
                          node.stored(RESTRICTIONS, key)]));

  // E.
  const many = [];
  for (let i = 0; i < 20; i += 1) {
    const one = person();
    store.noteSignal(one, 'session-revoked', now);
    many.push(one);
  }
  await node.minted.flush();
  await Promise.all(many.map(async function (one, i) {
    await new Promise(function (resolve) { setTimeout(resolve, i % 5); });
    there(SIGNALS, one, function (row) {
      row.types['risc-' + i] = { at: now + 1, epoch: row.epoch };
      row.gen = row.gen + 1;
      return row;
    });
    store.noteSignal(one, 'caep-' + i, now + 2);
    await (i % 3 ? node.minted.flush() : node.arrives(SIGNALS, one));
  }));
  await node.minted.flush();
  await Promise.all(many.map(function (one) {
    return node.arrives(SIGNALS, one);
  }));
  const lost = many.filter(function (one, i) {
    const here = store.signals(one, now + 3, DAY).types;
    const stored = Object.keys(node.stored(SIGNALS, one).types);
    return [here, stored].some(function (list) {
      return list.indexOf('risc-' + i) < 0 || list.indexOf('caep-' + i) < 0 ||
        list.indexOf('session-revoked') < 0;
    });
  });
  t.check(!lost.length, 'E. of twenty people at once, no type is lost here ' +
          'or in the store', lost.length + ' lost');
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
  name: 'conditional_access_nodes',
  describe: 'what two nodes write about one person\'s conditional access ' +
            'all stands (#1396)',
  run: run
};
