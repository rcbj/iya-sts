// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// tests/failure_delay_nodes.js — THE GROWING WAIT AFTER A REFUSED PASSWORD,
// COUNTED ON EVERY NODE (#1590, ASVS 5.0.0 6.3.1 and 2.3.3).
//
// The wait (`WebSecurity.waitAfterFailures()`) grew from a bucket each
// process wrote read-add-write, so concurrent refusals at two nodes or two
// workers counted about once. Two WebSecurity instances, each with its own
// bucket table, over one shared window store with postgres's semantics (one
// atomic increment in a fixed window):
//
//   A  failures alternating between two nodes: each node waits as if it had
//      seen every one
//   B  four failures at once, two at each node: both wait for four
//   C  a success at either node clears the shared count; the other node's
//      next attempt waits only for what its own bucket still holds
//   D  no shared store (memory, ldif): the bucket alone, as before
//   E  the prune at the table's cap keeps the bucket that counted most: a
//      spray of new names does not evict the name being guessed
//   F  a shared count that cannot be read: the longest wait (fail closed)
//
// Every wait is the real `waitAfterFailures()`'s, its timer captured.

'use strict';

const log = require('bunyan').createLogger({ name: 'failure_delay_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const { WebSecurity } = require('../common/websecurity');
// The bounds, as `common/websecurity.ts` holds them on 1.1.x.
const FAILURE_DELAY_CAP_MS = 4000;

// A shared window store with postgres's semantics: one counter per key in a
// fixed window from its first count.
function sharedWindows(shared) {
  log.debug("Entering sharedWindows().");
  const rows = new Map();
  const now = function () {
    return Date.now();
  };
  const live = function (args) {
    const key = args.scope + '|' + args.key;
    const row = rows.get(key);
    return row && row.until > now() ? row : null;
  };
  log.debug("Leaving sharedWindows().");
  return {
    rows: rows,
    sharesWindows: function () {
      return shared;
    },
    countInWindow: function (args) {
      const key = args.scope + '|' + args.key;
      const row = live(args) || { count: 0, until: now() + args.windowMs };
      row.count += 1;
      rows.set(key, row);
      return Promise.resolve({ ok: true, count: row.count,
                               remainingMs: row.until - now() });
    },
    peekWindow: function (args) {
      const row = live(args);
      return Promise.resolve({ ok: true, count: row ? row.count : 0,
                               remainingMs: row ? row.until - now() : 0 });
    },
    clearWindow: function (args) {
      rows.delete(args.scope + '|' + args.key);
      return Promise.resolve({ ok: true });
    }
  };
}

function node(counters) {
  log.debug("Entering node().");
  const deps = Object.assign(WebSecurity.defaultDeps(), {
    buckets: new Map(),
    clusterCounters: counters,
    mode: { verifiesCredentials: function () {
      return true;
    } }
  });
  log.debug("Leaving node().");
  return new WebSecurity(deps);
}

// What the real waitAfterFailures() waits: its timer is captured and fired
// at once, so the test reads the wait and does not sit through it.
async function waitOf(ws, who) {
  log.debug("Entering waitOf().");
  const real = global.setTimeout;
  let waited = 0;
  global.setTimeout = function (fn, ms) {
    waited = Number(ms) || 0;
    return real(fn, 0);
  };
  try {
    await ws.waitAfterFailures(who);
  } finally {
    global.setTimeout = real;
  }
  log.debug("Leaving waitOf().");
  return waited;
}

async function sectionA(t) {
  log.debug("Entering sectionA().");
  const counters = sharedWindows(true);
  const a = node(counters);
  const b = node(counters);
  const waits = [];
  for (let i = 0; i < 4; i++) {
    await (i % 2 ? b : a).noteFailure('alice');
    waits.push([await waitOf(a, 'alice'), await waitOf(b, 'alice')]);
  }
  const want = [1, 2, 3, 4].map(function (n) {
    return WebSecurity.delayFor(n);
  });
  t.check(waits.every(function (pair, i) {
    return pair[0] === want[i] && pair[1] === want[i];
  }), 'A1. failures alternating between two nodes: each node waits for ' +
      'all of them', JSON.stringify({ waits: waits, want: want }));
  log.debug("Leaving sectionA().");
}

async function sectionB(t) {
  log.debug("Entering sectionB().");
  const counters = sharedWindows(true);
  const a = node(counters);
  const b = node(counters);
  const all = [];
  for (let i = 0; i < 4; i++) {
    all.push((i % 2 ? b : a).noteFailure('bob'));
  }
  await Promise.all(all);
  const waits = [await waitOf(a, 'bob'), await waitOf(b, 'bob')];
  // Two at each node: each bucket alone says two, the shared count four.
  t.check(waits[0] === WebSecurity.delayFor(4) &&
          waits[1] === WebSecurity.delayFor(4),
          'B1. four refusals at once, two at each node: both wait for four',
          JSON.stringify(waits));
  log.debug("Leaving sectionB().");
}

async function sectionC(t) {
  log.debug("Entering sectionC().");
  const counters = sharedWindows(true);
  const a = node(counters);
  const b = node(counters);
  await a.noteFailure('carol');
  await a.noteFailure('carol');
  await b.noteFailure('carol');
  await b.forgetFailures('carol');
  const waits = [await waitOf(a, 'carol'), await waitOf(b, 'carol')];
  t.check(counters.rows.size === 0 && waits[1] === 0 &&
          waits[0] === WebSecurity.delayFor(2),
          'C1. a success clears the shared count; the other node waits ' +
          'only for its own bucket', JSON.stringify(waits));
  log.debug("Leaving sectionC().");
}

async function sectionD(t) {
  log.debug("Entering sectionD().");
  const counters = sharedWindows(false);
  const a = node(counters);
  await a.noteFailure('dave');
  await a.noteFailure('dave');
  const waits = [await waitOf(a, 'dave'), counters.rows.size];
  t.check(waits[0] === WebSecurity.delayFor(2) && waits[1] === 0,
          'D1. with no shared store the bucket alone decides, as before',
          JSON.stringify(waits));
  log.debug("Leaving sectionD().");
}

async function sectionF(t) {
  log.debug("Entering sectionF().");
  const counters = sharedWindows(true);
  const a = node(counters);
  await a.noteFailure('fay');
  const down = { ok: false, reason: 'store', why: 'down, for the test' };
  counters.peekWindow = function () {
    return Promise.resolve(down);
  };
  const wait = await waitOf(a, 'fay');
  t.check(wait === FAILURE_DELAY_CAP_MS,
          'F1. a shared count that cannot be read: the attempt waits the ' +
          'longest wait, never this node\'s count alone',
          JSON.stringify({ wait: wait, local: a.failureDelayMs('fay') }));
  log.debug("Leaving sectionF().");
}

async function sectionE(t) {
  log.debug("Entering sectionE().");
  const a = node(sharedWindows(false));
  for (let i = 0; i < 5; i++) {
    await a.noteFailure('eve');
  }
  // A spray of fresh names, each counted once, up to the cap.
  const buckets = a.deps.buckets;
  const until = Date.now() + 60000;
  for (let i = 0; buckets.size < WebSecurity.MAX_BUCKETS; i++) {
    buckets.set('sign-in|id|spray-' + i, { count: 1, until: until });
  }
  a.attempt('sign-in', { headers: {}, socket: {} }, 'frank');
  t.check(a.failureDelayMs('eve') === WebSecurity.delayFor(5) &&
          buckets.size < WebSecurity.MAX_BUCKETS,
          'E1. the prune at the cap drops the names counted least, and ' +
          'keeps the one being guessed',
          JSON.stringify([a.failureDelayMs('eve'), buckets.size]));
  log.debug("Leaving sectionE().");
}

async function run(t) {
  log.debug("Entering run().");
  await sectionA(t);
  await sectionB(t);
  await sectionC(t);
  await sectionD(t);
  await sectionE(t);
  await sectionF(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'failure_delay_nodes',
  describe: 'the growing wait after a refused password counted on every ' +
            'node, and the rate-limit table\'s prune keeping the name being ' +
            'guessed (#1590)',
  run: run
};
