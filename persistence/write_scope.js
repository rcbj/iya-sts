// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: write_scope.js
//
// ===========================================================================
// WHICH REQUEST WROTE WHAT, AND WHICH OF IT THE STORE DROPPED (ASVS 5.0.0
// 2.3.3; rcbj's "smaller option" on #1590, 2026-12-01).
//
// The #1347 / #1391 / #1463 isolation drops a value the store can never hold
// and commits the rest of its flush, so one bad value cannot wedge every
// later write. The request that wrote the value is answered as failed; every
// other request is not. Telling the two apart is this file:
//
// * **A request carries a RECORD of the keys it wrote.** The barrier
//   (`cluster/cluster_barrier.js`) makes one per held request, per LDAP
//   operation and per KDC exchange, and runs the work inside `run()`. Every
//   write that names a key notes it with `wrote()` — a minted store's key
//   (`persistence_minted.js`'s `note()`), a directory DN, a realm row, the
//   process-wide settings — in that AsyncLocalStorage context, so a write
//   made by ANOTHER request or by a job is in no record but its own. Not a
//   window of generations: the generation is per process, and a window would
//   refuse every request that happened to be writing when somebody else's
//   value was dropped.
// * **A drop is noted by key** (`dropped()`), with a sentence naming the
//   store and realm and never the key itself, which for several stores IS
//   the credential.
// * **`lostFor(record)` is what the request lost**: its keys that were
//   dropped after it began — after by a counter, not by the clock, so a
//   drop in the same millisecond is still ordered. Bounded by the record,
//   not by the drops.
//
// The drops are kept for `KEPT_MS` (two minutes) and at most `MAX_DROPS`,
// pruned when one is added or read — a request asks within seconds of its
// commit, and nothing here is periodic. A record holds at most `MAX_IDS`
// keys; past that it is marked `overflow` and `lostFor()` answers every drop
// made since it began, erring towards "not done" for a write that large.
// A leaf: `async_hooks` and bunyan.
// ===========================================================================

const { AsyncLocalStorage } = require('async_hooks');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'sts-write-scope' });

const KEPT_MS = 120000;
const MAX_DROPS = 10000;
const MAX_IDS = 100000;

/** @type {AsyncLocalStorage<any>} */
const scope = new AsyncLocalStorage();
// key -> { at, seq, what }, oldest first (a re-drop moves to the end).
const drops = new Map();
// Drops are ORDERED by a counter, not by the clock: a record and a drop
// made in the same millisecond must still be told apart. The clock is kept
// only to forget a drop after KEPT_MS.
let dropSeq = 0;

/**
 * A new record for one request's writes.
 * @returns {{ at: number, seq: number, ids: Set<string>, overflow: boolean }}
 */
function record() {
  log.debug("Entering record().");
  log.debug("Leaving record().");
  return { at: Date.now(), seq: dropSeq, ids: new Set(), overflow: false };
}

/**
 * Runs `fn` with `rec` as the record its writes are noted in.
 * @param rec - a `record()`, or null to run `fn` as it is
 * @param fn - the work
 * @returns what `fn` returns
 */
function run(rec, fn) {
  log.debug("Entering run().");
  log.debug("Leaving run().");
  return rec ? scope.run(rec, fn) : fn();
}

// Hot path: once per store write. No Entering/Leaving pair, which would
// drown the log.
function wrote(kind, id) {
  const rec = scope.getStore();
  if (!rec) {
    return;
  }
  if (rec.ids.size >= MAX_IDS) {
    rec.overflow = true;
    return;
  }
  rec.ids.add(kind + '\u0000' + id);
}

function prune(now) {
  log.debug("Entering prune().");
  for (const [key, one] of drops) {
    if (drops.size <= MAX_DROPS && now - one.at <= KEPT_MS) {
      break;
    }
    drops.delete(key);
  }
  log.debug("Leaving prune().");
}

/**
 * Notes that the store dropped a key's value.
 * @param kind - `m` minted, `d` directory, `r` realm, `s` settings
 * @param id - the key, as `wrote()` was given it
 * @param what - the sentence a refusal names it by (no key, no value)
 */
function dropped(kind, id, what) {
  log.debug("Entering dropped(). " + kind);
  const now = Date.now();
  const key = kind + '\u0000' + id;
  drops.delete(key);
  dropSeq += 1;
  drops.set(key, { at: now, seq: dropSeq, what: String(what) });
  prune(now);
  log.debug("Leaving dropped().");
}

/**
 * What the store dropped of a request's writes after it began.
 * @param rec - the request's record, or null
 * @returns {string[]} one sentence per dropped value, empty when none
 */
function lostFor(rec) {
  log.debug("Entering lostFor().");
  if (!rec) {
    log.debug("Leaving lostFor(). No record.");
    return [];
  }
  prune(Date.now());
  const seen = new Set();
  const visit = function (one) {
    if (one && one.seq > rec.seq) {
      seen.add(one.what);
    }
  };
  if (rec.overflow) {
    drops.forEach(visit);
  } else {
    rec.ids.forEach(function (id) {
      visit(drops.get(id));
    });
  }
  log.debug("Leaving lostFor(). " + seen.size);
  return Array.from(seen);
}

module.exports = {
  record: record,
  run: run,
  wrote: wrote,
  dropped: dropped,
  lostFor: lostFor,
  KEPT_MS: KEPT_MS,
  MAX_DROPS: MAX_DROPS
};
