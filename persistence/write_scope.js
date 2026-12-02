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
//   (`persistence_minted.js`'s `note()`), a directory DN, a realm's field,
//   one process-wide setting — in that AsyncLocalStorage context, so a write
//   made by ANOTHER request or by a job is in no record but its own. Not a
//   window of generations: the generation is per process, and a window would
//   refuse every request that happened to be writing when somebody else's
//   value was dropped.
// * **A drop is noted by key** (`dropped()`), with the position the flush
//   had reached when it READ the value (`takePosition()`), and a sentence
//   naming the store and realm and never the key itself, which for several
//   stores IS the credential.
// * **`lostFor(record)` is what the request lost**: a key it wrote whose
//   latest write is the one the flush took — `writeAt <= drop.taken` and
//   `drop.taken` is after the record began. A later good write of the same
//   key, by this request or another, is not that drop. Bounded by the
//   record, not by the drops.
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
// key -> { at, taken, what }, oldest first (a re-drop moves to the end).
const drops = new Map();
// One clock for writes and takes. A record stores the clock when it began;
// `wrote()` advances it and keeps the latest position of each key; a drop
// carries the position at which the flush read the value. Comparing those
// two is what keeps a later good write of the same key from being refused
// for an earlier poison read (#1590).
let clock = 0;

/**
 * A new record for one request's writes.
 * @returns {{ at: number, seq: number, ids: Map<string, number>,
 *   overflow: boolean }}
 */
function record() {
  log.debug("Entering record().");
  log.debug("Leaving record().");
  return { at: Date.now(), seq: clock, ids: new Map(), overflow: false };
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

/**
 * Runs `fn` outside the current record. A timer armed inside a request
 * would otherwise flush as that request (`schedule()`, #1590).
 * @param fn - the work
 * @returns what `fn` returns
 */
function exit(fn) {
  log.debug("Entering exit().");
  const out = scope.exit(fn);
  log.debug("Leaving exit().");
  return out;
}

// Hot path: once per store write. No Entering/Leaving pair, which would
// drown the log.
function wrote(kind, id) {
  const rec = scope.getStore();
  if (!rec) {
    return;
  }
  clock += 1;
  const key = kind + '\u0000' + id;
  if (rec.ids.size >= MAX_IDS && !rec.ids.has(key)) {
    rec.overflow = true;
    return;
  }
  rec.ids.set(key, clock);
}

/**
 * The clock as of now, without advancing it. A flush stamps this when it
 * reads the values it is about to write, and the drop carries that stamp:
 * a write made after the read is not the value that was dropped.
 * @returns the current write position
 */
function takePosition() {
  log.debug("Entering takePosition().");
  log.debug("Leaving takePosition(). " + clock);
  return clock;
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
 * @param takenAt - the `takePosition()` at which the value was read; omitted
 *   means "now", which is what a test that drops a key it just wrote wants
 */
function dropped(kind, id, what, takenAt) {
  log.debug("Entering dropped(). " + kind);
  const now = Date.now();
  const key = kind + '\u0000' + id;
  const taken = typeof takenAt === 'number' ? takenAt : clock;
  drops.delete(key);
  drops.set(key, { at: now, taken: taken, what: String(what) });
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
  // The callbacks stay anonymous: a named visit() would need an
  // Entering/Leaving pair on a path that runs once per key of the record.
  if (rec.overflow) {
    drops.forEach(function (one) {
      if (one && one.taken > rec.seq) {
        seen.add(one.what);
      }
    });
  } else {
    rec.ids.forEach(function (writeAt, key) {
      const one = drops.get(key);
      if (one && writeAt <= one.taken && one.taken > rec.seq) {
        seen.add(one.what);
      }
    });
  }
  log.debug("Leaving lostFor(). " + seen.size);
  return Array.from(seen);
}

module.exports = {
  record: record,
  run: run,
  exit: exit,
  wrote: wrote,
  takePosition: takePosition,
  dropped: dropped,
  lostFor: lostFor,
  KEPT_MS: KEPT_MS,
  MAX_DROPS: MAX_DROPS
};
