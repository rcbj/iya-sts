// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: holder_lock.js
//
// ===========================================================================
// ONE READ-CHANGE-WRITE OF A REGISTER AT A TIME, ON EVERY NODE (2026-12-23).
//
// A register whose write depends on what it read is one lost update away
// from holding the wrong thing when two nodes read together. The realm's
// policy repository (`xacml/xacml_admin.ts`) and its register of devices'
// keys (`common/devices.ts`) read and write under this lock. Later lines
// hold certificate issuance under it too.
//
// * **A CLAIM, NOT A MUTEX** (`cluster/cluster_claims.js`): one atomic insert
//   where the store is shared, this process's map otherwise. A second
//   caller waits `waitMs` and is then REFUSED, and a store that cannot be
//   asked refuses too, the claims' fail-closed rule.
// * **CAUGHT UP FIRST**: once the claim is held this process pulls the
//   store's change log (`persistence.syncNow()`), so the count it reads
//   includes the last holder's writes.
// * **GIVEN BACK ONLY ONCE THE WRITES HAVE COMMITTED**, or have failed to:
//   leaving it held would block everybody for its lifetime over a write that
//   did not happen. The failure is logged under the kind's `commit` code.
// * **A KIND WITH `mustCatchUp`** refuses where the store's change log could
//   not be read: what it looks for under the lock is whether another node was
//   there first.
// ===========================================================================

const bunyan = require('bunyan');
const config = require('./config');
const errorCodes = require('./error_codes');

const log = bunyan.createLogger({ name: 'sts-holder-lock' });
config.registerLogger(log);

// How long between two askings of a claim another holds.
const LOCK_POLL_MS = 50;

/**
 * A holder's name as the lock reads it: trimmed and case-folded, as the
 * directory files a name.
 *
 * @param {any} name - the holder's name
 * @returns {string} the folded name
 */
function normalName(name) {
  log.debug("Entering normalName().");
  log.debug("Leaving normalName().");
  return String(name || '').trim().toLowerCase();
}

/**
 * The claim's value for one holder and one kind of credential.
 *
 * @param {string} kind - the kind of credential ('signing-key', 'tls', 'ssh')
 * @param {string} purpose - the profile or purpose within it
 * @param {string} holderKind - 'person' or 'application'
 * @param {string} holder - the holder's name, a subject or an identifier
 * @returns {string} the value claimed
 */
function keyOf(kind, purpose, holderKind, holder) {
  log.debug("Entering keyOf().");
  log.debug("Leaving keyOf().");
  return String(kind) + '|' + String(purpose) + '|' +
         String(holderKind || 'person') + '|' + normalName(holder);
}

// What the lock reaches, injectable so a test can stand two processes over
// one claims table (`tests/holder_lock_cluster.js`): the claims, the store's
// catch-up and commit, and a clock.
function defaultDeps() {
  log.debug("Entering defaultDeps().");
  log.debug("Leaving defaultDeps().");
  return {
    claims: function () {
      log.debug("Entering defaultDeps.claims().");
      log.debug("Leaving defaultDeps.claims().");
      return require('../cluster/cluster_claims');
    },
    persistence: function () {
      log.debug("Entering defaultDeps.persistence().");
      log.debug("Leaving defaultDeps.persistence().");
      return require('../persistence/persistence');
    },
    now: function () {
      log.debug("Entering defaultDeps.now().");
      log.debug("Leaving defaultDeps.now().");
      return Date.now();
    }
  };
}

/**
 * Builds a lock over its dependencies.
 *
 * @param {any} depsIn - `{ claims(), persistence(), now() }`
 * @param {any} kindIn - what is locked: `scope`,
 *   `ttlMs`, `safetyMs`, `waitMs` (how long to wait for whoever holds it),
 *   `codes` (`{ busy, store, commit }`), `status` (of a busy refusal),
 *   `says` (`{ busy, store }`, each `(noun) => sentence`) and `mustCatchUp`
 *   (a catch-up that failed is a store that could not be asked)
 * @returns {any} `{ acquire, stillHeld, release, withLock }`
 */
function create(depsIn, kindIn) {
  log.debug("Entering create().");
  const deps = depsIn || defaultDeps();
  const kind = Object.assign({ waitMs: 0 }, kindIn);

  // The claim, asked again until `waitMs` is over while another holds it.
  async function claimed(opts) {
    log.debug("Entering claimed().");
    const until = deps.now() + kind.waitMs;
    let taken = await deps.claims().claim(opts);
    while (taken && !taken.ok && taken.reason === 'used' &&
           deps.now() < until) {
      await new Promise(function (resolve) {
        setTimeout(resolve, LOCK_POLL_MS);
      });
      taken = await deps.claims().claim(opts);
    }
    log.debug("Leaving claimed().");
    return taken;
  }

  // Whether this process holds everything the store had when it was asked.
  // Unless the kind says `mustCatchUp`, a catch-up that failed reads the row
  // as replicated so far; the lock still keeps this process's own issuances
  // one at a time.
  async function caughtUp() {
    log.debug("Entering caughtUp().");
    let out = true;
    try {
      const persistence = deps.persistence();
      if (persistence.clusterStore && persistence.clusterStore()) {
        const state = await persistence.syncNow();
        out = !state || state.caughtUp !== false ||
              state.coordinating === false;
      }
    } catch (e) {
      log.debug("Caught in caughtUp(): " + ((e && e.message) || e));
      out = false;
    }
    log.debug("Leaving caughtUp(). " + out);
    return out;
  }

  /**
   * Takes the lock of one holder.
   *
   * @param {any} spec - `{ realm, kind, purpose, holderKind, holder, noun }`
   * @returns {Promise<any>} `{ ok: true, handle, deadlineMs }`, or
   *   `{ ok: false, refusal }` whose refusal carries `status`, `errorCode`
   *   (the kind's) and `errors`
   */
  async function acquire(spec) {
    log.debug("Entering acquire().");
    const s = spec || {};
    const holder = normalName(s.holder);
    /** @type {any} */
    const opts = { scope: kind.scope,
                   value: keyOf(s.kind, s.purpose, s.holderKind, holder),
                   ttlMs: kind.ttlMs };
    if (s.realm !== undefined) {
      opts.realm = String(s.realm || '');
    }
    let taken = await claimed(opts);
    const deadlineMs = deps.now() + kind.ttlMs - kind.safetyMs;
    if (taken && taken.ok && !(await caughtUp()) && kind.mustCatchUp) {
      await deps.claims().release(taken.handle);
      taken = { ok: false, reason: 'store',
                why: 'the store\'s change log could not be read' };
    }
    if (!taken || !taken.ok) {
      const busy = !!taken && taken.reason === 'used';
      if (!busy) {
        // error-code: none — the kind names the code
        log.error(errorCodes.tag(kind.codes.store) + 'holder lock: the ' +
                  'lock for ' + String(s.kind) + ' ' + holder +
                  ' could not be taken: ' +
                  String((taken && taken.why) || 'no answer'));
      }
      const noun = String(s.noun || 'credential');
      const code = busy ? kind.codes.busy : kind.codes.store;
      log.debug("Leaving acquire(). " + (busy ? 'Busy.' : 'No store.'));
      return { ok: false, refusal: errorCodes.mark({ ok: false,
        status: busy ? kind.status : 503,
        errorCode: code,
        errors: [busy ? kind.says.busy(noun) : kind.says.store(noun)] },
                                                       code) };
    }
    log.debug("Leaving acquire().");
    return { ok: true, handle: taken.handle, deadlineMs: deadlineMs };
  }

  /**
   * Tells whether a lock is still held for its holder's purposes: taken,
   * and short of its deadline. A door asks it just before its write.
   *
   * @param {any} lock - what acquire() answered
   * @returns {boolean} true while the write may still be made under it
   */
  function stillHeld(lock) {
    log.debug("Entering stillHeld().");
    const held = !!lock && !!lock.ok && deps.now() < Number(lock.deadlineMs);
    log.debug("Leaving stillHeld(). " + held);
    return held;
  }

  /**
   * Gives a lock back once everything this process has written so far has
   * committed — directory, minted rows and keys — or failed to.
   *
   * @param {any} lock - what acquire() answered
   * @returns {Promise<void>} settles when the claim has been given back; it
   *   never rejects
   */
  async function release(lock) {
    log.debug("Entering release().");
    if (!lock || !lock.handle) {
      log.debug("Leaving release(). Nothing held.");
      return;
    }
    let failed = '';
    try {
      const persistence = deps.persistence();
      if (typeof persistence.commitThrough === 'function' &&
          typeof persistence.writeGeneration === 'function') {
        const answers = await persistence.commitThrough(
          persistence.writeGeneration());
        (Array.isArray(answers) ? answers : []).forEach(function (one) {
          if (one && one.error && !failed) {
            failed = String(one.error);
          }
        });
      }
    } catch (e) {
      log.debug("Caught in release(): " + ((e && e.message) || e));
      failed = String((e && e.message) || e);
    }
    if (failed) {
      log.warn(errorCodes.tag(kind.codes.commit) + 'holder lock: the writes ' +
               'made under a lock did not commit (' + failed + '); the ' +
               'holder\'s lock is given back anyway, and the next caller ' +
               'counts what the store holds.');
    }
    await deps.claims().release(lock.handle);
    log.debug("Leaving release().");
  }

  /**
   * Runs one change under its holder's lock, giving the lock back after
   * everything it wrote has committed, however it ends.
   *
   * @param {any} spec - acquire()'s spec
   * @param {(lock: any) => Promise<any>} fn - the change, handed the lock
   * @returns {Promise<any>} fn's answer, or acquire()'s refusal
   */
  async function withLock(spec, fn) {
    log.debug("Entering withLock().");
    const lock = await acquire(spec);
    if (!lock.ok) {
      log.debug("Leaving withLock(). Not taken.");
      return lock.refusal;
    }
    try {
      const out = await fn(lock);
      log.debug("Leaving withLock().");
      return out;
    } finally {
      await release(lock);
    }
  }

  log.debug("Leaving create().");
  return { acquire: acquire, stillHeld: stillHeld, release: release,
           withLock: withLock };
}

/**
 * One read-change-write of a register at a time, on every node.
 * @namespace
 */
module.exports = {
  normalName: normalName,
  keyOf: keyOf,
  create: create
};
