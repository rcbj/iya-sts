// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: holder_lock.js
//
// ===========================================================================
// ONE ISSUANCE PER HOLDER AT A TIME, ON EVERY NODE (ASVS 5.0.0 5.2.4, #2373).
//
// A cap on what one holder may hold is a count and a write, and two doors
// that both read "four held" would both issue a fifth. So every door that
// adds a credential a per-holder cap counts — a TLS client or
// message-signing certificate (`tls_client_certificates.js`), an RFC 7523 or
// RFC 7522 signing key pair, issued, certified from a request or uploaded
// (`person_assertions.js`, the portal, `/admin/pki`, a remote PEP's
// rotation), an SSH user certificate (`ssh_user_ca.ts`) — counts and writes
// under this lock. One module, so the doors of one kind cannot take two
// different locks for one holder.
//
// * **A CLAIM, NOT A MUTEX** (`cluster/cluster_claims.js`): one atomic insert
//   where the store is shared, this process's map otherwise. A second
//   issuance meanwhile is REFUSED, STS-PKI-0317 (429) — a person presses
//   Generate once — and a store that cannot be asked refuses too,
//   STS-PKI-0318 (503), the claims' fail-closed rule.
// * **THE HOLDER'S NAME IS CASE-FOLDED** as the directory files a name, so
//   `/admin/pki` naming "Alice" and a remote PEP's rotation naming "alice"
//   take the same lock.
// * **CAUGHT UP FIRST**: once the claim is held this process pulls the
//   store's change log (`persistence.syncNow()`), so the count it reads
//   includes the last holder's writes.
// * **GIVEN BACK ONLY ONCE THIS ISSUANCE'S WRITES HAVE COMMITTED — ALL OF
//   THEM.** It was `releaseAtCommit()`, which deletes the claim inside the
//   directory flush's transaction; a TLS certificate's count is a MINTED row
//   (`tls_client_certificates.held`), flushed after it, so another node could
//   take the lock, catch up and miss the new serial (#2373's review). Now the
//   release waits for `persistence.commitThrough()` of everything this
//   process wrote so far — the directory, the minted rows and the keys — and
//   only then deletes the claim.
// * **A FAILED COMMIT STILL GIVES IT BACK** (#2373's review): leaving it held
//   blocked the holder for the claim's whole lifetime for a write that did
//   not happen. The failure is logged, STS-PKI-0323, and the next issuance
//   counts what the store holds.
// * **A SLOW ISSUANCE IS FENCED BY TIME, NOT BY HOPE.** The claim lives
//   `TTL_MS`; a lock is held, for this caller's purposes, until `TTL_MS -
//   SAFETY_MS` after it was taken (`stillHeld()`), and a door asks that just
//   before its write: a certification (an HSM's, say) that ran past it is
//   refused, STS-PKI-0319, and what it made is revoked, so a second
//   issuance that took the lapsed claim can never be counted beside it.
// * **ANOTHER READ-CHANGE-WRITE TAKES A LOCK OF ITS OWN KIND** (2026-12-23):
//   `create()`'s second argument names the claim's scope, how long it lives,
//   how long a caller waits for it and what a refusal says. The realm's
//   policy repository (`xacml/xacml_admin.ts`) and its register of devices'
//   keys (`common/devices.ts`) do. A kind with `mustCatchUp` refuses where
//   the store's change log could not be read: what it looks for under the
//   lock is whether another node was there first.
// ===========================================================================

const bunyan = require('bunyan');
const config = require('./config');
const errorCodes = require('./error_codes');
const HttpStatus = require('./http_status');

const log = bunyan.createLogger({ name: 'sts-holder-lock' });
config.registerLogger(log);

const SCOPE = 'pki.holder-issuance';
const CommonProperties = require('./properties');
const TTL_MS = CommonProperties.TTL_MS;
const SAFETY_MS = CommonProperties.SAFETY_MS;

// The kind this module was written for, and what `create()` takes from it
// where another kind says nothing.
const ISSUANCE = {
  scope: SCOPE,
  ttlMs: TTL_MS,
  safetyMs: SAFETY_MS,
  waitMs: 0,
  status: HttpStatus.TOO_MANY_REQUESTS,
  codes: { busy: 'STS-PKI-0317', store: 'STS-PKI-0318',
           commit: 'STS-PKI-0323' },
  says: {
    busy: function (noun) {
      log.debug("Entering ISSUANCE.says.busy().");
      log.debug("Leaving ISSUANCE.says.busy().");
      return 'A ' + noun + ' is being issued to this holder already. Try ' +
             'again when it is done.';
    },
    store: function (noun) {
      log.debug("Entering ISSUANCE.says.store().");
      log.debug("Leaving ISSUANCE.says.store().");
      return 'What this holder holds could not be counted, so no ' + noun +
             ' was issued. Try again shortly.';
    }
  }
};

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
 * Builds the lock over its dependencies: the module's own functions are
 * one built over the service's.
 *
 * @param {any} depsIn - `{ claims(), persistence(), now() }`
 * @param {any} [kindIn] - another kind of lock than an issuance's: `scope`,
 *   `ttlMs`, `safetyMs`, `waitMs` (how long to wait for whoever holds it),
 *   `codes` (`{ busy, store, commit }`), `status` (of a busy refusal),
 *   `says` (`{ busy, store }`, each `(noun) => sentence`) and `mustCatchUp`
 *   (a catch-up that failed is a store that could not be asked)
 * @returns {any} `{ acquire, stillHeld, release, withLock }`
 */
function create(depsIn, kindIn) {
  log.debug("Entering create().");
  const deps = depsIn || defaultDeps();
  const kind = Object.assign({}, ISSUANCE, kindIn || {});

  // The claim, asked again until `waitMs` is over while another holds it.
  async function claimed(opts) {
    log.debug("Entering claimed().");
    const until = deps.now() + kind.waitMs;
    let taken = await deps.claims().claim(opts);
    while (taken && !taken.ok && taken.reason === 'used' &&
           deps.now() < until) {
      await new Promise(function (resolve) {
        setTimeout(resolve, CommonProperties.LOCK_POLL_MS);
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
   * Takes the lock for one holder's issuance.
   *
   * @param {any} spec - `{ realm, kind, purpose, holderKind, holder, noun }`
   * @returns {Promise<any>} `{ ok: true, handle, deadlineMs }`, or
   *   `{ ok: false, refusal }` whose refusal carries `status`, `errorCode`
   *   (STS-PKI-0317, STS-PKI-0318) and `errors`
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
        status: busy ? kind.status : HttpStatus.SERVICE_UNAVAILABLE,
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
               'of an issuance did not commit (' + failed + '); the ' +
               'holder\'s lock is given back anyway, and the next issuance ' +
               'counts what the store holds.');
    }
    await deps.claims().release(lock.handle);
    log.debug("Leaving release().");
  }

  /**
   * Runs one issuance under its holder's lock, giving the lock back after
   * everything it wrote has committed, however it ends.
   *
   * @param {any} spec - acquire()'s spec
   * @param {(lock: any) => Promise<any>} fn - the issuance, handed the lock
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
 * The refusal of a write whose lock ran out before it was made
 * (STS-PKI-0319).
 *
 * @param {string} noun - what was being issued
 * @returns {any} the refusal, its code marked
 */
function lapsedRefusal(noun) {
  log.debug("Entering lapsedRefusal().");
  log.warn(errorCodes.tag('STS-PKI-0319') + 'holder lock: an issuance of a ' +
           String(noun || 'credential') + ' outlasted its holder\'s lock ' +
           'and was not written.');
  log.debug("Leaving lapsedRefusal().");
  return errorCodes.mark({ ok: false, status: HttpStatus.SERVICE_UNAVAILABLE,
    errorCode: 'STS-PKI-0319',
    errors: ['Issuing the ' + String(noun || 'credential') + ' took longer ' +
             'than this service holds the holder\'s lock for, so it was ' +
             'not kept: what was made is revoked. Try again.'] },
                         'STS-PKI-0319');
}

const shared = create(defaultDeps());

/**
 * One issuance per holder at a time, on every node (#2373).
 * @namespace
 */
module.exports = {
  SCOPE: SCOPE,
  TTL_MS: TTL_MS,
  SAFETY_MS: SAFETY_MS,
  normalName: normalName,
  keyOf: keyOf,
  create: create,
  acquire: shared.acquire,
  stillHeld: shared.stillHeld,
  lapsedRefusal: lapsedRefusal,
  release: shared.release,
  withLock: shared.withLock
};
