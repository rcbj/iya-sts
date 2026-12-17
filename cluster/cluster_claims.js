// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cluster/cluster_claims.js
//
// ===========================================================================
// AN ATOMIC "ONCE" FOR EVERY SINGLE-USE VALUE (2026-09-14, #46).
//
// An authorization code, a SAML artifact, a DPoP `jti`, a TOTP step: each is
// accepted by checking an in-memory map and then deleting or marking the entry.
// In one process that is atomic, because nothing between the check and the
// delete yields. Across processes it is a read, a write, and a change log that
// carries the write to the others a moment later — and inside that moment two
// nodes both accept. Issue #46 section 2 lists fourteen of them.
//
// `claim()` is the one primitive they are all moved onto. On a database store
// (postgres, or MariaDB through `persistence/cluster_portable.js`) it is one
// atomic insert under the primary key's lock, so every process against that
// store agrees at once: exactly one concurrent caller wins. On any other store
// it is this process's memory, which is exactly as atomic as the map it
// replaces and is correct because a store that is not a database cannot be
// shared.
//
// ---------------------------------------------------------------------------
// THREE DECISIONS.
//
// * **THE KEY IS A DIGEST, ALWAYS.** A caller hands over the value itself —
//   the code, the artifact handle — and this module stores SHA-256 of the scope
//   and the value. A dump of `sts_cluster_claims` is therefore not a list of
//   redeemable codes, and the table needs no seal.
// * **A CLAIM HAS A LIFETIME AND IT IS THE VALUE'S.** A code lives ten minutes,
//   so its claim lives ten minutes plus the skew the verifier allows; after
//   that the value is refused as expired by its own check, and the claim guards
//   nothing. The lifetime is measured by the DATABASE's clock, so two nodes
//   with skewed clocks agree on when it ends.
// * **FAIL CLOSED.** A store that cannot be asked answers `reason: 'store'`,
//   and every caller refuses the value — a single-use value this service cannot
//   prove unused is not one it may accept. It is `used_assertions.js`'s rule.
//
// ---------------------------------------------------------------------------
// RESERVE, THEN KEEP OR RELEASE. Some values must be spent only if what they
// buy actually happens — a code whose token request fails on `invalid_scope`
// has not been used. `claim()` returns a handle; `release(handle)` gives the
// claim back. A handle the caller never releases is simply kept.
//
// A LIBRARY (rule 3). It requires `persistence.js` LAZILY, inside the calls,
// because the modules that spend single-use values include leaves such as
// `oauth-oidc/dpop.ts` that must not join a require cycle by requiring it.
// ===========================================================================

const bunyan = require('bunyan');
const config = require('../common/config');
// The one place this service hashes and draws random values (#453). A leaf
// over `config`, so this require cannot close a cycle.
const stsCrypto = require('../common/crypto');
const realms = require('../common/realms');
const writeScope = require('../persistence/write_scope');
const errorCodes = require('../common/error_codes');
const capabilities = require('./cluster_capabilities');
const HttpStatus = require('../common/http_status');

const log = bunyan.createLogger({ name: 'sts-cluster-claims' });
config.registerLogger(log);

// How often a database store is swept of expired claims. Idempotent, so every
// node may do it; expired rows are ignored by every read in the meantime.
const ClusterProperties = require('./properties');
const PURGE_INTERVAL_MS = ClusterProperties.PURGE_INTERVAL_MS;
// How often this process's memory store is swept, counted in claims.
const MEMORY_SWEEP_EVERY = ClusterProperties.MEMORY_SWEEP_EVERY;
// A ceiling on a claim's lifetime, so a caller that passes nonsense cannot make
// a row outlive every value it could guard.
const MAX_TTL_MS = ClusterProperties.MAX_TTL_MS;

// scope \0 realm \0 digest -> { reservation, expiresAt }
const memory = new Map();
let claimsSinceSweep = 0;
// The database sweep's scheduler job (#49 P5): see ensurePurgeJob().
const PURGE_JOB = 'cluster.claims-purge';
let purgeJobRegistered = false;

function store() {
  log.debug("Entering store().");
  // LAZY, see the header.
  const persistence = require('../persistence/persistence');
  log.debug("Leaving store().");
  return persistence.clusterStore();
}

/**
 * Digests a single-use value under its scope, the form in which it is stored.
 *
 * @param scope - the kind of value
 * @param value - the value itself
 * @returns the keyed digest (HMAC-SHA256 under the keystore's digest key),
 *   or the SHA-256 digest where no key is held; base64url
 */
function digestOf(scope, value) {
  log.debug("Entering digestOf().");
  // KEYED SINCE #222: what is digested here is often guessable — a username,
  // an address, a short code — and an unkeyed SHA-256 of it in the store is
  // recovered by hashing the guesses. Under the keystore's digest key (the
  // same key on every node and process) it is not. Where there is no key —
  // development with no request pool, or a moment before the keystore has
  // started — it is the plain digest, which is what every process without a
  // key computes alike.
  const text = String(scope) + '\n' + String(value);
  const keyed = require('../common/keystore').keyedDigest('cluster-claim', text);
  const out = keyed || stsCrypto.digest('sha256', text, 'base64url');
  log.debug("Leaving digestOf().");
  return out;
}

function memoryKey(scope, realmId, digest) {
  log.debug("Entering memoryKey().");
  log.debug("Leaving memoryKey().");
  return String(scope) + '\u0000' + String(realmId) + '\u0000' + digest;
}

function sweepMemory(now) {
  log.debug("Entering sweepMemory().");
  let removed = 0;
  memory.forEach(function (row, key) {
    if (row.expiresAt <= now) {
      memory.delete(key);
      removed += 1;
    }
  });
  log.debug("Leaving sweepMemory(). " + removed + " expired.");
}

// THE DATABASE SWEEP IS A SCHEDULER JOB (#49 P5): `cluster.claims-purge`,
// a CLUSTER job every PURGE_INTERVAL_MS — the claims are one table every
// process shares, so one sweep for the cluster is enough. It was a purge
// piggy-backed on the next claim in every process. An expired claim is still
// refused at the claim itself, whenever the sweep last ran — that check is
// correctness, not housekeeping.
//
// **REGISTERED WHEN THE SCHEDULER LOADS, IN EVERY PROCESS (2026-09-22).** It
// was registered at a process's first claim against a database, so a process
// that had not claimed anything yet did not list it — and `/admin/scheduler`
// (the surface worker) and `GET /admin-api/scheduler` (a protocol worker)
// answered with different job lists, which `sts_scheduler` found in
// `single-node`. `cluster/scheduler.ts` now calls this with ITSELF, at the
// end of its own module: it requires this module, so this one cannot require
// it back while it is still loading. The first-claim call stays, and finds the
// job registered. `off` says why it does not run where there is no table.
/**
 * Registers the `cluster.claims-purge` scheduler job once per process.
 *
 * Does nothing until a scheduler with `register()` is reachable, so a call
 * through a half-loaded scheduler can be repeated.
 * @param schedulerInstance - the scheduler, when the caller is it; otherwise
 *   it is required
 */
function ensurePurgeJob(schedulerInstance) {
  log.debug("Entering ensurePurgeJob().");
  if (purgeJobRegistered) {
    log.debug("Leaving ensurePurgeJob(). Registered.");
    return;
  }
  const scheduler = schedulerInstance || require('./scheduler');
  // NOT LATCHED BEFORE THE REGISTRATION HAPPENS (2026-09-22). The guard was
  // set on the way in, so a call that reached a HALF-BUILT scheduler through
  // the require above — this module and that one require each other, so
  // either can be loaded first — marked the job registered while registering
  // nothing, and no later call could put it right.
  if (!scheduler || typeof scheduler.register !== 'function') {
    log.debug("Leaving ensurePurgeJob(). No scheduler yet.");
    return;
  }
  purgeJobRegistered = true;
  if (scheduler.job(PURGE_JOB)) {
    log.debug("Leaving ensurePurgeJob(). Registered elsewhere.");
    return;
  }
  scheduler.register({
    id: PURGE_JOB,
    title: 'Expired claims sweep',
    describe: 'Deletes the single-use claims whose lifetime has passed from ' +
              'the table every node shares.',
    owner: 'cluster/cluster_claims.js',
    everyMs: function () {
      return PURGE_INTERVAL_MS;
    },
    off: function () {
      const theStore = store();
      return theStore && typeof theStore.purgeClaims === 'function' ? ''
        : 'no shared claims table in this process';
    },
    run: function () {
      return Promise.resolve().then(function () {
        return store().purgeClaims();
      }).then(function (removed) {
        return { removed: Number(removed) || 0 };
      }, function (e) {
        log.warn(errorCodes.tag('STS-CLUSTER-0015') + 'cluster claims: ' +
                 'sweeping expired claims failed: ' +
                 String((e && e.message) || e).replace(/\.+$/, '') + '.');
        throw e;
      });
    }
  });
  log.debug("Leaving ensurePurgeJob().");
}

// ---------------------------------------------------------------------------
// THE CLAIM.
//
//   claim({ scope, value, ttlMs, realm, origin, fence, noFlushWait })
//
// `scope` names the kind of value ('oauth.code', 'saml2.artifact'); `value` is
// the value itself and never leaves this function; `ttlMs` is how long it could
// still be valid; `realm` defaults to the ambient one. `origin`, when set, is
// what the row's informational column says took it (the access-token status
// list stamps `origin@node`, #884); otherwise the store names this process.
// `fence`, when set, installs a lock row on the database that writes the
// guarded row, after the claim and before this resolves. A claim that does
// not ask is not fenced. The memory store has no lock and answers
// `fenced: false`. `noFlushWait` asks the postgres driver to commit this
// statement without waiting for the log flush (#886). The memory store has
// no flush. The caller owes a later synchronous commit that flushes the
// record before anything is issued. The refresh spend is the caller.
//
// Resolves to `{ ok: true, handle, claimedAt }`,
// `{ ok: false, reason: 'used', existing }`
// or `{ ok: false, reason: 'store', why }`. It never rejects.
// ---------------------------------------------------------------------------
/**
 * Claims a single-use value once, for the whole cluster where the store is
 * shared and for this process otherwise. `opts` holds `scope`, `value`,
 * `ttlMs`, `realm` (the ambient realm by default), `origin` (the holder
 * the row records, this process when omitted), `fence` (install the
 * claim's lock before resolving) and `noFlushWait` (postgres commits the
 * statement without waiting for the log flush, #886). Resolves
 * `{ ok: true, handle, claimedAt }`
 * — with `fenced` and `lockName` when the lock is held, and `fenced: false`
 * when a fence was asked of a memory store — `{ ok: false, reason: 'used',
 * existing }` or `{ ok: false, reason: 'store', why }`, on which the caller
 * refuses; it never rejects.
 *
 * @param {any} opts
 * @returns {Promise<import('../types/cluster').ClaimResult>}
 */
function claim(opts) {
  log.debug("Entering claim().");
  const o = opts || {};
  const scope = String(o.scope || '');
  if (!scope || o.value === undefined || o.value === null || o.value === '') {
    log.debug("Leaving claim(). Malformed.");
    return Promise.resolve({ ok: false, reason: 'store',
      why: 'a claim needs a scope and a value' });
  }
  const realmId = o.realm === undefined ? realms.currentId()
    : String(o.realm || '');
  const ttlMs = Math.min(MAX_TTL_MS,
                         Math.max(1000, Math.floor(Number(o.ttlMs) || 0)));
  const digest = digestOf(scope, o.value);
  const reservation = stsCrypto.randomBytes(12).toString('base64url');
  const handle = { scope: scope, realm: realmId, key: digest,
                   reservation: reservation };
  const theStore = store();
  if (!theStore) {
    const now = Date.now();
    claimsSinceSweep += 1;
    if (claimsSinceSweep >= MEMORY_SWEEP_EVERY) {
      claimsSinceSweep = 0;
      sweepMemory(now);
    }
    const key = memoryKey(scope, realmId, digest);
    const existing = memory.get(key);
    if (existing && existing.expiresAt > now) {
      log.debug("Leaving claim(). Used, in memory.");
      return Promise.resolve({ ok: false, reason: 'used',
        existing: { claimedAt: existing.claimedAt,
                    expiresAt: existing.expiresAt, origin: 'this process' } });
    }
    // SET BEFORE ANY AWAIT: nothing between the get above and here yields.
    memory.set(key, { reservation: reservation, claimedAt: now,
                      expiresAt: now + ttlMs });
    log.debug("Leaving claim(). Claimed, in memory.");
    const taken = { ok: true, handle: handle, claimedAt: now };
    if (o.fence) {
      taken.fenced = false;
    }
    return Promise.resolve(taken);
  }
  ensurePurgeJob();
  log.debug("Leaving claim(). Asking the store.");
  const once = { ttlMs: ttlMs, reservation: reservation };
  if (o.origin) {
    once.origin = String(o.origin);
  }
  // Passed through. The memory store never reaches this object. The
  // postgres driver is the one that reads it (#886).
  if (o.noFlushWait) {
    once.noFlushWait = true;
  }
  return Promise.resolve().then(function () {
    return theStore.claimOnce(scope, realmId, digest, once);
  }).then(function (answer) {
    if (!(answer && answer.claimed)) {
      return { ok: false, reason: 'used',
               existing: (answer && answer.existing) || null };
    }
    // WHEN, BY THE STORE'S CLOCK (2026-09-17): a claim re-taken after its
    // lifetime lapsed is a LATER time than the one it replaced, which is
    // what lets a caller use it as a fencing token — the back-channel
    // logout deliveries do (`oauth-oidc/backchannel_logout.ts`).
    const won = { ok: true, handle: handle,
                  claimedAt: Number(answer.claimedAt) || Date.now() };
    if (!o.fence || typeof theStore.installClaimFence !== 'function') {
      return won;
    }
    // The lock commits before this resolves, so a caller cannot publish
    // against a claim whose flush would not be able to hold it. A failure
    // releases the claim: a lock-less claim must not be handed out.
    const lockName = claimFenceLockName(scope, realmId, digest, reservation);
    return Promise.resolve().then(function () {
      return theStore.installClaimFence(scope, realmId, digest, reservation);
    }).then(function () {
      won.fenced = true;
      won.lockName = lockName;
      // On the handle too, so releaseMany() knows this claim has a lock to
      // delete. A claim with no fence costs its release no lock statement.
      handle.fenced = true;
      return won;
    }, function (e) {
      const giveBack = typeof theStore.releaseClaimFences === 'function'
        ? theStore.releaseClaimFences([handle]) : null;
      return Promise.resolve(giveBack).then(function () {
        return release(handle);
      }, function (releaseFenceErr) {
        log.debug("Caught in claim(): " + ((releaseFenceErr &&
                  releaseFenceErr.message) || releaseFenceErr));
        // The lock may still be there. Releasing the claim still leaves
        // no token issued; the next lessee's install deletes a leftover
        // lock of this claim.
        return release(handle);
      }).then(function () {
        storeFailed(scope, e);
        return { ok: false, reason: 'store',
                 why: (e && e.message) || String(e) };
      });
    });
  }, function (e) {
    storeFailed(scope, e);
    return { ok: false, reason: 'store', why: (e && e.message) || String(e) };
  });
}

// ---------------------------------------------------------------------------
// ONE LINE PER MINUTE, NOT ONE PER REFUSAL (2026-09-21). A store that cannot
// be asked is a STATE — the pool saturated, the database away — and every
// claim made while it lasts fails the same way. Logged per event it was 2,852
// errors in one product-mode suite run, most of a CI log. So the first
// failure in a minute is logged in full, the rest are counted, and the count
// is flushed as one line when the minute is up. Every refusal is still at
// debug, and the caller still gets `reason: 'store'` each time.
// ---------------------------------------------------------------------------
const STORE_FAILURE_WINDOW_MS = ClusterProperties.STORE_FAILURE_WINDOW_MS;
let storeFailureSince = 0;
let storeFailuresQuiet = 0;
let storeFailureScopes = {};
let storeFailureTimer = null;

function flushStoreFailures() {
  log.debug("Entering flushStoreFailures().");
  storeFailureTimer = null;
  if (storeFailuresQuiet > 0) {
    log.error(errorCodes.tag('STS-CLUSTER-0013') + 'cluster claims: ' +
              storeFailuresQuiet + ' more claim(s) were refused in the last ' +
              'minute because the store could not be asked (' +
              Object.keys(storeFailureScopes).join(', ') + ').');
  }
  storeFailuresQuiet = 0;
  storeFailureScopes = {};
  storeFailureSince = 0;
  log.debug("Leaving flushStoreFailures().");
}

function storeFailed(scope, e) {
  log.debug("Entering storeFailed(). scope=" + scope);
  const why = (e && e.message) || String(e);
  const now = Date.now();
  if (!storeFailureSince ||
      now - storeFailureSince >= STORE_FAILURE_WINDOW_MS) {
    storeFailureSince = now;
    log.error(errorCodes.tag('STS-CLUSTER-0013') + 'cluster claims: the ' +
              'store could not be asked about a "' + scope + '" value: ' +
              why + '. It is refused. Further refusals in the next minute ' +
              'are counted and reported together.');
    if (!storeFailureTimer) {
      storeFailureTimer = setTimeout(flushStoreFailures,
                                     STORE_FAILURE_WINDOW_MS);
      if (storeFailureTimer.unref) {
        storeFailureTimer.unref();
      }
    }
  } else {
    storeFailuresQuiet++;
    storeFailureScopes[scope] = true;
    log.debug('cluster claims: the store could not be asked about a "' +
              scope + '" value: ' + why + ' (counted, not logged).');
  }
  log.debug("Leaving storeFailed().");
}

// Gives a claim back: what it guarded did not happen. Never rejects.
/**
 * Gives a claim back because what it guarded did not happen. Only the claim
 * the handle names is released, and a failure leaves it held until it
 * expires.
 *
 * @param handle - the handle claim() returned
 * @returns a promise of true when released; it never rejects
 */
function release(handle) {
  log.debug("Entering release().");
  if (!handle || !handle.key) {
    log.debug("Leaving release(). No handle.");
    return Promise.resolve(false);
  }
  const theStore = store();
  if (!theStore) {
    const key = memoryKey(handle.scope, handle.realm, handle.key);
    const row = memory.get(key);
    if (row && row.reservation === handle.reservation) {
      memory.delete(key);
      log.debug("Leaving release(). Released, in memory.");
      return Promise.resolve(true);
    }
    log.debug("Leaving release(). Not this claim's.");
    return Promise.resolve(false);
  }
  log.debug("Leaving release(). Asking the store.");
  return Promise.resolve().then(function () {
    return theStore.releaseClaim(handle.scope, handle.realm, handle.key,
                                 handle.reservation);
  }).catch(function (e) {
    log.warn(errorCodes.tag('STS-CLUSTER-0014') + 'cluster claims: releasing ' +
             'a "' + handle.scope + '" claim failed: ' +
             ((e && e.message) || e) + '. It stays held until it expires.');
    return false;
  });
}

/**
 * Gives a claim back if the operation the caller runs in is rolled back
 * (#1590), so that what it guarded can be done again, and keeps it when the
 * operation commits, even if the answer to it then fails. NOT for a value
 * spent by being SHOWN, such as a proof's nonce: that stays spent. With no
 * open unit nothing is rolled back, and the claim is kept.
 *
 * @param handle - what `claim()` answered
 * @returns true when it will be given back on a rollback
 */
function releaseOnRollback(handle) {
  log.debug("Entering releaseOnRollback().");
  const registered = writeScope.compensate(function () {
    return release(handle);
  });
  log.debug("Leaving releaseOnRollback(). " + registered);
  return registered;
}

// ---------------------------------------------------------------------------
// SEVERAL VALUES, CLAIMED TOGETHER (#628, 2026-10-14).
//
//   claimMany({ entries: [{ scope, value }], ttlMs, realm })
//
// Every value or none, under ONE reservation: a directory create claims its
// DN and its username, and was two `claim()`s and, on a refusal of either, a
// release of the other. On postgres it is ONE statement
// (`persistence_postgres.js`, `claimMany()`), which takes every row or none;
// in memory it is this process's map, which nothing between the check and
// the set can interrupt.
//
// Resolves `{ ok: true, handles, claimedAt }`, `{ ok: false, reason: 'used',
// index }` — `index` is an entry somebody else holds — or `{ ok: false,
// reason: 'store', why }`. It never rejects. A store with `claimOnce()` and
// no `claimMany()` (a test's double) is asked row by row, and a partial set
// is given back before the answer, which is what the callers did before.
// ---------------------------------------------------------------------------
/**
 * Claims several single-use values together, every one or none, under one
 * reservation. `opts` holds `entries` (`[{ scope, value }]`), `ttlMs` and
 * `realm`. Resolves `{ ok: true, handles, claimedAt }`, `{ ok: false,
 * reason: 'used', index }` or `{ ok: false, reason: 'store', why }`; it never
 * rejects.
 *
 * @param {any} opts
 * @returns {Promise<any>}
 */
function claimMany(opts) {
  log.debug("Entering claimMany().");
  const o = opts || {};
  const entries = o.entries || [];
  const malformed = !entries.length || entries.some(function (one) {
    return !one || !one.scope || one.value === undefined ||
      one.value === null || one.value === '';
  });
  if (malformed) {
    log.debug("Leaving claimMany(). Malformed.");
    return Promise.resolve({ ok: false, reason: 'store',
      why: 'a claim needs a scope and a value for every entry' });
  }
  const realmId = o.realm === undefined ? realms.currentId()
    : String(o.realm || '');
  const ttlMs = Math.min(MAX_TTL_MS,
                         Math.max(1000, Math.floor(Number(o.ttlMs) || 0)));
  const reservation = stsCrypto.randomBytes(12).toString('base64url');
  const handles = entries.map(function (one) {
    return { scope: String(one.scope), realm: realmId,
             key: digestOf(one.scope, one.value), reservation: reservation };
  });
  const theStore = store();
  if (!theStore) {
    const now = Date.now();
    claimsSinceSweep += 1;
    if (claimsSinceSweep >= MEMORY_SWEEP_EVERY) {
      claimsSinceSweep = 0;
      sweepMemory(now);
    }
    const keys = handles.map(function (handle) {
      return memoryKey(handle.scope, realmId, handle.key);
    });
    const held = keys.findIndex(function (key) {
      const existing = memory.get(key);
      return !!existing && existing.expiresAt > now;
    });
    if (held >= 0) {
      log.debug("Leaving claimMany(). Used, in memory.");
      return Promise.resolve({ ok: false, reason: 'used', index: held });
    }
    // SET BEFORE ANY AWAIT, every one: nothing above yields.
    keys.forEach(function (key) {
      memory.set(key, { reservation: reservation, claimedAt: now,
                        expiresAt: now + ttlMs });
    });
    log.debug("Leaving claimMany(). Claimed, in memory.");
    return Promise.resolve({ ok: true, handles: handles, claimedAt: now });
  }
  ensurePurgeJob();
  if (typeof theStore.claimMany !== 'function') {
    log.debug("Leaving claimMany(). Row by row.");
    return claimRowByRow(theStore, handles, ttlMs);
  }
  log.debug("Leaving claimMany(). Asking the store.");
  return Promise.resolve().then(function () {
    return theStore.claimMany(handles.map(function (handle) {
      return { scope: handle.scope, key: handle.key };
    }), realmId, { ttlMs: ttlMs, reservation: reservation });
  }).then(function (answer) {
    if (answer && answer.claimed) {
      return { ok: true, handles: handles,
               claimedAt: Number(answer.claimedAt) || Date.now() };
    }
    return { ok: false, reason: 'used',
             index: Number((answer && answer.refused) || 0) };
  }, function (e) {
    storeFailed(handles[0].scope, e);
    return { ok: false, reason: 'store', why: (e && e.message) || String(e) };
  });
}

// `claimMany()` against a store with only `claimOnce()`: each row in turn,
// and a partial set given back.
function claimRowByRow(theStore, handles, ttlMs) {
  log.debug("Entering claimRowByRow().");
  log.debug("Leaving claimRowByRow().");
  return Promise.all(handles.map(function (handle) {
    return Promise.resolve().then(function () {
      return theStore.claimOnce(handle.scope, handle.realm, handle.key,
                                { ttlMs: ttlMs,
                                  reservation: handle.reservation });
    }).then(function (answer) {
      return { ok: !!(answer && answer.claimed), store: false, why: '' };
    }, function (e) {
      storeFailed(handle.scope, e);
      return { ok: false, store: true, why: (e && e.message) || String(e) };
    });
  })).then(function (answers) {
    const refused = answers.findIndex(function (one) {
      return !one.ok;
    });
    if (refused < 0) {
      return { ok: true, handles: handles, claimedAt: Date.now() };
    }
    releaseMany(handles.filter(function (handle, i) {
      return answers[i].ok;
    }));
    const failed = answers.find(function (one) {
      return one.store;
    });
    return failed ? { ok: false, reason: 'store', why: failed.why }
      : { ok: false, reason: 'used', index: refused };
  });
}

// Gives several claims back: ONE statement on a store that has
// `releaseClaims()`, each in turn otherwise. Never rejects.
//
// ONLY A FENCED CLAIM'S LOCK IS DELETED FIRST (2026-11-12). #884 deleted
// the fence locks of every handle before its claims, in a synchronous
// transaction of its own, so every directory create a door refused paid a
// BEGIN, a DELETE and a COMMIT that #628 had taken away
// (`tests/directory_create_cluster_claims.js` B3). A fence is installed
// only by claim() with `fence`, which marks the handle. A handle read back
// from the claims table cannot say whether its claim was fenced, so a
// caller releasing those passes `{ fences: true }` — releaseAbandoned()
// does.
/**
 * Gives several claims back, in one statement where the store can. A failure
 * leaves them held until they expire. The fence lock of a handle claim()
 * fenced is deleted first; with `opts.fences`, every handle's is.
 *
 * @param handles - handles claim() or claimMany() returned
 * @param [opts] - `{ fences }`: delete every handle's fence lock first,
 *   for handles read from the claims table
 * @returns a promise of how many were released; it never rejects
 */
function releaseMany(handles, opts) {
  log.debug("Entering releaseMany().");
  const list = (handles || []).filter(function (handle) {
    return handle && handle.key;
  });
  if (!list.length) {
    log.debug("Leaving releaseMany(). Nothing to release.");
    return Promise.resolve(0);
  }
  const theStore = store();
  if (!theStore || typeof theStore.releaseClaims !== 'function') {
    log.debug("Leaving releaseMany(). One at a time.");
    return Promise.all(list.map(release)).then(function (answers) {
      return answers.filter(Boolean).length;
    });
  }
  log.debug("Leaving releaseMany(). Asking the store.");
  // The fence lock first, on the database that writes the guarded row.
  // That delete waits for a flush still share-locking the name, and only
  // then is the claim itself deleted. A crash between the two leaves the
  // claim, which wastes the block and does not reuse it. A store with no
  // fence door releases the claims as it always did.
  const allFences = !!(opts && opts.fences);
  const fenced = list.filter(function (handle) {
    return allFences || handle.fenced === true;
  });
  return Promise.resolve().then(function () {
    if (!fenced.length || typeof theStore.releaseClaimFences !== 'function') {
      return 0;
    }
    return theStore.releaseClaimFences(fenced);
  }).then(function () {
    return theStore.releaseClaims(list);
  }).then(function (count) {
    return Number(count) || 0;
  }, function (e) {
    log.warn(errorCodes.tag('STS-CLUSTER-0014') + 'cluster claims: releasing ' +
             list.length + ' "' + list[0].scope + '" claim(s) failed: ' +
             ((e && e.message) || e) + '. They stay held until they expire.');
    return 0;
  });
}

// ---------------------------------------------------------------------------
// GIVEN BACK WHEN WHAT THEY GUARDED HAS COMMITTED (#628).
//
// On the store the persistence layer writes through, the release rides the
// flush that commits this process's directory writes made so far: its
// DELETE is a statement of THAT transaction (`persistence.js`,
// `releaseClaimsAtCommit()`), so the entry a create wrote and the end of its
// claim commit together — and a flush that fails rolls the release back with
// the entry, leaving the claims until they expire. Anywhere else it is the
// old order: a flush, then a release, and a flush that fails releases
// nothing.
// ---------------------------------------------------------------------------
/**
 * Gives claims back once this process's writes so far have committed: in
 * the flush transaction that commits them where the store can, otherwise
 * after a flush. A flush that fails leaves them held until they expire.
 *
 * @param handles - handles claim() or claimMany() returned
 * @returns a promise of `{ released }`, with `error` when the flush failed;
 *   it never rejects
 */
function releaseAtCommit(handles) {
  log.debug("Entering releaseAtCommit().");
  const list = (handles || []).filter(function (handle) {
    return handle && handle.key;
  });
  if (!list.length) {
    log.debug("Leaving releaseAtCommit(). Nothing to release.");
    return Promise.resolve({ released: false });
  }
  // LAZY, see the header.
  const persistence = require('../persistence/persistence');
  const theStore = store();
  if (theStore && typeof persistence.releaseClaimsAtCommit === 'function' &&
      typeof persistence.currentDriver === 'function' &&
      persistence.currentDriver() === theStore) {
    log.debug("Leaving releaseAtCommit(). In the flush's transaction.");
    return persistence.releaseClaimsAtCommit(list);
  }
  log.debug("Leaving releaseAtCommit(). After a flush.");
  return persistence.flushWhenReleased().then(function (result) {
    if (result && result.error) {
      return { released: false, error: result.error };
    }
    return releaseMany(list).then(function (count) {
      return { released: count > 0 };
    });
  }, function (e) {
    log.debug("Caught in releaseAtCommit(): " + ((e && e.message) || e));
    return { released: false, error: (e && e.message) || String(e) };
  });
}

// Binds a claim to a response: kept when it finishes 2xx or 3xx, released
// otherwise — the shape `used_assertions.js` gives an assertion. A redirect
// counts as success because the protocols that spend codes in a browser answer
// with one.
/**
 * Binds a claim to a response: kept when it finishes 2xx or 3xx, released
 * when it finishes otherwise or closes unfinished.
 *
 * @param res - the response
 * @param handle - the handle claim() returned
 */
function releaseUnlessSucceeded(res, handle) {
  log.debug("Entering releaseUnlessSucceeded().");
  if (!res || typeof res.once !== 'function' || !handle) {
    log.debug("Leaving releaseUnlessSucceeded(). Nothing to bind.");
    return;
  }
  let settled = false;
  res.once('finish', function () {
    if (!settled) {
      settled = true;
      if (!(res.statusCode >= HttpStatus.OK && res
        .statusCode < HttpStatus.BAD_REQUEST)) {
        release(handle);
      }
    }
  });
  res.once('close', function () {
    if (!settled) {
      settled = true;
      if (!res.writableEnded) {
        release(handle);
      }
    }
  });
  log.debug("Leaving releaseUnlessSucceeded().");
}

// Whether a live claim exists, without making one.
/**
 * Says whether a live claim on a value exists, without making one.
 *
 * @param opts - `scope`, `value` and `realm`, as for claim()
 * @returns a promise of true while a claim is held
 */
function isClaimed(opts) {
  log.debug("Entering isClaimed().");
  const o = opts || {};
  const scope = String(o.scope || '');
  const realmId = o.realm === undefined ? realms.currentId()
    : String(o.realm || '');
  const digest = digestOf(scope, o.value);
  const theStore = store();
  if (!theStore) {
    const row = memory.get(memoryKey(scope, realmId, digest));
    log.debug("Leaving isClaimed(). In memory.");
    return Promise.resolve(!!row && row.expiresAt > Date.now());
  }
  log.debug("Leaving isClaimed(). Asking the store.");
  return Promise.resolve().then(function () {
    return theStore.claimHeld(scope, realmId, digest);
  });
}

// For tests.
/**
 * Forgets this process's in-memory claims. For tests.
 */
function reset() {
  log.debug("Entering reset().");
  memory.clear();
  claimsSinceSweep = 0;
  log.debug("Leaving reset().");
}

capabilities.provide('cluster.claims');

// The fence lock of one claim reservation (#884). The reservation is the
// last component, as an origin lock's is: releasing the claim deletes this
// row, and a flush that share-locked it then finds it gone. A stable name
// would still be there, and READ COMMITTED would keep the stale holder.
// The claim's key is the digest, so the name does not carry the block
// number. No Entering/Leaving pair: a minted flush and a block claim both
// call it, and the line would sit on every fenced publish.
function claimFenceLockName(scope, realm, key, reservation) {
  return 'fence:claim:' + String(scope || '') + ':' +
    String(realm || '') + ':' + String(key || '') + ':' +
    String(reservation || '');
}

// ---------------------------------------------------------------------------
// A CLAIM WHOSE HOLDER HAS GONE (#884).
//
// The access-token status list leases blocks for as long as a token from
// the block can live, and a process that exits leaves those rows behind.
// The holder text is `origin`, `origin@node`, or empty. This decides which
// rows to give back. It does not read the store: both engines list the rows
// and the gone memberships, and the decision stays one function.
//
//   * `bareOwn` — this process just started and now holds `ownOrigin`, so
//     every claim of that origin is a previous life, including `@` this
//     same node (a worker restart keeps the membership id). The periodic
//     job never sets it: that would free blocks this process is handing out.
//   * A stable origin (`n:…`) with no live origin claim is a process that
//     has stopped renewing it, on this node or another. A `pid-…` origin
//     took no such claim, so a missing one proves nothing. "Live" here
//     includes a claim that lapsed less than ORIGIN_LAPSE_GRACE_MS ago
//     (below): the store answers that list, and this function reads it.
//   * An `@node` whose membership has left or expired, and is not this
//     process's node, is gone even while its origin claim still has a few
//     seconds to live. A node id that is in neither list is not gone:
//     absence of a membership row proves nothing.
// ---------------------------------------------------------------------------
/**
 * Selects the claims whose holder has gone.
 *
 * @param rows - `{ origin }` rows, the live claims of one scope
 * @param ctx - `ownOrigin`, `selfNode`, `bareOwn`, `goneNodes` (the
 *   memberships that have left or expired) and `liveOrigins` (the stable
 *   origins that still hold an origin claim; omitted means unknown, and
 *   then a missing claim releases nothing)
 * @returns the rows to release
 */
function selectAbandoned(rows, ctx) {
  log.debug("Entering selectAbandoned().");
  const o = ctx || {};
  const own = String(o.ownOrigin || '');
  const selfNode = String(o.selfNode || '');
  const gone = o.goneNodes instanceof Set ? o.goneNodes
    : new Set(o.goneNodes || []);
  const knowLive = o.liveOrigins !== undefined && o.liveOrigins !== null;
  const live = o.liveOrigins instanceof Set ? o.liveOrigins
    : new Set(o.liveOrigins || []);
  const bareOwn = !!o.bareOwn;
  const out = (rows || []).filter(function (row) {
    const text = String((row && row.origin) || '');
    const at = text.lastIndexOf('@');
    const nodeId = at < 0 ? '' : text.slice(at + 1);
    const bare = at < 0 ? text : text.slice(0, at);
    if (bareOwn && own && bare === own) {
      return true;
    }
    if (knowLive && bare.indexOf('n:') === 0 && !live.has(bare)) {
      return true;
    }
    if (selfNode && nodeId === selfNode) {
      return false;
    }
    if (!nodeId) {
      return false;
    }
    return gone.has(nodeId);
  });
  log.debug("Leaving selectAbandoned(). " + out.length + ".");
  return out;
}

// ---------------------------------------------------------------------------
// HOW LONG AN ORIGIN CLAIM MAY HAVE LAPSED AND STILL COUNT AS LIVE (#884's
// review, 2026-11-13). The origin claim lives 30 s and is renewed every
// 10 s (`persistence.js`). Since #770 a renewal on a busy liveness
// connection times out rather than waits, so a process that is running
// can see its claim lapse for a few seconds, and it re-asserts the claim
// on its next write (LAPSED IS NOT TAKEN, `persistence/CLAUDE.md`). Read
// as gone at once, the reap job took that process's block while it was
// handing out indexes from it, and the next tokens failed (STS-OAUTH-1009).
//
// So a lapse counts only once it is older than this: three origin-claim
// lifetimes, two minutes after the last renewal that landed. A process
// whose renewals have all failed for that long has stopped (or its node's
// database is unreachable to it, and then nothing it publishes commits).
// What that costs is a crashed holder's blocks staying out for 90 s more,
// which the restart's own release (`bareOwn`) does not wait for at all.
// The holder's half is in `access_token_status.ts`: it waits for its
// commit unless its own origin was confirmed within one lifetime, so a
// publish it does not wait for is made at least this long before any
// release could happen, and is still checked at its response's commit.
// ---------------------------------------------------------------------------
const ORIGIN_LAPSE_GRACE_MS = ClusterProperties.ORIGIN_LAPSE_GRACE_MS;

/**
 * Releases the live claims of one scope whose holder has gone. With no
 * shared table there is nothing to release: this process's memory dies
 * with it. Never rejects from a missing table; a store error rejects.
 *
 * @param scope - the claim scope
 * @param opts - `bareOwn`, and `ownOrigin` / `selfNode` when the caller
 *   already knows them (otherwise this process's origin and node)
 * @returns a promise of how many were released
 */
function releaseAbandoned(scope, opts) {
  log.debug("Entering releaseAbandoned().");
  const theStore = store();
  if (!theStore || typeof theStore.claimsOfScope !== 'function' ||
      typeof theStore.goneNodeIds !== 'function' ||
      typeof theStore.liveOriginKeys !== 'function') {
    log.debug("Leaving releaseAbandoned(). No shared claims table.");
    return Promise.resolve(0);
  }
  const o = opts || {};
  let own = o.ownOrigin !== undefined && o.ownOrigin !== null
    ? String(o.ownOrigin || '') : null;
  let selfNode = o.selfNode !== undefined && o.selfNode !== null
    ? String(o.selfNode || '') : null;
  log.debug("Leaving releaseAbandoned(). Asking the store.");
  return Promise.resolve().then(function () {
    if (own === null || selfNode === null) {
      const persistence = require('../persistence/persistence');
      const cluster = require('./cluster');
      if (own === null) {
        own = String(persistence.originId() || '');
      }
      if (selfNode === null) {
        selfNode = String(cluster.nodeId() || '');
      }
    }
    return Promise.all([
      theStore.claimsOfScope(String(scope || '')),
      theStore.goneNodeIds(),
      theStore.liveOriginKeys(ORIGIN_LAPSE_GRACE_MS)
    ]);
  }).then(function (answers) {
    const selected = selectAbandoned(answers[0] || [], {
      ownOrigin: own, selfNode: selfNode, bareOwn: !!o.bareOwn,
      goneNodes: answers[1] || [], liveOrigins: answers[2] || []
    });
    if (!selected.length) {
      return 0;
    }
    // Rows from the table do not say whether their claim was fenced.
    return releaseMany(selected, { fences: true });
  });
}

// ---------------------------------------------------------------------------
// THE SAME CLAIM, ANSWERED NOW WHEN IT CAN BE (#190).
//
// `claimInProcess(opts)` answers exactly what `claim()` would — synchronously
// — when this process holds no shared claims table, so the claim is the
// in-memory one and nothing needs awaiting; and `null` when a shared table is
// configured, which is the caller's cue to `claim()` and wait. It exists for a
// handler that must stay synchronous where it can (the SAML 2.0 Single
// Sign-On service, whose refusals several in-process tests read straight off
// the response), and it takes nothing away where it cannot: with a table the
// answer is the table's, as it always is.
// ---------------------------------------------------------------------------
/**
 * Answers what claim() would, synchronously, when this process holds no
 * shared claims table; returns null when one is configured, and the caller
 * must then claim() and wait.
 *
 * @param {any} opts
 * @returns {import('../types/cluster').ClaimResult | null}
 */
function claimInProcess(opts) {
  log.debug("Entering claimInProcess().");
  if (store()) {
    log.debug("Leaving claimInProcess(). A shared table: claim() instead.");
    return null;
  }
  const o = opts || {};
  const scope = String(o.scope || '');
  if (!scope || o.value === undefined || o.value === null || o.value === '') {
    log.debug("Leaving claimInProcess(). Malformed.");
    return { ok: false, reason: 'store',
             why: 'a claim needs a scope and a value' };
  }
  const realmId = o.realm === undefined ? realms.currentId()
    : String(o.realm || '');
  const ttlMs = Math.min(MAX_TTL_MS,
                         Math.max(1000, Math.floor(Number(o.ttlMs) || 0)));
  const digest = digestOf(scope, o.value);
  const now = Date.now();
  claimsSinceSweep += 1;
  if (claimsSinceSweep >= MEMORY_SWEEP_EVERY) {
    claimsSinceSweep = 0;
    sweepMemory(now);
  }
  const key = memoryKey(scope, realmId, digest);
  const existing = memory.get(key);
  if (existing && existing.expiresAt > now) {
    log.debug("Leaving claimInProcess(). Used, in memory.");
    return { ok: false, reason: 'used',
             existing: { claimedAt: existing.claimedAt,
                         expiresAt: existing.expiresAt,
                         origin: 'this process' } };
  }
  const reservation = stsCrypto.randomBytes(12).toString('base64url');
  memory.set(key, { reservation: reservation, claimedAt: now,
                    expiresAt: now + ttlMs });
  log.debug("Leaving claimInProcess(). Claimed, in memory.");
  return { ok: true, claimedAt: now,
           handle: { scope: scope, realm: realmId, key: digest,
                     reservation: reservation } };
}

/**
 * Single-use values claimed once across every node (#46): authorization
 * codes, artifacts and the like, held by one conditional insert in the shared
 * store, or in this process's memory where the store cannot be shared. A
 * store that cannot be asked fails closed.
 * @namespace
 */
module.exports = {
  claim: claim,
  claimMany: claimMany,
  claimInProcess: claimInProcess,
  release: release,
  releaseOnRollback: releaseOnRollback,
  releaseMany: releaseMany,
  releaseAtCommit: releaseAtCommit,
  releaseUnlessSucceeded: releaseUnlessSucceeded,
  isClaimed: isClaimed,
  digestOf: digestOf,
  ensurePurgeJob: ensurePurgeJob,
  selectAbandoned: selectAbandoned,
  releaseAbandoned: releaseAbandoned,
  ORIGIN_LAPSE_GRACE_MS: ORIGIN_LAPSE_GRACE_MS,
  claimFenceLockName: claimFenceLockName,
  reset: reset
};
