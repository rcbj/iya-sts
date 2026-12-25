// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_lock.ts
//
// ===========================================================================
// ONE REGISTRATION ACT ON ONE PERSON AT A TIME, ON EVERY NODE (#1395's
// review, blocker 6).
//
// The expiry job, the retention job, an administrator's approve and reject
// each READ a person's registration facts and then WRITE or DELETE on what
// they read. Without a lock the job could read "pending, unverified, old",
// the person verify their address on another node, and the job delete an
// account that had just become active. So each of those acts runs under
// this lock, and re-reads the person once it holds it:
//
// * **A CLAIM, NOT A MUTEX** (`cluster/cluster_claims.js`): one atomic
//   insert where the store is shared, this process's map otherwise.
//   `common/holder_lock.js` is the pattern. A second act meanwhile is
//   refused, `busy`; a store that cannot be asked is refused too, `store`.
// * **THE NAME IS CASE-FOLDED**, as the directory files a name.
// * **CAUGHT UP FIRST**: once the claim is held the process pulls the
//   store's change log (`persistence.syncNow()`), so the re-read sees the
//   last writer's facts.
// * **GIVEN BACK ONCE THE WRITES HAVE COMMITTED** (`commitThrough()`), and
//   given back when that commit fails, so a failed write does not hold the
//   person for the claim's whole lifetime.
//
// ANOTHER SCOPE MAY BE NAMED (#3028): `agents.ts` binds a credential
// reference to one agent under this lock, with a scope of its own. An act
// that must not decide on what this process last heard reads `caughtUp`.
//
// The modules are required when an act asks: `cluster_claims` and
// `persistence` are leaves for this purpose, and this file is required by
// the jobs, the management API and the portal, which must not pull them in
// at load. It registers no route.
// ===========================================================================

import helpers = require('./helpers');
import realms = require('./realms');
import CommonProperties = require('./properties');

const { log } = helpers;

type Json = any;

const SCOPE = 'registration.person';

/**
 * A per-person claim around a registration act.
 */
class RegistrationLock {
  static readonly SCOPE = SCOPE;

  /**
   * The claim registry, or null when it cannot be loaded.
   *
   * @returns the module, or null
   */
  static claims(): Json {
    log.debug('Entering RegistrationLock.claims().');
    let mod: Json = null;
    try {
      mod = require('../cluster/cluster_claims');
    } catch (e) {
      // No registry: the act is refused as a store that cannot be asked.
      log.debug('Caught in RegistrationLock.claims(): ' +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug('Leaving RegistrationLock.claims().');
    return mod;
  }

  /**
   * The persistence store, or null.
   *
   * @returns the module, or null
   */
  static persistence(): Json {
    log.debug('Entering RegistrationLock.persistence().');
    let mod: Json = null;
    try {
      mod = require('../persistence/persistence');
    } catch (e) {
      // No store: nothing to catch up with and nothing to commit.
      log.debug('Caught in RegistrationLock.persistence(): ' +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug('Leaving RegistrationLock.persistence().');
    return mod;
  }

  /**
   * Takes the lock for one person in the ambient realm, then catches up.
   *
   * @param name - the person's username, or what another scope holds
   * @param scope - the kind of thing `name` is; a person unless given
   * @returns `{ ok: true, handle, caughtUp }`, `caughtUp` false where the
   *   store's changes were not read, or `{ ok: false, reason }` where the
   *   reason is `busy` or `store`
   */
  static async acquire(name: string, scope: string = SCOPE): Promise<Json> {
    log.debug('Entering RegistrationLock.acquire().');
    const who = String(name == null ? '' : name).trim().toLowerCase();
    const claims = RegistrationLock.claims();
    if (!who || !claims || typeof claims.claim !== 'function') {
      log.debug('Leaving RegistrationLock.acquire(). No registry.');
      return { ok: false, reason: 'store' };
    }
    let taken: Json = null;
    try {
      taken = await claims.claim({
        scope: scope,
        value: who,
        ttlMs: CommonProperties.REGISTRATION_LOCK_TTL_MS,
        realm: String(realms.currentId() || '')
      });
    } catch (e) {
      // claim() does not reject. A throw is a store that cannot be asked.
      log.debug('Caught in RegistrationLock.acquire(): ' +
        ((e && e.message) || e));
      taken = null;
    }
    if (!taken || taken.ok !== true) {
      const busy = !!taken && taken.reason === 'used';
      log.debug('Leaving RegistrationLock.acquire(). ' +
        (busy ? 'Busy.' : 'No store.'));
      return { ok: false, reason: busy ? 'busy' : 'store' };
    }
    const store = RegistrationLock.persistence();
    let caughtUp = true;
    try {
      if (store && typeof store.clusterStore === 'function' &&
          store.clusterStore() && typeof store.syncNow === 'function') {
        const state = await store.syncNow();
        // A process that coordinates with nobody has nothing to hear.
        caughtUp = !state || state.caughtUp !== false ||
          state.coordinating === false;
      }
    } catch (e) {
      caughtUp = false;
      // A catch-up that failed reads the person as replicated so far. The
      // claim still keeps the acts on this person one at a time.
      log.debug('Caught in RegistrationLock.acquire(): ' +
        ((e && e.message) || e));
    }
    log.debug('Leaving RegistrationLock.acquire().');
    return { ok: true, handle: taken.handle, caughtUp: caughtUp };
  }

  /**
   * Gives the lock back once this process's writes have committed, or
   * failed to. Never rejects.
   *
   * @param lock - what acquire() answered
   * @returns nothing
   */
  static async release(lock: Json): Promise<void> {
    log.debug('Entering RegistrationLock.release().');
    if (!lock || !lock.handle) {
      log.debug('Leaving RegistrationLock.release(). Nothing held.');
      return;
    }
    const store = RegistrationLock.persistence();
    try {
      if (store && typeof store.commitThrough === 'function') {
        await store.commitThrough();
      }
    } catch (e) {
      // The writes did not commit. The claim is still given back, so the
      // next act reads what the store holds.
      log.debug('Caught in RegistrationLock.release(): ' +
        ((e && e.message) || e));
    }
    const claims = RegistrationLock.claims();
    try {
      if (claims && typeof claims.release === 'function') {
        await claims.release(lock.handle);
      }
    } catch (e) {
      // release() does not reject. A throw leaves the claim to its ttl.
      log.debug('Caught in RegistrationLock.release(): ' +
        ((e && e.message) || e));
    }
    log.debug('Leaving RegistrationLock.release().');
  }

  /**
   * Runs one act under the person's lock, giving it back however it ends.
   *
   * @param name - the person's username
   * @param fn - the act; it re-reads the person before it writes. It is
   *   handed the lock
   * @param scope - `acquire()`'s
   * @returns fn's answer, or `{ ok: false, locked: reason }` when the lock
   *   could not be taken
   */
  static async withLock(name: string,
                        fn: (lock: Json) => Promise<Json> | Json,
                        scope: string = SCOPE): Promise<Json> {
    log.debug('Entering RegistrationLock.withLock().');
    const lock = await RegistrationLock.acquire(name, scope);
    if (!lock.ok) {
      log.debug('Leaving RegistrationLock.withLock(). Not taken.');
      return { ok: false, locked: lock.reason };
    }
    try {
      const out = await fn(lock);
      log.debug('Leaving RegistrationLock.withLock().');
      return out;
    } finally {
      await RegistrationLock.release(lock);
    }
  }
}

export = RegistrationLock;
