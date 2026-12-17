// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_signups.ts
//
// ===========================================================================
// THE PENDING SIGN-UPS OF EMAIL-FIRST NATIVE REGISTRATION (#1395, rcbj's
// decision on PR #2754's sixth round).
//
// Step 1 of a native registration names an address and nothing else. A
// free address is mailed a single-use link, and THIS is the record of it:
// not a directory entry, and nothing a listing, an export, SCIM or a count
// of people sees. Step 2 opens the link, and only then is a username chosen
// and a person created (authn/registration.ts).
//
// WHAT A RECORD HOLDS, AND NOTHING ELSE: the link token's digest as its key
// (`crypto.credentialDigest()`, never the token: rcbj's standing rule that a
// one-time value is kept as a hash), the address, the realm, the expiry and
// how many step-2 submits have failed. The token itself exists in the mail
// and in the browser that opens it.
//
// PER REALM AND CELL TIER. The store is a `realms.map()` with `persist`, so
// it is per realm at its declaration (root CLAUDE.md, *Trust realms*), and
// `registration.signups` is a CELL-minted handle in persistence/tiers.js: a
// record names somebody's address. The token is stamped with the cell that
// minted it (`cellLocator.stamp()`), and step 2 is relayed there.
//
// EXPIRY, BOTH HALVES (root CLAUDE.md, *Anything periodic is a scheduler
// job*): the expiry is checked at every read, and the clean-up is the
// scheduler's — the minted-expiry purge for the persisted rows (the
// `expiresAt` field) and the cache registry's per-process ejection job for
// this process's map. Nothing here starts a timer.
//
// THE CAP. A realm holds at most `selfService.maxPendingSignups` records.
// One address holds at most one: a second step 1 for it replaces the
// first, whose link then fails. Past the cap a step 1 is refused before any
// address is looked at (STS-SREG-0036), so the refusal says nothing about
// the address; nothing older is evicted to make room, because evicting
// would let one client cancel everybody else's links.
//
// SPENT ONCE, ACROSS NODES. `open()` holds the link under a claim
// (`registration.signup-attempt`) for the length of one submit, so two
// submits of one link — on one node or two — cannot both run; the second
// is told another submit holds it (STS-SREG-0037). A submit that succeeds
// marks the link spent (`registration.signup-spent`, until past its expiry)
// and deletes the record; one that fails gives the hold back and counts the
// failure, and the link can be tried again until it expires or has failed
// `REGISTRATION_SIGNUP_ATTEMPTS` times. Claims are keyed by the digest.
//
// A LIBRARY: it registers no route. authn/registration.ts is the door.
// ===========================================================================

import helpers = require('../common/helpers');
import stsCrypto = require('../common/crypto');
import config = require('../common/config');
import realms = require('../common/realms');
import cacheRegistry = require('../common/cache_registry');
import cellLocator = require('../common/cell_locator');
import CommonProperties = require('../common/properties');

const { log } = helpers;

type Json = any;

const ATTEMPT_SCOPE = 'registration.signup-attempt';
const SPENT_SCOPE = 'registration.signup-spent';
const ATTEMPT_MS = CommonProperties.REGISTRATION_SIGNUP_ATTEMPT_MS;
const MAX_ATTEMPTS = CommonProperties.REGISTRATION_SIGNUP_ATTEMPTS;
const SPENT_SLACK_MS = CommonProperties.REGISTRATION_SIGNUP_SPENT_SLACK_MS;

const signups = realms.map({ persist: 'registration.signups',
                             tombstone: true,
                             // The record's `expiresAt`, in ms.
                             expiresAt: realms.expiryField('expiresAt', 1) });

const signupsCount = cacheRegistry.register({
  name: 'registration.signups',
  title: 'Pending self-registration sign-ups',
  description: 'The links step 1 of a native self-registration mailed to ' +
    'an address nobody holds, each kept as its token\'s digest, the ' +
    'address and an expiry until step 2 creates the account.',
  owner: 'authn/registration_signups.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'a sign-up link this realm mailed, so step 2 may go on',
  settings: ['selfService.maxPendingSignups', 'mail.verificationTtlMinutes'],
  maxEntries: function (): number {
    return Number(config.value('selfService.maxPendingSignups'));
  },
  bound: 'Enforced: selfService.maxPendingSignups per realm, refused at ' +
    'the insert; one per address.',
  lifetime: function (): string {
    return 'mail.verificationTtlMinutes (' +
      Number(config.value('mail.verificationTtlMinutes')) + ' min), or ' +
      'until step 2 creates the account.';
  },
  eject: cacheRegistry.realmMapEjector(realms, signups,
    function (row: Json, key: unknown, now: number): boolean {
      void key;
      return !row || Number(row.expiresAt) <= now;
    }),
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, signups,
      function (row: Json, key: unknown): object {
        return { key: cacheRegistry.digestKey(key),
                 validUntil: row ? Number(row.expiresAt) : null };
      });
  }
});

/**
 * What step 2 holds while it runs: the record, its digest and the claim.
 */
interface Opened {
  ok: boolean;
  digest?: string;
  row?: Json;
  hold?: Json;
  reason?: string;
  code?: string;
}

/**
 * The pending sign-ups of email-first native registration.
 */
class RegistrationSignups {
  /**
   * The dependencies the composition root passes.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): Json {
    log.debug("Entering RegistrationSignups.defaultDeps().");
    log.debug("Leaving RegistrationSignups.defaultDeps().");
    return {
      log: log,
      config: config,
      realms: realms,
      now: function (): number {
        return Date.now();
      },
      claims: function (): Json {
        return require('../cluster/cluster_claims');
      },
      persistence: function (): Json {
        return require('../persistence/persistence');
      }
    };
  }

  /**
   * @param deps - log, config, realms, the clock, the claim registry and
   *   the persistence store (the last two as functions, required late)
   */
  constructor(private readonly deps: Json) {
    log.debug("Entering RegistrationSignups.constructor().");
    log.debug("Leaving RegistrationSignups.constructor().");
  }

  /**
   * A link's lifetime: the one a verification link has.
   *
   * @returns milliseconds, at least a minute
   */
  lifetimeMs(): number {
    log.debug("Entering RegistrationSignups.lifetimeMs().");
    const minutes = Number(this.deps.config.value(
      'mail.verificationTtlMinutes'));
    log.debug("Leaving RegistrationSignups.lifetimeMs().");
    return Math.max(1, minutes > 0 ? minutes : 1) * 60000;
  }

  /**
   * How many unexpired records the ambient realm holds.
   *
   * @returns the count
   */
  count(): number {
    log.debug("Entering RegistrationSignups.count().");
    const now = this.deps.now();
    let n = 0;
    signups.forEach(function (row: Json) {
      if (row && Number(row.expiresAt) > now) {
        n += 1;
      }
    });
    log.debug("Leaving RegistrationSignups.count(). " + n);
    return n;
  }

  /**
   * Whether one more record fits under the cap. Asked before the address
   * is looked at.
   *
   * @returns whether a record may be added
   */
  hasRoom(): boolean {
    log.debug("Entering RegistrationSignups.hasRoom().");
    const max = Number(this.deps.config.value(
      'selfService.maxPendingSignups'));
    const room = !(max > 0) || this.count() < max;
    log.debug("Leaving RegistrationSignups.hasRoom(). " + room);
    return room;
  }

  /**
   * Draws a token and stores its digest for one address, replacing any
   * record the address already has. The token is answered once, here, for
   * the mail; it is not kept.
   *
   * @param address - the address, as the person typed it
   * @returns `{ ok: true, token, expiresMinutes }`, or `{ ok: false }`
   *   when the realm is at its cap
   */
  mint(address: string): Json {
    log.debug("Entering RegistrationSignups.mint().");
    const mail = String(address || '').trim();
    const lower = mail.toLowerCase();
    const stale: string[] = [];
    signups.forEach(function (row: Json, key: string) {
      if (row && String(row.mail || '').toLowerCase() === lower) {
        stale.push(key);
      }
    });
    stale.forEach(function (key: string) {
      signups.delete(key);
    });
    if (!this.hasRoom()) {
      signupsCount.refused();
      log.debug("Leaving RegistrationSignups.mint(). Full.");
      return { ok: false };
    }
    const token = cellLocator.stamp(stsCrypto.randomBytes(32)
      .toString('base64url'));
    const ttl = this.lifetimeMs();
    signups.set(stsCrypto.credentialDigest(token), {
      mail: mail,
      realm: String(this.deps.realms.currentId() || ''),
      expiresAt: this.deps.now() + ttl,
      attempts: 0
    });
    log.debug("Leaving RegistrationSignups.mint().");
    return { ok: true, token: token,
             expiresMinutes: Math.round(ttl / 60000) };
  }

  /**
   * The unexpired record of a digest, or null. An expired one is deleted
   * here: the expiry is checked at the read, whenever the job last ran.
   *
   * @param digest - the token's digest
   * @returns the record, or null
   */
  private live(digest: string): Json {
    log.debug("Entering RegistrationSignups.live().");
    const row = signups.get(digest);
    if (!row) {
      log.debug("Leaving RegistrationSignups.live(). None.");
      return null;
    }
    if (!(Number(row.expiresAt) > this.deps.now())) {
      signups.delete(digest);
      log.debug("Leaving RegistrationSignups.live(). Expired.");
      return null;
    }
    log.debug("Leaving RegistrationSignups.live().");
    return row;
  }

  /**
   * Catches up with the store on a cluster, so a record another node
   * minted, changed or deleted is read as it stands. A store that cannot
   * be asked leaves what has replicated so far; the claims still keep two
   * submits apart.
   *
   * @returns nothing
   */
  private async catchUp(): Promise<void> {
    log.debug("Entering RegistrationSignups.catchUp().");
    try {
      const store = this.deps.persistence();
      if (store && typeof store.clusterStore === 'function' &&
          store.clusterStore() && typeof store.syncNow === 'function') {
        await store.syncNow();
      }
    } catch (e) {
      log.debug("Caught in RegistrationSignups.catchUp(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving RegistrationSignups.catchUp().");
  }

  /**
   * Opens a link for one step-2 submit: the record found, the link held
   * against every other submit across the cluster, and the spent mark
   * asked. The caller ends it with `spend()` or `failed()`.
   *
   * @param token - the token from the link
   * @returns `{ ok: true, digest, row, hold }`, or `{ ok: false, reason:
   *   'invalid' | 'busy' | 'store', code }`
   */
  async open(token: string): Promise<Opened> {
    log.debug("Entering RegistrationSignups.open().");
    const value = String(token || '').trim();
    if (!value) {
      log.debug("Leaving RegistrationSignups.open(). No token.");
      return { ok: false, reason: 'invalid', code: 'STS-SREG-0035' };
    }
    const digest = stsCrypto.credentialDigest(value);
    if (!this.live(digest)) {
      await this.catchUp();
    }
    if (!this.live(digest)) {
      signupsCount.miss();
      log.debug("Leaving RegistrationSignups.open(). Unknown.");
      return { ok: false, reason: 'invalid', code: 'STS-SREG-0035' };
    }
    signupsCount.hit();
    const claims = this.deps.claims();
    const realm = String(this.deps.realms.currentId() || '');
    let held: Json = null;
    try {
      held = await claims.claim({ scope: ATTEMPT_SCOPE, value: digest,
                                  ttlMs: ATTEMPT_MS, realm: realm });
    } catch (e) {
      // claim() does not reject. A throw is a store that was not asked.
      log.debug("Caught in RegistrationSignups.open(): " +
        ((e && e.message) || e));
      held = { ok: false, reason: 'store' };
    }
    if (!held || held.ok !== true) {
      const busy = !!held && held.reason === 'used';
      log.debug("Leaving RegistrationSignups.open(). " +
        (busy ? 'Held by another submit.' : 'No claim store.'));
      return busy
        ? { ok: false, reason: 'busy', code: 'STS-SREG-0037' }
        : { ok: false, reason: 'store', code: 'STS-SREG-0038' };
    }
    let spent = false;
    try {
      spent = await claims.isClaimed({ scope: SPENT_SCOPE, value: digest,
                                       realm: realm });
    } catch (e) {
      // A spent mark that cannot be read is not "unspent".
      log.debug("Caught in RegistrationSignups.open(): " +
        ((e && e.message) || e));
      await this.release(held.handle);
      log.debug("Leaving RegistrationSignups.open(). Spent unknown.");
      return { ok: false, reason: 'store', code: 'STS-SREG-0038' };
    }
    await this.catchUp();
    const row = this.live(digest);
    if (spent || !row) {
      await this.release(held.handle);
      log.debug("Leaving RegistrationSignups.open(). Spent or gone.");
      return { ok: false, reason: 'invalid', code: 'STS-SREG-0035' };
    }
    log.debug("Leaving RegistrationSignups.open().");
    return { ok: true, digest: digest, row: row, hold: held.handle };
  }

  /**
   * Ends a submit that created the account: the link marked spent past
   * its expiry, the record deleted, the hold given back.
   *
   * @param opened - what `open()` answered
   * @returns whether the spent mark was written
   */
  async spend(opened: Opened): Promise<boolean> {
    log.debug("Entering RegistrationSignups.spend().");
    const digest = String(opened.digest || '');
    const row = opened.row || {};
    const claims = this.deps.claims();
    let marked = false;
    try {
      const ttl = Math.max(1000, Number(row.expiresAt) - this.deps.now()) +
        SPENT_SLACK_MS;
      const answer = await claims.claim({ scope: SPENT_SCOPE,
        value: digest, ttlMs: ttl,
        realm: String(this.deps.realms.currentId() || '') });
      marked = !!answer && (answer.ok === true || answer.reason === 'used');
    } catch (e) {
      // The record is deleted below, and the hold outlives the
      // replication of that delete; recorded, not a second failure.
      log.debug("Caught in RegistrationSignups.spend(): " +
        ((e && e.message) || e));
    }
    signups.delete(digest);
    if (marked) {
      await this.release(opened.hold);
    }
    log.debug("Leaving RegistrationSignups.spend(). " + marked);
    return marked;
  }

  /**
   * Ends a submit that did not create the account: the failure counted,
   * the record gone at `REGISTRATION_SIGNUP_ATTEMPTS`, the hold given back
   * so the link can be tried again.
   *
   * @param opened - what `open()` answered
   * @returns nothing
   */
  async failed(opened: Opened): Promise<void> {
    log.debug("Entering RegistrationSignups.failed().");
    const digest = String(opened.digest || '');
    const row = this.live(digest);
    if (row) {
      const attempts = Number(row.attempts || 0) + 1;
      if (attempts >= MAX_ATTEMPTS) {
        signups.delete(digest);
      } else {
        signups.set(digest, Object.assign({}, row, { attempts: attempts }));
      }
    }
    await this.release(opened.hold);
    log.debug("Leaving RegistrationSignups.failed().");
  }

  /**
   * Gives a hold back. release() does not reject; a throw leaves the hold
   * until its ttl, which is the registry's own rule.
   *
   * @param handle - the claim's handle
   * @returns nothing
   */
  private async release(handle: Json): Promise<void> {
    log.debug("Entering RegistrationSignups.release().");
    try {
      if (handle) {
        await this.deps.claims().release(handle);
      }
    } catch (e) {
      log.debug("Caught in RegistrationSignups.release(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving RegistrationSignups.release().");
  }
}

let instance: RegistrationSignups | null = null;

/**
 * The instance, built on first use.
 *
 * @returns the instance
 */
function shared(): RegistrationSignups {
  log.debug("Entering shared().");
  if (!instance) {
    instance = new RegistrationSignups(RegistrationSignups.defaultDeps());
  }
  log.debug("Leaving shared().");
  return instance;
}

/**
 * FOR TESTS: the ambient realm's records as they are stored, key and row,
 * so a test can show that no token is in them. Nothing in the service
 * calls it.
 *
 * @returns `[{ key, row }]`
 */
function testOnlyRows(): Json[] {
  log.debug("Entering testOnlyRows().");
  const rows: Json[] = [];
  signups.forEach(function (row: Json, key: string) {
    rows.push({ key: key, row: row });
  });
  log.debug("Leaving testOnlyRows().");
  return rows;
}

/**
 * The pending sign-ups (#1395, email-first).
 * @namespace
 */
export = {
  RegistrationSignups: RegistrationSignups,
  shared: shared,
  testOnlyRows: testOnlyRows,
  ATTEMPT_SCOPE: ATTEMPT_SCOPE,
  SPENT_SCOPE: SPENT_SCOPE
};
