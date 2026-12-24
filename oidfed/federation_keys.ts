// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: federation_keys.ts
//
// ===========================================================================
// A REALM'S FEDERATION ENTITY KEYS (OpenID Federation 1.1 sections 3.1.1,
// 8.7 and 11; #132, #133, 2026-09-23).
//
// Every statement a realm makes as a federation entity — its Entity
// Configuration, the Subordinate Statements it issues, its Trust Marks, its
// resolve and status responses, its historical key list — is signed with a
// FEDERATION ENTITY KEY, published in the `jwks` of its Entity Configuration.
// rcbj's answer 3 on #132: a key per realm, SEPARATE from the protocol
// signing keys (3.1.1: "These Federation Entity Keys SHOULD NOT be used in
// other protocols"), rotated with overlap, and every key it has retired kept
// for good, with why it was retired, for the Historical Keys endpoint (8.7).
//
// ---------------------------------------------------------------------------
// WHY IT IS A TABLE OF ITS OWN AND NOT A UNIT OF THE KEY GENERATIONS.
//
// `common/helpers.js`'s key generations hold the realm's PROTOCOL keys, and
// almost every reader of them publishes what they hold: the JWKS, the SAML
// metadata, the crypto metadata document, the "is this one of ours" check
// every token presented back is verified by. A federation key among them
// would have had to be filtered out of each, now and in every reader written
// later — and a reader that forgot would publish the federation key as a
// protocol key, which is precisely what 3.1.1 asks not to happen. And the
// generations DROP a retired key at its grace, where 8.7 wants the public
// half kept for ever. So the key is kept the way #168 keeps a federation
// relationship's encryption key: a table on a directory entry
// (`oidfed/oidfed_store.ts`, the realm's `ou=oidfed` `keys` entry), its
// private halves sealed under the key-encryption key wherever keys persist
// (`keystore.seal()`, label `oidfed-key`), rotated by a scheduler job of its
// own. **NOTHING HERE MAKES OR USES A KEY A NEW WAY** (rcbj's rule of
// 2026-09-21): a key is made by `helpers.makeFederationKey()` — the curve
// and post-quantum recipes a signing unit's next key is made by — and
// everything is signed and verified by `common/crypto.js`.
//
// ---------------------------------------------------------------------------
// THE LIFE OF A KEY (11.1, 11.2).
//
//   next      minted AHEAD and PUBLISHED at once, so every entity that
//             refreshes the Entity Configuration holds it before it signs
//             anything; it signs nothing.
//   current   signs everything. Exactly one.
//   retired   signs nothing; still PUBLISHED until `publishedUntil` (the
//             overlap after it stopped signing, so a statement it signed a
//             moment before still verifies against a freshly fetched
//             configuration), and in the Historical Keys list for ever. Its
//             PRIVATE KEY IS DROPPED THE MOMENT IT IS RETIRED — nothing may
//             sign with it again, so nothing needs to hold it.
//
// A REVOKED key (by hand, with a reason, or by an emergency rotation, which
// revokes as `compromised`) leaves the published `jwks` at once, keeps its
// row, and is listed in Historical Keys with `revoked` (8.7.2). Revoking the
// current key rotates in an emergency: the `next` key is revoked with it,
// because it was stored beside the key presumed compromised (#48's rule).
//
// THE SCHEDULE runs in product mode only (`mode.rotatesSigningKeys()`, the
// protocol keys' predicate): a development process's directory is its own
// and its keys are new at every start. A rotation by hand works in every
// mode, and is how one is exercised there.
// ===========================================================================

import helpers = require('../common/helpers');
import config = require('../common/config');
import realms = require('../common/realms');
import keystore = require('../common/keystore');
import errorCodes = require('../common/error_codes');
import InstanceSlot = require('../common/instance_slot');
import stsCrypto = require('../common/crypto');
import OidfedStore = require('./oidfed_store');
import HttpStatus = require('../common/http_status');

type Json = any;

/**
 * The label a Federation Entity Key's private key is sealed under.
 */
const SEAL_LABEL = 'oidfed-key';
const ROW_VERSION = 1;
/**
 * The scheduler job that rotates the realm's Federation Entity Key on its
 * schedule, in product mode.
 */
const ROTATE_JOB = 'oidfed.key-rotate';
/**
 * The scheduler job that rotates it by hand, in every mode.
 */
const ROTATE_NOW_JOB = 'oidfed.key-rotate-now';
const MINT_SCOPE = 'oidfed.key-mint';
// How long a request that met another process's mint waits for its row, and
// how often it looks (see `awaitMinted()`).
import OidfedProperties = require('./properties');
const MINT_WAIT_MS = OidfedProperties.MINT_WAIT_MS;
const MINT_POLL_MS = OidfedProperties.MINT_POLL_MS;
const DAY_MS = 86400000;
// The revocation reasons 8.7.3 defines.
/**
 * The revocation reasons 8.7.3 defines.
 */
const REASONS = Object.freeze(['unspecified', 'compromised', 'superseded']);

interface Signer {
  key: Json;
  alg: string;
  kid: string;
}

interface FederationKeysDeps {
  log: typeof helpers.log;
  config: typeof config;
  realms: typeof realms;
  keystore: typeof keystore;
  errorCodes: typeof errorCodes;
  store: typeof OidfedStore;
  makeKey: (alg: string) => Promise<Json>;
  // Lazily: the scheduler, the mode, the audit log and the claims.
  scheduler: () => Json;
  mode: () => Json;
  audit: () => Json;
  claims: () => Json;
  // The subordinate event log (#137), told when the published set changes.
  events: () => Json;
  // What a Shared Signals receiver is told when the published set changes
  // (#245): `ssf/service_signals.ts`, lazily.
  signals: () => Json;
  now: () => number;
}

/**
 * A realm's Federation Entity Keys (OpenID Federation 1.1, 3.1.1, 8.7, 11): a
 * table of its own, separate from the protocol signing keys, rotated with
 * overlap, and every retired key kept for the Historical Keys endpoint.
 */
class FederationKeys {
  /**
   * See the module's `SEAL_LABEL`.
   */
  static readonly SEAL_LABEL = SEAL_LABEL;
  /**
   * See the module's `ROTATE_JOB`.
   */
  static readonly ROTATE_JOB = ROTATE_JOB;
  /**
   * See the module's `ROTATE_NOW_JOB`.
   */
  static readonly ROTATE_NOW_JOB = ROTATE_NOW_JOB;
  /**
   * See the module's `REASONS`.
   */
  static readonly REASONS = REASONS;

  /**
   * Builds an instance over what it depends on.
   *
   * @param deps - settings, realms, the keystore, the register, the key maker,
   * the lazily loaded scheduler, mode, audit log, claims and event log, and a
   * clock
   */
  constructor(private readonly deps: FederationKeysDeps) {
    deps.log.debug("Entering FederationKeys.constructor().");
    deps.log.debug("Leaving FederationKeys.constructor().");
  }

  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): FederationKeysDeps {
    helpers.log.debug("Entering FederationKeys.defaultDeps().");
    helpers.log.debug("Leaving FederationKeys.defaultDeps().");
    return {
      log: helpers.log, config: config, realms: realms, keystore: keystore,
      errorCodes: errorCodes, store: OidfedStore,
      makeKey: function (alg: string): Promise<Json> {
        return helpers.makeFederationKey(alg);
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      mode: function (): Json {
        return require('../common/mode');
      },
      audit: function (): Json {
        return require('../common/audit');
      },
      claims: function (): Json {
        return require('../cluster/cluster_claims');
      },
      events: function (): Json {
        return require('./subordinate_events');
      },
      signals: function (): Json {
        return require('../ssf/service_signals');
      },
      now: function (): number {
        return Date.now();
      }
    };
  }

  // The algorithm a NEW key is made for: `oidfed.signingAlg`, one of
  // `helpers.FEDERATION_KEY_ALGS`. A change takes effect at the next key
  // minted — a rotation by hand makes it at once.
  /**
   * Answers the algorithm a new key is made for: `oidfed.signingAlg`.
   *
   * @returns the algorithm
   */
  algorithm(): string {
    const { log, config } = this.deps;
    log.debug("Entering FederationKeys.algorithm().");
    const alg = helpers.usableSigningAlg(
      String(config.value('oidfed.signingAlg') || 'ES256'));
    log.debug("Leaving FederationKeys.algorithm(). " + alg);
    return helpers.FEDERATION_KEY_ALGS.indexOf(alg) >= 0 ? alg : 'ES256';
  }

  private overlapMs(): number {
    const { log, config } = this.deps;
    log.debug("Entering FederationKeys.overlapMs().");
    log.debug("Leaving FederationKeys.overlapMs().");
    return Math.max(0, Number(config.value('oidfed.keyOverlapDays'))) * DAY_MS;
  }

  // -------------------------------------------------------------------------
  // THE ROW ANOTHER PROCESS IS MINTING, waited for (see `ensure()`): the rows
  // are read again every MINT_POLL_MS until a current key is among them or
  // `waitMs` passes. Each read is the directory as replication has brought it,
  // so nothing here dials anything. A claim that lapsed while waiting (the
  // minter died) is not taken over here: the next request's `ensure()` claims
  // again.
  // -------------------------------------------------------------------------
  /**
   * Waits, bounded, for another process's current key to arrive.
   *
   * @param waitMs - how long to wait
   * @returns a promise of the key rows as they then stand
   */
  private async awaitMinted(waitMs: number): Promise<Json[]> {
    const { log } = this.deps;
    log.debug("Entering FederationKeys.awaitMinted().");
    const until = Date.now() + Math.max(0, Number(waitMs) || 0);
    let rows = this.rows();
    while (!rows.some(function (r: Json): boolean {
      return r.state === 'current';
    }) && Date.now() < until) {
      await new Promise(function (resolve): void {
        setTimeout(resolve, MINT_POLL_MS);
      });
      rows = this.rows();
    }
    log.debug("Leaving FederationKeys.awaitMinted(). " + rows.length);
    return rows;
  }

  private rows(): Json[] {
    const { log, store } = this.deps;
    log.debug("Entering FederationKeys.rows().");
    const out = store.keyRows().filter(function (row: Json): boolean {
      return row && Number(row.v) === ROW_VERSION &&
             typeof row.kid === 'string';
    });
    log.debug("Leaving FederationKeys.rows(). " + out.length);
    return out;
  }

  // -------------------------------------------------------------------------
  // A PRIVATE KEY AT REST: its PKCS#8 PEM (curve) or its bytes (ML-DSA) as
  // JSON, sealed under the key-encryption key where there is one — which is
  // every product deployment — and in the clear in a development process,
  // whose directory is its own and dies with it. `federation_encryption.ts`'s
  // arrangement, and for its reason.
  // -------------------------------------------------------------------------
  private sealed(privateKey: Json): { privateKey: string; sealed: boolean } {
    const { log, keystore } = this.deps;
    log.debug("Entering FederationKeys.sealed().");
    const text = JSON.stringify(Buffer.isBuffer(privateKey)
      ? { b64: privateKey.toString('base64') }
      : { pem: stsCrypto.exportPkcs8Pem(privateKey) });
    if (!keystore.sealed()) {
      log.debug("Leaving FederationKeys.sealed(). No key-encryption key.");
      return { privateKey: text, sealed: false };
    }
    const closed = keystore.seal(text, SEAL_LABEL);
    if (!closed) {
      log.debug("Leaving FederationKeys.sealed(). It would not seal.");
      throw new Error('a Federation Entity Key could not be sealed; see the ' +
                      'keystore errors above.');
    }
    log.debug("Leaving FederationKeys.sealed().");
    return { privateKey: closed, sealed: true };
  }

  // The private key of a row, ready to sign with, or null — a key sealed
  // under a key-encryption key this process does not hold.
  private opened(row: Json): Json {
    const { log, keystore, errorCodes } = this.deps;
    log.debug("Entering FederationKeys.opened(). kid=" + row.kid);
    const text = row.sealed ? keystore.open(String(row.privateKey),
                                            SEAL_LABEL)
                            : String(row.privateKey || '');
    if (!text) {
      log.error(errorCodes.tag('STS-OIDFED-0040') + 'oidfed: the Federation ' +
                'Entity Key ' + row.kid + ' is sealed under a key-encryption ' +
                'key this process does not hold, so this realm signs no ' +
                'federation statement. Rotate the key.');
      log.debug("Leaving FederationKeys.opened(). Not opened.");
      return null;
    }
    try {
      const held = JSON.parse(text);
      const out = held.b64 ? Buffer.from(held.b64, 'base64')
                           : stsCrypto.privateKeyFrom(String(held.pem));
      log.debug("Leaving FederationKeys.opened().");
      return out;
    } catch (e: any) {
      log.debug("Caught in FederationKeys.opened(): " +
                ((e && e.message) || e));
      log.debug("Leaving FederationKeys.opened(). Unreadable.");
      return null;
    }
  }

  private async mint(state: string): Promise<Json> {
    const { log, makeKey, now } = this.deps;
    const alg = this.algorithm();
    log.debug("Entering FederationKeys.mint(). " + state + ", " + alg);
    const made = await makeKey(alg);
    const closed = this.sealed(made.privateKey);
    const at = now();
    const row = { v: ROW_VERSION, kid: made.publicJwk.kid, alg: alg,
                  publicJwk: made.publicJwk, privateKey: closed.privateKey,
                  sealed: closed.sealed, state: state, createdAt: at,
                  activatedAt: state === 'current' ? at : 0, retiredAt: 0,
                  publishedUntil: 0, revokedAt: 0, revokedReason: '' };
    log.debug("Leaving FederationKeys.mint(). kid=" + row.kid);
    return row;
  }

  // -------------------------------------------------------------------------
  // THERE IS A CURRENT KEY — minting one where there is none, once for the
  // cluster: the minting is a claim, and a node that loses it reads back the
  // winner's row. Resolves the rows as they now stand.
  // -------------------------------------------------------------------------
  /**
   * Makes sure there is a current key, minting one where there is none, once
   * for the cluster.
   *
   * @returns a promise of the key rows as they now stand
   */
  async ensure(): Promise<Json[]> {
    const { log, store, claims, realms } = this.deps;
    log.debug("Entering FederationKeys.ensure().");
    let rows = this.rows();
    if (rows.some(function (r: Json): boolean {
      return r.state === 'current';
    })) {
      log.debug("Leaving FederationKeys.ensure(). Held.");
      return rows;
    }
    const realmId = String(realms.current().id || '');
    const claimed: Json = await claims().claim({ scope: MINT_SCOPE,
      value: realmId + ':' + rows.length, ttlMs: 60000 });
    if (!claimed.ok) {
      // Another node or worker is minting it, and its row arrives with the
      // directory's next change. WAITED FOR, BOUNDED (2026-09-28): this
      // answered at once with no key, so a request that met the claim held
      // was a 503 a moment before the key existed everywhere — CI run
      // 36415737694, `sts_siop` in single-node, the Entity Configuration of
      // a realm created 1.4 s earlier.
      rows = await this.awaitMinted(MINT_WAIT_MS);
      log.debug("Leaving FederationKeys.ensure(). Minted elsewhere.");
      return rows;
    }
    const made = await this.mint('current');
    rows = this.rows().concat([made]);
    store.writeKeyRows(rows);
    this.record('oidfed.key-minted', { kid: made.kid, alg: made.alg });
    log.debug("Leaving FederationKeys.ensure(). Minted " + made.kid + ".");
    return rows;
  }

  // The signer of the CURRENT key: `{ key, alg, kid }`, or null when there is
  // none or it will not open.
  /**
   * Answers the signer of the current key.
   *
   * @returns a promise of `{ key, alg, kid }`, or of null when there is none or
   * it will not open
   */
  async signer(): Promise<Signer | null> {
    const { log } = this.deps;
    log.debug("Entering FederationKeys.signer().");
    const rows = await this.ensure();
    const current = rows.filter(function (r: Json): boolean {
      return r.state === 'current';
    })[0];
    if (!current) {
      log.debug("Leaving FederationKeys.signer(). No current key.");
      return null;
    }
    const key = this.opened(current);
    log.debug("Leaving FederationKeys.signer(). " + (key ? current.kid : ''));
    return key ? { key: key, alg: current.alg, kid: current.kid } : null;
  }

  // -------------------------------------------------------------------------
  // THE KEYS THE ENTITY CONFIGURATION PUBLISHES (3.1.1): the current one, the
  // `next` one, and each retired one inside its overlap — never a revoked
  // one. Public halves only, each with its `kid`.
  // -------------------------------------------------------------------------
  /**
   * Answers the keys the Entity Configuration publishes: the current one, the
   * next one, and each retired one inside its overlap; never a revoked one.
   *
   * @param rowsIn - the key rows; the realm's own when absent
   * @returns the JWK Set, public halves only
   */
  jwks(rowsIn?: Json[]): Json {
    const { log, now } = this.deps;
    log.debug("Entering FederationKeys.jwks().");
    const at = now();
    const keys = (rowsIn || this.rows()).filter(function (r: Json): boolean {
      if (r.revokedAt) {
        return false;
      }
      return r.state === 'current' || r.state === 'next' ||
             (r.state === 'retired' && Number(r.publishedUntil) > at);
    }).map(function (r: Json): Json {
      return Object.assign({}, r.publicJwk);
    });
    log.debug("Leaving FederationKeys.jwks(). " + keys.length);
    return { keys: keys };
  }

  // -------------------------------------------------------------------------
  // THE HISTORICAL KEYS (8.7.2): every key that has STOPPED being usable —
  // retired or revoked — with `iat` when it was made, `exp` when it stopped
  // being valid, and `revoked` with its reason where it was revoked. A
  // current or next key is not historical and is not listed.
  // -------------------------------------------------------------------------
  /**
   * Answers the historical keys (8.7.2): every retired or revoked key, with
   * `iat`, `exp` and, where revoked, `revoked` with its reason.
   *
   * @returns the keys
   */
  historical(): Json[] {
    const { log } = this.deps;
    log.debug("Entering FederationKeys.historical().");
    const out = this.rows().filter(function (r: Json): boolean {
      return r.state === 'retired' || !!r.revokedAt;
    }).map(function (r: Json): Json {
      const jwk: Json = Object.assign({}, r.publicJwk);
      jwk.iat = Math.floor(Number(r.createdAt) / 1000);
      // When it stopped being valid: the end of its overlap, or its
      // revocation if that came first. A key revoked AFTER its overlap ended
      // keeps the earlier `exp` and gains `revoked` (8.7: "an expired key can
      // be later additionally marked as revoked").
      const published = Number(r.publishedUntil || r.retiredAt) ||
                        Number(r.revokedAt);
      const ended = r.revokedAt ? Math.min(Number(r.revokedAt), published)
                                : published;
      jwk.exp = Math.floor(ended / 1000);
      if (r.revokedAt) {
        jwk.revoked = { revoked_at: Math.floor(Number(r.revokedAt) / 1000) };
        if (r.revokedReason && r.revokedReason !== 'unspecified') {
          jwk.revoked.reason = r.revokedReason;
        }
      }
      return jwk;
    }).sort(function (a: Json, b: Json): number {
      return b.iat - a.iat;
    });
    log.debug("Leaving FederationKeys.historical(). " + out.length);
    return out;
  }

  // -------------------------------------------------------------------------
  // ROTATE (11.2): the `next` key becomes current (one is minted where there
  // is none), the current one is RETIRED — its private key dropped, its
  // public half published through the overlap — and a fresh `next` is made
  // so the published set is one rotation ahead again. With `emergency`, the
  // current and next keys are REVOKED as `compromised` rather than retired,
  // and leave the published set at once.
  // -------------------------------------------------------------------------
  /**
   * Rotates the keys (11.2): the next key becomes current, the current one is
   * retired and published through the overlap, and a fresh next key is made.
   *
   * With `emergency`, the current and next keys are revoked as `compromised`
   * and leave the published set at once.
   * @param options - `emergency`, and the `reason` recorded
   * @returns a promise of `{ ok, from, to }`, or of a refusal
   */
  async rotate(options?: Json): Promise<Json> {
    const { log, store, now } = this.deps;
    const o = options || {};
    log.debug("Entering FederationKeys.rotate(). emergency=" + !!o.emergency);
    const at = now();
    let rows = this.rows();
    const current = rows.filter(function (r: Json): boolean {
      return r.state === 'current';
    })[0];
    let next = rows.filter(function (r: Json): boolean {
      return r.state === 'next';
    })[0];
    // The next key an emergency revokes with the current one, for the
    // notice (#245).
    const revokedNextKid = o.emergency && next ? String(next.kid) : '';
    if (o.emergency && next) {
      next.state = 'retired';
      next.privateKey = '';
      next.sealed = false;
      next.retiredAt = at;
      next.publishedUntil = at;
      next.revokedAt = at;
      next.revokedReason = 'compromised';
      next = null;
    }
    const promoted = next || await this.mint('next');
    promoted.state = 'current';
    promoted.activatedAt = at;
    if (!next) {
      rows = rows.concat([promoted]);
    }
    if (current) {
      current.state = 'retired';
      current.privateKey = '';
      current.sealed = false;
      current.retiredAt = at;
      current.publishedUntil = o.emergency ? at : at + this.overlapMs();
      if (o.emergency) {
        current.revokedAt = at;
        current.revokedReason = 'compromised';
      }
    }
    const fresh = await this.mint('next');
    rows = rows.concat([fresh]);
    store.writeKeyRows(rows);
    this.record(o.emergency ? 'oidfed.key-revoked' : 'oidfed.key-rotated',
                { from: current ? current.kid : '', to: promoted.kid,
                  next: fresh.kid, reason: o.reason || '' });
    this.keysChanged((o.emergency ? 'An emergency rotation revoked the ' +
                                    'current and next keys; '
                                  : 'The Federation Entity Key rotated; ') +
                     promoted.kid + ' signs, ' + fresh.kid + ' is next.');
    this.announce([{ unit: 'federation-entity-key',
                     from: current ? current.kid : 'none', to: promoted.kid }]
                    .concat(revokedNextKid
                      ? [{ unit: 'federation-entity-key',
                           from: revokedNextKid, to: 'revoked' }] : []),
                  o.emergency ? 'emergency'
                    : o.reason === 'scheduled' ? 'scheduled' : 'requested');
    log.debug("Leaving FederationKeys.rotate(). " + promoted.kid +
              " is current.");
    return { ok: true, from: current ? current.kid : '', to: promoted.kid,
             next: fresh.kid, emergency: !!o.emergency };
  }

  // -------------------------------------------------------------------------
  // REVOKE ONE KEY BY HAND (8.7.3), with a reason. A retired key is marked;
  // the current or next key cannot be revoked without an emergency
  // rotation, so it is refused here and the caller is told which to use.
  // -------------------------------------------------------------------------
  /**
   * Revokes one retired key by hand (8.7.3), with a reason; the current or next
   * key is refused and needs an emergency rotation.
   *
   * @param kid - the key's `kid`
   * @param reason - one of `REASONS`
   * @returns `{ ok, kid, reason }`, or a refusal with its code and status
   */
  revoke(kid: string, reason: string): Json {
    const { log, store, now } = this.deps;
    log.debug("Entering FederationKeys.revoke(). kid=" + kid);
    const why = REASONS.indexOf(String(reason)) >= 0 ? String(reason)
                                                      : 'unspecified';
    const rows = this.rows();
    const row = rows.filter(function (r: Json): boolean {
      return r.kid === kid;
    })[0];
    if (!row) {
      log.debug("Leaving FederationKeys.revoke(). No such key.");
      return { ok: false, code: 'STS-OIDFED-0041', status: HttpStatus.NOT_FOUND,
               why: 'this realm holds no Federation Entity Key "' + kid +
                    '".' };
    }
    if (row.state !== 'retired') {
      log.debug("Leaving FederationKeys.revoke(). Not retired.");
      return { ok: false, code: 'STS-OIDFED-0042', status: HttpStatus.CONFLICT,
               why: 'the ' + row.state + ' key is revoked by an EMERGENCY ' +
                    'rotation, which replaces it at once; a retired key is ' +
                    'revoked here.' };
    }
    const at = now();
    row.revokedAt = row.revokedAt || at;
    row.revokedReason = why;
    row.publishedUntil = Math.min(Number(row.publishedUntil) || at, at);
    store.writeKeyRows(rows);
    this.record('oidfed.key-revoked', { kid: kid, reason: why });
    this.keysChanged('The retired key ' + kid + ' was revoked (' + why +
                     ').');
    this.announce([{ unit: 'federation-entity-key', from: kid,
                     to: 'revoked' }],
                  why === 'compromised' ? 'emergency' : 'requested');
    log.debug("Leaving FederationKeys.revoke().");
    return { ok: true, kid: kid, reason: why };
  }

  // The table as a page or the API shows it: never a private key.
  /**
   * Describes the key table as the page and the API show it, never a private
   * key.
   *
   * @returns one row per key
   */
  view(): Json[] {
    const { log } = this.deps;
    log.debug("Entering FederationKeys.view().");
    const iso = function (ms: Json): string | null {
      log.debug("Entering iso().");
      log.debug("Leaving iso().");
      return Number(ms) > 0 ? new Date(Number(ms)).toISOString() : null;
    };
    const out = this.rows().map(function (r: Json): Json {
      return { kid: r.kid, alg: r.alg, state: r.state, sealed: !!r.sealed,
               createdAt: iso(r.createdAt), activatedAt: iso(r.activatedAt),
               retiredAt: iso(r.retiredAt),
               publishedUntil: iso(r.publishedUntil),
               revokedAt: iso(r.revokedAt),
               revokedReason: r.revokedReason || null,
               publicJwk: r.publicJwk };
    });
    log.debug("Leaving FederationKeys.view(). " + out.length);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE PUBLISHED KEYS CHANGED (#137): a realm beneath the default realm is
  // its subordinate, whose statement about it carries these keys live, so
  // the default realm's history of it gains a `jwks_update`. The first key a
  // realm mints is not one — it is part of the realm's registration.
  // Recording never fails the key change it records.
  // -------------------------------------------------------------------------
  private keysChanged(what: string): void {
    const { log, realms } = this.deps;
    log.debug("Entering FederationKeys.keysChanged().");
    try {
      this.deps.events().realmKeysChanged(String(realms.current().id || ''),
                                          what);
    } catch (e: any) {
      log.warn(errorCodes.tag('STS-OIDFED-0065') + 'oidfed: the key change ' +
               'could not be recorded as a subordinate event: ' +
               ((e && e.message) || e));
    }
    log.debug("Leaving FederationKeys.keysChanged().");
  }

  // THE SHARED SIGNALS NOTICE (#245): `federation-key-rotated` to every
  // stream of this realm that takes it, so a party resolving Trust Chains
  // through it fetches the Entity Configuration now rather than when its
  // cached copy expires — after an emergency, the keys it holds verify
  // nothing. A key merely PUBLISHED as next is not announced: nothing it
  // signs exists yet, and the next rotation says so. Never throws into the
  // change, which has happened.
  private announce(rotated: Json[], reason: string): void {
    const { log, realms } = this.deps;
    log.debug("Entering FederationKeys.announce().");
    try {
      Promise.resolve(this.deps.signals().keyChanged('federation',
        String(realms.current().id || ''),
        { rotated: rotated, reason: reason }))
        .catch(function (e: Json): void {
          log.debug("Caught in a callback in FederationKeys.announce(): " +
                    ((e && e.message) || e));
        });
    } catch (e: any) {
      log.debug("Caught in FederationKeys.announce(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving FederationKeys.announce().");
  }

  private record(event: string, detail: Json): void {
    const { log, realms } = this.deps;
    log.debug("Entering FederationKeys.record(). " + event);
    try {
      this.deps.audit().record({
        category: 'service', action: event, actor: '',
        target: String(detail.kid || detail.to || ''),
        outcome: 'success',
        summary: 'Federation Entity Key ' + event.replace('oidfed.key-', '') +
                 ' in the "' + String(realms.current().id || '') +
                 '" realm: ' + JSON.stringify(detail) });
    } catch (e: any) {
      log.debug("Caught in FederationKeys.record(): " +
                ((e && e.message) || e));
    }
    log.info('oidfed: ' + event + ' ' + JSON.stringify(detail));
    log.debug("Leaving FederationKeys.record().");
  }

  // -------------------------------------------------------------------------
  // THE SCHEDULED STEP, per realm: a key where there is none, a `next` key
  // where there is none, and a rotation once the current key is older than
  // `oidfed.keyRotationDays` AND the next one has been published for the
  // whole overlap — so a key is never promoted that entities may not have
  // fetched yet.
  // -------------------------------------------------------------------------
  /**
   * Runs the scheduled step for the ambient realm: a key where there is none, a
   * next key where there is none, and a rotation once the current key is old
   * enough and the next one has been published for the whole overlap.
   *
   * @returns a promise of what it did
   */
  async scheduledStep(): Promise<Json> {
    const { log, store, config, now } = this.deps;
    log.debug("Entering FederationKeys.scheduledStep().");
    let rows = await this.ensure();
    const at = now();
    const current = rows.filter(function (r: Json): boolean {
      return r.state === 'current';
    })[0];
    const next = rows.filter(function (r: Json): boolean {
      return r.state === 'next';
    })[0];
    if (!next) {
      const made = await this.mint('next');
      rows = rows.concat([made]);
      store.writeKeyRows(rows);
      this.keysChanged('The key ' + made.kid + ' was published as the next ' +
                       'Federation Entity Key.');
      log.debug("Leaving FederationKeys.scheduledStep(). A next key.");
      return { minted: made.kid };
    }
    const ageMs = current ? at - Number(current.activatedAt ||
                                        current.createdAt) : 0;
    const dueMs = Math.max(1, Number(config.value('oidfed.keyRotationDays'))) *
                  DAY_MS;
    if (current && ageMs >= dueMs &&
        at - Number(next.createdAt) >= this.overlapMs()) {
      const out = await this.rotate({ reason: 'scheduled' });
      log.debug("Leaving FederationKeys.scheduledStep(). Rotated.");
      return out;
    }
    log.debug("Leaving FederationKeys.scheduledStep(). Nothing due.");
    return { due: false };
  }

  // The two jobs (#49): the schedule, product only, and the rotation by
  // hand, in every mode.
  /**
   * Registers the scheduled rotation job (product only) and the rotation by
   * hand (every mode).
   */
  scheduleJobs(): void {
    const { log, scheduler, mode } = this.deps;
    const self = this;
    log.debug("Entering FederationKeys.scheduleJobs().");
    const s = scheduler();
    if (s.job(ROTATE_JOB)) {
      log.debug("Leaving FederationKeys.scheduleJobs(). Registered.");
      return;
    }
    s.register({
      id: ROTATE_JOB,
      title: 'OpenID Federation key rotation',
      describe: 'Keeps each realm\'s Federation Entity Keys one rotation ' +
                'ahead — a next key published before it signs — and ' +
                'rotates once the current key is older than ' +
                'oidfed.keyRotationDays and the next has been published for ' +
                'the whole oidfed.keyOverlapDays.',
      owner: 'oidfed/federation_keys.ts',
      kind: 'cluster', scope: 'realm', everyMs: function (): number {
        return 3600000;
      },
      off: function (): string {
        return mode().rotatesSigningKeys() ? ''
          : 'development mode: a development process\'s keys are new at ' +
            'every start';
      },
      manual: true,
      run: function (): Promise<Json> {
        return self.scheduledStep();
      }
    });
    s.register({
      id: ROTATE_NOW_JOB,
      title: 'OpenID Federation key rotation, by hand',
      describe: 'Rotates the realm\'s Federation Entity Key now — or, as an ' +
                'emergency, revokes the current and next keys as ' +
                'compromised and replaces them.',
      owner: 'oidfed/federation_keys.ts',
      kind: 'cluster', scope: 'realm', manualOnly: true, manual: true,
      runParams: ['emergency', 'confirm'],
      // What `rotate-key` asks of an emergency, asked of Run now (#3174).
      unconfirmed: function (params: Json): Json | null {
        return params.emergency && String(params.confirm || '') !==
            'compromised'
          ? { errorCode: 'STS-OIDFED-0045',
              why: 'An emergency rotation revokes the current and next keys ' +
                   'as compromised; confirm it by sending confirm: ' +
                   '"compromised".' } : null;
      },
      run: function (ctx: Json): Promise<Json> {
        const p = (ctx && ctx.params) || {};
        return self.rotate({ emergency: !!p.emergency,
                             reason: String(p.reason || 'by hand') });
      }
    });
    log.debug("Leaving FederationKeys.scheduleJobs(). On the scheduler.");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). The wire step
// registers the two scheduler jobs (#49).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<FederationKeys>(
  'oidfed/federation_keys',
  () => new FederationKeys(FederationKeys.defaultDeps()),
  function (instance: FederationKeys): void {
    instance.scheduleJobs();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * A realm's Federation Entity Keys: the one key table every statement it makes
 * as a federation entity is signed from.
 * @namespace
 */
export = {
  FederationKeys: FederationKeys,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: FederationKeys): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  SEAL_LABEL: SEAL_LABEL,
  ROTATE_JOB: ROTATE_JOB,
  ROTATE_NOW_JOB: ROTATE_NOW_JOB,
  REASONS: REASONS,
  algorithm: slot.forward('algorithm'),
  ensure: slot.forward('ensure'),
  signer: slot.forward('signer'),
  jwks: slot.forward('jwks'),
  historical: slot.forward('historical'),
  rotate: slot.forward('rotate'),
  revoke: slot.forward('revoke'),
  view: slot.forward('view')
};
