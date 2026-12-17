// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_store.ts
//
// ---------------------------------------------------------------------------
// EVERYTHING GNAP MINTS, PER TRUST REALM, IN ONE PLACE.
//
// RFC 9767 section 2.1.13 describes the model this file keeps: a GRANT is the
// tuple of the AS, the client instance, the resource owner(s), the rights and
// a state (RFC 9635 section 1.5: processing, pending, approved, finalized), and
// every access token hangs off the grant that issued it. So the grant is the
// record and everything else is an INDEX onto it: the continuation access
// token, the interaction start URIs and user codes, the interaction reference,
// the access tokens and their management tokens.
//
// **EACH STORE IS PER REALM AT ITS DECLARATION**, which is the rule
// common/CLAUDE.md states and `tests/realm_isolation.js` guards. A grant made
// in `/realm/acme` is acme's authorization server's, and a continuation token
// from it presented to the default realm must find NOTHING — not a grant it is
// refused for, nothing — because the two realms are two logical identity
// services.
//
// **EACH STORE IS DECLARED WITH `persist`**, so in product mode on a postgres
// store it survives a restart and replicates between request workers — the
// minted-row rule of persistence/CLAUDE.md. That has three consequences this
// file honours everywhere:
//
//   * **a row is JSON.** No KeyObject, no Buffer. A key is stored as the
//     object the client sent and re-described by `gnap_keys.ts` on read.
//   * **an in-place edit is re-set.** The journal sees set/delete/clear and
//     nothing else, so `saveGrant()` and `saveToken()` exist and every
//     mutation goes through them — a grant moved to `approved` in place and
//     never re-set would be persisted pending.
//   * **no bearer credential is a key.** Every token VALUE is indexed by its
//     SHA-256, the rule `vc_offers.deferredAccessTokens` set: a dump of the
//     store is then not a list of working tokens.
//
// Expiry is checked on READ rather than by a timer: a timer runs in every
// request worker, and a sweep that raced a lookup in another process would be
// a grant that exists in one and not the other for no reason anybody could
// see. A row past its life reads as absent, and `prune()` removes the dead
// ones opportunistically when something new is written.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `GnapStore` takes the logger, the two helpers it uses, the cluster
// claim store, the error-code table and its twelve stores through its
// constructor. The stores are still declared at module scope, one
// `realms.map()` each, because a store becomes per realm at its declaration
// (`tests/realm_isolation.js`). The module still exports its old names as
// FACADES forwarding to the instance the composition root builds (#50, R2),
// for the unconverted modules that require it, and still provides the
// `gnap.once` capability at load, which needs no instance. A process that
// loads this module without the root builds a default instance when the module
// loads.
// ---------------------------------------------------------------------------

import stsCrypto = require('../common/crypto');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import realms = require('../common/realms');
import util = require('util');
import writeScope = require('../persistence/write_scope');
// THE CLUSTER CLAIM (2026-09-14, #46) — see spend() below. A LIBRARY that
// registers no route and requires persistence lazily, so this file stays a
// leaf of the family.
import clusterClaims = require('../cluster/cluster_claims');
import capabilities = require('../cluster/cluster_capabilities');
import errorCodes = require('../common/error_codes');
import cacheRegistry = require('../common/cache_registry');
import config = require('../common/config');
import cellLocator = require('../common/cell_locator');
// The secret an instance identifier is derived under (#1221). Its top-level
// requires are ones this file already loads, so it closes no cycle.
import clusterSecrets = require('../cluster/cluster_secrets');

// What an instance identifier is derived as (#1221): this purpose's label
// under the shared secret, cut to the length `handle(18)` mints (18 bytes,
// 24 base64url characters), so a derived one has the shape of a random one.
const INSTANCE_ID_LABEL = 'gnap-instance-id';
import GnapProperties = require('./properties');
import GrantMerge = require('./grant_merge');
const INSTANCE_ID_LENGTH = GnapProperties.INSTANCE_ID_LENGTH;
// A record used by reference is refreshed at most this often, so a client
// polling with its instance identifier does not write the store each time.
const INSTANCE_TOUCH_S = GnapProperties.INSTANCE_TOUCH_S;
// How long to look for what another request or node made of a question whose
// claim it holds, and how often.
const ANSWER_WAIT_MS = GnapProperties.ANSWER_WAIT_MS;
const ANSWER_POLL_MS = GnapProperties.ANSWER_POLL_MS;

// The parts of a `realms.map()` store this module uses. Rows are JSON
// (header), so `any`.
interface Store {
  has(key: string): boolean;
  lookup?(indexKey: string): string[];
  get(key: string): any;
  set(key: string, value: any): unknown;
  delete(key: string): boolean;
  forEach(fn: (value: any, key: string) => void): void;
}

interface GnapStores {
  grants: Store;
  continuations: Store;
  interactions: Store;
  userCodes: Store;
  tokens: Store;
  tokenValues: Store;
  manageValues: Store;
  manageHandles: Store;
  instances: Store;
  userRefs: Store;
  resources: Store;
  replay: Store;
  biscuitRevocations: Store;
}

interface GnapStoreDeps {
  log: {
    debug(message: string): void;
    warn(message: string): void;
    error(message: string): void;
  };
  randomId(bytes: number): string;
  nowSec(): number;
  clusterClaims: {
    claim(ask: object): Promise<any>;
    release(handle: unknown): any;
  };
  errorCodes: { tag(code: string): string };
  stores: GnapStores;
  // The replay history's bound, `gnap.replayCacheSize` (2026-09-18).
  replayBound: () => number;
  // How long an instance record lives unused, `gnap.grantLifetimeS` (#1221).
  instanceLifetime: () => number;
  // The instance identifier a key at an application is given (#1221): the
  // same for the same key and application, unguessable without the secret.
  instanceIdOf: (identifier: string, keyIdentity: string) => string;
}

// `expiresAt` (#333): prune()'s rule, in epoch SECONDS — a FINALIZED grant
// a day after it last moved, a grant neither approved nor finalized an hour
// past its interaction's expiry. An APPROVED grant never expires here. A
// grant finalized as `issued` (#432 phase 7) still has live tokens, which
// name it, so it is kept a day past its GRANT LIFETIME — which no token
// outlives — whichever is later (keptUntil()).
const grants = realms.map({
  persist: 'gnap.grants',
  // ONE GRANT IS WRITTEN WHOLE BY SEVERAL PEOPLE (#1590): `grant_merge.ts`
  // says which copy stands, and a grant only moves forward, so an arriving
  // row is merged too.
  mergeRow: GrantMerge.merge,
  mergeOnApply: true,
  // Every change edits the held grant, so one made by an operation that is
  // rolled back is undone from the text it was last saved as (#1590), except
  // a revocation (`saveContinued()`).
  editedInPlace: true,
  // WHICH APPLICATION A PERSON APPROVED A GRANT TO, as an index (#2234): an
  // application's Shared Signals stream carries events about a person only
  // while that person has an active session on the application, and for a
  // GNAP client that is a live grant the person approved to it
  // (`ssf/application_sessions.ts`). That question is asked per event per
  // stream, so it is a lookup here rather than a walk of every grant.
  // `GnapStore.grantKey()` is the one spelling. A hot path (every write):
  // no Entering/Leaving pair.
  indexBy: function (grant: any): string[] {
    return GnapStore.grantKeysOf(grant);
  },
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (grant: any): number | null {
    if (!grant || typeof grant !== 'object') {
      return null;
    }
    if (grant.state === STATE.FINALIZED) {
      const kept = keptUntil(grant);
      return kept > 0 ? kept * 1000 : null;
    }
    const until = Number(grant.expiresAt);
    return grant.state !== STATE.APPROVED && until > 0
      ? (until + 3600) * 1000 : null;
  }
});
// When a FINALIZED grant may go, in epoch seconds: a day after it last moved,
// or — finalized as `issued`, its tokens live — a day after its grant
// lifetime, whichever is later. A hot path (the expiresAt above): no
// Entering/Leaving pair.
function keptUntil(grant: any): number {
  const moved = Number(grant.updatedAt);
  const base = moved > 0 ? moved + 86400 : 0;
  const issued = grant.finalization && grant.finalization.reason === 'issued';
  const life = Number(grant.grantExpiresAt);
  return issued && life > 0 ? Math.max(base, life + 86400) : base;
}

const continuations = realms.map({ persist: 'gnap.continuations',
                                   retain: 'age' });
const interactions = realms.map({ persist: 'gnap.interactions',
                                  retain: 'age' });
const userCodes = realms.map({ persist: 'gnap.userCodes', retain: 'age' });
const tokens = realms.map({ persist: 'gnap.tokens' });
const tokenValues = realms.map({ persist: 'gnap.tokenValues' });
const manageValues = realms.map({ persist: 'gnap.manageValues' });
const manageHandles = realms.map({ persist: 'gnap.manageHandles' });
const instances = realms.map({ persist: 'gnap.instances' });
const userRefs = realms.map({ persist: 'gnap.userRefs' });
const resources = realms.map({ persist: 'gnap.resources' });
// THE REPLAY CACHE for httpsig nonces and JWS proofs (RFC 9635 section 7.3.1:
// "the verifier MUST determine that the nonce value is unique within a
// reasonably short time period"). Persisted for the reason the DPoP replay
// cache is: across request workers a proof refused by one and accepted by
// another is the replay the cache exists to stop.
const replay = realms.map({ persist: 'gnap.replay', retain: 'age',
                            // #1590 P2: a seen signature stays seen.
                            independent: 'a signed request is seen ' +
                              'when it arrives',
                            // #333: its `until`, epoch seconds.
                            expiresAt: realms.expiryField('until', 1000) });

// THE REVOCATION IDENTIFIERS OF REVOKED BISCUITS (#432): jti -> { ids, exp,
// revokedAt }. Written by `saveToken()` — the one door every revocation of a
// token record already goes through (a client's DELETE, a rotation, a grant
// revoked by its client, an administrator or a sign-out) — so a revocation
// added later is published without a line of its own. GLOBAL across cells
// (`persistence/tiers.js`): a resource server reads the list from whichever
// cell it reaches, while the token records themselves are cell-tier. Kept
// until the token's own `exp`, after which every verifier refuses it anyway.
const biscuitRevocations = realms.map({
  persist: 'gnap.biscuitRevocations',
  // #1590 P2: a revocation stands whatever else the operation did.
  independent: 'a revoked biscuit stays revoked',
  expiresAt: realms.expiryField('exp', 1000) });

const biscuitRevocationCount = cacheRegistry.register({
  name: 'gnap.biscuit-revocations',
  title: 'Revoked biscuits',
  description: 'The revocation identifiers of each revoked biscuit access ' +
    'token, published at /gnap/biscuit/revocations for a resource server ' +
    'that verifies biscuits on its own.',
  owner: 'gnap/gnap_store.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'the published list was read',
  settings: ['gnap.accessTokenLifetimeS', 'oauth2.maxRevokedJtis'],
  maxEntries: function (): number {
    return Number(config.value('oauth2.maxRevokedJtis'));
  },
  bound: 'Enforced: oauth2.maxRevokedJtis per realm — the revocation ' +
    'register\'s own bound, for the same promise about the same tokens. At ' +
    'the bound an expired row goes first; otherwise the OLDEST revocation ' +
    'is forgotten (STS-GNAP-0752), and that biscuit is accepted again by a ' +
    'resource server checking only this list until it expires.',
  lifetime: function (): string {
    return 'until the revoked token\'s own exp.';
  },
  eject: cacheRegistry.realmMapEjector(realms, biscuitRevocations,
    function (row: any, key: unknown, now: number): boolean {
      return !row || Number(row.exp) * 1000 <= now;
    }),
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, biscuitRevocations,
      function (row: any, key: unknown): object {
        return { key: String(key),
                 validUntil: Number(row && row.exp) * 1000 || null };
      });
  }
});

// Described to `/admin/caches` (#74, rule 3ap). The key is already a digest
// of the signature; `until` is in seconds.
const replayCount = cacheRegistry.register({
  name: 'gnap.signatures',
  title: 'GNAP signatures',
  description: 'Each signed GNAP request accepted (HTTP message signatures ' +
    'and attached or detached JWS), so a captured request cannot be sent ' +
    'again.',
  owner: 'gnap/gnap_store.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'a signature already seen, so the request was refused',
  settings: ['gnap.signatureMaxAgeS', 'gnap.replayCacheSize'],
  maxEntries: function (): number {
    return Number(config.value('gnap.replayCacheSize'));
  },
  bound: 'Enforced: gnap.replayCacheSize live signatures per realm. A full ' +
    'history REFUSES the next signed request (STS-GNAP-0718) rather than ' +
    'forget a live one, which would reopen its replay.',
  lifetime: function (): string {
    return 'Twice gnap.signatureMaxAgeS after it was seen.';
  },
  // The rows `rememberOutcome()`'s makeRoom() already treats as expired
  // (#49 P5).
  eject: cacheRegistry.realmMapEjector(realms, replay,
    function (row: any, key: unknown, now: number): boolean {
      return !row || Number(row.until) <= Math.floor(now / 1000);
    }),
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, replay,
      function (seen: any, key: unknown): object {
        return { key: String(key).slice(0, 16) + '…',
                 validUntil: Number(seen && seen.until) * 1000 };
      });
  }
});

// Grant states, RFC 9635 section 1.5.
const STATE = { PROCESSING: 'processing', PENDING: 'pending',
                APPROVED: 'approved',
                FINALIZED: 'finalized' };

// ---------------------------------------------------------------------------
// SPENDING A SINGLE-USE VALUE ACROSS THE CLUSTER — the two lifetimes; see
// spend() below.
// ---------------------------------------------------------------------------
const CLAIM_SKEW_S = GnapProperties.CLAIM_SKEW_S;
const UNBOUNDED_LIFETIME_S = GnapProperties.UNBOUNDED_LIFETIME_S;

/**
 * Everything GNAP mints, per trust realm, in one place: the grant as the
 * record, and the continuation tokens, interaction handles, user codes, access
 * and management tokens, instances, user references, resource sets and replay
 * history as indexes onto it.
 *
 * Each store is per realm at its declaration.
 */
class GnapStore {
  /**
   * The grant states of RFC 9635 section 1.5: processing, pending, approved and
   * finalized.
   */
  static readonly STATE = STATE;

  /**
   * Builds the store over the per-realm maps it is given.
   *
   * @param deps - the modules and stores the composition root passes
   */
  constructor(private readonly deps: GnapStoreDeps) {
    deps.log.debug("Entering GnapStore.constructor().");
    deps.log.debug("Leaving GnapStore.constructor().");
  }

  /**
   * Returns the SHA-256 of a value, base64url-encoded — how every secret a
   * client holds is indexed.
   *
   * @param value - the value
   * @returns the digest
   */
  digest(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering GnapStore.digest().");
    log.debug("Leaving GnapStore.digest().");
    return stsCrypto.digest('sha256', String(value), 'base64url');
  }

  // A value of the given length made of unreserved characters (RFC 3986
  // section 2.3). base64url is exactly that alphabet, which is why every GNAP
  // artifact here is one: section 4.2 requires it of the interaction reference
  // and section 3.2.1's token68 is satisfied by it for every token.
  /**
   * Mints a random base64url value, the alphabet every GNAP artifact here uses.
   *
   * @param bytes - how many random bytes (24 by default)
   * @returns the value
   */
  mint(bytes?: number): string {
    const { log, randomId } = this.deps;
    log.debug("Entering GnapStore.mint().");
    log.debug("Leaving GnapStore.mint().");
    return randomId(bytes || 24);
  }

  // A HANDLE SOMEBODY PRESENTS LATER, POSSIBLY TO ANOTHER CELL (#98 D10):
  // `mint()` with the minting cell's keyed tag appended
  // (`common/cell_locator.ts`), so whichever cell it reaches can send the
  // request to the one that holds it. Still base64url — twelve characters
  // longer — so section 4.2's unreserved alphabet and every `vt.base64url`
  // path check hold. In single-cell mode it is `mint()` exactly.
  //
  // Stamped: the grant id (the continuation URI's last segment), the
  // interaction start and approval handles (the `redirect` / `app` URIs and
  // `/gnap/approve/…`), the management handle (the management URI), an
  // access token's `jti` (read at the edge from a `jwt-signed` token), and an
  // instance identifier (a later request's `client` or `resource_server`).
  // NOT stamped: a user code (a person types it; `gnap_cells.ts` asks the
  // other cells), an opaque user reference (deterministic per person by
  // design), a continuation token and the finish nonces and interaction
  // reference (each travels with a URI that is stamped already), and a
  // resource set reference (the global tier's — `persistence/tiers.js`).
  /**
   * Mints a random base64url handle stamped with this cell's locator.
   *
   * @param bytes - how many random bytes (24 by default)
   * @returns the value, with the cell's twelve-character tag in multi-cell
   *   mode
   */
  handle(bytes?: number): string {
    const { log } = this.deps;
    log.debug("Entering GnapStore.handle().");
    log.debug("Leaving GnapStore.handle().");
    return cellLocator.stamp(this.mint(bytes));
  }

  // -------------------------------------------------------------------------
  // GRANTS.
  // -------------------------------------------------------------------------
  /**
   * Creates a grant in the processing state, with the given fields over the
   * defaults, and stores it.
   *
   * @param fields - the grant's fields
   * @returns the grant
   */
  newGrant(fields?: object): any {
    const { log, nowSec } = this.deps;
    const { grants } = this.deps.stores;
    log.debug("Entering GnapStore.newGrant().");
    const now = nowSec();
    const grant = Object.assign({
      id: this.handle(18),
      state: STATE.PROCESSING,
      createdAt: now,
      updatedAt: now,
      expiresAt: null,
      tokens: [],
      history: []
    }, fields || {});
    grants.set(grant.id, grant);
    this.prune();
    log.debug("Leaving GnapStore.newGrant(). id=" + grant.id);
    return grant;
  }

  /**
   * Returns a grant by its identifier.
   *
   * @param id - the grant's identifier
   * @returns the grant, or null
   */
  getGrant(id: string): any {
    const { log } = this.deps;
    const { grants } = this.deps.stores;
    log.debug("Entering GnapStore.getGrant().");
    if (!id || !grants.has(id)) {
      log.debug("Leaving GnapStore.getGrant().");
      return null;
    }
    log.debug("Leaving GnapStore.getGrant().");
    return grants.get(id);
  }

  // Every change to a grant passes through here, because the journal only
  // sees a set (header). `note` goes onto the grant's own history, which the
  // console shows: a grant is a state machine and a reader debugging a client
  // wants the transitions, not the final state.
  /**
   * Saves a changed grant — every change to one passes through here — and
   * appends `note` to its history.
   *
   * **An ended grant is never saved live again** (#1590). The caller may hold
   * the object across an await in which the grant was ended: in this process,
   * on this very object, or by another node's change, which put another
   * object in the store. So what is saved is the merge with what is held, and
   * `grant` itself is brought up to it.
   *
   * @param grant - the grant
   * @param note - the transition to record
   * @returns the grant
   */
  saveGrant(grant: any, note?: unknown): any {
    const { log } = this.deps;
    log.debug("Entering GnapStore.saveGrant().");
    grant.rev = (Number(grant.rev) || 0) + 1;
    log.debug("Leaving GnapStore.saveGrant().");
    return this.saveContinued(grant, note);
  }

  /**
   * Sets, or clears, the resource owner's decision on a grant: the only way
   * to. Counted, so that of two copies the one decided last is known
   * (`grant_merge.ts`). The caller saves the grant.
   *
   * @param grant - the grant
   * @param decision - the decision, or null for one still to be made
   */
  decide(grant: any, decision: any): void {
    const { log } = this.deps;
    log.debug("Entering GnapStore.decide().");
    grant.decision = decision;
    grant.decisionSeq = (Number(grant.decisionSeq) || 0) + 1;
    log.debug("Leaving GnapStore.decide().");
  }

  /**
   * Saves a grant a request changed nothing about but its continuation token
   * (a poll, or one refused) or its tokens (a rotation). It gives way to any
   * other change made at another node at the same time (`grant_merge.ts`).
   *
   * @param grant - the grant
   * @param note - the transition to record
   * @returns the grant
   */
  saveContinued(grant: any, note?: unknown): any {
    const { log, nowSec } = this.deps;
    const { grants } = this.deps.stores;
    log.debug("Entering GnapStore.saveContinued().");
    grant.updatedAt = nowSec();
    if (note) {
      grant.history = (grant.history || []).concat(
          [{ at: grant.updatedAt, state: grant.state,
             note: String(note).slice(0, 200) }])
        .slice(-GnapProperties.GRANT_HISTORY);
    }
    const held = grants.get(grant.id);
    if (held && held !== grant) {
      const merged = GrantMerge.merge(grant, held);
      // What only the copy that gave way had goes with it.
      Object.keys(grant).forEach(function (name) {
        if (!(name in merged)) {
          delete grant[name];
        }
      });
      Object.assign(grant, merged);
    }
    if (GrantMerge.ended(grant)) {
      grant.state = STATE.FINALIZED;
      this.dropContinuation(grant);
    }
    // A REVOCATION STANDS WHATEVER BECOMES OF THE OPERATION THAT MADE IT
    // (#1590), as its tokens' does: whoever asked is told of a failure, and
    // a grant that is ended although its revocation was answered 500 is the
    // safe one of the two. Any other change of a grant is undone with its
    // operation.
    if (GrantMerge.ended(grant) && grant.finalization &&
        grant.finalization.reason === 'revoked') {
      writeScope.independent(function () {
        grants.set(grant.id, grant);
      });
    } else {
      grants.set(grant.id, grant);
    }
    log.debug("Leaving GnapStore.saveContinued().");
    return grant;
  }

  /**
   * Whether a grant has been ended, by what the store holds now as well as by
   * the object a handler has carried across an await (#1590). One finalized
   * as `issued` has not: its tokens are live.
   *
   * @param grant - the grant
   * @returns true when nothing more may be given under it
   */
  endedSince(grant: any): boolean {
    const { log } = this.deps;
    log.debug("Entering GnapStore.endedSince().");
    const ended = [grant, this.getGrant(grant && grant.id)]
      .some(function (one) {
        return GrantMerge.ended(one) &&
          !(one.finalization && one.finalization.reason === 'issued');
      });
    log.debug("Leaving GnapStore.endedSince(). " + ended);
    return ended;
  }

  // The index key of a grant one person approved to one client instance's
  // application (#2234). The identifier is the application's registry
  // identifier, the username lower-cased as `gnap_signals.ts`'s approvers
  // are. A hot path (every write to the grants): no Entering/Leaving pair.
  static grantKey(identifier: unknown, username: unknown): string {
    return 'approved ' + String(identifier || '') + ' ' +
           String(username || '').toLowerCase();
  }

  // The index keys a grant is filed under: none until it has a client and a
  // resource owner. A hot path (every write to the grants): no
  // Entering/Leaving pair.
  static grantKeysOf(grant: any): string[] {
    const identifier = grant && grant.client && grant.client.identifier;
    const username = grant && grant.ro && grant.ro.username;
    return identifier && username
      ? [GnapStore.grantKey(identifier, username)] : [];
  }

  /**
   * Lists the grants a person approved to an application, from the index
   * (#2234): live or not; the caller asks which are live.
   *
   * @param identifier - the application's identifier
   * @param username - the person
   * @returns the grants
   */
  grantsApprovedTo(identifier: string, username: string): any[] {
    const { log } = this.deps;
    const { grants } = this.deps.stores;
    log.debug("Entering GnapStore.grantsApprovedTo().");
    const key = GnapStore.grantKey(identifier, username);
    const keys = typeof grants.lookup === 'function' ? grants.lookup(key)
                                                     : [];
    const out = [];
    keys.forEach(function (id) {
      const grant = grants.get(id);
      // An index entry for a grant since re-filed under another owner, or
      // gone, is not this person's grant.
      if (grant && GnapStore.grantKeysOf(grant).indexOf(key) >= 0) {
        out.push(grant);
      }
    });
    log.debug("Leaving GnapStore.grantsApprovedTo(). " + out.length);
    return out;
  }

  /**
   * Lists the realm's grants, most recently updated first.
   *
   * @returns the grants
   */
  listGrants(): any[] {
    const { log } = this.deps;
    const { grants } = this.deps.stores;
    log.debug("Entering GnapStore.listGrants().");
    const out = [];
    grants.forEach(function (grant) {
      out.push(grant);
    });
    log.debug("Leaving GnapStore.listGrants().");
    return out.sort(function (a, b) {
      return b.updatedAt - a.updatedAt;
    });
  }

  /**
   * Deletes a grant.
   *
   * @param id - the grant's identifier
   */
  deleteGrant(id: string): void {
    const { log } = this.deps;
    const { grants } = this.deps.stores;
    log.debug("Entering GnapStore.deleteGrant().");
    grants.delete(id);
    log.debug("Leaving GnapStore.deleteGrant().");
  }

  // -------------------------------------------------------------------------
  // A GRANT MOVED BETWEEN CELLS (#98 D9, `gnap_cells.ts`). A grant still
  // waiting for its resource owner is handed to the cell the browser is
  // pinned to, with the rows that find it — its continuation token, its
  // interaction handles and its user codes — and forgotten here. Only a grant
  // that has issued nothing moves: tokens, management handles and the
  // consent they rest on stay in the cell that minted them.
  // -------------------------------------------------------------------------
  /**
   * Gathers a grant and the rows that find it, for another cell to adopt.
   *
   * @param grant - the grant
   * @returns `{ grant, continuation, interactions, userCodes }`
   */
  exportGrant(grant: any): any {
    const { log } = this.deps;
    const { continuations, interactions, userCodes } = this.deps.stores;
    log.debug("Entering GnapStore.exportGrant(). grant=" + grant.id);
    const out: any = { grant: grant, continuation: null, interactions: {},
                       userCodes: {} };
    if (grant.continuationHash && continuations.has(grant.continuationHash)) {
      out.continuation = { hash: grant.continuationHash,
                           row: continuations.get(grant.continuationHash) };
    }
    interactions.forEach(function (row, key) {
      if (row && row.grantId === grant.id) {
        out.interactions[key] = row;
      }
    });
    userCodes.forEach(function (row, key) {
      if (row && row.grantId === grant.id) {
        out.userCodes[key] = row;
      }
    });
    log.debug("Leaving GnapStore.exportGrant().");
    return out;
  }

  /**
   * Stores a grant another cell handed over, with the rows that find it.
   *
   * @param bundle - what `exportGrant()` gathered
   * @returns the grant
   */
  importGrant(bundle: any): any {
    const { log } = this.deps;
    const { grants, continuations, interactions,
            userCodes } = this.deps.stores;
    log.debug("Entering GnapStore.importGrant().");
    const grant = bundle.grant;
    grants.set(grant.id, grant);
    if (bundle.continuation && bundle.continuation.hash) {
      continuations.set(String(bundle.continuation.hash),
                        bundle.continuation.row);
    }
    Object.keys(bundle.interactions || {}).forEach(function (key) {
      interactions.set(key, bundle.interactions[key]);
    });
    Object.keys(bundle.userCodes || {}).forEach(function (key) {
      userCodes.set(key, bundle.userCodes[key]);
    });
    log.debug("Leaving GnapStore.importGrant(). grant=" + grant.id);
    return grant;
  }

  /**
   * Forgets a grant handed to another cell, and every row that found it.
   *
   * @param bundle - what `exportGrant()` gathered for it
   */
  forgetGrant(bundle: any): void {
    const { log } = this.deps;
    const { grants, continuations, interactions,
            userCodes } = this.deps.stores;
    log.debug("Entering GnapStore.forgetGrant().");
    if (bundle.continuation && bundle.continuation.hash) {
      continuations.delete(String(bundle.continuation.hash));
    }
    Object.keys(bundle.interactions || {}).forEach(function (key) {
      interactions.delete(key);
    });
    Object.keys(bundle.userCodes || {}).forEach(function (key) {
      userCodes.delete(key);
    });
    grants.delete(bundle.grant.id);
    log.debug("Leaving GnapStore.forgetGrant().");
  }

  /**
   * Tells whether this cell holds an access token, by the digest of its
   * value — what another cell asks (`gnap_cells.ts`).
   *
   * @param valueDigest - `digest()` of the token's value
   * @returns true when it is held here
   */
  holdsTokenDigest(valueDigest: string): boolean {
    const { log } = this.deps;
    const { tokenValues } = this.deps.stores;
    log.debug("Entering GnapStore.holdsTokenDigest().");
    log.debug("Leaving GnapStore.holdsTokenDigest().");
    return !!valueDigest && tokenValues.has(String(valueDigest));
  }

  /**
   * Tells whether this cell holds a user reference, by its digest — what
   * another cell asks (`gnap_cells.ts`); the references are indexed so.
   *
   * @param referenceDigest - `digest()` of the reference
   * @returns true when it is held here
   */
  holdsUserRefDigest(referenceDigest: string): boolean {
    const { log } = this.deps;
    const { userRefs } = this.deps.stores;
    log.debug("Entering GnapStore.holdsUserRefDigest().");
    log.debug("Leaving GnapStore.holdsUserRefDigest().");
    return !!referenceDigest && userRefs.has(String(referenceDigest));
  }

  // -------------------------------------------------------------------------
  // CONTINUATION ACCESS TOKENS (section 3.1). One live value per grant:
  // section 5 says the new token SHOULD invalidate the previous one, and this
  // service always does, so an old continuation token read from a log cannot
  // be replayed after the client has used its successor.
  // -------------------------------------------------------------------------
  /**
   * Issues a grant's continuation access token (section 3.1), invalidating the
   * previous one: one live value per grant.
   *
   * @param grant - the grant
   * @returns the new token's value
   */
  issueContinuation(grant: any): string {
    const { log, nowSec } = this.deps;
    const { continuations } = this.deps.stores;
    log.debug("Entering GnapStore.issueContinuation(). grant=" + grant.id);
    if (grant.continuationHash) {
      continuations.delete(grant.continuationHash);
    }
    const value = this.mint(24);
    grant.continuationHash = this.digest(value);
    // Which of two copies has the live token (`grant_merge.ts`).
    grant.continuationSeq = (Number(grant.continuationSeq) || 0) + 1;
    continuations.set(grant.continuationHash,
                      { grantId: grant.id, issuedAt: nowSec() });
    log.debug("Leaving GnapStore.issueContinuation().");
    return value;
  }

  /**
   * Returns the grant a continuation access token belongs to.
   *
   * @param value - the presented token
   * @returns the grant, or null
   */
  grantByContinuation(value: unknown): any {
    const { log } = this.deps;
    const { continuations } = this.deps.stores;
    log.debug("Entering GnapStore.grantByContinuation().");
    const row = continuations.get(this.digest(value));
    log.debug("Leaving GnapStore.grantByContinuation().");
    return row ? this.getGrant(row.grantId) : null;
  }

  /**
   * Invalidates a grant's continuation access token.
   *
   * @param grant - the grant
   */
  dropContinuation(grant: any): void {
    const { log } = this.deps;
    const { continuations } = this.deps.stores;
    log.debug("Entering GnapStore.dropContinuation().");
    if (grant.continuationHash) {
      continuations.delete(grant.continuationHash);
      grant.continuationHash = null;
    }
    log.debug("Leaving GnapStore.dropContinuation().");
  }

  // -------------------------------------------------------------------------
  // INTERACTION START HANDLES: the unique path segment of a redirect or app
  // URI, and a user code. Both are ONE-TIME-USE and short-lived (section 4);
  // the grant holds the expiry and the "which mode was used" state, and these
  // rows are only the lookup.
  //
  // KEYED BY DIGEST (#614, `crypto.credentialDigest()`), hashed inside these
  // methods so every caller passes what it minted or was presented with: a
  // handle or a user code is only ever looked up and spent. The interaction
  // id keeps its mode prefix outside the digest, `redirect:<digest>`, so a
  // row still says what kind it is. The grant record itself still carries
  // each handle and code (`interaction.modes`), because a continuation
  // response repeats them to the client (section 3.3), so these rows are one
  // copy fewer rather than none. A short user code's digest can be reversed
  // by trying every code, as the device flow's can; it is hashed anyway.
  // -------------------------------------------------------------------------
  // `mode:handle` -> `mode:<digest of handle>`; a value with no prefix is
  // hashed whole. Public for `gnap_cells.ts`, whose record of a moved grant
  // is keyed by the rows' own keys.
  /**
   * Returns the key an interaction start handle is held under: its mode
   * prefix and the digest of the handle (#614).
   *
   * @param id - `mode:handle`
   * @returns `mode:` and the handle's digest
   */
  static handleKey(id: string): string {
    helpers.log.debug("Entering GnapStore.handleKey().");
    const text = String(id || '');
    const colon = text.indexOf(':');
    helpers.log.debug("Leaving GnapStore.handleKey().");
    return colon > 0
      ? text.slice(0, colon + 1) +
        stsCrypto.credentialDigest(text.slice(colon + 1))
      : stsCrypto.credentialDigest(text);
  }

  /**
   * Records an interaction start handle — the unique path segment of a redirect
   * or app URI — for a grant.
   *
   * @param id - the handle
   * @param grantId - the grant's identifier
   */
  putInteraction(id: string, grantId: string): void {
    const { log, nowSec } = this.deps;
    const { interactions } = this.deps.stores;
    log.debug("Entering GnapStore.putInteraction().");
    interactions.set(GnapStore.handleKey(id),
                     { grantId: grantId, at: nowSec() });
    log.debug("Leaving GnapStore.putInteraction().");
  }

  /**
   * Returns the grant an interaction start handle belongs to.
   *
   * @param id - the handle
   * @returns the grant, or null
   */
  grantByInteraction(id: string): any {
    const { log } = this.deps;
    const { interactions } = this.deps.stores;
    log.debug("Entering GnapStore.grantByInteraction().");
    const row = id ? interactions.get(GnapStore.handleKey(id)) : null;
    log.debug("Leaving GnapStore.grantByInteraction().");
    return row ? this.getGrant(row.grantId) : null;
  }

  /**
   * Removes an interaction start handle; each is one-time-use.
   *
   * @param id - the handle
   */
  dropInteraction(id: string): void {
    const { log } = this.deps;
    const { interactions } = this.deps.stores;
    log.debug("Entering GnapStore.dropInteraction().");
    interactions.delete(GnapStore.handleKey(id));
    log.debug("Leaving GnapStore.dropInteraction().");
  }

  /**
   * Records a user code for a grant.
   *
   * @param code - the user code
   * @param grantId - the grant's identifier
   */
  putUserCode(code: string, grantId: string): void {
    const { log, nowSec } = this.deps;
    const { userCodes } = this.deps.stores;
    log.debug("Entering GnapStore.putUserCode().");
    userCodes.set(stsCrypto.credentialDigest(code),
                  { grantId: grantId, at: nowSec() });
    log.debug("Leaving GnapStore.putUserCode().");
  }

  /**
   * Returns the grant a user code belongs to.
   *
   * @param code - the user code
   * @returns the grant, or null
   */
  grantByUserCode(code: string): any {
    const { log } = this.deps;
    const { userCodes } = this.deps.stores;
    log.debug("Entering GnapStore.grantByUserCode().");
    const row = code ? userCodes.get(stsCrypto.credentialDigest(code))
      : null;
    log.debug("Leaving GnapStore.grantByUserCode().");
    return row ? this.getGrant(row.grantId) : null;
  }

  /**
   * Removes a user code; each is one-time-use.
   *
   * @param code - the user code
   */
  dropUserCode(code: string): void {
    const { log } = this.deps;
    const { userCodes } = this.deps.stores;
    log.debug("Entering GnapStore.dropUserCode().");
    userCodes.delete(stsCrypto.credentialDigest(code));
    log.debug("Leaving GnapStore.dropUserCode().");
  }

  /**
   * Says whether a user code is already in use.
   *
   * @param code - the user code
   * @returns true when taken
   */
  userCodeTaken(code: string): boolean {
    const { log } = this.deps;
    const { userCodes } = this.deps.stores;
    log.debug("Entering GnapStore.userCodeTaken().");
    log.debug("Leaving GnapStore.userCodeTaken().");
    return userCodes.has(stsCrypto.credentialDigest(code));
  }

  // -------------------------------------------------------------------------
  // ACCESS TOKENS (section 3.2) and their MANAGEMENT tokens (section 6).
  //
  // A token record is the RFC 9767 section 2.1 model plus the bookkeeping the
  // AS needs: the grant, the management handle and hash, the format, and
  // whether it is revoked. It is keyed by `jti` and indexed by the SHA-256 of
  // its value, so that introspection of any of the five formats is one lookup
  // — including the three whose value a self-contained verifier could also
  // read.
  // -------------------------------------------------------------------------
  /**
   * Stores an access token's record, keyed by `jti` and indexed by the digest
   * of its value, so introspection of any format is one lookup.
   *
   * @param record - the token record
   * @param value - the token's value
   * @returns the record
   */
  putToken(record: any, value: unknown): any {
    const { log } = this.deps;
    const { tokens, tokenValues } = this.deps.stores;
    log.debug("Entering GnapStore.putToken(). jti=" + record.jti);
    record.valueHash = this.digest(value);
    tokens.set(record.jti, record);
    tokenValues.set(record.valueHash, { jti: record.jti });
    log.debug("Leaving GnapStore.putToken().");
    return record;
  }

  /**
   * Saves a changed access token record.
   *
   * @param record - the token record
   * @returns the record
   */
  saveToken(record: any): any {
    const { log } = this.deps;
    const { tokens, biscuitRevocations } = this.deps.stores;
    log.debug("Entering GnapStore.saveToken().");
    tokens.set(record.jti, record);
    // A revoked biscuit's identifiers are published (#432); see the store's
    // declaration for why it is here.
    if (record.format === 'biscuit' && record.revoked &&
        Array.isArray(record.revocationIds) && record.revocationIds.length &&
        !biscuitRevocations.has(record.jti)) {
      // Bounded AT INSERT (a bound cannot wait for the eject job): expired
      // rows first, then the oldest — the register's own rule, logged.
      const room = cacheRegistry.makeRoom(biscuitRevocations,
        Number(config.value('oauth2.maxRevokedJtis')), {
          counter: biscuitRevocationCount,
          expired: function (row: any): boolean {
            return !row || Number(row.exp) * 1000 <= Date.now();
          } });
      if (room.evicted) {
        log.warn(this.deps.errorCodes.tag('STS-GNAP-0752') + 'gnap: the ' +
                 'revoked-biscuit list reached oauth2.maxRevokedJtis with ' +
                 'nothing expired in it, so ' + room.evicted + ' unexpired ' +
                 'revocation(s) were forgotten, the oldest first. Raise the ' +
                 'setting.');
      }
      biscuitRevocations.set(record.jti, {
        ids: record.revocationIds.slice(0), exp: Number(record.exp) || 0,
        revokedAt: Number(record.revokedAt) || 0 });
    }
    log.debug("Leaving GnapStore.saveToken().");
    return record;
  }

  /**
   * Lists the revocation identifiers of every revoked biscuit in the ambient
   * realm whose token has not expired, newest revocation first.
   *
   * @returns the identifiers, hex
   */
  biscuitRevocationIds(): string[] {
    const { log, nowSec } = this.deps;
    const { biscuitRevocations } = this.deps.stores;
    log.debug("Entering GnapStore.biscuitRevocationIds().");
    const now = nowSec();
    const rows: any[] = [];
    biscuitRevocations.forEach(function (row: any) {
      if (row && (!row.exp || Number(row.exp) > now)) {
        rows.push(row);
      }
    });
    rows.sort(function (a, b) {
      return Number(b.revokedAt) - Number(a.revokedAt);
    });
    const out: string[] = [];
    rows.forEach(function (row) {
      (row.ids || []).forEach(function (id: unknown) {
        out.push(String(id));
      });
    });
    biscuitRevocationCount.hit();
    log.debug("Leaving GnapStore.biscuitRevocationIds(). " + out.length);
    return out;
  }

  /**
   * Returns an access token's record by its identifier.
   *
   * @param jti - the token identifier
   * @returns the record, or nothing when there is none
   */
  tokenByJti(jti: string): any {
    const { log } = this.deps;
    const { tokens } = this.deps.stores;
    log.debug("Entering GnapStore.tokenByJti().");
    log.debug("Leaving GnapStore.tokenByJti().");
    return jti ? (tokens.get(jti) || null) : null;
  }

  /**
   * Returns an access token's record by its value.
   *
   * @param value - the presented token value
   * @returns the record, or null
   */
  tokenByValue(value: unknown): any {
    const { log } = this.deps;
    const { tokenValues } = this.deps.stores;
    log.debug("Entering GnapStore.tokenByValue().");
    const row = value ? tokenValues.get(this.digest(value)) : null;
    log.debug("Leaving GnapStore.tokenByValue().");
    return row ? this.tokenByJti(row.jti) : null;
  }

  /**
   * Lists the realm's access token records.
   *
   * @returns the records
   */
  listTokens(): any[] {
    const { log } = this.deps;
    const { tokens } = this.deps.stores;
    log.debug("Entering GnapStore.listTokens().");
    const out = [];
    tokens.forEach(function (record) {
      out.push(record);
    });
    log.debug("Leaving GnapStore.listTokens().");
    return out;
  }

  // The management URI's handle and its access token (section 3.2.1). The
  // handle is NOT the token (the URI "MUST NOT include the value of the access
  // token being managed or the value of the access token used to protect the
  // URI").
  /**
   * Issues an access token's management handle and management token (section
   * 3.2.1), replacing any previous management token. The handle is not the
   * token.
   *
   * @param record - the access token's record
   * @returns the management token's value
   */
  issueManagement(record: any): string {
    const { log } = this.deps;
    const { manageValues, manageHandles } = this.deps.stores;
    log.debug("Entering GnapStore.issueManagement(). jti=" + record.jti);
    if (record.manageHash) {
      manageValues.delete(record.manageHash);
    }
    if (!record.manageHandle) {
      record.manageHandle = this.handle(12);
      manageHandles.set(record.manageHandle, { jti: record.jti });
    }
    const value = this.mint(24);
    record.manageHash = this.digest(value);
    manageValues.set(record.manageHash, { jti: record.jti });
    log.debug("Leaving GnapStore.issueManagement().");
    return value;
  }

  // A rotated token takes its management handle with it — section 6.1: "the
  // value of this URI MAY be different from the URI used by the client
  // instance". This service keeps the URI and moves the handle onto the new
  // record, which is the arrangement a client can least get wrong.
  /**
   * Moves a management handle from a rotated token's record onto its successor,
   * so the management URI stays the same (section 6.1).
   *
   * @param from - the old record
   * @param to - the new record
   */
  moveManagement(from: any, to: any): void {
    const { log } = this.deps;
    const { manageValues, manageHandles } = this.deps.stores;
    log.debug("Entering GnapStore.moveManagement().");
    if (from.manageHandle) {
      to.manageHandle = from.manageHandle;
      manageHandles.set(to.manageHandle, { jti: to.jti });
      from.manageHandle = null;
    }
    if (from.manageHash) {
      manageValues.delete(from.manageHash);
      from.manageHash = null;
    }
    log.debug("Leaving GnapStore.moveManagement().");
  }

  /**
   * Returns the access token record a management handle and management token
   * name, when both agree.
   *
   * @param handle - the handle from the management URI
   * @param value - the presented management token
   * @returns the record, or null
   */
  tokenByManagement(handle: string, value: unknown): any {
    const { log } = this.deps;
    const { manageValues, manageHandles } = this.deps.stores;
    log.debug("Entering GnapStore.tokenByManagement().");
    const byHandle = handle ? manageHandles.get(handle) : null;
    const byValue = value ? manageValues.get(this.digest(value)) : null;
    if (!byHandle || !byValue || byHandle.jti !== byValue.jti) {
      log.debug("Leaving GnapStore.tokenByManagement().");
      // Section 6: "The AS MUST uniquely identify the token being managed
      // from the token management URI, the token management access token, or
      // a combination of both." This service requires BOTH to agree, so a
      // management token for one of a client's tokens cannot rotate another.
      return null;
    }
    log.debug("Leaving GnapStore.tokenByManagement().");
    return this.tokenByJti(byHandle.jti);
  }

  /**
   * Removes an access token's management handle and token.
   *
   * @param record - the access token's record
   */
  dropManagement(record: any): void {
    const { log } = this.deps;
    const { manageValues, manageHandles } = this.deps.stores;
    log.debug("Entering GnapStore.dropManagement().");
    if (record.manageHandle) {
      manageHandles.delete(record.manageHandle);
    }
    if (record.manageHash) {
      manageValues.delete(record.manageHash);
    }
    record.manageHandle = null;
    record.manageHash = null;
    log.debug("Leaving GnapStore.dropManagement().");
  }

  // -------------------------------------------------------------------------
  // DYNAMIC INSTANCE IDENTIFIERS (section 3.5) and USER REFERENCES (section
  // 2.4.1). Both are secrets the client holds, so both are indexed by digest.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // REUSED AND EXPIRING (#1221, rcbj 2026-10-30). The store only grew: every
  // grant request that sent its key by value was handed a NEW random
  // identifier, the same key coming back included, and nothing deleted a
  // record — which #1216, letting every browser of a web application sign in
  // with its own key, turned into one record per sign-in for ever.
  //
  //   * THE SAME KEY AT THE SAME APPLICATION GETS THE SAME IDENTIFIER: it is
  //     derived (`instanceIdFor()`), an HMAC over the realm, the application
  //     and the key's identity, so a repeat sign-in rewrites one record, and
  //     no readable identifier is kept to find it by — records stay indexed
  //     by digest, as the secrets the client holds they are.
  //   * A RECORD NOT USED FOR `gnap.grantLifetimeS` IS GONE: `instanceById()`
  //     answers it as unknown, and `purgeInstances()` (the
  //     `gnap.grant-expiry` job) deletes it. A reissue and a use by reference
  //     refresh `seenAt`. A record from before #1221 has none and expires from
  //     `createdAt`, which clears the growth already there.
  // -------------------------------------------------------------------------
  /**
   * Records a dynamic instance identifier (section 3.5), indexed by digest.
   * A record already there keeps its `createdAt`; `seenAt` is now.
   *
   * @param instanceId - the instance identifier
   * @param fields - what is recorded against it
   */
  putInstance(instanceId: unknown, fields?: object): void {
    const { log, nowSec } = this.deps;
    const { instances } = this.deps.stores;
    log.debug("Entering GnapStore.putInstance().");
    const key = this.digest(instanceId);
    const held = instances.get(key);
    const now = nowSec();
    const record = Object.assign({ createdAt: (held && held.createdAt) ||
                                              now },
                                 fields, { seenAt: now });
    const write = function () {
      instances.set(key, record);
    };
    // The same key come back changes only when it was seen (#1590), and
    // every grant of the client says so.
    if (held && util.isDeepStrictEqual(
      JSON.parse(JSON.stringify(Object.assign({}, record, { seenAt: 0 }))),
      JSON.parse(JSON.stringify(Object.assign({}, held, { seenAt: 0 }))))) {
      writeScope.touch('m', this.instanceKeyId(key), write);
    } else {
      write();
    }
    log.debug("Leaving GnapStore.putInstance().");
  }

  // An instance row's key as `writeScope` names it.
  private instanceKeyId(key: string): string {
    const { log } = this.deps;
    log.debug("Entering GnapStore.instanceKeyId().");
    log.debug("Leaving GnapStore.instanceKeyId().");
    return ['gnap.instances', realms.currentId(), key].join('\u0000');
  }

  /**
   * The instance identifier a key at an application is given (#1221): the
   * same each time the same key comes to the same application in this realm
   * and cell, derived rather than stored.
   *
   * @param identifier - the application's identifier
   * @param keyIdentity - the key's identity (`gnap_keys` describe())
   * @returns the instance identifier, cell-stamped as `handle()` stamps
   */
  instanceIdFor(identifier: string, keyIdentity: string): string {
    const { log, instanceIdOf } = this.deps;
    log.debug("Entering GnapStore.instanceIdFor().");
    log.debug("Leaving GnapStore.instanceIdFor().");
    return cellLocator.stamp(instanceIdOf(identifier, keyIdentity));
  }

  // Whether a record has gone unused for longer than an instance lives.
  private instanceExpired(record: any, now: number): boolean {
    const { instanceLifetime } = this.deps;
    const last = Number(record && (record.seenAt || record.createdAt)) || 0;
    return last + instanceLifetime() <= now;
  }

  /**
   * Returns what is recorded against a dynamic instance identifier, or null
   * when there is none or it has gone unused for `gnap.grantLifetimeS`.
   *
   * @param instanceId - the instance identifier
   * @returns the record, or null
   */
  instanceById(instanceId: unknown): any {
    const { log, nowSec } = this.deps;
    const { instances } = this.deps.stores;
    log.debug("Entering GnapStore.instanceById().");
    const record = instanceId ?
      (instances.get(this.digest(instanceId)) || null) : null;
    if (record && this.instanceExpired(record, nowSec())) {
      log.debug("Leaving GnapStore.instanceById(). Expired.");
      return null;
    }
    log.debug("Leaving GnapStore.instanceById().");
    return record;
  }

  /**
   * Marks an instance record as used now, at most once a minute, so a client
   * that keeps using its instance identifier keeps it.
   *
   * @param instanceId - the instance identifier
   */
  touchInstance(instanceId: unknown): void {
    const { log, nowSec } = this.deps;
    const { instances } = this.deps.stores;
    log.debug("Entering GnapStore.touchInstance().");
    const key = this.digest(instanceId);
    const record = instanceId ? instances.get(key) : null;
    const now = nowSec();
    if (record && !this.instanceExpired(record, now) &&
        now - (Number(record.seenAt || record.createdAt) || 0) >=
          INSTANCE_TOUCH_S) {
      // Used, and nothing else (#1590): every request of the client writes it.
      writeScope.touch('m', this.instanceKeyId(key), function () {
        instances.set(key, Object.assign({}, record, { seenAt: now }));
      });
    }
    log.debug("Leaving GnapStore.touchInstance().");
  }

  /**
   * Deletes every instance record unused for `gnap.grantLifetimeS`.
   *
   * @returns how many were deleted
   */
  purgeInstances(): number {
    const { log, nowSec } = this.deps;
    const { instances } = this.deps.stores;
    log.debug("Entering GnapStore.purgeInstances().");
    const now = nowSec();
    const stale: string[] = [];
    instances.forEach((record, key) => {
      if (this.instanceExpired(record, now)) {
        stale.push(key);
      }
    });
    stale.forEach(function (key) {
      instances.delete(key);
    });
    log.debug("Leaving GnapStore.purgeInstances(). " + stale.length + ".");
    return stale.length;
  }

  /**
   * Records a user reference (section 2.4.1), indexed by digest.
   *
   * @param reference - the reference
   * @param fields - what is recorded against it
   */
  putUserRef(reference: unknown, fields?: object): void {
    const { log, nowSec } = this.deps;
    const { userRefs } = this.deps.stores;
    log.debug("Entering GnapStore.putUserRef().");
    userRefs.set(this.digest(reference),
                 Object.assign({ createdAt: nowSec() }, fields));
    log.debug("Leaving GnapStore.putUserRef().");
  }

  /**
   * Returns what is recorded against a user reference.
   *
   * @param reference - the reference
   * @returns the record, or null
   */
  userByRef(reference: unknown): any {
    const { log } = this.deps;
    const { userRefs } = this.deps.stores;
    log.debug("Entering GnapStore.userByRef().");
    log.debug("Leaving GnapStore.userByRef().");
    return reference ?
      (userRefs.get(this.digest(reference)) || null) : null;
  }

  // -------------------------------------------------------------------------
  // REGISTERED RESOURCE SETS (RFC 9767 section 3.4). Keyed by the reference
  // the AS hands back; section 3.4 lets the AS return the SAME reference for a
  // set registered again, which is what `canonical` makes possible.
  // -------------------------------------------------------------------------
  /**
   * Records a registered resource set (RFC 9767 section 3.4) under its
   * reference.
   *
   * @param reference - the reference handed back
   * @param fields - the set's fields, including its `canonical` form
   * @returns the stored row
   */
  putResource(reference: string, fields?: object): any {
    const { log, nowSec } = this.deps;
    const { resources } = this.deps.stores;
    log.debug("Entering GnapStore.putResource().");
    resources.set(reference,
                  Object.assign({ reference: reference, createdAt: nowSec() },
                                fields));
    log.debug("Leaving GnapStore.putResource().");
    return resources.get(reference);
  }

  /**
   * Returns a registered resource set by its reference.
   *
   * @param reference - the reference
   * @returns the row, or null
   */
  resourceByReference(reference: string): any {
    const { log } = this.deps;
    const { resources } = this.deps.stores;
    log.debug("Entering GnapStore.resourceByReference().");
    log.debug("Leaving GnapStore.resourceByReference().");
    return reference ? (resources.get(reference) || null) : null;
  }

  /**
   * Returns the resource set a resource server already registered with the same
   * canonical form, so the same reference can be handed back.
   *
   * @param canonical - the set's canonical form
   * @param rsIdentity - the resource server
   * @returns the row, or null
   */
  resourceByCanonical(canonical: unknown, rsIdentity: unknown): any {
    const { log } = this.deps;
    const { resources } = this.deps.stores;
    log.debug("Entering GnapStore.resourceByCanonical().");
    let found = null;
    resources.forEach(function (row) {
      if (!found && row.canonical === canonical &&
          row.rsIdentity === rsIdentity) {
        found = row;
      }
    });
    log.debug("Leaving GnapStore.resourceByCanonical().");
    return found;
  }

  /**
   * Lists the realm's registered resource sets, newest first.
   *
   * @returns the rows
   */
  listResources(): any[] {
    const { log } = this.deps;
    const { resources } = this.deps.stores;
    log.debug("Entering GnapStore.listResources().");
    const out = [];
    resources.forEach(function (row) {
      out.push(row);
    });
    log.debug("Leaving GnapStore.listResources().");
    return out.sort(function (a, b) {
      return b.createdAt - a.createdAt;
    });
  }

  /**
   * Deletes a registered resource set.
   *
   * @param reference - the reference
   * @returns true when there was one to delete
   */
  deleteResource(reference: string): boolean {
    const { log } = this.deps;
    const { resources } = this.deps.stores;
    log.debug("Entering GnapStore.deleteResource().");
    log.debug("Leaving GnapStore.deleteResource().");
    return resources.delete(reference);
  }

  // -------------------------------------------------------------------------
  // REPLAY. `remember(key, lifetimeS)` answers true the first time and false
  // for a repeat within the window, which is the whole contract a verifier
  // needs. `rememberOutcome()` is the same with the third answer a BOUNDED
  // history has (2026-09-18): 'full' — the history holds gnap.replayCacheSize
  // live signatures and refuses rather than forget one. A verifier that asks
  // `remember()` still refuses a full history, as a replay; the two in
  // `gnap_proof.ts` ask for the outcome so the refusal is named for what it
  // is (STS-GNAP-0718).
  // -------------------------------------------------------------------------
  /**
   * Records a replay key: true the first time, false for a repeat within the
   * window, or when the bounded history is full.
   *
   * @param key - the value to remember
   * @param lifetimeS - how long, in seconds
   * @returns true when new
   */
  remember(key: unknown, lifetimeS?: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering GnapStore.remember().");
    log.debug("Leaving GnapStore.remember().");
    return this.rememberOutcome(key, lifetimeS) === 'new';
  }

  /**
   * Records a replay key and names the outcome: `new`, `seen`, or `full` when
   * the bounded history refuses rather than forget one.
   *
   * @param key - the value to remember
   * @param lifetimeS - how long, in seconds
   * @returns the outcome
   */
  rememberOutcome(key: unknown, lifetimeS?: unknown): 'new' | 'seen' | 'full' {
    const { log, nowSec, replayBound } = this.deps;
    const { replay } = this.deps.stores;
    log.debug("Entering GnapStore.rememberOutcome().");
    const now = nowSec();
    const hashed = this.digest(key);
    const seen = replay.get(hashed);
    if (seen && seen.until > now) {
      replayCount.hit();
      log.debug("Leaving GnapStore.rememberOutcome(). Seen.");
      return 'seen';
    }
    replayCount.miss();
    if (!seen) {
      const room = cacheRegistry.makeRoom(replay, replayBound(), {
        policy: 'refuse', counter: replayCount, name: 'gnap.signatures',
        setting: 'gnap.replayCacheSize',
        expired: function (row: any): boolean {
          return !row || row.until <= now;
        }
      });
      if (!room.ok) {
        log.debug("Leaving GnapStore.rememberOutcome(). Full.");
        return 'full';
      }
    }
    replay.set(hashed, { until: now + Math.max(1, Number(lifetimeS) || 1) });
    log.debug("Leaving GnapStore.rememberOutcome(). New.");
    return 'new';
  }

  // -------------------------------------------------------------------------
  // SPENDING A SINGLE-USE VALUE ACROSS THE CLUSTER (2026-09-14, #46).
  //
  // Every one-time value in this family — a continuation access token, an
  // interaction reference, an interaction start link, a user code, a token
  // management access token, a key proof — is spent in THIS file's maps,
  // which are `realms.map({ persist })`: once in one process, and a
  // replicated write in several. Two requests carrying one value, landing on
  // two nodes inside the replication window, both found it live and both
  // were answered — two continuations issuing two successor tokens for one
  // grant, two rotations of one access token, a signature nonce accepted
  // twice (RFC 9635 section 7.3.1 says MUST be unique).
  //
  // So each caller keeps its in-memory check first, exactly as it was, and
  // then asks `spend(kind, value, lifetimeS)` before acting: one
  // `cluster_claims.claim()` in the scope `gnap.<kind>`, which exactly one
  // caller on any node wins. On a store that cannot be shared the claim is
  // this process's memory, which is as atomic as the maps it sits beside.
  //
  // The lifetime is the value's own — `lifetimeS` — plus CLAIM_SKEW_S for
  // clocks that disagree. A value with no expiry of its own (a continuation or
  // management token lives until it is used) is claimed for
  // UNBOUNDED_LIFETIME_S: the claim has to outlive only the window in which
  // another node could still hold the value, and a day is far past every
  // replication delay, including a transaction the change log gives up on
  // after ten minutes.
  //
  // Resolves to `{ ok: true, handle }`, or `{ ok: false, reason, errorCode }`
  // where `reason` is `used` (the caller refuses with the protocol's own error
  // and `usedCode`) or `store` (STS-GNAP-0716, fail closed). It never rejects.
  // -------------------------------------------------------------------------
  /**
   * Claims a value once across the cluster before acting on it (`gnap.<kind>`
   * scope), for the value's lifetime plus a skew.
   *
   * Never rejects.
   *
   * @param kind - what the value is
   * @param value - the value
   * @param lifetimeS - its lifetime, in seconds; unbounded values get a day
   * @param usedCode - the error code of a value already spent
   * @returns `{ ok: true, handle }`, or `{ ok: false, reason, errorCode }` with
   *   `reason` `used` or `store`
   */
  spend(kind: string, value: unknown, lifetimeS?: unknown,
        usedCode?: string): Promise<any> {
    const { log, clusterClaims, errorCodes } = this.deps;
    log.debug("Entering GnapStore.spend(). kind=" + kind);
    const seconds = Number(lifetimeS);
    const ttlS = (Number.isFinite(seconds) && seconds > 0 ? seconds :
                  UNBOUNDED_LIFETIME_S) + CLAIM_SKEW_S;
    log.debug("Leaving GnapStore.spend(). Asking the claim store.");
    return clusterClaims.claim({ scope: 'gnap.' + kind, value: value,
                                 ttlMs: ttlS * 1000 })
      .then(function (claimed) {
        log.debug("Entering GnapStore.spend()'s answer.");
        if (claimed.ok) {
          log.debug("Leaving GnapStore.spend()'s answer. Spent here.");
          return claimed;
        }
        if (claimed.reason === 'used') {
          log.warn(errorCodes.tag(usedCode) + 'gnap: a single-use value ("' +
                   kind + '") this process still accepted was ALREADY ' +
                   'SPENT, on this node or another against the same store. ' +
                   'Refused.');
          log.debug("Leaving GnapStore.spend()'s answer. Used.");
          return { ok: false, reason: 'used', errorCode: usedCode };
        }
        log.error(errorCodes.tag('STS-GNAP-0716') + 'gnap: whether a ' +
                  'single-use value ("' + kind + '") was already spent ' +
                  'could not be asked of the claim store (' +
                  (claimed.why || 'no reason given') + '). It is refused.');
        log.debug("Leaving GnapStore.spend()'s answer. Store unavailable.");
        return { ok: false, reason: 'store', errorCode: 'STS-GNAP-0716' };
      });
  }

  /**
   * What a grant's resource owner is being asked, and whether it has been
   * answered, as text to compare.
   *
   * @param grant - the grant
   * @returns the text
   */
  questionOf(grant: any): string {
    const { log } = this.deps;
    log.debug("Entering GnapStore.questionOf().");
    const page = grant.interaction || {};
    const owner = grant.ownerApproval || {};
    log.debug("Leaving GnapStore.questionOf().");
    return JSON.stringify([grant.state, !!grant.decision, page.approvalId,
                           !!page.decided, owner.id, !!owner.answered]);
  }

  /**
   * Waits until a question that somebody else has claimed is answered or
   * replaced here, or for ANSWER_WAIT_MS.
   *
   * @param grant - the grant
   * @param question - `questionOf()` it, taken before the claim was asked for
   * @returns the grant as it then stands
   */
  async questionEnded(grant: any, question: string): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering GnapStore.questionEnded().");
    const until = Date.now() + ANSWER_WAIT_MS;
    let held = this.getGrant(grant.id) || grant;
    while (this.questionOf(held) === question && Date.now() < until) {
      await new Promise(function (resolve) {
        setTimeout(resolve, ANSWER_POLL_MS);
      });
      held = this.getGrant(grant.id) || grant;
    }
    log.debug("Leaving GnapStore.questionEnded().");
    return held;
  }

  // Gives a claim back when what it guarded did not happen — see the callers,
  // which release only where the value is still live in this process's map.
  /**
   * Gives a claim back when what it guarded did not happen.
   *
   * @param handle - the claim's handle
   * @returns the release's result
   */
  unspend(handle: unknown): any {
    const { log, clusterClaims } = this.deps;
    log.debug("Entering GnapStore.unspend().");
    log.debug("Leaving GnapStore.unspend().");
    return clusterClaims.release(handle);
  }

  /**
   * Gives a claim back if the operation that took it is rolled back (#1590):
   * the grant is then as it was before, so the act must be possible again.
   * Every claim that guards a change to a GRANT says so; a proof's nonce
   * does not, being spent by the request that showed it.
   *
   * @param handle - the claim's handle
   * @returns true when it will be given back on a rollback
   */
  unspendOnRollback(handle: unknown): boolean {
    const { log, clusterClaims } = this.deps;
    log.debug("Entering GnapStore.unspendOnRollback().");
    log.debug("Leaving GnapStore.unspendOnRollback().");
    return writeScope.compensate(function () {
      return clusterClaims.release(handle);
    });
  }

  // -------------------------------------------------------------------------
  // OPPORTUNISTIC PRUNE of rows that can no longer be used. Bounded work per
  // call, so a store with a large backlog is cleaned over several writes
  // rather than stalling one.
  // -------------------------------------------------------------------------
  /**
   * Prunes rows that can no longer be used, with bounded work per call.
   */
  prune(): void {
    const { log, nowSec } = this.deps;
    const { replay, grants, continuations } = this.deps.stores;
    log.debug("Entering GnapStore.prune().");
    const now = nowSec();
    let budget = 200;
    replay.forEach(function (row, key) {
      if (budget > 0 && row.until <= now) {
        replay.delete(key);
        budget -= 1;
      }
    });
    grants.forEach(function (grant, id) {
      if (budget <= 0) {
        return;
      }
      // A FINALIZED grant is kept for a day so the console can show what
      // happened to it; a pending one past its life is simply gone.
      const finalizedLongAgo = grant.state === STATE.FINALIZED &&
                               keptUntil(grant) < now;
      const pendingExpired = grant.state !== STATE.APPROVED &&
        grant.state !== STATE.FINALIZED &&
        grant.expiresAt && grant.expiresAt < now - 3600;
      if (finalizedLongAgo || pendingExpired) {
        if (grant.continuationHash) {
          continuations.delete(grant.continuationHash);
        }
        grants.delete(id);
        budget -= 1;
      }
    });
    log.debug("Leaving GnapStore.prune().");
  }

  // What the composition root passes (#50, R2): the real modules, as the
  // module built its own instance from before. The stores are the module-scope
  // ones.
  /**
   * Returns the real modules and the module-scope stores the instance was built
   * from before the composition root (#50, R2) passed them.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): GnapStoreDeps {
    helpers.log.debug("Entering GnapStore.defaultDeps().");
    helpers.log.debug("Leaving GnapStore.defaultDeps().");
    return {
      log: helpers.log,
      randomId: helpers.randomId,
      nowSec: helpers.nowSec,
      clusterClaims: clusterClaims,
      errorCodes: errorCodes,
      replayBound: function (): number {
        return Number(config.value('gnap.replayCacheSize'));
      },
      instanceLifetime: function (): number {
        return Number(config.value('gnap.grantLifetimeS')) || 86400;
      },
      // The cluster secret the per-client opaque subject identifiers are
      // derived under (`oauth-oidc/pairwise_subjects.ts`), with a label of
      // this purpose's own, so the two derivations never meet (#1221).
      instanceIdOf: function (identifier: string, keyIdentity: string): string {
        return stsCrypto.deriveSharedCredential(
          clusterSecrets.text('oidc-pairwise'), INSTANCE_ID_LABEL,
          realms.currentId(), String(identifier || ''),
          String(keyIdentity || '')).slice(0, INSTANCE_ID_LENGTH);
      },
      stores: {
        grants: grants,
        continuations: continuations,
        interactions: interactions,
        userCodes: userCodes,
        tokens: tokens,
        tokenValues: tokenValues,
        manageValues: manageValues,
        manageHandles: manageHandles,
        instances: instances,
        userRefs: userRefs,
        resources: resources,
        replay: replay,
        biscuitRevocations: biscuitRevocations
      }
    };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` (see `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<GnapStore>(
  'gnap/gnap_store',
  () => new GnapStore(GnapStore.defaultDeps()),
  null,
  helpers.log);

// #46: every GNAP single-use value is spent once across the cluster — the
// helper above, called from gnap_grants.ts, gnap_interact.ts, gnap_proof.ts
// and gnap_rs.ts. Provided here because the capability row names this file.
capabilities.provide('gnap.once');

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Everything GNAP mints, per trust realm, in one place: grants and every index
 * onto them.
 *
 * @namespace
 */
export = {
  GnapStore: GnapStore,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: GnapStore): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  STATE: GnapStore.STATE,
  spend: slot.forward('spend'),
  questionOf: slot.forward('questionOf'),
  questionEnded: slot.forward('questionEnded'),
  unspend: slot.forward('unspend'),
  unspendOnRollback: slot.forward('unspendOnRollback'),
  digest: slot.forward('digest'),
  mint: slot.forward('mint'),
  handle: slot.forward('handle'),
  exportGrant: slot.forward('exportGrant'),
  importGrant: slot.forward('importGrant'),
  forgetGrant: slot.forward('forgetGrant'),
  holdsTokenDigest: slot.forward('holdsTokenDigest'),
  holdsUserRefDigest: slot.forward('holdsUserRefDigest'),
  newGrant: slot.forward('newGrant'),
  getGrant: slot.forward('getGrant'),
  saveGrant: slot.forward('saveGrant'),
  saveContinued: slot.forward('saveContinued'),
  decide: slot.forward('decide'),
  endedSince: slot.forward('endedSince'),
  listGrants: slot.forward('listGrants'),
  grantsApprovedTo: slot.forward('grantsApprovedTo'),
  grantKey: GnapStore.grantKey,
  deleteGrant: slot.forward('deleteGrant'),
  issueContinuation: slot.forward('issueContinuation'),
  grantByContinuation: slot.forward('grantByContinuation'),
  dropContinuation: slot.forward('dropContinuation'),
  putInteraction: slot.forward('putInteraction'),
  grantByInteraction: slot.forward('grantByInteraction'),
  dropInteraction: slot.forward('dropInteraction'),
  putUserCode: slot.forward('putUserCode'),
  grantByUserCode: slot.forward('grantByUserCode'),
  dropUserCode: slot.forward('dropUserCode'),
  userCodeTaken: slot.forward('userCodeTaken'),
  handleKey: GnapStore.handleKey,
  putToken: slot.forward('putToken'),
  saveToken: slot.forward('saveToken'),
  biscuitRevocationIds: slot.forward('biscuitRevocationIds'),
  tokenByJti: slot.forward('tokenByJti'),
  tokenByValue: slot.forward('tokenByValue'),
  listTokens: slot.forward('listTokens'),
  issueManagement: slot.forward('issueManagement'),
  moveManagement: slot.forward('moveManagement'),
  tokenByManagement: slot.forward('tokenByManagement'),
  dropManagement: slot.forward('dropManagement'),
  putInstance: slot.forward('putInstance'),
  instanceById: slot.forward('instanceById'),
  instanceIdFor: slot.forward('instanceIdFor'),
  touchInstance: slot.forward('touchInstance'),
  purgeInstances: slot.forward('purgeInstances'),
  putUserRef: slot.forward('putUserRef'),
  userByRef: slot.forward('userByRef'),
  putResource: slot.forward('putResource'),
  resourceByReference: slot.forward('resourceByReference'),
  resourceByCanonical: slot.forward('resourceByCanonical'),
  listResources: slot.forward('listResources'),
  deleteResource: slot.forward('deleteResource'),
  remember: slot.forward('remember'),
  rememberOutcome: slot.forward('rememberOutcome'),
  prune: slot.forward('prune')
};
