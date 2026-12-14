// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: access_token_status.ts
//
// ---------------------------------------------------------------------------
// THE ACCESS-TOKEN STATUS LIST (#432 phase 2, rcbj's decision 4, 2026-10-03).
//
// A resource server that checks an access token ON ITS OWN — verifies the JWS
// against /oauth2/jwks and reads the claims — could not see a revocation
// until this file: RFC 9767 section 6.3 leaves it introspection or nothing,
// and RFC 9068 says the same of an OAuth JWT access token. The Token Status
// List draft (draft-ietf-oauth-status-list-21) names exactly this case in its
// section 1.1 ("to manage the statuses of issued access tokens"), and this
// service already speaks it for credentials (`oid4vc/vc_status.ts`).
//
// **ONE LIST PER TRUST REALM, FOR BOTH PROTOCOLS.** rcbj's decision 4 on #432:
// GNAP's two JWT formats (`jwt-signed`, `jwt-encrypted`) and every OAuth RFC
// 9068 access token carry `status: { status_list: { idx, uri } }` (section
// 6.1) naming a position in the SAME list. A resource server that accepts
// both kinds of token fetches one document; the realm publishes one count of
// live access tokens rather than two that could be compared.
//
// **THE PATH IS NEUTRAL, `/status-lists/access-tokens`**, with the section 9
// aggregation at `/status-lists`. Not under `/oauth2/`, because half of what
// it describes is GNAP's and a GNAP resource server has no reason to look
// there; not under `/gnap/` for the mirror-image reason; and not beside the
// credential lists under `/oid4vci/`, which are the credential issuer's and
// signed with ITS key. One list per realm also means one URI per realm: a
// named authorization server's tokens (`/{as}/oauth2/token`) name the same
// list, because decision 4 is per realm, not per authorization server.
//
// **ADVERTISED where each kind of resource server looks**: the authorization
// server's metadata member `status_list_aggregation_endpoint`, which section
// 9.1 RECOMMENDS for an issuer that is an OAuth authorization server, and the
// same member in GNAP's RS-facing discovery document (RFC 9767 section 3.1),
// where it is NOT a registered field and is documented as this service's own.
//
// **WHAT A BIT SAYS IS COMPUTED, NOT STORED TWICE** — `vc_status.ts`'s rule.
// A row keeps the token's `jti`, which protocol minted it and when it
// expires; the bit is INVALID when the ONE revocation register
// (`admin_stats.isRevoked()`, which every OAuth door and every GNAP JWT
// revocation writes, and which is global across cells) says the jti is
// revoked, or — for a GNAP token — when the grant engine's own record of it
// says revoked (GNAP's introspection reads both; since #2372 the register
// never forgets an unexpired revocation at `oauth2.maxRevokedJtis`). A token
// past its `exp` is INVALID too, and its index is free again. So
// `/oauth2/revoke`,
// a GNAP manage-URI DELETE, a rotation, a grant revoked by anybody,
// `/admin/tokens` and a global sign-out all reach the list without a line of
// their own.
//
// **ONE BIT PER TOKEN.** An access token is VALID or INVALID; nothing here
// suspends one (section 7.1's SUSPENDED is for a credential that may come
// back). **2^24 INDEXES PER REALM** (2^20 until #820, see LIST_SIZE): an
// access token lives minutes, not years, so the live population is the
// issuance rate times the lifetime, and 16 million positions is 2 MiB
// before compression and almost nothing after —
// while a list as small as the credential lists' 131,072 would be filled by a
// busy realm in an hour. A list with no free index REFUSES to mint
// (STS-OAUTH-0817) rather than reuse a live position, which section 13.3
// forbids.
//
// **THE PACKED LIST IS CACHED (#885).** Building that buffer and compressing
// it is the cost a resource server pays once per change, not once per fetch.
// A publication reuses the compressed bytes until this process's invalid-bit
// generation for the realm moves, or the earliest INVALID bit's expiry has
// passed — an expired index is packed VALID, and it may be handed out again.
// The generation moves when this process revokes or un-revokes an access
// token, when `fillInvalid()` writes a bit, and when another process's bit
// is applied through the store. A refresh token or an ID token does not move
// it: those revocations are the common case, and they do not change this
// list. The signed token is still made again at half the ttl, from the
// cached bytes, so a resource server's max-age and a fresh `iat` overlap
// without another deflate.
//
// **INDEXES ARE RANDOM AND CLAIMED ACROSS THE CLUSTER** (section 13.2: an
// index that counts up says how many tokens came before), through
// `cluster/cluster_claims.js`, for as long as the token lives. `allocate()`
// is that; `allocateInProcess()` is the same claim answered synchronously
// where this process holds no shared claims table, for the one caller that
// must stay synchronous — and it answers null where there IS a table, so a
// token is never minted on an index nobody else was asked about.
//
// **THE SIGNER is the realm's key under the `access-token` use case**, for
// the algorithm `oauth2.accessTokenStatusListSigningAlg` names (#2694): RS256
// by default, the key a GNAP JWT and every OAuth access token not given
// another algorithm was signed with, so a resource server resolves one key
// for the token and its list (section 11.3), from the /oauth2/jwks it
// already reads. Any other choice is a key in that same document, and the
// token names its alg and published kid.
//
// **CACHE-CONTROL** is `max-age` equal to the `ttl`, as `vc_status.ts` argues:
// the draft puts the caching instruction in the token (section 8.2), and a
// list describes no key. `oauth2.accessTokenStatusListTtlS` is therefore how
// long a revocation can take to reach a resource server that checks on its
// own — 60 seconds by default, where the credential lists say 300, because a
// revoked access token is in use NOW.
//
// **A ROUTE MODULE AND A LIBRARY**, `vc_status.ts`'s shape. `oauth2.ts` and
// `gnap/gnap_tokens.ts` require it; it requires `common/` libraries, the
// codec (`oid4vc/vc_status_codec.ts`, a library that requires only `common/`
// leaves — reused, not written twice) and the cluster claims, and reaches the
// GNAP token store LAZILY, so nothing it loads can close a cycle back.
// ---------------------------------------------------------------------------

import app = require('../common/app');
import helpers = require('../common/helpers');
import config = require('../common/config');
import realms = require('../common/realms');
import stsCrypto = require('../common/crypto');
import errorCodes = require('../common/error_codes');
import stats = require('../common/admin_stats');
import cacheRegistry = require('../common/cache_registry');
import InstanceSlot = require('../common/instance_slot');
import clusterClaims = require('../cluster/cluster_claims');
import codec = require('../oid4vc/vc_status_codec');
import HttpStatus = require('../common/http_status');

type RouteApp = typeof app;

/**
 * The number of indexes in a realm's access-token status list.
 */
// 2^24 SINCE 2026-10-22 (#820); it was 2^20. On 8081, at about 620,000
// people refreshing every 9.6 hours with 12-hour access tokens, 756,000
// entries were live, and 907 of the 1,024 blocks a process leases from
// were leased (each for the 12 hours a token from it can live, by every
// process, across about ten restarts), so leasing failed and sign-ins and
// refreshes were refused (STS-OAUTH-0817, "the list is full"). At 1M
// people there would be ~1.25M live access tokens, more than 2^20 indexes
// even with no block wasted. 2^24 is 16,384 blocks and room for ~13M. The
// list a relying party fetches carries only the INVALID bits set, so it
// stays small compressed; uncompressed it is 2 MiB per realm.
import OauthOidcProperties = require('./properties');
const LIST_SIZE = OauthOidcProperties.LIST_SIZE;
// One bit: VALID or INVALID (section 4.1 permits 1, 2, 4 or 8).
const BITS = 1;
/**
 * The VALID status value.
 */
const VALID = 0;
/**
 * The INVALID status value.
 */
const INVALID = 1;

/**
 * The path of the realm's access-token status list.
 */
const LIST_PATH = '/status-lists/access-tokens';
/**
 * The path of the Status List Aggregation (section 9).
 */
const AGGREGATION_PATH = '/status-lists';

/**
 * The media type of a Status List Token in JWT form.
 */
const JWT_TYPE = 'application/statuslist+jwt';
/**
 * The media type of a Status List Token in CWT form.
 */
const CWT_TYPE = 'application/statuslist+cwt';

/**
 * The kinds of access token the list describes.
 */
const KINDS = ['oauth', 'gnap'];

// A claim outlives the token by the skew the other single-use values allow.
const CLAIM_SKEW_MS = OauthOidcProperties.CLAIM_SKEW_MS;
const ALLOCATION_ATTEMPTS = OauthOidcProperties.ALLOCATION_ATTEMPTS;

// ---------------------------------------------------------------------------
// INDEXES ARE HANDED OUT FROM A LEASED BLOCK (2026-10-21, #820). Every access
// token claimed its own index in the shared claims table — a round trip to
// the store per sign-in and per refresh, and a row written and purged for
// each. A process now leases a BLOCK of BLOCK_SIZE indexes with one claim and
// hands them out itself, skipping an index whose entry is still live (the
// key-resident digests say so without a read) or that it handed out in this
// lease. Two rules keep an index from naming two live tokens:
//
//   * a block is handed out from for BLOCK_USE_MS only, and its lease runs
//     past that by the longest life of a token handed out from it, plus the
//     claim skew — so by the time the lease lapses and another process can
//     take the block, every token from it has expired; a token that would
//     outlive the lease gets a fresh block leased for it;
//   * EVERY allocation goes through a block: there is no index claimed on its
//     own beside them for a block's owner not to know about.
//
// A RESTART LEAVES THE CLAIM (#884). Dropping the in-memory lease does not
// release the cluster claim, so a process that exits keeps every block for
// as long as a token from it can live. On 8081 that was 907 of 1,024 blocks,
// across eight origins and about ten restarts. Each block claim is therefore
// stamped with this process's origin and, once it has joined, its node
// (`origin@nodeId`). At start — after the origin is adopted and the node has
// joined, before anything listens — this process releases every live claim
// of its own origin, bare or `@node`, including this same membership: a
// worker restart keeps the node id and the stable origin. The cluster job
// `oauth2.access-token-block-reap` then releases a claim whose stable origin
// (`n:…`) no longer holds a live origin claim, and a claim whose `@node`
// membership has left or expired and is not this process's node. It does not
// release this process's own live claims, and a bare `pid-…` claim of
// another origin stays until it expires: that holder took no origin claim,
// so its absence proves nothing.
//
// THE INDEX IS NOT HANDED OUT UNTIL ITS ROW HAS COMMITTED (#884). Releasing
// a block while `allocate()` is still inside the minted flush would let the
// next lessee take an index whose row never landed, and two live tokens
// would share one bit. A block claim therefore installs a fence lock on the
// database that writes the status row — the one database, or the global
// tier when the store is two; the claim itself stays on the cell. The lock
// is registered against the index before the entry is written, and
// `allocate()` returns only once the minted flush has committed that row
// while still holding the lock. A flush whose lock is already gone drops
// the index and does not write it; `allocate()` undoes the local entry
// without journalling a delete, marks the lease dead and takes another
// block. A new lessee reads the store for that block's live indexes and
// skips them, which the key-resident digests do not yet show. Releasing a
// block deletes the lock first, so the delete waits for a flush that still
// holds it, and only then deletes the claim. A process with no shared
// committing store still returns the index at once.
//
// ONE COMMIT PER RESPONSE, NOT ONE PER TOKEN (#884's review, 2026-11-13).
// Waiting for that commit inside `allocate()` was a synchronous commit of
// its own, ahead of the response's: a rotating refresh waited on two again
// after #886 had made it one. So the wait is made where it is needed and
// deferred everywhere else:
//
//   * THE FIRST INDEX OF A NEW LEASE WAITS, as before. It proves the lock
//     is installed on the database that writes the row and the block is
//     ours, before any token from it is signed; a lost fence there costs
//     nothing but another block. Once per block, not per token.
//   * EVERY LATER INDEX OF A PROVEN LEASE IS NOT WAITED FOR HERE, while
//     this process's origin claim was confirmed within its lifetime
//     (`persistence.originFresh()`). Its check is handed to the response
//     being answered (`cluster_barrier.deferUntilCommitted()`), which waits
//     for its own commit — the same flush, usually, so the status row and
//     the refresh token commit together — and then asks whether this row
//     was written under the lock. If it was not, the response is refused
//     503 (STS-CLUSTER-0166, STS-OAUTH-1010) and the token in it never
//     leaves; the lease is dead, and the next token takes another block.
//   * Where there is no held response (a scheduler job, a dispatched
//     operation, a test calling this directly) or the origin is not known
//     to be live, the index waits here as it always did.
//
// What makes the deferral safe is that a block is released from under a
// live holder only by the reap job, and only once the holder's origin
// claim has been lapsed for `cluster_claims.ORIGIN_LAPSE_GRACE_MS` (90 s);
// an index is deferred only while that claim is fresh, so its row is
// share-locking the fence long before any such release. And if a process
// stalls past even that, the check at the commit still catches the drop:
// a token is never sent on an index whose row did not land.
//
// `allocateInProcess()`, a process with no shared claims table, is unchanged.
// ---------------------------------------------------------------------------
const BLOCK_SIZE = OauthOidcProperties.BLOCK_SIZE;
const BLOCK_USE_MS = OauthOidcProperties.BLOCK_USE_MS;
const BLOCK_ATTEMPTS = OauthOidcProperties.BLOCK_ATTEMPTS;
const BLOCK_SCOPE = 'oauth2.access-token-status-block';
const REAP_JOB = 'oauth2.access-token-block-reap';
// Not set until register() has succeeded. A half-built scheduler must not
// latch the job as registered (`cluster_claims.js`'s ensurePurgeJob).
let reapJobRegistered = false;

// A block this process leased, per realm.
interface StatusLease {
  block: number;
  untilMs: number;
  useUntilMs: number;
  cursor: number;
  taken: Set<number>;
  // The claim's fence lock, or '' when this process has no shared store.
  // A dead lease lost that lock before its row committed and hands nothing
  // else out.
  lockName: string;
  dead: boolean;
  // A row of this lease has committed under its lock (#884's review): the
  // indexes after it need not wait for their own commit (see the header).
  proven: boolean;
}

// idx -> { jti, kind, expiresAt (ms), allocatedAt (ms) }
// PER TRUST REALM, persisted, and GLOBAL across cells
// (`persistence/tiers.js`): one list per realm, which every cell publishes,
// and a token revoked in one cell must read INVALID at every other.
//
// **WITH ITS TOKEN'S EXPIRY (2026-10-21).** An entry is of no use after the
// token it describes has expired — a relying party is not asked about an
// expired token, and the index is free for the next one — but the store
// declared none, so every entry ever allocated stayed in `sts_minted` and was
// read back by every process at every start: 347,000 rows on 8081, a sixth
// of each restore. `expiresAt` is the entry's own, in milliseconds, so the
// expiry purge takes it and a restore skips it; `retain: 'age'` lets the
// rows written before this, which carry no expiry column, go after
// `persistence.mintedRetention` rather than never.
//
// **KEY-RESIDENT ON DEMAND (#820 part 3)**: 454,000 live entries on 8081,
// read back by every process at every start. A process holds the digest of
// every live index — so minting finds a free one without reading the store
// — and a bounded cache of rows; an entry is found by its token's jti
// through the index (`j:`). The list is built from `invalid` below, not
// from every entry.
const entries = realms.map({ persist: 'access_token_status.entries',
                             retain: 'age',
                             onDemand: { maxEntries: 20000,
                                         keysResident: true,
                                         beforeLive: function (): void {
                                           AccessTokenStatus.fillInvalid();
                                         } },
                             indexBy: function (row: any): string[] {
                               return row && row.jti
                                 ? ['j:' + String(row.jti)] : [];
                             },
                             expiresAt: realms.expiryField('expiresAt', 1) });

// idx -> { jti, expiresAt (ms) }: THE BITS THAT ARE REVOKED (#820 part 3),
// per realm, persisted and global as `entries` is. Written when a token
// with an entry is revoked and deleted when it is un-revoked — by the
// marker `admin_stats.setStatusMarker()` calls, installed below — and
// filled once from every entry before `entries` goes on demand
// (`fillInvalid()`). Small: the revoked tokens that have not expired.
//
// realm id -> how many times this process has seen that realm's bits change
// (#885). Process-local. A publication rebuilds when it has moved.
const bitsGeneration = new Map<string, number>();

/**
 * The compressed list last built for one realm.
 */
interface PackedList {
  generation: number;
  // The earliest expiresAt among the bits that were set, or null when none
  // of them expires. At or after it the next publication rebuilds, so an
  // index handed out again is not still published INVALID.
  validUntil: number | null;
  compressed: Buffer;
}

// realm -> that list. PER PROCESS, one row per realm. The signed JWT and
// the signed CWT share it. A generation move drops the row.
const packedLists = new Map<string, PackedList>();

// `bytes` is ignored when a caller already holds the compressed list.
const EMPTY_BYTES = Buffer.alloc(0);

/**
 * Drops the realm's compressed list and moves its generation.
 *
 * One step for a local write and for a bit another process applied. A
 * second step, when this process's own write is applied back, rebuilds
 * once more and the bytes match.
 *
 * @param realmId - the realm whose bits changed
 */
function noteInvalidChange(realmId: string): void {
  helpers.log.debug("Entering noteInvalidChange().");
  const id = String(realmId || '');
  const next = (bitsGeneration.get(id) || 0) + 1;
  bitsGeneration.set(id, next);
  packedLists.delete(id);
  helpers.log.debug("Leaving noteInvalidChange(). " + id + " is " + next +
                    ".");
}

const invalid = realms.map({
  persist: 'access_token_status.invalid',
  // #1590 P2: a revocation stands whatever else the operation did.
  independent: 'a revoked access token stays revoked',
  expiresAt: realms.expiryField('expiresAt', 1),
  // THE TWO ACCESSORS A STORED ROW COMES IN THROUGH (a start's restore and
  // another process's apply). A local `set` does not come here;
  // `markRevoked()` moves the generation itself. Admits every row: a throw
  // would drop it (STS-CORE-0042).
  reconcile: {
    restore: function restoreInvalid(k: string, v: any, held: any,
                                     realmId: string): any {
      helpers.log.debug("Entering restoreInvalid().");
      noteInvalidChange(realmId);
      helpers.log.debug("Leaving restoreInvalid(). " + k +
                        (held ? " replaced." : " new."));
      return v;
    },
    remove: function removeInvalid(k: string, held: any,
                                   realmId: string): boolean {
      helpers.log.debug("Entering removeInvalid().");
      noteInvalidChange(realmId);
      helpers.log.debug("Leaving removeInvalid(). " + k +
                        (held ? " held." : " absent."));
      return true;
    }
  }
});

// realm|form -> { compressed, token, signedAt, ttlMs }: the last list this
// process signed. Re-signed when the compressed bytes are a new buffer, or
// it is half-way to its ttl. PER PROCESS; a few rows per realm. The bytes
// are the packed list's own buffer (#885), so a rebuild is a new signature.
const signedLists = new Map<string, any>();
const MAX_SIGNED = OauthOidcProperties.MAX_SIGNED;

const entriesCount = cacheRegistry.register({
  name: 'oauth2.access-token-status',
  title: 'Access-token status entries',
  description: 'Each live access token\'s index in this realm\'s ' +
    'access-token status list — OAuth RFC 9068 tokens and GNAP\'s two JWT ' +
    'formats — with its jti, so the bit can be computed from the ' +
    'revocation register.',
  owner: 'oauth-oidc/access_token_status.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'a token\'s status was found here',
  settings: ['oauth2.accessTokenTtlS', 'gnap.accessTokenLifetimeS'],
  maxEntries: function (): number {
    return LIST_SIZE;
  },
  bound: 'Enforced: the list holds ' + LIST_SIZE + ' indexes per realm; a ' +
    'list with no free index REFUSES to mint the access token ' +
    '(STS-OAUTH-0817) rather than reuse a live one.',
  lifetime: function (): string {
    return 'as long as the access token it describes; its index is free ' +
      'again after that.';
  },
  // A token past its expiry, whose index `allocate()` already treats as free
  // and whose bit reads INVALID on `exp` alone — ejecting it changes nothing
  // a resource server may rely on (#49 P5's job, `caches.eject-expired`).
  eject: cacheRegistry.realmMapEjector(realms, entries,
    function (row: any, idx: unknown, now: number): boolean {
      return !!(row && row.expiresAt && row.expiresAt <= now);
    }),
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, entries,
      function (row: any, idx: unknown): object {
        return { key: 'idx:' + String(idx),
                 validUntil: Number((row && row.expiresAt) || 0) || null };
      });
  }
});

const signedCount = cacheRegistry.register({
  name: 'oauth2.access-token-status-lists',
  title: 'Signed access-token status lists',
  description: 'The last access-token Status List Token this process ' +
    'signed for each realm, reused while the list has not changed.',
  owner: 'oauth-oidc/access_token_status.ts',
  scope: 'process',
  kind: 'cache',
  persisted: false,
  hitMeaning: 'a list was served without signing it again',
  settings: ['oauth2.accessTokenStatusListTtlS'],
  maxEntries: function (): number {
    return MAX_SIGNED;
  },
  bound: 'Enforced: ' + MAX_SIGNED + ' signed lists for the process, the ' +
    'oldest dropped and signed again when next asked for.',
  lifetime: function (): string {
    return 'until the list changes, or half of ' +
      'oauth2.accessTokenStatusListTtlS.';
  },
  eject: cacheRegistry.mapEjector(signedLists,
    function (row: any, key: unknown, now: number): boolean {
      return !(row && now - Number(row.signedAt) < Number(row.ttlMs) / 2);
    }),
  entries: function (): unknown[] {
    const out: unknown[] = [];
    signedLists.forEach(function (row, key) {
      out.push({ realm: String(key).split('|')[0], key: String(key),
                 validUntil: row.signedAt + row.ttlMs / 2 });
    });
    return out;
  }
});

const packedCount = cacheRegistry.register({
  name: 'oauth2.access-token-status-packed',
  title: 'Packed access-token status lists',
  description: 'The compressed access-token status list this process ' +
    'last built for each realm, reused until an invalid bit changes or ' +
    'the earliest one expires.',
  owner: 'oauth-oidc/access_token_status.ts',
  scope: 'process',
  kind: 'cache',
  persisted: false,
  hitMeaning: 'a list was served without packing or compressing it again',
  settings: ['oauth2.accessTokenStatusListTtlS'],
  maxEntries: function (): number {
    return Math.max(1, realms.list().length);
  },
  bound: 'Structural: one compressed list per realm. A realm that has ' +
    'gone, or a list whose earliest invalid bit has expired, is dropped ' +
    'by the caches job.',
  lifetime: function (): string {
    return 'until an invalid bit changes, or the earliest one expires.';
  },
  eject: cacheRegistry.mapEjector(packedLists,
    function (row: any, key: unknown, now: number): boolean {
      const id = String(key);
      const known = realms.list().some(function (one: any): boolean {
        return one.id === id;
      });
      if (!known) {
        return true;
      }
      return !!(row && row.validUntil !== null &&
                Number(row.validUntil) <= now);
    }),
  entries: function (): unknown[] {
    const out: unknown[] = [];
    packedLists.forEach(function (row, key) {
      out.push({ realm: String(key), key: String(key),
                 validUntil: row.validUntil });
    });
    return out;
  }
});

interface AccessTokenStatusDeps {
  log: typeof helpers.log;
  config: { value(key: string): any };
  realms: typeof realms;
  stsCrypto: typeof stsCrypto;
  errorCodes: typeof errorCodes;
  isRevoked: (jti: string) => boolean;
  // Whether the GNAP grant engine's own record of a token says revoked;
  // reached lazily, because `gnap/` requires this module.
  gnapRecordRevoked: (jti: string) => boolean;
  signingKeyForAsync: typeof helpers.signingKeyForAsync;
  publishedKidFor: typeof helpers.publishedKidFor;
  certificateHeaderFor: typeof helpers.certificateHeaderFor;
  STS: typeof helpers.STS;
  baseUrlOf: typeof helpers.baseUrlOf;
  pinnedBaseUrl: () => string;
  clusterClaims: typeof clusterClaims;
  // The holder stamped on a block claim (#884): `origin@node` once this
  // process has joined, the origin alone before that, '' when it has
  // neither. Empty omits `origin`, and the claim keeps the process id.
  claimOrigin?: () => string;
  // Indexes of one block whose rows are already in the store (#884). Empty
  // when nothing is shared. A test supplies its own.
  liveInBlock?: (realmId: string, block: number) => Promise<number[]>;
  // Stands in for the minted commit (#884). Absent in the service: the
  // publish waits on the store. A test resolves `{ committed: true }`,
  // `{ lost: true }` or a failure.
  settlePublished?: (row: { idx: number; lockName: string }) =>
    Promise<{ committed?: boolean; lost?: boolean; error?: string }>;
  // Hands a check to the response being answered, run after its commit
  // (#884's review); false where there is none, and the publish waits.
  // `cluster_barrier.deferUntilCommitted()` in the service.
  deferSettle?: (check: (state: { committed: boolean }) =>
    Promise<string | null>) => boolean;
  // Whether this process's origin claim was confirmed within its lifetime
  // (`persistence.originFresh()`). Not fresh: every index waits.
  originFresh?: () => boolean;
  entries: any;
  invalid?: any;
  now: () => number;
}

/**
 * A reference an access token carries: `status.status_list` (section 6.1).
 */
interface StatusReference {
  idx: number;
  uri: string;
}

/**
 * The access-token status list: one per realm, describing every OAuth RFC 9068
 * access token and every GNAP `jwt-signed` / `jwt-encrypted` token, its bit
 * computed from the revocation register.
 */
class AccessTokenStatus {
  /**
   * The number of indexes in a realm's list.
   */
  static readonly LIST_SIZE = LIST_SIZE;
  /**
   * Bits per token.
   */
  static readonly BITS = BITS;
  /**
   * The path of the realm's list.
   */
  static readonly LIST_PATH = LIST_PATH;
  /**
   * The path of the aggregation.
   */
  static readonly AGGREGATION_PATH = AGGREGATION_PATH;
  /**
   * The VALID status value.
   */
  static readonly VALID = VALID;
  /**
   * The INVALID status value.
   */
  static readonly INVALID = INVALID;

  /**
   * Builds the list from the modules and stores it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: AccessTokenStatusDeps) {
    deps.log.debug("Entering AccessTokenStatus.constructor().");
    deps.log.debug("Leaving AccessTokenStatus.constructor().");
  }

  /**
   * Returns the dependencies built from the real modules.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): AccessTokenStatusDeps {
    helpers.log.debug("Entering AccessTokenStatus.defaultDeps().");
    helpers.log.debug("Leaving AccessTokenStatus.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      realms: realms,
      stsCrypto: stsCrypto,
      errorCodes: errorCodes,
      isRevoked: stats.isRevoked,
      gnapRecordRevoked: function gnapRecordRevoked(jti: string): boolean {
        helpers.log.debug("Entering gnapRecordRevoked().");
        let record = null;
        try {
          record = require('../gnap/gnap_store').tokenByJti(jti);
        } catch (e) {
          helpers.log.debug("Caught in gnapRecordRevoked(): " +
                            ((e && e.message) || e));
          // No GNAP store in this process (an in-process test of the OAuth
          // half): the revocation register is then the whole answer.
          record = null;
        }
        helpers.log.debug("Leaving gnapRecordRevoked().");
        return !!(record && record.revoked);
      },
      signingKeyForAsync: helpers.signingKeyForAsync,
      publishedKidFor: helpers.publishedKidFor,
      certificateHeaderFor: helpers.certificateHeaderFor,
      STS: helpers.STS,
      baseUrlOf: helpers.baseUrlOf,
      pinnedBaseUrl: helpers.pinnedBaseUrl,
      clusterClaims: clusterClaims,
      claimOrigin: function claimOrigin(): string {
        helpers.log.debug("Entering claimOrigin().");
        let origin = '';
        let node = '';
        try {
          origin = String(
            require('../persistence/persistence').originId() || '');
        } catch (e) {
          helpers.log.debug("Caught in claimOrigin(): " +
                            ((e && e.message) || e));
          // A caller that built the list without the store: no origin to
          // stamp, and the claim keeps the process id.
          origin = '';
        }
        try {
          node = String(require('../cluster/cluster').nodeId() || '');
        } catch (e) {
          helpers.log.debug("Caught in claimOrigin(): " +
                            ((e && e.message) || e));
          // The cluster module is not loaded. The origin alone still names
          // the holder the startup release looks for.
          node = '';
        }
        const holder = origin && node ? origin + '@' + node : origin;
        helpers.log.debug("Leaving claimOrigin().");
        return holder;
      },
      liveInBlock: function liveInBlock(realmId: string,
                                        block: number): Promise<number[]> {
        helpers.log.debug("Entering liveInBlock().");
        let store: any = null;
        try {
          store = require('../persistence/persistence').clusterStore();
        } catch (e) {
          helpers.log.debug("Caught in liveInBlock(): " +
                            ((e && e.message) || e));
          // No store in this process. Nothing is shared, and the local
          // entry is what freeLocally() already sees.
          store = null;
        }
        if (!store || typeof store.mintedLiveKeys !== 'function') {
          helpers.log.debug("Leaving liveInBlock(). No shared store.");
          return Promise.resolve([]);
        }
        const keys: string[] = [];
        const first = block * BLOCK_SIZE;
        for (let i = 0; i < BLOCK_SIZE; i++) {
          keys.push(String(first + i));
        }
        helpers.log.debug("Leaving liveInBlock().");
        return Promise.resolve().then(function () {
          return store.mintedLiveKeys('access_token_status.entries',
                                      String(realmId || ''), keys);
        }).then(function (found: any) {
          return (found || []).map(function (key: any) {
            return Number(key);
          }).filter(function (idx: number) {
            return Number.isInteger(idx);
          });
        });
      },
      deferSettle: function deferSettle(check: (state: {
        committed: boolean }) => Promise<string | null>): boolean {
        helpers.log.debug("Entering deferSettle().");
        let barrier: any = null;
        try {
          barrier = require('../cluster/cluster_barrier');
        } catch (e) {
          helpers.log.debug("Caught in deferSettle(): " +
                            ((e && e.message) || e));
          // No barrier in this process: the publish waits for itself.
          barrier = null;
        }
        const held = !!barrier &&
          typeof barrier.deferUntilCommitted === 'function' &&
          barrier.deferUntilCommitted(check) === true;
        helpers.log.debug("Leaving deferSettle(). " + held);
        return held;
      },
      originFresh: function originFresh(): boolean {
        helpers.log.debug("Entering originFresh().");
        let fresh = false;
        try {
          const persistence = require('../persistence/persistence');
          fresh = typeof persistence.originFresh === 'function' &&
            persistence.originFresh() === true;
        } catch (e) {
          helpers.log.debug("Caught in originFresh(): " +
                            ((e && e.message) || e));
          // Not known: the publish waits, which is the safe answer.
          fresh = false;
        }
        helpers.log.debug("Leaving originFresh(). " + fresh);
        return fresh;
      },
      entries: entries,
      invalid: invalid,
      now: function now(): number {
        return Date.now();
      }
    };
  }

  private ttlSeconds(): number {
    const { log, config } = this.deps;
    log.debug("Entering AccessTokenStatus.ttlSeconds().");
    const s = Number(config.value('oauth2.accessTokenStatusListTtlS'));
    log.debug("Leaving AccessTokenStatus.ttlSeconds().");
    return isFinite(s) && s > 0 ? Math.floor(s) : 60;
  }

  private lifetimeSeconds(): number {
    const { log, config } = this.deps;
    log.debug("Entering AccessTokenStatus.lifetimeSeconds().");
    const s = Number(config.value('oauth2.accessTokenStatusListLifetimeS'));
    log.debug("Leaving AccessTokenStatus.lifetimeSeconds().");
    return isFinite(s) && s > 0 ? Math.floor(s) : 3600;
  }

  // THE REALM'S BASE FROM ANY BASE UNDER IT. A named authorization server's
  // base is `<realm base>/<id>`, and a token minted there names the realm's
  // one list; so the list's URI is the pinned public base (or the origin of
  // the base it was handed) plus the AMBIENT realm's prefix — which is how
  // `helpers.baseUrlOf()` builds a realm base in the first place, and needs
  // no request (a CIBA push mints from the scheduler).
  /**
   * Returns the realm's base URL from any base URL under it — a named
   * authorization server's included.
   *
   * @param anyBase - a base URL in the ambient realm
   * @returns the realm's base URL
   */
  realmBaseOf(anyBase: string): string {
    const { log, realms, pinnedBaseUrl } = this.deps;
    log.debug("Entering AccessTokenStatus.realmBaseOf().");
    let origin = pinnedBaseUrl();
    if (!origin) {
      try {
        origin = new URL(String(anyBase)).origin;
      } catch (e) {
        log.debug("Caught in AccessTokenStatus.realmBaseOf(): " +
                  ((e && e.message) || e));
        origin = String(anyBase || '').replace(/\/+$/, '');
      }
    }
    log.debug("Leaving AccessTokenStatus.realmBaseOf().");
    return origin + realms.currentPrefix();
  }

  /**
   * Returns the URI of the ambient realm's list.
   *
   * @param anyBase - a base URL in the ambient realm
   * @returns the list's URI
   */
  listUri(anyBase: string): string {
    const { log } = this.deps;
    log.debug("Entering AccessTokenStatus.listUri().");
    log.debug("Leaving AccessTokenStatus.listUri().");
    return this.realmBaseOf(anyBase) + LIST_PATH;
  }

  /**
   * Returns the URI of the ambient realm's aggregation.
   *
   * @param anyBase - a base URL in the ambient realm
   * @returns the aggregation's URI
   */
  aggregationUri(anyBase: string): string {
    const { log } = this.deps;
    log.debug("Entering AccessTokenStatus.aggregationUri().");
    log.debug("Leaving AccessTokenStatus.aggregationUri().");
    return this.realmBaseOf(anyBase) + AGGREGATION_PATH;
  }

  // The checks both allocators make before claiming anything.
  private wanted(opts: { jti: string; kind: string; expiresAt: number }):
      { expiresAt: number } {
    const { log, now } = this.deps;
    log.debug("Entering AccessTokenStatus.wanted().");
    if (!opts || !opts.jti || KINDS.indexOf(String(opts.kind)) < 0) {
      log.debug("Leaving AccessTokenStatus.wanted(). Malformed.");
      throw new Error('an access-token status index is allocated for a jti ' +
                      'and one of ' + KINDS.join(', '));
    }
    const expiresAt = Number(opts.expiresAt) > now()
      ? Number(opts.expiresAt) : now() + 3600 * 1000;
    log.debug("Leaving AccessTokenStatus.wanted().");
    return { expiresAt: expiresAt };
  }

  // Records the row for a claimed index and answers the reference.
  private take(idx: number, opts: { jti: string; kind: string; base: string },
               expiresAt: number): StatusReference {
    const { log, entries, now } = this.deps;
    log.debug("Entering AccessTokenStatus.take(). idx=" + idx);
    entries.set(String(idx), { jti: String(opts.jti), kind: String(opts.kind),
                               expiresAt: expiresAt, allocatedAt: now() });
    log.debug("Leaving AccessTokenStatus.take().");
    return { idx: idx, uri: this.listUri(opts.base) };
  }

  // Whether this process's copy of the list holds the index for a live
  // token. The claim decides; this only spares it an index known to be taken.
  private freeLocally(idx: number): boolean {
    const { log, entries, now } = this.deps;
    log.debug("Entering AccessTokenStatus.freeLocally().");
    // On demand (#820 part 3) from the digests alone: an index with a live
    // row is taken, without reading it — one past its expiry the store has
    // not purged yet is taken too, which costs an attempt, not a mint.
    if (typeof entries.onDemandLive === 'function' && entries.onDemandLive()) {
      log.debug("Leaving AccessTokenStatus.freeLocally(). Resident.");
      return !entries.has(String(idx));
    }
    const held = entries.get(String(idx));
    log.debug("Leaving AccessTokenStatus.freeLocally().");
    return !(held && (!held.expiresAt || held.expiresAt > now()));
  }

  private full(): Error {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessTokenStatus.full().");
    log.error(errorCodes.tag('STS-OAUTH-0817') + 'access_token_status: no ' +
              'free index was found in ' + ALLOCATION_ATTEMPTS + ' ' +
              'attempts; the list of ' + LIST_SIZE + ' is nearly full, so ' +
              'the access token is not minted.');
    const e: any = new Error('no access-token status index could be ' +
                             'allocated: the list is full');
    log.debug("Leaving AccessTokenStatus.full().");
    return errorCodes.mark(e, 'STS-OAUTH-0817');
  }

  // ---------------------------------------------------------------------------
  // ALLOCATE an index for an access token about to be signed.
  // ---------------------------------------------------------------------------
  /**
   * Allocates an index for an access token about to be signed, claimed across
   * the cluster for as long as the token lives.
   *
   * @param opts - `jti`, `kind` (`oauth` or `gnap`), `expiresAt` (ms) and
   *   `base` (any base URL in the ambient realm)
   * @returns the reference the token carries in `status.status_list`
   * @throws Error marked STS-OAUTH-0816 when the claim store cannot be asked,
   *   STS-OAUTH-0817 when the list is full, STS-OAUTH-1009 when the block
   *   claim's fence was lost before the status row committed
   */
  async allocate(opts: { jti: string; kind: string; expiresAt: number;
                         base: string }): Promise<StatusReference> {
    const { log, realms } = this.deps;
    log.debug("Entering AccessTokenStatus.allocate(). kind=" + opts.kind);
    const { expiresAt } = this.wanted(opts);
    const realmId = String(realms.currentId());
    // Two blocks, and up to three publishes on each. A lost fence drops the
    // block. A store error tries another index of the same block. A block
    // with no free index is given up, and the next round leases another.
    let lost = 0;
    let failed = 0;
    for (let round = 0; round < 2; round++) {
      let lease = this.leases.get(realmId) || null;
      if (!this.leaseServes(lease, expiresAt)) {
        lease = await this.leaseBlock(realmId, expiresAt);
      }
      for (let attempt = 0; attempt < 3; attempt++) {
        if (!this.leaseServes(lease, expiresAt)) {
          break;
        }
        const idx = this.pickInLease(lease as StatusLease);
        if (idx === null) {
          break;
        }
        const published = await this.publish(lease as StatusLease, idx, opts,
                                             expiresAt, realmId);
        if (published.ok && published.ref) {
          log.debug("Leaving AccessTokenStatus.allocate(). idx=" +
                    published.ref.idx + ".");
          return published.ref;
        }
        if (published.lost) {
          lost += 1;
          (lease as StatusLease).dead = true;
          this.leases.delete(realmId);
          break;
        }
        failed += 1;
      }
      if (this.leases.get(realmId) === lease) {
        this.leases.delete(realmId);
      }
    }
    if (failed > 0) {
      log.debug("Leaving AccessTokenStatus.allocate(). The store failed.");
      throw this.storeFailure('the status row did not commit');
    }
    if (lost > 0) {
      log.debug("Leaving AccessTokenStatus.allocate(). The fence was lost.");
      throw this.fenceLost();
    }
    log.debug("Leaving AccessTokenStatus.allocate(). Full.");
    throw this.full();
  }

  // Writes the entry and, when the block is fenced, settles it: waits until
  // that row has committed under the lock, or — a proven lease, a fresh
  // origin and a response to ride on — hands that wait to the response's
  // own commit (see the header). A lost lock or a store error undoes the
  // local entry. The undo does not journal a delete: a delete flushed after
  // the next lessee had written the index would remove that token's row.
  private async publish(lease: StatusLease, idx: number,
                        opts: { jti: string; kind: string; base: string },
                        expiresAt: number, realmId: string):
      Promise<{ ok: boolean; lost: boolean; ref: StatusReference | null }> {
    const { log } = this.deps;
    log.debug("Entering AccessTokenStatus.publish(). idx=" + idx);
    const lockName = lease.lockName || '';
    const standIn = typeof this.deps.settlePublished === 'function';
    if (lockName && !standIn) {
      this.holdFence(lockName, realmId, idx);
    }
    const ref = this.take(idx, opts, expiresAt);
    if (!lockName) {
      log.debug("Leaving AccessTokenStatus.publish(). No shared store.");
      return { ok: true, lost: false, ref: ref };
    }
    // The write position the row was journalled at: the commit that covers
    // it is the one that decides whether it landed.
    const target = standIn ? null : this.writePosition();
    if (this.mayDefer(lease)) {
      const self = this;
      const deferSettle = this.deps.deferSettle as (check: (state: {
        committed: boolean }) => Promise<string | null>) => boolean;
      const deferred = deferSettle(
        function settleAtCommit(state: { committed: boolean }):
            Promise<string | null> {
          log.debug("Entering settleAtCommit(). idx=" + idx);
          return self.settle(idx, lockName, realmId, target,
                             !!(state && state.committed))
            .then(function (settled) {
              if (settled.ok) {
                log.debug("Leaving settleAtCommit(). Committed.");
                return null;
              }
              self.retire(lease, realmId);
              log.error(self.deps.errorCodes.tag('STS-OAUTH-1010') +
                        'access_token_status: an index handed out without ' +
                        'its own commit wait was ' +
                        (settled.lost ? 'dropped, its block claim\'s ' +
                         'fence gone,' : 'not written') + ' at the ' +
                        'response\'s commit; the response carrying the ' +
                        'token is refused and the block is given up.');
              log.debug("Leaving settleAtCommit(). Refused.");
              return settled.lost
                ? 'the access-token status row was dropped: its block ' +
                  'claim\'s fence was lost'
                : 'the access-token status row was not written';
            });
        });
      if (deferred === true) {
        log.debug("Leaving AccessTokenStatus.publish(). Settled at the " +
                  "response's commit.");
        return { ok: true, lost: false, ref: ref };
      }
    }
    const settled = await this.settle(idx, lockName, realmId, target, true);
    if (settled.ok) {
      lease.proven = true;
      log.debug("Leaving AccessTokenStatus.publish(). Committed.");
      return { ok: true, lost: false, ref: ref };
    }
    log.debug("Leaving AccessTokenStatus.publish(). " +
              (settled.lost ? "Lost." : "Not committed."));
    return { ok: false, lost: settled.lost, ref: null };
  }

  // Whether an index of this lease may leave without its own commit wait.
  // Hot path (every access token): no Entering/Leaving pair.
  private mayDefer(lease: StatusLease): boolean {
    if (!lease.proven || lease.dead ||
        typeof this.deps.deferSettle !== 'function') {
      return false;
    }
    return typeof this.deps.originFresh === 'function' &&
      this.deps.originFresh() === true;
  }

  // A lease whose row did not land hands nothing else out.
  private retire(lease: StatusLease, realmId: string): void {
    const { log } = this.deps;
    log.debug("Entering AccessTokenStatus.retire().");
    lease.dead = true;
    if (this.leases.get(realmId) === lease) {
      this.leases.delete(realmId);
    }
    log.debug("Leaving AccessTokenStatus.retire().");
  }

  // This process's write position, or null where there is no store.
  private writePosition(): any {
    const { log } = this.deps;
    log.debug("Entering AccessTokenStatus.writePosition().");
    const persistence = require('../persistence/persistence');
    const position = typeof persistence.writeGeneration === 'function'
      ? persistence.writeGeneration() : null;
    log.debug("Leaving AccessTokenStatus.writePosition().");
    return position;
  }

  // Waits until the published row has committed under its lock, and says
  // whether it did. `committed` false is a response whose own commit failed
  // or that closed unsent: nothing is waited for, and the row is undone.
  // Never rejects.
  private async settle(idx: number, lockName: string, realmId: string,
                       target: any, committed: boolean):
      Promise<{ ok: boolean; lost: boolean }> {
    const { log } = this.deps;
    log.debug("Entering AccessTokenStatus.settle(). idx=" + idx);
    const settleStandIn = this.deps.settlePublished;
    if (typeof settleStandIn === 'function') {
      let answer: { committed?: boolean; lost?: boolean; error?: string }
        | null = null;
      if (committed) {
        try {
          answer = await settleStandIn({ idx: idx, lockName: lockName });
        } catch (e) {
          log.debug("Caught in AccessTokenStatus.settle(): " +
                    ((e && (e as Error).message) || e));
          // The stand-in failed closed. The index is not returned.
          answer = { error: (e && (e as Error).message) || String(e) };
        }
      }
      if (answer && answer.committed && !answer.lost && !answer.error) {
        log.debug("Leaving AccessTokenStatus.settle(). Committed.");
        return { ok: true, lost: false };
      }
      this.undoEntry(realmId, idx);
      log.debug("Leaving AccessTokenStatus.settle(). Not committed.");
      return { ok: false, lost: !!(answer && answer.lost) };
    }
    if (!committed) {
      // The response that carried this index was not sent. The hold is
      // dropped so a later flush does not wait on it.
      this.endFence(lockName, realmId, idx);
      this.undoEntry(realmId, idx);
      log.debug("Leaving AccessTokenStatus.settle(). Not sent.");
      return { ok: false, lost: false };
    }
    let answers: any[] = [];
    let dropped = false;
    try {
      const persistence = require('../persistence/persistence');
      answers = await persistence.commitThrough(
        target || persistence.writeGeneration());
      dropped = typeof persistence.claimFenceDropped === 'function' &&
        !!persistence.claimFenceDropped('access_token_status.entries',
                                        realmId, String(idx));
      this.endFence(lockName, realmId, idx);
    } catch (e) {
      log.debug("Caught in AccessTokenStatus.settle(): " +
                ((e && (e as Error).message) || e));
      // The wait failed. The index is not returned, and the hold is
      // dropped so a later flush of some other row does not wait on it.
      this.endFence(lockName, realmId, idx);
      this.undoEntry(realmId, idx);
      log.debug("Leaving AccessTokenStatus.settle(). The wait failed.");
      return { ok: false, lost: false };
    }
    const erred = (answers || []).some(function (one: any) {
      return one && one.error;
    });
    if (!dropped && !erred) {
      log.debug("Leaving AccessTokenStatus.settle(). Committed.");
      return { ok: true, lost: false };
    }
    this.undoEntry(realmId, idx);
    log.debug("Leaving AccessTokenStatus.settle(). " +
              (dropped ? "Lost." : "The store failed."));
    return { ok: false, lost: !!dropped };
  }

  // The in-memory hold the minted flush share-locks. Registered before the
  // entry is written, so the flush that the write schedules already sees it.
  private holdFence(lockName: string, realmId: string, idx: number): void {
    const { log } = this.deps;
    log.debug("Entering AccessTokenStatus.holdFence().");
    const persistence = require('../persistence/persistence');
    persistence.holdClaimFence(lockName, {
      handle: 'access_token_status.entries', realm: realmId,
      key: String(idx)
    });
    log.debug("Leaving AccessTokenStatus.holdFence().");
  }

  private endFence(lockName: string, realmId: string, idx: number): void {
    const { log } = this.deps;
    log.debug("Entering AccessTokenStatus.endFence().");
    const persistence = require('../persistence/persistence');
    if (typeof persistence.endClaimFence === 'function') {
      persistence.endClaimFence(lockName, {
        handle: 'access_token_status.entries', realm: realmId,
        key: String(idx)
      });
    }
    log.debug("Leaving AccessTokenStatus.endFence().");
  }

  // Drops the local entry of an index that was not published. The realms
  // map's remove does not journal; a journalled delete could land after the
  // next lessee's row and remove it. A test map has no such door, and its
  // delete journals nothing.
  private undoEntry(realmId: string, idx: number): void {
    const { log, entries, realms } = this.deps;
    log.debug("Entering AccessTokenStatus.undoEntry(). idx=" + idx);
    if (typeof entries.onDemandLive === 'function') {
      const handle = realms.handleFor('access_token_status.entries');
      if (handle && typeof handle.remove === 'function') {
        handle.remove(realmId, String(idx));
        log.debug("Leaving AccessTokenStatus.undoEntry(). Removed.");
        return;
      }
    }
    if (typeof entries.delete === 'function') {
      entries.delete(String(idx));
    }
    log.debug("Leaving AccessTokenStatus.undoEntry().");
  }

  private storeFailure(why: string): Error {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessTokenStatus.storeFailure().");
    log.error(errorCodes.tag('STS-OAUTH-0816') + 'access_token_status: ' +
              'the claim store could not be asked for a block of indexes (' +
              (why || 'no reason given') + '), so the access token is not ' +
              'minted.');
    const e: any = new Error('no access-token status index could be ' +
                             'allocated: the claim store could not be asked');
    log.debug("Leaving AccessTokenStatus.storeFailure().");
    return errorCodes.mark(e, 'STS-OAUTH-0816');
  }

  private fenceLost(): Error {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessTokenStatus.fenceLost().");
    log.error(errorCodes.tag('STS-OAUTH-1009') + 'access_token_status: the ' +
              'block claim\'s fence was lost before the status row ' +
              'committed, so the access token is not minted on that index.');
    const e: any = new Error('no access-token status index could be ' +
                             'allocated: the block claim\'s fence was lost');
    log.debug("Leaving AccessTokenStatus.fenceLost().");
    return errorCodes.mark(e, 'STS-OAUTH-1009');
  }

  // The blocks this process holds, per realm, and the leases being taken.
  private leases = new Map<string, StatusLease>();
  private leasing = new Map<string, Promise<StatusLease>>();

  // Whether a lease may hand out an index to a token living until
  // `expiresAt`: still within its use window, and lasting past the token.
  // Hot path (every access token): no Entering/Leaving pair.
  private leaseServes(lease: StatusLease | null, expiresAt: number): boolean {
    const t = this.deps.now();
    return !!lease && !lease.dead && t < lease.useUntilMs &&
      expiresAt + CLAIM_SKEW_MS <= lease.untilMs;
  }

  // A free index of the lease, or null when it has none. Synchronous, so two
  // allocations in this process never pick the same one. Hot path (every
  // access token): no Entering/Leaving pair.
  private pickInLease(lease: StatusLease): number | null {
    const first = lease.block * BLOCK_SIZE;
    for (let i = 0; i < BLOCK_SIZE; i++) {
      const offset = (lease.cursor + i) % BLOCK_SIZE;
      const idx = first + offset;
      if (!lease.taken.has(idx) && this.freeLocally(idx)) {
        lease.cursor = (offset + 1) % BLOCK_SIZE;
        lease.taken.add(idx);
        return idx;
      }
    }
    return null;
  }

  /**
   * Leases a block of indexes for this realm, long enough for a token living
   * until `expiresAt` and for any token of the configured lifetimes, with one
   * claim. Concurrent callers in a realm share one lease being taken.
   *
   * @param realmId - the realm
   * @param expiresAt - the token's expiry, in epoch milliseconds
   * @returns a promise of the lease
   * @throws Error marked STS-OAUTH-0816 when the claim store cannot be asked,
   *   or STS-OAUTH-0817 when no block is free
   */
  private leaseBlock(realmId: string, expiresAt: number): Promise<StatusLease> {
    const { log } = this.deps;
    log.debug("Entering AccessTokenStatus.leaseBlock().");
    const pending = this.leasing.get(realmId);
    if (pending) {
      log.debug("Leaving AccessTokenStatus.leaseBlock(). Being leased.");
      return pending.then((lease) => {
        return this.leaseServes(lease, expiresAt) ? lease
          : this.leaseBlock(realmId, expiresAt);
      });
    }
    const leasing = this.leaseBlockNow(realmId, expiresAt);
    this.leasing.set(realmId, leasing);
    const done = () => {
      if (this.leasing.get(realmId) === leasing) {
        this.leasing.delete(realmId);
      }
    };
    leasing.then(done, done);
    log.debug("Leaving AccessTokenStatus.leaseBlock().");
    return leasing;
  }

  // Indexes of the block whose rows are already stored. Empty when the
  // dependency does not answer, which is a process with nothing shared.
  private async liveIndexes(realmId: string, block: number): Promise<number[]> {
    const { log } = this.deps;
    log.debug("Entering AccessTokenStatus.liveIndexes().");
    const ask = this.deps.liveInBlock;
    if (typeof ask !== 'function') {
      log.debug("Leaving AccessTokenStatus.liveIndexes(). None.");
      return [];
    }
    const found = await ask(realmId, block);
    const indexes = (found || []).map((idx) => Number(idx)).filter((idx) => {
      return Number.isInteger(idx);
    });
    log.debug("Leaving AccessTokenStatus.liveIndexes().");
    return indexes;
  }

  private async leaseBlockNow(realmId: string,
                              expiresAt: number): Promise<StatusLease> {
    const { log, clusterClaims, errorCodes, config, now } = this.deps;
    log.debug("Entering AccessTokenStatus.leaseBlockNow().");
    const t = now();
    // The longest a token handed out from it may live: this one, and the
    // configured lifetimes of both kinds, whichever is longest.
    const lifeMs = Math.max(expiresAt - t,
      Number(config.value('oauth2.accessTokenTtlS')) * 1000 || 0,
      Number(config.value('gnap.accessTokenLifetimeS')) * 1000 || 0);
    const ttlMs = BLOCK_USE_MS + lifeMs + CLAIM_SKEW_MS;
    const blocks = LIST_SIZE / BLOCK_SIZE;
    const holder = typeof this.deps.claimOrigin === 'function'
      ? String(this.deps.claimOrigin() || '') : '';
    for (let attempt = 0; attempt < BLOCK_ATTEMPTS; attempt++) {
      const block = stsCrypto.randomInt(0, blocks);
      const spec: { scope: string; value: string; ttlMs: number;
                    origin?: string; fence?: boolean } = {
        scope: BLOCK_SCOPE, value: String(block), ttlMs: ttlMs, fence: true
      };
      if (holder) {
        spec.origin = holder;
      }
      const claimed = await clusterClaims.claim(spec);
      if (!claimed.ok) {
        if (claimed.reason !== 'used') {
          log.debug("Leaving AccessTokenStatus.leaseBlockNow(). The store " +
                    "failed.");
          throw this.storeFailure(claimed.why || 'no reason given');
        }
        continue;
      }
      const lockName = claimed.fenced && claimed.lockName
        ? String(claimed.lockName) : '';
      const lease: StatusLease = {
        block: block, untilMs: t + ttlMs, useUntilMs: t + BLOCK_USE_MS,
        cursor: stsCrypto.randomInt(0, BLOCK_SIZE), taken: new Set<number>(),
        lockName: lockName, dead: false, proven: false
      };
      if (lockName) {
        try {
          const live = await this.liveIndexes(realmId, block);
          live.forEach((one) => {
            lease.taken.add(one);
          });
        } catch (e) {
          log.debug("Caught in AccessTokenStatus.leaseBlockNow(): " +
                    ((e && (e as Error).message) || e));
          // The block is leased and its live indexes could not be read.
          // Handing one out would reuse a row this process has not seen.
          // The claim stays until it expires, which wastes the block.
          log.debug("Leaving AccessTokenStatus.leaseBlockNow(). The live " +
                    "indexes could not be read.");
          throw this.storeFailure((e && (e as Error).message) || String(e));
        }
      }
      this.leases.set(realmId, lease);
      log.debug("Leaving AccessTokenStatus.leaseBlockNow(). block=" + block +
                ".");
      return lease;
    }
    log.debug("Leaving AccessTokenStatus.leaseBlockNow(). No block free.");
    throw this.full();
  }

  // THE SAME CLAIM, SYNCHRONOUSLY, where it can be: `claimInProcess()`
  // answers exactly what `claim()` would when this process holds no shared
  // claims table, and null when it does — and then this answers null too, so
  // the caller must go the asynchronous way rather than mint on an index no
  // other node was asked about.
  /**
   * Allocates an index synchronously when this process holds no shared claims
   * table; answers null when one is configured.
   *
   * @param opts - as for `allocate()`
   * @returns the reference, or null when the caller must `allocate()`
   * @throws Error marked STS-OAUTH-0816 or STS-OAUTH-0817, as `allocate()`
   */
  allocateInProcess(opts: { jti: string; kind: string; expiresAt: number;
                            base: string }): StatusReference | null {
    const { log, clusterClaims, errorCodes, now } = this.deps;
    log.debug("Entering AccessTokenStatus.allocateInProcess(). kind=" +
              opts.kind);
    const { expiresAt } = this.wanted(opts);
    for (let attempt = 0; attempt < ALLOCATION_ATTEMPTS; attempt++) {
      const idx = stsCrypto.randomInt(0, LIST_SIZE);
      if (!this.freeLocally(idx)) {
        continue;
      }
      const claimed = clusterClaims.claimInProcess({
        scope: 'oauth2.access-token-status-index', value: String(idx),
        ttlMs: Math.max(0, expiresAt - now()) + CLAIM_SKEW_MS });
      if (claimed === null) {
        log.debug("Leaving AccessTokenStatus.allocateInProcess(). A shared " +
                  "table: allocate() instead.");
        return null;
      }
      if (!claimed.ok) {
        if (claimed.reason !== 'used') {
          log.error(errorCodes.tag('STS-OAUTH-0816') + 'access_token_status: ' +
                    'the claim store could not be asked for an index (' +
                    (claimed.why || 'no reason given') + ').');
          log.debug("Leaving AccessTokenStatus.allocateInProcess(). The " +
                    "store failed.");
          const e: any = new Error('no access-token status index could be ' +
                                   'allocated: the claim store could not be ' +
                                   'asked');
          throw errorCodes.mark(e, 'STS-OAUTH-0816');
        }
        continue;
      }
      const ref = this.take(idx, opts, expiresAt);
      log.debug("Leaving AccessTokenStatus.allocateInProcess(). idx=" + idx +
                ".");
      return ref;
    }
    log.debug("Leaving AccessTokenStatus.allocateInProcess(). Full.");
    throw this.full();
  }

  // THE EFFECTIVE STATUS OF ONE INDEX: see the header. An unknown index is
  // INVALID — no live token holds it.
  /**
   * Returns an index's effective status, computed from the revocation
   * register (and, for a GNAP token, its record); an unknown or expired index
   * is INVALID.
   *
   * @param idx - the index
   * @returns VALID (0) or INVALID (1)
   */
  statusOf(idx: unknown): number {
    const { log, entries, isRevoked, gnapRecordRevoked, now } = this.deps;
    log.debug("Entering AccessTokenStatus.statusOf().");
    const row = entries.get(String(idx));
    if (!row) {
      entriesCount.miss();
      log.debug("Leaving AccessTokenStatus.statusOf(). No such entry.");
      return INVALID;
    }
    entriesCount.hit();
    if (row.expiresAt && row.expiresAt <= now()) {
      log.debug("Leaving AccessTokenStatus.statusOf(). Expired.");
      return INVALID;
    }
    if (isRevoked(row.jti)) {
      log.debug("Leaving AccessTokenStatus.statusOf(). Revoked.");
      return INVALID;
    }
    if (row.kind === 'gnap' && gnapRecordRevoked(row.jti)) {
      log.debug("Leaving AccessTokenStatus.statusOf(). Revoked on its GNAP " +
                "record.");
      return INVALID;
    }
    log.debug("Leaving AccessTokenStatus.statusOf(). Valid.");
    return VALID;
  }

  /**
   * Returns the status of the token with a jti, for the console and the
   * tests: its index and its effective value, or null when it has none.
   *
   * @param jti - the token's jti
   * @returns `{ idx, status }`, or null
   */
  statusOfJti(jti: string): { idx: number; status: number } | null {
    const { log, entries } = this.deps;
    log.debug("Entering AccessTokenStatus.statusOfJti().");
    let found: { idx: number; status: number } | null = null;
    // Through the index (#820 part 3); a store held whole walks it there.
    const keys = typeof entries.lookup === 'function'
      ? entries.lookup('j:' + String(jti)) : [];
    keys.forEach((idx: string) => {
      const row = entries.get(idx);
      if (!found && row && row.jti === String(jti)) {
        found = { idx: Number(idx), status: this.statusOf(idx) };
      }
    });
    if (!found && typeof entries.lookup !== 'function') {
      entries.forEach((row: any, idx: string) => {
        if (!found && row && row.jti === String(jti)) {
          found = { idx: Number(idx), status: this.statusOf(idx) };
        }
      });
    }
    log.debug("Leaving AccessTokenStatus.statusOfJti().");
    return found;
  }

  // The packed values of the ambient realm's list. Only INVALID bits of LIVE
  // rows are set: an expired row is an index nobody holds, and section 13.3's
  // default for an index nobody holds is VALID (0x00) — a resource server
  // rejects the expired token on its own `exp`.
  private listBytes(): { bytes: Buffer; validUntil: number | null } {
    const { log, entries, now } = this.deps;
    log.debug("Entering AccessTokenStatus.listBytes().");
    const values: number[] = [];
    const t = now();
    let validUntil: number | null = null;
    // Hot path: one call per INVALID bit while the 2 MiB buffer is built.
    // No Entering/Leaving pair.
    const noteExpiry = function (expiresAt: unknown): void {
      const exp = Number(expiresAt);
      if (exp > t && (validUntil === null || exp < validUntil)) {
        validUntil = exp;
      }
    };
    if (this.onDemand()) {
      // From the revoked bits (#820 part 3): every live entry whose token
      // is revoked has one, and an expired one is VALID here as it always
      // was below.
      this.deps.invalid.forEach((row: any, idx: string) => {
        if (row && (!row.expiresAt || row.expiresAt > t)) {
          values[Number(idx)] = INVALID;
          noteExpiry(row.expiresAt);
        }
      });
    } else {
      entries.forEach((row: any, idx: string) => {
        if (row && row.expiresAt && row.expiresAt <= t) {
          return;
        }
        if (this.statusOf(idx) !== VALID) {
          values[Number(idx)] = INVALID;
          noteExpiry(row && row.expiresAt);
        }
      });
    }
    const bytes = codec.packTsl(values, BITS, LIST_SIZE);
    log.debug("Leaving AccessTokenStatus.listBytes().");
    return { bytes: bytes, validUntil: validUntil };
  }

  /**
   * Counts the ambient realm's live entries and how many read INVALID.
   *
   * @returns `{ size, bits, live, invalid }`
   */
  counts(): { size: number; bits: number; live: number; invalid: number } {
    const { log, entries, now } = this.deps;
    log.debug("Entering AccessTokenStatus.counts().");
    let live = 0;
    let invalid = 0;
    const t = now();
    if (this.onDemand()) {
      // The digests count the live entries; the revoked bits, the INVALID
      // ones (#820 part 3).
      live = entries.size;
      this.deps.invalid.forEach((row: any) => {
        if (row && (!row.expiresAt || row.expiresAt > t)) {
          invalid += 1;
        }
      });
    } else {
      entries.forEach((row: any, idx: string) => {
        if (row && row.expiresAt && row.expiresAt <= t) {
          return;
        }
        live += 1;
        if (this.statusOf(idx) !== VALID) {
          invalid += 1;
        }
      });
    }
    log.debug("Leaving AccessTokenStatus.counts().");
    return { size: LIST_SIZE, bits: BITS, live: live, invalid: invalid };
  }

  // Whether the list is built from the revoked bits (#820 part 3): the
  // entries are on demand and there is a bits store to read.
  private onDemand(): boolean {
    const { entries, invalid } = this.deps;
    return !!invalid && typeof entries.onDemandLive === 'function' &&
      entries.onDemandLive();
  }

  // ---------------------------------------------------------------------------
  // THE REVOKED BITS (#820 part 3). `markRevoked()` is the marker
  // `admin_stats` calls on every revocation and un-revocation; `fillInvalid()`
  // writes every entry whose token is already revoked, once, while the
  // entries are still held whole (`beforeLive`). Static: the stores are
  // this module's, and the marker is installed when it loads.
  // ---------------------------------------------------------------------------
  /**
   * Writes or clears the bit of the entry a jti holds, in the ambient realm.
   *
   * @param jti - the token's jti
   * @param revoked - true when it was revoked, false when un-revoked
   * @param kind - the token's kind, where its record says
   */
  static markRevoked(jti: string, revoked: boolean, kind: string): void {
    helpers.log.debug("Entering AccessTokenStatus.markRevoked().");
    // Only an access token has an entry: a refresh token revoked at every
    // sign-out need not ask the index.
    if (kind === 'refresh_token' || kind === 'id_token') {
      helpers.log.debug("Leaving AccessTokenStatus.markRevoked(). " +
                        "Not an access token.");
      return;
    }
    let changed = false;
    entries.lookup('j:' + String(jti)).forEach(function (idx: string): void {
      const row = entries.get(idx);
      if (!row || row.jti !== String(jti)) {
        return;
      }
      if (revoked) {
        invalid.set(idx, { jti: String(jti), expiresAt: row.expiresAt });
      } else {
        invalid.delete(idx);
      }
      changed = true;
    });
    if (changed) {
      noteInvalidChange(realms.currentId());
    }
    helpers.log.debug("Leaving AccessTokenStatus.markRevoked().");
  }

  /**
   * Writes the bit of every held entry whose token is revoked, in the
   * ambient realm: run once, while the entries are held whole, before they
   * go on demand.
   */
  static fillInvalid(): void {
    helpers.log.debug("Entering AccessTokenStatus.fillInvalid().");
    const instance = new AccessTokenStatus(AccessTokenStatus.defaultDeps());
    const t = Date.now();
    let written = 0;
    entries.forEach(function (row: any, idx: string): void {
      if (row && (!row.expiresAt || row.expiresAt > t) &&
          instance.statusOf(idx) !== VALID && !invalid.has(idx)) {
        invalid.set(idx, { jti: String(row.jti), expiresAt: row.expiresAt });
        written += 1;
      }
    });
    if (written > 0) {
      noteInvalidChange(realms.currentId());
    }
    helpers.log.debug("Leaving AccessTokenStatus.fillInvalid(). " + written);
  }

  // THE ALGORITHM THE LIST IS SIGNED WITH (#2694): the setting, through
  // the access token's rule — a choice the realm may not sign with (RS256
  // under `keys.pqcOnly`, a post-quantum one while keys.postQuantumSigning
  // is off) is the realm's default instead, said once (STS-KEYS-0178). The
  // default, RS256, is therefore exactly what was signed before: RS256,
  // unless `keys.pqcOnly` had the realm sign post-quantum (#1368).
  private signingAlg(): string {
    const { log, config } = this.deps;
    log.debug("Entering AccessTokenStatus.signingAlg().");
    const alg = helpers.usableSigningAlg(String(
      config.value('oauth2.accessTokenStatusListSigningAlg') || 'RS256'));
    log.debug("Leaving AccessTokenStatus.signingAlg(). " + alg + ".");
    return alg;
  }

  // The key the list is signed with: see the header. The header names the
  // alg and the PUBLISHED kid of exactly this key, which is in /oauth2/jwks.
  private async signerAsync(): Promise<{ alg: string; key: any; kid: string;
                                         headerKid: string }> {
    const { log, STS, signingKeyForAsync, publishedKidFor } = this.deps;
    log.debug("Entering AccessTokenStatus.signerAsync().");
    const alg = this.signingAlg();
    const signer = await signingKeyForAsync(alg, 'access-token');
    // The realm's own RSA key keeps the call it always had, for RS256 only:
    // the same key signs every RS and PS algorithm, and a PS256 choice must
    // still say PS256.
    if (signer.kid === STS.kid && alg === 'RS256') {
      log.debug("Leaving AccessTokenStatus.signerAsync(). The realm key.");
      return { alg: 'RS256', key: STS.privateKey, kid: STS.kid,
               headerKid: publishedKidFor(STS.kid) };
    }
    log.debug("Leaving AccessTokenStatus.signerAsync(). A pinned, group or " +
              "post-quantum key.");
    return { alg: alg, key: signer.key, kid: signer.kid,
             headerKid: publishedKidFor(signer.kid) };
  }

  // The compressed list for the ambient realm, rebuilt when the bits
  // change or the earliest invalid bit has expired (#885).
  private packed(): PackedList {
    const { log, realms, now } = this.deps;
    log.debug("Entering AccessTokenStatus.packed().");
    const realmId = String(realms.currentId());
    const generation = bitsGeneration.get(realmId) || 0;
    const held = packedLists.get(realmId);
    const t = now();
    if (held && held.generation === generation &&
        (held.validUntil === null || t < held.validUntil)) {
      packedCount.hit();
      log.debug("Leaving AccessTokenStatus.packed(). Reused.");
      return held;
    }
    packedCount.miss();
    const built = this.listBytes();
    const row: PackedList = {
      generation: generation,
      validUntil: built.validUntil,
      compressed: codec.compress(built.bytes)
    };
    packedLists.set(realmId, row);
    log.debug("Leaving AccessTokenStatus.packed(). Rebuilt, " +
              row.compressed.length + " byte(s).");
    return row;
  }

  // One cached signed list, or a slot to sign into. The compressed bytes
  // are the identity of the list: a new buffer means the bits were rebuilt.
  private reuse(form: string, packed: PackedList): any {
    const { log, realms, now } = this.deps;
    log.debug("Entering AccessTokenStatus.reuse(). " + form);
    // THE ALGORITHM IS PART OF THE KEY (#2694): a list signed RS256 a moment
    // before the setting moved is the same bits and a different token, and
    // without this it would be served until its half-life.
    const key = realms.currentId() + '|' + form + '|' + this.signingAlg();
    const held = signedLists.get(key);
    if (held && held.compressed === packed.compressed &&
        now() - held.signedAt < held.ttlMs / 2) {
      signedCount.hit();
      log.debug("Leaving AccessTokenStatus.reuse(). Reused.");
      return held;
    }
    signedCount.miss();
    log.debug("Leaving AccessTokenStatus.reuse(). Sign again.");
    return { key: key, compressed: packed.compressed, token: null };
  }

  private remember(slot: any, token: any): void {
    const { log, now } = this.deps;
    log.debug("Entering AccessTokenStatus.remember().");
    if (!signedLists.has(slot.key)) {
      cacheRegistry.makeRoom(signedLists, MAX_SIGNED,
                             { counter: signedCount });
    }
    signedLists.set(slot.key, { compressed: slot.compressed, token: token,
                                signedAt: now(),
                                ttlMs: this.ttlSeconds() * 1000 });
    log.debug("Leaving AccessTokenStatus.remember().");
  }

  /**
   * Builds the Status List Token in JWT form (section 5.1).
   *
   * @param req - the request, for the list's URI
   * @returns the signed JWT
   */
  async listJwt(req: any): Promise<string> {
    const { log, stsCrypto, certificateHeaderFor, baseUrlOf, now } =
      this.deps;
    log.debug("Entering AccessTokenStatus.listJwt().");
    const packed = this.packed();
    const slot = this.reuse('jwt', packed);
    if (slot.token) {
      log.debug("Leaving AccessTokenStatus.listJwt(). Reused.");
      return slot.token;
    }
    const signer = await this.signerAsync();
    const iat = Math.floor(now() / 1000);
    const base = baseUrlOf(req);
    const payload = codec.statusListJwtPayload({
      sub: this.listUri(base), iat: iat, exp: iat + this.lifetimeSeconds(),
      ttl: this.ttlSeconds(), bits: BITS, bytes: EMPTY_BYTES,
      compressed: packed.compressed,
      aggregationUri: this.aggregationUri(base) });
    const token = await stsCrypto.signJwsAsync(payload, signer.key, {
      algorithm: signer.alg,
      header: Object.assign(certificateHeaderFor('access-token', signer.alg,
                                                 signer.kid),
                            { alg: signer.alg, typ: 'statuslist+jwt',
                              kid: signer.headerKid })
    });
    this.remember(slot, token);
    log.debug("Leaving AccessTokenStatus.listJwt().");
    return token;
  }

  /**
   * Builds the Status List Token in CWT form (section 5.2).
   *
   * @param req - the request, for the list's URI
   * @returns the CWT bytes
   */
  async listCwt(req: any): Promise<Buffer> {
    const { log, baseUrlOf, now } = this.deps;
    log.debug("Entering AccessTokenStatus.listCwt().");
    const packed = this.packed();
    const slot = this.reuse('cwt', packed);
    if (slot.token) {
      log.debug("Leaving AccessTokenStatus.listCwt(). Reused.");
      return slot.token;
    }
    const signer = await this.signerAsync();
    const iat = Math.floor(now() / 1000);
    const base = baseUrlOf(req);
    const token = await codec.statusListCwtAsync({
      sub: this.listUri(base), iat: iat, exp: iat + this.lifetimeSeconds(),
      ttl: this.ttlSeconds(), bits: BITS, bytes: EMPTY_BYTES,
      compressed: packed.compressed,
      aggregationUri: this.aggregationUri(base),
      key: signer.key, alg: signer.alg, kid: signer.headerKid });
    this.remember(slot, token);
    log.debug("Leaving AccessTokenStatus.listCwt().");
    return token;
  }

  // ---------------------------------------------------------------------------
  // BLOCK LEASES A STOPPED PROCESS LEFT BEHIND (#884). The decision is
  // `cluster_claims.selectAbandoned()`; this asks the store and logs the
  // failure. Never rejects: the leases stay until they expire, and a start
  // that called this still comes up.
  // ---------------------------------------------------------------------------
  /**
   * Releases block leases a stopped process left behind.
   *
   * @param opts - `{ bareOwn }` releases this process's own origin too,
   *   which a start does once and the periodic job never does
   * @returns how many leases were released; 0 when there is no shared table
   */
  reclaimAbandoned(opts?: { bareOwn?: boolean }): Promise<number> {
    const { log, errorCodes, clusterClaims } = this.deps;
    log.debug("Entering AccessTokenStatus.reclaimAbandoned().");
    if (!clusterClaims ||
        typeof clusterClaims.releaseAbandoned !== 'function') {
      log.debug("Leaving AccessTokenStatus.reclaimAbandoned(). No release.");
      return Promise.resolve(0);
    }
    return Promise.resolve().then(function () {
      return clusterClaims.releaseAbandoned(BLOCK_SCOPE, opts || {});
    }).then(function (n: number) {
      const count = Number(n) || 0;
      log.debug("Leaving AccessTokenStatus.reclaimAbandoned(). " + count +
                ".");
      return count;
    }, function (e: any) {
      log.debug("Caught in AccessTokenStatus.reclaimAbandoned(): " +
                ((e && e.message) || e));
      // Recorded, never sent. The blocks stay until they expire.
      log.warn(errorCodes.tag('STS-OAUTH-1008') + 'access-token status: ' +
               'releasing block leases held by a stopped process failed: ' +
               ((e && e.message) || e) + '. They stay until they expire.');
      log.debug("Leaving AccessTokenStatus.reclaimAbandoned(). Failed.");
      return 0;
    });
  }

  /**
   * Registers `oauth2.access-token-block-reap` once per process.
   *
   * Called from `service_state.start()`, before the scheduler starts, rather
   * than at this module's load: requiring the scheduler there would pull it
   * ahead of the console. Does nothing until a scheduler with `register()`
   * is reachable, so a call through a half-loaded one can be repeated.
   */
  static ensureReapJob(): void {
    helpers.log.debug("Entering AccessTokenStatus.ensureReapJob().");
    if (reapJobRegistered) {
      helpers.log.debug("Leaving AccessTokenStatus.ensureReapJob(). " +
                        "Registered.");
      return;
    }
    let scheduler: any = null;
    try {
      scheduler = require('../cluster/scheduler');
    } catch (e) {
      helpers.log.debug("Caught in AccessTokenStatus.ensureReapJob(): " +
                        ((e && e.message) || e));
      // Not built in this process yet. The next start retries, and the
      // latch stays unset so it can.
      scheduler = null;
    }
    if (!scheduler || typeof scheduler.register !== 'function') {
      helpers.log.debug("Leaving AccessTokenStatus.ensureReapJob(). No " +
                        "scheduler.");
      return;
    }
    if (typeof scheduler.job === 'function' && scheduler.job(REAP_JOB)) {
      reapJobRegistered = true;
      helpers.log.debug("Leaving AccessTokenStatus.ensureReapJob(). " +
                        "Already.");
      return;
    }
    try {
      scheduler.register({
        id: REAP_JOB,
        title: 'Access-token status block leases',
        describe: 'Releases access-token status-list blocks whose holder ' +
                  'has gone: a stable origin with no live origin claim, or ' +
                  'a node membership that has left or expired (#884).',
        owner: 'oauth-oidc/access_token_status.ts',
        kind: 'cluster',
        scope: 'service',
        everyMs: function (): number {
          return 60 * 1000;
        },
        manual: true,
        off: function (): string {
          let store: any = null;
          try {
            store = require('../persistence/persistence').clusterStore();
          } catch (e) {
            helpers.log.debug("Caught in " + REAP_JOB + " off(): " +
                              ((e && e.message) || e));
            // No store in this process. The job has nothing to ask.
            store = null;
          }
          return store && typeof store.claimsOfScope === 'function' ? ''
            : 'no shared claims table in this process';
        },
        run: function (): Promise<{ released: number }> {
          const mod = require('../oauth-oidc/access_token_status');
          return Promise.resolve(mod.reclaimAbandoned({ bareOwn: false }))
            .then(function (n: unknown) {
              return { released: Number(n) || 0 };
            });
        }
      });
      reapJobRegistered = true;
    } catch (e) {
      helpers.log.debug("Caught in AccessTokenStatus.ensureReapJob(): " +
                        ((e && e.message) || e));
      // Not latched: a later start can register it. The leases stay until
      // they expire, which is the failure the code names.
      helpers.log.warn(errorCodes.tag('STS-OAUTH-1008') + 'access-token ' +
                       'status: the block-lease reap job was not ' +
                       'registered: ' + ((e && e.message) || e) + '.');
    }
    helpers.log.debug("Leaving AccessTokenStatus.ensureReapJob().");
  }

  // ---------------------------------------------------------------------------
  // THE ROUTES.
  // ---------------------------------------------------------------------------
  private failed(res: any, e: any): void {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessTokenStatus.failed().");
    log.error(errorCodes.tag('STS-OAUTH-0818') + 'access_token_status: the ' +
              'access-token status list could not be served: ' +
              ((e && (e.stack || e.message)) || e));
    if (!res.headersSent) {
      errorCodes.mark(res, 'STS-OAUTH-0818');
      res.status(HttpStatus.INTERNAL_SERVER_ERROR).type('text/plain')
        .send('The access-token status ' +
                                              'list could not be built.\n');
    }
    log.debug("Leaving AccessTokenStatus.failed().");
  }

  // Section 8.4's `time` asks for a historical list, which is not kept: 501,
  // as the draft says a server that does not support it SHOULD answer.
  private historical(req: any, res: any): boolean {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessTokenStatus.historical().");
    if (req.query && req.query.time !== undefined) {
      errorCodes.mark(res, 'STS-OAUTH-0819');
      res.status(HttpStatus.NOT_IMPLEMENTED).type('text/plain')
        .send('This authorization server ' +
        'keeps no historical access-token status lists ' +
        '(draft-ietf-oauth-status-list section 8.4).\n');
      log.debug("Leaving AccessTokenStatus.historical(). Refused.");
      return true;
    }
    log.debug("Leaving AccessTokenStatus.historical().");
    return false;
  }

  /**
   * Registers the list and the aggregation.
   *
   * Called by `common/protocol_stack.ts`, just after the authorization
   * server's own routes.
   *
   * @param app - the shared express application
   */
  registerRoutes(app: RouteApp): void {
    const { log, baseUrlOf } = this.deps;
    const self = this;
    log.debug("Entering AccessTokenStatus.registerRoutes().");
    app.get(LIST_PATH, function (req, res) {
      log.debug('Entering GET ' + LIST_PATH + '.');
      if (self.historical(req, res)) {
        log.debug('Leaving GET ' + LIST_PATH + '. Historical.');
        return;
      }
      // Section 8.1: the JWT unless `Accept` names the CWT ahead of it.
      const accept = String(req.headers.accept || '');
      const cwt = accept.indexOf(CWT_TYPE) >= 0 &&
        (accept.indexOf(JWT_TYPE) < 0 ||
         accept.indexOf(CWT_TYPE) < accept.indexOf(JWT_TYPE));
      const work: Promise<any> = cwt ? self.listCwt(req) : self.listJwt(req);
      work.then(function (token: any) {
        res.status(HttpStatus.OK).set('Content-Type', cwt ? CWT_TYPE : JWT_TYPE)
          .set('Cache-Control', 'max-age=' + self.ttlSeconds())
          .set('Vary', 'Accept')
          .send(token);
        log.debug('Leaving GET ' + LIST_PATH + '.');
      }).catch(function (e: any) {
        log.debug("Caught in AccessTokenStatus.registerRoutes(): " +
                  ((e && e.message) || e));
        self.failed(res, e);
      });
    });
    app.get(AGGREGATION_PATH, function (req, res) {
      log.debug('Entering GET ' + AGGREGATION_PATH + '.');
      res.status(HttpStatus.OK).type('application/json')
        .set('Cache-Control', 'max-age=' + self.ttlSeconds())
        .send(JSON.stringify({
          status_lists: [self.listUri(baseUrlOf(req))] }));
      log.debug('Leaving GET ' + AGGREGATION_PATH + '.');
    });
    log.debug("Leaving AccessTokenStatus.registerRoutes().");
  }
}

const slot = new InstanceSlot<AccessTokenStatus>(
  'oauth-oidc/access_token_status',
  () => new AccessTokenStatus(AccessTokenStatus.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

// THE MARKER, installed when this module loads (#820 part 3; rule 3e):
// `admin_stats` cannot require this module, which requires it.
stats.setStatusMarker(function (jti: string, revoked: boolean,
                                kind: string): void {
  AccessTokenStatus.markRevoked(jti, revoked, kind);
});

/**
 * The access-token status list: one per realm, for OAuth RFC 9068 tokens and
 * GNAP's two JWT formats.
 *
 * @namespace
 */
export = {
  AccessTokenStatus: AccessTokenStatus,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: AccessTokenStatus): void =>
    slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  registerRoutes: slot.forward('registerRoutes'),
  LIST_SIZE: LIST_SIZE,
  BITS: BITS,
  LIST_PATH: LIST_PATH,
  AGGREGATION_PATH: AGGREGATION_PATH,
  VALID: VALID,
  INVALID: INVALID,
  JWT_TYPE: JWT_TYPE,
  CWT_TYPE: CWT_TYPE,
  realmBaseOf: slot.forward('realmBaseOf'),
  listUri: slot.forward('listUri'),
  aggregationUri: slot.forward('aggregationUri'),
  allocate: slot.forward('allocate'),
  allocateInProcess: slot.forward('allocateInProcess'),
  reclaimAbandoned: slot.forward('reclaimAbandoned'),
  ensureReapJob: (): void => AccessTokenStatus.ensureReapJob(),
  statusOf: slot.forward('statusOf'),
  statusOfJti: slot.forward('statusOfJti'),
  counts: slot.forward('counts'),
  listJwt: slot.forward('listJwt'),
  listCwt: slot.forward('listCwt')
};
