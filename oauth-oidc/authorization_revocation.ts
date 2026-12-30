// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authorization_revocation.ts
//
// ---------------------------------------------------------------------------
// AN AUTHORIZATION TAKEN AWAY REVOKES THE TOKENS THAT CARRY IT (ASVS 5.0.0
// 8.3.2, rcbj's approval, 2026-11-30; the decisions on #2372).
//
// Until this file a role, a role membership, a group membership or a
// delegated permission taken away left every access and refresh token issued
// before it carrying what was taken, until it expired (an hour by default,
// and a refresh token went on minting more); the one reaction was CAEP's
// token-claims-change, which on a default install reaches no receiver. ASVS
// 8.3.2 asks that a change to authorization take effect immediately, or that
// the application react to it.
//
// **WHAT TRIGGERS IT.** Two choke points hand this file who LOST what, so a
// door added later cannot forget:
//
//   * `ldap/ldap_server.js`'s `noteRoleChange()` and `noteMembershipChange()`
//     — every write of a role entry and of a group's members, whatever the
//     door (the console, `/admin-api`, SCIM, an `ldapmodify`): a role
//     deleted or renamed, a person, a group, an application or a conferring
//     client taken off a role, a permission taken off a role, and a person
//     leaving a group (`authorizationNarrowed()`);
//   * `common/applications.js`'s `announceScopeRemoval()` — every remove of
//     `oauthDelegatedPermission` from a client, of `oauthPermission` from its
//     resource, or of an `oauthAllowedScope` the scope policy now refuses
//     (`clientTokensNarrowed()`).
//
// A narrowing only: a role GIVEN leaves a token carrying less than its holder
// may have, never more. The CAEP signal those doors send is unchanged. Both
// doors ask `enabledIn()` FIRST, so a realm that does not revoke (development
// by default, or `off`) pays nothing for the narrowing.
//
// **ONLY THE TOKENS THAT CARRY WHAT WAS TAKEN (rcbj on #2372).** A change
// says what it took — role names, group names (common name and DN, as the
// groups claim may carry either), scope values — and a token is revoked only
// when what was recorded of it at issue carries one of them:
//
//   * a ROLE: the token's `roles` claim (recorded as `roles` on the token
//     register's row) names it, or its local part for an application role
//     `<role>@<application>`; or its scope holds a permission the role
//     authorized;
//   * a GROUP: the token's groups claim (`groups` on the row) names it, or
//     the roles claim names a role that named the group (or the scope holds
//     that role's permissions);
//   * a PERMISSION or a SCOPE: the token's scope holds it — for a delegated
//     permission, an access token audienced to the permission's base, or a
//     refresh token whose grant names it.
//
// **A RENAME TAKES THE OLD NAME AWAY**: a role or a group renamed leaves
// every token carrying the old name with a claim nothing grants any more,
// so those tokens are revoked as for a deletion; the next token carries the
// new name.
//
// **A REFRESH TOKEN CARRIES NO `roles` OR GROUPS CLAIM** — the refresh grant
// mints its access token's claims from the directory as it stands — so a
// role or group taken away revokes the ACCESS tokens that carry it and
// leaves the refresh token, whose next access token will not. A permission
// or a scope is on the refresh token's own scope (the grant), so for those
// the refresh token is revoked too. A token that records no claim the
// change could be matched against is LEFT, never revoked on a guess.
//
// **AND ONLY THE TOKENS WHOSE CLAIMS WERE READ BEFORE THE CHANGE, WITH A
// MARGIN (#2372's review).** Every unit is held to the change's instant
// (`at`, a pending row's `createdAt`) and compared with when the token's
// claims were RESOLVED — `claimsAt`, the token's `iat`, set before its
// claims were read and its signature made — never when it was recorded
// (after signing, which may run off the event loop). A token is revoked
// when it carries what was taken and `claimsAt < at + CHANGE_MARGIN_MS`.
//   * The instant is taken at the choke point, synchronously inside the
//     write; a token whose claims were read before the write has
//     `claimsAt` at or before the write began, so it is revoked whatever
//     the millisecond, and a token still being signed when the write lands
//     is too.
//   * THE MARGIN, 60 s, is for a process whose directory copy lags the
//     write: a request or surface worker answers a token request only once
//     its copy has caught up, or is refused after
//     `workers.readBarrierTimeoutMs` (30 s by default), so a token whose
//     claims came from a copy older than the change was built within 30 s
//     of it; the margin is twice that, which also covers the clocks of two
//     nodes (`at` is one node's, `claimsAt` another's). Its cost: a token
//     that carries the very thing taken because it was GIVEN BACK within
//     that minute may be revoked too; the client asks again. A token
//     carrying none of it is never revoked, however close in time.
//   * A record with no `claimsAt` (written before this) is read by its
//     `iat`, else `issuedAt`.
//
// **HOW THE TOKENS ARE FOUND, WITHOUT A SCAN.** The token register files
// every record by the person (`u:`, `s:`) and, since #2372, by the
// authorization a client's tokens carry: `cr:<client> <role>` and
// `cs:<client> <scope value>` (`admin_stats.js`'s `indexBy`). A person's
// tokens are `stats.revokeHeldBy()` over the person's own rows; a client's
// are `stats.revokeFiledUnder()` over its `cr:`/`cs:` rows for exactly what
// was taken, so a change reads the tokens that carry it and never every
// token the client was ever issued. A group's members come from the
// directory's group index; the clients holding a delegated permission from
// the application listing's `byDelegatedPermission` index.
//
// **THE FIRST SLICE AT ONCE, THE REST A DURABLE JOB (rcbj on #2372).** The
// first `SLICE` subjects of a change are revoked inside the write, before
// the console or the API answers it. A change naming more writes the rest
// down: a HEADER row in `oauth2.authorizationRevocations` (the change, its
// instant, how many CHUNKS, a cursor) and one row per chunk of `SLICE`
// subjects in `oauth2.authorizationRevocationChunks` — so a slice reads one
// chunk and writes the header's cursor, never the whole list. The cluster
// job `oauth2.authorization-revocation` (a realm job on
// `cluster/scheduler.ts`) drains them:
//
//   * the scheduler runs one run of the job per realm at a time;
//   * each slice is CLAIMED (`cluster/cluster_claims.js`, scope
//     `oauth2.authorization-revocation`, value `<row>|<cursor>`, and how
//     often it was tried where it was) before it is revoked, so a node whose
//     run claim lapsed while it worked meets `used` and stops; the claim
//     LAPSES after `SLICE_CLAIM_MS`, so a slice a dead node claimed and never
//     finished is done by the next run once it has;
//   * the cursor is moved by COMPARE AND SET: the header is read again after
//     the slice and written only when its cursor is still the one the slice
//     began at.
//
// Revoking twice is harmless (`stats.revoke()` answers false for a jti
// already revoked). The audit row of a change is written when its last
// slice is done.
//
// **A WRITE THE STORE REFUSES** is `STS-OAUTH-1025` on the change's audit row.
// Where the job meets it, the slice stays where it is with a wait and the
// next run after that does it again; the rest of that change waits behind
// it, and the realm's other changes go on. Where the act itself meets it
// there is no row to come back to, so nobody tries again: what the act did
// not revoke stands until it expires.
//
// **WHAT IT CANNOT REACH, SAID.**
//   * A JWT access token a third-party resource server validates by its
//     signature alone, without introspection or the access-token status
//     list, is accepted until its `exp`; the CAEP token-claims-change is
//     still sent for it.
//   * GNAP's macaroon, biscuit and zcap tokens are not signed through
//     `signJwt()` and are not on the token register, so nothing here finds
//     them: they keep their rights until they expire or their grant is
//     revoked (`gnap/CLAUDE.md`). GNAP's two JWT formats are on the register
//     and are matched like any token.
//   * A token minted in ANOTHER CELL (a session held away from its person's
//     home, #98) is on that cell's register, which this one does not read;
//     it expires as before.
//   * A token carrying more than 64 roles, groups or scope values: the
//     register keeps the first 64 of each (`claimNames()`), and a groups
//     claim over `groups.claimMaxBytes` is a distributed claim with no
//     `groups` member. The person's own revocation treats such a token as
//     carrying ANY role or ANY group (`rolesUnknown`, `groupsUnknown` on
//     the row) and revokes it; a client's `cr:`/`cs:` rows still name only
//     the first 64, so a client's change does not find one carrying the
//     thing taken past those.
//   * A token minted BEFORE #2372 recorded no `roles` or `groups` and was
//     filed under no `cr:`/`cs:` row (a record's index keys are computed
//     when it is written), so a role or group change keeps it and a
//     client's change does not find it; it expires as before.
//
// **WHAT THE INDEX COSTS.** Each token is filed under one `cr:` row per role
// and one `cs:` row per scope value it carries (at most 64 of each), so an
// on-demand register writes that many more `sts_minted_index` rows per
// token — a handful for an ordinary token. That is the price of a client's
// change reading only the tokens that carry what was taken.
//
// **THE ONE REVOCATION SET.** Every token is revoked through
// `stats.revoke()`, the set `/oauth2/revoke` writes and that introspection
// (`active: false`), the refresh grant, UserInfo
// (`dpop.presentedAccessToken()`)
// and the gates of `/admin-api`, `/account-api` and `/report-api` read, and
// that is replicated to every process (and global across cells). Its
// revocation observer turns each grant ended into CAEP's `session-revoked`.
//
// **A CHANGE THAT NAMES NOTHING A TOKEN CARRIES IS DECIDED AGAIN (#2321's
// policy half).** `token_redecision.ts` hands this file two more kinds of
// change, and the machinery above carries both:
//   * a REDECIDE unit (`redecide: true`) — a person's tokens (an attribute
//     a policy reads changed) or the tokens filed under the index keys
//     `index` names (`r:<role>`, `ad:<type>`: a role's eligibility policy
//     or an application's fine-grained policy changed). Its predicate is
//     the claims instant above AND `token_redecision.refusal()`: the token
//     decided again against the policy as it stands, memoised per slice.
//     A policy write hands every unit to the job (`deferAll`), so a policy
//     save answers at once;
//   * a SCAN row (`scanStarted()`) — a policy that governs the whole realm.
//     No chunks: the header keeps a CURSOR into the token register
//     (`after`), and each slice is one page of the register
//     (`admin_stats.tokensPage()`, 500 rows), claimed as `<row>|scan|<after>`
//     and moved by compare and set like a chunk's cursor. A page that
//     cannot be read is `STS-OAUTH-1029` and the row waits for the next run.
//     **A RUN WALKS AT MOST `SCAN_PAGES_PER_RUN` PAGES** (the merger's review
//     of #2387: a whole register in one run held the job's node for as long
//     as the register was long); the next run, 5 s later, continues from
//     the cursor the last page set. **AND THE SCAN ROWS OF A REALM ARE ONE
//     WALK** (`drainScans()`): every change writes a row of its own — so two
//     nodes writing at once cannot lose one — and before a walk's first page
//     the run FOLDS every scan row waiting into the walk (`covers`, the
//     latest change's instant as `coveredAt`) — and only the drainer that
//     holds the walk's FIRST PAGE CLAIM (`<row>|scan|`, `cluster_claims`,
//     the store's atomic claim) folds, so two drainers can never write
//     `covers` over each other (#2393); it then walks that page without
//     claiming it again. A change that arrives once the walk has begun waits
//     for the next walk, which the run after the walk ends starts. So ten
//     policy saves are one walk, or two when they straddle the first page,
//     and a row is deleted only by the walk that covered it.
//   Both audit one `oauth2.authorization-change-revoked` row per change,
//   `change` naming it (`policy-changed`, `attribute-changed`), and revoke
//   with `initiatingEntity: 'policy'`.
//
// **A CLIENT THAT BECOMES AN AGENT'S LOSES ITS TOKENS (#3028)**, whatever that
// setting says: `clientBound()`. What it holds was issued to an ordinary
// client and names no agent, so nothing that reads it could tell. The
// directory asks it before it stores the binding (`common/agents.ts`,
// `clientsBound()`), in the same turn, and an entry whose clients' tokens
// cannot be revoked is not stored. The tokens are the register's `c:<client>`
// rows. One this process has not heard of yet, minted elsewhere in the same
// moment, is refused where it is presented (`agent_renewal.ts`).
//
// **OFF IN DEVELOPMENT BY DEFAULT.** `oauth2.revokeOnAuthorizationChange`,
// per realm: `auto` is `mode.revokesTokensOnAuthorizationChange()` (product
// yes, development no), and `on` and `off` force it.
//
// **IT NEVER FAILS THE WRITE.** A failure is logged (`STS-OAUTH-1022`) and
// the write stands. A slice the drain cannot claim because the claim store
// cannot be asked is `STS-OAUTH-1023`: the row stays, and the next run asks
// again.
//
// **WHAT COULD NOT BE READ IS TRIED AGAIN.** The register is read strictly
// here: an index or a row that cannot be read is not "revoked none". A unit
// that failed is written down as a change of its own (`left`, `leave()`), so
// it never holds up the subjects after it, and the job does it again after
// `RETRY_BASE_MS`, then twice that each time up to `RETRY_MAX_MS`
// (`tries`, `notBefore`), held to the first change's instant. The change it
// came from is audited as an error, and what was left is audited when nothing
// of it is. A row that will never open leaves the register when its token
// expires, and the retry ends with it. An act that ends tokens by itself and
// could not read them all hands its rest here too (`revocationLeft()`), in
// every mode: a sign-out, a withdrawal of consent, a compromised device, a
// received signal, a withdrawn signing key.
//
// **A REVOCATION COVERS EVERY TOKEN IT NAMES (#3413).** What the act itself
// did not read is the job's. The job reads asynchronously, on from a cursor
// (`admin_stats.js`, `walkFiled()`), so every row is passed once. A slice
// stops after about `ROWS_PER_SLICE` records, for the realm's other changes:
// its chunk is written again with the units not done, each with where it had
// come to (`from`) and `walked` one more, under the same cursor, and the next
// run goes on there on whichever node. A unit that could not read everything
// starts from the beginning when it is tried again.
//
// **A NODE OF AN EARLIER RELEASE LEAVES THOSE ALONE.** It knows neither the
// wait nor the units that name an act, and would count a unit it cannot carry
// out as done. It asks the store for a row by the row's `id`; one that is
// `left` is kept under `LEFT` and its id, so that finds nothing, and it goes
// on. Its chunks name the key, so its sweep keeps them. A node of this release
// does them once it leads.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import config = require('../common/config');
import realms = require('../common/realms');
import serviceMode = require('../common/mode');
import audit = require('../common/audit');
import stats = require('../common/admin_stats');
import stsCrypto = require('../common/crypto');

type Json = any;

// The subjects of one step: inside the write, and per chunk of the drain.
import OauthOidcProperties = require('./properties');
const SLICE = OauthOidcProperties.SLICE;

// The token kinds an authorization rides on: the two OAuth halves of a
// grant and GNAP's JWT access token. An ID Token is not a credential any
// resource server here accepts.
const KINDS = ['access_token', 'refresh_token', 'gnap_access_token'];

// The job that drains what a change left, and the claim scope of a slice.
const DRAIN_JOB = 'oauth2.authorization-revocation';
const SLICE_SCOPE = 'oauth2.authorization-revocation';

// How long a claimed slice is held: longer than a slice takes, short enough
// that a node that died holding one costs the change two minutes.
const SLICE_CLAIM_MS = OauthOidcProperties.SLICE_CLAIM_MS;

// How often a realm's pending changes are looked at. The job is off in a
// realm with none, so this costs a map's size per realm per tick.
const DRAIN_EVERY_MS = OauthOidcProperties.DRAIN_EVERY_MS;

// How long failed units wait for their first retry, and the longest any
// waits for its next.
const RETRY_BASE_MS = OauthOidcProperties.RETRY_BASE_MS;
const RETRY_MAX_MS = OauthOidcProperties.RETRY_MAX_MS;

// What the key of a `left` change begins with (see the header).
const LEFT = '~';

// How far after a change a token's claims may have been read from a
// lagging copy of the directory and still be held to it (see the header):
// twice `workers.readBarrierTimeoutMs`' default.
const CHANGE_MARGIN_MS = OauthOidcProperties.CHANGE_MARGIN_MS;

// The most pages of the token register one run of the job walks for a
// realm-wide re-decision: 20 pages of 500, 10 000 records a run, 2 000 a
// second at the job's 5 s. A larger register is walked over several runs.
const SCAN_PAGES_PER_RUN = OauthOidcProperties.SCAN_PAGES_PER_RUN;

// About how many token records one slice reads before it leaves the rest to
// the next run.
const ROWS_PER_SLICE = OauthOidcProperties.ROWS_PER_SLICE;

// How old a chunk with no header must be before the job removes it: a
// header is written just after its chunks, so a younger one may be another
// process's change still being written down.
const ORPHAN_AGE_MS = SLICE_CLAIM_MS;

// The persisted stores of pending changes (per realm, at the declaration):
// one small header row per change, and its subjects a chunk per row. Keyed
// by a random id, never written again once deleted.
const pendingRows = realms.map({ persist: 'oauth2.authorizationRevocations',
                                 tombstone: true });
const pendingChunks = realms.map({
  persist: 'oauth2.authorizationRevocationChunks', tombstone: true });

// What a change took away. Plain JSON, because a pending chunk keeps it.
interface Carried {
  roles?: string[];
  groups?: string[];
  scopes?: string[];
  // Beside `scopes`: an access token audienced to any of these carries it.
  audiences?: string[];
  // For a delegated permission: the base an ACCESS token carrying it is
  // audienced to (a refresh token is matched on its scope alone).
  audience?: string;
}

interface Person {
  dn?: string;
  username: string;
}

// What a choke point hands `authorizationNarrowed()`.
interface Narrowed {
  change: string;
  target: string;
  why?: string;
  actor?: string;
  realm?: unknown;
  at?: number;
  carried: Carried;
  people?: Person[];
  applications?: string[];
  conferrers?: string[];
}

// What `applications.js` hands `clientTokensNarrowed()`.
interface ClientNarrowed {
  change: string;
  target: string;
  why?: string;
  actor?: string;
  at?: number;
  clients: string[];
  carried: Carried;
}

// One subject of a change: a person's tokens, or a client's — its own
// (`own`), the ones people were issued through it (`people`), or both — or
// the tokens filed under index keys (`index`). A `redecide` unit picks the
// tokens a policy now refuses rather than the ones carrying `carried`.
interface Unit {
  person?: string;
  client?: string;
  holder?: 'own' | 'people' | 'any';
  index?: string[];
  redecide?: boolean;
  carried: Carried;
  // A sign-out's: every token `authn` says ends with this session.
  signOut?: { session: string; access: boolean };
  // A compromised device's: the tokens bound to its keys (`devices.ts`).
  bound?: Json;
  // A received signal's: the surface's tokens it names (`ssf_receivers.ts`).
  signal?: Json;
  // A withdrawn signing key's: the withdrawal is done again, since the
  // sessions of what is read by then end too (`signing_rotation.ts`).
  signer?: { unit: string; kid: string; compromised: boolean;
             requestedBy: string };
  // A sign-out everywhere: every token the person held at that instant.
  everything?: boolean;
  // CAEP's initiating entity, where it is not the administrator's act.
  entity?: string;
  // Where the job had come to in this unit's tokens (`walkFiled()`).
  from?: Json;
}

// How far one unit was done: `next` is where the next run goes on.
interface Walked {
  revoked: number;
  rows: number;
  next: Json;
}

// What a chunk row holds: a slice's units, or the units that failed, to be
// tried again at `notBefore`.
interface Chunk {
  // The key of the change's header.
  id: string;
  createdAt: number;
  units: Unit[];
  tries?: number;
  notBefore?: number;
  // How many runs stopped inside it with more to read.
  walked?: number;
}

// What `token_redecision.ts` hands `redecisionStarted()`.
interface Redecided {
  change: string;
  target: string;
  why?: string;
  actor?: string;
  realm?: unknown;
  at?: number;
  deferAll?: boolean;
  units: Unit[];
}

// A change written down for the drain: the header.
interface PendingRow {
  id: string;
  change: string;
  target: string;
  why: string;
  actor: string;
  createdAt: number;
  subjects: number;
  chunks: number;
  cursor: number;
  revoked: number;
  failed: string;
  // What an act could not finish; kept under `LEFT` and the id.
  left?: boolean;
  // A realm-wide re-decision: the cursor into the token register, and how
  // many records the pages have tested.
  scan?: boolean;
  after?: string;
  tested?: number;
  // The scan rows this walk covers (itself among them), folded in before
  // its first page, and the latest of their instants.
  covers?: string[];
  coveredAt?: number;
}

interface PendingStore {
  realmMap(realmId: string): Map<string, Json>;
}

interface ClaimLike {
  claim(opts: Json): Promise<Json>;
}

interface AuthorizationRevocationDeps {
  log: {
    debug(message: string): void;
    info(message: string): void;
    error(message: string): void;
  };
  errorCodes: { tag(code: string): string };
  config: { value(key: string): unknown };
  mode: { revokesTokensOnAuthorizationChange(): boolean };
  realms: {
    DEFAULT_ID: string;
    current(): unknown;
    currentId(): string;
    run(realm: unknown, fn: () => unknown): unknown;
  };
  audit: { audit(event: Json): unknown };
  stats: {
    revokeHeldBy(name: string, kinds: string[], via: string, how: Json,
                 predicate?: (record: Json) => boolean): number;
    revokeFiledUnder(keys: string[], predicate: (record: Json) => boolean,
                     via: string, how: Json, every?: boolean): number;
    revokeHeldByAsync(name: string, kinds: string[], via: string, how: Json,
                      predicate: (record: Json) => boolean,
                      walk: Json): Promise<Walked>;
    revokeFiledUnderAsync(keys: string[],
                          predicate: (record: Json) => boolean, via: string,
                          how: Json, walk: Json): Promise<Walked>;
    REVOCABLE_KINDS: string[];
    countFiledUnder(keys: string[], predicate: (record: Json) => boolean,
                    limit: number): Promise<Json>;
    carriedKey(kind: string, client: string, value: string): string;
    applicationOfToken(record: Json): string;
    revoke(jti: string, via: string, how: Json, exp?: number): boolean;
    restore(jti: string): boolean;
    tokensPage(after: string): { rows: Array<{ key: string; value: Json }>;
                                 next: string };
    tokenLive(record: Json): boolean;
  };
  // The re-decision of one token record (`token_redecision.ts`), or null
  // in a process without it.
  redecider(): { refusal(record: Json, memo?: Map<string, string>):
                 string } | null;
  // The application register, which records that a client's tokens ended.
  applications(): { endClientTokens(clientId: string): void };
  // The sessions, for a sign-out's tokens.
  authn(): { endsWithSession(record: Json, session: string,
                             access: boolean): boolean };
  // What the other acts pick their tokens by.
  isBoundTo(record: Json, keys: Json): boolean;
  signalTokens(signal: Json): { keys: string[]; unread: unknown;
                                test: (record: Json) => boolean };
  withdrawSignerRest(realm: string, signer: Json, walk: Json):
    Promise<Walked>;
  // The pending stores, the slice claims, the scheduler, a row id, the
  // clock.
  rows: PendingStore;
  chunks: PendingStore;
  claims(): ClaimLike;
  scheduler(): Json;
  newId(): string;
  now(): number;
  // How many subjects one step revokes; `SLICE` but for a test.
  slice: number;
  // And about how many token records; `ROWS_PER_SLICE` but for a test.
  rowsPerSlice: number;
}

// Trimmed, unique without regard to case, as first spelt. Called once per
// change, so no Entering/Leaving pair is owed beyond the caller's.
function spelt(list: unknown): string[] {
  const seen: string[] = [];
  const out: string[] = [];
  (Array.isArray(list) ? list : []).forEach(function (one: unknown) {
    const v = String(one == null ? '' : one).trim();
    if (v && seen.indexOf(v.toLowerCase()) < 0) {
      seen.push(v.toLowerCase());
      out.push(v);
    }
  });
  return out;
}

// Lower-cased, unique, non-empty. Called for every record a change tests
// (a hot path), so no Entering/Leaving pair, which would drown the log.
function lowered(list: unknown): string[] {
  const out: string[] = [];
  (Array.isArray(list) ? list : []).forEach(function (one: unknown) {
    const v = String(one == null ? '' : one).trim().toLowerCase();
    if (v && out.indexOf(v) < 0) {
      out.push(v);
    }
  });
  return out;
}

/**
 * Revokes the outstanding tokens that carry an authorization when it is
 * taken away (ASVS 5.0.0 8.3.2).
 */
class AuthorizationRevocation {
  private readonly deps: AuthorizationRevocationDeps;

  constructor(deps: AuthorizationRevocationDeps) {
    deps.log.debug("Entering AuthorizationRevocation.constructor().");
    this.deps = deps;
    deps.log.debug("Leaving AuthorizationRevocation.constructor().");
  }

  /**
   * Whether the ambient realm revokes on an authorization taken away:
   * `oauth2.revokeOnAuthorizationChange`, `auto` resolved by the mode.
   *
   * @returns true when it does
   */
  enabled(): boolean {
    const { log, config: settings, mode } = this.deps;
    log.debug("Entering AuthorizationRevocation.enabled().");
    const value = String(settings.value('oauth2.revokeOnAuthorizationChange')
                         || 'auto');
    const on = value === 'on' ||
      (value === 'auto' && !!mode.revokesTokensOnAuthorizationChange());
    log.debug("Leaving AuthorizationRevocation.enabled(). " + on);
    return on;
  }

  /**
   * Whether a realm revokes: what a choke point asks before it works out
   * who lost what, so a realm that does not pays nothing.
   *
   * @param realm - the realm, its id or its record
   * @returns true when it does
   */
  enabledIn(realm: unknown): boolean {
    const { log, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.enabledIn().");
    const self = this;
    const on = !!realmTable.run(realm || realmTable.currentId(), function () {
      return self.enabled();
    });
    log.debug("Leaving AuthorizationRevocation.enabledIn(). " + on);
    return on;
  }

  // What a change carried, reduced to what a token could record: groups
  // only where tokens carry a groups claim, everything lower-cased.
  private carriedOf(carried: Carried | undefined): Carried {
    const { log, config: settings } = this.deps;
    log.debug("Entering AuthorizationRevocation.carriedOf().");
    const c = carried || {};
    const out: Carried = {
      // As spelt (the index lookup also asks the old spelling, `keysOf()`),
      // unique without case; compared without case in `carries()`.
      roles: spelt(c.roles),
      groups: settings.value('groups.claim') === false ? []
        : lowered(c.groups),
      scopes: (Array.isArray(c.scopes) ? c.scopes : [])
        .map(function (one) {
          return String(one).trim();
        }).filter(Boolean)
    };
    if (c.audience) {
      out.audience = String(c.audience);
    }
    log.debug("Leaving AuthorizationRevocation.carriedOf().");
    return out;
  }

  // Whether a change carried anything a token could record.
  private carriesAnything(carried: Carried): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.carriesAnything().");
    const any = !!((carried.roles && carried.roles.length) ||
                   (carried.groups && carried.groups.length) ||
                   (carried.scopes && carried.scopes.length));
    log.debug("Leaving AuthorizationRevocation.carriesAnything(). " + any);
    return any;
  }

  /**
   * A role, a role membership or a group membership taken away: the persons,
   * the applications (their own tokens) and the conferring clients (the
   * tokens of whoever signed in through them) that lost what `carried`
   * names.
   *
   * @param notice - who lost what, from `ldap/ldap_server.js`
   * @returns how many tokens were revoked inside the write
   */
  authorizationNarrowed(notice: Narrowed): number {
    const { log, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.authorizationNarrowed(). " +
              notice.change + ' ' + notice.target);
    const self = this;
    const realm = notice.realm || realmTable.currentId();
    const counted = realmTable.run(realm, function () {
      if (!self.enabled()) {
        return -1;
      }
      const carried = self.carriedOf(notice.carried);
      if (!self.carriesAnything(carried)) {
        return -2;
      }
      const units: Unit[] = [];
      (notice.people || []).forEach(function (one) {
        if (one && one.username) {
          units.push({ person: String(one.username), carried: carried });
        }
      });
      (notice.applications || []).forEach(function (identifier) {
        units.push({ client: String(identifier), holder: 'own',
                     carried: carried });
      });
      (notice.conferrers || []).forEach(function (clientId) {
        units.push({ client: String(clientId), holder: 'people',
                     carried: carried });
      });
      return self.start(notice.change, notice.target, notice.actor || '',
                        notice.why || '', notice.at || self.deps.now(),
                        units);
    }) as number;
    log.debug("Leaving AuthorizationRevocation.authorizationNarrowed(). " +
              (counted === -1 ? 'Off in this realm.'
               : (counted === -2 ? 'Nothing a token records was taken.'
                  : counted + ' token(s) now.')));
    return Math.max(0, counted);
  }

  /**
   * A permission or a scope taken from clients: the tokens of each client
   * that carry it.
   *
   * @param notice - the clients and what they lost, from
   *   `common/applications.js`
   * @returns how many tokens were revoked inside the write
   */
  clientTokensNarrowed(notice: ClientNarrowed): number {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.clientTokensNarrowed(). " +
              notice.change + ' ' + notice.target);
    if (!this.enabled()) {
      log.debug("Leaving AuthorizationRevocation.clientTokensNarrowed(). " +
                "Off in this realm.");
      return 0;
    }
    const carried = this.carriedOf(notice.carried);
    const units: Unit[] = (notice.clients || []).map(function (clientId) {
      return { client: String(clientId), holder: 'any' as const,
               carried: carried };
    });
    const count = this.start(notice.change, notice.target,
                             notice.actor || '', notice.why || '',
                             notice.at || this.deps.now(), units);
    log.debug("Leaving AuthorizationRevocation.clientTokensNarrowed(). " +
              count + " token(s) now.");
    return count;
  }

  /**
   * Which tokens a client's binding to an agent takes: where the register
   * files them and what picks them. `clientBound()` revokes these and
   * `clientHolds()` counts them, so what an administrator is told beforehand
   * is about the same tokens.
   *
   * @param clients - the client's names
   * @returns the index keys and the predicate
   */
  static heldBy(clients: string[]):
      { keys: string[]; picks: (record: Json) => boolean } {
    helpers.log.debug("Entering AuthorizationRevocation.heldBy().");
    helpers.log.debug("Leaving AuthorizationRevocation.heldBy().");
    return {
      keys: clients.map((name) => 'c:' + name),
      picks: (record: Json): boolean =>
        KINDS.indexOf(String(record.kind)) >= 0 &&
        clients.indexOf(String(record.client_id || '')) >= 0
    };
  }

  /**
   * How many tokens `clientBound()` would revoke now, and for how many
   * people. It revokes nothing, and rejects where the register cannot be
   * asked.
   *
   * @param clients - the client's names
   * @returns a promise of `{ tokens, people, more }`
   */
  clientHolds(clients: string[]): Promise<Json> {
    const { log, stats: register } = this.deps;
    log.debug("Entering AuthorizationRevocation.clientHolds().");
    const held = AuthorizationRevocation.heldBy(clients);
    log.debug("Leaving AuthorizationRevocation.clientHolds().");
    return register.countFiledUnder(held.keys, held.picks,
                                    OauthOidcProperties.HELD_ROWS_MAX);
  }

  /**
   * OAuth clients that are about to become an agent's (#3028): every live
   * access and refresh token they hold is revoked. All or none: where one
   * cannot be, those already revoked are taken back, and the caller refuses
   * the binding.
   *
   * @param clients - every name the clients' tokens are filed under
   * @param agentId - the agent
   * @returns true when none of them has a live token left
   */
  clientBound(clients: string[], agentId: string): boolean {
    const { log, errorCodes: codes, stats: register } = this.deps;
    log.debug("Entering AuthorizationRevocation.clientBound(). " +
              clients.length);
    const why = 'the client became an agent\'s';
    const taken: string[] = [];
    let failed = '';
    let count = 0;
    try {
      const held = AuthorizationRevocation.heldBy(clients);
      count = register.revokeFiledUnder(
        held.keys, function (record: Json) {
          const picked = held.picks(record);
          if (picked) {
            taken.push(String(record.jti));
          }
          return picked;
        }, why, { initiatingEntity: 'admin' }, true);
    } catch (e: any) {
      failed = String((e && e.message) || e);
      log.debug("Caught in AuthorizationRevocation.clientBound(): " + failed);
      log.error(codes.tag('STS-AGENT-0694') + 'oauth2: a client was not ' +
                'made the agent\'s, because its tokens could not be ' +
                'revoked: ' + failed);
      taken.forEach(function (jti) {
        try {
          register.restore(jti);
        } catch (e2: any) {
          log.debug("Caught in AuthorizationRevocation.clientBound(): " +
                    ((e2 && e2.message) || e2));
        }
      });
    }
    this.record('client-bound-to-agent', 'urn:uuid:' + agentId, '', why,
                clients.length, count, failed ? 'STS-AGENT-0694' : '');
    log.debug("Leaving AuthorizationRevocation.clientBound(). " + count);
    return !failed;
  }

  /**
   * A client's Client ID Metadata Document no longer vouches for what it
   * holds (#3516): it names another client, or its key was replaced. Every
   * live access and refresh token of the client is revoked, whatever
   * `oauth2.authorizationChangeRevocation` says, because it is the CLIENT
   * that changed and not what it was granted. The end is recorded first
   * (`applications.endClientTokens()`), so a token the walk does not reach,
   * and a code or request made before, is refused where it is used.
   *
   * @param clientId - the client
   * @param why - what changed, for the audit row
   * @returns true when none of its tokens is left live
   */
  clientDocumentChanged(clientId: string, why: string): boolean {
    const { log, errorCodes: codes, stats: register,
            applications } = this.deps;
    log.debug("Entering AuthorizationRevocation.clientDocumentChanged().");
    applications().endClientTokens(clientId);
    let failed = '';
    let count = 0;
    try {
      const held = AuthorizationRevocation.heldBy([clientId]);
      count = register.revokeFiledUnder(held.keys, held.picks, why,
                                        { initiatingEntity: 'system' }, true);
    } catch (e: any) {
      failed = String((e && e.message) || e);
      count = Number(e && e.revoked) || 0;
      log.debug("Caught in AuthorizationRevocation.clientDocumentChanged()" +
                ": " + failed);
      log.error(codes.tag('STS-OAUTH-1117') + 'oauth2: not every token of ' +
                'client "' + clientId + '" could be revoked after ' + why +
                ': ' + failed);
    }
    this.record('client-document-changed', clientId, '', why, 1, count,
                failed ? 'STS-OAUTH-1117' : '');
    log.debug("Leaving AuthorizationRevocation.clientDocumentChanged(). " +
              count);
    return !failed;
  }

  /**
   * A change that names nothing a token carries — a policy, or an attribute
   * a policy reads — handed over by `token_redecision.ts`: its units
   * (`redecide`) pick the tokens the policy now refuses. A policy write
   * passes `deferAll`, and every unit is the job's.
   *
   * @param notice - the change and its units
   * @returns how many tokens were revoked inside the write, or -1 when the
   *   realm does not revoke
   */
  redecisionStarted(notice: Redecided): number {
    const { log, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.redecisionStarted(). " +
              notice.change + ' ' + notice.target);
    const self = this;
    const realm = notice.realm || realmTable.currentId();
    const counted = realmTable.run(realm, function (): number {
      if (!self.enabled()) {
        return -1;
      }
      const units = (notice.units || []).map(function (unit: Unit): Unit {
        return Object.assign({}, unit, { redecide: true,
                                         carried: unit.carried || {} });
      });
      return self.start(notice.change, notice.target, notice.actor || '',
                        notice.why || '', notice.at || self.deps.now(),
                        units, notice.deferAll === true);
    }) as number;
    log.debug("Leaving AuthorizationRevocation.redecisionStarted(). " +
              counted);
    return counted;
  }

  /**
   * A policy that governs the whole realm changed: a SCAN row is written
   * for the job, which decides the realm's token register again a page at a
   * time from a cursor it keeps. Nothing is decided in the write.
   *
   * @param notice - the change (its `units` are not read)
   * @returns true when the row was written
   */
  scanStarted(notice: Omit<Redecided, 'units'>): boolean {
    const { log, errorCodes: codes, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.scanStarted(). " +
              notice.target);
    const self = this;
    const realm = notice.realm || realmTable.currentId();
    const written = realmTable.run(realm, function (): boolean {
      if (!self.enabled()) {
        return false;
      }
      const at = notice.at || self.deps.now();
      const id = self.deps.newId();
      const row: PendingRow = {
        id: id, change: notice.change, target: notice.target,
        why: notice.why || '', actor: notice.actor || '', createdAt: at,
        subjects: 0, chunks: 0, cursor: 0, revoked: 0, failed: '',
        scan: true, after: '', tested: 0
      };
      try {
        self.deps.rows.realmMap(self.partition(realmTable.currentId()))
          .set(id, row);
      } catch (e: any) {
        log.debug("Caught in AuthorizationRevocation.scanStarted(): " +
                  ((e && e.message) || e));
        log.error(codes.tag('STS-OAUTH-1025') + 'oauth2: the realm\'s ' +
                  'tokens could not be written down to be decided again ' +
                  'after ' + (notice.why || notice.change) + ', and keep ' +
                  'their authorization until they expire or are refreshed: ' +
                  ((e && e.message) || e));
        self.record(notice.change, notice.target, notice.actor || '',
                    notice.why || '', 0, 0, 'STS-OAUTH-1025', 0);
        return false;
      }
      return true;
    }) as boolean;
    log.debug("Leaving AuthorizationRevocation.scanStarted(). " + written);
    return written;
  }

  // One page of the register decided again: each live, revocable record
  // whose claims were read before the change and that the policy now
  // refuses is revoked. Per record a failure is logged and the page goes
  // on.
  private revokePage(rows: Array<{ key: string; value: Json }>,
                     before: number, why: string):
      { revoked: number; tested: number; failed: string } {
    const { log, errorCodes: codes, stats: register } = this.deps;
    log.debug("Entering AuthorizationRevocation.revokePage(). " +
              rows.length);
    const predicate = this.predicateOf({ redecide: true, carried: {} },
                                       before);
    const via = 'a policy that now refuses it (' + why + ')';
    const how = { initiatingEntity: 'policy' };
    let revoked = 0;
    let tested = 0;
    let failed = '';
    rows.forEach(function (row) {
      const record = row && row.value;
      if (!record || !record.revocable || record.revoked) {
        return;
      }
      tested++;
      try {
        if (register.tokenLive(record) && predicate(record) &&
            register.revoke(String(record.jti), via, how, record.exp)) {
          revoked++;
        }
      } catch (e: any) {
        log.debug("Caught in AuthorizationRevocation.revokePage(): " +
                  ((e && e.message) || e));
        failed = String((e && e.message) || e);
        log.error(codes.tag('STS-OAUTH-1028') + 'oauth2: the token ' +
                  String(record.jti || '') + ' could not be decided again ' +
                  'after ' + why + '; it stands: ' + failed);
      }
    });
    log.debug("Leaving AuthorizationRevocation.revokePage(). " + revoked +
              " of " + tested);
    return { revoked: revoked, tested: tested, failed: failed };
  }

  // THE REALM'S SCAN ROWS AS ONE WALK. The walker is the scan row already
  // walking (a cursor, or `covers` written), else the oldest; before its
  // first page every scan row waiting is folded into it. Then at most
  // SCAN_PAGES_PER_RUN pages. Answers false when the run is no longer the
  // owner's.
  private async drainScans(realm: string, ctx: Json,
                           out: Json): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.drainScans(). " + realm);
    const store = this.deps.rows.realmMap(realm);
    const scans: PendingRow[] = Array.from(store.values())
      .filter(function (row: Json) {
        return !!row && row.scan === true;
      }).sort(function (a: Json, b: Json) {
        return Number(a.createdAt) - Number(b.createdAt) ||
          String(a.id).localeCompare(String(b.id));
      });
    if (!scans.length) {
      log.debug("Leaving AuthorizationRevocation.drainScans(). None.");
      return true;
    }
    const walking = scans.filter(function (row) {
      return String(row.after || '') !== '' || Array.isArray(row.covers);
    })[0];
    const walker = walking || scans[0];
    let preclaimed = false;
    if (String(walker.after || '') === '') {
      // THE FOLD IS THE FIRST PAGE CLAIM'S HOLDER'S ALONE (#2393): the
      // claim is the store's compare and set, so a second drainer meeting
      // it is told `used` and leaves the walk to the first.
      const claimed = await this.deps.claims().claim({
        scope: SLICE_SCOPE, value: walker.id + '|scan|',
        ttlMs: SLICE_CLAIM_MS, realm: realm });
      if (!claimed || !claimed.ok) {
        if (claimed && claimed.reason === 'used') {
          out.waiting++;
        } else {
          out.failed++;
          log.error(this.deps.errorCodes.tag('STS-OAUTH-1023') + 'oauth2: ' +
                    'the first page of a realm-wide re-decision could not ' +
                    'be claimed; it stays for the next run: ' +
                    String((claimed && claimed.why) || 'no answer'));
        }
        log.debug("Leaving AuthorizationRevocation.drainScans(). The " +
                  "first page is not this drainer's.");
        return true;
      }
      preclaimed = true;
      const covers = scans.map(function (row) {
        return String(row.id);
      });
      const at = scans.reduce(function (most, row) {
        return Math.max(most, Number(row.createdAt) || 0);
      }, 0);
      // COMPARE AND SET on the walker's cursor: fold only while no page of
      // it has been walked, so a change folded in is one the walk decides
      // from its first record.
      const now: PendingRow | undefined = store.get(walker.id);
      if (!now || String(now.after || '') !== '') {
        log.debug("Leaving AuthorizationRevocation.drainScans(). The " +
                  "walker moved under the fold.");
        return true;
      }
      if (JSON.stringify(now.covers || []) !== JSON.stringify(covers) ||
          Number(now.coveredAt) !== at) {
        store.set(walker.id, Object.assign({}, now, {
          covers: covers, coveredAt: at }));
      }
    }
    const going = await this.drainScan(realm, String(walker.id), ctx, out,
                                       preclaimed);
    log.debug("Leaving AuthorizationRevocation.drainScans(). " + going);
    return going;
  }

  // One walk drained a page at a time, at most SCAN_PAGES_PER_RUN pages:
  // each page claimed by the cursor it starts at, the cursor moved by
  // compare and set. At the end the walker and every row it covers are
  // deleted, each change audited. Answers false when the run is no longer
  // the owner's.
  private async drainScan(realm: string, id: string, ctx: Json,
                          out: Json, preclaimed?: boolean):
      Promise<boolean> {
    const { log, errorCodes: codes, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.drainScan(). " + id);
    const self = this;
    const store = this.deps.rows.realmMap(realm);
    let pages = 0;
    for (;;) {
      if (ctx && typeof ctx.stillOwner === 'function' && !ctx.stillOwner()) {
        log.debug("Leaving AuthorizationRevocation.drainScan(). No longer " +
                  "the run's owner.");
        return false;
      }
      if (pages >= SCAN_PAGES_PER_RUN) {
        out.waiting++;
        log.debug("AuthorizationRevocation.drainScan(): " + pages +
                  " pages walked; the next run continues.");
        break;
      }
      const row: PendingRow | undefined = store.get(id);
      if (!row) {
        break;
      }
      const after = String(row.after || '');
      // The first page is claimed already when this drainer folded.
      const claimed = preclaimed && after === '' && pages === 0
        ? { ok: true }
        : await this.deps.claims().claim({
          scope: SLICE_SCOPE, value: id + '|scan|' + after,
          ttlMs: SLICE_CLAIM_MS, realm: realm });
      if (!claimed || !claimed.ok) {
        if (claimed && claimed.reason === 'used') {
          out.waiting++;
          break;
        }
        out.failed++;
        log.error(codes.tag('STS-OAUTH-1023') + 'oauth2: a page of the ' +
                  'tokens to decide again after ' + (row.why || row.change) +
                  ' could not be claimed; it stays for the next run: ' +
                  String((claimed && claimed.why) || 'no answer'));
        break;
      }
      pages++;
      const covers = Array.isArray(row.covers) && row.covers.length
        ? row.covers : [id];
      const why = covers.length > 1
        ? covers.length + ' realm policy changes' : (row.why || row.change);
      let unread = '';
      let next = '';
      const page = realmTable.run(realm, function (): Json {
        let read: Json = null;
        try {
          read = self.deps.stats.tokensPage(after);
        } catch (e: any) {
          log.debug("Caught in AuthorizationRevocation.drainScan(): " +
                    ((e && e.message) || e));
          unread = String((e && e.message) || e);
          return null;
        }
        next = String(read.next || '');
        return self.revokePage(read.rows || [],
                               Number(row.coveredAt || row.createdAt), why);
      }) as { revoked: number; tested: number; failed: string } | null;
      if (!page) {
        out.failed++;
        log.error(codes.tag('STS-OAUTH-1029') + 'oauth2: a page of the ' +
                  'token register could not be read to decide it again ' +
                  'after ' + why + '; the change waits for the next run: ' +
                  unread);
        break;
      }
      out.slices++;
      out.revoked += page.revoked;
      // COMPARE AND SET, on the register's cursor.
      const now: PendingRow | undefined = store.get(id);
      if (!now || String(now.after || '') !== after) {
        log.debug("AuthorizationRevocation.drainScan(): the cursor of " + id +
                  " moved under this page; leaving it to its mover.");
        break;
      }
      const revoked = Number(now.revoked || 0) + page.revoked;
      const tested = Number(now.tested || 0) + page.tested;
      const failed = page.failed || now.failed || '';
      if (!next) {
        const done = Array.isArray(now.covers) && now.covers.length
          ? now.covers : [id];
        const audited: PendingRow[] = [];
        done.forEach(function (one: string) {
          const held: PendingRow | undefined = store.get(one);
          if (held) {
            audited.push(held);
            store.delete(one);
          }
        });
        out.finished += audited.length;
        realmTable.run(realm, function () {
          audited.forEach(function (one) {
            self.record(one.change, one.target, one.actor,
                        one.why + (audited.length > 1
                          ? ' (one walk for ' + audited.length +
                            ' changes)' : ''),
                        0, revoked, failed ? 'STS-OAUTH-1028' : '', tested);
          });
        });
        break;
      }
      store.set(id, Object.assign({}, now, {
        after: next, cursor: Number(now.cursor || 0) + 1, revoked: revoked,
        tested: tested, failed: failed }));
      // A turn of the loop between pages: the job shares its process.
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
    }
    log.debug("Leaving AuthorizationRevocation.drainScan(). " + pages +
              " page(s).");
    return true;
  }

  /**
   * Whether a token record carries what a change took away.
   *
   * @param record - the token register's row
   * @param carried - what was taken
   * @returns true when it carries any of it
   */
  carries(record: Json, carried: Carried): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.carries().");
    const roles = lowered(record.roles);
    const groups = lowered(record.groups);
    const scope = String(record.scope || '').split(/\s+/).filter(Boolean);
    const roleHit = (!!record.rolesUnknown &&
                     !!(carried.roles && carried.roles.length)) ||
      lowered(carried.roles).some(function (role) {
      const local = role.split('@')[0];
      return roles.indexOf(role) >= 0 || roles.indexOf(local) >= 0;
    });
    const groupHit = (!!record.groupsUnknown &&
                      !!(carried.groups && carried.groups.length)) ||
      (carried.groups || []).some(function (group) {
      return groups.indexOf(group) >= 0;
    });
    let scopeHit = (carried.scopes || []).some(function (one) {
      return scope.indexOf(one) >= 0;
    });
    if (scopeHit && carried.audience && record.kind !== 'refresh_token') {
      scopeHit = String(record.audience || '').split(/\s+/)
        .indexOf(carried.audience) >= 0;
    }
    const audienceHit = record.kind === 'access_token' &&
      (carried.audiences || []).some(function (one) {
        return String(record.audience || '').split(/\s+/).indexOf(one) >= 0;
      });
    log.debug("Leaving AuthorizationRevocation.carries().");
    return roleHit || groupHit || scopeHit || audienceHit;
  }

  /**
   * The test of one token record a unit is held to: a kind a grant rides
   * on, issued before the change, its holder, and carrying what was taken.
   *
   * @param unit - the unit
   * @param before - the change's instant (epoch milliseconds)
   * @returns the predicate
   */
  predicateOf(unit: Unit, before: number): (record: Json) => boolean {
    const { log, stats: register } = this.deps;
    log.debug("Entering AuthorizationRevocation.predicateOf().");
    const self = this;
    // One memo per unit and slice: a re-decision asks each distinct
    // question once (`token_redecision.ts`).
    const memo = new Map<string, string>();
    const redecider = unit.redecide ? this.deps.redecider() : null;
    const signOut = unit.signOut;
    if (signOut) {
      const authn = this.deps.authn();
      log.debug("Leaving AuthorizationRevocation.predicateOf(). Sign-out.");
      return function (record: Json): boolean {
        return authn.endsWithSession(record, signOut.session, signOut.access);
      };
    }
    if (unit.everything) {
      log.debug("Leaving AuthorizationRevocation.predicateOf(). All held.");
      return function (record: Json): boolean {
        return Number(record.issuedAt || 0) <= before;
      };
    }
    log.debug("Leaving AuthorizationRevocation.predicateOf().");
    return function (record: Json): boolean {
      if (KINDS.indexOf(String(record.kind)) < 0) {
        return false;
      }
      const read = Number(record.claimsAt) ||
                   Number(record.iat || 0) * 1000 ||
                   Number(record.issuedAt);
      if (!(read > 0) || read >= before + CHANGE_MARGIN_MS) {
        return false;
      }
      if (unit.bound) {
        return self.deps.isBoundTo(record, unit.bound);
      }
      if (unit.redecide) {
        return !!redecider && !!redecider.refusal(record, memo);
      }
      if (unit.client) {
        if (String(record.client_id || '') !== unit.client) {
          return false;
        }
        const own = register.applicationOfToken(record) === unit.client;
        if ((unit.holder === 'own' && !own) ||
            (unit.holder === 'people' && own)) {
          return false;
        }
      }
      return self.carries(record, unit.carried);
    };
  }

  /**
   * The token register's index keys of what a client unit's tokens carry:
   * `cr:<client> <role>` and `cs:<client> <scope value>`.
   *
   * @param unit - a client's unit
   * @returns the keys
   */
  keysOf(unit: Unit): string[] {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.keysOf().");
    const client = String(unit.client || '');
    const keyOf = this.deps.stats.carriedKey;
    const keys: string[] = [];
    const add = function (key: string): void {
      if (keys.indexOf(key) < 0) {
        keys.push(key);
      }
    };
    // Each role by the one spelling the register files under
    // (`admin_stats.carriedKey()`, lower case) and, for a record filed
    // before that spelling (#2372's first head filed the claim as written),
    // by the name as the directory holds it — the claim's spelling. No
    // migration: a row's keys are read, never rewritten.
    (unit.carried.roles || []).forEach(function (role) {
      const local = role.split('@')[0];
      [role, local].forEach(function (name) {
        add(keyOf('role', client, name));
        add('cr:' + client + ' ' + name);
      });
    });
    (unit.carried.scopes || []).forEach(function (one) {
      add(keyOf('scope', client, one));
    });
    log.debug("Leaving AuthorizationRevocation.keysOf(). " + keys.length);
    return keys;
  }

  // One subject's tokens: a person's through the person's index rows, a
  // client's through the rows of what was taken. For the act itself, which
  // cannot wait; the acts that hand their own units over never come here.
  private revokeUnit(unit: Unit, before: number, via: string,
                     how: Json): number {
    const { log, stats: register } = this.deps;
    log.debug("Entering AuthorizationRevocation.revokeUnit().");
    const predicate = this.predicateOf(unit, before);
    let count = 0;
    if (unit.index && unit.index.length) {
      count = register.revokeFiledUnder(unit.index, predicate, via, how);
    } else if (unit.person) {
      count = register.revokeHeldBy(unit.person, KINDS, via, how, predicate);
    } else if (unit.client) {
      count = register.revokeFiledUnder(this.keysOf(unit), predicate, via,
                                        how);
    }
    log.debug("Leaving AuthorizationRevocation.revokeUnit(). " + count);
    return count;
  }

  // The same for the job: from where the unit had come to, for about `rows`
  // rows.
  private async walkUnit(unit: Unit, before: number, via: string, how: Json,
                         rows: number): Promise<Walked> {
    const { log, stats: register } = this.deps;
    log.debug("Entering AuthorizationRevocation.walkUnit().");
    const walk = { from: unit.from || null, rows: rows };
    let done: Walked = { revoked: 0, rows: 0, next: null };
    if (unit.signer) {
      done = await this.deps.withdrawSignerRest(
        this.deps.realms.currentId(), unit.signer, walk);
    } else if (unit.signal) {
      done = await this.walkSignalled(unit.signal, before, via, how, walk);
    } else {
      const predicate = this.predicateOf(unit, before);
      if (unit.index && unit.index.length) {
        done = await register.revokeFiledUnderAsync(unit.index, predicate,
                                                    via, how, walk);
      } else if (unit.person) {
        done = await register.revokeHeldByAsync(unit.person,
          unit.everything ? register.REVOCABLE_KINDS : KINDS, via, how,
          predicate, walk);
      } else if (unit.client) {
        done = await register.revokeFiledUnderAsync(this.keysOf(unit),
                                                    predicate, via, how,
                                                    walk);
      }
    }
    log.debug("Leaving AuthorizationRevocation.walkUnit(). " + done.revoked);
    return done;
  }

  // The tokens a received signal names, looked for anew: the directory may
  // not have said whose address it is before.
  private async walkSignalled(signal: Json, before: number, via: string,
                              how: Json, walk: Json): Promise<Walked> {
    const { log, stats: register } = this.deps;
    log.debug("Entering AuthorizationRevocation.walkSignalled().");
    const picked = this.deps.signalTokens(signal);
    const done = await register.revokeFiledUnderAsync(picked.keys,
      function (record: Json) {
        // Held to when the signal was acted on, whatever it says of itself.
        return Number(record.issuedAt || 0) < before + CHANGE_MARGIN_MS &&
               picked.test(record);
      }, via, how, walk);
    if (picked.unread && !done.next) {
      log.debug("Leaving AuthorizationRevocation.walkSignalled(). Unread.");
      throw Object.assign(new Error('not every person the signal names could ' +
        'be looked up'), { revoked: done.revoked, rows: done.rows });
    }
    log.debug("Leaving AuthorizationRevocation.walkSignalled(). " +
              done.revoked);
    return done;
  }

  // What a unit's revocations say of themselves: a re-decision is the
  // policy's act, a taking away the administrator's, and what another act
  // left is that act's.
  private saidOf(unit: Unit, why: string): { via: string; how: Json } {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.saidOf().");
    const via = unit.redecide
      ? 'a policy that now refuses it (' + why + ')'
      : (unit.signOut || unit.bound || unit.signal || unit.signer ||
         unit.everything
        ? why : 'an authorization taken away (' + why + ')');
    log.debug("Leaving AuthorizationRevocation.saidOf().");
    return { via: via, how: { initiatingEntity: unit.entity ||
      (unit.redecide ? 'policy' : 'admin') } };
  }

  // A slice of units, each revoked on its own: the others go on where one
  // cannot be. `left` is the ones to try again. What failed is said once by
  // its caller: the act's audit row, or the run's line.
  private revokeSlice(units: Unit[], before: number,
                      why: string): { revoked: number; left: Unit[] } {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.revokeSlice(). " +
              units.length);
    const self = this;
    let revoked = 0;
    const left: Unit[] = [];
    units.forEach(function (unit) {
      const said = self.saidOf(unit, why);
      try {
        revoked += self.revokeUnit(unit, before, said.via, said.how);
      } catch (e: any) {
        log.debug("Caught in AuthorizationRevocation.revokeSlice(): " +
                  ((e && e.message) || e));
        // What could be read of the subject's was revoked.
        revoked += Number(e && e.revoked) || 0;
        left.push(unit);
      }
    });
    log.debug("Leaving AuthorizationRevocation.revokeSlice(). " + revoked +
              " revoked, " + left.length + " subject(s) left.");
    return { revoked: revoked, left: left };
  }

  // The job's slice. `more` is the units it stopped in or before, for the
  // next run to go on with.
  private async walkSlice(units: Unit[], before: number, why: string):
      Promise<{ revoked: number; left: Unit[]; more: Unit[] }> {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.walkSlice(). " +
              units.length);
    const out = { revoked: 0, left: [] as Unit[], more: [] as Unit[] };
    let rows = this.deps.rowsPerSlice;
    for (const unit of units) {
      if (rows <= 0) {
        out.more.push(unit);
        continue;
      }
      const said = this.saidOf(unit, why);
      try {
        const done = await this.walkUnit(unit, before, said.via, said.how,
                                         rows);
        out.revoked += done.revoked;
        rows -= done.rows;
        if (done.next) {
          out.more.push(Object.assign({}, unit, { from: done.next }));
        }
      } catch (e: any) {
        log.debug("Caught in AuthorizationRevocation.walkSlice(): " +
                  ((e && e.message) || e));
        // What could be read of the subject's was revoked.
        out.revoked += Number(e && e.revoked) || 0;
        rows -= Number(e && e.rows) || 1;
        out.left.push(Object.assign({}, unit, { from: undefined }));
      }
    }
    log.debug("Leaving AuthorizationRevocation.walkSlice(). " + out.revoked +
              " revoked, " + out.left.length + " subject(s) left, " +
              out.more.length + " not done.");
    return out;
  }

  // The chunk that has failed units done again: `tries` of them so far.
  private retryChunk(id: string, units: Unit[], tries: number): Chunk {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.retryChunk().");
    const now = this.deps.now();
    const wait = Math.min(RETRY_MAX_MS,
                          RETRY_BASE_MS * Math.pow(2, Math.min(tries, 16)));
    log.debug("Leaving AuthorizationRevocation.retryChunk(). " + wait);
    return { id: id, createdAt: now, units: units, tries: tries + 1,
             notBefore: now + wait };
  }

  /**
   * Hands the job what an act could not revoke because the register could
   * not be read: a sign-out's tokens, a withdrawn consent's. Whatever the
   * setting says, because the act was made already.
   *
   * @param notice - the act, and the units left
   */
  revocationLeft(notice: Redecided): void {
    const { log, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.revocationLeft(). " +
              notice.change);
    const self = this;
    if (!notice.units.length) {
      log.debug("Leaving AuthorizationRevocation.revocationLeft(). Nothing.");
      return;
    }
    realmTable.run(notice.realm || realmTable.current(), function () {
      const why = String(notice.why || '');
      const actor = String(notice.actor || '');
      try {
        self.leave({ change: notice.change, target: notice.target, why: why,
                     actor: actor,
                     createdAt: Number(notice.at) || self.deps.now() },
                   notice.units, false);
      } catch (e: any) {
        log.debug("Caught in AuthorizationRevocation.revocationLeft(): " +
                  ((e && e.message) || e));
        self.notWritten(notice.change, notice.target, actor, why,
                        notice.units.length, 0, e);
      }
    });
    log.debug("Leaving AuthorizationRevocation.revocationLeft().");
  }

  // A realm's partition id: the default realm is `realms.DEFAULT_ID`,
  // however a caller spelt it (`realmMap('')` names no partition).
  private partition(realmId: string): string {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.partition().");
    const id = String(realmId || '') || this.deps.realms.DEFAULT_ID;
    log.debug("Leaving AuthorizationRevocation.partition(). " + id);
    return id;
  }

  // A change: the first slice now, inside the write; the rest written down
  // for the drain, a header and a chunk per slice, in the ambient realm.
  // Answers what the first slice revoked.
  private start(change: string, target: string, actor: string, why: string,
                at: number, units: Unit[], deferAll?: boolean): number {
    const { log, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.start(). " + units.length +
              " subject(s)" + (deferAll ? ", all for the job." : "."));
    if (!units.length) {
      log.debug("Leaving AuthorizationRevocation.start(). Nobody.");
      return 0;
    }
    const size = this.deps.slice;
    // DEFERRED WHOLE (#2321's policy half): a policy write's units are the
    // job's alone, so the save answers without deciding a token.
    const first = deferAll ? { revoked: 0, left: [] as Unit[] }
      : this.revokeSlice(units.slice(0, size), at, why || change);
    let unwritten: Unit[] = [];
    if (first.left.length) {
      try {
        this.leave({ change: change, target: target, why: why, actor: actor,
                     createdAt: at }, first.left, true);
      } catch (e: any) {
        log.debug("Caught in AuthorizationRevocation.start(): " +
                  ((e && e.message) || e));
        unwritten = first.left;
        if (!deferAll && units.length <= size) {
          this.notWritten(change, target, actor, why, unwritten.length,
                          first.revoked, e, units.length);
          log.debug("Leaving AuthorizationRevocation.start(). Not written.");
          return first.revoked;
        }
      }
    }
    const failed = first.left.length ? 'STS-OAUTH-1022' : '';
    if (!deferAll && units.length <= size) {
      this.record(change, target, actor, why, units.length, first.revoked,
                  failed);
      log.debug("Leaving AuthorizationRevocation.start(). " + first.revoked);
      return first.revoked;
    }
    const realm = this.partition(realmTable.currentId());
    const id = this.deps.newId();
    // With what could not be written down by itself, which has a row to be
    // tried from so.
    const rest = deferAll ? units : units.slice(size).concat(unwritten);
    try {
      this.writeDown(realm, id, { id: id, change: change, target: target,
        why: why, actor: actor, createdAt: at, subjects: units.length,
        chunks: 0, cursor: 0, revoked: first.revoked, failed: failed },
      rest, false);
    } catch (e: any) {
      log.debug("Caught in AuthorizationRevocation.start(): " +
                ((e && e.message) || e));
      this.notWritten(change, target, actor, why, rest.length, first.revoked,
                      e, units.length);
    }
    log.debug("Leaving AuthorizationRevocation.start(). " + first.revoked +
              " now, " + (rest.length + first.left.length -
                           unwritten.length) + " subject(s) pending.");
    return first.revoked;
  }

  // Writes a change down for the job, a chunk per slice and then the header,
  // under a key of its realm. `again` says that its units failed already, so
  // they wait. It throws where the store does not take it, with no chunk left
  // behind; what cannot be taken back the job removes as an orphan.
  private writeDown(realm: string, key: string, row: PendingRow,
                    units: Unit[], again: boolean): void {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.writeDown(). " + key);
    const size = this.deps.slice;
    const written: string[] = [];
    try {
      const chunkStore = this.deps.chunks.realmMap(realm);
      for (let i = 0; i * size < units.length; i++) {
        const slice = units.slice(i * size, (i + 1) * size);
        written.push(key + '#' + i);
        chunkStore.set(key + '#' + i, again ? this.retryChunk(key, slice, 0)
          : { id: key, createdAt: this.deps.now(), units: slice });
      }
      this.deps.rows.realmMap(realm).set(key, Object.assign({}, row,
        { chunks: written.length }));
    } catch (e: any) {
      log.debug("Caught in AuthorizationRevocation.writeDown(): " +
                ((e && e.message) || e));
      this.dropChunks(realm, written);
      log.debug("Leaving AuthorizationRevocation.writeDown(). Thrown.");
      throw e;
    }
    log.debug("Leaving AuthorizationRevocation.writeDown().");
  }

  // Writes down what an act could not finish, as a change of its own: see
  // the header. Throws where it cannot.
  private leave(of: Json, units: Unit[], again: boolean): void {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.leave(). " + units.length);
    const id = this.deps.newId();
    this.writeDown(this.partition(this.deps.realms.currentId()), LEFT + id,
      { id: id, left: true, change: of.change, target: of.target,
        why: of.why, actor: of.actor, createdAt: of.createdAt,
        subjects: units.length, chunks: 0, cursor: 0, revoked: 0,
        failed: '' }, units, again);
    log.debug("Leaving AuthorizationRevocation.leave().");
  }

  // Subjects that could not be written down keep their tokens.
  private notWritten(change: string, target: string, actor: string,
                     why: string, left: number, revoked: number, e: any,
                     subjects?: number): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AuthorizationRevocation.notWritten(). " + left);
    log.error(codes.tag('STS-OAUTH-1025') + 'oauth2: the ' + left +
              ' subject(s) left after ' + (why || change) + ' could not ' +
              'be written down for the drain, and keep their tokens until ' +
              'they expire: ' + ((e && e.message) || e));
    this.record(change, target, actor, why, subjects || left, revoked,
                'STS-OAUTH-1025');
    log.debug("Leaving AuthorizationRevocation.notWritten().");
  }

  // One audit row per change, with its count and, where it failed, its
  // code.
  private record(change: string, target: string, actor: string, why: string,
                 subjects: number, tokens: number, code: string,
                 tested?: number): void {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.record().");
    // A realm-wide re-decision has no subjects: it says how many token
    // records its pages tested.
    // AN ATTRIBUTE A POLICY READS may be written at every sign-in (a factor
    // flag, a timestamp); its change is audited when it revoked something
    // or failed, never as a row saying nothing happened.
    if (change === 'attribute-changed' && !tokens && !code) {
      log.debug("Leaving AuthorizationRevocation.record(). Nothing " +
                "revoked after " + (why || change) + ".");
      return;
    }
    const scanned = typeof tested === 'number';
    const detail: Json = { change: change, subjects: subjects,
                           revoked: tokens };
    if (scanned) {
      detail.tested = tested;
    }
    this.deps.audit.audit({
      action: 'oauth2.authorization-change-revoked', actor: actor,
      target: target, protocol: 'OAuth 2.0', channel: 'internal',
      outcome: code ? 'error' : 'success', errorCode: code,
      summary: tokens + ' token(s) revoked: ' + (why || change) + ' (' +
               (scanned ? tested + ' token record(s) decided again'
                        : subjects + ' subject(s)') + ')',
      detail: detail });
    log.info('oauth2: ' + tokens + ' token(s) revoked: ' + (why || change) +
             ' (' + (scanned ? tested + ' record(s) tested'
                             : subjects + ' subject(s)') + ').');
    log.debug("Leaving AuthorizationRevocation.record().");
  }

  /**
   * How many changes are waiting in a realm.
   *
   * @param realmId - the realm
   * @returns the count
   */
  pendingIn(realmId: string): number {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.pendingIn().");
    const n = this.deps.rows.realmMap(this.partition(realmId)).size;
    log.debug("Leaving AuthorizationRevocation.pendingIn(). " + n);
    return n;
  }

  /**
   * Drains a realm's pending changes a chunk at a time: the job's body.
   * Each slice is claimed first and the cursor moved by compare and set;
   * a slice reads one chunk and writes the header's cursor.
   *
   * @param realmId - the realm
   * @param ctx - the run's context (`stillOwner()`), or none
   * @returns a promise of `{ changes, slices, revoked, finished, waiting,
   *   failed }`
   */
  async drain(realmId: string, ctx?: Json): Promise<Json> {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AuthorizationRevocation.drain(). " + realmId);
    const realm = this.partition(realmId);
    const store = this.deps.rows.realmMap(realm);
    const out = { changes: 0, slices: 0, revoked: 0, finished: 0,
                  waiting: 0, failed: 0 };
    const ids = Array.from(store.values()).sort(function (a: Json, b: Json) {
      return Number(a.createdAt) - Number(b.createdAt);
    }).map(function (row: Json) {
      return (row.left ? LEFT : '') + String(row.id);
    });
    const run = { left: 0, unwritten: 0, owner: true };
    // THE REALM-WIDE RE-DECISIONS FIRST, AS ONE WALK (`drainScans()`).
    try {
      run.owner = await this.drainScans(realm, ctx, out);
    } catch (e: any) {
      // The walk stays at its cursor for the next run.
      log.debug("Caught in AuthorizationRevocation.drain(): " +
                ((e && e.message) || e));
      out.failed++;
      run.unwritten++;
    }
    if (!run.owner) {
      log.debug("Leaving AuthorizationRevocation.drain(). No longer " +
                "the run's owner.");
      return out;
    }
    for (const id of ids) {
      out.changes++;
      const head: PendingRow | undefined = store.get(id);
      if (head && head.scan) {
        continue;
      }
      try {
        run.owner = await this.drainChange(realm, id, ctx, out, run);
      } catch (e: any) {
        // The store refused a write of the change's own rows: it stays where
        // it was for the next run, and the others are done.
        log.debug("Caught in AuthorizationRevocation.drain(): " +
                  ((e && e.message) || e));
        out.failed++;
        run.unwritten++;
      }
      if (!run.owner) {
        break;
      }
    }
    // One line for a run, however much of it could not be done.
    if (run.left) {
      log.error(codes.tag('STS-OAUTH-1022') + 'oauth2: the tokens of ' +
                run.left + ' subject(s) could not all be revoked in this ' +
                'run in realm ' + realm + '; they are tried again.');
    }
    if (run.unwritten) {
      log.error(codes.tag('STS-OAUTH-1025') + 'oauth2: ' + run.unwritten +
                ' time(s) in this run a pending token revocation of realm ' +
                realm + ' could not be written down; they are tried again.');
    }
    if (!run.owner) {
      log.debug("Leaving AuthorizationRevocation.drain(). No longer " +
                "the run's owner.");
      return out;
    }
    (out as Json).orphans = this.sweepOrphans(realm);
    log.debug("Leaving AuthorizationRevocation.drain(). " +
              JSON.stringify(out));
    return out;
  }

  // Does one change as far as it will go now. False where this node is no
  // longer the run's owner; throws where the store refuses the change's own
  // rows.
  private async drainChange(realm: string, id: string, ctx: Json, out: Json,
                            run: { left: number; unwritten: number }):
                            Promise<boolean> {
    const { log, errorCodes: codes, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.drainChange(). " + id);
    const self = this;
    const store = this.deps.rows.realmMap(realm);
    const chunkStore = this.deps.chunks.realmMap(realm);
    for (;;) {
      if (ctx && typeof ctx.stillOwner === 'function' &&
          !ctx.stillOwner()) {
        log.debug("Leaving AuthorizationRevocation.drainChange(). No longer " +
                  "the run's owner.");
        return false;
      }
      const row: PendingRow | undefined = store.get(id);
      if (!row) {
        break;
      }
      const cursor = Number(row.cursor) || 0;
      const due: Chunk | undefined = chunkStore.get(id + '#' + cursor);
      if (due && Number(due.notBefore) > this.deps.now()) {
        // Failed units waiting for their next try, and nothing after them
        // but others.
        out.waiting++;
        break;
      }
      const before = Number(due && due.tries) || 0;
      const walked = Number(due && due.walked) || 0;
      const claimed = await this.deps.claims().claim({
        scope: SLICE_SCOPE, value: id + '|' + cursor +
          (before || walked ? '|' + before : '') +
          (walked ? '|' + walked : ''),
        ttlMs: SLICE_CLAIM_MS, realm: realm });
      if (!claimed || !claimed.ok) {
        if (claimed && claimed.reason === 'used') {
          // Another node holds this slice, or held it and died: its
          // claim lapses, and the next run does it.
          out.waiting++;
          break;
        }
        out.failed++;
        log.error(codes.tag('STS-OAUTH-1023') + 'oauth2: a slice of the ' +
                  'tokens to revoke after ' + (row.why || row.change) +
                  ' could not be claimed; it stays for the next run: ' +
                  String((claimed && claimed.why) || 'no answer'));
        break;
      }
      const chunk = chunkStore.get(id + '#' + cursor);
      const missing = !(chunk && Array.isArray(chunk.units));
      if (!missing && !this.isAt(chunk, before, walked)) {
        // Tried by another run since it was read, and waiting again.
        out.waiting++;
        break;
      }
      if (missing) {
        // A chunk the header names and the store does not hold: those
        // subjects cannot be revoked. Said, coded and carried onto the
        // change's audit row; the cursor moves on, since waiting cannot
        // bring the chunk back.
        log.error(codes.tag('STS-OAUTH-1026') + 'oauth2: slice ' + cursor +
                  ' of the tokens to revoke after ' +
                  (row.why || row.change) + ' is missing from the store; ' +
                  'its subjects keep their tokens until they expire.');
      }
      const units: Unit[] = missing ? [] : chunk.units;
      const slice = await (realmTable.run(realm, function () {
        return self.walkSlice(units, Number(row.createdAt),
                              row.why || row.change);
      }) as Promise<{ revoked: number; left: Unit[]; more: Unit[] }>);
      out.slices++;
      out.revoked += slice.revoked;
      run.left += slice.left.length;
      // COMPARE AND SET: written only while the cursor is still where
      // this slice began.
      const now: PendingRow | undefined = store.get(id);
      if (!now || Number(now.cursor) !== cursor ||
          (!missing && !this.isAt(chunkStore.get(id + '#' + cursor), before,
                                  walked))) {
        log.debug("AuthorizationRevocation.drain(): the cursor of " + id +
                  " moved under this slice; leaving it to its mover.");
        break;
      }
      const next = cursor + 1;
      const revoked = Number(now.revoked || 0) + slice.revoked;
      let failed = missing ? 'STS-OAUTH-1026' : (now.failed || '');
      // What failed is written down before the cursor moves past the chunk
      // it came from: as a change of its own, or, of one that is that
      // already, as its last chunk. Where the store refuses that, the cursor
      // does not move.
      let chunks = Number(now.chunks);
      if (slice.left.length) {
        try {
          if (now.left) {
            chunkStore.set(id + '#' + chunks,
                           this.retryChunk(id, slice.left, before));
            chunks++;
          } else {
            failed = failed || 'STS-OAUTH-1022';
            realmTable.run(realm, function () {
              self.leave(now, slice.left, true);
            });
          }
        } catch (e: any) {
          log.debug("Caught in AuthorizationRevocation.drainChange(): " +
                    ((e && e.message) || e));
          run.unwritten++;
          this.keepSlice(realm, id, now, slice, before);
          break;
        }
      }
      if (slice.more.length) {
        // Not done with this chunk: what is left of it takes its place, and
        // the next run goes on. The header first, so a node that dies here
        // leaves the chunk as it was, to be walked again.
        store.set(id, Object.assign({}, now, { chunks: chunks,
                                               revoked: revoked,
                                               failed: failed }));
        chunkStore.set(id + '#' + cursor, { id: id,
          createdAt: this.deps.now(), units: slice.more, tries: before,
          walked: walked + 1 });
        out.waiting++;
        break;
      }
      // The header before the chunk: a chunk without one is swept, and a
      // header naming a chunk that is gone would be a subject missed.
      if (next >= chunks) {
        store.delete(id);
        out.finished++;
        realmTable.run(realm, function () {
          self.record(now.change, now.target, now.actor, now.why,
                      now.subjects, revoked, failed);
        });
        chunkStore.delete(id + '#' + cursor);
        break;
      }
      store.set(id, Object.assign({}, now, { cursor: next,
                                             chunks: chunks,
                                             revoked: revoked,
                                             failed: failed }));
      chunkStore.delete(id + '#' + cursor);
    }
    log.debug("Leaving AuthorizationRevocation.drainChange().");
    return true;
  }

  // Whether a chunk is still the one a run read: not tried, nor gone on
  // with, by another meanwhile.
  private isAt(chunk: Chunk | undefined, tries: number,
               walked: number): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.isAt().");
    log.debug("Leaving AuthorizationRevocation.isAt().");
    return !!chunk && (Number(chunk.tries) || 0) === tries &&
      (Number(chunk.walked) || 0) === walked;
  }

  // A slice whose rest the store would not take: its change's row says so,
  // and it stays under the cursor, with only what is left of it and a wait
  // where the store takes that. Where it does not, the slice is as it was and
  // waits for its claim to lapse; what of it is revoked is not revoked again.
  private keepSlice(realm: string, id: string, row: PendingRow,
                    slice: { revoked: number; left: Unit[]; more: Unit[] },
                    tries: number): void {
    const { log, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.keepSlice(). " + id);
    const self = this;
    realmTable.run(realm, function () {
      self.record(row.change, row.target, row.actor, row.why,
                  slice.left.length, slice.revoked, 'STS-OAUTH-1025');
    });
    try {
      this.deps.rows.realmMap(realm).set(id, Object.assign({}, row, {
        revoked: Number(row.revoked || 0) + slice.revoked }));
      this.deps.chunks.realmMap(realm).set(id + '#' + Number(row.cursor),
        this.retryChunk(id, slice.left.concat(slice.more), tries));
    } catch (e: any) {
      log.debug("Caught in AuthorizationRevocation.keepSlice(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving AuthorizationRevocation.keepSlice().");
  }

  // Chunks this process wrote for a change whose header it could not
  // write: taken back at once. A delete that fails too is left for
  // `sweepOrphans()`.
  private dropChunks(realm: string, keys: string[]): void {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.dropChunks(). " +
              keys.length);
    const chunkStore = this.deps.chunks.realmMap(realm);
    keys.forEach(function (key) {
      try {
        chunkStore.delete(key);
      } catch (e: any) {
        // Left for the job's orphan sweep, which removes a chunk whose
        // header is gone once it is old enough.
        log.debug("Caught in AuthorizationRevocation.dropChunks(): " +
                  ((e && e.message) || e));
      }
    });
    log.debug("Leaving AuthorizationRevocation.dropChunks().");
  }

  /**
   * Removes a realm's chunks whose change has no header and that are older
   * than `ORPHAN_AGE_MS`: what a header write that failed, or a process
   * that died between its chunks and its header, left. Bounded by the
   * chunk store, which holds only what is pending.
   *
   * @param realmId - the realm
   * @returns how many were removed
   */
  sweepOrphans(realmId: string): number {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.sweepOrphans().");
    const realm = this.partition(realmId);
    const store = this.deps.rows.realmMap(realm);
    const chunkStore = this.deps.chunks.realmMap(realm);
    const now = this.deps.now();
    const gone: string[] = [];
    chunkStore.forEach(function (chunk: Json, key: string) {
      const id = String((chunk && chunk.id) || String(key).split('#')[0]);
      const age = now - Number((chunk && chunk.createdAt) || 0);
      if (!store.has(id) && age >= ORPHAN_AGE_MS) {
        gone.push(key);
      }
    });
    gone.forEach(function (key) {
      chunkStore.delete(key);
    });
    if (gone.length) {
      log.info('oauth2: ' + gone.length + ' orphaned chunk(s) of pending ' +
               'token revocations removed in realm ' + realm + '.');
    }
    log.debug("Leaving AuthorizationRevocation.sweepOrphans(). " +
              gone.length);
    return gone.length;
  }

  /**
   * Registers the drain on the scheduler: a cluster job per realm, off in a
   * realm with nothing waiting.
   */
  registerJob(): void {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.registerJob().");
    const jobs = this.deps.scheduler();
    if (!jobs || jobs.job(DRAIN_JOB)) {
      log.debug("Leaving AuthorizationRevocation.registerJob(). Already " +
                "there.");
      return;
    }
    const self = this;
    jobs.register({
      id: DRAIN_JOB,
      title: 'Token revocation after an authorization change',
      describe: 'Revokes the outstanding tokens of the people and clients ' +
                'a large authorization change took something from, a slice ' +
                'at a time, after the write revoked the first slice itself ' +
                '(oauth2.revokeOnAuthorizationChange). Each slice is ' +
                'claimed and the cursor moved by compare and set, so a ' +
                'change a node did not finish is finished by the next run ' +
                'on any node. Off in a realm with nothing waiting.',
      owner: 'oauth-oidc/authorization_revocation.ts',
      kind: 'cluster', scope: 'realm',
      everyMs: function (): number {
        return DRAIN_EVERY_MS;
      },
      off: function (realmId: string): string {
        return (self.pendingIn(realmId) ||
                self.deps.chunks.realmMap(self.partition(realmId)).size)
          ? '' : 'nothing is waiting to be revoked in this realm';
      },
      manual: true,
      run: function (ctx: Json): Promise<Json> {
        return self.drain(String(ctx.realm || ''), ctx);
      }
    });
    log.debug("Leaving AuthorizationRevocation.registerJob().");
  }

  // What the composition root passes (#50, R2): the real modules.
  /**
   * Returns the real modules.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AuthorizationRevocationDeps {
    helpers.log.debug("Entering AuthorizationRevocation.defaultDeps().");
    helpers.log.debug("Leaving AuthorizationRevocation.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      config: config,
      mode: serviceMode,
      realms: realms,
      audit: audit,
      stats: stats,
      rows: pendingRows,
      chunks: pendingChunks,
      claims: function (): ClaimLike {
        return require('../cluster/cluster_claims');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      newId: function (): string {
        return stsCrypto.randomUuid();
      },
      redecider: function (): Json {
        return require('./token_redecision');
      },
      // Lazily: it reaches this module when a scope is taken away.
      applications: function (): { endClientTokens(id: string): void } {
        return require('../common/applications');
      },
      authn: function (): Json {
        return require('../authn/authn');
      },
      isBoundTo: function (record: Json, keys: Json): boolean {
        return require('../common/devices').Devices.isBoundTo(record, keys);
      },
      signalTokens: function (signal: Json): Json {
        return require('../ssf/ssf_receivers').surfaceTokens(signal);
      },
      withdrawSignerRest: function (realm: string, signer: Json,
                                    walk: Json): Promise<Walked> {
        return require('../common/signing_rotation').withdrawSignerRest(
          realm, signer.unit, signer.kid, {
            compromised: signer.compromised,
            requestedBy: signer.requestedBy }, walk);
      },
      now: function (): number {
        return Date.now();
      },
      slice: SLICE,
      rowsPerSlice: ROWS_PER_SLICE
    };
  }

  // Loading this module registers the drain.
  /**
   * Wires an instance: registers its scheduler job.
   *
   * @param instance - the instance
   */
  static wire(instance: AuthorizationRevocation): void {
    helpers.log.debug("Entering AuthorizationRevocation.wire().");
    instance.registerJob();
    helpers.log.debug("Leaving AuthorizationRevocation.wire().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2) at 23b-vi-b.
// Standalone, the default is built when the module loads.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<AuthorizationRevocation>(
  'oauth-oidc/authorization_revocation',
  () => new AuthorizationRevocation(AuthorizationRevocation.defaultDeps()),
  AuthorizationRevocation.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The tokens carrying an authorization, revoked when it is taken away.
 *
 * A library that registers no route and one scheduler job. The composition
 * root builds the instance; each function here forwards to it.
 *
 * @namespace
 */
export = {
  AuthorizationRevocation: AuthorizationRevocation,
  SLICE: SLICE,
  KINDS: KINDS,
  DRAIN_JOB: DRAIN_JOB,
  SLICE_SCOPE: SLICE_SCOPE,
  SLICE_CLAIM_MS: SLICE_CLAIM_MS,
  CHANGE_MARGIN_MS: CHANGE_MARGIN_MS,
  RETRY_BASE_MS: RETRY_BASE_MS,
  ORPHAN_AGE_MS: ORPHAN_AGE_MS,
  /**
   * Installs the instance the composition root built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: AuthorizationRevocation): void =>
    slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  enabled: slot.forward('enabled'),
  enabledIn: slot.forward('enabledIn'),
  authorizationNarrowed: slot.forward('authorizationNarrowed'),
  clientTokensNarrowed: slot.forward('clientTokensNarrowed'),
  clientBound: slot.forward('clientBound'),
  clientDocumentChanged: slot.forward('clientDocumentChanged'),
  clientHolds: slot.forward('clientHolds'),
  redecisionStarted: slot.forward('redecisionStarted'),
  scanStarted: slot.forward('scanStarted'),
  revocationLeft: slot.forward('revocationLeft'),
  pendingIn: slot.forward('pendingIn'),
  drain: slot.forward('drain')
};
