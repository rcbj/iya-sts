// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authorization_revocation.ts
//
// ---------------------------------------------------------------------------
// AN AUTHORIZATION TAKEN AWAY REVOKES THE TOKENS THAT CARRY IT (ASVS 5.0.0
// 8.3.2, rcbj's approval, 2026-11-30).
//
// Until this file a role, a role membership, a group membership or a
// delegated permission taken away left every access and refresh token issued
// before it carrying what was taken, until it expired (an hour by default,
// and a refresh token went on minting more); the one reaction was CAEP's
// token-claims-change, which on a default install reaches no receiver. ASVS
// 8.3.2 asks that a change to authorization take effect immediately, or that
// the application react to it.
//
// **WHAT TRIGGERS IT.** Two choke points hand this file who LOST something,
// so a door added later cannot forget:
//
//   * `ldap/ldap_server.js`'s `noteRoleChange()` and `noteMembershipChange()`
//     — every write of a role entry and of a group's members, whatever the
//     door (the console, `/admin-api`, SCIM, an `ldapmodify`): a role
//     deleted or renamed, a person, a group, an application or a conferring
//     client taken off a role, a permission taken off a role (every holder),
//     and a person leaving a group (`authorizationNarrowed()`);
//   * `common/applications.js`'s `announceScopeRemoval()` — every remove of
//     `oauthDelegatedPermission` from a client, of `oauthPermission` from its
//     resource, or of an `oauthAllowedScope` the scope policy now refuses
//     (`clientTokensNarrowed()`).
//
// A narrowing only: a role GIVEN leaves a token carrying less than its holder
// may have, never more. The CAEP signal those doors send is unchanged.
//
// **HOW THE TOKENS ARE FOUND, WITHOUT A SCAN.** The token register files
// every record by the person (`u:`, `s:`) and by the client (`c:`)
// (`admin_stats.js`'s `indexBy`). A person's tokens are
// `stats.revokeHeldBy()`, a client's `stats.revokeFiledUnder()` with its
// `c:` key: each asks the index for the rows filed under that key and tests
// only those, whether or not the register is held on demand. A group's
// members come from the directory's own group index (the write's before and
// after, `personsInGroupNamed()`); the clients holding a delegated permission
// from the application listing's `byDelegatedPermission` index. So the cost
// of a change is the affected subjects' own tokens, never the register.
//
// **THE FIRST SLICE AT ONCE, THE REST A DURABLE JOB (rcbj on #2372).** The
// first `SLICE` subjects of a change are revoked inside the write, before the
// console or the API answers it — a person taken off a role is refused by
// `/admin-api` on their very next request. A change naming more (a role held
// by a large group) writes the rest down as a PENDING ROW in
// `oauth2.authorizationRevocations` — the change, every subject left (a
// person's name, or a client with the test its tokens are held to, all plain
// JSON) and a CURSOR — and the cluster job `oauth2.authorization-revocation`
// (a realm job on `cluster/scheduler.ts`) drains it a slice per step. The row
// is in the store, so a process that dies mid-way leaves it for the next run
// on any node. Three things keep two nodes from double-draining or losing a
// slice:
//
//   * the scheduler runs one run of the job per realm at a time (its run
//     claim and its exclusive claim);
//   * each slice is CLAIMED (`cluster/cluster_claims.js`, scope
//     `oauth2.authorization-revocation`, value `<row>|<cursor>`) before it is
//     revoked, so a node whose run claim lapsed while it worked meets `used`
//     and stops rather than doing the slice again; the claim LAPSES after
//     `SLICE_CLAIM_MS`, so a slice a dead node claimed and never finished is
//     done by the next run once it has;
//   * the cursor is moved by COMPARE AND SET: the row is read again after
//     the slice and written only when its cursor is still the one the slice
//     began at, so a node that lost its place never moves the cursor back.
//
// Revoking twice is harmless (`stats.revoke()` answers false for a jti already
// revoked), so a slice done again after a crash costs time and nothing else.
// The audit row of a change is written when its last slice is done, by
// whichever process did it.
//
// **THE ONE REVOCATION SET.** Every token is revoked through
// `stats.revoke()`, the set `/oauth2/revoke` writes and that introspection
// (`active: false`), the refresh grant, UserInfo
// (`dpop.presentedAccessToken()`)
// and the gates of `/admin-api`, `/account-api` and `/report-api` read, and
// that is replicated to every process. Its revocation observer turns each
// grant ended into CAEP's `session-revoked` (`oauth_grant_signals.ts`).
//
// **WHAT IT CANNOT REACH, SAID.** A JWT access token is a signed statement: a
// third-party resource server that validates it by signature alone, without
// introspection or the access-token status list, accepts it until its `exp`.
// That is why the CAEP token-claims-change is still sent, and why the
// status list (`access_token_status.ts`) carries the revocation too.
//
// **OFF IN DEVELOPMENT BY DEFAULT.** `oauth2.revokeOnAuthorizationChange`,
// per realm: `auto` is `mode.revokesTokensOnAuthorizationChange()` (product
// yes, development no), and `on` and `off` force it. Read in the realm of the
// change. A change to a group with no claim on it (`groups.claim` off and no
// role naming the group) revokes nothing: no token carries it.
//
// **IT NEVER FAILS THE WRITE.** A failure is logged (`STS-OAUTH-1022`) and
// the write stands; the callers wrap the call too. A slice the drain cannot
// claim because the claim store cannot be asked is `STS-OAUTH-1023`: the row
// stays, and the next run asks again.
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

// The subjects of one change revoked in one step: inside the write, and per
// slice of the drain.
const SLICE = 100;

// The token kinds a person's authorization rides on: the two OAuth halves of
// a grant and GNAP's access token. An ID Token is not a credential any
// resource server here accepts.
const KINDS = ['access_token', 'refresh_token', 'gnap_access_token'];

// The job that drains what a change left, and the claim scope of a slice.
const DRAIN_JOB = 'oauth2.authorization-revocation';
const SLICE_SCOPE = 'oauth2.authorization-revocation';

// How long a claimed slice is held: longer than a slice takes (a hundred
// subjects' index rows), short enough that a node that died holding one
// costs the change two minutes.
const SLICE_CLAIM_MS = 2 * 60 * 1000;

// How often a realm's pending rows are looked at. The job is off in a realm
// with none, so this costs a map's size per realm per tick.
const DRAIN_EVERY_MS = 5000;

// The persisted store of pending changes (per realm, at the declaration).
// Keyed by a random id, never written again once deleted.
const pendingRows = realms.map({ persist: 'oauth2.authorizationRevocations',
                                 tombstone: true });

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
  people?: Person[];
  applications?: string[];
  conferrers?: string[];
  rolesMoved?: boolean;
}

// Which of a client's tokens carry what was taken: plain JSON, because a
// pending row keeps it. `own` is an application's own (client_credentials)
// tokens, `people` the tokens people were issued through the client, and the
// other two the tokens carrying a permission or a scope.
interface TokenTest {
  kind: 'own' | 'people' | 'permission' | 'scope';
  base?: string;
  name?: string;
  id?: string;
  scope?: string;
}

// What `applications.js` hands `clientTokensNarrowed()`.
interface ClientNarrowed {
  change: string;
  target: string;
  why?: string;
  actor?: string;
  clients: string[];
  test: TokenTest;
}

// One subject of a change: a person's tokens, or a client's filed under it.
interface Unit {
  person?: string;
  client?: string;
  test?: TokenTest;
}

// A change written down for the drain.
interface PendingRow {
  id: string;
  change: string;
  target: string;
  why: string;
  actor: string;
  units: Unit[];
  cursor: number;
  revoked: number;
  failed: string;
  createdAt: number;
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
    currentId(): string;
    run(realm: unknown, fn: () => unknown): unknown;
  };
  audit: { audit(event: Json): unknown };
  stats: {
    revokeHeldBy(name: string, kinds: string[], via: string,
                 how: Json): number;
    revokeFiledUnder(keys: string[], predicate: (record: Json) => boolean,
                     via: string, how: Json): number;
    applicationOfToken(record: Json): string;
  };
  // The pending store, the slice claims, the scheduler and a row id.
  rows: PendingStore;
  claims(): ClaimLike;
  scheduler(): Json;
  newId(): string;
  // How many subjects one step revokes; `SLICE` but for a test.
  slice: number;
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
   * A role, a role membership or a group membership taken away: the persons,
   * the applications (their own tokens) and the conferring clients (the
   * tokens of whoever signed in through them) that lost it.
   *
   * @param notice - who lost what, from `ldap/ldap_server.js`
   * @returns how many tokens were revoked inside the write
   */
  authorizationNarrowed(notice: Narrowed): number {
    const { log, realms: realmTable, config: settings } = this.deps;
    log.debug("Entering AuthorizationRevocation.authorizationNarrowed(). " +
              notice.change + ' ' + notice.target);
    const self = this;
    const realm = notice.realm || realmTable.currentId();
    const counted = realmTable.run(realm, function () {
      if (!self.enabled()) {
        return -1;
      }
      // A group no claim carries and no role names authorizes nothing a
      // token holds.
      if (notice.change === 'group' && !notice.rolesMoved &&
          !settings.value('groups.claim')) {
        return -2;
      }
      const units: Unit[] = [];
      (notice.people || []).forEach(function (one) {
        if (one && one.username) {
          units.push({ person: String(one.username) });
        }
      });
      (notice.applications || []).forEach(function (identifier) {
        units.push({ client: String(identifier), test: { kind: 'own' } });
      });
      (notice.conferrers || []).forEach(function (clientId) {
        units.push({ client: String(clientId), test: { kind: 'people' } });
      });
      return self.start(notice.change, notice.target, notice.actor || '',
                        notice.why || '', units);
    }) as number;
    log.debug("Leaving AuthorizationRevocation.authorizationNarrowed(). " +
              (counted === -1 ? 'Off in this realm.'
               : (counted === -2 ? 'No claim carries the group.'
                  : counted + ' token(s) now.')));
    return Math.max(0, counted);
  }

  /**
   * A permission or a scope taken from clients: the tokens filed under each
   * client that the test picks.
   *
   * @param notice - the clients and the test, from `common/applications.js`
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
    const test = notice.test;
    const units: Unit[] = (notice.clients || []).map(function (clientId) {
      return { client: String(clientId), test: test };
    });
    const count = this.start(notice.change, notice.target,
                             notice.actor || '', notice.why || '', units);
    log.debug("Leaving AuthorizationRevocation.clientTokensNarrowed(). " +
              count + " token(s) now.");
    return count;
  }

  /**
   * The test of one token record that a client's unit is held to.
   *
   * @param test - the unit's test
   * @param clientId - the client the record is filed under
   * @returns the predicate
   */
  predicateOf(test: TokenTest | undefined,
              clientId: string): (record: Json) => boolean {
    const { log, stats: register } = this.deps;
    log.debug("Entering AuthorizationRevocation.predicateOf(). " +
              (test ? test.kind : 'none'));
    const words = function (text: unknown): string[] {
      return String(text || '').split(/\s+/);
    };
    const t: TokenTest = test || { kind: 'people' };
    log.debug("Leaving AuthorizationRevocation.predicateOf().");
    return function (record: Json): boolean {
      if (KINDS.indexOf(String(record.kind)) < 0 ||
          String(record.client_id || '') !== clientId) {
        return false;
      }
      if (t.kind === 'own') {
        return register.applicationOfToken(record) === clientId;
      }
      if (t.kind === 'people') {
        return !register.applicationOfToken(record);
      }
      if (t.kind === 'scope') {
        return words(record.scope).indexOf(String(t.scope)) >= 0;
      }
      // A permission: an access token audienced to the base carrying the
      // name, or a refresh token whose scope names the permission by its
      // identifier or its name (the conservative reading).
      const scope = words(record.scope);
      const named = scope.indexOf(String(t.name)) >= 0 ||
                    scope.indexOf(String(t.id)) >= 0;
      if (record.kind === 'refresh_token') {
        return named;
      }
      return named && words(record.audience).indexOf(String(t.base)) >= 0;
    };
  }

  // One subject's tokens: a person's through the person's index rows, a
  // client's through its `c:` row.
  private revokeUnit(unit: Unit, via: string, how: Json): number {
    const { log, stats: register } = this.deps;
    log.debug("Entering AuthorizationRevocation.revokeUnit().");
    let count = 0;
    if (unit.person) {
      count = register.revokeHeldBy(unit.person, KINDS, via, how);
    } else if (unit.client) {
      count = register.revokeFiledUnder(['c:' + unit.client],
        this.predicateOf(unit.test, unit.client), via, how);
    }
    log.debug("Leaving AuthorizationRevocation.revokeUnit(). " + count);
    return count;
  }

  // A slice of units, each revoked on its own: a subject that cannot be is
  // logged and the others go on.
  private revokeSlice(units: Unit[], why: string):
      { revoked: number; failed: string } {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AuthorizationRevocation.revokeSlice(). " +
              units.length);
    const self = this;
    const via = 'an authorization taken away (' + why + ')';
    const how = { initiatingEntity: 'admin' };
    let revoked = 0;
    let failed = '';
    units.forEach(function (unit) {
      try {
        revoked += self.revokeUnit(unit, via, how);
      } catch (e: any) {
        log.debug("Caught in AuthorizationRevocation.revokeSlice(): " +
                  ((e && e.message) || e));
        failed = String((e && e.message) || e);
        log.error(codes.tag('STS-OAUTH-1022') + 'oauth2: the tokens of ' +
                  (unit.person || unit.client) + ' could not be revoked ' +
                  'after ' + via + '; the change stands: ' + failed);
      }
    });
    log.debug("Leaving AuthorizationRevocation.revokeSlice(). " + revoked);
    return { revoked: revoked, failed: failed };
  }

  // A change: the first slice now, inside the write; the rest written down
  // for the drain, in the ambient realm. Answers what the first slice
  // revoked.
  private start(change: string, target: string, actor: string, why: string,
                units: Unit[]): number {
    const { log, errorCodes: codes, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.start(). " + units.length +
              " subject(s).");
    if (!units.length) {
      log.debug("Leaving AuthorizationRevocation.start(). Nobody.");
      return 0;
    }
    const size = this.deps.slice;
    const first = this.revokeSlice(units.slice(0, size), why || change);
    if (units.length <= size) {
      this.record(change, target, actor, why, units.length, first.revoked,
                  first.failed);
      log.debug("Leaving AuthorizationRevocation.start(). " + first.revoked);
      return first.revoked;
    }
    const row: PendingRow = {
      id: this.deps.newId(), change: change, target: target,
      why: why, actor: actor, units: units, cursor: size,
      revoked: first.revoked, failed: first.failed, createdAt: Date.now()
    };
    try {
      this.deps.rows.realmMap(this.partition(realmTable.currentId()))
        .set(row.id, row);
    } catch (e: any) {
      log.debug("Caught in AuthorizationRevocation.start(): " +
                ((e && e.message) || e));
      log.error(codes.tag('STS-OAUTH-1022') + 'oauth2: the ' +
                (units.length - size) + ' subject(s) left after ' +
                (why || change) + ' could not be written down for the ' +
                'drain, and keep their tokens until they expire: ' +
                ((e && e.message) || e));
    }
    log.debug("Leaving AuthorizationRevocation.start(). " + first.revoked +
              " now, " + (units.length - size) + " subject(s) pending.");
    return first.revoked;
  }

  // One audit row per change, with its count.
  private record(change: string, target: string, actor: string, why: string,
                 subjects: number, tokens: number, failed: string): void {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.record().");
    this.deps.audit.audit({
      action: 'oauth2.authorization-change-revoked', actor: actor,
      target: target, protocol: 'OAuth 2.0', channel: 'internal',
      outcome: failed ? 'error' : 'success',
      errorCode: failed ? 'STS-OAUTH-1022' : '',
      summary: tokens + ' token(s) revoked: ' + (why || change) + ' (' +
               subjects + ' subject(s))',
      detail: { change: change, subjects: subjects, revoked: tokens } });
    log.info('oauth2: ' + tokens + ' token(s) of ' + subjects +
             ' subject(s) revoked: ' + (why || change) + '.');
    log.debug("Leaving AuthorizationRevocation.record().");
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
   * Drains a realm's pending changes a slice at a time: the job's body.
   * Each slice is claimed first and the cursor moved by compare and set.
   *
   * @param realmId - the realm
   * @param ctx - the run's context (`stillOwner()`), or none
   * @returns a promise of `{ changes, slices, revoked, finished, waiting }`
   */
  async drain(realmId: string, ctx?: Json): Promise<Json> {
    const { log, errorCodes: codes, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.drain(). " + realmId);
    const self = this;
    const realm = this.partition(realmId);
    const store = this.deps.rows.realmMap(realm);
    const out = { changes: 0, slices: 0, revoked: 0, finished: 0,
                  waiting: 0, failed: 0 };
    const ids = Array.from(store.values()).sort(function (a: Json, b: Json) {
      return Number(a.createdAt) - Number(b.createdAt);
    }).map(function (row: Json) {
      return String(row.id);
    });
    for (const id of ids) {
      out.changes++;
      for (;;) {
        if (ctx && typeof ctx.stillOwner === 'function' &&
            !ctx.stillOwner()) {
          log.debug("Leaving AuthorizationRevocation.drain(). No longer " +
                    "the run's owner.");
          return out;
        }
        const row: PendingRow | undefined = store.get(id);
        if (!row) {
          break;
        }
        const cursor = Number(row.cursor) || 0;
        const size = this.deps.slice;
        const claimed = await this.deps.claims().claim({
          scope: SLICE_SCOPE, value: id + '|' + cursor,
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
        const slice = realmTable.run(realm, function () {
          return self.revokeSlice(row.units.slice(cursor, cursor + size),
                                  row.why || row.change);
        }) as { revoked: number; failed: string };
        out.slices++;
        out.revoked += slice.revoked;
        // COMPARE AND SET: written only while the cursor is still where
        // this slice began.
        const now: PendingRow | undefined = store.get(id);
        if (!now || Number(now.cursor) !== cursor) {
          log.debug("AuthorizationRevocation.drain(): the cursor of " + id +
                    " moved under this slice; leaving it to its mover.");
          break;
        }
        const next = cursor + size;
        const revoked = Number(now.revoked || 0) + slice.revoked;
        const failed = slice.failed || now.failed || '';
        if (next >= now.units.length) {
          store.delete(id);
          out.finished++;
          realmTable.run(realm, function () {
            self.record(now.change, now.target, now.actor, now.why,
                        now.units.length, revoked, failed);
          });
          break;
        }
        store.set(id, Object.assign({}, now, { cursor: next,
                                               revoked: revoked,
                                               failed: failed }));
      }
    }
    log.debug("Leaving AuthorizationRevocation.drain(). " +
              JSON.stringify(out));
    return out;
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
        return self.pendingIn(realmId) ? ''
          : 'nothing is waiting to be revoked in this realm';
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
      claims: function (): ClaimLike {
        return require('../cluster/cluster_claims');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      newId: function (): string {
        return stsCrypto.randomUuid();
      },
      slice: SLICE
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
  authorizationNarrowed: slot.forward('authorizationNarrowed'),
  clientTokensNarrowed: slot.forward('clientTokensNarrowed'),
  pendingIn: slot.forward('pendingIn'),
  drain: slot.forward('drain')
};
