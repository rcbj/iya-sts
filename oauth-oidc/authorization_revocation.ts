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
// **BOUNDED, AND EFFECTIVE AT ONCE.** The first `SLICE` subjects of a change
// are revoked inside the write, before the console or the API answers it —
// a person taken off a role is refused by `/admin-api` on their very next
// request. A change naming more (a role held by a large group) revokes the
// rest a slice per turn of the event loop (`setImmediate`), so the process
// keeps answering; that is one operation's slicing, as the CAEP claims
// fan-out slices its holders, and not periodic work. A process that dies
// mid-way leaves the rest to expire as before; the audit row of a change
// is written when its last slice is done.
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
// the write stands; the callers wrap the call too.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import config = require('../common/config');
import realms = require('../common/realms');
import serviceMode = require('../common/mode');
import audit = require('../common/audit');
import stats = require('../common/admin_stats');

type Json = any;

// The subjects of one change revoked in one turn of the event loop.
const SLICE = 100;

// The token kinds a person's authorization rides on: the two OAuth halves of
// a grant and GNAP's access token. An ID Token is not a credential any
// resource server here accepts.
const KINDS = ['access_token', 'refresh_token', 'gnap_access_token'];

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

// What `applications.js` hands `clientTokensNarrowed()`.
interface ClientNarrowed {
  change: string;
  target: string;
  why?: string;
  actor?: string;
  clients: string[];
  match(record: Json): boolean;
}

// One subject of a change: a person's tokens, or a client's filed under it.
interface Unit {
  person?: string;
  client?: string;
  match?(record: Json): boolean;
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
    current(): unknown;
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
  // Hands a slice to a later turn of the event loop.
  later(fn: () => void): void;
}

/**
 * Revokes the outstanding tokens that carry an authorization when it is
 * taken away (ASVS 5.0.0 8.3.2).
 */
class AuthorizationRevocation {
  private readonly deps: AuthorizationRevocationDeps;
  private pending: Promise<void>[] = [];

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
   * @returns how many tokens were revoked in this turn
   */
  authorizationNarrowed(notice: Narrowed): number {
    const { log, realms: realmTable, config: settings } = this.deps;
    log.debug("Entering AuthorizationRevocation.authorizationNarrowed(). " +
              notice.change + ' ' + notice.target);
    const self = this;
    const realm = notice.realm || realmTable.current();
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
        const app = String(identifier);
        units.push({ client: app, match: function (record: Json): boolean {
          return self.deps.stats.applicationOfToken(record) === app;
        } });
      });
      (notice.conferrers || []).forEach(function (clientId) {
        units.push({ client: String(clientId),
                     match: function (record: Json): boolean {
                       return !self.deps.stats.applicationOfToken(record);
                     } });
      });
      return self.run(realm, notice.change, notice.target,
                      notice.actor || '', notice.why || '', units);
    }) as number;
    log.debug("Leaving AuthorizationRevocation.authorizationNarrowed(). " +
              (counted === -1 ? 'Off in this realm.'
               : (counted === -2 ? 'No claim carries the group.'
                  : counted + ' token(s) now.')));
    return Math.max(0, counted);
  }

  /**
   * A permission or a scope taken from clients: the tokens filed under each
   * client that the caller's test picks.
   *
   * @param notice - the clients and the test, from `common/applications.js`
   * @returns how many tokens were revoked in this turn
   */
  clientTokensNarrowed(notice: ClientNarrowed): number {
    const { log, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.clientTokensNarrowed(). " +
              notice.change + ' ' + notice.target);
    if (!this.enabled()) {
      log.debug("Leaving AuthorizationRevocation.clientTokensNarrowed(). " +
                "Off in this realm.");
      return 0;
    }
    const match = notice.match;
    const units: Unit[] = (notice.clients || []).map(function (clientId) {
      return { client: String(clientId), match: match };
    });
    const count = this.run(realmTable.current(), notice.change,
                           notice.target, notice.actor || '',
                           notice.why || '', units);
    log.debug("Leaving AuthorizationRevocation.clientTokensNarrowed(). " +
              count + " token(s) now.");
    return count;
  }

  // One subject's tokens: a person's through the person's index rows, a
  // client's through its `c:` row, each by the kinds a grant rides on.
  private revokeUnit(unit: Unit, via: string, how: Json): number {
    const { log, stats: register } = this.deps;
    log.debug("Entering AuthorizationRevocation.revokeUnit().");
    let count = 0;
    if (unit.person) {
      count = register.revokeHeldBy(unit.person, KINDS, via, how);
    } else if (unit.client) {
      const match = unit.match || function (): boolean {
        return true;
      };
      count = register.revokeFiledUnder(['c:' + unit.client],
        function (record: Json): boolean {
          return KINDS.indexOf(String(record.kind)) >= 0 &&
                 String(record.client_id || '') === unit.client &&
                 match(record);
        }, via, how);
    }
    log.debug("Leaving AuthorizationRevocation.revokeUnit(). " + count);
    return count;
  }

  // The change's subjects, SLICE at a time: the first slice now, inside the
  // write, the rest on later turns of the event loop; one audit row when the
  // last is done. Answers what the first slice revoked.
  private run(realm: unknown, change: string, target: string, actor: string,
              why: string, units: Unit[]): number {
    const { log, errorCodes: codes, realms: realmTable } = this.deps;
    log.debug("Entering AuthorizationRevocation.run(). " + units.length +
              " subject(s).");
    const self = this;
    if (!units.length) {
      log.debug("Leaving AuthorizationRevocation.run(). Nobody.");
      return 0;
    }
    const via = 'an authorization taken away (' + (why || change) + ')';
    const how = { initiatingEntity: 'admin' };
    let total = 0;
    let failed = '';
    const slice = function (from: number): number {
      log.debug("Entering slice(). " + from);
      let here = 0;
      units.slice(from, from + SLICE).forEach(function (unit) {
        try {
          here += self.revokeUnit(unit, via, how);
        } catch (e: any) {
          log.debug("Caught in slice(): " + ((e && e.message) || e));
          failed = String((e && e.message) || e);
          log.error(codes.tag('STS-OAUTH-1022') + 'oauth2: the tokens of ' +
                    (unit.person || unit.client) + ' could not be revoked ' +
                    'after ' + via + '; the change stands: ' + failed);
        }
      });
      total += here;
      log.debug("Leaving slice(). " + here);
      return here;
    };
    const first = slice(0);
    if (units.length <= SLICE) {
      this.record(change, target, actor, why, units.length, total, failed);
      log.debug("Leaving AuthorizationRevocation.run(). " + first);
      return first;
    }
    const done = new Promise<void>(function (resolve) {
      const next = function (from: number): void {
        self.deps.later(function () {
          realmTable.run(realm, function () {
            slice(from);
            if (from + SLICE < units.length) {
              next(from + SLICE);
              return;
            }
            self.record(change, target, actor, why, units.length, total,
                        failed);
            resolve();
          });
        });
      };
      next(SLICE);
    });
    this.pending.push(done);
    done.then(function () {
      self.pending = self.pending.filter(function (one) {
        return one !== done;
      });
    }, function (e: any) {
      log.debug("Caught in AuthorizationRevocation.run(): " +
                ((e && e.message) || e));
    });
    log.debug("Leaving AuthorizationRevocation.run(). " + first +
              " now, the rest in slices.");
    return first;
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

  /**
   * Waits until every change's later slices are done (for a test).
   *
   * @returns a promise that settles when nothing is pending
   */
  settled(): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AuthorizationRevocation.settled().");
    const held = this.pending.slice();
    log.debug("Leaving AuthorizationRevocation.settled(). " + held.length);
    return Promise.all(held).then(function () {
      return undefined;
    });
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
      later: function (fn: () => void): void {
        setImmediate(fn);
      }
    };
  }

  // Nothing to wire: the two choke points call in.
  /**
   * Wires an instance: there is nothing to fill.
   *
   * @param instance - the instance
   */
  static wire(instance: AuthorizationRevocation): void {
    helpers.log.debug("Entering AuthorizationRevocation.wire(). " +
                      (instance ? 'An instance.' : 'None.'));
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
 * A library that registers no route. The composition root builds the instance;
 * each function here forwards to it.
 *
 * @namespace
 */
export = {
  AuthorizationRevocation: AuthorizationRevocation,
  SLICE: SLICE,
  KINDS: KINDS,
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
  settled: slot.forward('settled')
};
