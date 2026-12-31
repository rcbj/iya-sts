// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: service_accounts.ts
//
// ---------------------------------------------------------------------------
// A SERVICE ACCOUNT IS A PERSON ENTRY WITH A FLAG (#221, 2026-10-06).
//
// rcbj's first decision on #221 (2026-10-05): "A service account is a regular
// user (person) entry with a flag that says 'this is a service account'. It
// is not an application." So everything a person entry already is — a
// password, app passwords, Kerberos keys, a `sub`, groups, roles, RISC's
// account lifecycle, CAEP under the person's `iss_sub` — a service account
// is too, unchanged. What the flag adds is a POLICY (the third kind on
// Directory → Policies, `common/service_account_policy.ts`) and, where the
// realm turns it on, a password that ROTATES and is PUSHED to a secrets
// manager (`cluster`'s `service-accounts.rotate` job,
// `common/service_account_rotation.ts`).
//
// ---------------------------------------------------------------------------
// THE ATTRIBUTES, all on the person's own entry, carried by the AUXILIARY
// class `stsServiceAccount`:
//
//   stsServiceAccount            TRUE. The flag. Its absence is a person.
//   stsServiceAccountOwner       the DN of a person or group answerable for
//                                the account — MULTI-VALUED since #600, one
//                                value per owner, at most MAX_OWNERS; at least
//                                one while the policy's `requireOwner` is on
//                                (rcbj: "the owner may be a person or a
//                                group", and on #600 "it also needs to
//                                support multiple owners").
//   stsSecretDestination         the DN of the APPLICATION ENTRY the rotated
//                                password is pushed to (rcbj: "Each push
//                                destination is an application entry in the
//                                realm"), and
//   stsSecretName                the secret's name or path there.
//   stsPasswordRotatedAt         when the password was last rotated.
//   stsPreviousPassword          the previous password's scrypt hash, for the
//                                overlap window (a SECRET attribute: withheld
//                                from every read, as `userPassword` is), and
//   stsPreviousPasswordExpires   when it stops being accepted (ms).
//   stsRotationFailures          consecutive failed rotations,
//   stsRotationLastError         the code of the last failure, and
//   stsRotationLastAttempt       when the job last tried (ms).
//   stsOwnerProtected            TRUE: closed to its owners (#607) — an
//                                administrator's mark, which the
//                                access-control policy's owner rule reads.
//   stsServiceAccountPolicy      the NAMED service-account policy the
//                                account is governed by (#1240), or absent
//                                for `default`. Written on the person
//                                editor's Policies tab (its declaration is
//                                `service_account_policy.ts`'s) or by an
//                                LDAP modify; it is in this list so that it
//                                is read with the rest, never self-writable,
//                                and CLEARED with the flag — only a service
//                                account may name one.
//
// The rotation state is on the ENTRY, not in a process, because any node may
// run the job next (#49) and the count of failures has to survive it moving.
//
// ---------------------------------------------------------------------------
// ONE PREDICATE, `isServiceAccount(entry)`, AND EVERY DOOR ASKS IT (rcbj's
// design: "No door reads the attribute directly"). A door holding a NAME
// rather than an entry asks `isServiceAccountName()`, which reads the entry
// and asks the same predicate.
//
// ONCE A SERVICE ACCOUNT, ALWAYS ONE (rcbj, 2026-11-15). Three rules hold at
// every door that writes these attributes — `set()` (and so `addOwner()`,
// `removeOwner()`, `setDestination()`, the console and `/admin-api`) and the
// directory's LDAP modify, through `ownerChangeRefusal()` and the flag check
// in `serviceAccountWriteRefusal()`:
//
//   1. THE FLAG IS NEVER CLEARED. `serviceAccount` false on a service
//      account is refused (STS-SVCACCT-0060; over LDAP -0064). DELETING the
//      entry is still allowed: that ends the account, it does not make it a
//      person, and a person made later at the same name inherits nothing.
//   2. THE OWNERS ARE NEVER ALL TAKEN AWAY. A change that leaves no owner on
//      an account that named one is refused (-0061; -0065), whatever the
//      policy's `requireOwner` says. `requireOwner` off still lets an
//      account be MADE with none, and one with none may be edited without
//      naming one: nothing is being taken away from it. Once it names an
//      owner, one always remains.
//   3. AN OWNER DOES NOT REMOVE THEMSELVES. The caller's own DN taken off is
//      refused (-0062; -0066), and so is a group taken off when that group
//      was the caller's ONLY way of owning the account (-0063; -0067): the
//      caller would stop being an owner by their own hand, which is what
//      the rule forbids. A group the caller is in may be taken off while
//      the caller still owns the account another way — they are not
//      removing themselves. Another administrator may remove them, rule 2
//      permitting.
//
// WHERE THE FLAG IS SET: the console's *Service account* box on
// `/admin/users/new` and a person's page, `POST /admin-api/users/
// set-service-account` (rule 7), and an LDAP modify by a holder of Admin
// Write — never by the person themselves, since no `sts*` attribute is in
// `ldap.selfWritableAttributes` and the directory refuses these names there
// whatever that setting says. SCIM does NOT carry it (rcbj, 2026-10-05).
//
// IT IS A LIBRARY (rule 3) AND A LEAF: `helpers`, `error_codes`, the instance
// slot, the directory through a slot `ldap/ldap_server.js` fills, and LAZILY
// the policy (a leaf) and the destination register.
// ---------------------------------------------------------------------------

import ModelTables = require('./model_tables');
import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import InstanceSlot = require('./instance_slot');
import Classes = require('./domain_classes');

const { log } = helpers;

/**
 * The auxiliary object class that carries a service account's attributes.
 */

/**
 * Every attribute this module writes on a person, in the order the schema
 * lists them.
 */
const ATTRIBUTES = ['stsServiceAccount', 'stsServiceAccountOwner',
                    'stsSecretDestination', 'stsSecretName',
                    'stsPasswordRotatedAt', 'stsPreviousPassword',
                    'stsPreviousPasswordExpires', 'stsRotationFailures',
                    'stsRotationLastError', 'stsRotationLastAttempt',
                    'stsOwnerProtected', 'stsServiceAccountPolicy',
                    'stsRotationTarget'];

/**
 * The attributes no directory read hands out: the previous password's hash.
 */
const SECRET_ATTRIBUTES = ['stsPreviousPassword'];

/**
 * What a rotation may change besides the entry's own directory password
 * (#2412): the service's own database login.
 */
const ROTATION_TARGETS = ['database-login'];

/**
 * The longest secret name or path accepted.
 */
import CommonProperties = require('./properties');
const MAX_SECRET_NAME = CommonProperties.MAX_SECRET_NAME;

/**
 * The most owners one service account may name (#600). A bound on a list
 * written onto a person entry, and the reason the console's owner table needs
 * no pager: an account answered for by more than this many people and groups
 * is answered for by a group.
 */
const MAX_OWNERS = 25;

/**
 * The directory schema a service account adds to a person entry.
 */
// The table is written in models/directory/service_account.tsp (#1390).
const SCHEMA = ModelTables.schema('serviceAccount');
const OBJECT_CLASS: string = SCHEMA.objectClasses[0].name;

interface DirectoryHooks {
  readServiceAccount?(key: string): {
    found: boolean; person: boolean; dn: string; username: string;
    values: Record<string, string | string[]>;
  } | null;
  writeServiceAccount?(key: string,
                       changes: Record<string, string | string[] | null>):
    boolean;
  serviceAccountNames?(): string[];
  serviceAccountNamesAsync?(): Promise<string[]>;
  resolveOwner?(value: string): { kind: string; dn: string; name: string };
  // The DNs of the PERSONS in the ambient realm's REMOTE_PEPS group (#1760).
  remotePepMembers?(): string[];
  // A text without the credential values its DNs name.
  withoutCredentialValues?(text: string): string;
  [hook: string]: unknown;
}

/**
 * One owner of a service account, resolved: `kind` is `person` or `group`, or
 * '' for a value that no longer names either (an owner deleted since).
 */
interface ServiceAccountOwner {
  dn: string;
  kind: string;
  name: string;
}

/**
 * What a service account is, read off its entry.
 */
interface ServiceAccountFacts {
  username: string;
  dn: string;
  serviceAccount: boolean;
  owners: ServiceAccountOwner[];
  destination: string;
  secretName: string;
  rotatedAt: string;
  previousPasswordExpires: number;
  rotation: { failures: number; lastError: string; lastAttempt: number };
  // Closed to its owners (#607).
  ownerProtected: boolean;
  // The named service-account policy it names (#1240), '' for none.
  policy: string;
  // What its rotation changes (#2412): 'database-login', or '' for the
  // entry's own directory password.
  target: string;
}

interface Refusal {
  ok: false;
  errors: string[];
}

interface ServiceAccountsDeps {
  log: typeof helpers.log;
  errorCodes: {
    mark<T>(target: T, code: string): T;
    tag(code: string): string;
  };
  // The `requireOwner` of the policy an account naming `reference` is
  // governed by (#1240), asked lazily.
  requiresOwner(reference: string, holder: string): boolean;
  // A destination by its DN, asked lazily: `{ found, usable, problems }`;
  // `found: null` where the register is not loaded in this process.
  destination(dn: string): { found: boolean | null; name?: string;
                             problems?: string[] };
  // Who a caller is as an owner — their DN and every DN that makes
  // something theirs (`ownership.ts`'s `identityOf()`), asked lazily. A
  // deps object without it knows nobody's groups, only a caller's own DN.
  callerIdentity?(key: string): { dn: string; keys: string[] };
  // Who a remote PEP's identity is owned by, first that resolves (#1760):
  // the realm's Admin Write group, then its bootstrap administrator.
  remotePepOwnerCandidates?(): string[];
  // Told once a remote PEP's identity was made a service account (#1760):
  // the audit row, and the sessions a browser may no longer hold ended.
  designated?(username: string, owner: string, why: string): void;
}

/**
 * The codes one door gives the three rules of an irreversible service
 * account (rcbj, 2026-11-15): the management API's (and so the console's)
 * and the LDAP modify's.
 */
const OWNER_RULE_CODES = {
  api: { cleared: 'STS-SVCACCT-0060', lastOwner: 'STS-SVCACCT-0061',
         self: 'STS-SVCACCT-0062', selfGroup: 'STS-SVCACCT-0063' },
  ldap: { cleared: 'STS-SVCACCT-0064', lastOwner: 'STS-SVCACCT-0065',
          self: 'STS-SVCACCT-0066', selfGroup: 'STS-SVCACCT-0067' }
};

// A DN as it is compared: case and the spaces around a comma do not matter.
function dnKeyOf(dn: unknown): string {
  log.debug("Entering dnKeyOf().");
  log.debug("Leaving dnKeyOf().");
  return String(dn == null ? '' : dn).trim().toLowerCase()
    .replace(/\s*,\s*/g, ',');
}

// What an entry is, as the domain model says it means (#1390), on any of the
// three shapes an entry is handed around in here: a stored entry
// (`attributes`, lower-cased keys, arrays), an `entryObject()` (`attributes`,
// spelt keys) or a flat object. One per read of an entry, not one per field.
function conceptOf(entry: any, secrets?: string[]): IyaDomain.ServiceAccount {
  log.debug("Entering conceptOf().");
  const bag = entry && typeof entry === 'object'
    ? (entry.attributes && typeof entry.attributes === 'object'
      ? entry.attributes : entry)
    : {};
  const held = Classes.ServiceAccount.fromEntry(bag,
    secrets ? { secrets: secrets } : {});
  log.debug("Leaving conceptOf().");
  return held;
}

// THE OWNERS A CALLER GAVE (#600), as a list of the strings it named — or
// null where the member is absent, which `check()` reads as no owner: a set
// REPLACES the owners as it replaces the destination, so a caller changing one
// sends the others too. An array is taken value by value; a string is one
// owner per line, never split on a comma, because a DN is made of commas. The
// console's form sends an empty `owners` beside one hidden `owner` per row.
function ownersGivenOf(body: Record<string, any>): string[] | null {
  log.debug("Entering ownersGivenOf().");
  const given = body ? body.owners : undefined;
  if (given === undefined || given === null) {
    log.debug("Leaving ownersGivenOf(). None given.");
    return null;
  }
  const out: string[] = [];
  [].concat(given).forEach(function (one) {
    String(one == null ? '' : one).split(/\r?\n/).forEach(function (line) {
      const value = line.trim();
      if (value) {
        out.push(value);
      }
    });
  });
  log.debug("Leaving ownersGivenOf(). " + out.length);
  return out;
}

/**
 * Service accounts (#221): person entries flagged `stsServiceAccount`, their
 * owner, the destination their rotated password is pushed to, and the state of
 * that rotation. `isServiceAccount()` is the one predicate every door asks.
 */
class ServiceAccounts {
  // These attributes can be written over LDAP in development mode. `Infinity`
  // passes `|| 0` and JSON says it as null; a time no Date can hold makes
  // `toISOString()` throw. Either took out the realm's whole list (#1353).
  private static countFrom(value: unknown): number {
    const n = Number(value);
    return Number.isFinite(n) ? n : 0;
  }

  private static timeFrom(value: unknown): number {
    const n = Number(value);
    return Number.isFinite(n) && Math.abs(n) <= 8.64e15 ? n : 0;
  }

  /**
   * The auxiliary object class.
   */
  static readonly OBJECT_CLASS = OBJECT_CLASS;
  /**
   * Every attribute this module writes.
   */
  static readonly ATTRIBUTES = ATTRIBUTES;
  /**
   * The attributes withheld from every read.
   */
  static readonly SECRET_ATTRIBUTES = SECRET_ATTRIBUTES;
  /**
   * The most owners one service account may name (#600).
   */
  static readonly MAX_OWNERS = MAX_OWNERS;
  /**
   * The schema a service account adds to a person entry.
   */
  static readonly SCHEMA = SCHEMA;

  private directory: DirectoryHooks | null = null;

  /**
   * Builds the register with no directory installed.
   *
   * @param deps - the logger, error codes, and lazy reads of the policy and
   *   the destination register
   */
  constructor(private readonly deps: ServiceAccountsDeps) {
    deps.log.debug("Entering ServiceAccounts.constructor().");
    deps.log.debug("Leaving ServiceAccounts.constructor().");
  }

  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the service's own modules, with the policy and the destination
   *   register reached lazily
   */
  static defaultDeps(): ServiceAccountsDeps {
    log.debug("Entering ServiceAccounts.defaultDeps().");
    log.debug("Leaving ServiceAccounts.defaultDeps().");
    return {
      log: log,
      errorCodes: errorCodes,
      requiresOwner: function (reference, holder) {
        log.debug("Entering ServiceAccounts requiresOwner().");
        const policy = require('./service_account_policy');
        const out = !!policy.requiresOwner(
          policy.profileForReference(reference, holder));
        log.debug("Leaving ServiceAccounts requiresOwner().");
        return out;
      },
      destination: function (dn) {
        log.debug("Entering ServiceAccounts destination().");
        let destinations = null;
        try {
          // LAZY, and absent in a process that never loaded the register:
          // then nothing can be said about the DN, which `set()` refuses.
          destinations = require('./secret_destinations');
        } catch (e) {
          log.debug("Caught in ServiceAccounts destination(): " +
                    ((e && e.message) || e));
          destinations = null;
        }
        if (!destinations || typeof destinations.get !== 'function') {
          log.debug("Leaving ServiceAccounts destination(). No register.");
          return { found: null };
        }
        const row = destinations.get(dn);
        log.debug("Leaving ServiceAccounts destination(). " + !!row);
        return row ? { found: true, name: row.name,
                       problems: row.problems || [] }
          : { found: false };
      },
      callerIdentity: function (key) {
        log.debug("Entering ServiceAccounts callerIdentity().");
        // LAZY: `ownership.ts` reaches this module lazily too, and reads
        // the directory at the moment it is asked.
        const ownership = require('./ownership');
        const found = ownership.identityOf(key);
        log.debug("Leaving ServiceAccounts callerIdentity().");
        return { dn: String((found && found.dn) || ''),
                 keys: (found && found.keys) || [] };
      },
      remotePepOwnerCandidates: function () {
        log.debug("Entering ServiceAccounts remotePepOwnerCandidates().");
        // LAZY: `config` and the bootstrap name are read at the act, and
        // `admin.writeGroup` is per process — the same name in every realm,
        // resolved in the ambient realm's directory, so it is that realm's
        // own roster group.
        const config = require('./config');
        const out = [String(config.value('admin.writeGroup') || ''),
                     String(require('./bootstrap_name').current() || '')];
        log.debug("Leaving ServiceAccounts remotePepOwnerCandidates().");
        return out;
      },
      designated: function (username, owner, why) {
        log.debug("Entering ServiceAccounts designated().");
        require('./audit').audit({
          action: 'admin.service-account.set', actor: 'system',
          channel: 'internal', protocol: 'Directory', target: username,
          outcome: 'success',
          summary: 'make ' + username + ' a service account: it holds ' +
                   'REMOTE_PEPS, so it is a remote PEP\'s identity',
          detail: { owners: owner ? [owner] : [], reason: why,
                    remotePep: true } });
        // A REALM THAT KEEPS SERVICE ACCOUNTS OUT OF EVERY BROWSER ends the
        // sessions the entry still holds, as the console's own act does
        // (`admin_actions.ts`'s `serviceAccountAction()`): the next sign-in
        // would be refused, and a session already open is the same browser.
        const policy = require('./service_account_policy');
        if (!policy.allowsDoor('browser', policy.profileFor(username))) {
          try {
            require('./account_state').endEverything(username, {
              actor: 'system', channel: 'internal',
              initiatingEntity: 'policy',
              by: 'becoming a service account as a remote PEP\'s identity' });
          } catch (e) {
            log.debug("Caught in ServiceAccounts designated(): " +
                      ((e && e.message) || e));
          }
        }
        log.debug("Leaving ServiceAccounts designated().");
      }
    };
  }

  // -------------------------------------------------------------------------
  // THE PREDICATE.
  // -------------------------------------------------------------------------
  /**
   * Says whether an entry is a service account: `stsServiceAccount` TRUE.
   *
   * Accepts a stored entry, an `entryObject()` or a flat attribute map. The one
   * question every door asks; no door reads the attribute itself.
   *
   * @param entry - the entry
   * @returns true for a service account
   */
  static isServiceAccount(entry: unknown): boolean {
    log.debug("Entering ServiceAccounts.isServiceAccount().");
    const out = conceptOf(entry).serviceAccount === true;
    log.debug("Leaving ServiceAccounts.isServiceAccount(). " + out);
    return out;
  }

  // A DN as a log line may hold it.
  private shown(dn: string): string {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.shown().");
    const hooks = this.directory;
    log.debug("Leaving ServiceAccounts.shown().");
    return hooks && typeof hooks.withoutCredentialValues === 'function'
      ? hooks.withoutCredentialValues(dn) : dn;
  }

  /**
   * Installs the directory hooks; filled by the directory.
   *
   * @param hooks - the directory's hooks, or null to remove them
   */
  setDirectory(hooks: DirectoryHooks | null | undefined): void {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.setDirectory().");
    this.directory = hooks || null;
    log.debug("Leaving ServiceAccounts.setDirectory(). " +
              (this.directory ? 'Installed.' : 'Removed.'));
  }

  /**
   * Returns the installed directory hooks, so a test can put back what was
   * there.
   *
   * @returns the hooks, or null
   */
  directoryInstalled(): DirectoryHooks | null {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.directoryInstalled().");
    log.debug("Leaving ServiceAccounts.directoryInstalled().");
    return this.directory;
  }

  private read(username: unknown) {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.read().");
    const name = String(username == null ? '' : username).trim();
    if (!name || !this.directory ||
        typeof this.directory.readServiceAccount !== 'function') {
      log.debug("Leaving ServiceAccounts.read(). No store or no name.");
      return null;
    }
    let found = null;
    try {
      found = this.directory.readServiceAccount(name);
    } catch (e) {
      log.debug("Caught in ServiceAccounts.read(): " +
                ((e && e.message) || e));
      found = null;
    }
    log.debug("Leaving ServiceAccounts.read(). " + !!(found && found.found));
    return found && found.found ? found : null;
  }

  /**
   * Says whether the named entry is a service account.
   *
   * @param username - any key the directory locates an entry by
   * @returns false where there is no such entry, or no directory
   */
  isServiceAccountName(username: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.isServiceAccountName().");
    const found = this.read(username);
    const out = !!found && found.person &&
                ServiceAccounts.isServiceAccount(found.values);
    log.debug("Leaving ServiceAccounts.isServiceAccountName(). " + out);
    return out;
  }

  /**
   * Reads the named service-account policy a service account names
   * (#1240) — one entry read, the account's own.
   *
   * @param username - any key the directory locates an entry by
   * @returns the reference, trimmed and lower-cased; '' for none, and for
   *   an entry that is not a service account
   */
  policyReference(username: unknown): string {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.policyReference().");
    const found = this.read(username);
    const held = found && found.person ? conceptOf(found.values) : null;
    const out = held && held.serviceAccount === true
      ? (held.serviceAccountPolicy || '').trim().toLowerCase()
      : '';
    log.debug("Leaving ServiceAccounts.policyReference(). " + (out || 'none'));
    return out;
  }

  /**
   * Reads what a service account is: its owners, destination and rotation
   * state.
   *
   * @param username - any key the directory locates an entry by
   * @returns the facts, or null where the entry is not a service account
   */
  of(username: unknown): ServiceAccountFacts | null {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.of().");
    const found = this.read(username);
    // One concept for the whole answer: `list()` asks this of every account.
    const held = found && found.person ? conceptOf(found.values) : null;
    if (!held || held.serviceAccount !== true) {
      log.debug("Leaving ServiceAccounts.of(). Not a service account.");
      return null;
    }
    // EVERY OWNER, resolved (#600). A value that no longer names a person or
    // a group — an owner deleted since — is kept with an empty kind, so the
    // page can say so and a Save can take it off; it is never dropped here.
    const self = this;
    const owners = (held.owners || [])
      .map(function (one) {
        return one.trim();
      })
      .filter(function (one) {
        return !!one;
      })
      .map(function (dn) {
        const resolved = self.directory &&
                         typeof self.directory.resolveOwner === 'function'
          ? self.directory.resolveOwner(dn) : null;
        const kind = resolved && (resolved.kind === 'person' ||
                                  resolved.kind === 'group')
          ? resolved.kind : '';
        return { dn: kind ? resolved.dn : dn, kind: kind,
                 name: kind ? resolved.name : '' };
      });
    const out: ServiceAccountFacts = {
      username: found.username,
      dn: found.dn,
      serviceAccount: true,
      owners: owners,
      destination: held.secretDestination || '',
      secretName: held.secretName || '',
      rotatedAt: held.passwordRotatedAt || '',
      previousPasswordExpires:
        ServiceAccounts.timeFrom(held.previousPasswordExpires),
      rotation: {
        failures: ServiceAccounts.countFrom(held.rotationFailures),
        lastError: held.rotationLastError || '',
        lastAttempt: ServiceAccounts.timeFrom(held.rotationLastAttempt)
      },
      ownerProtected: held.ownerProtected === true,
      policy: (held.serviceAccountPolicy || '').trim().toLowerCase(),
      target: ServiceAccounts.targetOf(held.rotationTarget)
    };
    log.debug("Leaving ServiceAccounts.of().");
    return out;
  }

  /**
   * Lists every service account in the ambient realm.
   *
   * @returns their facts, in name order
   */
  list(): ServiceAccountFacts[] {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.list().");
    if (!this.directory ||
        typeof this.directory.serviceAccountNames !== 'function') {
      log.debug("Leaving ServiceAccounts.list(). No store.");
      return [];
    }
    const out = this.directory.serviceAccountNames().slice().sort()
      .map((name) => this.of(name))
      .filter(function (one) {
        return !!one;
      });
    log.debug("Leaving ServiceAccounts.list(). " + out.length);
    return out;
  }

  /**
   * Returns the names of every service account in the ambient realm, read
   * without building each one's facts — for a people list's tag and filter.
   *
   * @returns the usernames
   */
  names(): string[] {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.names().");
    const out = this.directory &&
                typeof this.directory.serviceAccountNames === 'function'
      ? this.directory.serviceAccountNames() : [];
    log.debug("Leaving ServiceAccounts.names(). " + out.length);
    return out;
  }

  /**
   * `names()`, asked of the directory asynchronously (#798). A directory
   * without the asynchronous hook is asked `names()`'s question.
   *
   * @returns a promise of the usernames
   */
  async namesAsync(): Promise<string[]> {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.namesAsync().");
    const directory = this.directory;
    if (directory &&
        typeof directory.serviceAccountNamesAsync === 'function') {
      const out = await directory.serviceAccountNamesAsync();
      log.debug("Leaving ServiceAccounts.namesAsync(). " + out.length);
      return out;
    }
    const out = directory &&
                typeof directory.serviceAccountNames === 'function'
      ? directory.serviceAccountNames() : [];
    log.debug("Leaving ServiceAccounts.namesAsync(). " + out.length);
    return out;
  }

  /**
   * Says whether a secret at a destination is one a service account's
   * rotation writes — what `secret_destinations.testPush()` asks before it
   * writes a canary, so a test can never overwrite a live password.
   *
   * @param destination - the destination's DN
   * @param secretName - the secret's name or path
   * @returns true when a service account in this realm names that pair
   */
  secretNameInUse(destination: string, secretName: string): boolean {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.secretNameInUse().");
    const dn = String(destination || '').replace(/\s*,\s*/g, ',')
      .toLowerCase();
    const name = String(secretName || '');
    const out = this.list().some(function (one) {
      return one.secretName === name &&
             one.destination.replace(/\s*,\s*/g, ',').toLowerCase() === dn;
    });
    log.debug("Leaving ServiceAccounts.secretNameInUse(). " + out);
    return out;
  }

  // -------------------------------------------------------------------------
  // A REMOTE PEP'S IDENTITY IS A SERVICE ACCOUNT (#1760, rcbj: "The user that
  // a remote PEP uses to map its client cert to and connect to the STS needs
  // to be flagged as a service account. The realm admin can be listed as the
  // owner.")
  //
  // The entry a remote PEP's client certificate resolves to is a PERSON
  // entry holding REMOTE_PEPS (`roles.remotePepGroup`), and it is a program's
  // identity, not a person's. So the moment an entry is put in that group it
  // is made a service account, owned by the realm's administrators:
  //
  //   * ONE CHOKEPOINT: `ldap/ldap_server.js`'s `noteMembershipChange()`,
  //     which every write of a group's members tells — the console's and the
  //     API's add-member, an LDAP add, modify or modifyDN, a bulk import —
  //     asks `designateRemotePep()` of each PERSON who JOINED the group. An
  //     application holding REMOTE_PEPS is already a non-human identity of
  //     its own kind and is left alone; so is anybody already a service
  //     account, whose owners an administrator chose.
  //   * THE SEED AND EVERY ENTRY THAT PREDATES THIS: `designateRemotePeps()`,
  //     every person in the realm's group at once, called at startup right
  //     after the realm's bootstrap administrator is seeded (`server.js`,
  //     inside the bootstrap claim) and when a realm is created — the seed's
  //     own group write is not told (`origin: 'seed'`), because the
  //     administrator who is to own it does not exist yet at that point.
  //
  // THE OWNER is the realm's Admin Write group (`admin.writeGroup`, the
  // realm's own roster), which outlives any one administrator; where the
  // realm has none yet, its bootstrap administrator. Neither is a DEFERRAL
  // (STS-SVCACCT-0051), never an ownerless write, whatever `requireOwner`
  // says: the flag and its owner are one write, because a service account
  // always keeps an owner and is never made a person again. The next start
  // or the next membership change tries again. Nothing here changes an
  // entry that is a service account already, and nothing here clears one.
  //
  // THE DOORS. A remote PEP authenticates by mutual TLS and its certificate
  // is NAMED to the entry (`xacml.ts`'s `callerIdentity()`); the REMOTE_PEPS
  // question is `roles.rolesOf()` and the access policy. Neither asks a
  // service-account door — those are asked of a PASSWORD
  // (`credentials.verifyPrepare()`) and of a BROWSER session
  // (`authn.startSession()`) — so the PEP's connection is unchanged, and a
  // browser sign-in as the entry is refused, which is the point.
  //
  // ROTATION. The entry names no push destination, so the rotation job skips
  // it without a line above debug (`service_account_rotation.ts`'s
  // `rotateDue()`): there is no password to rotate.
  // -------------------------------------------------------------------------

  /**
   * Reads a remote PEP's identity entry as the PEP page shows it: who it is,
   * whether it is a service account, and its owners.
   *
   * @param key - the entry's DN, or any key the directory locates it by
   * @returns the facts, or null where no person entry answers to the key
   */
  identityOf(key: unknown): { username: string; dn: string;
                              serviceAccount: boolean;
                              owners: ServiceAccountOwner[] } | null {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.identityOf().");
    const found = this.read(key);
    if (!found || !found.person) {
      log.debug("Leaving ServiceAccounts.identityOf(). No person.");
      return null;
    }
    const facts = this.of(found.dn);
    log.debug("Leaving ServiceAccounts.identityOf(). " + !!facts);
    return { username: found.username, dn: found.dn,
             serviceAccount: !!facts, owners: facts ? facts.owners : [] };
  }

  // The owner a remote PEP's identity is given: the realm's Admin Write
  // group where it exists, else its bootstrap administrator, else none.
  private remotePepOwner(selfDn: string): ServiceAccountOwner | null {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.remotePepOwner().");
    const candidates = typeof this.deps.remotePepOwnerCandidates === 'function'
      ? this.deps.remotePepOwnerCandidates() : [];
    for (const one of candidates) {
      const text = String(one || '').trim();
      if (!text || !this.directory ||
          typeof this.directory.resolveOwner !== 'function') {
        continue;
      }
      const owner = this.directory.resolveOwner(text);
      if ((owner.kind === 'group' || owner.kind === 'person') &&
          owner.dn.toLowerCase() !== String(selfDn || '').toLowerCase()) {
        log.debug("Leaving ServiceAccounts.remotePepOwner(). " + owner.dn);
        return { dn: owner.dn, kind: owner.kind, name: owner.name };
      }
    }
    log.debug("Leaving ServiceAccounts.remotePepOwner(). None.");
    return null;
  }

  /**
   * Makes a remote PEP's identity — a person holding REMOTE_PEPS — a service
   * account owned by the realm's administrators (#1760). An entry that is a
   * service account already, or no person, is left as it is.
   *
   * @param key - the entry's DN, or any key the directory locates it by
   * @param why - what asked, for the log and the audit row
   * @returns `{ ok, changed, deferred?, code?, username?, owner? }`
   */
  designateRemotePep(key: unknown, why?: string) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering ServiceAccounts.designateRemotePep().");
    const found = this.read(key);
    if (!found || !found.person) {
      log.debug("Leaving ServiceAccounts.designateRemotePep(). No person.");
      return { ok: true, changed: false, skipped: 'not a person' };
    }
    if (ServiceAccounts.isServiceAccount(found.values)) {
      log.debug("Leaving ServiceAccounts.designateRemotePep(). Already one.");
      return { ok: true, changed: false, username: found.username };
    }
    // NEVER AN OWNERLESS WRITE, WHATEVER `requireOwner` SAYS: a service
    // account always keeps at least one owner and cannot be made a person
    // again (rcbj, `fix/service-account-irreversible`), so the flag and its
    // owner go in ONE write or not at all.
    const owner = this.remotePepOwner(found.dn);
    if (!owner) {
      log.warn(errorCodes.tag('STS-SVCACCT-0051') + 'service_accounts: ' +
               found.username + ' holds REMOTE_PEPS and is not yet a ' +
               'service account: this realm has no Admin Write group and no ' +
               'bootstrap administrator to own it. It is tried again at the ' +
               'next start and the next change to the group.');
      log.debug("Leaving ServiceAccounts.designateRemotePep(). Deferred.");
      return { ok: false, changed: false, deferred: true,
               code: 'STS-SVCACCT-0051', username: found.username };
    }
    const done: any = this.set(found.dn, {
      serviceAccount: true, owners: [owner.dn] });
    if (!done.ok) {
      log.warn(errorCodes.tag('STS-SVCACCT-0052') + 'service_accounts: ' +
               found.username + ' holds REMOTE_PEPS and could not be made a ' +
               'service account: ' + ((done.errors || []).join(' ') ||
                                      'the directory refused the write') +
               '.');
      log.debug("Leaving ServiceAccounts.designateRemotePep(). Refused.");
      return { ok: false, changed: false, code: 'STS-SVCACCT-0052',
               username: found.username };
    }
    log.info('service_accounts: ' + found.username + ' holds REMOTE_PEPS, ' +
             'so it is now a service account, owned by ' +
             this.shown(owner.dn) + ' (' +
             (why || 'a remote PEP\'s identity') + ').');
    if (typeof this.deps.designated === 'function') {
      this.deps.designated(found.username, owner.dn, String(why || ''));
    }
    log.debug("Leaving ServiceAccounts.designateRemotePep(). Flagged.");
    return { ok: true, changed: true, username: found.username,
             owner: owner.dn };
  }

  // -------------------------------------------------------------------------
  // THE SERVICE'S OWN DATABASE LOGIN IS A SERVICE ACCOUNT (#2412, ASVS 5.0.0
  // 13.3.4; rcbj: "use the service account password rotation mechanism for
  // the database password"). `common/database_login.ts` provisions it: a
  // person entry in the default realm, owned as a remote PEP's identity is
  // (the realm's Admin Write group, else its bootstrap administrator, in the
  // same write as the flag), naming the destination the password is pushed
  // to, `stsRotationTarget: database-login`, and the named profile it
  // rotates on. Idempotent: what is already so is left, and an owner an
  // administrator added is kept.
  // -------------------------------------------------------------------------
  /**
   * Makes `username` the database login's service account, or brings it up
   * to date (#2412).
   *
   * @param username - the account
   * @param given - `destination` (the destination's DN), `secretName` and
   *   `policy` (the named profile it rotates on, '' for `default`)
   * @returns `{ ok, changed }`, or `{ ok: false, code, error, deferred? }`
   */
  designateDatabaseLogin(username: unknown,
                         given: { destination: string; secretName: string;
                                  policy?: string }) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering ServiceAccounts.designateDatabaseLogin().");
    const found = this.read(username);
    if (!found || !found.person) {
      log.debug("Leaving ServiceAccounts.designateDatabaseLogin(). No " +
                "person.");
      return errorCodes.mark({ ok: false, code: 'STS-SVCACCT-0075',
        error: 'there is no person entry "' + String(username || '') +
               '" to make the database login' }, 'STS-SVCACCT-0075');
    }
    let changed = false;
    const facts = this.of(found.dn);
    const owners = facts ? facts.owners.map(function (one) {
      return one.dn;
    }).filter(Boolean) : [];
    if (!owners.length) {
      const owner = this.remotePepOwner(found.dn);
      if (owner) {
        owners.push(owner.dn);
      }
    }
    if (!facts && !owners.length) {
      log.debug("Leaving ServiceAccounts.designateDatabaseLogin(). " +
                "Deferred.");
      return errorCodes.mark({ ok: false, deferred: true,
        code: 'STS-SVCACCT-0075',
        error: 'this realm has no Admin Write group and no bootstrap ' +
               'administrator to own the database login' },
                             'STS-SVCACCT-0075');
    }
    if (!facts || facts.destination !== given.destination ||
        facts.secretName !== given.secretName) {
      const done: any = this.set(found.dn, {
        serviceAccount: true, owners: owners,
        destination: given.destination, secretName: given.secretName });
      if (!done.ok) {
        log.debug("Leaving ServiceAccounts.designateDatabaseLogin(). " +
                  "Refused.");
        return errorCodes.mark({ ok: false, code: 'STS-SVCACCT-0075',
          error: (done.errors || []).join(' ') ||
                 'the directory refused the write' }, 'STS-SVCACCT-0075');
      }
      changed = true;
    }
    const now = this.of(found.dn);
    const policy = String(given.policy || '').trim().toLowerCase();
    if (now && (now.target !== 'database-login' || now.policy !== policy)) {
      if (!this.writeState(found.dn, {
        stsRotationTarget: 'database-login',
        stsServiceAccountPolicy: policy || null })) {
        log.debug("Leaving ServiceAccounts.designateDatabaseLogin(). Not " +
                  "written.");
        return errorCodes.mark({ ok: false, code: 'STS-SVCACCT-0075',
          error: 'the directory refused the write of the rotation target' },
                               'STS-SVCACCT-0075');
      }
      changed = true;
    }
    log.debug("Leaving ServiceAccounts.designateDatabaseLogin(). " + changed);
    return { ok: true, changed: changed, username: found.username };
  }

  /**
   * Makes every person in the ambient realm's REMOTE_PEPS group a service
   * account (#1760): the seed's identity and every entry put in the group
   * before this existed. Idempotent; called at startup after the realm's
   * bootstrap administrator is seeded, and when a realm is created.
   *
   * @param why - what asked
   * @returns counts: `members`, `flagged`, `already`, `deferred`, `failed`
   */
  designateRemotePeps(why?: string) {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.designateRemotePeps().");
    const out = { members: 0, flagged: 0, already: 0, deferred: 0,
                  failed: 0 };
    const members = this.directory &&
                    typeof this.directory.remotePepMembers === 'function'
      ? this.directory.remotePepMembers() : [];
    for (const dn of members) {
      out.members += 1;
      const one: any = this.designateRemotePep(dn, why);
      if (one.changed) {
        out.flagged += 1;
      } else if (one.deferred) {
        out.deferred += 1;
      } else if (!one.ok) {
        out.failed += 1;
      } else if (!one.skipped) {
        out.already += 1;
      }
    }
    log.debug("Leaving ServiceAccounts.designateRemotePeps(). " +
              JSON.stringify(out));
    return out;
  }

  // -------------------------------------------------------------------------
  // SETTING THE FLAG.
  // -------------------------------------------------------------------------
  private refusal(code: string, message: string): Refusal {
    const { log, errorCodes } = this.deps;
    log.debug("Entering ServiceAccounts.refusal(). " + code);
    log.debug("Leaving ServiceAccounts.refusal().");
    return errorCodes.mark({ ok: false, errors: [message] }, code);
  }

  private truthy(value: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.truthy().");
    log.debug("Leaving ServiceAccounts.truthy().");
    return value === true || ['true', 'on', '1', 'yes'].indexOf(
      String(value == null ? '' : value).trim().toLowerCase()) >= 0;
  }

  /**
   * Checks what would make an entry a service account, without writing: the
   * owners (each a person or a group in this realm, never `selfDn`; at most
   * MAX_OWNERS; at least one while the policy's `requireOwner` is on), and
   * the destination with the secret's name, both or neither. Asked by
   * `set()`, and by the console's and the API's create BEFORE the person
   * exists, so a refused account is never left behind as an ordinary person.
   *
   * @param given - `owners` (an array, or one per line), `destination`,
   *   `secretName`
   * @param selfDn - the account's own DN, or '' for one not created yet
   * @returns `{ ok: true, owners, destination, secretName }`, or a refusal
   */
  check(given: Record<string, any>, selfDn?: string) {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.check().");
    const body = given || {};
    // THE OWNERS (#600): each a person or a group in this realm, never the
    // account itself, each once — two spellings of one entry (a username and
    // its DN) are one owner, kept in the order first given.
    const named = ownersGivenOf(body) || [];
    const owners: ServiceAccountOwner[] = [];
    const seen: Record<string, boolean> = {};
    for (const ownerGiven of named) {
      const owner = this.directory &&
                    typeof this.directory.resolveOwner === 'function'
        ? this.directory.resolveOwner(ownerGiven)
        : { kind: '', dn: '', name: '' };
      if (owner.kind !== 'person' && owner.kind !== 'group') {
        log.debug("Leaving ServiceAccounts.check(). An owner names nobody.");
        return this.refusal('STS-SVCACCT-0024', '"' +
          ownerGiven.slice(0, 128) + '" is neither a person nor a group in ' +
          'this realm, so it cannot own a service account.');
      }
      if (owner.dn.toLowerCase() === String(selfDn || '').toLowerCase()) {
        log.debug("Leaving ServiceAccounts.check(). The account owns itself.");
        return this.refusal('STS-SVCACCT-0025', 'A service account cannot ' +
          'own itself: the owner is who answers for it.');
      }
      const key = owner.dn.toLowerCase().replace(/\s*,\s*/g, ',');
      if (!seen[key]) {
        seen[key] = true;
        owners.push({ dn: owner.dn, kind: owner.kind, name: owner.name });
      }
    }
    if (owners.length > MAX_OWNERS) {
      log.debug("Leaving ServiceAccounts.check(). Too many owners.");
      return this.refusal('STS-SVCACCT-0031', 'A service account may name ' +
        'at most ' + MAX_OWNERS + ' owners, and ' + owners.length + ' were ' +
        'given. Make a group of them and name the group.');
    }
    // THE ACCOUNT'S OWN POLICY decides whether an owner is required
    // (#1240): the reference the caller is about to write (`policy`, a
    // create's), else the one already on the entry.
    // Read off the entry whether or not it is one yet: a person being made
    // one by a create already carries the reference the create wrote.
    const onEntry = selfDn ? this.read(selfDn) : null;
    const reference = body.policy !== undefined && body.policy !== null
      ? String(body.policy)
      : (onEntry ? conceptOf(onEntry.values).serviceAccountPolicy || '' : '');
    if (!owners.length &&
        this.deps.requiresOwner(reference, String(selfDn || ''))) {
      log.debug("Leaving ServiceAccounts.check(). No owner.");
      return this.refusal('STS-SVCACCT-0023', 'This realm\'s ' +
        'service-account policy requires an owner — a person or a group ' +
        'answerable for the account. Name at least one in `owners`.');
    }
    // THE DESTINATION AND THE SECRET'S NAME, both or neither.
    const destination = String(body.destination == null ? ''
                                 : body.destination).trim();
    const secretName = String(body.secretName == null ? ''
                                : body.secretName).trim();
    if (!!destination !== !!secretName) {
      log.debug("Leaving ServiceAccounts.check(). Half a destination.");
      return this.refusal('STS-SVCACCT-0026', 'A push destination and the ' +
        'secret\'s name there go together: name both, or neither.');
    }
    if (secretName && (secretName.length > MAX_SECRET_NAME ||
                       /[\u0000-\u001f\u007f\s]/.test(secretName))) {
      log.debug("Leaving ServiceAccounts.check(). An unusable secret name.");
      return this.refusal('STS-SVCACCT-0028', 'The secret\'s name must be ' +
        'at most ' + MAX_SECRET_NAME + ' characters with no spaces or ' +
        'control characters.');
    }
    if (destination) {
      const row = this.deps.destination(destination);
      if (row.found !== true) {
        log.debug("Leaving ServiceAccounts.check(). Not a destination.");
        return this.refusal('STS-SVCACCT-0029', row.found === null
          ? 'The push destination register is not loaded in this process, ' +
            'so "' + destination.slice(0, 128) + '" cannot be checked.'
          : '"' + destination.slice(0, 128) + '" is not a push destination ' +
            'in this realm. A destination is an application entry ' +
            'registered under Directory → Secret destinations.');
      }
    }
    log.debug("Leaving ServiceAccounts.check(). Allowed.");
    return { ok: true as const, owners: owners, destination: destination,
             secretName: secretName };
  }

  /**
   * Says whether changing a service account's owners from `before` to
   * `after` breaks rule 2 or rule 3 of an irreversible service account
   * (rcbj, 2026-11-15): no change may leave an account that named an owner
   * with none, and the caller may not take themselves off — their own DN,
   * or the group that was their only way of owning it. Asked by `set()` and
   * by the directory's LDAP modify, each with its own codes.
   *
   * @param before - the owner DNs the account names now
   * @param after - the owner DNs it would name
   * @param caller - who is asking: a username or a DN; '' for nobody known
   *   (development's open API, a client's own token, an anonymous bind)
   * @param door - `api` or `ldap`, whose codes the refusal carries
   * @returns `{ code, message }`, or null where the change is allowed
   */
  ownerChangeRefusal(before: string[], after: string[], caller: unknown,
                     door?: string): { code: string; message: string } | null {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.ownerChangeRefusal().");
    const codes = door === 'ldap' ? OWNER_RULE_CODES.ldap
                                  : OWNER_RULE_CODES.api;
    const was = (before || []).map(dnKeyOf).filter(Boolean);
    const now = (after || []).map(dnKeyOf).filter(Boolean);
    if (was.length && !now.length) {
      log.debug("Leaving ServiceAccounts.ownerChangeRefusal(). No owner " +
                "would remain.");
      return { code: codes.lastOwner, message: 'A service account always ' +
        'keeps at least one owner once it has one: this change would take ' +
        'away the last. Add another owner first, then remove this one.' };
    }
    const who = String(caller == null ? '' : caller).trim();
    if (!who) {
      log.debug("Leaving ServiceAccounts.ownerChangeRefusal(). Allowed; no " +
                "caller known.");
      return null;
    }
    let identity = { dn: '', keys: [] as string[] };
    if (typeof this.deps.callerIdentity === 'function') {
      try {
        identity = this.deps.callerIdentity(who) || identity;
      } catch (e) {
        // A directory that cannot say who the caller is leaves only the
        // caller's own name to compare, which is the plain case below.
        log.debug("Caught in ServiceAccounts.ownerChangeRefusal(): " +
                  ((e && e.message) || e));
      }
    }
    // THE CALLER'S OWN DN: what the directory resolved, and the caller as
    // given when it is a DN itself (an LDAP bind that names no person).
    const selfKeys = [identity.dn, who.indexOf('=') > 0 ? who : '']
      .map(dnKeyOf).filter(Boolean);
    const removed = was.filter(function (key) {
      return now.indexOf(key) < 0;
    });
    if (removed.some(function (key) {
      return selfKeys.indexOf(key) >= 0;
    })) {
      log.debug("Leaving ServiceAccounts.ownerChangeRefusal(). The caller " +
                "would remove themselves.");
      return { code: codes.self, message: 'An owner cannot remove ' +
        'themselves from a service account\'s owners. Another ' +
        'administrator may.' };
    }
    const mine = (identity.keys || []).map(dnKeyOf).concat(selfKeys);
    const ownsBefore = was.some(function (key) {
      return mine.indexOf(key) >= 0;
    });
    const ownsAfter = now.some(function (key) {
      return mine.indexOf(key) >= 0;
    });
    if (ownsBefore && !ownsAfter) {
      log.debug("Leaving ServiceAccounts.ownerChangeRefusal(). The caller " +
                "would remove the group they own it through.");
      return { code: codes.selfGroup, message: 'This would take off the ' +
        'only group through which you own this service account, and an ' +
        'owner cannot remove themselves. Another administrator may.' };
    }
    log.debug("Leaving ServiceAccounts.ownerChangeRefusal(). Allowed.");
    return null;
  }

  /**
   * Makes a person a service account, or changes one. A service account is
   * never made a person again (rcbj, 2026-11-15): `serviceAccount` false on
   * one is refused, STS-SVCACCT-0060; on an ordinary person it changes
   * nothing. Deleting the entry is the only way an account ends. `owners` —
   * the WHOLE list, which replaces what the account names; each a DN,
   * username or group name, at least one while the policy's `requireOwner`
   * is on (#600) — and `destination` (an application entry's DN) with
   * `secretName`, both or neither. On a service account the owners may
   * not become none, nor may the caller take themselves off
   * (`ownerChangeRefusal()`).
   *
   * @param username - the person
   * @param given - `serviceAccount`, `owners`, `destination`, `secretName`
   * @param opts - `caller`, the username of the person asking, from the
   *   verified token and never from a request body; absent for nobody known
   * @returns `{ ok: true, account, changed }`, or a refusal with a code
   */
  set(username: unknown, given: Record<string, any>,
      opts?: { caller?: string }) {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.set().");
    const body = given || {};
    const found = this.read(username);
    if (!this.directory ||
        typeof this.directory.writeServiceAccount !== 'function') {
      log.debug("Leaving ServiceAccounts.set(). No store.");
      return this.refusal('STS-SVCACCT-0020', 'There is no directory in ' +
        'this process to keep a service account in.');
    }
    if (!found) {
      log.debug("Leaving ServiceAccounts.set(). Nobody by that name.");
      return this.refusal('STS-SVCACCT-0021', 'There is nobody called "' +
        String(username || '').slice(0, 64) + '" in this realm\'s ' +
        'directory.');
    }
    if (!found.person) {
      log.debug("Leaving ServiceAccounts.set(). Not a person.");
      return this.refusal('STS-SVCACCT-0022', found.dn + ' is not a ' +
        'person entry. A service account is a person entry with a flag; an ' +
        'application is already a non-human identity of its own kind.');
    }
    const was = ServiceAccounts.isServiceAccount(found.values);
    const caller = String((opts && opts.caller) || '');
    if (!this.truthy(body.serviceAccount) && was) {
      // RULE 1: ONCE A SERVICE ACCOUNT, ALWAYS ONE.
      log.debug("Leaving ServiceAccounts.set(). A service account is not " +
                "made a person again.");
      return this.refusal(OWNER_RULE_CODES.api.cleared, found.username +
        ' is a service account, and a service account cannot be made an ' +
        'ordinary person again. Delete the entry to end the account.');
    }
    // The owners it names now, for rules 2 and 3.
    const ownersBefore = was
      ? (conceptOf(found.values).owners || []).map(function (one) {
        return one.trim();
      }).filter(Boolean)
      : [];
    if (was && ownersBefore.length && !(ownersGivenOf(body) || []).length) {
      // RULE 2, asked before `check()` so that its `requireOwner` refusal
      // does not stand in for this one.
      const none = this.ownerChangeRefusal(ownersBefore, [], caller, 'api');
      if (none) {
        log.debug("Leaving ServiceAccounts.set(). No owner would remain.");
        return this.refusal(none.code, none.message);
      }
    }
    if (!this.truthy(body.serviceAccount)) {
      const changes: Record<string, string | string[] | null> = {};
      ATTRIBUTES.forEach(function (name) {
        changes[name] = null;
      });
      if (!this.directory.writeServiceAccount(found.dn, changes)) {
        log.debug("Leaving ServiceAccounts.set(). The clear was not written.");
        return this.refusal('STS-SVCACCT-0027', 'The directory would not ' +
          'write ' + found.dn + '.');
      }
      log.info('service_accounts: ' + found.username + ' is ' +
               (was ? 'no longer' : 'still not') + ' a service account.');
      log.debug("Leaving ServiceAccounts.set(). Cleared.");
      return { ok: true, account: null, changed: was,
               username: found.username };
    }
    const checked = this.check(body, found.dn);
    if (checked.ok !== true) {
      log.debug("Leaving ServiceAccounts.set(). Refused by the checks.");
      return checked;
    }
    const owners = checked.owners;
    if (was) {
      const ownerRefusal = this.ownerChangeRefusal(ownersBefore,
        owners.map(function (one) {
          return one.dn;
        }), caller, 'api');
      if (ownerRefusal) {
        log.debug("Leaving ServiceAccounts.set(). Refused by the owner " +
                  "rules.");
        return this.refusal(ownerRefusal.code, ownerRefusal.message);
      }
    }
    const destination = checked.destination;
    const secretName = checked.secretName;
    const changes: Record<string, string | string[] | null> = {
      stsServiceAccount: 'TRUE',
      stsServiceAccountOwner: owners.length
        ? owners.map(function (one) {
          return one.dn;
        })
        : null,
      stsSecretDestination: destination || null,
      stsSecretName: secretName || null
    };
    if (!this.directory.writeServiceAccount(found.dn, changes)) {
      log.debug("Leaving ServiceAccounts.set(). Not written.");
      return this.refusal('STS-SVCACCT-0027', 'The directory would not ' +
        'write ' + found.dn + '.');
    }
    log.info('service_accounts: ' + found.username + ' is ' +
             (was ? 'still' : 'now') + ' a service account, owned by ' +
             (owners.length ? owners.map((one) => {
               return this.shown(one.dn);
             }).join('; ') : 'nobody') + (destination ? ', pushing to ' +
             destination : '') + '.');
    log.debug("Leaving ServiceAccounts.set(). Written.");
    return { ok: true, account: this.of(found.dn), changed: !was,
             username: found.username };
  }

  /**
   * Adds one owner to a service account, writing at once (#602, rcbj: "The
   * owners table should be automatically saved after the user clicks add").
   * The destination and the rest of the list are kept; an owner already on
   * the list is `ok` with `changed: false`.
   *
   * @param username - the service account
   * @param owner - a DN, username or group name
   * @param opts - `caller`, as `set()` takes it
   * @returns `{ ok: true, account, changed }`, or a refusal with a code
   */
  addOwner(username: unknown, owner: unknown, opts?: { caller?: string }) {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.addOwner().");
    const facts = this.of(username);
    if (!facts) {
      log.debug("Leaving ServiceAccounts.addOwner(). Not a service account.");
      return this.notOne(username);
    }
    const before = facts.owners.length;
    const done = this.set(facts.dn, {
      serviceAccount: true,
      owners: facts.owners.map(function (one) {
        return one.dn;
      }).concat([String(owner == null ? '' : owner)]),
      destination: facts.destination, secretName: facts.secretName }, opts);
    log.debug("Leaving ServiceAccounts.addOwner(). " + !!done.ok);
    return done.ok ? Object.assign({}, done, {
      changed: (done as any).account.owners.length !== before }) : done;
  }

  /**
   * Marks a service account closed to its owners, or opens it again (#607,
   * rcbj's decision 4), writing at once and keeping everything else.
   *
   * @param username - the service account
   * @param flag - true closes it to its owners
   * @returns `{ ok: true, account, changed }`, or a refusal with a code
   */
  setOwnerProtected(username: unknown, flag: unknown) {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.setOwnerProtected().");
    const facts = this.of(username);
    if (!facts) {
      log.debug("Leaving ServiceAccounts.setOwnerProtected(). Not an " +
                "account.");
      return this.notOne(username);
    }
    const wanted = flag === true;
    if (facts.ownerProtected === wanted) {
      log.debug("Leaving ServiceAccounts.setOwnerProtected(). Unchanged.");
      return { ok: true, account: facts, changed: false,
               username: facts.username };
    }
    if (!this.directory.writeServiceAccount(facts.dn,
          { stsOwnerProtected: wanted ? 'TRUE' : null })) {
      log.debug("Leaving ServiceAccounts.setOwnerProtected(). Not written.");
      return this.refusal('STS-SVCACCT-0027', 'The directory would not ' +
        'write ' + facts.dn + '.');
    }
    log.debug("Leaving ServiceAccounts.setOwnerProtected(). Written.");
    return { ok: true, account: this.of(facts.dn), changed: true,
             username: facts.username };
  }

  /**
   * Takes one owner off a service account, writing at once (#602). Refused
   * for a value that is not one of its owners, and — through `set()` — for
   * the last owner, whatever the policy says, and for the caller themselves
   * (`ownerChangeRefusal()`).
   *
   * @param username - the service account
   * @param owner - the owner's DN, as the account lists it
   * @param opts - `caller`, as `set()` takes it
   * @returns `{ ok: true, account, changed: true }`, or a refusal with a code
   */
  removeOwner(username: unknown, owner: unknown,
              opts?: { caller?: string }) {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.removeOwner().");
    const facts = this.of(username);
    if (!facts) {
      log.debug("Leaving ServiceAccounts.removeOwner(). Not a service " +
                "account.");
      return this.notOne(username);
    }
    const comparable = function (dn) {
      log.debug("Entering comparable().");
      log.debug("Leaving comparable().");
      return String(dn || '').trim().toLowerCase().replace(/\s*,\s*/g, ',');
    };
    const wanted = comparable(owner);
    const kept = facts.owners.filter(function (one) {
      return comparable(one.dn) !== wanted;
    });
    if (kept.length === facts.owners.length) {
      log.debug("Leaving ServiceAccounts.removeOwner(). Not an owner.");
      return this.refusal('STS-SVCACCT-0032', '"' +
        String(owner == null ? '' : owner).slice(0, 128) + '" is not one ' +
        'of ' + facts.username + '\'s owners.');
    }
    const done = this.set(facts.dn, {
      serviceAccount: true,
      owners: kept.map(function (one) {
        return one.dn;
      }),
      destination: facts.destination, secretName: facts.secretName }, opts);
    log.debug("Leaving ServiceAccounts.removeOwner(). " + !!done.ok);
    return done.ok ? Object.assign({}, done, { changed: true }) : done;
  }

  /**
   * Sets a service account's push destination and the secret's name there,
   * writing at once and keeping the owners (#602, rcbj: a destination picked
   * from the search is "automatically set and saved"). Both empty clears
   * them; one without the other is refused, as `set()` refuses it.
   *
   * @param username - the service account
   * @param destination - the destination's DN, or ''
   * @param secretName - the secret's name or path, or ''
   * @returns `{ ok: true, account, changed }`, or a refusal with a code
   */
  setDestination(username: unknown, destination: unknown,
                 secretName: unknown) {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.setDestination().");
    const facts = this.of(username);
    if (!facts) {
      log.debug("Leaving ServiceAccounts.setDestination(). Not a service " +
                "account.");
      return this.notOne(username);
    }
    const done = this.set(facts.dn, {
      serviceAccount: true,
      owners: facts.owners.map(function (one) {
        return one.dn;
      }),
      destination: String(destination == null ? '' : destination).trim(),
      secretName: String(secretName == null ? '' : secretName).trim() });
    log.debug("Leaving ServiceAccounts.setDestination(). " + !!done.ok);
    return done.ok ? Object.assign({}, done, {
      changed: (done as any).account.destination !== facts.destination ||
               (done as any).account.secretName !== facts.secretName })
      : done;
  }

  private notOne(username: unknown) {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.notOne().");
    log.debug("Leaving ServiceAccounts.notOne().");
    return this.refusal('STS-SVCACCT-0033', '"' +
      String(username || '').slice(0, 64) + '" is not a service account ' +
      'in this realm, so it has no owners or destination to change.');
  }

  // -------------------------------------------------------------------------
  // THE ROTATION'S STATE (P4). Written through the same hook as the flag, so
  // there is one writer of these attributes.
  // -------------------------------------------------------------------------
  private writeState(username: unknown,
                     changes: Record<string, string | string[] | null>):
      boolean {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.writeState().");
    const found = this.read(username);
    if (!found || !this.directory ||
        typeof this.directory.writeServiceAccount !== 'function' ||
        !ServiceAccounts.isServiceAccount(found.values)) {
      log.debug("Leaving ServiceAccounts.writeState(). Not a service " +
                "account.");
      return false;
    }
    const out = !!this.directory.writeServiceAccount(found.dn, changes);
    log.debug("Leaving ServiceAccounts.writeState(). " + out);
    return out;
  }

  /**
   * Returns the previous password's hash while it is still accepted.
   *
   * @param username - the account
   * @param nowMs - the time to compare with; now when omitted
   * @returns the hash and its expiry, or null outside the window
   */
  previousPassword(username: unknown, nowMs?: number):
      { hash: string; expires: number } | null {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.previousPassword().");
    const found = this.read(username);
    // The hash is the concept's secret, named where it is compared (#1390).
    const held = found ? conceptOf(found.values, ['previousPassword']) : null;
    if (!held || held.serviceAccount !== true) {
      log.debug("Leaving ServiceAccounts.previousPassword(). Not one.");
      return null;
    }
    const hash = held.previousPassword || '';
    const expires = Number(held.previousPasswordExpires) || 0;
    // THE EXPIRY IS ASKED HERE, AT THE READ (correctness, not housekeeping —
    // the root CLAUDE.md's rule): a hash the clean-up job has not reached yet
    // is never accepted after its time.
    const live = !!hash && expires > (nowMs === undefined ? Date.now()
                                                          : nowMs);
    log.debug("Leaving ServiceAccounts.previousPassword(). " + live);
    return live ? { hash: hash, expires: expires } : null;
  }

  /**
   * Records a rotation that was committed: the previous hash kept until
   * `expires`, the time, and the failure count reset.
   *
   * @param username - the account
   * @param previousHash - the hash the rotation replaced ('' for none)
   * @param expires - when it stops being accepted (ms)
   * @param rotatedAt - GeneralizedTime of the rotation
   * @returns whether it was written
   */
  recordRotated(username: unknown, previousHash: string, expires: number,
                rotatedAt: string): boolean {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.recordRotated().");
    const keep = !!previousHash && expires > Date.now();
    const out = this.writeState(username, {
      stsPasswordRotatedAt: rotatedAt,
      stsPreviousPassword: keep ? previousHash : null,
      stsPreviousPasswordExpires: keep ? String(expires) : null,
      stsRotationFailures: null,
      stsRotationLastError: null,
      stsRotationLastAttempt: String(Date.now())
    });
    log.debug("Leaving ServiceAccounts.recordRotated(). " + out);
    return out;
  }

  /**
   * Says what a stored `stsRotationTarget` names: `database-login`, or ''
   * for the entry's own directory password — anything else is read as the
   * entry's own, never guessed at.
   *
   * @param value - the stored value
   * @returns the target
   */
  static targetOf(value: unknown): string {
    log.debug("Entering ServiceAccounts.targetOf().");
    const text = String(value || '').trim().toLowerCase();
    log.debug("Leaving ServiceAccounts.targetOf().");
    return ROTATION_TARGETS.indexOf(text) >= 0 ? text : '';
  }

  /**
   * Writes what a service account's rotation changes (#2412) — what the
   * database login's provisioning (`common/database_login.ts`) writes.
   *
   * @param username - the account
   * @param target - `database-login`, or '' for the entry's own password
   * @returns whether it was written
   */
  setRotationTarget(username: unknown, target: string): boolean {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.setRotationTarget().");
    const value = ServiceAccounts.targetOf(target);
    const out = this.writeState(username, {
      stsRotationTarget: value || null });
    log.debug("Leaving ServiceAccounts.setRotationTarget(). " + out);
    return out;
  }

  /**
   * Records a rotation that failed and changed nothing.
   *
   * @param username - the account
   * @param code - the failure's error code
   * @returns the consecutive failures now, or -1 where nothing was written
   */
  recordFailure(username: unknown, code: string): number {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.recordFailure(). " + code);
    const facts = this.of(username);
    if (!facts) {
      log.debug("Leaving ServiceAccounts.recordFailure(). Not one.");
      return -1;
    }
    const failures = facts.rotation.failures + 1;
    const written = this.writeState(username, {
      stsRotationFailures: String(failures),
      stsRotationLastError: String(code || ''),
      stsRotationLastAttempt: String(Date.now())
    });
    log.debug("Leaving ServiceAccounts.recordFailure(). " + failures);
    return written ? failures : -1;
  }

  /**
   * Clears a previous password whose window has closed — the clean-up job's
   * one write.
   *
   * @param username - the account
   * @param nowMs - the time to compare with; now when omitted
   * @returns true when a hash was cleared
   */
  clearExpiredPrevious(username: unknown, nowMs?: number): boolean {
    const { log } = this.deps;
    log.debug("Entering ServiceAccounts.clearExpiredPrevious().");
    const found = this.read(username);
    const held = found ? conceptOf(found.values, ['previousPassword']) : null;
    if (!held || held.serviceAccount !== true) {
      log.debug("Leaving ServiceAccounts.clearExpiredPrevious(). Not one.");
      return false;
    }
    const hash = held.previousPassword || '';
    const expires = Number(held.previousPasswordExpires) || 0;
    const now = nowMs === undefined ? Date.now() : nowMs;
    if (!hash && !expires) {
      log.debug("Leaving ServiceAccounts.clearExpiredPrevious(). None held.");
      return false;
    }
    if (hash && expires > now) {
      log.debug("Leaving ServiceAccounts.clearExpiredPrevious(). Still live.");
      return false;
    }
    const out = this.writeState(username, { stsPreviousPassword: null,
                                            stsPreviousPasswordExpires: null });
    log.debug("Leaving ServiceAccounts.clearExpiredPrevious(). " + out);
    return out;
  }
}

const slot = new InstanceSlot<ServiceAccounts>(
  'common/service_accounts',
  () => new ServiceAccounts(ServiceAccounts.defaultDeps()),
  null,
  log);

slot.buildNowUnlessDeferred();

/**
 * Service accounts (#221): person entries flagged `stsServiceAccount`. The
 * exports forward to the instance the composition root installs;
 * `isServiceAccount()` is static and needs none.
 *
 * @namespace
 */
export = {
  ServiceAccounts: ServiceAccounts,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: ServiceAccounts): void => slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  OBJECT_CLASS: ServiceAccounts.OBJECT_CLASS,
  ATTRIBUTES: ServiceAccounts.ATTRIBUTES,
  SECRET_ATTRIBUTES: ServiceAccounts.SECRET_ATTRIBUTES,
  MAX_OWNERS: ServiceAccounts.MAX_OWNERS,
  SCHEMA: ServiceAccounts.SCHEMA,
  isServiceAccount: ServiceAccounts.isServiceAccount,
  setDirectory: slot.forward('setDirectory'),
  directoryInstalled: slot.forward('directoryInstalled'),
  isServiceAccountName: slot.forward('isServiceAccountName'),
  of: slot.forward('of'),
  policyReference: slot.forward('policyReference'),
  list: slot.forward('list'),
  names: slot.forward('names'),
  namesAsync: slot.forward('namesAsync'),
  secretNameInUse: slot.forward('secretNameInUse'),
  identityOf: slot.forward('identityOf'),
  designateRemotePep: slot.forward('designateRemotePep'),
  designateRemotePeps: slot.forward('designateRemotePeps'),
  check: slot.forward('check'),
  ownerChangeRefusal: slot.forward('ownerChangeRefusal'),
  set: slot.forward('set'),
  addOwner: slot.forward('addOwner'),
  removeOwner: slot.forward('removeOwner'),
  setOwnerProtected: slot.forward('setOwnerProtected'),
  setDestination: slot.forward('setDestination'),
  previousPassword: slot.forward('previousPassword'),
  recordRotated: slot.forward('recordRotated'),
  recordFailure: slot.forward('recordFailure'),
  setRotationTarget: slot.forward('setRotationTarget'),
  designateDatabaseLogin: slot.forward('designateDatabaseLogin'),
  targetOf: ServiceAccounts.targetOf,
  ROTATION_TARGETS: ROTATION_TARGETS,
  clearExpiredPrevious: slot.forward('clearExpiredPrevious')
};
