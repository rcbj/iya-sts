// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: post_login_policy.ts
//
// ---------------------------------------------------------------------------
// THE POST-LOGIN ACTIVITY POLICY (#1096, 2026-10-28): WHAT A PERSON IS ASKED
// TO DO AFTER THEY SIGN IN, BEFORE THEY ARE SENT BACK TO THE APPLICATION.
//
// rcbj: "a generalized feature ... call it post login activity", targeted
// at people by group membership, configurable and enabled per realm. It is the seventh kind on
// Directory → Policies (`admin-core/policy_kinds.ts`), on `locale_policy.ts`'s
// pattern — `cn=default` inherited from the default realm, named profiles a
// realm's own — and its rows are one ACTIVITY's settings:
//
//   enabled        OFF by default (rcbj's answer 4). Off, nobody in the
//                  profile's reach is asked anything BY THE POLICY; a
//                  RUNNING STARTED activity (#1126) still asks its own
//                  population at sign-in under these rules, except where
//                  this is a NAMED profile — `default` off excludes nobody
//                  from a started activity, a named one off does.
//   activity       What is asked. One today, `pqc-passkey-migration`: a person
//                  holding a CLASSICAL passkey and no post-quantum one is
//                  asked to register an ML-DSA passkey (a key has no role
//                  since #1135, so neither has the activity).
//                  `common/post_login.ts` decides who is due;
//                  `authn/authn.ts` asks.
//   snoozeDays     How long Skip puts the activity off for that person.
//   graceDays      The allotted time (rcbj's answer 2): counted from the
//                  person's FIRST invitation; past it Skip is gone and the
//                  sign-in is held until the activity is done (answer 3,
//                  "block the sign-in"). 0 is no deadline.
//   noPasskey      What a person holding NO passkey is asked (answer 1):
//                  `leave` alone, `invite` (always skippable), or `require`
//                  (skippable until the grace period ends).
//   (noPasskeyRole The role such a person registered it in, until #1135
//                  took the role off every key. Its attribute stays in the
//                  schema, retired, so an entry that holds it still loads.)
//   method         HOW a classical passkey is migrated (#1100): `upgrade`
//                  (prove the classical passkey, then an ML-DSA one
//                  REPLACES it in place on the same authenticator — one
//                  row, nothing left behind), `alongside` (an ML-DSA
//                  passkey beside it: in the post-quantum lane where the
//                  realm has two, on another authenticator where it has
//                  one), or `automatic` (the realm's lanes decide: alongside
//                  with two, upgrade with one).
//   attestation    WHAT COUNTS AS MIGRATED (#1102): `any` (the passkey's
//                  key algorithm is ML-DSA) or `post-quantum` (and its
//                  recorded attestation is post-quantum too).
//   noPasskeyFallback  For a person with no passkey (#1103): `none`
//                  (ML-DSA only) or `classical` (#944's classical retry is
//                  offered where the device cannot make ML-DSA).
//
// ---------------------------------------------------------------------------
// TARGETING IS BY REFERENCE, AND EXCLUSION IS A PROFILE.
//
// `cn=default` reaches every person in the realm. Since #1239 (rcbj's
// decisions on #1234, rule 3cx) a named profile lists nothing: what it
// covers NAMES it. A GROUP names its post-login profile in
// `stsPostLoginPolicy` on its own entry, and an APPLICATION in
// `appPostLoginPolicy` on its registry entry (each `default`, empty, or a
// named profile of the realm, checked at its one door — STS-LDAP-0195,
// STS-REG-0203). The candidates are the profile the application signed in
// to names and the profile each of the person's groups names; the LOWEST
// precedence wins (`stsPostLoginPrecedence`, 1 to 1000; ties by name), else
// `default` — `common/policy_selection.ts`'s ranking, the one every kind
// shares. `stsPostLoginSelectGroup` is gone, from the schema too (no
// migration is owed: a stored list is simply not read). So a group, or now an
// application, is EXCLUDED by naming a profile with `enabled` off and a
// lower precedence than the one that would ask it: no second list to keep
// in step with the first.
//
// AN APPLICATION IS KNOWN ONLY AT A SIGN-IN. `post_login.ts`'s `dueFor()`
// is handed the application by the sign-in, and selects with all three
// kinds of reference there. A question asked of a PERSON with no sign-in in
// hand — a started activity's mail walk (#1111), the progress report
// (#1110) — has no application, and selects by the person's groups alone:
// the profile an application names applies when the person signs in to it,
// and not before. So a started activity mails a person whose groups do not
// exclude them even where one application would, and that application's
// exclusion still holds at the sign-in, which is where it is asked.
//
// A REFERENCE TO A PROFILE THE REALM DOES NOT HOLD (written past the
// console, or the profile deleted by hand) selects nothing and is logged
// (STS-AUTHN-0542); the other references rank as usual, else `default`.
// The policy asks a person to do something, it guards no door, so there is
// nothing to fail closed on — the passkey policy's reading. A named profile
// a group or an application still names is not deleted (STS-AUTHN-0543).
//
// IT IS SELECTION, NOT AUTHORIZATION: which rows apply to whom. What the rows
// then cause is `common/post_login.ts`'s.
//
// IT IS A LIBRARY (rule 3) AND A LEAF: `helpers`, `realms`, `error_codes`,
// the instance slot, `server_prose` and `policy_selection`, the directory
// through a slot `ldap/ldap_server.js` fills, and the application registry
// LAZILY (it is loaded after this leaf; a require at load would close a
// cycle).
// ---------------------------------------------------------------------------

import ModelTables = require('./model_tables');
import helpers = require('./helpers');
import realms = require('./realms');
import errorCodes = require('./error_codes');
import InstanceSlot = require('./instance_slot');
import DomainMap = require('./domain_map');
// The sentences `describe()` makes are filled from SENTENCES below, so the
// server can translate them into a console reader's language (#543).
import serverProse = require('./server_prose');
// The selection every policy kind shares (#1235, rule 3cx): a leaf.
import PolicySelection = require('./policy_selection');

const { log } = helpers;

// One row of FIELDS, below.
interface PolicyField {
  key: string;
  attribute: string;
  type: 'bool' | 'int' | 'enum' | 'list';
  dflt: boolean | number | string;
  min?: number;
  max?: number;
  unit?: string;
  values?: string[];
  label: string;
  what: string;
  // A row a save may leave out, keeping what the profile stored (#2009:
  // each activity's block after the passkey migration's).
  optional?: boolean;
  // A list row's word for the empty list.
  empty?: string;
}

interface DirectoryHooks {
  allPostLoginPolicies?(): { name?: string; dn: string;
                             attributes?: Record<string, unknown> }[];
  writePostLoginPolicy?(name: string,
                        attributes: Record<string, unknown>): unknown;
  deletePostLoginPolicy?(name: string): unknown;
  personGroups?(username: string): { cn?: string; dn?: string }[];
  personGroupReferences?(username: string, attribute: string):
    { cn?: string; dn?: string; value?: string }[];
  groupsNamingPolicy?(attribute: string, name: unknown): string[];
  [hook: string]: unknown;
}

/**
 * One of the person's groups, with the post-login profile it names
 * (`stsPostLoginPolicy`, '' for none) — what `personGroups()` answers.
 */
interface HeldGroup {
  cn?: string;
  dn?: string;
  value?: string;
}

interface PostLoginProfile {
  name: string;
  precedence: number;
  stored: boolean;
  inherited: boolean;
  from: 'realm' | 'default-realm' | 'built-in';
  dn: string;
  description: string;
  sources: Record<string, string>;
  problems: string[];
  enforced: boolean;
  enabled: boolean;
  activity: string;
  snoozeDays: number;
  graceDays: number;
  noPasskey: string;
  method: string;
  attestation: string;
  noPasskeyFallback: string;
  // #2009 P2: the mail-encryption activity's block.
  mailEnabled: boolean;
  mailSnoozeDays: number;
  mailGraceDays: number;
  mailNoKey: string;
  mailPrefer: string;
  mailKeepClassical: number;
  // #2009 P3: the PIV re-issue's block.
  pivEnabled: boolean;
  pivSnoozeDays: number;
  pivGraceDays: number;
  pivSlots: string;
  pivTrigger: string;
  pivRenewDays: number;
  pivTarget: string;
  // #2013 U8 and U9: independent switches and skip/grace windows.
  codeEnabled: boolean;
  codeSnoozeDays: number;
  codeGraceDays: number;
  lostTokenEnabled: boolean;
  lostTokenSnoozeDays: number;
  lostTokenGraceDays: number;
  [field: string]: any;
}

interface PolicyResult {
  ok: boolean;
  errors?: string[];
  removed?: boolean;
  profile?: PostLoginProfile;
}

interface PostLoginPolicyDeps {
  log: typeof helpers.log;
  realms: {
    isDefault(realm?: unknown): boolean;
    run<T>(realm: unknown, fn: () => T): T;
    DEFAULT_REALM: unknown;
  };
  errorCodes: {
    mark<T>(target: T, code: string): T;
    tag(code: string): string;
  };
}

/**
 * The name of the profile every realm has, `default`.
 */
const DEFAULT_PROFILE = 'default';

/**
 * A named profile's name: what a cn may be here.
 */
const PROFILE_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/;

/**
 * Where a named profile ranks when its entry says nothing readable.
 */
const DEFAULT_PRECEDENCE = PolicySelection.DEFAULT_PRECEDENCE;

/**
 * How `common/policy_selection.ts` ranks a named profile (#1235).
 */
const SELECTION = { precedenceAttribute: 'stsPostLoginPrecedence',
                    defaultPrecedence: DEFAULT_PRECEDENCE };

/**
 * The attributes that NAME a post-login profile (#1239, rule 3cx): on an
 * application and on a group.
 */
const REFERENCES = Object.freeze({ application: 'appPostLoginPolicy',
                                   group: 'stsPostLoginPolicy' });

/**
 * The values of the `activity` row: the passkey migration, which the
 * profile's own `enabled` turns on. It stays one value since #2009 (design
 * X2, backwards compatibility): every activity added beside it has a block
 * of rows of its own, with its own switch, so a profile saved before reads
 * each new one as off. The activities there are is
 * `common/post_login_kinds.ts`'s table, not this list.
 */
const ACTIVITIES = ['pqc-passkey-migration'];

// ---------------------------------------------------------------------------
// THE SENTENCES `describe()` MAKES, as templates (#543 phase 2) — one copy,
// filled there with `ServerProse.fill()` and matched by
// `common/server_prose.ts` to refill in a console reader's language. A
// `param.` key is a phrase that only ever stands inside another sentence.
// ---------------------------------------------------------------------------
const SENTENCES: Readonly<Record<string, string>> = Object.freeze({
  off: 'nobody this profile reaches is asked anything after signing in',
  pqcMigration: 'a person holding a classical passkey is asked, after ' +
    'signing in, to register a post-quantum (ML-DSA) passkey',
  methodUpgrade: 'the ML-DSA passkey replaces the classical one in place, ' +
    'after the person uses the classical one once',
  methodAlongside: 'the ML-DSA passkey is added beside the classical one',
  methodAutomatic: 'the ML-DSA passkey is added beside the classical one ' +
    'where two lanes are offered, and replaces it in place where one is',
  attestationAny: 'a passkey counts as post-quantum when its key ' +
    'algorithm is ML-DSA',
  attestationPq: 'a passkey counts as post-quantum only when its key ' +
    'algorithm and its recorded attestation are post-quantum',
  fallbackClassical: 'a person with no passkey whose device cannot make ' +
    'ML-DSA is offered a classical passkey instead',
  snooze: 'Skip puts it off for {{days}} day(s)',
  grace: 'after {{days}} day(s) from the first invitation Skip is gone and ' +
    'the sign-in is held until it is done',
  noGrace: 'it can always be skipped',
  noPasskeyLeave: 'a person holding no passkey is not asked',
  noPasskeyInvite: 'a person holding no passkey is invited to register a ' +
    'post-quantum passkey, and may always skip it',
  noPasskeyRequire: 'a person holding no passkey is asked to register a ' +
    'post-quantum passkey, and may skip it until the grace period ends',
  // #2009 P2: the mail-encryption activity's block.
  mailMigration: 'a person whose mail is encrypted to a classical OpenPGP ' +
    'key or S/MIME certificate is asked, after signing in, to register a ' +
    'post-quantum (ML-KEM) one',
  mailOfferEither: 'they may register an OpenPGP key or upload an S/MIME ' +
    'certificate',
  mailOfferOpenpgp: 'they may register an OpenPGP key',
  mailOfferSmime: 'they may upload an S/MIME certificate',
  mailNoKeyLeave: 'a person whose mail is not encrypted is not asked',
  mailNoKeyInvite: 'a person whose mail is not encrypted is invited to ' +
    'register a post-quantum key, and may always skip it',
  mailNoKeyRequire: 'a person whose mail is not encrypted is asked to ' +
    'register a post-quantum key, and may skip it until the grace period ' +
    'ends',
  mailKeep: 'a classical OpenPGP key a post-quantum one replaces is kept ' +
    'beside it, and published with it, for {{days}} day(s)',
  mailKeepNone: 'a classical OpenPGP key a post-quantum one replaces is ' +
    'removed at once',
  // #2009 P3: the PIV re-issue's block.
  pivReissue: 'a person holding a PIV slot certificate ({{slots}}) is ' +
    'asked, after signing in, to enrol a new one',
  pivTriggerClassical: 'a certificate is due when a classical CA signed it ' +
    'and this realm\'s EST Issuing CA is post-quantum',
  pivTriggerExpiring: 'a certificate is due {{days}} day(s) before it ' +
    'expires',
  pivTriggerBoth: 'a certificate is due when a classical CA signed it and ' +
    'this realm\'s EST Issuing CA is post-quantum, or {{days}} day(s) ' +
    'before it expires',
  pivTargetRekey: 'a post-quantum subject key is asked for in each ' +
    'signature slot whose key is still classical; slot 9d is not asked, ' +
    'because a key-management key is a KEM and a KEM cannot sign this ' +
    'enrolment\'s certificate request',
  pivSuperseded: 'the old certificate is revoked when the new one is first ' +
    'used to sign in',
  appliesTo: 'applies where an application or a group names it ' +
    '(appPostLoginPolicy, stsPostLoginPolicy), at precedence ' +
    '{{precedence}}'
});

// A NAMED PROFILE CARRIES ITS PRECEDENCE AND NOTHING ELSE (#1239): the
// groups and applications it covers name it.
const SELECTORS = ModelTables.selectors('policy.postLogin');

/**
 * The policy's fields: one table read as the schema, the console form, the
 * API body, the validation of a save and the parse of an entry.
 */
const FIELDS: PolicyField[] =
  // Written in models/directory/policy_post_login.tsp (#1390). What is passed here is
  // what the code computes, so it has no second writing there.
  ModelTables.fields('policy.postLogin', {
  activity: { values: ACTIVITIES }
});

/**
 * The fields, by key.
 */
const FIELD_BY_KEY: Record<string, PolicyField> = {};
FIELDS.forEach(function (field) {
  FIELD_BY_KEY[field.key] = field;
});

/**
 * The built-in value of every field, in force where no entry says otherwise.
 */
const DEFAULTS: Readonly<Record<string, boolean | number | string>> =
  Object.freeze(FIELDS.reduce(function (out, field) {
    out[field.key] = field.dflt;
    return out;
  }, {} as Record<string, boolean | number | string>));

/**
 * The directory schema of `ou=postLoginPolicies`: its container, object class
 * and attributes.
 */
// The table is written in models/directory/policy_post_login.tsp (#1390).
const SCHEMA = ModelTables.schema('policy.postLogin');

/**
 * The post-login activity policy: what a person is asked to do after signing
 * in, with named profiles an application or a group names.
 *
 * Kept as `stsPostLoginPolicy` entries in `ou=postLoginPolicies`; a realm with
 * no `cn=default` of its own inherits the default realm's, and failing that
 * the built-in defaults (off).
 */
class PostLoginPolicy {
  /**
   * The name of the profile every realm has.
   */
  static readonly DEFAULT_PROFILE = DEFAULT_PROFILE;
  /**
   * The built-in value of every field.
   */
  static readonly DEFAULTS = DEFAULTS;
  /**
   * The policy's fields.
   */
  static readonly FIELDS = FIELDS;
  /**
   * The fields, by key.
   */
  static readonly FIELD_BY_KEY = FIELD_BY_KEY;
  /**
   * The selectors a named profile carries.
   */
  static readonly SELECTORS = SELECTORS;
  /**
   * The directory schema of `ou=postLoginPolicies`.
   */
  static readonly SCHEMA = SCHEMA;
  /**
   * The sentences `describe()` makes, as templates (#543).
   */
  static readonly SENTENCES = SENTENCES;
  /**
   * The activities a profile may ask for.
   */
  static readonly ACTIVITIES = ACTIVITIES;
  /**
   * The attributes that name a named profile (#1239).
   */
  static readonly REFERENCES = REFERENCES;

  private directory: DirectoryHooks | null = null;
  private warnedAboutNoDirectory = false;

  /**
   * Builds the policy with no directory installed.
   *
   * @param deps - the logger, realms and error codes
   */
  constructor(private readonly deps: PostLoginPolicyDeps) {
    deps.log.debug("Entering PostLoginPolicy.constructor().");
    deps.log.debug("Leaving PostLoginPolicy.constructor().");
  }

  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the service's own modules
   */
  static defaultDeps(): PostLoginPolicyDeps {
    log.debug("Entering PostLoginPolicy.defaultDeps().");
    log.debug("Leaving PostLoginPolicy.defaultDeps().");
    return { log: log, realms: realms, errorCodes: errorCodes };
  }

  /**
   * Installs the directory hooks the policy is read from and written to;
   * filled by the directory.
   *
   * @param hooks - the directory's policy hooks, or null to remove them
   */
  setDirectory(hooks: DirectoryHooks | null | undefined): void {
    const { log } = this.deps;
    log.debug('Entering PostLoginPolicy.setDirectory().');
    this.directory = hooks || null;
    log.debug('Leaving PostLoginPolicy.setDirectory(). The register ' +
              (this.directory ? 'has its container.' : 'has none.'));
  }

  /**
   * Returns the installed directory hooks, so a test can put back what was
   * there.
   *
   * @returns the hooks, or null
   */
  directoryInstalled(): DirectoryHooks | null {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.directoryInstalled().");
    log.debug("Leaving PostLoginPolicy.directoryInstalled().");
    return this.directory;
  }

  private haveDirectory(): boolean {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.haveDirectory().");
    if (this.directory &&
        typeof this.directory.allPostLoginPolicies === 'function') {
      log.debug("Leaving PostLoginPolicy.haveDirectory().");
      return true;
    }
    if (!this.warnedAboutNoDirectory) {
      this.warnedAboutNoDirectory = true;
      log.warn('post_login_policy: the embedded directory was never loaded, ' +
               'so there is no ou=postLoginPolicies. The BUILT-IN policy ' +
               '(nobody is asked anything) is in force and cannot be edited ' +
               'in this process.');
    }
    log.debug("Leaving PostLoginPolicy.haveDirectory().");
    return false;
  }

  // -------------------------------------------------------------------------
  // READING.
  // -------------------------------------------------------------------------
  private firstValue(attributes: Record<string, unknown>,
                     name: string): unknown {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.firstValue().");
    const found = attributes[name] !== undefined ? attributes[name]
      : attributes[name.toLowerCase()];
    log.debug("Leaving PostLoginPolicy.firstValue().");
    return Array.isArray(found) ? (found[0] === undefined ? '' : found[0])
      : (found === undefined || found === null ? '' : found);
  }

  // `password_policy.ts`'s parse, for the three types here. Never guesses.
  private parseField(field: PolicyField,
                     raw: unknown): { value?: boolean | number | string;
                                      problem?: string } {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.parseField().");
    const text = String(raw === undefined || raw === null ? '' : raw).trim();
    if (field.type === 'bool') {
      const lower = text.toLowerCase();
      if (['true', 'on', '1'].indexOf(lower) >= 0) {
        log.debug("Leaving PostLoginPolicy.parseField().");
        return { value: true };
      }
      if (['false', 'off', '0', ''].indexOf(lower) >= 0) {
        log.debug("Leaving PostLoginPolicy.parseField().");
        return { value: false };
      }
      log.debug("Leaving PostLoginPolicy.parseField().");
      return { problem: field.label + ' is a yes-or-no setting, and "' +
                        text.slice(0, 40) + '" is neither.' };
    }
    if (field.type === 'list') {
      // A LIST OF CLOSED VALUES (#2009 P3, the PIV slots): comma or space
      // separated, each one of the field's values, at least one, kept in
      // the field's own order and written comma-separated.
      const given = text.toLowerCase().split(/[\s,]+/).filter(Boolean);
      const values = field.values || [];
      const unknown = given.filter(function (one) {
        return values.indexOf(one) < 0;
      });
      if (!given.length || unknown.length) {
        log.debug("Leaving PostLoginPolicy.parseField().");
        return { problem: field.label + ' is one or more of ' +
                          values.join(', ') + ', comma-separated; "' +
                          text.slice(0, 40) + '" is not.' };
      }
      log.debug("Leaving PostLoginPolicy.parseField().");
      return { value: values.filter(function (one) {
        return given.indexOf(one) >= 0;
      }).join(',') };
    }
    if (field.type === 'enum') {
      const lower = text.toLowerCase();
      if ((field.values || []).indexOf(lower) < 0) {
        log.debug("Leaving PostLoginPolicy.parseField().");
        return { problem: field.label + ' is one of ' +
                          (field.values || []).join(', ') + '; "' +
                          text.slice(0, 40) + '" is not.' };
      }
      log.debug("Leaving PostLoginPolicy.parseField().");
      return { value: lower };
    }
    if (!/^[0-9]{1,6}$/.test(text) ||
        Number(text) < Number(field.min) || Number(text) > Number(field.max)) {
      log.debug("Leaving PostLoginPolicy.parseField().");
      return { problem: field.label + ' is a whole number of ' +
                        (field.unit || 'units') + ' from ' + field.min +
                        ' to ' + field.max + '; "' + text.slice(0, 40) +
                        '" is not.' };
    }
    log.debug("Leaving PostLoginPolicy.parseField().");
    return { value: Number(text) };
  }

  private entryIn(name: string) {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.entryIn().");
    const wanted = name.toLowerCase();
    log.debug("Leaving PostLoginPolicy.entryIn().");
    return this.directory.allPostLoginPolicies().filter(function (entry) {
      return String(entry.name || '').toLowerCase() === wanted;
    })[0] || null;
  }

  // THIS REALM'S OWN ENTRY, THEN — FOR `default` ONLY — THE DEFAULT REALM'S.
  private entryFor(name: string):
      { entry: any; from: PostLoginProfile['from'] } {
    const { log, realms } = this.deps;
    log.debug("Entering PostLoginPolicy.entryFor().");
    if (!this.haveDirectory()) {
      log.debug("Leaving PostLoginPolicy.entryFor(). No directory.");
      return { entry: null, from: 'built-in' };
    }
    const own = this.entryIn(name);
    if (own) {
      log.debug("Leaving PostLoginPolicy.entryFor(). The realm's own.");
      return { entry: own, from: 'realm' };
    }
    if (name !== DEFAULT_PROFILE || realms.isDefault()) {
      log.debug("Leaving PostLoginPolicy.entryFor(). Built-in.");
      return { entry: null, from: 'built-in' };
    }
    const inherited = realms.run(realms.DEFAULT_REALM, () => {
      log.debug("Entering PostLoginPolicy.entryFor() default-realm read.");
      const found = this.entryIn(name);
      log.debug("Leaving PostLoginPolicy.entryFor() default-realm read.");
      return found;
    });
    log.debug("Leaving PostLoginPolicy.entryFor(). " +
              (inherited ? 'Inherited.' : 'Built-in.'));
    return inherited ? { entry: inherited, from: 'default-realm' }
      : { entry: null, from: 'built-in' };
  }

  // A stored precedence, or the default where it is not a number in range.
  private precedenceOf(attributes: Record<string, unknown>): number {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.precedenceOf().");
    const p = PolicySelection.precedenceOf(attributes, SELECTION);
    log.debug("Leaving PostLoginPolicy.precedenceOf().");
    return p;
  }

  /**
   * Reads a profile: this realm's entry, else (for `default`) the default
   * realm's, else the built-in defaults.
   *
   * Always answers. An unreadable stored value falls back to its default and
   * is named in `problems`. A named profile that is not stored reads as
   * `default`.
   *
   * @param name - the profile name; `default` when omitted
   * @returns the profile's values, where each came from, and any problems
   */
  read(name?: string): PostLoginProfile {
    const { log } = this.deps;
    log.debug('Entering PostLoginPolicy.read(). name=' + name);
    const asked = String(name || DEFAULT_PROFILE).toLowerCase();
    const profile = asked !== DEFAULT_PROFILE &&
                    (!this.haveDirectory() || !this.entryIn(asked))
      ? DEFAULT_PROFILE : asked;
    const found = this.entryFor(profile);
    const entry = found.entry;
    const values: Record<string, unknown> = Object.assign({}, DEFAULTS);
    const problems: string[] = [];
    const sources: Record<string, string> = {};
    FIELDS.forEach(function (field) {
      sources[field.key] = 'built-in';
    });
    const at = entry ? (entry.attributes || {}) : {};
    if (entry) {
      FIELDS.forEach((field) => {
        const raw = this.firstValue(at, field.attribute);
        if (raw === '') {
          return;
        }
        const parsed = this.parseField(field, raw);
        if (parsed.problem) {
          problems.push(field.attribute + ' on ' + entry.dn + ' is ' +
                        'unreadable (' + parsed.problem + ') and the ' +
                        'built-in default of ' + field.dflt + ' is in force ' +
                        'instead.');
          return;
        }
        values[field.key] = parsed.value;
        sources[field.key] = found.from === 'realm' ? 'directory'
          : 'default realm';
      });
    }
    const out = Object.assign({
      name: profile,
      precedence: profile === DEFAULT_PROFILE ? DEFAULT_PRECEDENCE
        : this.precedenceOf(at),
      stored: found.from === 'realm',
      inherited: found.from === 'default-realm',
      from: found.from,
      dn: entry ? entry.dn : '',
      // The description is the concept's (#1579).
      description: entry ? String((DomainMap.fieldOf('PostLoginPolicy',
        'description', at) || [])[0] || '') : '',
      sources: sources,
      problems: problems,
      // It asks; in force in both modes.
      enforced: true
    }, values) as PostLoginProfile;
    log.debug('Leaving PostLoginPolicy.read(). From ' + found.from + '.');
    return out;
  }

  /**
   * Lists the profiles: `default` first, then this realm's named profiles in
   * precedence order.
   *
   * @returns the profiles
   */
  list(): PostLoginProfile[] {
    const { log } = this.deps;
    log.debug('Entering PostLoginPolicy.list().');
    const named = this.namedProfiles().map((one) => {
      return this.read(one);
    }).sort(function (a, b) {
      return a.precedence - b.precedence || (a.name < b.name ? -1 : 1);
    });
    const rows = [this.read(DEFAULT_PROFILE)].concat(named);
    log.debug('Leaving PostLoginPolicy.list(). ' + rows.length +
              ' profile(s).');
    return rows;
  }

  private namedProfiles(): string[] {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.namedProfiles().");
    const out = this.haveDirectory()
      ? this.directory.allPostLoginPolicies().map(function (one) {
        return String(one.name || '').toLowerCase();
      }).filter(function (one) {
        return one && one !== DEFAULT_PROFILE;
      }) : [];
    log.debug("Leaving PostLoginPolicy.namedProfiles(). " + out.length);
    return out;
  }

  /**
   * The groups a person is in, each with the post-login profile it names
   * (`stsPostLoginPolicy`, #1239): the directory's `personGroupReferences()`
   * hook (#1235), riding its `personGroups()` (#535's, the passkey
   * policy's) — from the person's own membership and the group index, never
   * a walk of any group's members. Each `{ cn, dn, value }`, `value` '' for
   * a group that names nothing. Empty where there is no directory or no
   * hook; throws where the hook does, for the caller to decide what a
   * failure means.
   *
   * @param username - the person
   * @returns the groups
   */
  personGroups(username: unknown): { cn: string; dn: string;
                                     value: string }[] {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.personGroups().");
    const directory = this.haveDirectory() ? this.directory : null;
    const references = directory ? directory.personGroupReferences : null;
    const plain = directory ? directory.personGroups : null;
    let held: HeldGroup[] = [];
    if (username && typeof references === 'function') {
      held = references.call(directory, String(username),
                             REFERENCES.group) || [];
    } else if (username && typeof plain === 'function') {
      held = plain.call(directory, String(username)) || [];
    }
    const out = held.map(function (g: HeldGroup) {
      return { cn: String((g && g.cn) || ''), dn: String((g && g.dn) || ''),
               value: String((g && g.value) || '') };
    });
    log.debug("Leaving PostLoginPolicy.personGroups(). " + out.length);
    return out;
  }

  // THE PROFILE AN APPLICATION NAMES (#1239): its `appPostLoginPolicy`,
  // found by what a sign-in names it by — a client_id, else its identifier.
  // The registry is required LAZILY: it is loaded after this leaf, and a
  // require at load would close a cycle. '' where nothing is named or
  // nothing can be asked.
  private applicationReference(application: unknown): string {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.applicationReference().");
    const name = String(application === undefined || application === null
      ? '' : application).trim();
    if (!name) {
      log.debug("Leaving PostLoginPolicy.applicationReference(). None.");
      return '';
    }
    let out = '';
    try {
      const applications = require('./applications');
      const row = applications.forClientId(name) || applications.get(name);
      out = String([].concat(((row && row.fields) || {})[
        REFERENCES.application] || [])[0] || '');
    } catch (e) {
      log.debug("Caught in PostLoginPolicy.applicationReference(): " +
                ((e && e.message) || e));
      out = '';
    }
    log.debug("Leaving PostLoginPolicy.applicationReference(). " +
              (out || 'none'));
    return out;
  }

  /**
   * Returns the name of the profile that reaches a person: of the profile
   * the application signed in to names (`appPostLoginPolicy`) and the
   * profiles the person's groups name (`stsPostLoginPolicy`), the lowest
   * precedence (ties by name), else `default` — `PolicySelection.rank()`
   * (#1239, rule 3cx). With no application — a question asked of a person
   * outside a sign-in — the groups alone.
   *
   * @param username - the person
   * @param groupsOf - optional; answers the person's groups as
   *   `personGroups()` does, so a caller that needs them too
   *   (`post_login.ts`, for a started activity's groups, #1126) asks the
   *   directory once; `personGroups()` otherwise
   * @param application - optional; the application signed in to (its
   *   client_id or identifier)
   * @returns the profile name
   */
  profileNameFor(username: unknown, groupsOf?: () => HeldGroup[],
                 application?: unknown): string {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PostLoginPolicy.profileNameFor().");
    if (!username || !this.haveDirectory()) {
      log.debug("Leaving PostLoginPolicy.profileNameFor(). default.");
      return DEFAULT_PROFILE;
    }
    let out = DEFAULT_PROFILE;
    try {
      const entries = this.directory.allPostLoginPolicies();
      // THE CHEAP QUESTION FIRST: with no named profile there is nothing to
      // rank, and no group or application is asked.
      if (PolicySelection.named(entries, SELECTION).length) {
        const held = typeof groupsOf === 'function' ? groupsOf()
          : this.personGroups(username);
        const references: Array<{ by: string; holder?: string;
                                  value: unknown }> = [];
        const app = this.applicationReference(application);
        if (app) {
          references.push({ by: 'application',
                            holder: String(application), value: app });
        }
        const ranked = PolicySelection.rank(entries, SELECTION, references
          .concat(PolicySelection.groupReferences(held || [])));
        ranked.missing.forEach(function (one) {
          // A REFERENCE NO PROFILE ANSWERS selects nothing; the others rank
          // as usual. The policy asks, it guards no door, so there is
          // nothing to fail closed on (the header argues it).
          log.warn(errorCodes.tag('STS-AUTHN-0542') + 'post-login policy: ' +
                   'the ' + one.by + ' "' + one.holder + '" names the ' +
                   'post-login policy "' + one.name + '", which this realm ' +
                   'does not hold; it selects nothing until the policy ' +
                   'exists or the reference changes.');
        });
        out = ranked.name;
      }
    } catch (e) {
      // A directory that cannot be asked gives the default: the sign-in is
      // not held on a selection nobody could make.
      log.debug("Caught in PostLoginPolicy.profileNameFor(): " +
                ((e && e.message) || e));
      out = DEFAULT_PROFILE;
    }
    log.debug("Leaving PostLoginPolicy.profileNameFor(). " + out);
    return out;
  }

  /**
   * Reads the profile that reaches a person.
   *
   * @param username - the person
   * @param groupsOf - optional; as `profileNameFor()` takes it
   * @param application - optional; as `profileNameFor()` takes it
   * @returns the profile
   */
  forPerson(username: unknown, groupsOf?: () => HeldGroup[],
            application?: unknown): PostLoginProfile {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.forPerson().");
    const out = this.read(this.profileNameFor(username, groupsOf,
                                              application));
    log.debug("Leaving PostLoginPolicy.forPerson(). " + out.name);
    return out;
  }

  /**
   * What names a named profile (#1239): the applications (the application
   * listing's index, lazily, for `applicationReference()`'s reason) and the
   * groups (the directory's group index) — what refuses its delete and what
   * its Named policies entry lists.
   *
   * @param name - the profile's name
   * @returns `{ applications, groups, people }`; nobody names a post-login
   *   profile from their own entry
   */
  namedBy(name: unknown): { applications: string[]; groups: string[];
                            people: string[] } {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.namedBy().");
    let applications: string[] = [];
    try {
      applications = require('./applications')
        .applicationsNamingPolicy(REFERENCES.application, name);
    } catch (e) {
      log.debug("Caught in PostLoginPolicy.namedBy(): " +
                ((e && e.message) || e));
      applications = [];
    }
    const hook = this.haveDirectory() ? this.directory.groupsNamingPolicy
      : null;
    const groups = typeof hook === 'function'
      ? (hook.call(this.directory, REFERENCES.group, name) || []) : [];
    log.debug("Leaving PostLoginPolicy.namedBy(). " + applications.length +
              " application(s), " + groups.length + " group(s).");
    return { applications: applications, groups: groups, people: [] };
  }

  /**
   * Says whether any profile of this realm (or the inherited default) has an
   * activity switched on — the cheap question asked before any per-person
   * one.
   *
   * @param isOn - what "an activity on" means for a profile; `post_login.ts`
   *   hands every activity's own switch (#2009). Omitted, `enabled`, the
   *   passkey migration's.
   * @returns true where one is on
   */
  anyEnabled(isOn?: (profile: PostLoginProfile) => boolean): boolean {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.anyEnabled().");
    const on = typeof isOn === 'function' ? isOn
      : function (profile: PostLoginProfile): boolean {
        return profile.enabled === true;
      };
    let out = false;
    try {
      out = on(this.read(DEFAULT_PROFILE)) ||
        this.namedProfiles().some((one) => {
          return on(this.read(one));
        });
    } catch (e) {
      // Nothing can be read: nothing is asked.
      log.debug("Caught in PostLoginPolicy.anyEnabled(): " +
                ((e && e.message) || e));
      out = false;
    }
    log.debug("Leaving PostLoginPolicy.anyEnabled(). " + out);
    return out;
  }

  /**
   * Describes a profile in sentences, for the page and a save's answer.
   *
   * @param profile - a profile already read; `default` read when omitted
   * @returns the sentences
   */
  describe(profile?: PostLoginProfile | null): string[] {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.describe().");
    const rules = profile || this.read(DEFAULT_PROFILE);
    const fill = serverProse.fill;
    const out = rules.enabled !== true ? [SENTENCES.off] : [
      SENTENCES.pqcMigration,
      rules.method === 'upgrade' ? SENTENCES.methodUpgrade
        : (rules.method === 'alongside' ? SENTENCES.methodAlongside
                                        : SENTENCES.methodAutomatic),
      rules.attestation === 'post-quantum' ? SENTENCES.attestationPq
                                           : SENTENCES.attestationAny,
      fill(SENTENCES.snooze, { days: String(rules.snoozeDays) }),
      Number(rules.graceDays) > 0
        ? fill(SENTENCES.grace, { days: String(rules.graceDays) })
        : SENTENCES.noGrace,
      rules.noPasskey === 'invite'
        ? SENTENCES.noPasskeyInvite
        : (rules.noPasskey === 'require'
          ? SENTENCES.noPasskeyRequire
          : SENTENCES.noPasskeyLeave)
    ].concat(rules.noPasskey !== 'leave' &&
             rules.noPasskeyFallback === 'classical'
      ? [SENTENCES.fallbackClassical] : []);
    // THE MAIL-ENCRYPTION BLOCK (#2009 P2), after the passkey migration's:
    // said only where it is on, so a profile that never turned it on reads
    // as it always did.
    if (rules.mailEnabled === true) {
      out.push(SENTENCES.mailMigration,
        rules.mailPrefer === 'openpgp' ? SENTENCES.mailOfferOpenpgp
          : (rules.mailPrefer === 'smime' ? SENTENCES.mailOfferSmime
                                          : SENTENCES.mailOfferEither),
        fill(SENTENCES.snooze, { days: String(rules.mailSnoozeDays) }),
        Number(rules.mailGraceDays) > 0
          ? fill(SENTENCES.grace, { days: String(rules.mailGraceDays) })
          : SENTENCES.noGrace,
        rules.mailNoKey === 'invite' ? SENTENCES.mailNoKeyInvite
          : (rules.mailNoKey === 'require' ? SENTENCES.mailNoKeyRequire
                                           : SENTENCES.mailNoKeyLeave),
        Number(rules.mailKeepClassical) > 0
          ? fill(SENTENCES.mailKeep,
                 { days: String(rules.mailKeepClassical) })
          : SENTENCES.mailKeepNone);
    }
    // THE PIV RE-ISSUE'S BLOCK (#2009 P3), the same rule.
    if (rules.pivEnabled === true) {
      const days = { days: String(rules.pivRenewDays) };
      out.push(fill(SENTENCES.pivReissue,
                    { slots: String(rules.pivSlots || '') }),
        rules.pivTrigger === 'classical-issuer'
          ? SENTENCES.pivTriggerClassical
          : (rules.pivTrigger === 'expiring'
            ? fill(SENTENCES.pivTriggerExpiring, days)
            : fill(SENTENCES.pivTriggerBoth, days)),
        fill(SENTENCES.snooze, { days: String(rules.pivSnoozeDays) }),
        Number(rules.pivGraceDays) > 0
          ? fill(SENTENCES.grace, { days: String(rules.pivGraceDays) })
          : SENTENCES.noGrace,
        rules.pivTarget === 'rekey' ? SENTENCES.pivTargetRekey
                                    : SENTENCES.pivSuperseded);
    }
    if (rules.codeEnabled === true) {
      out.push('a person whose only second factor is TOTP, HOTP or Yubico ' +
        'OTP is asked to register a passkey after signing in',
        fill(SENTENCES.snooze, { days: String(rules.codeSnoozeDays) }),
        Number(rules.codeGraceDays) > 0
          ? fill(SENTENCES.grace, { days: String(rules.codeGraceDays) })
          : SENTENCES.noGrace);
    }
    if (rules.lostTokenEnabled === true) {
      out.push('a person whose hardware token loss left them without a ' +
        'passkey or PIV certificate is asked to register a replacement ' +
        'passkey after signing in',
        fill(SENTENCES.snooze,
             { days: String(rules.lostTokenSnoozeDays) }),
        Number(rules.lostTokenGraceDays) > 0
          ? fill(SENTENCES.grace,
             { days: String(rules.lostTokenGraceDays) })
          : SENTENCES.noGrace);
    }
    if (rules.name !== DEFAULT_PROFILE) {
      out.unshift(fill(SENTENCES.appliesTo, {
        precedence: String(rules.precedence) }));
    }
    log.debug("Leaving PostLoginPolicy.describe().");
    return out;
  }

  // -------------------------------------------------------------------------
  // WRITING.
  // -------------------------------------------------------------------------
  private checkProfileName(name: unknown): string | null {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.checkProfileName().");
    const text = String(name || DEFAULT_PROFILE).trim();
    if (text !== DEFAULT_PROFILE && !PROFILE_NAME.test(text)) {
      log.debug("Leaving PostLoginPolicy.checkProfileName().");
      return 'A post-login profile is "' + DEFAULT_PROFILE + '" or a name of ' +
             'lower-case letters, digits and hyphens, at most 64; "' +
             text.slice(0, 64) + '" is neither.';
    }
    log.debug("Leaving PostLoginPolicy.checkProfileName().");
    return null;
  }

  /**
   * Validates a whole profile as sent; every field is required, except an
   * unticked checkbox on the console's form.
   *
   * @param given - the submitted fields
   * @returns the parsed values and the problems found
   */
  validate(given?: Record<string, any> | null) {
    const { log } = this.deps;
    log.debug('Entering PostLoginPolicy.validate().');
    const body = given || {};
    const values: Record<string, boolean | number | string> = {};
    const problems: string[] = [];
    FIELDS.forEach((field) => {
      let raw = body[field.key];
      if (raw === undefined && field.type === 'bool' &&
          body.form === 'console') {
        raw = 'false';
      }
      if (raw === undefined && field.optional) {
        // LEFT OUT (#2009): the row keeps what the profile stored, at the
        // save. A client written before the block existed sends none of
        // it, and must not be refused for it.
        return;
      }
      if (raw === undefined) {
        problems.push('`' + field.key + '` (' + field.label + ') is ' +
                      'required. A save replaces the whole profile, so ' +
                      'every field is sent.');
        return;
      }
      if (typeof raw === 'boolean' || typeof raw === 'number') {
        raw = String(raw);
      }
      const parsed = this.parseField(field, raw);
      if (parsed.problem) {
        problems.push(parsed.problem);
        return;
      }
      values[field.key] = parsed.value;
    });
    log.debug('Leaving PostLoginPolicy.validate(). ' + problems.length +
              ' problem(s).');
    return { values: values, problems: problems };
  }

  /**
   * Saves a profile of this realm, replacing it whole.
   *
   * @param name - the profile name: `default`, or a named profile
   * @param given - every field, and for a named profile its precedence
   * @returns `ok` and the profile now in force, or `ok: false` with `errors`
   */
  save(name: unknown, given?: Record<string, any> | null): PolicyResult {
    const { log, errorCodes } = this.deps;
    log.debug('Entering PostLoginPolicy.save(). name=' + name);
    const refused = this.checkProfileName(name);
    if (refused) {
      log.debug('Leaving PostLoginPolicy.save(). Not a profile that can ' +
                'exist.');
      return errorCodes.mark({ ok: false, errors: [refused] },
                             'STS-AUTHN-0470');
    }
    const which = String(name || DEFAULT_PROFILE).trim().toLowerCase();
    const checked = this.validate(given);
    // A NAMED PROFILE CARRIES A PRECEDENCE AND NOTHING ELSE (#1239): the
    // applications and groups it covers name it on their own entries.
    const named = which !== DEFAULT_PROFILE;
    let precedence = DEFAULT_PRECEDENCE;
    if (named) {
      const ranked = PolicySelection.checkPrecedence(given, SELECTION);
      ranked.problems.forEach(function (one) {
        checked.problems.push(one);
      });
      precedence = ranked.precedence;
    }
    if (checked.problems.length) {
      log.debug('Leaving PostLoginPolicy.save(). The values were refused.');
      return errorCodes.mark({ ok: false, errors: checked.problems },
                             'STS-AUTHN-0471');
    }
    if (!this.haveDirectory()) {
      log.debug('Leaving PostLoginPolicy.save(). No directory.');
      return errorCodes.mark({ ok: false,
               errors: ['There is no embedded directory in this process, so ' +
                        'there is nowhere to keep a post-login profile. ' +
                        'ou=postLoginPolicies IS the register.'] },
                             'STS-AUTHN-0472');
    }
    const attributes: Record<string, unknown> = {
      objectClass: ['top', 'stsPostLoginPolicy'],
      description: String((given && given.description) || '').slice(0, 1024)
    };
    // An optional row LEFT OUT keeps what this realm's own entry stored
    // (#2009, the passkey policy's #907 rule): the write replaces the whole
    // entry, so writing nothing for it would switch a block off that a
    // client written before the block existed never mentioned.
    const own = this.entryIn(which);
    const storedValue = function (attribute: string): unknown {
      const held = (own && own.attributes) || {};
      const key = Object.keys(held).filter(function (k) {
        return k.toLowerCase() === attribute.toLowerCase();
      })[0];
      return key === undefined ? undefined : held[key];
    };
    FIELDS.forEach(function (field) {
      const value = checked.values[field.key];
      if (value === undefined && field.optional) {
        const kept = storedValue(field.attribute);
        if (kept !== undefined) {
          attributes[field.attribute] = kept;
        }
        return;
      }
      attributes[field.attribute] = field.type === 'bool'
        ? (value ? 'TRUE' : 'FALSE') : String(value);
    });
    if (!attributes.description) {
      delete attributes.description;
    }
    if (named) {
      attributes.stsPostLoginPrecedence = String(precedence);
    }
    // `{ ok: false }` is truthy. putEntry() answers it for a description
    // that carries an operator code and writes nothing (#1416); `false`
    // is still the directory being full.
    const written = this.directory.writePostLoginPolicy(which,
                                                        attributes) as
      boolean | { ok?: boolean; reason?: string; errors?: string[] };
    if (written && typeof written === 'object' && written.ok === false) {
      log.debug('Leaving PostLoginPolicy.save(). A description carries an ' +
                'operator code.');
      return errorCodes.mark({ ok: false, errors: written.errors || [] },
        written.reason === 'nul' ? 'STS-LDAP-0008' : 'STS-LDAP-0211');
    }
    if (!written) {
      log.debug('Leaving PostLoginPolicy.save(). The directory refused.');
      return errorCodes.mark({ ok: false,
               errors: ['The directory would not store the profile — it is ' +
                        'at its maximum number of entries.'] },
                             'STS-AUTHN-0472');
    }
    log.debug('Leaving PostLoginPolicy.save(). Stored.');
    return { ok: true, profile: this.read(which) };
  }

  /**
   * Deletes a profile of this realm: `default` goes back to inheriting, and
   * a named profile is removed whole.
   *
   * @param name - the profile name
   * @returns `ok`, whether an entry was removed, and the profile now in force
   */
  reset(name: unknown): PolicyResult {
    const { log, errorCodes } = this.deps;
    log.debug('Entering PostLoginPolicy.reset(). name=' + name);
    const refused = this.checkProfileName(name);
    if (refused) {
      log.debug('Leaving PostLoginPolicy.reset(). Not a profile that can ' +
                'exist.');
      return errorCodes.mark({ ok: false, errors: [refused] },
                             'STS-AUTHN-0470');
    }
    const which = String(name || DEFAULT_PROFILE).trim().toLowerCase();
    if (!this.haveDirectory()) {
      log.debug('Leaving PostLoginPolicy.reset(). No directory.');
      return { ok: true, removed: false, profile: this.read(which) };
    }
    // NOT WHILE AN APPLICATION OR A GROUP NAMES IT (#1239): it would be
    // left naming a profile the realm does not hold.
    const held = which === DEFAULT_PROFILE ? null
      : PolicySelection.deleteProblem('post-login policy', which,
                                      this.namedBy(which));
    if (held) {
      log.debug('Leaving PostLoginPolicy.reset(). Still named.');
      return errorCodes.mark({ ok: false, errors: [held] },
                             'STS-AUTHN-0543');
    }
    const removed = !!this.directory.deletePostLoginPolicy(which);
    log.debug('Leaving PostLoginPolicy.reset(). ' +
              (removed ? 'Removed.' : 'Nothing stored.'));
    return { ok: true, removed: removed, profile: this.read(which) };
  }

  /**
   * Says whether the policy is enforced; it is, in both modes.
   *
   * @returns true
   */
  enforced(): boolean {
    const { log } = this.deps;
    log.debug("Entering PostLoginPolicy.enforced().");
    log.debug("Leaving PostLoginPolicy.enforced().");
    return true;
  }
}

const slot = new InstanceSlot<PostLoginPolicy>(
  'common/post_login_policy',
  () => new PostLoginPolicy(PostLoginPolicy.defaultDeps()),
  null,
  log);

slot.buildNowUnlessDeferred();

// A GROUP NAMES ITS POST-LOGIN PROFILE (#1239): declared, so the group page
// draws its picker and the directory's group writer checks it, offering
// `default` and the realm's named profiles as they stand when asked.
PolicySelection.declareReference('group', REFERENCES.group,
  'post-login policy',
  function () {
    log.debug("Entering post-login policy reference choices.");
    const names = slot.get().list().map(function (one) {
      return String(one.name);
    });
    log.debug("Leaving post-login policy reference choices.");
    return names;
  });

/**
 * The post-login activity policy (#1096): what a person is asked to do after
 * signing in, with named profiles an application or a group names. The
 * seventh policy on Directory > Policies. The exports forward to the
 * instance the composition root installs.
 *
 * @namespace
 */
export = {
  PostLoginPolicy: PostLoginPolicy,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: PostLoginPolicy): void => slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  DEFAULT_PROFILE: PostLoginPolicy.DEFAULT_PROFILE,
  DEFAULTS: PostLoginPolicy.DEFAULTS,
  FIELDS: PostLoginPolicy.FIELDS,
  FIELD_BY_KEY: PostLoginPolicy.FIELD_BY_KEY,
  SELECTORS: PostLoginPolicy.SELECTORS,
  SCHEMA: PostLoginPolicy.SCHEMA,
  SENTENCES: PostLoginPolicy.SENTENCES,
  ACTIVITIES: PostLoginPolicy.ACTIVITIES,
  REFERENCES: PostLoginPolicy.REFERENCES,
  setDirectory: slot.forward('setDirectory'),
  directoryInstalled: slot.forward('directoryInstalled'),
  read: slot.forward('read'),
  list: slot.forward('list'),
  personGroups: slot.forward('personGroups'),
  profileNameFor: slot.forward('profileNameFor'),
  forPerson: slot.forward('forPerson'),
  namedBy: slot.forward('namedBy'),
  anyEnabled: slot.forward('anyEnabled'),
  validate: slot.forward('validate'),
  save: slot.forward('save'),
  reset: slot.forward('reset'),
  describe: slot.forward('describe'),
  enforced: slot.forward('enforced')
};
