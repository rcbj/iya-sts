// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: consent.ts
//
// ---------------------------------------------------------------------------
// CONSENT: WHAT A PERSON HAS AGREED THIS APPLICATION MAY ASK FOR ON THEIR
// BEHALF.
//
// The authorization endpoint has always issued whatever was asked for. Since
// 2026-09-01 it asks the person first: the FIRST time a given username signs in
// to a given application for a given scope, `/oauth2/consent` is drawn, and
// nothing is issued until they press a button. The answer is written into the
// embedded directory, on the person's own entry, so the second sign-in is
// silent and an `ldapsearch` can read what somebody agreed to.
//
// ---------------------------------------------------------------------------
// THE UNIT IS (PERSON, APPLICATION, SCOPE) AND IT IS ONE VALUE.
//
// Not (person, application) with a list hanging off it, and not (person,
// application) with a snapshot of the whole scope string. Both of those were
// considered and both answer the wrong question:
//
//   * A SNAPSHOT of the scope string means `openid profile` and `profile
//     openid` are two different consents, and adding one scope to a client's
//     request throws away the agreement to the other four.
//   * A LIST hanging off a pair means one attribute value that grows, which a
//     directory cannot add to or remove from a member of — every change would
//     be a read, a rewrite and a race.
//
// One value per triple makes every operation an `add` or a `remove` of exactly
// the thing being talked about, which is what LDAP is good at, and it makes the
// question the authorization endpoint asks — "which of these five scopes has
// this person not agreed to for this client" — a set difference rather than a
// parse.
//
// ---------------------------------------------------------------------------
// THE VALUE'S SHAPE, AND WHY THE CLIENT_ID IS LAST.
//
//     oauthConsent: 20260901143000Z openid webapp1
//     oauthConsent: 20260901143000Z https://example.com/write webapp1
//
// Three fields separated by a SPACE: when it was agreed, the scope, and the
// application it was agreed for. The order is not cosmetic — it is the only
// order this value can be parsed in without a rule somebody can break:
//
//   * The TIMESTAMP is a GeneralizedTime, which is digits and a `Z`. It cannot
//     contain a space.
//   * The SCOPE cannot contain a space either, and that is guaranteed by
//     CONSTRUCTION rather than by a check: a scope value only ever reaches this
//     module by having been split out of a space-delimited `scope` parameter
//     (RFC 6749 section 3.3), so a value with a space in it is not one scope.
//   * The CLIENT_ID is the one field with no rule at all. `identifierProblem()`
//     in applications.js refuses only a line break, a NUL and 512 characters —
//     a client_id may contain a space, a `|`, a `/`, anything. So it goes LAST
//     and takes the whole remainder of the value.
//
// That is why the delimiter is a space and not this repository's usual `|`: the
// `|` convention (`oauthPermission`'s `name|description`) works because the
// unconstrained field is last there too, and here the unconstrained field
// contains `|` as happily as anything else.
//
// **A PERMISSION IDENTIFIER IS STORED WHOLE.** `https://example.com/write` is
// what the client put in its `scope`, so it is what is recorded and what the
// page shows. Storing the resolved permission NAME (`write`) instead was
// refused for the reason the whole feature exists: two resources may both
// expose `read`, the person agreed to one of them, and a consent recorded as
// `read` would silently cover the other.
//
// ---------------------------------------------------------------------------
// GLOBAL CONSENT: THE SECOND HALF, AND IT IS CONFIGURATION RATHER THAN A
// RECORD.
//
// `oauthGlobalConsent` is an attribute on the CLIENT APPLICATION's entry, one
// value per scope. A scope named there is never asked about: every person who
// signs in to that application skips the prompt for it, and nothing is written
// to anybody's entry. It is how an operator says "this application's use of
// `openid` and `profile` is agreed for everybody here" without visiting a
// person's entry.
//
// **IT IS KEYED ON (APPLICATION, SCOPE) AND NOT ON THE SCOPE ALONE**, and that
// is the decision worth defending. A service-wide list of scopes nobody is ever
// asked about would be shorter to configure and would mean that consenting
// `read` for one application consented it for every application that could
// spell it — including one registered five minutes ago by somebody else. The
// pair is the smallest thing that says what an operator actually means.
//
// **IT IS AN OVERRIDE AND NOT A RECORD, so it writes nothing down about the
// person.** Turning it off leaves no trace behind: the next sign-in is prompted
// again, because nobody ever agreed to anything. That is the opposite of the
// per-user half, which survives the setting being turned off and back on — and
// the difference is exactly the point of having both.
//
// ---------------------------------------------------------------------------
// IT IS A LIBRARY (rule 3), IT REGISTERS NO ROUTE, AND IT HOLDS NO STORE.
//
// The store is the DIRECTORY, in both halves: `ou=users` for what a person
// agreed and `ou=applications` for what was configured. A Map here would be a
// second store that looked right on its own and silently disagreed with an
// `ldapsearch` — the same rule `applications.js` and `app_permissions.ts` both
// state about themselves at length.
//
// It requires `helpers.js`, `config.js`, `applications.js`, `error_codes.js`
// and `admin_stats.js` (for `personKeyOf()`, so that `alice`,
// `urn:uuid:<entryUUID>` and `alice@REALM` are one person here exactly as they
// are one entry in the directory), and NOTHING requires it back — so it closes
// no cycle and moves no route. Since #172 it reaches `oauth-oidc/oauth2_bcp.js`
// LAZILY (`defaultDeps()`'s `grants`), when a withdrawal follows a refresh
// token's grant — see the block above `withdrawnStamp()`, which is also where
// WITHDRAWN MEANS WITHDRAWN is argued.
//
// **THE DIRECTORY ARRIVES THROUGH `setDirectory()`, WHICH `ldap_server.js`
// FILLS AT ITS OWN REQUIRE TIME.** That is the same inversion
// `group_claims.ts`, `applications.js`, `federation.js`, `spiffe_registry.js`,
// `vc_claims.js` and `admin_rbac.js` all use, and for their reason:
// `ldap_server.js` is required at 21 precisely so that its routes are
// registered last, and a require from here would drag every `/ldap` and
// `/admin/ldap` route to the front of the router `/admin/sts-metadata` is built
// by walking (rule 1).
//
// **A SERVICE WHOSE SLOT WAS NEVER FILLED PROMPTS EVERY TIME AND SAYS SO.**
// Not "consents to everything": an unfillable store means an agreement that
// cannot be remembered, and the honest behaviour is to ask again rather than to
// behave as though the answer had been kept. `state().storable` is what the
// console reports it with.
//
// ---------------------------------------------------------------------------
// PER REALM FOR FREE, AND THAT IS NOT AN ACCIDENT.
//
// Both halves live in the directory, the directory is a subtree per realm since
// 2026-08-25, and `applications.js`'s registry is that subtree's
// `ou=applications`. So a consent agreed in `acme` is invisible in the default
// realm without one line in this file mentioning a realm — which is the
// property `common/CLAUDE.md` says to check a new store against, answered by
// having no store.
//
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16).
//
// `Consent` takes the logger, the settings, the application registry, the
// error-code table and the counters through `ConsentDeps`, and holds the
// directory slot as a field. The module still exports every name it did —
// `setDirectory` included, which `ldap/ldap_server.js` fills at its require
// time. Since #50's R2 the composition root builds the instance
// (`Consent.defaultDeps()`) and installs it; the module's old export names are
// FACADES that forward to it, for the JavaScript callers, and a process without
// the root builds a default when this module finishes loading. Its `wire()`
// writes the load line, which reads the instance. `Consent` is exported beside
// them for that root.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import config = require('./config');
import DomainMap = require('./domain_map');
import applications = require('./applications');
// The registry of failure codes, a LEAF. A refusal carries its code
// NON-ENUMERABLY on the result (`errorCodes.mark()`), so the JSON a console or
// `/admin-api` caller serialises from it is unchanged.
import errorCodes = require('./error_codes');
// For personKeyOf() only. A LIBRARY REQUIRING A LIBRARY (rule 3e's test):
// admin_stats.js registers no route and does not require this file, so this
// closes no cycle and moves nothing in the router.
import stats = require('./admin_stats');
// The audit log, for `record()`'s one row (#2744). A plain import: `audit.js`
// requires none of this service's registers, and `admin_stats` above has
// already loaded it, so this moves no load and closes no cycle.
import audit = require('./audit');
import InstanceSlot = require('./instance_slot');
// FAPI 1.0 Part 1 section 5.2.2 item 12 (#138): a leaf requiring helpers and
// config only, with no instance, so requiring it this early builds nothing.
import fapi = require('../oauth-oidc/fapi');
// WHICH SCOPES STILL NEED AN ANSWER IS THE ISSUANCE POLICY'S (#305, part D of
// #88): this file gathers the facts — what the person agreed to, what a
// global consent covers — and asks the per-scope question at the `consent`
// stage through the gate. The screen, the records and the Deny button stay
// here: a policy cannot draw a page (rcbj's decision).
import gate = require('./issuance_gate');
import scopeVerdicts = require('../xacml/xacml_scope_verdicts');

// The attribute a person's agreement is written into, and the one an operator's
// override is written into. Named here rather than spelled at each call site so
// that `ldap_server.js`'s canonical-name table, the console, the management API
// and the two writers below cannot come to disagree about the capitalisation —
// which is a real failure mode in a directory that lower-cases its keys and
// shows them back canonically.
/** The attribute on a person's entry that holds their consents. */
const USER_ATTRIBUTE = 'oauthConsent';
/**
 * The attribute on an application's entry that consents a scope for
 * everybody.
 */
const GLOBAL_ATTRIBUTE = 'oauthGlobalConsent';

// The directory slot: seven functions, validated whole. The last three are
// the WITHDRAWALS (#172), `oauthConsentWithdrawn` on the same entry.
interface ConsentDirectory {
  consentsOf(key: string): { values?: string[] } | null | undefined;
  addConsent(key: string, values: string[]):
    { ok?: boolean; dn?: string; reason?: string } | null | undefined;
  removeConsent(key: string, values: string[]):
    { dn?: string } | null | undefined;
  listConsents():
    Array<{ username: string; dn: string; values?: string[] }> |
    null | undefined;
  withdrawalsOf(key: string): { values?: string[] } | null | undefined;
  addWithdrawal(key: string, values: string[]):
    { ok?: boolean; dn?: string; reason?: string } | null | undefined;
  removeWithdrawal(key: string, values: string[]):
    { dn?: string } | null | undefined;
  // THE GLOBAL CONSENTS APPLIED FOR A PERSON (#537), `oauthConsentApplied`.
  // Optional: a directory without them records nothing and the portal lists
  // nothing, which is all they are for.
  appliedConsentsOf?(key: string): { values?: string[] } | null | undefined;
  addAppliedConsent?(key: string, values: string[]):
    { ok?: boolean; dn?: string; reason?: string } | null | undefined;
  removeAppliedConsent?(key: string, values: string[]):
    { dn?: string } | null | undefined;
  // THE HOLDERS A PAGE AT A TIME (#820). Optional: a directory held in
  // memory has none, and `register()` answers there. Each answers null
  // where the directory is not windowed.
  consentHoldersPageAsync?(offset: number, limit: number):
    Promise<{ total: number; read: number;
              rows: Array<{ username: string; dn: string;
                            values?: string[] }> } | null>;
  consentHolderNamedAsync?(name: string):
    Promise<{ row: { username: string; dn: string;
                     values?: string[] } | null } | null>;
}

/**
 * How many consent holders an exact client_id or scope search looks inside,
 * where the directory is in the store (#820): the values are sealed inside
 * each entry, so no index can find one.
 */
import CommonProperties = require('./properties');
const CONSENT_SEARCH_SCAN = CommonProperties.CONSENT_SEARCH_SCAN;

/** How many holders one page of that scan asks the store for. */
const CONSENT_SCAN_PAGE = CommonProperties.CONSENT_SCAN_PAGE;

// What revoking a grant's tokens needs from `oauth-oidc/oauth2_bcp.js` — the
// #102 bookkeeping of what one grant issued. Reached LAZILY (see
// `defaultDeps()`), because that module is an OAuth library with stores of
// its own and this one is required long before it.
interface GrantBookkeeping {
  familyOfRefresh(claims: { jti?: string }): string;
  grantMembersOf(familyId: string, alsoJti?: string): string[];
  revokeFamily(familyId: string, clientId: string): Promise<boolean>;
}

// What a consent needs from the rest of the service.
interface ConsentDeps {
  log: typeof helpers.log;
  config: typeof config;
  applications: typeof applications;
  errorCodes: typeof errorCodes;
  stats: typeof stats;
  fapi: typeof fapi;
  grants: () => GrantBookkeeping;
  // The job that revokes what could not be read, lazily for the same reason.
  leftovers: () => { revocationLeft(notice: any): void };
  gate: typeof gate;
  scopeVerdicts: typeof scopeVerdicts;
  audit: typeof audit;
}

// How an agreement arrived, for `record()`'s audit row: the protocol that
// sent the person to the question, the channel, and the names the row lists
// when they are more than the scopes (an RFC 9396 detail's type).
interface ConsentVia {
  protocol?: string;
  channel?: string;
  names?: string[];
}

// A GeneralizedTime stamp's exact shape — see `parseConsentValue()`.
const CONSENT_STAMP = /^\d{14}Z$/;

// A WITHDRAWAL's stamp (#172): the same GeneralizedTime WITH MILLISECONDS
// (RFC 4517 section 3.3.13 allows the fraction). A consent is compared with
// nothing finer than a second; a withdrawal is compared with the instant a
// grant was made, and two acts in one second must still be told apart.
const WITHDRAWN_STAMP = /^\d{14}\.\d{3}Z$/;

// The attribute a withdrawal is written into, on the person's entry and on
// the application's.
/** The attribute on a person's entry that records their withdrawals. */
const WITHDRAWN_ATTRIBUTE = 'oauthConsentWithdrawn';
/**
 * The attribute on an application's entry that records withdrawals of its
 * global consent.
 */
const GLOBAL_WITHDRAWN_ATTRIBUTE = 'oauthGlobalConsentWithdrawn';

// THE GLOBAL CONSENTS APPLIED FOR A PERSON (#537). A global consent writes
// nothing about anybody — that is the whole of what makes it an override
// rather than a record — so `/portal/consents` had nothing to list for an
// application whose scopes an administrator agreed to for everyone. The
// authorization endpoint now writes, the first time a sign-in passes consent
// because the application's `oauthGlobalConsent` covered a scope, one value
// per (application, scope) in `oauthConsent`'s grammar. It records what
// HAPPENED and decides nothing: `outstanding()` never reads it, and taking
// the global consent away makes it stop being shown rather than deleting it.
/** The attribute on a person's entry that records global consents applied. */
const APPLIED_ATTRIBUTE = 'oauthConsentApplied';

// The token kinds a withdrawal revokes: what a grant under consent issued
// and a client can present again. An ID Token is presented to nobody here.
const GRANT_TOKEN_KINDS = ['access_token', 'refresh_token'];

/**
 * Consent: what a person has agreed an application may ask for on their
 * behalf, one directory value per (person, application, scope).
 *
 * Also the global override on an application's entry, and withdrawal: a
 * withdrawn consent revokes what was issued under it and refuses the
 * refresh grant from then on.
 */
// THE ONE SCOPE A SAML 2.0, SAML 1.1 OR WS-FEDERATION SIGN-IN IS CONSENTED
// UNDER (ASVS 5.0.0 7.6.2, `common/sso_consent.ts`). Those protocols carry no
// scope, so the register files the person's answer to "may this application
// sign me in" under this one, beside the OAuth scopes of the same entry. A URN
// so that no OAuth client's own scope can be mistaken for it.
const SSO_SIGN_IN_SCOPE = 'urn:iya-sts:scope:sign-in';

class Consent {
  /** The attribute on a person's entry that holds their consents. */
  static readonly USER_ATTRIBUTE = USER_ATTRIBUTE;
  /** The attribute on an application's entry that holds global consents. */
  static readonly GLOBAL_ATTRIBUTE = GLOBAL_ATTRIBUTE;

  private directory: ConsentDirectory | null = null;

  /**
   * Builds the consent register over the given dependencies.
   *
   * @param deps - the logger, settings, application register, error codes,
   *   the issued-token register, the FAPI profile and the grant bookkeeping
   */
  constructor(private readonly deps: ConsentDeps) {
    deps.log.debug("Entering Consent.constructor().");
    deps.log.debug("Leaving Consent.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): ConsentDeps {
    log.debug("Entering Consent.defaultDeps().");
    log.debug("Leaving Consent.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      applications: applications,
      errorCodes: errorCodes,
      stats: stats,
      fapi: fapi,
      gate: gate,
      scopeVerdicts: scopeVerdicts,
      audit: audit,
      // LAZILY, and it is the one module here that is: `oauth2_bcp.js` is
      // loaded by the OAuth modules at 9, this one at 8a, and a require at
      // the top of this file would run that module's store declarations
      // before the ones it expects to find — for a function asked only when
      // somebody withdraws a consent.
      grants: function grants(): GrantBookkeeping {
        log.debug("Entering grants().");
        log.debug("Leaving grants().");
        return require('../oauth-oidc/oauth2_bcp');
      },
      leftovers: function leftovers(): any {
        log.debug("Entering leftovers().");
        log.debug("Leaving leftovers().");
        return require('../oauth-oidc/authorization_revocation');
      }
    };
  }

  // What loading this module did with its instance before R2, run once
  // for whichever instance is installed (#50, R2).
  /**
   * Runs, once for whichever instance is installed, what loading this module
   * did before the composition root: it logs the register's state.
   *
   * @param instance - the installed instance
   */
  static wire(instance: Consent): void {
    log.debug("Entering Consent.wire().");
    log.info('The consent register is loaded. The authorization endpoint ' +
             'asks a person before it issues anything for a scope they have ' +
             'not agreed to for that application (oauth2.consentRequired, ' +
             (instance.required() ? 'ON' : 'OFF') + '). Answers are ' +
             'written to ' + USER_ATTRIBUTE + ' on the person\'s own entry; ' +
             GLOBAL_ATTRIBUTE + ' on an application\'s entry consents a ' +
             'scope for everybody without writing anything about anybody.');
    log.debug("Leaving Consent.wire().");
  }

  // ---------------------------------------------------------------------------
  // THE DIRECTORY SLOT.
  //
  // Seven functions, and it is validated WHOLE for `setLogoutReader()`'s
  // reason:
  // a filler that installed the two READS and neither WRITE would leave a
  // service that draws the consent screen, records nothing, and draws it again
  // on the next request — a loop with a button in it, and every part of it
  // working. And one that installed the four consent hooks without the three
  // WITHDRAWAL hooks (#172) could take a consent away without saying when, so
  // a re-consent would revive every refresh token granted before it.
  // ---------------------------------------------------------------------------
  /**
   * Fills the directory slot with the seven functions that read and write
   * consents and withdrawals.
   *
   * The hooks are validated whole: a set missing any one is refused and the
   * slot keeps what it had.
   * @param hooks - the directory's consent and withdrawal functions
   * @returns true when installed, false when refused
   */
  setDirectory(hooks: ConsentDirectory | null | undefined): boolean {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Consent.setDirectory().");
    const needed = ['consentsOf', 'addConsent', 'removeConsent',
                    'listConsents', 'withdrawalsOf', 'addWithdrawal',
                    'removeWithdrawal'];
    const missing = needed.filter(function (name) {
      return !hooks || typeof hooks[name] !== 'function';
    });
    if (missing.length) {
      log.error(errorCodes.tag('STS-REG-0028') +
                'consent: setDirectory() was given something without ' +
                missing.join(', ') + ', so it was refused whole. The ' +
                'consent screen would otherwise draw, record nothing and ' +
                'draw again on the next request.');
      log.debug("Leaving Consent.setDirectory(). Refused.");
      return false;
    }
    this.directory = hooks;
    log.debug("Leaving Consent.setDirectory(). The consent register is " +
              "backed by the directory.");
    return true;
  }

  // WHAT IS IN THE SLOT, so that a test which stubs it can put back WHAT WAS
  // THERE (2026-09-18) — `applications.directoryInstalled()`'s reason, one
  // module along. `tests/run.js` runs every file in one process, and
  // `tests/consent.js` ended by installing a stub whose writes answer
  // `noEntry` and whose reads come back empty: its closing comment said
  // `setDirectory(null)` had removed it, but this function REFUSES anything
  // short of the four hooks and keeps what it had. So every later file that
  // recorded a consent recorded nothing, with no error anywhere —
  // `tests/consent_paging.js` was the first to notice. A test cannot re-run
  // `ldap_server.js`'s fill (a cached module does not re-execute), so the only
  // honest restore is this.
  //
  // Nothing in the SERVICE calls it: the slot is filled once, at the
  // directory's require time, and no code path replaces it.
  /**
   * Returns what is in the directory slot, so a test that stubs it can put
   * back what was there.
   *
   * @returns the installed hooks, or null
   */
  directoryInstalled(): ConsentDirectory | null {
    const { log } = this.deps;
    log.debug("Entering Consent.directoryInstalled().");
    log.debug("Leaving Consent.directoryInstalled().");
    return this.directory || null;
  }

  // Is the store reachable at all? Read by the console and by the screen, which
  // both say so rather than letting a person press a button whose effect will
  // not survive the redirect.
  /**
   * Says whether the consent store is reachable at all.
   *
   * @returns true when the directory slot is filled
   */
  storable() {
    const { log } = this.deps;
    log.debug("Entering Consent.storable().");
    log.debug("Leaving Consent.storable().");
    return !!this.directory;
  }

  // ---------------------------------------------------------------------------
  // THE SETTING.
  //
  // `oauth2.consentRequired` is the one switch, and unlike almost everything
  // else in this service it is ON by default. The argument for that is not the
  // usual one — a mock exists to exercise clients, and the client behaviour
  // being exercised here is the one every real authorization server produces on
  // a first sign-in. A client that has never met a consent screen has never run
  // the code that survives one.
  //
  // OFF means EXACTLY what this service did before this file existed: nothing
  // is asked, nothing is recorded, and `prompt=consent` is honoured no
  // differently from any other prompt value. It is not "consent everything" —
  // no agreement is written down, so turning the setting back on asks again.
  // ---------------------------------------------------------------------------
  //
  // A FAPI PROFILE (#138) REQUIRES IT whatever the setting says: section
  // 5.2.2 item 12, "shall require explicit approval by the user to authorize
  // the requested scope if it has not been previously authorized".
  /**
   * Says whether consent is asked for: `oauth2.consentRequired` (on by
   * default), a FAPI profile, which requires it whatever the setting says, or
   * a client the realm accepts from any publisher (#3716), about which the
   * person's answer is the only decision anybody makes.
   *
   * @param clientId - the client asking, where there is one
   * @returns true when the authorization endpoint must ask
   */
  required(clientId?: unknown): boolean {
    const { log, config, fapi, applications } = this.deps;
    log.debug("Entering Consent.required().");
    log.debug("Leaving Consent.required().");
    // FAPI 1.0 item 12 only; FAPI 2.0 leaves consent to the ordinary rules
    // (rcbj, #140). A client admitted from a document nobody listed, and no
    // other client whose client_id is an https URL (#3716).
    return !!config.value('oauth2.consentRequired') ||
      fapi.requiresConsent() ||
      (typeof clientId === 'string' &&
       applications.unlistedDocumentClient(clientId));
  }

  // ---------------------------------------------------------------------------
  // THE VALUE GRAMMAR. Two functions, and they are each other's inverse.
  // ---------------------------------------------------------------------------

  // A GeneralizedTime, the same spelling ldap_server.js writes, produced here
  // so that this module does not have to reach into the directory for a clock.
  /**
   * Formats an instant as a GeneralizedTime, the spelling `ldap_server.js`
   * writes.
   *
   * @param when - the instant; now when omitted
   * @returns fourteen digits and a `Z`
   */
  generalizedTime(when) {
    const { log } = this.deps;
    log.debug("Entering Consent.generalizedTime().");
    const d = when ? new Date(when) : new Date();
    const pad = function (n: number, width?: number): string {
      log.debug("Entering pad().");
      log.debug("Leaving pad().");
      return String(n).padStart(width || 2, '0');
    };
    log.debug("Leaving Consent.generalizedTime().");
    return pad(d.getUTCFullYear(), 4) + pad(d.getUTCMonth() + 1) +
      pad(d.getUTCDate()) + pad(d.getUTCHours()) + pad(d.getUTCMinutes()) +
      pad(d.getUTCSeconds()) + 'Z';
  }

  /**
   * Builds one consent value: `<GeneralizedTime> <scope> <client_id>`, the
   * client_id last because it is the one field with no rule.
   *
   * @param scope - one scope
   * @param clientId - the application's client_id
   * @param when - when it was agreed
   * @returns the attribute value
   */
  consentValueOf(scope, clientId, when) {
    const { log } = this.deps;
    log.debug("Entering Consent.consentValueOf().");
    const leaf = String(scope == null ? '' : scope).trim();
    const who = String(clientId == null ? '' : clientId).trim();
    log.debug("Leaving Consent.consentValueOf().");
    return this.generalizedTime(when) + ' ' + leaf + ' ' + who;
  }

  // The inverse. TWO splits and not three: the client_id takes everything after
  // the second space, because it is the one field with no rule about what it
  // may contain.
  //
  // **THE FIRST FIELD IS CHECKED AGAINST THE TIMESTAMP'S SHAPE, and that check
  // is what tells a value this service wrote from a sentence somebody typed.**
  // An `ldapmodify` reaches this attribute like every other, and a grammar that
  // only counted spaces would read `this is not a consent` as a consent to `is`
  // for a client called `not a consent` — a consent to something nobody asked
  // for, invented by a parser out of prose. Fourteen digits and a `Z` is
  // `generalizedTime()`'s output exactly, so anything else comes back with an
  // empty `scope`, which every reader below treats as "not a consent" rather
  // than as a consent to nothing. (`CONSENT_STAMP`, at the top of the file.)
  /**
   * Parses a consent value; the inverse of `consentValueOf()`.
   *
   * A value whose first field is not a GeneralizedTime comes back with an
   * empty `scope`, which every reader treats as not a consent.
   * @param value - the attribute value
   * @returns `{ at, scope, client, raw }`
   */
  parseConsentValue(value) {
    const { log } = this.deps;
    log.debug("Entering Consent.parseConsentValue().");
    const text = String(value == null ? '' : value).trim();
    const first = text.indexOf(' ');
    if (first < 0) {
      log.debug("Leaving Consent.parseConsentValue().");
      return { at: '', scope: '', client: '', raw: text };
    }
    const second = text.indexOf(' ', first + 1);
    if (second < 0) {
      log.debug("Leaving Consent.parseConsentValue().");
      return { at: '', scope: '', client: '', raw: text };
    }
    const at = text.slice(0, first);
    if (!CONSENT_STAMP.test(at)) {
      log.debug("Leaving Consent.parseConsentValue().");
      return { at: '', scope: '', client: '', raw: text };
    }
    log.debug("Leaving Consent.parseConsentValue().");
    return {
      at: at,
      scope: text.slice(first + 1, second),
      client: text.slice(second + 1),
      raw: text
    };
  }

  // WHO SOMEBODY IS, in the one spelling this whole feature files answers
  // under.
  //
  // It is `admin_stats.js`'s normalisation and nothing of this module's own —
  // `alice`, `alice@EXAMPLE.COM` and `urn:uuid:<entryUUID>` are one entry in
  // the directory, so they have to be one person here or somebody would be
  // asked again for every spelling of their own name. Exported because
  // `consent_screen.js` has to compare the session against the record it is
  // answering, and a second normalisation over there would be a second opinion
  // about who is at the keyboard.
  /**
   * Returns who somebody is, in the one spelling consent answers are filed
   * under (`admin_stats.js`'s normalisation).
   *
   * @param value - a username, principal or `urn:uuid:` subject
   * @returns the normalised identity key
   */
  identityOf(value) {
    const { log, stats } = this.deps;
    log.debug("Entering Consent.identityOf().");
    log.debug("Leaving Consent.identityOf().");
    return stats.personKeyOf(value);
  }

  // THE SCOPES IN A `scope` PARAMETER, deduplicated, in the order they were
  // asked for. RFC 6749 section 3.3 makes the value space-delimited and says
  // nothing about order or repetition, so `openid openid profile` is two scopes
  // and the consent screen must not list `openid` twice.
  /**
   * Splits a `scope` parameter into its scopes, deduplicated, in the order
   * they were asked for.
   *
   * @param scope - the space-delimited scope string
   * @returns the scopes
   */
  scopesOf(scope) {
    const { log } = this.deps;
    log.debug("Entering Consent.scopesOf().");
    const seen = [];
    String(scope == null ? '' : scope).split(/\s+/).forEach(function (one) {
      if (one && seen.indexOf(one) < 0) {
        seen.push(one);
      }
    });
    log.debug("Leaving Consent.scopesOf().");
    return seen;
  }

  // ---------------------------------------------------------------------------
  // THE GLOBAL HALF: READ, THEN THE TWO WRITES.
  // ---------------------------------------------------------------------------

  // Every scope this application has been globally consented, in the order the
  // attribute holds them. An application with no entry has none, which is not
  // an error: an identifier this registry has never seen is the ordinary case
  // at this endpoint.
  /**
   * Returns every scope an application has been globally consented.
   *
   * @param clientId - the client_id, read on the entry that answers for it
   * @param byIdentifier - true where it is a service provider's or relying
   *   party's own name, which names the entry of that identifier (#3426)
   * @returns the scopes, empty for an application with no entry
   */
  globalConsentsOf(clientId, byIdentifier?: boolean) {
    const { log, applications } = this.deps;
    log.debug("Entering Consent.globalConsentsOf(). clientId=" +
              (clientId || '(none)'));
    const name = String(clientId || '').trim();
    const entry = byIdentifier ? applications.get(name)
      : applications.clientOf(name);
    if (!entry) {
      log.debug("Leaving Consent.globalConsentsOf(). No entry for it.");
      return [];
    }
    log.debug("Leaving Consent.globalConsentsOf().");
    return this.globalConsentsFrom(entry);
  }

  // The same, read off an application view already in hand (#352).
  /**
   * Lists the scopes an application view carries as global consents.
   *
   * @param entry - the application's view
   * @returns the scopes, without repeats
   */
  globalConsentsFrom(entry) {
    const { log } = this.deps;
    log.debug("Entering Consent.globalConsentsFrom().");
    // The OAuthClient's (#1579).
    const raw = DomainMap.fieldOf('OAuthClient', 'globalConsent',
      (entry && entry.fields) || {});
    const out = [];
    (Array.isArray(raw) ? raw :
     (raw === undefined || raw === null || raw === '' ? [] : [raw]))
      .forEach(function (one) {
        const text = String(one).trim();
        if (text && out.indexOf(text) < 0) {
          out.push(text);
        }
      });
    log.debug("Leaving Consent.globalConsentsFrom(). " + out.length +
              " scope(s).");
    return out;
  }

  // GRANT one. It goes through `applications.updateApplication()` rather than
  // writing the attribute here, for the reason app_permissions.ts's five
  // actions do: that function is the ONE door the console form, the management
  // API's generic `update` operation and this action all pass through, so the
  // rules about what may be written live in one place and the
  // `application.update` audit row is written once.
  /**
   * Consents a scope for everybody on an application, through
   * `applications.updateApplication()`.
   *
   * @param clientId - the application's identifier
   * @param scope - one RFC 6749 scope-token
   * @param actor - who did it, for the audit row
   * @returns the update's result with a `message`, or a refusal
   *   `{ ok: false, errors }`
   */
  grantGlobal(clientId, scope, actor?) {
    const { log, applications, errorCodes } = this.deps;
    log.debug("Entering Consent.grantGlobal(). clientId=" + clientId);
    const who = String(clientId == null ? '' : clientId).trim();
    const leaf = String(scope == null ? '' : scope).trim();
    const problem = this.scopeProblem(leaf);
    if (problem) {
      log.debug("Leaving Consent.grantGlobal(). The scope is not usable.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0018');
    }
    const result = applications.updateApplication(who, {
      attribute: GLOBAL_ATTRIBUTE, mode: 'add', value: leaf,
      actor: String(actor || '')
    });
    if (!result.ok) {
      log.debug("Leaving Consent.grantGlobal(). Refused.");
      return result;
    }
    const permission = applications.forPermission(leaf);
    log.info('consent: "' + leaf +
             '" is globally consented for the application "' + who +
             '". Nobody signing in to it will be asked about that scope ' +
             'again, and nothing is written to anybody\'s entry — this is ' +
             'an override rather than a record.');
    log.debug("Leaving Consent.grantGlobal(). ok.");
    return Object.assign({}, result, {
      message: 'Everybody who signs in to "' + who + '" is now treated as ' +
        'having consented to <code>' + leaf + '</code>' +
        (permission ? ', which is the permission "' + permission.name +
          '" exposed by "' + permission.identifier + '"' : '') +
        '. No consent was ' +
        'written onto anybody\'s entry: this is an OVERRIDE, so removing it ' +
        'asks everybody again — including the people who would have said yes.'
    });
  }

  // WITHDRAW ONE. **THE ONE DOOR THAT TAKES `oauthGlobalConsent` OFF AN
  // ENTRY** (#172): `applications.updateApplication()` refuses the generic
  // remove unless it is told this register is the caller
  // (`consentRegister`), because a value taken off there would leave every
  // token issued under it working — the gap this ticket closed.
  //
  // WHAT IT REVOKES: every access and refresh token of this application
  // carrying the scope, for EVERYBODY — except the people who agreed to it
  // themselves, whose tokens were issued under their own consent as much as
  // under the override and still are. The withdrawal instant goes on the
  // APPLICATION's entry (`oauthGlobalConsentWithdrawn`), so re-adding the
  // override covers new grants and revives no old one.
  //
  // **THE HOSTED SURFACES ARE NOT EXEMPT, AND THAT IS DELIBERATE.** The
  // console, the portal and the debugger hold `offline_access` through this
  // override (#118), and their seed says why it is an attribute rather than
  // an exemption: an operator who wants the screen removes the value and gets
  // it. Withdrawing one of them here does what it does to any client: every
  // session of that surface that stood on it cannot renew its tokens and is
  // ended at its next renewal (`oidc_rp.ts`), and the next page runs the code
  // flow — which, the override gone, asks the person. Nobody is locked out.
  // The reply names the surface so an operator is not surprised by it.
  /**
   * Withdraws an application's global consent to a scope: the one door that
   * takes `oauthGlobalConsent` off an entry.
   *
   * Every token of the application carrying the scope is revoked, except for
   * people who agreed to it themselves, and the withdrawal instant is
   * recorded so re-adding the override revives no old grant. This service's
   * own surfaces are not exempt.
   * @param clientId - the application's identifier
   * @param scope - the scope
   * @param actor - who did it, for the audit row
   * @returns the update's result with a `message`, or a refusal
   */
  revokeGlobal(clientId, scope, actor?) {
    const { log, applications, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering Consent.revokeGlobal(). clientId=" + clientId);
    const who = String(clientId == null ? '' : clientId).trim();
    const leaf = String(scope == null ? '' : scope).trim();
    const result = applications.updateApplication(who, {
      attribute: GLOBAL_ATTRIBUTE, mode: 'remove', value: leaf,
      actor: String(actor || ''), consentRegister: true
    });
    if (!result.ok) {
      log.debug("Leaving Consent.revokeGlobal(). Refused.");
      return result;
    }
    const stamp = self.withdrawnStamp();
    const noted = applications.noteGlobalConsentWithdrawn(who, leaf, stamp);
    if (!noted) {
      log.error(errorCodes.tag('STS-REG-0192') + 'consent: the withdrawal of ' +
                'the global consent to "' + leaf + '" for "' + who + '" ' +
                'could not be written onto its entry. Its tokens are ' +
                'revoked; re-adding the override before they expire would ' +
                'let a refresh token the walk did not reach renew.');
    }
    const revoked = self.revokeIssuedUnder({
      clientId: who, scopes: [leaf],
      spare: function (holder) {
        return self.consentsOf(holder).some(function (one) {
          return one.client === who && one.scope === leaf;
        });
      }
    }, 'the global consent to ' + leaf + ' was withdrawn' +
       (actor ? ' by ' + actor : ''),
    // An override is an administrator's (#239): CAEP's `admin`.
    { initiatingEntity: 'admin' });
    const surface = applications.HOSTED_SURFACE_CLIENT_IDS.indexOf(who) >= 0;
    log.info('consent: "' + who + '" no longer consents "' + leaf + '" for ' +
             'everybody; ' + revoked + ' token(s) issued under it were ' +
             'revoked.' + (surface ? ' It is one of this service\'s own ' +
               'surfaces, whose sessions standing on it end at their next ' +
               'renewal.' : ''));
    log.debug("Leaving Consent.revokeGlobal(). ok.");
    return Object.assign({}, result, {
      revoked: revoked, withdrawnAt: stamp,
      message: '"' + who + '" no longer consents <code>' + leaf +
        '</code> for everybody. The next person to sign in asking for it ' +
        'is PROMPTED — ' +
        'including anybody who was covered by this override, because an ' +
        'override records nothing about the people it covered. Somebody who ' +
        'agreed to it personally, before or after, still has that on their ' +
        'entry and is not asked. ' + self.revokedSentence(revoked) +
        ' Tokens of people who agreed to it themselves were left alone.' +
        (surface ? ' <strong>This is one of this service\'s own ' +
          'surfaces</strong>: every session of it that held this scope ' +
          'through the override is ended at its next token renewal, and the ' +
          'person signs in again and is asked.' : '')
    });
  }

  // RFC 6749 section 3.3's `scope-token`. THE RULE ITSELF IS IN
  // `applications.js`, which owns the schema and therefore owns what a value of
  // `oauthGlobalConsent` may be — see the block above `scopeTokenProblem()`
  // there. This is a one-line delegation rather than a re-export so that the
  // name this module's callers use says what it is about.
  /**
   * Checks a value against RFC 6749 section 3.3's `scope-token`, by the rule
   * in `applications.js`.
   *
   * @param scope - the value
   * @returns the problem as a sentence, or empty when it is a scope-token
   */
  scopeProblem(scope) {
    const { log, applications } = this.deps;
    log.debug("Entering Consent.scopeProblem().");
    log.debug("Leaving Consent.scopeProblem().");
    return applications.scopeTokenProblem(scope);
  }

  // ---------------------------------------------------------------------------
  // THE PER-USER HALF: READ, RECORD, REVOKE, FORGET.
  // ---------------------------------------------------------------------------

  // Everything one person has agreed to, parsed. The identity is normalised
  // through `admin_stats.js` first, so that the key this module looks an entry
  // up by is the key the entry was created under — `alice`, `alice@EXAMPLE.COM`
  // and `urn:uuid:<entryUUID>` are one person to the directory and have to be
  // one person here, or somebody would be asked again for every spelling of
  // their own name.
  /**
   * Returns everything one person has agreed to, parsed.
   *
   * @param username - any spelling of the person's identity
   * @returns `{ at, scope, client, raw }` per consent
   */
  consentsOf(username) {
    const { log, stats } = this.deps;
    const self = this;
    log.debug("Entering Consent.consentsOf().");
    if (!this.directory) {
      log.debug("Leaving Consent.consentsOf(). No directory is installed.");
      return [];
    }
    const key = stats.personKeyOf(username);
    if (!key) {
      log.debug("Leaving Consent.consentsOf(). No identity.");
      return [];
    }
    const found = this.directory.consentsOf(key) || {};
    const rows = (found.values || []).map(function (value) {
      return self.parseConsentValue(value);
    })
                                     .filter(function (one) {
      return !!one.scope;
    });
    log.debug("Leaving Consent.consentsOf(). " + rows.length + " consent(s).");
    return rows;
  }

  // ---------------------------------------------------------------------------
  // THE GLOBAL CONSENTS APPLIED FOR A PERSON (#537). `noteApplied()` is called
  // by the authorization endpoint once consent has passed, with the scopes a
  // global consent answered; `appliedConsentsOf()` is what `/portal/consents`
  // draws. See APPLIED_ATTRIBUTE.
  // ---------------------------------------------------------------------------
  /**
   * Records that an application's global consent answered for a person, once
   * per (application, scope): a scope already recorded is not written again,
   * so a sign-in costs a directory write only the first time.
   *
   * Never throws: a record that cannot be written is logged and the sign-in
   * goes on, because nothing reads it to decide anything.
   * @param username - the person
   * @param clientId - the application's client_id
   * @param scopes - the scopes the global consent answered
   * @returns `{ ok, stored, scopes }`, `scopes` being those written now
   */
  noteApplied(username, clientId, scopes) {
    const { log, errorCodes, stats } = this.deps;
    const self = this;
    log.debug("Entering Consent.noteApplied().");
    const who = String(clientId || '').trim();
    const list = (Array.isArray(scopes) ? scopes : self.scopesOf(scopes))
      .filter(Boolean);
    const hooks = this.directory;
    if (!hooks || typeof hooks.appliedConsentsOf !== 'function' ||
        typeof hooks.addAppliedConsent !== 'function') {
      log.debug("Leaving Consent.noteApplied(). No directory hooks.");
      return { ok: true, stored: false, scopes: [] };
    }
    try {
      const key = stats.personKeyOf(username);
      if (!key || !who || !list.length) {
        log.debug("Leaving Consent.noteApplied(). Nothing to record.");
        return { ok: true, stored: false, scopes: [] };
      }
      const held = ((hooks.appliedConsentsOf(key) || {}).values || [])
        .map(function (value) {
          return self.parseConsentValue(value);
        })
        .filter(function (one) {
          return one.client === who;
        })
        .map(function (one) {
          return one.scope;
        });
      const fresh = list.filter(function (scope) {
        return held.indexOf(scope) < 0;
      });
      if (!fresh.length) {
        log.debug("Leaving Consent.noteApplied(). Already recorded.");
        return { ok: true, stored: false, scopes: [] };
      }
      const when = new Date();
      const written = hooks.addAppliedConsent(key, fresh.map(function (scope) {
        return self.consentValueOf(scope, who, when);
      })) || {};
      if (!written.ok) {
        log.warn(errorCodes.tag('STS-REG-0342') + 'consent: the global ' +
                 'consent "' + who + '" carries for ' + fresh.join(', ') +
                 ' answered for "' + key + '", and it could not be ' +
                 'recorded on their entry (' + (written.reason || 'not ' +
                 'written') + '), so /portal/consents will not list it.');
        log.debug("Leaving Consent.noteApplied(). Not written.");
        return { ok: true, stored: false, scopes: [] };
      }
      log.info('consent: the global consent of "' + who + '" answered for "' +
               key + '" (' + fresh.join(', ') + '); recorded on ' +
               (written.dn || 'their entry') + ' as ' + APPLIED_ATTRIBUTE +
               '.');
      log.debug("Leaving Consent.noteApplied(). " + fresh.length +
                " written.");
      return { ok: true, stored: true, scopes: fresh };
    } catch (e) {
      log.warn(errorCodes.tag('STS-REG-0342') + 'consent: recording the ' +
               'global consent "' + who + '" applied for "' +
               String(username || '') + '" threw: ' +
               ((e && e.message) || e));
      log.debug("Leaving Consent.noteApplied(). Threw.");
      return { ok: true, stored: false, scopes: [] };
    }
  }

  /**
   * Returns the global consents that answered for a person and still stand:
   * the application still carries the global consent, and the person has not
   * also agreed to the scope themselves (that is listed as theirs).
   *
   * @param username - any spelling of the person's identity
   * @returns `{ at, scope, client }` per consent
   */
  appliedConsentsOf(username) {
    const { log, stats } = this.deps;
    const self = this;
    log.debug("Entering Consent.appliedConsentsOf().");
    const hooks = this.directory;
    if (!hooks || typeof hooks.appliedConsentsOf !== 'function') {
      log.debug("Leaving Consent.appliedConsentsOf(). No directory hooks.");
      return [];
    }
    const key = stats.personKeyOf(username);
    if (!key) {
      log.debug("Leaving Consent.appliedConsentsOf(). No identity.");
      return [];
    }
    const own = self.consentsOf(username).map(function (one) {
      return one.client + ' ' + one.scope;
    });
    const globals: Record<string, string[]> = {};
    const rows = ((hooks.appliedConsentsOf(key) || {}).values || [])
      .map(function (value) {
        return self.parseConsentValue(value);
      })
      .filter(function (one) {
        if (!one.scope || !one.client ||
            own.indexOf(one.client + ' ' + one.scope) >= 0) {
          return false;
        }
        if (!globals[one.client]) {
          globals[one.client] = self.globalConsentsOf(one.client);
        }
        return globals[one.client].indexOf(one.scope) >= 0;
      })
      .map(function (one) {
        return { at: one.at, scope: one.scope, client: one.client };
      });
    log.debug("Leaving Consent.appliedConsentsOf(). " + rows.length +
              " standing.");
    return rows;
  }

  // ---------------------------------------------------------------------------
  // THE QUESTION THE AUTHORIZATION ENDPOINT ASKS, AND THE ONE FUNCTION THAT
  // ANSWERS IT.
  //
  // Given a person, a client and the `scope` a request carries, which scopes
  // have not been agreed to? Everything about the decision is here rather than
  // at the endpoint, for the reason `oauth2.js`'s `permissionRefusal()` gives:
  // a rule spread across the caller and the library is a rule that gets decided
  // twice.
  //
  // `all: true` is `prompt=consent` — OIDC Core section 3.1.2.1 says the server
  // SHOULD prompt the person for consent again, so every requested scope
  // becomes outstanding whatever is on the entry. What it does NOT do is delete
  // what was already agreed: re-consenting adds nothing that is not already
  // there, and a person who cancels keeps what they had.
  // ---------------------------------------------------------------------------
  //
  // The answer is typed `any` FOR NOW (#50): `oauth-oidc/oauth2.ts`, not yet
  // converted, reads `names` off a union of this answer and its own fallback
  // literal, which a declared shape would make a type error in that file.
  // Declare the shape when that caller is converted.
  /**
   * Answers the authorization endpoint's question: which requested scopes
   * this person has not agreed to for this client.
   *
   * Under a FAPI profile a global consent does not count. `all: true` is
   * `prompt=consent`, which makes every requested scope outstanding without
   * deleting anything already agreed.
   * @param request - `username`, `clientId`, `scope`, `all`, `answered`
   *   (this request's own answer, spent) and `recorded` (what is on file)
   * @returns `{ clientId, scopes, outstanding, names }`, `names` being the
   *   outstanding scopes
   */
  // A public client's identity cannot be assured, so a person's earlier answer
  // does not speak for it (ASVS 5.0.0 10.7.1). This service's own applications
  // are the exception: they are not third parties asking for anything. They
  // are named EXACTLY: a prefix test (`sts-`) also matched every dynamically
  // registered client, whose ids begin `sts-client-` by default.
  //
  // WHAT 10.7.1 DOES NOT MEAN IS THAT THE ANSWER JUST GIVEN IS IGNORED. An
  // EARLIER answer does not speak for a public client; the one the person
  // gave on the screen this authorization request sent them to does, once,
  // for that request. The authorization endpoint spends it (`answered`,
  // below) the way it spends an RFC 9396 Allow; without it the second pass
  // asked again, and again, for ever. And a caller asking what is RECORDED
  // rather than whether to ask (`recorded`) is not forced either.
  alwaysAsks(clientId: string): boolean {
    const { log, applications } = this.deps;
    log.debug("Entering Consent.alwaysAsks().");
    const own: string[] = (applications as any).HOSTED_SURFACE_CLIENT_IDS || [];
    // A CLIENT FROM A CLIENT ID METADATA DOCUMENT IS ASKED ABOUT EVERY TIME
    // (draft-ietf-oauth-client-id-metadata-document-03 section 10.12, #3516):
    // a kept answer must be for one client AND one resource, and what is
    // recorded here names no resource. So none is reused.
    if (((applications as any).clientConfigOf(clientId) || {})
      .metadata_document) {
      log.debug("Leaving Consent.alwaysAsks(). A document client.");
      return true;
    }
    if (own.indexOf(clientId) >= 0 ||
        !require('./config').value('oauth2.consentAlwaysForPublicClients')) {
      log.debug("Leaving Consent.alwaysAsks(). Not asked.");
      return false;
    }
    const meta: any = (applications as any).clientConfigOf(clientId) || {};
    log.debug("Leaving Consent.alwaysAsks().");
    return String(meta.token_endpoint_auth_method || '') === 'none';
  }

  outstanding(request): any {
    const { log, applications } = this.deps;
    const self = this;
    log.debug("Entering Consent.outstanding().");
    const asked = request || {};
    const clientId = String(asked.clientId || '').trim();
    const wanted = self.scopesOf(asked.scope);
    // `answered`: the person agreed to exactly these scopes on the screen
    // THIS request sent them to, and the caller has spent that answer.
    // `recorded`: the caller asks what is on file, not whether to ask.
    const answered = !!asked.answered;
    const all = !!asked.all ||
      (!answered && !asked.recorded && self.alwaysAsks(clientId));
    // AN ADMINISTRATOR'S GLOBAL CONSENT IS NOT THE USER'S APPROVAL under a
    // FAPI profile (#138, section 5.2.2 item 12) — this service's own console
    // and portal included, by rcbj's decision: the person approves each
    // client's scope once, and after that it is "previously authorized".
    const global = self.deps.fapi.honoursGlobalConsent()
      ? self.globalConsentsOf(clientId, asked.byIdentifier === true) : [];
    // What was agreed to before the client's own document changed its key,
    // its name or where it sends people is not an answer about what the
    // client is now (#3516). Zero for every other client.
    const since = require('../oauth-oidc/client_id_metadata')
      .consentAfter(clientId);
    const held = self.consentsOf(asked.username).filter(function (one) {
      return one.client === clientId &&
        (!since || self.stampMs(one.at) >= since);
    });
    const rows = wanted.map(function (scope) {
      const mine = held.filter(function (one) {
        return one.scope === scope;
      })[0];
      const globally = global.indexOf(scope) >= 0;
      // What this scope IS, where this service knows. A delegated permission
      // identifier resolves to the application that exposes it and to the
      // description somebody typed; everything else is just a word, and
      // saying so is better than inventing a sentence about it.
      const permission = applications.forPermission(scope) || null;
      // #1329: every translation, carried on the row because the consent
      // record keeps these rows whole and a language change does not ask
      // again. Empty is omitted, so a scope with no translation is the
      // row it was.
      const descriptions = applications.scopeDescriptions(
        clientId, scope, permission);
      const row: any = {
        scope: scope,
        // WHICH ANSWER COVERS IT, and there are three. The order matters on
        // the page and nowhere else: a scope covered BOTH ways is reported
        // as the person's own, because that is the fact that survives the
        // override being taken away.
        consented: !!mine,
        global: globally,
        at: mine ? mine.at : '',
        permission: permission,
        // THE `did` SCOPE RELEASES THE PERSON'S PREFERRED DID (#693) where
        // the realm releases it, and the screen says so rather than calling
        // it an ordinary scope. Only the person's own answer to this row
        // releases one (`oauth-oidc/did_claim.ts`).
        releasesDid: scope === 'did' &&
          self.deps.config.value('oauth2.didClaim') === true,
        // SINGLE SIGN-ON TO A SAML OR WS-FEDERATION APPLICATION (ASVS 5.0.0
        // 7.6.2): the one thing asked is whether this application may sign
        // the person in, and the screen says that in a sentence of its own.
        signsIn: scope === SSO_SIGN_IN_SCOPE
      };
      if (descriptions.length) {
        row.descriptions = descriptions;
      }
      return row;
    });
    // THE POLICY DECIDES WHICH ARE OUTSTANDING (#305): each scope with
    // whether an answer covers it — the person's own or a global consent —
    // and consent-required in the environment. `required` is the caller's:
    // true unless it says otherwise, because every caller that asks already
    // requires consent (`required()`, or OpenID Connect Core section 11 for
    // offline_access, which requires it whatever the setting says).
    const A = self.deps.scopeVerdicts.ATTRIBUTE;
    const answer = rows.length ? self.deps.gate.checkScopes({
      subject: { kind: 'user', name: String(asked.username || ''),
                 authenticated: true },
      client: clientId,
      protocol: 'OAuth 2.0',
      stage: 'consent',
      consentRequired: asked.required !== false,
      requested: wanted,
      facts: rows.map(function (one) {
        return { scope: one.scope, attributes: [
          self.deps.scopeVerdicts.resourceFact(A.SCOPE_CONSENTED,
                                               one.consented || one.global ||
                                               answered)] };
      })
    }) : { verdicts: [] };
    const needed: Record<string, boolean> = {};
    (answer.verdicts || []).forEach(function (one) {
      if (one.verdict === 'consent') {
        needed[one.scope] = true;
      }
    });
    const out = rows.filter(function (one) {
      return all ? true : !!needed[one.scope];
    });
    log.debug("Leaving Consent.outstanding(). " + out.length + " of " +
              rows.length + " scope(s) need an answer.");
    return { clientId: clientId, scopes: rows, outstanding: out,
             names: out.map(function (one) { return one.scope; }) };
  }

  // RECORD an agreement. One value per scope, added in one call so that a
  // person who agreed to five scopes produces one directory write and one audit
  // row rather than five of each.
  //
  // It returns `stored: false` rather than failing when there is no entry to
  // write to — `ldap.autocreateUsers` can be off, and a service that refused to
  // issue because it could not file the paperwork would be a mock that stopped
  // answering. The log says so, and the person is asked again next time, which
  // is the honest consequence.
  /**
   * Records a person's agreement to scopes for a client, one value per scope
   * in one directory write.
   *
   * With no entry to write to it answers `stored: false` rather than
   * failing, and the person is asked again next time.
   * @param username - the person
   * @param clientId - the application's client_id
   * @param scopes - the scopes agreed to
   * @param actor - who did it, for the audit row; the person when omitted
   * @param via - how it arrived, for the audit row: `protocol`, `channel`,
   *   and `names` to list in place of the scopes
   * @returns `{ ok, stored, dn, scopes, reason }`
   */
  record(username, clientId, scopes, actor?, via?: ConsentVia) {
    const { log, errorCodes, stats } = this.deps;
    const self = this;
    log.debug("Entering Consent.record().");
    const key = stats.personKeyOf(username);
    const who = String(clientId || '').trim();
    const list = (Array.isArray(scopes) ? scopes : self.scopesOf(scopes))
      .filter(Boolean);
    if (!key || !who || !list.length) {
      // AN ANSWER WITH NO SCOPE IN IT IS STILL AN ANSWER (#2767): Allow on
      // an RFC 9396 request whose scopes were agreed to before names only
      // its details, which are never written on the entry. The screen wrote
      // its row whatever was stored until #2744 moved the row here, behind
      // this return, and such an Allow left none.
      if (key && who && via && via.names && via.names.length) {
        self.auditGrant(key, who, list, { ok: true }, actor, via);
      }
      log.debug("Leaving Consent.record(). Nothing to record.");
      return { ok: true, stored: false, scopes: [] };
    }
    if (!this.directory) {
      log.warn(errorCodes.tag('STS-REG-0029') +
               'consent: no directory is installed, so "' + key +
               '" agreeing to ' +
               list.join(', ') + ' for "' + who + '" was not written down. ' +
               'They will be asked again.');
      self.auditGrant(key, who, list, { ok: false, reason: 'no directory' },
                      actor, via, 'STS-REG-0029');
      log.debug("Leaving Consent.record(). No directory.");
      return errorCodes.mark({ ok: true, stored: false, scopes: list },
                             'STS-REG-0029');
    }
    // ONE INSTANT FOR THE WHOLE BATCH, and it is a Date rather than a formatted
    // string: `consentValueOf()` formats, so handing it something already
    // formatted produced `new Date('20260901143000Z')`, which is an Invalid
    // Date — and every value written carried `0NaNNaN…Z` where the timestamp
    // belongs. Five scopes agreed in one press are five values that agree about
    // when.
    const when = new Date();
    const values = list.map(function (scope) {
      return self.consentValueOf(scope, who, when);
    });
    const written = this.directory.addConsent(key, values) || {};
    self.auditGrant(key, who, list, written, actor, via);
    log.info('consent: "' + key + '" agreed that "' + who + '" may ask for ' +
             list.join(', ') + ' on their behalf. It is on ' +
             (written.dn || 'their entry') + ' as ' + USER_ATTRIBUTE +
             ', so the next sign-in does not ask.');
    log.debug("Leaving Consent.record(). stored=" + !!written.ok);
    const recorded = { ok: true, stored: !!written.ok, dn: written.dn || '',
                       scopes: list,
                       reason: written.reason || '' };
    log.debug("Leaving Consent.record().");
    // NOT WRITTEN DOWN is a failure even though the answer is `ok` — the person
    // is asked again next time, which is the honest consequence and still one
    // an operator wants to count.
    return written.ok ? recorded : errorCodes.mark(recorded, 'STS-REG-0030');
  }

  // THE AUDIT ROW AN AGREEMENT IS OWED (#2744): one `consent.grant` per
  // `record()`, whoever called it. It was the consent screen's alone until
  // the linter found `actor` unread here, so a GNAP approval remembered as
  // consent was written onto the entry with no row.
  //
  // THE OUTCOME IS ONE `audit.js` KNOWS (success, refused, error). This
  // asked for `warning`, as the screen's own row had, and `audit.js` turns an
  // outcome it does not know into `success` without a word. The agreement was
  // given and the request goes on under it, so a person with no entry to
  // write it on is a `success` whose summary says it was not kept and they
  // will be asked again; no directory at all is this service's fault, an
  // `error` carrying STS-REG-0029. The sentence is the row's summary
  // (`audit.js` keeps a string detail there).
  private auditGrant(key: string, who: string, list: string[],
                     written: { ok?: boolean; reason?: string },
                     actor?: string, via?: ConsentVia,
                     errorCode?: string): void {
    const { log } = this.deps;
    log.debug("Entering Consent.auditGrant().");
    const how = via || {};
    const names = how.names && how.names.length ? how.names : list;
    this.deps.audit.record({
      action: 'consent.grant', actor: String(actor || key), target: who,
      protocol: String(how.protocol || 'OAuth 2.0 / OIDC'),
      channel: String(how.channel || 'http'),
      outcome: errorCode ? 'error' : 'success',
      errorCode: errorCode || undefined,
      detail: 'consented ' + names.join(', ') +
              (written.ok ? '' :
               ' (not written down: ' + (written.reason || 'no entry') +
               ', so they will be asked again)')
    });
    log.debug("Leaving Consent.auditGrant().");
  }

  // REVOKE one triple. The value is REBUILT from the entry rather than taken
  // from the caller, because the timestamp is part of the value and nothing
  // outside this module should have to know that — a form that posted the whole
  // raw value back would break the first time somebody edited the attribute by
  // hand.
  /**
   * Withdraws one person's consent to one scope for one client.
   *
   * The value is rebuilt from the entry, the withdrawal is recorded and what
   * was issued under it is revoked.
   * @param username - the person
   * @param clientId - the application's client_id
   * @param scope - the scope
   * @param actor - who did it, for the audit row
   * @returns `{ ok: true, removed, dn, … }`, or a refusal `{ ok: false,
   *   errors }`
   */
  revoke(username, clientId, scope, actor?) {
    const { log, errorCodes, stats } = this.deps;
    const self = this;
    log.debug("Entering Consent.revoke().");
    const key = stats.personKeyOf(username);
    const who = String(clientId || '').trim();
    const leaf = String(scope || '').trim();
    if (!this.directory) {
      log.debug("Leaving Consent.revoke(). No directory.");
      return errorCodes.mark({ ok: false, errors: ['This service has no ' +
                                   'directory installed, so there is nothing ' +
                                   'to revoke from.'] }, 'STS-REG-0029');
    }
    if (!key || !who || !leaf) {
      log.debug("Leaving Consent.revoke(). Under-specified.");
      return errorCodes.mark({ ok: false, errors: ['A consent is a person, ' +
        'an application and a scope. Send `username`, `client` and `scope` — ' +
        'all three, because one person may consent the same scope to ' +
        'several applications and revoking the wrong one is invisible until ' +
        'somebody is asked again.'] }, 'STS-REG-0031');
    }
    const held = self.consentsOf(key).filter(function (one) {
      return one.client === who && one.scope === leaf;
    });
    if (!held.length) {
      log.debug("Leaving Consent.revoke(). Nothing held.");
      return errorCodes.mark({ ok: false, errors: ['"' + key + '" has not ' +
        'consented "' + leaf + '" for "' + who + '", so there is nothing to ' +
        'take away. A scope covered by GLOBAL consent is not on anybody\'s ' +
        'entry and is removed at /admin/consent instead — that is the ' +
        'difference between an override and a record.'] }, 'STS-REG-0032');
    }
    // WITHDRAWN, NOT ONLY FORGOTTEN (#172): the instant on the entry, then
    // every token issued under it revoked — see the block above
    // `withdrawnStamp()`.
    const outcome = self.withdrawHeld(key, held, actor);
    log.info('consent: "' + key + '" no longer consents "' + leaf + '" for "' +
             who + '". They are asked again the next time that application ' +
             'requests it, and ' + outcome.revoked + ' token(s) issued under ' +
             'it were revoked.');
    log.debug("Leaving Consent.revoke(). ok.");
    return { ok: true, removed: held.length, dn: outcome.dn,
             revoked: outcome.revoked, withdrawnAt: outcome.at,
             message: '"' + key + '" no longer consents <code>' + leaf +
               '</code> for "' + who + '". The next authorization request ' +
               'from that application naming that scope draws the consent ' +
               'screen again. ' +
               self.revokedSentence(outcome.revoked, outcome.unread) };
  }

  // FORGET everything one person agreed to. A separate action rather than a
  // loop over the one above, because the one thing somebody wants after testing
  // a consent screen is to be asked again — and doing that a row at a time on a
  // person with thirty consents is not a control, it is a chore.
  /**
   * Withdraws everything one person agreed to, for every application.
   *
   * @param username - the person
   * @param actor - who did it, for the audit row
   * @returns `{ ok: true, removed, dn, … }`, or a refusal
   */
  forget(username, actor?) {
    const { log, errorCodes, stats } = this.deps;
    const self = this;
    log.debug("Entering Consent.forget().");
    const key = stats.personKeyOf(username);
    if (!this.directory) {
      log.debug("Leaving Consent.forget(). No directory.");
      return errorCodes.mark({ ok: false, errors: ['This service has no ' +
                                   'directory installed, so there is nothing ' +
                                   'to forget.'] }, 'STS-REG-0029');
    }
    if (!key) {
      log.debug("Leaving Consent.forget(). No identity.");
      return errorCodes.mark({ ok: false, errors: ['Which person? Send ' +
                                   '`username` exactly as /admin/users names ' +
                                   'them.'] }, 'STS-REG-0031');
    }
    const held = self.consentsOf(key);
    if (!held.length) {
      log.debug("Leaving Consent.forget(). Nothing held.");
      return errorCodes.mark({ ok: false, errors: ['"' + key + '" has ' +
        'consented nothing that is written down. A scope they were never ' +
        'asked about — one under GLOBAL consent — leaves no record, which is ' +
        'what makes this page able to say the difference.'] },
        'STS-REG-0032');
    }
    const outcome = self.withdrawHeld(key, held, actor);
    log.info('consent: every consent "' + key + '" had agreed to (' +
             held.length +
             ') was withdrawn. They are asked again by every application, ' +
             'and ' + outcome.revoked + ' token(s) issued under those ' +
             'consents were revoked.');
    log.debug("Leaving Consent.forget(). " + held.length + " removed.");
    return { ok: true, removed: held.length, dn: outcome.dn,
             revoked: outcome.revoked, withdrawnAt: outcome.at,
             message: held.length + ' consent(s) were removed from "' + key +
               '". ' +
               'Every application that asks them for a scope now draws the ' +
               'consent screen again — except for the scopes under GLOBAL ' +
               'consent, which were never on their entry to begin with. ' +
               self.revokedSentence(outcome.revoked, outcome.unread) };
  }

  // ---------------------------------------------------------------------------
  // WITHDRAWN MEANS WITHDRAWN, NOT "ASKED AGAIN NEXT TIME" (#172, 2026-09-23).
  //
  // Until this date a revoke, a forget and a global revoke each edited the
  // record and said, in as many words, that nothing already ISSUED was
  // touched. So a person who withdrew an application's `offline_access`
  // watched it keep refreshing for the refresh token's whole lifetime — and
  // with `offline_access` it did so while they were absent, which is the one
  // thing OpenID Connect Core section 11 says that scope is consented FOR.
  // RFC 6749 section 1.5 makes a refresh token "a string representing the
  // authorization granted to the client by the resource owner"; once the
  // authorization is withdrawn it represents nothing.
  //
  // THREE THINGS, AND EACH ONE CLOSES A GAP THE OTHER TWO LEAVE:
  //
  //   1. **A WITHDRAWAL INSTANT IS RECORDED**, per (person, application,
  //      scope) as `oauthConsentWithdrawn` on the person's entry and per
  //      (application, scope) as `oauthGlobalConsentWithdrawn` on the
  //      application's. The grammar is the consent's own with the instant to
  //      the millisecond (`WITHDRAWN_STAMP`). Without it a RE-CONSENT would
  //      revive every refresh token minted before the withdrawal, because
  //      the record would say "consented" again and nothing would say since
  //      when. One value per pair: a later withdrawal replaces an earlier
  //      one, since only the latest can matter.
  //   2. **EVERY TOKEN ISSUED UNDER THE CONSENT IS REVOKED** at the moment it
  //      is withdrawn (`revokeIssuedUnder()`), through `stats.revoke()` —
  //      the ONE revocation register `/oauth2/revoke`, the console and the
  //      introspection endpoint share, persisted and replicated, so an access
  //      token dies on every node rather than only on the one that took the
  //      click. A refresh token takes its whole grant with it, #102's way
  //      (`grantMembersOf()`, `revokeFamily()`), so the access token minted
  //      beside it goes too even where its own scope was narrowed.
  //   3. **THE REFRESH GRANT RE-CHECKS** (`refreshRefusal()`), against the
  //      directory, in every mode. That is the ENFORCEMENT: it is stateless,
  //      so a refresh token the walk above never saw — minted on another node
  //      in the same instant, forgotten to a cap, issued before a restart —
  //      is refused at its first use. The walk is the prompt clean-up, and
  //      the only thing that reaches an access token before it expires.
  //
  // **WITHDRAWING ONE SCOPE REVOKES THE WHOLE REFRESH TOKEN** (the decision
  // on #172). RFC 6749 section 6 would allow the next refresh to be narrowed
  // to what is left; this service refuses instead, because the refresh
  // token's scope is fixed at the grant and a grant the person has taken part
  // of back is not the grant they gave.
  // ---------------------------------------------------------------------------

  // A withdrawal instant, in `WITHDRAWN_STAMP`'s spelling.
  /**
   * Formats a withdrawal instant: a GeneralizedTime to the millisecond.
   *
   * @param when - the instant; now when omitted
   * @returns the stamp
   */
  withdrawnStamp(when?: number | Date): string {
    const { log } = this.deps;
    log.debug("Entering Consent.withdrawnStamp().");
    const d = when === undefined ? new Date() : new Date(when);
    const seconds = this.generalizedTime(d);
    log.debug("Leaving Consent.withdrawnStamp().");
    return seconds.slice(0, 14) + '.' +
      String(d.getUTCMilliseconds()).padStart(3, '0') + 'Z';
  }

  // Either stamp as a millisecond epoch, or NaN for anything else. A
  // consent's stamp has no fraction and reads as the start of its second.
  /**
   * Reads a consent or withdrawal stamp as a millisecond epoch. A consent's
   * stamp has no fraction and reads as the start of its second.
   *
   * @param stamp - the stamp
   * @returns the epoch milliseconds, or NaN for anything else
   */
  stampMs(stamp: unknown): number {
    const { log } = this.deps;
    log.debug("Entering Consent.stampMs().");
    const text = String(stamp == null ? '' : stamp);
    if (!CONSENT_STAMP.test(text) && !WITHDRAWN_STAMP.test(text)) {
      log.debug("Leaving Consent.stampMs(). Not a stamp.");
      return NaN;
    }
    const ms = text.length > 15 ? Number(text.slice(15, 18)) : 0;
    log.debug("Leaving Consent.stampMs().");
    return Date.UTC(Number(text.slice(0, 4)), Number(text.slice(4, 6)) - 1,
                    Number(text.slice(6, 8)), Number(text.slice(8, 10)),
                    Number(text.slice(10, 12)), Number(text.slice(12, 14)),
                    ms);
  }

  // A withdrawal value, parsed. The consent grammar, with the withdrawal
  // stamp in front: `<stamp> <scope> <client_id>` on a person's entry and
  // `<stamp> <scope>` on an application's (`global`), the client_id last for
  // `parseConsentValue()`'s reason. Anything else has an empty `scope`.
  /**
   * Parses a withdrawal value: `<stamp> <scope> <client_id>` on a person's
   * entry, `<stamp> <scope>` on an application's.
   *
   * @param value - the attribute value
   * @param global - true for an application's value
   * @returns `{ at, atMs, scope, client, raw }`, with an empty `scope` for
   *   anything unreadable
   */
  parseWithdrawalValue(value: unknown, global?: boolean) {
    const { log } = this.deps;
    log.debug("Entering Consent.parseWithdrawalValue().");
    const text = String(value == null ? '' : value).trim();
    const empty = { at: '', atMs: NaN, scope: '', client: '', raw: text };
    const first = text.indexOf(' ');
    const at = first < 0 ? '' : text.slice(0, first);
    if (!WITHDRAWN_STAMP.test(at)) {
      log.debug("Leaving Consent.parseWithdrawalValue(). Not a withdrawal.");
      return empty;
    }
    const rest = text.slice(first + 1);
    const second = global ? -1 : rest.indexOf(' ');
    if (!global && second < 0) {
      log.debug("Leaving Consent.parseWithdrawalValue(). No client.");
      return empty;
    }
    const scope = global ? rest : rest.slice(0, second);
    if (!scope || /\s/.test(scope)) {
      log.debug("Leaving Consent.parseWithdrawalValue(). No scope.");
      return empty;
    }
    log.debug("Leaving Consent.parseWithdrawalValue().");
    return { at: at, atMs: this.stampMs(at), scope: scope,
             client: global ? '' : rest.slice(second + 1), raw: text };
  }

  // Every withdrawal recorded on one person's entry, parsed.
  /**
   * Returns every withdrawal recorded on one person's entry, parsed.
   *
   * @param username - the person
   * @returns the withdrawals
   */
  withdrawalsOf(username: unknown) {
    const { log, stats } = this.deps;
    const self = this;
    log.debug("Entering Consent.withdrawalsOf().");
    const key = stats.personKeyOf(username);
    if (!this.directory || !key) {
      log.debug("Leaving Consent.withdrawalsOf(). No directory or no " +
                "identity.");
      return [];
    }
    const found = this.directory.withdrawalsOf(key) || {};
    const rows = (found.values || []).map(function (value) {
      return self.parseWithdrawalValue(value);
    }).filter(function (one) {
      return !!one.scope;
    });
    log.debug("Leaving Consent.withdrawalsOf(). " + rows.length + ".");
    return rows;
  }

  // Every withdrawal of an application's global consent, parsed.
  /**
   * Returns every withdrawal of an application's global consent, parsed.
   *
   * @param clientId - the application's identifier
   * @returns the withdrawals
   */
  globalWithdrawalsOf(clientId: unknown) {
    const { log, applications } = this.deps;
    const self = this;
    log.debug("Entering Consent.globalWithdrawalsOf().");
    const entry = applications.clientOf(String(clientId || '').trim());
    // The OAuthClient's (#1579).
    const raw = entry ? DomainMap.fieldOf('OAuthClient',
      'globalConsentWithdrawn', entry.fields || {}) : [];
    const rows = (Array.isArray(raw) ? raw : (raw ? [raw] : []))
      .map(function (value) {
        return self.parseWithdrawalValue(value, true);
      }).filter(function (one) {
        return !!one.scope;
      });
    log.debug("Leaving Consent.globalWithdrawalsOf(). " + rows.length + ".");
    return rows;
  }

  // RECORD that one person withdrew these (application, scope) pairs, at one
  // instant. A value already there for a pair is REPLACED: only the latest
  // withdrawal can refuse anything, and an attribute that grew by one value
  // per click would be a list nobody could read.
  /**
   * Records that one person withdrew these (application, scope) pairs at one
   * instant, replacing any earlier value for a pair.
   *
   * @param username - the person
   * @param pairs - `{ client, scope }` per pair
   * @param when - the instant; now when omitted
   * @returns `{ ok, stored, at }`
   */
  noteWithdrawn(username: unknown,
                pairs: Array<{ client: string; scope: string }>,
                when?: number) {
    const { log, errorCodes, stats } = this.deps;
    const self = this;
    log.debug("Entering Consent.noteWithdrawn().");
    const key = stats.personKeyOf(username);
    if (!this.directory || !key || !pairs.length) {
      log.debug("Leaving Consent.noteWithdrawn(). Nothing to write.");
      return { ok: false, stored: false };
    }
    const stamp = self.withdrawnStamp(when);
    const earlier = self.withdrawalsOf(key).filter(function (one) {
      return pairs.some(function (pair) {
        return pair.client === one.client && pair.scope === one.scope;
      });
    }).map(function (one) {
      return one.raw;
    });
    if (earlier.length) {
      this.directory.removeWithdrawal(key, earlier);
    }
    const written = this.directory.addWithdrawal(key, pairs.map(function (p) {
      return stamp + ' ' + p.scope + ' ' + p.client;
    })) || {};
    if (!written.ok) {
      // The record is gone and its tokens are revoked; what is lost is the
      // instant, so a RE-CONSENT could revive a refresh token the walk did
      // not reach. Loud, and coded, because that is a withdrawal half done.
      log.error(errorCodes.tag('STS-REG-0192') + 'consent: the withdrawal ' +
                'of ' + pairs.length + ' consent(s) by "' + key + '" could ' +
                'not be written down (' + (written.reason || 'no entry') +
                '). Their tokens were revoked; a refresh token minted on ' +
                'another node at this instant is refused only while the ' +
                'consent stays withdrawn.');
    }
    log.debug("Leaving Consent.noteWithdrawn(). stored=" + !!written.ok);
    return { ok: !!written.ok, stored: !!written.ok, at: stamp };
  }

  // WHETHER A GRANT STILL STANDS, for the refresh grant. `grantAt` is the
  // instant the grant was made (the refresh token's `grant_at`), `grantType`
  // the grant it came from, and a refusal names its code. Null means go on.
  //
  // For each scope the token carries:
  //
  //   * the PERSON withdrew it for this application at or after the grant —
  //     refused, whatever else holds (`STS-OAUTH-0615`);
  //   * the application's GLOBAL consent to it was withdrawn at or after the
  //     grant, and the person had not agreed to it themselves by the time
  //     of the grant — refused (`STS-OAUTH-0615`). Re-adding the override
  //     does not revive it, and nor does a personal consent given later;
  //   * nothing covers it — no consent of the person's that predates the
  //     grant and no global consent in force — for a grant made at the
  //     AUTHORIZATION ENDPOINT, which is where consent is asked, while
  //     consent is required and `oauth2.refreshRequiresConsent` is on:
  //     refused (`STS-OAUTH-0616`). That is a token minted while
  //     `oauth2.consentRequired` was off, or before the directory could
  //     hold the answer. The other grants never ask anybody, so they are
  //     held to explicit withdrawals only.
  //
  // `at <= grantAt` for a personal consent, because a consent stamp is to the
  // second and was written before the code was minted; a withdrawal in the
  // SAME millisecond as the grant refuses it (`>=`), the safe side of a tie.
  /**
   * Decides whether a grant still stands, for the refresh grant, in every
   * mode.
   *
   * Refused when the person or the application's global consent withdrew a
   * carried scope at or after the grant (`STS-OAUTH-0615`), or, for a grant
   * made at the authorization endpoint while consent and
   * `oauth2.refreshRequiresConsent` are on, when nothing covers a scope
   * (`STS-OAUTH-0616`).
   * @param asked - `username`, `clientId`, `scope`, `grantAt` (the refresh
   *   token's `grant_at`) and `grantType`
   * @returns the refusal with its code, or null when the grant stands
   */
  refreshRefusal(asked: { username?: string; clientId?: string;
                          scope?: string; grantAt?: unknown;
                          grantType?: string }) {
    const { log, config, fapi } = this.deps;
    const self = this;
    log.debug("Entering Consent.refreshRefusal().");
    const username = String(asked.username || '');
    const clientId = String(asked.clientId || '').trim();
    if (!username || !clientId) {
      log.debug("Leaving Consent.refreshRefusal(). No person behind it.");
      return null;
    }
    // A token with no grant instant is judged as the oldest grant there
    // could be, which is the safe reading of a token this code did not mint.
    const at = Number(asked.grantAt);
    const grantAt = isFinite(at) && at > 0 ? at : 0;
    const scopes = self.scopesOf(asked.scope);
    const held = self.consentsOf(username).filter(function (one) {
      return one.client === clientId;
    });
    const withdrawn = self.withdrawalsOf(username).filter(function (one) {
      return one.client === clientId;
    });
    const globalWithdrawn = self.globalWithdrawalsOf(clientId);
    const globals = fapi.honoursGlobalConsent()
      ? self.globalConsentsOf(clientId) : [];
    const recordedRequired = asked.grantType === 'authorization_code' &&
      self.required() && !!config.value('oauth2.refreshRequiresConsent');
    for (const scope of scopes) {
      const mine = withdrawn.filter(function (one) {
        return one.scope === scope && one.atMs >= grantAt;
      });
      if (mine.length) {
        log.debug("Leaving Consent.refreshRefusal(). The person withdrew " +
                  scope + ".");
        return { errorCode: 'STS-OAUTH-0615', scope: scope,
                 reason: 'withdrawn',
                 description: 'The person this refresh token was issued ' +
                   'for withdrew their consent to "' + scope + '" for this ' +
                   'client after it was granted, so the grant it represents ' +
                   'no longer exists (RFC 6749 section 1.5). A new ' +
                   'authorization request asks them again.' };
      }
      const personal = held.some(function (one) {
        return one.scope === scope && self.stampMs(one.at) <= grantAt;
      });
      const overrideGone = globalWithdrawn.some(function (one) {
        return one.scope === scope && one.atMs >= grantAt;
      });
      if (overrideGone && !personal) {
        log.debug("Leaving Consent.refreshRefusal(). The global consent to " +
                  scope + " was withdrawn.");
        return { errorCode: 'STS-OAUTH-0615', scope: scope,
                 reason: 'withdrawn',
                 description: 'This client\'s consent to "' + scope + '" ' +
                   'for everybody was withdrawn after this refresh token ' +
                   'was granted, and the person had not agreed to it ' +
                   'themselves, so the grant it represents no longer ' +
                   'exists (RFC 6749 section 1.5).' };
      }
      const global = !overrideGone && globals.indexOf(scope) >= 0;
      if (recordedRequired && !personal && !global) {
        log.debug("Leaving Consent.refreshRefusal(). No recorded consent " +
                  "to " + scope + ".");
        return { errorCode: 'STS-OAUTH-0616', scope: scope,
                 reason: 'unconsented',
                 description: 'Consent is required here and nothing records ' +
                   'the person agreeing to "' + scope + '" for this client ' +
                   'before this refresh token was granted, so it is not ' +
                   'renewed (oauth2.refreshRequiresConsent). A new ' +
                   'authorization request asks them.' };
      }
    }
    log.debug("Leaving Consent.refreshRefusal(). The grant stands.");
    return null;
  }

  // REVOKE WHAT WAS ISSUED UNDER A CONSENT: every access and refresh token of
  // `clientId` whose scope names one of `scopes` — for one person where
  // `username` is given, for everybody otherwise, less the people `spare`
  // answers true for (a global withdrawal spares those who agreed
  // themselves). A refresh token takes its grant with it (#102). Returns the
  // count newly revoked. Synchronous in what it revokes; the family marks,
  // which reach a member minted on another node this instant, are claimed
  // behind it and logged if the claim store cannot be asked.
  /**
   * Revokes every access and refresh token of a client whose scope names one
   * of the given scopes, for one person or for everybody less those `spare`
   * answers true for.
   *
   * A refresh token takes its whole grant with it.
   * @param asked - `username` (optional), `clientId`, `scopes` and `spare`
   * @param via - what caused it, for the revocation record
   * @param how - `initiatingEntity`, for the audit row
   * @returns the number of tokens newly revoked; throws, with `revoked`,
   *   where one could not be read
   */
  revokeIssuedUnder(asked: { username?: string; clientId: string;
                             scopes: string[];
                             spare?: (holder: string) => boolean },
                    via: string,
                    how?: { initiatingEntity?: string }): number {
    const { log, stats, errorCodes } = this.deps;
    log.debug("Entering Consent.revokeIssuedUnder(). client=" +
              asked.clientId);
    const clientId = String(asked.clientId || '').trim();
    const wanted = (asked.scopes || []).filter(Boolean);
    const person = asked.username ? stats.personKeyOf(asked.username) : '';
    if (!clientId || !wanted.length) {
      log.debug("Leaving Consent.revokeIssuedUnder(). Nothing named.");
      return 0;
    }
    const spared: Record<string, boolean> = {};
    const refreshes: string[] = [];
    // What could not be read is the caller's to say: thrown once everything
    // that could be is revoked.
    let unread: any = null;
    let count = 0;
    try {
      count = stats.revokeWhere(function (record) {
        if (GRANT_TOKEN_KINDS.indexOf(record.kind) < 0 ||
            String(record.client_id || '') !== clientId) {
          return false;
        }
        const holder = stats.holderOfRecord(record);
        if (!holder || (person && holder !== person)) {
          return false;
        }
        const carried = String(record.scope || '').split(/\s+/)
          .concat(record.kind === 'access_token'
            ? String(record.audience || '').split(/\s+/) : []);
        if (!wanted.some(function (one) {
          return carried.indexOf(one) >= 0;
        })) {
          return false;
        }
        if (asked.spare) {
          if (!(holder in spared)) {
            spared[holder] = !!asked.spare(holder);
          }
          if (spared[holder]) {
            return false;
          }
        }
        if (record.kind === 'refresh_token') {
          refreshes.push(String(record.jti));
        }
        return true;
      }, via, how,
      // Where one person's tokens are filed (#820 part 3); a withdrawal for
      // every person of a client walks the register, which a client's index
      // key — every token it was ever issued — would be no narrower than.
      person ? ['u:' + String(asked.username), 'u:' + person, 's:' + person,
                's:' + (helpers.subjectForName(person) || person)]
             : undefined);
    } catch (e: any) {
      log.debug("Caught in Consent.revokeIssuedUnder(): " +
                ((e && e.message) || e));
      if (!e || e.unread !== true) {
        throw e;
      }
      unread = e;
      count = Number(e.revoked) || 0;
    }
    if (refreshes.length) {
      let grants: GrantBookkeeping | null = null;
      try {
        grants = this.deps.grants();
      } catch (e) {
        // A process without the OAuth modules has no grants to follow; the
        // tokens the walk found are revoked all the same.
        log.debug("Caught in Consent.revokeIssuedUnder(): " +
                  ((e && e.message) || e));
        grants = null;
      }
      refreshes.forEach(function (jti) {
        if (!grants) {
          return;
        }
        const family = grants.familyOfRefresh({ jti: jti });
        grants.grantMembersOf(family, jti).forEach(function (member) {
          if (stats.revoke(member, via + ', with the refresh token of its ' +
                                   'grant', how)) {
            count += 1;
          }
        });
        if (family) {
          grants.revokeFamily(family, clientId).then(function (ok) {
            if (!ok) {
              log.debug("revokeIssuedUnder(): the family mark for " + family +
                        " was not written; oauth2_bcp.js logged why.");
            }
          }, function (e) {
            log.error(errorCodes.tag('STS-OAUTH-0617') + 'consent: the ' +
                      'refresh family ' + family + ' of a withdrawn ' +
                      'consent could not be revoked by id: ' +
                      ((e && e.message) || e) + '. Its members known here ' +
                      'are revoked, and the refresh grant refuses any ' +
                      'other at its first use.');
          });
        }
      });
    }
    log.info('consent: ' + count + ' token(s) of "' + clientId + '" issued ' +
             'under ' + wanted.join(', ') + (person ? ' for "' + person + '"'
               : '') + ' were revoked (' + via + ').');
    if (unread) {
      log.debug("Leaving Consent.revokeIssuedUnder(). Not all read; thrown.");
      throw Object.assign(unread, { revoked: count });
    }
    log.debug("Leaving Consent.revokeIssuedUnder(). " + count + ".");
    return count;
  }

  // WITHDRAW EVERY SCOPE ONE PERSON AGREED TO FOR ONE APPLICATION — the
  // portal's "withdraw this application" and the console's and the API's
  // `revoke-application-consent`. `revoke()` per scope would be one
  // withdrawal instant per scope and one walk per scope for what the person
  // did in one press.
  /**
   * Withdraws every scope one person agreed to for one application, as one
   * act with one withdrawal instant.
   *
   * @param username - the person
   * @param clientId - the application's client_id
   * @param actor - who did it, for the audit row
   * @returns `{ ok: true, removed, dn, … }`, or a refusal
   */
  revokeApplication(username: unknown, clientId: unknown, actor?: string) {
    const { log, errorCodes, stats } = this.deps;
    const self = this;
    log.debug("Entering Consent.revokeApplication().");
    const key = stats.personKeyOf(username);
    const who = String(clientId || '').trim();
    if (!this.directory) {
      log.debug("Leaving Consent.revokeApplication(). No directory.");
      return errorCodes.mark({ ok: false, errors: ['This service has no ' +
        'directory installed, so there is nothing to withdraw.'] },
        'STS-REG-0029');
    }
    if (!key || !who) {
      log.debug("Leaving Consent.revokeApplication(). Under-specified.");
      return errorCodes.mark({ ok: false, errors: ['Send `username` and ' +
        '`client`: the person and the application whose every consent is ' +
        'withdrawn.'] }, 'STS-REG-0031');
    }
    const held = self.consentsOf(key).filter(function (one) {
      return one.client === who;
    });
    if (!held.length) {
      log.debug("Leaving Consent.revokeApplication(). Nothing held.");
      return errorCodes.mark({ ok: false, errors: ['"' + key + '" has ' +
        'consented nothing for "' + who + '" that is written down, so there ' +
        'is nothing to withdraw. A scope under GLOBAL consent is not on ' +
        'anybody\'s entry.'] }, 'STS-REG-0032');
    }
    const outcome = self.withdrawHeld(key, held, actor);
    log.debug("Leaving Consent.revokeApplication(). ok.");
    return Object.assign({ ok: true, removed: held.length, dn: outcome.dn,
                           revoked: outcome.revoked,
                           withdrawnAt: outcome.at },
      { message: '"' + key + '" no longer consents anything for "' + who +
        '" (' + held.length + ' scope(s)). ' + self.revokedSentence(
          outcome.revoked, outcome.unread) });
  }

  // THE COMMON TAIL OF revoke(), forget() and revokeApplication(): the
  // records off the entry, the instant on it, and the tokens revoked, per
  // application, in that order — the instant BEFORE the walk, so that a
  // refresh racing the walk on another node is already refused.
  private withdrawHeld(key: string,
                       held: Array<{ client: string; scope: string;
                                     raw: string }>,
                       actor?: string) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Consent.withdrawHeld(). " + held.length + ".");
    if (!this.directory) {
      log.debug("Leaving Consent.withdrawHeld(). No directory.");
      return { dn: '', revoked: 0, at: '', unread: false };
    }
    const noted = self.noteWithdrawn(key, held.map(function (one) {
      return { client: one.client, scope: one.scope };
    }));
    const removed = this.directory.removeConsent(key,
      held.map(function (one) {
        return one.raw;
      })) || {};
    const byClient: Record<string, string[]> = {};
    held.forEach(function (one) {
      (byClient[one.client] = byClient[one.client] || []).push(one.scope);
    });
    let revoked = 0;
    const units: any[] = [];
    let unread = 0;
    const via = 'consent withdrawn' +
      (actor && actor !== key ? ' by ' + actor : ' by the person');
    // CAEP's initiating_entity (#239): the person themselves, or
    // somebody else — an administrator — acting on their entry.
    const how = { initiatingEntity: actor && actor !== key ? 'admin'
                                                           : 'user' };
    Object.keys(byClient).forEach(function (client) {
      try {
        revoked += self.revokeIssuedUnder({ username: key, clientId: client,
                                            scopes: byClient[client] },
                                          via, how);
      } catch (e: any) {
        log.debug("Caught in Consent.withdrawHeld(): " +
                  ((e && e.message) || e));
        if (!e || e.unread !== true) {
          throw e;
        }
        unread++;
        revoked += Number(e.revoked) || 0;
        units.push({ person: key, client: client,
                     entity: how.initiatingEntity,
                     carried: { scopes: byClient[client],
                                audiences: byClient[client] } });
      }
    });
    if (units.length) {
      this.deps.leftovers().revocationLeft({
        change: 'consent-withdrawn', target: key, actor: String(actor || key),
        why: via, units: units });
    }
    log.debug("Leaving Consent.withdrawHeld(). " + revoked + " revoked.");
    return { dn: removed.dn || '', revoked: revoked, at: noted.at || '',
             unread: unread > 0 };
  }

  // What a withdrawal did to what was already issued, in one sentence.
  /**
   * Says in one sentence what a withdrawal did to what was already issued.
   *
   * @param count - the number of tokens revoked
   * @param unread - true where not every token could be read
   * @returns the sentence
   */
  revokedSentence(count: number, unread?: boolean): string {
    const { log } = this.deps;
    log.debug("Entering Consent.revokedSentence().");
    log.debug("Leaving Consent.revokedSentence().");
    return (unread ? 'Not every token issued under it could be read, so ' +
      'some are not revoked yet; '
      : count ? count + ' token(s) issued under it were revoked, '
              : 'No live token had been issued under it; ') +
      'and every refresh token granted before now is refused at the token ' +
      'endpoint even if consent is given again.';
  }


  // ---------------------------------------------------------------------------
  // THE REGISTER, BOTH HALVES, FROM ONE WALK OF EACH CONTAINER.
  //
  // The same shape `app_permissions.ts`'s `register()` has and for the same
  // reason: the console page, `?format=json` and `GET /admin-api/consent` all
  // read this, so they cannot come to disagree about what is in it.
  // ---------------------------------------------------------------------------
  /**
   * Returns the register, both halves — global consents on applications and
   * every person's consents, newest first — for the console page and
   * `GET /admin-api/consent`.
   *
   * @param options - `recorded: false` reads the global half only, for a
   *   caller that pages the recorded half itself (`recordedPageAsync()`)
   * @returns `{ required, storable, attribute, globalAttribute, globals,
   *   users, counts }`
   */
  register(options?) {
    const { log, applications } = this.deps;
    const recorded = !(options && options.recorded === false);
    const self = this;
    log.debug("Entering Consent.register().");
    const globals = [];
    // The scopes read off the row the list already holds (#352), where
    // `globalConsentsOf()` read each application out of the directory again;
    // `forPermission()` and `holdsPermission()` below are Map lookups in the
    // registry's kept listing, not a `list()` each.
    applications.list().forEach(function (row) {
      self.globalConsentsFrom(row).forEach(function (scope) {
        const permission = applications.forPermission(scope);
        globals.push({
          client: row.identifier,
          clientName: row.name || row.identifier,
          scope: scope,
          // Whether this scope is a DEFINED delegated permission, and whose. A
          // global consent naming a permission no application defines is not an
          // error — the scope may be one a client simply asks for — so it is
          // reported rather than refused, exactly as a dangling grant is.
          permission: permission ? permission.name : '',
          resource: permission ? permission.identifier : '',
          // Whether the client has also been GRANTED it. The two are
          // independent and the difference is the interesting reading: a
          // consented permission the client does not hold is a person agreeing
          // to something the operator has not allowed, and in product mode —
          // or with `oauth2.delegatedPermissionsEnforced` on — it is refused
          // anyway.
          granted: permission ?
                   applications.holdsPermission(row.identifier, permission.id) :
                   false
        });
      });
    });

    const users = [];
    if (this.directory && recorded) {
      (this.directory.listConsents() || []).forEach(function (row) {
        self.recordedRowsOf(row, users);
      });
    }
    self.newestFirst(users);

    // HOW MANY PEOPLE IS A SET (2026-10-22, #820). It was a reduce that
    // copied the accumulated array for every new name and searched it for
    // every row — O(P²) in the people, which at 470,000 is not a count
    // anybody waits for.
    const people = new Set();
    users.forEach(function (one) {
      people.add(one.username);
    });
    const out = {
      required: self.required(),
      storable: self.storable(),
      attribute: USER_ATTRIBUTE,
      globalAttribute: GLOBAL_ATTRIBUTE,
      globals: globals,
      users: users,
      counts: {
        globals: globals.length,
        consents: users.length,
        people: people.size,
        unreadable: users.filter(function (one) {
          return one.unreadable;
        }).length
      }
    };
    log.debug("Leaving Consent.register(). " + out.counts.globals +
              " global, " + out.counts.consents + " recorded.");
    return out;
  }

  // One person's consent values as the register's rows, appended to `into`.
  // An `ldapmodify` can put anything in this attribute, so a value that does
  // not parse is SHOWN rather than dropped, for the reason a dangling grant is
  // shown: a value the page silently ignored would be one somebody had written
  // on purpose and could not find out was being ignored.
  /**
   * Appends one person's consents to a list of register rows.
   *
   * @param row - `{ username, dn, values }`, as the directory hands it
   * @param into - the list the rows are appended to
   * @returns the list
   */
  recordedRowsOf(row, into) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Consent.recordedRowsOf().");
    (row.values || []).forEach(function (value) {
      const parsed = self.parseConsentValue(value);
      if (!parsed.scope) {
        into.push({ username: row.username, dn: row.dn, scope: '',
                    client: '', at: '', raw: value, unreadable: true });
        return;
      }
      into.push({ username: row.username, dn: row.dn, scope: parsed.scope,
                  client: parsed.client, at: parsed.at, raw: parsed.raw,
                  unreadable: false });
    });
    log.debug("Leaving Consent.recordedRowsOf().");
    return into;
  }

  // Newest first, which is what a page about consents somebody just gave has
  // to show — the row you are looking for is the one you just made.
  /**
   * Sorts register rows newest first, in place.
   *
   * @param rows - the rows
   * @returns the rows
   */
  newestFirst(rows) {
    const { log } = this.deps;
    log.debug("Entering Consent.newestFirst().");
    rows.sort(function (a, b) {
      return String(b.at).localeCompare(String(a.at));
    });
    log.debug("Leaving Consent.newestFirst().");
    return rows;
  }

  // ---------------------------------------------------------------------------
  // THE RECORDED HALF ONE PAGE AT A TIME, WHERE THE DIRECTORY IS IN THE STORE
  // (2026-10-22, #820).
  //
  // `register()` reads every person holding a consent — about 470,000 on
  // 8081, since consent is required by default — one synchronous store read
  // and one decrypt each, on the request worker answering Monitoring →
  // Consent; through read-your-write every other worker then waited behind
  // it. Where the directory is windowed (`consentHoldersPageAsync()` on the
  // slot answers), this asks instead, ASYNCHRONOUSLY on the read pool: how
  // many PEOPLE hold a consent (the asked names' index), one page of PEOPLE,
  // and only their rows opened. What changes for a reader, and the answer
  // says so (`windowed: true`):
  //
  //   * the recorded half is paged by PERSON: a page holds every consent of
  //     `limit` people, in the directory's key order, newest first within
  //     the page, and `people` is the count the paging is over;
  //   * `consents` and `unreadable` are the PAGE's, because counting values
  //     would open every holder (`countsOf: 'page'`);
  //   * the search is EXACT: a whole username (one person, asked by name),
  //     or a whole client_id or scope looked for in at most `scanLimit`
  //     holders, and `search.complete` says whether that was all of them.
  //
  // Null where the directory is not windowed: `register()` is the answer
  // there, unchanged.
  // ---------------------------------------------------------------------------
  /**
   * One page of the recorded half from the store, or null where the
   * directory is not windowed.
   *
   * @param spec - `{ q, offset, limit, scanLimit, pageOf }`, `pageOf(people)`
   *   answering `{ offset, limit }` in place of the two
   * @returns a promise of `{ windowed, people, users, counts, search }` or
   *   null
   */
  async recordedPageAsync(spec) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Consent.recordedPageAsync().");
    const directory = this.directory;
    if (!directory || typeof directory.consentHoldersPageAsync !== 'function' ||
        typeof directory.consentHolderNamedAsync !== 'function') {
      log.debug("Leaving Consent.recordedPageAsync(). No paged directory.");
      return null;
    }
    const asked = spec || {};
    const q = String(asked.q || '').trim();
    const limit = Math.max(1, Math.floor(Number(asked.limit) || 1));
    const offset = Math.max(0, Math.floor(Number(asked.offset) || 0));
    // The count, with no page: the paging needs it before it can say which
    // page is shown.
    const counted = await directory.consentHoldersPageAsync(0, 0);
    if (!counted) {
      log.debug("Leaving Consent.recordedPageAsync(). Not windowed.");
      return null;
    }
    const users = [];
    let search = null;
    let people = Number(counted.total) || 0;
    if (q) {
      // AN EXACT SEARCH. The values are inside each entry's sealed blob, so
      // no index can find a client_id or a scope: a whole username is asked
      // by name, and a client_id or scope is looked for in the first
      // `scanLimit` holders, a page at a time on the read pool.
      const scanLimit = Math.max(1, Math.floor(Number(asked.scanLimit) ||
                                              CONSENT_SEARCH_SCAN));
      const wanted = q.toLowerCase();
      const seen = new Set();
      const named = await directory.consentHolderNamedAsync(q);
      if (named && named.row) {
        seen.add(String(named.row.dn).toLowerCase());
        self.recordedRowsOf(named.row, users);
      }
      let scanned = 0;
      while (scanned < scanLimit) {
        const want = Math.min(CONSENT_SCAN_PAGE, scanLimit - scanned);
        const page = await directory.consentHoldersPageAsync(scanned, want);
        const rows = (page && page.rows) || [];
        rows.forEach(function (row) {
          if (seen.has(String(row.dn).toLowerCase())) {
            return;
          }
          const mine = self.recordedRowsOf(row, []).filter(function (one) {
            return String(one.client).toLowerCase() === wanted ||
                   String(one.scope).toLowerCase() === wanted;
          });
          mine.forEach(function (one) {
            users.push(one);
          });
        });
        scanned += (page && page.read) || 0;
        if (!page || !page.read || page.read < want) {
          break;
        }
      }
      const complete = scanned >= people;
      search = { exact: true, q: q, scanned: scanned, scanLimit: scanLimit,
                 holders: people, complete: complete };
      self.newestFirst(users);
      // The paging of a search is over its rows: what was found is all
      // there is to page, and it is bounded by the scan.
      const matchedPeople = new Set();
      users.forEach(function (one) {
        matchedPeople.add(one.username);
      });
      people = matchedPeople.size;
    } else {
      // The caller's paging is worked out from the count, so it may hand a
      // function that turns the count into the page to read.
      const at = typeof asked.pageOf === 'function'
        ? asked.pageOf(people) : { offset: offset, limit: limit };
      const page = await directory.consentHoldersPageAsync(at.offset,
                                                           at.limit);
      ((page && page.rows) || []).forEach(function (row) {
        self.recordedRowsOf(row, users);
      });
      self.newestFirst(users);
    }
    const out = {
      windowed: true,
      people: people,
      users: users,
      search: search,
      counts: {
        people: Number(counted.total) || 0,
        consents: users.length,
        unreadable: users.filter(function (one) {
          return one.unreadable;
        }).length,
        countsOf: 'page'
      }
    };
    log.debug("Leaving Consent.recordedPageAsync(). " + users.length +
              " row(s) of " + out.counts.people + " people.");
    return out;
  }

  // What this feature is doing right now, for the console's own summary and for
  // `/admin-api/consent`. Separate from register() because a caller that wants
  // the state does not want a walk of two containers.
  /**
   * Returns what the feature is doing right now, without walking either
   * container.
   *
   * @returns whether consent is required and storable, the attribute names
   *   and the settings
   */
  state() {
    const { log } = this.deps;
    log.debug("Entering Consent.state().");
    const out = {
      required: this.required(),
      storable: this.storable(),
      attribute: USER_ATTRIBUTE,
      globalAttribute: GLOBAL_ATTRIBUTE,
      withdrawnAttribute: WITHDRAWN_ATTRIBUTE,
      globalWithdrawnAttribute: GLOBAL_WITHDRAWN_ATTRIBUTE,
      refreshRequiresConsent:
        !!this.deps.config.value('oauth2.refreshRequiresConsent'),
      settings: ['oauth2.consentRequired', 'oauth2.refreshRequiresConsent']
    };
    log.debug("Leaving Consent.state(). required=" + out.required);
    return out;
  }
}

const log = helpers.log;

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module finishes loading (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<Consent>(
  'common/consent',
  () => new Consent(Consent.defaultDeps()),
  Consent.wire,
  log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Consent: what a person has agreed an application may ask for on their
 * behalf, and the withdrawal of it.
 *
 * The functions forward to the instance the composition root installs.
 * @namespace
 */
export = {
  Consent: Consent,
  SSO_SIGN_IN_SCOPE: SSO_SIGN_IN_SCOPE,
  /**
   * Installs the instance the facades forward to, and runs its wiring.
   *
   * Installing twice, or after a default was built, is refused.
   * @param instance - the instance the composition root built
   */
  installInstance: (instance: Consent): void => slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  USER_ATTRIBUTE: USER_ATTRIBUTE,
  GLOBAL_ATTRIBUTE: GLOBAL_ATTRIBUTE,
  WITHDRAWN_ATTRIBUTE: WITHDRAWN_ATTRIBUTE,
  GLOBAL_WITHDRAWN_ATTRIBUTE: GLOBAL_WITHDRAWN_ATTRIBUTE,
  setDirectory: slot.forward('setDirectory'),
  directoryInstalled: slot.forward('directoryInstalled'),
  storable: slot.forward('storable'),
  required: slot.forward('required'),
  consentValueOf: slot.forward('consentValueOf'),
  parseConsentValue: slot.forward('parseConsentValue'),
  scopesOf: slot.forward('scopesOf'),
  identityOf: slot.forward('identityOf'),
  scopeProblem: slot.forward('scopeProblem'),
  globalConsentsOf: slot.forward('globalConsentsOf'),
  noteApplied: slot.forward('noteApplied'),
  appliedConsentsOf: slot.forward('appliedConsentsOf'),
  grantGlobal: slot.forward('grantGlobal'),
  revokeGlobal: slot.forward('revokeGlobal'),
  consentsOf: slot.forward('consentsOf'),
  outstanding: slot.forward('outstanding'),
  alwaysAsks: slot.forward('alwaysAsks'),
  record: slot.forward('record'),
  revoke: slot.forward('revoke'),
  forget: slot.forward('forget'),
  revokeApplication: slot.forward('revokeApplication'),
  withdrawnStamp: slot.forward('withdrawnStamp'),
  stampMs: slot.forward('stampMs'),
  parseWithdrawalValue: slot.forward('parseWithdrawalValue'),
  withdrawalsOf: slot.forward('withdrawalsOf'),
  globalWithdrawalsOf: slot.forward('globalWithdrawalsOf'),
  noteWithdrawn: slot.forward('noteWithdrawn'),
  refreshRefusal: slot.forward('refreshRefusal'),
  revokeIssuedUnder: slot.forward('revokeIssuedUnder'),
  register: slot.forward('register'),
  recordedPageAsync: slot.forward('recordedPageAsync'),
  state: slot.forward('state')
};
