// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: account_overview.ts
//
// ---------------------------------------------------------------------------
// THE PORTAL'S *YOUR ACCOUNT* PAGES AS `/account-api` OPERATIONS (#568): the
// Overview (`/portal`), the language on the person's own entry, the
// applications they can sign in to (`/portal/applications`) and their
// security activity (`/portal/signals`).
//
// Moved from `portal.ts` when the portal became a static application; the
// pages are drawn in the browser by `web_overview.ts`. Each view carries
// what its page showed and nothing it did not — the reasoning about what
// each page shows is kept below beside the code that builds it.
//
// Since #700 the Overview also carries the realm's custom attributes whose
// definition shows them on the portal, and `POST /account-api/attributes`
// changes the caller's own values of one that definition lets them edit.
//
// `portalPages.overview.updateCore` and `updateExtended` (#2452) are OFF
// by default since #2484. On, they let the person change a directory
// attribute Overview already shows. Core is an attribute the account is
// required to hold, except uid, dn and cn. Extended is every other text
// attribute that page shows. Neither ever offers an attribute something
// DECIDES on (`editKind()`, below). A password, a binary value and mail
// stay on their own pages. The write is `POST
// /account-api/directory-attribute`: one replace through the person
// editor, refused when the values changed after the page drew them.
//
// **THE PERSON IS THE TOKEN'S SUBJECT** (`account-api/account_api.ts`) and no
// operation here takes a name: the entry read is the caller's, the
// applications asked about are the caller's, and the Shared Signals inbox —
// one stream about EVERYBODY in the realm — is narrowed to the caller on the
// way out, failing closed (`portal/CLAUDE.md`).
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import Classes = require('../common/domain_classes');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import credentials = require('../common/credentials');
import inetOrgPerson = require('../common/inetorgperson');
import authn = require('../authn/authn');
import realms = require('../common/realms');
import i18n = require('../common/i18n');
import PageLocale = require('../common/page_locale');
import ProtectedFields = require('../common/protected_fields');
import stats = require('../common/admin_stats');
import applications = require('../common/applications');
import gate = require('../common/issuance_gate');
// The one identity-provider-initiated sign-in link per application (#426).
import LaunchLinks = require('../common/launch_links');
import signals = require('../ssf/ssf_receivers');
import accountSignals = require('../ssf/account_signals');
import risc = require('../ssf/risc');
import ProfilePhoto = require('../common/profile_photo');
import ModelZod = require('../common/model_zod');
import errorCodes = require('../common/error_codes');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountAnswering<K extends keyof IyaApi.Account.Operations> =
  import('../types/account-api').AccountAnswering<K>;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

// THE FIVE FAMILIES THAT ARE A SIGN-IN DESTINATION, each with the issuance
// kind the gate is asked about and what it would issue. A sign-in
// destination is something this identity provider signs a person into in a
// browser, which is the question the Applications page asks. SSF receivers,
// SCIM clients, LDAP binders, SPIFFE workloads, OID4VP verifiers and mutual-
// TLS clients are not sign-in destinations at all. Everything left out is
// counted at the foot of the page rather than dropped silently.
const SIGN_IN_FAMILIES = [
  { protocol: 'oidc', kind: gate.ISSUANCE.ID_TOKEN, how: 'an ID Token' },
  { protocol: 'oauth2', kind: gate.ISSUANCE.ACCESS_TOKEN,
    how: 'an access token' },
  { protocol: 'saml2', kind: gate.ISSUANCE.SAML_ASSERTION,
    how: 'a SAML 2.0 assertion' },
  { protocol: 'saml11', kind: gate.ISSUANCE.SAML_ASSERTION,
    how: 'a SAML 1.1 assertion' },
  { protocol: 'wsfed', kind: gate.ISSUANCE.WSFED_TOKEN,
    how: 'a WS-Federation token' }
];

// How many entries the Applications page will evaluate by default: each
// costs one policy evaluation per distinct issuance kind, on the thread that
// answers every socket. `portal.applicationScanLimit` (2026-09-12), read per
// request, is the setting; the page says when it bites.
import PortalProperties = require('./properties');
const SCAN_LIMIT = PortalProperties.SCAN_LIMIT;

// Rows per page: a list that draws every row stops working at some size and
// gives no sign of approaching it.
const PER_PAGE = PortalProperties.PER_PAGE;

// `done` is accepted and ignored: an old bookmark carrying one still draws.
const PORTAL_QUERY = ModelZod.query('account', 'getOverview');

// `page` is an INTEGER through `vt.integer()`: a handler never parses a query
// string itself. The bound is generous; the view clamps to the last real
// page, which is what a bookmark to page 40 of a list that shrank should do.
const PAGED_QUERY = ModelZod.query('account', 'getSecurityActivity');

// The Applications page's: the page, and "Sign in again" (#1072).
const APPLICATIONS_QUERY = ModelZod.query('account', 'getApplications');

// THE LANGUAGE ON THE PERSON'S OWN ENTRY (#539). One field, the tag — empty
// for "use my browser's language", which removes the attribute.
const LANGUAGE_FORM = ModelZod.body('account', 'setLanguage');

// A PERSON'S OWN PROFILE PHOTO (#719): the file, base64-encoded. The browser
// has already cropped and scaled it, and the bytes are judged again here; 3 MiB
// of file is `profilePhoto.maxStoredBytes`' largest value, and four base64
// characters carry three bytes.
const PHOTO_FORM = ModelZod.body('account', 'setProfilePhoto');

// A PERSON'S OWN VALUES OF ONE CUSTOM ATTRIBUTE (#700): the attribute and
// the values it is to hold afterwards — every one, so an empty list (or no
// `values`) clears it. A form's boxes are each a `values`; an empty box is
// no value. At most 100, each the person editor's longest value.
const ATTRIBUTE_FORM = ModelZod.body('account', 'setCustomAttribute');

// ONE DIRECTORY ATTRIBUTE OVERVIEW SHOWS (#2452): `attribute`, every
// `values` it should hold afterwards, and `seen`, the row's token of the
// values the page showed (#2484).
const DIRECTORY_FORM = ModelZod.body('account', 'setDirectoryAttribute');

// ---------------------------------------------------------------------------
// WHAT A PERSON IS NEVER OFFERED TO CHANGE ABOUT THEMSELVES (#2484).
//
// #2452 let Overview edit every text attribute the page shows but uid, dn,
// cn and mail. Several of those are not the person's to state: they are
// what an access decision, a policy or a verified claim is made of, and a
// person who can write one can assert it about themselves. `xacml_pip.ts`
// answers ANY attribute on the subject's entry, so "what does a policy
// read" has no fixed answer to derive; the lock is therefore three sources,
// and an attribute in any of them is `locked` whatever the switches say:
//
//   1. THIS LIST — the attributes that carry authority or identity in the
//      service as shipped: `employeeType` (the seeded XACML policy's and the
//      XACML templates' role attribute), `departmentNumber` (the
//      templates' department attribute), the organisation and employment
//      facts (`o`, `ou`, `businessCategory`, `employeeNumber`, `title`), the
//      relationships a delegation or an approval could be read off
//      (`manager`, `secretary`, `seeAlso`), the identifiers
//      (`x500UniqueIdentifier`), and the civil-status facts identity
//      assurance verifies (birth names, place of birth, nationality, also
//      known as, the honorific). `preferredLanguage` has its own card.
//   2. THE REALM'S STORED POLICIES — every `AttributeId` a policy in
//      `ou=policies` names, mapped to a directory attribute by the PIP's
//      own `directoryAttributeFor()`, so an attribute an administrator
//      writes a rule on is locked the moment that policy is saved.
//   3. THE PERSON'S OWN VERIFIED CLAIMS — every attribute behind a claim an
//      identity-assurance record covers for this person, and (in
//      `customKind()`) a custom attribute whose definition does not say
//      `portalEditable`: the attribute policy's own statement that the
//      administrator manages it.
//
// A source that cannot be read FAILS CLOSED: every attribute is locked for
// that call, never everything opened.
// ---------------------------------------------------------------------------
const AUTHORITY_ATTRIBUTES: ReadonlyArray<string> = Object.freeze([
  'employeetype', 'departmentnumber', 'o', 'ou', 'businesscategory',
  'employeenumber', 'title', 'manager', 'secretary', 'seealso',
  'x500uniqueidentifier', 'preferredlanguage', 'birthfamilyname',
  'birthgivenname', 'birthmiddlename', 'placeofbirthcountry',
  'placeofbirthregion', 'placeofbirthlocality',
  'schaccountryofcitizenship', 'alsoknownas', 'schacpersonaltitle',
  'schacdateofbirth'
]);

// An `AttributeId` in a stored policy, as XACML XML writes it (either
// quote) or as XACML JSON does. Bounded: the store holds documents an
// administrator saved, each already parsed once when it was.
const ATTRIBUTE_ID = /AttributeId"?\s*[=:]\s*["']([^"']{1,512})["']/g;

// THE ACCOUNT HOLDER'S RISC PARTICIPATION (#146): one of section 2.8's three
// moves a person may make. opt-out-effective is not among them — only the
// scheduler job makes that move, after risc.optOutDelayHours.
const PARTICIPATION_FORM = ModelZod.body('account', 'moveRiscParticipation');

interface AccountOverviewDeps {
  log: typeof helpers.log;
  config: typeof config;
  credentials: typeof credentials;
  inetOrgPerson: typeof inetOrgPerson;
  authn: typeof authn;
  realms: typeof realms;
  stats: typeof stats;
  applications: typeof applications;
  gate: typeof gate;
  signals: typeof signals;
  accountSignals: typeof accountSignals;
  risc: typeof risc;
  // The person's own entry, through the portal's directory slot.
  personEntry(username: string): Json;
  // The editor that writes `preferredLanguage`, reached when it is written.
  personEditor(): Json;
  // The realm's custom attribute register (#700), reached when asked.
  attributePolicy(): Json;
  // The directory attributes the realm's stored policies name (#2484);
  // throws when the store cannot be read, which locks everything.
  policyAttributes(): string[];
  // The directory attributes behind the claims an identity-assurance
  // record covers for this person (#2484); throws likewise.
  verifiedAttributes(username: string): string[];
}

/**
 * The *Your account* pages' account API operations.
 */
class AccountOverview {
  /**
   * Builds the module over its dependencies.
   *
   * @param deps - the modules it reads through
   */
  constructor(private readonly deps: AccountOverviewDeps) {
    deps.log.debug("Entering AccountOverview.constructor().");
    deps.log.debug("Leaving AccountOverview.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): AccountOverviewDeps {
    helpers.log.debug("Entering AccountOverview.defaultDeps().");
    helpers.log.debug("Leaving AccountOverview.defaultDeps().");
    return {
      log: helpers.log, config: config, credentials: credentials,
      inetOrgPerson: inetOrgPerson, authn: authn, realms: realms,
      stats: stats, applications: applications, gate: gate,
      signals: signals, accountSignals: accountSignals, risc: risc,
      // LAZILY, all three: `portal.ts` is built at 8a beside this module,
      // and the person editor and the issuer's module are the directory's
      // and the authorization server's, built later.
      personEntry: function personEntry(username: string): Json {
        helpers.log.debug("Entering personEntry().");
        helpers.log.debug("Leaving personEntry().");
        return require('./portal').personEntry(username);
      },
      personEditor: function personEditor(): Json {
        helpers.log.debug("Entering personEditor().");
        helpers.log.debug("Leaving personEditor().");
        return require('../ldap/person_editor');
      },
      // LAZILY too (#700): the register is the directory's, and requiring
      // it here would run its load-time declarations at 8a.
      attributePolicy: function attributePolicy(): Json {
        helpers.log.debug("Entering attributePolicy().");
        helpers.log.debug("Leaving attributePolicy().");
        return require('../common/attribute_policy');
      },
      // LAZILY, both (#2484): the policy store and the PIP are the XACML
      // family's, built at 23c, and identity assurance and the claim
      // catalogue load the directory's readers. Asked only while a switch
      // is on, or by the write.
      policyAttributes: function policyAttributes(): string[] {
        helpers.log.debug("Entering policyAttributes().");
        const store = require('../xacml/xacml_store');
        const pip = require('../xacml/xacml_pip');
        const out: string[] = [];
        (store.all() || []).forEach(function (row: Json): void {
          const text = String((row && row.document) || '');
          ATTRIBUTE_ID.lastIndex = 0;
          let found = ATTRIBUTE_ID.exec(text);
          while (found) {
            const name = pip.directoryAttributeFor(found[1]);
            if (name && out.indexOf(String(name).toLowerCase()) < 0) {
              out.push(String(name).toLowerCase());
            }
            found = ATTRIBUTE_ID.exec(text);
          }
        });
        helpers.log.debug("Leaving policyAttributes(). " + out.length);
        return out;
      },
      verifiedAttributes: function verifiedAttributes(username: string):
          string[] {
        helpers.log.debug("Entering verifiedAttributes().");
        const records = require('../common/identity_assurance')
          .list(username) || [];
        const claims: string[] = [];
        records.forEach(function (record: Json): void {
          Object.keys((record && record.claims) || {}).forEach(
            function (one: string): void {
              claims.push(one.toLowerCase());
            });
        });
        const catalogue = require('../common/claim_attributes').CATALOGUE;
        const out: string[] = [];
        (catalogue || []).forEach(function (row: Json): void {
          const names = [String(row.claim[0] || '').toLowerCase(),
                         row.claim.join('.').toLowerCase()];
          if (names.some(function (one: string): boolean {
            return claims.indexOf(one) >= 0;
          })) {
            out.push(String(row.ldap).toLowerCase());
          }
        });
        helpers.log.debug("Leaving verifiedAttributes(). " + out.length);
        return out;
      }
    };
  }

  /**
   * Whether Overview's core-attribute switch is on. On is the shipped
   * default. Only an actual true turns editing on.
   *
   * @returns whether a person may change a required attribute
   */
  coreUpdates(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccountOverview.coreUpdates().");
    const out = config.value('portalPages.overview.updateCore') === true;
    log.debug("Leaving AccountOverview.coreUpdates(). " + out);
    return out;
  }

  /**
   * Whether Overview's extended-attribute switch is on. On is the
   * shipped default. Only an actual true turns editing on.
   *
   * @returns whether a person may change the other shown attributes
   */
  extendedUpdates(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccountOverview.extendedUpdates().");
    const out = config.value('portalPages.overview.updateExtended') ===
      true;
    log.debug("Leaving AccountOverview.extendedUpdates(). " + out);
    return out;
  }

  /**
   * Whether the matching Overview switch allows this kind of attribute.
   *
   * @param kind - `core`, `extended`, `locked` or `none`
   * @returns whether the switch is on for that kind
   */
  private switchAllows(kind: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.switchAllows(). " + kind);
    const out = (kind === 'core' && this.coreUpdates()) ||
      (kind === 'extended' && this.extendedUpdates());
    log.debug("Leaving AccountOverview.switchAllows(). " + out);
    return out;
  }

  /**
   * The names this realm's attribute policy requires, lower-cased.
   *
   * @returns those names
   */
  private requiredLower(): string[] {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.requiredLower().");
    let names: string[] = [];
    try {
      const read = this.deps.attributePolicy().read();
      names = (read && read.required) || [];
    } catch (e) {
      // No policy to read: the three a person always holds, which is
      // also what the policy itself falls back to.
      log.debug("Caught in AccountOverview.requiredLower(): " +
                ((e && e.message) || e));
      names = ['uid', 'cn', 'sn'];
    }
    const out = names.map(function (one: string): string {
      return String(one || '').toLowerCase();
    });
    log.debug("Leaving AccountOverview.requiredLower(). " + out.length);
    return out;
  }

  /**
   * One custom-attribute definition, or null when the realm has none of
   * that name or the register cannot be read.
   *
   * @param name - the attribute
   * @returns the definition, or null
   */
  private definitionOf(name: string): Json {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.definitionOf(). " + name);
    let found: Json = null;
    try {
      found = this.deps.attributePolicy().definition(name);
    } catch (e) {
      log.debug("Caught in AccountOverview.definitionOf(): " +
                ((e && e.message) || e));
      found = null;
    }
    log.debug("Leaving AccountOverview.definitionOf(). " + !!found);
    return found;
  }

  /**
   * The attributes locked for this person beyond the fixed list: what the
   * realm's policies name and what their verified claims rest on. Null
   * when a source could not be read, which locks every attribute.
   *
   * @param username - the person, or '' for no person's claims
   * @returns the lower-cased names, or null
   */
  lockedNames(username: string): string[] | null {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.lockedNames().");
    let out: string[] | null = null;
    try {
      out = this.deps.policyAttributes().concat(
        username ? this.deps.verifiedAttributes(username) : []);
    } catch (e) {
      // FAIL CLOSED: an unreadable store is not an empty one.
      log.warn(errorCodes.tag('STS-PORTAL-0642') + 'portal: ' +
               'Overview could not read what locks an attribute, so it ' +
               'offers none: ' + ((e && e.message) || e));
      out = null;
    }
    log.debug("Leaving AccountOverview.lockedNames(). " +
              (out ? out.length : 'unknown'));
    return out;
  }

  /**
   * Which Overview edit a name is. `locked` is uid, dn, cn, a secret, a
   * binary value, mail, an attribute something decides on (see
   * `AUTHORITY_ATTRIBUTES` and `lockedNames()`), or a custom attribute its
   * definition does not let the person edit. `core` is a required
   * attribute of the account. `extended` is every other text attribute
   * Overview shows. `none` is a name that page does not show.
   *
   * @param name - the attribute
   * @param username - the person, whose verified claims lock their
   *   attributes; '' asks about the realm alone
   * @returns `core`, `extended`, `locked` or `none`
   */
  editKind(name: string, username?: string): string {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.editKind(). " + name);
    const out = this.kindOf(name, this.lockedNames(String(username || '')));
    log.debug("Leaving AccountOverview.editKind(). " + out);
    return out;
  }

  /**
   * `editKind()` against a locked list already read, so a page of rows
   * reads the sources once.
   *
   * @param name - the attribute
   * @param locked - `lockedNames()`'s answer
   * @returns `core`, `extended`, `locked` or `none`
   */
  private kindOf(name: string, locked: string[] | null): string {
    const { log, inetOrgPerson } = this.deps;
    log.debug("Entering AccountOverview.kindOf(). " + name);
    const lower = String(name || '').trim().toLowerCase();
    let out = 'none';
    if (!lower) {
      log.debug("Leaving AccountOverview.kindOf(). none");
      return 'none';
    }
    const schema = inetOrgPerson.attribute(lower);
    const definition = schema ? null : this.definitionOf(lower);
    const shown = !!schema || !!(definition && definition.portalVisible);
    // A PERSON'S PROTECTED FIELDS (#2971: `uid`, `cn`, `sn`, the model's
    // `@protectedField` marks) are never offered: the directory refuses
    // their change to anybody without ADMIN_WRITE, and rcbj decided on
    // #2978 (2026-12-19) that a person's name is changed by an
    // administrator or by provisioning, never by the person.
    if (lower === 'uid' || lower === 'dn' || lower === 'cn' ||
        ProtectedFields.namesOfObject('person').indexOf(lower) >= 0) {
      out = 'locked';
    } else if (!shown) {
      out = 'none';
    } else if (locked === null || locked.indexOf(lower) >= 0 ||
               AUTHORITY_ATTRIBUTES.indexOf(lower) >= 0) {
      out = 'locked';
    } else if (schema && (schema.secret || schema.binary ||
                          lower === 'mail')) {
      out = 'locked';
    } else if (definition && !definition.portalEditable) {
      // THE DEFINITION IS THE ADMINISTRATOR'S ANSWER (#2484): shown and
      // not editable means managed, and no portal switch overrides it.
      out = 'locked';
    } else {
      out = this.requiredLower().indexOf(lower) >= 0 ? 'core' : 'extended';
    }
    log.debug("Leaving AccountOverview.kindOf(). " + out);
    return out;
  }

  /**
   * The directory table, with `editable` and `multi` on a row the person
   * may change. Both switches off leaves the table exactly as
   * `describe()` built it, so a realm that changes nothing answers what
   * it answered before.
   *
   * @param described - `inetOrgPerson.describe()`'s answer
   * @param username - the person, for the editor's own accept list
   * @returns the table to put on the view
   */
  private decorateDirectory(described: Json, username: string): Json {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.decorateDirectory().");
    if (!described || (!this.coreUpdates() && !this.extendedUpdates())) {
      log.debug("Leaving AccountOverview.decorateDirectory(). Off.");
      return described;
    }
    let found: Json = null;
    try {
      found = this.deps.personEditor().editorFor(username);
    } catch (e) {
      // No editor: nothing on the table becomes a form.
      log.debug("Caught in AccountOverview.decorateDirectory(): " +
                ((e && e.message) || e));
      found = null;
    }
    const accepted: Json = {};
    ((found && found.attributes) || []).forEach(function (row: Json):
        void {
      accepted[String(row.name || '').toLowerCase()] = row;
    });
    const self = this;
    // READ ONCE FOR THE PAGE (#2484): the policies and the person's
    // verified claims, not once per row.
    const locked = this.lockedNames(username);
    const classes = (described.classes || []).map(function (klass: Json):
        Json {
      const rows = (klass.rows || []).map(function (one: Json): Json {
        const ldapName = String(one.ldap || '');
        const editorRow = accepted[ldapName.toLowerCase()];
        let kind = self.kindOf(ldapName, locked);
        if (kind === 'extended' && editorRow && editorRow.required) {
          kind = 'core';
        }
        if (!self.switchAllows(kind) || !editorRow ||
            editorRow.editable === false) {
          return one;
        }
        // `seen` is the token of the values drawn (#2484); the write is
        // refused if the attribute no longer holds exactly these.
        return Object.assign({}, one, {
          editable: true, multi: !!editorRow.multi,
          seen: self.deps.personEditor().valuesToken(one.values || [])
        });
      });
      return Object.assign({}, klass, { rows: rows });
    });
    log.debug("Leaving AccountOverview.decorateDirectory().");
    return Object.assign({}, described, { classes: classes });
  }

  // ---------------------------------------------------------------------------
  // THE OVERVIEW: who the person is, this session, a summary of how they
  // sign in, their language, and the wider sign-out. A SUMMARY of the
  // password and the keys with a link to each — "have I got a password, and
  // is a second factor turned on" is the first thing somebody wants from an
  // account page and the last thing they want to hunt for.
  //
  // EVERY STANDARD inetOrgPerson ATTRIBUTE (2026-09-11), DRAWN FROM A FIXED
  // LIST AND NEVER BY ITERATING THE ENTRY: an entry carries whatever anybody
  // put on it, this service's credentials among them. `inetorgperson.ts`'s
  // `describe()` is the list and refuses `userPassword` and the binary
  // attributes itself (`rowFor()`), so this view carries only what that list
  // allows. With no directory, or no entry, the view says which by carrying
  // `directory: null` and the session's own two facts.
  // ---------------------------------------------------------------------------
  /**
   * The Overview's view.
   *
   * @param caller - the signed-in person
   * @returns the view
   */
  overview(caller: AccountCaller): Json {
    const { log, credentials, inetOrgPerson, authn, stats } = this.deps;
    log.debug("Entering AccountOverview.overview().");
    const username = caller.username;
    const mechanisms: Json = credentials.mechanismsFor(username) || {};
    const detail: Json = stats.userDetail ? stats.userDetail(username) : null;
    const entry = this.deps.personEntry(username);
    // THE SIGN-ON SESSION'S account of how this person is signed in: a
    // step-up since the token was issued is on it and nowhere else.
    const signOn: Json = authn.signOnFactsFor(caller.signOn || {});
    const user = caller.session.user || {};
    const backup = mechanisms.backupCodes || {};
    const view: Json = {
      username: username,
      sub: caller.sub,
      entry: entry ? { dn: String(entry.dn || '') } : null,
      // WHAT THE SIGN-IN CARRIED, drawn only where there is no entry: with a
      // directory they are `mail` and `cn` in the attribute table.
      session: { email: String(user.email || ''),
                 name: String(user.name || '') },
      signOn: { startedAt: Number(signOn.startedAt || 0),
                authTime: Number(signOn.authTime || 0),
                authentications: Number(signOn.authentications || 0),
                amr: (signOn.amr || []).slice(0),
                acr: String(signOn.acr || ''),
                // Bound to a key this browser holds (#725). `fact` and
                // `reasons` are language-free (#743): skipped names the
                // tokens, and the page translates the sentence.
                deviceBound: {
                  bound: !!(signOn.deviceBound && signOn.deviceBound.bound),
                  alg: String((signOn.deviceBound &&
                               signOn.deviceBound.alg) || ''),
                  fact: String((signOn.deviceBound &&
                                signOn.deviceBound.fact) || 'none'),
                  reasons: Array.isArray(signOn.deviceBound &&
                                         signOn.deviceBound.reasons)
                    ? signOn.deviceBound.reasons.map(String) : [] } },
      sessionEnds: Number(caller.session.expires || 0),
      // HOW MANY TIMES THIS PROCESS HAS SEEN THEM AUTHENTICATE (#672).
      // `userDetail()` answers `{ user, tokens, artifacts }`, and the count
      // is `user.authentications` — the row `/admin/users` draws. From the
      // portal's first day (2026-09-06) until #672 this read
      // `detail.authentications`, a member that shape never had, so the page
      // said 0 for everybody while the console said the true figure; the
      // console's user page reads `detail.user`, which is why it was right.
      // `null` with no row, as before: the page then draws no figure rather
      // than a zero it cannot stand behind.
      timesSignedIn: detail && detail.user
        ? Number(detail.user.authentications || 0) : null,
      directory: entry
        ? this.decorateDirectory(
          inetOrgPerson.describe(entry.attributes), username) : null,
      mechanisms: {
        password: !!mechanisms.password,
        keys: (mechanisms.keys || []).length,
        totp: !!mechanisms.totp,
        totpUsable: !!mechanisms.totpUsable,
        mfaRequired: !!mechanisms.mfaRequired,
        secondFactor: String(mechanisms.secondFactor || ''),
        backupCodes: { present: !!backup.present, usable: !!backup.usable,
                       remaining: Number(backup.remaining || 0),
                       total: Number(backup.total || 0) }
      },
      language: this.languageOf(entry),
      // #700: the realm's custom attributes this person may see, only
      // where they have an entry to hold them.
      customAttributes: entry ? this.customAttributesOf(entry) : [],
      // #719: the photo card, only for a person with an entry to hang it on.
      photo: entry ? ProfilePhoto.viewFor(username) : null
    };
    log.debug("Leaving AccountOverview.overview().");
    return view;
  }

  // ---------------------------------------------------------------------------
  // THE REALM'S CUSTOM ATTRIBUTES ON THE OVERVIEW (#700). Only a definition
  // whose `portalVisible` is TRUE is shown, which is OFF by default: what an
  // administrator defined for the directory is not thereby the person's to
  // read. Like the inetOrgPerson table, drawn from a LIST (the register) and
  // never by iterating the entry. `editable` is the definition's
  // `portalEditable`, which implies visible, and nothing else: #2452 also
  // let a visible attribute become editable under an Overview switch,
  // which #2484 took away, because a definition that does not say
  // editable is the administrator saying the person does not set it.
  // ---------------------------------------------------------------------------
  /**
   * The custom attributes the person sees, with their own values.
   *
   * @param entry - the person's entry
   * @returns `[{ name, label, description, syntax, multi, values, editable }]`
   */
  customAttributesOf(entry: Json): Json[] {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.customAttributesOf().");
    let definitions: Json[] = [];
    try {
      definitions = this.deps.attributePolicy().definitions() || [];
    } catch (e) {
      // No register to read shows nothing extra; the page still draws.
      log.debug("Caught in AccountOverview.customAttributesOf(): " +
                ((e && e.message) || e));
      definitions = [];
    }
    const out = definitions.filter(function (one: Json): boolean {
      return !!one.portalVisible;
    }).map((one: Json): Json => {
      return { name: String(one.name), label: String(one.label || one.name),
               description: String(one.description || ''),
               syntax: String(one.syntax || 'string'), multi: !!one.multi,
               values: this.valuesOn(entry, one.name),
               // THE DEFINITION ALONE (#2484): the Overview switches
               // never make a custom attribute editable.
               editable: !!one.portalEditable };
    });
    log.debug("Leaving AccountOverview.customAttributesOf(). " + out.length);
    return out;
  }

  // One attribute's values on an entry, whichever case the store keys it by.
  private valuesOn(entry: Json, name: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.valuesOn(). " + name);
    const attributes = (entry && entry.attributes) || {};
    const wanted = String(name || '').toLowerCase();
    const key = Object.keys(attributes).filter(function (one) {
      return one.toLowerCase() === wanted;
    })[0];
    const out = key ? [].concat(attributes[key]).map(String)
      .filter(function (one: string): boolean {
        return one !== '';
      }) : [];
    log.debug("Leaving AccountOverview.valuesOn(). " + out.length);
    return out;
  }

  // ---------------------------------------------------------------------------
  // POST: THE PERSON'S OWN VALUES OF ONE CUSTOM ATTRIBUTE (#700). Refused
  // unless the realm defines it (STS-PORTAL-0626), its definition shows it
  // on the portal (0627) and lets the person edit it (0628). The values are
  // checked against the definition by the person editor, and written through
  // it one edit at a time, as `setLanguage()` writes — so the editor's audit
  // row, its syntax check and the attribute policy's `editRefusal` all hold.
  //
  // **ADDS BEFORE REMOVES**, for a multi-valued attribute: a required value
  // may not be taken away (`editRefusal`), and replacing one value with
  // another by removing first would leave an empty moment the policy
  // refuses. Emptying it outright is asked of the policy BEFORE anything is
  // written, so a refusal changes nothing (STS-LDAP-0164, the editor's own
  // code for that refusal). A single-valued attribute is one `set`.
  // ---------------------------------------------------------------------------
  /**
   * Replaces the caller's own values of one custom attribute.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body: `attribute`, `values`
   * @returns nothing
   */
  setCustomAttribute(ctx: AccountContext,
                     res: AccountAnswering<'setCustomAttribute'>,
                     caller: AccountCaller,
                     body: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.setCustomAttribute().");
    const username = caller.username;
    const asked = String(body.attribute || '').trim();
    let policy: Json = null;
    let definition: Json = null;
    try {
      policy = this.deps.attributePolicy();
      definition = policy.definition(asked);
    } catch (e) {
      // No register: no custom attribute here, which is the refusal below.
      log.debug("Caught in AccountOverview.setCustomAttribute(): " +
                ((e && e.message) || e));
      definition = null;
    }
    if (!definition) {
      log.debug("Leaving AccountOverview.setCustomAttribute(). Undefined.");
      return ctx.refuse(res, 400, 'STS-PORTAL-0626',
        'This realm has no custom attribute called "' + asked.slice(0, 64) +
        '", so nothing was changed.');
    }
    if (!definition.portalVisible) {
      log.debug("Leaving AccountOverview.setCustomAttribute(). Hidden.");
      return ctx.refuse(res, 403, 'STS-PORTAL-0627',
        definition.name + ' is not shown on this portal, so it is not ' +
        'changed here. Ask an administrator.');
    }
    // Only a definition that lets the person edit it (#2484): the
    // Overview switches no longer reach a custom attribute.
    if (!definition.portalEditable) {
      log.debug("Leaving AccountOverview.setCustomAttribute(). Read-only.");
      return ctx.refuse(res, 403, 'STS-PORTAL-0628',
        definition.name + ' is shown here but is not yours to change. Ask ' +
        'an administrator.');
    }
    const entry = this.deps.personEntry(username);
    if (!entry) {
      log.debug("Leaving AccountOverview.setCustomAttribute(). No entry.");
      return ctx.refuse(res, 400, 'STS-PORTAL-0629',
        'You have no directory entry here to hold ' + definition.name + '.');
    }
    const sent = [].concat(body.values === undefined || body.values === null
      ? [] : body.values).map(function (one: Json): string {
      return String(one).trim();
    }).filter(Boolean);
    const editor = this.deps.personEditor();
    const checked = editor.checkCreateValues(definition.name, sent);
    if (!checked || checked.error) {
      log.debug("Leaving AccountOverview.setCustomAttribute(). Values.");
      return ctx.refuse(res, 400, 'STS-PORTAL-0629',
        'Your ' + definition.label + ' was not changed: ' +
        (checked ? checked.error : definition.name + ' is not an attribute ' +
                   'the directory\'s editor changes.'));
    }
    const wanted: string[] = checked.values;
    const held = this.valuesOn(entry, definition.name);
    // A HOT PATH, run once per value compared: no Entering/Leaving pair,
    // which would drown the log in a line per value.
    const within = function (list: string[], one: string): boolean {
      return list.some(function (other: string): boolean {
        return other.toLowerCase() === one.toLowerCase();
      });
    };
    const adds = wanted.filter(function (one: string): boolean {
      return !within(held, one);
    });
    const removes = held.filter(function (one: string): boolean {
      return !within(wanted, one);
    });
    const t = ctx.translatorFor(username);
    const done = function (): unknown {
      log.debug("Entering done().");
      log.debug("Leaving done().");
      return ctx.json(res, 200, { ok: true, go: ctx.PORTAL,
                                  message: t.text('portal.done.attribute',
                                    { label: definition.label }) });
    };
    if (!adds.length && !removes.length) {
      log.debug("Leaving AccountOverview.setCustomAttribute(). Unchanged.");
      return done();
    }
    // EMPTYING IT IS ASKED FIRST, so a refusal leaves every value in place.
    const lower = definition.name.toLowerCase();
    const leaves = Object.assign({}, entry.attributes || {},
                                 { [lower]: wanted });
    const refusal = wanted.length ? null
      : policy.editRefusal({ [lower]: held }, { [lower]: wanted },
                           { uid: username, attributes: leaves });
    if (refusal) {
      log.debug("Leaving AccountOverview.setCustomAttribute(). Required.");
      return ctx.refuse(res, 400, 'STS-LDAP-0164',
        'Your ' + definition.label + ' was not changed: ' + refusal.message);
    }
    const edits: Json[] = definition.multi
      ? adds.map(function (one: string): Json {
        return { attribute: definition.name, mode: 'add', value: one };
      }).concat(removes.map(function (one: string): Json {
        return { attribute: definition.name, mode: 'remove', value: one };
      }))
      : [{ attribute: definition.name, mode: 'set',
           value: wanted.length ? wanted[0] : '' }];
    for (const edit of edits) {
      let written: Json = null;
      try {
        written = editor.update(username, edit,
                                { actor: username, via: 'the user portal' });
      } catch (e) {
        log.debug("Caught in AccountOverview.setCustomAttribute(): " +
                  ((e && e.message) || e));
        written = null;
      }
      if (!written || !written.ok) {
        const why = (written && (written.errors || []).join(' ')) ||
          'The directory could not be asked.';
        log.debug("Leaving AccountOverview.setCustomAttribute(). Not " +
                  "written.");
        return ctx.refuse(res, 400, ctx.errorCodes.codeOf(written) ||
                          'STS-PORTAL-0629',
                          'Your ' + definition.label + ' was not ' +
                          'changed: ' + why);
      }
    }
    log.debug("Leaving AccountOverview.setCustomAttribute(). " +
              adds.length + " added, " + removes.length + " removed.");
    return done();
  }

  // ---------------------------------------------------------------------------
  // POST: ONE DIRECTORY ATTRIBUTE OVERVIEW SHOWS (#2452). A different door
  // from a custom attribute's, so a custom name posted here is refused
  // rather than written. A name `editKind()` locks — uid, dn and cn, a
  // secret, a binary value, mail, and every attribute something decides on
  // — is refused even when the matching switch is on (STS-PORTAL-0641), as
  // is a name this page does not edit or a value this door will not
  // accept. The switch off refuses before anything is written
  // (STS-PORTAL-0640).
  //
  // **ONE WRITE, COMPARED (#2484).** #2452 read the held values here and
  // then made one `update()` per value added or removed, so two writers
  // interleaved and each saw only its own half. The whole list now goes to
  // `personEditor.replaceValues()` with `seen`, the token the page drew
  // (optional in the model, for 1.1's callers: without it nothing is
  // compared and the last write wins):
  // the editor locates the entry, compares, asks the schema and the
  // attribute policy and writes the attribute once, without yielding in
  // between. A token that no longer matches is a 409 (STS-LDAP-0303) and
  // nothing is written. Emptying a required value keeps the policy's code
  // (STS-LDAP-0164), and a write the editor refuses keeps the editor's.
  // ---------------------------------------------------------------------------
  /**
   * Replaces the caller's own values of one directory attribute Overview
   * shows, in one write, while it still holds what the page showed.
   *
   * The answer matches a custom-attribute write. The operation id is
   * `setDirectoryAttribute`; the response type is that write's because
   * the two bodies and the 200 are the same shape.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body: `attribute`, `values`, `seen`
   * @returns nothing
   */
  async setDirectoryAttribute(ctx: AccountContext,
                              res: AccountAnswering<'setCustomAttribute'>,
                              caller: AccountCaller,
                              body: Json): Promise<unknown> {
    const { log, inetOrgPerson } = this.deps;
    log.debug("Entering AccountOverview.setDirectoryAttribute().");
    const username = caller.username;
    const asked = String(body.attribute || '').trim();
    const schema = inetOrgPerson.attribute(asked);
    const kind = schema ? this.editKind(schema.ldap, username) : 'none';
    if (!schema || kind === 'none' || kind === 'locked') {
      log.debug("Leaving AccountOverview.setDirectoryAttribute(). " +
                "Not this page.");
      return ctx.refuse(res, 400, 'STS-PORTAL-0641',
        'That is not an attribute Overview lets you change. The ' +
        'username, the common name and the directory entry\'s name stay ' +
        'as the directory set them; a password, a binary value and mail ' +
        'stay on their own pages; and what an access policy or a ' +
        'verification relies on is changed only by an administrator.');
    }
    const entry = this.deps.personEntry(username);
    if (!entry) {
      log.debug("Leaving AccountOverview.setDirectoryAttribute(). " +
                "No entry.");
      return ctx.refuse(res, 400, 'STS-PORTAL-0641',
        'You have no directory entry here to change.');
    }
    const editor = this.deps.personEditor();
    let found: Json = null;
    try {
      found = editor.editorFor(username);
    } catch (e) {
      log.debug("Caught in AccountOverview.setDirectoryAttribute(): " +
                ((e && e.message) || e));
      found = null;
    }
    const wantedName = schema.ldap.toLowerCase();
    const row = ((found && found.attributes) || []).filter(
      function (one: Json): boolean {
        return String(one.name || '').toLowerCase() === wantedName;
      })[0];
    if (!row || row.editable === false) {
      log.debug("Leaving AccountOverview.setDirectoryAttribute(). " +
                "Withheld.");
      return ctx.refuse(res, 400, 'STS-PORTAL-0641',
        schema.label + ' is not changed from Overview.');
    }
    let effective = kind;
    if (effective === 'extended' && row.required) {
      effective = 'core';
    }
    if (!this.switchAllows(effective)) {
      log.debug("Leaving AccountOverview.setDirectoryAttribute(). Switch.");
      return ctx.refuse(res, 403, 'STS-PORTAL-0640',
        'Overview does not let you change ' + schema.label + '. Ask an ' +
        'administrator.');
    }
    const sent = [].concat(body.values === undefined || body.values === null
      ? [] : body.values).map(function (one: Json): string {
      return String(one).trim();
    }).filter(Boolean);
    // `seen` IS OPTIONAL (#2484's review): 1.1's operation had no such
    // member, so a caller written against it must still be written for,
    // last write winning as it did. The portal always sends it; a body
    // without it is compared against nothing. An empty string is SENT and
    // compared, so it matches no values and is a 409.
    const carried = body.seen !== undefined && body.seen !== null;
    if (!carried) {
      log.debug("AccountOverview.setDirectoryAttribute(): no seen; " +
                "written without a comparison, last write wins.");
    }
    let written: Json = null;
    try {
      // AWAITED: a write with `seen` is answered once the store has decided
      // it across processes (#2503), a 409 when another changed it first.
      written = await editor.replaceValues(username, schema.ldap, sent,
                                           carried ? String(body.seen) : null,
                                           { actor: username,
                                             via: 'the user portal' });
    } catch (e) {
      log.debug("Caught in AccountOverview.setDirectoryAttribute(): " +
                ((e && e.message) || e));
      written = null;
    }
    if (!written || !written.ok) {
      const why = (written && (written.errors || []).join(' ')) ||
        'The directory could not be asked.';
      const code = ctx.errorCodes.codeOf(written) || 'STS-PORTAL-0641';
      log.debug("Leaving AccountOverview.setDirectoryAttribute(). Not " +
                "written: " + code);
      // error-code: none — the editor's own code, read off its answer
      return ctx.refuse(res, written && written.conflict ? 409 : 400, code,
                        'Your ' + schema.label + ' was not changed: ' + why);
    }
    const t = ctx.translatorFor(username);
    log.debug("Leaving AccountOverview.setDirectoryAttribute(). " +
              (written.changed ? 'Written.' : 'Unchanged.'));
    return ctx.json(res, 200, { ok: true, go: ctx.PORTAL,
                                message: t.text('portal.done.attribute',
                                  { label: schema.label }) });
  }

  // THE LANGUAGE ON THE PERSON'S OWN ACCOUNT (#539): `preferredLanguage`
  // (RFC 2798 section 2.7) on their own entry, which ranks above the
  // chooser's cookie and the browser. The card is where a person READS what
  // their account says and can take it off again — "Use my browser's
  // language" removes the attribute, which the chooser cannot do. The
  // locales are `i18n.offered()`, each by its own name.
  /**
   * What the entry's `preferredLanguage` holds, and what may be chosen.
   *
   * @param entry - the person's entry, or null
   * @returns `{ held, offered }`
   */
  languageOf(entry: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.languageOf().");
    const held = Classes.User.fromEntry((entry && entry.attributes) || {})
      .preferredLanguage || '';
    log.debug("Leaving AccountOverview.languageOf(). " + (held || 'none'));
    return { held: held, offered: i18n.offered().map(function (one: Json) {
      return { tag: String(one.tag), name: String(one.name) };
    }) };
  }

  // ---------------------------------------------------------------------------
  // POST: THE LANGUAGE (#539). A tag no catalog answers is refused with an
  // English reason (errors stay English, rcbj's decision on #539); the cookie
  // the chooser would have set is set as well, so the page the runtime draws
  // next is in the language just chosen.
  // ---------------------------------------------------------------------------
  /**
   * Writes or removes the caller's own `preferredLanguage`.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns nothing
   */
  async setPhoto(ctx: AccountContext, req: Json,
                 res: AccountAnswering<'setProfilePhoto'>,
                 caller: AccountCaller, body: Json): Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.setPhoto().");
    const bytes = Buffer.from(String(body.image || ''), 'base64');
    const refused = await require('../common/malware_scan').refusal(bytes);
    if (refused) {
      log.debug("Leaving AccountOverview.setPhoto(). " + refused.code);
      // error-code: none — the scanner's own, STS-CORE-0168 or STS-CORE-0169
      return ctx.refuse(res, refused.status, refused.code, refused.error);
    }
    const done = ProfilePhoto.setOwn(req, caller.username, bytes);
    if (!done.ok) {
      log.debug("Leaving AccountOverview.setPhoto(). " + done.code);
      return ctx.refuse(res, done.status, done.code || 'STS-PORTAL-0633',
                        done.error);
    }
    const t = ctx.translatorFor(caller.username);
    log.debug("Leaving AccountOverview.setPhoto().");
    return ctx.json(res, 200, { ok: true, go: ctx.PORTAL, photo: done.path,
                                message: t.text('portal.done.photo') });
  }

  /**
   * Handles `POST /account-api/photo/remove`.
   *
   * @param ctx - the API's context
   * @param res - the response
   * @param caller - the token's person
   * @returns what the context's answer returns
   */
  removePhoto(ctx: AccountContext, res: AccountAnswering<'removeProfilePhoto'>,
              caller: AccountCaller): unknown {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.removePhoto().");
    ProfilePhoto.removeOwn(caller.username);
    const t = ctx.translatorFor(caller.username);
    log.debug("Leaving AccountOverview.removePhoto().");
    return ctx.json(res, 200, { ok: true, go: ctx.PORTAL, photo: '',
                                message: t.text('portal.done.photoRemoved') });
  }

  setLanguage(ctx: AccountContext, res: AccountAnswering<'setLanguage'>,
              caller: AccountCaller,
              body: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.setLanguage().");
    const username = caller.username;
    const asked = String(body.lang || '').trim();
    const tag = asked ? i18n.canonical(asked) : '';
    if (asked && (!tag || !i18n.answers(tag))) {
      log.debug("Leaving AccountOverview.setLanguage(). Not offered.");
      return ctx.refuse(res, 400, 'STS-I18N-0008',
        '"' + asked.slice(0, 64) + '" is not a language this service has ' +
        'a catalog for, so your language was not changed.');
    }
    // What the entry holds now: a removal names the value it removes.
    const held = this.languageOf(this.deps.personEntry(username)).held;
    const done = function (): unknown {
      const t = ctx.translatorFor(username);
      return ctx.json(res, 200, { ok: true, go: ctx.PORTAL,
                                  message: t.text('portal.done.language') });
    };
    if (!tag && !held) {
      log.debug("Leaving AccountOverview.setLanguage(). Nothing to remove.");
      return done();
    }
    let written: Json = null;
    try {
      written = this.deps.personEditor().update(username,
        tag ? { attribute: 'preferredLanguage', mode: 'set', value: tag }
            : { attribute: 'preferredLanguage', mode: 'remove', value: held },
        { actor: username, via: 'the user portal' });
    } catch (e) {
      log.debug("Caught in AccountOverview.setLanguage(): " +
                ((e && e.message) || e));
      written = null;
    }
    if (!written || !written.ok) {
      const why = (written && (written.errors || []).join(' ')) ||
        'The directory could not be asked.';
      log.debug("Leaving AccountOverview.setLanguage(). Not written.");
      return ctx.refuse(res, 400, ctx.errorCodes.codeOf(written) ||
                        'STS-I18N-0009',
                        'Your language was not changed: ' + why);
    }
    if (tag) {
      res.append('Set-Cookie', PageLocale.cookieLine(tag));
    }
    log.debug("Leaving AccountOverview.setLanguage(). " + (tag || 'removed'));
    return done();
  }

  // ---------------------------------------------------------------------------
  // APPLICATIONS: WHERE THIS IDENTITY PROVIDER WILL SIGN THE PERSON IN —
  // decided by the SAME `common/issuance_gate.js` call the issuance sites
  // make, as a DRY RUN (`preview: true`), so this page and those endpoints
  // cannot disagree, and a refusal here is not an event.
  //
  // Asked once per application per distinct issuance KIND (SAML 2.0 and 1.1
  // are one kind), because the kind becomes the XACML action-id. An
  // application is listed if ANY of its kinds is permitted, and the row says
  // which were withheld. DECLARED and OBSERVED families both count.
  // ---------------------------------------------------------------------------
  /**
   * The entries the page evaluates at most.
   *
   * @returns the limit
   */
  scanLimit(): number {
    const { log, config } = this.deps;
    log.debug("Entering AccountOverview.scanLimit().");
    const n = Number(config.value('portal.applicationScanLimit'));
    log.debug("Leaving AccountOverview.scanLimit().");
    return isFinite(n) && n > 0 ? Math.floor(n) : SCAN_LIMIT;
  }

  /**
   * Which of the five families an entry is a sign-in destination in.
   *
   * @param row - the application's registry row
   * @returns the families
   */
  signInFamiliesOf(row: Json): Json[] {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.signInFamiliesOf().");
    const declared = row.allowedProtocols || [];
    const recorded = row.recordedProtocols || [];
    log.debug("Leaving AccountOverview.signInFamiliesOf().");
    return SIGN_IN_FAMILIES.filter(function (family) {
      return declared.indexOf(family.protocol) >= 0 ||
             recorded.indexOf(family.protocol) >= 0;
    });
  }

  /**
   * Every application the person may be signed in to, and the counts of
   * those left out.
   *
   * @param username - the signed-in person
   * @returns `{ rows, refused, notSignIn, scanned, total, truncated, limit }`
   */
  applicationsFor(username: string): Json {
    const { log, applications, gate } = this.deps;
    const self = this;
    log.debug("Entering AccountOverview.applicationsFor().");
    const all: Json[] = applications.list();
    const limit = this.scanLimit();
    const scanned = all.slice(0, limit);
    const rows: Json[] = [];
    let refused = 0;
    let notSignIn = 0;
    const labelOf = function (family: Json): string {
      const detail: Json = applications.protocolRow(family.protocol);
      return detail ? detail.label : family.protocol;
    };
    scanned.forEach(function (one: Json) {
      const families = self.signInFamiliesOf(one);
      if (!families.length) {
        notSignIn++;
        return;
      }
      const answers: Json = {};
      families.forEach(function (family) {
        if (Object.prototype.hasOwnProperty.call(answers, family.kind)) {
          return;
        }
        answers[family.kind] = gate.check({
          application: one.identifier,
          presentsClientId: false, kind: family.kind,
          subject: { kind: 'user', name: username, authenticated: true },
          // THE DRY RUN: nothing is being issued.
          preview: true
        });
      });
      const permitted = families.filter(function (family) {
        return answers[family.kind].allowed;
      });
      if (!permitted.length) {
        refused++;
        return;
      }
      rows.push({
        identifier: one.identifier,
        name: one.name || one.identifier,
        // WHERE TO GO, or '' — `applications.homePageOf()` is the one reader
        // of `appHomePageUrl` and the one place the http/https rule applies.
        homePage: applications.homePageOf(one),
        // THE PROTOCOLS A SIGN-IN CAN BE STARTED IN FROM HERE (#426): one the
        // policy permits, with identity-provider-initiated sign-in switched on
        // for this application, and with somewhere registered to send it.
        // Off by default, so most rows have none.
        launchable: self.launchableOf(one, permitted),
        description: one.description || '',
        families: permitted.map(labelOf),
        ways: permitted.map(function (family) {
          return family.how;
        }).filter(function (how, at, list) {
          return list.indexOf(how) === at;
        }),
        // The families the policy did NOT permit, so a row that is half open
        // says so rather than reading as fully open.
        withheld: families.filter(function (family) {
          return !answers[family.kind].allowed;
        }).map(labelOf)
      });
    });
    // ALPHABETICAL, not the registry's last-seen order, which reshuffles
    // between page loads for reasons that have nothing to do with the reader.
    rows.sort(function (a, b) {
      return a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
             a.identifier.localeCompare(b.identifier);
    });
    log.debug("Leaving AccountOverview.applicationsFor(). " + rows.length +
              " permitted, " + refused + " refused, " + notSignIn +
              " not sign-in destinations.");
    return { rows: rows, refused: refused, notSignIn: notSignIn,
             scanned: scanned.length, total: all.length,
             truncated: all.length > scanned.length, limit: limit };
  }

  // THE LAUNCHES A ROW OFFERS (#426, #713): /launch/{app}?protocol=…, the
  // one link per application the console shows too. OpenID Connect's is
  // Core section 4 (#120), which the portal linked straight to the client
  // until #426; it goes through the door now, which records the launch and
  // obeys the client's switch like the other three.
  /**
   * The protocols a permitted application can be launched in from the portal.
   *
   * @param one - the application's registry row
   * @param permitted - the sign-in families the policy permitted
   * @returns the protocol ids
   */
  launchableOf(one: Json, permitted: Json[]): string[] {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.launchableOf().");
    const allowed = permitted.map(function (family: Json) {
      return family.protocol;
    });
    const out = LaunchLinks.protocolsOf(one).filter(function (row: Json) {
      return row.families.some(function (family: string) {
        return allowed.indexOf(family) >= 0;
      }) && LaunchLinks.enabled(one.identifier, row.id) &&
        !LaunchLinks.missingOf(one, row.id).length;
    }).map(function (row: Json) {
      return row.id;
    });
    log.debug("Leaving AccountOverview.launchableOf(). " + out.length);
    return out;
  }

  /**
   * The Applications page's view: one page of the rows, and the counts.
   *
   * @param caller - the signed-in person
   * @param wanted - the page asked for
   * @param base - this realm's base URL
   * @returns the view
   */
  //
  // `fresh` (#1072): the portal's "Sign in again" — each launch link asks
  // for a fresh sign-in, so the person may choose dynamic roles for that
  // application. `rolesOffered` says whether the box is worth drawing: the
  // realm defines a dynamic role and `roles.dynamicSelection` is on.
  applicationsView(caller: AccountCaller, wanted: number,
                   base: string, fresh?: boolean): Json {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.applicationsView().");
    const found = this.applicationsFor(caller.username);
    const pages = Math.max(1, Math.ceil(found.rows.length / PER_PAGE));
    const at = Math.min(Math.max(1, wanted || 1), pages);
    const shown = found.rows.slice((at - 1) * PER_PAGE, at * PER_PAGE)
      .map(function (row: Json): Json {
        return Object.assign({}, row, {
          launches: (row.launchable || []).map(function (id: string): Json {
            const url = LaunchLinks.launchUrl(base, row.identifier, id);
            return { protocol: id, label: LaunchLinks.protocol(id).label,
                     url: fresh ? url + (url.indexOf('?') < 0 ? '?' : '&') +
                                  'reauthenticate=1' : url };
          }) });
      });
    log.debug("Leaving AccountOverview.applicationsView(). Page " + at +
              ".");
    const rolesOffered = require('../common/config')
      .value('roles.dynamicSelection') === true &&
      require('../common/roles').dynamicRoles().length > 0;
    return { rows: shown, page: at, pages: pages, refused: found.refused,
             notSignIn: found.notSignIn, scanned: found.scanned,
             total: found.total, truncated: found.truncated,
             limit: found.limit, reauthenticate: !!fresh,
             rolesOffered: rolesOffered };
  }

  // ---------------------------------------------------------------------------
  // YOUR SECURITY ACTIVITY — THIS PORTAL AS A SHARED SIGNALS RECEIVER
  // (2026-09-10). One stream delivers every CAEP and RISC event in the realm
  // to this portal, so the narrowing happens on the way OUT — `view(...,
  // { person })` — and the person is composed from the TOKEN and nothing
  // else. The filter FAILS CLOSED (`isAbout()`): showing one person another
  // person's account lockout is a disclosure. **THERE IS NO CONTROL ON THE
  // LIST**: a person cannot erase the record of what was said about their
  // own account; Clear is the console's.
  // ---------------------------------------------------------------------------
  /**
   * What a person is, for "is this event about me": the username, the
   * subject, and the address the sign-in carried.
   *
   * @param caller - the signed-in person
   * @returns `{ username, sub, mail }`
   */
  personOf(caller: AccountCaller): Json {
    const { log } = this.deps;
    log.debug("Entering AccountOverview.personOf().");
    log.debug("Leaving AccountOverview.personOf().");
    return { username: caller.username, sub: caller.sub,
             mail: String((caller.session.user || {}).email || '') };
  }

  // WHETHER SECURITY EVENTS ABOUT THIS ACCOUNT ARE SHARED (#146, RISC 1.0
  // section 2.8), which the specification makes the account holder's choice.
  // Opting out is not immediate — the delay exists so somebody who has just
  // taken an account over cannot silence the events that would report them —
  // and only the moves the state diagram allows from here are offered. A
  // SERVICE ACCOUNT (#221) has no holder to choose, and `why` says so.
  /**
   * The RISC participation card's state, or null while RISC is off.
   *
   * @param username - the signed-in person
   * @returns `{ applies, why, state, since, hours, moves }`, or null
   */
  participation(username: string): Json {
    const { log, risc, config } = this.deps;
    log.debug("Entering AccountOverview.participation().");
    if (!risc.enabled()) {
      log.debug("Leaving AccountOverview.participation(). RISC is off.");
      return null;
    }
    const now: Json = risc.optOutOf(username);
    log.debug("Leaving AccountOverview.participation(). " + now.state);
    return { applies: now.applies !== false, why: String(now.why || ''),
             state: String(now.state || ''), since: now.since || '',
             hours: Number(config.value('risc.optOutDelayHours')),
             moves: (now.moves || []).slice(0) };
  }

  /**
   * The Security activity page's view.
   *
   * @param caller - the signed-in person
   * @param wanted - the page asked for
   * @returns the view
   */
  signalsView(caller: AccountCaller, wanted: number): Json {
    const { log, signals } = this.deps;
    log.debug("Entering AccountOverview.signalsView().");
    const view: Json = signals.view(signals.PORTAL,
                                    { person: this.personOf(caller) });
    const st: Json = view.status || {};
    const rows: Json[] = view.received || [];
    const pages = Math.max(1, Math.ceil(rows.length / PER_PAGE));
    const at = Math.min(Math.max(1, wanted || 1), pages);
    const shown = rows.slice((at - 1) * PER_PAGE, at * PER_PAGE)
      .map(function (row: Json): Json {
        return { at: row.at, name: row.name, vocabulary: row.vocabulary,
                 type: (row.types || [])[0] || '',
                 payload: row.payload || {}, verified: !!row.verified,
                 verificationNote: row.verificationNote || '',
                 reactions: (row.reactions || []).map(function (r: Json) {
                   return { failed: !!r.failed, skipped: r.skipped || '',
                            observed: !!r.observed,
                            ended: Number(r.ended || 0) };
                 }) };
      });
    log.debug("Leaving AccountOverview.signalsView(). " + shown.length +
              " of " + rows.length + " shown.");
    return { incomplete: !!(st.why && st.why.length), rows: shown,
             page: at, pages: pages,
             participation: this.participation(caller.username) };
  }

  /**
   * Moves the caller's RISC participation (#146).
   *
   * @param ctx - the account API's helpers
   * @param req - the request
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns nothing
   */
  async moveParticipation(ctx: AccountContext, req: Json,
                          res: AccountAnswering<'moveRiscParticipation'>,
                          caller: AccountCaller, body: Json):
      Promise<unknown> {
    const { log, risc, accountSignals } = this.deps;
    log.debug("Entering AccountOverview.moveParticipation().");
    const username = caller.username;
    const move = String(body.move || '');
    if (!risc.enabled() || !risc.optOutMoveAllowed(username, move)) {
      const held: Json = risc.enabled() ? risc.optOutOf(username) : null;
      log.debug("Leaving AccountOverview.moveParticipation(). Not a move " +
                "from here.");
      return ctx.refuse(res, 409, 'STS-PORTAL-0075',
        held && held.applies === false ? String(held.why || '')
          : 'That is not a change your account can make now: it is ' +
            (held ? held.state : 'not taking part') + '.');
    }
    const before = risc.optOutOf(username).state;
    await accountSignals.optOutMoved({ username: username, act: move,
      via: 'portal',
      reasonAdmin: username + ' changed their RISC participation on the ' +
                   'portal.' });
    const after = risc.optOutOf(username).state;
    if (after === before) {
      // Nothing recorded it — Shared Signals is off in this process, so
      // there is no register to move and no receiver to tell.
      log.warn(ctx.errorCodes.tag('STS-PORTAL-0076') + 'portal: ' +
               username + '\'s RISC ' + move + ' was not recorded.');
      log.debug("Leaving AccountOverview.moveParticipation(). Not recorded.");
      return ctx.refuse(res, 503, 'STS-PORTAL-0076',
        'Your choice could not be recorded: this service is not sending ' +
        'security events at the moment.');
    }
    ctx.audit.record({
      category: 'signals', action: 'portal.risc.' + move,
      actor: username, outcome: 'success',
      summary: username + ' moved their RISC participation from ' + before +
               ' to ' + after,
      detail: { address: ctx.websecurity.addressOf(req) }
    });
    const t = ctx.translatorFor(username);
    log.debug("Leaving AccountOverview.moveParticipation(). " + before +
              " -> " + after + ".");
    return ctx.json(res, 200, { ok: true,
      message: after === 'opt-out-initiated'
        ? t.text('portal.done.riscStopping')
        : (after === 'opt-in' ? t.text('portal.done.riscShared')
                              : t.text('portal.done.done')) });
  }

  /**
   * The operations, for `account-api/account_api.ts`.
   *
   * @param ctx - the account API's helpers
   * @returns the operations
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AccountOverview.accountOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + '/overview',
        operationId: 'getOverview', access: 'person',
        query: PORTAL_QUERY,
        handler: function (req, res,
                           caller: AccountCaller): unknown {
          return ctx.json(res, 200, self.overview(caller));
        } },
      { method: 'POST', path: ctx.BASE + '/language',
        operationId: 'setLanguage', access: 'person',
        body: LANGUAGE_FORM,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.setLanguage(ctx, res, caller, input.body);
        } },
      { method: 'POST', path: ctx.BASE + '/photo',
        operationId: 'setProfilePhoto', access: 'person',
        body: PHOTO_FORM,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.setPhoto(ctx, req, res, caller, input.body);
        } },
      { method: 'POST', path: ctx.BASE + '/photo/remove',
        operationId: 'removeProfilePhoto', access: 'person',
        handler: function (req, res,
                           caller: AccountCaller): unknown {
          return self.removePhoto(ctx, res, caller);
        } },
      { method: 'POST', path: ctx.BASE + '/attributes',
        operationId: 'setCustomAttribute', access: 'person', body: ATTRIBUTE_FORM,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.setCustomAttribute(ctx, res, caller, input.body);
        } },
      // The model's operation id is setDirectoryAttribute. The row is
      // asserted: the generated handler types list that id once the
      // model docs are regenerated, and the answer is the same shape as
      // setCustomAttribute either way.
      {
        method: 'POST', path: ctx.BASE + '/directory-attribute',
        operationId: 'setDirectoryAttribute', access: 'person',
        body: DIRECTORY_FORM,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.setDirectoryAttribute(ctx, res, caller, input.body);
        }
      } as unknown as AccountOperation,
      { method: 'GET', path: ctx.BASE + '/applications',
        operationId: 'getApplications', access: 'person',
        query: APPLICATIONS_QUERY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return ctx.json(res, 200, self.applicationsView(caller,
            Number(input.query.page || 1), ctx.baseUrlOf(req),
            String(input.query.reauthenticate || '') === '1'));
        } },
      { method: 'GET', path: ctx.BASE + '/signals',
        operationId: 'getSecurityActivity', access: 'person', query: PAGED_QUERY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return ctx.json(res, 200, self.signalsView(caller,
            Number(input.query.page || 1)));
        } },
      { method: 'POST', path: ctx.BASE + '/signals',
        operationId: 'moveRiscParticipation', access: 'person', body: PARTICIPATION_FORM,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.moveParticipation(ctx, req, res, caller, input.body);
        } }
    ];
    log.debug("Leaving AccountOverview.accountOperations().");
    return rows;
  }
}

const slot = new InstanceSlot<AccountOverview>(
  'portal/account_overview',
  () => new AccountOverview(AccountOverview.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The *Your account* pages' account API operations (#568).
 * @namespace
 */
export = {
  AccountOverview: AccountOverview,
  installInstance: (instance: AccountOverview): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
