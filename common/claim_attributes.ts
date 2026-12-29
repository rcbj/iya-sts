// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: claim_attributes.ts
//
// ---------------------------------------------------------------------------
// WHICH LDAP ATTRIBUTES THE FIVE TOKEN, RESPONSE AND ASSERTION SETS CARRY.
//
// admin_stats.js already holds the five CUSTOM CLAIM sets — a name and a value
// somebody typed on /admin/claims, /admin/userinfo-claims or
// /admin/saml-attributes, with
// ${placeholders}. This holds the other half of those pages: a SELECTION out of
// the directory's user-object attribute catalogue, per set, whose value is not
// typed anywhere because it is read off that person's entry under ou=users.
//
// THREE PAGES SINCE 2026-08-26 AND STILL ONE SELECTION PER SET. The console
// shows the two JWT sets on /admin/claims, the UserInfo set on
// /admin/userinfo-claims and the two SAML ones on /admin/saml-attributes;
// nothing here knows that, and nothing here should — a per-page store would be
// the second store this whole arrangement exists to prevent, and the catalogue
// below is published by all three replies in full.
//
// The difference between the two halves is the whole reason this file exists.
// A typed claim is a constant (or a placeholder over the sign-in), and it says
// whatever the person at the keyboard said. An attribute claim says what the
// DIRECTORY says, so an `ldapmodify` on `uid=alice,ou=users` changes the next
// access token, and an LDAP client and an OIDC client pointed at this service
// are shown the same person. That is the thing worth exercising, and until now
// only a Verifiable Credential could do it.
//
// **The catalogue is vc_claims.js's and is not copied.** That module already
// holds every one of those attribute types, each spelled the way its schema
// document spells it, each with the OIDC claim it becomes and the conversion
// where the two differ (a generalized date is YYYYMMDD where a claim is
// YYYY-MM-DD). ldap_server.js already merges its spellings into the directory's
// canonical names. A second catalogue here would be a second list of spellings,
// which is one list that will eventually be wrong — and worse, the two pages
// would disagree about what `schacDateOfBirth` is called while both looked
// right on their own.
//
// So there are now THREE readers of that one catalogue and they choose from it
// independently, which is deliberate rather than accidental symmetry:
//
//   vc_claims.js's own selection   what an issued CREDENTIAL carries   /admin/vc
//   vc_verifier_config.js          what the mock Verifier ASKS FOR     /admin/vc-verifier-config
//   this file                      what a TOKEN carries                /admin/claims
//   this file (the same store)     what a USERINFO RESPONSE carries    /admin/userinfo-claims
//   this file (the same store)     what an ASSERTION carries           /admin/saml-attributes
//   this file (the same store)     what a KERBEROS PAC carries         /admin/kerberos/claims
//
// THE SIXTH SET, `kerberos-pac` (#498, 2026-10-06), is read differently and
// NOT through claimsFor(): admin_stats.js's kerberosPacClaims() asks this
// file only WHICH attributes are ticked (the slot's `selectedAttributes`
// member) and reads their values off the entry itself, every value as a PAC
// STRING claim, never a persona — see KERBEROS PAC CLAIMS there. The
// selection, the funnel, the audit row and the catalogue are this file's, as
// for the other five.
//
// `gnap_access_token` (#1250) is a seventh id in `SET_IDS`, so a fresh realm
// seeds an empty selection for it. Nothing draws that selection and nothing
// issues it through `claimsFor()`: the GNAP access-token JWT reads configured
// rows through `configuredJwtClaims()`, and `APP_SELECTION_ATTRIBUTES` does
// not name the set.
//
// Keeping them separate is what makes "issue a credential carrying a claim the
// access token does not" and "ask for a claim nothing here issues" reachable.
// One page setting all three would make both impossible to produce, and those
// are the mismatches a client's error paths are built for.
//
// ---------------------------------------------------------------------------
// FOUR THINGS ARE LOAD-BEARING.
//
// **It is a LIBRARY (rule 3) and it registers no route**, so its position in
// the require order does not matter. It requires helpers.js, realms.js,
// admin_stats.js, vc_claims.js, audit.js and error_codes.js, and NONE of those
// requires it back — which is what
// keeps it out of the cycles rule 2 exists for. admin_stats.js in particular
// cannot require it: vc_claims.js requires admin_stats.js, so a require in that
// direction would close a loop and node would hand back a half-initialised
// module whose exports are undefined. The symptom would arrive later and
// somewhere else as something that is not a function.
//
// **So the merge into a token is INVERTED, the same way three other things in
// this service are.** admin_stats.js offers a slot — setAttributeResolver() —
// and this file fills it at ITS require time, exactly as helpers.js offers
// setJwtRecorder() and admin_stats.js offers setUserObserver(). The consequence
// is the one that matters: NO ISSUANCE SITE CHANGES. oauth2.js's three calls
// to stats.jwtClaims() (the access token, the ID Token and, since 2026-08-26,
// the UserInfo response) and the two assertion builders' calls to
// stats.samlAttributes() are the same lines they were, and the attribute
// claims arrive through them. Five call sites edited would have been five
// that drift, and a sixth added later that nobody remembers to edit.
//
// **NOTHING IS SELECTED ON A FRESH START, in any of the five sets.** That is
// not timidity, it is the only defensible default: this page changes what every
// client of this service receives, and a mock that started issuing a
// `birthdate` in every access token because a feature was added would break the
// tests of everyone who upgraded. /admin/vc's ten defaults are a different case
// — that page reproduces what its issuer already carried before it existed.
//
// **A hand-typed custom claim WINS over an attribute claim of the same name.**
// Somebody who typed `email = nobody@example.org` on the same page that has
// `mail` ticked has said something specific, and the specific thing wins over
// the general one. It is stated on the page and in the API's reply rather than
// left to be discovered, because the two halves are one screen apart and a
// silent precedence rule is the kind of thing that gets diagnosed as a bug in
// the directory.
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `ClaimAttributes` takes the logger, the claim-set registry
// (`admin_stats.js`), the catalogue (`vc_claims.ts`), the event log, the error
// codes and the per-realm selection store through its constructor. The two
// catalogue indexes and the store stay module-scope declarations (a store
// becomes per realm at its declaration). The module still exports every old
// name. Since #50's R2 the composition root builds the instance
// (`ClaimAttributes.defaultDeps()`) and installs it; the module's old export
// names are FACADES that forward to it, for the JavaScript callers, and a
// process without the root builds a default when this module finishes loading.
// Its `wire()` FILLS `stats.setAttributeResolver()`; the load line reads no
// instance state and stays at load, so it is now written just before the fill
// rather than just after it. Nothing calls this module's exports during the
// fill.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import DomainMap = require('./domain_map');
// TRUST REALMS: the stores below are partitioned by realm. It requires
// config.js and error_codes.js and nothing else here, so it cannot join a
// cycle and it registers no route, so its position is not a position at all.
import realms = require('./realms');
// The counters and the five claim sets. This is the module whose slot is filled
// at the bottom of this file, and the dependency runs in this direction only.
import stats = require('./admin_stats');
// The catalogue, the persona and the directory read. See the header: it is not
// copied, and the spellings live over there.
import vcClaims = require('../oid4vc/vc_claims');
// The event log. Every change here writes a row of its own, because the HTTP
// row app.js records for the same POST says that a claims page was posted to
// and not WHICH set gained WHICH attribute — see recordChange() below.
import audit = require('./audit');
// The registry of failure codes, a LEAF. A refused change carries its code on
// the audit row and, NON-ENUMERABLY, on the result a caller serialises.
import errorCodes = require('./error_codes');
// How an application's selection combines with the realm's (#395). A
// library that requires only helpers.js.
import scopeClaims = require('./scope_claims');
import InstanceSlot = require('./instance_slot');

const { log } = helpers;

// One row of the catalogue, as `vc_claims.ts` declares it.
type CatalogueRow = (typeof vcClaims.VC_ATTRIBUTES)[number];

// What one requested claim name resolves to — see rowsForClaim().
interface ResolvedClaim {
  requested: string;
  base: string;
  tag: string;
  rows: CatalogueRow[];
  grouped: boolean;
  // #128: the claim path answered, where it is a row's SECOND claim
  // (`address.country_code`) rather than its own.
  path?: string[];
}

// The two kinds of context the resolver halves are handed.
interface IssuanceContext {
  username?: unknown;
  subject?: unknown;
  [member: string]: unknown;
}

// What a claim attribute set change answers.
interface SelectionResult {
  ok: boolean;
  errors?: string[];
  set?: string;
  attributes?: string[];
  added?: string[];
  removed?: string[];
}

// What this module needs from the rest of the service. Named for what is
// asked of each, so a test can supply exactly that and nothing more.
interface ClaimAttributesDeps {
  log: typeof helpers.log;
  stats: {
    CLAIM_SETS: Record<string, { label?: string; kind?: string }>;
    DEFAULT_SAML11_NAMESPACE: string;
    setAttributeResolver(hooks: unknown): void;
    // The application an issuance's claims are for (#495). Optional, so a
    // test supplying the rest need not supply it: none means the realm's.
    claimApplicationOf?(setId: unknown, context: unknown): any;
    // The names a set never carries for anybody but this service. Optional,
    // so a test supplying the rest need not supply it.
    reservedNames?(set: unknown): string[];
    // CAEP token-claims-change to the holders of what the set shapes (#238).
    // Optional, so a test supplying the rest need not supply it.
    announceClaimsReshaped?(change: Record<string, unknown>): void;
  };
  vcClaims: {
    subjectClaimsFor(name: unknown, tokenClaims?: any,
                     rows?: CatalogueRow[]): any;
    // Optional, so a test supplying the rest need not supply it (#94).
    entryAttributes?(name: unknown): Record<string, unknown[]> | null;
  };
  audit: { audit(row: Record<string, unknown>): unknown };
  errorCodes: { mark<T>(target: T, code: string): T };
  selections: Record<string, string[]>;
  // THE AMBIENT REALM'S CUSTOM ATTRIBUTES (#700), as
  // `attribute_policy.ts`'s `definitions()` lists them. Optional, so a test
  // supplying the rest need not supply it: none means the catalogue alone.
  customDefinitions?(): CustomDefinition[];
}

// A custom attribute's definition, the members this module reads (#700).
interface CustomDefinition {
  name: string;
  label?: string;
  syntax?: string;
  multi?: boolean;
  description?: string;
}

// A catalogue row made of a custom attribute (#700): the catalogue's shape,
// marked, with the syntax it was made from.
type CustomRow = CatalogueRow & { custom: true; syntax: string };

// ---------------------------------------------------------------------------
// The catalogue, indexed.
//
// Built from the exported array rather than being a second table of names, for
// the reason in the header. Lower-cased keys because LDAP attribute
// descriptions are case-insensitive and the store lower-cases every name on the
// way in, so every lookup that could start from a stored entry has to start
// from the lower-cased form.
// ---------------------------------------------------------------------------
/**
 * The directory attribute catalogue a claim set may select from: `vc_claims`'
 * attribute table.
 */
const CATALOGUE: CatalogueRow[] = vcClaims.VC_ATTRIBUTES;

const BY_LDAP = new Map<string, CatalogueRow>();
CATALOGUE.forEach(function (row) {
  BY_LDAP.set(row.ldap.toLowerCase(), row);
});

// ---------------------------------------------------------------------------
// THE SAME CATALOGUE INDEXED THE OTHER WAY ROUND — by the OIDC CLAIM NAME.
//
// Everything above this line answers "somebody ticked an LDAP attribute type;
// what claim does it become". OIDC Core 5.5 asks the opposite question: a
// client sends `{"userinfo": {"birthdate": null}}` and names a CLAIM, and this
// service has to find the attribute on that person's entry that would produce
// it. Without this index the UserInfo endpoint would have to walk the catalogue
// per requested name, which is the second walk of one list that this whole file
// exists to prevent.
//
// TWO KINDS OF KEY, and the second is the one that is easy to leave out:
//
//   * the FLAT claim name, which is `row.claim.join('.')` — the same string
//     `report[].claim` carries and the same one a SAML attribute is named with.
//     So `address.locality` is a key, and a client may ask for exactly that.
//   * the TOP-LEVEL name of a nested claim — `address` — which maps to EVERY
//     row beneath it. That is the spelling OIDC Core 5.5.1 actually uses:
//     `{"address": null}` asks for the whole Address Claim (Core 5.1.1), one
//     JSON object with up to six members, and answering it with nothing because
//     no single catalogue row is called `address` would be the most confusing
//     possible reading of a request this service can satisfy in full.
//
// Lower-cased for lookup, because a claim name arrives from a client and
// `Birthdate` is a misspelling worth answering rather than a different claim.
// The catalogue's own spelling is what goes back on the wire.
// ---------------------------------------------------------------------------
const BY_CLAIM = new Map<string, CatalogueRow[]>();
// A row's SECOND claim (#128): flat name -> its path, the row being in
// BY_CLAIM under that name too.
const ALSO_PATH = new Map<string, string[]>();
CATALOGUE.forEach(function (row) {
  if (row.also) {
    const also = row.also.claim.join('.').toLowerCase();
    BY_CLAIM.set(also, [row]);
    ALSO_PATH.set(also, row.also.claim);
  }
  const flat = row.claim.join('.');
  if (!BY_CLAIM.has(flat.toLowerCase())) {
    BY_CLAIM.set(flat.toLowerCase(), [row]);
  }
  if (row.claim.length > 1) {
    const top = row.claim[0].toLowerCase();
    if (!BY_CLAIM.has(top)) {
      BY_CLAIM.set(top, []);
    }
    BY_CLAIM.get(top).push(row);
  }
});

// ---------------------------------------------------------------------------
// A REALM'S CUSTOM ATTRIBUTES ARE CATALOGUE ROWS TOO (#700, a follow-up of
// #396).
//
// The catalogue above is the PROCESS's: `vc_claims.ts`'s table, fixed when
// this module loads. A realm's custom attributes (`ou=attributeDefinitions`,
// `common/CLAUDE.md` 3co) are the REALM's, defined and removed while the
// service runs, so they cannot be in it. `customRows()` makes a row of each
// for the ambient realm, and every reader below that used to walk
// `CATALOGUE` walks `rows()` — the catalogue, then the realm's rows — so a
// custom attribute is selected, previewed, issued, announced and requested by
// the paths a catalogue attribute is, and no issuance site changed.
//
// WHAT A CUSTOM ROW IS:
//   * its CLAIM is its own name, flat (`costCentreCode`), in every set; a
//     SAML attribute and a PAC claim are named by it too. An administrator
//     who wants another name has the attribute claims (#94) for that.
//   * its value is the DIRECTORY's and nothing else: `from` is null, so
//     `vc_claims.ts`'s `valueFor()` never invents one in either mode, and a
//     person without a value carries no claim.
//   * the syntax decides the JSON type: `integer` a number (as text past
//     what a JSON number carries exactly), `boolean` true or false, `date`
//     YYYY-MM-DD (stored YYYYMMDD); the rest as stored. A multi-valued
//     attribute is an array of every value. A SAML attribute and a PAC claim
//     carry text whatever the syntax.
//   * a name that is ALSO a catalogue claim name (a custom `birthdate`) is
//     left out — the catalogue's claim would otherwise be overwritten by
//     whichever row came second — and logged once per realm and register.
//
// A selection naming a custom attribute that is later removed selects
// nothing (`selectedRows()` keeps only rows that exist), and the name stays
// in the stored list, so defining it again brings the selection back.
// ---------------------------------------------------------------------------
const CUSTOM_CACHE = new Map<string, { signature: string;
                                      rows: CustomRow[] }>();

// The sets are admin_stats.js's, read from there rather than written out again:
// a set added over there has to appear here, and a copy of the list is how it
// would fail to. It was four until 2026-08-26 and grew with each set, and
// NOTHING IN THIS FILE WAS EDITED TO MAKE THAT TRUE — which is the whole
// reason the list is derived. The seventh, `gnap_access_token` (#1250),
// seeds an empty selection that no page draws and that `claimsFor()` does
// not issue.
/**
 * The ids of the claim sets a selection is kept for.
 */
const SET_IDS: string[] = stats.CLAIM_SET_IDS;

// ---------------------------------------------------------------------------
// AN APPLICATION'S OWN SELECTION (#495). Each of the five sets may also be
// selected on an APPLICATION, on its configuration tab's OAuth / OpenID
// Connect and SAML sub-tabs, as one JSON array of attribute names on its
// entry. WHEN IT HOLDS ONE, IT REPLACES THE REALM'S SELECTION for that set —
// rcbj's "the application scope takes precedence": an application may drop
// an attribute the realm ticks as well as add one, which an additive rule
// could not express. ABSENT is not EMPTY: no value is the realm's selection,
// and `[]` is "this application's tokens carry no directory attribute".
//
// The typed and attribute ROWS (`admin_stats.APP_CLAIM_ATTRIBUTES`) are a
// different rule — added to the realm's and winning by name — because a row
// is named and a selection is a set; the page says both.
//
// WHICH APPLICATION is the one the rows answer for
// (`admin_stats.claimApplicationOf()`), so the two halves of one claim set
// never disagree about whose configuration is in force.
// ---------------------------------------------------------------------------
const APP_SELECTION_ATTRIBUTES: Record<string, string> = {
  access_token: 'oauthClaimAttributesAccessToken',
  id_token: 'oauthClaimAttributesIdToken',
  userinfo: 'oauthClaimAttributesUserinfo',
  saml2: 'saml2ClaimAttributes',
  saml11: 'saml11ClaimAttributes'
};

// A resource server's own scopes mapped to catalogue attributes — see
// permissionClaimsProblem() below.
const PERMISSION_CLAIMS_ATTRIBUTE = 'oauthPermissionClaims';

// setId -> list of lower-cased attribute names (see below for why a list).
// Empty on a fresh start, in every one of them; see the header for why that is
// the only defensible default. This comment used to say it was held in memory
// only, because the signing key died with the process; since 2026-09-07 it is
// persisted (`persist:` below) like the rest of an operator's configuration.
// PER TRUST REALM. `realms.obj()` is
// an object that holds a separate one for each realm and hands out the ambient
// realm's — so every reader below is unchanged and every one of them is now
// realm-correct. In the default realm, and in a service with no realms defined,
// there is exactly one partition and this behaves as the plain object it
// replaced. See common/realms.js. SEEDED BY THE FACTORY, ONCE PER REALM, AND
// THAT IS NOT A STYLE CHOICE. `realms.obj()` builds a partition the first time
// a realm asks for one, so seeding the five set ids AFTER the call seeds
// exactly one partition — the realm that happened to be ambient at require
// time, which is none, which is the default realm's. Every other realm then got
// an EMPTY object, and `isKnownSet()` answered false for every set id in it:
// the three `attributes` actions on all three claim-set doors refused every set
// in every trust realm, with a sentence that listed the set it was refusing,
// because the list is read from the process-wide table and the lookup is not.
// **LISTS AND NOT SETS, AND ONLY SO THAT THIS CAN BE PERSISTED (2026-09-07).**
// These are the configured claim sets — an operator's choice, which every
// request worker has to see or each one issues a different token. A store
// replicates by declaring `persist:`, and what is written is `JSON.stringify`
// of the value: a Set serialises to `{}`, so declaring one would have persisted
// the shape and lost every member without anything failing.
//
// setSelection() still works in Sets, which is what membership and difference
// want; only the STORED form is a list.
const selections = realms.obj(function () {
  const fresh: Record<string, string[]> = {};
  SET_IDS.forEach(function (id) {
    fresh[id] = [];
  });
  return fresh;
}, { persist: 'claim_attributes.selections' });

/**
 * The per-set selection of directory attributes a token, response or assertion
 * carries, read off the person's entry.
 *
 * The other half of the claim-set pages beside `admin_stats.js`'s typed claims;
 * it fills `admin_stats.setAttributeResolver()`.
 */
class ClaimAttributes {
  /**
   * The directory attribute catalogue.
   */
  static readonly CATALOGUE = CATALOGUE;
  /**
   * The claim set ids.
   */
  static readonly SET_IDS = SET_IDS;
  /**
   * The application attribute holding its own selection, per set (#495).
   */
  static readonly APP_SELECTION_ATTRIBUTES = APP_SELECTION_ATTRIBUTES;
  /**
   * The resource-server attribute mapping its permissions to catalogue
   * attributes.
   */
  static readonly PERMISSION_CLAIMS_ATTRIBUTE = PERMISSION_CLAIMS_ATTRIBUTE;

  /**
   * Builds the selection service.
   *
   * @param deps - the logger, `admin_stats`, `vc_claims`, audit, error codes
   *   and the per-set selection store
   */
  constructor(private readonly deps: ClaimAttributesDeps) {
    deps.log.debug("Entering ClaimAttributes.constructor().");
    deps.log.debug("Leaving ClaimAttributes.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the modules the load-time instance is built from
   */
  static defaultDeps(): ClaimAttributesDeps {
    log.debug("Entering ClaimAttributes.defaultDeps().");
    log.debug("Leaving ClaimAttributes.defaultDeps().");
    return {
      log: log,
      stats: stats,
      vcClaims: vcClaims,
      audit: audit,
      errorCodes: errorCodes,
      selections: selections,
      // LAZILY (#700): `attribute_policy.ts` is the directory's register,
      // and this module is loaded at 5, long before the directory fills the
      // policy's slot; asked at the read, it answers for the ambient realm.
      customDefinitions: function customDefinitions(): CustomDefinition[] {
        log.debug("Entering customDefinitions().");
        log.debug("Leaving customDefinitions().");
        return require('./attribute_policy').definitions();
      }
    };
  }

  // What loading this module did with its instance before R2, run once
  // for whichever instance is installed (#50, R2).
  /**
   * Installs an instance's resolver into `admin_stats`, as loading this module
   * did before #50's R2.
   *
   * @param instance - the installed instance
   */
  static wire(instance: ClaimAttributes): void {
    log.debug("Entering ClaimAttributes.wire().");
    instance.installResolver();
    log.debug("Leaving ClaimAttributes.wire().");
  }

  // Known by the set ids admin_stats.js declares, not by the partition's
  // keys: a partition persisted before a set existed (the sixth, #493) lacks
  // its key, and every reader below takes a missing list as nothing ticked.
  private isKnownSet(setId: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.isKnownSet().");
    log.debug("Leaving ClaimAttributes.isKnownSet().");
    return SET_IDS.indexOf(String(setId || '')) >= 0;
  }

  // -------------------------------------------------------------------------
  // THE REALM'S CUSTOM ROWS (#700) — see CUSTOM_CACHE above.
  // -------------------------------------------------------------------------

  // A custom attribute's stored value as its claim. Returned typed for the
  // JSON sets; `CatalogueRow.toClaim` is declared to return text, which is
  // what the SAML and PAC sets make of any value anyway.
  private static customClaimValue(syntax: string, value: unknown): any {
    const text = String(value == null ? '' : value);
    if (syntax === 'integer') {
      const number = Number(text);
      return Number.isSafeInteger(number) ? number : text;
    }
    if (syntax === 'boolean') {
      return text.toUpperCase() === 'TRUE';
    }
    if (syntax === 'date') {
      const m = /^(\d{4})(\d{2})(\d{2})$/.exec(text);
      return m ? m[1] + '-' + m[2] + '-' + m[3] : text;
    }
    return text;
  }

  /**
   * Returns the ambient realm's custom attributes as catalogue rows, each
   * claimed under its own name and valued from the directory only.
   *
   * @returns the rows, by name; none where the realm defines none
   */
  // A HOT PATH: every issuance and every selection read asks it. No
  // Entering/Leaving pair, which would drown the log in lines per token.
  customRows(): CustomRow[] {
    const { log } = this.deps;
    let defs: CustomDefinition[] = [];
    if (typeof this.deps.customDefinitions === 'function') {
      try {
        defs = [].concat(this.deps.customDefinitions() || []);
      } catch (e) {
        // A register that cannot be read offers nothing extra: the
        // catalogue is still every set's.
        log.debug("Caught in ClaimAttributes.customRows(): " +
                  ((e && e.message) || e));
        defs = [];
      }
    }
    const realm = realms.currentId();
    const plain = defs.map(function (one) {
      return { name: String(one.name || ''), label: String(one.label || ''),
               syntax: String(one.syntax || 'string'), multi: !!one.multi };
    }).filter(function (one) {
      return one.name !== '';
    });
    const signature = JSON.stringify(plain);
    const held = CUSTOM_CACHE.get(realm);
    if (held && held.signature === signature) {
      return held.rows;
    }
    const rows: CustomRow[] = [];
    plain.forEach(function (one) {
      const lower = one.name.toLowerCase();
      if (BY_LDAP.has(lower) || BY_CLAIM.has(lower)) {
        log.warn(errorCodes.tag('STS-REG-0366') + 'claims: the custom ' +
                 'attribute ' + one.name + ' in realm ' + realm + ' is ' +
                 'named as a catalogue claim is, so it is not offered to ' +
                 'the claim sets; an attribute claim (#94) can carry it ' +
                 'under another name.');
        return;
      }
      const syntax = one.syntax;
      rows.push({
        ldap: one.name, claim: [one.name],
        label: one.label || one.name,
        schema: 'Custom attribute of this realm (' + syntax + ')',
        from: null, ldpTerm: null, byDefault: false, multi: one.multi,
        toClaim: function (value: unknown): string {
          return ClaimAttributes.customClaimValue(syntax, value);
        },
        custom: true, syntax: syntax
      });
    });
    CUSTOM_CACHE.set(realm, { signature: signature, rows: rows });
    return rows;
  }

  /**
   * Returns every row a claim set may select from in the ambient realm: the
   * catalogue, then the realm's custom attributes (#700).
   *
   * @returns the rows, in that order
   */
  rowsInRealm(): CatalogueRow[] {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.rowsInRealm().");
    const custom = this.customRows();
    log.debug("Leaving ClaimAttributes.rowsInRealm(). " + custom.length +
              " custom.");
    return custom.length ? CATALOGUE.concat(custom) : CATALOGUE;
  }

  // The rows a set may release: a CUSTOM attribute named as a claim this
  // service sets itself (`typ`, `cnf`, `act`) is left out of a set that
  // reserves the name, as a typed claim of that name is refused. Every token
  // of a realm is signed with its keys, and the code that reads one goes by
  // those names. A SAML set and the PAC reserve none.
  private releasable(setId: unknown, rows: CatalogueRow[]): CatalogueRow[] {
    const { log, stats } = this.deps;
    log.debug("Entering ClaimAttributes.releasable().");
    const set = stats.CLAIM_SETS[String(setId || '')];
    const reserved = set && typeof stats.reservedNames === 'function'
      ? stats.reservedNames(set) : [];
    const out = rows.filter(function (row) {
      return !(row as CustomRow).custom ||
        reserved.indexOf(row.claim[0].toLowerCase()) < 0;
    });
    log.debug("Leaving ClaimAttributes.releasable(). " + out.length + ".");
    return out;
  }

  // One row by its LDAP name, lower-cased: the catalogue's, else the
  // realm's.
  private rowByLdap(key: string): CatalogueRow | undefined {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.rowByLdap().");
    const lower = String(key || '').toLowerCase();
    const found = BY_LDAP.get(lower) || this.customRows().filter(
      function (row) {
        return row.ldap.toLowerCase() === lower;
      })[0];
    log.debug("Leaving ClaimAttributes.rowByLdap(). " + !!found);
    return found;
  }

  // -------------------------------------------------------------------------
  // Reading the selection.
  // -------------------------------------------------------------------------

  // The selected rows, in CATALOGUE order rather than in the order they were
  // ticked. The order reaches the token — it is the order of the members of a
  // JWT payload and of the <Attribute> elements in an assertion — and a claim
  // list that reordered itself because somebody unticked and reticked a box
  // would look like a different token to anything diffing them.
  /**
   * Returns a set's selected catalogue rows, in catalogue order.
   *
   * @param setId - the claim set id
   * @returns the rows, or none for an unknown set
   */
  selectedRows(setId: unknown): CatalogueRow[] {
    const { log, selections } = this.deps;
    log.debug("Entering ClaimAttributes.selectedRows().");
    const chosen = selections[String(setId || '')];
    if (!chosen) {
      log.debug("Leaving ClaimAttributes.selectedRows().");
      return [];
    }
    log.debug("Leaving ClaimAttributes.selectedRows().");
    return this.rowsInRealm().filter(function (row) {
      return chosen.indexOf(row.ldap.toLowerCase()) >= 0;
    });
  }

  // Canonically spelled, because this list is published: all three claim-set
  // pages answer it in their JSON and GET /admin-api/claims, GET
  // /admin-api/userinfo-claims and GET /admin-api/saml-attributes serve the
  // same object. A reply naming
  // `schacdateofbirth` beside a catalogue naming `schacDateOfBirth` reads as
  // two different attributes.
  /**
   * Returns a set's selected attribute names, canonically spelled.
   *
   * @param setId - the claim set id
   * @returns the LDAP attribute names
   */
  selectedNames(setId: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.selectedNames().");
    log.debug("Leaving ClaimAttributes.selectedNames().");
    return this.selectedRows(setId).map(function (row) {
      return row.ldap;
    });
  }

  /**
   * Says whether an attribute is selected in a set.
   *
   * @param setId - the claim set id
   * @param ldapName - the LDAP attribute name, in any case
   * @returns true when selected
   */
  isSelected(setId: unknown, ldapName: unknown): boolean {
    const { log, selections } = this.deps;
    log.debug("Entering ClaimAttributes.isSelected().");
    const chosen = selections[String(setId || '')];
    log.debug("Leaving ClaimAttributes.isSelected().");
    return !!chosen &&
      chosen.indexOf(String(ldapName || '').toLowerCase()) >= 0;
  }

  // -------------------------------------------------------------------------
  // An application's own selection (#495) — see APP_SELECTION_ATTRIBUTES.
  // -------------------------------------------------------------------------

  /**
   * Checks a list of attribute names against the catalogue, as an
   * application's selection is checked at the write.
   *
   * @param names - the names offered
   * @returns `{ ok, names, errors }`, `names` canonically spelled in
   *   catalogue order
   */
  checkNames(names: unknown[]): { ok: boolean; names: string[];
                                   errors: string[] } {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.checkNames().");
    const errors: string[] = [];
    const wanted = new Set<string>();
    (Array.isArray(names) ? names : []).forEach((name) => {
      const key = String(name == null ? '' : name).trim().toLowerCase();
      if (!key) {
        return;
      }
      if (!this.rowByLdap(key)) {
        errors.push('There is no attribute called "' +
                    String(name).slice(0, 80) + '" in the catalogue or ' +
                    'among this realm\'s custom attributes.');
        return;
      }
      wanted.add(key);
    });
    const out = this.rowsInRealm().filter(function (row) {
      return wanted.has(row.ldap.toLowerCase());
    }).map(function (row) {
      return row.ldap;
    });
    log.debug("Leaving ClaimAttributes.checkNames(). " + errors.length +
              " error(s).");
    return { ok: errors.length === 0, names: out, errors: errors };
  }

  /**
   * Returns an application's own selection for a set, or null when it holds
   * none and the realm's is in force. A value that will not parse, or names
   * an attribute the catalogue does not hold, is ignored with a warning —
   * the realm's selection is issued — rather than costing the issuance.
   *
   * @param setId - the claim set id
   * @param application - the application's view, or null
   * @returns the canonically spelled names, or null
   */
  applicationSelection(setId: unknown, application: any): string[] | null {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.applicationSelection(). setId=" +
              setId);
    const attribute = APP_SELECTION_ATTRIBUTES[String(setId || '')];
    const raw = attribute && application && application.fields
      ? [].concat(application.fields[attribute] || [])[0] : '';
    if (raw === undefined || raw === null || String(raw).trim() === '') {
      log.debug("Leaving ClaimAttributes.applicationSelection(). None.");
      return null;
    }
    let names = null;
    try {
      names = JSON.parse(String(raw));
    } catch (e) {
      log.debug("Caught in ClaimAttributes.applicationSelection(): " +
                ((e && e.message) || e));
      names = null;
    }
    const checked = Array.isArray(names) ? this.checkNames(names) : null;
    if (!checked || !checked.ok) {
      log.warn(errorCodes.tag('STS-REG-0214') + 'admin: the application "' +
               application.identifier + '" carries ' + attribute + ' that ' +
               'is not a JSON array of catalogue attribute names; its own ' +
               setId + ' selection is ignored and the realm\'s is issued.');
      log.debug("Leaving ClaimAttributes.applicationSelection(). Refused.");
      return null;
    }
    log.debug("Leaving ClaimAttributes.applicationSelection(). " +
              checked.names.length + ".");
    return checked.names;
  }

  /**
   * Returns the catalogue rows in force for a set: the realm's selection and
   * an application's own, combined as the application's mode for the set
   * says (#395) — unset, its own replaces the realm's (#495). An application
   * holding no selection gets the realm's whatever its mode.
   *
   * @param setId - the claim set id
   * @param application - the application's view, or null for the realm's
   * @returns the rows, in catalogue order
   */
  effectiveRows(setId: unknown, application?: any): CatalogueRow[] {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.effectiveRows().");
    const own = application ? this.applicationSelection(setId, application)
                            : null;
    if (!own) {
      log.debug("Leaving ClaimAttributes.effectiveRows(). The realm's.");
      return this.releasable(setId, this.selectedRows(setId));
    }
    const mode = scopeClaims.realmModeOf(setId, application) ||
      'application';
    const keys = scopeClaims.combineNames(
      this.selectedRows(setId).map(function (row) {
        return row.ldap.toLowerCase();
      }),
      own.map(function (name) { return name.toLowerCase(); }), mode);
    log.debug("Leaving ClaimAttributes.effectiveRows(). " + mode + ".");
    return this.releasable(setId, this.rowsInRealm().filter(function (row) {
      return keys.indexOf(row.ldap.toLowerCase()) >= 0;
    }));
  }

  // -------------------------------------------------------------------------
  // CLAIMS MAPPED TO A RESOURCE SERVER'S OWN SCOPES (2026-10-09, after #395).
  // A resource server maps each permission it exposes (`oauthPermission`) to
  // catalogue attributes, one JSON object on its entry:
  // `{"<permission name>": ["<ldap name>", ...]}`. An access token addressed
  // to it on which that permission was GRANTED carries those attributes'
  // claims (`oauth2.ts`'s resourceServerClaims()). The names are the
  // catalogue's, as an application's selection's are (#495), so one
  // vocabulary and one resolver serve both.
  // -------------------------------------------------------------------------

  /**
   * Checks a permission-claims value at the write: a JSON object whose keys
   * are permissions the application exposes and whose values are lists of
   * catalogue attribute names.
   *
   * @param value - the JSON text ('' clears it and is always acceptable)
   * @param exposed - the names of the permissions the application exposes
   * @returns '' when acceptable, the refusal sentence otherwise
   */
  permissionClaimsProblem(value: unknown, exposed: string[]): string {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.permissionClaimsProblem().");
    const text = String(value == null ? '' : value).trim();
    if (!text) {
      log.debug("Leaving ClaimAttributes.permissionClaimsProblem(). Empty.");
      return '';
    }
    let parsed: any = null;
    try {
      parsed = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in ClaimAttributes.permissionClaimsProblem(): " +
                ((e && e.message) || e));
      parsed = null;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      log.debug("Leaving ClaimAttributes.permissionClaimsProblem(). Not " +
                "an object.");
      return PERMISSION_CLAIMS_ATTRIBUTE + ' holds a JSON object from a ' +
        'permission name to a list of attribute names.';
    }
    const self = this;
    const problems: string[] = [];
    Object.keys(parsed).forEach(function (name) {
      if (exposed.indexOf(name) < 0) {
        problems.push('"' + name.slice(0, 80) + '" is not a permission ' +
          'this application exposes (oauthPermission). Define it on the ' +
          'Permissions tab first.');
        return;
      }
      if (!Array.isArray(parsed[name])) {
        problems.push('The claims of "' + name.slice(0, 80) + '" are not ' +
                      'a list of attribute names.');
        return;
      }
      const checked = self.checkNames(parsed[name]);
      if (!checked.ok) {
        problems.push.apply(problems, checked.errors);
      }
    });
    log.debug("Leaving ClaimAttributes.permissionClaimsProblem(). " +
              problems.length + " problem(s).");
    return problems.join(' ');
  }

  /**
   * Returns a resource server's permission-to-attributes map, keeping only
   * the permissions it still exposes and the names the catalogue holds. A
   * value that does not parse is ignored with a warning, never costing an
   * issuance.
   *
   * @param application - the application's view, or null
   * @param exposed - the names of the permissions it exposes
   * @returns the map, canonically spelled; `{}` when it holds none
   */
  permissionClaimsOf(application: any,
                     exposed: string[]): Record<string, string[]> {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.permissionClaimsOf().");
    // The OAuthClient's (#1579).
    const raw = application && application.fields
      ? DomainMap.fieldOf('OAuthClient', 'permissionClaims',
        application.fields)
      : '';
    const out: Record<string, string[]> = {};
    if (raw === undefined || raw === null || String(raw).trim() === '') {
      log.debug("Leaving ClaimAttributes.permissionClaimsOf(). None.");
      return out;
    }
    let parsed: any = null;
    try {
      parsed = JSON.parse(String(raw));
    } catch (e) {
      log.debug("Caught in ClaimAttributes.permissionClaimsOf(): " +
                ((e && e.message) || e));
      parsed = null;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      log.warn(errorCodes.tag('STS-REG-0343') + 'admin: the application "' +
               application.identifier + '" carries ' +
               PERMISSION_CLAIMS_ATTRIBUTE + ' that is not a JSON object; ' +
               'its permissions map no claim.');
      log.debug("Leaving ClaimAttributes.permissionClaimsOf(). Refused.");
      return out;
    }
    const self = this;
    Object.keys(parsed).forEach(function (name) {
      if (exposed.indexOf(name) < 0 || !Array.isArray(parsed[name])) {
        return;
      }
      out[name] = self.checkNames(parsed[name]).names;
    });
    log.debug("Leaving ClaimAttributes.permissionClaimsOf(). " +
              Object.keys(out).length + " permission(s).");
    return out;
  }

  /**
   * Resolves catalogue attributes for one person, under the catalogue's
   * claim names.
   *
   * @param names - the catalogue attribute names
   * @param username - the person
   * @returns the claims, the per-claim report and whether an entry was found
   */
  claimsForAttributes(names: string[], username: unknown): any {
    const { log, vcClaims } = this.deps;
    log.debug("Entering ClaimAttributes.claimsForAttributes(). " +
              names.length + " name(s).");
    const keys = names.map(function (name) {
      return String(name).toLowerCase();
    });
    const rows = this.rowsInRealm().filter(function (row) {
      return keys.indexOf(row.ldap.toLowerCase()) >= 0;
    });
    if (!rows.length) {
      log.debug("Leaving ClaimAttributes.claimsForAttributes(). None.");
      return { claims: {}, report: [], entryFound: false };
    }
    const built = vcClaims.subjectClaimsFor(username, {}, rows);
    log.debug("Leaving ClaimAttributes.claimsForAttributes(). " +
              built.report.length + " claim(s).");
    return built;
  }

  // Every name in the catalogue, for the "select all" button and for the
  // API's equivalent operation.
  /**
   * Returns every attribute name in the catalogue.
   *
   * @returns the LDAP attribute names
   */
  allNames(): string[] {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.allNames().");
    log.debug("Leaving ClaimAttributes.allNames().");
    return this.rowsInRealm().map(function (row) {
      return row.ldap;
    });
  }

  // -------------------------------------------------------------------------
  // THE AUDIT ROW, and why there is one when app.js already records the POST.
  //
  // app.js's call log writes an `admin.change` (or `api.change`) row for every
  // console form post and every management API write, carrying the path, the
  // action name and the signed-in user. What it cannot carry is the SUBSTANCE:
  // nothing out of a request body is recorded there beyond the action name, on
  // purpose, because those bodies carry pasted JWTs on this service.
  //
  // So the fact that a claims page was posted to and the fact that the ID
  // Token set gained `mail` and lost `title` are two different facts at two
  // layers, and this is the second one. audit.js's header states the rule they
  // are both instances of — one act produces several events, and collapsing
  // them would mean choosing which question the page can answer.
  //
  // NO VALUE IS EVER RECORDED. An attribute's NAME is a schema fact and is
  // safe; a value is somebody's postal address. The whole log carries no
  // credential and no personal data, and the way that sentence stays true is
  // that every call site keeps it, not that one central place strips it.
  //
  // `actor` is deliberately left empty: this is reached from claimsAction(),
  // which takes a body and no request, and threading a request through it just
  // to name a person would be the tail wagging the dog. The HTTP row for the
  // same POST is one row away and carries the signed-in username.
  // -------------------------------------------------------------------------
  private recordChange(setId: string, how: string, added: string[],
                       removed: string[], count: number, ok: boolean,
                       errors: string[], code?: string): void {
    const { log, audit } = this.deps;
    log.debug("Entering ClaimAttributes.recordChange(). setId=" + setId +
              ", how=" + how);
    // audit.audit() cannot throw — it is wrapped over there — so there is no
    // guard here and there must not be one: a guard would suggest to the next
    // reader that this call is allowed to fail an admin action, and it is not.
    audit.audit({
      action: 'claims.change',
      outcome: ok ? 'success' : 'refused',
      // The condition a refusal was for; '' on a change that was made.
      errorCode: ok ? '' : (code || ''),
      actor: '',
      target: setId,
      channel: 'http',
      summary: ok
        ? 'The ' + this.labelOf(setId) + ' set now carries ' + count +
            ' directory ' + 'attribute(s)' +
          (added.length ? '; added ' + added.join(', ') : '') +
          (removed.length ? '; removed ' + removed.join(', ') : '') + '.'
        : 'A change to the ' + this.labelOf(setId) + ' set was refused: ' +
          (errors || []).join(' '),
      detail: {
        set: setId,
        how: how,
        // Comma-joined rather than nested, because detailOf() keeps scalars
        // and trims strings; an array would be stringified by something
        // else's rules.
        added: added.join(', '),
        removed: removed.join(', '),
        attributeCount: count
      }
    });
    log.debug("Leaving ClaimAttributes.recordChange().");
  }

  // The Kerberos PAC set (#498), told apart by its kind as admin_stats.js
  // declares it rather than by its id.
  private isKerberosSet(setId: string): boolean {
    const { log, stats } = this.deps;
    log.debug("Entering ClaimAttributes.isKerberosSet().");
    const set = stats.CLAIM_SETS[setId];
    log.debug("Leaving ClaimAttributes.isKerberosSet().");
    return !!set && set.kind === 'kerberos';
  }

  private labelOf(setId: string): string {
    const { log, stats } = this.deps;
    log.debug("Entering ClaimAttributes.labelOf().");
    const set = stats.CLAIM_SETS[setId];
    log.debug("Leaving ClaimAttributes.labelOf().");
    return set ? set.label : String(setId);
  }

  // -------------------------------------------------------------------------
  // Changing the selection. ONE FUNNEL, which is what makes the audit row and
  // the log line properties of the change rather than of the caller.
  //
  // Errors are returned rather than thrown, because every caller is a form
  // handler or an API handler that has to redisplay them — the same contract
  // admin_stats.setClaimSet() and vc_claims.setSelection() have.
  //
  // An unknown attribute is an ERROR and not a silent omission, and the whole
  // call is refused rather than partially applied. The page offers a fixed
  // list, so an unknown name means either a hand-written request — which
  // deserves an answer — or a rename in the catalogue that left a caller
  // behind. A partial application would leave the set in a state nobody asked
  // for, which is the same rule `replace` follows for the typed claims.
  // -------------------------------------------------------------------------
  /**
   * Replaces a set's selection, the one funnel every change goes through.
   *
   * An unknown set or attribute refuses the whole call. A change is logged,
   * audited without values, and announced to holders of live artifacts of the
   * set.
   *
   * @param setId - the claim set id
   * @param names - the LDAP attribute names to select
   * @param how - what kind of change it was, for the audit row (`select`, `all`
   *   or `clear`)
   * @returns `ok`, the set, the attributes now selected, and those added and
   *   removed; or `ok: false` with `errors`
   */
  setSelection(setId: unknown, names?: unknown[] | null,
               how?: string): SelectionResult {
    const { log, errorCodes, selections } = this.deps;
    log.debug("Entering ClaimAttributes.setSelection(). setId=" + setId +
        ", " + (names || []).length + " " +
        "name(s) offered.");
    const id = String(setId || '');
    if (!this.isKnownSet(id)) {
      log.debug("Leaving ClaimAttributes.setSelection(). No such set.");
      return errorCodes.mark({ ok: false, errors: ['There is no claim set ' +
                                                   'called "' + id + '". ' +
          'The ' +
                                   SET_IDS.length + ' are: ' +
                                                   SET_IDS.join(', ') + '.'] },
                             'STS-REG-0034');
    }
    const errors: string[] = [];
    const wanted = new Set<string>();
    (names || []).forEach((name) => {
      const key = String(name == null ? '' : name).trim().toLowerCase();
      if (!key) {
        return;
      }
      if (!this.rowByLdap(key)) {
        errors.push('There is no attribute called "' + name + '" in the ' +
                    'catalogue or among this realm\'s custom attributes. ' +
                    'GET /admin-api/claims lists every one of them.');
        return;
      }
      wanted.add(key);
    });
    if (errors.length) {
      this.recordChange(id, how || 'select', [], [],
                        (selections[id] || []).length, false, errors,
                        'STS-REG-0035');
      log.debug("Leaving ClaimAttributes.setSelection(). " + errors.length +
          " error(s); nothing changed.");
      return errorCodes.mark({ ok: false, errors: errors }, 'STS-REG-0035');
    }

    // A Set for the difference below; the stored form is the list.
    const before = new Set<string>(selections[id] || []);
    const added: string[] = [];
    const removed: string[] = [];
    // A REMOVED name may be a custom attribute the realm no longer defines
    // (#700): it is spelled as it was stored.
    const spelled = (key: string): string => {
      const row = this.rowByLdap(key);
      return row ? row.ldap : key;
    };
    wanted.forEach(function (key) {
      if (!before.has(key)) {
        added.push(spelled(key));
      }
    });
    before.forEach(function (key) {
      if (!wanted.has(key)) {
        removed.push(spelled(key));
      }
    });
    selections[id] = Array.from(wanted);

    const now = this.selectedNames(id);
    log.info('admin: the ' + this.labelOf(id) + ' set now carries the ' +
             'directory attribute(s) ' +
             (now.join(', ') || '(none)') + '. Added: ' +
             (added.join(', ') || 'nothing') +
             '. Removed: ' + (removed.join(', ') || 'nothing') + '.');
    this.recordChange(id, how || 'select', added, removed, now.length, true,
                      []);
    this.announce(id, added.concat(removed));
    log.debug("Leaving ClaimAttributes.setSelection(). " + now.length +
              " attribute(s) selected.");
    return { ok: true, set: id, attributes: now, added: added,
             removed: removed };
  }

  // THE CLAIMS AN ATTRIBUTE SELECTED OR DROPPED MOVED, for every holder of a
  // live artifact of the set (#238): named as the set names them — the
  // top-level claim in a JWT set (a nested one is sent whole, as `address`),
  // the dotted path in a SAML set (samlAttributesFor()).
  private announce(setId: string, attributes: string[]): void {
    const { log, stats } = this.deps;
    log.debug("Entering ClaimAttributes.announce().");
    if (!attributes.length ||
        typeof stats.announceClaimsReshaped !== 'function') {
      log.debug("Leaving ClaimAttributes.announce(). Nothing to say.");
      return;
    }
    const saml = setId === 'saml2' || setId === 'saml11';
    // A PAC claim is named by the attribute itself (#498): its id is
    // `ad://ext/<attribute>:<hex>`, and claimValuesFor() finds it by that name.
    const pac = this.isKerberosSet(setId);
    const names: string[] = [];
    attributes.forEach((ldapName) => {
      const row = this.rowByLdap(String(ldapName));
      const name = !row ? '' : pac ? row.ldap
        : (saml ? row.claim.join('.') : row.claim[0]);
      if (name && names.indexOf(name) < 0) {
        names.push(name);
      }
    });
    stats.announceClaimsReshaped({ sets: [setId], names: names,
      why: 'The ' + this.labelOf(setId) + ' set changed which directory ' +
           'attributes it carries (' + attributes.join(', ') + ')' });
    log.debug("Leaving ClaimAttributes.announce().");
  }

  /**
   * Selects every attribute in the catalogue for a set.
   *
   * @param setId - the claim set id
   * @returns what `setSelection()` answers
   */
  selectAll(setId: unknown): SelectionResult {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.selectAll(). setId=" + setId);
    const result = this.setSelection(setId, this.allNames(), 'all');
    log.debug("Leaving ClaimAttributes.selectAll(). ok=" + result.ok);
    return result;
  }

  /**
   * Clears a set's selection.
   *
   * @param setId - the claim set id
   * @returns what `setSelection()` answers
   */
  clearSelection(setId: unknown): SelectionResult {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.clearSelection(). setId=" + setId);
    // The empty array is the whole of it: setSelection() with nothing wanted
    // is exactly "remove everything", and a second code path for it would be a
    // second place to forget the audit row.
    const result = this.setSelection(setId, [], 'clear');
    log.debug("Leaving ClaimAttributes.clearSelection(). ok=" + result.ok);
    return result;
  }

  // -------------------------------------------------------------------------
  // THE VALUES.
  //
  // Read through vc_claims.subjectClaimsFor(), which takes the rows to build
  // as its third argument — it exists for a wallet asking for a subset, and a
  // subset is exactly what a claim set's selection is. So the resolution order
  // here is the same one a credential follows and is not a second
  // implementation of it:
  //
  //   1. the directory entry under ou=users, which is where an `ldapmodify`
  //      lands
  //   2. the generated persona, for a person with no entry, an entry without
  //      that attribute, or a directory that is not running
  //
  // (Its first source, the access token, is not reachable from here:
  // `tokenClaims` is passed empty, because the thing being built IS the token.
  // A token whose `email` claim was sourced from its own `email` claim would be
  // a circle.)
  //
  // Nothing is ever left absent because a source was missing: a selected claim
  // that silently did not arrive would be indistinguishable, at the client,
  // from a selection that never took effect.
  // -------------------------------------------------------------------------

  // Who the token is about. The two kinds of caller spell it differently and
  // neither spelling is wrong — oauth2.js's context calls it `username`
  // because that is the claim it carries, and the assertion builders call it
  // `subject` because that is what a SAML Subject is. Reading both here is one
  // line; making them agree would have meant editing five issuance sites,
  // which is exactly what the slot in admin_stats.js exists to avoid.
  private subjectOf(context: IssuanceContext | null | undefined): string {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.subjectOf().");
    const ctx = context || {};
    log.debug("Leaving ClaimAttributes.subjectOf().");
    return String(ctx.username || ctx.subject || '');
  }

  // The application an issuance is for (#495), asked of admin_stats so the
  // typed rows and the selection answer for the same one. A registry that
  // throws costs the application's selection and never the issuance.
  private applicationOf(setId: unknown, context: unknown): any {
    const { log, stats } = this.deps;
    log.debug("Entering ClaimAttributes.applicationOf().");
    if (typeof stats.claimApplicationOf !== 'function') {
      log.debug("Leaving ClaimAttributes.applicationOf(). No lookup.");
      return null;
    }
    try {
      log.debug("Leaving ClaimAttributes.applicationOf().");
      return stats.claimApplicationOf(setId, context) || null;
    } catch (e) {
      log.debug("Caught in ClaimAttributes.applicationOf(): " +
                ((e && e.message) || e));
      // The realm's selection is issued: see the comment above.
      log.debug("Leaving ClaimAttributes.applicationOf(). Failed.");
      return null;
    }
  }

  // The claims the selected attributes produce for one person, nested where
  // the catalogue nests (`address.locality` becomes an `address` object with a
  // `locality` member, which is what OIDC Core 5.1.1 defines and what a client
  // reading `address` expects).
  /**
   * Returns the claims a set's selected attributes produce for one person,
   * nested where the catalogue nests.
   *
   * Values come from the person's directory entry, else the generated persona.
   *
   * @param setId - the claim set id
   * @param username - the person
   * @param application - optional; the application the artifact is for,
   *   whose own selection replaces the realm's (#495)
   * @returns the claims, a per-claim report with each value's source, and
   *   whether an entry was found
   */
  claimsFor(setId: unknown, username: unknown, application?: any): any {
    const { log, vcClaims } = this.deps;
    log.debug("Entering ClaimAttributes.claimsFor(). setId=" + setId +
              ", user=" + username);
    // An application's own selection replaces the realm's (#495).
    const rows = this.effectiveRows(setId, application);
    if (!rows.length) {
      log.debug("Leaving ClaimAttributes.claimsFor(). Nothing is selected " +
                "for that set.");
      return { claims: {}, report: [], entryFound: false };
    }
    const built = vcClaims.subjectClaimsFor(username, {}, rows);
    log.debug("Leaving ClaimAttributes.claimsFor(). " + built.report.length +
              " claim(s).");
    return built;
  }

  // The same, in the shape the two assertion builders want.
  //
  // A SAML Attribute is FLAT — the content model is a name and text values,
  // with no way to spell a nested claim — so a nested one has to be named
  // somehow, and the name used is the DOTTED PATH the JWT sets already use
  // (`address.locality`). The alternative was to emit the leaf name alone,
  // which would put `locality`, `region` and `country` in an assertion with
  // nothing saying they are one address and no way to tell `country` from a
  // nationality. Saying `address.locality` in both families means a person
  // comparing an ID Token with an assertion is looking at one claim under one
  // name.
  //
  // `nameFormat` is left absent for SAML 2.0 (the builder omits the attribute
  // when there is none, and the specification's default is unspecified — which
  // is the honest answer for a name this service invented) and SAML 1.1 gets
  // the same default namespace a typed claim gets, for the reason
  // admin_stats.js states beside it: it is the namespace every WS-Federation
  // relying party already reads.
  /**
   * Returns a set's selected attributes for one person as flat SAML attributes,
   * a nested claim named by its dotted path.
   *
   * @param setId - the claim set id (`saml11` attributes carry the default SAML
   *   1.1 namespace)
   * @param username - the person
   * @param application - optional; the application the assertion is for
   *   (#495)
   * @returns the attributes, each a name and value
   */
  samlAttributesFor(setId: unknown, username: unknown,
                    application?: any): any[] {
    const { log, stats } = this.deps;
    log.debug("Entering ClaimAttributes.samlAttributesFor(). setId=" + setId +
              ", user=" + username);
    const built = this.claimsFor(setId, username, application);
    const custom = new Set<string>(this.customRows().map(function (row) {
      return row.ldap.toLowerCase();
    }));
    const out = built.report.map(function (item) {
      const attribute: { name: string; value?: unknown; values?: string[];
                         namespace?: string } =
        { name: item.claim, value: item.value };
      // A CUSTOM ATTRIBUTE (#700) is text in an assertion whatever its
      // syntax, and a multi-valued one is ONE <Attribute> with an
      // <AttributeValue> per value (the builders' `values`), never one
      // string of them all.
      if (custom.has(String(item.ldap).toLowerCase())) {
        const list = [].concat(item.value).map(String);
        delete attribute.value;
        if (Array.isArray(item.value)) {
          attribute.values = list;
        } else {
          attribute.value = list[0];
        }
      }
      if (setId === 'saml11') {
        attribute.namespace = stats.DEFAULT_SAML11_NAMESPACE;
      }
      return attribute;
    });
    log.debug("Leaving ClaimAttributes.samlAttributesFor(). " + out.length +
              " attribute(s).");
    return out;
  }

  // What one person's selected attributes would put in this set right now,
  // flat and annotated with where each value came from. It is the console's
  // preview and the API's, and it is built by the function the ISSUANCE path
  // calls rather than by a second walk of the catalogue — a preview that
  // agreed with the page and disagreed with the token would be worse than no
  // preview at all.
  /**
   * Previews what a set's selection would put in an artifact for one person,
   * built by the issuance path's own function.
   *
   * @param setId - the claim set id
   * @param username - the person
   * @param application - optional; the application whose selection is
   *   previewed (#495)
   * @returns the person, whether an entry was found, the claims and the
   *   per-claim report
   */
  previewFor(setId: unknown, username: unknown, application?: any) {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.previewFor(). setId=" + setId +
              ", user=" + username);
    const built = this.claimsFor(setId, username, application);
    log.debug("Leaving ClaimAttributes.previewFor(). " + built.report.length +
              " claim(s).");
    return { user: username, entryFound: built.entryFound,
             claims: built.claims, report: built.report };
  }

  // One person's value for every row in the catalogue, selected or not, so the
  // console can show what ticking a box WOULD produce. Built in one pass rather
  // than one call per row: subjectClaimsFor() reads the directory entry once,
  // and one read per catalogue row per page render would be a read per row too
  // many.
  /**
   * Returns one person's value for every catalogue row, selected or not, in one
   * directory read.
   *
   * @param username - the person
   * @returns the report rows keyed by lower-cased LDAP name, and whether an
   *   entry was found
   */
  catalogueValuesFor(username: unknown) {
    const { log, vcClaims } = this.deps;
    log.debug("Entering ClaimAttributes.catalogueValuesFor(). user=" +
              username);
    const built = vcClaims.subjectClaimsFor(username, {},
                                            this.rowsInRealm());
    const byLdap: Record<string, any> = {};
    built.report.forEach(function (item) {
      byLdap[item.ldap.toLowerCase()] = item;
    });
    log.debug("Leaving ClaimAttributes.catalogueValuesFor(). " +
        built.report.length + " value(s).");
    return { byLdap: byLdap, entryFound: built.entryFound };
  }

  // -------------------------------------------------------------------------
  // OIDC CORE 5.5 — A CLAIM THE CLIENT ASKED FOR BY NAME.
  //
  // The whole of this file above answers "what did an ADMINISTRATOR tick";
  // this answers "what did the CLIENT ask for", which is the other half of what
  // reaches a UserInfo response. The two are deliberately separate stores of
  // intent and neither is derived from the other: a claims request naming
  // `birthdate` is honoured whether or not `schacDateOfBirth` is ticked on the
  // UserInfo set, because the set is what everybody gets and the request is
  // what this client asked for this time. See oauth2.js's userinfoResponse(),
  // which is where the precedence between the two is written down.
  //
  // THREE THINGS ARE WORTH KNOWING BEFORE READING THE CODE.
  //
  // **One directory read for the whole request, not one per name.** A client
  // may name a dozen claims; subjectClaimsFor() reads the entry once and is
  // handed the union of the rows they resolve to. A read per requested name
  // would be a read per name too many, and — worse — two reads of one entry
  // mid-`ldapmodify` could answer one request with two versions of one person.
  //
  // **A LANGUAGE TAG IS PART OF THE NAME THE CLIENT ASKED FOR.** Core 5.2
  // lets a client ask for `family_name#ja-Kana-JP`. The tag is stripped for
  // the directory lookup, and the untagged value is put back under the
  // tagged name HERE so a request that named only that member still has a
  // key to find. That assignment is a marker that the client asked.
  // `common/claim_locales.ts` replaces the member with the value stored for
  // the tag, or deletes it, before the token is signed (#1328). The
  // directory default is not labelled as the requested language. Stopping
  // the key here would hide a 5.5 request that named only the tagged claim.
  //
  // **AN UNRESOLVABLE NAME IS REPORTED, NOT REFUSED.** Core 5.5.1 is explicit:
  // a server MUST NOT return an error because a requested claim is not
  // available, and `essential` does not change that — it is a hint about what
  // the client will do without it. So the name comes back in `unknown` for the
  // log, the console and the API to say so, and the response simply lacks it.
  // -------------------------------------------------------------------------

  // The rows one requested claim name resolves to, and how it should be
  // spelled back. Returns null for a name this service's catalogue cannot
  // produce.
  private rowsForClaim(name: unknown): ResolvedClaim | null {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.rowsForClaim().");
    const raw = String(name == null ? '' : name).trim();
    if (!raw) {
      log.debug("Leaving ClaimAttributes.rowsForClaim().");
      return null;
    }
    const hash = raw.indexOf('#');
    const base = hash >= 0 ? raw.slice(0, hash) : raw;
    const tag = hash >= 0 ? raw.slice(hash) : '';
    // A CUSTOM ATTRIBUTE IS ASKED FOR BY ITS OWN NAME (#700), which is
    // never a catalogue claim's (customRows() leaves such a one out).
    // A claims request is answered in an ID Token or at UserInfo.
    const custom = this.releasable('id_token', this.customRows().filter(
      function (row) {
        return row.ldap.toLowerCase() === base.toLowerCase();
      }));
    const rows = BY_CLAIM.get(base.toLowerCase()) ||
      (custom.length ? custom : null);
    if (!rows || !rows.length) {
      log.debug("Leaving ClaimAttributes.rowsForClaim().");
      return null;
    }
    // A GROUP request (`address`) is the top-level name of a nested claim and
    // resolves to every row beneath it; anything else is one row. `grouped` is
    // what tells the caller which of the two it has, because the answer is
    // shaped differently — an object with members, or one value.
    const alsoPath = ALSO_PATH.get(base.toLowerCase());
    const grouped = !alsoPath && (rows.length > 1 ||
                    (rows[0].claim.length > 1 && base.indexOf('.') < 0));
    log.debug("Leaving ClaimAttributes.rowsForClaim().");
    return { requested: raw, base: base, tag: tag, rows: rows,
             grouped: grouped, path: alsoPath };
  }

  // Put a value at a dotted path, creating the objects on the way down.
  // Written here rather than reached for in vc_claims.js because that module's
  // own setPath() is private to it, and exporting it would make a helper that
  // exists for the credential builder into part of this file's contract.
  private static setPath(log: ClaimAttributesDeps['log'],
                         target: Record<string, any>, path: string[],
                         value: unknown): void {
    log.debug("Entering ClaimAttributes.setPath().");
    let node = target;
    for (let i = 0; i < path.length - 1; i++) {
      if (!node[path[i]] || typeof node[path[i]] !== 'object') {
        node[path[i]] = {};
      }
      node = node[path[i]];
    }
    node[path[path.length - 1]] = value;
    log.debug("Leaving ClaimAttributes.setPath().");
  }

  // What a list of requested claim names produces for one person, read off
  // their entry under ou=users — or, where the entry has nothing, invented from
  // the username, deterministically, exactly as every other reader of this
  // catalogue does. `claims` is ready to merge into a response; `report` is one
  // row per name for the log and the console; `unknown` is every name this
  // catalogue cannot produce.
  /**
   * Resolves the claims a client requested by name (OIDC Core 5.5) for one
   * person, in one directory read.
   *
   * A language tag is kept on the name in the response. A name the catalogue
   * cannot produce is reported in `unknown`, never refused.
   *
   * @param username - the person
   * @param names - the requested claim names
   * @returns the claims ready to merge into a response, a per-claim report, the
   *   unresolvable names, and whether an entry was found
   */
  requestedClaimsFor(username: unknown, names?: unknown[] | null) {
    const { log, vcClaims } = this.deps;
    log.debug("Entering ClaimAttributes.requestedClaimsFor(). user=" +
              username + ", " +
              (names || []).length + " name(s) requested.");
    const asked: ResolvedClaim[] = [];
    const unknown: string[] = [];
    (names || []).forEach((name) => {
      const resolved = this.rowsForClaim(name);
      if (!resolved) {
        unknown.push(String(name));
        return;
      }
      asked.push(resolved);
    });
    if (!asked.length) {
      log.debug("Leaving ClaimAttributes.requestedClaimsFor(). Nothing in " +
                "the catalogue answers this request.");
      return { claims: {}, report: [], unknown: unknown, entryFound: false };
    }

    // The union, in CATALOGUE order and without repeats — the same ordering
    // rule selectedRows() follows, and for the same reason: the order reaches
    // the response, and a claim list that reordered itself because a client
    // listed its names differently would look like a different document to
    // anything diffing them.
    const wanted = new Set<string>();
    asked.forEach(function (entry) {
      entry.rows.forEach(function (row) {
        wanted.add(row.ldap.toLowerCase());
      });
    });
    const rows = this.rowsInRealm().filter(function (row) {
      return wanted.has(row.ldap.toLowerCase());
    });
    const built = vcClaims.subjectClaimsFor(username, {}, rows);
    const byFlat: Record<string, any> = {};
    built.report.forEach(function (item) {
      byFlat[item.claim] = item;
    });

    const claims: Record<string, any> = {};
    const report: any[] = [];
    asked.forEach(function (entry) {
      if (entry.grouped) {
        // The whole Address Claim, as one object. Taken off `built.claims`
        // rather than reassembled from the report, because that object is what
        // setPath() already nested correctly and a second assembly here would
        // be a second answer to "what shape is an address".
        const value = built.claims[entry.rows[0].claim[0]];
        if (value === undefined) {
          unknown.push(entry.requested);
          return;
        }
        claims[entry.rows[0].claim[0]] = value;
        entry.rows.forEach(function (row) {
          const item = byFlat[row.claim.join('.')];
          if (item) {
            report.push({ requested: entry.requested, claim: item.claim,
                          ldap: item.ldap,
                          value: item.value, source: item.source });
          }
        });
        return;
      }
      const row = entry.rows[0];
      const path = entry.path || row.claim;
      const item = byFlat[path.join('.')];
      if (!item) {
        unknown.push(entry.requested);
        return;
      }
      if (entry.tag) {
        // The tagged name is kept so a 5.5 request that named only that
        // member stays visible. claim_locales.ts replaces the value with
        // the one stored for the tag, or deletes the member, before the
        // token is signed (#1328). The directory default is not the answer.
        claims[entry.requested] = item.value;
      } else if (path.length > 1) {
        ClaimAttributes.setPath(log, claims, path, item.value);
      } else {
        claims[path[0]] = item.value;
      }
      report.push({ requested: entry.requested, claim: item.claim,
                    ldap: item.ldap,
                    value: item.value, source: item.source });
    });

    log.debug("Leaving ClaimAttributes.requestedClaimsFor(). " +
        report.length + " claim(s) resolved, " +
              unknown.length + " name(s) this catalogue cannot produce.");
    return { claims: claims, report: report, unknown: unknown,
             entryFound: built.entryFound };
  }

  // Every claim name a client may ask for, in the two spellings the index
  // holds — the flat name of each row and the top-level name of each nested
  // group. It is what the console lists under "what a client may request" and
  // what the management API publishes, so that a client learns the vocabulary
  // from this service rather than from a copy of the catalogue in a document.
  /**
   * Lists every claim name a client may request: each row's flat name and each
   * nested group's top-level name.
   *
   * @returns the names, each with its LDAP attribute(s), label and whether it
   *   is a group
   */
  requestableClaims() {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.requestableClaims().");
    const seen = new Set<string>();
    const out: { claim: string; ldap: string; label: string;
                 grouped: boolean }[] = [];
    CATALOGUE.forEach(function (row) {
      if (row.claim.length > 1) {
        const top = row.claim[0];
        if (!seen.has(top)) {
          seen.add(top);
          out.push({ claim: top, ldap: CATALOGUE.filter(function (r) {
            return r.claim[0] === top && r.claim.length > 1;
          }).map(function (r) {
            return r.ldap;
          }).join(', '),
            label: 'The whole ' + top + ' claim (OIDC Core 5.1.1)',
            grouped: true });
        }
      }
      const flat = row.claim.join('.');
      if (!seen.has(flat)) {
        seen.add(flat);
        out.push({ claim: flat, ldap: row.ldap, label: row.label,
                   grouped: false });
      }
      if (row.also && !seen.has(row.also.claim.join('.'))) {
        seen.add(row.also.claim.join('.'));
        out.push({ claim: row.also.claim.join('.'), ldap: row.ldap,
                   label: row.label + ' (ISO 3166-1 Alpha-3)',
                   grouped: false });
      }
    });
    // The realm's custom attributes (#700), each by its own name.
    this.customRows().forEach(function (row) {
      if (!seen.has(row.ldap)) {
        seen.add(row.ldap);
        out.push({ claim: row.ldap, ldap: row.ldap, label: row.label,
                   grouped: false });
      }
    });
    log.debug("Leaving ClaimAttributes.requestableClaims(). " + out.length +
              " name(s).");
    return out;
  }

  // The catalogue as the console's table and the API's document want it: one
  // row per attribute type, with which of the sets currently carries it. Built
  // here rather than in admin.js because the API answers the same list and
  // neither of them should be walking the catalogue itself.
  /**
   * Lists the catalogue as the console and API draw it: one row per attribute,
   * with which sets carry it.
   *
   * @returns the rows
   */
  catalogueRows() {
    const { log } = this.deps;
    log.debug("Entering ClaimAttributes.catalogueRows().");
    const out = this.rowsInRealm().map((row) => {
      const sets: Record<string, boolean> = {};
      SET_IDS.forEach((id) => {
        sets[id] = this.isSelected(id, row.ldap);
      });
      return { ldap: row.ldap, claim: row.claim.join('.'), label: row.label,
               schema: row.schema, sets: sets,
               // Whether a person's value is GENERATED where the entry has
               // none, which the console's catalogue table says (#446).
               generated: !!row.from,
               // A custom attribute of this realm (#700), which the console
               // draws under a group of its own.
               custom: !!(row as CustomRow).custom,
               // Its syntax, which the console's "defined by" column names
               // in the reader's language; null for a catalogue row.
               syntax: (row as CustomRow).custom
                 ? (row as CustomRow).syntax : null };
    });
    log.debug("Leaving ClaimAttributes.catalogueRows(). " + out.length +
              " row(s).");
    return out;
  }

  // -------------------------------------------------------------------------
  // FILLING THE SLOT.
  //
  // This is the whole of the installation, and it is why no issuance site
  // changed. admin_stats.js calls these two from inside jwtClaims() and
  // samlAttributes(), wraps them, and merges what comes back UNDER the typed
  // claims — see the note there about precedence. Two more members: the
  // entry (#94) and, for the Kerberos PAC set, the selection alone (#498).
  //
  // Done at require time, like every other inverted dependency here: since
  // #50's R2 `wire()` calls this when the root installs the instance (or,
  // without the root, when this module finishes loading). A process that never
  // loads this module simply has no attribute claims, which is a smaller
  // service and not a broken one.
  // -------------------------------------------------------------------------
  /**
   * Fills `admin_stats.setAttributeResolver()` with this instance's JWT and
   * SAML resolvers.
   */
  installResolver(): void {
    const { log, stats } = this.deps;
    log.debug("Entering ClaimAttributes.installResolver().");
    const self = this;
    stats.setAttributeResolver({
      jwtClaims: function (setId, context) {
        log.debug("Entering jwtClaims().");
        log.debug("Leaving jwtClaims().");
        return self.claimsFor(setId, self.subjectOf(context),
                              self.applicationOf(setId, context)).claims;
      },
      samlAttributes: function (setId, context) {
        log.debug("Entering samlAttributes().");
        log.debug("Leaving samlAttributes().");
        return self.samlAttributesFor(setId, self.subjectOf(context),
                                      self.applicationOf(setId, context));
      },
      // WHICH ATTRIBUTES ARE TICKED (#498), for the Kerberos PAC set, whose
      // values admin_stats.js reads off the entry itself (every value, as a
      // PAC string). The realm's selection: no application holds one.
      selectedAttributes: function (setId) {
        log.debug("Entering selectedAttributes().");
        log.debug("Leaving selectedAttributes().");
        return self.selectedNames(setId);
      },
      // THE ENTRY ITSELF (#94), for the claim sets' attribute claims: every
      // attribute, lower-cased, of the person the token is about, or null.
      entryAttributes: function (context) {
        log.debug("Entering entryAttributes().");
        const subject = self.subjectOf(context);
        const reader = self.deps.vcClaims.entryAttributes;
        log.debug("Leaving entryAttributes().");
        return subject && typeof reader === 'function'
          ? reader.call(self.deps.vcClaims, subject) : null;
      }
    });
    log.debug("Leaving ClaimAttributes.installResolver().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module finishes loading (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<ClaimAttributes>(
  'common/claim_attributes',
  () => new ClaimAttributes(ClaimAttributes.defaultDeps()),
  ClaimAttributes.wire,
  log);


log.info('The claim-attribute selection is loaded: /admin/claims can now put ' +
         'LDAP attributes from the directory into an access token and an ID ' +
         'Token, /admin/userinfo-claims into a UserInfo response, and ' +
         '/admin/saml-attributes into a SAML 2.0 assertion and a SAML 1.1 ' +
         'one. Nothing is selected on a fresh start, so this changes no ' +
         'token until somebody asks it to.');

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Which LDAP attributes the five token, response and assertion claim sets
 * carry, read off the person's directory entry.
 *
 * The exports forward to the instance the composition root installs.
 *
 * @namespace
 */
export = {
  ClaimAttributes: ClaimAttributes,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: ClaimAttributes): void => slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  CATALOGUE: ClaimAttributes.CATALOGUE,
  SET_IDS: ClaimAttributes.SET_IDS,
  APP_SELECTION_ATTRIBUTES: ClaimAttributes.APP_SELECTION_ATTRIBUTES,
  checkNames: slot.forward('checkNames'),
  PERMISSION_CLAIMS_ATTRIBUTE: ClaimAttributes.PERMISSION_CLAIMS_ATTRIBUTE,
  permissionClaimsProblem: slot.forward('permissionClaimsProblem'),
  permissionClaimsOf: slot.forward('permissionClaimsOf'),
  claimsForAttributes: slot.forward('claimsForAttributes'),
  applicationSelection: slot.forward('applicationSelection'),
  effectiveRows: slot.forward('effectiveRows'),
  selectedRows: slot.forward('selectedRows'),
  selectedNames: slot.forward('selectedNames'),
  isSelected: slot.forward('isSelected'),
  allNames: slot.forward('allNames'),
  setSelection: slot.forward('setSelection'),
  selectAll: slot.forward('selectAll'),
  clearSelection: slot.forward('clearSelection'),
  claimsFor: slot.forward('claimsFor'),
  samlAttributesFor: slot.forward('samlAttributesFor'),
  previewFor: slot.forward('previewFor'),
  catalogueValuesFor: slot.forward('catalogueValuesFor'),
  catalogueRows: slot.forward('catalogueRows'),
  // The catalogue and the ambient realm's custom attributes (#700), for a
  // reader that walked CATALOGUE (ssf/caep.ts).
  rowsInRealm: slot.forward('rowsInRealm'),
  // OIDC Core 5.5's half. Read by oauth-oidc/oauth2.ts at the UserInfo
  // endpoint and by admin-ui/admin.ts for the page that documents it — one
  // resolver, so the vocabulary the console publishes cannot drift from the
  // one the endpoint answers.
  requestedClaimsFor: slot.forward('requestedClaimsFor'),
  requestableClaims: slot.forward('requestableClaims')
};
