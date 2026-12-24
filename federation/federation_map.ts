// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: federation_map.ts
//
// ===========================================================================
// WHAT A FOREIGN IDENTITY PROVIDER SAID, TURNED INTO A DIRECTORY ENTRY.
//
// A federated sign-in arrives as a BAG OF NAMED VALUES and nothing else: an
// `<AttributeStatement>` full of `<saml:Attribute>` elements, or the claims of
// an ID Token, or a UserInfo response. Every one of those names belongs to
// somebody else's vocabulary. This module is the one place that decides what
// each of them becomes on an entry under `ou=users`, and it is a module of its
// own rather than fifty lines inside `federation_sp.ts` for one reason: the
// FIVE PROTOCOLS PRODUCE ONE BAG, so the mapping has to be written once or it
// will be written five times and disagree four ways.
//
// ---------------------------------------------------------------------------
// THE OIDC HALF IS NOT WRITTEN HERE. IT IS DERIVED.
//
// `../oid4vc/vc_claims.ts`'s `VC_ATTRIBUTES` already carries, for every LDAP
// attribute this service knows how to put on a person, the OpenID Connect
// claim name it corresponds to — because the credential issuer needed exactly
// that mapping in the other direction. Writing a second table here would be
// writing the same twenty-five pairs again, and the copy would be the one
// nobody updated when a row was added.
//
// So the OIDC direction is INVERTED from that catalogue at require time, and
// the only thing this file adds for OIDC is the handful of claims that are not
// attributes about a person at all (`sub`, `preferred_username`) and the
// spellings that are not in anybody's specification but are in half the
// deployments (`firstName`, `lastName`, `emailAddress`).
//
// The SAML and WS-Federation halves ARE written here, and they have to be:
// nothing else in this repository has ever had to READ a `urn:oid:` attribute
// name or one of AD FS's claim URIs. This service EMITS attributes under names
// its own console chose; a partner emits them under names its own product
// chose, and the two vocabularies only overlap by accident.
//
// ---------------------------------------------------------------------------
// THREE LAYERS, AND THE ORDER IS THE POINT.
//
//   1. THE RELATIONSHIP'S OWN `fedAttributeMap`. What an operator wrote down
//      for this partner. It wins over everything, because it is the only layer
//      that is a statement about THIS partner rather than about a protocol in
//      general.
//   2. THE DEFAULT TABLE BELOW. The names everybody uses.
//   3. NOTHING. An incoming name that matches neither is NOT invented into an
//      attribute — it is recorded as unmapped and reported, on the relationship
//      page and in the sign-in log.
//
// **Layer 3 is a decision and it is the one most likely to be undone.** The
// tempting alternative is to write an unrecognised claim onto the entry under
// its own name, which would make the feature look better on the first run: a
// partner sending `department_code` would produce an entry carrying
// `department_code`. It is refused because THIS DIRECTORY HAS NO SCHEMA — an
// attribute nobody defined is accepted silently everywhere here — so nothing
// downstream would ever report that the name was wrong. `/admin/federation`
// listing them as unmapped is what turns a partner's fifteenth claim into a
// line somebody can act on, and mapping it is one form field away.
//
// ---------------------------------------------------------------------------
// THE USERNAME IS THE ONE MAPPING THAT CANNOT BE GOT WRONG QUIETLY.
//
// Everything else on the entry is decoration; the username decides WHICH ENTRY,
// and getting it wrong means either a second entry for somebody who already has
// one or — far worse — a foreign partner's `alice` landing on the local
// `alice`. That second case is not a bug to be fixed later, it is the whole
// question of whether federated identities share a namespace with local ones,
// and this service answers it with `federation.usernamePrefix`: OFF by default
// because a mock exists to be pointed at things and a prefixed name makes every
// downstream assertion look unfamiliar, ON for anybody who wants the two kept
// apart. Either way the answer is one setting read in one function, and both
// the log line and the relationship page say which happened.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `FederationMap` takes the logger, `config` and the identity-key
// reader through its constructor. The default table is still BUILT AT LOAD,
// by the static `FederationMap.buildDefaults()`, called at the bottom with
// the credential catalogue, into the same module-level `DEFAULT_MAP`, which
// is exported as it always was. Since #50's R2 the composition root builds
// the instance; the module's old names are FACADES forwarding to it, for
// `federation_sp.ts` and the tests, which are not converted, and a process
// without the root builds a default at load.
// ---------------------------------------------------------------------------

import config = require('./../common/config');
import helpers = require('./../common/helpers');
import InstanceSlot = require('./../common/instance_slot');
import vcClaims = require('./../oid4vc/vc_claims');
// The attributes no outside source may write (#94), and the code a mapping
// that names one is dropped under. Both leaves.
import SourcedAttributes = require('./../common/sourced_attributes');
import errorCodes = require('./../common/error_codes');
// One mapping: an incoming name, the LDAP attribute it becomes, and where
// that was decided.
interface MapRow {
  incoming: string;
  ldap: string;
  where: string;
}

// The one catalogue field shape this module reads.
interface CatalogueRow {
  ldap: string;
  claim?: string | string[];
  schema?: string;
}

// The relationship members this module reads.
interface RelationshipLike {
  fedId?: string;
  fedAttributeMap?: unknown[];
  fedUsernameSource?: string;
  [member: string]: any;
}

interface UsernameChoice {
  username: string;
  raw: string;
  from: string;
  prefixed: boolean;
}

interface FederationMapDeps {
  log: typeof helpers.log;
  config: { value(key: string): any };
  isHeld(name: string): boolean;
}

// ---------------------------------------------------------------------------
// LAYER 2, PART ONE: the OIDC claims, inverted from the credential catalogue.
//
// `VC_ATTRIBUTES` rows carry `claim` as an ARRAY, because one LDAP attribute
// can correspond to several claim names and to a member of the OIDC `address`
// object. A row whose first member is `address` is the compound one —
// `street` is `address.street_address` rather than a claim called `address` —
// and the second member is the name to match on. That shape is read here
// rather than reimplemented: getting it wrong would map every address
// component onto whichever attribute happened to be last.
// ---------------------------------------------------------------------------
/**
 * The default mapping table (layer 2): incoming attribute and claim names to
 * LDAP attributes, the OIDC half derived from the credential catalogue. Filled
 * at load.
 */
const DEFAULT_MAP: MapRow[] = [];
const seenIncoming = new Set();

// LAYER 2, PART FOUR's prefixes — see `buildDefaults()`.
const WSFED_CLAIMS = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/';
const MS_CLAIMS = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/';

const DEFAULT_BY_INCOMING = new Map();

/**
 * Turns what a foreign identity provider asserted into a directory entry: which
 * LDAP attribute each incoming name becomes, and the username.
 *
 * Three layers in order: the relationship's own `fedAttributeMap`, the default
 * table, and nothing; an unrecognised name is reported as unmapped, never
 * written.
 */
class FederationMap {
  /**
   * The default mapping table, the module's `DEFAULT_MAP`.
   */
  static readonly DEFAULT_MAP = DEFAULT_MAP;

  /**
   * Builds the mapper over the given dependencies.
   *
   * @param deps - the logger, the settings and `isHeld()`, whether an entry
   *   here answers to a whole name
   */
  constructor(private readonly deps: FederationMapDeps) {
    deps.log.debug("Entering FederationMap.constructor().");
    deps.log.debug("Leaving FederationMap.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Returns the dependencies the composition root passes, from the real
   * modules.
   *
   * @returns the dependencies
   */
  static defaultDeps(): FederationMapDeps {
    helpers.log.debug("Entering FederationMap.defaultDeps().");
    helpers.log.debug("Leaving FederationMap.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      isHeld: function (name: string): boolean {
        return !!helpers.subjectForName(name);
      }
    };
  }

  /**
   * Returns the name a partner's value is looked up under where no entry
   * here holds the whole value: the part before its last `@`. A DN and a DID
   * are taken whole.
   *
   * @param value - the value the partner sent
   * @returns the name
   */
  static lookupName(value: string): string {
    const { log } = helpers;
    log.debug("Entering FederationMap.lookupName().");
    let text = String(value || '').trim();
    if (text.indexOf(helpers.LEGACY_SUBJECT_PREFIX) === 0) {
      text = text.slice(helpers.LEGACY_SUBJECT_PREFIX.length);
    }
    const at = /^[A-Za-z][A-Za-z0-9-]*=/.test(text) ||
               /^did:[a-z0-9]+:/i.test(text) ? -1 : text.lastIndexOf('@');
    log.debug("Leaving FederationMap.lookupName().");
    return at > 0 ? text.slice(0, at) : text;
  }

  private static addDefault(log: FederationMapDeps['log'], incoming: string,
                            ldap: string, where: string): void {
    log.debug("Entering FederationMap.addDefault().");
    const key = String(incoming).toLowerCase();
    // FIRST WINS. The catalogue is walked before the hand-written rows below
    // it, so a name in both keeps the catalogue's attribute — which is the one
    // the rest of this service already uses for it.
    if (seenIncoming.has(key)) {
      log.debug("Leaving FederationMap.addDefault().");
      return;
    }
    seenIncoming.add(key);
    DEFAULT_MAP.push({ incoming: String(incoming), ldap: String(ldap),
                       where: where });
    log.debug("Leaving FederationMap.addDefault().");
  }

  // The default table, layer 2, built once at load into the module's
  // `DEFAULT_MAP` and `DEFAULT_BY_INCOMING`.
  /**
   * Builds the default table into `DEFAULT_MAP` once at load: the OIDC claims
   * inverted from the credential catalogue, then the hand-written SAML,
   * WS-Federation and common spellings. The first row for a name wins.
   *
   * @param log - the logger
   * @param vcAttributes - the credential catalogue's `VC_ATTRIBUTES`
   */
  static buildDefaults(log: FederationMapDeps['log'],
                       vcAttributes: CatalogueRow[]): void {
    log.debug("Entering FederationMap.buildDefaults().");
    const addDefault = function (incoming: string, ldap: string,
                                 where: string): void {
      FederationMap.addDefault(log, incoming, ldap, where);
    };

    vcAttributes.forEach(function (row) {
      const claims = Array.isArray(row.claim) ? row.claim : [row.claim];
      if (!claims.length) {
        return;
      }
      if (claims[0] === 'address') {
        // The compound one. A partner sending a flat `street_address` is the
        // ordinary case and is what is matched; one sending the whole
        // `address` object is handled by flatten() below, which turns it into
        // the same flat names before anything gets here.
        if (claims[1]) {
          addDefault(claims[1], row.ldap, 'OpenID Connect Core 1.0 ' +
                                          'address claim');
        }
        return;
      }
      if (claims.length > 1) {
        // Any other nested claim (#128's `place_of_birth`): matched by its
        // DOTTED name, which is what flatten() turns the object into — its
        // members (`country`, `locality`) are the address's names too, and
        // must not be taken from it.
        addDefault(claims.join('.'), row.ldap,
                   'OpenID Connect for Identity Assurance Claims ' +
                   'Registration 1.0');
        return;
      }
      claims.forEach(function (claim) {
        addDefault(claim, row.ldap,
                   'OpenID Connect Core 1.0 / ' + (row.schema || 'the ' +
            'credential catalogue'));
      });
    });

    // LAYER 2, PART TWO: the spellings that are in no specification and in
    // half the deployments. Every one of these has been seen in the wild; none
    // is guessed.
    [
      ['firstName', 'givenName'], ['first_name', 'givenName'],
      ['fname', 'givenName'],
      ['lastName', 'sn'], ['last_name', 'sn'], ['surname', 'sn'],
      ['lname', 'sn'],
      ['emailAddress', 'mail'], ['email_address', 'mail'], ['Email', 'mail'],
      ['fullName', 'cn'], ['full_name', 'cn'], ['displayname', 'displayName'],
      ['username', 'uid'], ['user_name', 'uid'], ['login', 'uid'],
      ['userid', 'uid'],
      ['phone', 'telephoneNumber'], ['phoneNumber', 'telephoneNumber'],
      ['mobilePhone', 'mobile'], ['jobTitle', 'title'], ['job_title', 'title'],
      ['company', 'o'], ['organization', 'o'],
      ['department', 'departmentNumber'],
      ['country', 'c'], ['city', 'l'], ['state', 'st'], ['zip', 'postalCode'],
      ['zipcode', 'postalCode'], ['postcode', 'postalCode']
    ].forEach(function (pair) {
      addDefault(pair[0], pair[1], 'a common non-standard spelling');
    });

    // LAYER 2, PART THREE: the SAML `urn:oid:` names.
    //
    // This is `urn:oasis:names:tc:SAML:2.0:attrname-format:uri`, which is what
    // Shibboleth, SimpleSAMLphp and most European federations emit, and the
    // OIDs are X.500's — so an attribute name here is the SAME NAME as the
    // LDAP attribute, said in the other of the two ways a directory says it.
    // Which is why this table is a translation rather than a mapping and why
    // every row of it can be checked against RFC 4519 rather than against
    // somebody's product.
    [
      ['urn:oid:2.5.4.3', 'cn', 'RFC 4519 2.3 commonName'],
      ['urn:oid:2.5.4.4', 'sn', 'RFC 4519 2.32 surname'],
      ['urn:oid:2.5.4.42', 'givenName', 'RFC 4519 2.6'],
      ['urn:oid:2.5.4.6', 'c', 'RFC 4519 2.2 countryName'],
      ['urn:oid:2.5.4.7', 'l', 'RFC 4519 2.16 localityName'],
      ['urn:oid:2.5.4.8', 'st', 'RFC 4519 2.33 stateOrProvinceName'],
      ['urn:oid:2.5.4.9', 'street', 'RFC 4519 2.34'],
      ['urn:oid:2.5.4.10', 'o', 'RFC 4519 2.19 organizationName'],
      ['urn:oid:2.5.4.11', 'ou', 'RFC 4519 2.20 organizationalUnitName'],
      ['urn:oid:2.5.4.12', 'title', 'RFC 4519 2.38'],
      ['urn:oid:2.5.4.16', 'postalAddress', 'RFC 4519 2.23'],
      ['urn:oid:2.5.4.17', 'postalCode', 'RFC 4519 2.24'],
      ['urn:oid:2.5.4.20', 'telephoneNumber', 'RFC 4519 2.35'],
      ['urn:oid:0.9.2342.19200300.100.1.1', 'uid', 'RFC 4519 2.39 userId'],
      ['urn:oid:0.9.2342.19200300.100.1.3', 'mail', 'RFC 4524 2.16'],
      ['urn:oid:2.16.840.1.113730.3.1.241', 'displayName', 'RFC 2798 2.3'],
      ['urn:oid:2.16.840.1.113730.3.1.39', 'preferredLanguage',
       'RFC 2798 2.7'],
      ['urn:oid:2.16.840.1.113730.3.1.2', 'departmentNumber', 'RFC 2798 2.4'],
      ['urn:oid:2.16.840.1.113730.3.1.3', 'employeeNumber', 'RFC 2798 2.5'],
      ['urn:oid:2.16.840.1.113730.3.1.4', 'employeeType', 'RFC 2798 2.6'],
      ['urn:oid:1.3.6.1.4.1.250.1.57', 'labeledURI', 'RFC 2079'],
      // eduPerson and SCHAC. A research federation sends these and nothing
      // else, and eduPersonPrincipalName is its USERNAME rather than one of
      // its attributes — which is why the note says so: somebody federating
      // with an InCommon or GEANT partner sets fedUsernameSource to this name.
      ['urn:oid:1.3.6.1.4.1.5923.1.1.1.6', 'uid',
       'eduPerson 2020-01 eduPersonPrincipalName — usually the USERNAME'],
      ['urn:oid:1.3.6.1.4.1.5923.1.1.1.1', 'employeeType',
       'eduPerson ' + 'eduPersonAffiliation'],
      ['urn:oid:1.3.6.1.4.1.25178.1.2.3', 'schacDateOfBirth', 'SCHAC 1.5.0'],
      ['urn:oid:1.3.6.1.4.1.25178.1.2.5', 'schacCountryOfCitizenship',
       'SCHAC 1.5.0']
    ].forEach(function (row) {
      addDefault(row[0], row[1], row[2]);
    });

    // LAYER 2, PART FOUR: the WS-Federation / AD FS claim URIs.
    //
    // `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/…` is what AD FS,
    // and therefore most of the WS-Federation deployments anybody will point
    // this service at, puts in a SAML 1.1 assertion. `saml11.ts` already EMITS
    // several of these; this is the same list read in the other direction, and
    // the two are deliberately not shared — that module's list is what this
    // service asserts and this one is what it will accept, and they are
    // allowed to differ.
    [
      [WSFED_CLAIMS + 'emailaddress', 'mail'],
      [WSFED_CLAIMS + 'givenname', 'givenName'],
      [WSFED_CLAIMS + 'surname', 'sn'],
      // NO `…/claims/name` ROW (#3054). AD FS and WIF put the ACCOUNT name
      // in it, and so does this service's own identity provider
      // (`attributesFor` in saml2_sso.ts and saml11_sso.ts), so mapping it
      // onto `cn`, RFC 4519 2.3's full name, wrote the username as the
      // person's name; it cannot be `uid` either, which federation never
      // writes (STS-FED-0153). It is unmapped unless a relationship's own
      // `fedAttributeMap` says `…/claims/name=cn`.
      [WSFED_CLAIMS + 'upn', 'uid'],
      [WSFED_CLAIMS + 'country', 'c'],
      [WSFED_CLAIMS + 'locality', 'l'],
      [WSFED_CLAIMS + 'stateorprovince', 'st'],
      [WSFED_CLAIMS + 'postalcode', 'postalCode'],
      [WSFED_CLAIMS + 'streetaddress', 'street'],
      [WSFED_CLAIMS + 'homephone', 'telephoneNumber'],
      [WSFED_CLAIMS + 'otherphone', 'telephoneNumber'],
      [WSFED_CLAIMS + 'mobilephone', 'mobile'],
      [WSFED_CLAIMS + 'dateofbirth', 'schacDateOfBirth'],
      [WSFED_CLAIMS + 'webpage', 'labeledURI'],
      [MS_CLAIMS + 'role', 'employeeType']
    ].forEach(function (pair) {
      addDefault(pair[0], pair[1], 'WS-Federation / AD FS claim URI');
    });

    DEFAULT_MAP.forEach(function (row) {
      DEFAULT_BY_INCOMING.set(row.incoming.toLowerCase(), row);
    });

    log.debug('federation_map: ' + DEFAULT_MAP.length + ' default ' +
              'mappings, ' + vcAttributes.length + ' of them derived from ' +
              'the credential catalogue.');
    log.debug("Leaving FederationMap.buildDefaults().");
  }

  // -------------------------------------------------------------------------
  // A RELATIONSHIP'S OWN MAP, parsed from `fedAttributeMap`.
  //
  // One value per mapping, written `<incoming>=<LDAP attribute>`. The FIRST
  // `=` splits it, and the rest of the value is the attribute name — which
  // matters, because an incoming name can be a URL and a URL can hold an `=`.
  // Splitting on the last one, or on all of them, produces a mapping that
  // works for every short name and silently fails for exactly the
  // WS-Federation claim URIs this feature exists to handle.
  // -------------------------------------------------------------------------
  /**
   * Parses a relationship's own `fedAttributeMap`, one `<incoming>=<LDAP
   * attribute>` value per mapping split at the first `=`.
   *
   * A value with no `=` is logged and ignored.
   *
   * @param record - the federation relationship
   * @returns the mappings, keyed by the lower-cased incoming name
   */
  relationshipMap(record?: RelationshipLike | null): Map<string, MapRow> {
    const { log } = this.deps;
    log.debug("Entering FederationMap.relationshipMap().");
    const map = new Map<string, MapRow>();
    ((record && record.fedAttributeMap) || []).forEach(function (value) {
      const text = String(value);
      const at = text.indexOf('=');
      if (at <= 0) {
        log.warn('federation: "' + text + '" is not a mapping on ' +
                 (record.fedId || '?') + '. A mapping is <incoming ' +
                 'name>=<LDAP attribute>, split at the FIRST equals sign. It ' +
                 'was ignored.');
        return;
      }
      const incoming = text.slice(0, at).trim();
      const ldap = text.slice(at + 1).trim();
      if (!incoming || !ldap) {
        return;
      }
      map.set(incoming.toLowerCase(),
              { incoming: incoming, ldap: ldap, where: 'this ' +
          'relationship' });
    });
    log.debug("Leaving FederationMap.relationshipMap(). " + map.size +
              ' mapping(s) of its own.');
    return map;
  }

  // Which LDAP attribute an incoming name becomes, and where that was decided.
  // Null for a name nothing knows, which is layer 3 — see the header.
  private resolve(name: string, own: Map<string, MapRow>): MapRow | null {
    const { log } = this.deps;
    log.debug("Entering FederationMap.resolve().");
    const key = String(name || '').toLowerCase();
    if (own.has(key)) {
      log.debug("Leaving FederationMap.resolve().");
      return own.get(key);
    }
    if (DEFAULT_BY_INCOMING.has(key)) {
      log.debug("Leaving FederationMap.resolve().");
      return DEFAULT_BY_INCOMING.get(key);
    }
    log.debug("Leaving FederationMap.resolve().");
    return null;
  }

  // -------------------------------------------------------------------------
  // FLATTENING WHAT ARRIVED.
  //
  // An ID Token is JSON and can nest; a SAML AttributeStatement cannot. The
  // one nested shape that matters is OpenID Connect's `address`, whose members
  // are claims in their own right — so it is flattened into `street_address`,
  // `locality`, `region`, `postal_code`, `country` and `formatted`, which is
  // exactly the set the catalogue's compound rows match on.
  //
  // Everything else that is an object is turned into its JSON text and mapped
  // as one value, rather than being dropped or walked. A partner sending a
  // nested object under a name somebody mapped has said something; showing it
  // as JSON on the entry is a fact about what arrived, and walking it would be
  // inventing attribute names that no partner sent.
  // -------------------------------------------------------------------------
  /**
   * Flattens what arrived into names and string values: OIDC's `address` into
   * its member claims, `place_of_birth` into dotted names, any other object
   * into its JSON text.
   *
   * @param bag - the incoming attributes or claims
   * @returns the values by name
   */
  flatten(bag?: Record<string, any> | null): Record<string, string[]> {
    const { log } = this.deps;
    log.debug("Entering FederationMap.flatten().");
    const out: Record<string, string[]> = {};
    const put = function (name, value) {
      log.debug("Entering put().");
      if (value == null) {
        log.debug("Leaving put().");
        return;
      }
      const key = String(name);
      const values = Array.isArray(value) ? value : [value];
      const flat = values.map(function (one) {
        if (one == null) {
          return '';
        }
        if (typeof one === 'object') {
          try {
            return JSON.stringify(one);
          } catch (e) {
            log.debug("Caught in a callback in put(): " +
                      ((e && e.message) || e));
            // A cycle, which JSON cannot represent. It cannot come off the
            // wire — JSON.parse never produces one — so this can only be a
            // caller's own object, and String() of it is more use than
            // throwing here.
            return String(one);
          }
        }
        return String(one);
      }).filter(function (one) {
        return one !== '';
      });
      if (!flat.length) {
        log.debug("Leaving put().");
        return;
      }
      out[key] = (out[key] || []).concat(flat);
      log.debug("Leaving put().");
    };
    Object.keys(bag || {}).forEach(function (name) {
      const value = bag[name];
      if (name === 'address' && value && typeof value === 'object' &&
          !Array.isArray(value)) {
        Object.keys(value)
              .forEach(function (member) {
                put(member, value[member]);
              });
        return;
      }
      // #128: `place_of_birth`'s members by their dotted names — see
      // buildDefaults().
      if (name === 'place_of_birth' && value && typeof value === 'object' &&
          !Array.isArray(value)) {
        Object.keys(value)
              .forEach(function (member) {
                put(name + '.' + member, value[member]);
              });
        return;
      }
      put(name, value);
    });
    log.debug("Leaving FederationMap.flatten(). " + Object.keys(out).length +
              ' name(s).');
    return out;
  }

  // -------------------------------------------------------------------------
  // THE USERNAME.
  //
  // `fedUsernameSource` names the incoming value to use; empty means the
  // subject the protocol itself carried — a SAML NameID, or `sub`.
  //
  // THREE STEPS, IN THIS ORDER, AND THE ORDER IS THE WHOLE OF IT:
  //
  //   1. CHOOSE, from the configured attribute or from the subject;
  //   2. NORMALISE: the whole value where an entry here holds it, and
  //      otherwise the part before its last `@` (`lookupName()`, #3215);
  //   3. PREFIX, if `federation.usernamePrefix` says so.
  //
  // SINCE #358 THIS RESULT IS NOT THE UID AN ENTRY IS CREATED UNDER.
  // `subjectDecision()` creates `<relationship>~<subject>`
  // (`FederationLinks.provisionedName()`), and the prefix is not applied.
  // This function is the name a link-at-first-sign-in confirm looks up, and
  // the name `any-existing` matches, so `alice@a.example` and
  // `alice@b.example` both look up `alice` where nobody here is called
  // either, unless the prefix separates them. A created uid that contains
  // `@` is a whole name everywhere (`helpers.personKeyOf()`).
  //
  // **STEP 2 WAS MISSING AND IT WAS A REAL DEFECT**, found the first time this
  // was pointed at another instance of this service. A foreign `sub` is an
  // opaque string, and that partner's happened to be `urn:sts:user:alice` —
  // this service's OWN subject format at the time, because the partner IS this
  // service. The raw value went to `startSession()`, `userFor()` put the
  // prefix on again, and every downstream token carried
  // `sub: urn:sts:user:urn:sts:user:alice`.
  //
  // The doubling is the symptom and not the bug. The bug is that the identity
  // funnel ALREADY normalises — `recordAuthentication()` runs `presented`
  // through the directory's own names, which is what makes `alice` and
  // `urn:sts:user:alice` one person and one directory entry — so an
  // unnormalised name reaching the SESSION means the session and the
  // directory disagree about who signed in. `/admin/users` said `alice` while
  // the tokens said something else, and that split is exactly what the
  // one-entry-per-person rule exists to prevent. It would have happened with
  // any partner whose subject carried an `@`, not only with one that shares
  // this service's URN format.
  //
  // **THE PREFIX IS APPLIED AFTER NORMALISATION**, which is what makes it work
  // at all: `fed-alice` separates a federated person from a local one, and
  // `fed-urn:sts:user:alice` would separate them from everybody including
  // themselves on their next sign-in. It cannot change WHICH incoming value
  // was picked, only what it is called here.
  // -------------------------------------------------------------------------
  /**
   * Chooses the confirm-lookup name, and the name `any-existing` matches:
   * from `fedUsernameSource` or the subject, a `urn:uuid:` subject as
   * `sub-<uuid>`, every other value whole where an entry here holds it and
   * otherwise the part before its last `@` (`lookupName()`), then
   * `federation.usernamePrefix` when one is set.
   *
   * An entry a sign-in creates is not this name. That uid is
   * `<relationship>~<subject>` (`FederationLinks.provisionedName()`), and
   * the prefix is not applied to it. A configured source the assertion did
   * not carry falls back to the subject, with a warning.
   *
   * @param record - the federation relationship
   * @param flat - the flattened incoming values
   * @param subject - the subject the protocol carried
   * @returns `{ username, raw, from, prefixed }`
   */
  usernameFor(record: RelationshipLike | null | undefined,
              flat: Record<string, string[]>,
              subject?: unknown): UsernameChoice {
    const { log, config, isHeld } = this.deps;
    log.debug("Entering FederationMap.usernameFor(). source=" +
              ((record && record.fedUsernameSource) || '(the subject)'));
    const source = String((record && record.fedUsernameSource) || '').trim();
    let raw = '';
    let from = '';
    if (source) {
      const values = flat[source] ||
        flat[Object.keys(flat).filter(function (k) {
          return k.toLowerCase() === source.toLowerCase();
        })[0]];
      raw = (values && values[0]) || '';
      from = source;
      if (!raw) {
        // Reported rather than silently falling back, because a partner that
        // stopped sending the attribute the username comes from would
        // otherwise start creating a second set of entries named by NameID,
        // and the two sets would look like two populations rather than one
        // bug.
        log.warn('federation: ' + (record.fedId || '?') + ' is configured ' +
                 'to take the username from ' +
                 '"' + source + '", which this assertion did not ' +
                 'carry. Falling back to the subject, which means this ' +
                 'sign-in may land on a different entry from the last one.');
        raw = String(subject || '');
        from = 'the subject (' + source + ' was not sent)';
      }
    } else {
      raw = String(subject || '');
      from = 'the subject';
    }
    raw = raw.trim();
    // Step 2. See the header.
    //
    // **EXCEPT A `urn:uuid:` SUBJECT, WHICH IS NOT RESOLVED HERE
    // (2026-09-14).** That is this service's own subject form now
    // (`urn:uuid:<entryUUID>`), and `personKeyOf()` answers it by looking the
    // UUID up in THIS realm's directory. A partner's subject is a value in the
    // PARTNER's namespace: it names an entry over there, and resolving it here
    // would either find nobody (and file the person under a raw URN nothing
    // may create an entry for) or, worse, find a local person who happens to
    // hold that value. So it becomes a local name of its own — `sub-<uuid>`,
    // stable for as long as the partner's subject is, and in no namespace a
    // local person can be in.
    const prefix = String(config.value('federation.usernamePrefix') || '');
    // THE WHOLE NAME FIRST (#3215): the part before the '@' is the name to
    // look up only where no entry here holds the whole one.
    const normalised = /^urn:uuid:/i.test(raw)
      ? 'sub-' + raw.slice('urn:uuid:'.length).toLowerCase()
      : (raw.indexOf('@') > 0 && isHeld(prefix + raw)
        ? raw : FederationMap.lookupName(raw));
    if (normalised !== raw) {
      log.debug('usernameFor(): the partner\'s subject "' + raw + '" is ' +
                'looked up here as "' + normalised + '".');
    }
    const username = prefix && normalised ? prefix + normalised : normalised;
    log.debug("Leaving FederationMap.usernameFor(). username=" + username +
              ' from ' + from);
    return { username: username, raw: raw, from: from,
             prefixed: !!(prefix && normalised) };
  }

  // -------------------------------------------------------------------------
  // THE WHOLE MAPPING, for one federated sign-in.
  //
  // Returns everything a caller needs to both ACT and EXPLAIN, because both
  // the directory write and the relationship page read this one result and a
  // second pass over the bag would be a second answer:
  //
  //   username     the confirm-lookup name, not a created uid
  //   attributes   { ldapName: [values] }, ready for the directory
  //   mapped       [{ incoming, ldap, where, values }] — what happened, in
  //                order
  //   unmapped     [{ incoming, values }] — layer 3, the useful half
  //
  // TWO INCOMING NAMES CAN MAP TO ONE ATTRIBUTE and the values are
  // CONCATENATED rather than one overwriting the other. That is the honest
  // answer for a directory attribute, which is multi-valued by nature —
  // `telephoneNumber` from both `homephone` and `otherphone` is two telephone
  // numbers, and picking one would be picking one.
  //
  // BUT A VALUE IS KEPT ONCE (#189). The values of an LDAP attribute are a
  // SET (RFC 4512 section 2.3: no two values may be equivalent), and a
  // partner that sends one fact under two names — this service's own identity
  // provider does since #189, `mail` as the claim URI AND as the X.500/LDAP
  // profile's `urn:oid:0.9.2342.19200300.100.1.3`, because Shibboleth reads
  // one and AD FS-configured providers the other — is sending ONE address,
  // not two. Concatenating blindly wrote `mail: [x, x]` onto the entry.
  // -------------------------------------------------------------------------
  /**
   * Maps one federated sign-in's attributes: the attributes for the directory,
   * what was mapped and where, what was not, and the username.
   *
   * Values of two names mapped to one attribute are joined, each value kept
   * once.
   *
   * @param record - the federation relationship
   * @param bag - the incoming attributes or claims
   * @param subject - the subject the protocol carried
   * @returns `{ username, usernameRaw, usernameFrom, usernamePrefixed,
   *   attributes, mapped, unmapped, flat }`
   */
  mapIncoming(record: RelationshipLike | null | undefined,
              bag: Record<string, any> | null | undefined,
              subject?: unknown) {
    const { log } = this.deps;
    log.debug("Entering FederationMap.mapIncoming(). id=" +
              ((record && record.fedId) || '?'));
    const flat = this.flatten(bag);
    const own = this.relationshipMap(record);
    const attributes: Record<string, string[]> = {};
    const mapped = [];
    const unmapped = [];
    Object.keys(flat).forEach((name) => {
      const values = flat[name];
      const row = this.resolve(name, own);
      if (!row) {
        unmapped.push({ incoming: name, values: values });
        return;
      }
      // A TARGET NO PARTNER MAY WRITE (#94) is dropped as if unmapped, with
      // the reason. The console and the API refuse such a mapping when it
      // is written; this is the second net, for one written before #94 or
      // by an ldapmodify on ou=federations.
      const refused = SourcedAttributes.refusal(row.ldap);
      if (refused) {
        log.warn(errorCodes.tag('STS-FED-0153') + 'federation: ' +
                 ((record && record.fedId) || '?') + ' maps "' + name +
                 '" onto ' + row.ldap + ', and it was NOT written: ' +
                 refused + '.');
        unmapped.push({ incoming: name, values: values, refused: refused });
        return;
      }
      const kept = attributes[row.ldap] || [];
      [].concat(values).forEach(function (value) {
        if (kept.indexOf(value) < 0) {
          kept.push(value);
        }
      });
      attributes[row.ldap] = kept;
      mapped.push({ incoming: name, ldap: row.ldap, where: row.where,
                    values: values });
    });
    const who = this.usernameFor(record, flat, subject);
    if (unmapped.length) {
      // At INFO rather than DEBUG: this is the line somebody reads when a
      // federated entry came out emptier than they expected, and it names
      // every attribute the partner sent that this service threw away.
      log.info('federation: ' + ((record && record.fedId) || '?') + ' sent ' +
               unmapped.length + ' attribute(s) nothing maps: ' +
               unmapped.map(function (one) {
                 return one.incoming;
               }).join(', ') +
               '. They are NOT written to the directory — add a mapping on ' +
               'the relationship to keep one.');
    }
    log.debug("Leaving FederationMap.mapIncoming(). " + mapped.length +
              ' mapped, ' + unmapped.length + ' unmapped, username=' +
              who.username);
    return {
      username: who.username, usernameRaw: who.raw, usernameFrom: who.from,
      usernamePrefixed: who.prefixed,
      attributes: attributes, mapped: mapped, unmapped: unmapped, flat: flat
    };
  }
}

// The default table is built here, at load, as it always was — from static
// data, with no instance (see the header above).
FederationMap.buildDefaults(helpers.log, vcClaims.VC_ATTRIBUTES);

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when the module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<FederationMap>(
  'federation/federation_map',
  () => new FederationMap(FederationMap.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * What a foreign identity provider asserted, turned into a directory entry: the
 * attribute mapping and the username every federation protocol shares.
 *
 * A library: it registers no route.
 *
 * @namespace
 */
export = {
  FederationMap: FederationMap,
  /**
   * Installs the instance the composition root built, which the facades below
   * forward to.
   *
   * @param instance - the instance to install
   */
  installInstance: (instance: FederationMap): void => slot.install(instance),
  /**
   * Says whether the installed instance came from the root or the default.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  DEFAULT_MAP: DEFAULT_MAP,
  /**
   * Forwards to `FederationMap.relationshipMap()` on the installed instance.
   */
  relationshipMap: slot.forward('relationshipMap'),
  /**
   * Forwards to `FederationMap.flatten()` on the installed instance.
   */
  flatten: slot.forward('flatten'),
  /**
   * Forwards to `FederationMap.usernameFor()` on the installed instance.
   */
  usernameFor: slot.forward('usernameFor'),
  /**
   * Forwards to `FederationMap.mapIncoming()` on the installed instance.
   */
  mapIncoming: slot.forward('mapIncoming')
};
