// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: vc_verifier_config.ts
//
// ---------------------------------------------------------------------------
// WHAT THE BAR DOOR ASKS FOR.
//
// `vc_verifier.ts` is the Verifier — the mock relying party the pages call "The
// Bar Door", which asks a wallet for part of a credential and then checks what
// comes back. Until this file existed, what it asked for was one line:
//
//   const VP_REQUESTED_CLAIMS = (process.env.OID4VP_CLAIMS || 'given_name,family_name')...
//
// which is enough to demonstrate selective disclosure and not enough to
// exercise a wallet. The questions worth asking a wallet are "what does its
// consent screen do with fourteen claims", "what does it do when the Verifier
// asks for a claim the credential does not carry", and "what does it do when
// the request names no claims at all" — and none of them can be asked without a
// restart while the list is an environment variable.
//
// So the request is CONFIGURATION, /admin/vc-verifier-config is the page that
// sets it, and this module is where it lives. It is a LIBRARY in the sense
// dpop.js, admin_stats.js and vc_claims.ts are: it registers no route, so its
// position in the require order does not matter, and it requires only
// helpers.js, realms.js, config.js and the two other libraries below
// (vc_claims.ts and vc_configs.ts, neither of which registers anything either)
// so it cannot join a cycle. That matters here because both ends of the
// exchange read it — vc_verifier.ts early in the require order, admin.js and
// `admin-core/` late — and a require between those two in
// either direction would drag one module's routes into the router at the
// other's position, which is what `GET /admin/sts-metadata` is built by
// walking. (Since #50's R1 that is true only of what such a require LOADS
// that is still JavaScript — `common/protocol_stack.ts` registers every
// converted module's routes in its own order — but a leaf is still the
// answer that needs no such argument at all.)
//
// ---------------------------------------------------------------------------
// THE CATALOGUE IS vc_claims.ts's CATALOGUE, TURNED AROUND.
//
// That file's rows are LDAP attribute types — the issuer's side of this, where
// a claim's value is the value on the person's entry under `ou=users`. A
// Verifier cannot ask for an LDAP attribute; it asks for a CLAIM, and the two
// lists are not the same length. Six attribute rows (`street`, `l`, `st`,
// `postalCode`, `c`, `postalAddress`) are one claim, `address`, because of how
// the credential is built: `buildSdJwtVc()` makes one Disclosure per TOP-LEVEL
// claim, so `address` is one unit of disclosure and a holder cannot present the
// locality without the street. A page offering six address checkboxes would be
// offering a choice that does not exist on the wire.
//
// So the rows here are the top-level claims, each naming the attribute types
// behind it, and asking for one is asking for everything it is made of. That is
// stated on the page rather than left to be discovered from a presentation that
// disclosed more than the tester expected.
//
// ---------------------------------------------------------------------------
// A CLAIM THAT IS NOT IN THE CATALOGUE CAN STILL BE ASKED FOR, and that is the
// point rather than a loose end.
//
// The interesting negative here is a Verifier asking for something the
// credential does not carry: the wallet has to say so, and this service's own
// "Requested claims" check has to fail with the name in it. There is no other
// way to reach that state — every claim the issuer can mint is in the
// catalogue, so a selection drawn only from the catalogue can only ever produce
// requests that succeed. It is also what keeps `OID4VP_CLAIMS` honest: a name
// set there that this build does not issue is kept and marked rather than
// silently dropped, because a deployment whose configuration was quietly
// discarded at startup is worse than one whose request fails visibly.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `VcVerifierConfig` takes the logger, the settings, the per-realm
// request store and the issuer's `isSelected()` through its constructor. The
// catalogue, the formats and the store stay module-scope declarations, built
// at load as before; the class is declared above the catalogue because
// `titleFor()`, a static helper, is what builds it. Since #50's R2 the
// composition root builds the instance; every old name is a FACADE forwarding
// to it — `MAX_REQUESTED` still a getter — and a process without the root
// builds a default at load.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
// TRUST REALMS: the verifier's request below is per realm.
import realms = require('../common/realms');
import config = require('../common/config');
import vcClaims = require('./vc_claims');
import vcConfigs = require('./vc_configs');

const { VC_ATTRIBUTES } = vcClaims;
const { VCI_VCT, VCI_JWT_TYPES, VCI_CONFIG_ID, VCI_DID_CONFIG_ID,
        VCI_JWT_CONFIG_ID, VCI_MDOC_CONFIG_ID,
        VCI_LDP_CONFIG_ID, VCI_LDP_DID_CONFIG_ID } = vcConfigs;

// THE mdoc DEFAULTS (#1862): the document type and namespace this realm
// issues, which `oid4vp.expectedDoctype` and `oid4vp.mdocNamespace`
// default to as well. An ISO mobile driving licence is an operator's
// setting, on both sides.
const MDOC_DOCTYPE = 'urn:iya:sts:mdoc:identity';
const MDOC_NAMESPACE = 'urn:iya:sts:mdoc';
// The claims ISO/IEC 18013-5 (Table 5) names differently from OpenID
// Connect; every other claim is asked for as the element of its own name.
const MDOC_ELEMENTS: Record<string, string> = {
  birthdate: 'birth_date',
  address: 'resident_address'
};

// One requestable claim — see THE CATALOGUE below.
interface RequestableRow {
  claim: string;
  label: string;
  members: typeof VC_ATTRIBUTES;
  attributes: string[];
  ldpTerms: string[];
  nested?: boolean;
}

// One credential format — see THE CREDENTIAL TYPES below.
interface FormatRow {
  id: string;
  label: string;
  claimsAt: string;
  identifiedBy: string;
  identifier: string | string[];
  identifierText: string;
  selectiveDisclosure: string;
  holderBinding: string;
  configs: string[];
  what: string;
}

interface VcVerifierConfigDeps {
  log: typeof helpers.log;
  config: { value(key: string): any };
  state: { requested: string[]; format: string };
  isSelected(ldapName: unknown): boolean;
}

// The most claims one request may name. A ceiling rather than a policy: the
// selection can be POSTed as JSON by anything, and a DCQL query with ten
// thousand paths in it is a request no wallet can display and nothing here
// would enjoy logging. Well above the catalogue's own size, so the page's own
// Save can never hit it.
//
// `oid4vp.maxRequestedClaims` since 2026-09-12; the constant is the default and
// the export is a getter over the setting.
import Oid4vcProperties = require('./properties');
const MAX_REQUESTED = Oid4vcProperties.MAX_REQUESTED;

// The DCQL credential query's id, which is also the key the vp_token is a
// member of when the presentation comes back (OID4VP section 8.1). It lives
// here rather than in vc_verifier.ts because the query is built here and the
// two must be the same string: a response keyed by an id the request did not
// use is one this Verifier cannot find the presentation in.
/**
 * The DCQL credential query's id, which is also the key the `vp_token` is a
 * member of when the presentation comes back (OID4VP section 8.1).
 */
const DCQL_ID = 'identity_credential';

// A claim name this service will put in a DCQL path. Deliberately narrow: a
// JSON member name may contain almost anything, but everything the three
// credential formats here can carry is an identifier, and the one character
// worth refusing on purpose is the dot — somebody typing `address.locality`
// means a nested path, which is not what this asks for (see the header: the
// unit of disclosure is the top-level claim), and accepting it would produce a
// request for a claim named "address.locality" that no credential will ever
// carry.
const CLAIM_NAME = /^[A-Za-z_][A-Za-z0-9_-]*$/;

/**
 * What the Bar Door, this service's mock Verifier, asks a wallet for: the
 * claims requested and the default credential format, per trust realm, and the
 * DCQL query built from them.
 *
 * A library that registers no route; `/admin/vc-verifier-config` sets it.
 */
class VcVerifierConfig {
  /**
   * The default cap on how many claims may be requested.
   */
  static readonly MAX_REQUESTED = MAX_REQUESTED;
  /**
   * The DCQL credential query's id.
   */
  static readonly DCQL_ID = DCQL_ID;

  /**
   * Builds the configuration from the modules it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: VcVerifierConfigDeps) {
    deps.log.debug("Entering VcVerifierConfig.constructor().");
    deps.log.debug("Leaving VcVerifierConfig.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Returns the dependencies built from the real modules.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): VcVerifierConfigDeps {
    helpers.log.debug("Entering VcVerifierConfig.defaultDeps().");
    helpers.log.debug("Leaving VcVerifierConfig.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      state: state,
      isSelected: vcClaims.isSelected
    };
  }

  // The claim name, titled, for a row several attributes make.
  /**
   * Titles a claim name, for a row several attributes make.
   *
   * @param claimName - the claim name
   * @param log - the logger
   * @returns the title
   */
  static titleFor(claimName: unknown,
                  log: { debug(message: string): void }): string {
    log.debug("Entering VcVerifierConfig.titleFor().");
    const words = String(claimName).split('_');
    log.debug("Leaving VcVerifierConfig.titleFor().");
    return words.map((word, i) => {
      return i === 0 ? word.charAt(0).toUpperCase() + word.slice(1) : word;
    }).join(' ');
  }

  /**
   * Returns how many claims may be requested (`oid4vp.maxRequestedClaims`), or
   * the default.
   *
   * @returns the cap
   */
  maxRequested() {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifierConfig.maxRequested().");
    const count = Number(config.value('oid4vp.maxRequestedClaims'));
    log.debug("Leaving VcVerifierConfig.maxRequested().");
    return isFinite(count) && count > 0 ? Math.floor(count) : MAX_REQUESTED;
  }

  // ---------------------------------------------------------------------------
  // THE SD-JWT VC TYPE THIS VERIFIER ASKS FOR AND REQUIRES (2026-09-12).
  //
  // It was VCI_VCT, this issuer's own type, fixed. `oid4vp.expectedVct`
  // defaults to that value, so nothing changes; setting it is how the Verifier
  // is pointed at a credential another issuer mints under a type of its own —
  // which, with `oid4vp.trustedIssuerCertificates` beside it, is what makes
  // this Verifier usable for a credential this service did not issue. The DCQL
  // query's `vct_values` and the check on the way back BOTH read it, through
  // the getter on the format row below, so the question and the judgement of
  // the answer cannot come apart.
  // ---------------------------------------------------------------------------
  /**
   * Returns the SD-JWT VC type this Verifier asks for and requires
   * (`oid4vp.expectedVct`, this issuer's type by default).
   *
   * @returns the `vct`
   */
  expectedVct() {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifierConfig.expectedVct().");
    log.debug("Leaving VcVerifierConfig.expectedVct().");
    return String(config.value('oid4vp.expectedVct') || VCI_VCT);
  }

  // ---------------------------------------------------------------------------
  // THE mdoc THIS VERIFIER ASKS FOR (#935): `oid4vp.expectedDoctype` and the
  // namespace its claims are read from, `oid4vp.mdocNamespace`. Read where
  // `expectedVct()` is, by the format row's getter, so the DCQL query's
  // `doctype_value` and the check of the answer cannot come apart.
  // ---------------------------------------------------------------------------
  /**
   * Returns the mdoc document type this Verifier asks for and requires
   * (`oid4vp.expectedDoctype`).
   *
   * @returns the `docType`
   */
  expectedDoctype() {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifierConfig.expectedDoctype().");
    log.debug("Leaving VcVerifierConfig.expectedDoctype().");
    return String(config.value('oid4vp.expectedDoctype') || MDOC_DOCTYPE);
  }

  /**
   * Returns the mdoc namespace a request's claims are asked for in
   * (`oid4vp.mdocNamespace`).
   *
   * @returns the namespace
   */
  mdocNamespace() {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifierConfig.mdocNamespace().");
    log.debug("Leaving VcVerifierConfig.mdocNamespace().");
    return String(config.value('oid4vp.mdocNamespace') || MDOC_NAMESPACE);
  }

  /**
   * Returns the mdoc data element a claim is asked for as: the claim's own
   * name, except where ISO/IEC 18013-5 spells it differently.
   *
   * @param claimName - the claim name
   * @returns the element identifier
   */
  mdocElementFor(claimName: unknown) {
    const { log } = this.deps;
    log.debug("Entering VcVerifierConfig.mdocElementFor().");
    const name = String(claimName || '');
    log.debug("Leaving VcVerifierConfig.mdocElementFor().");
    return MDOC_ELEMENTS[name] || name;
  }

  /**
   * Returns the requestable row for a claim name.
   *
   * @param claimName - the claim name
   * @returns the row, or null
   */
  rowFor(claimName: unknown) {
    const { log } = this.deps;
    log.debug("Entering VcVerifierConfig.rowFor().");
    log.debug("Leaving VcVerifierConfig.rowFor().");
    return BY_CLAIM.get(String(claimName || '')) || null;
  }

  // Which of the attributes behind a claim the ISSUER is currently configured
  // to put in a credential (/admin/vc, vc_claims.ts's selection). Asked by the
  // page and answered here rather than there, so that admin.js keeps rendering
  // and deciding nothing: "you are asking for a claim this issuer is not
  // currently minting" is a statement about two configurations, and both of
  // them live on this side.
  /**
   * Says which of the attributes behind a claim the issuer is currently
   * configured to put in a credential.
   *
   * @param claimName - the claim name
   * @returns `{ known, carried, missing }`
   */
  carriedNow(claimName: unknown) {
    const { log, isSelected } = this.deps;
    log.debug("Entering VcVerifierConfig.carriedNow().");
    const row = this.rowFor(claimName);
    if (!row) {
      log.debug("Leaving VcVerifierConfig.carriedNow().");
      return { known: false, carried: [], missing: [] };
    }
    const carried = [];
    const missing = [];
    row.members.forEach((attribute) => {
      if (isSelected(attribute.ldap)) {
        carried.push(attribute.ldap);
      } else {
        missing.push(attribute.ldap);
      }
    });
    log.debug("Leaving VcVerifierConfig.carriedNow().");
    return { known: true, carried: carried, missing: missing };
  }

  // One format by its id, with ONE piece of tolerance that is not cosmetic: a
  // space is read as a plus. `dc+sd-jwt` is a format id containing the one
  // character a query string spells a space with, so `?format=dc+sd-jwt`
  // reaches a handler as "dc sd-jwt" — every link that names that format has to
  // percent-encode it, and the ones on the bar door did not. That was invisible
  // while an unrecognised format fell back to a constant that happened to be
  // this one; it stopped being invisible the moment the fallback became
  // configuration, since a button saying "present an SD-JWT VC" would have
  // asked for whatever the default was. The links are fixed AND this accepts
  // the un-encoded spelling, because a QR code somebody saved, or a wallet that
  // built the link itself, is not something this service can go back and
  // correct.
  /**
   * Returns a format row by id, reading a space as a plus so an unencoded
   * `dc+sd-jwt` is found.
   *
   * @param id - the format id
   * @returns the row, or undefined
   */
  formatById(id: unknown) {
    const { log } = this.deps;
    log.debug("Entering VcVerifierConfig.formatById().");
    const wanted = String(id == null ? '' : id).trim().split(' ').join('+');
    log.debug("Leaving VcVerifierConfig.formatById().");
    return FORMATS.filter((format) => {
      return format.id === wanted;
    })[0] || null;
  }

  // ---------------------------------------------------------------------------
  // The state: per realm and persisted — see `state` below.
  // ---------------------------------------------------------------------------
  private parseNames(value: unknown) {
    const { log } = this.deps;
    log.debug("Entering VcVerifierConfig.parseNames().");
    if (Array.isArray(value)) {
      log.debug("Leaving VcVerifierConfig.parseNames().");
      return value.map((name) => {
        return String(name == null ? '' : name).trim();
      });
    }
    log.debug("Leaving VcVerifierConfig.parseNames().");
    return String(value == null ? '' : value).split(/[\s,]+/)
      .map((name) => { return name.trim(); });
  }

  // What the process started with: OID4VP_CLAIMS if it is set, and the two
  // claims this Verifier asked for before this page existed if it is not. Kept
  // as the target of Reset rather than the catalogue's defaults, so that a
  // deployment that configured the variable gets ITS list back and not somebody
  // else's. A FUNCTION, because oid4vp.claims is settable at runtime: Reset has
  // to mean "back to what this deployment configured", and a constant captured
  // at require time would mean "back to what it configured when the process
  // started" — which stops being the same sentence the moment /admin/config is
  // used. It returns a fresh array each call, so no caller can mutate it.
  /**
   * Returns the claims requested when the process started, which Reset goes
   * back to: `oid4vp.claims`, or the two this Verifier always asked for.
   *
   * @returns a fresh array of claim names
   */
  defaultRequested() {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifierConfig.defaultRequested().");
    log.debug("Leaving VcVerifierConfig.defaultRequested().");
    return this.parseNames(config.value('oid4vp.claims'))
      .filter((name) => { return name !== ''; });
  }

  /**
   * Returns the claims requested in the ambient realm.
   *
   * @returns a copy of the claim names
   */
  requestedClaims() {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.requestedClaims().");
    log.debug("Leaving VcVerifierConfig.requestedClaims().");
    return state.requested.slice();
  }

  // The requested claims with what the page needs to describe each: the
  // catalogue row where there is one, and the fact that there is not where
  // there is not.
  /**
   * Returns the requested claims with what the page needs to describe each.
   *
   * @returns `{ claim, inCatalogue, label, ... }` rows
   */
  requestedRows() {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.requestedRows().");
    log.debug("Leaving VcVerifierConfig.requestedRows().");
    return state.requested.map((name) => {
      const row = this.rowFor(name);
      return { claim: name, inCatalogue: !!row, label: row ? row.label : '',
               row: row };
    });
  }

  /**
   * Says whether a claim is requested.
   *
   * @param claimName - the claim name
   * @returns true when it is
   */
  isRequested(claimName: unknown) {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.isRequested().");
    log.debug("Leaving VcVerifierConfig.isRequested().");
    return state.requested.indexOf(String(claimName || '')) >= 0;
  }

  // Install a whole selection at once. Returns the errors rather than throwing,
  // because the caller is a form handler that has to redisplay them — the same
  // contract vc_claims.setSelection() and admin_stats.setClaimSet() have.
  //
  // The ORDER of what comes back is the catalogue's, with anything not in the
  // catalogue after it in the order it was given. The order reaches the DCQL
  // query and therefore the wallet's consent screen, and a list that reordered
  // itself because somebody unticked and reticked a box would look like a
  // different request to anything diffing them.
  /**
   * Installs a whole selection of requested claims, in the catalogue's order;
   * errors are returned, not thrown.
   *
   * @param names - the claim names
   * @returns `{ ok: true, requested, added, removed }`, or `{ ok: false, errors
   *   }`
   */
  setRequested(names: any) {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.setRequested(). " +
              (names || []).length + " name(s) offered.");
    const errors = [];
    const wanted = [];
    const seen = new Set();
    this.parseNames(names).forEach((name) => {
      if (name === '') {
        return;
      }
      if (!CLAIM_NAME.test(name)) {
        errors.push('"' + name + '" is not a claim name this service will ' +
                    'put ' +
                    'in a DCQL path. Letters, digits, hyphen and underscore, ' +
                    'starting with a letter or an underscore — and no dots, ' +
                    'because the unit of disclosure is the top-level claim ' +
                        'and ' +
                    'a nested path would name a claim no credential here ' +
                    'carries.');
        return;
      }
      if (seen.has(name)) {
        // Silently, because a duplicate is not a mistake worth an error
        // message: two identical DCQL paths would be one request asking for the
        // same claim twice.
        return;
      }
      seen.add(name);
      wanted.push(name);
    });
    if (wanted.length > this.maxRequested()) {
      errors.push('That is ' + wanted.length + ' claims; at most ' +
                  this.maxRequested() + ' may be requested at once.');
    }
    if (errors.length) {
      log.debug("Leaving VcVerifierConfig.setRequested(). " + errors.length +
                " error(s); nothing changed.");
      return { ok: false, errors: errors };
    }
    const inCatalogue = REQUESTABLE
      .filter((row) => { return seen.has(row.claim); })
      .map((row) => { return row.claim; });
    const extras = wanted.filter((name) => { return !this.rowFor(name); });
    const before = state.requested;
    state.requested = inCatalogue.concat(extras);
    const added = state.requested.filter((
        name) => { return before.indexOf(name) < 0; });
    const removed = before.filter((name) => {
      return state.requested.indexOf(name) < 0;
    });
    log.info('oid4vp: the Verifier now asks for ' +
             (state.requested.join(', ') || '(no ' +
        'claims at all)') +
             '. Added: ' + (added.join(', ') || 'nothing') + '. Removed: ' +
             (removed.join(', ') || 'nothing') + '.');
    log.debug("Leaving VcVerifierConfig.setRequested(). " +
              state.requested.length + " claim(s) requested.");
    return { ok: true, requested: this.requestedClaims(), added: added,
             removed: removed };
  }

  /**
   * Adds one claim to the request.
   *
   * @param name - the claim name
   * @returns `setRequested()`'s result
   */
  addRequested(name: unknown) {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.addRequested(). name=" + name);
    const wanted = String(name == null ? '' : name).trim();
    if (wanted === '') {
      log.debug("Leaving VcVerifierConfig.addRequested(). Nothing was typed.");
      return { ok: false, errors: ['Type the name of a claim to ask for.'] };
    }
    if (this.isRequested(wanted)) {
      log.debug("Leaving VcVerifierConfig.addRequested(). Already asked for.");
      return { ok: false,
               errors: ['This Verifier already asks for "' + wanted + '".'] };
    }
    const result = this.setRequested(state.requested.concat([wanted]));
    log.debug("Leaving VcVerifierConfig.addRequested(). ok=" + result.ok);
    return result;
  }

  /**
   * Removes one claim from the request.
   *
   * @param name - the claim name
   * @returns `setRequested()`'s result
   */
  removeRequested(name: unknown) {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.removeRequested(). name=" + name);
    const wanted = String(name == null ? '' : name).trim();
    if (!this.isRequested(wanted)) {
      log.debug("Leaving VcVerifierConfig.removeRequested(). Not in the list.");
      return { ok: false,
               errors: ['This Verifier does not ask for "' + wanted + '".'] };
    }
    const result = this.setRequested(state.requested.filter(
        (claim) => { return claim !== wanted; }));
    log.debug("Leaving VcVerifierConfig.removeRequested(). ok=" + result.ok);
    return result;
  }

  /**
   * Resets the request to `defaultRequested()`.
   *
   * @returns `setRequested()`'s result
   */
  resetRequested() {
    const { log } = this.deps;
    log.debug("Entering VcVerifierConfig.resetRequested().");
    const result = this.setRequested(this.defaultRequested());
    log.debug("Leaving VcVerifierConfig.resetRequested(). ok=" + result.ok);
    return result;
  }

  /**
   * Returns the default credential format of the ambient realm.
   *
   * @returns the format id
   */
  defaultFormatId() {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.defaultFormatId().");
    log.debug("Leaving VcVerifierConfig.defaultFormatId().");
    return state.format;
  }

  /**
   * Sets the default credential format of the ambient realm.
   *
   * @param id - the format id
   * @returns `{ ok: true, format }`, or `{ ok: false, ... }` for an unknown
   *   format
   */
  setDefaultFormat(id: unknown) {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.setDefaultFormat(). id=" + id);
    const format = this.formatById(id);
    if (!format) {
      log.debug("Leaving VcVerifierConfig.setDefaultFormat(). No such format.");
      return { ok: false,
               errors: ['There is no credential format called "' + id + '". ' +
                                   'The four ' +
                                   'are: ' + FORMAT_IDS.join(', ') + '.'] };
    }
    state.format = format.id;
    log.info('oid4vp: a request that does not name a format now asks for ' +
             format.id + '.');
    log.debug("Leaving VcVerifierConfig.setDefaultFormat(). format=" +
              format.id);
    return { ok: true, format: format.id };
  }

  // The format a request is for: what was asked for where that is one of the
  // three, and the configured default otherwise. One function rather than the
  // ternary chain this replaced, because "anything unrecognised falls back" was
  // written out in three places and the fallback is now configuration rather
  // than a constant.
  /**
   * Returns the format a request is for: the one asked for when it is one of
   * the three, else the configured default.
   *
   * @param wanted - the format asked for
   * @returns the format id
   */
  formatOf(wanted: unknown) {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.formatOf().");
    const format = this.formatById(wanted);
    log.debug("Leaving VcVerifierConfig.formatOf().");
    return format ? format.id : state.format;
  }

  // ---------------------------------------------------------------------------
  // The DCQL claims array, which is where the four formats stop agreeing.
  //
  // dc+sd-jwt ["given_name"] claims are top-level jwt_vc_json
  // ["credentialSubject","given_name"] claims are in the subject ldp_vc
  // ["credentialSubject","birthDate"] ...under the term the
  //                                                     vendored JSON-LD
  //                                                     context defines, which
  //                                                     is not the OIDC claim
  //                                                     name
  // mso_mdoc ["org.iso.18013.5.1","birth_date"] ...a data element of a
  //                                              namespace (#935), under
  //                                              ISO/IEC 18013-5's name
  //
  // That third line is the one that used to be wrong. Both W3C formats were
  // given the OIDC claim name, which coincides for `given_name` and
  // `family_name` — the only two claims this Verifier could ask for before this
  // page existed — and does not for `birthdate` (`birthDate` in the context) or
  // for `address`, which is not a term at all: an ldp_vc credential carries
  // `streetAddress`, `locality`, `region` and `country` flat, because that is
  // how the context defines them.
  //
  // A claim with no term in that context is DROPPED from an ldp_vc query rather
  // than asked for under a name the credential cannot carry. Dropped and
  // stated: ldpOmitted() is what the page and the Verifier's own text say it
  // with, since a request that silently asked for less than the page showed
  // would make selective disclosure look broken in the one format whose
  // selective disclosure is the most interesting thing about it.
  // ---------------------------------------------------------------------------
  private pathsFor(format: any, claimName: string) {
    const { log } = this.deps;
    log.debug("Entering VcVerifierConfig.pathsFor().");
    if (format.claimsAt === 'top') {
      log.debug("Leaving VcVerifierConfig.pathsFor().");
      return [[claimName]];
    }
    // An mdoc's claim is a data element in a namespace (OpenID4VP 1.0
    // Appendix B.2.3): `[namespace, element]`, always two (#935).
    if (format.claimsAt === 'mdoc') {
      log.debug("Leaving VcVerifierConfig.pathsFor(). An mdoc element.");
      return [[this.mdocNamespace(), this.mdocElementFor(claimName)]];
    }
    if (format.claimsAt !== 'ldp') {
      log.debug("Leaving VcVerifierConfig.pathsFor().");
      return [['credentialSubject', claimName]];
    }
    const row = this.rowFor(claimName);
    if (!row) {
      // Not in the catalogue, so there is nothing to translate it to. Asked for
      // as written, under credentialSubject: this is the "ask for a claim that
      // is not there" case, and the honest thing is to ask for exactly what was
      // typed.
      log.debug("Leaving VcVerifierConfig.pathsFor().");
      return [['credentialSubject', claimName]];
    }
    log.debug("Leaving VcVerifierConfig.pathsFor().");
    return row.ldpTerms.map((term) => {
      return ['credentialSubject', term];
    });
  }

  // The whole DCQL query (OID4VP section 6), built HERE rather than in the
  // Verifier so that the console's preview and the request a wallet receives
  // cannot be two implementations that drift. vc_verifier.ts's vpDcqlQuery() is
  // now the caller that logs the artifact and nothing else.
  /**
   * Builds the whole DCQL query (OID4VP section 6), the one the console
   * previews and a wallet receives.
   *
   * @param formatId - the credential format
   * @returns `{ credentials: [ ... ] }`
   */
  dcqlQuery(formatId?: unknown) {
    const { log } = this.deps;
    log.debug("Entering VcVerifierConfig.dcqlQuery(). format=" + formatId);
    const wanted = this.formatOf(formatId);
    const format = this.formatById(wanted);
    const credential: Record<string, any> = {
      id: DCQL_ID,
      format: wanted,
      // An SD-JWT VC is identified by its vct, a W3C VC by its type array — and
      // type_values is an array OF ARRAYS, each entry a complete type set that
      // would satisfy the query. ldp_vc is named exactly as jwt_vc_json is:
      // what differs between those two is how the credential is SECURED, not
      // how it is named.
      meta: format.claimsAt === 'top'
        ? { vct_values: [format.identifier] }
        : format.claimsAt === 'mdoc'
          // Appendix B.2.3: one docType, a string, not a list (#935).
          ? { doctype_value: format.identifier }
          : { type_values: [format.identifier] }
    };
    // A BARE bbs-2023 DERIVED PROOF BINDS NO HOLDER (#38's follow-ups), and
    // the bar door still accepts one, so its ldp_vc query says so rather than
    // leaving DCQL's default — holder binding REQUIRED — to promise something
    // the door does not check. A wallet may still answer with a
    // VerifiablePresentation and a Data Integrity proof, which is verified
    // when it comes; a sign-in's query leaves the default and requires it.
    if (wanted === 'ldp_vc') {
      credential.require_cryptographic_holder_binding = false;
    }
    const claims = this.dcqlClaims(wanted);
    // An EMPTY claims array is not the same request as no claims member at all,
    // and the difference is the reason this is an `if` rather than an
    // assignment: DCQL reads an absent `claims` as "the whole credential",
    // which is the opposite of what this Verifier is for — so a configuration
    // naming no claims sends no member, and every page that shows this says so
    // in as many words rather than printing an empty list.
    // AN ldp_vc IS ASKED FOR ITS STATUS (#165). A bbs-2023 derived proof
    // discloses only what the query names, and the `credentialStatus`
    // entries are part of what this issuer signed: a query that did not name
    // them let a conforming wallet leave them out, and a revoked credential
    // passed by not being asked. The Verifier refuses one without them
    // (STS-VC-0089), so the query asks — and asks even where no claim is
    // configured, because a query of the status alone is still a narrower
    // one than the whole credential. The JOSE formats are not asked: this
    // issuer puts `status` (and a jwt_vc_json's `credentialStatus`) in the
    // signed payload in the clear, and a foreign SD-JWT VC whose `status`
    // sits in a Disclosure the holder withheld is refused as naming none.
    if (wanted === 'ldp_vc') {
      claims.push({ path: ['credentialStatus'] });
    }
    if (claims.length) {
      credential.claims = claims;
    }
    log.debug("Leaving VcVerifierConfig.dcqlQuery(). " + claims.length + " " +
              "path(s) as " + wanted +
              ".");
    return { credentials: [credential] };
  }

  // The paths ONE claim takes in one format, by name rather than by row — what
  // the console's table draws, and the reason it can draw a column headed "DCQL
  // path" at all: a path is not a property of the claim, it is a property of
  // the claim AND the format, and a column that quietly picked one format would
  // be wrong two-thirds of the time.
  /**
   * Returns the DCQL paths one claim takes in one format.
   *
   * @param formatId - the credential format
   * @param claimName - the claim name
   * @returns the paths
   */
  dcqlPathsFor(formatId: unknown, claimName: unknown) {
    const { log } = this.deps;
    log.debug("Entering VcVerifierConfig.dcqlPathsFor().");
    const format = this.formatById(this.formatOf(formatId));
    log.debug("Leaving VcVerifierConfig.dcqlPathsFor().");
    return this.pathsFor(format, String(claimName || ''));
  }

  /**
   * Returns the DCQL `claims` of the requested claims in one format.
   *
   * @param formatId - the credential format, or the default
   * @returns the claim queries
   */
  dcqlClaims(formatId: unknown) {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.dcqlClaims(). format=" + formatId);
    const format = this.formatById(formatId) || this.formatById(state.format);
    const out = [];
    state.requested.forEach((claimName) => {
      this.pathsFor(format, claimName).forEach((path) => {
        out.push({ path: path });
      });
    });
    log.debug("Leaving VcVerifierConfig.dcqlClaims(). " + out.length + " " +
              "path(s) for " +
        state.requested.length + " claim(s).");
    return out;
  }

  // The requested claims an ldp_vc query cannot carry: in the catalogue, and
  // with no term in the vendored context. Not the same as "unknown" — an
  // unknown claim is asked for as written (see pathsFor), because that is the
  // negative somebody configured on purpose.
  /**
   * Returns the requested claims an `ldp_vc` query cannot carry: in the
   * catalogue with no term in the vendored context.
   *
   * @returns the claim names
   */
  ldpOmitted() {
    const { log, state } = this.deps;
    log.debug("Entering VcVerifierConfig.ldpOmitted().");
    log.debug("Leaving VcVerifierConfig.ldpOmitted().");
    return state.requested.filter((claimName) => {
      const row = this.rowFor(claimName);
      return !!row && row.ldpTerms.length === 0;
    });
  }
}

// ---------------------------------------------------------------------------
// THE CATALOGUE, derived rather than written out.
//
// Written out, it would be a second list of claim names to keep in step with
// vc_claims.ts's, and the failure when they drifted would be silent: the
// Verifier would ask for a claim the issuer stopped minting, or stop offering
// one it started minting, and either way the page would look right. So it is
// grouped out of that file's rows, and a claim added there appears here with no
// edit at all.
//
// Per row:
//   claim      the claim name, which is what a DCQL path names
//   label      what the page calls it — the attribute's own label where one
//              attribute makes the claim, and the claim name titled where several
//              do (`address`), because "Street address" would be a lie on a row
//              that also carries the locality and the country
//   members    the vc_claims.ts rows behind it, in that file's order
//   attributes the LDAP attribute types, for the page's schema column
//   ldpTerms   the JSON-LD terms this claim becomes in an ldp_vc credential, which
//              is where the three formats stop agreeing — see FORMATS below
// ---------------------------------------------------------------------------
/**
 * The claims a Verifier may request, grouped from `vc_claims.ts`'s catalogue:
 * each with its label, member rows, LDAP attributes and JSON-LD terms.
 */
const REQUESTABLE: RequestableRow[] = [];
const BY_CLAIM = new Map<string, RequestableRow>();
VC_ATTRIBUTES.forEach(function (attribute) {
  const name = attribute.claim[0];
  let row = BY_CLAIM.get(name);
  if (!row) {
    row = { claim: name, label: '', members: [], attributes: [], ldpTerms: [] };
    BY_CLAIM.set(name, row);
    REQUESTABLE.push(row);
  }
  row.members.push(attribute);
  row.attributes.push(attribute.ldap);
  if (attribute.ldpTerm) {
    row.ldpTerms.push(attribute.ldpTerm);
  }
});
REQUESTABLE.forEach(function (row) {
  row.label = row.members.length === 1 ? row.members[0].label :
              VcVerifierConfig.titleFor(row.claim, helpers.log);
  // Whether this claim is an object assembled from several attributes. The page
  // shows it, because "asking for `address` gets you all six of these" is the
  // one thing about this table that is not obvious from looking at it.
  row.nested = row.members.length > 1;
});

// ---------------------------------------------------------------------------
// THE CREDENTIAL TYPES A WALLET MAY SUBMIT.
//
// One request asks for ONE of these, because a presentation cannot convert
// between formats: a wallet holding a jwt_vc_json credential has nothing to
// answer a dc+sd-jwt query with, and the honest failure is that it says so. The
// three differ in the two ways DCQL cares about and in a third that decides
// what the whole exchange is worth:
//
//   how the credential is IDENTIFIED   an SD-JWT VC by its `vct` (meta.vct_values),
//                                      a W3C VC by its type array
//                                      (meta.type_values, an array OF ARRAYS —
//                                      each entry a complete set that satisfies
//                                      the query)
//   where the CLAIMS live              the top level of the payload for
//                                      dc+sd-jwt, under `credentialSubject` for
//                                      both W3C formats — and for ldp_vc under a
//                                      DIFFERENT SPELLING again, because the
//                                      credential is JSON-LD and only the terms
//                                      the vendored context defines may appear
//   whether anything can be WITHHELD   per-claim Disclosures for dc+sd-jwt, a
//                                      re-randomised BBS derived proof for
//                                      ldp_vc, and nothing at all for
//                                      jwt_vc_json, whose holder hands over the
//                                      whole credentialSubject or nothing
//
// The identifying VALUES are not configurable ON THIS PAGE. They are what this
// service's own issuer mints (vc_configs.ts), and a Verifier asking for a vct
// nobody here issues would be a request no wallet in this stack could ever
// satisfy — a negative worth having, but one that belongs to configuration
// rather than to a text box on this page. The SD-JWT VC one became a SETTING
// on 2026-09-12 (`oid4vp.expectedVct`, defaulting to this issuer's type) so
// that the Verifier can be pointed at another issuer's credential; see
// expectedVct() above. The two W3C type lists are still this issuer's.
// ---------------------------------------------------------------------------
/**
 * The four credential formats a request may be for, each with where its claims
 * sit and how the credential is identified.
 */
const FORMATS: FormatRow[] = [
  { id: 'dc+sd-jwt', label: 'SD-JWT VC', claimsAt: 'top',
    identifiedBy: 'meta.vct_values',
    get identifier() {
      helpers.log.debug("Entering identifier().");
      helpers.log.debug("Leaving identifier().");
      return slot.get().expectedVct();
    },
    get identifierText() {
      helpers.log.debug("Entering identifierText().");
      helpers.log.debug("Leaving identifierText().");
      return slot.get().expectedVct();
    },
    selectiveDisclosure: 'per claim, by withholding Disclosures',
    holderBinding: 'Key Binding JWT signed by the credential\'s cnf key',
    configs: [VCI_CONFIG_ID, VCI_DID_CONFIG_ID],
    what: 'The default, and one of the two whose selective disclosure ' +
          'is per claim (an mdoc\'s is per element): the holder sends the ' +
          'issuer-signed JWT ' +
          'plus one Disclosure per claim it chooses to reveal, and a Key ' +
          'Binding JWT over exactly those bytes.' },
  { id: 'jwt_vc_json', label: 'JWT VC (W3C, JOSE-secured)',
    claimsAt: 'credentialSubject',
    identifiedBy: 'meta.type_values', identifier: VCI_JWT_TYPES,
    identifierText: VCI_JWT_TYPES.join(', '),
    selectiveDisclosure: 'none — the whole credentialSubject is presented',
    holderBinding: 'a Verifiable Presentation JWT signed by the ' +
                   'credential\'s cnf key',
    configs: [VCI_JWT_CONFIG_ID],
    what: 'The same facts with NO selective disclosure. Asking for two ' +
          'claims still gets every claim the credential carries, and this ' +
          'Verifier says so on the result rather than counting the extras as ' +
          'a failure — the holder had no way to send less.' },
  { id: 'ldp_vc', label: 'LDP VC (W3C, Data Integrity, bbs-2023)',
    claimsAt: 'ldp',
    identifiedBy: 'meta.type_values', identifier: VCI_JWT_TYPES,
    identifierText: VCI_JWT_TYPES.join(', '),
    selectiveDisclosure: 'per canonical statement, and unlinkable between ' +
                         'presentations',
    holderBinding: 'none from the derived proof, which binds this ' +
                   'request\'s nonce only; a VerifiablePresentation with a ' +
                   'Data Integrity proof (challenge and domain) by the ' +
                   'did:jwk the credential names, which a sign-in requires',
    configs: [VCI_LDP_CONFIG_ID, VCI_LDP_DID_CONFIG_ID],
    what: 'Signed over canonicalized JSON-LD, so a claim can only be asked ' +
          'for by a term the vendored context defines — several claims below ' +
          'have none and are dropped from an ldp_vc query rather than asked ' +
          'for under a name that would fail canonicalization.' },
  // #935, issued since #1862: IdentityCredentialMdoc. A foreign mdoc
  // still chains to oid4vp.mdocTrustAnchors; this realm's own IACA is
  // appended once it has been minted.
  { id: 'mso_mdoc', label: 'ISO mdoc (ISO/IEC 18013-5)',
    claimsAt: 'mdoc',
    identifiedBy: 'meta.doctype_value',
    get identifier() {
      helpers.log.debug("Entering identifier().");
      helpers.log.debug("Leaving identifier().");
      return slot.get().expectedDoctype();
    },
    get identifierText() {
      helpers.log.debug("Entering identifierText().");
      helpers.log.debug("Leaving identifierText().");
      return slot.get().expectedDoctype();
    },
    selectiveDisclosure: 'per data element, each salted and digested in ' +
                         'the issuer-signed Mobile Security Object',
    holderBinding: 'a device signature by the MSO\'s device key over the ' +
                   'session transcript, which binds this request\'s ' +
                   'client_id, nonce, response URI and encryption key',
    configs: [VCI_MDOC_CONFIG_ID],
    what: 'A document this realm issues (IdentityCredentialMdoc), or ' +
          'another issuer\'s whose document signer chains to ' +
          'oid4vp.mdocTrustAnchors. Each requested claim is a data ' +
          'element of oid4vp.mdocNamespace, and the wallet discloses ' +
          'only those.' }
];

/**
 * The four credential format ids.
 */
const FORMAT_IDS = FORMATS.map(function (format) { return format.id; });

// PER TRUST REALM, both of them. What a verifier asks a wallet to present, and
// in which credential format, is a decision a realm makes for itself — and the
// verifier client id is already realm-distinct (realms.js seeds it), so a
// shared request would be one verifier's question asked under several names.
// `realms.obj(factory)` is a plain object per realm, so the reads and the
// reassignments below work exactly as the two bindings they replaced did.
const state = realms.obj(function () {
  // The instance is installed (or built as the default) before any realm
  // asks for this.
  return { requested: slot.get().defaultRequested(),
           format: 'dc+sd-jwt' };
}, { persist: 'vc_verifier_config.state' });

// The default credential format: what a verification asks for when its start
// does not name one. A start that names one is unaffected by this — which is deliberate, since a page
// offering "present an SD-JWT VC" that asked for something else would be lying
// in the one place a reader is most likely to trust it.

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when the module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<VcVerifierConfig>(
  'oid4vc/vc_verifier_config',
  () => new VcVerifierConfig(VcVerifierConfig.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * What the Bar Door, the mock Verifier, asks a wallet for, and the DCQL query
 * built from it.
 *
 * @namespace
 */
export = {
  VcVerifierConfig: VcVerifierConfig,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: VcVerifierConfig): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  DCQL_ID: DCQL_ID,
  REQUESTABLE: REQUESTABLE,
  FORMATS: FORMATS,
  FORMAT_IDS: FORMAT_IDS,
  /**
   * How many claims may be requested now (`oid4vp.maxRequestedClaims`).
   *
   * @returns the cap
   */
  get MAX_REQUESTED() {
    helpers.log.debug("Entering MAX_REQUESTED().");
    helpers.log.debug("Leaving MAX_REQUESTED().");
    return slot.get().maxRequested();
  },
  expectedVct: slot.forward('expectedVct'),
  expectedDoctype: slot.forward('expectedDoctype'),
  mdocNamespace: slot.forward('mdocNamespace'),
  mdocElementFor: slot.forward('mdocElementFor'),
  defaultRequested: slot.forward('defaultRequested'),
  rowFor: slot.forward('rowFor'),
  carriedNow: slot.forward('carriedNow'),
  formatById: slot.forward('formatById'),
  formatOf: slot.forward('formatOf'),
  defaultFormatId: slot.forward('defaultFormatId'),
  setDefaultFormat: slot.forward('setDefaultFormat'),
  requestedClaims: slot.forward('requestedClaims'),
  requestedRows: slot.forward('requestedRows'),
  isRequested: slot.forward('isRequested'),
  setRequested: slot.forward('setRequested'),
  addRequested: slot.forward('addRequested'),
  removeRequested: slot.forward('removeRequested'),
  resetRequested: slot.forward('resetRequested'),
  dcqlClaims: slot.forward('dcqlClaims'),
  dcqlPathsFor: slot.forward('dcqlPathsFor'),
  dcqlQuery: slot.forward('dcqlQuery'),
  ldpOmitted: slot.forward('ldpOmitted')
};
