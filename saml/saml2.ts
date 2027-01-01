// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: saml2.ts
//
// ---------------------------------------------------------------------------
// SAML 2.0 assertions: building one, signing it, and encrypting it.
//
// Separate from wstrust.ts because a SAML assertion is not a WS-Trust concept —
// WS-Trust merely carries one. These three functions are what a SAML 2.0
// implementation owes anyone who asks for a token in that format, and the
// debugger's SAML pages verify their output against an independent reading of
// the specification.
//
// The signature is an enveloped XML Signature over the Assertion with an
// exclusive canonicalization, and the encryption is XML Encryption with an
// AES-256-CBC content key wrapped with RSA-OAEP. Both are what Keycloak and
// ADFS produce, which is the point: the debugger's response pages have to cope
// with what real identity providers send.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `Saml2Assertions` takes helpers (the logger, the artifact log, the
// signing-key view and the XML helpers), `common/crypto.js`, `config`, the
// error-code registry, the statistics register and this directory's two
// libraries through its constructor. Since #50's R2 the composition root
// builds the instance; the module's old names are FACADES forwarding to it,
// for `wsfed.ts`, `wstrust.ts`, `saml2_sso.ts` and the other unconverted
// modules that require it, and a process without the root builds a default
// at load.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
// ---------------------------------------------------------------------------
// EVERY SIGNATURE AND EVERY CIPHER IN THIS SERVICE IS IN ONE MODULE SINCE
// 2026-08-27, and this file is where two of the four families used to live.
//
// The SIGNING moved out to `common/crypto.js`, over
// `common/crypto_impl/xmldsig.js` (this service's own since #363), so both
// ends of a SAML exchange canonicalize with the same code — see
// `common/crypto.js` for why that is worth having. The ENCRYPTION moved
// with it unchanged, code and comments both: it was already one implementation
// with two callers, and what it has that a shared one did not is the diagnosis
// a mock exists to give. It is re-exported at the bottom of this file, so
// `ws-trust/wstrust.ts` and everything else that took `encryptAssertion` from
// here still does.
// ---------------------------------------------------------------------------
import stsCrypto = require('../common/crypto');
import config = require('../common/config');
// #523: the one name this service issues under, in one place (a library).
import IssuerNames = require('../common/issuer_names');
// The error-code registry, a leaf; the signing failure below is tagged with its
// code.
import errorCodes = require('../common/error_codes');
// The custom attributes an admin configured, and the register every assertion
// is counted in. A library (rule 3b): it registers no route, and nothing it
// requires requires this file, so it cannot join a cycle with this file.
import stats = require('../common/admin_stats');
// The configured signature and canonicalization algorithms, and the one reading
// of how a session authenticated. Both LIBRARIES in this directory that
// register nothing and require only common/ leaves, so neither can join a
// cycle with this file. See each one's header.
import AssertionSubject = require('./assertion_subject');
import documentSettings = require('./document_settings');
import authnContext = require('./authn_context');
// The vocabularies and the assertion's order are the model's (#1579):
// `models/saml/saml2.tsp`. A leaf.
import SamlModel = require('./saml_model');
// What a signature that could not be made is thrown as (#1865). A leaf.
import SigningFailure = require('./signing_failure');
import cellLocator = require('../common/cell_locator');
/**
 * The XML Encryption content ciphers, `common/crypto.js`'s table.
 */
const BLOCK_CIPHERS = stsCrypto.BLOCK_CIPHERS;
/**
 * The XML Encryption key transports, `common/crypto.js`'s table.
 */
const KEY_TRANSPORTS = stsCrypto.KEY_TRANSPORTS;

// The options buildSamlAssertion() takes; see the note above that method.
// One <Attribute>, as the callers spell it.
interface AttributeRow {
  name: string;
  nameFormat?: string;
  // The X.500/LDAP attribute profile's LDAP name beside an OID Name (#189).
  friendlyName?: string;
  value?: unknown;
  values?: unknown[];
}

interface BuildOptions {
  authnContextClassRef?: string;
  attributes?: AttributeRow[];
  nameIdFormat?: string;
  nameIdValue?: string | null;
  subjectConfirmation?: { recipient?: string; inResponseTo?: string;
                          notOnOrAfter?: string } | null;
  sessionIndex?: string;
  authnInstant?: string;
  issuer?: string;
  sign?: boolean;
  attributeQuery?: boolean;
  nameQualifier?: string;
  spNameQualifier?: string;
  // #186: the parties that acted, least to most recent.
  delegates?: Array<{ nameId: string; format?: string;
                      instant?: string }>;
  // #483: the application whose claim settings govern the custom
  // attributes, when the audience is not its identifier (a WS-Trust
  // AppliesTo).
  application?: string;
  // Said in an attribute: assertion_subject.ts.
  unverifiedSubject?: boolean;
  [member: string]: unknown;
}

interface Saml2AssertionsDeps {
  helpers: typeof helpers;
  stsCrypto: typeof stsCrypto;
  config: typeof config;
  errorCodes: typeof errorCodes;
  stats: typeof stats;
  documentSettings: typeof documentSettings;
  authnContext: typeof authnContext;
}

/**
 * SAML 2.0 assertions: building one, signing it and encrypting it, for
 * WS-Trust, WS-Federation and the Web Browser SSO profile.
 */
class Saml2Assertions {
  /**
   * Builds an instance over the modules it depends on.
   *
   * @param deps - the helpers, settings, crypto, the document settings, the
   * authentication context and the statistics
   */
  constructor(private readonly deps: Saml2AssertionsDeps) {
    deps.helpers.log.debug("Entering Saml2Assertions.constructor().");
    deps.helpers.log.debug("Leaving Saml2Assertions.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): Saml2AssertionsDeps {
    helpers.log.debug("Entering Saml2Assertions.defaultDeps().");
    helpers.log.debug("Leaving Saml2Assertions.defaultDeps().");
    return {
      helpers: helpers,
      stsCrypto: stsCrypto,
      config: config,
      errorCodes: errorCodes,
      stats: stats,
      documentSettings: documentSettings,
      authnContext: authnContext
    };
  }

  // Sign a SAML assertion enveloped (signature after Issuer), like the parent
  // project's api/server.js.
  /**
   * Signs a SAML assertion with an enveloped XML Signature placed after its
   * `<Issuer>`, with the realm's configured algorithms.
   *
   * @param xml - the assertion
   * @returns the signed assertion
   */
  signAssertion(xml: string): string {
    const { stsCrypto } = this.deps;
    const { log, logArtifact } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.signAssertion().");
    logArtifact('SAML assertion', 'before signing', xml);
    // AFTER the <Issuer>, which is where the SAML 2.0 schema puts a signature
    // on an assertion. The reference is worked out from the root's own `ID` by
    // the signer; passing one here would only be a second place for it to be
    // wrong.
    //
    // THE ALGORITHMS ARE THE CONFIGURED ONES (2026-09-12) —
    // `saml.signatureAlgorithm` and `saml.canonicalizationAlgorithm`. Until
    // then this call passed neither and the signer's defaults decided, which is
    // a choice no page could report.
    const signed = stsCrypto.signXml(xml, this.assertionSignatureOptions());
    logArtifact('SAML assertion', 'after signing', signed);
    log.debug("Leaving Saml2Assertions.signAssertion().");
    return signed;
  }

  /**
   * `signAssertion()`, with a realm key in the HSM signing off the event
   * loop (`stsCrypto.signXmlOffLoop()`, #1955 P8 follow-up); a software key
   * signs the same bytes, in place, as `signAssertion()` does.
   *
   * @param xml - the assertion
   * @returns a promise of the signed assertion
   */
  async signAssertionAsync(xml: string): Promise<string> {
    const { stsCrypto } = this.deps;
    const { log, logArtifact } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.signAssertionAsync().");
    logArtifact('SAML assertion', 'before signing', xml);
    const signed = await stsCrypto.signXmlOffLoop(xml,
      this.assertionSignatureOptions());
    logArtifact('SAML assertion', 'after signing', signed);
    log.debug("Leaving Saml2Assertions.signAssertionAsync().");
    return signed;
  }

  // What both signers hand `signXml()`.
  private assertionSignatureOptions(): any {
    const { documentSettings, stsCrypto } = this.deps;
    const { STS, log } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.assertionSignatureOptions().");
    const how = documentSettings.signatureOptions();
    log.debug("Leaving Saml2Assertions.assertionSignatureOptions().");
    return {
      // The XML signing key (#42, D2): `STS.xml`, not the JOSE key — and
      // `STS.xmlSigner`, the one for the configured algorithm (#68).
      privateKeyPem: STS.xmlSigner.privateKeyPem,
      privateKey: STS.xmlSigner.privateKey,
      certPem: STS.xmlSigner.certPem,
      // The chain through the service Root in KeyInfo (#1064).
      keyInfoXml: helpers.xmlSignerKeyInfo(STS.xmlSigner),
      placement: stsCrypto.PLACEMENT.AFTER_ISSUER,
      sigAlg: how.sigAlg,
      c14nAlg: how.c14nAlg,
      what: 'SAML 2.0 assertion'
    };
  }

  // ---------------------------------------------------------------------------
  // One <Attribute>'s values.
  //
  // A SAML Attribute is MULTI-VALUED — several <AttributeValue> children under
  // one <Attribute> — and until the groups claim there was nothing here that
  // needed to be. `value` stays the single-value spelling every existing caller
  // uses and is untouched; `values` is the array spelling, and a caller that
  // passes both (group_claims.js does, so that anything reading `.value` still
  // sees a group rather than undefined) gets the array.
  //
  // The alternative was one <Attribute> element per group carrying the same
  // name, which is precisely the defect admin_stats.samlAttributes()'s dedup
  // filter exists to prevent: that is not a multi-valued attribute, it is a
  // relying party reading the first element and silently seeing one group where
  // the person is in four.
  // ---------------------------------------------------------------------------
  private attributeValuesOf(a: AttributeRow): string {
    const { log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.attributeValuesOf().");
    const values = Array.isArray(a.values) ? a.values : [a.value];
    log.debug("Leaving Saml2Assertions.attributeValuesOf().");
    return values.map(function (value) {
      return '<saml:AttributeValue>' +
             xmlEscape(String(value == null ? '' : value)) +
             '</saml:AttributeValue>';
    }).join('');
  }

  // The optional fourth argument is what WS-Federation needs and WS-Trust does
  // not, and it is an argument rather than a second builder on purpose: one
  // assertion writer means one place where the element order, the namespace and
  // the signature location are decided, and those are what a relying party's
  // parser is strict about. Omit it and this produces exactly what it always
  // did.
  //
  //   authnContextClassRef  how the End-User authenticated. WS-Federation's
  //                         `wauth` asks for a method and the session records
  //                         which one was actually performed, so the assertion
  //                         has to be able to say something other than the
  //                         default.
  //   attributes            [{ name, nameFormat, value }] replacing the default
  //                         two. A WS-Federation relying party keys off the
  //                         claim URIs from the Microsoft claim namespaces, not
  //                         off `name`.
  //
  // FIVE MORE ARRIVED WITH THE WEB BROWSER SSO PROFILE (saml2_sso.ts), and
  // every one of them is a MUST in saml-profiles-2.0-os section 4.1.4.2 that
  // WS-Trust and WS-Federation genuinely do not need. That is why they are
  // options here rather than a second builder: the element order, the namespace
  // and the signature location are what a service provider's parser is strict
  // about, and there is one place they are decided.
  //
  //   nameIdFormat          the NameID's Format. The two older callers want
  //                         `unspecified` — nothing consumes it — and a service
  //                         provider that asked for a format in NameIDPolicy is
  //                         entitled to see the one it asked for.
  //   nameIdValue           the NameID's text, when it is not the subject. A
  //                         transient or persistent format needs an opaque
  //                         value, and the subject is still what the attributes
  //                         say.
  //   subjectConfirmation   { recipient, inResponseTo, notOnOrAfter } becoming
  //                         a <SubjectConfirmationData>. THE PROFILE REQUIRES
  //                         IT: section 4.1.4.2 says the bearer assertion MUST
  //                         carry a Recipient matching the assertion consumer
  //                         service URL and an InResponseTo matching the
  //                         request. A service provider that checks either —
  //                         most do — refuses an assertion without them, and
  //                         the refusal reads as a signature problem to anybody
  //                         who has not met it before. notOnOrAfter omitted is
  //                         the Conditions instant, the same string: a second
  //                         iso() is a second clock.
  //   sessionIndex          the AuthnStatement's SessionIndex. It defaults to
  //                         the assertion's own ID, which is what the two older
  //                         callers got and is fine while nothing logs out;
  //                         Single Logout is the feature that makes it matter,
  //                         because the LogoutRequest names the session by this
  //                         value.
  //   authnInstant          when the person actually authenticated, which is
  //                         the SESSION's authTime and not now. Defaulted to
  //                         now, as it always was.
  //
  // AND TWO MORE, which are about the DOCUMENT rather than about its contents:
  //
  //   issuer                who signed it. It defaults to the realm's one
  //                         issuer, its OAuth issuer (#523), at the ambient
  //                         request's base; a caller that already read it for
  //                         its request passes it, so the Response around the
  //                         assertion and the metadata name the same string —
  //                         a service provider refuses an assertion whose
  //                         Issuer is not the entityID it was configured from,
  //                         and the refusal reads as a trust-store problem.
  //   nameQualifier,        the NameID's qualifiers, where the answer must
  //   spNameQualifier       repeat a query's (#189): saml-core-2.0-os section
  //                         3.3.4 has the returned Subject STRONGLY match the
  //                         query's, qualifiers included.
  //   attributeQuery        true for an attribute authority's answer (#189):
  //                         no SubjectConfirmation and no AuthnStatement —
  //                         the assertion says what the subject's attributes
  //                         are, not that anybody authenticated just now, and
  //                         saml-profiles-2.0-os section 6 asks for no more.
  //   delegates             #186: the parties that ACTED for the subject,
  //                         least to most recent — WS-Trust's ActAs. They
  //                         become the SAML V2.0 Condition for Delegation
  //                         Restriction (sstc-saml-delegation-cs-01): one
  //                         <del:Delegate> each, in that order, which is the
  //                         profile's own ("the earliest element is the
  //                         farthest removed from the immediate use of the
  //                         assertion"). Absent or empty, no condition.
  //   sign                  false to return the assertion unsigned. Default
  //                         true, which is what every existing caller gets. It
  //                         is a supported state and not a failure: a service
  //                         provider that accepts an unsigned assertion has a
  //                         hole in it, and this is how somebody finds that
  //                         out. The RECORD says `signed: false` either way, so
  //                         the console reports what actually went out rather
  //                         than what was intended.
  /**
   * Builds a SAML 2.0 assertion about a subject and, unless told not to, signs
   * it.
   *
   * The validity window is widened at both ends by `saml.clockSkewS`; the
   * authentication context class defaults to `unspecified`.
   * @param subject - the subject's name
   * @param audience - the audience restriction; none when absent
   * @param lifetimeMin - the lifetime in minutes; 60 when absent
   * @param opts - `authnContextClassRef`, `attributes`, `nameIdFormat`,
   * `nameIdValue`, `subjectConfirmation`, `sessionIndex`, `authnInstant`,
   * `issuer`, `nameQualifier`, `spNameQualifier`, `attributeQuery`,
 * `delegates` and `sign`
   * @returns the assertion's XML
   */
  buildSamlAssertion(subject: string, audience?: string | null,
                     lifetimeMin?: number, opts?: BuildOptions): string {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.buildSamlAssertion().");
    const draft = this.draftSamlAssertion(subject, audience, lifetimeMin,
                                          opts);
    if (draft.unsigned) {
      log.debug("Leaving Saml2Assertions.buildSamlAssertion(). Unsigned.");
      return draft.xml;
    }
    try {
      log.debug("Leaving Saml2Assertions.buildSamlAssertion().");
      return this.signAssertion(draft.xml);
    } catch (e) {
      log.debug("Caught in Saml2Assertions.buildSamlAssertion(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml2Assertions.buildSamlAssertion(). Not signed, " +
                "so not returned.");
      return this.signingFailed(draft, e);
    }
  }

  /**
   * `buildSamlAssertion()`, with a realm key in the HSM signing off the
   * event loop (#1955 P8 follow-up): the same assertion, the same record,
   * and the same answer to a failed signature. Every service caller with a
   * realm key awaits this one.
   *
   * @param subject - as `buildSamlAssertion()`'s
   * @param audience - as `buildSamlAssertion()`'s
   * @param lifetimeMin - as `buildSamlAssertion()`'s
   * @param opts - as `buildSamlAssertion()`'s
   * @returns a promise of the assertion's XML
   */
  async buildSamlAssertionAsync(subject: string, audience?: string | null,
                                lifetimeMin?: number,
                                opts?: BuildOptions): Promise<string> {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.buildSamlAssertionAsync().");
    const draft = this.draftSamlAssertion(subject, audience, lifetimeMin,
                                          opts);
    if (draft.unsigned) {
      log.debug("Leaving Saml2Assertions.buildSamlAssertionAsync(). " +
                "Unsigned.");
      return draft.xml;
    }
    try {
      const signed = await this.signAssertionAsync(draft.xml);
      log.debug("Leaving Saml2Assertions.buildSamlAssertionAsync().");
      return signed;
    } catch (e) {
      log.debug("Caught in Saml2Assertions.buildSamlAssertionAsync(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml2Assertions.buildSamlAssertionAsync(). Not " +
                "signed, so not returned.");
      return this.signingFailed(draft, e);
    }
  }

  // A signature that failed: the assertion is NOT returned (#1865). Until
  // #1865 it went out unsigned in every mode, on the argument that a relying
  // party would reject it; the profiles require the signature exactly because
  // one may not, so the builder throws, in every mode, and each caller's door
  // answers in its own protocol (`saml/CLAUDE.md`, *A SIGNATURE THAT FAILED
  // IS NOT A SIGNATURE SWITCHED OFF*). `sign: false` stays the one way to an
  // unsigned assertion.
  private signingFailed(draft: any, e: any): never {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.signingFailed().");
    // The record is corrected rather than left as it was, because the console
    // SHOWS whether an assertion was signed: one counted as signed because it
    // was counted before the attempt would be a page that agrees with itself
    // and not with what happened.
    draft.record.signed = false;
    const failure = SigningFailure.refuse('STS-SAML-0023',
      'SAML 2.0 assertion', e,
      { protocol: 'SAML 2.0', target: draft.audience || '' });
    log.debug("Leaving Saml2Assertions.signingFailed(). Not sent.");
    throw failure;
  }

  // Everything `buildSamlAssertion()` does but the signature: the assertion,
  // its record, and whether the caller asked for it unsigned.
  private draftSamlAssertion(subject: string, audience?: string | null,
                             lifetimeMin?: number,
                             opts?: BuildOptions): any {
    const { authnContext, config, stats } = this.deps;
    const { genId, iso, log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.draftSamlAssertion().");
    opts = opts || {};
    // STAMPED WITH THE MINTING CELL, as a SAML 1.1 assertion's is: a client may
    // exchange it at the token endpoint (#3513), and the session it names is
    // in that cell. Single-cell mode adds nothing.
    // It says whose it is: assertion_subject.ts.
    const id = cellLocator.stamp(AssertionSubject.stamp(genId(),
                                                        subject));
    const now = iso(0);
    // The validity window, WIDENED AT BOTH ENDS by saml.clockSkewS. `now` is
    // untouched and is what IssueInstant and the default AuthnInstant carry:
    // those two state when this service actually did something, and backdating
    // them would be a lie about an event rather than an allowance about a
    // clock. Only the Conditions move. With the setting at its default 0 this
    // is byte-for-byte what this function emitted before the setting existed,
    // which is the property that keeps every existing caller and every recorded
    // assertion unchanged.
    const skewS = Math.max(0, Number(config.value('saml.clockSkewS')) || 0);
    const notBefore = iso(-skewS / 60);
    const exp = iso((lifetimeMin > 0 ? lifetimeMin : 60) + skewS / 60);
    const audienceEl = audience
      ? '<saml:AudienceRestriction><saml:Audience>' + xmlEscape(audience) +
        '</saml:Audience></saml:AudienceRestriction>'
      : '';
    const delegates = Array.isArray(opts.delegates) ? opts.delegates : [];
    const delegationEl = delegates.length
      ? '<saml:Condition xmlns:xsi="http://www.w3.org/2001/XMLSchema-' +
        'instance" xmlns:del="' +
        SamlModel.term('saml2.condition', 'delegationNamespace') +
        '" xsi:type="' + SamlModel.term('saml2.condition', 'delegationType') +
        '">' +
        delegates.map(function (one) {
          return '<del:Delegate' + (one.instant
            ? ' DelegationInstant="' + xmlEscape(one.instant) + '"' : '') +
            '><saml:NameID Format="' + xmlEscape(one.format ||
              SamlModel.term('saml2.nameIdFormat', 'entity')) + '">' +
            xmlEscape(one.nameId) + '</saml:NameID></del:Delegate>';
        }).join('') + '</saml:Condition>'
      : '';
    // THE DEFAULT IS `unspecified` SINCE 2026-09-12, and it was
    // PasswordProtectedTransport. A caller that names no class has not said a
    // password was used, and this builder putting one in the AuthnStatement on
    // its behalf is how WS-Trust came to assert a password sign-in for an
    // anonymous request. Every caller in this service now passes the class
    // `saml/authn_context.ts` computed; the default is what an unknown caller
    // gets, and it overstates nothing.
    const authnContextClassRef = opts.authnContextClassRef ||
                                 authnContext.AC_UNSPECIFIED;
    // Who signed it. Read once, because it appears in the Issuer element and in
    // the default `issuedBy` attribute, and two reads of a runtime-changeable
    // setting inside one document can disagree with each other.
    // #523: the realm's one name, its OAuth issuer, unless the caller passed
    // the one it read for this request (`common/issuer_names.ts`).
    const issuer = opts.issuer || IssuerNames.issuer();
    const attributes: AttributeRow[] =
      ((opts.attributes && opts.attributes.length) ? opts.attributes : [
        { name: 'name', value: subject },
        { name: 'issuedBy', value: issuer }
      ]).concat(opts.unverifiedSubject
        ? [{ name: AssertionSubject.UNVERIFIED, value: 'true' }] : []);
    // Whatever the admin console was told to add, APPENDED to the above rather
    // than replacing it — and appended in both branches, so a WS-Federation
    // sign-in (which passes its own claim list) and a WS-Trust Issue (which
    // does not) both carry them. A configured attribute that displaced the
    // claim a relying party keys off would break the sign-in and look like a
    // bug in the relying party.
    // `application` (#483): the entry whose settings govern them, where the
    // caller resolved it — WS-Trust names the AppliesTo's application, which
    // the audience string alone does not reach (see wstrust.ts). Absent, the
    // audience is looked up as it always was.
    // `session_id` (#1072): the sign-on session, whose chosen dynamic roles
    // the roles attribute may carry. A browser profile's SessionIndex is
    // the session's id (`saml2_sso.ts`, `wsfed.ts`); a WS-Trust Issue has
    // none, and carries none.
    const custom = stats.samlAttributes('saml2',
                                        Object.assign({ subject: subject,
                                                        audience: audience,
                                                        session_id:
                                                          opts.sessionIndex ||
                                                          '' },
                                          opts.application
                                            ? { application: opts.application }
                                            : {}));
    // Appended, and FILTERED against what is already there by name. The rule is
    // the one the JWT builders follow — the protocol's own claims win — but it
    // has to be written as a filter rather than as an assignment order, because
    // an assertion is a list of elements and not an object: a duplicate name
    // does not overwrite anything, it produces two <Attribute> elements with
    // one name, and a relying party reading the first sees whichever this
    // function happened to emit first. It became reachable by ticking a box
    // rather than by typing a name when /admin/claims grew its directory
    // attributes: `cn` becomes the claim `name`, and `name` is one of the two
    // attributes above.
    const names = new Set(attributes.map(function (a) { return a.name; }));
    const configured = custom.filter(function (a) {
      return !names.has(a.name);
    });
    const attributeEls = attributes.concat(configured).map((a) => {
      return '<saml:Attribute Name="' + xmlEscape(a.name) + '"' +
        (a.nameFormat ? ' NameFormat="' + xmlEscape(a.nameFormat) + '"' : '') +
        (a.friendlyName ? ' FriendlyName="' + xmlEscape(a.friendlyName) + '"'
                        : '') +
        '>' +
        this.attributeValuesOf(a) + '</saml:Attribute>';
    }).join('');
    // The NameID, and the one thing to know about the default: `unspecified` is
    // what this service said for years and nothing consumed it, so it stays the
    // default rather than becoming what a Web SSO service provider asked for.
    // A caller that was asked for a format passes it.
    const nameIdFormat = opts.nameIdFormat ||
      SamlModel.term('saml2.nameIdFormat', 'unspecified');
    const nameIdValue = opts.nameIdValue == null ? subject : opts.nameIdValue;
    // <SubjectConfirmationData>, which the Web Browser SSO profile requires and
    // the other two callers have no request to answer. Built as an
    // EMPTY-ELEMENT SubjectConfirmation when there is nothing to say, exactly
    // as before, because that is what every existing caller's output has been
    // and a self-closing element is not the same document as one with an empty
    // child.
    //
    // NotOnOrAfter is the Conditions instant (`exp`) unless the caller named
    // one. Two iso() calls are two Date.now() reads, and the confirmation and
    // the Conditions then disagree by a millisecond (2026-11-01,
    // wsfed_saml2_token). The string written here is the string on Conditions.
    //
    // EVERY ELEMENT BELOW IS WRITTEN IN THE MODEL'S ORDER (#1579): each
    // start tag's attributes through `SamlModel.attributes()` and each
    // element's children through `SamlModel.children()`, from
    // `models/saml/saml2.tsp`, where the schema's sequence is stated once.
    const scd = opts.subjectConfirmation;
    const confirmUntil = scd ? (scd.notOnOrAfter || exp) : '';
    const bearer = SamlModel.term('saml2.confirmation', 'bearer');
    const confirmation = scd
      ? '<saml:SubjectConfirmation ' +
          'Method="' + bearer + '">' +
          '<saml:SubjectConfirmationData' +
          SamlModel.attributes('saml2.SubjectConfirmationData', {
            notOnOrAfter: confirmUntil, recipient: scd.recipient,
            inResponseTo: scd.inResponseTo }) +
          '/></saml:SubjectConfirmation>'
      : '<saml:SubjectConfirmation ' +
        'Method="' + bearer + '"/>';
    const sessionIndex = opts.sessionIndex || id;
    const authnInstant = opts.authnInstant || now;
    const authnStatement = opts.attributeQuery ? ''
      : '<saml:AuthnStatement' +
        SamlModel.attributes('saml2.AuthnStatement', {
          authnInstant: authnInstant, sessionIndex: sessionIndex }) + '>' +
        SamlModel.children('saml2.AuthnStatement', {
          authnContext: '<saml:AuthnContext><saml:AuthnContextClassRef>' +
            xmlEscape(authnContextClassRef) +
            '</saml:AuthnContextClassRef></saml:AuthnContext>' }) +
        '</saml:AuthnStatement>';
    const nameIdEl = '<saml:NameID' +
          (opts.nameQualifier ? ' NameQualifier="' +
                                xmlEscape(opts.nameQualifier) + '"' : '') +
          (opts.spNameQualifier ? ' SPNameQualifier="' +
                                  xmlEscape(opts.spNameQualifier) + '"' : '') +
          ' Format="' + xmlEscape(nameIdFormat) + '">' +
          xmlEscape(nameIdValue) + '</saml:NameID>';
    const xml =
      '<saml:Assertion xmlns:saml="' +
        SamlModel.term('saml2.namespace', 'assertion') + '"' +
        SamlModel.attributes('saml2.Assertion', { id: id,
                                                  issueInstant: now }) +
        '>' +
        SamlModel.children('saml2.Assertion', {
          issuer: '<saml:Issuer>' + xmlEscape(issuer) + '</saml:Issuer>',
          subject: '<saml:Subject>' +
            SamlModel.children('saml2.Subject', {
              nameId: nameIdEl,
              subjectConfirmation: opts.attributeQuery ? '' : confirmation
            }) + '</saml:Subject>',
          conditions: '<saml:Conditions' +
            SamlModel.attributes('saml2.Conditions', {
              notBefore: notBefore, notOnOrAfter: exp }) + '>' +
            SamlModel.children('saml2.Conditions', {
              condition: delegationEl, audienceRestriction: audienceEl }) +
            '</saml:Conditions>',
          authnStatement: authnStatement,
          attributeStatement: '<saml:AttributeStatement>' + attributeEls +
            '</saml:AttributeStatement>'
        }) + '</saml:Assertion>';
    // Counted here rather than at the call sites: WS-Trust and WS-Federation
    // both come through this function, so this counts every SAML 2.0 assertion
    // instead of every one somebody remembered to count. `exp` is the
    // Conditions/NotOnOrAfter already computed above, which is what makes the
    // console able to say how many are still valid without re-parsing anything.
    const record = stats.recordAssertion('2.0',
                                         { id: id, subject: subject,
                                                  audience: audience,
                                                  expiresAt: Date.parse(exp) ||
                                                      0 });
    // `sign: false` is a state, not a failure — see the option's note above —
    // so the record is corrected here for the same reason it is corrected in
    // the catch below: the console shows whether an assertion was signed, and
    // an unsigned one is the single most useful thing that column can say.
    if (opts.sign === false) {
      record.signed = false;
      log.debug("Leaving Saml2Assertions.draftSamlAssertion(). Unsigned, " +
                "because the caller asked for that.");
      return { xml: xml, record: record, unsigned: true,
               audience: audience };
    }
    log.debug("Leaving Saml2Assertions.draftSamlAssertion().");
    return { xml: xml, record: record, unsigned: false,
             audience: audience };
  }

  // ---------------------------------------------------------------------------
  // XML ENCRYPTION MOVED TO `common/crypto.js` ON 2026-08-27, CODE AND COMMENTS
  // UNCHANGED, AND IS RE-EXPORTED FROM HERE.
  //
  // It did not move because it was duplicated — it never was: one
  // implementation, this file's SSO profile its caller. WS-Trust used to
  // call it for `?encrypt=1`; since #1668 WS-Trust encrypts through
  // `crypto.js` itself (`ws-trust/ws_encryption.ts`), as `xenc:EncryptedData`.
  // It moved because the four crypto families are now in one
  // module, and leaving the only cipher in the service inside a SAML file would
  // have meant "all of it except that one" — which is the shape of exception
  // that stops being true.
  //
  // **IT WAS NOT REPLACED BY `xmldsig.js`'s `encryptXml()`/`decryptXml()`, and
  // that is argued at the top of Section 2 over there rather than here** —
  // briefly, the two produce byte-compatible documents so there was no interop
  // gap to close, and this one answers rather than throwing, checks the
  // unwrapped key's LENGTH, parses the plaintext before calling CBC a success,
  // and tells a NamespaceError apart from a wrong certificate. Those messages
  // are the product.
  //
  // The re-exports below are not a compatibility shim to be removed later: an
  // assertion is what gets encrypted, so `saml2.encryptAssertion()` is the name
  // this belongs under from a caller's point of view, whatever file the cipher
  // lives in.
  // ---------------------------------------------------------------------------
  // The artifact log is INJECTED HERE rather than asked of every caller, and
  // that is what makes this a move with no behaviour change: at the `debug` log
  // level (no longer the default; `STS_LOG_LEVEL=debug` asks for it) the
  // before-and-after of an encryption is printed exactly as it was, and none of
  // the three call sites had to learn about a new parameter. `common/crypto.js`
  // cannot reach `logArtifact()` itself — helpers.js requires that file, so
  // requiring it back would close a cycle.
  /**
   * Encrypts an XML element with XML Encryption to a certificate's key, through
   * `common/crypto.js`, with the artifact log injected.
   *
   * @param xml - the element
   * @param certPem - the recipient's certificate
   * @param opts - the cipher and key transport, and the options `crypto.js`
   * takes
   * @returns what `crypto.js`'s `encryptElement()` answers
   */
  encryptElement(xml: string, certPem: string, opts?: object) {
    const { stsCrypto } = this.deps;
    const { log, logArtifact } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.encryptElement().");
    log.debug("Leaving Saml2Assertions.encryptElement().");
    return stsCrypto.encryptElement(xml, certPem,
      Object.assign({}, opts, { logArtifact: logArtifact }));
  }

  /**
   * Encrypts an assertion into an `<EncryptedAssertion>`, through
   * `common/crypto.js`, with the artifact log injected.
   *
   * @param assertionXml - the assertion
   * @param certPem - the recipient's certificate
   * @param opts - the cipher and key transport, and the options `crypto.js`
   * takes
   * @returns what `crypto.js`'s `encryptAssertion()` answers
   */
  encryptAssertion(assertionXml: string, certPem: string,
                   opts?: object) {
    const { stsCrypto } = this.deps;
    const { log, logArtifact } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.encryptAssertion().");
    log.debug("Leaving Saml2Assertions.encryptAssertion().");
    return stsCrypto.encryptAssertion(assertionXml, certPem,
      Object.assign({}, opts, { logArtifact: logArtifact }));
  }

  /**
   * Decrypts an XML Encryption element with a private key, through
   * `common/crypto.js`, with the artifact log injected.
   *
   * It answers rather than throws; see `crypto.js`.
   * @param xml - the document holding the encrypted element
   * @param privateKeyPem - the private key
   * @param opts - the options `crypto.js` takes
   * @returns what `crypto.js`'s `decryptElement()` answers
   */
  decryptElement(xml: string, privateKeyPem: string, opts?: object) {
    const { stsCrypto } = this.deps;
    const { log, logArtifact } = this.deps.helpers;
    log.debug("Entering Saml2Assertions.decryptElement().");
    log.debug("Leaving Saml2Assertions.decryptElement().");
    return stsCrypto.decryptElement(xml, privateKeyPem,
      Object.assign({}, opts, { logArtifact: logArtifact }));
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when the module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<Saml2Assertions>(
  'saml/saml2',
  () => new Saml2Assertions(Saml2Assertions.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * SAML 2.0 assertions: building one, signing it, and encrypting it. The cipher
 * itself is `common/crypto.js`'s.
 * @namespace
 */
export = {
  Saml2Assertions: Saml2Assertions,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: Saml2Assertions): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  signAssertion: slot.forward('signAssertion'),
  buildSamlAssertion: slot.forward('buildSamlAssertion'),
  buildSamlAssertionAsync: slot.forward('buildSamlAssertionAsync'),
  signAssertionAsync: slot.forward('signAssertionAsync'),
  encryptAssertion: slot.forward('encryptAssertion'),
  encryptElement: slot.forward('encryptElement'),
  decryptElement: slot.forward('decryptElement'),
  BLOCK_CIPHERS: BLOCK_CIPHERS,
  KEY_TRANSPORTS: KEY_TRANSPORTS
};
