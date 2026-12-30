// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: saml11.ts
//
// ---------------------------------------------------------------------------
// SAML 1.1 assertions: building one and signing it.
//
// It is here because WS-Federation asked for it — and since 2026-08-24 it has a
// SECOND CALLER, `saml11_sso.ts`, which puts the same assertion in front of a
// browser through SAML 1.1's own two profiles. That is the reason this file is
// a module of its own stated twice over: an assertion is not a WS-Federation
// concept, the passive requestor profile merely carries one, and now so do
// Browser/POST and Browser/Artifact. What made a second file necessary rather
// than a flag on saml2.ts is that **SAML 1.1 is a different specification and
// not a dialect of SAML 2.0** — the element vocabulary, the attribute names and
// the document order all differ, and a builder that tried to be both would be a
// series of conditionals around every line.
//
// Why 1.1 at all, when this service already issues SAML 2.0: AD FS issues a
// SAML 1.1 assertion to a WS-Federation relying party by default, and the RP
// libraries written against it (WIF, `Microsoft.Owin.Security.WsFederation`)
// read 1.1 first. A WS-Federation mock that only spoke 2.0 would be exercising
// the half of those clients that is rarely the half in production. Both are
// offered — see `wsfed.ts`, and `fed:TokenTypesOffered` in the federation
// metadata, which advertises exactly these two.
//
// The six differences from SAML 2.0 that actually break a parser, all of them
// visible below and every one of them worth stating because each is a plausible
// thing to get wrong by writing 2.0 out of habit:
//
//   * the id attribute is **AssertionID**, not `ID`. This also matters on the
//     way back IN: a verifier resolving the signature's `#id` reference looks
//     for attributes named Id/ID/id, so xml-crypto has to be told about this
//     one explicitly (see verifyAssertionSignature in wsfed.ts) or the
//     reference resolves to nothing and a perfectly good signature reports as
//     broken.
//   * the version is **two attributes**, MajorVersion="1" MinorVersion="1".
//   * the **Issuer is an attribute** of Assertion, not a child element.
//   * the **Subject sits inside each statement**, and is repeated in every one
//     of them, rather than once on the assertion.
//   * **ds:Signature is the LAST child** (SAML 2.0 puts it directly after
//     Issuer), which is why computeSignature() is called here with no location
//     option — its default of appending to the root element is, for once,
//     exactly right.
//   * an attribute is **AttributeName + AttributeNamespace**, two halves of the
//     claim URI, where SAML 2.0 has one `Name`. The convention every
//     WS-Federation relying party follows is that the claim URI is the
//     namespace, a slash, and the name; both halves are written here rather
//     than the joined URI, because a relying party that re-joins them is the
//     common case.
//
// And one that does not break a parser but does break a signature: the
// condition element is **AudienceRestrictionCondition**, not
// `AudienceRestriction`.
// ---------------------------------------------------------------------------

// Every signature in this service goes through one module since 2026-08-27.
// **THE PARAGRAPHS ABOVE ABOUT `idAttribute` ARE HISTORY, NOT INSTRUCTIONS**,
// and they are kept because the bug they describe is the best argument this
// repository has for a single signer: xml-crypto could not find SAML 1.1's
// `AssertionID`, so it INVENTED `Id="_0"` and referenced that instead, and the
// fix had to be applied to each of the six signers separately. The shared
// signer resolves `AssertionID`, `ResponseID` and `RequestID` natively — there
// is no list to be told about and nothing to invent, so the defect cannot
// recur here or anywhere else.

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `Saml11Assertions` takes `common/crypto.js`, helpers (the logger, the
// artifact log, the signing-key view and the XML helpers), `config`, the
// error-code registry, the statistics register and this directory's two
// libraries through its constructor. Since #50's R2 the composition root
// builds the instance; the module's old names are FACADES forwarding to it
// (the constants are exported as they were), for `wsfed.ts`, `saml11_sso.ts`
// and the other unconverted modules that require it, and a process without
// the root builds a default at load.
// ---------------------------------------------------------------------------

import stsCrypto = require('../common/crypto');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
// #523: the one name this service issues under, in one place (a library).
import IssuerNames = require('../common/issuer_names');
// The error-code registry, a leaf; the signing failure below is tagged with its
// code.
import errorCodes = require('../common/error_codes');
// As in saml2.ts: the custom attributes an admin configured, and the register
// every assertion is counted in.
import stats = require('../common/admin_stats');
// The configured signature algorithms and the one reading of how a session
// authenticated — both libraries beside this file, argued in their headers.
import AssertionSubject = require('./assertion_subject');
import documentSettings = require('./document_settings');
import authnContext = require('./authn_context');
// THE AssertionID NAMES ITS CELL (#98 D10): see buildSaml11Assertion().
import cellLocator = require('../common/cell_locator');
// SAML 1.1's vocabularies and the assertion's order are the model's (#1579):
// `models/saml/saml11.tsp`. A leaf.
import SamlModel = require('./saml_model');
// What a signature that could not be made is thrown as (#1865). A leaf.
import SigningFailure = require('./signing_failure');
/**
 * The SAML 1.1 assertion namespace.
 */
const SAML11_NS = SamlModel.term('saml11.namespace', 'assertion');
// The one every relying party here can read, and the only one this service
// could honestly claim: nothing about the NameIdentifier it writes is a
// persistent identifier or an email address, because the username is whatever
// was typed.
/**
 * The `unspecified` NameIdentifier format, the one this service writes.
 */
const NAMEID_FORMAT_UNSPECIFIED =
    SamlModel.term('saml11.nameIdFormat', 'unspecified');
/**
 * The bearer confirmation method, which the Browser/POST profile requires.
 */
const CONFIRMATION_BEARER = SamlModel.term('saml11.confirmation', 'bearer');
// The Browser/Artifact profile's, and NOT interchangeable with the one above —
// see the `confirmationMethod` option. It says the assertion was pulled back
// through a SOAP channel rather than carried by the browser, which is the whole
// difference between the two profiles.
/**
 * The artifact confirmation method, which the Browser/Artifact profile
 * requires.
 */
const CONFIRMATION_ARTIFACT =
    SamlModel.term('saml11.confirmation', 'artifact');

interface Saml11AssertionsDeps {
  stsCrypto: typeof stsCrypto;
  helpers: typeof helpers;
  config: typeof config;
  errorCodes: typeof errorCodes;
  stats: typeof stats;
  documentSettings: typeof documentSettings;
  authnContext: typeof authnContext;
}

/**
 * SAML 1.1 assertions: building one and signing it, for WS-Federation and the
 * SAML 1.1 browser profiles.
 */
class Saml11Assertions {
  /**
   * Builds an instance over the modules it depends on.
   *
   * @param deps - the helpers, settings, crypto, the document settings, the
   * authentication context and the statistics
   */
  constructor(private readonly deps: Saml11AssertionsDeps) {
    deps.helpers.log.debug("Entering Saml11Assertions.constructor().");
    deps.helpers.log.debug("Leaving Saml11Assertions.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): Saml11AssertionsDeps {
    helpers.log.debug("Entering Saml11Assertions.defaultDeps().");
    helpers.log.debug("Leaving Saml11Assertions.defaultDeps().");
    return {
      stsCrypto: stsCrypto,
      helpers: helpers,
      config: config,
      errorCodes: errorCodes,
      stats: stats,
      documentSettings: documentSettings,
      authnContext: authnContext
    };
  }

  // Sign the assertion enveloped, with the signature as the last child of
  // Assertion — which is where the SAML 1.1 schema requires it
  // (`PLACEMENT.LAST` below).
  //
  // THE REST OF THIS NOTE IS HISTORY as well (see the note above the requires):
  // since 2026-08-27 the shared signer resolves `AssertionID` itself and no
  // `idAttribute` is passed. It is kept for the bug it records.
  //
  // **`idAttribute: 'AssertionID'` IS LOAD-BEARING ON THE WAY OUT AS WELL AS
  // THE WAY BACK IN, and this file said the opposite until 2026-08-24.** It
  // used to read "SIGNING does not care that the id attribute has an unusual
  // name; only verification does", which is true of the DIGEST and false of the
  // document. xml-crypto's ensureHasId() looks for the first of `Id`, `ID`,
  // `id` on the node being signed, and when it finds none it INVENTS ONE —
  // `Id="_0"` — and overrides the reference URI passed below with `#_0`. So
  // every SAML 1.1 assertion this service issued carried a bogus `Id` attribute
  // the schema does not have, and a reference naming it instead of the
  // AssertionID.
  //
  // It verified anyway, which is why it went unnoticed for so long: a verifier
  // resolving `#_0` finds the injected attribute. Two things broke it. A
  // relying party that resolves the reference through `AssertionID` — which is
  // what a SAML-aware verifier does, and what wsfed.ts's own
  // verifyAssertionSignature() is told to do — looks for an element with that
  // AssertionID and finds the reference pointing somewhere else. And, the
  // failure that actually surfaced it, **a document carrying TWO signatures
  // gets `Id="_0"` on both**: the saml11_sso.ts browser profiles sign the
  // assertion and the Response around it, and xml-crypto then refuses to verify
  // either, reporting "multiple elements with the same value for the ID / Id /
  // Id attributes" — its signature-wrapping guard, firing on a document nothing
  // malicious ever touched.
  //
  // Naming the attribute here makes ensureHasId() find the real one, so nothing
  // is injected and the reference is `#` + the AssertionID, which is what every
  // real identity provider emits. It is safe to name because `AssertionID` is
  // NOT already on that default list — see saml2_sso.ts, which records the
  // opposite case: naming `ID` for SAML 2.0 unshifts a DUPLICATE and trips the
  // same guard.
  /**
   * Signs a SAML 1.1 assertion with an enveloped XML Signature referencing its
   * `AssertionID`.
   *
   * @param xml - the assertion
   * @returns the signed assertion
   */
  signSaml11Assertion(xml) {
    const { stsCrypto } = this.deps;
    const { log, logArtifact } = this.deps.helpers;
    log.debug("Entering Saml11Assertions.signSaml11Assertion().");
    logArtifact('SAML 1.1 assertion', 'before signing', xml);
    // LAST, which is where a SAML 1.1 assertion's signature goes. "After the
    // Issuer" is not a position that exists here: in 1.1 the issuer is an
    // ATTRIBUTE of <Assertion>, not a child element.
    //
    // Exclusive canonicalization is the shared signer's default and the choice
    // is load-bearing — the assertion is signed as a standalone document and
    // then embedded in an RSTR that declares prefixes of its own, so inclusive
    // c14n would pull those ancestor declarations into the digest at
    // verification time and the signature would fail for every relying party
    // while verifying perfectly here. That argument is now made once, over
    // signXml(). The configured algorithms (2026-09-12), for saml2.ts's reason.
    const signed = stsCrypto.signXml(xml, this.assertionSignatureOptions());
    logArtifact('SAML 1.1 assertion', 'after signing', signed);
    log.debug("Leaving Saml11Assertions.signSaml11Assertion().");
    return signed;
  }

  /**
   * `signSaml11Assertion()`, with a realm key in the HSM signing off the
   * event loop (`stsCrypto.signXmlOffLoop()`, #1955 P8 follow-up); a
   * software key signs the same bytes, in place.
   *
   * @param xml - the assertion
   * @returns a promise of the signed assertion
   */
  async signSaml11AssertionAsync(xml) {
    const { stsCrypto } = this.deps;
    const { log, logArtifact } = this.deps.helpers;
    log.debug("Entering Saml11Assertions.signSaml11AssertionAsync().");
    logArtifact('SAML 1.1 assertion', 'before signing', xml);
    const signed = await stsCrypto.signXmlOffLoop(xml,
      this.assertionSignatureOptions());
    logArtifact('SAML 1.1 assertion', 'after signing', signed);
    log.debug("Leaving Saml11Assertions.signSaml11AssertionAsync().");
    return signed;
  }

  // What both signers hand `signXml()`; the algorithms are the configured
  // ones (2026-09-12), for saml2.ts's reason.
  private assertionSignatureOptions(): any {
    const { documentSettings, stsCrypto } = this.deps;
    const { STS, log } = this.deps.helpers;
    log.debug("Entering Saml11Assertions.assertionSignatureOptions().");
    const how = documentSettings.signatureOptions();
    log.debug("Leaving Saml11Assertions.assertionSignatureOptions().");
    return {
      // The XML signing key (#42, D2): `STS.xml`, not the JOSE key — and
      // `STS.xmlSigner`, the one for the configured algorithm (#68).
      privateKeyPem: STS.xmlSigner.privateKeyPem,
      privateKey: STS.xmlSigner.privateKey,
      certPem: STS.xmlSigner.certPem,
      // The chain through the service Root in KeyInfo (#1064).
      keyInfoXml: helpers.xmlSignerKeyInfo(STS.xmlSigner),
      placement: stsCrypto.PLACEMENT.LAST,
      sigAlg: how.sigAlg,
      c14nAlg: how.c14nAlg,
      what: 'SAML 1.1 assertion'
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
  private attributeValuesOf(a) {
    const { log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml11Assertions.attributeValuesOf().");
    const values = Array.isArray(a.values) ? a.values : [a.value];
    log.debug("Leaving Saml11Assertions.attributeValuesOf().");
    return values.map(function (value) {
      return '<saml:AttributeValue>' +
             xmlEscape(String(value == null ? '' : value)) +
             '</saml:AttributeValue>';
    }).join('');
  }

  // opts:
  //   subject       the NameIdentifier, and the subject of every statement
  //   audience      goes in AudienceRestrictionCondition; omitted when empty
  //   lifetimeMin   minutes, default 60
  //   authnMethod   the AuthenticationMethod URI actually performed
  //   authnInstant  when, as an ISO instant; defaults to now
  //   attributes    [{ name, namespace, value }]
  //
  // SEVEN MORE ARRIVED WITH THE BROWSER PROFILES (saml11_sso.ts), and this is
  // the same growth saml2.ts took for the Web Browser SSO profile — options on
  // the one builder rather than a second builder, for the reason this directory
  // has always given: one assertion writer means ONE place where the element
  // order, the attribute spelling and the signature location are decided, and
  // those are exactly what a relying party's parser is strict about. It also
  // means the custom SAML 1.1 attributes configured on /admin/saml-attributes
  // reach an assertion issued by the browser profiles with no wiring at all.
  //
  // Every default below reproduces what WS-Trust and WS-Federation were already
  // getting, BYTE FOR BYTE. That is a requirement rather than a courtesy: those
  // two have relying parties in the parent project's test suite that verify a
  // signature over this document, and a single added attribute changes the
  // digest.
  //
  //   issuer              the Issuer attribute. It defaults to the realm's one
  //                       issuer, its OAuth issuer (#523); a caller that read
  //                       it for its request passes it, so the metadata and
  //                       the assertion name the same string. A relying party
  //                       refuses an assertion issued under a name its
  //                       metadata does not carry, and the refusal reads as a
  //                       trust-store problem.
  //   nameIdFormat        the NameIdentifier's Format. The two older callers
  //                       want `unspecified` — nothing consumes it — and a
  //                       relying party configured for an email address is
  //                       entitled to see one.
  //   nameIdValue         the NameIdentifier's text, when it is not the
  //                       subject.
  //   nameQualifier       the NameIdentifier's NameQualifier, which SAML 1.1
  //                       has and SAML 2.0 spells the same way. A Shibboleth
  //                       service provider keys its attribute resolution off
  //                       it, so the browser profiles set it to the identity
  //                       provider's own providerID; omitted entirely when
  //                       nothing asks, because an empty NameQualifier is not
  //                       the same as no attribute.
  //   confirmationMethod  **THE ONE THE PROFILES ACTUALLY DISAGREE ABOUT.**
  //                       saml-profile-1.1 section 4.1.1.4 requires
  //                       `urn:oasis:names:tc:SAML:1.0:cm:artifact` for the
  //                       Browser/Artifact profile and section 4.2.1.4 requires
  //                       `...:cm:bearer` for Browser/POST. They are not
  //                       interchangeable and a strict relying party checks: an
  //                       artifact-profile assertion confirmed as `bearer` says
  //                       the assertion travelled through the browser when it
  //                       did not.
  //   subjectLocality     { ipAddress, dnsAddress } becoming a
  //                       <SubjectLocality> inside the AuthenticationStatement.
  //                       Section 4.2 asks the identity provider to record
  //                       where the browser was, and it is the one element here
  //                       written from the HTTP request rather than from the
  //                       session.
  //   doNotCache          adds <DoNotCacheCondition/>. The Browser/POST
  //                       profile's single-use policy: the assertion travels
  //                       through the browser, so a relying party is told not
  //                       to keep it. It is off for the two older callers,
  //                       whose assertions do not pass through a browser at
  //                       all.
  //   authenticationStatement
  //                       false leaves the <AuthenticationStatement> OUT
  //                       (2026-09-12). Default true, which is every caller
  //                       that existed before it. An answer to an
  //                       AttributeQuery is a statement about ATTRIBUTES;
  //                       writing an authentication statement into it — with a
  //                       method and an instant — told a relying party that
  //                       somebody signed in who may never have been near this
  //                       service. SAML 1.1 lets an assertion carry any
  //                       non-empty set of statements, so leaving it out is a
  //                       smaller document rather than an invalid one.
  //   sign                false returns the assertion UNSIGNED. It is a test
  //                       case rather than a mistake — a relying party that
  //                       accepts an unsigned assertion has a hole in it and
  //                       this is how somebody finds that out — and it is why
  //                       signing is a setting in the browser profiles.
  /**
   * Builds a SAML 1.1 assertion and, unless told not to, signs it.
   *
   * @param opts - `subject`, `audience`, `lifetimeMin` (60 by default),
   * `authnMethod`, `authnInstant`, `attributes`, `issuer`, `nameIdFormat`,
   * `nameIdValue`, `nameQualifier`, `confirmationMethod`, `subjectLocality`,
   * `doNotCache`, `authenticationStatement`, `sign` and `application` (the
   * entry whose claim settings govern, #487)
   * @returns the assertion's XML
   */
  buildSaml11Assertion(opts) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml11Assertions.buildSaml11Assertion().");
    const draft = this.draftSaml11Assertion(opts);
    if (draft.unsigned) {
      log.debug("Leaving Saml11Assertions.buildSaml11Assertion(). Unsigned " +
                "because the caller asked for that.");
      return draft.xml;
    }
    try {
      const signed = this.signSaml11Assertion(draft.xml);
      log.debug("Leaving Saml11Assertions.buildSaml11Assertion(). " +
                "AssertionID " + draft.id + ".");
      return signed;
    } catch (e) {
      log.debug("Caught in Saml11Assertions.buildSaml11Assertion(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml11Assertions.buildSaml11Assertion(). Not " +
                "signed, so not returned.");
      return this.signingFailed(draft, e);
    }
  }

  /**
   * `buildSaml11Assertion()`, with a realm key in the HSM signing off the
   * event loop (#1955 P8 follow-up): the same assertion, record and answer
   * to a failed signature. Every service caller with a realm key awaits it.
   *
   * @param opts - as `buildSaml11Assertion()`'s
   * @returns a promise of the assertion's XML
   */
  async buildSaml11AssertionAsync(opts) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml11Assertions.buildSaml11AssertionAsync().");
    const draft = this.draftSaml11Assertion(opts);
    if (draft.unsigned) {
      log.debug("Leaving Saml11Assertions.buildSaml11AssertionAsync(). " +
                "Unsigned because the caller asked for that.");
      return draft.xml;
    }
    try {
      const signed = await this.signSaml11AssertionAsync(draft.xml);
      log.debug("Leaving Saml11Assertions.buildSaml11AssertionAsync(). " +
                "AssertionID " + draft.id + ".");
      return signed;
    } catch (e) {
      log.debug("Caught in Saml11Assertions.buildSaml11AssertionAsync(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml11Assertions.buildSaml11AssertionAsync(). " +
                "Not signed, so not returned.");
      return this.signingFailed(draft, e);
    }
  }

  // A signature that failed: the assertion is NOT returned (#1865). Until
  // #1865 it went out unsigned in every mode, as saml2.ts's did, on the
  // argument that a relying party would look at it and reject it; SAML 1.1
  // Browser/POST says the Response MUST be signed exactly because one may
  // not. So the builder throws, in every mode, and each caller's door
  // answers in its own protocol (`saml/CLAUDE.md`, *A SIGNATURE THAT FAILED
  // IS NOT A SIGNATURE SWITCHED OFF*). The console's Signed column is still
  // corrected: the record was made before the attempt.
  private signingFailed(draft, e): never {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml11Assertions.signingFailed().");
    draft.record.signed = false;
    const failure = SigningFailure.refuse('STS-SAML-0024',
      'SAML 1.1 assertion', e,
      { protocol: 'SAML 1.1', target: draft.audience || '' });
    log.debug("Leaving Saml11Assertions.signingFailed(). Not sent.");
    throw failure;
  }

  // Everything `buildSaml11Assertion()` does but the signature.
  private draftSaml11Assertion(opts) {
    const { authnContext, config, stats } = this.deps;
    const { genId, iso, log, xmlEscape } = this.deps.helpers;
    const self = this;
    log.debug("Entering Saml11Assertions.draftSaml11Assertion(). subject=" +
              (opts.subject || '(none)'));
    // STAMPED WITH THE MINTING CELL (#98 D10): the SAML 1.1 responder answers
    // an AssertionIDReference from the store of the cell that issued the
    // assertion, and a relying party's server reaches whichever cell is
    // nearest it. Twelve base64url characters keep the value an xsd:ID;
    // single-cell mode adds nothing.
    // It says whose it is: assertion_subject.ts.
    const id = cellLocator.stamp(AssertionSubject.stamp(genId(),
      String(opts.subject || '')));
    const now = iso(0);
    const lifetimeMin = opts.lifetimeMin > 0 ? opts.lifetimeMin : 60;
    // Widened at both ends by saml.clockSkewS, for the reason saml2.ts gives at
    // length above its own two lines: `now` still states when this service
    // issued and when the person authenticated, and only the Conditions move.
    // The setting is shared with SAML 2.0 rather than being a second row
    // because a deployment allowing for a relying party's clock has decided
    // that once, and the two profiles are issued to the same estate.
    const skewS = Math.max(0, Number(config.value('saml.clockSkewS')) || 0);
    const notBefore = iso(-skewS / 60);
    const exp = iso(lifetimeMin + skewS / 60);
    const authnInstant = opts.authnInstant || now;
    // `unspecified` rather than `am:password` since 2026-09-12, for the reason
    // saml2.ts gives beside its own default: a caller that names no method has
    // not said a password was used. Every caller here passes the method
    // `saml/authn_context.ts` computed.
    const authnMethod = opts.authnMethod || authnContext.AM_UNSPECIFIED;
    // The NameIdentifier, and the one thing to know about the defaults: they
    // are what this service has said for years and nothing consumed, so they
    // stay the defaults rather than becoming what a browser-profile relying
    // party asked for. A caller that was asked for a format passes it.
    const nameIdFormat = opts.nameIdFormat || NAMEID_FORMAT_UNSPECIFIED;
    const nameIdValue = opts.nameIdValue == null ? opts.subject :
                        opts.nameIdValue;
    // OMITTED rather than written empty when nothing asks: `NameQualifier=""`
    // is a qualifier whose value is the empty string, which is not the same
    // document as one with no qualifier, and the difference is inside the
    // signature.
    const qualifier = opts.nameQualifier
      ? ' NameQualifier="' + xmlEscape(opts.nameQualifier) + '"'
      : '';
    const confirmation = opts.confirmationMethod || CONFIRMATION_BEARER;
    // Repeated in both statements, which is not redundancy in SAML 1.1 but the
    // schema: a statement is about a subject, and the assertion itself is not.
    const subjectEl =
      '<saml:Subject>' + SamlModel.children('saml11.Subject', {
        nameIdentifier: '<saml:NameIdentifier' + qualifier + ' Format="' +
          xmlEscape(nameIdFormat) + '">' +
          xmlEscape(nameIdValue) + '</saml:NameIdentifier>',
        subjectConfirmation:
          '<saml:SubjectConfirmation><saml:ConfirmationMethod>' +
          xmlEscape(confirmation) +
          '</saml:ConfirmationMethod></saml:SubjectConfirmation>' }) +
      '</saml:Subject>';
    const audienceEl = opts.audience
      ? '<saml:AudienceRestrictionCondition><saml:Audience>' +
        xmlEscape(opts.audience) +
        '</saml:Audience></saml:AudienceRestrictionCondition>'
      : '';
    // <DoNotCacheCondition/> AFTER the audience restriction, which is the
    // schema's sequence: Conditions holds a choice of
    // AudienceRestrictionCondition and DoNotCacheCondition, and a document that
    // reverses them is one a generated parser rejects while a hand-written one
    // accepts. Off unless asked for.
    const doNotCacheEl = opts.doNotCache ? '<saml:DoNotCacheCondition/>' : '';
    // <SubjectLocality> is the FIRST child of AuthenticationStatement after the
    // Subject and before any AuthorityBinding — again the schema's sequence
    // rather than a preference. Both attributes are optional and each is
    // omitted when the caller has nothing to say, for the reason NameQualifier
    // is.
    const locality = opts.subjectLocality || null;
    const localityEl = locality && (locality.ipAddress || locality.dnsAddress)
      ? '<saml:SubjectLocality' +
          (locality.ipAddress ?
           ' IPAddress="' + xmlEscape(locality.ipAddress) + '"' : '') +
          (locality.dnsAddress ?
           ' DNSAddress="' + xmlEscape(locality.dnsAddress) + '"' : '') +
        '/>'
      : '';
    // Appended to what the caller asked for, never substituted for it — the
    // same rule as SAML 2.0, and it matters more here: a WS-Federation relying
    // party keys off the claim URIs in claimsFor(), and displacing one of those
    // would break the sign-in somewhere that looks nothing like this page. An
    // attribute configured with no namespace gets the identity claims
    // namespace, which is where a relying party is already looking.
    // `application` (#487, #483's member): the entry whose settings govern,
    // where the caller resolved it — WS-Trust's AppliesTo application.
    // `session_id` (#1072), as saml2.ts carries it: the browser profile's
    // sign-on session, whose chosen dynamic roles the roles attribute may
    // carry; a WS-Trust Issue names none.
    const custom = stats.samlAttributes('saml11',
                                        Object.assign({ subject: opts.subject,
                                                        audience:
                                                          opts.audience,
                                                        session_id:
                                                          opts.sessionId ||
                                                          '' },
                                          opts.application
                                            ? { application: opts.application }
                                            : {}));
    // FILTERED against the caller's own claims by name, for the reason saml2.ts
    // states beside the same line: an assertion is a list of elements, so a
    // duplicate name is not an overwrite but two <Attribute> elements with one
    // name, and the relying party reads whichever came first. It matters more
    // here than there — a WS-Federation relying party keys off these claim URIs
    // — and it became easy to hit when /admin/claims grew a table of directory
    // attributes to tick.
    //
    // Keyed on the NAMESPACE AND THE NAME together, which is the only correct
    // key here: SAML 1.1 splits a claim URI into the two, so `name` in the
    // identity claims namespace and `name` in somebody else's are different
    // claims, and a filter on the local name alone would drop a configured
    // attribute that collided with nothing. The one collision it does catch is
    // real — the WS-Federation claim list carries `name` in that namespace, and
    // so does a ticked `cn`.
    const asked = opts.attributes || [];
    const keyOf = function (a) {
      log.debug("Entering keyOf().");
      log.debug("Leaving keyOf().");
      return String(a.namespace || '') + ' ' + String(a.name || '');
    };
    const names = new Set(asked.map(keyOf));
    const configured = custom.filter(function (a) {
      return !names.has(keyOf(a));
    });
    const attributeEls = asked.concat(configured).map(function (a) {
      return '<saml:Attribute AttributeName="' + xmlEscape(a.name) + '"' +
        ' AttributeNamespace="' + xmlEscape(a.namespace) + '">' +
        self.attributeValuesOf(a) + '</saml:Attribute>';
    }).join('');
    // Conditions, then the statements, then (added by the signer) ds:Signature.
    // The order is the schema's sequence and not a preference.
    //
    // IN THE MODEL'S ORDER (#1579): every start tag's attributes and every
    // element's children from `models/saml/saml11.tsp`, where the schema's
    // sequence is stated once.
    const xml =
      '<saml:Assertion xmlns:saml="' + SAML11_NS + '"' +
        SamlModel.attributes('saml11.Assertion', {
          assertionId: id,
          issuer: opts.issuer || IssuerNames.issuer(),
          issueInstant: now }) + '>' +
        SamlModel.children('saml11.Assertion', {
          conditions: '<saml:Conditions' +
            SamlModel.attributes('saml11.Conditions', {
              notBefore: notBefore, notOnOrAfter: exp }) + '>' +
            SamlModel.children('saml11.Conditions', {
              audienceRestrictionCondition: audienceEl,
              doNotCacheCondition: doNotCacheEl }) +
            '</saml:Conditions>',
          authenticationStatement: opts.authenticationStatement === false
            ? ''
            : '<saml:AuthenticationStatement' +
              SamlModel.attributes('saml11.AuthenticationStatement', {
                authenticationMethod: authnMethod,
                authenticationInstant: authnInstant }) + '>' +
              SamlModel.children('saml11.AuthenticationStatement', {
                subject: subjectEl, subjectLocality: localityEl }) +
              '</saml:AuthenticationStatement>',
          attributeStatement: attributeEls
            ? '<saml:AttributeStatement>' +
              SamlModel.children('saml11.AttributeStatement', {
                subject: subjectEl, attribute: attributeEls }) +
              '</saml:AttributeStatement>'
            : '' }) +
      '</saml:Assertion>';
    // Counted before the signing attempt, not after, as it always was; an
    // assertion that then fails to sign is NOT sent since #1865, and its
    // record says unsigned (see signingFailed()).
    const record = stats.recordAssertion('1.1',
                                         { id: id, subject: opts.subject,
                                                  audience: opts.audience,
                                                  expiresAt: Date.parse(exp) ||
                                                      0 });
    // `sign: false` is a DELIBERATE unsigned assertion and is recorded as one,
    // so that the console's Signed column tells it apart from a signing FAILURE
    // below. The two look identical on the wire and mean opposite things: one
    // is somebody exercising a relying party's checking, the other is this
    // service being broken.
    if (opts.sign === false) {
      record.signed = false;
      log.debug("Leaving Saml11Assertions.draftSaml11Assertion(). " +
                "Unsigned because the caller asked for that.");
      return { xml: xml, record: record, id: id, unsigned: true,
               audience: opts.audience };
    }
    log.debug("Leaving Saml11Assertions.draftSaml11Assertion().");
    return { xml: xml, record: record, id: id, unsigned: false,
             audience: opts.audience };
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
const slot = new InstanceSlot<Saml11Assertions>(
  'saml/saml11',
  () => new Saml11Assertions(Saml11Assertions.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * SAML 1.1 assertions: building one and signing it. A separate specification
 * from SAML 2.0, not a dialect of it, and so a separate builder.
 * @namespace
 */
export = {
  Saml11Assertions: Saml11Assertions,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: Saml11Assertions): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  SAML11_NS: SAML11_NS,
  // The two the browser profiles need by name: an artifact-profile assertion
  // MUST be confirmed as `artifact` and a POST-profile one as `bearer`, and
  // exporting them means saml11_sso.ts cannot spell either differently.
  CONFIRMATION_BEARER: CONFIRMATION_BEARER,
  CONFIRMATION_ARTIFACT: CONFIRMATION_ARTIFACT,
  NAMEID_FORMAT_UNSPECIFIED: NAMEID_FORMAT_UNSPECIFIED,
  buildSaml11Assertion: slot.forward('buildSaml11Assertion'),
  buildSaml11AssertionAsync: slot.forward('buildSaml11AssertionAsync'),
  signSaml11AssertionAsync: slot.forward('signSaml11AssertionAsync'),
  signSaml11Assertion: slot.forward('signSaml11Assertion')
};
