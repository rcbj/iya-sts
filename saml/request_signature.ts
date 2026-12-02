// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: request_signature.ts
//
// ===========================================================================
// WHETHER A SAML 2.0 SERVICE PROVIDER'S REQUEST IS SIGNED BY THAT SERVICE
// PROVIDER (2026-09-17, #37).
//
// **THIS FILE REVERSES A DOCUMENTED NON-GOAL.** Until 2026-09-17 the root
// `CLAUDE.md` listed "verify a SAML AuthnRequest's signature, or consume SP
// metadata — both recorded, neither checked" among the things this service
// deliberately does not do, and `saml2_sso.ts`'s decision 3 argued it: the
// fact that a request was signed was recorded, the certificate off its
// `ds:KeyInfo` was written onto the application entry, and nothing was
// checked. rcbj's direction on #37 was that the list of things this project
// does not do is being eliminated. What follows is the check.
//
// ---------------------------------------------------------------------------
// FOUR DECISIONS, and each is the one somebody will propose undoing.
//
// 1. **A SIGNATURE THAT IS PRESENT IS VERIFIED IN EVERY MODE.** "Verify when a
//    certificate is known" is rcbj's rule, and it is not a mode: a request
//    whose signature does not verify against the service provider's
//    registered certificate is either tampered with or signed by somebody
//    else, and a development-mode service that forwarded it anyway would tell
//    the person testing their service provider that its signing works when it
//    does not. It is refused (`STS-SAML-0061`), and so is one this service
//    cannot check at all — an algorithm it has no verifier for, a reference
//    that names something other than the request (`STS-SAML-0062`), or SHA-1
//    while `saml.allowSha1Signatures` is off (`STS-SAML-0073`): a signature
//    that cannot be accepted is not accepted as though it were absent.
//
// 2. **THE TRUST ANCHOR IS THE REGISTERED CERTIFICATE AND NEVER THE ONE IN THE
//    REQUEST.** `samlSigningCertificate` on the entry — written by consuming
//    the service provider's metadata, by an operator on the SAML 2.0 page or
//    `/admin-api`, or by confirming an observed one — and nothing else. The
//    certificate a request carries in `ds:KeyInfo` is RECORDED as
//    `samlObservedSigningCertificate` and verifies nothing: anybody can sign a
//    request and attach the key that verifies it, which is exactly what
//    `federation/federation_sp.ts` says of a partner's assertion and why
//    `common/crypto.js`'s verifier is always handed `certPem` here — its
//    fallback to the document's own certificate is unreachable from this
//    file. There is NO implicit anchor (#592): the one there was, this
//    service's own certificate for its own mock service provider, left with
//    that mock, and every service provider's certificate is now a registered
//    one.
//
// 3. **WITH NO REGISTERED CERTIFICATE A SIGNATURE IS RECORDED, NOT
//    VERIFIED** (`no-certificate`), which is where every service provider
//    starts in development. It counts as UNSIGNED for decision 4, because a
//    signature nobody checked is not evidence of anything.
//
// 4. **WHETHER A SIGNATURE MAY BE ABSENT IS A SETTING WITH A MODE DEFAULT.**
//    `saml2.requireSignedAuthnRequests` — `auto` (off in development, on in
//    product through `mode.acceptsUnsignedSamlRequests()`), `on`, `off` — and
//    a service provider whose consumed metadata says
//    `AuthnRequestsSigned="true"` is held to its own word whatever the
//    setting says. The same answer governs a LogoutRequest and a
//    LogoutResponse arriving from the service provider:
//    saml-profiles-2.0-os section 4.4.3.1 requires a logout message to be
//    authenticated, and a service provider that signs its AuthnRequests signs
//    its logout messages with the same key.
//
// ---------------------------------------------------------------------------
// THE TWO BINDINGS SIGN DIFFERENT THINGS, AND THAT IS THE WHOLE OF THE
// MECHANICS.
//
//   HTTP Redirect  a DETACHED signature over the octets
//                  `SAMLRequest=…&RelayState=…&SigAlg=…` (or SAMLResponse),
//                  in that order, built from the parameters EXACTLY AS THEY
//                  ARRIVED — still URL-encoded (saml-bindings-2.0-os section
//                  3.4.4.1). Re-encoding the decoded values would fail every
//                  signature from a service provider whose percent-encoding is
//                  not node's, so the raw query string is read here, off
//                  `req.originalUrl`, and never `req.query`. RelayState is in
//                  the octets when the parameter is present.
//   HTTP POST      an ENVELOPED `ds:Signature` as a direct child of the
//                  request's root element, whose reference names that
//                  element's ID. `common/crypto.js`'s `verifyXmlSignature()`
//                  is told the element, so a signature on some other element
//                  — the signature-wrapping attack — says nothing about the
//                  request and is refused.
//
// A request on the Redirect binding that carries an enveloped signature and no
// `Signature` parameter is checked as the POST binding would be: section
// 3.4.4.1 says the XML signature is to be removed, and a service provider that
// left it in has still signed the message.
//
// **EVERY ALGORITHM `common/crypto.js` VERIFIES IS ACCEPTED** (its section
// 1a: RSA, RSASSA-PSS, ECDSA, EdDSA, DSA, ML-DSA, SLH-DSA), on both bindings,
// with either canonicalization. **SHA-1 IS REFUSED** unless
// `saml.allowSha1Signatures` is on — a plain default, off in both modes,
// because rcbj asked for off — and with it on a SHA-1 signature is
// `verified` and the outcome says `weak`. The policy lives in that file and
// not here, so a service provider's request and a federation partner's
// Response cannot disagree about it.
//
// ---------------------------------------------------------------------------
// A SECOND CALLER SINCE #167: `federation/federation_slo.ts` assesses a
// federation PARTNER's LogoutRequest and LogoutResponse here, with the
// relationship's `fedSigningCertificate` as the one registered certificate —
// the same mechanics for the partner an identity provider consumes from as
// for the service provider it asserts to. The POLICY is that file's own: a
// partner's logout message must be signed whatever
// `saml2.requireSignedAuthnRequests` says (saml-profiles-2.0-os section
// 4.4.4.1), so it reads the outcome and never calls refusal().
//
// A LIBRARY (rule 3): it registers no route. It requires `helpers`, `config`,
// `mode`, `error_codes` and `crypto` — all leaves — so it closes no cycle, and
// `common/protocol_stack.ts` builds it beside `sp_metadata.ts`.
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import mode = require('../common/mode');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import xmldom = require('../common/xml_parser');

const DS_NS = 'http://www.w3.org/2000/09/xmldsig#';

// What `assess()` is asked.
interface AssessSpec {
  // 'redirect' for a GET, 'post' for a form POST.
  binding: string;
  // The query string as it arrived, without the '?'.
  rawQuery?: string;
  // The decoded parameters, for `Signature` and `SigAlg`.
  params?: Record<string, unknown>;
  // The decoded message, and the local name of its root.
  xml: string;
  rootLocalName: string;
  // 'SAMLRequest' or 'SAMLResponse'.
  messageField: string;
  // The application entry's fields.
  fields?: Record<string, unknown>;
  // The use case the signer is held to: `saml-signer` unless named (#1360).
  purpose?: string;
}

// What `assess()` answers.
interface Assessment {
  signed: boolean;
  outcome: string;
  binding: string;
  sigAlg: string;
  weak: boolean;
  why: string;
  errorCode: string;
  keyInfoCertificate: string;
  registered: number;
}

interface RequestSignatureDeps {
  log: { debug(message: string): void };
  config: typeof config;
  mode: typeof mode;
  errorCodes: typeof errorCodes;
  stsCrypto: typeof stsCrypto;
  xmldom: typeof xmldom;
}

// The key rawParameters() records repeated names under: a Symbol, so no
// parameter in a query can collide with it.
const REPEATED = Symbol('repeated');

/**
 * Decides whether a SAML 2.0 service provider's message is signed by that
 * service provider: the Redirect, POST and SimpleSign bindings, and the SOAP
 * responders' callers.
 */
class RequestSignature {
  /**
   * Builds an instance over the modules it depends on.
   *
   * @param deps - the logger, settings, the mode, crypto and the error-code
   * table
   */
  constructor(private readonly deps: RequestSignatureDeps) {
    deps.log.debug("Entering RequestSignature.constructor().");
    deps.log.debug("Leaving RequestSignature.constructor().");
  }

  // What the composition root passes, from the real modules.
  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): RequestSignatureDeps {
    helpers.log.debug("Entering RequestSignature.defaultDeps().");
    helpers.log.debug("Leaving RequestSignature.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      mode: mode,
      errorCodes: errorCodes,
      stsCrypto: stsCrypto,
      xmldom: xmldom
    };
  }

  // Every value of a field as trimmed non-empty strings.
  private valuesOf(value: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering RequestSignature.valuesOf().");
    const list: unknown[] = Array.isArray(value) ? value :
      (value === undefined || value === null ? [] : [value]);
    log.debug("Leaving RequestSignature.valuesOf().");
    return list.map(function (one) {
      return String(one).replace(/\s+/g, '');
    }).filter(function (one) {
      return one !== '';
    });
  }

  // A base64 DER certificate as a PEM.
  private pemOf(der: string): string {
    const { log } = this.deps;
    log.debug("Entering RequestSignature.pemOf().");
    log.debug("Leaving RequestSignature.pemOf().");
    return '-----BEGIN CERTIFICATE-----\n' +
           (der.match(/.{1,64}/g) || []).join('\n') +
           '\n-----END CERTIFICATE-----\n';
  }

  // -------------------------------------------------------------------------
  // MUST THIS SERVICE PROVIDER'S REQUESTS BE SIGNED? `{ required, why }`, and
  // `why` names what decided it, for the refusal and the console.
  // -------------------------------------------------------------------------
  /**
   * Answers whether a service provider's requests must be signed: its consumed
   * metadata, then `saml2.requireSignedAuthnRequests`, then (on `auto`) the
   * mode.
   *
   * @param fields - the application entry's fields
   * @returns `{ required, why }`, `why` naming what decided it
   */
  requiresSignedRequests(fields?: Record<string, unknown>):
      { required: boolean; why: string } {
    const { config, mode, log } = this.deps;
    log.debug("Entering RequestSignature.requiresSignedRequests().");
    const declared = String((fields || {}).samlSpAuthnRequestsSigned || '');
    if (declared === 'TRUE') {
      log.debug("Leaving RequestSignature.requiresSignedRequests(). The " +
                "metadata says so.");
      return { required: true,
               why: 'its consumed metadata says AuthnRequestsSigned="true"' };
    }
    const asked = String(config.value('saml2.requireSignedAuthnRequests') ||
                         'auto');
    if (asked === 'on' || asked === 'off') {
      log.debug("Leaving RequestSignature.requiresSignedRequests(). " +
                asked + ".");
      return { required: asked === 'on',
               why: 'saml2.requireSignedAuthnRequests is ' + asked };
    }
    const required = !mode.acceptsUnsignedSamlRequests();
    log.debug("Leaving RequestSignature.requiresSignedRequests(). auto: " +
              required + ".");
    return { required: required,
             why: 'saml2.requireSignedAuthnRequests is auto and this realm ' +
                  'is in ' + (required ? 'PRODUCT' : 'development') +
                  ' mode' };
  }

  // What this identity provider's metadata says in WantAuthnRequestsSigned
  // for one service provider, or for everybody when `fields` is absent.
  /**
   * Answers what the identity provider's metadata says in
   * `WantAuthnRequestsSigned`.
   *
   * @param fields - one service provider's entry fields; everybody when absent
   * @returns the value to publish
   */
  wantsSignedRequests(fields?: Record<string, unknown>): boolean {
    const { log } = this.deps;
    log.debug("Entering RequestSignature.wantsSignedRequests().");
    log.debug("Leaving RequestSignature.wantsSignedRequests().");
    return this.requiresSignedRequests(fields).required;
  }

  // The registered certificates, base64 DER, deduplicated.
  /**
   * Answers the certificates registered on a service provider's entry, base64
   * DER, deduplicated.
   *
   * @param fields - the application entry's fields
   * @returns the certificates
   */
  registeredCertificates(fields?: Record<string, unknown>): string[] {
    const { log } = this.deps;
    log.debug("Entering RequestSignature.registeredCertificates().");
    const out: string[] = [];
    this.valuesOf((fields || {}).samlSigningCertificate).forEach(
        function (one) {
      const der = one.replace(/-----[^-]+-----/g, '');
      if (der && out.indexOf(der) < 0) {
        out.push(der);
      }
    });
    log.debug("Leaving RequestSignature.registeredCertificates(). " +
              out.length + ".");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE RAW PARAMETERS. The FIRST occurrence of each name, its value still
  // percent-encoded — '+' included, because a signer signed the octets it
  // sent and a '+' it sent is a '+' in those octets.
  // -------------------------------------------------------------------------
  /**
   * Reads a raw query string's parameters: the first occurrence of each name,
   * its value still percent-encoded; names that repeat are recorded under a
   * Symbol.
   *
   * @param rawQuery - the query string as it arrived, without the '?'
   * @returns the raw parameters
   */
  rawParameters(rawQuery: string): Record<string, string> {
    const { log } = this.deps;
    log.debug("Entering RequestSignature.rawParameters().");
    const out: Record<string, string> = {};
    const repeated: Record<string, boolean> = {};
    String(rawQuery || '').split('&').forEach(function (pair) {
      if (!pair) {
        return;
      }
      const at = pair.indexOf('=');
      const name = at < 0 ? pair : pair.slice(0, at);
      const value = at < 0 ? '' : pair.slice(at + 1);
      let decodedName = name;
      try {
        decodedName = decodeURIComponent(name.replace(/\+/g, ' '));
      } catch (e) {
        log.debug("Caught in RequestSignature.rawParameters(): " +
                  ((e && e.message) || e));
      }
      if (!Object.prototype.hasOwnProperty.call(out, decodedName)) {
        out[decodedName] = value;
      } else {
        repeated[decodedName] = true;
      }
    });
    // Which names came more than once, under a key no query can name.
    Object.defineProperty(out, REPEATED, { value: repeated });
    log.debug("Leaving RequestSignature.rawParameters(). " +
              Object.keys(out).length + " parameter(s).");
    return out;
  }

  // The octet string section 3.4.4.1 signs, or '' when the parameters needed
  // are not there.
  /**
   * Builds the octet string the HTTP-Redirect binding signs
   * (saml-bindings-2.0-os section 3.4.4.1).
   *
   * @param rawQuery - the query string as it arrived
   * @param messageField - `SAMLRequest` or `SAMLResponse`
   * @returns the octets, or '' when a parameter it needs is missing or repeated
   */
  redirectOctets(rawQuery: string, messageField: string): string {
    const { log } = this.deps;
    log.debug("Entering RequestSignature.redirectOctets().");
    const raw = this.rawParameters(rawQuery);
    // A SIGNED PARAMETER THAT COMES TWICE IS NOT CHECKABLE. The octets are
    // built from the first occurrence, but the handler reads the query through
    // express, which hands it BOTH — so a second RelayState appended to a
    // validly signed URL would travel on, altered, under a signature that
    // verified. Incomplete octets refuse it (STS-SAML-0062).
    const repeated = (raw as any)[REPEATED] || {};
    if ([messageField, 'RelayState', 'SigAlg', 'Signature'].some(
        function (name) {
          return !!repeated[name];
        })) {
      log.debug("Leaving RequestSignature.redirectOctets(). A signed " +
                "parameter was repeated.");
      return '';
    }
    if (!Object.prototype.hasOwnProperty.call(raw, messageField) ||
        !Object.prototype.hasOwnProperty.call(raw, 'SigAlg')) {
      log.debug("Leaving RequestSignature.redirectOctets(). Incomplete.");
      return '';
    }
    let octets = messageField + '=' + raw[messageField];
    if (Object.prototype.hasOwnProperty.call(raw, 'RelayState')) {
      octets += '&RelayState=' + raw.RelayState;
    }
    octets += '&SigAlg=' + raw.SigAlg;
    log.debug("Leaving RequestSignature.redirectOctets().");
    return octets;
  }

  // -------------------------------------------------------------------------
  // THE OCTETS THE HTTP-POST-SimpleSign BINDING SIGNS (the OASIS "SAML V2.0
  // HTTP POST 'SimpleSign' Binding" Version 1.0, section 2.5, step 2):
  // `SAMLRequest=<value>&RelayState=<value>&SigAlg=<value>` (or
  // SAMLResponse), where the message's value is "the raw, unencoded XML
  // making up the SAML protocol message (NOT the base64-encoded version)" —
  // the form control BASE64-DECODED — and RelayState and SigAlg are the form
  // control values, with RelayState present only when the form carried one.
  // The binding's own note says why: browsers alter the line breaks of a
  // form control that wraps, so the base64 text is not what the signer made.
  // '' when a field it needs is missing or arrived more than once (a
  // repeated control is the same hazard as a repeated query parameter).
  //
  // **THIS SIGNED THE BASE64 TEXT UNTIL #189 (2026-09-24)**, in both
  // directions, and so agreed only with itself: the Shibboleth SP refused
  // every SimpleSign Response this service sent ("Message was signed, but
  // signature could not be verified"), and a SimpleSign request signed by
  // any other implementation failed here. OpenSAML's SimpleSigningRule is
  // the reference reading and decodes the control.
  // -------------------------------------------------------------------------
  /**
   * Builds the octet string the HTTP-POST-SimpleSign binding signs: the message
   * base64-decoded, then RelayState and SigAlg.
   *
   * @param params - the form's controls
   * @param messageField - `SAMLRequest` or `SAMLResponse`
   * @returns the octets, or '' when a field it needs is missing or repeated
   */
  simpleSignOctets(params: Record<string, unknown>, messageField: string):
      string {
    const { log } = this.deps;
    log.debug("Entering RequestSignature.simpleSignOctets().");
    const p = params || {};
    const single = function (name) {
      log.debug("Entering single().");
      const value = p[name];
      log.debug("Leaving single().");
      return Array.isArray(value) ? null
        : (value === undefined || value === null ? undefined : String(value));
    };
    const message = single(messageField);
    const sigAlg = single('SigAlg');
    const relay = single('RelayState');
    if (!message || !sigAlg || relay === null ||
        single('Signature') === null) {
      log.debug("Leaving RequestSignature.simpleSignOctets(). Incomplete.");
      return '';
    }
    const raw = Buffer.from(message, 'base64').toString('utf8');
    log.debug("Leaving RequestSignature.simpleSignOctets().");
    return messageField + '=' + raw +
           (relay !== undefined ? '&RelayState=' + relay : '') +
           '&SigAlg=' + sigAlg;
  }

  // The root element's own ds:Signature, if it has one.
  private envelopedSignature(xml: string, rootLocalName: string): any {
    const { log } = this.deps;
    const { DOMParser } = this.deps.xmldom;
    log.debug("Entering RequestSignature.envelopedSignature().");
    let doc;
    try {
      doc = new DOMParser().parseFromString(String(xml), 'text/xml');
    } catch (e) {
      log.debug("Caught in RequestSignature.envelopedSignature(): " +
                ((e && e.message) || e));
      log.debug("Leaving RequestSignature.envelopedSignature(). Unparsed.");
      return null;
    }
    const root = doc && doc.documentElement;
    if (!root || root.localName !== rootLocalName) {
      log.debug("Leaving RequestSignature.envelopedSignature(). No root.");
      return null;
    }
    for (let child = root.firstChild; child; child = child.nextSibling) {
      if (child.nodeType === 1 && child.localName === 'Signature' &&
          child.namespaceURI === DS_NS) {
        const methods = child.getElementsByTagNameNS(DS_NS, 'SignatureMethod');
        const c14n = child.getElementsByTagNameNS(DS_NS,
                                                  'CanonicalizationMethod');
        const certs = child.getElementsByTagNameNS(DS_NS, 'X509Certificate');
        const digests = child.getElementsByTagNameNS(DS_NS, 'DigestMethod');
        const digestMethods: string[] = [];
        for (let i = 0; i < digests.length; i++) {
          digestMethods.push(String(digests[i].getAttribute('Algorithm') ||
                                    ''));
        }
        log.debug("Leaving RequestSignature.envelopedSignature(). Found.");
        return {
          sigAlg: methods.length ?
                  String(methods[0].getAttribute('Algorithm') || '') : '',
          c14nAlg: c14n.length ?
                   String(c14n[0].getAttribute('Algorithm') || '') : '',
          keyInfoCertificate: certs.length ?
            String(certs[0].textContent || '').replace(/\s+/g, '') : '',
          digestMethods: digestMethods
        };
      }
    }
    log.debug("Leaving RequestSignature.envelopedSignature(). None.");
    return null;
  }

  // -------------------------------------------------------------------------
  // ASSESS ONE MESSAGE. Never throws; the answer says what was found, and
  // `refusal()` says what to do about it.
  // -------------------------------------------------------------------------
  /**
   * Assesses one message's signature against the service provider's registered
   * certificates. Never throws.
   *
   * @param spec - the binding, the raw query or parameters, the decoded message
   * and its root's local name, the message field and the entry's fields
   * @returns whether it was signed, the outcome, the algorithm and whether it
   * is weak, why, and its error code
   */
  assess(spec: AssessSpec): Assessment {
    const { log, stsCrypto, errorCodes } = this.deps;
    log.debug("Entering RequestSignature.assess(). binding=" + spec.binding +
              ", root=" + spec.rootLocalName);
    const params = spec.params || {};
    const registered = this.registeredCertificates(spec.fields);
    // THE HTTP-POST-SimpleSign BINDING (#37 follow-up) is a POST carrying
    // `Signature` and `SigAlg` form fields: a detached signature like the
    // Redirect binding's, over different octets (`simpleSignOctets()`).
    const simpleSign = spec.binding === 'post' && !!params.Signature &&
                       !!spec.messageField;
    const detached = (spec.binding === 'redirect' && !!params.Signature) ||
                     simpleSign;
    const enveloped = detached ? null :
      this.envelopedSignature(spec.xml, spec.rootLocalName);
    const answer: Assessment = {
      signed: detached || !!enveloped,
      outcome: 'unsigned',
      binding: detached ? (simpleSign ? 'simplesign' : 'redirect')
                        : (enveloped ? 'post' : ''),
      sigAlg: detached ? String(params.SigAlg || '')
                       : (enveloped ? enveloped.sigAlg : ''),
      weak: false,
      why: '',
      errorCode: '',
      keyInfoCertificate: enveloped ? enveloped.keyInfoCertificate : '',
      registered: registered.length
    };
    // WHAT IT WAS MADE WITH, before anything is verified — so a request
    // nobody can check still says `weak` when it is. `common/crypto.js`
    // (section 1a) is the one table.
    const made = stsCrypto.xmlAlgorithmVerdict(answer.sigAlg,
      enveloped ? enveloped.digestMethods : []);
    answer.weak = made.weak;
    if (!answer.signed) {
      answer.why = 'the ' + spec.rootLocalName + ' carries no signature';
      log.debug("Leaving RequestSignature.assess(). Unsigned.");
      return answer;
    }
    if (!registered.length) {
      answer.outcome = 'no-certificate';
      answer.why = 'it is signed, and this service provider has no ' +
                   'registered signing certificate (samlSigningCertificate) ' +
                   'to check it against, so it is NOT verified';
      log.debug("Leaving RequestSignature.assess(). Nothing registered.");
      return answer;
    }
    // INCLUSIVE CANONICALIZATION IS VERIFIED since the #37 follow-up: the
    // signed element is the ROOT of the message, so there are no ancestors
    // whose namespace declarations the verifier could fail to reproduce, and
    // XML Signature makes inclusive c14n the one REQUIRED method.
    // (`STS-SAML-0064`, which refused it, is retired.)
    let octets = '';
    if (detached) {
      octets = simpleSign
        ? this.simpleSignOctets(params, spec.messageField)
        : this.redirectOctets(spec.rawQuery || '', spec.messageField);
      if (!octets) {
        answer.outcome = 'failed';
        answer.errorCode = 'STS-SAML-0062';
        answer.why = 'a Signature parameter arrived without the ' +
                     spec.messageField + ' and SigAlg it signs (or with ' +
                     'one of them repeated), so there is nothing to verify ' +
                     'it over';
        log.debug("Leaving RequestSignature.assess(). Incomplete octets.");
        return answer;
      }
    }
    let lastWhy = '';
    let checkable = false;
    let floorRefused = false;
    for (let i = 0; i < registered.length; i++) {
      const certPem = this.pemOf(registered[i]);
      const verdict: any = detached
        ? stsCrypto.verifyQueryString(octets, {
          signature: String(params.Signature), sigAlg: answer.sigAlg,
          certPem: certPem })
        : stsCrypto.verifyXmlSignature(spec.xml, {
          element: spec.rootLocalName, certPem: certPem });
      if (verdict.ok) {
        // A SIGNATURE IS WORTH WHAT THE CERTIFICATE IS, under paranoid PKI mode
        // (#1360): the registered certificate is in date, may sign and is not
        // revoked. Registering it on a service provider's entry or a partner's
        // relationship made it that party's trust anchor (rcbj), self-signed or
        // issued by anybody.
        const held = require('../common/certificate_trust').pinnedSync(
          spec.purpose || 'saml-signer', certPem, { named: true });
        if (!held.ok) {
          answer.outcome = 'failed';
          answer.errorCode = held.code;
          answer.why = 'the signature verified against a registered ' +
                       'certificate that is refused: ' + held.why;
          log.debug("Leaving RequestSignature.assess(). The certificate.");
          return answer;
        }
        answer.outcome = 'verified';
        answer.sigAlg = verdict.signatureMethod || answer.sigAlg;
        answer.why = 'verified against registered certificate ' + (i + 1) +
                     ' of ' + registered.length +
                     (answer.weak ? ' — with a WEAK hash (' +
                                    answer.sigAlg + ')' : '');
        log.debug("Leaving RequestSignature.assess(). Verified.");
        return answer;
      }
      lastWhy = verdict.why || 'it did not verify';
      // A signature that is WRONG is one the next certificate might verify; one
      // that could not be CHECKED will not become checkable by trying another.
      // SHA-1 WHILE `saml.allowSha1Signatures` IS OFF is its own refusal,
      // and no other certificate will change it.
      if (errorCodes.codeOf(verdict) === 'STS-KEYS-0062') {
        answer.outcome = 'failed';
        answer.errorCode = 'STS-SAML-0073';
        answer.why = verdict.why;
        log.debug("Leaving RequestSignature.assess(). SHA-1 refused.");
        return answer;
      }
      // A CERTIFICATE UNDER THE REALM'S RSA FLOOR (#2404): another registered
      // certificate may still verify, so the loop goes on, and the refusal
      // keeps the verifier's code if none does.
      if (errorCodes.codeOf(verdict) === 'STS-KEYS-0255') {
        floorRefused = true;
      }
      const wrong = detached
        ? verdict.usable
        : (verdict.present &&
           (errorCodes.codeOf(verdict) === 'STS-KEYS-0012' ||
            errorCodes.codeOf(verdict) === 'STS-KEYS-0013'));
      if (wrong) {
        checkable = true;
      }
    }
    answer.outcome = 'failed';
    answer.errorCode = checkable ? 'STS-SAML-0061'
      : (floorRefused ? 'STS-KEYS-0255' : 'STS-SAML-0062');
    answer.why = checkable
      ? 'the signature does not verify against any of the ' +
        registered.length + ' registered certificate(s): ' + lastWhy
      : 'the signature could not be checked: ' + lastWhy;
    log.debug("Leaving RequestSignature.assess(). " + answer.errorCode + ".");
    return answer;
  }

  // -------------------------------------------------------------------------
  // WHAT TO DO ABOUT AN ASSESSMENT: `{ refuse, errorCode, why }`. A failed
  // signature is refused in every mode; an unsigned (or unverifiable for want
  // of a certificate) one only where signatures are required.
  // -------------------------------------------------------------------------
  /**
   * Decides what to do about an assessment: a failed signature is refused in
   * every mode; an unsigned or unverifiable one only where signatures are
   * required.
   *
   * @param assessment - `assess()`'s answer
   * @param fields - the application entry's fields
   * @returns `{ refuse, errorCode, why }`
   */
  refusal(assessment: Assessment, fields?: Record<string, unknown>):
      { refuse: boolean; errorCode: string; why: string } {
    const { log } = this.deps;
    log.debug("Entering RequestSignature.refusal(). outcome=" +
              assessment.outcome);
    if (assessment.outcome === 'failed') {
      log.debug("Leaving RequestSignature.refusal(). Failed.");
      return { refuse: true, errorCode: assessment.errorCode,
               why: 'The request\'s signature was refused: ' +
                    assessment.why + '.' };
    }
    if (assessment.outcome === 'verified') {
      log.debug("Leaving RequestSignature.refusal(). Verified.");
      return { refuse: false, errorCode: '', why: '' };
    }
    const need = this.requiresSignedRequests(fields);
    if (!need.required) {
      log.debug("Leaving RequestSignature.refusal(). Not required.");
      return { refuse: false, errorCode: '', why: '' };
    }
    log.debug("Leaving RequestSignature.refusal(). Required and absent.");
    return { refuse: true, errorCode: 'STS-SAML-0063',
             why: 'A signed request is required here (' + need.why + '), ' +
                  'and ' + assessment.why + '. ' +
                  (assessment.outcome === 'no-certificate'
                    ? 'Register the service provider\'s signing ' +
                      'certificate — consume its metadata, or set it on the ' +
                      'SAML 2.0 console page — or confirm the one its ' +
                      'request carried, if it is genuinely that service ' +
                      'provider\'s.'
                    : 'Have the service provider sign its requests.') };
  }

  // -------------------------------------------------------------------------
  // WHO IS CALLING A SOAP RESPONDER (#37 follow-up): the SAML 2.0 artifact
  // resolution service and the SAML 1.1 SOAP responder, which hand an
  // assertion to whoever presents the artifact. saml-bindings-2.0-os section
  // 3.2.3.2 and saml-profiles-2.0-os section 4.1.4.3 (and saml-bindings-1.1
  // section 3.1.3) ask for the requester to be AUTHENTICATED — by a signature
  // on the message or by the TLS client certificate — and this is both, under
  // the request policy above:
  //
  //   * an enveloped signature on the message that verifies against the
  //     party's REGISTERED certificates authenticates it; one that does not
  //     verify is refused in every mode (0061, 0062, 0073);
  //   * otherwise a TLS client certificate that IS one of those registered
  //     certificates authenticates it — the handshake proved possession of
  //     the key, and the registration is the trust (metadata `use="signing"`
  //     keys are what SAML metadata names for TLS client authentication, and
  //     a self-signed one is the norm there, so no chain is asked for);
  //   * otherwise the caller is anonymous, which is refused where signed
  //     requests are required (`STS-SAML-0077`) and accepted, recorded, where
  //     they are not.
  //
  // `{ refuse, errorCode, why, via, assessment }`, `via` being `signature`,
  // `tls` or `none`.
  // -------------------------------------------------------------------------
  /**
   * Authenticates the caller of a SOAP responder (artifact resolution, the SAML
   * 1.1 responder): a signature verifying against the party's registered
   * certificates, or a TLS client certificate that is one of them.
   *
   * An anonymous caller is refused where signed requests are required
   * (`STS-SAML-0077`) and accepted where they are not.
   * @param spec - the message, its root's local name, the entry's fields and
   * the TLS client certificate
   * @returns `{ refuse, errorCode, why, via, assessment }`, `via` being
   * `signature`, `tls` or `none`
   */
  authenticateSoapCaller(spec: { xml: string; rootLocalName: string;
                                 fields?: Record<string, unknown>;
                                 tlsCertificate?: string }):
      { refuse: boolean; errorCode: string; why: string; via: string;
        assessment: Assessment } {
    const { log } = this.deps;
    log.debug("Entering RequestSignature.authenticateSoapCaller(). " +
              spec.rootLocalName);
    const assessment = this.assess({
      binding: 'post', xml: spec.xml, rootLocalName: spec.rootLocalName,
      messageField: '', fields: spec.fields
    });
    if (assessment.outcome === 'failed') {
      log.debug("Leaving RequestSignature.authenticateSoapCaller(). Failed.");
      return { refuse: true, errorCode: assessment.errorCode,
               why: 'the ' + spec.rootLocalName + '\'s signature was ' +
                    'refused: ' + assessment.why, via: 'signature',
               assessment: assessment };
    }
    if (assessment.outcome === 'verified') {
      log.debug("Leaving RequestSignature.authenticateSoapCaller(). Signed.");
      return { refuse: false, errorCode: '', why: assessment.why,
               via: 'signature', assessment: assessment };
    }
    const tls = String(spec.tlsCertificate || '').replace(/\s+/g, '');
    const trusted = this.registeredCertificates(spec.fields);
    if (tls && trusted.indexOf(tls) >= 0) {
      log.debug("Leaving RequestSignature.authenticateSoapCaller(). TLS.");
      return { refuse: false, errorCode: '', via: 'tls',
               why: 'the TLS client certificate is one of the party\'s ' +
                    'registered signing certificates',
               assessment: assessment };
    }
    const need = this.requiresSignedRequests(spec.fields);
    if (need.required) {
      log.debug("Leaving RequestSignature.authenticateSoapCaller(). " +
                "Anonymous, and refused.");
      return { refuse: true, errorCode: 'STS-SAML-0077', via: 'none',
               why: 'the caller is not authenticated — ' + assessment.why +
                    (tls ? ', and the TLS client certificate is not one of ' +
                           'its registered certificates'
                         : ', and no TLS client certificate was presented') +
                    ' — and an authenticated caller is required here (' +
                    need.why + ')',
               assessment: assessment };
    }
    log.debug("Leaving RequestSignature.authenticateSoapCaller(). " +
              "Anonymous, and allowed.");
    return { refuse: false, errorCode: '', via: 'none',
             why: 'the caller is not authenticated (' + assessment.why +
                  '), which ' + need.why + ' allows',
             assessment: assessment };
  }

  // The one-line record written onto the entry and the audit row:
  // `<outcome> <binding> <sigAlg>`.
  /**
   * Answers the one-line record written onto the entry and the audit row:
   * `<outcome> <binding> <sigAlg>`.
   *
   * @param assessment - `assess()`'s answer
   * @returns the summary
   */
  summary(assessment: Assessment): string {
    const { log } = this.deps;
    log.debug("Entering RequestSignature.summary().");
    log.debug("Leaving RequestSignature.summary().");
    return [assessment.outcome, assessment.binding || '-',
            assessment.sigAlg || '-'].join(' ') +
           (assessment.weak ? ' weak' : '');
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2) — `return_address.ts`'s
// arrangement: `common/protocol_stack.ts` builds one and installs it, and the
// exports below are facades; a process without the root builds a default when
// the module loads.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<RequestSignature>(
  'saml/request_signature',
  () => new RequestSignature(RequestSignature.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Whether a SAML 2.0 service provider's request is signed by that service
 * provider: verified in every mode where present, required where the policy
 * says.
 * @namespace
 */
export = {
  RequestSignature: RequestSignature,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: RequestSignature): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  requiresSignedRequests: slot.forward('requiresSignedRequests'),
  wantsSignedRequests: slot.forward('wantsSignedRequests'),
  registeredCertificates: slot.forward('registeredCertificates'),
  rawParameters: slot.forward('rawParameters'),
  redirectOctets: slot.forward('redirectOctets'),
  simpleSignOctets: slot.forward('simpleSignOctets'),
  assess: slot.forward('assess'),
  refusal: slot.forward('refusal'),
  summary: slot.forward('summary'),
  authenticateSoapCaller: slot.forward('authenticateSoapCaller')
};
