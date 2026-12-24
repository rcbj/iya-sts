// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: rp_metadata.ts
//
// ===========================================================================
// A WS-FEDERATION RELYING PARTY'S OWN METADATA: READING IT AND CONSUMING IT
// ONTO ITS APPLICATION ENTRY (#2993).
//
// #2981 made the identity provider encrypt the token to the relying party's
// `samlEncryptionCertificate`, which an administrator typed or a SAML 2.0
// metadata upload wrote. A WS-Federation relying party says where its key is
// in its own metadata: WS-Federation 1.2 section 3.1 puts a federation
// metadata document in SAML 2.0 metadata's container, and section 3.1.2.5's
// `fed:ApplicationServiceType` role carries the
// `<md:KeyDescriptor use="encryption">` and the `fed:PassiveRequestorEndpoint`
// (section 3.1.13) a sign-in response is sent to. This service's own
// WS-Federation relying party publishes exactly that document at
// `/federation/metadata/{id}` (`federation/federation_sp.ts`,
// `wsfedMetadata()`), and so does AD FS for a relying party trust.
//
// It is `saml/sp_metadata.ts`'s `upload()` and `consume()` for that role, in
// the same shape and posture, and it borrows what is the same:
//
//   * THE TRUST ACT IS THE ADMINISTRATOR'S. The document is one an
//     administrator pasted or uploaded on the application (`POST
//     /admin-api/wsfed/upload-metadata` and the console form that mirrors
//     it); a request never reaches this code, and NOTHING IS FETCHED — SAML
//     2.0's upload fetches nothing either. Its refresh and MDQ import dial a
//     URL an operator put on the entry, and WS-Federation has neither an
//     attribute for one nor a Metadata Query profile, so a URL door here
//     would be a new outbound surface for no specification's sake
//     (`federation/CLAUDE.md`).
//   * THE SIGNATURE (section 3.1.15: the provider SHOULD sign it) is checked
//     against the SAME trust anchors as a service provider's document —
//     `samlSpMetadataSigningCertificate` on the entry and the realm's
//     `saml2.metadataTrustAnchors` — by `sp_metadata.ts`'s verifier
//     (`verifyMetadataSignature()`), which is `common/crypto.js`'s. With an
//     anchor configured the document must verify against one, in every
//     mode; with none, a signature is recorded `signed-not-verified` and not
//     believed, and an unsigned document is consumed: the administrator's
//     choice of document stands in for it, as it does for an uploaded SAML
//     2.0 document in both modes. SAML's paranoid-PKI branch (#1360) exists
//     for a document NOBODY ASKED FOR — the background refresher, a lookup a
//     request started — and for a document that registers SIGNING keys; this
//     one is never fetched and registers no signing key, so it has nothing
//     for that branch to decide, and does not pin an anchor.
//   * THE IDENTITY. The document's entityID must be the application's
//     `wtrealm` — its identifier or a `wsfedRealm` value — or consuming it
//     would register another relying party's key here. WS-Federation 1.2
//     does not tie entityID to wtrealm in a sentence; it is the relying
//     party's identifier in the metadata, and the one name AD FS and this
//     service's own relying party give both.
//   * EXPIRY (saml-metadata-2.0-os section 2.2.1): a document whose
//     effective validUntil has passed is refused. Nothing is recorded to
//     enforce later, because nothing refreshes it: the certificate it wrote
//     is the entry's, as one typed by hand is.
//   * THE SIZE CAP is `saml2.spMetadataMaxBytes`: the same container, the
//     same parser, the same question.
//
// WHAT IT WRITES — `applications.consumeWsFedMetadataFields()`, ONE SAVE:
//
//   * the ENCRYPTION key: a `use="encryption"` KeyDescriptor, else one with
//     no `use` (saml-metadata-2.0-os section 2.4.1.1: it serves both), and
//     NEVER a `use="signing"` one — the key that would look right and be
//     wrong. Its key must be one `wsfed.ts` encrypts to: RSA (RSA-OAEP), EC
//     (ECDH-ES) or ML-KEM. An explicit encryption key that is none of them
//     refuses the document; an unqualified one is simply not used, as SAML's
//     consumption does, since it may be a signing key.
//   * the PASSIVE ENDPOINT, as `wsfedReplyUrl`, ONLY WHERE THE ENTRY HAS
//     NONE (rcbj on #2993). A registered reply address is never displaced.
//
// A document that offers neither is consumed and says so: nothing was
// written, which is the truth rather than a refusal.
//
// ONLY `fed:ApplicationServiceType` IS A RELYING PARTY'S ROLE. WS-Federation
// 1.2 section 3.1.2 defines four role types (3.1.2.2-3.1.2.5) and the
// relying party's is that one. The ticket also named a
// `fed:RelyingPartyServiceType`; no specification defines it, and it was
// dropped before merge (#2993) for spec compliance. A RoleDescriptor of any
// other xsi:type is not counted, so a document holding only such a role has
// no relying party role and is refused STS-WSFED-0037.
//
// IT IS A LIBRARY (rule 3): it registers no route. It requires
// `saml/sp_metadata.ts` (a library), `common/` libraries and the WS model,
// none of which requires it, so it closes no cycle and moves nothing in the
// router; `admin-core/admin_actions.ts` requires it.
// ===========================================================================

import xmldom = require('../common/xml_parser');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import stsCrypto = require('../common/crypto');
import applications = require('../common/applications');
import spMetadata = require('../saml/sp_metadata');
// The WS-Federation and WS-Addressing vocabularies (#1579). A leaf.
import WsModel = require('../ws-trust/ws_model');

const NS_FED = WsModel.term('wsfed.namespace', 'federation');
const NS_XSI = WsModel.term('wsfed.namespace', 'schemaInstance');
// The relying party's role (section 3.1.2.5), the only one counted.
const ROLE_TYPES = ['ApplicationServiceType'];

// What parse() answers. It answers rather than throws.
interface ParsedRpMetadata {
  ok: boolean;
  why?: string;
  entityId?: string;
  roleType?: string;
  certificate?: string;
  certificateUse?: string;
  replyUrl?: string;
  validUntil?: string;
  signed?: boolean;
  rootSigned?: boolean;
  aggregate?: boolean;
  rootElement?: string;
  entityXml?: string;
  skipped?: string[];
}

interface WsFedRpMetadataDeps {
  xmldom: typeof xmldom;
  helpers: typeof helpers;
  config: typeof config;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  stsCrypto: typeof stsCrypto;
  applications: typeof applications;
  spMetadata: typeof spMetadata;
}

/**
 * A WS-Federation relying party's own metadata: reading its
 * `fed:ApplicationServiceType` role and consuming the encryption key and the
 * passive endpoint onto its application entry.
 */
class WsFedRpMetadata {
  /**
   * Builds an instance over the modules it depends on.
   *
   * @param deps - the parser, helpers, settings, error codes, audit log,
   *   crypto, the application register and SAML metadata's verifier
   */
  constructor(private readonly deps: WsFedRpMetadataDeps) {
    deps.helpers.log.debug("Entering WsFedRpMetadata.constructor().");
    deps.helpers.log.debug("Leaving WsFedRpMetadata.constructor().");
  }

  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): WsFedRpMetadataDeps {
    helpers.log.debug("Entering WsFedRpMetadata.defaultDeps().");
    helpers.log.debug("Leaving WsFedRpMetadata.defaultDeps().");
    return {
      xmldom: xmldom,
      helpers: helpers,
      config: config,
      errorCodes: errorCodes,
      audit: audit,
      stsCrypto: stsCrypto,
      applications: applications,
      spMetadata: spMetadata
    };
  }

  // ---------------------------------------------------------------------------
  // PARSE, and it answers rather than throws. `names` are the application's
  // wtrealms: an aggregate (`<md:EntitiesDescriptor>`) is read for the ONE
  // entity among them, at any depth, as SAML's parse() reads one.
  // ---------------------------------------------------------------------------
  /**
   * Reads the relying party role out of a metadata document.
   *
   * @param xml - the document
   * @param names - the wtrealms the application answers to
   * @returns `ok` with the entityID, the encryption certificate and its use,
   *   the passive endpoint, validUntil and the signature members; or `ok:
   *   false` and why
   */
  parse(xml: string, names: string[]): ParsedRpMetadata {
    const { log } = this.deps.helpers;
    const { DOMParser, XMLSerializer } = this.deps.xmldom;
    const self = this;
    log.debug("Entering WsFedRpMetadata.parse().");
    const text = String(xml || '').trim();
    if (!text) {
      log.debug("Leaving WsFedRpMetadata.parse(). Empty.");
      return { ok: false, why: 'there is no metadata document to read' };
    }
    let doc;
    try {
      doc = new DOMParser().parseFromString(text, 'text/xml');
    } catch (e) {
      log.debug("Caught in WsFedRpMetadata.parse(): " +
                ((e && e.message) || e));
      log.debug("Leaving WsFedRpMetadata.parse(). It will not parse.");
      return { ok: false, why: 'the metadata is not well-formed XML: ' +
               ((e && e.message) || e) };
    }
    if (!doc || !doc.documentElement) {
      log.debug("Leaving WsFedRpMetadata.parse(). No root element.");
      return { ok: false, why: 'the metadata has no root element' };
    }
    const root = doc.documentElement;
    let entity = root;
    let chain = [];
    if (root.localName === 'EntitiesDescriptor') {
      const found = this.entitiesIn(root, names, []);
      if (found.length !== 1) {
        log.debug("Leaving WsFedRpMetadata.parse(). " + found.length +
                  " matching entities in the aggregate.");
        return { ok: false, why: found.length
          ? 'the <md:EntitiesDescriptor> describes "' + found[0].name +
            '" ' + found.length + ' times, and which one is meant cannot ' +
            'be told'
          : 'the <md:EntitiesDescriptor> does not describe this ' +
            'application ("' + names.join('", "') + '")' };
      }
      entity = found[0].entity;
      chain = found[0].chain;
    } else if (root.localName !== 'EntityDescriptor') {
      log.debug("Leaving WsFedRpMetadata.parse(). Not an EntityDescriptor.");
      return { ok: false, why: 'the document is <' + root.localName +
               '>, not an <md:EntityDescriptor> or <md:EntitiesDescriptor>' };
    }
    const roles = this.childrenByLocal(entity, 'RoleDescriptor')
      .filter(function (one) {
        return ROLE_TYPES.indexOf(self.roleTypeOf(one)) >= 0;
      });
    if (roles.length !== 1) {
      log.debug("Leaving WsFedRpMetadata.parse(). " + roles.length +
                " relying party roles.");
      return { ok: false, why: roles.length
        ? 'the EntityDescriptor holds ' + roles.length + ' relying party ' +
          'roles, and which one is meant cannot be told'
        : 'the EntityDescriptor has no <md:RoleDescriptor> of xsi:type ' +
          'fed:ApplicationServiceType (WS-Federation 1.2 section 3.1.2.5), ' +
          'so it does not describe a WS-Federation relying party' };
    }
    const role = roles[0];
    // Which protocols the role speaks is what protocolSupportEnumeration
    // says (saml-metadata-2.0-os section 2.4.1), and a role that does not
    // name WS-Federation's namespace is not this protocol's: SAML's
    // consumption asks the same of an SPSSODescriptor.
    if (String(role.getAttribute('protocolSupportEnumeration') || '')
      .split(/\s+/).indexOf(NS_FED) < 0) {
      log.debug("Leaving WsFedRpMetadata.parse(). Not a WS-Federation role.");
      return { ok: false, why: 'the relying party role\'s ' +
               'protocolSupportEnumeration does not name ' + NS_FED +
               ', so it does not describe a WS-Federation relying party' };
    }
    const rootSigned = this.childrenByLocal(root, 'Signature').length > 0;
    const out: ParsedRpMetadata = {
      ok: true,
      entityId: String(entity.getAttribute('entityID') || ''),
      roleType: this.roleTypeOf(role),
      certificate: '',
      certificateUse: '',
      replyUrl: '',
      validUntil: this.earliest(chain.concat([entity, role]).map(
        function (el) {
          return el.getAttribute('validUntil') || '';
        })),
      signed: rootSigned ||
              this.childrenByLocal(entity, 'Signature').length > 0,
      rootSigned: rootSigned,
      aggregate: entity !== root,
      rootElement: root.localName,
      entityXml: entity !== root
        ? new XMLSerializer().serializeToString(entity) : '',
      skipped: []
    };
    // THE KEY. Direct KeyDescriptors of the role only: a key elsewhere in
    // the entity belongs to another role.
    let unqualified = '';
    this.childrenByLocal(role, 'KeyDescriptor').forEach(function (one) {
      const use = String(one.getAttribute('use') || '').trim();
      const certs = one.getElementsByTagNameNS('*', 'X509Certificate');
      const value = certs.length
        ? String(certs[0].textContent || '').replace(/\s+/g, '') : '';
      if (use === 'signing') {
        return;
      }
      if (!value) {
        out.skipped.push('a KeyDescriptor' + (use ? ' use="' + use + '"' : '') +
                         ' carries no X509Certificate, and a key is ' +
                         'registered here as a certificate');
        return;
      }
      if (use === 'encryption') {
        if (!out.certificate) {
          out.certificate = value;
          out.certificateUse = 'encryption';
        } else if (out.certificate !== value) {
          out.skipped.push('a second use="encryption" key was not ' +
                           'registered: the entry holds one encryption ' +
                           'certificate, and the first is taken');
        }
      } else if (!use && !unqualified) {
        unqualified = value;
      }
    });
    if (!out.certificate && unqualified) {
      out.certificate = unqualified;
      out.certificateUse = 'unspecified';
    }
    // THE PASSIVE ENDPOINT: the wsa:Address of each
    // fed:PassiveRequestorEndpoint's EndpointReference (section 3.1.13).
    this.childrenByLocal(role, 'PassiveRequestorEndpoint').forEach(
      function (one) {
        const addresses = one.getElementsByTagNameNS('*', 'Address');
        const address = addresses.length
          ? String(addresses[0].textContent || '').trim() : '';
        if (!/^https?:\/\/[^\s]+$/i.test(address)) {
          out.skipped.push('a PassiveRequestorEndpoint was not used: its ' +
                           'address "' + address + '" is not an absolute ' +
                           'http or https URL');
        } else if (!out.replyUrl) {
          out.replyUrl = address;
        } else if (out.replyUrl !== address) {
          out.skipped.push('a second PassiveRequestorEndpoint ("' + address +
                           '") was not used: the first is the reply address');
        }
      });
    log.debug("Leaving WsFedRpMetadata.parse(). encryption " +
              (out.certificate ? out.certificateUse : 'none') + ", reply " +
              (out.replyUrl ? 'found' : 'none'));
    return out;
  }

  // The role's xsi:type as a local name, when its prefix resolves to the
  // WS-Federation namespace, and '' otherwise: a type is a QName, and
  // `fed:` is only a prefix (XML Schema Part 1 section 3.2.7).
  private roleTypeOf(role) {
    const { log } = this.deps.helpers;
    log.debug("Entering WsFedRpMetadata.roleTypeOf().");
    const qname = String(role.getAttributeNS(NS_XSI, 'type') || '').trim();
    const colon = qname.indexOf(':');
    const prefix = colon > 0 ? qname.slice(0, colon) : '';
    const local = colon > 0 ? qname.slice(colon + 1) : qname;
    const ns = this.namespaceOf(role, prefix);
    log.debug("Leaving WsFedRpMetadata.roleTypeOf().");
    return ns === NS_FED ? local : '';
  }

  // The namespace a prefix is bound to at an element, walking out through
  // its ancestors' declarations; '' for one bound nowhere.
  private namespaceOf(element, prefix) {
    const { log } = this.deps.helpers;
    log.debug("Entering WsFedRpMetadata.namespaceOf().");
    const name = prefix ? 'xmlns:' + prefix : 'xmlns';
    for (let at = element; at && at.nodeType === 1; at = at.parentNode) {
      if (at.hasAttribute(name)) {
        log.debug("Leaving WsFedRpMetadata.namespaceOf().");
        return String(at.getAttribute(name));
      }
    }
    log.debug("Leaving WsFedRpMetadata.namespaceOf(). Unbound.");
    return '';
  }

  // The direct children of `parent` with this local name.
  private childrenByLocal(parent, localName) {
    const { log } = this.deps.helpers;
    log.debug("Entering WsFedRpMetadata.childrenByLocal(). " + localName);
    const out = [];
    for (let child = parent.firstChild; child; child = child.nextSibling) {
      if (child.nodeType === 1 && child.localName === localName) {
        out.push(child);
      }
    }
    log.debug("Leaving WsFedRpMetadata.childrenByLocal(). " + out.length);
    return out;
  }

  // Every EntityDescriptor under an aggregate whose entityID is one of
  // `names`, with the EntitiesDescriptors that enclose it, outermost first.
  private entitiesIn(parent, names, chain) {
    const { log } = this.deps.helpers;
    const self = this;
    log.debug("Entering WsFedRpMetadata.entitiesIn().");
    let out = [];
    const here = chain.concat([parent]);
    this.childrenByLocal(parent, 'EntityDescriptor').forEach(function (one) {
      const name = String(one.getAttribute('entityID') || '');
      if (names.indexOf(name) >= 0) {
        out.push({ entity: one, chain: here, name: name });
      }
    });
    this.childrenByLocal(parent, 'EntitiesDescriptor').forEach(
      function (nested) {
        out = out.concat(self.entitiesIn(nested, names, here));
      });
    log.debug("Leaving WsFedRpMetadata.entitiesIn(). " + out.length);
    return out;
  }

  // The earliest of some xs:dateTime values; '' for none. One that does not
  // parse is EARLIER than any (2026-12-22): nothing compares below NaN, so
  // it used to hide a later value that had passed. consume() refuses it.
  private earliest(values) {
    const { log } = this.deps.helpers;
    log.debug("Entering WsFedRpMetadata.earliest().");
    let best = '';
    values.forEach(function (one) {
      const text = String(one || '').trim();
      if (text && (!best || (Number.isFinite(Date.parse(best)) &&
                             !(Date.parse(text) >= Date.parse(best))))) {
        best = text;
      }
    });
    log.debug("Leaving WsFedRpMetadata.earliest(). " + (best || 'none'));
    return best;
  }

  // What is wrong with a certificate as a WS-Federation token's recipient,
  // or ''. The rule is `wsfed.ts`'s `tokenRecipientFor()`'s, asked at the
  // door so that a certificate written here is one a sign-in can use: RSA
  // is wrapped to, EC agreed with and ML-KEM encapsulated to by
  // `crypto.encryptElement()`.
  /**
   * Says what is wrong with a certificate a WS-Federation token would be
   * encrypted to.
   *
   * @param value - base64 DER or PEM
   * @returns the problem as a sentence, or ''
   */
  certificateProblem(value: string): string {
    const { log } = this.deps.helpers;
    const { stsCrypto, spMetadata } = this.deps;
    log.debug("Entering WsFedRpMetadata.certificateProblem().");
    try {
      const key: any = stsCrypto.recipientPublicKey(spMetadata.toPem(value));
      const type = String((key && key.asymmetricKeyType) || '');
      if (type !== 'rsa' && type !== 'ec' && !/^ml-kem/.test(type)) {
        log.debug("Leaving WsFedRpMetadata.certificateProblem(). " +
                  (type || 'unknown'));
        return 'its key is ' + (type || 'of an unknown type') + ', and XML ' +
               'Encryption here wraps to RSA, agrees with EC or ' +
               'encapsulates to ML-KEM';
      }
      log.debug("Leaving WsFedRpMetadata.certificateProblem().");
      return '';
    } catch (e) {
      log.debug("Caught in WsFedRpMetadata.certificateProblem(): " +
                ((e && e.message) || e));
      log.debug("Leaving WsFedRpMetadata.certificateProblem().");
      return 'it is not a certificate this service can read (' +
             ((e && e.message) || e) + ')';
    }
  }

  // ---------------------------------------------------------------------------
  // AN UPLOADED DOCUMENT: the size cap, then `consume()`.
  // ---------------------------------------------------------------------------
  /**
   * Consumes a WS-Federation relying party's metadata an administrator
   * uploaded or pasted.
   *
   * @param identifier - the application's identifier or one of its wtrealms
   * @param xml - the document
   * @param actor - who uploaded it
   * @returns what was written, or a refusal carrying its error code
   */
  upload(identifier: string, xml: string, actor?: string): Record<string, any> {
    const { config } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering WsFedRpMetadata.upload(). identifier=" + identifier);
    const text = String(xml == null ? '' : xml);
    const cap = Number(config.value('saml2.spMetadataMaxBytes'));
    if (Buffer.byteLength(text, 'utf8') > cap) {
      log.debug("Leaving WsFedRpMetadata.upload(). Too large.");
      return this.refused('STS-WSFED-0036', identifier, 'the uploaded ' +
        'document is larger than ' + cap + ' bytes', 'The document is ' +
        'larger than ' + cap + ' bytes (saml2.spMetadataMaxBytes), which no ' +
        'relying party\'s metadata is. Nothing on the entry was changed.');
    }
    const answer = this.consume(identifier, text, 'upload', actor);
    log.debug("Leaving WsFedRpMetadata.upload(). ok=" + answer.ok);
    return answer;
  }

  // ---------------------------------------------------------------------------
  // CONSUMING A DOCUMENT: check it — the entry, the document, its identity,
  // its expiry, its signature, its key — then write it in one save. Every
  // refusal leaves the entry exactly as it was.
  // ---------------------------------------------------------------------------
  /**
   * Consumes a WS-Federation relying party's metadata onto its application
   * entry: the encryption certificate, and the passive endpoint as the reply
   * address where the entry has none.
   *
   * @param identifier - the application's identifier or one of its wtrealms
   * @param xml - the document
   * @param how - how it arrived, for the record
   * @param actor - who asked
   * @returns `ok` with what was written, or a refusal carrying its code
   */
  consume(identifier: string, xml: string, how: string,
          actor?: string): Record<string, any> {
    const { applications, spMetadata } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering WsFedRpMetadata.consume(). identifier=" + identifier);
    const record = applications.get(identifier);
    if (!record) {
      log.debug("Leaving WsFedRpMetadata.consume(). No such application.");
      return this.refused('STS-WSFED-0035', identifier, 'there is no such ' +
        'application', 'There is no application "' + identifier + '" in ' +
        'this registry. Create it first, with its wtrealm as its ' +
        'identifier. Nothing was changed.');
    }
    const fields = record.fields || {};
    const name = String(record.identifier || identifier);
    if (this.valuesOf(fields.appAllowedProtocol).indexOf('wsfed') < 0) {
      log.debug("Leaving WsFedRpMetadata.consume(). Not a WS-Federation " +
                "application.");
      return this.refused('STS-WSFED-0035', name, 'the application is not ' +
        'declared for WS-Federation', 'The application "' + name + '" is ' +
        'not declared for WS-Federation, so it has no wtrealm a relying ' +
        'party\'s metadata could describe. Declare it first. Nothing was ' +
        'changed.');
    }
    const names = [name].concat(this.valuesOf(fields.wsfedRealm))
      .filter(function (one, i, all) {
        return all.indexOf(one) === i;
      });
    const parsed = this.parse(xml, names);
    if (!parsed.ok) {
      log.debug("Leaving WsFedRpMetadata.consume(). Unusable.");
      return this.refused('STS-WSFED-0037', name, 'the metadata document ' +
        'is unusable: ' + parsed.why, 'The metadata document is unusable: ' +
        parsed.why + '. Nothing on the entry was changed.');
    }
    if (names.indexOf(String(parsed.entityId)) < 0) {
      log.debug("Leaving WsFedRpMetadata.consume(). Somebody else's " +
                "entityID.");
      return this.refused('STS-WSFED-0038', name, 'the document describes "' +
        parsed.entityId + '"', 'The document describes the entityID "' +
        parsed.entityId + '", which is not a wtrealm of this application ("' +
        names.join('", "') + '"). Consuming it would register another ' +
        'relying party\'s key here. Nothing on the entry was changed.');
    }
    if (parsed.validUntil &&
        !Number.isFinite(Date.parse(parsed.validUntil))) {
      log.debug("Leaving WsFedRpMetadata.consume(). Unreadable expiry.");
      return this.refused('STS-WSFED-0039', name, 'the document\'s ' +
        'validUntil is not a date', 'The document\'s validUntil ("' +
        parsed.validUntil + '") is not an xs:dateTime, so whether it has ' +
        'expired cannot be told (saml-metadata-2.0-os section 2.2.1). ' +
        'Nothing on the entry was changed.');
    }
    if (parsed.validUntil && Date.parse(parsed.validUntil) <= Date.now()) {
      log.debug("Leaving WsFedRpMetadata.consume(). Expired.");
      return this.refused('STS-WSFED-0039', name, 'the document expired at ' +
        parsed.validUntil, 'The document\'s validUntil (' +
        parsed.validUntil + ') has passed, so it is expired ' +
        '(saml-metadata-2.0-os section 2.2.1). Nothing on the entry was ' +
        'changed.');
    }
    const anchors = spMetadata.trustAnchorsFor(fields);
    let signature = parsed.signed ? 'signed-not-verified' : 'unsigned';
    if (anchors.length) {
      const verdict = spMetadata.verifyMetadataSignature(String(xml), parsed,
                                                         anchors);
      if (!verdict.ok) {
        log.debug("Leaving WsFedRpMetadata.consume(). Signature refused.");
        return this.refused('STS-WSFED-0040', name, 'the document\'s ' +
          'signature was not verified: ' + verdict.why, 'This relying ' +
          'party\'s metadata must be signed by a trust anchor (' +
          anchors.length + ' configured: samlSpMetadataSigningCertificate ' +
          'on the entry and saml2.metadataTrustAnchors), and ' + verdict.why +
          '. Nothing on the entry was changed.');
      }
      signature = 'verified';
    }
    const skipped = (parsed.skipped || []).slice(0);
    if (parsed.certificate) {
      const bad = this.certificateProblem(parsed.certificate);
      if (bad && parsed.certificateUse !== 'encryption') {
        skipped.push('the KeyDescriptor with no use is not an encryption ' +
                     'key: ' + bad);
        parsed.certificate = '';
      } else if (bad) {
        log.debug("Leaving WsFedRpMetadata.consume(). Unusable key.");
        return this.refused('STS-WSFED-0041', name, 'the metadata carries ' +
          'an encryption certificate this service cannot use: ' + bad,
          'The metadata carries an encryption certificate this service ' +
          'cannot encrypt a token to: ' + bad + '. Nothing on the entry ' +
          'was changed.');
      }
    }
    const written: any = applications.consumeWsFedMetadataFields(name,
      { certificate: parsed.certificate, replyUrl: parsed.replyUrl },
      { actor: actor || '', how: how });
    if (!written.ok) {
      const code = this.deps.errorCodes.codeOf(written) || 'STS-WSFED-0042';
      log.debug("Leaving WsFedRpMetadata.consume(). The entry would not " +
                "take it.");
      return this.refused(code, name, 'the application entry would not ' +
        'take the consumed metadata: ' + (written.errors || []).join(' '),
        (written.errors || []).join(' '));
    }
    if (written.replyUrl === 'kept') {
      skipped.push('the PassiveRequestorEndpoint "' + parsed.replyUrl +
                   '" was not added: the entry already has a reply address, ' +
                   'and a document never displaces one');
    }
    skipped.forEach(function (why) {
      log.warn('wsfed: consuming the metadata for ' + name + ': ' + why + '.');
    });
    log.info('wsfed: consumed the relying party metadata for ' + name + ' (' +
             how + '): ' + (parsed.certificate ? 'an ' +
             parsed.certificateUse + ' certificate' : 'no encryption ' +
             'certificate') + ', reply address ' + written.replyUrl +
             '; signature ' + signature + '.');
    log.debug("Leaving WsFedRpMetadata.consume(). Consumed.");
    return {
      ok: true, application: name, how: how,
      entityId: String(parsed.entityId),
      signature: signature,
      certificateUse: parsed.certificate ? String(parsed.certificateUse) : '',
      replyUrl: String(parsed.replyUrl || ''),
      replyUrlState: String(written.replyUrl),
      skipped: skipped,
      message: 'The metadata was consumed. ' +
        (parsed.certificate
          ? 'Its ' + parsed.certificateUse + ' certificate is ' +
            'samlEncryptionCertificate now, and this relying party\'s token ' +
            'is encrypted to it.'
          : 'It names no encryption certificate, so ' +
            'samlEncryptionCertificate was left as it was.') +
        (written.replyUrl === 'added'
          ? ' Its PassiveRequestorEndpoint is the registered reply address.'
          : '') +
        ' The document\'s own signature: ' + signature + '.' +
        (skipped.length ? ' Not used: ' + skipped.join('; ') + '.' : '')
    };
  }

  // A refusal: the audit row with its code (never sent), and the answer
  // with the code marked on it the registry's way.
  // error-code: none — the helper's definition; every caller passes its code
  private refused(code: string, identifier: string, why: string,
                  sentence: string): Record<string, any> {
    const { audit, errorCodes } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering WsFedRpMetadata.refused(). " + code);
    audit.failure(code, {
      protocol: 'WS-Federation', channel: 'internal',
      target: String(identifier || ''),
      summary: 'the WS-Federation relying party metadata for ' +
               String(identifier || '(unnamed)') + ' was not consumed: ' + why,
      // error-code: none — the helper's own row; every caller passes its code
      outcome: 'refused'
    });
    log.debug("Leaving WsFedRpMetadata.refused().");
    return errorCodes.mark({ ok: false, errors: [sentence] }, code);
  }

  // Every value of a field as trimmed non-empty strings.
  private valuesOf(value) {
    const { log } = this.deps.helpers;
    log.debug("Entering WsFedRpMetadata.valuesOf().");
    const list = Array.isArray(value) ? value
      : (value === undefined || value === null ? [] : [value]);
    log.debug("Leaving WsFedRpMetadata.valuesOf().");
    return list.map(function (one) {
      return String(one).trim();
    }).filter(function (one) {
      return one !== '';
    });
  }
}

// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2): `protocol_stack.ts`
// builds it after `saml/sp_metadata`'s; the exports are facades.
const slot = new InstanceSlot<WsFedRpMetadata>(
  'ws-federation/rp_metadata',
  () => new WsFedRpMetadata(WsFedRpMetadata.defaultDeps()),
  function (_instance: WsFedRpMetadata): void {
    // Nothing to wire: a library with no slot, table or job.
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * A WS-Federation relying party's own metadata, consumed onto its application
 * entry (#2993).
 * @namespace
 */
export = {
  WsFedRpMetadata: WsFedRpMetadata,
  /** Installs the instance the composition root built. */
  installInstance: (instance: WsFedRpMetadata): void => slot.install(instance),
  /** Says where the instance in use came from. */
  instanceOrigin: (): string => slot.origin(),
  parse: slot.forward('parse'),
  certificateProblem: slot.forward('certificateProblem'),
  upload: slot.forward('upload'),
  consume: slot.forward('consume')
};
