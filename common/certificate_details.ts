// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: certificate_details.ts
//
// ===========================================================================
// ONE CERTIFICATE, EVERY FIELD, AND THE PATH IT BUILDS (2026-09-13).
//
// `/admin/pki` and `/admin/crypto-metadata` both draw certificates and, until
// this date, both stopped at a subject, a serial prefix, a date and sixteen
// characters of a thumbprint — so the question a reader brings to a
// certificate authority (what is IN it, and does it chain) had to be answered
// with `openssl x509 -text` on a PEM copied out of a `<details>`. This is the
// MODEL both pages and `GET /admin-api/certificates` answer from, so the three
// cannot describe one certificate three ways.
//
// ---------------------------------------------------------------------------
// THE MECHANISM IS x509.js's AND THE COMPLETENESS IS HERE.
//
// `common/crypto_impl/x509.js`'s `describeCertificate()`,
// `describeExtension()` and `verifyChain()` are the certificate inspector,
// so an extension this service names is named by ONE table and a signature
// verified here is verified by one function. That module is this service's
// own since #1280, previously a copy of the parent project's, and it is
// not re-synced. The split is `crypto.js`'s again: x509.js is the
// mechanism, and this file adds what a DETAILS view owes and that
// inspector deliberately does not carry — the tbsCertificate's inner
// signature algorithm beside the outer one,
// every RDN of both names with its attribute OID, the time TYPE of each
// validity bound (a 2050 date written as UTCTime is a certificate that expired
// in 1950), the public key's parameters and bytes, the two unique identifiers,
// and the signature value.
//
// **THE FINGERPRINTS ARE NODE'S AND NOT THE INSPECTOR'S.** That one computes
// them with Web Crypto and answers nulls where there is none, which is right
// for a browser page on a plain-HTTP origin and wrong for a server: node always
// has a digest, and a details view with two blank fingerprint rows would read
// as a certificate that has none.
//
// ---------------------------------------------------------------------------
// THE CHAIN IS BUILT, NOT ASSUMED.
//
// A certificate record here usually carries a `chainPem` beside it, and it is
// a SNAPSHOT — taken when the leaf was issued, and wrong the moment a Root is
// replaced (`tls/CLAUDE.md` records what that looked like). So `pathFor()`
// walks issuer to subject over the CANDIDATES it is handed, matching the name
// AND verifying the signature at every hop, and reports where it stopped and
// why. A snapshot that no longer signs the leaf is therefore reported as a
// broken link rather than drawn as a chain, which is the whole value of a
// trust-chain view: one that agreed with whatever the record said would be
// right exactly when nobody needed it.
//
// **IT READS NO CALLER'S PEM.** This module describes what it is handed and
// decides nothing about where that came from; `admin-core/certificate_views.ts`
// is what guarantees every certificate reaching it is one this service holds.
//
// A LIBRARY (rule 3): it registers no route. It requires `config`,
// `common/crypto.js`, `pkijs` and `asn1js` — none of which requires it back —
// so it is a LEAF and anything here may require it. The `x509` and
// `pqc_x509` inspectors are this service's own since #1280 and are read
// through `common/crypto.js` since #2647.
//
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16). `CertificateDetails` takes the
// logger, `common/crypto.js`, `pkijs` and `asn1js` through its constructor, as
// `CertificateDetailsDeps`, and builds its table of DN attributes by OID from
// the inspector's, which `common/crypto.js` hands out (#2647). The
// module still exports `MAX_PATH`, `fingerprintOf`, `splitPem`,
// `extensionLabel`, `describe`, `pathFor` and `detailsFor`, for
// `admin-core/certificate_views.ts` and the tests. Since #50's R2 the
// composition root builds the instance (`CertificateDetails.defaultDeps()`)
// and installs it; the module's old export names are FACADES that forward to
// it, for the JavaScript callers, and a process without the root builds a
// default when this module finishes loading.
// ===========================================================================

import bunyan = require('bunyan');
import config = require('./config');

const log = bunyan.createLogger({
  name: 'certificate_details',
  level: config.value('global.logLevel')
});

// This service's one cryptographic module (#453): the fingerprints and the
// key import the key facts are read through, and since #2647 the X.509
// inspector (`crypto_impl/x509.js`: names, extensions, signature
// algorithms) and its post-quantum registry. Both are this service's own
// since #1280. The inspector's summary gets one thing wrong — see
// `publicKeyLabel()`.
import stsCrypto = require('./crypto');
import pkijs = require('pkijs');
import asn1js = require('asn1js');
import InstanceSlot = require('./instance_slot');

interface Logger {
  debug(message: string): void;
}

// The inspector modules are JavaScript with no declarations of their own, so
// each is described here by what this module reads of it.
interface CertificateDetailsDeps {
  log: Logger;
  stsCrypto: typeof stsCrypto;
  pkijs: typeof pkijs;
  asn1js: typeof asn1js;
}

// One certificate the path walk may use.
interface PathLink {
  pem: string;
  fingerprint: string;
  subject: string;
  issuer: string;
}

type PathStatus = 'complete' | 'incomplete' | 'unverified' | 'too-deep';

interface PathResult {
  path: PathLink[];
  status: PathStatus;
  reason: string;
}

type Candidate = string | { pem?: string } | null | undefined;

interface DetailsOptions {
  anchors?: Record<string, string>;
}

interface KeyFacts {
  type: string;
  modulusBits?: number;
  publicExponent?: string;
  namedCurve?: string;
}

// How far a path may be walked. Every hierarchy this service builds is at most
// five certificates deep (a leaf under a SPIFFE downstream CA: Root, realm
// Intermediate, SPIFFE Issuing CA, downstream CA, leaf); a limit well past
// that is only a guard against a loop two certificates could make.
/**
 * How many certificates a path walk may pass before it is stopped as a loop.
 */
import CommonProperties = require('./properties');
const MAX_PATH = CommonProperties.MAX_PATH;

// ---------------------------------------------------------------------------
// The readable name of an extension, from the inspector's own NAME for
// it — `subjectKeyIdentifier` becomes "Subject Key Identifier". A handful do
// not split into English and are written out; everything else is derived, so
// an extension the inspector's table learns tomorrow is labelled the day it
// does.
// ---------------------------------------------------------------------------
const EXTENSION_LABELS: Record<string, string> = {
  cRLDistributionPoints: 'CRL Distribution Points',
  extKeyUsage: 'Extended Key Usage',
  authorityInfoAccess: 'Authority Information Access',
  subjectInfoAccess: 'Subject Information Access',
  freshestCRL: 'Freshest CRL (Delta CRL Distribution Point)',
  ocspNoCheck: 'OCSP No Check',
  netscapeCertType: 'Netscape Certificate Type',
  subjectAltPublicKeyInfo: 'Subject Alternative Public Key Info',
  tlsFeature: 'TLS Feature (Must-Staple)'
};

/**
 * The model of one certificate, every field, and the path it builds: what
 * `/admin/pki`, `/admin/crypto-metadata` and `GET /admin-api/certificates`
 * answer from.
 *
 * The mechanism is the inspector's (`common/crypto_impl/x509.js`); this
 * class adds what a details view owes.
 */
class CertificateDetails {
  /**
   * How many certificates a path walk may pass.
   */
  static readonly MAX_PATH = MAX_PATH;

  // -------------------------------------------------------------------------
  // A NAME, RDN BY RDN. The string form is the inspector's, so it
  // matches what `/admin/pki` already prints; the rows are what a string
  // cannot say — which attribute each value is, by OID, and in what order the
  // certificate actually carries them.
  // -------------------------------------------------------------------------
  private readonly dnByOid: Record<string, { short: string; label: string }>;

  /**
   * Builds the model, indexing the inspector's DN attributes by OID.
   *
   * @param deps - the logger, node's crypto, pkijs, asn1js and the
   *   X.509 and post-quantum inspectors
   */
  constructor(private readonly deps: CertificateDetailsDeps) {
    deps.log.debug("Entering CertificateDetails.constructor().");
    this.dnByOid = CertificateDetails.buildDnByOid(deps);
    deps.log.debug("Leaving CertificateDetails.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the modules the load-time instance is built from
   */
  static defaultDeps(): CertificateDetailsDeps {
    log.debug("Entering CertificateDetails.defaultDeps().");
    log.debug("Leaving CertificateDetails.defaultDeps().");
    return {
      log: log,
      stsCrypto: stsCrypto,
      pkijs: pkijs,
      asn1js: asn1js
    };
  }

  private static buildDnByOid(deps: CertificateDetailsDeps):
      Record<string, { short: string; label: string }> {
    const { log, stsCrypto } = deps;
    log.debug("Entering CertificateDetails.buildDnByOid().");
    const out: Record<string, { short: string; label: string }> = {};
    Object.keys(stsCrypto.X509_DN_ATTRS || {}).forEach(function (short) {
      const entry = stsCrypto.X509_DN_ATTRS[short];
      out[entry.oid] = { short: short, label: entry.label };
    });
    log.debug("Leaving CertificateDetails.buildDnByOid().");
    return out;
  }

  /**
   * Returns an extension's readable label, derived from the inspector's
   * name for it.
   *
   * @param name - the inspector's name for the extension
   * @param oid - its OID
   * @returns the label, or "Unrecognised extension" when the inspector does not
   *   know it
   */
  extensionLabel(name: string, oid: string): string {
    const { log } = this.deps;
    log.debug("Entering CertificateDetails.extensionLabel().");
    if (EXTENSION_LABELS[name]) {
      log.debug("Leaving CertificateDetails.extensionLabel().");
      return EXTENSION_LABELS[name];
    }
    if (!name || name === oid) {
      log.debug("Leaving CertificateDetails.extensionLabel(). Unknown " +
                "extension.");
      return 'Unrecognised extension';
    }
    const words = String(name).replace(/([a-z0-9])([A-Z])/g, '$1 $2');
    log.debug("Leaving CertificateDetails.extensionLabel().");
    return words.charAt(0).toUpperCase() + words.slice(1);
  }

  private pemToDer(pem: unknown): Buffer {
    const { log } = this.deps;
    log.debug("Entering CertificateDetails.pemToDer().");
    const first = String(pem || '').match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
    log.debug("Leaving CertificateDetails.pemToDer().");
    return Buffer.from(String(first ? first[0] : pem)
      .replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
  }

  // Every PEM certificate in a bundle, in order. A chain attribute on a
  // directory entry is several certificates concatenated.
  /**
   * Splits a bundle into its PEM certificates, in order.
   *
   * @param text - the bundle
   * @returns each certificate's PEM
   */
  splitPem(text: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering CertificateDetails.splitPem().");
    const found = String(text || '').match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
    log.debug("Leaving CertificateDetails.splitPem(). " + found.length +
              " certificate(s).");
    return found.map(function (one) {
      return one + '\n';
    });
  }

  private colonHex(buffer: Uint8Array): string {
    const { log } = this.deps;
    log.debug("Entering CertificateDetails.colonHex().");
    const hex = Buffer.from(buffer).toString('hex').toUpperCase();
    log.debug("Leaving CertificateDetails.colonHex().");
    return (hex.match(/.{2}/g) || [hex]).join(':');
  }

  // The SHA-256 of the DER, lower-case hex with no separators. It is the
  // HANDLE a page links a certificate by, and it is the same computation
  // `common/pki.js`'s `thumbprintOf()` makes, so a thumbprint already printed
  // on either page is a handle that works.
  /**
   * Returns a certificate's SHA-256 fingerprint: the handle a page links a
   * certificate by, the same as `pki.js`'s `thumbprintOf()`.
   *
   * @param pem - the certificate
   * @returns lower-case hex with no separators
   */
  fingerprintOf(pem: unknown): string {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CertificateDetails.fingerprintOf().");
    log.debug("Leaving CertificateDetails.fingerprintOf().");
    return stsCrypto.digest('sha256', this.pemToDer(pem), 'hex');
  }

  private parse(pem: unknown): { der: Buffer; cert: pkijs.Certificate } {
    const { log, pkijs } = this.deps;
    log.debug("Entering CertificateDetails.parse().");
    const der = this.pemToDer(pem);
    const cert = pkijs.Certificate.fromBER(new Uint8Array(der));
    log.debug("Leaving CertificateDetails.parse().");
    return { der: der, cert: cert };
  }

  private nameOf(name: pkijs.RelativeDistinguishedNames) {
    const { log, stsCrypto } = this.deps;
    const dnByOid = this.dnByOid;
    log.debug("Entering CertificateDetails.nameOf().");
    const rdns = (name.typesAndValues || []).map(function (one) {
      const known = dnByOid[one.type] || null;
      // pkijs types an attribute value as `any`; the blocks read here are
      // the string and octet value blocks asn1js gives it.
      const block = one.value && (one.value as any).valueBlock;
      return {
        oid: one.type,
        short: known ? known.short : '',
        label: known ? known.label : 'Attribute ' + one.type,
        value: block && block.value !== undefined ? String(block.value)
          : (block && block.valueHexView
            ? Buffer.from(block.valueHexView).toString('hex') : '')
      };
    });
    log.debug("Leaving CertificateDetails.nameOf(). " + rdns.length +
              " attribute(s).");
    return { text: stsCrypto.distinguishedNameText(name) as string,
             attributes: rdns };
  }

  // A validity bound, with the ASN.1 type it is written in. RFC 5280 section
  // 4.1.2.5 requires UTCTime through 2049 and GeneralizedTime from 2050, and a
  // certificate that gets that wrong is read by every validator as a date a
  // century off — so the type is a FIELD here, not a formatting detail.
  private timeOf(time: pkijs.Time): { iso: string; type: string } {
    const { log } = this.deps;
    log.debug("Entering CertificateDetails.timeOf().");
    log.debug("Leaving CertificateDetails.timeOf().");
    return {
      iso: time.value.toISOString(),
      type: time.type === 1 ? 'GeneralizedTime' : 'UTCTime'
    };
  }

  private algorithmOf(identifier: pkijs.AlgorithmIdentifier):
      { oid: string; name: string; parameters: string } {
    const { log, stsCrypto, asn1js } = this.deps;
    log.debug("Entering CertificateDetails.algorithmOf().");
    const oid = identifier.algorithmId;
    const sig = stsCrypto.x509SignatureAlgorithmForOid(oid);
    const params = identifier.algorithmParams;
    let parameters = 'absent';
    if (params instanceof asn1js.Null) {
      parameters = 'NULL';
    } else if (params instanceof asn1js.ObjectIdentifier) {
      parameters = params.valueBlock.toString();
    } else if (params) {
      parameters = Buffer.from(params.toBER(false)).toString('hex');
    }
    log.debug("Leaving CertificateDetails.algorithmOf().");
    return { oid: oid, name: sig ? (sig.label || sig.id) : '',
             parameters: parameters };
  }

  // What node's OpenSSL can say about the key beyond its algorithm: the RSA
  // modulus and exponent, the EC curve. A post-quantum key is one it may not
  // be able to read (every one on node 22, the composites on 24), and that is
  // an ANSWER rather than an error — the SubjectPublicKeyInfo still names its
  // algorithm and its size.
  private keyFactsOf(spkiDer: Uint8Array): KeyFacts | null {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CertificateDetails.keyFactsOf().");
    try {
      const key = stsCrypto.publicKeyOf({ key: Buffer.from(spkiDer),
                                          format: 'der', type: 'spki' });
      const out: KeyFacts = { type: key.asymmetricKeyType };
      const details = key.asymmetricKeyDetails || {};
      if (details.modulusLength) {
        out.modulusBits = details.modulusLength;
      }
      if (details.publicExponent !== undefined) {
        out.publicExponent = String(details.publicExponent);
      }
      if (details.namedCurve) {
        out.namedCurve = details.namedCurve;
      }
      log.debug("Leaving CertificateDetails.keyFactsOf().");
      return out;
    } catch (e) {
      log.debug("Caught in CertificateDetails.keyFactsOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving CertificateDetails.keyFactsOf(). Not readable by " +
                "this runtime.");
      return null;
    }
  }

  // -------------------------------------------------------------------------
  // WHAT KIND OF KEY, IN ONE PHRASE. The inspector's summary imports the key
  // to learn a modulus or a curve and, for a composite ML-DSA key, reports
  // whatever its CLASSICAL half imported as — so an ML-DSA-44 + Ed25519 key
  // was summarised as "Ed25519", which is the half that is not post-quantum
  // and the one claim about that certificate a reader must not be misled on.
  // A post-quantum OID is therefore named from the registry that defines it,
  // and every other key keeps the inspector's answer.
  // -------------------------------------------------------------------------
  private publicKeyLabel(oid: string, inspectorSays: string): string {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CertificateDetails.publicKeyLabel().");
    const pq = stsCrypto.pqcAlgorithmForOid(oid);
    log.debug("Leaving CertificateDetails.publicKeyLabel().");
    return pq ? stsCrypto.pqcAlgorithmLabel(pq.id) : inspectorSays;
  }

  // -------------------------------------------------------------------------
  // ONE CERTIFICATE, DESCRIBED WHOLE.
  //
  // The order of `fields` is the order of the ASN.1 — tbsCertificate first,
  // then the outer signature algorithm and value — because that is the order
  // RFC 5280 section 4.1 writes them in and the order `openssl x509 -text`
  // prints them in, and a reader comparing the two should not have to hunt.
  // -------------------------------------------------------------------------
  /**
   * Describes one certificate whole, its fields in ASN.1 order.
   *
   * @param pem - the certificate
   * @returns a promise of the inspector's summary and every field: names RDN by
   *   RDN, validity with its time type, the key, the extensions and both
   *   signature algorithms
   */
  async describe(pem: string) {
    const { log, stsCrypto } = this.deps;
    const self = this;
    log.debug("Entering CertificateDetails.describe().");
    const parsed = this.parse(pem);
    const cert = parsed.cert;
    const summary = await stsCrypto.describeCertificateFields(
      new Uint8Array(parsed.der));
    const spki = cert.subjectPublicKeyInfo;
    const spkiDer = Buffer.from(spki.toSchema().toBER(false));
    const publicKeyBytes = Buffer.from(spki.subjectPublicKey.valueBlock
      .valueHexView);
    const signatureBytes = Buffer.from(cert.signatureValue.valueBlock
      .valueHexView);
    const serialHex = Buffer.from(cert.serialNumber.valueBlock.valueHexView)
      .toString('hex');
    const now = Date.now();
    const notBefore = cert.notBefore.value.getTime();
    const notAfter = cert.notAfter.value.getTime();
    const tbsSignature = this.algorithmOf(cert.signature);
    const outerSignature = this.algorithmOf(cert.signatureAlgorithm);
    const uniqueId = function (value: ArrayBuffer | undefined) {
      log.debug("Entering uniqueId().");
      log.debug("Leaving uniqueId().");
      return value && value.byteLength
        ? Buffer.from(value).toString('hex') : null;
    };
    const extensions = (summary.extensions || []).map(function (one) {
      return {
        oid: one.oid,
        name: one.name === one.oid ? '' : one.name,
        label: self.extensionLabel(one.name, one.oid),
        critical: !!one.critical,
        value: one.value === undefined ? null : one.value,
        text: stsCrypto.extensionValueText(one),
        parseError: one.parseError || null
      };
    });
    const out = {
      fingerprint: this.fingerprintOf(pem),
      pem: pem.replace(/\s*$/, '\n'),
      summary: {
        subject: summary.subject,
        issuer: summary.issuer,
        serialHex: serialHex,
        notBefore: summary.notBefore,
        notAfter: summary.notAfter,
        expired: notAfter < now,
        notYetValid: notBefore > now,
        daysRemaining: Math.floor((notAfter - now) / 86400000),
        publicKey: this.publicKeyLabel(spki.algorithm.algorithmId,
                                       summary.publicKey),
        signatureAlgorithm: summary.signatureAlgorithm,
        // Whether the NAMES match. Whether the certificate signed itself is
        // a property of the path, and `pathFor()` is what checks it.
        selfIssued: summary.subject === summary.issuer,
        ca: extensions.some(function (one) {
          return one.name === 'basicConstraints' && one.value &&
                 one.value.ca === true;
        }),
        extensionCount: extensions.length
      },
      fingerprints: {
        sha1: this.colonHex(stsCrypto.sha1Digest('certificate-fingerprint',
                                                 parsed.der)),
        sha256: this.colonHex(stsCrypto.digest('sha256', parsed.der))
      },
      fields: {
        tbsCertificate: {
          version: { value: summary.version, encoded: summary.version - 1 },
          serialNumber: {
            hex: serialHex,
            decimal: serialHex ? BigInt('0x' + serialHex).toString() : '0',
            octets: serialHex.length / 2
          },
          signature: tbsSignature,
          issuer: this.nameOf(cert.issuer),
          validity: {
            notBefore: this.timeOf(cert.notBefore),
            notAfter: this.timeOf(cert.notAfter)
          },
          subject: this.nameOf(cert.subject),
          subjectPublicKeyInfo: {
            algorithm: {
              oid: spki.algorithm.algorithmId,
              name: summary.publicKeyAlgorithm,
              parameters: this.algorithmOf(spki.algorithm).parameters
            },
            description: this.publicKeyLabel(spki.algorithm.algorithmId,
                                             summary.publicKey),
            key: this.keyFactsOf(spkiDer),
            publicKeyOctets: publicKeyBytes.length,
            publicKeyHex: publicKeyBytes.toString('hex'),
            // The SHA-256 of the whole SubjectPublicKeyInfo, which is what an
            // HPKP-style pin and `STS_SPKI_PIN` are made of.
            spkiSha256: stsCrypto.digest('sha256', spkiDer, 'base64')
          },
          issuerUniqueID: uniqueId(cert.issuerUniqueID),
          subjectUniqueID: uniqueId(cert.subjectUniqueID),
          extensions: extensions
        },
        signatureAlgorithm: outerSignature,
        // RFC 5280 section 4.1.1.2: the outer algorithm MUST equal the one
        // inside the signed part. A certificate where they differ is one a
        // validator refuses and a reader would never spot in a summary.
        signatureAlgorithmsAgree: tbsSignature.oid === outerSignature.oid &&
                                  tbsSignature.parameters ===
                                  outerSignature.parameters,
        signatureValue: {
          octets: signatureBytes.length,
          hex: signatureBytes.toString('hex')
        }
      }
    };
    log.debug("Leaving CertificateDetails.describe(). " +
              out.summary.subject);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE PATH FROM A CERTIFICATE UP TO A SELF-SIGNED ONE, OVER THE CANDIDATES
  // GIVEN.
  //
  // At every hop: every candidate whose SUBJECT is this certificate's ISSUER
  // is tried, and the first whose key VERIFIES the signature is taken. Names
  // alone are not enough and this is the case that proves it — a replaced
  // Root has the same subject as the one it replaced, so a walk by name would
  // draw a complete chain to a certificate that signs nothing on it.
  //
  // `status` is one of four, and each is a different thing to do about it:
  //
  //   complete     ends at a certificate that signed itself
  //   incomplete   no candidate carries the issuer's name
  //   unverified   candidates carry the name and none of their keys verifies
  //   too-deep     the walk passed MAX_PATH, which only a loop produces
  // -------------------------------------------------------------------------
  // Each link of a chain, from pki.js's door (#1368). Lazily: this module is
  // required by what pki.js's own callers load, and it needs pki.js only when a
  // dialog is opened.
  private chainLinks(pems: string[]): Promise<any[]> {
    const { log } = this.deps;
    log.debug("Entering CertificateDetails.chainLinks().");
    log.debug("Leaving CertificateDetails.chainLinks().");
    return require('./pki').verifyChain(pems);
  }

  private async signedBy(childPem: string, parentPem: string):
      Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering CertificateDetails.signedBy().");
    try {
      const links = await this.chainLinks([childPem, parentPem]);
      log.debug("Leaving CertificateDetails.signedBy().");
      return !!(links[0] && links[0].signatureValid);
    } catch (e) {
      log.debug("Caught in CertificateDetails.signedBy(): " +
                ((e && e.message) || e));
      log.debug("Leaving CertificateDetails.signedBy(). It could not be " +
                "checked.");
      return false;
    }
  }

  /**
   * Walks the path from a certificate up to a self-signed one over the
   * candidates given.
   *
   * At each hop a candidate is taken only when its key verifies the signature,
   * not merely because its subject matches.
   *
   * @param pem - the certificate
   * @param candidates - the certificates the path may use, as PEM strings or
   *   objects carrying `pem`
   * @returns a promise of the path and its status (`complete`, `incomplete`,
   *   `unverified` or `too-deep`) with the reason
   */
  async pathFor(pem: string, candidates?: Candidate[] | null):
      Promise<PathResult> {
    const { log, stsCrypto } = this.deps;
    const self = this;
    log.debug("Entering CertificateDetails.pathFor().");
    const pool: PathLink[] = [];
    const seen: Record<string, boolean> = {};
    (candidates || []).forEach(function (one) {
      const text = typeof one === 'string' ? one : one && one.pem;
      if (!text) {
        return;
      }
      let fp: string;
      let names: { subject: string; issuer: string };
      try {
        fp = self.fingerprintOf(text);
        const cert = self.parse(text).cert;
        names = { subject: stsCrypto.distinguishedNameText(cert.subject),
                  issuer: stsCrypto.distinguishedNameText(cert.issuer) };
      } catch (e) {
        log.debug("Caught in CertificateDetails.pathFor(): " +
                  ((e && e.message) || e));
        return;
      }
      if (seen[fp]) {
        return;
      }
      seen[fp] = true;
      pool.push({ pem: text, fingerprint: fp, subject: names.subject,
                  issuer: names.issuer });
    });

    const start = this.parse(pem).cert;
    const path: PathLink[] = [{ pem: pem, fingerprint: this.fingerprintOf(pem),
                                subject: stsCrypto.distinguishedNameText(
                                  start.subject),
                                issuer: stsCrypto.distinguishedNameText(
                                  start.issuer) }];
    let status: PathStatus = 'complete';
    let reason = '';
    while (true) {
      const current = path[path.length - 1];
      if (current.subject === current.issuer &&
          await this.signedBy(current.pem, current.pem)) {
        break;
      }
      if (path.length >= MAX_PATH) {
        status = 'too-deep';
        reason = 'The walk passed ' + MAX_PATH + ' certificates without ' +
                 'reaching one that signed itself, which only a loop ' +
                 'produces.';
        break;
      }
      const named = pool.filter(function (one) {
        return one.subject === current.issuer &&
               one.fingerprint !== current.fingerprint &&
               !path.some(function (p) {
                 return p.fingerprint === one.fingerprint;
               });
      });
      if (!named.length) {
        status = 'incomplete';
        reason = 'No certificate this service holds is named "' +
                 current.issuer + '", so the path stops at "' +
                 current.subject + '".';
        break;
      }
      let found: PathLink | null = null;
      for (let i = 0; i < named.length && !found; i++) {
        if (await this.signedBy(current.pem, named[i].pem)) {
          found = named[i];
        }
      }
      if (!found) {
        status = 'unverified';
        reason = named.length + ' certificate(s) held here are named "' +
                 current.issuer + '" and none of their keys verifies the ' +
                 'signature on "' + current.subject + '" — the issuer was ' +
                 'replaced by one with the same name.';
        break;
      }
      path.push(found);
    }
    log.debug("Leaving CertificateDetails.pathFor(). " + path.length +
              " certificate(s), " + status + ".");
    return { path: path, status: status, reason: reason };
  }

  // -------------------------------------------------------------------------
  // A CERTIFICATE AND ITS TRUST CHAIN, which is what a details view draws.
  //
  // `options.anchors` maps a fingerprint to a sentence naming what that
  // anchor is to THIS service ("this service's Root CA"), so a chain that
  // ends at a self-signed certificate says whether it is one anybody here has
  // installed.
  // -------------------------------------------------------------------------
  /**
   * Describes a certificate and its trust chain, as a details view draws them.
   *
   * @param pem - the certificate
   * @param candidates - the certificates the path may use
   * @param options - `anchors`, a map from fingerprint to a sentence naming
   *   what that anchor is to this service
   * @returns a promise of the certificate, each link of the chain (role,
   *   signature validity, expiry, whether its issuer may certify, anchor), the
   *   chain status, and whether the chain is trusted
   */
  async detailsFor(pem: string, candidates?: Candidate[] | null,
                   options?: DetailsOptions | null) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CertificateDetails.detailsFor().");
    const opts = options || {};
    const anchors = opts.anchors || {};
    const built = await this.pathFor(pem, candidates);
    const links = await this.chainLinks(built.path.map(function (one) {
      return one.pem;
    }));
    const chain = [];
    for (let i = 0; i < built.path.length; i++) {
      const one = built.path[i];
      const link = links[i] || {};
      const last = i === built.path.length - 1;
      const endsSelfSigned = last && built.status === 'complete';
      // What this certificate's issuer is allowed to do, judged at the
      // position: everything above the first certifies the one below it.
      const above = !last ? links[i + 1] : (endsSelfSigned ? link : null);
      const usage = above && above.keyUsage;
      const described = await this.describe(one.pem);
      chain.push({
        position: i,
        fingerprint: one.fingerprint,
        subject: one.subject,
        issuer: one.issuer,
        role: i === 0 ? 'the certificate'
          : (endsSelfSigned ? 'trust anchor' : 'intermediate'),
        // A link that is not the last is always signed by the next; the last
        // is checked against ITSELF only when the walk ended there.
        signatureValid: (!last || endsSelfSigned) ? !!link.signatureValid
                                                  : null,
        signedBy: !last ? built.path[i + 1].subject
          : (endsSelfSigned ? one.subject : null),
        expired: !!link.expired,
        notYetValid: !!link.notYetValid,
        issuerMayCertify: usage
          ? stsCrypto.keyUsagePermits(usage, 'keyCertSign') : null,
        anchor: endsSelfSigned ? (anchors[one.fingerprint] || null) : null,
        certificate: described
      });
    }
    const first = chain[0].certificate;
    const out = {
      fingerprint: first.fingerprint,
      certificate: first,
      chain: chain,
      chainStatus: built.status,
      chainReason: built.reason,
      chainTrusted: built.status === 'complete' &&
                    chain.every(function (one) {
                      return one.signatureValid !== false && !one.expired &&
                             !one.notYetValid &&
                             one.issuerMayCertify !== false;
                    }) &&
                    !!anchors[chain[chain.length - 1].fingerprint]
    };
    log.debug("Leaving CertificateDetails.detailsFor(). " + chain.length +
              " link(s), " + built.status + ".");
    return out;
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
const slot = new InstanceSlot<CertificateDetails>(
  'common/certificate_details',
  () => new CertificateDetails(CertificateDetails.defaultDeps()),
  null,
  log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * One certificate, every field, and the path it builds: the model both
 * certificate pages and the management API answer from.
 *
 * The exports forward to the instance the composition root installs.
 *
 * @namespace
 */
export = {
  CertificateDetails: CertificateDetails,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: CertificateDetails): void =>
    slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  MAX_PATH: CertificateDetails.MAX_PATH,
  fingerprintOf: slot.forward('fingerprintOf'),
  splitPem: slot.forward('splitPem'),
  extensionLabel: slot.forward('extensionLabel'),
  describe: slot.forward('describe'),
  pathFor: slot.forward('pathFor'),
  detailsFor: slot.forward('detailsFor')
};
