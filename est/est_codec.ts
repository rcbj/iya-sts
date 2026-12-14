// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: est_codec.ts
//
// ---------------------------------------------------------------------------
// THE FOUR WIRE SHAPES EST ADDS, AND NOTHING ELSE (2026-09-13).
//
// RFC 7030 is a thin protocol over three older formats, and RFC 8951 is the
// document that says what "thin" was supposed to mean on the wire. What this
// file encodes and decodes is exactly the part of it that is EST's own:
//
//   * a BODY — base64 of a DER value, with the whitespace RFC 8951 section 3
//     tolerates and nothing else (`decodeBody()`, `base64Lines()`);
//   * a CERTS-ONLY CMS message — a degenerate SignedData with certificates and
//     no signer (RFC 7030 section 4.1.3, RFC 5652 section 5, the "certs-only"
//     smime-type of RFC 8551) — `certsOnly()`;
//   * the CSR ATTRIBUTES response — `SEQUENCE OF AttrOrOID` (RFC 7030 section
//     4.5.2) — `csrAttrs()`;
//   * the SERVER-GENERATED KEY response — `multipart/mixed` with a PKCS#8 part
//     and a certs-only part (RFC 7030 section 4.4.2) — `multipartMixed()`.
//
// **WHAT IS NOT HERE IS THE POINT.** A PKCS#10 request is read by
// `common/cert_enrollment.ts`'s `parseCsr()`, which verifies the proof of
// possession; a certificate is built by `common/pki.js`. EST reading a CSR for
// itself would be a second reader with a second idea of what a request asks
// for, and the core exists so there is one.
//
// **THE DER IS WRITTEN BY HAND, AND THAT IS A DECISION.** A certs-only message
// carries certificates VERBATIM: pkijs re-encodes a `Certificate` from its
// parsed fields when it serialises one, and a certificate re-encoded with a
// different length form, or a post-quantum key the library reads as opaque, is
// a certificate whose signature no longer verifies — found by a client, one
// algorithm in a few, with a message about a signature rather than an encoder.
// Four tag-length-value writers and an OID encoder are all four shapes need,
// and every byte of each certificate goes out as the CA signed it.
//
// A LIBRARY (rule 3): it registers no route and requires only `helpers.js`.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `EstCodec` takes the modules it uses through its constructor
// (`EstCodecDeps`). Since #50's R2 the composition root builds the instance
// (`EstCodec.defaultDeps()`) and installs it; the module's old export names are
// FACADES that forward to it, for the JavaScript callers, and a process without
// the root builds a default when the module finishes loading. `EstCodec` is
// exported beside them for the composition root.
// ---------------------------------------------------------------------------

import stsCrypto = require('../common/crypto');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import algorithmRegistry = require('../common/crypto_impl/algorithm_registry');
const { log } = helpers;

// The OIDs this file writes, in one table so the csrattrs response and the
// crypto report read the same numbers.
/**
 * The object identifiers this codec writes, shared by the CSR attributes
 * response and the crypto report.
 */
const OIDS = {
  data: '1.2.840.113549.1.7.1',
  signedData: '1.2.840.113549.1.7.2',
  extensionRequest: '1.2.840.113549.1.9.14',
  challengePassword: '1.2.840.113549.1.9.7',
  subjectAltName: '2.5.29.17',
  extKeyUsage: '2.5.29.37',
  decryptKeyIdentifier: '1.2.840.113549.1.9.16.2.37',
  asymmetricDecryptKeyIdentifier: '1.2.840.113549.1.9.16.2.54'
};

// The signature algorithms a client may sign its request with, as csrattrs
// names them (RFC 7030 section 4.5.2: "the OID of a signature algorithm"). The
// list is what `parseCsr()` VERIFIES and a sensible client picks from — the
// classical three, Ed25519, ML-DSA's three parameter sets and, since #2634,
// the hybrids ML-DSA-87-ES384 and ML-DSA-65-ES384 under their RFC 10073 OIDs
// (read from the registry, which `x509.verifyBytes()` verifies through) — not
// every algorithm this service's own encoder (`x509.js`, since #1280)
// knows, because a long list tells a client nothing about which to prefer.
/**
 * The signature algorithms the CSR attributes response offers a client to sign
 * its request with: ECDSA with SHA-256 and SHA-384, RSA with SHA-256, Ed25519,
 * ML-DSA's three parameter sets and the two hybrids.
 */
const SIGNATURE_ALGORITHMS = [
  { oid: '1.2.840.10045.4.3.2', name: 'ecdsa-with-SHA256' },
  { oid: '1.2.840.10045.4.3.3', name: 'ecdsa-with-SHA384' },
  { oid: '1.2.840.113549.1.1.11', name: 'sha256WithRSAEncryption' },
  { oid: '1.3.101.112', name: 'Ed25519' },
  { oid: '2.16.840.1.101.3.4.3.17', name: 'ML-DSA-44' },
  { oid: '2.16.840.1.101.3.4.3.18', name: 'ML-DSA-65' },
  { oid: '2.16.840.1.101.3.4.3.19', name: 'ML-DSA-87' }
].concat(algorithmRegistry.hybridNames().map(function (name) {
  // Named as the ML-DSA rows are, by the algorithm rather than the OID's
  // ASN.1 identifier; only the OID goes on the wire (`csrAttributesFor()`).
  return { oid: String(algorithmRegistry.byId(name).oid), name: name };
}));

// What `EstCodec` needs from the rest of the service: the modules this file
// used to reach for itself, passed in so that the composition root can build
// one and a test can build one with stubs.
interface EstCodecDeps {
  stsCrypto: typeof stsCrypto;
  log: typeof log;
}

/**
 * The wire shapes EST adds over its older formats: a base64 body, a certs-only
 * CMS message, the CSR attributes response and the server-generated key's
 * `multipart/mixed` response.
 *
 * It reads no CSR and builds no certificate; the DER is written by hand so that
 * certificates travel verbatim.
 */
class EstCodec {
  /**
   * Builds the codec from its dependencies.
   *
   * @param deps - `common/crypto.js` and the logger, from
   * `EstCodec.defaultDeps()` or the composition root
   */
  constructor(private readonly deps: EstCodecDeps) {
    deps.log.debug("Entering EstCodec.constructor().");
    deps.log.debug("Leaving EstCodec.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the real modules the codec depends on, as the composition root
   * passes them.
   *
   * @returns the dependencies
   */
  static defaultDeps(): EstCodecDeps {
    log.debug("Entering EstCodec.defaultDeps().");
    log.debug("Leaving EstCodec.defaultDeps().");
    return {
      stsCrypto: stsCrypto,
      log: log
    };
  }

  // ---------------------------------------------------------------------------
  // DER.
  // ---------------------------------------------------------------------------
  /**
   * Encodes a DER length.
   *
   * @param length - the content's length in bytes
   * @returns the length octets
   */
  lengthOctets(length) {
    const { log } = this.deps;
    log.debug("Entering EstCodec.lengthOctets().");
    if (length < 0x80) {
      log.debug("Leaving EstCodec.lengthOctets(). Short form.");
      return Buffer.from([length]);
    }
    const bytes = [];
    let rest = length;
    while (rest > 0) {
      bytes.unshift(rest & 0xff);
      rest = Math.floor(rest / 256);
    }
    log.debug("Leaving EstCodec.lengthOctets(). Long form.");
    return Buffer.from([0x80 | bytes.length].concat(bytes));
  }

  /**
   * Encodes a DER tag-length-value.
   *
   * @param tag - the tag byte
   * @param content - the content, or a list of pieces to concatenate
   * @returns the encoding
   */
  tlv(tag, content) {
    const { log } = this.deps;
    log.debug("Entering EstCodec.tlv(). tag=" + tag);
    const body = Buffer.concat((Array.isArray(content) ? content : [content])
      .map(function (one) {
        return Buffer.from(one);
      }));
    log.debug("Leaving EstCodec.tlv().");
    return Buffer.concat([Buffer.from([tag]), this.lengthOctets(body.length),
                          body]);
  }

  /**
   * Encodes an OBJECT IDENTIFIER in DER.
   *
   * @param dotted - the OID in dotted form
   * @returns the encoding
   * @throws when `dotted` is not an object identifier
   */
  oid(dotted) {
    const { log } = this.deps;
    log.debug("Entering EstCodec.oid(). " + dotted);
    const arcs = String(dotted).split('.').map(function (one) {
      return Number(one);
    });
    if (arcs.length < 2 || arcs.some(function (arc) {
      return !Number.isInteger(arc) || arc < 0;
    })) {
      log.debug("Leaving EstCodec.oid(). Malformed.");
      throw new Error('not an object identifier: ' + dotted);
    }
    const out = [];
    // A hot path: no Entering/Leaving pair, because this runs once per arc of
    // every OID written and a pair per arc would drown the log.
    const push = function push(value) {
      const septets = [value & 0x7f];
      let rest = Math.floor(value / 128);
      while (rest > 0) {
        septets.unshift((rest & 0x7f) | 0x80);
        rest = Math.floor(rest / 128);
      }
      septets.forEach(function (one) {
        out.push(one);
      });
    };
    push(arcs[0] * 40 + arcs[1]);
    arcs.slice(2).forEach(push);
    log.debug("Leaving EstCodec.oid().");
    return this.tlv(0x06, Buffer.from(out));
  }

  /**
   * Encodes a UTF8String in DER.
   *
   * @param text - the text
   * @returns the encoding
   */
  utf8String(text) {
    const { log } = this.deps;
    log.debug("Entering EstCodec.utf8String().");
    log.debug("Leaving EstCodec.utf8String().");
    return this.tlv(0x0c, Buffer.from(String(text), 'utf8'));
  }

  /**
   * Decodes a PEM block to DER.
   *
   * @param pem - the PEM text
   * @returns the DER bytes
   */
  pemToDer(pem) {
    const { log } = this.deps;
    log.debug("Entering EstCodec.pemToDer().");
    const body = String(pem || '').replace(/-----[^-]+-----/g, '')
      .replace(/\s+/g, '');
    log.debug("Leaving EstCodec.pemToDer().");
    return Buffer.from(body, 'base64');
  }

  // ---------------------------------------------------------------------------
  // A REQUEST BODY. RFC 8951 section 3 settled that EST bodies are base64 and
  // that a line break or space inside one is not an error. It did NOT make any
  // other byte acceptable, and the lenient reading — node's `Buffer.from(x,
  // 'base64')` skipping whatever it does not recognise — is how a body that is
  // half a PEM header decodes to a DER value that happens to parse. So: only
  // the alphabet, `=` padding at the end, and SP / HTAB / CR / LF anywhere.
  // ---------------------------------------------------------------------------
  /**
   * Decodes an EST request body strictly: only the base64 alphabet, `=` padding
   * at the end, and whitespace anywhere (RFC 8951 section 3).
   *
   * @param bytes - the body
   * @returns `{ ok: true, der }`, or `{ ok: false, why }`
   */
  decodeBody(bytes) {
    const { log } = this.deps;
    log.debug("Entering EstCodec.decodeBody().");
    const text = Buffer.isBuffer(bytes) ? bytes.toString('latin1')
                                        : String(bytes == null ? '' : bytes);
    const compact = text.replace(/[ \t\r\n]+/g, '');
    if (!compact.length) {
      log.debug("Leaving EstCodec.decodeBody(). Empty.");
      return { ok: false, why: 'The request body is empty.' };
    }
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
      log.debug("Leaving EstCodec.decodeBody(). Not the alphabet.");
      return { ok: false,
               why: 'The request body is not base64: it contains a ' +
               'character outside the base64 alphabet, padding and ' +
               'whitespace (RFC 8951 section 3).' };
    }
    if (compact.length % 4 !== 0) {
      log.debug("Leaving EstCodec.decodeBody(). Truncated.");
      return { ok: false,
               why: 'The request body is not base64: its length is ' +
               'not a multiple of four, so it was cut off or padded wrongly.' };
    }
    const der = Buffer.from(compact, 'base64');
    // Re-encoding catches the one lenient case the pattern above still admits:
    // non-zero bits in the last character before the padding.
    if (der.toString('base64') !== compact) {
      log.debug("Leaving EstCodec.decodeBody(). Not canonical.");
      return { ok: false, why: 'The request body is not canonical base64.' };
    }
    log.debug("Leaving EstCodec.decodeBody(). " + der.length + " byte(s).");
    return { ok: true, der: der };
  }

  // Base64 at 64 characters a line with CRLF, which is what RFC 2045's
  // Content-Transfer-Encoding: base64 and every EST client reads.
  /**
   * Encodes DER as base64 at 64 characters a line, each ending in CRLF.
   *
   * @param der - the bytes
   * @returns the text
   */
  base64Lines(der) {
    const { log } = this.deps;
    log.debug("Entering EstCodec.base64Lines().");
    const text = Buffer.from(der).toString('base64');
    const lines = [];
    for (let i = 0; i < text.length; i += 64) {
      lines.push(text.slice(i, i + 64));
    }
    log.debug("Leaving EstCodec.base64Lines().");
    return lines.join('\r\n') + '\r\n';
  }

  // ---------------------------------------------------------------------------
  // CERTS-ONLY. ContentInfo { signedData, [0] SignedData { version 1,
  // digestAlgorithms {}, encapContentInfo { id-data }, certificates [0] {…},
  // signerInfos {} } }. Version 1 because nothing in it needs a later one (RFC
  // 5652 section 5.1); the certificates go in the order given, leaf-most first,
  // because RFC 7030 section 4.1.3 names the CA certificates and nothing
  // requires a sort, and a client reading them builds its path from the names.
  // ---------------------------------------------------------------------------
  /**
   * Encodes a certs-only CMS message (RFC 7030 section 4.1.3): a SignedData
   * with the certificates, verbatim and in the order given, and no signer.
   *
   * @param pems - the PEM certificates
   * @returns the DER ContentInfo
   */
  certsOnly(pems) {
    const { log } = this.deps;
    log.debug("Entering EstCodec.certsOnly().");
    const certificates = (pems || []).map(this.pemToDer.bind(this))
      .filter(function (der) {
      return der.length > 0;
    });
    const signedData = this.tlv(0x30, [
      this.tlv(0x02, Buffer.from([0x01])),
      this.tlv(0x31, Buffer.alloc(0)),
      this.tlv(0x30, this.oid(OIDS.data)),
      this.tlv(0xa0, certificates),
      this.tlv(0x31, Buffer.alloc(0))
    ]);
    log.debug("Leaving EstCodec.certsOnly(). " + certificates.length +
              " certificate(s).");
    return this.tlv(0x30,
                    [this.oid(OIDS.signedData), this.tlv(0xa0, signedData)]);
  }

  // ---------------------------------------------------------------------------
  // CSR ATTRIBUTES. `items` is a list of `{ oid }` (a bare OBJECT IDENTIFIER)
  // or
  // `{ type, values }` (an Attribute), where each value is `{ oid }` or
  // `{ utf8 }`.
  // ---------------------------------------------------------------------------
  /**
   * Encodes the CSR attributes response (RFC 7030 section 4.5.2), a `SEQUENCE
   * OF AttrOrOID`.
   *
   * @param items - each `{ oid }` (a bare OID) or `{ type, values }` (an
   * Attribute whose values are `{ oid }` or `{ utf8 }`)
   * @returns the DER
   */
  csrAttrs(items) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering EstCodec.csrAttrs().");
    const encoded = (items || []).map(function (item) {
      if (item.type) {
        return self.tlv(0x30,
                        [self.oid(item.type), self.tlv(0x31, (item.values || [])
          .map(function (value) {
            return value.oid ? self.oid(value.oid) :
                   self.utf8String(value.utf8);
          }))]);
      }
      return self.oid(item.oid);
    });
    log.debug("Leaving EstCodec.csrAttrs(). " + encoded.length + " item(s).");
    return this.tlv(0x30, encoded);
  }

  // ---------------------------------------------------------------------------
  // THE SERVER-GENERATED KEY RESPONSE. Each part carries its own Content-Type
  // and Content-Transfer-Encoding: base64, which RFC 8951 section 3.2 restored
  // after RFC 7030's text had made the header optional in one place and not
  // another. The boundary is random so that no base64 line can collide with it
  // (none can anyway — a boundary line starts with two hyphens, which the
  // base64 alphabet does not contain — but a fixed boundary is a fingerprint).
  //
  // **EACH PART'S BASE64 ENDS WITH ITS OWN LINE BREAK (#209, 2026-09-24)**,
  // so a part is followed by TWO CRLFs before the next delimiter. RFC 2046
  // section 5.1.1 attaches the CRLF before a delimiter to the delimiter, so
  // with one CRLF a parser hands the part over with its last base64 line
  // unterminated — which is correct, and which libest's estclient (Cisco's
  // reference EST client) cannot decode: OpenSSL 1.1's base64 BIO drops a
  // final line with no newline, so `--pem-output` after /serverkeygen
  // failed with "OSSL error: (null)" while /simpleenroll's single-part body,
  // which ends in CRLF, converted. The extra CRLF is whitespace inside the
  // base64, which RFC 8951 section 3.1 tells every reader to tolerate.
  // ---------------------------------------------------------------------------
  /**
   * Builds the server-generated key response's `multipart/mixed` body (RFC 7030
   * section 4.4.2), each part base64 with its own headers and a random
   * boundary.
   *
   * @param parts - each `{ contentType, der }`
   * @returns `{ boundary, body }`
   */
  multipartMixed(parts) {
    const { log, stsCrypto } = this.deps;
    const self = this;
    log.debug("Entering EstCodec.multipartMixed().");
    const boundary = 'est-' + stsCrypto.randomBytes(12).toString('hex');
    const chunks = [];
    (parts || []).forEach(function (part) {
      chunks.push('--' + boundary + '\r\n' +
                  'Content-Type: ' + part.contentType + '\r\n' +
                  'Content-Transfer-Encoding: base64\r\n\r\n' +
                  self.base64Lines(part.der) + '\r\n');
    });
    chunks.push('--' + boundary + '--\r\n');
    log.debug("Leaving EstCodec.multipartMixed(). " + (parts || []).length +
              " part(s).");
    return { boundary: boundary, body: Buffer.from(chunks.join(''), 'latin1') };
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
const slot = new InstanceSlot<EstCodec>(
  'est/est_codec',
  () => new EstCodec(EstCodec.defaultDeps()),
  null,
  log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The EST wire encodings.
 *
 * Exports the `EstCodec` class, its OID tables, and facades that forward to the
 * installed instance.
 *
 * @namespace
 */
export = {
  EstCodec: EstCodec,
  /**
   * Installs the instance the facades forward to.
   */
  installInstance: (instance: EstCodec): void => slot.install(instance),
  /**
   * Says where the current instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  OIDS: OIDS,
  SIGNATURE_ALGORITHMS: SIGNATURE_ALGORITHMS,
  decodeBody: slot.forward('decodeBody'),
  base64Lines: slot.forward('base64Lines'),
  certsOnly: slot.forward('certsOnly'),
  csrAttrs: slot.forward('csrAttrs'),
  multipartMixed: slot.forward('multipartMixed'),
  pemToDer: slot.forward('pemToDer'),
  oid: slot.forward('oid')
};
