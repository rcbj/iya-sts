// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
// File: pqc_x509.js
//
// ---------------------------------------------------------------------------
// POST-QUANTUM KEYS AND SIGNATURES *AS X.509 SEES THEM*.
//
// `pqc.js` is the algorithms; this is the PKIX binding of them, and the two
// are separate files because the same algorithm is a different set of BYTES in
// the two worlds. A JOSE ML-DSA key is an AKP JWK whose `pub` is base64url; an
// X.509 one is a SubjectPublicKeyInfo whose BIT STRING is the same octets with
// no wrapping at all. Nothing about ML-DSA changes between them, and every
// byte around it does.
//
// FOUR DOCUMENTS DEFINE WHAT IS IN HERE, AND ALL FOUR ARE PUBLISHED RFCs:
//
//   * RFC 9881 — ML-DSA in X.509. Three signature algorithms, three public key
//     algorithms, one private key CHOICE with three arms (below).
//   * RFC 9909 — SLH-DSA in X.509. Twelve parameter sets, and both halves of
//     the key are raw octets: "-- KEY no ASN.1 wrapping --".
//   * RFC 9935 — ML-KEM in X.509. A KEM has no signature, so these appear here
//     only as a SUBJECT key: a certificate that certifies a key-establishment
//     key, which is what a post-quantum encryption certificate is.
//   * RFC 10073 — Composite ML-DSA, eighteen algorithms (OIDs .37 to .54).
//     It was draft-ietf-lamps-pq-composite-sigs-19 until #2545 (2026-12-08),
//     and the RFC changed nothing technical: the Prefix, M', the OIDs, the
//     Labels and the pre-hashes are -19's, so a key or certificate made
//     under the draft is one the RFC reads.
//
// ---------------------------------------------------------------------------
// THE PRIVATE KEY IS A CHOICE, AND WHICH ARM YOU WRITE IS INTEROPERABILITY
//
// RFC 9881 section 6 gives ML-DSA private keys three encodings inside the
// OneAsymmetricKey `privateKey` OCTET STRING:
//
//     ML-DSA-44-PrivateKey ::= CHOICE {
//       seed [0] OCTET STRING (SIZE (32)),
//       expandedKey OCTET STRING (SIZE (2560)),
//       both SEQUENCE { seed OCTET STRING (SIZE (32)),
//                       expandedKey OCTET STRING (SIZE (2560)) } }
//
// The RFC RECOMMENDS `seed`, and OpenSSL 3.5 writes `both`. This module writes
// `seed` by default and READS ALL THREE, which is the only combination that is
// both conformant and able to open what the most widely deployed producer
// emits. `encodePkcs8()` takes the arm as an option so the page can show what
// each one looks like — that difference is the sort of thing a debugger exists
// to make visible. ML-KEM (RFC 9935) has the identical CHOICE with a 64-byte
// seed; SLH-DSA has no CHOICE at all, only raw octets.
//
// ---------------------------------------------------------------------------
// COMPOSITE: THE SAME CONSTRUCTION AS pqc.js, THREE DIFFERENT ENCODINGS
//
// The message representative is identical — M' = Prefix || Label || len(ctx)
// || ctx || PH(M), with the Label passed down as the ML-DSA context — and the
// labels in this table are the same strings pqc.js carries. What differs is
// how the TRADITIONAL component is written down, and all three differences are
// one-line changes that produce a signature nothing else will verify:
//
//   1. the ECDSA public key keeps its 0x04 uncompressed prefix here and loses
//      it in JOSE (section 4 of the draft against RFC 7518 section 6.2.1);
//   2. the ECDSA signature is a DER Ecdsa-Sig-Value here and fixed-width
//      r || s in JOSE;
//   3. the RSA components exist here and not in JOSE at all.
//
// THE TRADITIONAL HALF IS MADE BY NODE'S OPENSSL (ASVS 5.0.0 11.2.4,
// 2026-11-30): the ECDSA (P-256, P-384, P-521) and EdDSA (Ed25519, Ed448)
// key pair, its public key and its signature, through a KeyObject built
// from the composite's own private half (`tradPrivateKey()`), so no secret
// scalar meets @noble/curves' BigInt arithmetic, which is not constant
// time. OpenSSL writes the Ecdsa-Sig-Value as DER (`dsaEncoding: 'der'`),
// which is what the draft's section 4 asks for and what (2) means; the long
// form a P-521 signature needs is OpenSSL's own (#445's defect was
// noble 1.4.0's one-byte length). VERIFYING IS OPENSSL'S TOO SINCE #3042
// (2026-12-19, ASVS 5.0.0 11.2.1), and so is the composite pre-hash
// (`HASHES`): until then @noble/curves verified the ECDSA and EdDSA halves
// and @noble/hashes hashed the message, on public values only. This file
// still reads the DER itself first (`ecdsaRsFromDer()`, strictly minimal),
// so what OpenSSL is handed is the one encoding accepted from every curve.
// The independent second reading moved into the tests:
// tests/composite_openssl_paths.js and tests/composite_legacy_keys.js
// verify with @noble/curves what this file signs and the reverse. The RSA
// half is node's Web Crypto, as before. No @noble module is required here.
//
// So this module implements the composite from the draft directly rather than
// calling pqc.js's version, and tests/pki_pqc_x509.js holds the two apart by
// asserting that a composite certificate verifies with OpenSSL 3.5 while the
// JOSE encoding of the same key does not appear anywhere in it.
//
// ALL EIGHTEEN ARE HERE SINCE #2545 (2026-12-08). The two brainpool
// composites (id-MLDSA65-ECDSA-brainpoolP256r1-SHA512 and
// id-MLDSA87-ECDSA-brainpoolP384r1-SHA512) were left out while the classical
// half ran on @noble/curves, which has no brainpool and would have meant
// writing a curve. Node's OpenSSL has both RFC 5639 curves, so they sign AND
// verify there (`verifyEcdsaOnNode()`); the strict DER reading of the
// signature is the same as every other ECDSA half's.
//
// NO DOM, and no Web Crypto except where an RSA composite forces it — which is
// why every pure post-quantum path in this file works on a plain-HTTP origin
// where `crypto.subtle` does not exist. tests/pki_pqc_x509.js drives all of it
// in node and hands the result to OpenSSL 3.5 through node's own crypto, which
// is the only implementation in reach that knows these algorithms.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
// The traditional half's keys and signatures (ASVS 5.0.0 11.2.4).
var nodeCrypto = require("crypto");
var asn1js = require("asn1js");
var pqc = require("./pqc");
var bytes = require("./crypto_bytes");
// ML-KEM on node's OpenSSL, in @noble/post-quantum 0.4.1's shape (#363).
var mlkem = require("../pq_native");

var log = bunyan.createLogger({
  name: "pqc_x509",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch {
      // No logger yet: this is its level. No CONFIG_FILE is info.
      return "info";
    }
  })()
});

var asBytes = bytes.asBytes;
var concatBytes = bytes.concatBytes;
var strBytes = bytes.strBytes;

// ---------------------------------------------------------------------------
// The OIDs.
//
// ML-DSA and SLH-DSA use ONE identifier for the key and for the signature —
// there is no hash to name beside it, which is the whole point of a signature
// scheme that does its own hashing — so a single table serves both fields.
// ML-KEM's identifiers can only ever appear in a SubjectPublicKeyInfo.
// ---------------------------------------------------------------------------
var SIG_OIDS = {
  'ML-DSA-44': '2.16.840.1.101.3.4.3.17',
  'ML-DSA-65': '2.16.840.1.101.3.4.3.18',
  'ML-DSA-87': '2.16.840.1.101.3.4.3.19',
  'SLH-DSA-SHA2-128s': '2.16.840.1.101.3.4.3.20',
  'SLH-DSA-SHA2-128f': '2.16.840.1.101.3.4.3.21',
  'SLH-DSA-SHA2-192s': '2.16.840.1.101.3.4.3.22',
  'SLH-DSA-SHA2-192f': '2.16.840.1.101.3.4.3.23',
  'SLH-DSA-SHA2-256s': '2.16.840.1.101.3.4.3.24',
  'SLH-DSA-SHA2-256f': '2.16.840.1.101.3.4.3.25',
  'SLH-DSA-SHAKE-128s': '2.16.840.1.101.3.4.3.26',
  'SLH-DSA-SHAKE-128f': '2.16.840.1.101.3.4.3.27',
  'SLH-DSA-SHAKE-192s': '2.16.840.1.101.3.4.3.28',
  'SLH-DSA-SHAKE-192f': '2.16.840.1.101.3.4.3.29',
  'SLH-DSA-SHAKE-256s': '2.16.840.1.101.3.4.3.30',
  'SLH-DSA-SHAKE-256f': '2.16.840.1.101.3.4.3.31'
};

var KEM_OIDS = {
  'ML-KEM-512': '2.16.840.1.101.3.4.4.1',
  'ML-KEM-768': '2.16.840.1.101.3.4.4.2',
  'ML-KEM-1024': '2.16.840.1.101.3.4.4.3'
};

// FIPS 203 Table 3, the two lengths this module has to know: the public key,
// so a SubjectPublicKeyInfo can be checked rather than trusted, and the seed,
// which is the (d || z) pair RFC 9935's `seed` arm carries.
var KEM_SIZES = {
  'ML-KEM-512': { publicKey: 800, secretKey: 1632, seed: 64,
                 prim: mlkem.ml_kem512 },
  'ML-KEM-768': { publicKey: 1184, secretKey: 2400, seed: 64,
                 prim: mlkem.ml_kem768 },
  'ML-KEM-1024': { publicKey: 1568, secretKey: 3168, seed: 64,
                  prim: mlkem.ml_kem1024 }
};

// ---------------------------------------------------------------------------
// The traditional halves of a composite, in their X.509 spellings.
//
// `sigHash` is NOT always the pre-hash: id-MLDSA65-RSA3072-PSS-SHA512
// pre-hashes with SHA-512 and instantiates RSASSA-PSS with SHA-256, because
// the draft fixes the PSS parameters per RSA SIZE (its Table 2 and Table 3)
// and the pre-hash per ALGORITHM. Reading one value off the algorithm name
// gives the wrong signature for four of the sixteen entries below, so both are
// written out per entry rather than derived.
// ---------------------------------------------------------------------------
var EC_CURVE_OIDS = {
  'P-256': '1.2.840.10045.3.1.7',
  'P-384': '1.3.132.0.34',
  'P-521': '1.3.132.0.35',
  // RFC 5639's curves, by the OIDs RFC 10073's Appendix B names (#2545).
  'brainpoolP256r1': '1.3.36.3.3.2.8.1.1.7',
  'brainpoolP384r1': '1.3.36.3.3.2.8.1.1.11'
};

// Node's name for each curve, which tradPrivateKey() holds a key to.
var NODE_CURVES = {
  'P-256': 'prime256v1',
  'P-384': 'secp384r1',
  'P-521': 'secp521r1',
  'brainpoolP256r1': 'brainpoolP256r1',
  'brainpoolP384r1': 'brainpoolP384r1'
};

var TRAD_EC = {
  // Every curve's ECDSA half is VERIFIED by node's OpenSSL
  // (`verifyEcdsaOnNode()`) after the same strict DER reading (#3042). The
  // NIST curves' second, independent reading is @noble/curves in the
  // tests; the brainpool curves have none, @noble/curves having no
  // brainpool, and that is said here rather than discovered.
  'P-256': { oid: EC_CURVE_OIDS['P-256'], fieldLen: 32 },
  'P-384': { oid: EC_CURVE_OIDS['P-384'], fieldLen: 48 },
  'P-521': { oid: EC_CURVE_OIDS['P-521'], fieldLen: 66 },
  'brainpoolP256r1': { oid: EC_CURVE_OIDS.brainpoolP256r1, fieldLen: 32 },
  'brainpoolP384r1': { oid: EC_CURVE_OIDS.brainpoolP384r1, fieldLen: 48 }
};

var RSA_OID = '1.2.840.113549.1.1.1';

// The composite pre-hashes, on node's OpenSSL since #3042 (they were
// @noble/hashes). SHAKE256 at 64 bytes is the XOF with `outputLength`.
// Each answers a Uint8Array, the shape compositeMessage() joins, and names
// its algorithm literally so the inventory (crypto_inventory.js) reads it
// off the call.
function prehashSha256(msg) {
  log.debug("Entering prehashSha256().");
  var out = nodeCrypto.createHash('sha256')
    .update(Buffer.from(asBytes(msg))).digest();
  log.debug("Leaving prehashSha256().");
  return new Uint8Array(out);
}

function prehashSha384(msg) {
  log.debug("Entering prehashSha384().");
  var out = nodeCrypto.createHash('sha384')
    .update(Buffer.from(asBytes(msg))).digest();
  log.debug("Leaving prehashSha384().");
  return new Uint8Array(out);
}

function prehashSha512(msg) {
  log.debug("Entering prehashSha512().");
  var out = nodeCrypto.createHash('sha512')
    .update(Buffer.from(asBytes(msg))).digest();
  log.debug("Leaving prehashSha512().");
  return new Uint8Array(out);
}

// SHAKE256, which the inventory's algorithm catalog does not spell;
// named here and allowed by tests/crypto_algorithm_inventory.js, as
// X-Wing's XWING_XOF is.
var COMPOSITE_XOF = 'shake256';

function prehashShake256(msg) {
  log.debug("Entering prehashShake256().");
  var out = nodeCrypto.createHash(COMPOSITE_XOF, { outputLength: 64 })
    .update(Buffer.from(asBytes(msg))).digest();
  log.debug("Leaving prehashShake256().");
  return new Uint8Array(out);
}

var HASHES = {
  'SHA-256': prehashSha256,
  'SHA-384': prehashSha384,
  'SHA-512': prehashSha512,
  'SHAKE256/64': prehashShake256
};

function hashFn(name) {
  log.debug("Entering hashFn(). name=" + name);
  var found = HASHES[name];
  if (!found) {
    log.debug("Leaving hashFn(). Unknown.");
    throw new Error('No hash function named ' + name + ' in this build.');
  }
  log.debug("Leaving hashFn().");
  return found;
}

// Section 6 of the composite draft, transcribed one entry at a time. `id` is
// this project's own lower-case handle; `name` is the draft's.
var COMPOSITE_ALGS = {
  'mldsa44-rsa2048-pss-sha256': {
    name: 'id-MLDSA44-RSA2048-PSS-SHA256',
    oid: '1.3.6.1.5.5.7.6.37',
    label: 'COMPSIG-MLDSA44-RSA2048-PSS-SHA256',
    mldsa: 'ML-DSA-44', ph: 'SHA-256',
    trad: { kind: 'rsa', bits: 2048, pss: true, sigHash: 'SHA-256',
           saltLength: 32 }
  },
  'mldsa44-rsa2048-pkcs15-sha256': {
    name: 'id-MLDSA44-RSA2048-PKCS15-SHA256',
    oid: '1.3.6.1.5.5.7.6.38',
    label: 'COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256',
    mldsa: 'ML-DSA-44', ph: 'SHA-256',
    trad: { kind: 'rsa', bits: 2048, pss: false, sigHash: 'SHA-256' }
  },
  'mldsa44-ed25519-sha512': {
    name: 'id-MLDSA44-Ed25519-SHA512',
    oid: '1.3.6.1.5.5.7.6.39',
    label: 'COMPSIG-MLDSA44-Ed25519-SHA512',
    mldsa: 'ML-DSA-44', ph: 'SHA-512',
    trad: { kind: 'ed', name: 'Ed25519' }
  },
  'mldsa44-ecdsa-p256-sha256': {
    name: 'id-MLDSA44-ECDSA-P256-SHA256',
    oid: '1.3.6.1.5.5.7.6.40',
    label: 'COMPSIG-MLDSA44-ECDSA-P256-SHA256',
    mldsa: 'ML-DSA-44', ph: 'SHA-256',
    trad: { kind: 'ec', curve: 'P-256', sigHash: 'SHA-256' }
  },
  'mldsa65-rsa3072-pss-sha512': {
    name: 'id-MLDSA65-RSA3072-PSS-SHA512',
    oid: '1.3.6.1.5.5.7.6.41',
    label: 'COMPSIG-MLDSA65-RSA3072-PSS-SHA512',
    mldsa: 'ML-DSA-65', ph: 'SHA-512',
    trad: { kind: 'rsa', bits: 3072, pss: true, sigHash: 'SHA-256',
           saltLength: 32 }
  },
  'mldsa65-rsa3072-pkcs15-sha512': {
    name: 'id-MLDSA65-RSA3072-PKCS15-SHA512',
    oid: '1.3.6.1.5.5.7.6.42',
    label: 'COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512',
    mldsa: 'ML-DSA-65', ph: 'SHA-512',
    trad: { kind: 'rsa', bits: 3072, pss: false, sigHash: 'SHA-256' }
  },
  'mldsa65-rsa4096-pss-sha512': {
    name: 'id-MLDSA65-RSA4096-PSS-SHA512',
    oid: '1.3.6.1.5.5.7.6.43',
    label: 'COMPSIG-MLDSA65-RSA4096-PSS-SHA512',
    mldsa: 'ML-DSA-65', ph: 'SHA-512',
    trad: { kind: 'rsa', bits: 4096, pss: true, sigHash: 'SHA-384',
           saltLength: 48 }
  },
  'mldsa65-rsa4096-pkcs15-sha512': {
    name: 'id-MLDSA65-RSA4096-PKCS15-SHA512',
    oid: '1.3.6.1.5.5.7.6.44',
    label: 'COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512',
    mldsa: 'ML-DSA-65', ph: 'SHA-512',
    trad: { kind: 'rsa', bits: 4096, pss: false, sigHash: 'SHA-384' }
  },
  'mldsa65-ecdsa-p256-sha512': {
    name: 'id-MLDSA65-ECDSA-P256-SHA512',
    oid: '1.3.6.1.5.5.7.6.45',
    label: 'COMPSIG-MLDSA65-ECDSA-P256-SHA512',
    mldsa: 'ML-DSA-65', ph: 'SHA-512',
    trad: { kind: 'ec', curve: 'P-256', sigHash: 'SHA-256' }
  },
  'mldsa65-ecdsa-p384-sha512': {
    name: 'id-MLDSA65-ECDSA-P384-SHA512',
    oid: '1.3.6.1.5.5.7.6.46',
    label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512',
    mldsa: 'ML-DSA-65', ph: 'SHA-512',
    trad: { kind: 'ec', curve: 'P-384', sigHash: 'SHA-384' }
  },
  'mldsa65-ecdsa-brainpoolp256r1-sha512': {
    name: 'id-MLDSA65-ECDSA-brainpoolP256r1-SHA512',
    oid: '1.3.6.1.5.5.7.6.47',
    label: 'COMPSIG-MLDSA65-ECDSA-BP256-SHA512',
    mldsa: 'ML-DSA-65', ph: 'SHA-512',
    trad: { kind: 'ec', curve: 'brainpoolP256r1', sigHash: 'SHA-256' }
  },
  'mldsa65-ed25519-sha512': {
    name: 'id-MLDSA65-Ed25519-SHA512',
    oid: '1.3.6.1.5.5.7.6.48',
    label: 'COMPSIG-MLDSA65-Ed25519-SHA512',
    mldsa: 'ML-DSA-65', ph: 'SHA-512',
    trad: { kind: 'ed', name: 'Ed25519' }
  },
  'mldsa87-ecdsa-p384-sha512': {
    name: 'id-MLDSA87-ECDSA-P384-SHA512',
    oid: '1.3.6.1.5.5.7.6.49',
    label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512',
    mldsa: 'ML-DSA-87', ph: 'SHA-512',
    trad: { kind: 'ec', curve: 'P-384', sigHash: 'SHA-384' }
  },
  'mldsa87-ecdsa-brainpoolp384r1-sha512': {
    name: 'id-MLDSA87-ECDSA-brainpoolP384r1-SHA512',
    oid: '1.3.6.1.5.5.7.6.50',
    label: 'COMPSIG-MLDSA87-ECDSA-BP384-SHA512',
    mldsa: 'ML-DSA-87', ph: 'SHA-512',
    trad: { kind: 'ec', curve: 'brainpoolP384r1', sigHash: 'SHA-384' }
  },
  'mldsa87-ed448-shake256': {
    name: 'id-MLDSA87-Ed448-SHAKE256',
    oid: '1.3.6.1.5.5.7.6.51',
    label: 'COMPSIG-MLDSA87-Ed448-SHAKE256',
    mldsa: 'ML-DSA-87', ph: 'SHAKE256/64',
    trad: { kind: 'ed', name: 'Ed448' }
  },
  'mldsa87-rsa3072-pss-sha512': {
    name: 'id-MLDSA87-RSA3072-PSS-SHA512',
    oid: '1.3.6.1.5.5.7.6.52',
    label: 'COMPSIG-MLDSA87-RSA3072-PSS-SHA512',
    mldsa: 'ML-DSA-87', ph: 'SHA-512',
    trad: { kind: 'rsa', bits: 3072, pss: true, sigHash: 'SHA-256',
           saltLength: 32 }
  },
  'mldsa87-rsa4096-pss-sha512': {
    name: 'id-MLDSA87-RSA4096-PSS-SHA512',
    oid: '1.3.6.1.5.5.7.6.53',
    label: 'COMPSIG-MLDSA87-RSA4096-PSS-SHA512',
    mldsa: 'ML-DSA-87', ph: 'SHA-512',
    trad: { kind: 'rsa', bits: 4096, pss: true, sigHash: 'SHA-384',
           saltLength: 48 }
  },
  'mldsa87-ecdsa-p521-sha512': {
    name: 'id-MLDSA87-ECDSA-P521-SHA512',
    oid: '1.3.6.1.5.5.7.6.54',
    label: 'COMPSIG-MLDSA87-ECDSA-P521-SHA512',
    mldsa: 'ML-DSA-87', ph: 'SHA-512',
    trad: { kind: 'ec', curve: 'P-521', sigHash: 'SHA-512' }
  }
};

// NOTHING RFC 10073 DEFINES IS MISSING ANY MORE (#2545, 2026-12-08). The two
// brainpool composites were recorded here as absent, "in no library in this
// dependency tree", which stopped being true when the classical half moved
// to node's OpenSSL (2026-11-30): OpenSSL has both RFC 5639 curves. The
// table stays, empty, so that an algorithm a later revision defines and this
// build cannot run has the same place to be recorded WITH ITS REASON.
var COMPOSITE_MISSING = {};

var COMPOSITE_PREFIX = strBytes('CompositeAlgorithmSignatures2025');

// ---------------------------------------------------------------------------
// COMPOSITE ML-KEM AS A CERTIFICATE'S KEY (#2696, 2026-12-12).
//
// draft-ietf-lamps-pq-composite-kem-24 (4 December 2026): MLKEM768-X25519,
// MLKEM768-ECDH-P256 and MLKEM1024-ECDH-P384, the three rcbj named for XML
// Encryption, with -24's object identifiers (1.3.6.1.5.5.7.6.58, .59, .63)
// and labels, byte for byte what the debugger's engine writes and reads
// (rcbj/id-proto-debugger#683, `client/src/pqc_x509.js`). The combiner is
// section 4's:
//
//     ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)
//
// and the serializations section 5's, each a concatenation with no length
// prefix and no ASN.1 around the whole:
//
//   public key   the ML-KEM encapsulation key || the traditional public key
//                (X25519's 32 octets, or the uncompressed 0x04 EC point)
//   private key  the 64-octet ML-KEM seed d || z || the traditional private
//                key: X25519's 32 raw octets, or an ECPrivateKey (RFC 5915)
//                naming its curve and WITHOUT its publicKey
//   ciphertext   the ML-KEM ciphertext || the sender's ephemeral public key
//                in the public key's own encoding
//
// The ECDH secret is the x-coordinate alone (SP 800-56A 5.7.1.2), X25519's
// its K. `tests/xml_composite.js` holds this to -24's Appendix G vectors.
//
// **NOT `pqc.js`'s COMPOSITE_KEMS**, which are draft -08's (Entrust's
// prototype OIDs, the `QSF-` labels) and stay what the JWE paths use: a key
// from one does not decapsulate under the other, and nothing outside XML
// Encryption changes here.
//
// THE SEED, NOT THE EXPANDED KEY, is what is decapsulated from, because
// OpenSSL decapsulates from the seed (`expandPrivate()` says why the
// expanded form is avoided; ASVS 5.0.0 11.2.4).
//
// The identifiers are a DRAFT's, as the XML URIs that name these keys are
// this service's own (`algorithm_registry.js`, PROVISIONAL_XML): both move
// when the standards settle.
// ---------------------------------------------------------------------------
var COMPOSITE_KEM_ALGS = {
  'ML-KEM-768-X25519': { pqc: 'MLKEM768-X25519', mlkem: 'ML-KEM-768',
                         name: 'id-MLKEM768-X25519-SHA3-256',
                         oid: '1.3.6.1.5.5.7.6.58',
                         // 5c 2e 2f 2f 5e 5c, X-Wing's label, which -24
                         // adopts.
                         label: Buffer.from('5c2e2f2f5e5c', 'hex'),
                         trad: { kind: 'x25519', len: 32, pubLen: 32 } },
  'ML-KEM-768-P256': { pqc: 'MLKEM768-ECDH-P256', mlkem: 'ML-KEM-768',
                       name: 'id-MLKEM768-ECDH-P256-SHA3-256',
                       oid: '1.3.6.1.5.5.7.6.59',
                       label: Buffer.from('MLKEM768-P256', 'latin1'),
                       trad: { kind: 'ec', node: 'prime256v1', crv: 'P-256',
                               curve: 'P-256', len: 32, pubLen: 65 } },
  'ML-KEM-1024-P384': { pqc: 'MLKEM1024-ECDH-P384', mlkem: 'ML-KEM-1024',
                        name: 'id-MLKEM1024-ECDH-P384-SHA3-256',
                        oid: '1.3.6.1.5.5.7.6.63',
                        label: Buffer.from('MLKEM1024-P384', 'latin1'),
                        trad: { kind: 'ec', node: 'secp384r1', crv: 'P-384',
                                curve: 'P-384', len: 48, pubLen: 97 } }
};
var COMPOSITE_KEM_CT = { 'ML-KEM-768': 1088, 'ML-KEM-1024': 1568 };
// RFC 8410's PKCS#8 and SPKI prefixes for a raw X25519 key.
var X25519_PKCS8_PREFIX =
  Buffer.from('302e020100300506032b656e04220420', 'hex');
var X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

// ---------------------------------------------------------------------------
// The registry every caller reads: one entry per algorithm, whatever family.
// ---------------------------------------------------------------------------
var ALGS = {};

(function buildAlgs() {
  Object.keys(SIG_OIDS).forEach(function (name) {
    ALGS[name] = {
      id: name,
      name: name,
      family: name.indexOf('ML-DSA') === 0 ? 'ML-DSA' : 'SLH-DSA',
      use: 'sig',
      oid: SIG_OIDS[name],
      spec: name.indexOf('ML-DSA') === 0 ? 'RFC.9881' : 'RFC.9909'
    };
  });
  Object.keys(KEM_OIDS).forEach(function (name) {
    ALGS[name] = {
      id: name,
      name: name,
      family: 'ML-KEM',
      use: 'kem',
      oid: KEM_OIDS[name],
      spec: 'RFC.9935'
    };
  });
  Object.keys(COMPOSITE_KEM_ALGS).forEach(function (id) {
    var kemCfg = COMPOSITE_KEM_ALGS[id];
    ALGS[id] = {
      id: id,
      name: kemCfg.name,
      family: 'Composite ML-KEM',
      use: 'kem',
      oid: kemCfg.oid,
      spec: 'I-D.ietf-lamps-pq-composite-kem-24',
      compositeKem: kemCfg
    };
  });
  Object.keys(COMPOSITE_ALGS).forEach(function (id) {
    var cfg = COMPOSITE_ALGS[id];
    ALGS[id] = {
      id: id,
      name: cfg.name,
      family: 'Composite ML-DSA',
      use: 'sig',
      oid: cfg.oid,
      spec: 'RFC.10073',
      composite: cfg
    };
  });
})();

var ALG_BY_OID = (function buildAlgByOid() {
  var out = {};
  Object.keys(ALGS).forEach(function (id) {
    out[ALGS[id].oid] = ALGS[id];
  });
  return out;
})();

// The lower-case index, because the two registries that read this one spell
// their ids differently: pqc.js and the standards use 'ML-DSA-44', and
// key_material.js/x509.js lower-case every id they hold (the classical ones
// have always been 'ec-p256'). Rather than make every caller remember which
// spelling it has, every lookup here accepts either.
var ALG_BY_LOWER = (function buildAlgByLower() {
  var out = {};
  Object.keys(ALGS).forEach(function (id) {
    out[id.toLowerCase()] = ALGS[id];
  });
  return out;
})();

// The descriptor for an algorithm id, or null. Null rather than a throw for
// the same reason key_material.js's keyAlg() returns null: a stored object
// written by a newer build must be reportable as "this build does not know
// that algorithm" rather than crash the page that lists it.
function alg(id) {
  log.debug("Entering alg(). id=" + id);
  var found = ALGS[id] || ALG_BY_LOWER[String(id || '').toLowerCase()] || null;
  log.debug("Leaving alg().");
  return found;
}

function algForOid(oid) {
  log.debug("Entering algForOid(). oid=" + oid);
  var found = ALG_BY_OID[String(oid)] || null;
  log.debug("Leaving algForOid().");
  return found;
}

function isPqc(id) {
  log.debug("Entering isPqc(). id=" + id);
  var yes = !!alg(id);
  log.debug("Leaving isPqc(). " + yes);
  return yes;
}

function algIds(use) {
  log.debug("Entering algIds(). use=" + use);
  var out = Object.keys(ALGS).filter(function (id) {
    return !use || ALGS[id].use === use;
  });
  log.debug("Leaving algIds(). " + out.length + " of them.");
  return out;
}

// ---------------------------------------------------------------------------
// ASN.1 helpers — the four shapes this module builds, and nothing else.
// ---------------------------------------------------------------------------
function bufferOf(view) {
  log.debug("Entering bufferOf().");
  var out = asBytes(view);
  log.debug("Leaving bufferOf().");
  return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
}

function algorithmIdentifier(oid) {
  log.debug("Entering algorithmIdentifier(). oid=" + oid);
  // PARAMS ARE absent for every algorithm in this file. RFC 9881 section 3
  // and RFC 9909 section 4 both say the parameters field MUST be absent, and
  // an explicit NULL there — which is what an RSA AlgorithmIdentifier carries
  // and what a copied builder therefore tends to emit — makes a certificate
  // that OpenSSL 3.5 refuses to load with "unsupported algorithm".
  var out = new asn1js.Sequence({
    value: [new asn1js.ObjectIdentifier({ value: oid })]
  });
  log.debug("Leaving algorithmIdentifier().");
  return out;
}

function derOf(schema) {
  log.debug("Entering derOf().");
  var out = new Uint8Array(schema.toBER(false));
  log.debug("Leaving derOf().");
  return out;
}

// ---------------------------------------------------------------------------
// SubjectPublicKeyInfo
// ---------------------------------------------------------------------------
function encodeSpki(algId, pub) {
  log.debug("Entering encodeSpki(). alg=" + algId);
  var entry = alg(algId);
  if (!entry) {
    log.debug("Leaving encodeSpki(). Unknown algorithm.");
    throw new Error('Not a post-quantum algorithm this build knows: ' + algId);
  }
  var out = derOf(new asn1js.Sequence({
    value: [
      algorithmIdentifier(entry.oid),
      new asn1js.BitString({ valueHex: bufferOf(pub) })
    ]
  }));
  log.debug("Leaving encodeSpki(). " + out.length + " bytes.");
  return out;
}

// Reads a SubjectPublicKeyInfo and returns {alg, pub} if its algorithm is one
// of ours, and null if it is not — so a caller can try this first and fall
// back to Web Crypto for the classical families without catching anything.
function decodeSpki(der) {
  log.debug("Entering decodeSpki().");
  var parsed = asn1js.fromBER(bufferOf(asBytes(der)));
  if (parsed.offset === -1 || !parsed.result.valueBlock ||
      !parsed.result.valueBlock.value ||
      parsed.result.valueBlock.value.length < 2) {
    log.debug("Leaving decodeSpki(). Not a SubjectPublicKeyInfo.");
    return null;
  }
  var algSeq = parsed.result.valueBlock.value[0];
  var bitString = parsed.result.valueBlock.value[1];
  var oidBlock = algSeq.valueBlock && algSeq.valueBlock.value
    ? algSeq.valueBlock.value[0]
    : null;
  if (!oidBlock || !oidBlock.valueBlock ||
      typeof oidBlock.valueBlock.toString !== 'function') {
    log.debug("Leaving decodeSpki(). No algorithm OID.");
    return null;
  }
  var entry = algForOid(oidBlock.valueBlock.toString());
  if (!entry) {
    log.debug("Leaving decodeSpki(). Not a post-quantum algorithm.");
    return null;
  }
  var pub = new Uint8Array(bitString.valueBlock.valueHexView);
  log.debug("Leaving decodeSpki(). alg=" + entry.id);
  return { alg: entry.id, entry: entry, pub: pub };
}

// ---------------------------------------------------------------------------
// PKCS#8 / OneAsymmetricKey
//
// `form` selects the CHOICE arm for the two families that have one:
// 'seed' (the default, and what RFC 9881 section 6 and RFC 9935 section 5
// RECOMMEND), 'expandedKey', or 'both' (what OpenSSL 3.5 writes). SLH-DSA and
// the composites have no CHOICE and ignore it.
// ---------------------------------------------------------------------------
function seedArm(seed) {
  log.debug("Entering seedArm().");
  // [0] IMPLICIT OCTET STRING: a primitive context-tagged value carrying the
  // seed octets directly. Encoding it as an EXPLICIT [0] wrapping an OCTET
  // STRING adds two bytes that every conforming reader rejects, and asn1js
  // will happily build either.
  var out = new asn1js.Primitive({
    idBlock: { tagClass: 3, tagNumber: 0 },
    valueHex: bufferOf(seed)
  });
  log.debug("Leaving seedArm().");
  return out;
}

function privateKeyContent(entry, priv, form) {
  log.debug("Entering privateKeyContent(). alg=" + entry.id +
      " form=" + form);
  if (entry.family === 'SLH-DSA' || entry.family === 'Composite ML-DSA' ||
      entry.family === 'Composite ML-KEM') {
    // "-- PRIVATE-KEY no ASN.1 wrapping --" for SLH-DSA (RFC 9909 section 4),
    // and section 5.1 of the composite draft for the composite: the OCTET
    // STRING holds the raw serialization and nothing more.
    log.debug("Leaving privateKeyContent(). Raw.");
    return asBytes(priv);
  }
  var sizes = entry.family === 'ML-KEM'
    ? KEM_SIZES[entry.id]
    : { seed: 32 };
  var chosen = form || 'seed';
  if (chosen === 'seed') {
    if (asBytes(priv).length !== sizes.seed) {
      log.debug("Leaving privateKeyContent(). Wrong seed length.");
      throw new Error('The seed arm of ' + entry.id + ' is ' + sizes.seed +
          ' bytes; this key is ' + asBytes(priv).length + '. Pass the seed, ' +
          'not the expanded key.');
    }
    log.debug("Leaving privateKeyContent(). Seed arm.");
    return derOf(seedArm(priv));
  }
  var expanded = expandPrivate(entry, priv);
  if (chosen === 'expandedKey') {
    log.debug("Leaving privateKeyContent(). expandedKey arm.");
    return derOf(new asn1js.OctetString({ valueHex: bufferOf(expanded) }));
  }
  if (chosen === 'both') {
    log.debug("Leaving privateKeyContent(). both arm.");
    return derOf(new asn1js.Sequence({
      value: [
        new asn1js.OctetString({ valueHex: bufferOf(priv) }),
        new asn1js.OctetString({ valueHex: bufferOf(expanded) })
      ]
    }));
  }
  log.debug("Leaving privateKeyContent(). Unknown form.");
  throw new Error('Unknown private key form: ' + chosen + '. RFC 9881 ' +
      'section 6 defines seed, expandedKey and both.');
}

// The expanded secret key derived from a seed, which is what the CHOICE's
// other two arms carry. Deriving it rather than storing it is what makes the
// seed arm lossless: FIPS 204 algorithm 6 and FIPS 203 algorithm 16 are both
// deterministic in the seed.
//
// NOT OPENSSL'S, AND NO SERVICE PATH REACHES IT (ASVS 5.0.0 11.2.4,
// 2026-11-30): node 24.22.1 exports these keys as the seed alone and has no
// call for the expanded form, so `pq_native.js`'s `expandSecretKey()` makes
// it with @noble/post-quantum. Only `encodePkcs8()` with `form` set to
// `expandedKey` or `both` asks, and no caller in the service names a form;
// signing and decapsulating take the seed and never come here.
function expandPrivate(entry, seed) {
  log.debug("Entering expandPrivate(). alg=" + entry.id);
  if (entry.family === 'ML-KEM') {
    var dk = KEM_SIZES[entry.id].prim.expandSecretKey(asBytes(seed));
    log.debug("Leaving expandPrivate(). ML-KEM.");
    return asBytes(dk);
  }
  var sk = pqc.signatureAlg(entry.id).prim.expandSecretKey(asBytes(seed));
  log.debug("Leaving expandPrivate(). ML-DSA.");
  return asBytes(sk);
}

function encodePkcs8(algId, priv, options) {
  log.debug("Entering encodePkcs8(). alg=" + algId);
  var entry = alg(algId);
  if (!entry) {
    log.debug("Leaving encodePkcs8(). Unknown algorithm.");
    throw new Error('Not a post-quantum algorithm this build knows: ' + algId);
  }
  var opts = options || {};
  var content = privateKeyContent(entry, priv, opts.form);
  var out = derOf(new asn1js.Sequence({
    value: [
      new asn1js.Integer({ value: 0 }),
      algorithmIdentifier(entry.oid),
      new asn1js.OctetString({ valueHex: bufferOf(content) })
    ]
  }));
  log.debug("Leaving encodePkcs8(). " + out.length + " bytes.");
  return out;
}

// Reads any of the three arms back, and returns the key in the ONE form the
// rest of this module signs with: `priv` is the seed for ML-DSA and ML-KEM,
// the raw secret key for SLH-DSA, and the composite serialization for a
// composite. `expanded` is filled in when the file carried one.
function decodePkcs8(der) {
  log.debug("Entering decodePkcs8().");
  var parsed = asn1js.fromBER(bufferOf(asBytes(der)));
  if (parsed.offset === -1 || !parsed.result.valueBlock ||
      !parsed.result.valueBlock.value ||
      parsed.result.valueBlock.value.length < 3) {
    log.debug("Leaving decodePkcs8(). Not a OneAsymmetricKey.");
    return null;
  }
  var algSeq = parsed.result.valueBlock.value[1];
  var oidBlock = algSeq.valueBlock && algSeq.valueBlock.value
    ? algSeq.valueBlock.value[0]
    : null;
  if (!oidBlock || !oidBlock.valueBlock ||
      typeof oidBlock.valueBlock.toString !== 'function') {
    log.debug("Leaving decodePkcs8(). No algorithm OID.");
    return null;
  }
  var entry = algForOid(oidBlock.valueBlock.toString());
  if (!entry) {
    log.debug("Leaving decodePkcs8(). Not a post-quantum algorithm.");
    return null;
  }
  var content = new Uint8Array(
      parsed.result.valueBlock.value[2].valueBlock.valueHexView);
  if (entry.family === 'SLH-DSA' || entry.family === 'Composite ML-DSA' ||
      entry.family === 'Composite ML-KEM') {
    log.debug("Leaving decodePkcs8(). Raw private key.");
    return { alg: entry.id, entry: entry, priv: content, expanded: null,
             form: 'raw' };
  }
  var inner = asn1js.fromBER(bufferOf(content));
  if (inner.offset === -1) {
    log.debug("Leaving decodePkcs8(). Unparseable private key.");
    throw new Error('The privateKey octets of this ' + entry.id + ' key are ' +
        'not one of the three CHOICE arms RFC 9881 section 6 defines.');
  }
  var block = inner.result;
  var tag = block.idBlock;
  if (tag.tagClass === 3 && tag.tagNumber === 0) {
    log.debug("Leaving decodePkcs8(). seed arm.");
    return { alg: entry.id, entry: entry,
             priv: new Uint8Array(block.valueBlock.valueHexView),
             expanded: null, form: 'seed' };
  }
  if (tag.tagClass === 1 && tag.tagNumber === 4) {
    // expandedKey. There is no seed to recover — the derivation is one-way —
    // so `priv` is the expanded key and every signer below has to cope with
    // that. This is the arm that costs a caller the ability to re-export in
    // the compact form, which is worth saying out loud somewhere.
    log.debug("Leaving decodePkcs8(). expandedKey arm.");
    return { alg: entry.id, entry: entry, priv: null,
             expanded: new Uint8Array(block.valueBlock.valueHexView),
             form: 'expandedKey' };
  }
  if (tag.tagClass === 1 && tag.tagNumber === 16) {
    var parts = block.valueBlock.value || [];
    if (parts.length !== 2) {
      log.debug("Leaving decodePkcs8(). Malformed both arm.");
      throw new Error('The "both" arm of an ' + entry.id + ' private key is ' +
          'a SEQUENCE of exactly two OCTET STRINGs.');
    }
    log.debug("Leaving decodePkcs8(). both arm.");
    return { alg: entry.id, entry: entry,
             priv: new Uint8Array(parts[0].valueBlock.valueHexView),
             expanded: new Uint8Array(parts[1].valueBlock.valueHexView),
             form: 'both' };
  }
  log.debug("Leaving decodePkcs8(). Unrecognised CHOICE arm.");
  throw new Error('Unrecognised private key CHOICE arm for ' + entry.id + '.');
}

// ---------------------------------------------------------------------------
// The traditional component of a composite, in the encodings section 4 of the
// draft pins. Every one of these five functions exists because the draft names
// a DIFFERENT encoding from the one the same key has in JOSE, in a JWK, or in
// the PKCS#8 file a browser would hand you.
// ---------------------------------------------------------------------------

// ECPrivateKey (RFC 5915) WITHOUT the optional publicKey field, which the
// draft explicitly excludes. Web Crypto's PKCS#8 export always includes it, so
// a composite built by lifting bytes out of an exported key would carry an
// extra 70-odd octets and split wrongly at the far end.
function ecPrivateKeyDer(trad, scalar) {
  log.debug("Entering ecPrivateKeyDer(). curve=" + trad.curve);
  var info = TRAD_EC[trad.curve];
  var out = derOf(new asn1js.Sequence({
    value: [
      new asn1js.Integer({ value: 1 }),
      new asn1js.OctetString({ valueHex: bufferOf(scalar) }),
      new asn1js.Constructed({
        idBlock: { tagClass: 3, tagNumber: 0 },
        value: [new asn1js.ObjectIdentifier({ value: info.oid })]
      })
    ]
  }));
  log.debug("Leaving ecPrivateKeyDer().");
  return out;
}

// RFC 8410 section 7's PKCS#8 for an EdDSA key, all but the 32 (Ed25519) or
// 57 (Ed448) octets of the private key itself.
var ED_PKCS8_PREFIX = {
  Ed25519: Buffer.from('302e020100300506032b657004220420', 'hex'),
  Ed448: Buffer.from('3047020100300506032b6571043b0439', 'hex')
};

var ED_KEY_LENGTH = { Ed25519: 32, Ed448: 57 };

// Node's hash name for the draft's ('SHA-256' -> 'sha256').
function nodeHashOf(sigHash) {
  log.debug("Entering nodeHashOf().");
  log.debug("Leaving nodeHashOf().");
  return String(sigHash).replace(/-/g, '').toLowerCase();
}

// AN ECPrivateKey WITH NO CURVE STILL READS (#2321 follow-up). The draft's
// section 4 requires the `parameters` [0] NamedCurve, and this file writes
// it, but another producer may leave it out, and the noble-based reader
// before 2026-11-30 read only the scalar and never asked. OpenSSL will not
// load an ECPrivateKey with no curve, so one without [0] is written again
// with the curve the composite ALGORITHM names (and its scalar padded to the
// field, RFC 5915's width) before it is loaded. One that names a curve is
// left as it is, and tradPrivateKey() refuses a curve that is not the
// algorithm's, which the old reader did not notice. An unreadable value is
// handed back unchanged, for OpenSSL's own refusal.
function withNamedCurve(trad, der) {
  log.debug("Entering withNamedCurve(). curve=" + trad.curve);
  var bytesIn = asBytes(der);
  var parsed = asn1js.fromBER(bufferOf(bytesIn));
  var parts = parsed.offset !== -1 && parsed.result &&
      parsed.result.valueBlock ? (parsed.result.valueBlock.value || []) : [];
  if (parts.length < 2 || !parts[1].valueBlock ||
      !parts[1].valueBlock.valueHexView) {
    log.debug("Leaving withNamedCurve(). Not an ECPrivateKey.");
    return bytesIn;
  }
  var named = parts.some(function (part) {
    return part.idBlock && part.idBlock.tagClass === 3 &&
        part.idBlock.tagNumber === 0;
  });
  if (named) {
    log.debug("Leaving withNamedCurve(). Names its curve.");
    return bytesIn;
  }
  var scalar = new Uint8Array(parts[1].valueBlock.valueHexView);
  var out = ecPrivateKeyDer(trad, fixedWidth(scalar,
      TRAD_EC[trad.curve].fieldLen));
  log.debug("Leaving withNamedCurve(). The algorithm's curve added.");
  return out;
}

// The traditional private half of a composite as a node KeyObject, so that
// OpenSSL, not JavaScript, does everything that touches the secret (ASVS
// 5.0.0 11.2.4). An ECPrivateKey without its optional publicKey (section 4
// of the draft) loads as SEC 1; OpenSSL computes the public point. An EdDSA
// key is the raw private key, wrapped in RFC 8410's PKCS#8.
function tradPrivateKey(trad, der) {
  log.debug("Entering tradPrivateKey(). kind=" + trad.kind);
  var raw = Buffer.from(asBytes(der));
  if (trad.kind !== 'ec' && raw.length !== ED_KEY_LENGTH[trad.name]) {
    log.debug("Leaving tradPrivateKey(). Bad EdDSA length.");
    throw new Error('An ' + trad.name + ' private key is ' +
        ED_KEY_LENGTH[trad.name] + ' bytes; this one is ' +
        raw.length + '.');
  }
  if (trad.kind === 'ec') {
    raw = Buffer.from(withNamedCurve(trad, raw));
  }
  var key;
  try {
    key = trad.kind === 'ec'
      ? nodeCrypto.createPrivateKey({ key: raw, format: 'der',
                                      type: 'sec1' })
      : nodeCrypto.createPrivateKey({
          key: Buffer.concat([ED_PKCS8_PREFIX[trad.name], raw]),
          format: 'der', type: 'pkcs8' });
  } catch (e) {
    log.debug("Caught in tradPrivateKey(): " + ((e && e.message) || e));
    log.debug("Leaving tradPrivateKey(). Not a key.");
    throw new Error('The ' + (trad.kind === 'ec' ? 'ECDSA' : trad.name) +
        ' half of this composite private key could not be read: ' +
        ((e && e.message) || e));
  }
  if (trad.kind === 'ec' &&
      key.asymmetricKeyDetails.namedCurve !== NODE_CURVES[trad.curve]) {
    log.debug("Leaving tradPrivateKey(). Wrong curve.");
    throw new Error('The ECDSA half of this composite private key is not ' +
        'on ' + trad.curve + '.');
  }
  log.debug("Leaving tradPrivateKey().");
  return key;
}

// The traditional public key in the composite's encoding, from a node key:
// the uncompressed point 04 || x || y for ECDSA (section 4 keeps the 0x04),
// the raw key for EdDSA.
function tradPublicBytes(trad, keyObject) {
  log.debug("Entering tradPublicBytes(). kind=" + trad.kind);
  var publicKey = nodeCrypto.createPublicKey(keyObject);
  var out;
  if (trad.kind === 'ec') {
    // From the SubjectPublicKeyInfo, whose BIT STRING ends in the
    // uncompressed point, and not from a JWK: node writes no JWK for a
    // brainpool key ("Unsupported JWK EC curve"), and the SPKI is the same
    // 0x04 || x || y for every curve (#2545).
    var fieldLen = TRAD_EC[trad.curve].fieldLen;
    var spki = publicKey.export({ type: 'spki', format: 'der' });
    out = new Uint8Array(spki.subarray(spki.length - (1 + 2 * fieldLen)));
  } else {
    var jwk = publicKey.export({ format: 'jwk' });
    out = new Uint8Array(Buffer.from(jwk.x, 'base64url'));
  }
  log.debug("Leaving tradPublicBytes().");
  return out;
}

// An EC private key's scalar, read out of its SEC 1 ECPrivateKey (the
// privateKey OCTET STRING, the second element) rather than a JWK's `d`,
// which node does not write for a brainpool key (#2545).
function ecScalarOf(keyObject) {
  log.debug("Entering ecScalarOf().");
  var sec1 = keyObject.export({ type: 'sec1', format: 'der' });
  var out = innerOctets(new Uint8Array(sec1), 1);
  log.debug("Leaving ecScalarOf().");
  return out;
}

// The ECDSA half of a composite, on every curve since #3042 (the two
// brainpool ones only, until then), checked by node's OpenSSL against an
// SPKI built from the point the composite carries. `der` has already
// passed `ecdsaRsFromDer()`'s strict reading, so what OpenSSL is handed is
// the minimal DER this file accepts from every curve.
function verifyEcdsaOnNode(trad, point, mPrime, der) {
  log.debug("Entering verifyEcdsaOnNode(). curve=" + trad.curve);
  var spki = derOf(new asn1js.Sequence({
    value: [
      new asn1js.Sequence({
        value: [new asn1js.ObjectIdentifier({ value: '1.2.840.10045.2.1' }),
                new asn1js.ObjectIdentifier({
                  value: TRAD_EC[trad.curve].oid })]
      }),
      new asn1js.BitString({ valueHex: bufferOf(asBytes(point)) })
    ]
  }));
  var key = nodeCrypto.createPublicKey({ key: Buffer.from(spki),
                                         format: 'der', type: 'spki' });
  var ok = nodeCrypto.verify(nodeHashOf(trad.sigHash),
      Buffer.from(asBytes(mPrime)), { key: key, dsaEncoding: 'der' },
      Buffer.from(asBytes(der)));
  log.debug("Leaving verifyEcdsaOnNode(). " + ok);
  return ok;
}

// The EdDSA half of a composite (Ed25519 or Ed448, pure, empty context),
// checked by node's OpenSSL against the raw public key the composite
// carries (#3042).
function verifyEddsaOnNode(trad, pub, mPrime, sig) {
  log.debug("Entering verifyEddsaOnNode(). " + trad.name);
  var key = nodeCrypto.createPublicKey({ format: 'jwk', key: {
    kty: 'OKP', crv: trad.name,
    x: Buffer.from(asBytes(pub)).toString('base64url') } });
  var ok = nodeCrypto.verify(null, Buffer.from(asBytes(mPrime)), key,
                             Buffer.from(asBytes(sig)));
  log.debug("Leaving verifyEddsaOnNode(). " + ok);
  return ok;
}

// A JWK coordinate or scalar is the field's width already (RFC 7518 section
// 6.2.1.2); padding is for a producer that dropped a leading zero.
function fixedWidth(raw, length) {
  log.debug("Entering fixedWidth().");
  var value = asBytes(raw);
  if (value.length >= length) {
    log.debug("Leaving fixedWidth().");
    return value;
  }
  var out = new Uint8Array(length);
  out.set(value, length - value.length);
  log.debug("Leaving fixedWidth(). Padded.");
  return out;
}

// OpenSSL makes a traditional key pair on libuv's thread pool and answers
// the private KeyObject.
function generateTradKey(trad) {
  log.debug("Entering generateTradKey(). kind=" + trad.kind);
  log.debug("Leaving generateTradKey(). Asking OpenSSL.");
  return new Promise(function (resolve, reject) {
    nodeCrypto.generateKeyPair(
      trad.kind === 'ec' ? 'ec' : trad.name.toLowerCase(),
      trad.kind === 'ec' ? { namedCurve: NODE_CURVES[trad.curve] } : {},
      function (err, publicKey, privateKey) {
        if (err) {
          log.debug("Caught in generateTradKey(): " +
              ((err && err.message) || err));
          reject(err);
          return;
        }
        resolve(privateKey);
      });
  });
}

// OpenSSL signs M' on libuv's thread pool: ECDSA over the section's hash of
// M', as a DER Ecdsa-Sig-Value (draft section 4); EdDSA pure, with no
// pre-hash and an empty context, so its hash is null.
function signTrad(trad, keyObject, mPrime) {
  log.debug("Entering signTrad(). kind=" + trad.kind);
  log.debug("Leaving signTrad(). Asking OpenSSL.");
  return new Promise(function (resolve, reject) {
    nodeCrypto.sign(trad.kind === 'ec' ? nodeHashOf(trad.sigHash) : null,
      Buffer.from(mPrime),
      trad.kind === 'ec' ? { key: keyObject, dsaEncoding: 'der' }
        : keyObject,
      function (err, signature) {
        if (err) {
          log.debug("Caught in signTrad(): " +
              ((err && err.message) || err));
          reject(err);
          return;
        }
        resolve(new Uint8Array(signature));
      });
  });
}

// The RSA halves are lifted straight out of the standard containers: an SPKI's
// BIT STRING already IS an RSAPublicKey, and a PKCS#8's privateKey OCTET
// STRING already IS an RSAPrivateKey. Both directions are therefore a wrap or
// an unwrap rather than a re-encoding, which is what keeps the CRT parameters
// intact — a composite carrying a two-prime key rebuilt from (n, d) would
// verify perfectly and be several times slower to sign with.
function rsaSpkiFromPublicKeyDer(rsaPub) {
  log.debug("Entering rsaSpkiFromPublicKeyDer().");
  var out = derOf(new asn1js.Sequence({
    value: [
      new asn1js.Sequence({
        value: [new asn1js.ObjectIdentifier({ value: RSA_OID }),
                new asn1js.Null()]
      }),
      new asn1js.BitString({ valueHex: bufferOf(rsaPub) })
    ]
  }));
  log.debug("Leaving rsaSpkiFromPublicKeyDer().");
  return out;
}

function rsaPkcs8FromPrivateKeyDer(rsaPriv) {
  log.debug("Entering rsaPkcs8FromPrivateKeyDer().");
  var out = derOf(new asn1js.Sequence({
    value: [
      new asn1js.Integer({ value: 0 }),
      new asn1js.Sequence({
        value: [new asn1js.ObjectIdentifier({ value: RSA_OID }),
                new asn1js.Null()]
      }),
      new asn1js.OctetString({ valueHex: bufferOf(rsaPriv) })
    ]
  }));
  log.debug("Leaving rsaPkcs8FromPrivateKeyDer().");
  return out;
}

function innerOctets(der, index) {
  log.debug("Entering innerOctets(). index=" + index);
  var parsed = asn1js.fromBER(bufferOf(asBytes(der)));
  var part = parsed.result.valueBlock.value[index];
  var out = new Uint8Array(part.valueBlock.valueHexView);
  log.debug("Leaving innerOctets().");
  return out;
}

function rsaWebCryptoParams(trad, forSigning) {
  log.debug("Entering rsaWebCryptoParams().");
  var name = trad.pss ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5';
  var out = forSigning && trad.pss
    ? { name: name, saltLength: trad.saltLength }
    : { name: name, hash: trad.sigHash };
  log.debug("Leaving rsaWebCryptoParams().");
  return out;
}

// ---------------------------------------------------------------------------
// Composite key generation, signing and verification.
// ---------------------------------------------------------------------------
async function generateCompositeKeyPair(cfg) {
  log.debug("Entering generateCompositeKeyPair(). alg=" + cfg.name);
  var seed = bytes.randomBytes(32);
  var mldsaPub = pqc.signatureAlg(cfg.mldsa).prim.keygen(seed).publicKey;
  var tradPub;
  var tradSk;
  if (cfg.trad.kind === 'ec' || cfg.trad.kind === 'ed') {
    // OpenSSL makes the pair (ASVS 5.0.0 11.2.4); the composite keeps the
    // scalar, or the EdDSA key, in its own encoding.
    var made = await generateTradKey(cfg.trad);
    tradSk = cfg.trad.kind === 'ec'
      ? ecPrivateKeyDer(cfg.trad, fixedWidth(ecScalarOf(made),
          TRAD_EC[cfg.trad.curve].fieldLen))
      : new Uint8Array(Buffer.from(made.export({ format: 'jwk' }).d,
                                   'base64url'));
    tradPub = tradPublicBytes(cfg.trad, made);
  } else {
    var pair = await crypto.subtle.generateKey({
      name: cfg.trad.pss ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5',
      modulusLength: cfg.trad.bits,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: cfg.trad.sigHash
    }, true, ['sign', 'verify']);
    var pkcs8 = new Uint8Array(
        await crypto.subtle.exportKey('pkcs8', pair.privateKey));
    var spki = new Uint8Array(
        await crypto.subtle.exportKey('spki', pair.publicKey));
    tradSk = innerOctets(pkcs8, 2);
    tradPub = new Uint8Array(
        asn1js.fromBER(bufferOf(spki)).result.valueBlock.value[1]
            .valueBlock.valueHexView);
  }
  log.debug("Leaving generateCompositeKeyPair().");
  return {
    pub: concatBytes(asBytes(mldsaPub), tradPub),
    priv: concatBytes(seed, asBytes(tradSk))
  };
}

function splitCompositePublic(cfg, pub) {
  log.debug("Entering splitCompositePublic().");
  var mldsaLen = pqc.SIGNATURE_ALGS[cfg.mldsa].lengths.publicKey;
  var all = asBytes(pub);
  if (all.length <= mldsaLen) {
    log.debug("Leaving splitCompositePublic(). Too short.");
    throw new Error('A ' + cfg.name + ' public key is ' + mldsaLen +
        ' bytes of ML-DSA followed by the traditional key; this one is ' +
        all.length + ' bytes in total.');
  }
  log.debug("Leaving splitCompositePublic().");
  return { mldsa: all.slice(0, mldsaLen), trad: all.slice(mldsaLen) };
}

function splitCompositePrivate(cfg, priv) {
  log.debug("Entering splitCompositePrivate().");
  var all = asBytes(priv);
  if (all.length <= 32) {
    log.debug("Leaving splitCompositePrivate(). Too short.");
    throw new Error('A ' + cfg.name + ' private key is a 32-byte ML-DSA ' +
        'seed followed by the traditional key; this one is ' + all.length +
        ' bytes in total.');
  }
  log.debug("Leaving splitCompositePrivate().");
  return { seed: all.slice(0, 32), trad: all.slice(32) };
}

function splitCompositeSignature(cfg, sig) {
  log.debug("Entering splitCompositeSignature().");
  var mldsaLen = pqc.SIGNATURE_ALGS[cfg.mldsa].lengths.signature;
  var all = asBytes(sig);
  if (all.length <= mldsaLen) {
    log.debug("Leaving splitCompositeSignature(). Too short.");
    throw new Error('A ' + cfg.name + ' signature is ' + mldsaLen +
        ' bytes of ML-DSA followed by the traditional signature; this one ' +
        'is ' + all.length + ' bytes in total.');
  }
  log.debug("Leaving splitCompositeSignature().");
  return { mldsa: all.slice(0, mldsaLen), trad: all.slice(mldsaLen) };
}

// M' — section 2.2. The 0x00 is len(ctx) for the empty application context
// X.509 uses; it is a LENGTH and not a terminator, which is the detail that
// makes a hand-written implementation of this disagree with a correct one by
// exactly one byte and no error message anywhere.
function compositeMessage(cfg, message) {
  log.debug("Entering compositeMessage(). alg=" + cfg.name);
  var out = concatBytes(COMPOSITE_PREFIX, strBytes(cfg.label),
      new Uint8Array([0x00]), asBytes(hashFn(cfg.ph)(asBytes(message))));
  log.debug("Leaving compositeMessage(). " + out.length + " bytes.");
  return out;
}

// ---------------------------------------------------------------------------
// An Ecdsa-Sig-Value: SEQUENCE { INTEGER r, INTEGER s }, minimally encoded,
// READ for the verifier below. Writing one is OpenSSL's since 2026-11-30
// (`signComposite()`); until then @noble/curves 1.4.0 signed and this file
// wrote the DER, because that release writes the SEQUENCE length as one
// byte and a P-521 signature is always past 127 bytes (#445).
// ---------------------------------------------------------------------------
function bytesToBigInt(raw) {
  log.debug("Entering bytesToBigInt().");
  var hex = '';
  var i;
  for (i = 0; i < raw.length; i++) {
    hex += (raw[i] < 16 ? '0' : '') + raw[i].toString(16);
  }
  var out = hex.length ? BigInt('0x' + hex) : BigInt(0);
  log.debug("Leaving bytesToBigInt().");
  return out;
}

// The definite-length SEQUENCE, or null. A long form that would have fit
// in one byte is not DER, and neither is the one-byte form noble writes
// once the length is 128 or more: that byte then has its high bit set,
// which DER reads as a count of length octets.
function derSequenceContent(bytes) {
  log.debug("Entering derSequenceContent().");
  if (bytes.length < 2 || bytes[0] !== 0x30) {
    log.debug("Leaving derSequenceContent(). Not a SEQUENCE.");
    return null;
  }
  var lengthOfLength = bytes[1];
  var header;
  var contentLen;
  if (lengthOfLength < 0x80) {
    header = 2;
    contentLen = lengthOfLength;
  } else if (lengthOfLength === 0x81) {
    if (bytes.length < 3) {
      log.debug("Leaving derSequenceContent(). Truncated.");
      return null;
    }
    contentLen = bytes[2];
    if (contentLen < 0x80) {
      log.debug("Leaving derSequenceContent(). Non-minimal length.");
      return null;
    }
    header = 3;
  } else {
    log.debug("Leaving derSequenceContent(). Unsupported length form.");
    return null;
  }
  if (header + contentLen !== bytes.length) {
    log.debug("Leaving derSequenceContent(). Length does not cover.");
    return null;
  }
  log.debug("Leaving derSequenceContent().");
  return bytes.subarray(header);
}

function integerIsMinimal(value) {
  log.debug("Entering integerIsMinimal().");
  var ok = value.length > 0 && (value[0] & 0x80) === 0 &&
      !(value.length > 1 && value[0] === 0x00 &&
        (value[1] & 0x80) === 0);
  log.debug("Leaving integerIsMinimal(). " + ok);
  return ok;
}

function derIntegerToBigInt(part, fieldLen) {
  log.debug("Entering derIntegerToBigInt().");
  var block = part && part.idBlock;
  var view = part && part.valueBlock && part.valueBlock.valueHexView;
  if (!block || block.tagClass !== 1 || block.tagNumber !== 2 || !view) {
    log.debug("Leaving derIntegerToBigInt(). Not an INTEGER.");
    return null;
  }
  var value = new Uint8Array(view);
  if (!integerIsMinimal(value) || value.length > fieldLen + 1) {
    log.debug("Leaving derIntegerToBigInt(). Not minimal.");
    return null;
  }
  while (value.length > fieldLen && value[0] === 0) {
    value = value.slice(1);
  }
  if (value.length > fieldLen) {
    log.debug("Leaving derIntegerToBigInt(). Wider than the field.");
    return null;
  }
  var fixed = new Uint8Array(fieldLen);
  fixed.set(value, fieldLen - value.length);
  log.debug("Leaving derIntegerToBigInt().");
  return bytesToBigInt(fixed);
}

function ecdsaRsFromDer(der, fieldLen) {
  log.debug("Entering ecdsaRsFromDer().");
  var bytes = asBytes(der);
  if (!derSequenceContent(bytes)) {
    log.debug("Leaving ecdsaRsFromDer(). Not a DER SEQUENCE.");
    return null;
  }
  var parsed = asn1js.fromBER(bufferOf(bytes));
  var pair = (parsed.offset === bytes.length && parsed.result &&
              parsed.result.valueBlock)
    ? (parsed.result.valueBlock.value || []) : [];
  if (pair.length !== 2) {
    log.debug("Leaving ecdsaRsFromDer(). Not a pair.");
    return null;
  }
  var r = derIntegerToBigInt(pair[0], fieldLen);
  var s = derIntegerToBigInt(pair[1], fieldLen);
  if (r === null || s === null) {
    log.debug("Leaving ecdsaRsFromDer(). Bad integer.");
    return null;
  }
  log.debug("Leaving ecdsaRsFromDer().");
  return { r: r, s: s };
}

async function signComposite(cfg, message, priv) {
  log.debug("Entering signComposite(). alg=" + cfg.name);
  var halves = splitCompositePrivate(cfg, priv);
  var mPrime = compositeMessage(cfg, message);
  var entry = pqc.signatureAlg(cfg.mldsa);
  // The Label is the ML-DSA context as well as part of M'. Signing with an
  // empty context here produces a composite that verifies against nothing and
  // whose ML-DSA half can be lifted out and replayed on its own, which is the
  // attack the second use of the label exists to stop.
  // OpenSSL signs from the seed itself (ASVS 5.0.0 11.2.4).
  var mldsaSig = entry.sign(mPrime, halves.seed,
                            { context: strBytes(cfg.label) });
  var tradSig;
  if (cfg.trad.kind === 'ec' || cfg.trad.kind === 'ed') {
    // OpenSSL signs (ASVS 5.0.0 11.2.4), where @noble/curves did.
    tradSig = await signTrad(cfg.trad,
        tradPrivateKey(cfg.trad, halves.trad), mPrime);
  } else {
    var key = await crypto.subtle.importKey('pkcs8',
        bufferOf(rsaPkcs8FromPrivateKeyDer(halves.trad)),
        { name: cfg.trad.pss ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5',
          hash: cfg.trad.sigHash }, false, ['sign']);
    tradSig = new Uint8Array(await crypto.subtle.sign(
        rsaWebCryptoParams(cfg.trad, true), key, bufferOf(mPrime)));
  }
  log.debug("Leaving signComposite().");
  return concatBytes(asBytes(mldsaSig), tradSig);
}

async function verifyComposite(cfg, sig, message, pub) {
  log.debug("Entering verifyComposite(). alg=" + cfg.name);
  var pubHalves;
  var sigHalves;
  try {
    pubHalves = splitCompositePublic(cfg, pub);
    sigHalves = splitCompositeSignature(cfg, sig);
  } catch (e) {
    log.debug("Leaving verifyComposite(). Not splittable: " + e.message);
    return false;
  }
  var mPrime = compositeMessage(cfg, message);
  var entry = pqc.signatureAlg(cfg.mldsa);
  var mldsaOk = entry.verify(sigHalves.mldsa, mPrime, pubHalves.mldsa,
      { context: strBytes(cfg.label) });
  // BOTH halves, always, and the draft says so: "Compliant applications MUST
  // output Valid signature (true) if and only if all component signatures
  // were successfully validated." A verifier that stops at the first success
  // is a verifier that accepts a forged post-quantum half.
  var tradOk = false;
  if (cfg.trad.kind === 'ec') {
    var info = TRAD_EC[cfg.trad.curve];
    try {
      var rs = ecdsaRsFromDer(sigHalves.trad, info.fieldLen);
      tradOk = !!rs && verifyEcdsaOnNode(cfg.trad, pubHalves.trad, mPrime,
                                         sigHalves.trad);
    } catch (e) {
      // A point or a component OpenSSL refuses is a failed verification,
      // which is the answer a bad signature already gets. The caller asked
      // whether the composite verifies.
      log.debug("verifyComposite(): ECDSA half refused: " + e.message);
      tradOk = false;
    }
  } else if (cfg.trad.kind === 'ed') {
    // OpenSSL since #3042, under RFC 8032's rule; @noble/curves 1.4.0
    // verified under ZIP-215, which also accepts a non-canonical point.
    try {
      tradOk = verifyEddsaOnNode(cfg.trad, pubHalves.trad, mPrime,
                                 sigHalves.trad);
    } catch (e) {
      log.debug("verifyComposite(): EdDSA half refused: " + e.message);
      tradOk = false;
    }
  } else {
    var key = await crypto.subtle.importKey('spki',
        bufferOf(rsaSpkiFromPublicKeyDer(pubHalves.trad)),
        { name: cfg.trad.pss ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5',
          hash: cfg.trad.sigHash }, false, ['verify']);
    tradOk = await crypto.subtle.verify(rsaWebCryptoParams(cfg.trad, true),
        key, bufferOf(sigHalves.trad), bufferOf(mPrime));
  }
  log.debug("Leaving verifyComposite(). mldsa=" + mldsaOk +
      " trad=" + tradOk);
  return !!mldsaOk && !!tradOk;
}

// ---------------------------------------------------------------------------
// Composite ML-KEM's keys and its two operations (#2696). The traditional
// half is OpenSSL's throughout: node generates it, derives its public key and
// computes the Diffie-Hellman value.
// ---------------------------------------------------------------------------
// A raw traditional private key as a node KeyObject.
function compositeKemTradPrivateKey(trad, raw) {
  log.debug("Entering compositeKemTradPrivateKey(). " + trad.kind);
  var key;
  if (trad.kind === 'x25519') {
    key = nodeCrypto.createPrivateKey({
      key: Buffer.concat([X25519_PKCS8_PREFIX, Buffer.from(raw)]),
      format: 'der', type: 'pkcs8' });
  } else {
    var ecdh = nodeCrypto.createECDH(trad.node);
    ecdh.setPrivateKey(Buffer.from(raw));
    var point = ecdh.getPublicKey();
    var half = (point.length - 1) / 2;
    key = nodeCrypto.createPrivateKey({ format: 'jwk', key: {
      kty: 'EC', crv: trad.crv,
      d: Buffer.from(raw).toString('base64url'),
      x: point.subarray(1, 1 + half).toString('base64url'),
      y: point.subarray(1 + half).toString('base64url') } });
  }
  log.debug("Leaving compositeKemTradPrivateKey().");
  return key;
}

// A raw traditional public key (X25519's octets, or an uncompressed point)
// as a node KeyObject.
function compositeKemTradPublicKey(trad, raw) {
  log.debug("Entering compositeKemTradPublicKey(). " + trad.kind);
  var bytesIn = Buffer.from(raw);
  if (bytesIn.length !== trad.pubLen) {
    log.debug("Leaving compositeKemTradPublicKey(). Wrong length.");
    throw new Error('A ' + (trad.crv || 'X25519') + ' public key here is ' +
        trad.pubLen + ' octets; this one is ' + bytesIn.length + '.');
  }
  var key;
  if (trad.kind === 'x25519') {
    key = nodeCrypto.createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, bytesIn]),
      format: 'der', type: 'spki' });
  } else {
    var half = (bytesIn.length - 1) / 2;
    key = nodeCrypto.createPublicKey({ format: 'jwk', key: {
      kty: 'EC', crv: trad.crv,
      x: bytesIn.subarray(1, 1 + half).toString('base64url'),
      y: bytesIn.subarray(1 + half).toString('base64url') } });
  }
  log.debug("Leaving compositeKemTradPublicKey().");
  return key;
}

// The raw public octets of a traditional KeyObject, in the draft's encoding.
function compositeKemTradPublicBytes(trad, keyObject) {
  log.debug("Entering compositeKemTradPublicBytes(). " + trad.kind);
  var jwk = keyObject.export({ format: 'jwk' });
  var out = trad.kind === 'x25519'
    ? Buffer.from(String(jwk.x), 'base64url')
    : Buffer.concat([Buffer.from([4]),
                     fixedWidth(Buffer.from(String(jwk.x), 'base64url'),
                                trad.len),
                     fixedWidth(Buffer.from(String(jwk.y), 'base64url'),
                                trad.len)]);
  log.debug("Leaving compositeKemTradPublicBytes().");
  return new Uint8Array(out);
}

// The traditional private key as -24 serializes it: X25519's raw octets, or
// an ECPrivateKey naming its curve and without its publicKey.
function compositeKemTradPrivateBytes(trad, scalar) {
  log.debug("Entering compositeKemTradPrivateBytes(). " + trad.kind);
  var out = trad.kind === 'x25519' ? asBytes(scalar)
    : asBytes(ecPrivateKeyDer(trad, fixedWidth(scalar, trad.len)));
  log.debug("Leaving compositeKemTradPrivateBytes().");
  return out;
}

// The raw scalar out of -24's serialization of the traditional private key.
function compositeKemTradScalar(trad, encoded) {
  log.debug("Entering compositeKemTradScalar(). " + trad.kind);
  if (trad.kind === 'x25519') {
    if (encoded.length !== trad.len) {
      log.debug("Leaving compositeKemTradScalar(). Wrong length.");
      throw new Error('An X25519 private key here is 32 octets; this one ' +
          'is ' + encoded.length + '.');
    }
    log.debug("Leaving compositeKemTradScalar(). X25519.");
    return encoded;
  }
  var parsed = asn1js.fromBER(bufferOf(encoded));
  var parts = parsed.offset !== -1 && parsed.result &&
      parsed.result.valueBlock ? (parsed.result.valueBlock.value || []) : [];
  if (parsed.offset !== encoded.length || parts.length < 2 ||
      !parts[1].valueBlock || !parts[1].valueBlock.valueHexView) {
    log.debug("Leaving compositeKemTradScalar(). Not an ECPrivateKey.");
    throw new Error('The ' + trad.crv + ' half of this composite ML-KEM ' +
        'private key is not an ECPrivateKey.');
  }
  var curveOk = parts.every(function (part) {
    if (!(part.idBlock && part.idBlock.tagClass === 3 &&
          part.idBlock.tagNumber === 0)) {
      return true;
    }
    var named = part.valueBlock.value && part.valueBlock.value[0];
    return !!named && String(named.valueBlock.toString()) ===
        TRAD_EC[trad.curve].oid;
  });
  if (!curveOk) {
    log.debug("Leaving compositeKemTradScalar(). Another curve.");
    throw new Error('The ECPrivateKey of this composite ML-KEM key names ' +
        'a curve that is not ' + trad.crv + '.');
  }
  log.debug("Leaving compositeKemTradScalar().");
  return asBytes(fixedWidth(new Uint8Array(parts[1].valueBlock.valueHexView),
                            trad.len));
}

function generateCompositeKemKeyPair(cfg) {
  log.debug("Entering generateCompositeKemKeyPair(). " + cfg.pqc);
  var sizes = KEM_SIZES[cfg.mlkem];
  var seed = bytes.randomBytes(sizes.seed);
  var mlPub = asBytes(sizes.prim.keygen(seed).publicKey);
  var pair = cfg.trad.kind === 'x25519'
    ? nodeCrypto.generateKeyPairSync('x25519')
    : nodeCrypto.generateKeyPairSync('ec', { namedCurve: cfg.trad.node });
  var d = Buffer.from(String(pair.privateKey.export({ format: 'jwk' }).d),
                      'base64url');
  // A copy first: X25519's serialization IS the scalar, and `fixedWidth()`
  // hands back the same buffer when it is already the width, so zeroing
  // `d` would zero the key.
  var tradPriv = Uint8Array.from(compositeKemTradPrivateBytes(cfg.trad,
                                 fixedWidth(d, cfg.trad.len)));
  d.fill(0);
  var tradPub = compositeKemTradPublicBytes(cfg.trad, pair.publicKey);
  log.debug("Leaving generateCompositeKemKeyPair().");
  return { pub: concatBytes(mlPub, tradPub),
           priv: concatBytes(asBytes(seed), tradPriv) };
}

// The halves of a composite KEM private key: the seed and the scalar.
function splitCompositeKemPrivate(cfg, priv) {
  log.debug("Entering splitCompositeKemPrivate(). " + cfg.pqc);
  var all = asBytes(priv);
  var seedLen = KEM_SIZES[cfg.mlkem].seed;
  if (all.length <= seedLen) {
    log.debug("Leaving splitCompositeKemPrivate(). Too short.");
    throw new Error('A ' + cfg.pqc + ' private key here is the 64-octet ' +
        'ML-KEM seed and the traditional key; this one is ' + all.length +
        ' octets.');
  }
  var trad = compositeKemTradScalar(cfg.trad, all.slice(seedLen));
  log.debug("Leaving splitCompositeKemPrivate().");
  return { seed: all.slice(0, seedLen), trad: trad };
}

function compositeKemPublic(cfg, priv) {
  log.debug("Entering compositeKemPublic(). " + cfg.pqc);
  var halves = splitCompositeKemPrivate(cfg, priv);
  var mlPub = asBytes(KEM_SIZES[cfg.mlkem].prim.keygen(halves.seed)
      .publicKey);
  var tradPub = compositeKemTradPublicBytes(cfg.trad,
      nodeCrypto.createPublicKey(compositeKemTradPrivateKey(cfg.trad,
                                                            halves.trad)));
  log.debug("Leaving compositeKemPublic().");
  return concatBytes(mlPub, tradPub);
}

// Section 4's combiner.
function compositeKemCombine(cfg, mlSs, tradSs, tradCt, tradPub) {
  log.debug("Entering compositeKemCombine(). " + cfg.pqc);
  var out = nodeCrypto.createHash('sha3-256')
    .update(concatBytes(asBytes(mlSs), asBytes(tradSs), asBytes(tradCt),
                        asBytes(tradPub), asBytes(cfg.label)))
    .digest();
  log.debug("Leaving compositeKemCombine().");
  return new Uint8Array(out);
}

// -24's Encaps: ML-KEM's by OpenSSL, an ephemeral traditional key pair and
// its Diffie-Hellman value by OpenSSL, and the combiner. `{ cipherText,
// sharedSecret }` for a composite public key.
function compositeKemEncapsulate(algId, pub) {
  log.debug("Entering compositeKemEncapsulate(). alg=" + algId);
  var entry = alg(algId);
  if (!entry || entry.family !== 'Composite ML-KEM') {
    log.debug("Leaving compositeKemEncapsulate(). Not a composite KEM.");
    throw new Error(algId + ' is not a composite ML-KEM this build knows.');
  }
  var cfg = entry.compositeKem;
  var all = asBytes(pub);
  var mlPubLen = KEM_SIZES[cfg.mlkem].publicKey;
  if (all.length !== mlPubLen + cfg.trad.pubLen) {
    log.debug("Leaving compositeKemEncapsulate(). Wrong key length.");
    throw new Error('A ' + cfg.pqc + ' public key is ' +
        (mlPubLen + cfg.trad.pubLen) + ' octets; this one is ' +
        all.length + '.');
  }
  var tradPub = all.slice(mlPubLen);
  var ml = KEM_SIZES[cfg.mlkem].prim.encapsulate(all.slice(0, mlPubLen));
  var ephemeral = cfg.trad.kind === 'x25519'
    ? nodeCrypto.generateKeyPairSync('x25519')
    : nodeCrypto.generateKeyPairSync('ec', { namedCurve: cfg.trad.node });
  var tradSs = nodeCrypto.diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: compositeKemTradPublicKey(cfg.trad, tradPub) });
  var tradCt = compositeKemTradPublicBytes(cfg.trad, ephemeral.publicKey);
  var ss = compositeKemCombine(cfg, ml.sharedSecret, tradSs, tradCt,
                               tradPub);
  log.debug("Leaving compositeKemEncapsulate().");
  return { cipherText: concatBytes(asBytes(ml.cipherText), tradCt),
           sharedSecret: ss };
}

// -24's Decaps from the private key above: ML-KEM by OpenSSL from the seed,
// the traditional Diffie-Hellman by OpenSSL, and the combiner over both
// secrets, the traditional ciphertext, the recipient's traditional public
// key and the label. A wrong key yields a different secret, not an error
// (ML-KEM's implicit rejection), and the AEAD that uses it refuses.
function compositeKemDecapsulate(algId, cipherText, priv) {
  log.debug("Entering compositeKemDecapsulate(). alg=" + algId);
  var entry = alg(algId);
  if (!entry || entry.family !== 'Composite ML-KEM') {
    log.debug("Leaving compositeKemDecapsulate(). Not a composite KEM.");
    throw new Error(algId + ' is not a composite ML-KEM this build knows.');
  }
  var cfg = entry.compositeKem;
  var ct = asBytes(cipherText);
  var mlCtLen = COMPOSITE_KEM_CT[cfg.mlkem];
  if (ct.length !== mlCtLen + cfg.trad.pubLen) {
    log.debug("Leaving compositeKemDecapsulate(). Wrong ciphertext length.");
    throw new Error('A ' + cfg.pqc + ' ciphertext is ' +
        (mlCtLen + cfg.trad.pubLen) + ' octets; this one is ' + ct.length +
        '.');
  }
  var halves = splitCompositeKemPrivate(cfg, priv);
  var mlSs = KEM_SIZES[cfg.mlkem].prim.decapsulate(ct.slice(0, mlCtLen),
                                                   halves.seed);
  var tradCt = ct.slice(mlCtLen);
  var tradPrivate = compositeKemTradPrivateKey(cfg.trad, halves.trad);
  var tradSs = nodeCrypto.diffieHellman({
    privateKey: tradPrivate,
    publicKey: compositeKemTradPublicKey(cfg.trad, tradCt) });
  var tradPub = compositeKemTradPublicBytes(cfg.trad,
      nodeCrypto.createPublicKey(tradPrivate));
  var ss = compositeKemCombine(cfg, mlSs, tradSs, tradCt, tradPub);
  log.debug("Leaving compositeKemDecapsulate().");
  return ss;
}

// ---------------------------------------------------------------------------
// The public API: one keygen, one sign, one verify, whatever the family.
// ---------------------------------------------------------------------------
async function generateKeyPair(algId) {
  log.debug("Entering generateKeyPair(). alg=" + algId);
  var entry = alg(algId);
  if (!entry) {
    log.debug("Leaving generateKeyPair(). Unknown algorithm.");
    throw new Error('Not a post-quantum algorithm this build knows: ' + algId);
  }
  if (entry.family === 'Composite ML-DSA') {
    var composite = await generateCompositeKeyPair(entry.composite);
    log.debug("Leaving generateKeyPair(). Composite.");
    return { alg: algId, pub: composite.pub, priv: composite.priv };
  }
  if (entry.family === 'Composite ML-KEM') {
    var kemPair = generateCompositeKemKeyPair(entry.compositeKem);
    log.debug("Leaving generateKeyPair(). Composite ML-KEM.");
    return { alg: algId, pub: kemPair.pub, priv: kemPair.priv };
  }
  if (entry.family === 'ML-KEM') {
    var seed = bytes.randomBytes(KEM_SIZES[entry.id].seed);
    var kem = KEM_SIZES[entry.id].prim.keygen(seed);
    log.debug("Leaving generateKeyPair(). ML-KEM.");
    return { alg: algId, pub: asBytes(kem.publicKey), priv: seed };
  }
  if (entry.family === 'SLH-DSA') {
    // On libuv (#1464): this function is awaited by the certificate
    // authority, and only a genuinely asynchronous call lets the thread turn.
    var slhPair = await pqc.signatureAlg(entry.id).keygenAsync();
    log.debug("Leaving generateKeyPair(). SLH-DSA.");
    return { alg: algId, pub: asBytes(slhPair.publicKey),
             priv: asBytes(slhPair.secretKey) };
  }
  var pair = pqc.generateAkpKeyPair(entry.id);
  log.debug("Leaving generateKeyPair(). " + entry.family + ".");
  return { alg: algId, pub: asBytes(pair.pub), priv: asBytes(pair.priv) };
}

// The public key that goes with a private one — needed because a PKCS#8 file
// carries no public half for any of these algorithms, and a certificate
// cannot be checked against the key that signed it without one.
function publicFromPrivate(algId, priv) {
  log.debug("Entering publicFromPrivate(). alg=" + algId);
  var entry = alg(algId);
  if (!entry) {
    log.debug("Leaving publicFromPrivate(). Unknown algorithm.");
    throw new Error('Not a post-quantum algorithm this build knows: ' + algId);
  }
  if (entry.family === 'Composite ML-KEM') {
    log.debug("Leaving publicFromPrivate(). Composite ML-KEM.");
    return compositeKemPublic(entry.compositeKem, priv);
  }
  if (entry.family === 'ML-KEM') {
    log.debug("Leaving publicFromPrivate(). ML-KEM.");
    return asBytes(KEM_SIZES[entry.id].prim.keygen(asBytes(priv)).publicKey);
  }
  if (entry.family === 'SLH-DSA') {
    // FIPS 205 section 9.1: the public key is the second half of the private
    // key (PK.seed || PK.root), so no derivation is needed or possible.
    var all = asBytes(priv);
    log.debug("Leaving publicFromPrivate(). SLH-DSA.");
    return all.slice(all.length / 2);
  }
  if (entry.family === 'ML-DSA') {
    log.debug("Leaving publicFromPrivate(). ML-DSA.");
    return asBytes(pqc.signatureAlg(entry.id).prim.keygen(asBytes(priv))
        .publicKey);
  }
  var cfg = entry.composite;
  var halves = splitCompositePrivate(cfg, priv);
  var mldsaPub = pqc.signatureAlg(cfg.mldsa).prim.keygen(halves.seed)
      .publicKey;
  var tradPub;
  if (cfg.trad.kind === 'ec' || cfg.trad.kind === 'ed') {
    // OpenSSL derives the public key (ASVS 5.0.0 11.2.4).
    tradPub = tradPublicBytes(cfg.trad,
        tradPrivateKey(cfg.trad, halves.trad));
  } else {
    // An RSAPrivateKey carries the modulus and the public exponent as its
    // second and third fields, which is the whole of an RSAPublicKey — so the
    // public half is a re-encoding rather than a computation.
    var parsed = asn1js.fromBER(bufferOf(asBytes(halves.trad)));
    var parts = parsed.result.valueBlock.value;
    tradPub = derOf(new asn1js.Sequence({ value: [parts[1], parts[2]] }));
  }
  log.debug("Leaving publicFromPrivate(). Composite.");
  return concatBytes(asBytes(mldsaPub), tradPub);
}

async function sign(algId, message, priv) {
  log.debug("Entering sign(). alg=" + algId);
  var entry = alg(algId);
  if (!entry || entry.use !== 'sig') {
    log.debug("Leaving sign(). Not a signature algorithm.");
    throw new Error(algId + ' is not a post-quantum signature algorithm ' +
        'this build can sign with.');
  }
  if (entry.family === 'Composite ML-DSA') {
    var composite = await signComposite(entry.composite, message, priv);
    log.debug("Leaving sign(). Composite.");
    return composite;
  }
  if (entry.family === 'ML-DSA') {
    var sig = pqc.signWithPriv(entry.id, asBytes(message),
        asBytes(priv));
    log.debug("Leaving sign(). ML-DSA.");
    return asBytes(sig);
  }
  var slh = await pqc.signatureAlg(entry.id).signAsync(asBytes(message),
      asBytes(priv));
  log.debug("Leaving sign(). SLH-DSA.");
  return asBytes(slh);
}

async function verify(algId, sig, message, pub) {
  log.debug("Entering verify(). alg=" + algId);
  var entry = alg(algId);
  if (!entry || entry.use !== 'sig') {
    log.debug("Leaving verify(). Not a signature algorithm.");
    throw new Error(algId + ' is not a post-quantum signature algorithm ' +
        'this build can verify with.');
  }
  if (entry.family === 'Composite ML-DSA') {
    var ok = await verifyComposite(entry.composite, sig, message, pub);
    log.debug("Leaving verify(). Composite.");
    return ok;
  }
  var pure = pqc.verifyWithPub(entry.id, asBytes(sig), asBytes(message),
      asBytes(pub));
  log.debug("Leaving verify(). " + entry.family + ".");
  return !!pure;
}

// ---------------------------------------------------------------------------
// PEM, and the labels a page shows.
// ---------------------------------------------------------------------------
function publicPem(algId, pub) {
  log.debug("Entering publicPem(). alg=" + algId);
  var pem = bytes.derToPem(encodeSpki(algId, pub), 'PUBLIC KEY');
  log.debug("Leaving publicPem().");
  return pem;
}

function privatePem(algId, priv, options) {
  log.debug("Entering privatePem(). alg=" + algId);
  var pem = bytes.derToPem(encodePkcs8(algId, priv, options), 'PRIVATE KEY');
  log.debug("Leaving privatePem().");
  return pem;
}

var FAMILY_SPECS = {
  'ML-DSA': 'RFC.9881',
  'SLH-DSA': 'RFC.9909',
  'ML-KEM': 'RFC.9935',
  'Composite ML-DSA': 'RFC.10073',
  'Composite ML-KEM': 'I-D.lamps-composite-kem'
};

// The sentence a pane renders beside a draft algorithm, from pqc.js's one
// SPECS table so that two pages cannot disagree about what the caveat says.
function specNote(algId) {
  log.debug("Entering specNote(). alg=" + algId);
  var entry = alg(algId);
  var note = entry ? pqc.specNote(entry.spec) : null;
  log.debug("Leaving specNote().");
  return note;
}

function labelFor(algId) {
  log.debug("Entering labelFor(). alg=" + algId);
  var entry = alg(algId);
  if (!entry) {
    log.debug("Leaving labelFor(). Unknown.");
    return String(algId);
  }
  var label;
  if (entry.family === 'Composite ML-DSA') {
    label = entry.composite.name.replace(/^id-/, '') + ' (composite)';
  } else if (entry.family === 'ML-KEM') {
    label = entry.name + ' (key establishment)';
  } else if (entry.family === 'Composite ML-KEM') {
    label = entry.compositeKem.pqc + ' (composite key establishment — ' +
      'draft)';
  } else {
    label = entry.name;
  }
  log.debug("Leaving labelFor().");
  return label;
}

module.exports = {
  // the registry
  ALGS: ALGS,
  SIG_OIDS: SIG_OIDS,
  KEM_OIDS: KEM_OIDS,
  KEM_SIZES: KEM_SIZES,
  COMPOSITE_ALGS: COMPOSITE_ALGS,
  COMPOSITE_KEM_ALGS: COMPOSITE_KEM_ALGS,
  COMPOSITE_MISSING: COMPOSITE_MISSING,
  COMPOSITE_PREFIX: COMPOSITE_PREFIX,
  alg: alg,
  algForOid: algForOid,
  algIds: algIds,
  isPqc: isPqc,
  labelFor: labelFor,
  specNote: specNote,
  FAMILY_SPECS: FAMILY_SPECS,
  // encodings
  encodeSpki: encodeSpki,
  decodeSpki: decodeSpki,
  encodePkcs8: encodePkcs8,
  decodePkcs8: decodePkcs8,
  publicPem: publicPem,
  privatePem: privatePem,
  algorithmIdentifier: algorithmIdentifier,
  // keys and signatures
  generateKeyPair: generateKeyPair,
  publicFromPrivate: publicFromPrivate,
  sign: sign,
  verify: verify,
  // composite ML-KEM's two operations (#2696), for `crypto.js`
  compositeKemEncapsulate: compositeKemEncapsulate,
  compositeKemDecapsulate: compositeKemDecapsulate,
  // exported for tests/pki_pqc_x509.js, which asserts the composite splits
  // and the message representative against the draft's own definitions
  compositeMessage: compositeMessage,
  splitCompositePublic: splitCompositePublic,
  splitCompositePrivate: splitCompositePrivate,
  splitCompositeSignature: splitCompositeSignature,
  expandPrivate: expandPrivate
};
