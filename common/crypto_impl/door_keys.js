// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: common/crypto_impl/door_keys.js
//
// ---------------------------------------------------------------------------
// #2647 P1: THE SMALL CONSUMERS' DOOR (2026-12-11).
//
// rcbj: "Everything passes through the crypto module." Until #2647 a feature
// module that needed a certificate key pair, a post-quantum JOSE key, an
// engine's algorithm table, an RDF canonicalization or a CMS signature check
// required the engine (or the library) itself — `key_material.js`,
// `x509.js`, `pqc_x509.js`, `pq_jose.js`, `kerberos/krb5_crypto.js`, jsonld,
// pkijs's `SignedData.verify()` — and `common/crypto.js` never saw the call.
// This file is what `crypto.js` hands those modules instead: each function
// below is the engine call a feature module used to make, with the same
// arguments, computed by the same engine. Nothing here chooses an algorithm
// or changes an answer. `tests/crypto_centralised.js` (claims 5 to 7) is what
// keeps a feature module from reaching past it again.
//
// WHY A FILE OF ITS OWN, rather than more of `crypto.js`: four phases of
// #2647 add doors at once, and `crypto.js` is 26,000 lines. Each phase's
// door is an engine under `crypto_impl/`, required by `crypto.js` with one
// line beside `pkcs11.js`'s and exported in one block of its own.
//
// IT IS AN ENGINE, AND SO A LEAF: it requires other engines, npm packages and
// bunyan, and nothing that requires `helpers.js` (rule 3r). `pq_jose.js`
// requires `config.js`, which `crypto.js` already does.
//
// WHAT IS LOADED WHEN. The engines are required at this file's top: every
// service process loads them anyway (`pki.js` requires `x509.js` and
// `key_material.js`, the Kerberos modules `krb5_crypto.js`, and `crypto.js`
// itself `pq_jose.js` and `pqc_x509.js`), and none of them requires
// `crypto.js`, so no cycle can close. `jsonld` is the exception: it stays
// LAZY, required at the first canonicalization, because #348 keeps it out of
// every worker that never signs or verifies a Data Integrity proof
// (`tests/lazy_requires.js`).
//
// `kerberos/krb5_crypto.js` is #2647 P2's engine. P1 reads only its TABLES
// (an encryption type's name, whether it is performed, the default
// preference) for `/admin/crypto-metadata` and a console view, so it is
// required here for those; P2's door may take the require over.
//
// No state: each function calls its engine and returns what it answered —
// an engine's promise is handed back as it is, not awaited here, so a caller
// sees the same settling it saw before.
// ---------------------------------------------------------------------------

const bunyan = require('bunyan');
const keyMaterial = require('./key_material');
const x509 = require('./x509');
const pqcX509 = require('./pqc_x509');
const pqJose = require('../pq_jose');
const krb5Crypto = require('../../kerberos/krb5_crypto.js');

// A node consumer (a test loads this file directly) may have no CONFIG_FILE,
// so the level falls back to info rather than failing to load.
let logLevelProblem = null;
const log = bunyan.createLogger({
  name: 'door_keys',
  level: (function () {
    try {
      return require(String(process.env.CONFIG_FILE)).logLevel || 'info';
    } catch (e) {
      // No logger exists yet; reported on the line after it does.
      logLevelProblem = (e && e.message) || String(e);
      return 'info';
    }
  })()
});
if (logLevelProblem) {
  log.debug("Caught loading the log level: " + logLevelProblem);
}

// ---------------------------------------------------------------------------
// CERTIFICATE KEY PAIRS (`key_material.js`): the key algorithms a
// certificate may carry, a server-made key pair, a public key described, and
// a key pair exported as a keystore.
// ---------------------------------------------------------------------------

/**
 * The key algorithm ids a certificate key pair may be made with.
 *
 * @returns `key_material.js`'s `keyAlgIds()`
 */
function certificateKeyAlgorithmIds() {
  log.debug("Entering certificateKeyAlgorithmIds().");
  const out = keyMaterial.keyAlgIds();
  log.debug("Leaving certificateKeyAlgorithmIds().");
  return out;
}

/**
 * One key algorithm's description.
 *
 * @param id - a key algorithm id (`ec-p256`, `rsa-2048`, `ml-dsa-65`, ...)
 * @returns `key_material.js`'s `keyAlg()`: the descriptor, or undefined
 */
function certificateKeyAlgorithm(id) {
  log.debug("Entering certificateKeyAlgorithm().");
  const out = keyMaterial.keyAlg(id);
  log.debug("Leaving certificateKeyAlgorithm().");
  return out;
}

/**
 * Generates a certificate key pair: a server-made key (EST serverkeygen, the
 * enrollment profiles), an X509-SVID or SPIFFE authority key, a TLS client
 * certificate's key, an mdoc authority's.
 *
 * @param id - a key algorithm id
 * @returns a promise of `key_material.js`'s `generateKeyPair()` answer
 */
function generateCertificateKeyPair(id) {
  log.debug("Entering generateCertificateKeyPair(). " + id);
  const out = keyMaterial.generateKeyPair(id);
  log.debug("Leaving generateCertificateKeyPair().");
  return out;
}

/**
 * Describes a public key PEM: its kind, algorithm and size.
 *
 * @param pem - a SubjectPublicKeyInfo PEM
 * @returns a promise of `key_material.js`'s `describePublicPem()` answer
 */
function describePublicKeyPem(pem) {
  log.debug("Entering describePublicKeyPem().");
  const out = keyMaterial.describePublicPem(pem);
  log.debug("Leaving describePublicKeyPem().");
  return out;
}

/**
 * Exports a key pair (and its certificate) as a keystore: PKCS#12, PEM,
 * encrypted PKCS#8, a JWK set.
 *
 * @param options - `key_material.js`'s `exportKeyPair()` options
 * @returns a promise of its answer
 */
function exportCertificateKeyPair(options) {
  log.debug("Entering exportCertificateKeyPair().");
  const out = keyMaterial.exportKeyPair(options);
  log.debug("Leaving exportCertificateKeyPair().");
  return out;
}

/**
 * The keystore formats `exportCertificateKeyPair()` writes.
 *
 * @returns `key_material.js`'s `keystoreFormats()`
 */
function keystoreFormats() {
  log.debug("Entering keystoreFormats().");
  const out = keyMaterial.keystoreFormats();
  log.debug("Leaving keystoreFormats().");
  return out;
}

// ---------------------------------------------------------------------------
// X.509 STRUCTURES (`x509.js`): its name and extension tables, its profiles,
// and its reading of a certificate for the details dialog. Issuing and
// verifying stay where #1368 put them.
// ---------------------------------------------------------------------------

/**
 * A distinguished name as text, as `x509.js` writes it.
 *
 * @param name - a pkijs RelativeDistinguishedNames
 * @returns `x509.js`'s `dnToString()`
 */
function distinguishedNameText(name) {
  log.debug("Entering distinguishedNameText().");
  const out = x509.dnToString(name);
  log.debug("Leaving distinguishedNameText().");
  return out;
}

/**
 * One certificate profile of `x509.js` (`tls-client`, `code-signing`, ...).
 *
 * @param id - the profile id
 * @returns `x509.js`'s `profile()`
 */
function certificateProfile(id) {
  log.debug("Entering certificateProfile().");
  const out = x509.profile(id);
  log.debug("Leaving certificateProfile().");
  return out;
}

/**
 * The signature algorithm an OID (with RSASSA-PSS's hash) names.
 *
 * @param oid - the signature algorithm OID
 * @param paramsHashOid - RSASSA-PSS's hash OID, when there is one
 * @returns `x509.js`'s `sigAlgForOid()`
 */
function x509SignatureAlgorithmForOid(oid, paramsHashOid) {
  log.debug("Entering x509SignatureAlgorithmForOid().");
  const out = x509.sigAlgForOid(oid, paramsHashOid);
  log.debug("Leaving x509SignatureAlgorithmForOid().");
  return out;
}

/**
 * A certificate's fields as `x509.js`'s inspector reads them.
 *
 * @param pemOrDer - the certificate
 * @returns a promise of `x509.js`'s `describeCertificate()` answer
 */
function describeCertificateFields(pemOrDer) {
  log.debug("Entering describeCertificateFields().");
  const out = x509.describeCertificate(pemOrDer);
  log.debug("Leaving describeCertificateFields().");
  return out;
}

/**
 * An extension's value as text, as `x509.js`'s inspector writes it.
 *
 * @param ext - a pkijs Extension
 * @returns `x509.js`'s `extensionValueText()`
 */
function extensionValueText(ext) {
  log.debug("Entering extensionValueText().");
  const out = x509.extensionValueText(ext);
  log.debug("Leaving extensionValueText().");
  return out;
}

/**
 * Whether a keyUsage permits a use.
 *
 * @param keyUsage - `x509.js`'s `keyUsageOf()` answer
 * @param usage - the use (`keyCertSign`, `digitalSignature`, ...)
 * @returns `x509.js`'s `keyUsagePermits()`
 */
function keyUsagePermits(keyUsage, usage) {
  log.debug("Entering keyUsagePermits().");
  const out = x509.keyUsagePermits(keyUsage, usage);
  log.debug("Leaving keyUsagePermits().");
  return out;
}

// ---------------------------------------------------------------------------
// THE POST-QUANTUM REGISTRY (`pqc_x509.js`): an algorithm by name or OID, and
// its label.
// ---------------------------------------------------------------------------

/**
 * A post-quantum or composite algorithm by its id.
 *
 * @param id - the registry id
 * @returns `pqc_x509.js`'s `alg()`
 */
function pqcAlgorithm(id) {
  log.debug("Entering pqcAlgorithm().");
  const out = pqcX509.alg(id);
  log.debug("Leaving pqcAlgorithm().");
  return out;
}

/**
 * A post-quantum or composite algorithm by its OID.
 *
 * @param oid - the OID
 * @returns `pqc_x509.js`'s `algForOid()`
 */
function pqcAlgorithmForOid(oid) {
  log.debug("Entering pqcAlgorithmForOid().");
  const out = pqcX509.algForOid(oid);
  log.debug("Leaving pqcAlgorithmForOid().");
  return out;
}

/**
 * A post-quantum algorithm's label for a person.
 *
 * @param id - the registry id
 * @returns `pqc_x509.js`'s `labelFor()`
 */
function pqcAlgorithmLabel(id) {
  log.debug("Entering pqcAlgorithmLabel().");
  const out = pqcX509.labelFor(id);
  log.debug("Leaving pqcAlgorithmLabel().");
  return out;
}

// ---------------------------------------------------------------------------
// POST-QUANTUM JOSE KEYS (`pq_jose.js`): a realm's or a credential signer's
// key made, and published as an AKP JWK. Signing and verifying went through
// `crypto.js` already (#1368).
// ---------------------------------------------------------------------------

/**
 * Whether a JOSE `alg` is one of `pq_jose.js`'s.
 *
 * @param alg - the `alg`
 * @returns `pq_jose.js`'s `isPqAlg()`
 */
function isPqJoseAlg(alg) {
  log.debug("Entering isPqJoseAlg().");
  const out = pqJose.isPqAlg(alg);
  log.debug("Leaving isPqJoseAlg().");
  return out;
}

/**
 * Generates a post-quantum JOSE key pair, on the event loop.
 *
 * @param alg - the `alg`
 * @returns `pq_jose.js`'s `generate()`: `{ pub, priv }`
 */
function generatePqJoseKey(alg) {
  log.debug("Entering generatePqJoseKey(). " + alg);
  const out = pqJose.generate(alg);
  log.debug("Leaving generatePqJoseKey().");
  return out;
}

/**
 * Generates a post-quantum JOSE key pair, off the event loop.
 *
 * @param alg - the `alg`
 * @returns a promise of `pq_jose.js`'s `generateAsync()`: `{ pub, priv }`
 */
function generatePqJoseKeyAsync(alg) {
  log.debug("Entering generatePqJoseKeyAsync(). " + alg);
  const out = pqJose.generateAsync(alg);
  log.debug("Leaving generatePqJoseKeyAsync().");
  return out;
}

/**
 * A post-quantum public key as an AKP JWK.
 *
 * @param alg - the `alg`
 * @param pub - the public key bytes
 * @param kid - the key id
 * @returns `pq_jose.js`'s `akpPublicJwk()`
 */
function akpPublicJwk(alg, pub, kid) {
  log.debug("Entering akpPublicJwk().");
  const out = pqJose.akpPublicJwk(alg, pub, kid);
  log.debug("Leaving akpPublicJwk().");
  return out;
}

/**
 * A post-quantum JOSE key derived from secret bytes: `pq_jose.js`'s
 * `generateFromSeed()`. A VC-API composite key is the case
 * (`common/helpers.js`).
 *
 * @param alg - a composite or an ML-DSA set
 * @param material - the derived bytes
 * @returns `pq_jose.js`'s `{ pub, priv }`
 */
function generatePqJoseKeyFromSeed(alg, material) {
  log.debug("Entering generatePqJoseKeyFromSeed(). " + alg);
  const out = pqJose.generateFromSeed(alg, material);
  log.debug("Leaving generatePqJoseKeyFromSeed().");
  return out;
}

// ---------------------------------------------------------------------------
// KERBEROS'S TABLES (`kerberos/krb5_crypto.js`), for the pages that name
// encryption types. See the header: P2's engine, read here for its tables.
// ---------------------------------------------------------------------------

/**
 * An encryption type's name.
 *
 * @param id - the etype number
 * @returns `krb5_crypto.js`'s `etypeName()`: `etype-<n>` for an unknown one
 */
function kerberosEtypeName(id) {
  log.debug("Entering kerberosEtypeName().");
  const out = krb5Crypto.etypeName(id);
  log.debug("Leaving kerberosEtypeName().");
  return out;
}

/**
 * Whether this service performs an encryption type, rather than only
 * decoding its number.
 *
 * @param id - the etype number
 * @returns `krb5_crypto.js`'s `isSupportedEtype()`
 */
function kerberosEtypeSupported(id) {
  log.debug("Entering kerberosEtypeSupported().");
  const out = krb5Crypto.isSupportedEtype(id);
  log.debug("Leaving kerberosEtypeSupported().");
  return out;
}

// ---------------------------------------------------------------------------
// RDF DATASET CANONICALIZATION (jsonld): RDFC-1.0 hashes every blank node with
// SHA-256, which is why jsonld is a crypto library and its calls come here.
// `oid4vc/vc_jsonld.ts` still decides the options (safe mode, a null base,
// its document loader); this only performs the call. The expansion,
// compaction and conversion to N-Quads compute nothing, and come here because
// the library does.
// ---------------------------------------------------------------------------

// jsonld at first use (#348). `require` caches the module; nothing is kept
// here.
function jsonld() {
  log.debug("Entering jsonld().");
  const out = require('jsonld');
  log.debug("Leaving jsonld().");
  return out;
}

/**
 * Canonicalizes a JSON-LD document, or a set of N-Quads, with jsonld's
 * `canonize()`.
 *
 * @param input - the document or the N-Quads
 * @param options - jsonld's options, as the caller decides them
 * @returns a promise of the canonical N-Quads
 */
function jsonldCanonize(input, options) {
  log.debug("Entering jsonldCanonize().");
  const out = jsonld().canonize(input, options);
  log.debug("Leaving jsonldCanonize().");
  return out;
}

/**
 * A JSON-LD document as N-Quads, not canonicalized: jsonld's `toRDF()`.
 *
 * @param document - the document
 * @param options - jsonld's options
 * @returns a promise of its answer
 */
function jsonldToRdf(document, options) {
  log.debug("Entering jsonldToRdf().");
  const out = jsonld().toRDF(document, options);
  log.debug("Leaving jsonldToRdf().");
  return out;
}

/**
 * A JSON-LD document expanded: jsonld's `expand()`.
 *
 * @param document - the document
 * @param options - jsonld's options
 * @returns a promise of the expanded form
 */
function jsonldExpand(document, options) {
  log.debug("Entering jsonldExpand().");
  const out = jsonld().expand(document, options);
  log.debug("Leaving jsonldExpand().");
  return out;
}

/**
 * A JSON-LD document compacted to a context: jsonld's `compact()`.
 *
 * @param document - the document
 * @param context - the context
 * @param options - jsonld's options
 * @returns a promise of the compacted document
 */
function jsonldCompact(document, context, options) {
  log.debug("Entering jsonldCompact().");
  const out = jsonld().compact(document, context, options);
  log.debug("Leaving jsonldCompact().");
  return out;
}

// The two questions asked of a JSON-LD document around those calls; the module's
// header argues them.
const jsonldBounds = require('./jsonld_bounds');

/**
 * Says why a JSON-LD document is too large to process here.
 *
 * @param document - the document, as parsed
 * @returns the reason, or an empty string
 */
function jsonldProblem(document) {
  log.debug("Entering jsonldProblem().");
  const out = jsonldBounds.problemWith(document);
  log.debug("Leaving jsonldProblem(). " + (out || 'None.'));
  return out;
}

/**
 * Says which member of an expanded JSON-LD document refers to nothing.
 *
 * @param expanded - the expanded document
 * @returns the member, or an empty string
 */
function jsonldDropped(expanded) {
  log.debug("Entering jsonldDropped().");
  const out = jsonldBounds.droppedReference(expanded);
  log.debug("Leaving jsonldDropped(). " + (out || 'None.'));
  return out;
}

// ---------------------------------------------------------------------------
// A CMS SignedData THE CALLER PARSED, VERIFIED BY pkijs: the signature, and
// with `checkChain` the signer's chain to the anchors given. An RFC 3161
// time-stamp token is the case (`common/passkey_evidence.ts`): the caller
// builds the pkijs object, reads its TSTInfo and certificates, and asks here
// for the one cryptographic step, pkijs's `SignedData.verify()` with the
// parameters it chose.
// ---------------------------------------------------------------------------

/**
 * Verifies a pkijs SignedData with its own `verify()`.
 *
 * @param signed - a pkijs SignedData
 * @param params - pkijs's verify parameters (`signer`, `data`,
 *   `trustedCerts`, `checkChain`, `checkDate`, ...)
 * @returns a promise of pkijs's answer
 */
function verifySignedDataObject(signed, params) {
  log.debug("Entering verifySignedDataObject().");
  const out = signed.verify(params);
  log.debug("Leaving verifySignedDataObject().");
  return out;
}

module.exports = {
  certificateKeyAlgorithmIds: certificateKeyAlgorithmIds,
  certificateKeyAlgorithm: certificateKeyAlgorithm,
  generateCertificateKeyPair: generateCertificateKeyPair,
  describePublicKeyPem: describePublicKeyPem,
  exportCertificateKeyPair: exportCertificateKeyPair,
  keystoreFormats: keystoreFormats,
  /** `x509.js`'s distinguished name attributes, by short name. */
  X509_DN_ATTRS: x509.DN_ATTRS,
  /** `x509.js`'s extended key usage OIDs, by name. */
  X509_EKU_OIDS: x509.EKU_OIDS,
  distinguishedNameText: distinguishedNameText,
  certificateProfile: certificateProfile,
  x509SignatureAlgorithmForOid: x509SignatureAlgorithmForOid,
  describeCertificateFields: describeCertificateFields,
  extensionValueText: extensionValueText,
  keyUsagePermits: keyUsagePermits,
  pqcAlgorithm: pqcAlgorithm,
  pqcAlgorithmForOid: pqcAlgorithmForOid,
  pqcAlgorithmLabel: pqcAlgorithmLabel,
  /** `pq_jose.js`'s post-quantum JOSE `alg` values. */
  PQ_JOSE_ALGS: pqJose.PQ_ALGS,
  /** `pq_jose.js`'s composite `alg` values, each with its two halves. */
  PQ_JOSE_COMPOSITES: pqJose.COMPOSITES,
  isPqJoseAlg: isPqJoseAlg,
  generatePqJoseKey: generatePqJoseKey,
  generatePqJoseKeyAsync: generatePqJoseKeyAsync,
  generatePqJoseKeyFromSeed: generatePqJoseKeyFromSeed,
  akpPublicJwk: akpPublicJwk,
  kerberosEtypeName: kerberosEtypeName,
  kerberosEtypeSupported: kerberosEtypeSupported,
  /** `krb5_crypto.js`'s default encryption type preference. */
  KERBEROS_DEFAULT_ETYPE_PREFERENCE: krb5Crypto.DEFAULT_ETYPE_PREFERENCE,
  jsonldCanonize: jsonldCanonize,
  jsonldToRdf: jsonldToRdf,
  jsonldExpand: jsonldExpand,
  jsonldProblem: jsonldProblem,
  jsonldDropped: jsonldDropped,
  jsonldCompact: jsonldCompact,
  verifySignedDataObject: verifySignedDataObject
};
