// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: common/crypto_impl/door_pki.js
//
// ---------------------------------------------------------------------------
// THE PKI LAYER'S DOOR INTO THE ENGINES (#2647 P3, 2026-12-11).
//
// rcbj, 2026-12-11: "Everything passes through the crypto module." Until this
// file, the certificate authority — `common/pki.js`, `pki_revocation.js` and
// `pki_authoring.ts` — was a permitted "PKI layer" that required `x509.js`,
// `key_material.js`, `pqc.js` and `pqc_x509.js` itself and called pkijs's
// `sign()` and `verify()` on its own objects. It now requires no engine:
// every operation it performs, and every table it reads, is a function or a
// constant `common/crypto.js` exports, and `crypto.js` takes them from here.
//
// The same file carries rule 4 of #2647 for the whole service: a METHOD of a
// cryptographic object — node's `KeyObject.export()`,
// `X509Certificate.checkPrivateKey()`, pkijs's `sign()` and `verify()` on a
// CRL, an OCSP response or a PKCS#10 request — is cryptography as much as a
// call of node's `crypto` is, and the discovery walk cannot see it (its
// header, "WHAT IT CANNOT SEE"). A feature module asks one of the functions
// at the foot of this file instead. `X509Certificate.verify(publicKey)` was
// already `crypto.js`'s `certificateSignedWith()`.
//
// WHAT EACH FUNCTION DOES IS WHAT THE CALL SITE DID. This file moves where
// the calls are made, not what they compute: each forwards to the same
// engine function, with the same arguments, and returns what it returns — a
// promise where the engine's is asynchronous, unawaited, so a synchronous
// throw stays synchronous and a rejection stays a rejection. No function
// here keeps state; the one slot an engine keeps (`x509.js`'s external
// signer) stays in `x509.js`, and `pki.js` still fills it at load, through
// `x509SetExternalSigner()` below.
//
// IT STAYS A LEAF OF THE ENGINE LAYER. It requires the four engines, bunyan
// and `config` — not pkijs: its methods are called on the caller's own
// objects — and nothing that requires `helpers.js`, which `crypto.js` may
// never reach (rule 3r). `crypto.js` already loaded `pqc.js` and
// `pqc_x509.js`; `x509.js` and `key_material.js` now load with it rather
// than first with `pki.js`. Neither requires anything that loads
// `crypto.js` (their headers; `key_material.js` reaches `error_codes.js`,
// which `crypto.js` requires already), so no cycle is closed.
//
// THE NAMES carry the engine's: `x509Profile()` is `x509.js`'s `profile()`,
// `keyMaterialGenerateKeyPair()` is `key_material.js`'s `generateKeyPair()`.
// That says which engine computes it, and keeps clear of `crypto.js`'s own
// `generateKeyPair()` and `signBytes()`, which are other functions.
// ---------------------------------------------------------------------------

'use strict';

const bunyan = require('bunyan');
const config = require('../config');
const x509 = require('./x509');
const keyMaterial = require('./key_material');
const pqc = require('./pqc');
const pqcX509 = require('./pqc_x509');

const log = bunyan.createLogger({
  name: 'door_pki',
  level: config.value('global.logLevel')
});

// ===========================================================================
// x509.js: certificates, PKCS#10 requests, signature algorithms, profiles.
// ===========================================================================

// HOT PATH: a signature algorithm is looked up per row of every console list
// of certificates and several times per issue, so no Entering/Leaving pair.
// It would drown the log.
/**
 * `x509.js`'s `sigAlg()`: a signature algorithm by its id.
 *
 * @param id - the id (`sha256-rsa`, `ml-dsa-65`, ...)
 * @returns the entry, or undefined
 */
function x509SigAlg(id) {
  return x509.sigAlg(id);
}

/**
 * `x509.js`'s `signatureAlgorithmsFor()`: the signature algorithms a key
 * can make.
 *
 * @param keyKindOrDesc - a key kind, or `key_material.js`'s key description
 * @returns the ids
 */
function x509SignatureAlgorithmsFor(keyKindOrDesc) {
  log.debug("Entering x509SignatureAlgorithmsFor().");
  const out = x509.signatureAlgorithmsFor(keyKindOrDesc);
  log.debug("Leaving x509SignatureAlgorithmsFor().");
  return out;
}

/**
 * `x509.js`'s `defaultSignatureAlgorithm()`: the one a key makes when
 * nobody chose.
 *
 * @param desc - `key_material.js`'s key description
 * @returns the id
 */
function x509DefaultSignatureAlgorithm(desc) {
  log.debug("Entering x509DefaultSignatureAlgorithm().");
  const out = x509.defaultSignatureAlgorithm(desc);
  log.debug("Leaving x509DefaultSignatureAlgorithm().");
  return out;
}

// HOT PATH: the same lookup as x509SigAlg(), by OID, per certificate read.
/**
 * `x509.js`'s `sigAlgForOid()`: a signature algorithm by its OID.
 *
 * @param oid - the algorithm's OID
 * @param paramsHashOid - RSA-PSS's hash OID, where there is one
 * @returns the entry, or null
 */
function x509SigAlgForOid(oid, paramsHashOid) {
  return x509.sigAlgForOid(oid, paramsHashOid);
}

// HOT PATH: a profile is read per tier of every console list of the
// hierarchy, so no Entering/Leaving pair.
/**
 * `x509.js`'s `profile()`: a certificate profile by its id.
 *
 * @param id - `root-ca`, `intermediate-ca`, `issuing-ca`, ...
 * @returns the profile, or undefined
 */
function x509Profile(id) {
  return x509.profile(id);
}

/**
 * `x509.js`'s `profileIds()`: every certificate profile's id.
 *
 * @returns the ids, in the engine's order
 */
function x509ProfileIds() {
  log.debug("Entering x509ProfileIds().");
  const out = x509.profileIds();
  log.debug("Leaving x509ProfileIds().");
  return out;
}

/**
 * `x509.js`'s `defaultExtensions()`: a profile's extensions.
 *
 * @param profileId - the profile
 * @returns the extensions
 */
function x509DefaultExtensions(profileId) {
  log.debug("Entering x509DefaultExtensions().");
  const out = x509.defaultExtensions(profileId);
  log.debug("Leaving x509DefaultExtensions().");
  return out;
}

/**
 * `x509.js`'s `defaultSubjectCN()`: a profile's default common name.
 *
 * @param profileId - the profile
 * @returns the name
 */
function x509DefaultSubjectCN(profileId) {
  log.debug("Entering x509DefaultSubjectCN().");
  const out = x509.defaultSubjectCN(profileId);
  log.debug("Leaving x509DefaultSubjectCN().");
  return out;
}

/**
 * `x509.js`'s `isDefaultSubjectCN()`: whether a name is one the engine
 * would have filled in.
 *
 * @param value - the name
 * @returns true for a default
 */
function x509IsDefaultSubjectCN(value) {
  log.debug("Entering x509IsDefaultSubjectCN().");
  const out = x509.isDefaultSubjectCN(value);
  log.debug("Leaving x509IsDefaultSubjectCN().");
  return out;
}

/**
 * `x509.js`'s `defaultSubjectAltName()`: a profile's default names.
 *
 * @param profileId - the profile
 * @returns the names
 */
function x509DefaultSubjectAltName(profileId) {
  log.debug("Entering x509DefaultSubjectAltName().");
  const out = x509.defaultSubjectAltName(profileId);
  log.debug("Leaving x509DefaultSubjectAltName().");
  return out;
}

/**
 * `x509.js`'s `isDefaultSubjectAltName()`: whether names are the ones the
 * engine would have filled in.
 *
 * @param value - the names
 * @returns true for a default
 */
function x509IsDefaultSubjectAltName(value) {
  log.debug("Entering x509IsDefaultSubjectAltName().");
  const out = x509.isDefaultSubjectAltName(value);
  log.debug("Leaving x509IsDefaultSubjectAltName().");
  return out;
}

/**
 * `x509.js`'s `randomSerialHex()`: a random positive serial number.
 *
 * @param bytes - its length in bytes
 * @returns the serial, hex
 */
function x509RandomSerialHex(bytes) {
  log.debug("Entering x509RandomSerialHex().");
  const out = x509.randomSerialHex(bytes);
  log.debug("Leaving x509RandomSerialHex().");
  return out;
}

/**
 * `x509.js`'s `issueCertificate()`: builds and signs a certificate (a key
 * this process does not hold goes through the external signer).
 *
 * @param spec - the engine's certificate specification
 * @returns the engine's promise of the issued certificate
 */
function x509IssueCertificate(spec) {
  log.debug("Entering x509IssueCertificate().");
  const out = x509.issueCertificate(spec);
  log.debug("Leaving x509IssueCertificate().");
  return out;
}

/**
 * `x509.js`'s `certificationRequest()`: builds and signs a PKCS#10 request.
 *
 * @param spec - the engine's request specification
 * @returns the engine's promise of the request
 */
function x509CertificationRequest(spec) {
  log.debug("Entering x509CertificationRequest().");
  const out = x509.certificationRequest(spec);
  log.debug("Leaving x509CertificationRequest().");
  return out;
}

/**
 * `x509.js`'s `describeCertificate()`: a certificate read into its fields.
 *
 * @param pemOrDer - the certificate
 * @returns the engine's promise of the description
 */
function x509DescribeCertificate(pemOrDer) {
  log.debug("Entering x509DescribeCertificate().");
  const out = x509.describeCertificate(pemOrDer);
  log.debug("Leaving x509DescribeCertificate().");
  return out;
}

/**
 * `x509.js`'s `keyUsagePermits()`: whether a key usage allows a use.
 *
 * @param keyUsage - the certificate's key usage, as the engine reads it
 * @param usage - the use asked about
 * @returns true when it is permitted
 */
function x509KeyUsagePermits(keyUsage, usage) {
  log.debug("Entering x509KeyUsagePermits().");
  const out = x509.keyUsagePermits(keyUsage, usage);
  log.debug("Leaving x509KeyUsagePermits().");
  return out;
}

/**
 * `x509.js`'s `verifyChain()`: each certificate's signature checked under
 * the next one's key.
 *
 * @param pems - the chain, leaf first
 * @returns the engine's promise of the links
 */
function x509VerifyChain(pems) {
  log.debug("Entering x509VerifyChain().");
  const out = x509.verifyChain(pems);
  log.debug("Leaving x509VerifyChain().");
  return out;
}

/**
 * `x509.js`'s `verifySignature()`: one certificate's signature under
 * another's key.
 *
 * @param cert - the certificate, as the engine holds one
 * @param issuerCert - the candidate issuer, likewise
 * @returns the engine's promise of the answer
 */
function x509VerifySignature(cert, issuerCert) {
  log.debug("Entering x509VerifySignature().");
  const out = x509.verifySignature(cert, issuerCert);
  log.debug("Leaving x509VerifySignature().");
  return out;
}

/**
 * `x509.js`'s `verifyBytes()`: a signature over bytes under a public key.
 *
 * @param sig - the signature algorithm entry
 * @param publicSpkiPem - the key, a `PUBLIC KEY` PEM
 * @param signature - the signature
 * @param data - the signed bytes
 * @returns the engine's promise of the answer
 */
function x509VerifyBytes(sig, publicSpkiPem, signature, data) {
  log.debug("Entering x509VerifyBytes().");
  const out = x509.verifyBytes(sig, publicSpkiPem, signature, data);
  log.debug("Leaving x509VerifyBytes().");
  return out;
}

/**
 * `x509.js`'s `signBytes()`: bytes signed under a private key (a key this
 * process does not hold goes through the external signer).
 *
 * @param sig - the signature algorithm entry
 * @param privatePem - the key: a PEM, its DER, a KeyObject or a reference
 * @param keyDesc - `key_material.js`'s description of it, or null
 * @param data - the bytes
 * @returns the engine's promise of the signature
 */
function x509SignBytes(sig, privatePem, keyDesc, data) {
  log.debug("Entering x509SignBytes().");
  const out = x509.signBytes(sig, privatePem, keyDesc, data);
  log.debug("Leaving x509SignBytes().");
  return out;
}

/**
 * `x509.js`'s `heldAlgorithmIdentifier()`: the AlgorithmIdentifier of a
 * signature the engine makes itself.
 *
 * @param sig - the signature algorithm entry
 * @returns the pkijs AlgorithmIdentifier
 */
function x509HeldAlgorithmIdentifier(sig) {
  log.debug("Entering x509HeldAlgorithmIdentifier().");
  const out = x509.heldAlgorithmIdentifier(sig);
  log.debug("Leaving x509HeldAlgorithmIdentifier().");
  return out;
}

/**
 * `x509.js`'s `heldExternally()`: whether a key is one the external
 * signer holds (an HSM's reference).
 *
 * @param privatePem - the key
 * @returns true for a key held outside this process
 */
function x509HeldExternally(privatePem) {
  log.debug("Entering x509HeldExternally().");
  const out = x509.heldExternally(privatePem);
  log.debug("Leaving x509HeldExternally().");
  return out;
}

// THE ONE SLOT. `x509.js` may require nothing outside this directory, so
// the signer that hands a CA key's TBS octets to the HSM is filled from
// outside it: by `common/pki.js` at load, through this function (rule 3e's
// table). The slot itself stays in `x509.js`.
/**
 * `x509.js`'s `setExternalSigner()`: installs the signer for keys this
 * process does not hold.
 *
 * @param signer - `{ holds(privatePem), sign(privatePem, sig, data) }`
 */
function x509SetExternalSigner(signer) {
  log.debug("Entering x509SetExternalSigner().");
  x509.setExternalSigner(signer);
  log.debug("Leaving x509SetExternalSigner().");
}

// ===========================================================================
// key_material.js: key generation, key algorithms, PEM and JWK forms.
// ===========================================================================

// HOT PATH: a key algorithm is looked up per row of every console list and
// per candidate in a filter over every algorithm, so no Entering/Leaving pair.
/**
 * `key_material.js`'s `keyAlg()`: a key algorithm's description.
 *
 * @param id - the id (`rsa-2048`, `ec-p256`, `ml-dsa-65`, ...)
 * @returns the description, or undefined
 */
function keyMaterialKeyAlg(id) {
  return keyMaterial.keyAlg(id);
}

/**
 * `key_material.js`'s `keyAlgIds()`: every key algorithm's id.
 *
 * @returns the ids, in the engine's order
 */
function keyMaterialKeyAlgIds() {
  log.debug("Entering keyMaterialKeyAlgIds().");
  const out = keyMaterial.keyAlgIds();
  log.debug("Leaving keyMaterialKeyAlgIds().");
  return out;
}

/**
 * `key_material.js`'s `generateKeyPair()`: a key pair of an algorithm.
 *
 * @param spec - the algorithm's id, or the engine's specification
 * @returns the engine's promise of `{ privatePem, publicPem, ... }`
 */
function keyMaterialGenerateKeyPair(spec) {
  log.debug("Entering keyMaterialGenerateKeyPair().");
  const out = keyMaterial.generateKeyPair(spec);
  log.debug("Leaving keyMaterialGenerateKeyPair().");
  return out;
}

/**
 * `key_material.js`'s `pubToJwk()`: a public key's JWK.
 *
 * @param pem - the public key
 * @param desc - its description
 * @param jwtAlg - the JWK's `alg`, where there is one
 * @param use - the JWK's `use`, where there is one
 * @returns the engine's promise of the JWK
 */
function keyMaterialPubToJwk(pem, desc, jwtAlg, use) {
  log.debug("Entering keyMaterialPubToJwk().");
  const out = keyMaterial.pubToJwk(pem, desc, jwtAlg, use);
  log.debug("Leaving keyMaterialPubToJwk().");
  return out;
}

/**
 * `key_material.js`'s `keysToJwk()`: a key pair's JWKs.
 *
 * @param privPem - the private key
 * @param pubPem - the public key
 * @param desc - their description
 * @param jwtAlg - the JWKs' `alg`, where there is one
 * @param use - the JWKs' `use`, where there is one
 * @returns the engine's promise of the JWKs
 */
function keyMaterialKeysToJwk(privPem, pubPem, desc, jwtAlg, use) {
  log.debug("Entering keyMaterialKeysToJwk().");
  const out = keyMaterial.keysToJwk(privPem, pubPem, desc, jwtAlg, use);
  log.debug("Leaving keyMaterialKeysToJwk().");
  return out;
}

/**
 * `key_material.js`'s `describePublicPem()`: what a public key is.
 *
 * @param pubPem - the key
 * @returns the engine's promise of the description
 */
function keyMaterialDescribePublicPem(pubPem) {
  log.debug("Entering keyMaterialDescribePublicPem().");
  const out = keyMaterial.describePublicPem(pubPem);
  log.debug("Leaving keyMaterialDescribePublicPem().");
  return out;
}

/**
 * `key_material.js`'s `keystoreFormats()`: the keystore formats it writes.
 *
 * @returns the format ids
 */
function keyMaterialKeystoreFormats() {
  log.debug("Entering keyMaterialKeystoreFormats().");
  const out = keyMaterial.keystoreFormats();
  log.debug("Leaving keyMaterialKeystoreFormats().");
  return out;
}

/**
 * `key_material.js`'s `exportKeyPair()`: a key pair written in a keystore
 * format (PKCS#12, JKS, PKCS#8, ...).
 *
 * @param options - the engine's export options
 * @returns the engine's promise of the written keystore
 */
function keyMaterialExportKeyPair(options) {
  log.debug("Entering keyMaterialExportKeyPair().");
  const out = keyMaterial.exportKeyPair(options);
  log.debug("Leaving keyMaterialExportKeyPair().");
  return out;
}

/**
 * `key_material.js`'s `asPublicPem()`: a public key given in any form the
 * engine reads, as a PEM.
 *
 * @param text - the key
 * @param desc - its description
 * @returns the engine's promise of the PEM
 */
function keyMaterialAsPublicPem(text, desc) {
  log.debug("Entering keyMaterialAsPublicPem().");
  const out = keyMaterial.asPublicPem(text, desc);
  log.debug("Leaving keyMaterialAsPublicPem().");
  return out;
}

/**
 * `key_material.js`'s `asPrivatePem()`: a private key given in any form the
 * engine reads, as a PEM.
 *
 * @param text - the key
 * @param desc - its description
 * @returns the engine's promise of the PEM
 */
function keyMaterialAsPrivatePem(text, desc) {
  log.debug("Entering keyMaterialAsPrivatePem().");
  const out = keyMaterial.asPrivatePem(text, desc);
  log.debug("Leaving keyMaterialAsPrivatePem().");
  return out;
}

// ===========================================================================
// pqc_x509.js and pqc.js: the post-quantum and composite keys' encodings.
// ===========================================================================

/**
 * `pqc_x509.js`'s `decodeSpki()`: a post-quantum or composite
 * SubjectPublicKeyInfo read into its algorithm and key.
 *
 * @param der - the DER
 * @returns `{ alg, pub, ... }`
 */
function pqcX509DecodeSpki(der) {
  log.debug("Entering pqcX509DecodeSpki().");
  const out = pqcX509.decodeSpki(der);
  log.debug("Leaving pqcX509DecodeSpki().");
  return out;
}

/**
 * `pqc_x509.js`'s `decodePkcs8()`: a post-quantum or composite private key
 * read into its algorithm and key.
 *
 * @param der - the PKCS#8 DER
 * @returns `{ alg, priv, ... }`
 */
function pqcX509DecodePkcs8(der) {
  log.debug("Entering pqcX509DecodePkcs8().");
  const out = pqcX509.decodePkcs8(der);
  log.debug("Leaving pqcX509DecodePkcs8().");
  return out;
}

/**
 * `pqc_x509.js`'s `publicPem()`: a post-quantum or composite public key as
 * a `PUBLIC KEY` PEM.
 *
 * @param algId - the algorithm
 * @param pub - the key's bytes
 * @returns the PEM
 */
function pqcX509PublicPem(algId, pub) {
  log.debug("Entering pqcX509PublicPem().");
  const out = pqcX509.publicPem(algId, pub);
  log.debug("Leaving pqcX509PublicPem().");
  return out;
}

/**
 * `pqc_x509.js`'s `privatePem()`: a post-quantum or composite private key,
 * its bytes in the form `decodePkcs8()` answers them, as a PKCS#8 `PRIVATE
 * KEY` PEM (#2687: an mdoc issuing authority's ML-DSA key, kept as raw
 * bytes on its key-set row, signs a later document signer's certificate).
 *
 * @param algId - the algorithm
 * @param priv - the private key's bytes
 * @returns the PEM
 */
function pqcX509PrivatePem(algId, priv) {
  log.debug("Entering pqcX509PrivatePem().");
  const out = pqcX509.privatePem(algId, priv);
  log.debug("Leaving pqcX509PrivatePem().");
  return out;
}

/**
 * `pqc_x509.js`'s `publicFromPrivate()`: the public half of a post-quantum
 * or composite private key.
 *
 * @param algId - the algorithm
 * @param priv - the private key's bytes
 * @returns the public key's bytes
 */
function pqcX509PublicFromPrivate(algId, priv) {
  log.debug("Entering pqcX509PublicFromPrivate().");
  const out = pqcX509.publicFromPrivate(algId, priv);
  log.debug("Leaving pqcX509PublicFromPrivate().");
  return out;
}

// HOT PATH: a name lookup, per key read.
/**
 * `pqc_x509.js`'s `alg()`: a post-quantum or composite algorithm's entry.
 *
 * @param id - the algorithm
 * @returns the entry, or undefined
 */
function pqcX509Alg(id) {
  return pqcX509.alg(id);
}

// HOT PATH: a name lookup, per key read.
/**
 * `pqc.js`'s `signatureAlg()`: a post-quantum signature algorithm's entry.
 *
 * @param name - the algorithm
 * @returns the entry, or undefined
 */
function pqcSignatureAlg(name) {
  return pqc.signatureAlg(name);
}

/**
 * `pqc.js`'s `akpPublicJwk()`: a post-quantum public key as an AKP JWK.
 *
 * @param algName - the algorithm
 * @param pub - the key's bytes
 * @param extra - members to add
 * @returns the JWK
 */
function pqcAkpPublicJwk(algName, pub, extra) {
  log.debug("Entering pqcAkpPublicJwk().");
  const out = pqc.akpPublicJwk(algName, pub, extra);
  log.debug("Leaving pqcAkpPublicJwk().");
  return out;
}

// ===========================================================================
// RULE 4: THE METHODS OF A CRYPTOGRAPHIC OBJECT.
//
// The object is the caller's — a KeyObject `crypto.js` handed out, an
// X509Certificate from `parseCertificate()`, a pkijs structure a module
// built — and the method is called on it here, with what the call site
// passed. `X509Certificate.verify(publicKey)` is `crypto.js`'s
// `certificateSignedWith()`, which was there first.
// ===========================================================================

/**
 * A key's SubjectPublicKeyInfo as PEM: `key.export({ type: 'spki',
 * format: 'pem' })`.
 *
 * @param key - a public KeyObject (or a private one, whose public half)
 * @returns the PEM, as node writes it
 */
function exportSpkiPem(key) {
  log.debug("Entering exportSpkiPem().");
  const out = key.export({ type: 'spki', format: 'pem' });
  log.debug("Leaving exportSpkiPem().");
  return out;
}

/**
 * A key's SubjectPublicKeyInfo as DER: `key.export({ type: 'spki',
 * format: 'der' })`.
 *
 * @param key - a public KeyObject (or a private one, whose public half)
 * @returns the DER, as node writes it
 */
function exportSpkiDer(key) {
  log.debug("Entering exportSpkiDer().");
  const out = key.export({ type: 'spki', format: 'der' });
  log.debug("Leaving exportSpkiDer().");
  return out;
}

/**
 * A key as a JWK: `key.export({ format: 'jwk' })`. A private key's JWK
 * carries its private members, as node writes it.
 *
 * @param key - a KeyObject
 * @returns the JWK
 */
function exportJwk(key) {
  log.debug("Entering exportJwk().");
  const out = key.export({ format: 'jwk' });
  log.debug("Leaving exportJwk().");
  return out;
}

/**
 * A private key as PKCS#8 PEM: `key.export({ type: 'pkcs8',
 * format: 'pem' })`.
 *
 * @param key - a private KeyObject
 * @returns the PEM, as node writes it
 */
function exportPkcs8Pem(key) {
  log.debug("Entering exportPkcs8Pem().");
  const out = key.export({ type: 'pkcs8', format: 'pem' });
  log.debug("Leaving exportPkcs8Pem().");
  return out;
}

/**
 * A key as PEM of a type the caller names: `key.export({ type: type,
 * format: 'pem' })`, for `keystore.js`, which writes a held key back in
 * the type it was read in.
 *
 * @param key - a KeyObject
 * @param type - `spki`, `pkcs8`, `pkcs1` or `sec1`, as node takes them
 * @returns the PEM, as node writes it
 */
function exportPem(key, type) {
  log.debug("Entering exportPem(). " + type);
  const out = key.export({ type: type, format: 'pem' });
  log.debug("Leaving exportPem().");
  return out;
}

/**
 * A secret key's bytes: `key.export()`.
 *
 * @param key - a secret KeyObject
 * @returns the bytes
 */
function exportSecretKey(key) {
  log.debug("Entering exportSecretKey().");
  const out = key.export();
  log.debug("Leaving exportSecretKey().");
  return out;
}

/**
 * Whether a certificate's public key is the public half of a private key:
 * `cert.checkPrivateKey(key)`, OpenSSL's `X509_check_private_key()`.
 *
 * @param cert - an X509Certificate
 * @param key - a private KeyObject
 * @returns true when they are a pair
 */
function certificateHoldsPrivateKey(cert, key) {
  log.debug("Entering certificateHoldsPrivateKey().");
  const out = cert.checkPrivateKey(key);
  log.debug("Leaving certificateHoldsPrivateKey(). " + out);
  return out;
}

/**
 * Signs a pkijs CertificateRevocationList through pkijs's Web Crypto
 * engine: `crl.sign(key, hashName)`.
 *
 * @param crl - the pkijs CertificateRevocationList, its TBS fields set
 * @param key - the Web Crypto private key
 * @param hashName - `SHA-256`, `SHA-384`, ...; undefined for none
 * @returns pkijs's promise
 */
function pkijsSignCrl(crl, key, hashName) {
  log.debug("Entering pkijsSignCrl().");
  const out = crl.sign(key, hashName);
  log.debug("Leaving pkijsSignCrl().");
  return out;
}

/**
 * Signs a pkijs BasicOCSPResponse through pkijs's Web Crypto engine:
 * `basic.sign(key, hashName)`.
 *
 * @param basic - the pkijs BasicOCSPResponse, its ResponseData set
 * @param key - the Web Crypto private key
 * @param hashName - `SHA-256`, `SHA-384`, ...; undefined for none
 * @returns pkijs's promise
 */
function pkijsSignOcspResponse(basic, key, hashName) {
  log.debug("Entering pkijsSignOcspResponse().");
  const out = basic.sign(key, hashName);
  log.debug("Leaving pkijsSignOcspResponse().");
  return out;
}

/**
 * Verifies a pkijs CertificateRevocationList under its issuer's
 * certificate: `crl.verify({ issuerCertificate: issuer })`.
 *
 * @param crl - the pkijs CertificateRevocationList
 * @param issuer - the issuer, a pkijs Certificate
 * @returns pkijs's promise of the answer
 */
function pkijsVerifyCrl(crl, issuer) {
  log.debug("Entering pkijsVerifyCrl().");
  const out = crl.verify({ issuerCertificate: issuer });
  log.debug("Leaving pkijsVerifyCrl().");
  return out;
}

/**
 * Verifies a pkijs CertificationRequest's self-signature (its proof of
 * possession): `csr.verify()`.
 *
 * @param csr - the pkijs CertificationRequest
 * @returns pkijs's promise of the answer
 */
function pkijsVerifyCertificationRequest(csr) {
  log.debug("Entering pkijsVerifyCertificationRequest().");
  const out = csr.verify();
  log.debug("Leaving pkijsVerifyCertificationRequest().");
  return out;
}

module.exports = {
  // x509.js's tables, as the engine holds them (the same objects).
  X509_SIG_ALGS: x509.SIG_ALGS,
  X509_DN_ATTRS: x509.DN_ATTRS,
  X509_EXT_OIDS: x509.EXT_OIDS,
  X509_KEY_USAGE_BITS: x509.KEY_USAGE_BITS,
  X509_EKU_OIDS: x509.EKU_OIDS,
  X509_AIA_METHODS: x509.AIA_METHODS,
  X509_NS_CERT_TYPE_BITS: x509.NS_CERT_TYPE_BITS,
  X509_DEFAULT_DN: x509.DEFAULT_DN,
  x509SigAlg: x509SigAlg,
  x509SignatureAlgorithmsFor: x509SignatureAlgorithmsFor,
  x509DefaultSignatureAlgorithm: x509DefaultSignatureAlgorithm,
  x509SigAlgForOid: x509SigAlgForOid,
  x509Profile: x509Profile,
  x509ProfileIds: x509ProfileIds,
  x509DefaultExtensions: x509DefaultExtensions,
  x509DefaultSubjectCN: x509DefaultSubjectCN,
  x509IsDefaultSubjectCN: x509IsDefaultSubjectCN,
  x509DefaultSubjectAltName: x509DefaultSubjectAltName,
  x509IsDefaultSubjectAltName: x509IsDefaultSubjectAltName,
  x509RandomSerialHex: x509RandomSerialHex,
  x509IssueCertificate: x509IssueCertificate,
  x509CertificationRequest: x509CertificationRequest,
  x509DescribeCertificate: x509DescribeCertificate,
  x509KeyUsagePermits: x509KeyUsagePermits,
  x509VerifyChain: x509VerifyChain,
  x509VerifySignature: x509VerifySignature,
  x509VerifyBytes: x509VerifyBytes,
  x509SignBytes: x509SignBytes,
  x509HeldAlgorithmIdentifier: x509HeldAlgorithmIdentifier,
  x509HeldExternally: x509HeldExternally,
  x509SetExternalSigner: x509SetExternalSigner,
  // key_material.js's.
  KEY_MATERIAL_KEY_ALGS: keyMaterial.KEY_ALGS,
  keyMaterialKeyAlg: keyMaterialKeyAlg,
  keyMaterialKeyAlgIds: keyMaterialKeyAlgIds,
  keyMaterialGenerateKeyPair: keyMaterialGenerateKeyPair,
  keyMaterialPubToJwk: keyMaterialPubToJwk,
  keyMaterialKeysToJwk: keyMaterialKeysToJwk,
  keyMaterialDescribePublicPem: keyMaterialDescribePublicPem,
  keyMaterialKeystoreFormats: keyMaterialKeystoreFormats,
  keyMaterialExportKeyPair: keyMaterialExportKeyPair,
  keyMaterialAsPublicPem: keyMaterialAsPublicPem,
  keyMaterialAsPrivatePem: keyMaterialAsPrivatePem,
  // pqc_x509.js's and pqc.js's.
  PQC_X509_COMPOSITE_ALGS: pqcX509.COMPOSITE_ALGS,
  PQC_SIGNATURE_ALGS: pqc.SIGNATURE_ALGS,
  pqcX509DecodeSpki: pqcX509DecodeSpki,
  pqcX509DecodePkcs8: pqcX509DecodePkcs8,
  pqcX509PublicPem: pqcX509PublicPem,
  pqcX509PrivatePem: pqcX509PrivatePem,
  pqcX509PublicFromPrivate: pqcX509PublicFromPrivate,
  pqcX509Alg: pqcX509Alg,
  pqcSignatureAlg: pqcSignatureAlg,
  pqcAkpPublicJwk: pqcAkpPublicJwk,
  // Rule 4: the methods of a cryptographic object.
  exportSpkiPem: exportSpkiPem,
  exportSpkiDer: exportSpkiDer,
  exportJwk: exportJwk,
  exportPkcs8Pem: exportPkcs8Pem,
  exportPem: exportPem,
  exportSecretKey: exportSecretKey,
  certificateHoldsPrivateKey: certificateHoldsPrivateKey,
  pkijsSignCrl: pkijsSignCrl,
  pkijsSignOcspResponse: pkijsSignOcspResponse,
  pkijsVerifyCrl: pkijsVerifyCrl,
  pkijsVerifyCertificationRequest: pkijsVerifyCertificationRequest
};
