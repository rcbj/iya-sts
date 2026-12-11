// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: crypto_inventory.js
//
// ===========================================================================
// THE CRYPTOGRAPHIC INVENTORY: EVERY INSTANCE OF CRYPTOGRAPHY IN THE SERVICE,
// AND WHAT EACH ONE IS FOR (ASVS 5.0.0 11.1.3, 2026-11-30).
//
// `algorithm_registry.js` beside this file names every signature algorithm
// once, with the surfaces that sign and accept it. This file is the other
// half the requirement asks for: WHERE cryptography is performed. It is a
// table and nothing else; it computes nothing, and nothing in the service
// requires it.
//
// `tests/crypto_algorithm_inventory.js` holds it to what
// `tests/tools/crypto_discovery.js` FINDS by parsing every service source
// file, in both directions: a call, an engine require or a library the walk
// finds and this file does not list fails, and so does a row here the walk
// no longer finds. A count is part of a row, so a second `createHash()` in a
// function already listed fails too. That is the point: a new instance of
// cryptography is not finished until somebody has said here what it is for.
//
// THE FIVE TABLES:
//
//   ENTRIES      — one row per PURPOSE: the algorithm family, the algorithms
//                  the service uses for it, and what it is for. Every other
//                  table points at one of these.
//   SITES        — every function that calls one of node's crypto APIs (or
//                  Web Crypto's, or one of the hand-written primitives in
//                  `kerberos/krb5_primitives.js`), keyed `file#function`,
//                  with its entry and the number of calls of each API.
//                  Top-level code is named for the constant it computes, or
//                  `<module>`.
//   ENGINE_USES  — every require of one of this repository's crypto engines
//                  (`common/crypto_impl/*`, `common/pq_native.js`,
//                  `common/pq_jose.js`, `kerberos/krb5_crypto.js`) from a
//                  file outside the engine layer, with what it is used for.
//   LIBRARIES    — every package a service file requires or loads by name,
//                  node's built-ins included. `kind` says what it does with
//                  cryptography: `algorithm` (computes it itself), `tls`
//                  (opens TLS sessions through node's `tls` with options
//                  this service hands it), `remote` (asks a key service to
//                  perform it), `hsm` (a PKCS#11 token performs it),
//                  `node-crypto` (node's own module: its calls are SITES) or
//                  `none`. A crypto kind lists every file that names it.
//   OUTSIDE      — every file outside `common/crypto.js` and
//                  `common/crypto_impl/` that has a site, an engine require
//                  or a library of kind `algorithm`, `remote` or `hsm`, with
//                  where it stands against rcbj's rule that cryptography is
//                  `common/crypto.js`'s (#453): `engine` (the engine layer
//                  `tests/crypto_centralised.js` already exempts),
//                  `pki-layer` (the PKI's own modules, which that test lets
//                  call the X.509 engine), `standalone` (a process of its
//                  own, outside the service's module graph), `browser` (runs
//                  in the browser), `tables` (reads an engine's names and
//                  tables and performs nothing) or `outside` (performs
//                  cryptography outside the module, and is recorded rather
//                  than moved).
//
// WHAT "EVERY" MEANS HERE: every call the walk can see, which is a call of
// an API — node's crypto, Web Crypto, an engine, a library, or one of the
// hand-written primitives the walk is told about (`HAND_WRITTEN` in
// `tests/tools/crypto_discovery.js`: today `kerberos/krb5_primitives.js`'s
// MD4, MD5, HMAC-MD5 and RC4, which etype 23 needs and no runtime here
// offers). An algorithm written out by hand anywhere else would not be
// found, because a parse finds calls and cannot recognise an algorithm from
// its arithmetic; and the aliases the walk cannot resolve are listed in its
// header ("WHAT IT CANNOT SEE"). `IN_JAVASCRIPT` below lists what is
// computed in JavaScript rather than by OpenSSL, those primitives included.
//
// `node common/crypto_impl/crypto_inventory.js --docs` writes the reading
// form into `docs/v1.2.0/crypto-inventory.md`, between its two markers; the
// test fails when the page differs from what this file would write.
// ===========================================================================

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'crypto_inventory',
  level: process.env.LOG_LEVEL || 'info' });

const ENTRIES = {
  'xml-signature': {
    family: 'signature, digest',
    algorithms: ['RSA PKCS#1 v1.5', 'RSASSA-PSS', 'ECDSA', 'Ed25519',
                 'Ed448', 'DSA (verify)', 'ML-DSA', 'SLH-DSA',
                 'HMAC (Kerberos token key)', 'SHA-1 (by setting)',
                 'SHA-224', 'SHA-256', 'SHA-384', 'SHA-512', 'SHA-3'],
    purpose: 'XML Signature: SAML 2.0 and 1.1 assertions, requests and ' +
      'metadata, the HTTP-Redirect binding, WS-Security, WS-Trust and ' +
      'WS-Federation'
  },
  'xml-encryption': {
    family: 'encryption, key transport, key agreement',
    algorithms: ['AES-128/192/256-GCM', 'AES-128/192/256-CBC', 'RSA-OAEP',
                 'RSA-OAEP-MGF1P', 'RSA PKCS#1 v1.5 (development only)',
                 'ECDH-ES (P-256/384/521)', 'ConcatKDF', 'AES key wrap',
                 'ML-KEM-512/768/1024 (#2601)', 'HKDF'],
    purpose: 'XML Encryption 1.1: encrypted SAML assertions, NameIDs and ' +
      'logout messages, a partner\'s encrypted assertion'
  },
  'jose-signature': {
    family: 'signature, MAC, digest',
    algorithms: ['RS256/384/512', 'PS256/384/512', 'ES256/384/512',
                 'ES256K', 'EdDSA', 'HS256/384/512', 'ML-DSA',
                 'SHA-256/384/512 (at_hash, c_hash, JWK thumbprint)'],
    purpose: 'JWS: ID Tokens, access tokens, logout and security event ' +
      'tokens, request objects, client assertions, DPoP proofs, wallet ' +
      'and federation statements'
  },
  'jose-encryption': {
    family: 'encryption, key transport, key agreement',
    algorithms: ['RSA-OAEP', 'RSA-OAEP-256', 'ECDH-ES (+A128/192/256KW)',
                 'A128/192/256KW', 'A128/192/256GCMKW', 'PBES2-HS*',
                 'A128/192/256CBC-HS256/384/512', 'A128/192/256GCM'],
    purpose: 'JWE: encrypted ID Tokens, UserInfo, JARM, introspection, ' +
      'logout tokens, request objects and refresh tokens'
  },
  'jose-kem': {
    family: 'key encapsulation, key derivation',
    algorithms: ['ML-KEM-512/768/1024', 'HPKE (DHKEM P-256/384/521, ' +
                 'X25519, X448)', 'X-Wing and the hybrid KEMs',
                 'HKDF', 'SHAKE128/256', 'SHA3-256', 'KMAC256',
                 'AES-GCM', 'ChaCha20-Poly1305'],
    purpose: 'Post-quantum and HPKE key establishment for JWE ' +
      '(draft-ietf-jose-pqc-kem-05, draft-ietf-jose-hpke-encrypt-22)'
  },
  'post-quantum-primitives': {
    family: 'signature, key encapsulation, key generation',
    algorithms: ['ML-DSA-44/65/87', 'SLH-DSA (SHA2, SHAKE)',
                 'composite ML-DSA', 'ML-KEM-512/768/1024',
                 'X-Wing (X25519, SHA3-256 combiner)', 'Ed25519',
                 'ECDSA P-256/384', 'RSA (composite halves)'],
    purpose: 'FIPS 203, 204 and 205 on OpenSSL, and the post-quantum and ' +
      'composite JOSE constructions built on them'
  },
  certificates: {
    family: 'signature, key generation, digest',
    algorithms: ['RSA', 'ECDSA P-256/384/521', 'Ed25519', 'Ed448',
                 'ML-DSA', 'SLH-DSA', 'composite ML-DSA',
                 'SHA-1 (thumbprints, key identifiers)', 'SHA-256'],
    purpose: 'The certificate authority: key pairs, certificates, CRLs ' +
      'and OCSP signed and verified, serials drawn, thumbprints and SPKI ' +
      'pins computed, certificates parsed'
  },
  'digests-and-keyed-identifiers': {
    family: 'digest, MAC, key derivation',
    algorithms: ['SHA-1 (closed list of purposes)', 'SHA-256', 'SHA-512',
                 'HMAC-SHA-256', 'HKDF'],
    purpose: 'Identifiers and indexes: fingerprints, keyed digests of ' +
      'handles and names, a credential several processes derive alike, ' +
      'OpenID Connect session state, the GNAP macaroon HMAC chain'
  },
  'password-hashing': {
    family: 'password hashing, digest',
    algorithms: ['scrypt', 'argon2id', 'SHA-1 (HIBP k-anonymity prefix)',
                 'MD5, SHA-256, SHA-512-256 (RFC 7616 HTTP Digest)'],
    purpose: 'People\'s passwords, client secrets, recovery codes, app ' +
      'passwords and tokens stored hashed; the breached-password check; ' +
      'HTTP Digest for SCIM'
  },
  'data-encryption': {
    family: 'encryption, key wrap, key derivation',
    algorithms: ['AES-256-GCM', 'AES-SIV (AES-CMAC, AES-CTR)', 'HKDF',
                 'HMAC-SHA-256', 'SHA-256 (a sealed value\'s binding)'],
    purpose: 'Encryption at rest: data keys wrapped by the key-encryption ' +
      'key, sealed values (bound to their record), deterministic ' +
      'encryption for indexes'
  },
  'constant-time-comparison': {
    family: 'comparison',
    algorithms: ['HMAC-SHA-256 under a per-process random key',
                 'constant-time equality'],
    purpose: 'Comparing secrets without a timing difference'
  },
  'one-time-passwords': {
    family: 'MAC, encryption, key derivation',
    algorithms: ['HMAC-SHA-1/256/512 (HOTP, TOTP)', 'AES-128 (YubiKey OTP)',
                 'HMAC-SHA-1 (YubiKey validation)', 'PSKC: AES-CBC, ' +
                 'HMAC, PBKDF2'],
    purpose: 'One-time password tokens, YubiKey OTP and vendors\' PSKC ' +
      'seed files'
  },
  'raw-signatures-and-tpm': {
    family: 'signature, key agreement, key derivation, encryption',
    algorithms: ['RSA PKCS#1 v1.5 and PSS', 'ECDSA', 'Ed25519', 'ML-DSA',
                 'SLH-DSA', 'TPM 2.0 KDFa (HMAC)', 'RSA-OAEP', 'AES-CFB',
                 'ECDH'],
    purpose: 'SPIFFE node attestation: x509pop, sshpop, TPM DevID and ' +
      'MakeCredential, signatures over raw bytes'
  },
  'cose-and-webauthn': {
    family: 'signature, digest',
    // What `algorithm_registry.js`'s coseTable() names, which is what
    // `crypto.js`'s verifyCoseSignature() accepts for WebAuthn; mdoc and
    // status lists each accept a subset of it (coseIds()).
    algorithms: ['ES256/384/512', 'ESP256/384/512', 'ES256K',
                 'EdDSA', 'Ed25519', 'Ed448', 'RS256/384/512',
                 'PS256/384/512', 'ML-DSA-44/65/87',
                 'RS1 (development only, with webauthn.insecureAlgorithms ' +
                 'on)', 'SHA-256/384/512'],
    purpose: 'WebAuthn assertions and attestations, COSE signatures for ' +
      'status lists and mdoc'
  },
  kerberos: {
    family: 'encryption, checksum, key derivation, key agreement, signature',
    algorithms: ['aes128/256-cts-hmac-sha1-96',
                 'aes128-cts-hmac-sha256-128', 'aes256-cts-hmac-sha384-192',
                 'rc4-hmac (development only: in the default list there, ' +
                 'removed in product)',
                 'HMAC-MD5 (S4U2Self\'s PA-FOR-USER checksum; in product ' +
                 'only with crypto.allowLegacyHashes on)',
                 'PBKDF2', 'HMAC', 'KRB-FX-CF2',
                 'PKINIT: CMS signatures, Diffie-Hellman, ECDH, ML-DSA'],
    purpose: 'The KDC, the acceptor, FAST and PKINIT (RFC 3961, 3962, 8009, ' +
      '4556, 6113)'
  },
  dkim: {
    family: 'signature, digest',
    algorithms: ['rsa-sha256', 'ed25519-sha256'],
    purpose: 'DKIM signatures on the mail this service sends'
  },
  'random-values': {
    family: 'random number generation',
    algorithms: ['OpenSSL DRBG (node)', 'Web Crypto getRandomValues'],
    purpose: 'Every random value: identifiers, nonces, tokens, keys, IVs'
  },
  'http-message-signatures': {
    family: 'signature, MAC, digest',
    algorithms: ['every JWS algorithm (RFC 9421 section 3.3.7)',
                 'HMAC-SHA-256/384/512', 'SHA-256/512 (Content-Digest)'],
    purpose: 'RFC 9421 HTTP Message Signatures and RFC 9530 Content-Digest ' +
      '(GNAP, FAPI 2.0)'
  },
  'keys-by-name': {
    family: 'key import, key generation, signature',
    algorithms: ['RSA', 'ECDSA', 'Ed25519', 'Ed448', 'X25519'],
    purpose: 'Keys imported, generated and used by name for the rest of ' +
      'the service (crypto.js section 17)'
  },
  'token-formats': {
    family: 'signature, MAC',
    algorithms: ['Ed25519 (zcap: eddsa-jcs-2022, the default, and ' +
                 'Ed25519Signature2020; Biscuit)',
                 'ML-DSA-44 (zcap: mldsa44-jcs-2024)',
                 'SLH-DSA-SHA2-128s (zcap: slhdsa128-jcs-2024)',
                 'ECDSA P-256 (Biscuit)',
                 'HMAC-SHA-256 (macaroon, on node\'s OpenSSL through ' +
                 'crypto.js hmac(); no third-party caveats)'],
    purpose: 'GNAP access token formats: macaroons, zcaps and Biscuits. ' +
      'A zcap is a capability delegation only; the holder is bound by ' +
      'GNAP\'s own key proof, never a ZCAP invocation. Its JCS suites are ' +
      'signed and verified by oid4vc/vc_data_integrity.ts through ' +
      'crypto.js. ' +
      'The Biscuit format is this service\'s own engine in C ' +
      '(common/crypto_impl/biscuit/, #2413), whose Ed25519 and P-256 ' +
      'signatures are OpenSSL\'s EVP calls on node\'s own libcrypto'
  },
  'data-integrity': {
    family: 'signature, digest, canonicalization',
    algorithms: ['BBS (BLS12-381)', 'Ed25519', 'ECDSA P-256/384',
                 'ML-DSA-44', 'SHA-256 (RDFC-1.0 blank-node hashing)'],
    purpose: 'W3C Data Integrity proofs on verifiable credentials and ' +
      'presentations'
  },
  cms: {
    family: 'encryption, key transport, key agreement, KEM, signature',
    algorithms: ['AES-CBC', 'AES-GCM', 'RSA PKCS#1 v1.5 and OAEP', 'ECDH',
                 'ML-KEM (S/MIME)', 'HKDF', 'SHA-256'],
    purpose: 'CMS: SCEP messages, S/MIME envelopes, an ML-KEM certificate ' +
      'holder\'s proof of possession'
  },
  openpgp: {
    family: 'signature, encryption, key encapsulation, digest',
    algorithms: ['Ed25519', 'Ed448', 'X25519', 'X448', 'RSA',
                 'ML-KEM + X25519', 'ML-KEM + X448', 'ML-DSA + Ed25519',
                 'ML-DSA + Ed448', 'AES-128/192/256-OCB', 'AES-GCM',
                 'AES-EAX', 'AES-CFB (SEIPD v1)', 'AES key wrap', 'HKDF',
                 'SHA-1 (WKD, SEIPD v1 MDC)', 'SHA-256', 'SHA-512',
                 'SHA3-256'],
    purpose: 'A person\'s OpenPGP keys, encrypted mail and the Web Key ' +
      'Directory'
  },
  pkcs11: {
    family: 'signature, key generation, encryption',
    algorithms: ['as the token offers: RSA, ECDSA, ML-DSA, AES key wrap'],
    purpose: 'Keys held in a hardware security module through PKCS#11'
  },
  'remote-key-services': {
    family: 'key wrap',
    algorithms: ['as the service offers: AES-256-GCM, RSA-OAEP'],
    purpose: 'The key-encryption key held by AWS KMS, Google Cloud KMS, ' +
      'Azure Key Vault or a Vault/OpenBao transit engine'
  },
  'certificate-messages': {
    family: 'signature, digest (parsing and verification)',
    algorithms: ['as the message names: RSA, ECDSA, Ed25519, SHA-2'],
    purpose: 'CMS, OCSP, CRL, PKCS#10 and RFC 3161 time-stamp messages ' +
      'parsed and verified through pkijs'
  },
  tls: {
    family: 'transport security',
    algorithms: ['TLS 1.2 and 1.3 (OpenSSL)', 'X25519MLKEM768 and the ' +
                 'groups `tls.groups` names'],
    purpose: 'Every listener and every outbound connection'
  },
  'browser-sign-in': {
    family: 'digest, signature, random',
    algorithms: ['SHA-256 (PKCE S256)', 'ES256 (DPoP)',
                 'RS/PS/ES JWS verification (JARM)', 'getRandomValues'],
    purpose: 'The console\'s and the portal\'s sign-in, in the browser ' +
      '(common/web_spa_client.ts)'
  },
  'spiffe-workload-agent': {
    family: 'signature, key generation',
    algorithms: ['ECDSA P-256', 'RS256/PS256/ES256/384 (JWT-SVID)'],
    purpose: 'The Workload API sidecar: its certificate request key and ' +
      'the JWT-SVIDs it verifies'
  },
  'standalone-tools': {
    family: 'digest, random, certificate parsing',
    algorithms: ['SHA-256', 'random bytes', 'X.509 parsing'],
    purpose: 'Processes of their own: the container healthcheck, the ' +
      'secret store\'s seal and certificate, operator and load tools, the ' +
      'XACML conformance manifest'
  }
};

// Every function that calls one of node's crypto APIs or Web Crypto's, or
// a hand-written primitive (`krb5_primitives.<function>`):
// 'file#function': [entry, { api: calls }].
const SITES = {
  'common/crypto.js#<module>': ['http-message-signatures', { createHash: 1 }],
  'common/crypto.js#aesBlock': ['data-encryption', { createCipheriv: 1 }],
  'common/crypto.js#aesBlocks': ['kerberos', { createCipheriv: 1 }],
  'common/crypto.js#aesCmac': ['data-encryption', { createCipheriv: 1 }],
  'common/crypto.js#aesKeyUnwrap': ['jose-encryption', { createDecipheriv: 1 }],
  'common/crypto.js#aesKeyWrap': ['jose-encryption', { createCipheriv: 1 }],
  'common/crypto.js#agreedKey': ['xml-encryption', { createPublicKey: 1 }],
  'common/crypto.js#argon2DeriveAsync': ['password-hashing', { argon2: 1 }],
  'common/crypto.js#argon2DeriveSync': ['password-hashing', { argon2Sync: 1 }],
  // The digest a sealed value bound to its record carries (2026-12-02).
  'common/crypto.js#bindingDigest': ['data-encryption', { createHash: 1 }],
  'common/crypto.js#cbcHmacTag': ['jose-encryption', { createHmac: 1 }],
  'common/crypto.js#certificateIdentifiers':
    ['certificates', { X509Certificate: 1 }],
  'common/crypto.js#certificateSerial': ['certificates', { randomBytes: 2 }],
  'common/crypto.js#certificateSpkiThumbprint':
    ['certificates', { createHash: 1 }],
  'common/crypto.js#certificateThumbprint': ['certificates', { createHash: 3 }],
  'common/crypto.js#cmsCompositeSignedData': ['cms', { createHash: 1 }],
  'common/crypto.js#cmsCompositeVerify': ['cms', { createHash: 1 }],
  'common/crypto.js#cmsKeyTransportDecrypt': ['cms', { privateDecrypt: 2 }],
  'common/crypto.js#cmsKeyTransportEncrypt': ['cms', { publicEncrypt: 1 }],
  'common/crypto.js#compositeFingerprint': ['pkcs11', { createHash: 1 }],
  'common/crypto.js#concatKdf': ['jose-encryption', { createHash: 1 }],
  'common/crypto.js#contentDigest':
    ['http-message-signatures', { createHash: 1 }],
  'common/crypto.js#coseAlgorithmDigest':
    ['cose-and-webauthn', { createHash: 1 }],
  'common/crypto.js#create': ['xml-signature', { createHash: 1 }],
  'common/crypto.js#credentialFingerprint':
    ['digests-and-keyed-identifiers', { createHash: 1 }],
  'common/crypto.js#decoyPasswordHash':
    ['password-hashing', { randomBytes: 1 }],
  'common/crypto.js#decryptElement':
    ['xml-encryption', { decapsulate: 1 }],
  'common/crypto.js#decryptJweCompactAsync':
    ['jose-encryption', { createPublicKey: 1 }],
  'common/crypto.js#decryptWithDek':
    ['data-encryption', { createDecipheriv: 1 }],
  'common/crypto.js#decryptionKeyPairProblem':
    ['xml-encryption', { createPublicKey: 1 }],
  // ASVS 11.7.2: a data key, and the key a DEK is wrapped under, held as a
  // KeyObject from the moment it exists.
  'common/crypto.js#dekKeyObject':
    ['data-encryption', { createSecretKey: 1 }],
  'common/crypto.js#dekWrappingKey':
    ['data-encryption', { createSecretKey: 1, hkdfSync: 1 }],
  'common/crypto.js#deriveAsync': ['password-hashing', { scrypt: 1 }],
  'common/crypto.js#deriveDek':
    ['data-encryption', { createHmac: 1, hkdfSync: 2 }],
  'common/crypto.js#deriveSharedCredential':
    ['digests-and-keyed-identifiers', { createHmac: 1 }],
  'common/crypto.js#digest':
    ['digests-and-keyed-identifiers', { createHash: 1 }],
  'common/crypto.js#dkimDnsRecord':
    ['dkim', { createPrivateKey: 1, createPublicKey: 1 }],
  'common/crypto.js#dkimSign':
    ['dkim', { createHash: 2, createPrivateKey: 1, sign: 2 }],
  'common/crypto.js#dkimVerify':
    ['dkim', { createHash: 2, createPublicKey: 1, verify: 2 }],
  'common/crypto.js#draw': ['random-values', { randomBytes: 1 }],
  'common/crypto.js#ecdhSecret': ['cms', { diffieHellman: 1 }],
  'common/crypto.js#encryptElement':
    ['xml-encryption', {
      X509Certificate: 1, createCipheriv: 1, diffieHellman: 1,
      encapsulate: 1, generateKeyPairSync: 1, publicEncrypt: 2
    }],
  'common/crypto.js#encryptJweCompact': ['jose-encryption', { randomBytes: 2 }],
  'common/crypto.js#encryptJweCompactAsync':
    ['jose-encryption', { randomBytes: 1 }],
  'common/crypto.js#encryptWithDek':
    ['data-encryption', { createCipheriv: 1, randomBytes: 2 }],
  'common/crypto.js#ephemeralKeyPair':
    ['raw-signatures-and-tpm', { generateKeyPairSync: 1 }],
  'common/crypto.js#generateDek': ['data-encryption', { randomBytes: 1 }],
  'common/crypto.js#generateDekId': ['data-encryption', { randomBytes: 1 }],
  'common/crypto.js#generateJweKemKeyPair':
    ['jose-kem', { generateKeyPairSync: 2, randomBytes: 1 }],
  'common/crypto.js#generateKeyPairAsync':
    ['keys-by-name', { generateKeyPair: 1 }],
  'common/crypto.js#generateKeyPairSync':
    ['keys-by-name', { generateKeyPairSync: 1 }],
  'common/crypto.js#generatePkcs11CompositeKeyPair':
    ['pkcs11', { randomBytes: 2 }],
  'common/crypto.js#generatePkcs11CompositeKeyPairAsync':
    ['pkcs11', { randomBytes: 2 }],
  'common/crypto.js#generatePkcs11KeyPair': ['pkcs11', { randomBytes: 1 }],
  'common/crypto.js#generatePkcs11KeyPairAsync': ['pkcs11', { randomBytes: 1 }],
  'common/crypto.js#generateSigningJwkPair':
    ['jose-signature', { generateKeyPairSync: 2 }],
  'common/crypto.js#hashPassword':
    ['password-hashing', { randomBytes: 2, scryptSync: 1 }],
  'common/crypto.js#hashPasswordAsync':
    ['password-hashing', { randomBytes: 2 }],
  'common/crypto.js#hashSecret':
    ['password-hashing', { randomBytes: 1, scryptSync: 1 }],
  'common/crypto.js#hashSecretAsync': ['password-hashing', { randomBytes: 1 }],
  'common/crypto.js#hkdf': ['digests-and-keyed-identifiers', { hkdfSync: 1 }],
  'common/crypto.js#hkdfExpand': ['jose-kem', { createHmac: 1 }],
  'common/crypto.js#hkdfExtract': ['jose-kem', { createHmac: 1 }],
  'common/crypto.js#hmac': ['digests-and-keyed-identifiers', { createHmac: 1 }],
  'common/crypto.js#hmacKeyProblem': ['jose-signature', { createHash: 1 }],
  'common/crypto.js#hmacSha256':
    ['digests-and-keyed-identifiers', { createHmac: 1 }],
  'common/crypto.js#hold': ['pkcs11', { randomBytes: 1 }],
  'common/crypto.js#hotpCode': ['one-time-passwords', { createHmac: 1 }],
  'common/crypto.js#hpkeAeadOpen': ['jose-kem', { createDecipheriv: 1 }],
  'common/crypto.js#hpkeAeadSeal': ['jose-kem', { createCipheriv: 1 }],
  'common/crypto.js#hpkeGenerateKeyPair': ['jose-kem', { randomBytes: 2 }],
  'common/crypto.js#httpDigestHash': ['password-hashing', { createHash: 1 }],
  'common/crypto.js#httpsigKeyOf':
    ['http-message-signatures', { createPrivateKey: 1, createPublicKey: 1 }],
  'common/crypto.js#httpsigRawSign':
    ['http-message-signatures', { createHmac: 1, sign: 4 }],
  'common/crypto.js#httpsigRawVerify':
    ['http-message-signatures', { createHmac: 1, verify: 4 }],
  'common/crypto.js#hybridEncaps': ['jose-kem', { randomBytes: 1 }],
  'common/crypto.js#idTokenHalfHash': ['jose-signature', { createHash: 2 }],
  'common/crypto.js#importPkcs8SigningKey':
    ['jose-signature', { 'subtle.importKey': 1 }],
  'common/crypto.js#jsonwebtokenFraming':
    ['jose-signature', { generateKeyPairSync: 2 }],
  'common/crypto.js#jwkThumbprint': ['jose-signature', { createHash: 1 }],
  'common/crypto.js#jwsSignatureOver': ['jose-signature', { sign: 1 }],
  // ASVS 11.7.2: the key-encryption key held as a KeyObject.
  'common/crypto.js#kekKeyObject':
    ['data-encryption', { createSecretKey: 1 }],
  'common/crypto.js#kerberosTokenKeyIdentifier':
    ['xml-signature', { createHash: 1 }],
  'common/crypto.js#krb5Prf': ['kerberos', { createHash: 1, createHmac: 2 }],
  // ASVS 11.7.2 (#2361's follow-up): the CA keys sealed in memory between
  // uses, under a per-process key.
  'common/crypto.js#memorySealKey':
    ['data-encryption', { createSecretKey: 1, randomBytes: 1 }],
  'common/crypto.js#mlDsaAvailable':
    ['certificates', { generateKeyPairSync: 1 }],
  'common/crypto.js#mlkemJoseKdf': ['jose-kem', { createMac: 1 }],
  'common/crypto.js#montgomeryDh':
    ['jose-kem', { createPublicKey: 1, diffieHellman: 1 }],
  'common/crypto.js#montgomeryPrivate': ['jose-kem', { createPrivateKey: 1 }],
  'common/crypto.js#montgomeryPublic': ['jose-kem', { createPublicKey: 1 }],
  'common/crypto.js#mysqlNativePasswordHash':
    ['password-hashing', { createHash: 2 }],
  'common/crypto.js#nistDh': ['jose-kem', { createECDH: 1 }],
  'common/crypto.js#nistPublic': ['jose-kem', { createECDH: 1 }],
  'common/crypto.js#nodePublicKeyOf':
    ['cose-and-webauthn', { createPublicKey: 3 }],
  'common/crypto.js#openContent': ['jose-encryption', { createDecipheriv: 2 }],
  'common/crypto.js#openFromMemory':
    ['data-encryption', { createDecipheriv: 1 }],
  'common/crypto.js#openXmlContent':
    ['xml-encryption', { createDecipheriv: 2 }],
  'common/crypto.js#PROCESS_COMPARE_KEY':
    ['constant-time-comparison', { randomBytes: 1 }],
  'common/crypto.js#paddedTimingSafeEqual':
    ['constant-time-comparison', { createHmac: 2, timingSafeEqual: 1 }],
  'common/crypto.js#parseCertificate': ['certificates', { X509Certificate: 1 }],
  'common/crypto.js#pbes2Key': ['jose-encryption', { pbkdf2Sync: 1 }],
  'common/crypto.js#pbes2KeyAsync': ['jose-encryption', { pbkdf2: 1 }],
  'common/crypto.js#pkinitDhParameters': ['kerberos', { getDiffieHellman: 1 }],
  'common/crypto.js#pkinitKdf': ['kerberos', { createHash: 1 }],
  'common/crypto.js#pkinitKeyAgreement':
    ['kerberos', { createECDH: 1, getDiffieHellman: 2 }],
  'common/crypto.js#pkinitOctetString2Key': ['kerberos', { createHash: 1 }],
  'common/crypto.js#pkinitSignedData':
    ['kerberos', { createHash: 1, createPrivateKey: 1, sign: 1 }],
  'common/crypto.js#pkinitSignedDataMlDsa': ['kerberos', { createHash: 1 }],
  'common/crypto.js#pkinitVerifyMlDsaSignedData':
    ['kerberos', { createHash: 1, timingSafeEqual: 1 }],
  'common/crypto.js#pkinitVerifySignedData':
    ['kerberos', { X509Certificate: 1, createHash: 1, verify: 1 }],
  'common/crypto.js#prepareWsSecurityMessageSignature':
    ['xml-signature', { createHash: 1 }],
  'common/crypto.js#privateKeyFrom': ['keys-by-name', { createPrivateKey: 1 }],
  'common/crypto.js#privateKeyObject':
    ['xml-encryption', { createPrivateKey: 1 }],
  'common/crypto.js#pskcDecrypt':
    ['one-time-passwords', { createDecipheriv: 1 }],
  'common/crypto.js#pskcDeriveKeyAsync': ['one-time-passwords', { pbkdf2: 1 }],
  'common/crypto.js#pskcMacVerifies': ['one-time-passwords', { createHmac: 1 }],
  'common/crypto.js#pssParameters': ['xml-signature', { createHash: 1 }],
  'common/crypto.js#publicKeyFromJwk':
    ['jose-signature', { createPublicKey: 1 }],
  'common/crypto.js#publicKeyFromSpki':
    ['raw-signatures-and-tpm', { createPublicKey: 1 }],
  'common/crypto.js#publicKeyOf': ['keys-by-name', { createPublicKey: 1 }],
  'common/crypto.js#publicKeySpkiThumbprint':
    ['certificates', { createHash: 1, createPublicKey: 1 }],
  'common/crypto.js#pwnedPasswordDigest':
    ['password-hashing', { createHash: 1 }],
  'common/crypto.js#randomBytes': ['random-values', { randomBytes: 1 }],
  'common/crypto.js#randomInt': ['random-values', { randomInt: 1 }],
  'common/crypto.js#randomString': ['random-values', { randomInt: 1 }],
  'common/crypto.js#randomToken': ['random-values', { randomBytes: 1 }],
  'common/crypto.js#randomUuid': ['random-values', { randomUUID: 1 }],
  'common/crypto.js#rsaPairFromPem': ['certificates', { createPrivateKey: 1 }],
  'common/crypto.js#rsaPrivateDecrypt': ['cms', { privateDecrypt: 1 }],
  'common/crypto.js#scepContentDecrypt': ['cms', { createDecipheriv: 1 }],
  'common/crypto.js#scepContentEncrypt': ['cms', { createCipheriv: 1 }],
  'common/crypto.js#scramSha256Verifier':
    ['password-hashing', { createHash: 1, createHmac: 2, pbkdf2Sync: 1,
                           randomBytes: 1 }],
  'common/crypto.js#sealContent': ['jose-encryption', { createCipheriv: 2 }],
  // ASVS 11.7.2: the keyed-digest HMAC key a label derives, held as a
  // KeyObject.
  'common/crypto.js#sealInMemory':
    ['data-encryption', { createCipheriv: 1, randomBytes: 1 }],
  'common/crypto.js#secretKeyObject':
    ['digests-and-keyed-identifiers', { createSecretKey: 1 }],
  'common/crypto.js#selfSignedMlDsaCertificate':
    ['certificates', { X509Certificate: 1, generateKeyPairSync: 1, sign: 1 }],
  'common/crypto.js#sessionStateHash':
    ['digests-and-keyed-identifiers', { createHash: 1, randomBytes: 1 }],
  'common/crypto.js#sha1Digest':
    ['digests-and-keyed-identifiers', { createHash: 1 }],
  'common/crypto.js#sha256Digester':
    ['digests-and-keyed-identifiers', { createHash: 1 }],
  'common/crypto.js#sha256Hex':
    ['digests-and-keyed-identifiers', { createHash: 1 }],
  // The transaction registry's identifier digest (#2447): the same SHA-256
  // as sha256Hex, base64url, so no other module requires node's crypto.
  'common/crypto.js#sha256Base64Url':
    ['digests-and-keyed-identifiers', { createHash: 1 }],
  'common/crypto.js#sha256OfFile':
    ['digests-and-keyed-identifiers', { createHash: 1 }],
  'common/crypto.js#sha3_256': ['jose-kem', { createHash: 1 }],
  'common/crypto.js#sha512Hex':
    ['digests-and-keyed-identifiers', { createHash: 1 }],
  'common/crypto.js#shake': ['jose-kem', { createHash: 1 }],
  'common/crypto.js#signBytes': ['keys-by-name', { sign: 1 }],
  'common/crypto.js#signCertificateNatively': ['certificates', { sign: 1 }],
  'common/crypto.js#signJwsAsync': ['jose-signature', { sign: 1 }],
  'common/crypto.js#signQueryString':
    ['xml-signature', { createPrivateKey: 1, sign: 1 }],
  'common/crypto.js#signRawSignature':
    ['raw-signatures-and-tpm', { createPrivateKey: 1, sign: 3 }],
  'common/crypto.js#signWsSecurityMessage':
    ['xml-signature', { createPrivateKey: 1 }],
  'common/crypto.js#signXml': ['xml-signature', { createPrivateKey: 1 }],
  'common/crypto.js#signatureValid': ['keys-by-name', { verify: 1 }],
  'common/crypto.js#signer': ['xml-signature', { sign: 1 }],
  'common/crypto.js#sivCtr': ['data-encryption', { createCipheriv: 1 }],
  'common/crypto.js#smimeEnvelope': ['cms', { randomBytes: 2 }],
  'common/crypto.js#smimeGcmSeal': ['cms', { createCipheriv: 1 }],
  'common/crypto.js#smimeKemAnswerMatches': ['cms', { createHash: 1 }],
  'common/crypto.js#smimeKemAssemble':
    ['cms', { createCipheriv: 1, randomBytes: 2 }],
  'common/crypto.js#smimeKemChallenge': ['cms', { createHash: 1 }],
  'common/crypto.js#smimeKemWrap': ['cms', { createCipheriv: 1, hkdfSync: 1 }],
  // An S/MIME recipient's RSA key held to rsaKeyProblem() (exponent, ROCA).
  'common/crypto.js#smimeRecipientProblem': ['cms', { createPublicKey: 1 }],
  'common/crypto.js#tpmDigestSize':
    ['raw-signatures-and-tpm', { createHash: 1 }],
  'common/crypto.js#tpmKdfa': ['raw-signatures-and-tpm', { createHmac: 1 }],
  'common/crypto.js#tpmMakeCredential':
    ['raw-signatures-and-tpm', {
      createCipheriv: 1, createHash: 1, createHmac: 1, publicEncrypt: 1,
      randomBytes: 1
    }],
  'common/crypto.js#tpmName': ['raw-signatures-and-tpm', { createHash: 1 }],
  'common/crypto.js#tpmNameDigest':
    ['raw-signatures-and-tpm', { createHash: 1 }],
  'common/crypto.js#truncatedSha256Hex':
    ['digests-and-keyed-identifiers', { createHash: 1 }],
  // One TUF key listed under two keyids counts once: the SPKI node
  // re-exports is the key's identity (`verifyThresholdSignatures()`).
  'common/crypto.js#tufKeyIdentity':
    ['raw-signatures-and-tpm', { createPublicKey: 1 }],
  'common/crypto.js#unwrapCek':
    ['jose-encryption', { createDecipheriv: 1, createPublicKey: 1 }],
  'common/crypto.js#unwrapDek': ['data-encryption', { createDecipheriv: 1 }],
  'common/crypto.js#userAgentFingerprint':
    ['digests-and-keyed-identifiers', { createHash: 1 }],
  'common/crypto.js#verificationKeyFrom':
    ['xml-signature', { X509Certificate: 2, createPublicKey: 1 }],
  'common/crypto.js#verifier': ['xml-signature', { createHmac: 1 }],
  'common/crypto.js#verifyBytes':
    ['jose-signature', { createHmac: 1, createPublicKey: 1, verify: 1 }],
  'common/crypto.js#verifyContentDigest':
    ['http-message-signatures', { createHash: 1 }],
  'common/crypto.js#verifyCoseSignature': ['cose-and-webauthn', { verify: 4 }],
  'common/crypto.js#verifyRawSignature':
    ['raw-signatures-and-tpm', { createPublicKey: 1, verify: 4 }],
  'common/crypto.js#verifySecret': ['password-hashing', { scryptSync: 1 }],
  'common/crypto.js#verifyX509Signature':
    ['certificates', { createPublicKey: 1, verify: 1 }],
  'common/crypto.js#verifyXmlSignatureValue':
    ['xml-signature', { createHash: 1, verify: 5 }],
  'common/crypto.js#wkdHash': ['openpgp', { createHash: 1 }],
  'common/crypto.js#wrapCek':
    ['jose-encryption', {
      createCipheriv: 1, createPublicKey: 1, diffieHellman: 1,
      generateKeyPairSync: 1, publicEncrypt: 1, randomBytes: 1
    }],
  'common/crypto.js#wrapDek':
    ['data-encryption', { createCipheriv: 1, randomBytes: 1 }],
  'common/crypto.js#wsSecuritySignatureValue':
    ['xml-signature', { createHash: 1, sign: 4 }],
  'common/crypto.js#wssCertificateHandles':
    ['xml-signature', { X509Certificate: 1, createHash: 1 }],
  'common/crypto.js#wssKemKeyHandle': ['xml-encryption', { createHash: 1 }],
  'common/crypto.js#wssKeyValueHandle':
    ['xml-encryption', { createHash: 1, createPublicKey: 1 }],
  'common/crypto.js#wssThumbprintSha1': ['xml-signature', { createHash: 1 }],
  'common/crypto.js#xmlConcatKdf': ['xml-encryption', { createHash: 2 }],
  'common/crypto.js#xmlKemContentKey': ['xml-encryption', { hkdfSync: 1 }],
  'common/crypto.js#xmlRsaThumbprint': ['xml-signature', { createHash: 1 }],
  'common/crypto.js#yubiotpAes':
    ['one-time-passwords', { createCipheriv: 1, createDecipheriv: 1 }],
  'common/crypto.js#yubiotpHmacSha1': ['one-time-passwords', { createHmac: 1 }],
  'common/crypto.js#zcapDelegate': ['token-formats', { createPublicKey: 1 }],
  'common/crypto_impl/crypto_bytes.js#randomBytes':
    ['random-values', { 'webcrypto.getRandomValues': 1 }],
  'common/crypto_impl/jose_jwe.js#aesCbcOpen':
    ['jose-encryption', { 'subtle.decrypt': 1, 'subtle.importKey': 1 }],
  'common/crypto_impl/jose_jwe.js#aesCbcSeal':
    ['jose-encryption', { 'subtle.encrypt': 1, 'subtle.importKey': 1 }],
  'common/crypto_impl/jose_jwe.js#aesGcmOpen':
    ['jose-encryption', { 'subtle.decrypt': 1, 'subtle.importKey': 1 }],
  'common/crypto_impl/jose_jwe.js#aesGcmSeal':
    ['jose-encryption', { 'subtle.encrypt': 1, 'subtle.importKey': 1 }],
  'common/crypto_impl/jose_jwe.js#cbcHmacTag':
    ['jose-encryption', { 'subtle.importKey': 1, 'subtle.sign': 1 }],
  'common/crypto_impl/jose_jwe.js#concatKdf':
    ['jose-encryption', { 'subtle.digest': 1 }],
  'common/crypto_impl/jose_jwe.js#deriveCek':
    ['jose-encryption', { 'subtle.importKey': 1 }],
  'common/crypto_impl/jose_jwe.js#deriveCekBytes':
    ['jose-encryption', {
      'subtle.deriveBits': 1, 'subtle.encrypt': 1, 'subtle.exportKey': 1,
      'subtle.generateKey': 1
    }],
  'common/crypto_impl/jose_jwe.js#encryptCompact':
    ['jose-encryption', { 'webcrypto.getRandomValues': 1 }],
  'common/crypto_impl/jose_jwe.js#importKey':
    ['jose-encryption', { 'subtle.importKey': 2 }],
  'common/crypto_impl/jose_jwe.js#pbes2JweEncrypt':
    ['jose-encryption', {
      'subtle.deriveKey': 1, 'subtle.encrypt': 1, 'subtle.generateKey': 1,
      'subtle.importKey': 1, 'subtle.wrapKey': 1,
      'webcrypto.getRandomValues': 2
    }],
  'common/crypto_impl/jose_jwe.js#probeAesSupport':
    ['jose-encryption', { 'subtle.importKey': 1 }],
  'common/crypto_impl/jose_jwe.js#randomCekBytes':
    ['jose-encryption', { 'webcrypto.getRandomValues': 1 }],
  'common/crypto_impl/jose_jwe.js#unwrapCek':
    ['jose-encryption', { 'subtle.importKey': 1 }],
  'common/crypto_impl/jose_jwe.js#unwrapCekBytes':
    ['jose-encryption', {
      'subtle.decrypt': 1, 'subtle.deriveBits': 1, 'subtle.importKey': 1
    }],
  'common/crypto_impl/jose_jwe.js#unwrapRawBytes':
    ['jose-encryption', {
      'subtle.exportKey': 1, 'subtle.importKey': 1, 'subtle.unwrapKey': 1
    }],
  'common/crypto_impl/jose_jwe.js#wrapRawBytes':
    ['jose-encryption', { 'subtle.importKey': 2, 'subtle.wrapKey': 1 }],
  'common/crypto_impl/key_material.js#buildPkcs12':
    ['certificates', { 'webcrypto.getRandomValues': 1 }],
  'common/crypto_impl/key_material.js#describePublicPem':
    ['certificates', { 'subtle.exportKey': 1 }],
  'common/crypto_impl/key_material.js#generateKeyPair':
    ['certificates', { 'subtle.exportKey': 2, 'subtle.generateKey': 1 }],
  'common/crypto_impl/key_material.js#generateSecret':
    ['certificates', { 'webcrypto.getRandomValues': 1 }],
  'common/crypto_impl/key_material.js#importPrivateKey':
    ['certificates', { 'subtle.importKey': 2 }],
  'common/crypto_impl/key_material.js#importPublicKey':
    ['certificates', { 'subtle.importKey': 1 }],
  'common/crypto_impl/key_material.js#privToJwk':
    ['certificates', { 'subtle.exportKey': 1, 'subtle.importKey': 1 }],
  'common/crypto_impl/key_material.js#privToPem':
    ['certificates', { 'subtle.exportKey': 1, 'subtle.importKey': 1 }],
  'common/crypto_impl/key_material.js#pubToJwk':
    ['certificates', { 'subtle.exportKey': 1, 'subtle.importKey': 1 }],
  'common/crypto_impl/key_material.js#pubToPem':
    ['certificates', { 'subtle.exportKey': 1, 'subtle.importKey': 1 }],
  'common/crypto_impl/openpgp_pqc.js#dataDigest':
    ['openpgp', { createHash: 1 }],
  'common/crypto_impl/openpgp_pqc.js#decryptSeipd':
    ['openpgp', { createDecipheriv: 2, hkdfSync: 1 }],
  'common/crypto_impl/openpgp_pqc.js#encryptSeipd':
    ['openpgp', { hkdfSync: 1, randomBytes: 1 }],
  'common/crypto_impl/openpgp_pqc.js#encryptTo':
    ['openpgp', { createCipheriv: 1, randomBytes: 1 }],
  'common/crypto_impl/openpgp_pqc.js#ephemeralShare':
    ['openpgp', { createPublicKey: 1, diffieHellman: 1,
                  generateKeyPairSync: 1 }],
  'common/crypto_impl/openpgp_pqc.js#x448SessionKey':
    ['openpgp', { createCipheriv: 1, hkdfSync: 1 }],
  'common/crypto_impl/openpgp_pqc.js#ocbCipher':
    ['openpgp', { createCipheriv: 1 }],
  'common/crypto_impl/openpgp_pqc.js#fingerprintOf':
    ['openpgp', { createHash: 1 }],
  'common/crypto_impl/openpgp_pqc.js#multiKeyCombine':
    ['openpgp', { createHash: 1 }],
  'common/crypto_impl/openpgp_pqc.js#unwrapSessionKey':
    ['openpgp', { createDecipheriv: 1 }],
  'common/crypto_impl/pkcs11.js#Pkcs11Token.mlDsaPublicKeyFrom':
    ['pkcs11', { createPublicKey: 1 }],
  'common/crypto_impl/pkcs11.js#Pkcs11Token.publicKeyFrom':
    ['pkcs11', { createPublicKey: 1 }],
  'common/crypto_impl/pkcs11.js#Pkcs11Token.wrapData':
    ['pkcs11', { randomBytes: 1 }],
  'common/crypto_impl/pkcs11.js#aadDigest': ['pkcs11', { createHash: 1 }],
  'common/crypto_impl/pkcs11.js#signingPlan': ['pkcs11', { createHash: 1 }],
  'common/crypto_impl/pkcs11.js#splitBound': ['pkcs11', { timingSafeEqual: 1 }],
  'common/crypto_impl/pqc.js#ecFreshScalar':
    ['post-quantum-primitives', { generateKeyPairSync: 1 }],
  'common/crypto_impl/pqc.js#ecPrivateKeyObject':
    ['post-quantum-primitives', { createECDH: 1, createPrivateKey: 1 }],
  'common/crypto_impl/pqc.js#ecPublicPoint':
    ['post-quantum-primitives', { createECDH: 1 }],
  'common/crypto_impl/pqc.js#ecShared':
    ['post-quantum-primitives', { createECDH: 1 }],
  'common/crypto_impl/pqc.js#kemCombiner':
    ['post-quantum-primitives', { createHash: 1 }],
  'common/crypto_impl/pqc.js#montgomeryShared':
    ['post-quantum-primitives', { createPublicKey: 1, diffieHellman: 1 }],
  'common/crypto_impl/pqc.js#rawPrivateKeyObject':
    ['post-quantum-primitives', { createPrivateKey: 1 }],
  'common/crypto_impl/pqc.js#rawPublicOf':
    ['post-quantum-primitives', { createPublicKey: 1 }],
  'common/crypto_impl/pqc.js#tradKemEncap':
    ['post-quantum-primitives', { createECDH: 1, generateKeyPairSync: 1 }],
  'common/crypto_impl/pqc.js#tradSign':
    ['post-quantum-primitives', { sign: 2 }],
  'common/crypto_impl/pqc.js#x25519PrivateKey':
    ['post-quantum-primitives', { createPrivateKey: 1 }],
  'common/crypto_impl/pqc.js#x25519PublicOf':
    ['post-quantum-primitives', { createPublicKey: 1 }],
  'common/crypto_impl/pqc.js#x25519Shared':
    ['post-quantum-primitives', { createPublicKey: 1, diffieHellman: 1 }],
  'common/crypto_impl/pqc.js#xwingCombiner':
    ['post-quantum-primitives', { createHash: 1 }],
  'common/crypto_impl/pqc.js#xwingExpand':
    ['post-quantum-primitives', { createHash: 1 }],
  'common/crypto_impl/pqc_x509.js#generateCompositeKeyPair':
    ['certificates', { 'subtle.exportKey': 2, 'subtle.generateKey': 1 }],
  'common/crypto_impl/pqc_x509.js#generateTradKey':
    ['certificates', { generateKeyPair: 1 }],
  'common/crypto_impl/pqc_x509.js#signComposite':
    ['certificates', { 'subtle.importKey': 1, 'subtle.sign': 1 }],
  'common/crypto_impl/pqc_x509.js#signTrad': ['certificates', { sign: 1 }],
  'common/crypto_impl/pqc_x509.js#tradPrivateKey':
    ['certificates', { createPrivateKey: 2 }],
  'common/crypto_impl/pqc_x509.js#tradPublicBytes':
    ['certificates', { createPublicKey: 1 }],
  'common/crypto_impl/pqc_x509.js#verifyComposite':
    ['certificates', { 'subtle.importKey': 1, 'subtle.verify': 1 }],
  'common/crypto_impl/pqc_x509.js#verifyEcdsaOnNode':
    ['certificates', { createPublicKey: 1, verify: 1 }],
  'common/crypto_impl/x509.js#certificationRequest':
    ['certificates', { 'subtle.sign': 1 }],
  'common/crypto_impl/x509.js#fingerprintsOf':
    ['certificates', { 'subtle.digest': 2 }],
  'common/crypto_impl/x509.js#keyIdentifier':
    ['certificates', { 'subtle.digest': 1 }],
  'common/crypto_impl/x509.js#randomSerialHex':
    ['certificates', { 'webcrypto.getRandomValues': 1 }],
  'common/crypto_impl/x509.js#signBytes':
    ['certificates', { 'subtle.sign': 3 }],
  'common/crypto_impl/x509.js#signCertificate':
    ['certificates', { 'subtle.sign': 1 }],
  'common/crypto_impl/x509.js#verifyBytes':
    ['certificates', { 'subtle.verify': 3 }],
  'common/crypto_impl/x509.js#verifySignature':
    ['certificates', { 'subtle.verify': 1 }],
  'common/crypto_impl/xmldsig.js#contentDecrypt':
    ['xml-encryption', { createDecipheriv: 2 }],
  'common/crypto_impl/xmldsig.js#contentEncrypt':
    ['xml-encryption', { createCipheriv: 1 }],
  'common/crypto_impl/xmldsig.js#create': ['xml-signature', { createHash: 1 }],
  'common/crypto_impl/xmldsig.js#genId':
    ['xml-signature', { 'webcrypto.getRandomValues': 1 }],
  'common/crypto_impl/xmldsig.js#generateKeyPair':
    ['xml-encryption', { generateKeyPairSync: 1 }],
  'common/crypto_impl/xmldsig.js#hmac': ['xml-signature', { createHmac: 1 }],
  'common/crypto_impl/xmldsig.js#nativeRsaVerify':
    ['xml-signature', { createHash: 1, verify: 1 }],
  'common/crypto_impl/xmldsig.js#nodeMd': ['xml-signature', { createHash: 1 }],
  'common/crypto_impl/xmldsig.js#randomBinary':
    ['xml-encryption', { randomBytes: 1 }],
  'common/crypto_impl/xmldsig.js#rsaSign': ['xml-signature', { sign: 1 }],
  'common/crypto_impl/xmldsig.js#rsaUnwrapKey':
    ['xml-encryption', { privateDecrypt: 1 }],
  'common/crypto_impl/xmldsig.js#rsaWrapKey':
    ['xml-encryption', { publicEncrypt: 1 }],
  'common/healthcheck_probe.js#serviceRoot':
    ['standalone-tools', { X509Certificate: 1 }],
  'common/pq_jose.js#ecPrivateFromScalar':
    ['post-quantum-primitives', { createPrivateKey: 1 }],
  'common/pq_jose.js#ecPrivateKeyOf':
    ['post-quantum-primitives', { createPrivateKey: 1 }],
  'common/pq_jose.js#ecPublicFromPoint':
    ['post-quantum-primitives', { createPublicKey: 1 }],
  'common/pq_jose.js#edPrivateFromSeed':
    ['post-quantum-primitives', { createPrivateKey: 1 }],
  'common/pq_jose.js#edPublicFromRaw':
    ['post-quantum-primitives', { createPublicKey: 1 }],
  'common/pq_jose.js#generate':
    ['post-quantum-primitives', { generateKeyPairSync: 2, randomBytes: 2 }],
  'common/pq_jose.js#prehash': ['post-quantum-primitives', { createHash: 2 }],
  'common/pq_jose.js#tradPublicKey':
    ['post-quantum-primitives', { createPublicKey: 2 }],
  'common/pq_jose.js#tradSign': ['post-quantum-primitives', { sign: 2 }],
  'common/pq_jose.js#tradVerify': ['post-quantum-primitives', { verify: 3 }],
  'common/pq_native.js#decapsulate':
    ['post-quantum-primitives', { decapsulate: 1 }],
  'common/pq_native.js#encapsulate':
    ['post-quantum-primitives', { encapsulate: 1 }],
  'common/pq_native.js#fromSeed':
    ['post-quantum-primitives', { createPrivateKey: 1 }],
  'common/pq_native.js#keygen':
    ['post-quantum-primitives', {
      createPublicKey: 2, generateKeyPairSync: 1, randomBytes: 2
    }],
  'common/pq_native.js#keygenAsync':
    ['post-quantum-primitives', { generateKeyPair: 1 }],
  'common/pq_native.js#pkcs8':
    ['post-quantum-primitives', { createPrivateKey: 1 }],
  'common/pq_native.js#privateKeyOf':
    ['post-quantum-primitives', { createPrivateKey: 1 }],
  'common/pq_native.js#publicFromSeed':
    ['post-quantum-primitives', { createPublicKey: 2 }],
  'common/pq_native.js#publicKeyOf':
    ['post-quantum-primitives', { createPublicKey: 3 }],
  'common/pq_native.js#sign': ['post-quantum-primitives', { sign: 2 }],
  'common/pq_native.js#signAsync': ['post-quantum-primitives', { sign: 2 }],
  'common/pq_native.js#verify': ['post-quantum-primitives', { verify: 2 }],
  'common/pq_native.js#verifyAsync': ['post-quantum-primitives', { verify: 2 }],
  'common/web_spa_client.ts#SpaClient.ensureKey':
    ['browser-sign-in', { 'subtle.exportKey': 1, 'subtle.generateKey': 1 }],
  'common/web_spa_client.ts#SpaClient.openAuthorizationResponse':
    ['browser-sign-in', { 'subtle.importKey': 1, 'subtle.verify': 1 }],
  'common/web_spa_client.ts#SpaClient.proof':
    ['browser-sign-in', { 'subtle.sign': 1 }],
  'common/web_spa_client.ts#SpaClient.random':
    ['browser-sign-in', { 'webcrypto.getRandomValues': 1 }],
  'common/web_spa_client.ts#SpaClient.sha256':
    ['browser-sign-in', { 'subtle.digest': 1 }],
  'kerberos/krb5_crypto.js#cbcDecryptRaw':
    ['kerberos', { 'subtle.decrypt': 1 }],
  'kerberos/krb5_crypto.js#cbcEncryptRaw':
    ['kerberos', { 'subtle.encrypt': 1 }],
  // Etype 23, arcfour-hmac-md5 (the ARCFOUR profile's methods; the AES
  // profiles' methods of the same names call this file's other functions
  // and make no call of an API themselves): the RFC 4757 checksum and RC4
  // both ways, and
  // stringToKey()'s NT hash below, hand-written in krb5_primitives.js.
  // IN_JAVASCRIPT says when each runs.
  'kerberos/krb5_crypto.js#checksum':
    ['kerberos', { 'krb5_primitives.md5': 1 }],
  'kerberos/krb5_crypto.js#decrypt':
    ['kerberos', { 'krb5_primitives.rc4': 1 }],
  'kerberos/krb5_crypto.js#encrypt':
    ['kerberos', { 'krb5_primitives.rc4': 1 }],
  // HMAC-MD5 is krb5_primitives.js's: Web Crypto has no MD5.
  'kerberos/krb5_crypto.js#hmac':
    ['kerberos', {
      'krb5_primitives.hmacMd5': 1, 'subtle.importKey': 1, 'subtle.sign': 1
    }],
  'kerberos/krb5_crypto.js#importAesKey':
    ['kerberos', { 'subtle.importKey': 1 }],
  'kerberos/krb5_crypto.js#pbkdf2':
    ['kerberos', { 'subtle.deriveBits': 1, 'subtle.importKey': 1 }],
  'kerberos/krb5_crypto.js#randomBytes':
    ['kerberos', { 'webcrypto.getRandomValues': 1 }],
  // Etype 23's NT hash (the ARCFOUR profile's stringToKey()).
  'kerberos/krb5_crypto.js#stringToKey':
    ['kerberos', { 'krb5_primitives.md4': 1 }],
  'openbao/generate-seal.js#ensureSealKey':
    ['standalone-tools', { randomBytes: 1 }],
  'spiffe/workload_agent.ts#WorkloadAgent.jwtKeysFromProto':
    ['spiffe-workload-agent', { createPublicKey: 1 }],
  'spiffe/workload_agent.ts#WorkloadAgent.makeCsr':
    ['spiffe-workload-agent', {
      'subtle.exportKey': 2, 'subtle.generateKey': 1
    }],
  'spiffe/workload_agent.ts#WorkloadAgent.signatureOk':
    ['spiffe-workload-agent', { createHash: 1, createPublicKey: 1, verify: 4 }],
  'spiffe/workload_agent.ts#WorkloadAgent.start':
    ['spiffe-workload-agent', { createPrivateKey: 1 }],
  'utilities/register-remote-pep.js#ensurePepApplication':
    ['standalone-tools', { randomBytes: 1 }],
  'utilities/register-remote-pep.js#heldCredential':
    ['standalone-tools', { X509Certificate: 1, createPublicKey: 1 }],
  'xacml/conformance/MANIFEST.js#check':
    ['standalone-tools', { createHash: 2 }],
  'xacml/conformance/MANIFEST.js#digestTree':
    ['standalone-tools', { createHash: 2 }]
};

// Every require of an engine from outside the engine layer:
// engine: { entry, files: { file: what it is used for } }.
const ENGINE_USES = {
  'common/crypto_impl/key_material': {
    entry: 'certificates',
    files: {
      'admin-core/admin_views.ts':
        'the key algorithm names, for a console view',
      'admin-ui/crypto_metadata.ts':
        'the keystore formats and key algorithms, for /admin/crypto-' +
        'metadata',
      'common/cert_enrollment.ts':
        'generates the key pair of a certificate issued with a server-' +
        'made key (EST serverkeygen, ACME and SCEP profiles)',
      'common/pki.js':
        'generates every CA and leaf key pair and describes public keys',
      'common/pki_authoring.ts':
        'generates and exports the Certificate Workbench\'s key pairs',
      'common/pki_revocation.js':
        'reads a signing key\'s algorithm for a CRL or OCSP response',
      'common/tls_client_certificates.js':
        'generates and exports a TLS client certificate\'s key pair ' +
        '(PKCS#12)',
      'est/est.ts': 'the key algorithm names an EST request may ask for',
      'est/est_api.ts': 'the key algorithm names, for the management API',
      'est/est_console.ts': 'the key algorithm names, for the console',
      'oid4vc/mdoc_authority.ts':
        'generates the mdoc issuing authority\'s key pair',
      'openbao/generate-tls.js':
        'generates the secret store\'s listener key pair',
      'spiffe/spiffe_ca.ts': 'generates X509-SVID key pairs'
    }
  },
  'common/crypto_impl/pqc': {
    entry: 'certificates',
    files: {
      'common/pki.js':
        'post-quantum key fingerprints, AKP JWKs and signature algorithm' +
        ' names for certificates'
    }
  },
  'common/crypto_impl/pqc_x509': {
    entry: 'certificates',
    files: {
      'common/certificate_details.ts':
        'names a post-quantum key or signature by its OID',
      'common/pki.js':
        'decodes post-quantum and composite keys and writes their ' +
        'SubjectPublicKeyInfo',
      'common/pqc_support.ts': 'recognises a post-quantum key by its OID'
    }
  },
  'common/crypto_impl/x509': {
    entry: 'certificates',
    files: {
      'admin-core/certificate_views.ts': 'renders a distinguished name',
      'common/cert_enrollment.ts':
        'verifies a PKCS#10 request\'s proof of possession',
      'common/certificate_details.ts':
        'parses a certificate into its fields for the details dialog',
      'common/pki.js': 'issues and verifies certificates',
      'common/pki_authoring.ts':
        'builds the Certificate Workbench\'s certificates and PKCS#10 ' +
        'requests',
      'common/pki_revocation.js': 'signs CRLs and OCSP responses',
      'common/tls_client_certificates.js':
        'reads an issued client certificate\'s fields',
      'est/est.ts': 'the extended key usage and profile names',
      'openbao/generate-tls.js':
        'issues the secret store\'s listener certificate',
      'spiffe/spiffe_ca.ts': 'reads an X509-SVID\'s validity'
    }
  },
  'common/pq_jose': {
    entry: 'post-quantum-primitives',
    files: {
      'admin-ui/crypto_metadata.ts':
        'the post-quantum JOSE algorithm tables, for /admin/crypto-' +
        'metadata',
      'common/credential_signer.js':
        'generates a credential signer\'s post-quantum key',
      'common/helpers.js':
        'generates a realm\'s post-quantum JOSE keys and publishes them ' +
        'as AKP JWKs',
      'common/pqc_support.ts': 'the composite algorithm table'
    }
  },
  'kerberos/krb5_crypto': {
    entry: 'kerberos',
    files: {
      'admin-core/admin_views.ts':
        'an encryption type\'s name, for a console view',
      'admin-ui/crypto_metadata.ts':
        'the encryption type table, for /admin/crypto-metadata',
      'kerberos/krb5_delegation.ts':
        'encrypts and decrypts the tickets of a delegation (S4U)',
      'kerberos/krb5_fast.ts':
        'FAST armour: encryption, checksums and random keys',
      'kerberos/krb5_home.ts':
        'the encryption types of a request homed at another cell',
      'kerberos/krb5_kdc.js':
        'the KDC\'s ticket and reply encryption, checksums and session ' +
        'keys',
      'kerberos/krb5_person_keys.ts':
        'derives a person\'s long-term keys (string-to-key) and random ' +
        'keys',
      'kerberos/krb5_pkinit.ts': 'the PKINIT reply key\'s encryption type',
      'kerberos/krb5_principals.js': 'derives principals\' long-term keys',
      'kerberos/krb5_service.js':
        'the acceptor\'s ticket decryption, checksums and subkeys',
      'kerberos/krb5_tokens.ts':
        'encrypts and decrypts the tickets of WS-Trust\'s Kerberos tokens',
      'kerberos/krb5_trusts.ts': 'derives the keys of a cross-realm trust'
    }
  }
};

// Every package a service file requires or loads by name.
const LIBRARIES = {
  '@aws-sdk/client-ecs': { kind: 'none', why: 'no cryptography of its own' },
  '@aws-sdk/client-elastic-load-balancing-v2':
    { kind: 'none', why: 'no cryptography of its own' },
  '@aws-sdk/client-kms': {
    kind: 'remote',
    entry: 'remote-key-services',
    why: 'wraps and unwraps data keys under a KMS key-encryption key',
    files: [
      'common/crypto_impl/door_kek.js'
    ]
  },
  '@aws-sdk/client-secrets-manager':
    { kind: 'none', why: 'no cryptography of its own' },
  '@azure/identity': { kind: 'none', why: 'no cryptography of its own' },
  '@azure/keyvault-keys': {
    kind: 'remote',
    entry: 'remote-key-services',
    why: 'wraps and unwraps data keys under a Key Vault or Managed HSM key',
    files: [
      'common/crypto_impl/door_kek.js'
    ]
  },
  '@azure/keyvault-secrets':
    { kind: 'none', why: 'no cryptography of its own' },
  '@dagrejs/dagre': { kind: 'none', why: 'no cryptography of its own' },
  '@digitalbazaar/bbs-signatures': {
    kind: 'algorithm',
    entry: 'data-integrity',
    why: 'BBS signatures and proofs on BLS12-381 for bbs-2023',
    files: [
      'common/crypto_impl/bbs2023.js'
    ]
  },
  '@digitalbazaar/ed25519-signature-2020': {
    kind: 'algorithm',
    entry: 'token-formats',
    why:
      'Ed25519Signature2020 for zcaps (crypto.js); gnap/token_zcap.ts ' +
      'names it for its version only',
    files: [
      'common/crypto.js'
    ]
  },
  '@digitalbazaar/ed25519-verification-key-2020': {
    kind: 'algorithm',
    entry: 'token-formats',
    why:
      'Ed25519 keys for zcaps (crypto.js); gnap/token_zcap.ts names it ' +
      'for its version only',
    files: [
      'common/crypto.js'
    ]
  },
  '@digitalbazaar/security-context':
    { kind: 'none', why: 'a JSON-LD context document' },
  '@digitalbazaar/zcap': {
    kind: 'algorithm',
    entry: 'token-formats',
    why:
      'zcap delegation proofs, CapabilityDelegation only (crypto.js ' +
      'zcapDelegate(), zcapVerifyDelegation()); no invocation is made or ' +
      'checked, since GNAP binds the holder with its own key proof; ' +
      'gnap/token_zcap.ts names it for its version only',
    files: [
      'common/crypto.js'
    ]
  },
  '@google-cloud/compute': { kind: 'none', why: 'no cryptography of its own' },
  '@google-cloud/kms': {
    kind: 'remote',
    entry: 'remote-key-services',
    why: 'wraps and unwraps data keys under a Cloud KMS key-encryption key',
    files: [
      'common/crypto_impl/door_kek.js'
    ]
  },
  '@google-cloud/secret-manager':
    { kind: 'none', why: 'no cryptography of its own' },
  '@grpc/grpc-js': {
    kind: 'tls',
    entry: 'tls',
    why: 'SPIFFE\'s gRPC over mutual TLS',
    files: [
      'spiffe/spiffe_grpc.ts',
      'spiffe/workload_agent.ts'
    ]
  },
  '@grpc/proto-loader': { kind: 'none', why: 'no cryptography of its own' },
  '@noble/curves': {
    kind: 'algorithm',
    entry: 'post-quantum-primitives',
    why:
      'verifying the classical halves of composite signatures, OpenPGP\'s ' +
      'included (public values only: OpenSSL generates, derives, signs ' +
      'and agrees with every classical key since 2026-11-30)',
    files: [
      'common/crypto_impl/openpgp_pqc.js',
      'common/crypto_impl/pqc.js',
      'common/crypto_impl/pqc_x509.js'
    ]
  },
  '@noble/hashes': {
    kind: 'algorithm',
    entry: 'jose-kem',
    why:
      'TurboSHAKE128/256 for the HPKE KDFs, in development only (OpenSSL ' +
      '3.5 has no TurboSHAKE; KMAC256 is crypto.createMac), and the SHA-2 ' +
      'and SHAKE256 pre-hash of a composite signature\'s message',
    files: [
      'common/crypto.js',
      'common/crypto_impl/pqc.js',
      'common/crypto_impl/pqc_x509.js'
    ]
  },
  '@noble/post-quantum': {
    kind: 'algorithm',
    entry: 'post-quantum-primitives',
    why:
      'expands an ML-DSA or ML-KEM seed into the FIPS expanded key for a ' +
      'format that holds one, which no service path writes; key ' +
      'generation, signing and decapsulation are OpenSSL\'s from the seed',
    files: [
      'common/pq_native.js'
    ]
  },
  '@xmldom/xmldom': { kind: 'none', why: 'an XML parser' },
  'ajv': { kind: 'none', why: 'JSON Schema validation' },
  'ajv-formats': { kind: 'none', why: 'JSON Schema formats' },
  'asn1js':
    { kind: 'none', why: 'a DER codec; what it decodes is verified elsewhere' },
  'async_hooks': { kind: 'none', why: 'no cryptography of its own' },
  'body-parser': { kind: 'none', why: 'no cryptography of its own' },
  'bowser': { kind: 'none', why: 'no cryptography of its own' },
  'bunyan': { kind: 'none', why: 'no cryptography of its own' },
  'busboy': { kind: 'none', why: 'no cryptography of its own' },
  'child_process': { kind: 'none', why: 'no cryptography of its own' },
  'croner': { kind: 'none', why: 'no cryptography of its own' },
  'crypto': {
    kind: 'node-crypto',
    why: 'node\'s crypto module: each call is a row of SITES',
    files: [
      'common/crypto.js',
      'common/crypto_impl/openpgp_pqc.js',
      'common/crypto_impl/pkcs11.js',
      'common/crypto_impl/pqc.js',
      'common/crypto_impl/pqc_x509.js',
      'common/crypto_impl/xmldsig.js',
      'common/healthcheck_probe.js',
      'common/pq_jose.js',
      'common/pq_native.js',
      'openbao/generate-seal.js',
      'spiffe/workload_agent.ts',
      'utilities/register-remote-pep.js',
      'xacml/conformance/MANIFEST.js'
    ]
  },
  'dbus-next': { kind: 'none', why: 'no cryptography of its own' },
  'dgram': { kind: 'none', why: 'no cryptography of its own' },
  'dns': { kind: 'none', why: 'no cryptography of its own' },
  'events': { kind: 'none', why: 'no cryptography of its own' },
  'express': { kind: 'none', why: 'no cryptography of its own' },
  'fs': { kind: 'none', why: 'no cryptography of its own' },
  'http': { kind: 'none', why: 'no cryptography of its own' },
  'http2': {
    kind: 'tls',
    entry: 'tls',
    why: 'HTTP/2 over TLS',
    files: [
      'cluster/cluster_barrier.js',
      'common/http2_express.ts',
      'common/http2_framing.ts',
      'debugger/debugger_server.ts',
      'server.js'
    ]
  },
  'https': {
    kind: 'tls',
    entry: 'tls',
    why: 'HTTPS requests and servers',
    files: [
      'common/audit_export.ts',
      'common/cell_channel.ts',
      'common/cloud_agent.ts',
      'common/healthcheck_probe.js',
      'common/oidc_rp.ts',
      'common/outbound_limits.ts',
      'common/outbound_tls.ts',
      'common/revocation_status.js',
      'common/secrets.js',
      'debugger/debugger_server.ts',
      'federation/federation_http.ts',
      'gnap/gnap_http.ts',
      'oauth-oidc/protected_resource_metadata.ts',
      'oauth-oidc/request_object.ts',
      'openbao/seed.js',
      'openbao/startup-secrets.js',
      'risk/risk_install.ts',
      'saml/sp_metadata.ts',
      'scim/scim_client.ts',
      'server.js',
      'spiffe/workload_agent.ts',
      'ssf/ssf_http.ts',
      'tls/tls_server.js',
      'utilities/config-dump.js',
      'utilities/register-remote-pep.js',
      'xacml/xacml_pep_http.ts'
    ]
  },
  'isbot': { kind: 'none', why: 'no cryptography of its own' },
  'jsonld': {
    kind: 'algorithm',
    entry: 'data-integrity',
    why:
      'RDF Dataset Canonicalization (SHA-256 blank-node hashing) under ' +
      'Data Integrity proofs',
    files: [
      'common/crypto_impl/bbs2023.js',
      'oid4vc/vc_jsonld.ts'
    ]
  },
  'jsonld-signatures': {
    kind: 'algorithm',
    entry: 'token-formats',
    why:
      'the Data Integrity proof framework zcaps are signed through ' +
      '(crypto.js); gnap/token_zcap.ts names it for its version only',
    files: [
      'common/crypto.js'
    ]
  },
  'jsonwebtoken': {
    kind: 'algorithm',
    entry: 'jose-signature',
    why: 'JWS signing and verification for RS, PS, ES and HS algorithms',
    files: [
      'common/crypto.js'
    ]
  },
  'knex': {
    kind: 'tls',
    entry: 'tls',
    why: 'the SQL drivers above, with the TLS options it is handed',
    files: [
      'attribute-sources/attribute_source_drivers.ts',
      'persistence/knex_store.js',
      'persistence/sql_dialect.js'
    ]
  },
  'ldapjs': {
    kind: 'tls',
    entry: 'tls',
    why: 'LDAPS and StartTLS, as server and as client',
    files: [
      'common/revocation_status.js',
      'ldap/ldap_server.js',
      'scim/scim_client.ts'
    ]
  },
  'module': { kind: 'none', why: 'no cryptography of its own' },
  'net': { kind: 'none', why: 'no cryptography of its own' },
  'node-forge': {
    kind: 'algorithm',
    entry: 'certificates',
    why:
      'RSA self-signed certificates and PEM handling (crypto.js), XML\'s ' +
      'PEM and certificate parsing (xmldsig.js); symmetric_crypto.js ' +
      'holds forge\'s AES for jose_jwe.js, but no service path encrypts ' +
      'or decrypts with it',
    files: [
      'common/crypto.js',
      'common/crypto_impl/symmetric_crypto.js',
      'common/crypto_impl/xmldsig.js'
    ]
  },
  'node-vault': {
    kind: 'remote',
    entry: 'remote-key-services',
    why:
      'the Vault or OpenBao transit engine as key-encryption key, and ' +
      'the KV store for secrets: loaded and its client built by the ' +
      'key-encryption key\'s door, which makes every Transit call; ' +
      'secrets.js keeps the client for the KV reads and the login',
    files: [
      'common/crypto_impl/door_kek.js'
    ]
  },
  'nodemailer': {
    kind: 'tls',
    entry: 'tls',
    why:
      'SMTP over TLS and STARTTLS (DKIM is crypto.js\'s, never ' +
      'nodemailer\'s)',
    files: [
      'common/mail_transports.ts'
    ]
  },
  'openpgp': {
    kind: 'algorithm',
    entry: 'openpgp',
    why:
      'reads a person\'s OpenPGP public key, verifies a cleartext ' +
      'signature and encrypts to it: it chooses the key, the session key ' +
      'and the cipher suite, and writes the PKESK and the encrypted data ' +
      'itself only where both are on node\'s OpenSSL (GCM, EAX, SEIPD v1 ' +
      'CFB; X25519, NIST ECDH, RSA). An X448 PKESK and a SEIPD v2 under OCB ' +
      'are written by openpgp_engine.js on OpenSSL instead',
    files: [
      'common/crypto_impl/openpgp_engine.js'
    ]
  },
  'os': { kind: 'none', why: 'no cryptography of its own' },
  'path': { kind: 'none', why: 'no cryptography of its own' },
  'perf_hooks': { kind: 'none', why: 'no cryptography of its own' },
  'pkcs11js': {
    kind: 'hsm',
    entry: 'pkcs11',
    why: 'the PKCS#11 binding a hardware security module is reached through',
    files: [
      'common/crypto_impl/door_kek.js'
    ]
  },
  'pkijs': {
    kind: 'algorithm',
    entry: 'certificate-messages',
    why:
      'CMS, OCSP, CRL, PKCS#10, RFC 3161 and certificate structures, ' +
      'verified through its Web Crypto engine',
    files: [
      'acme/acme_jws.ts',
      'admin-core/certificate_views.ts',
      'common/cert_enrollment.ts',
      'common/certificate_details.ts',
      'common/crypto.js',
      'common/crypto_impl/key_material.js',
      'common/crypto_impl/x509.js',
      'common/passkey_evidence.ts',
      'common/pki.js',
      'common/pki_revocation.js',
      'common/pqc_support.ts',
      'common/revocation_status.js',
      'est/est.ts',
      'scep/scep_cms.ts',
      'spiffe/spiffe_api.ts',
      'spiffe/spiffe_ca.ts',
      'spiffe/workload_agent.ts'
    ]
  },
  'protobufjs': { kind: 'none', why: 'no cryptography of its own' },
  'qrcode': { kind: 'none', why: 'no cryptography of its own' },
  'querystring': { kind: 'none', why: 'no cryptography of its own' },
  'readline': { kind: 'none', why: 'no cryptography of its own' },
  'sanitize-html': { kind: 'none', why: 'no cryptography of its own' },
  'scimmy': { kind: 'none', why: 'no cryptography of its own' },
  'stream': { kind: 'none', why: 'no cryptography of its own' },
  'tls': {
    kind: 'tls',
    entry: 'tls',
    why: 'TLS listeners and connections',
    files: [
      'common/audit_export.ts',
      'common/cell_channel.ts',
      'common/certificate_trust.ts',
      'common/healthcheck_probe.js',
      'common/mail_transports.ts',
      'common/malware_scan.ts',
      'common/oidc_rp.ts',
      'common/outbound_tls.ts',
      'common/outbound_tls_profiles.ts',
      'common/pki.js',
      'common/proxy_protocol.ts',
      'common/revocation_status.js',
      'common/truststores.ts',
      'persistence/knex_store.js',
      'spiffe/workload_agent.ts',
      'tls/alert_close.ts',
      'tls/tls_server.js',
      'utilities/register-remote-pep.js'
    ]
  },
  'url': { kind: 'none', why: 'no cryptography of its own' },
  'v8': { kind: 'none', why: 'no cryptography of its own' },
  'vm': { kind: 'none', why: 'no cryptography of its own' },
  'worker_threads': { kind: 'none', why: 'no cryptography of its own' },
  'yauzl': { kind: 'none', why: 'no cryptography of its own' },
  'zlib': { kind: 'none', why: 'no cryptography of its own' },
  'zod': { kind: 'none', why: 'validation' }
};

// Every file outside common/crypto.js and common/crypto_impl/ that holds
// cryptography: file: [status, why].
const OUTSIDE = {
  'acme/acme_jws.ts': ['tables',
    'parses a certificate with pkijs to read its key; the signature ' +
    'checks are crypto.js\'s'],
  'admin-core/admin_views.ts': ['tables',
    'names key algorithms and Kerberos encryption types for a console ' +
    'view'],
  'admin-core/certificate_views.ts': ['tables',
    'parses certificates with pkijs and renders names; digests are ' +
    'crypto.js\'s'],
  'admin-ui/crypto_metadata.ts': ['tables',
    'reads the engines\' algorithm tables for /admin/crypto-metadata'],
  'common/cert_enrollment.ts': ['outside',
    'generates server-made key pairs through key_material.js and ' +
    'verifies a PKCS#10 proof of possession through x509.js'],
  'common/certificate_details.ts': ['tables',
    'parses a certificate into its fields; the chain\'s signatures are ' +
    'checked through crypto.js'],
  'common/credential_signer.js': ['outside',
    'generates a credential signer\'s post-quantum key through pq_jose.js'],
  'common/healthcheck_probe.js': ['standalone',
    'the container healthcheck, a process of its own that loads no ' +
    'configuration; parses the Root it verifies TLS against'],
  'common/helpers.js': ['outside',
    'generates a realm\'s post-quantum JOSE keys through pq_jose.js'],
  'common/passkey_evidence.ts': ['outside',
    'verifies an RFC 3161 time-stamp token\'s CMS signature with pkijs'],
  'common/pki.js': ['pki-layer',
    'the certificate authority: issues and verifies through x509.js, ' +
    'key_material.js, pqc.js, pqc_x509.js and pkijs'],
  'common/pki_authoring.ts': ['pki-layer',
    'the Certificate Workbench\'s model, part of the PKI layer (rule 3aa)'],
  'common/pki_revocation.js': ['pki-layer',
    'signs CRLs and OCSP responses through x509.js and pkijs'],
  'common/pq_jose.js': ['engine',
    'the post-quantum JOSE engine crypto.js rests on'],
  'common/pq_native.js': ['engine',
    'ML-DSA, SLH-DSA and ML-KEM on node\'s OpenSSL, under pq_jose.js and ' +
    'pqc.js'],
  'common/pqc_support.ts': ['tables',
    'recognises a post-quantum key by its algorithm or OID'],
  'common/revocation_status.js': ['tables',
    'parses OCSP responses and CRLs with pkijs; their signatures are ' +
    'checked through crypto.js'],
  'common/tls_client_certificates.js': ['outside',
    'generates a TLS client certificate\'s key pair and exports it as ' +
    'PKCS#12 through key_material.js'],
  'common/web_spa_client.ts': ['browser',
    'runs in the browser: PKCE, the DPoP key and proofs, and the JARM ' +
    'signature check use Web Crypto'],
  'est/est.ts': ['tables',
    'names the key algorithms and profiles an EST request may ask for'],
  'est/est_api.ts': ['tables',
    'names key algorithms for the management API'],
  'est/est_console.ts': ['tables',
    'names key algorithms for the console'],
  'kerberos/krb5_crypto.js': ['engine',
    'the RFC 3961 engine, one of the Kerberos codecs ' +
    'tests/crypto_centralised.js exempts: AES-CBC, HMAC-SHA-1/256/384, ' +
    'PBKDF2 and random values on Web Crypto; CBC ciphertext stealing over ' +
    'Web Crypto\'s AES and n-fold in JavaScript; and etype 23\'s MD4, MD5, ' +
    'HMAC-MD5 and RC4 from the hand-written kerberos/krb5_primitives.js'],
  'kerberos/krb5_delegation.ts': ['outside',
    'encrypts and decrypts S4U tickets through krb5_crypto.js'],
  'kerberos/krb5_fast.ts': ['outside',
    'FAST armour through krb5_crypto.js'],
  'kerberos/krb5_home.ts': ['tables',
    'reads encryption types for a request homed at another cell'],
  'kerberos/krb5_kdc.js': ['outside',
    'the KDC encrypts tickets and replies through krb5_crypto.js'],
  'kerberos/krb5_person_keys.ts': ['outside',
    'derives people\'s long-term keys through krb5_crypto.js'],
  'kerberos/krb5_pkinit.ts': ['outside',
    'the PKINIT reply key\'s encryption type through krb5_crypto.js; the ' +
    'CMS and DH halves are crypto.js\'s'],
  'kerberos/krb5_principals.js': ['outside',
    'derives principals\' long-term keys through krb5_crypto.js'],
  'kerberos/krb5_service.js': ['outside',
    'the acceptor decrypts tickets through krb5_crypto.js'],
  'kerberos/krb5_tokens.ts': ['outside',
    'WS-Trust\'s Kerberos tokens through krb5_crypto.js'],
  'kerberos/krb5_trusts.ts': ['outside',
    'derives cross-realm trust keys through krb5_crypto.js'],
  'oid4vc/mdoc_authority.ts': ['outside',
    'generates the mdoc issuing authority\'s key pair through ' +
    'key_material.js'],
  'oid4vc/vc_jsonld.ts': ['outside',
    'canonicalizes documents with jsonld (RDFC-1.0 hashes blank nodes ' +
    'with SHA-256)'],
  'openbao/generate-seal.js': ['standalone',
    'makes the secret store\'s 32-byte seal key in its own container'],
  'openbao/generate-tls.js': ['standalone',
    'mints the secret store\'s listener certificate in its own container'],
  'scep/scep_cms.ts': ['tables',
    'reads SCEP\'s CMS structures with pkijs; the ciphers and key ' +
    'transport are crypto.js\'s'],
  'spiffe/spiffe_api.ts': ['tables',
    'reads certificate requests with pkijs; signatures are checked ' +
    'through crypto.js'],
  'spiffe/spiffe_ca.ts': ['outside',
    'generates X509-SVID key pairs through key_material.js'],
  'spiffe/workload_agent.ts': ['standalone',
    'the Workload API sidecar, a process of its own: its CSR key and the' +
    ' JWT-SVID checks are its own'],
  'utilities/register-remote-pep.js': ['standalone',
    'an operator\'s management API client: reads its certificate\'s key'],
  'xacml/conformance/MANIFEST.js': ['standalone',
    'the XACML conformance suite\'s SHA-256 integrity manifest, run in a ' +
    'bare checkout']
};

// ---------------------------------------------------------------------------
// WHAT IS STILL COMPUTED IN JAVASCRIPT RATHER THAN BY OPENSSL (ASVS 5.0.0
// 11.2.4, 2026-11-30). 11.2.4 asks that a cryptographic operation be
// constant time, with no short-circuit that leaks. Every operation the
// 11.2.4 assessment found on a SECRET in `@noble/curves`,
// `@noble/post-quantum` or `@noble/hashes` moved to node's OpenSSL that day
// (`pq_native.js`, `pqc.js`, `pqc_x509.js`, `openpgp_pqc.js`); this is what
// is left in JavaScript among those packages, openpgp.js and BBS, one row
// per operation. Two were found in openpgp.js the same day and moved too:
// its X448 for a classical key (the `owed` row until then;
// `openpgp_engine.js`'s `x448Pkesk()`) and its OCB, whose AES is the
// table-driven one of its bundled noble-ciphers (`ocbSeipd()`). No row is
// owed. The last three rows (2026-12-02) are not a library's: they are
// `kerberos/krb5_primitives.js`'s hand-written MD4, MD5, HMAC-MD5 and RC4,
// which Kerberos etype 23 (arcfour-hmac-md5) and S4U2Self's PA-FOR-USER
// checksum need and neither Web Crypto nor node's OpenSSL 3 default
// provider offers (the module is also bundled for the browser, so it uses
// neither). `input` says whether a secret reaches the JavaScript;
// `standing` says why it stays:
//
//   public        only public values reach it (a signature, a public key, a
//                 message being verified or hashed), so its timing tells
//                 nobody anything secret;
//   decided       rcbj decided it stays (BBS);
//   unreached     a secret reaches it, and no service path calls it — a
//                 format the service never writes, or a test's door;
//   by-design     a secret reaches it, the primitive has no secret-dependent
//                 branch or table index (Keccak), and node offers no
//                 OpenSSL door for it;
//   owed          a secret reaches it inside a library, on a service path:
//                 named here so it is not mistaken for closed;
//   legacy        a secret reaches it, in a broken algorithm a wire protocol
//                 still needs, and it runs only in development mode or, in
//                 product, behind a legacy setting an operator turns on.
//
// `tests/secret_ops_openssl.js` holds every row to that vocabulary and holds
// the source to it: no secret operation of `@noble/curves` or
// `@noble/post-quantum` is left outside these rows.
// ---------------------------------------------------------------------------
const IN_JAVASCRIPT = [
  { operation: 'ECDSA P-256/384/521 and EdDSA Ed25519/Ed448 verification ' +
      'of a composite signature\'s classical half',
    library: '@noble/curves',
    where: ['common/crypto_impl/pqc.js#tradVerify',
            'common/crypto_impl/pqc_x509.js#verifyComposite',
            'common/crypto_impl/openpgp_pqc.js#verifyComposite'],
    input: 'public', standing: 'public',
    why: 'verification reads a signature, a public key and the message; ' +
      'OpenSSL verifies every half in the other direction ' +
      '(tests/composite_ecdsa_der.js)' },
  { operation: 'SHA-256/384/512 and SHAKE256 pre-hash of the message ' +
      'under a composite signature (M\')',
    library: '@noble/hashes',
    where: ['common/crypto_impl/pqc.js#compositeMessage',
            'common/crypto_impl/pqc_x509.js#compositeMessage'],
    input: 'public', standing: 'public',
    why: 'the message signed or verified, before any key is used' },
  { operation: 'TurboSHAKE128/256 (HPKE-PQ\'s KDFs) over a KEM shared ' +
      'secret',
    library: '@noble/hashes',
    where: ['common/crypto.js#xofDerive'],
    input: 'secret', standing: 'unreached',
    why: 'development only: product refuses KDFs 0x0012 and 0x0013 before ' +
      'any secret reaches them (STS-KEYS-0281, ' +
      'mode.usesUnvalidatedImplementations(), ASVS 5.0.0 11.2.1), and no ' +
      'JWE alg this service offers names them (HPKE-0 to 16 use HKDF or ' +
      'SHAKE256), so only draft-ietf-hpke-pq\'s vectors reach them. ' +
      'OpenSSL 3.5 has no TurboSHAKE (the unreleased 4.2 does), and ' +
      'node\'s Web Crypto sponge is not an EVP_MD and is refused when ' +
      'FIPS is on. The sponge is Keccak-p[1600, 12], on 32-bit words, ' +
      'with no secret-dependent branch or table index' },
  { operation: 'the FIPS 204 / FIPS 203 expanded ML-DSA or ML-KEM private ' +
      'key from its seed (`pq_native.js` expandSecretKey())',
    library: '@noble/post-quantum',
    where: ['common/pq_native.js#expandSecretKey',
            'common/crypto_impl/pqc_x509.js#expandPrivate',
            'common/crypto_impl/pqc.js#compositeKemEntry'],
    input: 'secret', standing: 'unreached',
    why: 'only for a document whose format is the expanded key — a PKCS#8 ' +
      'in the expandedKey or both arm (no service caller names a form) ' +
      'and a composite ML-KEM key in its stored layout (generated only by ' +
      'tests); node 24.22.1 exports these keys as the seed alone. Every ' +
      'key generation, signature and decapsulation hands OpenSSL the seed' },
  { operation: 'BBS signatures and derived proofs on BLS12-381 (bbs-2023)',
    library: '@digitalbazaar/bbs-signatures',
    where: ['common/crypto_impl/bbs2023.js'],
    input: 'secret', standing: 'decided',
    why: 'rcbj\'s decision: OpenSSL has no pairing-friendly curve, and BBS ' +
      'stays in JavaScript' },
  { operation: 'MD4 of the password: Kerberos etype 23\'s ' +
      '(arcfour-hmac-md5) string-to-key, the NT hash',
    library: 'kerberos/krb5_primitives.js',
    where: ['kerberos/krb5_primitives.js#md4'],
    input: 'secret', standing: 'legacy',
    why: 'development only: product removes 23 from krb5.enctypes, so no ' +
      'RC4 key is derived there. Web Crypto has no MD4 and node\'s OpenSSL ' +
      '3 keeps it in the legacy provider. No secret-dependent branch or ' +
      'table index, but MD4 is broken, and the key it makes is unsalted' },
  { operation: 'RC4: Kerberos etype 23\'s encryption and decryption',
    library: 'kerberos/krb5_primitives.js',
    where: ['kerberos/krb5_primitives.js#rc4'],
    input: 'secret', standing: 'legacy',
    why: 'development only, as etype 23 is. NOT CONSTANT TIME: the key ' +
      'schedule and every output byte index the S-box by secret values. ' +
      'RFC 8429 deprecates RC4; Web Crypto has none and node\'s OpenSSL 3 ' +
      'keeps it in the legacy provider' },
  { operation: 'MD5 and HMAC-MD5: etype 23\'s key usage derivation, ' +
      'integrity check and checksum, and S4U2Self\'s PA-FOR-USER checksum ' +
      '(HMAC-MD5 at key usage 17 under the TGT session key, whatever its ' +
      'encryption type: [MS-SFU] 2.2.1)',
    library: 'kerberos/krb5_primitives.js',
    where: ['kerberos/krb5_primitives.js#md5',
            'kerberos/krb5_primitives.js#hmacMd5',
            'kerberos/krb5_crypto.js#hmac',
            'kerberos/krb5_kdc.js#resolveS4u'],
    input: 'secret', standing: 'legacy',
    why: 'etype 23 is development only; the PA-FOR-USER checksum runs in ' +
      'development and, in product, only with crypto.allowLegacyHashes on ' +
      '(STS-KRB-0256 otherwise). Web Crypto has no MD5, and the module ' +
      'does not use node\'s. No secret-dependent branch or table index; ' +
      'the comparison is constant time (equalConstantTime())' }
];

// The words `IN_JAVASCRIPT`'s `standing` may hold (its header says what
// each means).
const IN_JAVASCRIPT_STANDINGS = ['public', 'decided', 'unreached',
                                 'by-design', 'owed', 'legacy'];

// The markers in the documentation page between which `docs()` is written.
const DOC_FILE = path.join(__dirname, '..', '..', 'docs', 'v1.2.0',
                           'crypto-inventory.md');
const DOC_BEGIN = '<!-- crypto-inventory: begin (generated by ' +
  'node common/crypto_impl/crypto_inventory.js --docs) -->';
const DOC_END = '<!-- crypto-inventory: end -->';

// A markdown table cell: no pipe, no line break.
function cell(text) {
  log.debug("Entering cell().");
  const out = String(text).replace(/\|/g, '\\|').replace(/\s+/g, ' ');
  log.debug("Leaving cell().");
  return out;
}

// The number of calls a site's row records.
function callsOf(row) {
  log.debug("Entering callsOf().");
  let n = 0;
  Object.keys(row[1]).forEach(function (api) {
    n += row[1][api];
  });
  log.debug("Leaving callsOf().");
  return n;
}

// The reading form, from the tables above. Generated, never edited.
function docs() {
  log.debug("Entering docs().");
  const lines = [];
  const perEntry = {};
  Object.keys(ENTRIES).forEach(function (id) {
    perEntry[id] = { functions: 0, calls: 0, files: {} };
  });
  Object.keys(SITES).forEach(function (key) {
    const row = SITES[key];
    const e = perEntry[row[0]];
    e.functions += 1;
    e.calls += callsOf(row);
    e.files[key.split('#')[0]] = true;
  });
  Object.keys(ENGINE_USES).forEach(function (engine) {
    Object.keys(ENGINE_USES[engine].files).forEach(function (file) {
      perEntry[ENGINE_USES[engine].entry].files[file] = true;
    });
  });
  Object.keys(LIBRARIES).forEach(function (pkg) {
    const lib = LIBRARIES[pkg];
    if (lib.entry) {
      (lib.files || []).forEach(function (file) {
        perEntry[lib.entry].files[file] = true;
      });
    }
  });
  lines.push(DOC_BEGIN);
  lines.push('');
  lines.push('## What the service uses cryptography for');
  lines.push('');
  lines.push('| Purpose | Family | Algorithms | Call sites | Where |');
  lines.push('|---|---|---|---|---|');
  Object.keys(ENTRIES).forEach(function (id) {
    const e = ENTRIES[id];
    const p = perEntry[id];
    const files = Object.keys(p.files).sort();
    lines.push('| **' + cell(e.purpose) + '** | ' + cell(e.family) + ' | ' +
               cell(e.algorithms.join(', ')) + ' | ' +
               (p.calls ? p.calls + ' in ' + p.functions +
                (p.functions === 1 ? ' function' : ' functions') : '—') +
               ' | ' + (files.length ?
                        files.map(function (f) {
                          return '`' + f + '`';
                        }).join(', ') : '—') + ' |');
  });
  lines.push('');
  lines.push('## Libraries that perform cryptography');
  lines.push('');
  lines.push('| Package | Kind | What the service uses it for | Where |');
  lines.push('|---|---|---|---|');
  Object.keys(LIBRARIES).sort().forEach(function (pkg) {
    const lib = LIBRARIES[pkg];
    if (lib.kind === 'none') {
      return;
    }
    lines.push('| `' + pkg + '` | ' + lib.kind + ' | ' + cell(lib.why) +
               ' | ' + lib.files.map(function (f) {
                 return '`' + f + '`';
               }).join(', ') + ' |');
  });
  lines.push('');
  lines.push('Every other package the service loads performs no ' +
             'cryptography of its own: ' +
             Object.keys(LIBRARIES).sort().filter(function (pkg) {
               return LIBRARIES[pkg].kind === 'none';
             }).map(function (pkg) {
               return '`' + pkg + '`';
             }).join(', ') + '.');
  lines.push('');
  lines.push('## What is still computed in JavaScript');
  lines.push('');
  lines.push('ASVS 5.0.0 11.2.4 asks for constant-time cryptography. ' +
             'Every operation on a secret that ran in `@noble/curves`, ' +
             '`@noble/post-quantum` or `@noble/hashes` runs on node\'s ' +
             'OpenSSL since 2026-11-30, except the rows below. The last ' +
             'rows are this service\'s own hand-written Kerberos ' +
             'primitives (MD4, MD5, HMAC-MD5 and RC4), which no runtime it ' +
             'has offers. *public*: ' +
             'only public values reach it; *decided*: kept by decision; ' +
             '*unreached*: no service path calls it; *by-design*: no ' +
             'secret-dependent branch or table index, and no OpenSSL door ' +
             'in node; *owed*: still to close; *legacy*: a broken ' +
             'algorithm a protocol still needs, run only in development ' +
             'or behind a legacy setting in product.');
  lines.push('');
  lines.push('| Operation | Library | Input | Standing | Where | Why |');
  lines.push('|---|---|---|---|---|---|');
  IN_JAVASCRIPT.forEach(function (row) {
    lines.push('| ' + cell(row.operation) + ' | `' + row.library + '` | ' +
               row.input + ' | ' + row.standing + ' | ' +
               row.where.map(function (w) {
                 return '`' + w + '`';
               }).join(', ') + ' | ' + cell(row.why) + ' |');
  });
  lines.push('');
  // #2617 (ASVS 5.0.0 11.2.1): why the Kerberos AES enctypes are not a row.
  lines.push('**The Kerberos AES enctypes are composed on OpenSSL, not ' +
             'computed in JavaScript.** In `kerberos/krb5_crypto.js`, ' +
             'every AES block operation, HMAC and PBKDF2 of enctypes 17 ' +
             'to 20 runs through Web Crypto, which is OpenSSL in Node.js. ' +
             'What the module adds on top is the arrangement RFC 3961 and ' +
             'RFC 3962 define, as MIT krb5 does over its own AES: CBC ' +
             'ciphertext stealing (swapping and truncating the last two ' +
             'CBC blocks), n-fold of a public constant, and string-to-key ' +
             '(PBKDF2, then the RFC 3961 derivation). None of the three is ' +
             'a cipher or a hash of its own, and n-fold reads only public ' +
             'constants (`kerberos`, the key usage). A composition can still ' +
             'be wrong while every primitive under it is right, so ' +
             '`tests/kerberos_rfc_vectors.js` holds it to the published ' +
             'answers: ciphertext stealing, both directions, against RFC ' +
             '3962 Appendix B; string-to-key for enctypes 17 and 18 against ' +
             'RFC 3962 Appendix B; and n-fold against RFC 3961 Appendix ' +
             'A.1. Enctype 23 is the exception, in the last rows above.');
  lines.push('');
  lines.push('## Cryptography outside `common/crypto.js`');
  lines.push('');
  lines.push('| File | Standing | Why |');
  lines.push('|---|---|---|');
  Object.keys(OUTSIDE).sort().forEach(function (file) {
    lines.push('| `' + file + '` | ' + OUTSIDE[file][0] + ' | ' +
               cell(OUTSIDE[file][1]) + ' |');
  });
  lines.push('');
  lines.push(DOC_END);
  log.debug("Leaving docs().");
  return lines.join('\n');
}

// The page with its generated part replaced, or null when it has no
// markers.
function pageWith(text) {
  log.debug("Entering pageWith().");
  const begin = text.indexOf(DOC_BEGIN);
  const end = text.indexOf(DOC_END);
  if (begin < 0 || end < begin) {
    log.debug("Leaving pageWith(). No markers.");
    return null;
  }
  const out = text.slice(0, begin) + docs() +
    text.slice(end + DOC_END.length);
  log.debug("Leaving pageWith().");
  return out;
}

module.exports = {
  ENTRIES: ENTRIES,
  SITES: SITES,
  ENGINE_USES: ENGINE_USES,
  LIBRARIES: LIBRARIES,
  OUTSIDE: OUTSIDE,
  IN_JAVASCRIPT: IN_JAVASCRIPT,
  IN_JAVASCRIPT_STANDINGS: IN_JAVASCRIPT_STANDINGS,
  OUTSIDE_STATUSES: ['engine', 'pki-layer', 'standalone', 'browser',
                     'tables', 'outside'],
  LIBRARY_KINDS: ['algorithm', 'tls', 'remote', 'hsm', 'node-crypto',
                  'none'],
  DOC_FILE: DOC_FILE,
  docs: docs,
  pageWith: pageWith
};

if (require.main === module && process.argv.indexOf('--docs') >= 0) {
  const page = pageWith(fs.readFileSync(DOC_FILE, 'utf8'));
  if (page === null) {
    // error-code: none — a maintainer's generator, run by hand on a
    // checkout and never by the service; it reports to its own terminal.
    log.error('crypto_inventory: ' + DOC_FILE + ' has no markers.');
    process.exitCode = 1;
  } else {
    fs.writeFileSync(DOC_FILE, page);
    log.info('crypto_inventory: wrote ' + DOC_FILE);
  }
}
