// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: common/crypto_impl/door_kerberos.js
//
// ===========================================================================
// KERBEROS THROUGH `common/crypto.js` (#2647 P2, 2026-12-11).
//
// rcbj: "Everything passes through the crypto module." Until this file the
// Kerberos modules — the KDC, the acceptor, FAST, PKINIT, S4U, the trust and
// person-key registers, and the codecs that make GSS tokens and PAC
// signatures — each required the RFC 3961/3962/8009 engine
// (`kerberos/krb5_crypto.js`) and the hand-written primitives
// (`kerberos/krb5_primitives.js`) themselves, and called an encryption
// type's methods directly. Now `crypto.js` requires this file, this file
// requires the engine, and every Kerberos encryption, decryption, checksum,
// string-to-key, random key, random value and constant-time compare is a
// call of a function `crypto.js` exports.
//
// THE FACADE IS SHAPED BY OPERATION, NOT BY HANDING OUT THE ENGINE'S ETYPE
// OBJECT. An etype profile in `krb5_crypto.js` is an object whose METHODS
// perform the cryptography (`profile.encrypt(...)`); handing it out would
// let any caller perform cryptography outside the door by calling one, which
// is the thing the ticket ends. So:
//
//   * each OPERATION is a function taking the etype NUMBER
//     (`krb5Encrypt(etype, key, usage, plaintext)`), which looks the profile
//     up here and calls its method with the same arguments as before;
//   * what callers READ about an etype — its name, key size, checksum type
//     and size, default iteration count, RFC — is `krb5Etype(id)`, a frozen
//     DESCRIPTION with no methods, made once per etype at load;
//   * the tables (`KEY_USAGE`, the default preference order, the ids
//     performed) pass through as they are.
//
// BEHAVIOUR IS UNCHANGED, TO THE THROW. Each operation is a PLAIN function
// (not `async`) that looks the etype up synchronously and returns the
// engine's own promise: `kcrypto.etypeById(x).decrypt(...)` threw an
// unknown etype synchronously at the call site, and `krb5Decrypt(x, ...)`
// still does, so a caller that looked the etype up before its `try` (the
// acceptor, the PAC verifier) still sees the same error at the same place.
// `krb5Etype()` throws exactly what `etypeById()` threw for an id the
// engine does not perform.
//
// THE CONSTANT-TIME COMPARE IS `crypto.js`'s OWN, `bytesEqualConstantTime()`
// (the HMAC-then-compare of ASVS 11.2.4), not a Kerberos one: the codecs'
// compares (a GSS MIC, an OID prefix, an S4U checksum) are byte strings, and
// that function already answers "same bytes, length included" for them, with
// a compare whose time follows neither length. `krb5_crypto.js` keeps
// `krb5_primitives.js`'s loop for its own integrity checks, inside the
// engine.
//
// The PRF and KRB-FX-CF2 (`krb5Prf()`, `krbFxCf2()`) were `crypto.js`'s
// already (#173), written over node's OpenSSL rather than over this engine.
//
// HOT PATH: every KDC exchange makes several of these calls (a ticket, a
// reply, a PAC's three signatures). They KEEP their Entering/Leaving lines —
// one pair per operation, beside the engine's own pair per operation — and
// none of them runs inside a per-byte or per-block loop.
//
// A LEAF, as `crypto.js` must be (rule 3r): this file requires bunyan and
// the engine, and the engine requires bunyan, `krb5_primitives.js` and
// `krb5_bytes.js`, which require bunyan. Nothing here reaches `helpers.js`.
// ===========================================================================

'use strict';

const bunyan = require('bunyan');
const kcrypto = require('../../kerberos/krb5_crypto.js');

let logLevelProblem = null;
const log = bunyan.createLogger({
  name: 'door_kerberos',
  level: (function () {
    try {
      return require(String(process.env.CONFIG_FILE)).logLevel || 'info';
    } catch (e) {
      // No CONFIG_FILE resolvable here (a bare node caller). A missing log
      // level must not stop the module loading; no logger exists yet, so it
      // is reported on the line after it does.
      logLevelProblem = (e && e.message) || String(e);
      return 'info';
    }
  })()
});
if (logLevelProblem) {
  log.debug('Caught in door_kerberos log level: ' + logLevelProblem);
}

// The fields of an etype profile that describe it and perform nothing.
// `krb5Etype()` copies exactly these; a field added to the engine's profiles
// is not handed out until it is named here.
const DESCRIPTION_FIELDS = ['id', 'name', 'keyBytes', 'blockBytes',
                            'confounderBytes', 'checksumBytes',
                            'checksumType', 'defaultIterations', 'rfc',
                            'legacy'];

/**
 * One etype's description, made once at load and frozen, so a caller can
 * neither perform cryptography through it nor change what the next caller
 * reads.
 *
 * @param {any} profile - an engine etype profile
 * @returns {Readonly<Record<string, any>>} the description
 */
function describe(profile) {
  log.debug('Entering describe().');
  /** @type {Record<string, any>} */
  const out = {};
  DESCRIPTION_FIELDS.forEach(function (field) {
    out[field] = profile[field];
  });
  log.debug('Leaving describe().');
  return Object.freeze(out);
}

/** @type {Record<string, Readonly<Record<string, any>>>} */
const DESCRIPTIONS = {};
Object.keys(kcrypto.ETYPES).forEach(function (id) {
  DESCRIPTIONS[id] = describe(kcrypto.ETYPES[id]);
});

/**
 * The ids of the encryption types the engine performs, ascending.
 * @type {ReadonlyArray<number>}
 */
const KRB5_ETYPE_IDS = Object.freeze(Object.keys(kcrypto.ETYPES)
  .map(Number)
  .sort(function (a, b) {
    return a - b;
  }));

/**
 * Describes an encryption type: what a caller may read about it, and no
 * method. Throws what the engine's `etypeById()` throws for an id it does
 * not perform (DES, an unknown number).
 *
 * @param {number} id - the etype number
 * @returns {Readonly<Record<string, any>>} `{ id, name, keyBytes,
 *   blockBytes, confounderBytes, checksumBytes, checksumType,
 *   defaultIterations, rfc, legacy }`
 */
function krb5Etype(id) {
  log.debug('Entering krb5Etype(). etype=' + id);
  // The engine's lookup, for its refusal sentence; the answer is the
  // description made at load.
  const profile = kcrypto.etypeById(id);
  log.debug('Leaving krb5Etype().');
  return DESCRIPTIONS[String(profile.id)];
}

/**
 * The name of an encryption type, including the ones this engine decodes
 * but does not perform (`des-cbc-md5`), else `etype-<n>`.
 *
 * @param {number} id - the etype number
 * @returns {string} its name
 */
function krb5EtypeName(id) {
  log.debug('Entering krb5EtypeName().');
  const name = kcrypto.etypeName(id);
  log.debug('Leaving krb5EtypeName().');
  return name;
}

/**
 * Whether the engine performs an encryption type.
 *
 * @param {number|string} id - the etype number
 * @returns {boolean} true when it does
 */
function krb5IsSupportedEtype(id) {
  log.debug('Entering krb5IsSupportedEtype().');
  const out = kcrypto.isSupportedEtype(id);
  log.debug('Leaving krb5IsSupportedEtype().');
  return out;
}

/**
 * Encrypts under an etype's RFC 3961 profile, keyed by a key usage.
 *
 * @param {number} etype - the etype number
 * @param {Uint8Array} key - the base key
 * @param {number} usage - the key usage (`KRB5_KEY_USAGE`)
 * @param {Uint8Array} plaintext - what to encrypt
 * @returns {Promise<Uint8Array>} the ciphertext, checksum included
 */
function krb5Encrypt(etype, key, usage, plaintext) {
  log.debug('Entering krb5Encrypt(). etype=' + etype + ', usage=' + usage);
  const profile = kcrypto.etypeById(etype);
  log.debug('Leaving krb5Encrypt().');
  return profile.encrypt(key, usage, plaintext);
}

/**
 * Decrypts and checks the integrity of an etype's ciphertext; rejects with
 * the engine's "integrity check failed" when it does not verify.
 *
 * @param {number} etype - the etype number
 * @param {Uint8Array} key - the base key
 * @param {number} usage - the key usage (`KRB5_KEY_USAGE`)
 * @param {Uint8Array} ciphertext - what to decrypt
 * @returns {Promise<Uint8Array>} the plaintext
 */
function krb5Decrypt(etype, key, usage, ciphertext) {
  log.debug('Entering krb5Decrypt(). etype=' + etype + ', usage=' + usage);
  const profile = kcrypto.etypeById(etype);
  log.debug('Leaving krb5Decrypt().');
  return profile.decrypt(key, usage, ciphertext);
}

/**
 * An etype's keyed checksum (RFC 3961 get_mic) over a message.
 *
 * @param {number} etype - the etype number whose checksum type is used
 * @param {Uint8Array} key - the base key
 * @param {number} usage - the key usage
 * @param {Uint8Array} message - what the checksum covers
 * @returns {Promise<Uint8Array>} the checksum
 */
function krb5Checksum(etype, key, usage, message) {
  log.debug('Entering krb5Checksum(). etype=' + etype + ', usage=' + usage);
  const profile = kcrypto.etypeById(etype);
  log.debug('Leaving krb5Checksum().');
  return profile.checksum(key, usage, message);
}

/**
 * Checks an etype's keyed checksum over a message, in constant time.
 *
 * @param {number} etype - the etype number
 * @param {Uint8Array} key - the base key
 * @param {number} usage - the key usage
 * @param {Uint8Array} message - what the checksum covers
 * @param {Uint8Array} given - the checksum presented
 * @returns {Promise<boolean>} true when it verifies
 */
function krb5VerifyChecksum(etype, key, usage, message, given) {
  log.debug('Entering krb5VerifyChecksum(). etype=' + etype);
  const profile = kcrypto.etypeById(etype);
  log.debug('Leaving krb5VerifyChecksum().');
  return profile.verifyChecksum(key, usage, message, given);
}

/**
 * An etype's string-to-key: PBKDF2 and the RFC 3962 or RFC 8009 derivation
 * for AES, the unsalted NT hash for etype 23.
 *
 * @param {number} etype - the etype number
 * @param {string} password - the password
 * @param {Uint8Array} salt - the salt (ignored by etype 23)
 * @param {unknown} [params] - the 4-byte s2kparams (an iteration count),
 *   or null for the etype's default
 * @returns {Promise<Uint8Array>} the long-term key
 */
function krb5StringToKey(etype, password, salt, params) {
  log.debug('Entering krb5StringToKey(). etype=' + etype);
  const profile = kcrypto.etypeById(etype);
  log.debug('Leaving krb5StringToKey().');
  return profile.stringToKey(password, salt, params);
}

/**
 * Random bytes from the engine's source (Web Crypto's getRandomValues).
 *
 * @param {number} n - how many
 * @returns {Uint8Array} the bytes
 */
function krb5RandomBytes(n) {
  log.debug('Entering krb5RandomBytes(). n=' + n);
  const out = kcrypto.randomBytes(n);
  log.debug('Leaving krb5RandomBytes().');
  return out;
}

/**
 * A fresh random key of an etype's key size: random-to-key, which for
 * every etype the engine performs is the identity over `keyBytes` random
 * bytes (RFC 3962 section 6, RFC 8009 section 3, RFC 4757).
 *
 * @param {number} etype - the etype number
 * @returns {Uint8Array} the key
 */
function krb5RandomKey(etype) {
  log.debug('Entering krb5RandomKey(). etype=' + etype);
  const profile = kcrypto.etypeById(etype);
  const key = kcrypto.randomBytes(profile.keyBytes);
  log.debug('Leaving krb5RandomKey().');
  return key;
}

module.exports = {
  KRB5_KEY_USAGE: kcrypto.KEY_USAGE,
  KRB5_DEFAULT_ETYPE_PREFERENCE: kcrypto.DEFAULT_ETYPE_PREFERENCE,
  KRB5_ETYPE_IDS: KRB5_ETYPE_IDS,
  krb5Etype: krb5Etype,
  krb5EtypeName: krb5EtypeName,
  krb5IsSupportedEtype: krb5IsSupportedEtype,
  krb5Encrypt: krb5Encrypt,
  krb5Decrypt: krb5Decrypt,
  krb5Checksum: krb5Checksum,
  krb5VerifyChecksum: krb5VerifyChecksum,
  krb5StringToKey: krb5StringToKey,
  krb5RandomBytes: krb5RandomBytes,
  krb5RandomKey: krb5RandomKey
};
