// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
// File: openpgp_engine.js
//
// ---------------------------------------------------------------------------
// THE OpenPGP ENGINE (#1955 P6, rcbj's decision D3: wrap openpgp.js).
//
// RFC 9580 (v6 keys) and RFC 4880 (v4 keys) as far as this service needs
// them: read a PUBLIC key, describe it, verify a cleartext signature by it,
// and encrypt a message to it. It is the mechanism; `common/crypto.js`
// section 19 is the policy — which algorithms are acceptable, what a
// registration challenge must say, and how fresh a signature must be — and
// is the only file that requires this one (`tests/crypto_centralised.js`).
//
// **IT NEVER HOLDS A PRIVATE KEY.** `readPublicKey()` refuses an armored or
// binary block that is a secret key, so a person who pastes the wrong export
// is told so rather than having their secret key stored on their entry.
//
// **EVERY CALL IS GIVEN THIS ENGINE'S OWN openpgp.js CONFIG** (`config()`,
// one frozen object built at the first call), never the library's global
// one, so nothing here changes or depends on how another caller of the
// library in the same process set it. Every `readKeys()`, `verify()`,
// `encrypt()`, `generateSessionKey()`, `encryptSessionKey()`,
// `readMessage()`, `readCleartextMessage()` and `armor()`, and every key
// method that takes one (`getSigningKey()`, `getEncryptionKey()`,
// `isRevoked()`, `getPrimarySelfSignature()`, a user's `verify()`), is
// passed it. Until 2026-12-02 this paragraph said so and no call did: each
// ran on `openpgp.config`, the library's mutable global. What it sets is
// the library's defaults written out, so a library upgrade that changes a
// default does not change this service, and:
//
//   * `minRSABits` 3072, `crypto.js`'s `OPENPGP_MIN_RSA_BITS`, the floor the
//     allow list never goes under: the library refuses a shorter RSA key
//     for any signature it verifies or message it encrypts. A realm's
//     higher minimum is still `crypto.js`'s question, asked of what
//     `describeKey()` answers; so that a refusal names the realm's rule
//     rather than the library's, `describeKey()` alone reads with no RSA
//     floor (`describeConfig()`), and every key it lists is judged by that
//     rule before anything is stored.
//   * no MD5 or RIPEMD-160 anywhere, and no SHA-1 in a MESSAGE signature
//     (`rejectMessageHashAlgorithms`): a proof of possession signed over
//     SHA-1 is refused, a v4 key's old SHA-1 self-signature is not.
//   * no ElGamal or DSA key (`rejectPublicKeyAlgorithms`, RFC 9580 section
//     9.1), no secp256k1.
//   * no unauthenticated message or stream, no decryption with a signing
//     key, no verification with a reformatted key, no key without key
//     flags, the message grammar enforced and a malformed packet refused.
//   * no compression (`ocbSeipd()` reads it from here, not from the
//     library), and no version or comment line in what is armored.
//
// Requires `openpgp` and nothing of this service: a leaf, as every engine in
// this directory is.
// ---------------------------------------------------------------------------

'use strict';

const bunyan = require('bunyan');

const log = bunyan.createLogger({
  name: 'openpgp_engine',
  level: process.env.STS_LOG_LEVEL || 'info'
});

// The error-code table, a leaf, loaded at the first refusal that needs it.
let codes = null;

/**
 * The error-code table, loaded at first use.
 *
 * @returns the module
 */
function errorCodes() {
  log.debug("Entering errorCodes().");
  if (!codes) {
    codes = require('../error_codes');
  }
  log.debug("Leaving errorCodes().");
  return codes;
}

// openpgp.js is about a megabyte of JavaScript, and a request worker that
// never sees an OpenPGP key has no use for it: loaded at the first call.
let library = null;

/** The smallest RSA key the engine lets openpgp.js use: `crypto.js`'s
 * `OPENPGP_MIN_RSA_BITS` (tests/openpgp_keys.js holds the two equal). */
const CryptoImplProperties = require('./properties');
const MIN_RSA_BITS = CryptoImplProperties.MIN_RSA_BITS;

// The two configs (the header), built once at the first call: the
// library's enums are needed to write them.
let engineConfig = null;
let describingConfig = null;

/**
 * The openpgp.js module, loaded at first use.
 *
 * @returns the module
 */
function openpgp() {
  log.debug("Entering openpgp().");
  if (!library) {
    library = require('openpgp');
  }
  log.debug("Leaving openpgp().");
  return library;
}

/**
 * This engine's openpgp.js config: every default of the library written
 * out, with the policy the header lists over it. Frozen, built once.
 *
 * @returns the config
 */
function config() {
  log.debug("Entering config().");
  if (!engineConfig) {
    const lib = openpgp();
    const e = lib.enums;
    // A copy of the defaults, taken before anything here could have run a
    // call: a key method reads every member, so a partial config will not
    // do, and the copy is never the library's own object.
    engineConfig = Object.freeze(Object.assign({}, lib.config, {
      minRSABits: MIN_RSA_BITS,
      rejectHashAlgorithms: new Set([e.hash.md5, e.hash.ripemd]),
      rejectMessageHashAlgorithms: new Set([e.hash.md5, e.hash.ripemd,
                                            e.hash.sha1]),
      rejectPublicKeyAlgorithms: new Set([e.publicKey.elgamal,
                                          e.publicKey.dsa]),
      rejectCurves: new Set([e.curve.secp256k1]),
      allowUnauthenticatedMessages: false,
      allowUnauthenticatedStream: false,
      allowInsecureDecryptionWithSigningKeys: false,
      allowInsecureVerificationWithReformattedKeys: false,
      allowMissingKeyFlags: false,
      enforceGrammar: true,
      ignoreMalformedPackets: false,
      enableParsingV5Entities: false,
      parseAEADEncryptedV4KeysAsLegacy: false,
      preferredCompressionAlgorithm: e.compression.uncompressed,
      aeadChunkSizeByte: 12,
      showVersion: false,
      showComment: false
    }));
  }
  log.debug("Leaving config().");
  return engineConfig;
}

/**
 * The config `describeKey()` reads with: the engine's, with no RSA floor, so
 * that every RSA key of a key is listed and judged by the realm's rule in
 * `crypto.js` rather than left out by the library's (the header).
 *
 * @returns the config
 */
function describeConfig() {
  log.debug("Entering describeConfig().");
  if (!describingConfig) {
    describingConfig = Object.freeze(Object.assign({}, config(),
                                                   { minRSABits: 0 }));
  }
  log.debug("Leaving describeConfig().");
  return describingConfig;
}

/**
 * The library's version, for the console's crypto metadata.
 *
 * @returns the version string, or '' when it cannot be read
 */
function libraryVersion() {
  log.debug("Entering libraryVersion().");
  let out = '';
  try {
    out = String(require('openpgp/package.json').version || '');
  } catch (e) {
    log.debug("Caught in libraryVersion(): " + ((e && e.message) || e));
    // The package does not export its manifest under every resolver; the
    // config's version string says the same.
    try {
      out = String(openpgp().config.versionString || '')
        .replace(/^OpenPGP\.js v?/, '');
    } catch (e2) {
      log.debug("Caught in libraryVersion(): " + ((e2 && e2.message) || e2));
      out = '';
    }
  }
  log.debug("Leaving libraryVersion(). " + out);
  return out;
}

/**
 * Reads ONE public key, armored or binary. Refuses a secret key and a block
 * holding more than one key.
 *
 * @param input - the armored text, or the binary packets
 * @returns `{ ok: true, key }` or `{ ok: false, reason, why }`, `reason`
 *   one of `unreadable`, `secret`, `several`
 */
async function readPublicKey(input) {
  log.debug("Entering readPublicKey().");
  const lib = openpgp();
  let keys = [];
  try {
    if (typeof input === 'string') {
      keys = await lib.readKeys({ armoredKeys: input, config: config() });
    } else {
      keys = await lib.readKeys({ binaryKeys: new Uint8Array(input),
                                  config: config() });
    }
  } catch (e) {
    log.debug("Caught in readPublicKey(): " + ((e && e.message) || e));
    // A secret key's armor reads as one too; the library says which.
    const text = String((e && e.message) || e);
    log.debug("Leaving readPublicKey(). Unreadable.");
    return { ok: false, reason: /private|secret/i.test(text) ? 'secret'
                                                               : 'unreadable',
             why: text };
  }
  if (keys.length !== 1) {
    log.debug("Leaving readPublicKey(). " + keys.length + " keys.");
    return { ok: false, reason: keys.length ? 'several' : 'unreadable',
             why: keys.length + ' keys' };
  }
  if (keys[0].isPrivate()) {
    log.debug("Leaving readPublicKey(). A secret key.");
    return { ok: false, reason: 'secret', why: 'a secret key' };
  }
  log.debug("Leaving readPublicKey().");
  return { ok: true, key: keys[0] };
}

/**
 * One key packet's algorithm, as the policy reads it.
 *
 * @param packet - a key or subkey object of the library
 * @returns `{ algorithm, curve, bits }`
 */
function algorithmOf(packet) {
  log.debug("Entering algorithmOf().");
  const info = packet.getAlgorithmInfo() || {};
  log.debug("Leaving algorithmOf().");
  return { algorithm: String(info.algorithm || ''),
           curve: String(info.curve || ''),
           bits: Number(info.bits || 0) };
}

/**
 * Whether a call that may throw answered; its answer or null.
 *
 * @param fn - the call
 * @returns the answer, or null when it threw
 */
async function quietly(fn) {
  log.debug("Entering quietly().");
  try {
    const out = await fn();
    log.debug("Leaving quietly().");
    return out;
  } catch (e) {
    log.debug("Caught in quietly(): " + ((e && e.message) || e));
    // The library answers "no such key" by throwing; to a description that
    // is an absent member, not a failure.
    log.debug("Leaving quietly(). Threw.");
    return null;
  }
}

/**
 * Describes a public key as of an instant: its fingerprint and version, the
 * algorithms of the primary key and of each subkey, the key the library
 * would sign and encrypt with, the user ids and their addresses, and
 * whether it is revoked or expired.
 *
 * @param key - a key `readPublicKey()` answered
 * @param at - the instant (a Date)
 * @returns the description
 */
async function describeKey(key, at) {
  log.debug("Entering describeKey().");
  const date = at instanceof Date ? at : new Date();
  const described = describeConfig();
  const revoked = !!(await quietly(function () {
    return key.isRevoked(null, null, date, described);
  }));
  const expiry = await quietly(function () {
    return key.getExpirationTime(undefined, described);
  });
  const expiresAt = expiry instanceof Date ? expiry.toISOString() : '';
  const signing = await quietly(function () {
    return key.getSigningKey(null, date, undefined, described);
  });
  const encryption = await quietly(function () {
    return key.getEncryptionKey(null, date, undefined, described);
  });
  // EVERY KEY OF IT THAT WOULD SIGN OR BE ENCRYPTED TO, not only the one
  // the library prefers today: the preferred encryption subkey changes as
  // subkeys expire or are added, and a cleartext may be signed by any
  // valid signing subkey. Each is judged at `date`, or at its own creation
  // when that is later, so a subkey dated ahead is judged as it will be.
  const signingKeys = [];
  const encryptionKeys = [];
  for (const candidate of [key].concat(key.subkeys)) {
    const created = candidate.getCreationTime();
    const when = created instanceof Date && created.getTime() > date.getTime()
      ? created : date;
    const id = candidate.getKeyID();
    const signer = await quietly(function () {
      return key.getSigningKey(id, when, undefined, described);
    });
    const recipient = await quietly(function () {
      return key.getEncryptionKey(id, when, undefined, described);
    });
    const one = Object.assign({
      fingerprint: candidate.getFingerprint().toLowerCase() },
      algorithmOf(candidate));
    if (signer) {
      signingKeys.push(one);
    }
    if (recipient) {
      encryptionKeys.push(one);
    }
  }
  const users = [];
  for (const user of key.users) {
    if (!user.userID) {
      continue;
    }
    const valid = !!(await quietly(function () {
      return user.verify(date, described);
    }));
    users.push({ text: String(user.userID.userID || ''),
                 email: String(user.userID.email || ''),
                 valid: valid });
  }
  const out = {
    fingerprint: key.getFingerprint().toLowerCase(),
    keyId: key.getKeyID().toHex().toLowerCase(),
    version: Number(key.keyPacket.version),
    created: key.getCreationTime().toISOString(),
    primary: algorithmOf(key),
    subkeys: key.subkeys.map(function (sub) {
      return Object.assign({ fingerprint: sub.getFingerprint().toLowerCase() },
                           algorithmOf(sub));
    }),
    signing: signing ? Object.assign({
      fingerprint: signing.getFingerprint().toLowerCase(),
      keyId: signing.getKeyID().toHex().toLowerCase() }, algorithmOf(signing))
      : null,
    encryption: encryption ? Object.assign({
      fingerprint: encryption.getFingerprint().toLowerCase(),
      keyId: encryption.getKeyID().toHex().toLowerCase() },
      algorithmOf(encryption)) : null,
    signingKeys: signingKeys,
    encryptionKeys: encryptionKeys,
    users: users,
    revoked: revoked,
    expiresAt: expiresAt,
    expired: !!(expiry instanceof Date && expiry.getTime() <= date.getTime()),
    // Whether `encryptTo()` writes a v2 SEIPD (AEAD) to it: ASVS 11.3.5.
    aead: await advertisesSeipdV2(key, date, described)
  };
  log.debug("Leaving describeKey(). " + out.fingerprint);
  return out;
}

/**
 * The key's public packets, armored — what is stored and what the Web Key
 * Directory answers (as binary, `binaryOf()`).
 *
 * @param key - a public key
 * @returns the armored text
 */
function armor(key) {
  log.debug("Entering armor().");
  log.debug("Leaving armor().");
  return key.armor(config());
}

/**
 * The key's public packets, binary.
 *
 * @param key - a public key
 * @returns the bytes
 */
function binaryOf(key) {
  log.debug("Entering binaryOf().");
  log.debug("Leaving binaryOf().");
  return Buffer.from(key.write());
}

/**
 * Verifies a cleartext-signed message (`gpg --clearsign`) by a key: the
 * signature must be made by a signing-capable key of it, valid at `at`.
 *
 * @param signedText - the whole armored cleartext message
 * @param key - the public key
 * @param at - the instant the key's validity is judged at (a Date)
 * @returns `{ ok: true, text, signer: { fingerprint, keyId, algorithm,
 *   curve, bits }, created }` or `{ ok: false, reason, why }`, `reason` one
 *   of `unreadable`, `unsigned`, `other-key`, `bad-signature`
 */
async function verifyCleartext(signedText, key, at) {
  log.debug("Entering verifyCleartext().");
  const lib = openpgp();
  const date = at instanceof Date ? at : new Date();
  let message = null;
  try {
    message = await lib.readCleartextMessage({
      cleartextMessage: String(signedText), config: config() });
  } catch (e) {
    log.debug("Caught in verifyCleartext(): " + ((e && e.message) || e));
    log.debug("Leaving verifyCleartext(). Unreadable.");
    return { ok: false, reason: 'unreadable', why: String((e && e.message) ||
                                                          e) };
  }
  const ids = message.getSigningKeyIDs();
  const count = message.signature && message.signature.packets
    ? message.signature.packets.length : ids.length;
  if (!ids.length || !count) {
    log.debug("Leaving verifyCleartext(). No signature.");
    return { ok: false, reason: 'unsigned', why: 'no signature' };
  }
  // A PROOF OF POSSESSION CARRIES EXACTLY ONE SIGNATURE. With several, the
  // signer used to be the first issuer id that named a key of this one,
  // the proof passed if ANY signature verified, and the creation time was
  // read from the first: three answers that could come from three
  // different signatures, one of them a stranger's.
  if (count !== 1) {
    log.debug("Leaving verifyCleartext(). " + count + " signatures.");
    return { ok: false, reason: 'several',
             why: 'the message carries ' + count + ' signatures; a proof ' +
               'of possession carries exactly one' };
  }
  // THE SIGNER MUST BE A SIGNING-CAPABLE KEY OF THIS ONE, valid now: asked
  // of the key by the signature's issuer id before the signature is
  // checked, so a signature by a revoked or encryption-only subkey is
  // refused as that rather than as a bad signature.
  let signer = null;
  for (const id of ids) {
    signer = await quietly(function () {
      return key.getSigningKey(id, date, undefined, config());
    });
    if (signer) {
      break;
    }
  }
  if (!signer) {
    log.debug("Leaving verifyCleartext(). Not this key's signature.");
    return { ok: false, reason: 'other-key',
             why: 'signed by ' + ids.map(function (id) {
               return id.toHex();
             }).join(', ') + ', which is no signing key of this one' };
  }
  let result = null;
  try {
    result = await lib.verify({ message: message, verificationKeys: key,
                                date: date, expectSigned: true,
                                config: config() });
  } catch (e) {
    log.debug("Caught in verifyCleartext(): " + ((e && e.message) || e));
    log.debug("Leaving verifyCleartext(). Did not verify.");
    return { ok: false, reason: 'bad-signature',
             why: String((e && e.message) || e) };
  }
  // THE SIGNER AND THE CREATION TIME COME FROM THE SIGNATURE THAT VERIFIED,
  // and it must be the one made by the signing key named above.
  const first = result.signatures.length === 1 ? result.signatures[0] : null;
  let created = '';
  try {
    if (!first || !(await first.verified) ||
        !first.keyID.equals(signer.getKeyID())) {
      // error-code: none — the caller marks the refusal with its own code.
      throw new Error('the verified signature is not the named signer\'s');
    }
    const signature = await first.signature;
    const packet = signature.packets[0];
    created = packet && packet.created ? packet.created.toISOString() : '';
  } catch (e) {
    log.debug("Caught in verifyCleartext(): " + ((e && e.message) || e));
    log.debug("Leaving verifyCleartext(). Did not verify.");
    return { ok: false, reason: 'bad-signature',
             why: String((e && e.message) || e) };
  }
  log.debug("Leaving verifyCleartext(). Verified.");
  return {
    ok: true,
    text: String(result.data),
    signer: Object.assign({
      fingerprint: signer.getFingerprint().toLowerCase(),
      keyId: signer.getKeyID().toHex().toLowerCase() }, algorithmOf(signer)),
    created: created
  };
}

/**
 * WHETHER MAIL ENCRYPTED TO THIS KEY IS AEAD-PROTECTED (ASVS 5.0.0 11.3.5):
 * whether the key advertises SEIPD version 2 (RFC 9580 section 5.13.2) in
 * the Features subpacket (section 5.2.3.32) of its primary self-signature.
 *
 * `encryptTo()` below leaves the choice to openpgp.js, which writes a v2
 * SEIPD (AEAD) only when EVERY recipient key advertises it, and a v1 SEIPD
 * (CFB with the modification detection code) otherwise —
 * `getPreferredCipherSuite()` in the library's `key/helper.js`. This asks
 * the same question the same way: the self-signature the library reads is
 * `getPrimarySelfSignature()`'s — a v6 key's direct-key signature, a v4
 * key's primary user's self-certification — and the bit is the library's
 * own `enums.features.seipdv2`. So what a page says and what mail gets are
 * one answer. A key whose self-signature cannot be read answers false: the
 * library would not write v2 to it either.
 *
 * @param key - a key `readPublicKey()` answered
 * @param at - the instant the self-signature is chosen at (a Date)
 * @param withConfig - the config to read with; the engine's when omitted
 * @returns true when a message encrypted to it alone is a v2 SEIPD
 */
async function advertisesSeipdV2(key, at, withConfig) {
  log.debug("Entering advertisesSeipdV2().");
  const lib = openpgp();
  const date = at instanceof Date ? at : new Date();
  const signature = await quietly(function () {
    return key.getPrimarySelfSignature(date, undefined,
                                       withConfig || config());
  });
  const features = signature && signature.features;
  const out = !!(features && features.length &&
                 (features[0] & lib.enums.features.seipdv2));
  log.debug("Leaving advertisesSeipdV2(). " + out);
  return out;
}

/**
 * Encrypts bytes to a key's encryption key, as a binary OpenPGP message
 * (what RFC 3156's `application/octet-stream` part carries, armored by the
 * caller — `armorMessage()`).
 *
 * **Every choice is openpgp.js's** — the key it encrypts to, the session
 * key and the cipher suite (`generateSessionKey()`: SEIPD v2 with an AEAD
 * only when the key advertises it, `getPreferredCipherSuite()`) — and so is
 * the message, except two parts whose cryptography openpgp.js 6.3.2 does
 * in JavaScript that is not constant time (ASVS 5.0.0 11.2.4, rcbj's
 * decisions of 2026-11-30), which are written here on node's OpenSSL:
 *
 *   * the PKESK of a CLASSICAL X448 key (RFC 9580 algorithm 26), whose
 *     ephemeral key the library makes with its bundled `@noble/curves`
 *     x448 (`x448Pkesk()`; its X25519 and NIST ECDH are Web Crypto);
 *   * a v2 SEIPD under OCB, whose AES the library computes with the
 *     table-driven AES of its bundled noble-ciphers (`OCB()` builds on
 *     `cbc()`); `openpgp_pqc.js`'s `encryptSeipd()` seals it on node's
 *     `aes-*-ocb`, at the session key's AES size and the library's chunk
 *     size. GCM and EAX are node's in the library already, and so is a v1
 *     SEIPD's CFB, so those are the library's as they were.
 *
 * The PKESK of any other key is the library's own `encryptSessionKey()`
 * under the same session key. A message assembled here is read back by
 * openpgp.js before it is armored, so a layout it would not read is
 * refused here rather than sent.
 *
 * @param data - the bytes (a Buffer or Uint8Array)
 * @param key - the public key
 * @param at - the instant the key's validity is judged at (a Date)
 * @returns the armored message
 */
async function encryptTo(data, key, at) {
  log.debug("Entering encryptTo().");
  const lib = openpgp();
  const date = at instanceof Date ? at : new Date();
  // The key openpgp.js would encrypt to. A key it would refuse is left to
  // `encrypt()` below, which refuses it with the library's own sentence.
  const chosen = await quietly(function () {
    return key.getEncryptionKey(undefined, date, undefined, config());
  });
  const sessionKey = chosen ? await quietly(function () {
    return lib.generateSessionKey({ encryptionKeys: key, date: date,
                                    config: config() });
  }) : null;
  const x448 = !!(chosen && chosen.keyPacket &&
                  chosen.keyPacket.algorithm === lib.enums.publicKey.x448);
  const ocb = !!(sessionKey && sessionKey.aeadAlgorithm === 'ocb');
  if (!sessionKey || (!x448 && !ocb)) {
    // The session key asked for only to see the suite is not used: the
    // library makes its own. Zeroed before it goes.
    if (sessionKey && sessionKey.data) {
      sessionKey.data.fill(0);
    }
    const message = await lib.createMessage({ binary: new Uint8Array(data) });
    const out = await lib.encrypt({
      message: message, encryptionKeys: key, date: date, format: 'armored',
      config: config() });
    log.debug("Leaving encryptTo(). The library's message.");
    return String(out);
  }
  try {
    const pkesk = x448
      ? x448Pkesk(lib, chosen.keyPacket, sessionKey)
      : Buffer.from(await lib.encryptSessionKey({
        data: sessionKey.data, algorithm: sessionKey.algorithm,
        aeadAlgorithm: sessionKey.aeadAlgorithm, encryptionKeys: key,
        date: date, format: 'binary', config: config() }));
    const sealed = ocb
      ? await ocbSeipd(lib, data, sessionKey)
      : Buffer.from(await lib.encrypt({
        message: await lib.createMessage({ binary: new Uint8Array(data) }),
        sessionKey: sessionKey, date: date, format: 'binary',
        config: config() }));
    const binary = Buffer.concat([pkesk, sealed]);
    // Read back, so a layout openpgp.js would not read is refused here.
    const read = await lib.readMessage({
      binaryMessage: new Uint8Array(binary), config: config() });
    if (!read || read.packets.length !== 2) {
      log.debug("Leaving encryptTo(). Did not read back.");
      // error-code: none — the caller (crypto.js) records its own code
      throw new Error('the message did not read back as two packets');
    }
    // Armored as `Message.armor()` armors it: a CRC-24 checksum except
    // after a v2 SEIPD (RFC 9580 section 6.1).
    const armored = lib.armor(lib.enums.armor.message,
                              new Uint8Array(binary), undefined, undefined,
                              undefined, !sessionKey.aeadAlgorithm, config());
    log.debug("Leaving encryptTo(). " + (x448 ? 'X448 PKESK' : 'PKESK') +
              (ocb ? ', OCB' : '') + " on OpenSSL.");
    return String(armored);
  } finally {
    sessionKey.data.fill(0);
  }
}

/**
 * An OpenPGP packet header in the new format (RFC 9580 section 4.2.1).
 *
 * @param tag - the packet tag
 * @param length - the body's length
 * @returns the header
 */
function packetHeader(tag, length) {
  log.debug("Entering packetHeader(). " + tag);
  const first = Buffer.from([0xc0 | tag]);
  let len;
  if (length < 192) {
    len = Buffer.from([length]);
  } else if (length < 8384) {
    const v = length - 192;
    len = Buffer.from([(v >> 8) + 192, v & 0xff]);
  } else {
    len = Buffer.alloc(5);
    len[0] = 0xff;
    len.writeUInt32BE(length, 1);
  }
  log.debug("Leaving packetHeader().");
  return Buffer.concat([first, len]);
}

/**
 * The PKESK of a CLASSICAL X448 key (RFC 9580 algorithm 26), as openpgp.js
 * pairs it with the data packet: v6 with the key's version and fingerprint
 * beside SEIPD v2, v3 with the key ID and the cleartext symmetric algorithm
 * octet beside SEIPD v1 (sections 5.1.2, 5.1.6). The ephemeral key and the
 * wrapped session key are `openpgp_pqc.js`'s `x448SessionKey()`, on node's
 * OpenSSL.
 *
 * @param lib - openpgp.js
 * @param packet - the encryption key's packet
 * @param sessionKey - `generateSessionKey()`'s answer
 * @returns the packet, header included
 */
function x448Pkesk(lib, packet, sessionKey) {
  log.debug("Entering x448Pkesk().");
  const wrapped = require('./openpgp_pqc').x448SessionKey(
    packet.publicParams.A, sessionKey.data);
  let body;
  if (sessionKey.aeadAlgorithm) {
    const fp = Buffer.from(packet.getFingerprintBytes());
    body = Buffer.concat([
      Buffer.from([6, fp.length + 1, packet.version]), fp,
      Buffer.from([lib.enums.publicKey.x448]), wrapped.ephemeral,
      Buffer.from([wrapped.wrapped.length]), wrapped.wrapped]);
  } else {
    const symmetric = lib.enums.write(lib.enums.symmetric,
                                      sessionKey.algorithm);
    body = Buffer.concat([
      Buffer.from([3]), Buffer.from(packet.getKeyID().write()),
      Buffer.from([lib.enums.publicKey.x448]), wrapped.ephemeral,
      Buffer.from([wrapped.wrapped.length + 1, symmetric]),
      wrapped.wrapped]);
  }
  log.debug("Leaving x448Pkesk().");
  return Buffer.concat([
    packetHeader(lib.enums.packet.publicKeyEncryptedSessionKey,
                 body.length), body]);
}

/**
 * A v2 SEIPD packet under OCB, sealed on node's OpenSSL
 * (`openpgp_pqc.js`'s `encryptSeipd()`), over the literal data packet
 * openpgp.js writes for these bytes — what its `encrypt()` would have
 * sealed: no compression, as this engine's config chooses — at the
 * session key's AES size and the config's chunk size.
 *
 * @param lib - openpgp.js
 * @param data - the bytes
 * @param sessionKey - `generateSessionKey()`'s answer, OCB
 * @returns the packet, header included
 */
async function ocbSeipd(lib, data, sessionKey) {
  log.debug("Entering ocbSeipd().");
  // openpgp.js compresses before it encrypts when its configuration asks
  // and the key allows it; this path seals the literal data packet as it
  // is, so a configuration that asks is refused rather than answered with
  // a message the library would not have written. The engine's config (the
  // one `encrypt()` and `generateSessionKey()` are given) asks for none;
  // the check is what keeps the two paths one if that ever changes.
  const compression = config().preferredCompressionAlgorithm;
  if (compression !== lib.enums.compression.uncompressed) {
    const why = 'openpgp.js is configured to compress (algorithm ' +
      compression + '), and a message sealed with OCB on OpenSSL is ' +
      'written uncompressed, so none is written';
    log.error(errorCodes().tag('STS-OPENPGP-0040') + why);
    const refused = new Error(why);
    errorCodes().mark(refused, 'STS-OPENPGP-0040');
    log.debug("Leaving ocbSeipd(). Compression configured.");
    throw refused;
  }
  const message = await lib.createMessage({ binary: new Uint8Array(data) });
  const literal = Buffer.from(message.packets.write());
  const body = require('./openpgp_pqc').encryptSeipd(literal,
    sessionKey.data, {
      cipherId: lib.enums.write(lib.enums.symmetric, sessionKey.algorithm),
      chunkOctet: config().aeadChunkSizeByte
    });
  log.debug("Leaving ocbSeipd().");
  return Buffer.concat([
    packetHeader(lib.enums.packet.symEncryptedIntegrityProtectedData,
                 body.length), body]);
}

// One DER element.
function derElement(tag, parts) {
  log.debug("Entering derElement().");
  const body = Buffer.concat(parts);
  let length = Buffer.from([body.length]);
  if (body.length > 127) {
    let hex = body.length.toString(16);
    hex = hex.length % 2 ? '0' + hex : hex;
    const octets = Buffer.from(hex, 'hex');
    length = Buffer.concat([Buffer.from([0x80 | octets.length]), octets]);
  }
  log.debug("Leaving derElement().");
  return Buffer.concat([Buffer.from([tag]), length, body]);
}

// A SubjectPublicKeyInfo of an algorithm identifier's parts and a key.
function derSpki(algorithm, key) {
  log.debug("Entering derSpki().");
  log.debug("Leaving derSpki().");
  return derElement(0x30, [derElement(0x30, algorithm),
    derElement(0x03, [Buffer.from([0]), key])]);
}

const OID_RSA = Buffer.from('06092a864886f70d010101', 'hex');
const OID_EC = Buffer.from('06072a8648ce3d0201', 'hex');
const OID_ED25519 = Buffer.from('06032b6570', 'hex');
const OID_X25519 = Buffer.from('06032b656e', 'hex');

/**
 * The public key of the primary key and of each subkey as a
 * SubjectPublicKeyInfo, for comparison with a certificate's: a card's
 * attestation (#3148) is a certificate over the bare key, and an OpenPGP
 * fingerprint also covers a creation date the card's owner can change.
 *
 * @param key - a key `readPublicKey()` answered
 * @returns `[{ fingerprint, primary, spki }]`; `spki` null for an algorithm
 *   no card attests
 */
function publicKeysOf(key) {
  log.debug("Entering publicKeysOf().");
  const lib = openpgp();
  const positive = function (bytes) {
    log.debug("Entering positive().");
    let n = Buffer.from(bytes);
    while (n.length > 1 && n[0] === 0) {
      n = n.subarray(1);
    }
    log.debug("Leaving positive().");
    return derElement(0x02, n[0] & 0x80 ? [Buffer.from([0]), n] : [n]);
  };
  const out = [key].concat(key.subkeys).map(function (one) {
    const packet = one.keyPacket;
    const params = packet.publicParams || {};
    const name = lib.enums.read(lib.enums.publicKey, packet.algorithm);
    const curve = params.oid && params.oid.getName ? params.oid.getName()
                                                   : '';
    let spki = null;
    if (/^rsa/.test(name)) {
      spki = derSpki([OID_RSA, Buffer.from([5, 0])], derElement(0x30, [
        positive(params.n), positive(params.e)]));
    } else if (name === 'ed25519') {
      spki = derSpki([OID_ED25519], Buffer.from(params.A));
    } else if (name === 'x25519') {
      spki = derSpki([OID_X25519], Buffer.from(params.A));
    } else if (/^(ed|curve)25519Legacy$/.test(curve) && params.Q[0] === 0x40) {
      spki = derSpki([curve === 'ed25519Legacy' ? OID_ED25519 : OID_X25519],
                     Buffer.from(params.Q).subarray(1));
    } else if ((name === 'ecdsa' || name === 'ecdh') && params.Q[0] === 4) {
      spki = derSpki([OID_EC, derElement(0x06, [Buffer.from(params.oid.oid)])],
                     Buffer.from(params.Q));
    }
    return { fingerprint: one.getFingerprint().toLowerCase(),
             primary: one === key, spki: spki };
  });
  log.debug("Leaving publicKeysOf(). " + out.length);
  return out;
}

module.exports = {
  MIN_RSA_BITS: MIN_RSA_BITS,
  config: config,
  libraryVersion: libraryVersion,
  readPublicKey: readPublicKey,
  describeKey: describeKey,
  armor: armor,
  binaryOf: binaryOf,
  publicKeysOf: publicKeysOf,
  verifyCleartext: verifyCleartext,
  advertisesSeipdV2: advertisesSeipdV2,
  encryptTo: encryptTo
};
