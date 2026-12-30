// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: refresh_token_crypto.ts
//
// ===========================================================================
// EVERY REFRESH TOKEN IS A SIGNED JWT ENCRYPTED TO ITS OWN REALM (2026-09-12).
//
// A refresh token is the long-lived half of a grant. It was a signed JWT, and
// a signed JWT is READABLE: anybody who got hold of one — a proxy log, a
// browser's storage, a crash report — could read who it was for, which client
// holds it, the scopes, the resources, the RFC 9449 key binding and the claims
// request. None of that is the client's business either: RFC 6749 section 1.5
// makes a refresh token opaque to the client, so encrypting it takes nothing
// away from any client that follows the specification.
//
// **IT IS A NESTED JWT, RFC 7519 SECTION 11.2 — SIGNED, THEN ENCRYPTED.** The
// JWS `oauth2.ts`'s refreshToken() always made is the JWE's plaintext, and the
// JWE carries `cty: "JWT"` to say so. That order is the whole design rather
// than a detail:
//
//   * **every check the refresh grant makes is unchanged.** `open()` hands back
//     the same JWS the grant always verified, so the signature, `exp`, the
//     revocation set, RFC 9700's rotation and family bookkeeping, the DPoP and
//     certificate bindings and the client check all run on exactly what they
//     ran on before, and none of them was edited;
//   * **the token registry is unchanged** — `signJwt()` records the claims when
//     the JWS is made, before it is sealed, so /admin/tokens, the audit log and
//     a global sign-out see the same jti they always did;
//   * **and a JWE's authentication tag is not the only integrity check.** A key
//     compromise of the ENCRYPTION key alone does not let anybody mint a token,
//     because what comes out still has to verify against the signing key.
//
// **AN UNENCRYPTED REFRESH TOKEN IS REFUSED**, by decision: a plain signed JWT
// carrying `typ: "Refresh"` is one this service no longer issues, so the grant
// answers invalid_grant and introspection answers `active: false`. A client
// holding one from before the change signs in again.
//
// **EVERY ALGORITHM `common/crypto.js` IMPLEMENTS, CHOSEN BY A SETTING.**
// `oauth2.refreshTokenEncryptionAlg` and `…Enc` pick what a NEW token is sealed
// under. The realm holds a key of every kind (`helpers.js`'s
// makeRefreshTokenEncryptionKeys()), and `open()` reads which one to use off
// the token's own header — so changing the setting never strands a token
// already in a client's hands. The one algorithm refused on the way in is
// RSA1_5, which `crypto.js` does not implement at all and argues why.
//
// **THE SYMMETRIC KEY IS DERIVED, NOT STORED PER ALGORITHM.** A128KW needs
// exactly 128 bits, A256KW exactly 256, `dir` exactly the content key's size
// for its `enc`, and none of them has a key derivation of its own (RFC 7518
// section 4.4). So the realm holds one 64-byte secret and each (alg, enc) gets
// an HKDF-SHA256 key of the size it needs, with the pair in the `info` — one
// secret to generate, seal, persist and rotate, and no two algorithms sharing
// key bytes.
//
// **IT IS A LIBRARY (rule 3).** It registers no route and requires `helpers`,
// `config`, `crypto` and `error_codes`, none of which requires it back, so
// `oauth2.ts` and `admin-core/admin_actions.ts` may both require it.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape. `RefreshTokenCrypto` takes the logger, the realm key reader,
// `config`, `crypto` and `error_codes` through its constructor. The module
// still exports `kindOf`, `symmetricBytes`, `symmetricKeyFor`, `configured`,
// `isEncrypted`, `seal`, `open`, `claimsOfIssued` and `describe`, as FACADES
// over the instance the composition root builds and installs (R2); a process
// without the root builds a default one at load. The HKDF `info` label is
// unchanged byte for byte: changing it would strand every refresh token
// already issued.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import stsCrypto = require('../common/crypto');
import errorCodes = require('../common/error_codes');

// A JSON-shaped value: a key set, a JWE header, an options object.
type Json = any;

// The configured (alg, enc) pair.
interface Choice {
  alg: string;
  enc: string;
}

interface RefreshTokenCryptoDeps {
  log: typeof helpers.log;
  refreshTokenKeysFor: typeof helpers.refreshTokenKeysFor;
  // The retired sets still within their grace (#42, D7). Optional, for a
  // test's stand-in deps written before rotation.
  retiredRefreshTokenKeysFor?: (keySet?: Json) => Json[];
  config: typeof config;
  stsCrypto: typeof stsCrypto;
  errorCodes: typeof errorCodes;
}

// A256KW since 2026-10-21 (#820): see oauth2.refreshTokenEncryptionAlg.
const DEFAULT_ALG = 'A256KW';
const DEFAULT_ENC = 'A256GCM';

// NO PBES2 (ASVS 5.0.0 11.4.4). The realm's secret is 32 random bytes, which a
// password-stretching function adds nothing to, and stretching it would cost
// hundreds of thousands of PBKDF2 iterations at every refresh. A refresh token
// is opaque to its client, so no specification is involved.
function isPbes2(alg: string): boolean {
  return /^PBES2-/.test(alg);
}

/**
 * Seals every refresh token, a signed JWT, as a compact JWE to its own realm
 * (RFC 7519 section 11.2), and opens one again for the refresh grant.
 */
class RefreshTokenCrypto {
  /**
   * The key-management algorithm used when the setting names none this service
   * performs.
   */
  static readonly DEFAULT_ALG = DEFAULT_ALG;
  /**
   * The content encryption used when the setting names none this service
   * performs.
   */
  static readonly DEFAULT_ENC = DEFAULT_ENC;

  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, realm key reader, settings, crypto module and
   *   error codes this class reads
   */
  constructor(private readonly deps: RefreshTokenCryptoDeps) {
    deps.log.debug("Entering RefreshTokenCrypto.constructor().");
    deps.log.debug("Leaving RefreshTokenCrypto.constructor().");
  }

  // What the composition root passes: the deps the module built its
  // own instance from before R2, from the same imports.
  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): RefreshTokenCryptoDeps {
    helpers.log.debug("Entering RefreshTokenCrypto.defaultDeps().");
    helpers.log.debug("Leaving RefreshTokenCrypto.defaultDeps().");
    return {
      log: helpers.log,
      refreshTokenKeysFor: helpers.refreshTokenKeysFor,
      retiredRefreshTokenKeysFor: helpers.retiredRefreshTokenKeysFor,
      config: config,
      stsCrypto: stsCrypto,
      errorCodes: errorCodes
    };
  }

  // A thrown refusal carrying its error code under the Symbol `mark()` uses,
  // so a caller can mark the response with it and nothing that serialises the
  // error sees the code.
  private refusal(code: string, message: string): Error {
    const { log, errorCodes } = this.deps;
    log.debug("Entering RefreshTokenCrypto.refusal().");
    const err = new Error(message);
    err.name = 'RefreshTokenEncryptionError';
    errorCodes.mark(err, code);
    log.debug("Leaving RefreshTokenCrypto.refusal().");
    return err;
  }

  // Which of the realm's three keys an algorithm uses — or, for an ML-KEM
  // or HPKE alg (#82), 'kem': a key pair DERIVED from the realm's secret
  // for that alg (see kemKeyFor()).
  /**
   * Tells which of the realm's keys an algorithm uses.
   *
   * @param alg - a JWE key-management algorithm
   * @returns `rsa`, `ec`, `secret`, or `kem` for an ML-KEM or HPKE alg (#82)
   */
  kindOf(alg: string): string {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering RefreshTokenCrypto.kindOf().");
    if (stsCrypto.describeJweKemAlg(alg)) {
      log.debug("Leaving RefreshTokenCrypto.kindOf().");
      return 'kem';
    }
    if (/^RSA-OAEP/.test(alg)) {
      log.debug("Leaving RefreshTokenCrypto.kindOf().");
      return 'rsa';
    }
    if (/^ECDH-ES/.test(alg)) {
      log.debug("Leaving RefreshTokenCrypto.kindOf().");
      return 'ec';
    }
    log.debug("Leaving RefreshTokenCrypto.kindOf().");
    return 'secret';
  }

  // The key size a symmetric (alg, enc) pair needs, in bytes.
  /**
   * Returns the key size a symmetric algorithm pair needs.
   *
   * @param alg - the key-management algorithm
   * @param enc - the content encryption
   * @returns the size in bytes
   */
  symmetricBytes(alg: string, enc: string): number {
    const { log, stsCrypto } = this.deps;
    log.debug('Entering RefreshTokenCrypto.symmetricBytes(). alg=' + alg +
              ', enc=' + enc);
    if (alg === 'dir') {
      const spec = stsCrypto.JWE_ENCS[enc];
      if (!spec) {
        log.debug('Leaving RefreshTokenCrypto.symmetricBytes(). Unknown enc.');
        throw this.refusal('STS-OAUTH-0238',
                           'the content encryption algorithm "' + enc +
          '" is not one this service implements.');
      }
      log.debug('Leaving RefreshTokenCrypto.symmetricBytes(). The content ' +
                'key.');
      return spec.cekBytes;
    }
    if (isPbes2(alg)) {
      log.debug('Leaving RefreshTokenCrypto.symmetricBytes(). PBES2.');
      throw this.refusal('STS-OAUTH-0238', 'refresh tokens are not sealed ' +
        'with ' + alg + ': the realm\'s secret is random, so stretching it ' +
        'as a password adds nothing.');
    }
    const bits = /^A(128|192|256)(?:GCM)?KW$/.exec(alg);
    if (!bits) {
      log.debug('Leaving RefreshTokenCrypto.symmetricBytes(). Unknown alg.');
      throw this.refusal('STS-OAUTH-0238', 'the key management algorithm "' +
        alg + '" is not one this service implements.');
    }
    log.debug('Leaving RefreshTokenCrypto.symmetricBytes(). ' + bits[1] +
              ' bits.');
    return Number(bits[1]) / 8;
  }

  // The realm secret narrowed to one (alg, enc) pair. HKDF rather than a
  // slice, so two algorithms never share key bytes and the derivation is
  // one-way.
  /**
   * Derives, by HKDF-SHA256, the key one symmetric algorithm pair uses from the
   * realm's secret.
   *
   * @param secret - the realm's refresh-token secret
   * @param alg - the key-management algorithm
   * @param enc - the content encryption
   * @returns the derived key
   */
  symmetricKeyFor(secret: Json, alg: string, enc: string): Buffer {
    const { log } = this.deps;
    log.debug("Entering RefreshTokenCrypto.symmetricKeyFor().");
    const length = this.symmetricBytes(alg, enc);
    log.debug("Leaving RefreshTokenCrypto.symmetricKeyFor().");
    return stsCrypto.hkdf('sha256', Buffer.from(secret), Buffer.alloc(0),
      Buffer.from('iya-sts refresh token v1|' + alg + '|' + enc, 'utf8'),
      length);
  }

  // -------------------------------------------------------------------------
  // THE REALM'S KEY PAIR FOR AN ML-KEM OR HPKE ALG (#82): derived from the
  // realm's refresh-token secret through the KEM's own DeriveKeyPair, with
  // an input made by HKDF from the secret and the alg, as symmetricKeyFor()
  // makes a symmetric one. Nothing new is stored: the secret is already
  // persisted, sealed, shared with every process and rotated with the rest
  // of these keys, so the derived pair is all four as well, and a token
  // sealed on one node opens on another. Never published — a refresh token
  // is encrypted by this realm to itself. The kid is the secret's, with the
  // alg after it, so open() can tell another realm's or a rotated key's.
  // -------------------------------------------------------------------------
  /**
   * Derives the realm's key pair for an ML-KEM or HPKE alg from its
   * refresh-token secret (#82).
   *
   * @param keys - the realm's refresh-token keys
   * @param alg - an ML-KEM or HPKE `alg`
   * @returns `{ publicJwk, privateJwk }`
   */
  kemKeyFor(keys: Json, alg: string): Json {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering RefreshTokenCrypto.kemKeyFor(). " + alg);
    const ikm = stsCrypto.hkdf('sha256', Buffer.from(keys.secret),
      Buffer.alloc(0),
      Buffer.from('iya-sts refresh token kem v1|' + alg, 'utf8'), 64);
    const out = stsCrypto.deriveJweKemKeyPair(alg, ikm, keys.secretKid + '.' +
      alg.toLowerCase().replace(/[^a-z0-9]+/g, ''));
    log.debug("Leaving RefreshTokenCrypto.kemKeyFor().");
    return out;
  }

  // The configured algorithm pair, each checked against the table that
  // performs it. A value the table does not hold falls back to the default
  // with a line naming it, rather than failing every issuance: the settings
  // table's own enum already refuses one at every door, so this is reached
  // only by a hand-edited store, and a service that stopped issuing refresh
  // tokens over it would be the tail wagging the dog.
  /**
   * Returns the configured algorithm pair, falling back to the default with a
   * log line for a value no table performs.
   *
   * @returns `{ alg, enc }`
   */
  configured(): Choice {
    const { log, config, stsCrypto, errorCodes } = this.deps;
    log.debug('Entering RefreshTokenCrypto.configured().');
    let alg = String(config.value('oauth2.refreshTokenEncryptionAlg') ||
                     DEFAULT_ALG);
    let enc = String(config.value('oauth2.refreshTokenEncryptionEnc') ||
                     DEFAULT_ENC);
    if (stsCrypto.JWE_ALGS.indexOf(alg) === -1 || isPbes2(alg)) {
      log.warn(errorCodes.tag('STS-OAUTH-0241') +
               'oauth2.refreshTokenEncryptionAlg is "' +
               alg + '", which common/crypto.js does not implement; refresh ' +
               'tokens are being encrypted with ' + DEFAULT_ALG +
               ' instead.');
      alg = DEFAULT_ALG;
    }
    if (!stsCrypto.JWE_ENCS[enc]) {
      log.warn(errorCodes.tag('STS-OAUTH-0241') +
               'oauth2.refreshTokenEncryptionEnc is "' +
               enc + '", which common/crypto.js does not implement; refresh ' +
               'tokens are being encrypted with ' + DEFAULT_ENC +
               ' instead.');
      enc = DEFAULT_ENC;
    }
    log.debug('Leaving RefreshTokenCrypto.configured(). ' + alg + ' / ' +
              enc);
    return { alg: alg, enc: enc };
  }

  // Compact JWE: five dot-separated parts. A compact JWS has three.
  /**
   * Tells whether a token is a compact JWE (five parts) rather than a JWS.
   *
   * @param token - the presented token
   * @returns true for a compact JWE
   */
  isEncrypted(token: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering RefreshTokenCrypto.isEncrypted().");
    log.debug("Leaving RefreshTokenCrypto.isEncrypted().");
    return String(token || '').trim().split('.').length === 5;
  }

  // -------------------------------------------------------------------------
  // seal(jws) — the signed refresh token, encrypted to the ambient realm.
  //
  // `keySet` is optional and is the realm's key set where the caller already
  // has it. Throws on failure, with STS-OAUTH-0240 marked: a refresh token
  // that could not be sealed must not go out in the clear, and the token
  // endpoint answers a throw as a server error.
  // -------------------------------------------------------------------------
  /**
   * Encrypts a signed refresh token to the ambient realm.
   *
   * @param jws - the signed refresh token
   * @param keySet - the realm's key set, where the caller already has it
   * @param choice - the algorithm pair to use instead of the configured one
   * @returns the compact JWE
   * @throws an Error marked STS-OAUTH-0240 when the token cannot be sealed
   */
  seal(jws: string, keySet?: Json, choice?: Choice): string {
    const { log } = this.deps;
    log.debug('Entering RefreshTokenCrypto.seal().');
    log.debug('Leaving RefreshTokenCrypto.seal().');
    return this.sealAs(jws, 'JWT', 'a refresh token', keySet, choice);
  }

  // THE SAME SEAL FOR ANOTHER VALUE (#3426): a token's list of the clients
  // it descends from, sealed under these keys when `oauth2.sealOriginClients`
  // is on (`token_origins.ts`). Its own `cty` keeps a sealed list from ever
  // being opened as a refresh token, and a refresh token as a list.
  /**
   * Encrypts a value other than a refresh token to the ambient realm, under
   * the same keys and the same configured algorithm pair.
   *
   * @param plaintext - the value
   * @param cty - its content type, which `openValue()` is asked for
   * @returns the compact JWE
   * @throws an Error marked STS-OAUTH-0240 when it cannot be sealed
   */
  sealValue(plaintext: string, cty: string): string {
    const { log } = this.deps;
    log.debug('Entering RefreshTokenCrypto.sealValue().');
    log.debug('Leaving RefreshTokenCrypto.sealValue().');
    return this.sealAs(plaintext, cty, 'a sealed value (' + cty + ')');
  }

  /**
   * Decrypts what `sealValue()` sealed, under the realm's keys or a retired
   * set within its grace.
   *
   * @param token - the compact JWE
   * @param cty - the content type it must carry
   * @returns the value
   * @throws an Error with its code marked when it will not open or is not
   *   of that content type
   */
  openValue(token: unknown, cty: string): string {
    const { log } = this.deps;
    log.debug('Entering RefreshTokenCrypto.openValue().');
    const opened = this.openAs(String(token || '').trim());
    if (String(opened.header.cty || '') !== cty) {
      log.debug('Leaving RefreshTokenCrypto.openValue(). Another type.');
      throw this.refusal('STS-OAUTH-0239', 'the sealed value is not of ' +
        'the type asked for.');
    }
    log.debug('Leaving RefreshTokenCrypto.openValue().');
    return String(opened.plaintext);
  }

  private sealAs(plaintext: string, cty: string, what: string,
                 keySet?: Json, choice?: Choice): string {
    const { log, refreshTokenKeysFor, stsCrypto, errorCodes } = this.deps;
    log.debug('Entering RefreshTokenCrypto.sealAs().');
    const pair = choice || this.configured();
    try {
      const keys: Json = refreshTokenKeysFor(keySet);
      const kind = this.kindOf(pair.alg);
      const options: Json = { alg: pair.alg, enc: pair.enc, typ: 'JWT',
                              cty: cty };
      if (kind === 'secret') {
        options.secret = this.symmetricKeyFor(keys.secret, pair.alg,
                                              pair.enc);
        // Named so that `open()` can tell a token sealed under ANOTHER
        // realm's secret from a corrupt one. `encryptJweCompact()` copies a
        // `jwk.kid` into the header and uses `secret` as the key for these
        // algorithms.
        options.jwk = { kid: keys.secretKid };
      } else if (kind === 'kem') {
        options.jwk = this.kemKeyFor(keys, pair.alg).publicJwk;
      } else {
        options.jwk = keys[kind].publicJwk;
      }
      const compact = stsCrypto.encryptJweCompact(plaintext, options);
      log.debug('Leaving RefreshTokenCrypto.sealAs(). ' + pair.alg + ' / ' +
                pair.enc);
      return compact;
    } catch (e) {
      log.debug("Caught in RefreshTokenCrypto.sealAs(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-OAUTH-0240') + what + ' could ' +
                'not be encrypted ' +
                'with ' + pair.alg + ' / ' + pair.enc + ', so none ' +
                'was issued: ' + e.message);
      log.debug('Leaving RefreshTokenCrypto.sealAs(). It failed.');
      throw errorCodes.mark(e, 'STS-OAUTH-0240');
    }
  }

  // -------------------------------------------------------------------------
  // open(token) — the signed JWT inside an encrypted refresh token.
  //
  // It DECRYPTS and does not verify: the caller verifies what comes back
  // exactly as it verified a refresh token before this module existed. Every
  // refusal is thrown with its code marked, and its message is written to be
  // the `error_description` the refresh grant sends — it names the condition
  // and never a key.
  // -------------------------------------------------------------------------
  /**
   * Decrypts a refresh token to the signed JWT inside it, which the caller then
   * verifies. It does not verify.
   *
   * @param token - the presented refresh token
   * @param keySet - the realm's key set, where the caller already has it
   * @returns the inner JWS
   * @throws an Error with its code marked, whose message is fit for the refresh
   *   grant's `error_description`, for a token that is not encrypted or will
   *   not open
   */
  open(token: unknown, keySet?: Json): string {
    const { log } = this.deps;
    log.debug('Entering RefreshTokenCrypto.open().');
    const text = String(token || '').trim();
    if (text.split('.').length === 3) {
      log.debug('Leaving RefreshTokenCrypto.open(). An unencrypted JWT.');
      throw this.refusal('STS-OAUTH-0237', 'refresh tokens issued by this ' +
        'service are encrypted, and this one is not; sign in again to get a ' +
        'new one.');
    }
    const opened = this.openAs(text, keySet);
    if (String(opened.header.cty || '').toUpperCase() !== 'JWT' ||
        String(opened.plaintext).split('.').length !== 3) {
      log.debug('Leaving RefreshTokenCrypto.open(). Not a nested JWT.');
      throw this.refusal('STS-OAUTH-0239', 'the refresh token decrypted to ' +
        'something that is not a signed JWT.');
    }
    log.debug('Leaving RefreshTokenCrypto.open(). ' +
              String(opened.header.alg) + ' / ' + String(opened.header.enc));
    return String(opened.plaintext);
  }

  // The decryption both `open()` and `openValue()` stand on: the header's
  // kid names the current key set or a retired one within its grace.
  private openAs(text: string, keySet?: Json): Json {
    const { log, refreshTokenKeysFor, stsCrypto, errorCodes } = this.deps;
    log.debug('Entering RefreshTokenCrypto.openAs().');
    const parts = text.split('.');
    if (parts.length !== 5) {
      log.debug('Leaving RefreshTokenCrypto.openAs(). Not a JWE.');
      throw this.refusal('STS-OAUTH-0238', 'the refresh token is not a ' +
        'token this service issued.');
    }
    let header: Json;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url')
                                .toString('utf8'));
    } catch (e) {
      log.debug("Caught in RefreshTokenCrypto.openAs(): " +
                ((e && e.message) || e));
      log.debug('Leaving RefreshTokenCrypto.openAs(). The header is not ' +
                'JSON.');
      throw this.refusal('STS-OAUTH-0238', 'the refresh token is not a ' +
        'token this service issued.');
    }
    const alg = String(header.alg || '');
    const enc = String(header.enc || '');
    let keys: Json;
    try {
      keys = refreshTokenKeysFor(keySet);
    } catch (e) {
      log.debug("Caught in RefreshTokenCrypto.openAs(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-OAUTH-0240') + 'the refresh-token ' +
                'encryption keys could not be read: ' + e.message);
      log.debug('Leaving RefreshTokenCrypto.openAs(). No keys.');
      throw errorCodes.mark(e, 'STS-OAUTH-0240');
    }
    const kind = this.kindOf(alg);
    const kidOf = function (set: Json): string {
      if (kind === 'kem') {
        // kemKeyFor()'s kid, without deriving the key to read it.
        return set.secretKid + '.' +
               alg.toLowerCase().replace(/[^a-z0-9]+/g, '');
      }
      return kind === 'secret' ? set.secretKid : set[kind].publicJwk.kid;
    };
    let expectedKid = kidOf(keys);
    // A token sealed before a ROTATION of these keys (#42, D7) names a
    // retired set's kid, and is opened with that set while it is within its
    // grace — the longest refresh-token lifetime — and never sealed under.
    if (header.kid !== expectedKid &&
        typeof this.deps.retiredRefreshTokenKeysFor === 'function') {
      let retired: Json[] = [];
      try {
        retired = this.deps.retiredRefreshTokenKeysFor(keySet);
      } catch (e) {
        log.debug("Caught in RefreshTokenCrypto.openAs(): " +
                  ((e && e.message) || e));
        retired = [];
      }
      const match = retired.filter(function (set: Json): boolean {
        return !!set && kidOf(set) === header.kid;
      })[0];
      if (match) {
        keys = match;
        expectedKid = header.kid;
      }
    }
    // A token sealed under a DIFFERENT key names a different kid, and that is
    // the commonest real cause — another realm's token, or one issued before
    // this realm's keys were rotated and past its grace — so it gets its own
    // sentence rather than the tag failure the decrypt would otherwise report.
    if (header.kid !== expectedKid) {
      log.debug('Leaving RefreshTokenCrypto.openAs(). Another key.');
      throw this.refusal('STS-OAUTH-0238', 'the refresh token was not ' +
        'issued by this realm, or was issued under keys that have since ' +
        'been rotated.');
    }
    let opened: Json;
    try {
      const options: Json = { expectedKid: expectedKid };
      if (kind === 'secret') {
        options.secret = this.symmetricKeyFor(keys.secret, alg, enc);
      } else if (kind === 'kem') {
        options.privateJwk = this.kemKeyFor(keys, alg).privateJwk;
      } else {
        options.privateKey = keys[kind].privateKey;
      }
      opened = stsCrypto.decryptJweCompact(text, options);
    } catch (e) {
      log.debug("Caught in RefreshTokenCrypto.openAs(): " +
                ((e && e.message) || e));
      log.debug('Leaving RefreshTokenCrypto.openAs(). It did not decrypt: ' +
                e.message);
      throw this.refusal('STS-OAUTH-0238', 'the refresh token could not be ' +
        'decrypted; it has been altered, or was not issued by this realm.');
    }
    log.debug('Leaving RefreshTokenCrypto.openAs(). ' + alg + ' / ' + enc);
    return opened;
  }

  // -------------------------------------------------------------------------
  // The claims of a token THIS SERVICE JUST ISSUED, encrypted or not, without
  // verifying — for the two places that read a jti back off a token set they
  // minted a moment ago. Answers null rather than throwing.
  // -------------------------------------------------------------------------
  /**
   * Reads the claims of a token this service has just issued, encrypted or not,
   * without verifying.
   *
   * @param token - a token from a token set minted a moment ago
   * @returns the claims, or null
   */
  claimsOfIssued(token: unknown): Json | null {
    const { log } = this.deps;
    log.debug('Entering RefreshTokenCrypto.claimsOfIssued().');
    try {
      const jws = this.isEncrypted(token) ? this.open(token) :
        String(token || '');
      const claims = JSON.parse(Buffer.from(jws.split('.')[1], 'base64url')
                                      .toString('utf8'));
      log.debug('Leaving RefreshTokenCrypto.claimsOfIssued().');
      return claims;
    } catch (e) {
      // Answered as null so the caller's own sentence — which names the token
      // kind it was reading — is the one logged.
      log.debug("Caught in RefreshTokenCrypto.claimsOfIssued(): " +
                ((e && e.message) || e));
      log.debug('Leaving RefreshTokenCrypto.claimsOfIssued(). Not ' +
                'readable: ' + e.message);
      return null;
    }
  }

  // What is in force, for the crypto report and the console. No key material.
  /**
   * Describes what is in force for the crypto report and the console, with no
   * key material.
   *
   * @param keySet - the realm's key set, where the caller already has it
   * @returns the algorithm pair, the choices and the key ids
   */
  describe(keySet?: Json): Json {
    const { log, refreshTokenKeysFor, stsCrypto } = this.deps;
    log.debug("Entering RefreshTokenCrypto.describe().");
    const pair = this.configured();
    const keys: Json = refreshTokenKeysFor(keySet);
    log.debug("Leaving RefreshTokenCrypto.describe().");
    return {
      alg: pair.alg, enc: pair.enc,
      nested: 'a signed JWT (JWS) encrypted as a compact JWE with cty ' +
              '"JWT", RFC 7519 section 11.2',
      algorithms: stsCrypto.JWE_ALGS.filter(function (alg: string) {
        return !isPbes2(alg);
      }),
      encryptions: Object.keys(stsCrypto.JWE_ENCS),
      keys: { rsa: keys.rsa.publicJwk.kid, ec: keys.ec.publicJwk.kid,
              ecCurve: keys.ec.publicJwk.crv, secret: keys.secretKid,
              // The derived ML-KEM / HPKE key's kid, when that is what is in
              // force (#82); '' otherwise.
              kem: this.kindOf(pair.alg) === 'kem'
                ? keys.secretKid + '.' +
                  pair.alg.toLowerCase().replace(/[^a-z0-9]+/g, '')
                : '' },
      unencryptedAccepted: false
    };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<RefreshTokenCrypto>(
  'oauth-oidc/refresh_token_crypto',
  () => new RefreshTokenCrypto(RefreshTokenCrypto.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Refresh-token encryption: a signed JWT sealed as a JWE to its own realm.
 *
 * A library that registers no route. The composition root builds the instance;
 * each function here forwards to it.
 *
 * @namespace
 */
export = {
  RefreshTokenCrypto: RefreshTokenCrypto,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   * Refused once an instance is installed or a default built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: RefreshTokenCrypto): void =>
    slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  kindOf: slot.forward('kindOf'),
  kemKeyFor: slot.forward('kemKeyFor'),
  symmetricBytes: slot.forward('symmetricBytes'),
  symmetricKeyFor: slot.forward('symmetricKeyFor'),
  configured: slot.forward('configured'),
  isEncrypted: slot.forward('isEncrypted'),
  seal: slot.forward('seal'),
  open: slot.forward('open'),
  sealValue: slot.forward('sealValue'),
  openValue: slot.forward('openValue'),
  claimsOfIssued: slot.forward('claimsOfIssued'),
  describe: slot.forward('describe')
};
