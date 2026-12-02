// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: jose_verifier_checks.js
//
// ---------------------------------------------------------------------------
// WHAT THE SHARED JOSE VERIFIER HOLDS A TOKEN TO BEYOND ITS SIGNATURE.
//
//   A. `crit` (RFC 7515 section 4.1.11, RFC 7516 section 4.1.13): a JWS or a
//      JWE whose protected header marks an extension critical is refused,
//      STS-KEYS-0271, on every door — verifyCompactJws(), verifyJws()'s
//      library branch (jsonwebtoken never reads it) and its shared-verifier
//      branch, decryptJweCompact() and decryptJweCompactAsync() (before any
//      PBKDF2) — and so is a malformed one; a header without it verifies.
//   B. the claims checkJwtClaims() holds EdDSA, ES256K and post-quantum
//      tokens to: an `exp` or `nbf` that is not a finite number is refused,
//      STS-KEYS-0270, as jsonwebtoken refuses one, rather than read as NaN
//      and never expiring; an EMPTY expected-audience list matches nothing,
//      on both branches.
//   C. the key's kind against the algorithm (RFC 8725 section 3.1),
//      STS-KEYS-0272: RS256 over an EC key (which verified a DER ECDSA
//      signature), ES256 against a P-384 or secp256k1 key, ES256K against a
//      P-256 key, HS256 keyed by PEM text or an RSA key object, a
//      post-quantum alg against a non-AKP JWK or another alg's AKP key; and
//      what must keep verifying: RS256, PS256 under an RSA-PSS key, ES256K
//      on secp256k1, and EdDSA on Ed25519 AND Ed448 (RFC 8037 section 3.1).
//
// WHY IN PROCESS (this directory's first question): each claim is about a
// library function's answer to a token no client of this service would
// produce on purpose, and the refusal's code is on the Error, which no
// response carries.
// ---------------------------------------------------------------------------

module.exports = {
  name: 'jose_verifier_checks',
  describe: 'crit, time-claim types, empty audiences and key kinds in the ' +
            'shared JOSE verifier',
  run: async function run(t) {
    t.log.debug('Entering run().');
    const nodeCrypto = require('crypto');
    const errorCodes = require('../common/error_codes');
    const stsCrypto = require('../common/crypto');

    const b64 = function (o) {
      return Buffer.from(JSON.stringify(o)).toString('base64url');
    };
    const now = Math.floor(Date.now() / 1000);
    // A compact JWS over `header` and `claims`, its signature made by
    // `signer(input)`, which returns the raw signature bytes.
    const jws = function (header, claims, signer) {
      const input = b64(header) + '.' + b64(claims);
      return input + '.' +
        Buffer.from(signer(Buffer.from(input, 'ascii'))).toString('base64url');
    };
    const refusal = function (fn) {
      try {
        fn();
        return null;
      } catch (e) {
        t.log.debug('Caught in run(): ' + ((e && e.message) || e));
        return e;
      }
    };
    const asyncRefusal = async function (fn) {
      try {
        await fn();
        return null;
      } catch (e) {
        t.log.debug('Caught in run(): ' + ((e && e.message) || e));
        return e;
      }
    };
    const coded = function (e, code) {
      return !!e && errorCodes.codeOf(e) === code;
    };
    const detail = function (e) {
      return e ? (errorCodes.codeOf(e) || '-') + ' ' +
        String(e.message).slice(0, 120) : 'verified';
    };

    const rsa = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPss = nodeCrypto.generateKeyPairSync('rsa-pss',
                                                  { modulusLength: 2048 });
    const p256 = nodeCrypto.generateKeyPairSync('ec',
                                                { namedCurve: 'prime256v1' });
    const p384 = nodeCrypto.generateKeyPairSync('ec',
                                                { namedCurve: 'secp384r1' });
    const k1 = nodeCrypto.generateKeyPairSync('ec',
                                              { namedCurve: 'secp256k1' });
    const ed = nodeCrypto.generateKeyPairSync('ed25519');
    const ed448 = nodeCrypto.generateKeyPairSync('ed448');
    const claims = { sub: 's', iat: now, exp: now + 300 };

    const rsSign = function (input) {
      return nodeCrypto.sign('sha256', input, rsa.privateKey);
    };
    const edSign = function (input) {
      return nodeCrypto.sign(null, input, ed.privateKey);
    };

    // ---- A. crit ------------------------------------------------------------
    t.log.info('=== A. crit ===');
    const plainRs = jws({ alg: 'RS256' }, claims, rsSign);
    t.check(!refusal(function () {
      stsCrypto.verifyCompactJws(plainRs, rsa.publicKey,
                                 { algorithms: ['RS256'] });
    }), 'A1. an RS256 JWS with no crit verifies');
    const critHeaders = [
      ['b64 (RFC 7797), not understood here', { alg: 'RS256', b64: false,
                                                crit: ['b64'] }],
      ['an unknown extension', { alg: 'RS256', 'urn:x': 1,
                                 crit: ['urn:x'] }],
      ['an empty list', { alg: 'RS256', crit: [] }],
      ['a string', { alg: 'RS256', x: 1, crit: 'x' }],
      ['a registered name', { alg: 'RS256', crit: ['alg'] }],
      ['a name the header does not carry', { alg: 'RS256',
                                             crit: ['absent'] }],
      ['a non-string member', { alg: 'RS256', crit: [7] }]
    ];
    critHeaders.forEach(function (row, i) {
      const token = jws(row[1], claims, rsSign);
      const e = refusal(function () {
        stsCrypto.verifyCompactJws(token, rsa.publicKey,
                                   { algorithms: ['RS256'] });
      });
      t.check(coded(e, 'STS-KEYS-0271'), 'A2.' + (i + 1) + '. ' +
              'verifyCompactJws() refuses crit as ' + row[0], detail(e));
    });
    const critRs = jws({ alg: 'RS256', 'urn:x': 1, crit: ['urn:x'] }, claims,
                       rsSign);
    let e = refusal(function () {
      stsCrypto.verifyJws(critRs, rsa.publicKey, { algorithms: ['RS256'] });
    });
    t.check(coded(e, 'STS-KEYS-0271'),
            'A3. verifyJws()\'s library branch (jsonwebtoken) refuses it too',
            detail(e));
    const critEd = jws({ alg: 'EdDSA', 'urn:x': 1, crit: ['urn:x'] }, claims,
                       edSign);
    e = refusal(function () {
      stsCrypto.verifyJws(critEd, ed.publicKey, { algorithms: ['EdDSA'] });
    });
    t.check(coded(e, 'STS-KEYS-0271'),
            'A4. and its shared-verifier branch (EdDSA)', detail(e));
    e = await asyncRefusal(function () {
      return stsCrypto.verifyJwsAsync(critRs, rsa.publicKey,
                                      { algorithms: ['RS256'] });
    });
    t.check(coded(e, 'STS-KEYS-0271'), 'A5. and verifyJwsAsync()', detail(e));
    t.check(stsCrypto.joseCritProblem({ alg: 'RS256' }) === '' &&
            /does not understand/.test(stsCrypto.joseCritProblem(
              { alg: 'HS256', 'urn:x': 1, crit: ['urn:x'] })),
            'A6. joseCritProblem(), which GNAP\'s jws and jwsd layer asks, ' +
            'answers nothing for no crit and a sentence for one');

    // A JWE: the header is the AAD, so a crit added to a sealed one would not
    // open anyway — the claim is that it is refused BY NAME, before the key.
    const secret = nodeCrypto.randomBytes(32);
    const sealed = stsCrypto.encryptJweCompact('hello', {
      alg: 'A256KW', enc: 'A256GCM', secret: secret });
    const opened = stsCrypto.decryptJweCompact(sealed, {
      allowedEnc: ['A256GCM'], secret: secret });
    t.equal(String(opened.plaintext), 'hello',
            'A7. an A256KW JWE with no crit opens');
    const withCrit = function (compact, extra) {
      const parts = compact.split('.');
      const header = JSON.parse(Buffer.from(parts[0], 'base64url')
        .toString('utf8'));
      parts[0] = b64(Object.assign(header, extra));
      return parts.join('.');
    };
    e = refusal(function () {
      stsCrypto.decryptJweCompact(withCrit(sealed, { 'urn:x': 1,
                                                     crit: ['urn:x'] }),
                                  { allowedEnc: ['A256GCM'],
                                    secret: secret });
    });
    t.check(coded(e, 'STS-KEYS-0271'),
            'A8. decryptJweCompact() refuses a JWE marking an extension ' +
            'critical (RFC 7516 section 4.1.13)', detail(e));
    const pbes = await stsCrypto.encryptJweCompactAsync('hello', {
      alg: 'PBES2-HS256+A128KW', enc: 'A256GCM', secret: 'pw' });
    const started = Date.now();
    e = await asyncRefusal(function () {
      return stsCrypto.decryptJweCompactAsync(
        withCrit(pbes, { 'urn:x': 1, crit: ['urn:x'] }),
        { allowedEnc: ['A256GCM'], secret: 'pw' });
    });
    t.check(coded(e, 'STS-KEYS-0271'),
            'A9. decryptJweCompactAsync() refuses a PBES2 JWE with crit, ' +
            'before deriving (' + (Date.now() - started) + ' ms)', detail(e));

    // ---- B. claims ------------------------------------------------------------
    t.log.info('=== B. time claims and the audience ===');
    [['exp', 'soon'], ['exp', null], ['exp', { n: 1 }], ['nbf', '0']]
      .forEach(function (row, i) {
        const body = Object.assign({}, claims);
        body[row[0]] = row[1];
        const token = jws({ alg: 'EdDSA' }, body, edSign);
        const err = refusal(function () {
          stsCrypto.verifyJws(token, ed.publicKey, { algorithms: ['EdDSA'] });
        });
        t.check(coded(err, 'STS-KEYS-0270') &&
                new RegExp('invalid ' + row[0]).test(err.message),
                'B1.' + (i + 1) + '. an EdDSA token whose ' + row[0] + ' is ' +
                JSON.stringify(row[1]) + ' is refused, not read as NaN',
                detail(err));
      });
    const expired = jws({ alg: 'EdDSA' },
                        Object.assign({}, claims, { exp: now - 3600 }),
                        edSign);
    e = refusal(function () {
      stsCrypto.verifyJws(expired, ed.publicKey, { algorithms: ['EdDSA'] });
    });
    t.check(!!e && e.name === 'TokenExpiredError',
            'B2. a numeric past exp is still refused as expired', detail(e));
    const aud = jws({ alg: 'EdDSA' }, Object.assign({}, claims,
                                                    { aud: 'rs1' }), edSign);
    t.check(!refusal(function () {
      stsCrypto.verifyJws(aud, ed.publicKey, { algorithms: ['EdDSA'],
                                               audience: ['rs1'] });
    }), 'B3. an EdDSA token for the expected audience verifies');
    e = refusal(function () {
      stsCrypto.verifyJws(aud, ed.publicKey, { algorithms: ['EdDSA'],
                                               audience: [] });
    });
    t.check(!!e && /audience invalid/.test(e.message),
            'B4. an EMPTY expected-audience list matches nothing on the ' +
            'shared-verifier branch', detail(e));
    const audRs = jws({ alg: 'RS256' }, Object.assign({}, claims,
                                                      { aud: 'rs1' }), rsSign);
    e = refusal(function () {
      stsCrypto.verifyJws(audRs, rsa.publicKey, { algorithms: ['RS256'],
                                                  audience: [] });
    });
    t.check(!!e && /audience invalid/.test(e.message),
            'B5. as it does on jsonwebtoken\'s branch', detail(e));

    // ---- C. the key's kind ------------------------------------------------------
    t.log.info('=== C. the key against the algorithm ===');
    const verify = function (token, key, alg) {
      return refusal(function () {
        if (!stsCrypto.verifyCompactJws(token, key, { algorithms: [alg] })) {
          throw new Error('returned nothing');
        }
      });
    };
    // RS256 in the header, a DER ECDSA signature made with SHA-256: node's
    // verify() took it with the EC key.
    const rsOverEc = jws({ alg: 'RS256' }, claims, function (input) {
      return nodeCrypto.sign('sha256', input, p256.privateKey);
    });
    e = verify(rsOverEc, p256.publicKey, 'RS256');
    t.check(coded(e, 'STS-KEYS-0272'),
            'C1. RS256 over an EC key is refused (it verified a DER ECDSA ' +
            'signature)', detail(e));
    e = verify(rsOverEc, p256.publicKey.export({ format: 'jwk' }), 'RS256');
    t.check(coded(e, 'STS-KEYS-0272'), 'C2. and with the EC key as a JWK',
            detail(e));
    const es = function (pair, hash) {
      return function (input) {
        return nodeCrypto.sign(hash || 'sha256', input,
                               { key: pair.privateKey,
                                 dsaEncoding: 'ieee-p1363' });
      };
    };
    const es256OnK1 = jws({ alg: 'ES256' }, claims, es(k1));
    e = verify(es256OnK1, k1.publicKey, 'ES256');
    t.check(coded(e, 'STS-KEYS-0272'),
            'C3. ES256 against a secp256k1 key is refused', detail(e));
    const k1OnP256 = jws({ alg: 'ES256K' }, claims, es(p256));
    e = verify(k1OnP256, p256.publicKey, 'ES256K');
    t.check(coded(e, 'STS-KEYS-0272'),
            'C4. ES256K against a P-256 key is refused', detail(e));
    const es256 = jws({ alg: 'ES256' }, claims, es(p256));
    e = verify(es256, p384.publicKey, 'ES256');
    t.check(coded(e, 'STS-KEYS-0272'),
            'C5. ES256 against a P-384 key is refused', detail(e));
    t.check(!verify(es256, p256.publicKey, 'ES256'),
            'C6. ES256 on P-256 verifies');
    t.check(!verify(jws({ alg: 'ES256K' }, claims, es(k1)), k1.publicKey,
                    'ES256K'), 'C7. ES256K on secp256k1 verifies');
    t.check(!verify(plainRs, rsa.publicKey, 'RS256'),
            'C8. RS256 on an RSA key verifies');
    const ps = jws({ alg: 'PS256' }, claims, function (input) {
      return nodeCrypto.sign('sha256', input, {
        key: rsaPss.privateKey, saltLength: 32,
        padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING });
    });
    t.check(!verify(ps, rsaPss.publicKey, 'PS256'),
            'C9. PS256 under an RSA-PSS key verifies');
    const rsWithPss = jws({ alg: 'RS256' }, claims, function () {
      return Buffer.alloc(256, 1);
    });
    e = verify(rsWithPss, rsaPss.publicKey, 'RS256');
    t.check(coded(e, 'STS-KEYS-0272'),
            'C10. RS256 against an RSA-PSS key is refused', detail(e));
    t.check(!verify(jws({ alg: 'EdDSA' }, claims, edSign), ed.publicKey,
                    'EdDSA'), 'C11. EdDSA on Ed25519 verifies');
    t.check(!verify(jws({ alg: 'EdDSA' }, claims, function (input) {
      return nodeCrypto.sign(null, input, ed448.privateKey);
    }), ed448.publicKey, 'EdDSA'),
            'C12. EdDSA on Ed448 verifies (RFC 8037 section 3.1)');
    e = verify(jws({ alg: 'EdDSA' }, claims, edSign), p256.publicKey, 'EdDSA');
    t.check(coded(e, 'STS-KEYS-0272'),
            'C13. EdDSA against an EC key is refused', detail(e));
    // HS256 keyed by what an attacker also holds: the public key.
    const pubPem = rsa.publicKey.export({ type: 'spki', format: 'pem' });
    const confused = jws({ alg: 'HS256' }, claims, function (input) {
      return nodeCrypto.createHmac('sha256', pubPem).update(input).digest();
    });
    e = verify(confused, pubPem, 'HS256');
    t.check(coded(e, 'STS-KEYS-0272'),
            'C14. HS256 keyed by PEM public-key text is refused (RFC 8725 ' +
            'section 2.1)', detail(e));
    e = verify(confused, Buffer.from(String(pubPem)), 'HS256');
    t.check(coded(e, 'STS-KEYS-0272'), 'C15. and as a Buffer', detail(e));
    e = verify(confused, rsa.publicKey, 'HS256');
    t.check(coded(e, 'STS-KEYS-0272'),
            'C16. and with the RSA key object itself', detail(e));
    e = verify(confused, p256.publicKey.export({ format: 'jwk' }), 'HS256');
    t.check(coded(e, 'STS-KEYS-0272'), 'C17. and with an EC JWK', detail(e));
    const hsSecret = nodeCrypto.randomBytes(32);
    const hs = jws({ alg: 'HS256' }, claims, function (input) {
      return nodeCrypto.createHmac('sha256', hsSecret).update(input).digest();
    });
    t.check(!verify(hs, hsSecret, 'HS256'),
            'C18. HS256 with a secret verifies');
    e = refusal(function () {
      stsCrypto.jwsSignatureValid('RS256', p256.publicKey,
                                  Buffer.from('x'),
                                  nodeCrypto.sign('sha256', Buffer.from('x'),
                                                  p256.privateKey));
    });
    t.check(coded(e, 'STS-KEYS-0272'),
            'C20. jwsSignatureValid() (GNAP jws and jwsd) is held to it too',
            detail(e));
    // Post-quantum: the key's kind is asked before its bytes are read.
    const pqToken = jws({ alg: 'ML-DSA-44' }, claims, function () {
      return Buffer.alloc(2420, 1);
    });
    e = verify(pqToken, p256.publicKey.export({ format: 'jwk' }), 'ML-DSA-44');
    t.check(coded(e, 'STS-KEYS-0272'),
            'C21. ML-DSA-44 against an EC JWK is refused', detail(e));
    e = verify(pqToken, { kty: 'AKP', alg: 'ML-DSA-65',
                          pub: Buffer.alloc(1952, 2).toString('base64url') },
               'ML-DSA-44');
    t.check(coded(e, 'STS-KEYS-0272'),
            'C22. and against another algorithm\'s AKP key', detail(e));
    e = verify(pqToken, { kty: 'AKP', alg: 'ML-DSA-44',
                          pub: Buffer.alloc(1312, 2).toString('base64url') },
               'ML-DSA-44');
    t.check(!coded(e, 'STS-KEYS-0272'),
            'C23. while its own AKP key is not refused for its kind (the ' +
            'signature is the engine\'s to refuse)', detail(e));
    t.log.debug('Leaving run().');
  }
};
