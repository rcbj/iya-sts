// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: jws_no_timestamp.js
//
// ---------------------------------------------------------------------------
// `noTimestamp` HOLDS ON EVERY FRAMING `signJws()` WRITES ITSELF (#2535,
// 2026-12-09).
//
// The DIF Domain Linkage Credential's JWT may carry iss, sub, nbf, exp and vc
// and nothing else, and `oid4vc/vc_did.ts` asks for `noTimestamp`. Only the
// jsonwebtoken path honoured it: the post-quantum framing and the
// EdDSA/ES256K one always added `iat`, so a realm signing its credentials with
// ML-DSA-65 published a linkage every wallet refuses.
//
//   A. ML-DSA-65, synchronous and asynchronous, and Ed25519 and ES256K: under
//      `noTimestamp` no `iat`, even one the payload carried (jsonwebtoken
//      deletes it, and so does this).
//   B. Without it `iat` is added, and a payload's own `iat` is kept.
//   C. RS256, the jsonwebtoken path, agrees with both.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({ name: 'jws_no_timestamp',
  level: process.env.LOG_LEVEL || 'info' });

function payloadOf(token) {
  log.debug("Entering payloadOf().");
  const body = JSON.parse(Buffer.from(String(token).split('.')[1],
                                      'base64url').toString('utf8'));
  log.debug("Leaving payloadOf().");
  return body;
}

async function run(t) {
  log.debug("Entering run().");
  const nodeCrypto = require('crypto');
  const stsCrypto = require('../common/crypto');
  const keys = {
    'ML-DSA-65': stsCrypto.generatePqKeyPair('ML-DSA-65').priv,
    EdDSA: nodeCrypto.generateKeyPairSync('ed25519').privateKey,
    ES256K: nodeCrypto.generateKeyPairSync('ec',
      { namedCurve: 'secp256k1' }).privateKey,
    RS256: nodeCrypto.generateKeyPairSync('rsa',
      { modulusLength: 2048 }).privateKey
  };
  const claims = { iss: 'did:web:example.test', sub: 'did:web:example.test',
                   nbf: 1700000000, exp: 1900000000 };
  for (const alg of Object.keys(keys)) {
    const opts = { algorithm: alg, noTimestamp: true,
                   header: { alg: alg, kid: 'k', typ: undefined } };
    const bare = payloadOf(stsCrypto.signJws(claims, keys[alg], opts));
    t.check(bare.iat === undefined,
            'A. ' + alg + ': noTimestamp leaves iat out', JSON.stringify(bare));
    const carried = payloadOf(stsCrypto.signJws(
      Object.assign({ iat: 1700000001 }, claims), keys[alg], opts));
    t.check(carried.iat === undefined,
            'A. ' + alg + ': and removes the payload\'s own, as jsonwebtoken ' +
            'does', JSON.stringify(carried));
    const later = payloadOf(await stsCrypto.signJwsAsync(claims, keys[alg],
                                                         opts));
    t.check(later.iat === undefined,
            'A. ' + alg + ': the asynchronous door agrees',
            JSON.stringify(later));
    const plain = { algorithm: alg };
    const stamped = payloadOf(stsCrypto.signJws(claims, keys[alg], plain));
    t.check(typeof stamped.iat === 'number',
            (alg === 'RS256' ? 'C. ' : 'B. ') + alg +
            ': without it iat is added', JSON.stringify(stamped));
    const own = payloadOf(stsCrypto.signJws(
      Object.assign({ iat: 1700000002 }, claims), keys[alg], plain));
    t.check(own.iat === 1700000002,
            (alg === 'RS256' ? 'C. ' : 'B. ') + alg +
            ': and a payload\'s own iat is kept', JSON.stringify(own));
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'jws_no_timestamp',
  describe: 'noTimestamp holds on the post-quantum, EdDSA and ES256K JWS ' +
            'framings, as on jsonwebtoken\'s (#2535)',
  run: run
};
