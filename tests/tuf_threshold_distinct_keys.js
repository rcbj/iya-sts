// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tuf_threshold_distinct_keys.js
//
// ===========================================================================
// A TUF THRESHOLD COUNTS PUBLIC KEYS, NOT KEYIDS (2026-12-02).
//
// `common/crypto.js`'s `verifyThresholdSignatures()` counted the distinct
// KEYIDS whose signature verified. A keyid is only the name a root's key
// table gives a key, so one key listed under two keyids, signing once per
// keyid, met a threshold of two on its own. Here, with every key made at run
// time:
//
//   a. two different keys under two keyids meet a threshold of two;
//   b. ONE key under two keyids (the same PEM) does not;
//   c. one key under two keyids whose PEMs differ only in line breaks does
//      not either (the identity is the key's canonical SPKI, not its text);
//   d. one Ed25519 key, once as raw hex and once as a PEM, does not;
//   e. the same keyid twice still counts once, and threshold one is met by
//      the shared key (nothing that verified before is refused now).
// ===========================================================================

const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({
  name: 'tuf_threshold_distinct_keys',
  level: process.env.STS_LOG_LEVEL || 'info'
});

// A TUF key entry for an ECDSA P-256 key, as securesystemslib writes one.
function ecdsaEntry(pem) {
  log.debug("Entering ecdsaEntry().");
  log.debug("Leaving ecdsaEntry().");
  return { keytype: 'ecdsa', scheme: 'ecdsa-sha2-nistp256',
           keyval: { public: pem } };
}

// A signature entry by `privateKey` over the canonical bytes of `signed`.
function signatureBy(stsCrypto, keyid, privateKey, signed) {
  log.debug("Entering signatureBy().");
  const bytes = Buffer.from(stsCrypto.olpcCanonicalJson(signed), 'utf8');
  const type = privateKey.asymmetricKeyType;
  const sig = nodeCrypto.sign(type === 'ed25519' ? null : 'sha256', bytes,
                              privateKey);
  log.debug("Leaving signatureBy().");
  return { keyid: keyid, sig: sig.toString('hex') };
}

async function run(t) {
  log.debug("Entering run().");
  const stsCrypto = require('../common/crypto');
  const signed = { _type: 'timestamp', version: 7,
                   expires: '2030-01-01T00:00:00Z' };
  const one = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const two = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const onePem = one.publicKey.export({ type: 'spki', format: 'pem' })
    .toString();
  const twoPem = two.publicKey.export({ type: 'spki', format: 'pem' })
    .toString();
  const role = { keyids: ['k1', 'k2'], threshold: 2 };

  // a. two keys, two keyids.
  let out = await stsCrypto.verifyThresholdSignatures(signed, [
    signatureBy(stsCrypto, 'k1', one.privateKey, signed),
    signatureBy(stsCrypto, 'k2', two.privateKey, signed)
  ], { k1: ecdsaEntry(onePem), k2: ecdsaEntry(twoPem) }, role);
  t.check(out.ok && out.valid === 2,
          'a. two distinct keys meet a threshold of two', JSON.stringify(out));

  // b. one key, two keyids, the same PEM.
  out = await stsCrypto.verifyThresholdSignatures(signed, [
    signatureBy(stsCrypto, 'k1', one.privateKey, signed),
    signatureBy(stsCrypto, 'k2', one.privateKey, signed)
  ], { k1: ecdsaEntry(onePem), k2: ecdsaEntry(onePem) }, role);
  t.check(!out.ok && out.valid === 1,
          'b. one key listed under two keyids counts once',
          JSON.stringify(out));

  // c. the same key, its PEM re-wrapped at another width.
  const body = onePem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const rewrapped = '-----BEGIN PUBLIC KEY-----\n' +
    body.match(/.{1,40}/g).join('\n') + '\n-----END PUBLIC KEY-----\n';
  t.check(rewrapped !== onePem, 'c. (the two PEM texts differ)');
  out = await stsCrypto.verifyThresholdSignatures(signed, [
    signatureBy(stsCrypto, 'k1', one.privateKey, signed),
    signatureBy(stsCrypto, 'k2', one.privateKey, signed)
  ], { k1: ecdsaEntry(onePem), k2: ecdsaEntry(rewrapped) }, role);
  t.check(!out.ok && out.valid === 1,
          'c. one key under two differently wrapped PEMs counts once',
          JSON.stringify(out));

  // d. Ed25519: raw hex under one keyid, a PEM under the other.
  const ed = nodeCrypto.generateKeyPairSync('ed25519');
  const edSpki = ed.publicKey.export({ type: 'spki', format: 'der' });
  const edHex = edSpki.subarray(-32).toString('hex');
  const edPem = ed.publicKey.export({ type: 'spki', format: 'pem' })
    .toString();
  out = await stsCrypto.verifyThresholdSignatures(signed, [
    signatureBy(stsCrypto, 'k1', ed.privateKey, signed),
    signatureBy(stsCrypto, 'k2', ed.privateKey, signed)
  ], { k1: { keytype: 'ed25519', scheme: 'ed25519',
             keyval: { public: edHex } },
       k2: { keytype: 'rsa', scheme: 'rsassa-pss-sha256',
             keyval: { public: edPem } } }, role);
  t.check(!out.ok && out.valid === 1,
          'd. one Ed25519 key as hex and as a PEM counts once',
          JSON.stringify(out));

  // e. the same keyid twice, and threshold one.
  out = await stsCrypto.verifyThresholdSignatures(signed, [
    signatureBy(stsCrypto, 'k1', one.privateKey, signed),
    signatureBy(stsCrypto, 'k1', one.privateKey, signed)
  ], { k1: ecdsaEntry(onePem) }, role);
  t.check(!out.ok && out.valid === 1, 'e. one keyid twice counts once',
          JSON.stringify(out));
  out = await stsCrypto.verifyThresholdSignatures(signed, [
    signatureBy(stsCrypto, 'k1', one.privateKey, signed),
    signatureBy(stsCrypto, 'k2', one.privateKey, signed)
  ], { k1: ecdsaEntry(onePem), k2: ecdsaEntry(onePem) },
  { keyids: ['k1', 'k2'], threshold: 1 });
  t.check(out.ok && out.valid === 1,
          'e. the shared key still meets a threshold of one',
          JSON.stringify(out));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'tuf_threshold_distinct_keys',
  describe: 'a TUF threshold counts distinct public keys, not keyids',
  run: run
};
