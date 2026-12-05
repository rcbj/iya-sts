// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/smime_recipient_rsa_key.js — AN S/MIME RECIPIENT'S RSA KEY IS HELD TO
// `rsaKeyProblem()` (2026-12-02).
//
// `common/crypto.js`'s `smimeRecipientProblem()` asked an RSA certificate
// only for its modulus size, where every other RSA door also refuses a
// public exponent RFC 8017 section 3.1 forbids (below 3, or even) and a
// modulus with the ROCA fingerprint. Mail encrypted to such a key is mail
// anybody can read (e = 1 leaves the padded key in the clear). Here, with
// certificates built with pkijs around SubjectPublicKeyInfos written from a
// real modulus and a chosen exponent:
//
//   a. e = 65537, 2048 bits: chosen, as before;
//   b. e = 1: refused, naming the exponent;
//   c. e = 65536 (even): refused, naming the exponent;
//   d. a 1024-bit key: still refused by its size;
//   e. a usable certificate after a refused one on the same entry is the
//      one chosen.
//
// MUTATION RECORD: the `rsaKeyProblem()` call removed — b and c red.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const asn1js = require('asn1js');
const pkijs = require('pkijs');

const log = require('bunyan').createLogger({
  name: 'smime_recipient_rsa_key',
  level: process.env.STS_LOG_LEVEL || 'info'
});

// The SPKI DER of an RSA key with this modulus (base64url) and exponent.
function spkiWith(n, e) {
  log.debug("Entering spkiWith().");
  const der = nodeCrypto.createPublicKey({ key: { kty: 'RSA', n: n, e: e },
                                           format: 'jwk' })
    .export({ type: 'spki', format: 'der' });
  log.debug("Leaving spkiWith().");
  return der;
}

// A certificate for `spki`, signed by an unrelated P-256 key (the recipient
// check reads the key and the fields, not the issuer's signature), as DER.
async function certificateFor(spki, serial) {
  log.debug("Entering certificateFor().");
  const webcrypto = nodeCrypto.webcrypto;
  pkijs.setEngine('node', new pkijs.CryptoEngine({ name: 'node',
    crypto: /** @type {any} */ (webcrypto) }));
  const issuer = await webcrypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const cert = new pkijs.Certificate();
  cert.version = 2;
  cert.serialNumber = new asn1js.Integer({ value: serial });
  const name = new pkijs.RelativeDistinguishedNames({ typesAndValues: [
    new pkijs.AttributeTypeAndValue({ type: '1.2.840.113549.1.9.1',
      value: new asn1js.IA5String({ value: 'rsa@example.org' }) })] });
  cert.subject = name;
  cert.issuer = name;
  cert.notBefore.value = new Date(Date.now() - 60000);
  cert.notAfter.value = new Date(Date.now() + 86400000);
  cert.subjectPublicKeyInfo = pkijs.PublicKeyInfo.fromBER(
    new Uint8Array(spki).buffer);
  await cert.sign(issuer.privateKey, 'SHA-256');
  const der = Buffer.from(cert.toSchema(true).toBER(false));
  log.debug("Leaving certificateFor().");
  return der;
}

async function run(t) {
  log.debug("Entering run().");
  const stsCrypto = require('../common/crypto');
  const errorCodes = require('../common/error_codes');
  const n = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
    .publicKey.export({ format: 'jwk' }).n;
  const at = new Date();

  const good = await certificateFor(spkiWith(n, 'AQAB'), 1);
  let out = stsCrypto.smimeRecipientCertificate([good], at);
  t.check(out.ok === true && out.keyAlgorithm === 'RSA',
          'a. e = 65537, 2048 bits: chosen', String(out.error || ''));

  const one = await certificateFor(spkiWith(n, 'AQ'), 2);
  out = stsCrypto.smimeRecipientCertificate([one], at);
  t.check(!out.ok && errorCodes.codeOf(out) === 'STS-OPENPGP-0011' &&
          /exponent of 1/.test(String(out.error)),
          'b. e = 1 is refused, naming the exponent', String(out.error));

  const even = await certificateFor(spkiWith(n, 'AQAA'), 3);
  out = stsCrypto.smimeRecipientCertificate([even], at);
  t.check(!out.ok && /exponent of 65536/.test(String(out.error)),
          'c. an even exponent is refused, naming it', String(out.error));

  const shortN = nodeCrypto.generateKeyPairSync('rsa',
    { modulusLength: 1024 }).publicKey.export({ format: 'jwk' }).n;
  const short = await certificateFor(spkiWith(shortN, 'AQAB'), 4);
  out = stsCrypto.smimeRecipientCertificate([short], at);
  t.check(!out.ok && /1024 bits/.test(String(out.error)),
          'd. a 1024-bit key is still refused by its size',
          String(out.error));

  out = stsCrypto.smimeRecipientCertificate([one, good], at);
  t.check(out.ok === true && out.serial === '01',
          'e. the usable certificate after a refused one is chosen',
          JSON.stringify([out.serial, out.error]));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'smime_recipient_rsa_key',
  describe: 'an S/MIME recipient\'s RSA key is refused for a forbidden ' +
            'exponent as every other RSA door refuses it',
  run: run
};
