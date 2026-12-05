// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: openpgp_engine_config.js
//
// ---------------------------------------------------------------------------
// THE OpenPGP ENGINE RUNS ON ITS OWN CONFIG, NOT THE LIBRARY'S GLOBAL ONE
// (2026-12-02).
//
// `common/crypto_impl/openpgp_engine.js`'s header said every call was given
// its own openpgp.js config, and no call was: each ran on `openpgp.config`,
// the library's mutable global, with its 2047-bit RSA floor. Here, every key
// made at run time by openpgp.js:
//
//   A. the config: frozen, every member of the library's, its RSA floor
//      `crypto.js`'s OPENPGP_MIN_RSA_BITS, SHA-1 refused in a message
//      signature, no compression.
//   B. an RSA-2048 key: `describeKey()` still lists it as a signing key, so
//      `openpgpReadKey()` refuses it with the realm's rule (STS-OPENPGP-0004,
//      naming 3072), and the engine itself will not verify its signature
//      nor encrypt to it — the library's floor is the service's now.
//   C. the library's global config made hostile — compression on, a
//      version and comment line on, the RSA floor at 512, SHA-1 allowed in
//      a message — changes nothing the engine does: a key armors with no
//      Version line, mail is not compressed, an RSA-2048 signature is still
//      refused. Put back in a `finally`.
//
// MUTATION RECORD, each applied, seen red and put back:
//   * the engine as it was (no call given a config)  — 6 red (A, B, C)
//   * `describeKey()` reading with the engine's config — 1 red (B: the
//     2048-bit signing key no longer listed for the policy)
// ---------------------------------------------------------------------------

const openpgp = require('openpgp');

const log = require('bunyan').createLogger({ name: 'openpgp_engine_config',
  level: process.env.LOG_LEVEL || 'info' });

// A key for an address: RSA of `bits`, or Ed25519 (v4). `date` is the
// signature's creation time, the same instant the engine later judges it
// at: OpenPGP stores that time in whole seconds, and an RSA-2048 generation
// crosses a second often enough that a signature stamped with the wall
// clock is in the future relative to an instant taken first (the unit
// failure of 2026-12-05).
async function keyFor(address, bits, date) {
  log.debug("Entering keyFor(). " + bits);
  const options = { userIDs: [{ name: 'engine test', email: address }],
                    format: 'object', date: date };
  if (bits) {
    Object.assign(options, { type: 'rsa', rsaBits: bits });
  } else {
    Object.assign(options, { type: 'ecc', curve: 'curve25519Legacy' });
  }
  const made = await openpgp.generateKey(options);
  log.debug("Leaving keyFor().");
  return made;
}

// `gpg --clearsign`, as openpgp.js writes it. `date` is the signature's
// creation time, for the same reason as `keyFor()`.
async function clearsign(text, privateKey, date) {
  log.debug("Entering clearsign().");
  const out = await openpgp.sign({
    message: await openpgp.createCleartextMessage({ text: text + '\n' }),
    signingKeys: privateKey, date: date,
    config: { minRSABits: 1024 } });
  log.debug("Leaving clearsign().");
  return out;
}

// Whether an armored message, decrypted with a key, holds a compressed
// data packet.
async function compressed(armored, privateKey) {
  log.debug("Entering compressed().");
  const message = await openpgp.readMessage({ armoredMessage: armored });
  const opened = await message.decrypt([privateKey]);
  const out = opened.packets.some(function (p) {
    return p.constructor.tag === openpgp.enums.packet.compressedData;
  });
  log.debug("Leaving compressed(). " + out);
  return out;
}

async function run(t) {
  log.debug("Entering run().");
  const stsCrypto = require('../common/crypto');
  const engine = require('../common/crypto_impl/openpgp_engine.js');
  const errorCodes = require('../common/error_codes');
  // Taken once and given to every signature, so judgment and creation are
  // the same second. See `keyFor()`.
  const now = new Date();

  t.log.info('A. the config');
  const c = engine.config();
  t.check(Object.isFrozen(c) && c === engine.config() &&
          c !== openpgp.config,
          'A. one frozen object, not the library\'s');
  t.check(Object.keys(openpgp.config).every(function (k) {
    return Object.prototype.hasOwnProperty.call(c, k);
  }), 'A. every member of the library\'s config is in it');
  t.equal(c.minRSABits, stsCrypto.OPENPGP_MIN_RSA_BITS,
          'A. its RSA floor is crypto.js\'s OPENPGP_MIN_RSA_BITS');
  t.equal(engine.MIN_RSA_BITS, stsCrypto.OPENPGP_MIN_RSA_BITS,
          'A. and so is the engine\'s constant');
  t.check(c.rejectMessageHashAlgorithms.has(openpgp.enums.hash.sha1) &&
          c.rejectHashAlgorithms.has(openpgp.enums.hash.md5) &&
          c.rejectPublicKeyAlgorithms.has(openpgp.enums.publicKey.dsa) &&
          c.allowUnauthenticatedMessages === false &&
          c.preferredCompressionAlgorithm ===
            openpgp.enums.compression.uncompressed &&
          c.showVersion === false,
          'A. SHA-1 refused in a message signature, MD5 anywhere, DSA, ' +
          'unauthenticated messages; no compression, no version line');

  t.log.info('B. an RSA-2048 key');
  const short = await keyFor('short@example.org', 2048, now);
  const read = await stsCrypto.openpgpReadKey(short.publicKey.armor(),
                                              { at: now });
  t.check(!read.ok && errorCodes.codeOf(read) === 'STS-OPENPGP-0004' &&
          /2048 bits is shorter than the 3072/.test(String(read.error)),
          'B. openpgpReadKey() refuses it by the realm\'s rule',
          String(read.error));
  const parsed = await engine.readPublicKey(short.publicKey.armor());
  const described = await engine.describeKey(parsed.key, now);
  t.check(!!described.signing && described.signing.bits === 2048,
          'B. describeKey() still lists its 2048-bit signing key, for the ' +
          'policy to judge');
  const signed = await clearsign('engine test', short.privateKey, now);
  const verified = await engine.verifyCleartext(signed, parsed.key, now);
  t.check(!verified.ok && verified.reason === 'other-key',
          'B. the engine will not verify a signature by it',
          JSON.stringify(verified));
  let refused = '';
  try {
    await engine.encryptTo(Buffer.from('x'), parsed.key, now);
  } catch (e) {
    refused = String((e && e.message) || e);
  }
  t.check(!!refused, 'B. nor encrypt to it', refused);

  t.log.info('C. the library\'s global config made hostile');
  const good = await keyFor('good@example.org', 0, now);
  const saved = {};
  const hostile = {
    preferredCompressionAlgorithm: openpgp.enums.compression.zlib,
    showVersion: true, showComment: true, minRSABits: 512,
    rejectMessageHashAlgorithms: new Set()
  };
  Object.keys(hostile).forEach(function (k) {
    saved[k] = openpgp.config[k];
  });
  try {
    Object.assign(openpgp.config, hostile);
    const again = await stsCrypto.openpgpReadKey(good.publicKey.armor(),
                                                 { at: now });
    t.check(again.ok && !/Version:|Comment:/.test(String(again.armored)),
            'C. a key armors with no Version or Comment line',
            String(again.armored).slice(0, 120));
    const mailed = await stsCrypto.openpgpEncrypt(Buffer.from('hello'),
      good.publicKey.armor(), now);
    t.check(!(await compressed(mailed, good.privateKey)),
            'C. mail encrypted to it is not compressed');
    const still = await engine.verifyCleartext(signed, parsed.key, now);
    t.check(!still.ok && still.reason === 'other-key',
            'C. an RSA-2048 signature is still refused at a global floor ' +
            'of 512', JSON.stringify(still));
  } finally {
    Object.assign(openpgp.config, saved);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'openpgp_engine_config',
  describe: 'the OpenPGP engine runs every call on its own frozen config',
  run: run
};
