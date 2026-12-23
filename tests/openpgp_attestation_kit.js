// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: openpgp_attestation_kit.js
//
// ===========================================================================
// A SOFTWARE YUBIKEY THAT ATTESTS ITS OPENPGP KEYS (#3148), for
// `tests/openpgp_attestation.js`. NOT A TEST: `run.js` lists it with the
// other kits.
//
// Every key and certificate is made here, at run time, in memory. A root
// stands for Yubico's OpenPGP attestation root, an "ATT" certificate under it
// for the device's, and a statement is a certificate over a key of an OpenPGP
// key made by openpgp.js, with the extensions Yubico's page defines
// (developers.yubico.com/PGP/Attestation.html, arc 1.3.6.1.4.1.41482.5) and
// the subject a YubiKey writes, "YubiKey OPGP Attestation <slot>".
//
// THE KEY IS READ OUT OF openpgp.js HERE AND NOT THROUGH THE SERVICE'S OWN
// READER, so that reader is compared with something it did not make. Written
// from Yubico's text, not from the verifier. Each option makes a statement
// wrong in exactly one way.
// ===========================================================================

const nodeCrypto = require('crypto');
const openpgp = require('openpgp');
const pkijs = require('pkijs');
const kit = require('./webauthn_attestation_kit');

const log = require('bunyan').createLogger({
  name: 'openpgp_attestation_kit', level: process.env.LOG_LEVEL || 'info' });

const YUBICO = '1.3.6.1.4.1.41482.5.';
const CURVES = { nistP256: 'P-256', nistP384: 'P-384', nistP521: 'P-521' };
const subtle = nodeCrypto.webcrypto.subtle;

function extension(suffix, bytes) {
  log.debug("Entering extension(). " + suffix);
  log.debug("Leaving extension().");
  return new pkijs.Extension({ extnID: YUBICO + suffix, critical: false,
    extnValue: new Uint8Array(Buffer.from(bytes)).buffer });
}

// The DER of `body` under `tag`, short form.
function der(tag, body) {
  log.debug("Entering der().");
  log.debug("Leaving der().");
  return Buffer.concat([Buffer.from([tag, body.length]), Buffer.from(body)]);
}

function integer(n) {
  log.debug("Entering integer().");
  const hex = Number(n).toString(16);
  const body = Buffer.from(hex.length % 2 ? '0' + hex : hex, 'hex');
  log.debug("Leaving integer().");
  return der(0x02, body[0] & 0x80 ? Buffer.concat([Buffer.from([0]), body])
                                  : body);
}

/**
 * A root and the device's attestation certificate under it.
 *
 * @param name - the root's name
 * @returns `{ rootPem, attPem, att }`
 */
async function device(name) {
  log.debug("Entering device().");
  const root = await kit.root(name || 'Test Yubico OpenPGP', 'ec');
  const pair = await kit.keyPair('ec');
  const att = await kit.certificate({
    subject: [['2.5.4.3', 'YubiKey OPGP Attestation']],
    publicKey: pair.crypto.publicKey, issuer: root, ca: true });
  att.signingKey = pair.crypto.privateKey;
  log.debug("Leaving device().");
  return { rootPem: root.pem, attPem: att.pem, att: att };
}

/**
 * The SubjectPublicKeyInfo of a key or subkey of an openpgp.js key.
 *
 * @param one - the key or the subkey
 * @returns the DER
 */
async function spkiOf(one) {
  log.debug("Entering spkiOf().");
  const p = one.keyPacket.publicParams;
  const curve = p.oid ? p.oid.getName() : '';
  let out = null;
  if (p.n) {
    out = await subtle.importKey('jwk', { kty: 'RSA',
      n: Buffer.from(p.n).toString('base64url'),
      e: Buffer.from(p.e).toString('base64url') },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['verify']);
  } else if (CURVES[curve]) {
    out = await subtle.importKey('raw', p.Q, { name: 'ECDSA',
      namedCurve: CURVES[curve] }, true, ['verify']);
  } else {
    const encrypts = curve === 'curve25519Legacy' ||
      (!curve && one.keyPacket.algorithm === 25);
    out = await subtle.importKey('raw', p.A || p.Q.subarray(1),
      { name: encrypts ? 'X25519' : 'Ed25519' }, true,
      encrypts ? [] : ['verify']);
  }
  const spki = Buffer.from(await subtle.exportKey('spki', out));
  log.debug("Leaving spkiOf().");
  return spki;
}

/**
 * The device's attestation of one key.
 *
 * @param dev - `device()`'s answer
 * @param one - the openpgp.js key or subkey
 * @param o - `serial`, `slot` ('SIG'), `source` (1 generated, 0 imported,
 *   null for none), `noSerial`, `firmware` ([5, 7, 4]), `touch` (1),
 *   `formFactor` (3), `raw` (bare octets, not DER, in the extensions Yubico
 *   types as strings), `fingerprint` (write this one in the statement)
 * @returns the statement, PEM
 */
async function statement(dev, one, o) {
  log.debug("Entering statement().");
  const opts = o || {};
  const text = function (bytes) {
    return opts.raw ? Buffer.from(bytes) : der(0x04, bytes);
  };
  const ext = [
    extension('3', text(opts.firmware || [5, 7, 4])),
    extension('4', text(Buffer.from(opts.fingerprint || one.getFingerprint(),
                                    'hex'))),
    extension('8', text([opts.touch === undefined ? 1 : opts.touch])),
    extension('9', text([opts.formFactor || 3]))];
  if (opts.source !== null) {
    ext.push(extension('2', integer(opts.source === undefined
      ? 1 : opts.source)));
  }
  if (!opts.noSerial) {
    ext.push(extension('7', integer(opts.serial)));
  }
  const made = await kit.certificate({
    subject: [['2.5.4.3', 'YubiKey OPGP Attestation ' +
                          (opts.slot || 'SIG')]],
    spki: await spkiOf(one), issuer: dev.att, extensions: ext });
  log.debug("Leaving statement().");
  return made.pem;
}

/**
 * What a person sends: a statement for the primary and one for each subkey,
 * then the device's certificate.
 *
 * @param dev - `device()`'s answer
 * @param key - the openpgp.js public key
 * @param o - `statement()`'s options, for each
 * @returns the PEM block
 */
async function bundle(dev, key, o) {
  log.debug("Entering bundle().");
  const slots = ['SIG', 'DEC', 'AUT'];
  let out = '';
  for (const [i, one] of [key].concat(key.subkeys).entries()) {
    out += await statement(dev, one, Object.assign({ slot: slots[i] }, o));
  }
  log.debug("Leaving bundle().");
  return out + dev.attPem;
}

/**
 * A person's key with somebody else's PUBLIC key bound to it as a subkey, by
 * the primary's signature alone: a signing one without the back-signature it
 * should carry.
 *
 * @param made - the person's generated key
 * @param foreign - the other person's public key or subkey
 * @param use - `encryption` (the default), `signing` or `authentication`
 * @returns `{ publicKey, privateKey }`
 */
async function withForeignSubkey(made, foreign, use) {
  log.debug("Entering withForeignSubkey().");
  const flags = openpgp.enums.keyFlags;
  const mine = made.privateKey.keyPacket;
  const binding = new openpgp.SignaturePacket();
  binding.signatureType = openpgp.enums.signature.subkeyBinding;
  binding.publicKeyAlgorithm = mine.algorithm;
  binding.hashAlgorithm = openpgp.enums.hash.sha256;
  binding.keyFlags = [{ signing: flags.signData,
                        authentication: flags.authentication }[use] ||
                      flags.encryptCommunication | flags.encryptStorage];
  const subkey = new openpgp.PublicSubkeyPacket();
  await subkey.read(foreign.keyPacket.write());
  await binding.sign(mine, { key: mine, bind: subkey }, new Date(), false,
                     openpgp.config);
  const list = made.publicKey.toPacketList();
  list.push(subkey, binding);
  const publicKey = await openpgp.readKey({ armoredKey: openpgp.armor(
    openpgp.enums.armor.publicKey, list.write()) });
  log.debug("Leaving withForeignSubkey().");
  return { publicKey: publicKey, privateKey: made.privateKey };
}

/**
 * A serial number no other run uses.
 *
 * @returns the number
 */
function serial() {
  log.debug("Entering serial().");
  log.debug("Leaving serial().");
  return 10000000 + nodeCrypto.randomInt(8e7);
}

module.exports = {
  device: device,
  statement: statement,
  bundle: bundle,
  withForeignSubkey: withForeignSubkey,
  serial: serial
};
