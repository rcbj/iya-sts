// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/certificate_extension_strict.js — A CERTIFICATE'S EXTENSIONS ARE READ
// ONE WAY OR NOT AT ALL (2026-12-02).
//
// `common/crypto.js`'s `certificateFacts()` is the one reader of a
// certificate's facts (section 18). It read an extension's value with
// `asn1js.fromBER()` and refused only bytes that were not BER at all, so a
// keyUsage or subjectAltName with bytes riding behind its value was read
// from its first element; and it read the extensions one at a time, so a
// second basicConstraints replaced the first and a second subjectAltName
// added names to it. RFC 5280 section 4.1 makes extnValue one DER value and
// section 4.2 forbids a repeated extension. Here, with certificates built
// with pkijs (the service's encoder would not write either fault):
//
//   A. a well-formed certificate is read, and its facts are what it says;
//   B. a subjectAltName with two bytes after its value is refused, and a
//      keyUsage, basicConstraints and subjectKeyIdentifier likewise;
//   C. a second basicConstraints, a second subjectAltName and a second
//      unread extension (an arbitrary OID) are each refused;
//   D. the field checks and the name match, which read through it, refuse
//      what it refuses rather than answer for one reading of the two.
//
// MUTATION RECORD, each applied, seen red and put back:
//   * the trailing-bytes check removed      — 4 red (B)
//   * the repeated-extension check removed  — 5 red (C, D)
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const asn1js = require('asn1js');
const pkijs = require('pkijs');

const log = require('bunyan').createLogger({
  name: 'certificate_extension_strict',
  level: process.env.STS_LOG_LEVEL || 'info'
});

// An Extension whose extnValue OCTET STRING holds exactly these bytes.
function rawExtension(oid, bytes, critical) {
  log.debug("Entering rawExtension(). " + oid);
  const ext = new pkijs.Extension({ extnID: oid, critical: !!critical,
    extnValue: new Uint8Array(bytes).buffer });
  log.debug("Leaving rawExtension().");
  return ext;
}

// The DER of a SAN naming one dNSName.
function sanDer(name) {
  log.debug("Entering sanDer().");
  const der = Buffer.from(new pkijs.GeneralNames({ names: [
    new pkijs.GeneralName({ type: 2, value: name })] })
    .toSchema().toBER(false));
  log.debug("Leaving sanDer().");
  return der;
}

// A self-signed P-256 certificate carrying these extensions, as PEM.
async function certificateWith(extensions) {
  log.debug("Entering certificateWith().");
  const webcrypto = nodeCrypto.webcrypto;
  pkijs.setEngine('node', new pkijs.CryptoEngine({ name: 'node',
    crypto: /** @type {any} */ (webcrypto) }));
  const pair = await webcrypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const cert = new pkijs.Certificate();
  cert.version = 2;
  cert.serialNumber = new asn1js.Integer({ value: 4242 });
  const name = new pkijs.RelativeDistinguishedNames({ typesAndValues: [
    new pkijs.AttributeTypeAndValue({ type: '2.5.4.3',
      value: new asn1js.Utf8String({ value: 'extension test' }) })] });
  cert.subject = name;
  cert.issuer = name;
  cert.notBefore.value = new Date(Date.now() - 60000);
  cert.notAfter.value = new Date(Date.now() + 86400000);
  cert.extensions = extensions;
  await cert.subjectPublicKeyInfo.importKey(pair.publicKey);
  await cert.sign(pair.privateKey, 'SHA-256');
  const der = Buffer.from(cert.toSchema(true).toBER(false));
  log.debug("Leaving certificateWith().");
  return '-----BEGIN CERTIFICATE-----\n' +
    der.toString('base64').match(/.{1,64}/g).join('\n') +
    '\n-----END CERTIFICATE-----\n';
}

// What certificateFacts() answers: its facts, or the message it threw.
function factsOf(stsCrypto, pem) {
  log.debug("Entering factsOf().");
  try {
    const facts = stsCrypto.certificateFacts(pem);
    log.debug("Leaving factsOf(). Read.");
    return { facts: facts, error: '' };
  } catch (e) {
    log.debug("Caught in factsOf(): " + ((e && e.message) || e));
    log.debug("Leaving factsOf(). Refused.");
    return { facts: null, error: String((e && e.message) || e) };
  }
}

async function run(t) {
  log.debug("Entering run().");
  const stsCrypto = require('../common/crypto');
  const bc = Buffer.from('30060101ff020100', 'hex'); // cA TRUE, pathLen 0
  const ku = Buffer.from('03020780', 'hex');         // digitalSignature
  const ski = Buffer.from('0404' + '01020304', 'hex');
  const trailing = Buffer.from('0500', 'hex');       // a NULL after it

  t.log.info('A. a well-formed certificate');
  const good = await certificateWith([
    rawExtension('2.5.29.19', bc, true), rawExtension('2.5.29.15', ku, true),
    rawExtension('2.5.29.14', ski), rawExtension('2.5.29.17',
                                                 sanDer('a.example'))]);
  const read = factsOf(stsCrypto, good);
  t.check(!!read.facts && read.facts.ca === true &&
          read.facts.pathLen === 0 &&
          JSON.stringify(read.facts.keyUsage) === '["digitalSignature"]' &&
          read.facts.ski === '01020304' &&
          JSON.stringify(read.facts.san.dns) === '["a.example"]',
          'A. it is read, and says what it carries', read.error);

  t.log.info('B. bytes after an extension\'s value');
  const cases = [
    ['subjectAltName', '2.5.29.17', sanDer('a.example')],
    ['keyUsage', '2.5.29.15', ku],
    ['basicConstraints', '2.5.29.19', bc],
    ['subjectKeyIdentifier', '2.5.29.14', ski]
  ];
  for (const [label, oid, value] of cases) {
    const pem = await certificateWith([
      rawExtension(oid, Buffer.concat([value, trailing]))]);
    const out = factsOf(stsCrypto, pem);
    t.check(!out.facts && /after its value/.test(out.error),
            'B. a ' + label + ' with bytes after its value is refused',
            out.error);
  }

  t.log.info('C. a repeated extension');
  const twiceBc = await certificateWith([
    rawExtension('2.5.29.19', Buffer.from('3000', 'hex'), true),
    rawExtension('2.5.29.19', bc, true)]);
  let out = factsOf(stsCrypto, twiceBc);
  t.check(!out.facts && /more than once/.test(out.error),
          'C. a second basicConstraints is refused, not read as the last',
          out.error);
  const twiceSan = await certificateWith([
    rawExtension('2.5.29.17', sanDer('a.example')),
    rawExtension('2.5.29.17', sanDer('evil.example'))]);
  out = factsOf(stsCrypto, twiceSan);
  t.check(!out.facts && /more than once/.test(out.error),
          'C. a second subjectAltName is refused, not added to the first',
          out.error);
  const twiceOther = await certificateWith([
    rawExtension('1.3.6.1.4.1.99999.1', Buffer.from('0500', 'hex')),
    rawExtension('1.3.6.1.4.1.99999.1', Buffer.from('0500', 'hex'))]);
  out = factsOf(stsCrypto, twiceOther);
  t.check(!out.facts && /more than once/.test(out.error),
          'C. a repeated extension this reader does not read is refused too',
          out.error);

  t.log.info('D. the doors that read through it');
  let threw = '';
  try {
    stsCrypto.certificateNameMatches(twiceSan, { dns: 'evil.example' });
  } catch (e) {
    threw = String((e && e.message) || e);
  }
  t.check(/more than once/.test(threw),
          'D. certificateNameMatches() refuses the repeated subjectAltName',
          threw);
  threw = '';
  try {
    stsCrypto.certificateFieldProblems(twiceBc, { role: 'anchor' });
  } catch (e) {
    threw = String((e && e.message) || e);
  }
  t.check(/more than once/.test(threw),
          'D. certificateFieldProblems() refuses the repeated ' +
          'basicConstraints', threw);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'certificate_extension_strict',
  describe: 'an extension with bytes after its value, and a repeated ' +
            'extension, are refused by certificateFacts()',
  run: run
};
