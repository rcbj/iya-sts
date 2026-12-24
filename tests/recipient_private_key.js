#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: recipient_private_key.js
//
// ===========================================================================
// A PRIVATE KEY PASTED WITH ITS CERTIFICATE GOES NOWHERE (2026-12-22)
//
//   A. `crypto.encryptElement()`, which every encrypted SAML, WS-Trust and
//      WS-Federation token goes through, names the recipient by the
//      certificate alone, whatever stood beside it in the text it was given.
//   B. The application registry refuses such a value, at a create and at an
//      edit (`STS-REG-0382`), and still takes the certificate alone.
//
// In process: A is a function, and B's refusal is the registry's own.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const stsCrypto = require('../common/crypto');
const errorCodes = require('../common/error_codes');
require('../common/app');
const applications = require('../common/applications');
require('../ldap/ldap_server');
const xmldsig = require('../common/crypto_impl/xmldsig.js');
const x509 = require('../common/crypto_impl/x509.js');

const log = require('bunyan').createLogger({ name: 'recipient_private_key',
  level: process.env.LOG_LEVEL || 'info' });

const PLAIN = '<x:A xmlns:x="urn:x">1</x:A>';

// Every certificate a sealed element carries, as text.
function certificatesIn(xml) {
  log.debug("Entering certificatesIn().");
  const out = [];
  String(xml).replace(/<ds:X509Certificate>([^<]*)</g, function (_m, text) {
    out.push(text);
    return '';
  });
  log.debug("Leaving certificatesIn(). " + out.length);
  return out;
}

function sealing(t, pairs) {
  log.debug("Entering sealing().");
  Object.keys(pairs).forEach(function (kind) {
    const pair = pairs[kind];
    const der = new nodeCrypto.X509Certificate(pair.certPem).raw
      .toString('base64');
    [['the certificate alone', pair.certPem],
     ['the certificate, then its key', pair.certPem + '\n' +
      pair.privateKeyPem],
     ['the key, then its certificate', pair.privateKeyPem + '\n' +
      pair.certPem]].forEach(function (one) {
      const sealed = stsCrypto.encryptElement(PLAIN, one[1], { bare: true });
      const found = certificatesIn(sealed);
      t.check(found.length === 1 && found[0] === der,
              'A. ' + kind + ', ' + one[0] + ': the token carries the ' +
              'certificate and nothing else',
              found.length + ' certificate(s), ' +
              found.map(function (c) { return c.length; }).join(',') +
              ' characters against ' + der.length);
      const opened = stsCrypto.decryptElement(sealed, pair.privateKeyPem);
      t.check(JSON.stringify(opened).indexOf('>1<') > 0,
              'A. ' + kind + ', ' + one[0] + ': its holder opens it');
    });
  });
  log.debug("Leaving sealing().");
}

function registering(t, pair) {
  log.debug("Entering registering().");
  const both = pair.certPem + '\n' + pair.privateKeyPem;
  const refused = applications.createApplication({ identifier: 'rpk-both',
    protocols: ['saml2'], fields: { samlEncryptionCertificate: both } });
  t.check(!refused.ok && errorCodes.codeOf(refused) === 'STS-REG-0382',
          'B1. a create with a private key on it is refused',
          JSON.stringify(refused.errors));
  const made = applications.createApplication({ identifier: 'rpk-app',
    protocols: ['saml2'], fields: {} });
  t.check(made.ok, 'B2. precondition: an application',
          JSON.stringify(made.errors));
  const edit = function (value) {
    log.debug("Entering edit().");
    log.debug("Leaving edit().");
    return applications.updateApplication('rpk-app', {
      attribute: 'samlEncryptionCertificate', mode: 'set', value: value });
  };
  const pasted = edit(both);
  t.check(!pasted.ok && errorCodes.codeOf(pasted) === 'STS-REG-0382' &&
          JSON.stringify(pasted.errors).indexOf('BEGIN') < 0,
          'B3. so is an edit, and the refusal does not repeat the key',
          JSON.stringify(pasted.errors));
  t.check(!String((applications.get('rpk-app').fields || {})
    .samlEncryptionCertificate || ''), 'B4. nothing was written');
  const alone = edit(pair.certPem);
  t.check(alone.ok, 'B5. the certificate alone is taken',
          JSON.stringify(alone.errors));
  log.debug("Leaving registering().");
}

async function run(t) {
  log.debug("Entering run().");
  const pair = nodeCrypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
  const rsa = { privateKeyPem: pair.privateKey,
                certPem: xmldsig.selfSignedCertFor(pair.privateKey,
                                                   pair.publicKey, 'rpk') };
  const ecPair = nodeCrypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
  const now = Date.now();
  const issued = await x509.issueCertificate({
    subject: 'CN=rpk-ec', subjectPublicKey: ecPair.publicKey, issuer: null,
    issuerPrivateKey: ecPair.privateKey, signatureAlg: 'sha256-ecdsa',
    notBefore: new Date(now - 60000), notAfter: new Date(now + 86400000),
    extensions: [] });
  const ec = { privateKeyPem: ecPair.privateKey,
               certPem: issued.pem };
  sealing(t, { 'an RSA key': rsa, 'an EC key': ec });
  registering(t, rsa);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'recipient_private_key',
  describe: 'a private key pasted with its certificate is refused by the ' +
            'application registry and never sent in an encrypted token',
  run: run
};
