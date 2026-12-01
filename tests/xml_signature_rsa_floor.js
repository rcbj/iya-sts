// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xml_signature_rsa_floor.js
//
// ===========================================================================
// AN RSA FLOOR FOR THE XML SIGNATURES THIS SERVICE VERIFIES (ASVS 5.0.0
// 11.2.3, rcbj 2026-12-01).
//
// Until this an XML signature verified with an RSA key of any size. In
// product `saml.xmlSignatureMinRsaBits` is 2048 now; development keeps no
// floor. One partner is let through by its key's digest in
// `saml.xmlSignatureRsaExemptKeys`. The claims, on each verifier that
// resolves a key (an enveloped signature, a nested element, the Redirect
// binding's query string):
//
//   A. development: a 1024-bit key verifies, as before;
//   B. product: a 1024-bit key is refused STS-KEYS-0255, before any
//      cryptography, and not reported as a signature that does not verify;
//      a 2048-bit key verifies;
//   C. product with the setting lowered to 1024: the 1024-bit key verifies;
//   D. product with the key's SPKI SHA-256 listed (with colons and in upper
//      case, as an operator may paste it): it verifies, and another 1024-bit
//      key is still refused;
//   E. the setting's defaults read back as 2048 and 0.
// ===========================================================================

// Deleted rather than set, for the reason `config_realm_layer.js` gives.
delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const config = require('../common/config');
const stsCrypto = require('../common/crypto');
const errorCodes = require('../common/error_codes');
const kit = require('./tools/saml_signing_kit');

const log = require('bunyan').createLogger({ name: 'xml_signature_rsa_floor',
  level: process.env.LOG_LEVEL || 'info' });

const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
const CODE = 'STS-KEYS-0255';

function rsaKey(bits, name) {
  log.debug("Entering rsaKey(). " + bits);
  log.debug("Leaving rsaKey().");
  return kit.keyFor([name, RSA_SHA256, 'rsa', { modulusLength: bits },
                     { hash: 'sha256' }]);
}

function document(id) {
  log.debug("Entering document().");
  log.debug("Leaving document().");
  return '<samlp:AuthnRequest ' +
    'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' +
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' + id + '" ' +
    'Version="2.0" IssueInstant="2026-12-01T00:00:00Z">' +
    '<saml:Issuer>https://sp.example.test/</saml:Issuer>' +
    '</samlp:AuthnRequest>';
}

// The three verifiers' verdicts for one key, signed by that key.
function verdicts(key) {
  log.debug("Entering verdicts(). " + key.name);
  const signed = kit.signEnveloped(stsCrypto, document('_' + key.name), key);
  const enveloped = stsCrypto.verifyXmlSignature(signed,
    { element: 'AuthnRequest', certPem: key.cert.pem });
  const wrapper = '<Wrapper>' + signed.replace(/^<\?xml[^>]*>/, '') +
                  '</Wrapper>';
  const xmldom = require('@xmldom/xmldom');
  const doc = new xmldom.DOMParser().parseFromString(wrapper, 'text/xml');
  const nested = stsCrypto.verifyXmlElementSignature(
    doc.documentElement.firstChild, { certPem: key.cert.pem });
  const octets = 'SAMLRequest=abc&RelayState=xyz&SigAlg=' +
    encodeURIComponent(RSA_SHA256);
  const signature = kit.signatureValue(key, Buffer.from(octets, 'utf8'))
    .toString('base64');
  const query = stsCrypto.verifyQueryString(octets, { signature: signature,
    sigAlg: RSA_SHA256, certPem: key.cert.pem });
  log.debug("Leaving verdicts().");
  return { enveloped: enveloped, nested: nested, query: query };
}

function summary(v) {
  log.debug("Entering summary().");
  log.debug("Leaving summary().");
  return JSON.stringify({
    enveloped: [!!v.enveloped.ok, errorCodes.codeOf(v.enveloped) || ''],
    nested: [!!v.nested.ok, errorCodes.codeOf(v.nested) || ''],
    query: [!!v.query.ok, errorCodes.codeOf(v.query) || '']
  });
}

function allOk(v) {
  log.debug("Entering allOk().");
  log.debug("Leaving allOk().");
  return !!(v.enveloped.ok && v.nested.ok && v.query.ok);
}

function allRefusedByFloor(v) {
  log.debug("Entering allRefusedByFloor().");
  const each = [v.enveloped, v.nested, v.query];
  log.debug("Leaving allRefusedByFloor().");
  return each.every(function (one) {
    return !one.ok && errorCodes.codeOf(one) === CODE &&
      /1024-bit RSA key/.test(String(one.why || ''));
  });
}

function spkiDigest(key) {
  log.debug("Entering spkiDigest().");
  log.debug("Leaving spkiDigest().");
  return nodeCrypto.createHash('sha256')
    .update(key.publicKey.export({ type: 'spki', format: 'der' }))
    .digest('hex');
}

async function run(t) {
  log.debug("Entering run().");
  const small = rsaKey(1024, 'rsa-1024');
  const other = rsaKey(1024, 'rsa-1024-other');
  const large = rsaKey(2048, 'rsa-2048');

  t.log.info('=== A. development: no floor ===');
  const dev = kit.withSettings(config, { 'global.mode': 'development' },
    function () {
      return verdicts(small);
    });
  t.check(allOk(dev), 'A1. in development a 1024-bit key verifies an XML ' +
          'signature on every verifier, as before', summary(dev));

  t.log.info('=== B. product: 2048 ===');
  const prodSmall = kit.withSettings(config, { 'global.mode': 'product' },
    function () {
      return verdicts(small);
    });
  t.check(allRefusedByFloor(prodSmall),
          'B1. in product a 1024-bit key is refused STS-KEYS-0255 on every ' +
          'verifier, named as a key under the floor', summary(prodSmall));
  t.check(prodSmall.enveloped.present === true &&
          errorCodes.codeOf(prodSmall.enveloped) !== 'STS-KEYS-0012',
          'B2. and it is not reported as a signature that does not verify',
          prodSmall.enveloped.why);
  const prodLarge = kit.withSettings(config, { 'global.mode': 'product' },
    function () {
      return verdicts(large);
    });
  t.check(allOk(prodLarge), 'B3. in product a 2048-bit key verifies',
          summary(prodLarge));

  t.log.info('=== C. product, the floor lowered ===');
  const lowered = kit.withSettings(config, { 'global.mode': 'product',
    'saml.xmlSignatureMinRsaBits': '1024' }, function () {
    return verdicts(small);
  });
  t.check(allOk(lowered), 'C1. with saml.xmlSignatureMinRsaBits at 1024 the ' +
          '1024-bit key verifies in product', summary(lowered));

  t.log.info('=== D. product, one key exempted ===');
  const pasted = spkiDigest(small).toUpperCase().match(/../g).join(':');
  const exempt = kit.withSettings(config, { 'global.mode': 'product',
    'saml.xmlSignatureRsaExemptKeys': 'deadbeef, ' + pasted },
  function () {
    return { mine: verdicts(small), theirs: verdicts(other) };
  });
  t.check(allOk(exempt.mine), 'D1. the 1024-bit key whose SPKI SHA-256 is ' +
          'listed (pasted with colons, in upper case) verifies in product',
          summary(exempt.mine));
  t.check(allRefusedByFloor(exempt.theirs), 'D2. and another 1024-bit key ' +
          'is still refused', summary(exempt.theirs));

  t.log.info('=== E. the defaults ===');
  t.equal(kit.withSettings(config, { 'global.mode': 'product' }, function () {
    return Number(config.value('saml.xmlSignatureMinRsaBits'));
  }), 2048, 'E1. saml.xmlSignatureMinRsaBits is 2048 in product');
  t.equal(kit.withSettings(config, { 'global.mode': 'development' },
    function () {
      return Number(config.value('saml.xmlSignatureMinRsaBits'));
    }), 0, 'E2. and 0, no floor, in development');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'xml_signature_rsa_floor',
  describe: 'XML signatures are held to a 2048-bit RSA floor in product ' +
            '(saml.xmlSignatureMinRsaBits), refused STS-KEYS-0255 on every ' +
            'verifier, with no floor in development, the setting lowering ' +
            'it and one key exempted by its digest',
  run: run
};
