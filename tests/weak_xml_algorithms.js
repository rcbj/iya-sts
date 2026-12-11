// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: weak_xml_algorithms.js
//
// ===========================================================================
// A WEAK ALGORITHM THAT IS NOT SHA-1 IS REFUSED IN PRODUCT UNLESS A LIST
// NAMES IT (#2584, ASVS 5.0.0 11.4.1, 11.4.3, 11.6.1).
//
// Until #2584 product refused SHA-1 in an XML signature and accepted
// RIPEMD-160, whose 160 bits are SHA-1's, with nothing but a `weak` flag. The
// claims:
//
//   A. the registry: every weak row that is not SHA-1 is on a surface
//      `SignaturePolicy.acceptCause()` asks (never `x509`, whose OID check
//      does not ask the weak rule), and product refuses each there;
//   B. development: a RIPEMD-160 signed document and a RIPEMD-160
//      DigestMethod verify, recorded weak, as they always did;
//   C. product: both are refused before any cryptography, STS-KEYS-0275,
//      and the three RIPEMD-160 SignatureMethods' verdicts say so;
//   D. product with the accept list naming it: accepted, still weak; a list
//      that leaves it out refuses it under the list's own code; and naming a
//      SHA-1 method in a list still admits nothing (STS-KEYS-0062).
//
// WHY IN PROCESS: the cases are documents signed with keys the test holds,
// and the mode and the lists change mid-run, the arrangement
// tests/saml_signature_algorithms.js argues.
// ===========================================================================

delete process.env.CONFIG_FILE;

const kit = require('./tools/saml_signing_kit');

const log = require('bunyan').createLogger({
  name: 'weak_xml_algorithms',
  level: process.env.LOG_LEVEL || 'info' });

const NS_SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol';
const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';
const U = kit.URIS;
const RSA_RIPEMD = U.MORE + 'rsa-ripemd160';
const PSS_RIPEMD = U.MORE7 + 'ripemd160-rsa-MGF1';
const EC_RIPEMD = U.MORE7 + 'ecdsa-ripemd160';
const RSA_SHA256 = U.MORE + 'rsa-sha256';
const RIPEMD_DIGEST = U.XENC + 'ripemd160';
const SHA256_DIGEST = U.XENC + 'sha256';

function request(id) {
  log.debug("Entering request().");
  log.debug("Leaving request().");
  return '<samlp:AuthnRequest xmlns:samlp="' + NS_SAMLP + '" ' +
    'xmlns:saml="' + NS_SAML + '" ID="' + id + '" Version="2.0" ' +
    'IssueInstant="' + new Date().toISOString() + '">' +
    '<saml:Issuer>https://sp.weak.test</saml:Issuer></samlp:AuthnRequest>';
}

module.exports = {
  name: 'weak_xml_algorithms',
  run: async function run(t) {
    const config = require('../common/config');
    const errorCodes = require('../common/error_codes');
    const stsCrypto = require('../common/crypto');
    const registry = require('../common/crypto_impl/algorithm_registry');
    const policy = require('../common/signature_policy');
    const product = { 'global.mode': 'product' };

    // Keys of 3072 bits, so product's RSA floor is not what answers.
    const ripemdKey = kit.keyFor(['rsa-ripemd160', RSA_RIPEMD, 'rsa',
      { modulusLength: 3072 }, { hash: 'ripemd160' }]);
    const sha256Key = Object.assign({}, ripemdKey, {
      name: 'rsa-sha256', uri: RSA_SHA256, how: { hash: 'sha256' } });
    const ripemdSigned = kit.signEnveloped(stsCrypto, request('_w1'),
                                           ripemdKey);
    const ripemdDigested = kit.signEnveloped(stsCrypto, request('_w2'),
      sha256Key, { digestUri: RIPEMD_DIGEST });
    const verify = function (xml) {
      return stsCrypto.verifyXmlSignature(xml,
        { element: 'AuthnRequest', certPem: ripemdKey.cert.pem });
    };
    const verdictOf = function (method, digest) {
      return stsCrypto.xmlAlgorithmVerdict(method, [digest]);
    };

    // -----------------------------------------------------------------------
    t.log.info('A. the registry: where the weak rows are');
    // -----------------------------------------------------------------------
    const weakNotSha1 = registry.on('xml').concat(registry.on('jose'),
      registry.on('cose'), registry.on('httpsig'), registry.on('di'),
      registry.on('x509')).filter(function (row) {
      return row.weak && !row.sha1;
    });
    t.check(weakNotSha1.length >= 3, 'the RIPEMD-160 SignatureMethods are ' +
            'the weak rows that are not SHA-1',
    weakNotSha1.map(function (r) {
      return r.id;
    }).join(','));
    t.check(weakNotSha1.every(function (row) {
      return row.x509 === null && row.oid === null;
    }), 'none has an X.509 spelling, which the weak rule does not reach');
    kit.withSettings(config, product, function () {
      ['jose', 'cose', 'httpsig', 'di', 'xml'].forEach(function (surface) {
        registry.on(surface).filter(function (row) {
          return row.weak && !row.sha1;
        }).forEach(function (row) {
          const cause = policy.acceptCause(surface, String(row[surface]));
          t.check(!!cause && cause.code === 'STS-KEYS-0275',
                  'product: ' + surface + ' ' + row.id + ' is refused, ' +
                  'STS-KEYS-0275', JSON.stringify(cause));
        });
      });
      const described = policy.describe().surfaces.xml.rows.filter(
        function (row) {
          return row.id === 'RSA-RIPEMD160';
        })[0];
      t.check(described && described.accepts === false && described.weak,
              'product: the console\'s policy view draws RSA-RIPEMD160 as ' +
              'not accepted', JSON.stringify(described));
    });

    // -----------------------------------------------------------------------
    t.log.info('B. development: accepted, recorded weak');
    // -----------------------------------------------------------------------
    const devSigned = verify(ripemdSigned);
    t.check(devSigned.ok && devSigned.weak && !devSigned.sha1,
            'development: an RSA-RIPEMD160 document verifies, recorded weak',
            devSigned.why);
    const devDigested = verify(ripemdDigested);
    t.check(devDigested.ok && devDigested.weak,
            'development: a RIPEMD-160 DigestMethod verifies, recorded weak',
            devDigested.why);
    [RSA_RIPEMD, PSS_RIPEMD, EC_RIPEMD].forEach(function (method) {
      const v = verdictOf(method, SHA256_DIGEST);
      t.check(v.problem === '' && v.weak, 'development: ' + method +
              ' is usable, weak', v.problem);
    });

    // -----------------------------------------------------------------------
    t.log.info('C. product: refused, STS-KEYS-0275');
    // -----------------------------------------------------------------------
    kit.withSettings(config, product, function () {
      const signed = verify(ripemdSigned);
      t.check(!signed.ok && errorCodes.codeOf(signed) === 'STS-KEYS-0275',
              'product: an RSA-RIPEMD160 document is refused, STS-KEYS-0275',
              errorCodes.codeOf(signed) + ' ' + signed.why);
      const digested = verify(ripemdDigested);
      t.check(!digested.ok &&
              errorCodes.codeOf(digested) === 'STS-KEYS-0275',
              'product: a RIPEMD-160 DigestMethod is refused, STS-KEYS-0275',
              errorCodes.codeOf(digested) + ' ' + digested.why);
      [RSA_RIPEMD, PSS_RIPEMD, EC_RIPEMD].forEach(function (method) {
        t.equal(verdictOf(method, SHA256_DIGEST).code, 'STS-KEYS-0275',
                'product: ' + method + ' is refused');
      });
      t.check(verdictOf(RSA_SHA256, SHA256_DIGEST).problem === '',
              'product: RSA-SHA256 over SHA-256 is still accepted');
    });

    // -----------------------------------------------------------------------
    t.log.info('D. product, the accept lists naming it');
    // -----------------------------------------------------------------------
    kit.withSettings(config, product, function () {
      const listed = config.setOverride('saml.acceptedSignatureAlgorithms',
                                        'RS256,RSA-RIPEMD160');
      t.check(listed.ok !== false, 'product: the accept list may name ' +
              'RSA-RIPEMD160', JSON.stringify(listed.errors || ''));
      const signed = verify(ripemdSigned);
      t.check(signed.ok && signed.weak,
              'product: named in saml.acceptedSignatureAlgorithms, an ' +
              'RSA-RIPEMD160 document verifies, still recorded weak',
              errorCodes.codeOf(signed) + ' ' + signed.why);
      t.equal(verdictOf(EC_RIPEMD, SHA256_DIGEST).code, 'STS-KEYS-0182',
              'product: a RIPEMD-160 method the list leaves out is refused ' +
              'under the list\'s own code');
      config.setOverride('saml.acceptedSignatureAlgorithms', 'RS256,RS1');
      t.equal(verdictOf(U.DS + 'rsa-sha1', SHA256_DIGEST).code,
              'STS-KEYS-0062', 'product: a list naming RSA-SHA1 still ' +
              'admits no SHA-1');
      config.clearOverride('saml.acceptedSignatureAlgorithms');

      const digests = config.setOverride('saml.acceptedDigestAlgorithms',
                                         'SHA-256,RIPEMD-160');
      t.check(digests.ok !== false, 'product: the digest list may name ' +
              'RIPEMD-160', JSON.stringify(digests.errors || ''));
      const digested = verify(ripemdDigested);
      t.check(digested.ok && digested.weak,
              'product: named in saml.acceptedDigestAlgorithms, a ' +
              'RIPEMD-160 DigestMethod verifies, still recorded weak',
              errorCodes.codeOf(digested) + ' ' + digested.why);
      config.clearOverride('saml.acceptedDigestAlgorithms');
    });
    config.clearOverride('saml.acceptedSignatureAlgorithms');
    config.clearOverride('saml.acceptedDigestAlgorithms');
  }
};
