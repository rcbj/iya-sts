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
// product `saml.xmlSignatureMinRsaBits` is 3072 now; development keeps no
// floor. One partner is let through by its key's digest in
// `saml.xmlSignatureRsaExemptKeys`. The claims, on each verifier that
// resolves a key (an enveloped signature, a nested element, the Redirect
// binding's query string):
//
//   A. development: a 1024-bit key verifies, as before;
//   B. product: a 1024-bit key is refused STS-KEYS-0255, before any
//      cryptography, and not reported as a signature that does not verify;
//      a new 2048-bit key is refused the same way; a 3072-bit key verifies;
//   C. product with the setting lowered to 1024: the 1024-bit key verifies;
//   D. product with the key's SPKI SHA-256 listed (with colons and in upper
//      case, as an operator may paste it): it verifies, and another 1024-bit
//      key is still refused;
//   E. the setting's defaults read back as 3072 and 0.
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

function allRefusedByFloor(v, bits) {
  log.debug("Entering allRefusedByFloor().");
  const each = [v.enveloped, v.nested, v.query];
  const named = new RegExp((bits || 1024) + '-bit RSA key');
  log.debug("Leaving allRefusedByFloor().");
  return each.every(function (one) {
    return !one.ok && errorCodes.codeOf(one) === CODE &&
      named.test(String(one.why || ''));
  });
}

function spkiDigest(key) {
  log.debug("Entering spkiDigest().");
  log.debug("Leaving spkiDigest().");
  return nodeCrypto.createHash('sha256')
    .update(key.publicKey.export({ type: 'spki', format: 'der' }))
    .digest('hex');
}

// ---------------------------------------------------------------------------
// F. A CERTIFICATE UNDER THE FLOOR IS REFUSED WHERE IT IS REGISTERED
// (STS-KEYS-0256): a service provider's signing certificate and a
// federation relationship's fedSigningCertificate. Each door writes nothing;
// the exempted key and a 3072-bit key register; a new 2048-bit key is
// refused; development refuses none. A person's stored certificate is
// refused under the floors too since #2602 (rcbj, superseding the review of
// #2408's S5), with STS-ADMIN-1102 while keys.storedCertificateRsaFloor is
// on, and stored as before with it off.
// ---------------------------------------------------------------------------
async function registration(t, small, mid, large) {
  log.debug("Entering registration().");
  t.log.info('=== F. a certificate under the floor is refused at ' +
             'registration ===');
  require('../ldap/ldap_server');
  const ldap = require('../ldap/ldap_server');
  const applications = require('../common/applications');
  const federation = require('../federation/federation');
  const adminActions = require('../admin-core/admin_actions');
  const stamp = String(Date.now());
  const REG = 'STS-KEYS-0256';
  const sp = 'https://floor-' + stamp + '.sp.test/saml';
  const made = applications.createApplication({ identifier: sp,
    kind: 'saml2-service-provider', protocol: 'SAML 2.0',
    fields: { samlEntityId: sp } });
  t.check(made.ok, 'F0. a service provider to register certificates on',
          JSON.stringify(made.errors || ''));
  const setCert = function (b64) {
    log.debug("Entering setCert().");
    log.debug("Leaving setCert().");
    return applications.updateApplication(sp, {
      attribute: 'samlSigningCertificate', mode: 'add', value: b64 });
  };
  const held = function () {
    log.debug("Entering held().");
    const fields = (applications.get(sp) || {}).fields || {};
    log.debug("Leaving held().");
    return [].concat(fields.samlSigningCertificate || []);
  };
  const prodSp = await kit.withSettings(config, { 'global.mode': 'product' },
    function () {
      return setCert(small.cert.b64);
    });
  t.check(!prodSp.ok && errorCodes.codeOf(prodSp) === REG &&
          /1024 bits/.test(String((prodSp.errors || [])[0])) &&
          /saml\.xmlSignatureRsaExemptKeys/.test(
            String((prodSp.errors || [])[0])) &&
          held().indexOf(small.cert.b64) < 0,
          'F1. in product a 1024-bit service provider certificate is ' +
          'refused STS-KEYS-0256, naming the setting, and is not written',
          JSON.stringify(prodSp));
  const digest = spkiDigest(small);
  t.check(String((prodSp.errors || [])[0]).indexOf(digest) >= 0,
          'F2. the refusal names the key digest that would exempt it');
  const exemptSp = await kit.withSettings(config, { 'global.mode': 'product',
    'saml.xmlSignatureRsaExemptKeys': digest }, function () {
    return setCert(small.cert.b64);
  });
  // Exempted, the floor's refusal is gone; product's older rule for a
  // registered service provider certificate (2048 bits, STS-REG-0160, the
  // JOSE key sizes' predicate) still applies to it, and is unchanged here.
  t.check(errorCodes.codeOf(exemptSp) !== REG &&
          !/saml\.xmlSignatureRsaExemptKeys/.test(
            String((exemptSp.errors || [])[0])),
          'F3. exempted by its digest the floor no longer refuses it ' +
          '(the older product rule may)', JSON.stringify(exemptSp));
  const largeSp = await kit.withSettings(config, { 'global.mode': 'product' },
    function () {
      return setCert(large.cert.b64);
    });
  t.check(largeSp.ok, 'F4. a 3072-bit certificate registers in product',
          JSON.stringify(largeSp));
  const midSp = await kit.withSettings(config, { 'global.mode': 'product' },
    function () {
      return setCert(mid.cert.b64);
    });
  t.check(!midSp.ok && errorCodes.codeOf(midSp) === REG &&
          /2048 bits/.test(String((midSp.errors || [])[0])) &&
          held().indexOf(mid.cert.b64) < 0,
          'F4a. a new 2048-bit certificate is refused STS-KEYS-0256 in ' +
          'product and is not written', JSON.stringify(midSp));

  // A federation relationship's signing certificate.
  const fedId = 'floor-' + stamp;
  const fedMade = federation.create({ fedId: fedId,
    fedRole: 'service-provider', fedProtocol: 'saml2' });
  t.check(!!fedMade && fedMade.ok !== false,
          'F5. a relationship to set a certificate on',
          JSON.stringify(fedMade));
  const fedSet = function (b64) {
    log.debug("Entering fedSet().");
    log.debug("Leaving fedSet().");
    return federation.update(fedId, { field: 'fedSigningCertificate',
                                       value: b64 });
  };
  const prodFed = await kit.withSettings(config, { 'global.mode': 'product' },
    function () {
      return fedSet(small.cert.b64);
    });
  t.check(!prodFed.ok && errorCodes.codeOf(prodFed) === REG &&
          String((federation.get(fedId) || {}).fedSigningCertificate || '') !==
            small.cert.b64,
          'F6. in product a 1024-bit fedSigningCertificate is refused ' +
          'STS-KEYS-0256 and not written', JSON.stringify(prodFed));
  const devFed = await kit.withSettings(config,
    { 'global.mode': 'development' }, function () {
      return fedSet(small.cert.b64);
    });
  t.check(devFed.ok, 'F7. in development it is set',
          JSON.stringify(devFed));

  // A stored certificate on a person's entry.
  const person = 'floor' + stamp.slice(-8);
  ldap.createUser(person, { invent: false });
  const store = function (pem) {
    log.debug("Entering store().");
    log.debug("Leaving store().");
    return adminActions.usersAction({ action: 'add-certificate',
      user: person, certificate: pem }, { actor: 'test', via: 'test' });
  };
  const heldNow = function () {
    log.debug("Entering heldNow().");
    log.debug("Leaving heldNow().");
    return ((ldap.storedCertificatesOf('person', person) || {})
      .certificates || []).length;
  };
  // REFUSED SINCE #2602 (rcbj 2026-12-10, superseding the review of #2408's
  // S5): a stored certificate is the TLS sign-in binding and a WS-Trust
  // signer, and both hold it to the floors.
  const refusedSmall = await kit.withSettings(config,
    { 'global.mode': 'product' }, function () {
      return store(small.cert.pem);
    });
  const refusedMid = await kit.withSettings(config,
    { 'global.mode': 'product' }, function () {
      return store(mid.cert.pem);
    });
  t.check(!refusedSmall.ok && !refusedMid.ok &&
          errorCodes.codeOf(refusedMid) === 'STS-ADMIN-1102' &&
          heldNow() === 0,
          'F8. in product a 1024-bit and a 2048-bit stored certificate are ' +
          'refused STS-ADMIN-1102, and nothing is written',
          JSON.stringify(refusedMid));
  const prodStored = await kit.withSettings(config,
    { 'global.mode': 'product', 'keys.storedCertificateRsaFloor': false },
    function () {
      return store(small.cert.pem);
    });
  t.check(prodStored.ok && heldNow() === 1,
          'F9. with keys.storedCertificateRsaFloor off a 1024-bit one is ' +
          'stored, as before #2602', JSON.stringify(prodStored));
  const largeStored = await kit.withSettings(config,
    { 'global.mode': 'product' }, function () {
      return store(large.cert.pem);
    });
  t.check(largeStored.ok && heldNow() === 2,
          'F9b. with it on a 3072-bit one is stored',
          JSON.stringify(largeStored));
  t.equal(stsCrypto.xmlRsaFloorRegistrationProblem(small.cert.b64), '',
          'F10. with no floor (development) the registration check is empty');
  log.debug("Leaving registration().");
}

// G. saml.xmlSignatureRsaExemptKeys holds key digests and nothing else.
function exemptListRule(t, small) {
  log.debug("Entering exemptListRule().");
  t.log.info('=== G. the exempt list is 64 hex characters an entry ===');
  const KEY = 'saml.xmlSignatureRsaExemptKeys';
  const digest = spkiDigest(small);
  const write = function (value) {
    log.debug("Entering write().");
    const out = config.setOverride(KEY, value);
    config.clearOverride(KEY);
    log.debug("Leaving write().");
    return out;
  };
  const bad = write('abc,' + digest);
  t.check(!!bad && bad.ok === false &&
          errorCodes.codeOf(bad) === 'STS-KEYS-0257',
          'G1. an entry that is not 64 hex characters is refused ' +
          'STS-KEYS-0257', JSON.stringify(bad));
  const colons = digest.toUpperCase().match(/../g).join(':');
  const good = write(digest + ', ' + colons);
  t.check(!good || good.ok !== false,
          'G2. a lower-case digest and an upper-case one with colons are ' +
          'accepted', JSON.stringify(good));
  const empty = write('');
  t.check(!empty || empty.ok !== false, 'G3. an empty list is accepted',
          JSON.stringify(empty));
  log.debug("Leaving exemptListRule().");
}

// H. The refusal is logged once per key, in a bounded LRU: a key refused
// again is not logged again, and past the bound the oldest is forgotten.
function floorLogging(t) {
  log.debug("Entering floorLogging().");
  t.log.info('=== H. the refusal is logged once per key ===');
  const fresh = rsaKey(1024, 'rsa-1024-logged');
  const bunyan = require('bunyan');
  const lines = [];
  const original = bunyan.prototype.warn;
  bunyan.prototype.warn = function warn() {
    const text = Array.prototype.join.call(arguments, ' ');
    if (text.indexOf('STS-KEYS-0255') >= 0 &&
        text.indexOf(spkiDigest(fresh)) >= 0) {
      lines.push(text);
    }
    return original.apply(this, arguments);
  };
  try {
    kit.withSettings(config, { 'global.mode': 'product' }, function () {
      verdicts(fresh);
      verdicts(fresh);
    });
  } finally {
    bunyan.prototype.warn = original;
  }
  t.equal(lines.length, 1, 'H1. a key refused six times (three verifiers, ' +
          'twice) is logged once, with its digest');
  log.debug("Leaving floorLogging().");
}

// I. A service provider's request signed by a key under the floor keeps the
// verifier's code (STS-KEYS-0255), not the generic "not checkable" 0062.
function requestCode(t, small) {
  log.debug("Entering requestCode().");
  t.log.info('=== I. a request refused for the floor carries its code ===');
  const requestSignature = require('../saml/request_signature');
  const signed = kit.signEnveloped(stsCrypto, document('_req'), small);
  const answer = kit.withSettings(config, { 'global.mode': 'product' },
    function () {
      return requestSignature.assess({ binding: 'post', xml: signed,
        rootLocalName: 'AuthnRequest', messageField: 'SAMLRequest',
        params: {}, fields: { samlSigningCertificate: small.cert.b64 } });
    });
  t.check(answer.outcome === 'failed' && answer.errorCode === CODE,
          'I1. an AuthnRequest signed by a registered 1024-bit key is ' +
          'refused in product as STS-KEYS-0255', JSON.stringify(answer));
  log.debug("Leaving requestCode().");
}

async function run(t) {
  log.debug("Entering run().");
  const small = rsaKey(1024, 'rsa-1024');
  const other = rsaKey(1024, 'rsa-1024-other');
  const mid = rsaKey(2048, 'rsa-2048');
  const large = rsaKey(3072, 'rsa-3072');

  t.log.info('=== A. development: no floor ===');
  const dev = kit.withSettings(config, { 'global.mode': 'development' },
    function () {
      return verdicts(small);
    });
  t.check(allOk(dev), 'A1. in development a 1024-bit key verifies an XML ' +
          'signature on every verifier, as before', summary(dev));

  t.log.info('=== B. product: 3072 ===');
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
  t.check(allOk(prodLarge), 'B3. in product a 3072-bit key verifies',
          summary(prodLarge));
  const prodMid = kit.withSettings(config, { 'global.mode': 'product' },
    function () {
      return verdicts(mid);
    });
  t.check(allRefusedByFloor(prodMid, 2048),
          'B4. in product a new 2048-bit key is refused STS-KEYS-0255 on ' +
          'every verifier', summary(prodMid));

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
    'saml.xmlSignatureRsaExemptKeys': pasted },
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
  }), 3072, 'E1. saml.xmlSignatureMinRsaBits is 3072 in product');
  t.equal(kit.withSettings(config, { 'global.mode': 'development' },
    function () {
      return Number(config.value('saml.xmlSignatureMinRsaBits'));
    }), 0, 'E2. and 0, no floor, in development');
  floorLogging(t);
  requestCode(t, small);
  exemptListRule(t, small);
  await registration(t, small, mid, large);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'xml_signature_rsa_floor',
  describe: 'XML signatures are held to a 3072-bit RSA floor in product ' +
            '(saml.xmlSignatureMinRsaBits), refused STS-KEYS-0255 on every ' +
            'verifier, with no floor in development, the setting lowering ' +
            'it and one key exempted by its digest',
  run: run
};
