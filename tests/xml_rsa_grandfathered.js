// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// tests/xml_rsa_grandfathered.js — PARTNER KEYS UNDER THE XML RSA FLOOR
// REGISTERED BEFORE 1.2.0 KEEP VERIFYING (#2404, rcbj's decision on the
// review of #2408).
//
// What is held, in product mode and in the default realm (cleaned up after):
//   A. a 1024-bit service provider certificate, a federation partner's and a
//      person's stored certificate registered before the upgrade step are
//      refused STS-KEYS-0255 until the step runs, and verify after it, with
//      one STS-SAML-0122 warning per key;
//   B. a new registration under the floor is still refused STS-KEYS-0256;
//   C. a key registered after the step is not grandfathered;
//   D. the record survives a restart: the persisted rows put back through
//      the store's restore accessor (what a start does) answer again;
//   E. two processes running the step at once write one record;
//   F. saml.xmlSignatureRsaHonourGrandfathered off refuses them, and the
//      view names each key with the value to paste.
//
// Mutants run against it: grandfathering ignored in crypto.js (A2, D2 red),
// every key read as grandfathered (C1 red).

const config = require('../common/config');
const stsCrypto = require('../common/crypto');
const errorCodes = require('../common/error_codes');
const realms = require('../common/realms');
const kit = require('./tools/saml_signing_kit');

const log = require('bunyan').createLogger({
  name: 'xml_rsa_grandfathered',
  level: process.env.LOG_LEVEL || 'info' });

const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
const HANDLE = 'saml.xmlRsaGrandfathered';

function rsaKey(bits, name) {
  log.debug("Entering rsaKey(). " + bits);
  log.debug("Leaving rsaKey().");
  return kit.keyFor([name, RSA_SHA256, 'rsa', { modulusLength: bits },
                     { hash: 'sha256' }]);
}

// One enveloped signature by `key`, verified against its certificate, in
// product mode: `{ ok, code }`.
function verifyIn(mode, key) {
  log.debug("Entering verifyIn(). " + key.name);
  const xml = '<samlp:AuthnRequest ' +
    'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' +
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_' + key.name +
    '" Version="2.0" IssueInstant="2026-12-01T00:00:00Z">' +
    '<saml:Issuer>https://sp.example.test/</saml:Issuer>' +
    '</samlp:AuthnRequest>';
  const signed = kit.signEnveloped(stsCrypto, xml, key);
  const answer = kit.withSettings(config, { 'global.mode': mode }, function () {
    return stsCrypto.verifyXmlSignature(signed,
      { element: 'AuthnRequest', certPem: key.cert.pem });
  });
  log.debug("Leaving verifyIn().");
  return { ok: !!answer.ok, code: errorCodes.codeOf(answer) || '' };
}

// The persisted store's handle, to read and restore its rows.
function handle() {
  log.debug("Entering handle().");
  log.debug("Leaving handle().");
  return realms.handles().find(function (row) {
    return row.handle === HANDLE;
  });
}

// Every row of the default realm's record, then the record emptied.
function takeRecord() {
  log.debug("Entering takeRecord().");
  const h = handle();
  const rows = h.dump('');
  rows.forEach(function (row) {
    h.remove('', row.key);
  });
  log.debug("Leaving takeRecord(). " + rows.length);
  return rows;
}

// Counts the STS-SAML-0122 warning lines naming a digest while `fn` runs.
function warningsDuring(digest, fn) {
  log.debug("Entering warningsDuring().");
  const bunyan = require('bunyan');
  const original = bunyan.prototype.warn;
  let count = 0;
  bunyan.prototype.warn = function warn() {
    const text = Array.prototype.join.call(arguments, ' ');
    if (text.indexOf('STS-SAML-0122') >= 0 && text.indexOf(digest) >= 0) {
      count += 1;
    }
    return original.apply(this, arguments);
  };
  try {
    fn();
  } finally {
    bunyan.prototype.warn = original;
  }
  log.debug("Leaving warningsDuring(). " + count);
  return count;
}

async function run(t) {
  log.debug("Entering run().");
  require('../ldap/ldap_server');
  const ldap = require('../ldap/ldap_server');
  const applications = require('../common/applications');
  const federation = require('../federation/federation');
  const adminActions = require('../admin-core/admin_actions');
  const grandfathered = require('../common/xml_rsa_grandfathered');
  const before = takeRecord();
  const stamp = String(Date.now());
  const spKey = rsaKey(1024, 'gf-sp');
  const fedKey = rsaKey(1024, 'gf-fed');
  const personKey = rsaKey(1024, 'gf-person');
  const lateKey = rsaKey(1024, 'gf-late');
  const freshKey = rsaKey(1024, 'gf-fresh');
  const digest = function (key) {
    log.debug("Entering digest().");
    log.debug("Leaving digest().");
    return stsCrypto.xmlRsaKeyFacts(key.cert.b64).thumbprint;
  };
  const sp = 'https://gf-' + stamp + '.sp.test/saml';
  const fedId = 'gf-' + stamp;
  const person = 'gf' + stamp.slice(-8);
  try {
    // Registered before the upgrade step: development mode has no floor.
    await kit.withSettings(config, { 'global.mode': 'development' },
      async function () {
      applications.createApplication({ identifier: sp,
        kind: 'saml2-service-provider', protocol: 'SAML 2.0',
        fields: { samlEntityId: sp } });
      applications.updateApplication(sp, {
        attribute: 'samlSigningCertificate', mode: 'add',
        value: spKey.cert.b64 });
      federation.create({ fedId: fedId, fedRole: 'service-provider',
                          fedProtocol: 'saml2' });
      federation.update(fedId, { field: 'fedSigningCertificate',
                                 value: fedKey.cert.b64 });
      ldap.createUser(person, { invent: false });
      await adminActions.usersAction({ action: 'add-certificate',
        user: person, certificate: personKey.cert.pem },
        { actor: 'test', via: 'test' });
    });

    t.log.info('=== A. registered before the step: refused, then ' +
               'grandfathered ===');
    const beforeStep = verifyIn('product', spKey);
    t.check(!beforeStep.ok && beforeStep.code === 'STS-KEYS-0255',
            'A1. before the upgrade step a registered 1024-bit key is ' +
            'refused STS-KEYS-0255', JSON.stringify(beforeStep));
    const done = await grandfathered.recordOnce();
    t.check(done.recorded === true && done.count >= 3,
            'A2. the step records the service provider\'s, the ' +
            'partner\'s and the stored certificate\'s keys',
            JSON.stringify({ done: done,
                             keys: grandfathered.view('').keys }));
    let after = null;
    const warned = warningsDuring(digest(spKey), function () {
      after = verifyIn('product', spKey);
      verifyIn('product', spKey);
    });
    t.check(after.ok, 'A3. after the step the service provider\'s key ' +
            'verifies in product', JSON.stringify(after));
    t.equal(warned, 1, 'A4. and is warned about once (STS-SAML-0122)');
    t.check(verifyIn('product', fedKey).ok &&
            verifyIn('product', personKey).ok,
            'A5. the partner\'s and the stored certificate\'s keys verify too');
    const again = await grandfathered.recordOnce();
    t.check(again.already === true, 'A6. the step runs once per realm',
            JSON.stringify(again));

    t.log.info('=== B. a new registration is still refused ===');
    const newSp = await kit.withSettings(config, { 'global.mode': 'product' },
      function () {
        return applications.updateApplication(sp, {
          attribute: 'samlSigningCertificate', mode: 'add',
          value: freshKey.cert.b64 });
      });
    t.check(!newSp.ok && errorCodes.codeOf(newSp) === 'STS-KEYS-0256',
            'B1. a 1024-bit certificate registered after the upgrade is ' +
            'refused STS-KEYS-0256', JSON.stringify(newSp));

    t.log.info('=== C. a key added after the step is not grandfathered ===');
    kit.withSettings(config, { 'global.mode': 'development' }, function () {
      applications.updateApplication(sp, {
        attribute: 'samlSigningCertificate', mode: 'add',
        value: lateKey.cert.b64 });
    });
    const late = verifyIn('product', lateKey);
    t.check(!late.ok && late.code === 'STS-KEYS-0255',
            'C1. a key registered after the step (in development) is refused ' +
            'in product', JSON.stringify(late));

    t.log.info('=== D. the record survives a restart ===');
    const kept = takeRecord();
    const gone = verifyIn('product', spKey);
    kept.forEach(function (row) {
      handle().restore('', row.key, row.value);
    });
    const back = verifyIn('product', spKey);
    t.check(!gone.ok && back.ok && kept.length >= 4,
            'D1. emptied the key is refused; the persisted rows restored ' +
            'it verifies again', JSON.stringify({ gone: gone, back: back,
                                                 rows: kept.length }));
    t.check(grandfathered.recorded() !== null,
            'D2. the mark is restored with the rows, so the step stays off');

    t.log.info('=== E. two processes at once write one record ===');
    takeRecord();
    const both = await Promise.all([grandfathered.recordOnce(),
                                    grandfathered.recordOnce()]);
    const wrote = both.filter(function (one) {
      return one.recorded;
    });
    const marks = handle().dump('').filter(function (row) {
      return row.key === '@recorded';
    });
    t.check(wrote.length === 1 && marks.length === 1,
            'E1. one of two concurrent steps records, the other stands back',
            JSON.stringify(both));
    t.check(verifyIn('product', spKey).ok,
            'E2. and the one record grandfathers the key');

    t.log.info('=== F. switched off, and the view ===');
    const off = kit.withSettings(config, { 'global.mode': 'product',
      'saml.xmlSignatureRsaHonourGrandfathered': false }, function () {
      return verifyIn('product', spKey);
    });
    t.check(!off.ok && off.code === 'STS-KEYS-0255',
            'F1. with saml.xmlSignatureRsaHonourGrandfathered off the key is ' +
            'refused', JSON.stringify(off));
    const view = grandfathered.view('application');
    const row = view.keys.find(function (one) {
      return one.thumbprint === digest(spKey);
    });
    t.check(!!row && row.exemptValue === digest(spKey) &&
            row.partners.some(function (one) {
              return one.name === sp;
            }) && view.recordedAt !== '' && view.honoured === true,
            'F2. the view names the service provider and the value to paste',
            JSON.stringify(view));
    const fedView = grandfathered.view('federation');
    t.check(fedView.keys.some(function (one) {
      return one.thumbprint === digest(fedKey);
    }) && !fedView.keys.some(function (one) {
      return one.thumbprint === digest(spKey);
    }), 'F3. the federation view holds the partner\'s key and not the ' +
            'service provider\'s');
  } finally {
    takeRecord();
    before.forEach(function (row) {
      handle().restore('', row.key, row.value);
    });
    applications.deleteApplication(sp);
    federation.remove(fedId);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'xml_rsa_grandfathered',
  describe: 'Partner RSA keys under the XML floor registered before 1.2.0 ' +
            'keep verifying (STS-SAML-0122) once the per-realm upgrade step ' +
            'records them, survive a restart, are recorded once by two ' +
            'concurrent steps, and a later or new key is still refused',
  run: run
};
