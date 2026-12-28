// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// tests/xml_rsa_grandfathered.js — PARTNER KEYS UNDER THE XML RSA FLOOR
// REGISTERED BEFORE 1.2.0 KEEP VERIFYING (#2404, rcbj's decision on the
// review of #2408, and that review's B2, B3, S3 and S4).
//
// What is held, in product mode, in the default realm (cleaned up after):
//   A. a 1024-bit service provider certificate, RFC 7522 issuer
//      certificate, federation partner's certificate, metadata trust anchor
//      and person's stored certificate registered before the upgrade step
//      are refused STS-KEYS-0255 until the step runs and verify after it,
//      warned once (STS-SAML-0122); the anchor is used by
//      `sp_metadata.trustAnchorsFor()`; the step runs once;
//   B. a new registration under the floor is still refused STS-KEYS-0256,
//      an RFC 7522 certificate included, and a grandfathered digest is
//      refused on a NEW partner while its own partner may register it again;
//   C. a key added after the step is not grandfathered;
//   D. the record survives a restart: the persisted rows put back through
//      each store's restore accessor (what a start does) answer again;
//   E. two steps at once write one record;
//   F. the honour setting off refuses them; the views name the configured
//      partners and only count people;
//   G. the tiers: configuration global, people a cell's, and one store's
//      mark does not stop the other's scan (a cell's own people);
//   H. a realm created now is marked empty and grandfathers nothing; a
//      process whose minted state does not persist records nothing;
//   I. (#2479) where minted state persists, a verification is honoured
//      while the pass that would hold its key has not marked both stores,
//      and a registration is not.
//
// Mutants: grandfathering ignored in crypto.js (A3, D1, E2), every key read
// as grandfathered (C1, B1), the partner ignored at registration (B3), the
// people scan stopped by the global mark (G2), the realm mark removed (H1),
// the pending state ignored (I1), honoured for a registration (I2), or read
// from one generation for every size (I3, I4).

const config = require('../common/config');
const stsCrypto = require('../common/crypto');
const errorCodes = require('../common/error_codes');
const realms = require('../common/realms');
const kit = require('./tools/saml_signing_kit');

const log = require('bunyan').createLogger({
  name: 'xml_rsa_grandfathered',
  level: process.env.LOG_LEVEL || 'info' });

const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
const HANDLES = ['saml.xmlRsaGrandfathered', 'saml.xmlRsaGrandfatheredPeople'];

function rsaKey(bits, name) {
  log.debug("Entering rsaKey(). " + bits);
  log.debug("Leaving rsaKey().");
  return kit.keyFor([name, RSA_SHA256, 'rsa', { modulusLength: bits },
                     { hash: 'sha256' }]);
}

// One enveloped signature by `key`, verified against its certificate:
// `{ ok, code }`.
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

// The persisted stores' handles, to read and restore their rows.
function handle(name) {
  log.debug("Entering handle().");
  log.debug("Leaving handle().");
  return realms.handles().find(function (row) {
    return row.handle === name;
  });
}

// Every row of the default realm's two records, then both emptied.
function takeRecord() {
  log.debug("Entering takeRecord().");
  const out = {};
  HANDLES.forEach(function (name) {
    const h = handle(name);
    out[name] = h.dump('');
    out[name].forEach(function (row) {
      h.remove('', row.key);
    });
  });
  log.debug("Leaving takeRecord().");
  return out;
}

// Puts rows taken by takeRecord() back, as a start's restore does.
function putBack(taken) {
  log.debug("Entering putBack().");
  HANDLES.forEach(function (name) {
    (taken[name] || []).forEach(function (row) {
      handle(name).restore('', row.key, row.value);
    });
  });
  log.debug("Leaving putBack().");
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
  const spMetadata = require('../saml/sp_metadata');
  const tiers = require('../persistence/tiers');
  const grandfathered = require('../common/xml_rsa_grandfathered');
  const before = takeRecord();
  const stamp = String(Date.now());
  const keys = {};
  ['sp', 'rfc7522', 'fed', 'anchor', 'person', 'late', 'fresh',
   'freshAnchor'].forEach(function (name) {
    keys[name] = rsaKey(1024, 'gf-' + name);
  });
  keys.held = rsaKey(2048, 'gf-held');
  keys.late2048 = rsaKey(2048, 'gf-late2048');
  const digest = function (key) {
    log.debug("Entering digest().");
    log.debug("Leaving digest().");
    return stsCrypto.xmlRsaKeyFacts(key.cert.b64).thumbprint;
  };
  const sp = 'https://gf-' + stamp + '.sp.test/saml';
  const other = 'https://gf-other-' + stamp + '.sp.test/saml';
  const fedId = 'gf-' + stamp;
  const person = 'gf' + stamp.slice(-8);
  const ANCHORS = 'saml2.metadataTrustAnchors';
  t.check(config.value('saml.xmlSignatureRsaHonourGrandfathered') === false &&
          config.value('keys.peerRsaHonourGrandfathered') === false,
          'A0. both grandfather settings are off by default since 1.3.0');
  config.setOverride(ANCHORS, keys.anchor.cert.b64);
  // The rest of this file is the upgrade record. The flag is what makes
  // a recorded key verify; the default is off (#3486).
  config.setOverride('saml.xmlSignatureRsaHonourGrandfathered', true);
  try {
    // Registered before the upgrade step: development mode has no floor,
    // and add-certificate held none before #2602 (its switch off here).
    await kit.withSettings(config, { 'global.mode': 'development',
                                     'keys.storedCertificateRsaFloor': false },
      async function () {
        applications.createApplication({ identifier: sp,
          kind: 'saml2-service-provider', protocol: 'SAML 2.0',
          fields: { samlEntityId: sp } });
        applications.createApplication({ identifier: other,
          kind: 'saml2-service-provider', protocol: 'SAML 2.0',
          fields: { samlEntityId: other } });
        applications.updateApplication(sp, {
          attribute: 'samlSigningCertificate', mode: 'add',
          value: keys.sp.cert.b64 });
        applications.updateApplication(sp, {
          attribute: 'samlSigningCertificate', mode: 'add',
          value: keys.held.cert.b64 });
        applications.updateApplication(sp, {
          attribute: 'oauthSamlAssertionSigningCertificate', mode: 'set',
          value: keys.rfc7522.cert.pem });
        federation.create({ fedId: fedId, fedRole: 'service-provider',
                            fedProtocol: 'saml2' });
        federation.update(fedId, { field: 'fedSigningCertificate',
                                   value: keys.fed.cert.b64 });
        ldap.createUser(person, { invent: false });
        await adminActions.usersAction({ action: 'add-certificate',
          user: person, certificate: keys.person.cert.pem },
          { actor: 'test', via: 'test' });
      });

    t.log.info('=== H2. not durable here: nothing is recorded ===');
    const off = await grandfathered.recordOnce();
    t.check(off.off === true && !grandfathered.recorded(),
            'H2. a process whose minted state does not persist records ' +
            'nothing', JSON.stringify(off));

    t.log.info('=== A. registered before the step: refused, then ' +
               'grandfathered ===');
    const beforeStep = verifyIn('product', keys.sp);
    t.check(!beforeStep.ok && beforeStep.code === 'STS-KEYS-0255',
            'A1. before the upgrade step a registered 1024-bit key is ' +
            'refused STS-KEYS-0255', JSON.stringify(beforeStep));
    const heldBefore = verifyIn('product', keys.held);
    t.check(!heldBefore.ok && heldBefore.code === 'STS-KEYS-0255',
            'A1b. a registered 2048-bit key is refused until the 3072-bit ' +
            'pass records it', JSON.stringify(heldBefore));
    const done = await grandfathered.recordOnce({ anywhere: true });
    t.check(done.recorded === true && done.configured.count >= 4 &&
            done.people.count >= 1,
            'A2. the step records the service provider\'s, the RFC 7522 ' +
            'issuer\'s, the partner\'s and the anchor\'s keys (global) and ' +
            'the stored certificate\'s (people)', JSON.stringify(done));
    let after = null;
    const warned = warningsDuring(digest(keys.sp), function () {
      after = verifyIn('product', keys.sp);
      verifyIn('product', keys.sp);
    });
    t.check(after.ok, 'A3. after the step the service provider\'s key ' +
            'verifies in product', JSON.stringify(after));
    t.equal(warned, 1, 'A4. and is warned about once (STS-SAML-0122)');
    t.check(['rfc7522', 'fed', 'person', 'anchor'].every(function (name) {
      return verifyIn('product', keys[name]).ok;
    }), 'A5. the RFC 7522, partner, stored and anchor keys verify too');
    const heldAfter = verifyIn('product', keys.held);
    t.check(heldAfter.ok,
            'A5b. a 2048-bit key registered before the step verifies after ' +
            'the 3072-bit pass', JSON.stringify(heldAfter));
    const anchors = kit.withSettings(config, { 'global.mode': 'product' },
      function () {
        return spMetadata.trustAnchorsFor({});
      });
    t.check(anchors.indexOf(keys.anchor.cert.b64) >= 0,
            'A6. the grandfathered metadata trust anchor is used in product',
            JSON.stringify(anchors.length));
    const again = await grandfathered.recordOnce({ anywhere: true });
    t.check(again.already === true, 'A7. the step runs once per realm',
            JSON.stringify(again));

    t.log.info('=== B. a new registration is still refused ===');
    const prod = function (fn) {
      log.debug("Entering prod().");
      log.debug("Leaving prod().");
      return kit.withSettings(config, { 'global.mode': 'product' }, fn);
    };
    const newSp = prod(function () {
      return applications.updateApplication(sp, {
        attribute: 'samlSigningCertificate', mode: 'add',
        value: keys.fresh.cert.b64 });
    });
    t.check(!newSp.ok && errorCodes.codeOf(newSp) === 'STS-KEYS-0256',
            'B1. a 1024-bit certificate registered after the upgrade is ' +
            'refused STS-KEYS-0256', JSON.stringify(newSp));
    const late2048 = prod(function () {
      return applications.updateApplication(other, {
        attribute: 'samlSigningCertificate', mode: 'add',
        value: keys.late2048.cert.b64 });
    });
    t.check(!late2048.ok && errorCodes.codeOf(late2048) === 'STS-KEYS-0256',
            'B1b. a 2048-bit certificate registered after the step is ' +
            'refused STS-KEYS-0256', JSON.stringify(late2048));
    const new7522 = prod(function () {
      return applications.updateApplication(other, {
        attribute: 'oauthSamlAssertionSigningCertificate', mode: 'set',
        value: keys.fresh.cert.pem });
    });
    t.check(!new7522.ok && errorCodes.codeOf(new7522) === 'STS-KEYS-0256',
            'B2. a 1024-bit RFC 7522 issuer certificate is refused ' +
            'STS-KEYS-0256', JSON.stringify(new7522));
    const onOther = prod(function () {
      return applications.updateApplication(other, {
        attribute: 'samlSigningCertificate', mode: 'add',
        value: keys.sp.cert.b64 });
    });
    t.check(!onOther.ok && errorCodes.codeOf(onOther) === 'STS-KEYS-0256',
            'B3. a grandfathered digest is refused on a NEW partner',
            JSON.stringify(onOther));
    // The floor's own answer: its own partner may register it again (a
    // metadata consumed again). In product the certificate door's
    // paranoid check (`certificate_trust.registrationProblem()`) refuses a
    // 1024-bit certificate anyway, so this is asked of the floor itself.
    const onOwn = prod(function () {
      return stsCrypto.xmlRsaFloorRegistrationProblem(keys.sp.cert.b64,
        { kind: 'application', name: sp });
    });
    const onNew = prod(function () {
      return stsCrypto.xmlRsaFloorRegistrationProblem(keys.sp.cert.b64,
        { kind: 'application', name: other });
    });
    t.check(onOwn === '' && onNew !== '',
            'B4. the floor admits a grandfathered key on its own partner and ' +
            'not on another', JSON.stringify([onOwn, onNew]));

    t.log.info('=== C. a key added after the step is not grandfathered ===');
    kit.withSettings(config, { 'global.mode': 'development' }, function () {
      applications.updateApplication(sp, {
        attribute: 'samlSigningCertificate', mode: 'add',
        value: keys.late.cert.b64 });
    });
    const late = verifyIn('product', keys.late);
    t.check(!late.ok && late.code === 'STS-KEYS-0255',
            'C1. a key registered after the step (in development) is refused ' +
            'in product', JSON.stringify(late));
    config.setOverride(ANCHORS, keys.anchor.cert.b64 + ',' +
                       keys.freshAnchor.cert.b64);
    const anchorsLate = prod(function () {
      return spMetadata.trustAnchorsFor({});
    });
    t.check(anchorsLate.indexOf(keys.freshAnchor.cert.b64) < 0 &&
            anchorsLate.indexOf(keys.anchor.cert.b64) >= 0,
            'C2. an anchor added after the step is not used; the old one is');

    t.log.info('=== D. the record survives a restart ===');
    const kept = takeRecord();
    const gone = verifyIn('product', keys.sp);
    const goneP = verifyIn('product', keys.person);
    putBack(kept);
    t.check(!gone.ok && !goneP.ok && verifyIn('product', keys.sp).ok &&
            verifyIn('product', keys.person).ok,
            'D1. emptied the keys are refused; the persisted rows restored ' +
            'they verify again', JSON.stringify({ gone: gone, goneP: goneP }));
    t.check(grandfathered.recorded() !== null &&
            grandfathered.recordedPeople() !== null,
            'D2. both marks are restored with the rows');

    t.log.info('=== E. two steps at once write one record ===');
    takeRecord();
    const both = await Promise.all([
      grandfathered.recordOnce({ anywhere: true }),
      grandfathered.recordOnce({ anywhere: true })]);
    const wroteConfigured = both.filter(function (one) {
      return one.configured && one.configured.recorded;
    });
    const marks = handle(HANDLES[0]).dump('').filter(function (row) {
      return row.key === '@recorded';
    });
    t.check(wroteConfigured.length === 1 && marks.length === 1,
            'E1. one of two concurrent steps records, the other stands back',
            JSON.stringify(both.map(function (one) {
              return one.configured;
            })));
    if (!grandfathered.recordedPeople()) {
      await grandfathered.recordOnce({ anywhere: true });
    }
    t.check(verifyIn('product', keys.sp).ok &&
            verifyIn('product', keys.person).ok,
            'E2. and the one record grandfathers the keys');

    t.log.info('=== F. switched off, and the views ===');
    const offed = kit.withSettings(config,
      { 'saml.xmlSignatureRsaHonourGrandfathered': false }, function () {
        return verifyIn('product', keys.sp);
      });
    t.check(!offed.ok && offed.code === 'STS-KEYS-0255',
            'F1. with saml.xmlSignatureRsaHonourGrandfathered off the key is ' +
            'refused', JSON.stringify(offed));
    // withSettings clears the override rather than putting the outer true
    // back. The view and the later product verifies read the live setting.
    config.setOverride('saml.xmlSignatureRsaHonourGrandfathered', true);
    const view = grandfathered.view('application');
    const row = view.keys.find(function (one) {
      return one.thumbprint === digest(keys.sp);
    });
    t.check(!!row && row.exemptValue === digest(keys.sp) &&
            row.partners.some(function (one) {
              return one.name === sp;
            }) && view.recordedAt !== '' && view.honoured === true,
            'F2. the view names the service provider and the value to paste',
            JSON.stringify(view));
    const all = grandfathered.view('');
    t.check(all.people >= 1 && !all.keys.some(function (one) {
      return one.partners.some(function (p) {
        return p.kind === 'person';
      });
    }), 'F3. people are counted, never named, in the configured view',
            JSON.stringify(all));
    const row2 = require('../common/mode').report().requirements
      .find(function (one) {
        return one.id === 'xml-rsa-floor';
      });
    const waived = JSON.stringify((row2 && row2.waived) || []);
    t.check(waived.includes(sp) && waived.includes('on people') &&
            !waived.includes(person),
            'F4. the mode page names the application and counts the person ' +
            'without naming them', waived);

    t.log.info('=== G. the tiers ===');
    t.check(tiers.mintedTierOf(HANDLES[0]) === 'global' &&
            tiers.mintedTierOf(HANDLES[1]) === 'cell',
            'G1. configuration is global-tier, people cell-tier',
            JSON.stringify(HANDLES.map(tiers.mintedTierOf)));
    // Another cell: the global record is there, its own people store empty.
    handle(HANDLES[1]).dump('').forEach(function (r) {
      handle(HANDLES[1]).remove('', r.key);
    });
    const cell = await grandfathered.recordOnce({ anywhere: true });
    t.check(cell.configured.already === true &&
            cell.people.recorded === true && cell.people.count >= 1,
            'G2. a cell with no people mark scans its people though the ' +
            'global mark is there', JSON.stringify(cell));

    t.log.info('=== H. a realm made now grandfathers nothing ===');
    const realmId = 'gf' + stamp.slice(-6);
    realms.create({ id: realmId, name: realmId });
    try {
      const marked = realms.run(realms.get(realmId), function () {
        return { configured: grandfathered.recorded(),
                 people: grandfathered.recordedPeople() };
      });
      t.check(!!marked.configured && marked.configured.count === 0 &&
              !!marked.people,
              'H1. a realm created now is marked empty at its creation',
              JSON.stringify(marked));
    } finally {
      realms.remove(realmId);
    }

    t.log.info('=== I. a record not yet made honours a verification ' +
               '(#2479) ===');
    // Where minted state persists, an upgraded realm's record is the
    // scheduler job's, made minutes after the start. Until both marks of
    // the pass that would hold a key are there, a VERIFICATION is honoured;
    // a registration (a partner named) is not. `enabled()` is read through
    // the module's exports on every ask, so it is replaced for the section.
    const minted = require('../persistence/persistence_minted');
    const enabledBefore = minted.enabled;
    const kept2 = takeRecord();
    minted.enabled = function enabled() {
      return true;
    };
    try {
      const pendingLate = verifyIn('product', keys.late);
      const pendingLate2048 = verifyIn('product', keys.late2048);
      t.check(pendingLate.ok && pendingLate2048.ok &&
              grandfathered.recordPending(1024) &&
              grandfathered.recordPending(2048) &&
              grandfathered.recordPending(0),
              'I1. with no mark at all, a 1024-bit and a 2048-bit key nobody ' +
              'recorded verify in product', JSON.stringify(
                [pendingLate, pendingLate2048]));
      t.check(grandfathered.isGrandfathered(digest(keys.late),
                { kind: 'application', name: other }, 1024) === false,
              'I2. a registration is not helped by a pending record');
      const at = new Date().toISOString();
      HANDLES.forEach(function (name) {
        handle(name).restore('', '@recorded', { at: at, count: 0 });
      });
      const firstOnly = verifyIn('product', keys.late);
      const firstOnly2048 = verifyIn('product', keys.late2048);
      t.check(!firstOnly.ok && firstOnly.code === 'STS-KEYS-0255' &&
              firstOnly2048.ok && grandfathered.recordPending(0),
              'I3. the first pass\'s marks end it for a key under 2048 and ' +
              'not for a 2048-bit key, whose 3072-bit pass is still to come',
              JSON.stringify([firstOnly, firstOnly2048]));
      HANDLES.forEach(function (name) {
        handle(name).restore('', '@recorded-3072', { at: at, count: 0 });
      });
      const complete2048 = verifyIn('product', keys.late2048);
      t.check(!complete2048.ok && complete2048.code === 'STS-KEYS-0255' &&
              !grandfathered.recordPending(0),
              'I4. with both passes marked, an unrecorded 2048-bit key is ' +
              'refused STS-KEYS-0255', JSON.stringify(complete2048));
      takeRecord();
      HANDLES.slice(0, 1).forEach(function (name) {
        handle(name).restore('', '@recorded', { at: at, count: 0 });
        handle(name).restore('', '@recorded-3072', { at: at, count: 0 });
      });
      t.check(verifyIn('product', keys.late).ok,
              'I5. the people store\'s marks count too: with only the ' +
              'global marks the record is still pending');
    } finally {
      minted.enabled = enabledBefore;
      takeRecord();
      putBack(kept2);
    }
  } finally {
    config.clearOverride(ANCHORS);
    config.clearOverride('saml.xmlSignatureRsaHonourGrandfathered');
    takeRecord();
    putBack(before);
    applications.deleteApplication(sp);
    applications.deleteApplication(other);
    federation.remove(fedId);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'xml_rsa_grandfathered',
  describe: 'Partner RSA keys under the XML floor registered before 1.2.0 ' +
            '(SAML, RFC 7522, federation, metadata anchors, stored ' +
            'certificates) keep verifying once the per-realm upgrade step ' +
            'records them, in a global and a per-cell store; a new key or a ' +
            'new partner is refused; a new realm grandfathers nothing',
  run: run
};
