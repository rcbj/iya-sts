// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// tests/rsa_floor_registration_enrollment.js — A STORED CERTIFICATE AND AN
// ENROLLED ONE ARE HELD TO THE REALM'S RSA FLOORS (#2602, rcbj 2026-12-10,
// following #2595). What is held:
//   A. add-certificate (a person's and an application's) refuses an RSA key
//      under keys.peerRsaMinBits, or under saml.xmlSignatureMinRsaBits where
//      that is stricter, with STS-ADMIN-1102 naming the setting, writing
//      nothing; 3072 and an EC key are stored; the floors lowered, or
//      keys.storedCertificateRsaFloor off, store a 2048-bit one; a
//      certificate already on the entry is not re-judged when added again;
//   B. the enrollment core's floor by profile: every profile at
//      keys.peerRsaMinBits (never below 2048), the XML floor binding none;
//      `rsaFloorRefusal()` STS-ENROLL-0099 under it, null at it, for EC and
//      when lowered;
//   C. `core.issue()` refuses a 2048-bit request under a 3072 floor for a
//      client-key profile and the device path's twin, writing nothing on the
//      entry, and issues 3072; `issueWithServerKey()` the same;
//   D. `admittedKeyAlg()`, EST /serverkeygen's default: rsa-2048 raised to
//      rsa-3072 under a 3072 floor, kept at 2048, rsa-4096 under 4096, EC
//      under a floor no generated RSA size meets;
//   E. floors are per realm: two realms asked interleaved answer their own.
// Mutants: the add-certificate check removed (A1, A5), the XML floor not
// read there (A3), the switch ignored (A6), the already-stored case judged
// (A8), the core check removed (C1, C3), the raise removed (D1), the realm
// not read (E1).

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const pki = require('../common/pki');
const realms = require('../common/realms');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const keyMaterial = require('../common/crypto_impl/key_material');
const x509 = require('../common/crypto_impl/x509');
const ldap = require('../ldap/ldap_server');
const applications = require('../common/applications');
const core = require('../common/cert_enrollment');
const adminActions = require('../admin-core/admin_actions');

const log = require('bunyan').createLogger({
  name: 'rsa_floor_registration_enrollment',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const RUN = nodeCrypto.randomBytes(3).toString('hex');
const PERSON = 'rfre-' + RUN;
const APP = 'rfre-app-' + RUN;
const CTX = { actor: 'test', via: 'test' };

function codeOf(result) {
  log.debug("Entering codeOf().");
  log.debug("Leaving codeOf().");
  return errorCodes.codeOf(result) || '';
}

function errorsOf(result) {
  log.debug("Entering errorsOf().");
  log.debug("Leaving errorsOf().");
  return ((result && result.errors) || []).join(' ');
}

// Runs `fn` with the settings set in the ambient realm, then clears them.
async function withSettings(given, fn) {
  log.debug("Entering withSettings().");
  Object.keys(given).forEach(function (key) {
    config.setOverride(key, given[key]);
  });
  try {
    const out = await fn();
    log.debug("Leaving withSettings().");
    return out;
  } finally {
    Object.keys(given).forEach(function (key) {
      config.clearOverride(key);
    });
  }
}

// A self-signed certificate over a fresh key of `alg`, as an outside
// authority's leaf reaches an administrator.
async function certificateOf(alg, name) {
  log.debug("Entering certificateOf(). " + alg);
  const pair = await keyMaterial.generateKeyPair(alg);
  const pem = await x509.selfSignedCertPem({
    subject: 'CN=' + name + ',O=Outside', publicPem: pair.publicPem,
    privatePem: pair.privatePem,
    signatureAlg: /^rsa-/.test(alg) ? 'sha256-rsa' : 'sha256-ecdsa',
    profile: 'tls-client' });
  log.debug("Leaving certificateOf().");
  return String(pem);
}

function store(kind, pem) {
  log.debug("Entering store(). " + kind);
  log.debug("Leaving store().");
  return kind === 'application'
    ? adminActions.applicationsAction({ action: 'add-certificate',
        application: APP, certificate: pem }, CTX)
    : adminActions.usersAction({ action: 'add-certificate',
        user: PERSON, certificate: pem }, CTX);
}

function heldCount(kind) {
  log.debug("Entering heldCount(). " + kind);
  const held = ldap.storedCertificatesOf(kind,
    kind === 'application' ? APP : PERSON);
  log.debug("Leaving heldCount().");
  return ((held || {}).certificates || []).length;
}

const PRODUCT_FLOORS = { 'global.mode': 'product',
                         'keys.peerRsaMinBits': 3072,
                         'saml.xmlSignatureMinRsaBits': 3072 };

async function storedCertificates(t) {
  log.debug("Entering storedCertificates().");
  t.log.info('=== A. add-certificate is held to the RSA floors ===');
  const small = await certificateOf('rsa-2048', PERSON);
  const big = await certificateOf('rsa-3072', PERSON);
  const ec = await certificateOf('ec-p256', PERSON);
  const appSmall = await certificateOf('rsa-2048', APP);
  await withSettings(PRODUCT_FLOORS, async function () {
    const refused = store('person', small);
    t.check(!refused.ok && codeOf(refused) === 'STS-ADMIN-1102' &&
            /2048-bit RSA key/.test(errorsOf(refused)) &&
            heldCount('person') === 0,
            'A1. a person\'s 2048-bit certificate is refused STS-ADMIN-1102 ' +
            'under 3072-bit floors, and nothing is written',
            JSON.stringify(refused).slice(0, 400));
    const app = store('application', appSmall);
    t.check(!app.ok && codeOf(app) === 'STS-ADMIN-1102' &&
            heldCount('application') === 0,
            'A2. an application\'s is refused the same way',
            errorsOf(app));
    const okBig = store('person', big);
    const okEc = store('person', ec);
    t.check(okBig.ok && okEc.ok && heldCount('person') === 2,
            'A4. a 3072-bit and an EC certificate are stored',
            errorsOf(okBig) + ' ' + errorsOf(okEc));
  });
  await withSettings({ 'global.mode': 'product',
                       'keys.peerRsaMinBits': 2048,
                       'saml.xmlSignatureMinRsaBits': 3072 },
                     async function () {
    const refused = store('person', small);
    t.check(!refused.ok && codeOf(refused) === 'STS-ADMIN-1102' &&
            /saml\.xmlSignatureMinRsaBits/.test(errorsOf(refused)),
            'A3. under a stricter XML floor the refusal names it',
            errorsOf(refused));
  });
  await withSettings(Object.assign({}, PRODUCT_FLOORS,
    { 'keys.storedCertificateRsaFloor': false }), async function () {
    const off = store('application', appSmall);
    t.check(off.ok && heldCount('application') === 1,
            'A6. with keys.storedCertificateRsaFloor off a 2048-bit ' +
            'certificate is stored, as before #2602', errorsOf(off));
  });
  await withSettings(PRODUCT_FLOORS, async function () {
    const again = store('application', appSmall);
    t.check(again.ok && again.changed === false &&
            heldCount('application') === 1,
            'A8. one already on the entry is not re-judged when added again',
            JSON.stringify(again).slice(0, 300));
  });
  await withSettings({ 'global.mode': 'product',
                       'keys.peerRsaMinBits': 2048,
                       'saml.xmlSignatureMinRsaBits': 0 },
                     async function () {
    const lowered = store('person', small);
    t.check(lowered.ok && heldCount('person') === 3,
            'A5. with both floors lowered to 2048 it is stored',
            errorsOf(lowered));
  });
  log.debug("Leaving storedCertificates().");
}

async function csrFor(alg) {
  log.debug("Entering csrFor(). " + alg);
  const pair = await keyMaterial.generateKeyPair(alg);
  log.debug("Leaving csrFor().");
  return pair;
}

async function enrollment(t) {
  log.debug("Entering enrollment().");
  t.log.info('=== B. the enrollment core\'s floor by profile ===');
  const entry = { kind: 'person', id: PERSON };
  const principal = { kind: 'person', id: PERSON, admin: false,
                      hasEntry: true, via: 'test' };
  await withSettings(PRODUCT_FLOORS, async function () {
    const floors = core.PROFILE_IDS.map(function (profile) {
      return core.rsaFloorFor(profile);
    });
    t.check(floors.every(function (one) {
      return one.bits === 3072 && one.name === 'keys.peerRsaMinBits';
    }), 'B1. every profile is held to keys.peerRsaMinBits; the XML floor ' +
        'binds none', JSON.stringify(floors[0]));
    const refusal = core.rsaFloorRefusal('tls-client', 'rsa-2048');
    t.check(codeOf(refusal) === 'STS-ENROLL-0099' &&
            Number(refusal.status) === HttpStatus.BAD_REQUEST &&
            /keys\.peerRsaMinBits/.test(errorsOf(refusal)),
            'B2. a 2048-bit tls-client request is refused STS-ENROLL-0099, ' +
            'naming the setting', JSON.stringify(refusal));
    t.check(core.rsaFloorRefusal('tls-client', 'rsa-3072') === null &&
            core.rsaFloorRefusal('tls-client', 'ec-p256') === null,
            'B3. 3072 and an EC key are not');

    t.log.info('=== C. core.issue() refuses under the floor ===');
    const before = core.enrolledOf(entry).length;
    const small = await csrFor('rsa-2048');
    const refused = await core.issue({
      family: 'est', profile: 'tls-client', principal: principal,
      target: entry, publicKeyPem: small.publicPem, keyAlg: 'rsa-2048',
      requested: {}, via: 'test' });
    t.check(!refused.ok && codeOf(refused) === 'STS-ENROLL-0099' &&
            core.enrolledOf(entry).length === before,
            'C1. a 2048-bit tls-client request over EST is refused and ' +
            'nothing is issued', JSON.stringify(refused).slice(0, 300));
    const big = await csrFor('rsa-3072');
    const issued = await core.issue({
      family: 'acme', profile: 'tls-client', principal: principal,
      target: entry, publicKeyPem: big.publicPem, keyAlg: 'rsa-3072',
      requested: {}, via: 'test' });
    t.check(issued.ok, 'C2. a 3072-bit one is issued', errorsOf(issued));
    const server = await core.issueWithServerKey({
      family: 'est', profile: 'key-encipherment', principal: principal,
      target: entry, keyAlg: 'rsa-2048', via: 'test' });
    t.check(!server.ok && codeOf(server) === 'STS-ENROLL-0099',
            'C3. a server-generated 2048-bit key is refused too',
            errorsOf(server));
    const device = await core.issue({
      family: 'scep', profile: 'device', principal: principal,
      publicKeyPem: small.publicPem, keyAlg: 'rsa-2048', requested: {},
      via: 'test' });
    t.check(!device.ok && codeOf(device) === 'STS-ENROLL-0099',
            'C4. the device profile\'s own door refuses it first',
            JSON.stringify(device).slice(0, 300));

    t.log.info('=== D. EST /serverkeygen\'s default is raised ===');
    t.check(core.admittedKeyAlg('key-encipherment', 'rsa-2048') ===
            'rsa-3072' &&
            core.admittedKeyAlg('tls-client', 'ec-p256') === 'ec-p256',
            'D1. rsa-2048 is raised to rsa-3072 under a 3072 floor; an EC ' +
            'key is kept');
  });
  await withSettings({ 'global.mode': 'product',
                       'keys.peerRsaMinBits': 4096 }, async function () {
    t.check(core.admittedKeyAlg('key-encipherment', 'rsa-2048') ===
            'rsa-4096', 'D2. and to rsa-4096 under 4096',
            core.admittedKeyAlg('key-encipherment', 'rsa-2048'));
  });
  await withSettings({ 'global.mode': 'product',
                       'keys.peerRsaMinBits': 8192 }, async function () {
    t.check(/^ec-/.test(core.admittedKeyAlg('key-encipherment', 'rsa-2048')),
            'D3. and to an EC key under a floor no generated RSA size meets',
            core.admittedKeyAlg('key-encipherment', 'rsa-2048'));
  });
  await withSettings({ 'keys.peerRsaMinBits': 2048 }, async function () {
    t.check(core.admittedKeyAlg('key-encipherment', 'rsa-2048') ===
            'rsa-2048' &&
            core.rsaFloorRefusal('tls-client', 'rsa-2048') === null,
            'D4. at a 2048 floor rsa-2048 is kept and admitted');
  });
  log.debug("Leaving enrollment().");
}

async function perRealm(t) {
  log.debug("Entering perRealm().");
  t.log.info('=== E. the floors are per realm ===');
  const low = 'rfrelow' + RUN;
  const high = 'rfrehigh' + RUN;
  realms.create({ id: low, name: 'rsa floor low',
                  overrides: { 'keys.peerRsaMinBits': 2048 } });
  realms.create({ id: high, name: 'rsa floor high',
                  overrides: { 'keys.peerRsaMinBits': 4096 } });
  try {
    const asks = [];
    for (let i = 0; i < 20; i++) {
      const id = i % 2 ? high : low;
      asks.push(Promise.resolve().then(function () {
        return realms.run(realms.get(id), function () {
          return { id: id, bits: core.rsaFloorFor('tls-client').bits,
                   raised: core.admittedKeyAlg('key-encipherment',
                                               'rsa-3072') };
        });
      }));
    }
    const answers = await Promise.all(asks);
    t.check(answers.every(function (one) {
      return one.id === low
        ? one.bits === 2048 && one.raised === 'rsa-3072'
        : one.bits === 4096 && one.raised === 'rsa-4096';
    }), 'E1. each realm answers its own floor, interleaved',
            JSON.stringify(answers.slice(0, 2)));
  } finally {
    [low, high].forEach(function (id) {
      try {
        realms.remove(id);
      } catch (e) {
        log.debug("Caught in perRealm(): " + ((e && e.message) || e));
      }
    });
  }
  log.debug("Leaving perRealm().");
}

async function run(t) {
  log.debug("Entering run().");
  if (!pki.hasRoot()) {
    await pki.start({});
  }
  await pki.ensureScope(realms.currentId());
  ldap.createUser(PERSON, { invent: false });
  const made = applications.createApplication({ identifier: APP,
    protocols: ['oauth2'], fields: { oauthClientId: APP } });
  t.check(made && made.ok !== false, 'setup: the application exists',
          JSON.stringify(made && made.errors));
  await storedCertificates(t);
  await enrollment(t);
  await perRealm(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'rsa_floor_registration_enrollment',
  describe: 'add-certificate and ACME, EST and SCEP enrollment refuse an ' +
            'RSA key under the realm\'s floors (STS-ADMIN-1102, ' +
            'STS-ENROLL-0099), behind keys.storedCertificateRsaFloor for ' +
            'the first, and EST /serverkeygen raises its default (#2602)',
  run: run
};
