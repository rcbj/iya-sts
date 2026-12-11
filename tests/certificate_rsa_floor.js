// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// tests/certificate_rsa_floor.js — A MESSAGE-SIGNING OR TLS CLIENT
// CERTIFICATE THE REALM WOULD REFUSE IS NOT ISSUED (#2595). A product realm
// issued an RSA-2048 message-signing certificate through
// `issue-signing-certificate`, and the first WS-Trust request signed with it
// was refused under saml.xmlSignatureMinRsaBits (STS-WSTRUST-0045). What is
// held, through `tls_client_certificates.js`'s `issue()` and the four
// helpers the console, the API and the portal read:
//   A. a NAMED rsa-2048 message-signing certificate is refused STS-PKI-0329
//      under saml.xmlSignatureMinRsaBits 3072, naming it, while
//      keys.peerRsaMinBits is 2048; rsa-3072 and an EC key are issued;
//   B. a TLS client certificate is held to keys.peerRsaMinBits, and not to
//      the XML floor, which it never meets;
//   C. the strictest floor binds and is the one named;
//   D. at 2048 and no XML floor (development's defaults) rsa-2048 is
//      issued, and an UNNAMED size is RSA-2048;
//   E. an UNNAMED size under a 3072 floor is raised to rsa-3072, and under a
//      floor no offered RSA size meets, to an EC key — never refused;
//   F. the pickers' lists (`keyAlgorithmsFor()`, `defaultKeyAlgFor()`,
//      and `report()`, which the portal reads) offer no size the issue
//      would refuse;
//   G. floors are PER REALM: two realms with different settings answer
//      differently in one process, concurrently;
//   H. `pki.signingKeyAlgorithms()` drops an RFC 7523 size under
//      keys.peerRsaMinBits, and an RFC 7522 key is held to the XML floor in
//      development too.
// Mutants: the refusal removed (A1, B1), the XML floor not read (A1, C1),
// the default not raised (E1), the list not filtered (F1, F3), the realm not
// entered (G1), the mode gate kept on the XML floor (H2).

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const realms = require('../common/realms');
const pki = require('../common/pki');
const keystore = require('../common/keystore');
const errorCodes = require('../common/error_codes');
const tlsClient = require('../common/tls_client_certificates');

const log = require('bunyan').createLogger({
  name: 'certificate_rsa_floor',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = String(Date.now()).slice(-6);

// Runs `fn` with the settings set in the default realm, then clears them.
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

// One issue to an application named for this run; an application needs
// no directory entry to be issued to.
function issue(name, purpose, keyAlg) {
  log.debug("Entering issue(). " + name);
  log.debug("Leaving issue().");
  return tlsClient.issue(undefined, {
    kind: 'application', application: 'crf-' + name + '-' + RUN,
    purpose: purpose, keyAlg: keyAlg, label: name });
}

function errorsOf(made) {
  log.debug("Entering errorsOf().");
  log.debug("Leaving errorsOf().");
  return (made && made.errors || []).join(' ');
}

async function run(t) {
  log.debug("Entering run().");
  await keystore.start();
  const built = pki.hasChain() ? { ok: true } : await pki.start({});
  t.check(built.ok, 'a certificate authority exists to issue from',
          (built.errors || []).join(' '));
  if (pki.ensureScope) {
    await pki.ensureScope(realms.currentId());
  }

  await withSettings({ 'keys.peerRsaMinBits': 2048,
                       'saml.xmlSignatureMinRsaBits': 3072 },
                     async function () {
    const small = await issue('a1', 'message-signing', 'rsa-2048');
    t.check(!small.ok && errorCodes.codeOf(small) === 'STS-PKI-0329' &&
            /saml\.xmlSignatureMinRsaBits/.test(errorsOf(small)) &&
            /rsa-3072/.test(errorsOf(small)),
            'A1. a named rsa-2048 message-signing certificate is refused ' +
            'STS-PKI-0329 under a 3072-bit XML floor, naming the setting ' +
            'and what may be chosen', JSON.stringify(small).slice(0, 400));
    const big = await issue('a2', 'message-signing', 'rsa-3072');
    t.check(big.ok && big.issued.keyAlg === 'rsa-3072',
            'A2. rsa-3072 is issued under it', errorsOf(big));
    const ec = await issue('a3', 'message-signing', 'ec-p256');
    t.check(ec.ok, 'A3. an EC key is never refused by an RSA floor',
            errorsOf(ec));
    const tls = await issue('b2', 'tls-client', 'rsa-2048');
    t.check(tls.ok && tls.issued.keyAlg === 'rsa-2048',
            'B2. a TLS client certificate, which signs no XML, is issued ' +
            'at rsa-2048 under the same XML floor', errorsOf(tls));
  });

  // In product: `pki.signingKeyFloorProblem()` holds an RFC 7523 key to the
  // peer floor only there (H1), as the JOSE verifier does.
  await withSettings({ 'global.mode': 'product',
                       'keys.peerRsaMinBits': 3072,
                       'saml.xmlSignatureMinRsaBits': 0 },
                     async function () {
    const tls = await issue('b1', 'tls-client', 'rsa-2048');
    t.check(!tls.ok && errorCodes.codeOf(tls) === 'STS-PKI-0329' &&
            /keys\.peerRsaMinBits/.test(errorsOf(tls)),
            'B1. a named rsa-2048 TLS client certificate is refused under ' +
            'keys.peerRsaMinBits 3072, naming it', errorsOf(tls));
    const signing = await issue('b3', 'message-signing', 'rsa-2048');
    t.check(!signing.ok && errorCodes.codeOf(signing) === 'STS-PKI-0329' &&
            /keys\.peerRsaMinBits/.test(errorsOf(signing)),
            'B3. a message-signing certificate meets the peer floor too, ' +
            'with no XML floor set', errorsOf(signing));
    const unnamed = await issue('e1', 'message-signing', undefined);
    t.check(unnamed.ok && unnamed.issued.keyAlg === 'rsa-3072',
            'E1. with no size named, a 3072-bit floor issues rsa-3072 ' +
            'rather than refusing', String((unnamed.issued || {}).keyAlg) +
            ' ' + errorsOf(unnamed));
    const listed = tlsClient.keyAlgorithmsFor(undefined, 'tls-client');
    t.check(listed.indexOf('rsa-2048') < 0 &&
            listed.indexOf('rsa-3072') >= 0 &&
            listed.indexOf('ec-p256') >= 0,
            'F1. the picker\'s list leaves rsa-2048 out under the floor and ' +
            'keeps rsa-3072 and the EC keys', listed.join(','));
    t.check(tlsClient.defaultKeyAlgFor(undefined, 'tls-client') ===
            'rsa-3072', 'F2. and its default is rsa-3072',
            tlsClient.defaultKeyAlgFor(undefined, 'tls-client'));
    const report = tlsClient.report();
    t.check(report.keyAlgorithms.indexOf('rsa-2048') < 0 &&
            report.defaultKeyAlg === 'rsa-3072',
            'F3. the report the portal draws its picker from says the same',
            JSON.stringify(report.keyAlgorithms) + ' ' +
            report.defaultKeyAlg);
    const jwtAlgs = pki.signingKeyAlgorithms(undefined, 'jwt')
      .map(function (one) {
        return one.id;
      });
    t.check(jwtAlgs.indexOf('rsa-2048') < 0 &&
            jwtAlgs.indexOf('rsa-3072') >= 0 &&
            jwtAlgs.indexOf('ec-p256') >= 0,
            'H1. the RFC 7523 key-pair picker leaves rsa-2048 out under ' +
            'keys.peerRsaMinBits 3072 (in product)',
            config.value('global.mode') + ' ' + jwtAlgs.join(','));
  });

  await withSettings({ 'keys.peerRsaMinBits': 3072,
                       'saml.xmlSignatureMinRsaBits': 4096 },
                     async function () {
    const floor = tlsClient.rsaFloorFor(undefined, 'message-signing');
    t.check(floor.bits === 4096 &&
            floor.name === 'saml.xmlSignatureMinRsaBits',
            'C1. the strictest of the two floors binds a message-signing ' +
            'certificate and is the one named', JSON.stringify(floor));
    const unnamed = await issue('e2', 'message-signing', undefined);
    t.check(unnamed.ok && /^ec-/.test(String(unnamed.issued.keyAlg)),
            'E2. under a floor no offered RSA size meets, an unnamed size ' +
            'is an EC key, not a refusal',
            String((unnamed.issued || {}).keyAlg) + ' ' + errorsOf(unnamed));
    const offered = tlsClient.keyAlgorithmsFor(undefined, 'message-signing');
    t.check(offered.every(function (id) {
      return !/^rsa-/.test(id);
    }) && offered.length > 0,
            'F4. and the picker offers no RSA key (EC, and ML-DSA since ' +
            '#2601)', offered.join(','));
  });

  await withSettings({ 'keys.peerRsaMinBits': 2048,
                       'saml.xmlSignatureMinRsaBits': 0 },
                     async function () {
    const small = await issue('d1', 'message-signing', 'rsa-2048');
    t.check(small.ok, 'D1. at a 2048 floor and no XML floor rsa-2048 is ' +
            'issued', errorsOf(small));
    t.check(tlsClient.defaultKeyAlgFor(undefined, 'message-signing') ===
            'rsa-2048' &&
            tlsClient.keyAlgorithmsFor(undefined, 'message-signing')
              .indexOf('rsa-2048') >= 0,
            'D2. and RSA-2048 stays the default and on the list',
            tlsClient.keyAlgorithmsFor(undefined, 'message-signing')
              .join(','));
  });

  // H2: the XML floor holds an RFC 7522 key in development too, as the
  // verifier does; the JOSE floor stays mode-gated as #2543 made it.
  await withSettings({ 'global.mode': 'development',
                       'keys.peerRsaMinBits': 3072,
                       'saml.xmlSignatureMinRsaBits': 3072 },
                     async function () {
    const saml = await pki.issueSigningKeyPair(undefined, {
      identifier: 'crf-h2-' + RUN, purpose: 'saml', keyAlg: 'rsa-2048' });
    t.check(!saml.ok && errorCodes.codeOf(saml) === 'STS-PKI-0328' &&
            /saml\.xmlSignatureMinRsaBits/.test(errorsOf(saml)),
            'H2. in development an RFC 7522 rsa-2048 key is refused under a ' +
            'raised XML floor', JSON.stringify(saml).slice(0, 300));
    const jwt = await pki.issueSigningKeyPair(undefined, {
      identifier: 'crf-h3-' + RUN, purpose: 'jwt', keyAlg: 'rsa-2048' });
    t.check(jwt.ok, 'H3. while an RFC 7523 key is not held to the peer ' +
            'floor there, as before', errorsOf(jwt));
  });

  // G: two realms, two floors, asked at once.
  const low = 'crflow' + RUN;
  const high = 'crfhigh' + RUN;
  realms.create({ id: low, name: 'certificate rsa floor low',
                  overrides: { 'keys.peerRsaMinBits': 2048,
                               'saml.xmlSignatureMinRsaBits': 0 } });
  realms.create({ id: high, name: 'certificate rsa floor high',
                  overrides: { 'keys.peerRsaMinBits': 3072,
                               'saml.xmlSignatureMinRsaBits': 4096 } });
  try {
    const asks = [];
    for (let i = 0; i < 20; i++) {
      const id = i % 2 ? high : low;
      asks.push(Promise.resolve().then(function () {
        return { id: id,
                 floor: tlsClient.rsaFloorFor(id, 'message-signing'),
                 problem: tlsClient.keyAlgFloorProblem(id, 'message-signing',
                                                      'rsa-3072') };
      }));
    }
    const answers = await Promise.all(asks);
    const right = answers.every(function (one) {
      return one.id === low
        ? one.floor.bits === 2048 && !one.problem
        : one.floor.bits === 4096 && /4096/.test(one.problem);
    });
    t.check(right, 'G1. each realm answers its own floor, interleaved: ' +
            'rsa-3072 admitted in one and refused in the other',
            JSON.stringify(answers.slice(0, 2)));
    t.check(tlsClient.keyAlgorithmsFor(low, 'message-signing')
              .indexOf('rsa-2048') >= 0 &&
            tlsClient.keyAlgorithmsFor(high, 'message-signing')
              .indexOf('rsa-3072') < 0,
            'G2. and each realm\'s picker lists what that realm admits');
    const refused = await tlsClient.issue(high, {
      kind: 'application', application: 'crf-g3-' + RUN,
      purpose: 'message-signing', keyAlg: 'rsa-3072', label: 'g3' });
    t.check(!refused.ok && errorCodes.codeOf(refused) === 'STS-PKI-0329',
            'G3. an issue NAMING the realm is held to that realm\'s floor, ' +
            'whatever realm is ambient', errorsOf(refused));
  } finally {
    [low, high].forEach(function (id) {
      try {
        realms.remove(id);
      } catch (e) {
        log.debug("Caught in run(): " + ((e && e.message) || e));
      }
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'certificate_rsa_floor',
  describe: 'a message-signing or TLS client certificate under the realm\'s ' +
            'RSA floor is refused STS-PKI-0329, an unnamed size is raised, ' +
            'and the pickers offer only what the realm admits (#2595)',
  run: run
};
