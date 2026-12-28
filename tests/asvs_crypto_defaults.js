// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// tests/asvs_crypto_defaults.js — THE CRYPTOGRAPHY DEFAULTS OF #3486.
//
// The suite sets STS_KEYS_RETAIN_APPLICATION_ASSERTION_PRIVATE_KEY so the
// other files still find a stored application key. This file deletes that
// variable for its own run and puts it back. What it holds:
//
//   * the retention flag is off in both modes, an issued application key
//     is not stored, the issue answer carries the private key once, and
//     turning the flag on stores it again and omits it from the answer;
//     retainPrivateKey still stores this service's own key;
//   * product holds a WebAuthn key, an ACME account key and a FIDO MDS
//     signer to the peer floor, and each flag restores the old size;
//   * both grandfather settings are off;
//   * a wallet sign-in does not ask for ldp_vc unless it is named.

const nodeCrypto = require('crypto');
const config = require('../common/config');
const pki = require('../common/pki');
const realms = require('../common/realms');
const applications = require('../common/applications');
require('../ldap/ldap_server');
const pkiAdmin = require('../admin-ui/pki_admin');

const log = require('bunyan').createLogger({
  name: 'asvs_crypto_defaults',
  level: process.env.LOG_LEVEL || 'info' });

const RETAIN = 'STS_KEYS_RETAIN_APPLICATION_ASSERTION_PRIVATE_KEY';
const PEM = '-----BEGIN PRIVATE KEY-----\nMII\n-----END PRIVATE KEY-----\n';

function inMode(mode, key) {
  log.debug("Entering inMode().");
  config.setOverride('global.mode', mode);
  let out;
  try {
    out = config.value(key);
  } finally {
    config.clearOverride('global.mode');
  }
  log.debug("Leaving inMode().");
  return out;
}

function privateWrite(values) {
  log.debug("Entering privateWrite().");
  const row = (values || []).filter(function (one) {
    return one[0] === 'oauthAssertionPrivateKey';
  })[0];
  log.debug("Leaving privateWrite().");
  return row ? row[1] : null;
}

function fakeIssued() {
  log.debug("Entering fakeIssued().");
  log.debug("Leaving fakeIssued().");
  return {
    privateKeyPem: PEM,
    jwks: { keys: [] },
    certificatePem: 'cert',
    chainPem: [],
    kid: 'kid',
    notAfter: '2030-01-01T00:00:00.000Z',
    source: 'issued'
  };
}

function makeApplication(identifier) {
  log.debug("Entering makeApplication().");
  const made = applications.createApplication({
    identifier: identifier, name: identifier, protocols: ['oauth2'],
    fields: { oauthClientSecret: 'asvs-3486-secret' } });
  log.debug("Leaving makeApplication().");
  return made;
}

async function run(t) {
  log.debug("Entering run().");
  const saved = process.env[RETAIN];
  delete process.env[RETAIN];
  const jwtId = 'asvs3486-jwt-' +
    nodeCrypto.randomBytes(3).toString('hex');
  const samlId = 'asvs3486-saml-' +
    nodeCrypto.randomBytes(3).toString('hex');
  try {
    t.log.info('=== the defaults ===');
    t.check(inMode('product', 'webauthn.acceptRsa2048') === false &&
            inMode('development', 'webauthn.acceptRsa2048') === true,
            'webauthn.acceptRsa2048 is off in product and on in development');
    t.check(Number(inMode('product', 'acme.minAccountRsaBits')) === 3072 &&
            Number(inMode('development', 'acme.minAccountRsaBits')) === 2048,
            'acme.minAccountRsaBits is 3072 in product and 2048 in ' +
            'development');
    t.check(inMode('product', 'risk.mdsAcceptRsa2048') === false &&
            inMode('development', 'risk.mdsAcceptRsa2048') === true,
            'risk.mdsAcceptRsa2048 is off in product and on in development');
    t.check(inMode('product',
                   'saml.xmlSignatureRsaHonourGrandfathered') === false &&
            inMode('development',
                   'saml.xmlSignatureRsaHonourGrandfathered') === false &&
            config.value('keys.peerRsaHonourGrandfathered') === false,
            'both grandfather settings are off');
    const formats = config.value('oid4vp.signInFormats');
    t.check(Array.isArray(formats) &&
            formats.join(',') === 'dc+sd-jwt,jwt_vc_json,mso_mdoc' &&
            formats.indexOf('ldp_vc') < 0,
            'a wallet sign-in asks for the three formats',
            JSON.stringify(formats));

    t.log.info('=== an application assertion key has one holder ===');
    t.check(config.value('keys.retainApplicationAssertionPrivateKey') ===
            false &&
            inMode('product',
                   'keys.retainApplicationAssertionPrivateKey') === false,
            'keys.retainApplicationAssertionPrivateKey is off in both modes');
    const record = fakeIssued();
    t.check(privateWrite(applications.issuedJwtKeyPairValues(record)) === '',
            'issuedJwtKeyPairValues writes an empty private key');
    t.check(privateWrite(applications.issuedJwtKeyPairValues(record,
              { retainPrivateKey: true })) === PEM,
            'retainPrivateKey stores the key while the setting is off');
    t.check(applications.retainApplicationAssertionPrivateKey(
              { retainPrivateKey: true }) === true,
            'and the predicate says so');

    const built = await pki.ensureScope(realms.currentId());
    t.check(built && built.ok !== false, 'the realm authority is built',
            JSON.stringify(built && (built.errors || built.reason)));
    t.check(makeApplication(jwtId).ok, 'an application for the JWT key');
    t.check(makeApplication(samlId).ok, 'an application for the SAML key');
    const jwt = await pkiAdmin.pkiAction({ action: 'issue',
                                           identifier: jwtId,
                                           purpose: 'jwt' });
    t.check(jwt.ok && jwt.privateKeyPem &&
            /BEGIN/.test(jwt.privateKeyPem) &&
            /keys\.retainApplicationAssertionPrivateKey is off/.test(jwt.why) &&
            /written onto its entry/.test(jwt.why),
            'the JWT issue answer carries the private key once',
            jwt && jwt.why);
    t.check(!applications.get(jwtId).fields.oauthAssertionPrivateKey,
            'and the entry does not keep it');
    const saml = await pkiAdmin.pkiAction({ action: 'issue',
                                            identifier: samlId,
                                            purpose: 'saml' });
    t.check(saml.ok && saml.privateKeyPem &&
            /is off/.test(saml.why),
            'the SAML issue answer carries the private key once',
            saml && saml.why);
    t.check(!applications.get(samlId).fields.oauthSamlAssertionPrivateKey,
            'and that entry does not keep it');

    config.setOverride('keys.retainApplicationAssertionPrivateKey', true);
    const again = await pkiAdmin.pkiAction({ action: 'issue',
                                             identifier: jwtId,
                                             purpose: 'jwt' });
    t.check(again.ok && !again.privateKeyPem &&
            !/is off/.test(again.why) &&
            /written onto its entry/.test(again.why) &&
            !!applications.get(jwtId).fields.oauthAssertionPrivateKey,
            'with the flag on the sealed copy stays and the answer omits ' +
            'the private key', again && again.why);
  } finally {
    config.clearOverride('keys.retainApplicationAssertionPrivateKey');
    config.clearOverride('global.mode');
    applications.deleteApplication(jwtId);
    applications.deleteApplication(samlId);
    if (saved === undefined) {
      delete process.env[RETAIN];
    } else {
      process.env[RETAIN] = saved;
    }
    log.debug("Leaving run().");
  }
}

module.exports = {
  name: 'asvs_crypto_defaults',
  describe: 'The #3486 cryptography defaults, and the flags that restore ' +
            'the previous behaviour',
  run: run
};
