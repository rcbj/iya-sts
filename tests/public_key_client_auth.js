// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/public_key_client_auth.js — PUBLIC-KEY CLIENT AUTHENTICATION
// (#3477, ASVS 5.0.0 10.4.16).
//
// `oauth2.requirePublicKeyClientAuthentication` is on in product and off
// in development. The in-process suite sets the environment to false, under
// a test's own override, so the refusal is asked with the setting forced on.
// A shared secret and a public client are refused. The four named public
// clients stay, and only while their method is none. Discovery drops the
// refused methods while the setting is on.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({
  name: 'public_key_client_auth',
  level: process.env.LOG_LEVEL || 'info' });

const SETTING = 'oauth2.requirePublicKeyClientAuthentication';
const EXEMPT = ['sts-admin-console', 'sts-user-portal', 'sts-report',
                'sts-remote-pep'];

function run(t) {
  log.debug("Entering run().");
  const config = require('../common/config');
  const clientAuth = require('../oauth-oidc/client_auth');
  const row = config.SETTINGS.filter(function (one) {
    return one.key === SETTING;
  })[0];
  t.check(row && row.runtime === true && row.derived === true &&
          typeof row.dflt === 'function',
          'the option exists, derived, per realm');
  config.setOverride('global.mode', 'development');
  t.check(row.dflt() === false, 'development leaves it off');
  config.setOverride('global.mode', 'product');
  t.check(row.dflt() === true, 'product turns it on');
  config.clearOverride('global.mode');

  t.equal(clientAuth.publicKeyAuthenticationRefusal(
            'client_secret_basic', 'some-client'), null,
          'off, a shared secret is not refused');
  t.equal(clientAuth.keepAdvertisedMethod('none'), true,
          'off, discovery still advertises none');

  config.setOverride(SETTING, 'true');
  try {
    const secret = clientAuth.publicKeyAuthenticationRefusal(
      'client_secret_basic', 'some-client');
    t.check(secret && secret.errorCode === 'STS-OAUTH-1057' &&
            secret.error === 'invalid_client',
            'on, client_secret_basic is refused', JSON.stringify(secret));
    t.equal(clientAuth.publicKeyAuthenticationRefusal(
              'client_secret_post', 'some-client').errorCode,
            'STS-OAUTH-1057', 'on, client_secret_post is refused');
    t.equal(clientAuth.publicKeyAuthenticationRefusal(
              'client_secret_jwt', 'some-client').errorCode,
            'STS-OAUTH-1057',
            'on, client_secret_jwt is refused: it is a shared secret');
    const omitted = clientAuth.publicKeyAuthenticationRefusal(
      '', 'some-client');
    t.check(omitted && omitted.errorCode === 'STS-OAUTH-1057' &&
            omitted.description.indexOf('client_secret_basic') >= 0,
            'on, an omitted method is client_secret_basic and is refused',
            JSON.stringify(omitted));
    t.equal(clientAuth.publicKeyAuthenticationRefusal(
              'none', 'some-other-client').errorCode, 'STS-OAUTH-1057',
            'on, another public client is refused');
    EXEMPT.forEach(function (id) {
      t.equal(clientAuth.publicKeyAuthenticationRefusal('none', id), null,
              'on, ' + id + ' stays public while its method is none');
      t.check(clientAuth.publicKeyAuthenticationRefusal(
                'client_secret_basic', id) !== null,
              'on, ' + id + ' is not exempt once it uses a secret');
    });
    ['private_key_jwt', 'tls_client_auth', 'self_signed_tls_client_auth',
     'saml2_bearer', 'attest_jwt_client_auth'].forEach(function (method) {
      t.equal(clientAuth.publicKeyAuthenticationRefusal(
                method, 'some-client'), null,
              'on, ' + method + ' passes');
    });
    t.equal(clientAuth.keepAdvertisedMethod('none'), false,
            'on, discovery omits none');
    t.equal(clientAuth.keepAdvertisedMethod('client_secret_basic'), false,
            'on, discovery omits a shared secret');
    t.equal(clientAuth.keepAdvertisedMethod('private_key_jwt'), true,
            'on, discovery keeps a public-key method');
    t.equal(clientAuth.PUBLIC_KEY_AUTH_EXEMPT.join(','), EXEMPT.join(','),
            'the exemption is those four and nothing else');
  } finally {
    config.clearOverride(SETTING);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'public_key_client_auth',
  describe: 'oauth2.requirePublicKeyClientAuthentication: on in product; ' +
            'secrets and other public clients refused (#3477)',
  run: run
};
