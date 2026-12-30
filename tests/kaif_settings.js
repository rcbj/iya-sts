// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_settings.js
//
// ===========================================================================
// KAIF'S SETTINGS, AND ONE APPLICATION'S CLOCK (#3625).
//
//   A. The switch is off, a client authenticates, and the skew is 10, until
//      somebody says otherwise.
//   B. The skew is 1 to 300 seconds, for the realm and for an application,
//      and nothing else is stored.
//   C. An application's own value wins, a client with none has the realm's,
//      and a value written past the console never widens it.
// ===========================================================================

// The directory applications are entries of, loaded for its effect.
require('../ldap/ldap_server');
const applications = require('../common/applications');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const Settings = require('../oauth-oidc/kaif_settings');

const log = require('bunyan').createLogger({
  name: 'kaif_settings', level: process.env.LOG_LEVEL || 'info' });

const SKEW = 'oauth2.kaifClockSkewS';
const OWN = 'oauthKaifClockSkewS';
const KEYS = ['oauth2.kaif', 'oauth2.kaifClientAuthentication', SKEW];

function defaults(t) {
  log.debug('Entering defaults().');
  t.equal(Settings.enabled(), false, 'A. KAIF is off');
  t.equal(Settings.clientAuthenticates(), true, 'A. a client authenticates');
  t.equal(Settings.clockSkew(''), 10, 'A. the skew is 10 seconds');
  config.setOverride('oauth2.kaif', '00');
  t.equal(Settings.enabled(), true, 'A. it is turned on by its revision');
  config.setOverride('oauth2.kaifClientAuthentication', 'optional');
  t.equal(Settings.clientAuthenticates(), false, 'A. a realm may opt out');
  log.debug('Leaving defaults().');
}

function realm(t) {
  log.debug('Entering realm().');
  const set = function (value) {
    log.debug('Entering set().');
    try {
      config.setOverride(SKEW, value);
    } catch (e) {
      log.debug('Caught in set(): ' + ((e && e.message) || e));
    }
    log.debug('Leaving set().');
    return Settings.clockSkew('');
  };
  t.equal(set(1), 1, 'B. the realm may say 1');
  t.equal(set(300), 300, 'B. and 300');
  t.equal(set(301), 300, 'B. and not 301');
  t.equal(set(0), 300, 'B. nor 0');
  log.debug('Leaving realm().');
}

function application(t) {
  log.debug('Entering application().');
  const id = 'kaif-skew-client';
  const made = applications.createApplication({ identifier: id,
    protocols: ['oauth2'],
    fields: { oauthClientId: [id] } });
  t.check(!!applications.get(id), 'fixture: an application',
          JSON.stringify(made).slice(0, 300));
  const put = function (value) {
    log.debug('Entering put().');
    const out = applications.updateApplication(id, { attribute: OWN,
      mode: 'set', value: value });
    log.debug('Leaving put().');
    return out;
  };
  config.setOverride(SKEW, 20);
  t.equal(Settings.clockSkew(id), 20, 'C. with none of its own, the realm\'s');
  for (const value of ['1', '9', '10', '99', '299', '300']) {
    const said = put(value);
    t.check(said && said.ok !== false, 'B. an application may have ' + value,
            JSON.stringify(said).slice(0, 300));
    t.equal(Settings.clockSkew(id), Number(value), 'C. and it wins');
  }
  for (const value of ['0', '301', '-1', '1.5', '010', 'ten', '3000']) {
    const said = put(value);
    t.equal(errorCodes.codeOf(said), 'STS-REG-0391', 'B. and not ' + value);
    t.equal(Settings.clockSkew(id), 300, 'B. which changed nothing');
  }
  t.equal(Settings.clockSkew('kaif-nobody'), 20,
          'C. a client nobody registered has the realm\'s');
  put('');
  t.equal(Settings.clockSkew(id), 20, 'C. cleared, the realm\'s again');
  applications.deleteApplication(id);
  log.debug('Leaving application().');
}

async function run(t) {
  log.debug('Entering run().');
  try {
    defaults(t);
    realm(t);
    application(t);
  } finally {
    KEYS.forEach((key) => config.clearOverride(key));
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'kaif_settings',
  describe: 'KAIF\'s settings and one application\'s clock skew (#3625)',
  run: run
};
