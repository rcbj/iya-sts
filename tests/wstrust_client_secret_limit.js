// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: wstrust_client_secret_limit.js
//
// ===========================================================================
// GUESSES AT AN APPLICATION'S CLIENT SECRET ARE LIMITED AT THE WS-TRUST DOOR,
// in process and in product mode, as a person's password is there: after the
// budget is spent the right secret is refused too (STS-WSTRUST-0070), another
// application is not affected, and the right one is taken before that.
// ===========================================================================

require('../ldap/ldap_server');
const applications = require('../common/applications');
const config = require('../common/config');
const wstrust = require('../ws-trust/wstrust');

const log = require('bunyan').createLogger({
  name: 'wstrust_client_secret_limit',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = process.pid + '-' + Date.now().toString(36);
const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
const BACK = 'https://wsl-back-' + STAMP + '.example';

function ask(user, pass) {
  log.debug("Entering ask(). " + user);
  config.setOverride('global.mode', 'product');
  // The suite's own layer raises this limit.
  config.setOverride('security.rateLimitPerIdentity', '5');
  try {
    const r = wstrust.handleRst('<s:Envelope xmlns:s="http://www.w3.org/' +
      '2003/05/soap-envelope" xmlns:wsse="http://docs.oasis-open.org/wss/' +
      '2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><s:Header>' +
      '<wsse:Security><wsse:UsernameToken><wsse:Username>' + user +
      '</wsse:Username><wsse:Password>' + pass + '</wsse:Password>' +
      '</wsse:UsernameToken></wsse:Security></s:Header><s:Body>' +
      '<wst:RequestSecurityToken xmlns:wst="' + WST + '"><wst:RequestType>' +
      WST + '/Issue</wst:RequestType><wsp:AppliesTo xmlns:wsp="http://' +
      'schemas.xmlsoap.org/ws/2004/09/policy"><wsa:EndpointReference ' +
      'xmlns:wsa="http://www.w3.org/2005/08/addressing"><wsa:Address>' +
      BACK + '</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>' +
      '</wst:RequestSecurityToken></s:Body></s:Envelope>',
      'application/soap+xml', { base: 'https://sts.test.example' });
    log.debug("Leaving ask().");
    return { status: r.status, code: String(r.errorCode || '') };
  } finally {
    config.clearOverride('security.rateLimitPerIdentity');
    config.clearOverride('global.mode');
  }
}

function run(t) {
  log.debug("Entering run().");
  const secrets = {};
  const names = ['wsl-one-' + STAMP, 'wsl-two-' + STAMP];
  const made = [applications.createApplication({
    identifier: 'wsl-back-' + STAMP, protocols: ['wstrust'],
    fields: { wstrustAppliesTo: [BACK] } })];
  names.forEach(function (name) {
    secrets[name] = applications.mintClientSecret();
    made.push(applications.createApplication({ identifier: name,
      protocols: ['wstrust', 'oauth2'],
      fields: { oauthClientId: name,
                oauthClientSecret: secrets[name] } }));
  });
  t.check(made.every(function (one) { return one && one.ok; }),
          'precondition: the applications were created',
          JSON.stringify(made).slice(0, 400));
  const before = ask(names[0], secrets[names[0]]);
  t.check(before.code !== 'STS-WSTRUST-0070' &&
          ask(names[0], 'wrong').code !== before.code,
          '1. the right secret is taken, and a wrong one is not',
          JSON.stringify(before));
  const guesses = [];
  for (let i = 0; i < 30; i++) {
    guesses.push(ask(names[0], 'guess-' + i).code);
  }
  const spent = ask(names[0], secrets[names[0]]);
  t.check(guesses[29] === 'STS-WSTRUST-0070' &&
          spent.code === 'STS-WSTRUST-0070',
          '2. once the guesses are spent the right one is refused too',
          JSON.stringify([guesses[0], guesses[29], spent]));
  const other = ask(names[1], secrets[names[1]]);
  t.check(other.code === before.code,
          '3. and another application is answered as before',
          JSON.stringify([before, other]));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'wstrust_client_secret_limit',
  describe: 'guesses at a client secret are limited at the WS-Trust door',
  run: run
};
