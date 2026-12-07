// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/transaction_protection.js
//
// What the account document declares, and what the request log keeps
// (#2447). The two probes are the only protected account operations.
// Iya-Transaction-ID and Iya-Redemption-ID, and the two body secrets,
// are left out of the log in every mode, including development.

const log = require('bunyan').createLogger({
  name: 'transaction_protection',
  level: process.env.LOG_LEVEL || 'info' });

function run(t) {
  log.debug("Entering run().");
  const map = require('../common/model_tables').file('transactions.json');
  const account = map && map.account ? Object.keys(map.account).sort() : [];
  t.equal(account.join(','),
    'postTransactionsProbe,postTransactionsProbeNavigation',
    '1a. account protects only the two probes');
  t.equal(Object.keys(map.management || {}).length, 0,
    '1b. management protects nothing');
  t.equal(Object.keys(map.report || {}).length, 0,
    '1c. report protects nothing');
  t.equal(map.account.postTransactionsProbe.type, 'api',
    '1d. the api probe is type api');
  t.equal(map.account.postTransactionsProbeNavigation.type, 'navigation',
    '1e. the navigation probe is type navigation');
  t.check(map.account.postTransactionsProbe.bind.indexOf('session') >= 0,
    '1f. the api probe binds the sign-on session');
  t.check(map.account.postTransactionsProbeNavigation.bind
      .indexOf('session') >= 0,
    '1g. the navigation probe binds it too');
  t.check(map.account.postTransactionsProbe.bind.indexOf('operation') >= 0,
    '1h. the api probe binds its operation');
  t.check(map.account.postTransactionsProbeNavigation.bind
      .indexOf('operation') >= 0,
    '1i. the navigation probe binds its operation');

  const spec = require('../account-api/account_api_spec');
  const header = spec.transactionHeader('postTransactionsProbe');
  t.equal(header && header.name, 'Iya-Transaction-ID',
    '2a. the api probe declares Iya-Transaction-ID');
  t.equal(header && header.required, true, '2b. and the header is required');
  t.equal(spec.transactionHeader('postTransactionsProbeNavigation') &&
    spec.transactionHeader('postTransactionsProbeNavigation').name,
    'Iya-Transaction-ID',
    '2c. the navigation probe declares it too');
  t.equal(spec.transactionHeader('getMe'), null,
    '2d. getMe does not declare it');
  t.equal(spec.transactionHeader('postTransactions'), null,
    '2e. create does not declare it');

  const helpers = require('../common/helpers');
  const headers = helpers.headersOf({
    'Iya-Transaction-ID': 'secret-transaction',
    'Iya-Redemption-ID': 'secret-redemption',
    Accept: 'application/json'
  });
  t.equal(headers['Iya-Transaction-ID'], undefined,
    '3a. the transaction id is left out of the header log');
  t.equal(headers['Iya-Redemption-ID'], undefined,
    '3b. the redemption id is left out too');
  t.equal(headers.Accept, 'application/json',
    '3c. another header is kept');
  const body = String(helpers.bodyOf({
    transactionId: 'secret-transaction',
    statusHandle: 'secret-handle',
    operation: 'postTransactionsProbe'
  }));
  t.check(body.indexOf('secret-transaction') < 0 &&
    body.indexOf('secret-handle') < 0,
    '3d. the body log does not keep either secret', body);
  t.check(body.indexOf('postTransactionsProbe') >= 0 ||
    body === '[withheld]',
    '3e. the rest of a development body is still logged', body);
  const text = String(helpers.bodyOf(
    '{"transactionId":"secret-transaction","keep":1}'));
  t.check(text.indexOf('secret-transaction') < 0,
    '3f. a JSON string is stripped the same way', text);
  t.check(text.indexOf('"keep":1') >= 0 || text === '[withheld]',
    '3g. a field that is not a secret stays', text);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'transaction_protection',
  describe: 'only the two account probes redeem an identifier, and the ' +
    'request log drops the identifier and the status handle (#2447)',
  run: run
};
