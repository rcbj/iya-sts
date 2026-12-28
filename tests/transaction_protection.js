// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/transaction_protection.js
//
// What each document declares, and what the request log keeps (#2447).
// Account, management, report, authn and gnap each mark their sensitive
// operations and their two probes (#2491). The console document protects
// nothing. The operation
// ids differ per document: the row stores the operation id and not the
// document. Iya-Transaction-ID and Iya-Redemption-ID, and the two body
// secrets, are left out of the log in every mode, including development.

const log = require('bunyan').createLogger({
  name: 'transaction_protection',
  level: process.env.LOG_LEVEL || 'info' });

function run(t) {
  log.debug("Entering run().");
  const map = require('../common/model_tables').file('transactions.json');
  // WHAT EACH DOCUMENT MARKS (#2491): its sensitive operations and its two
  // probes, exactly. A mark added or dropped is a decision, so it changes
  // this list in the same commit.
  const MARKED = {
    account: [
      'actOnDevices', 'actOnOpenPgp', 'actOnOwnAgentDelegation',
      'actOnPublishedDid', 'actOnTokens',
      'answerAgentApproval', 'answerAgentSponsorship',
      'signAgentAccountabilityRecord', 'answerDeviceRequest', 'answerSignIn',
      'answerSignInRequest',
      'changeAppPasswords', 'changeCertificates', 'changeMfa',
      'changePassword', 'changeSigningKeys', 'connectAccount',
      'decideAccessRequest', 'enrolKey', 'grantOwnAgentDelegation',
      'issueSshCertificate',
      'linkClaimSource', 'makeKeytab', 'postEmail',
      'postSelfServiceDeletion', 'postSelfServiceLinksStart',
      'postSelfServiceLinksUnlink', 'postSelfServiceMarketingAccept',
      'postSelfServiceMarketingWithdraw',
      'postSelfServiceMechanismsRemove', 'postSelfServiceProfile',
      'postSelfServiceSessionsEnd', 'postTransactionsProbe',
      'postTransactionsProbeNavigation', 'removeIssuedCredential', 'removeKey',
      'renameKey', 'revokeGnapGrant', 'revokeSshCertificate', 'setDelegate',
      'submitOwnAgentEvidence', 'superviseAgent', 'withdrawConsent'
    ],
    management: [
      'addApplicationClientSecret', 'addRoleMember', 'clearAuthenticatorApp',
      'clearEmailFactor', 'clearHotpToken', 'clearSecurityKey', 'clearYubiOtp',
      'createUserAppPassword', 'deleteApplication',
      'deleteFederationRelationship', 'deleteRole', 'deleteTruststore',
      'deleteUser', 'disableUserSecondFactors', 'grantAdminRole',
      'issuePasswordResetLink', 'postAdminTransactionsProbe',
      'postAdminTransactionsProbeNavigation',
      'regenerateApplicationClientSecret', 'removeApplicationClientSecret',
      'removeRealm', 'removeRoleMember', 'resetUserPassword',
      'revealApplicationSecret', 'revokeAdminRole', 'revokeGnapGrant',
      'revokeGrant', 'revokeUserAppPassword', 'rotateApplicationClientSecret',
      'rotateKek', 'rotateKerberosKrbtgt', 'rotateKerberosKrbtgtInvalidate',
      'rotateServiceAccountPassword', 'rotateSigningKeys',
      'rotateSigningKeysEmergency', 'setUserPassword',
      'stopRequiringUserSecondFactor'
    ],
    report: [
      'cancelJob', 'createDefinition', 'deleteDefinition',
      'postReportTransactionsProbe', 'postReportTransactionsProbeNavigation',
      'queueJob', 'replaceDefinition', 'shareDefinition'
    ],
    authn: [
      'answerConsent', 'changePassword', 'checkCode', 'checkEmailedCode',
      'answerTerms',
      'checkFactorPassword', 'chooseRoles', 'chooseSignOutAccount',
      'confirmAppEnrolment', 'finishPasskeyStep',
      'postAuthnRegisterNative', 'postAuthnRegisterStart',
      'postAuthnRegisterSocialStart', 'postAuthnRegisterVerify',
      'postAuthnRegisterResend',
      'postAuthnTransactionsProbe',
      'postAuthnTransactionsProbeNavigation', 'signInWithPasskey',
      'signInWithPassword', 'signOut', 'spendRecoveryCode'
    ],
    gnap: [
      'answerApproval', 'enterUserCode', 'postGnapTransactionsProbe',
      'postGnapTransactionsProbeNavigation'
    ]
  };
  Object.keys(MARKED).forEach(function (document) {
    t.equal(Object.keys(map[document] || {}).sort().join(','),
      MARKED[document].slice().sort().join(','),
      '1a. ' + document + ' marks exactly its sensitive operations and ' +
      'its two probes');
  });
  t.equal(Object.keys(map.console || {}).length, 0,
    '1c3. the console document protects nothing');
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
  ['management', 'report', 'authn', 'gnap'].forEach(function (document) {
    const rows = map[document] || {};
    Object.keys(rows).forEach(function (operationId) {
      const row = rows[operationId];
      t.check(row.bind.indexOf('session') >= 0,
        '1j. ' + document + ' ' + operationId + ' binds the session');
      t.check(row.bind.indexOf('operation') >= 0,
        '1k. ' + document + ' ' + operationId + ' binds its operation');
    });
  });
  t.equal(map.management.postAdminTransactionsProbe.type, 'api',
    '1l. the management api probe is type api');
  t.equal(map.management.postAdminTransactionsProbeNavigation.type,
    'navigation', '1m. the management navigation probe is navigation');
  t.equal(map.report.postReportTransactionsProbe.type, 'api',
    '1n. the report api probe is type api');
  t.equal(map.authn.postAuthnTransactionsProbeNavigation.type,
    'navigation', '1o. the authn navigation probe is navigation');
  t.equal(map.gnap.postGnapTransactionsProbe.type, 'api',
    '1p. the gnap api probe is type api');

  const spec = require('../account-api/account_api_spec');
  const header = spec.transactionHeader('postTransactionsProbe');
  t.equal(header && header.name, 'Iya-Transaction-ID',
    '2a. the api probe declares Iya-Transaction-ID');
  // Optional in the document: a store upgraded from 1.1.x keeps `warn`,
  // where a 1.1.0 client that sends no header keeps working (#2491).
  t.equal(header && header.required, false,
    '2b. and the header is optional in the document');
  // ON IN PRODUCT, WARN IN DEVELOPMENT, WARN KEPT ON AN UPGRADE (rcbj,
  // 2026-12-08). The row's default is `strongerInProduct('on', 'warn')`,
  // derived so env/defaults.js cannot freeze it; both upgrade-1.1.0.sql
  // files store `warn` where nothing is stored (postgres_schema,
  // mariadb_schema). This file runs in development, so the function
  // answers `warn` here; the source names the product half.
  const row = require('../common/config').SETTINGS.find(function (one) {
    return one.key === 'transactions.enforce';
  });
  const configSource = require('fs').readFileSync(require('path').join(
    __dirname, '..', 'common', 'config.js'), 'utf8');
  t.check(!!row && row.derived === true && typeof row.dflt === 'function' &&
    row.dflt() === 'warn' &&
    /key: 'transactions\.enforce'[\s\S]{0,300}dflt: strongerInProduct\('on', 'warn'\), derived: true/
      .test(configSource),
    '2b2. transactions.enforce defaults to on in product and warn in ' +
    'development, and is derived');
  t.check(!!row &&
    /Defaults to on in product and warn in development/
      .test(row.description) &&
    /upgraded from 1\.1\.x keeps warn/.test(row.description),
    '2b3. its description says so, and that an upgraded store keeps warn');
  const said = String(header && header.description);
  t.check(/Required when transactions\.enforce is on, the default in product/
      .test(said) && /Development defaults to warn/.test(said) &&
      /upgraded from 1\.1\.x stays at warn/.test(said),
    '2b4. the header says it is required under on, product\'s default, ' +
    'that development defaults to warn, and that an upgraded store stays ' +
    'at warn', said);
  const fs = require('fs');
  const path = require('path');
  ['postgres', 'mariadb'].forEach(function (engine) {
    const sql = fs.readFileSync(path.join(__dirname, '..', engine,
      'upgrade-1.1.0.sql'), 'utf8');
    t.check(/transactions\.enforce/.test(sql) && /warn/.test(sql),
      '2b5. ' + engine + '/upgrade-1.1.0.sql keeps an upgraded store at ' +
      'warn');
  });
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
  describe: 'each API marks exactly its sensitive operations and its two ' +
    'probes, and the request log drops the identifier and the status ' +
    'handle (#2447, #2491)',
  run: run
};
