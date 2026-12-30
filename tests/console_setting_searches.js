// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: console_setting_searches.js
//
// ===========================================================================
// EVERY SETTING THAT NAMES A GROUP, A ROLE, AN APPLICATION OR A PERSON HAS A
// SEARCH, OR SAYS WHY IT HAS NONE (#3524). The settings table carries no
// member that says what a value names, so a setting is taken to name one
// when its value is text (`string` or `csv`) and either
//
//   * the last part of its key is such a noun (`...Group`, `...Roles`,
//     `...Person`, `...Sponsor`, `...Username`, `...Principals`, and the
//     rest of NOUN below), which is how the table names them, or
//   * its description says `directory group`, `username` or `client_id`,
//     which catches one whose key says what it is FOR rather than what it
//     names (`oauth2.clientSecretAutoRotate`).
//
// That casts the net wider than it needs: what it catches that names
// something else (a SPIRE group, an SPN, an SMTP account) is in EXEMPT with
// its reason.
//
//   A. Each such setting is searched (`XacmlFields.ofSetting()`, or for a
//      list of pairs whose key names something `ofEntryKey()`), or is in
//      EXEMPT; not both.
//   B. Each one that is searched is drawn with its search on the
//      Configuration page, as the table's own row: a list of pairs on the
//      key of every line it holds, and of the blank line Add copies.
//   C. EXEMPT names only settings the service has, and only ones the rule
//      above catches: a reason nothing needs fails.
//   D. And the checks fail where they should: a new setting of the kind
//      with neither, and an exemption whose setting is gone.
// ===========================================================================

const AgentPeople = require('../admin-ui/web_agent_people');
const Fields = require('../admin-ui/web_xacml_fields');
const SettingsForms = require('../admin-ui/web_settings');
const WebKit = require('../admin-ui/web_kit');
const config = require('../common/config');

const log = require('bunyan').createLogger({
  name: 'console_setting_searches',
  level: process.env.LOG_LEVEL || 'info' });

// The last part of a key that names a group, a role, an application or a
// person.
const NOUN = new RegExp('(Groups?|Roles?|Applications?|Clients?|' +
  'ClientIds?|Subjects?|Person|People|Users?|Usernames?|Sponsors?|' +
  'Owners?|Members?|Principals?|Accounts?|Admins?|Administrators?)$');
// What a description says of a value that names one.
const SAYS = /\b(directory groups?|usernames?|client_ids?)\b/i;

const X509_SUBJECT = 'an X.501 subject written into a certificate, not an ' +
  'entry';

// The settings the rule catches that have no search, and why.
const EXEMPT = {
  'admin.bootstrapUsername': 'restart-only and per process, so never an ' +
    'editable box; it names the account the bootstrap makes if absent',
  'keys.vaultCertRole': 'a role of the secret store\'s certificate login, ' +
    'not of this directory',
  'oauth2.clientIdMetadataAllowed': 'client_id URLs and origins accepted ' +
    'before any client is registered from them, so no entry has them yet',
  'oauth2.clientIdMetadataReviewed': 'client_id URLs, origins and domains ' +
    'of publishers, not entries',
  'oauth2.registeredClientIdPrefix': 'the start of client ids not yet ' +
    'minted',
  'oid4vp.clientId': 'this service\'s own Verifier client_id, which no ' +
    'application entry holds',
  'oidfed.clientRegistrationTypes': 'OpenID Federation\'s registration ' +
    'types, a closed list',
  'krb5.servicePrincipal': 'the acceptor\'s SPN: the account is made from ' +
    'it at start',
  'krb5.unknownUsers': 'usernames that must have no entry, which no list ' +
    'of the directory can offer',
  'ldap.directoryReadableAttributes': 'LDAP attribute names',
  'scim.digestPassword': 'a password; its description names the usernames ' +
    'that share it',
  'ssf.criticalSubjectMembers': 'SSF complex-subject member names (user, ' +
    'device, group...), not entries',
  'spiffe.svidSubject': X509_SUBJECT,
  'spiffe.caSubject': X509_SUBJECT,
  'spiffe.x509popAllowedGroups': 'SPIRE\'s allowed_groups, not directory ' +
    'groups',
  'spiffe.awsIidAssumeRole': 'an AWS IAM role name',
  'persistence.databasePasswordField': 'a member of the stored secret\'s ' +
    'JSON',
  'mail.smtpUser': 'the mail relay\'s SMTP AUTH username'
};

// Whether a setting has a search of its own.
function searched(key) {
  log.debug('Entering searched(). ' + key);
  const out = !!Fields.ofSetting(key) || !!Fields.ofEntryKey(key, 1);
  log.debug('Leaving searched().');
  return out;
}

function same(t, got, want, what) {
  log.debug('Entering same().');
  t.equal(JSON.stringify(got), JSON.stringify(want), what);
  log.debug('Leaving same().');
}

// Whether a row of the settings table names a group, a role, an
// application or a person, by the rule in the header.
function names(row) {
  log.debug('Entering names().');
  const text = row.type === 'string' || row.type === 'csv';
  const last = String(row.key).split('.').pop();
  const out = text && (NOUN.test(last) ||
    SAYS.test(String(row.description || '')));
  log.debug('Leaving names().');
  return out;
}

// The rows of a table that name something and have neither a search nor a
// reason, and the ones that have both.
function uncovered(rows, exempt) {
  log.debug('Entering uncovered().');
  const has = (key) => Object.prototype.hasOwnProperty.call(exempt, key);
  const caught = rows.filter(names).map((row) => String(row.key));
  const out = {
    neither: caught.filter((key) => !searched(key) && !has(key)),
    both: caught.filter((key) => searched(key) && has(key))
  };
  log.debug('Leaving uncovered().');
  return out;
}

// The exemptions that name no setting of a table, and the ones naming a
// setting the rule does not catch.
function stale(rows, exempt) {
  log.debug('Entering stale().');
  const row = (key) => rows.find((one) => one.key === key);
  const out = {
    gone: Object.keys(exempt).filter((key) => !row(key)),
    unneeded: Object.keys(exempt).filter((key) => row(key) && !names(row(key)))
  };
  log.debug('Leaving stale().');
  return out;
}

function covered(t) {
  log.debug('Entering covered().');
  const found = uncovered(config.SETTINGS, EXEMPT);
  same(t, found.neither, [], 'A. every setting that names a group, a role, ' +
       'an application or a person has a search or a reason');
  same(t, found.both, [], 'A. and none has both');
  const rows = config.SETTINGS.filter(names)
    .filter((row) => searched(String(row.key)));
  t.check(rows.length >= 17, 'A. the settings searched are found',
          rows.map((row) => row.key).join(', '));
  log.debug('Leaving covered().');
  return rows;
}

function drawn(t, rows) {
  log.debug('Entering drawn().');
  const T = WebKit.context({}, true).t;
  // A list of pairs is drawn holding two lines, so that it has lines 1 and
  // 2 and the blank line 3.
  const boxes = function (row) {
    log.debug('Entering boxes(). ' + row.key);
    const pairs = !!(row.entries && row.entries.key);
    const html = SettingsForms.row(Object.assign({}, row, {
      text: pairs ? 'one' + row.entries.separator + 'two' : '',
      editable: true, source: 'default', tags: [] }), '/admin/config', {}, T);
    const tokens = (html.match(/ name="fgfind\.[^"]*"/g) || [])
      .map((one) => one.slice(' name="fgfind.'.length, -1));
    log.debug('Leaving boxes().');
    return { pairs: pairs, names: tokens.map(AgentPeople.nameOf) };
  };
  const missing = rows.filter(function (row) {
    const found = boxes(row);
    return found.pairs ? JSON.stringify(found.names) !== JSON.stringify(
      [1, 2, 3].map((n) => row.key + '.entry.' + n + '.key'))
      : found.names.indexOf(row.key) < 0;
  }).map((row) => row.key);
  same(t, missing, [], 'B. each is drawn with its search, as its own row');
  same(t, rows.filter((row) => row.entries && row.entries.key)
    .map((row) => row.key), ['oauth2.clientSecretAutoRotate'],
  'B. a list of pairs among them, by its key');
  log.debug('Leaving drawn().');
}

function reasons(t) {
  log.debug('Entering reasons().');
  same(t, stale(config.SETTINGS, EXEMPT), { gone: [], unneeded: [] },
       'C. every exemption names a setting the rule catches');
  same(t, Object.keys(EXEMPT).filter((key) => !String(EXEMPT[key]).trim()),
       [], 'C. and each gives its reason');
  log.debug('Leaving reasons().');
}

function fails(t) {
  log.debug('Entering fails().');
  const added = config.SETTINGS.concat([
    { key: 'roles.reviewerGroup', type: 'string', description: 'x' },
    { key: 'audit.forwardList', type: 'csv',
      description: 'The directory groups whose members are told.' },
    { key: 'roles.maxReviewerRoles', type: 'int', description: 'x' }]);
  same(t, uncovered(added, EXEMPT).neither,
       ['roles.reviewerGroup', 'audit.forwardList'],
       'D. a new setting of the kind with neither fails, by key or by ' +
       'description; a count does not');
  const without = config.SETTINGS.filter((row) =>
    row.key !== 'spiffe.x509popAllowedGroups');
  same(t, stale(without, EXEMPT).gone, ['spiffe.x509popAllowedGroups'],
       'D. an exemption whose setting is gone fails');
  same(t, stale(config.SETTINGS, Object.assign({ 'tls.ciphers': 'x' },
    EXEMPT)).unneeded, ['tls.ciphers'],
  'D. and so does one the rule does not catch');
  same(t, uncovered(config.SETTINGS, Object.assign({
    'admin.readGroup': 'x' }, EXEMPT)).both, ['admin.readGroup'],
  'D. and one for a setting that is searched');
  log.debug('Leaving fails().');
}

async function run(t) {
  log.debug('Entering run().');
  const searched = covered(t);
  drawn(t, searched);
  reasons(t);
  fails(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'console_setting_searches',
  describe: 'every setting that names a group, a role, an application or a ' +
            'person has a search, or gives its reason (#3524)',
  run: run
};
