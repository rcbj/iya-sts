// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: wsfed_realm_names.js
//
// ===========================================================================
// WHICH APPLICATION A `wtrealm` IS, in process:
//
//   1. an application registered under another name that declares the realm
//      in `wsfedRealm` is that realm's application, with its settings;
//   2. one registered under the realm itself comes first;
//   3. an entry only SEEN under the realm stands behind one that declares it;
//   4. two that declare it are none of them, and the operator is told;
//   5. a name nobody declares is what it was: the entry of that name, or
//      nobody.
// ===========================================================================

require('../ldap/ldap_server');
const applications = require('../common/applications');

const log = require('bunyan').createLogger({ name: 'wsfed_realm_names',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = process.pid + '-' + Date.now().toString(36);

function make(identifier, realm) {
  log.debug("Entering make(). " + identifier);
  const made = applications.createApplication({ identifier: identifier,
    protocols: ['wsfed'], fields: realm ? { wsfedRealm: [realm] } : {} });
  log.debug("Leaving make().");
  return made && made.ok === true;
}

function nameOf(realm) {
  log.debug("Entering nameOf(). " + realm);
  const found = applications.forWsfedRealm(realm);
  log.debug("Leaving nameOf().");
  return found ? found.identifier : null;
}

function run(t) {
  log.debug("Entering run().");
  const realm = function (n) {
    log.debug("Entering realm().");
    log.debug("Leaving realm().");
    return 'urn:wrn:' + n + ':' + STAMP;
  };
  const app = 'wrn-app-' + STAMP;
  t.check(make(app, realm('one')) && nameOf(realm('one')) === app,
          '1. the application that declares the realm is its application',
          String(nameOf(realm('one'))));
  t.check(make(realm('two')) && make('wrn-late-' + STAMP, realm('two')) &&
          nameOf(realm('two')) === realm('two'),
          '2. one registered under the realm itself comes first',
          String(nameOf(realm('two'))));
  applications.seen({ identifier: realm('three'),
                      kind: 'wsfed-relying-party', protocol: 'WS-Federation',
                      note: 'filed by ' + __filename });
  t.equal(nameOf(realm('three')), realm('three'),
          '5a. an entry only seen, with nobody declaring its name, is itself');
  t.check(make('wrn-owner-' + STAMP, realm('three')) &&
          nameOf(realm('three')) === 'wrn-owner-' + STAMP,
          '3. and stands behind an application that declares it',
          String(nameOf(realm('three'))));
  t.check(make('wrn-a-' + STAMP, realm('four')) &&
          make('wrn-b-' + STAMP, realm('four')) &&
          nameOf(realm('four')) === null,
          '4. two that declare one realm are none of them',
          String(nameOf(realm('four'))));
  t.check(nameOf(realm('nobody')) === null && nameOf('') === null &&
          nameOf(null) === null, '5b. a realm nobody declares is nobody\'s');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'wsfed_realm_names',
  describe: 'which application a WS-Federation wtrealm is, by name or by ' +
            'what one declares',
  run: run
};
