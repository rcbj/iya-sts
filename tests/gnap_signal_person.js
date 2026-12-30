// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/gnap_signal_person.js
//
// ===========================================================================
// AN EVENT GOES TO THE APPLICATIONS OF THE PERSON IT IS ABOUT (2026-12-22).
//
// A GNAP web application's stream hears about the people who approved it. A
// subject carrying only an address was read as the part before the `@`, so
// an event about bob@elsewhere.example went to every application this
// realm's `bob` had approved.
//
//   A  another domain's address names nobody here, as an e-mail, as an
//      account URI and inside a complex subject
//   B  a person's own address names them, whatever their username is, and
//      however it is written
//   C  the address development invents names its person, and only in full
//   D  the scope itself: refused for the stranger, given for the person
//
// THE PERSON IS NOBODY THE DIRECTORY HOLDS. A whole name somebody here is
// called is theirs (#3215), and in development the directory seeds a `bob`.
// This file loads the directory itself, so it answers the same whichever
// files ran before it in the process, and its person is named so that no
// seed and no other file has the name.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'gnap_signal_person',
  level: process.env.LOG_LEVEL || 'info' });

// The directory and its subject resolver, as after any file that loads it.
require('../ldap/ldap_server');
const realms = require('../common/realms');
const helpers = require('../common/helpers');
const { GnapSignals } = require('../gnap/gnap_signals');

const APP = 'gsp-app';
// The realm's person, whom the directory stub below knows by an address.
const PERSON = 'gsp-bob';

function signals() {
  log.debug("Entering signals().");
  const people = { 'robert@corp.example': PERSON };
  const approvers = new Map([[APP, [PERSON]]]);
  log.debug("Leaving signals().");
  return new GnapSignals(Object.assign(GnapSignals.defaultDeps(), {
    approvers: approvers,
    loadConsent: function () {
      return { consentsOf: function () { return []; } };
    },
    loadApplications: function () {
      return { get: function () {
        return { identifier: APP, kinds: ['gnap-client'],
                 fields: { gnapFinishUri: 'https://app.example/finish' } };
      } };
    },
    loadDirectory: function () {
      return { personByMail: function (address) {
        return people[String(address).trim().toLowerCase()] || '';
      } };
    }
  }));
}

async function run(t) {
  log.debug("Entering run().");
  const one = signals();
  t.check(!helpers.subjectForName(PERSON) && !!helpers.subjectForName('bob'),
          'fixture: the directory is loaded, and holds a bob and no ' + PERSON);
  const invented = realms.inventedMailOf(PERSON);
  const mail = function (address) {
    log.debug("Entering mail().");
    log.debug("Leaving mail().");
    return { format: 'email', email: address };
  };
  const account = function (address) {
    log.debug("Entering account().");
    log.debug("Leaving account().");
    return { format: 'account', uri: 'acct:' + address };
  };
  const complex = function (user) {
    log.debug("Entering complex().");
    log.debug("Leaving complex().");
    return { format: 'complex', user: user };
  };
  const strangers = [PERSON + '@elsewhere.example', PERSON + '@' + invented,
                     PERSON + '@corp.example', PERSON];
  const own = ['robert@corp.example', 'Robert@Corp.Example', invented];
  const record = { stream_id: 's', createdBy: APP };
  for (const address of strangers) {
    for (const make of [mail, account]) {
      const subject = make(address);
      t.check(one.usernameOf(subject) === null,
              'A. ' + JSON.stringify(subject) + ' names nobody here',
              String(one.usernameOf(subject)));
      t.check(one.usernameOf(complex(subject)) === null,
              'A. nor inside a complex subject');
      t.check(one.scope(record, complex(subject)) === false,
              'D. and the stream of an application ' + PERSON +
              ' approved is not told');
    }
  }
  for (const address of own) {
    for (const make of [mail, account]) {
      const subject = make(address);
      t.check(one.usernameOf(subject) === PERSON,
              'B, C. ' + JSON.stringify(subject) + ' is ' + PERSON + '\'s',
              String(one.usernameOf(subject)));
      t.check(one.scope(record, complex(subject)) === true,
              'D. and that stream is told');
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'gnap_signal_person',
  describe: 'a GNAP application\'s stream hears about an address only when ' +
            'the whole address is the person\'s',
  run: run
};
