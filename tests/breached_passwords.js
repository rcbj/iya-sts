// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: breached_passwords.js
//
// ===========================================================================
// A PASSWORD KNOWN FROM A DATA BREACH IS REFUSED (#62 P6, 2026-09-22), in
// process, with the Pwned Passwords range API STUBBED — nothing here dials
// the internet, and the "breached" password is one this file makes up and
// lists in its own fake answer.
//
//   A. K-ANONYMITY: only the five-character SHA-1 prefix is asked for; the
//      suffix is matched here; a range is asked for once and then cached.
//   B. THE RULE: in product mode, a screened password that is listed is
//      refused (STS-AUTHN-0222); a screened one that is not is set; a
//      padding decoy (count 0) is not a breach.
//   C. NOTHING DECIDED WITHOUT AN ANSWER: an API that does not answer, and a
//      door that did not screen, both set the password.
//   D. DEVELOPMENT MODE screens nothing; `risk.breachCheck` off screens
//      nothing.
//   E. A GENERATED password is not asked about.
//   F. A DISPATCHED LDAP MODIFY carrying a clear password (#622): the screen
//      makes it asynchronous, and `performOperation()` — what a request
//      worker runs — answers with the screened handler's real result, not an
//      operation that "ended nothing" before the handler had run.
//   G. THE BUNDLED LIST (#3040): a password on SecLists' ten thousand most
//      common is refused with the API down, in any case, without asking the
//      API, and through a door that did not screen; the shipped file is the
//      list.
//   H. FAILING CLOSED (#3040): with the API down, an unlisted password is
//      refused (STS-AUTHN-0646) when `risk.breachCheckFailClosed` is on, and
//      set with STS-AUTHN-0224 logged when it is off, the default.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const stsCrypto = require('../common/crypto');
const credentials = require('../common/credentials');
const breached = require('../common/breached_passwords');
const federationHttp = require('../federation/federation_http');
const ldap = require('../ldap/ldap_server');

const log = require('bunyan').createLogger({ name: 'breached_passwords',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

// Made up here, and "breached" only because the stub below says so.
const BREACHED = 'Correct-Horse-Battery-9';
const CLEAN = 'Unlisted-Passphrase-731';
const DECOY = 'Padding-Decoy-Passw0rd';
// F2's: unlisted, and never set before, so the history refuses nothing.
const FRESH = 'Fresh-Unlisted-Phrase-604';
// G's: on SecLists' 10k-most-common.txt (lines 3648 and 4121), and long
// enough for the default policy's twelve characters, so a refusal is the
// list's. The first is typed with a capital the list does not have.
const LISTED = 'Contortionist';
const LISTED_TOO = 'scandinavian';

async function run(t) {
  log.debug("Entering run().");
  breached.forget();
  const asked = [];
  const bad = stsCrypto.pwnedPasswordDigest(BREACHED);
  const decoy = stsCrypto.pwnedPasswordDigest(DECOY);
  let answering = true;
  // F: the API answers on a LATER tick, as a real one does, so a caller that
  // read the operation's outcome at once would read it before the handler.
  let late = false;
  const original = federationHttp.fetchPublished;
  federationHttp.fetchPublished = function (url) {
    asked.push(String(url));
    if (!answering) {
      return Promise.resolve({ ok: false, status: 0, body: Buffer.alloc(0),
                               why: 'the test says no' });
    }
    const prefix = String(url).slice(-5);
    const lines = ['0000000000000000000000000000000000A:3'];
    if (prefix === bad.slice(0, 5)) {
      lines.push(bad.slice(5) + ':42');
    }
    if (prefix === decoy.slice(0, 5)) {
      lines.push(decoy.slice(5) + ':0');
    }
    const answer = { ok: true, status: HttpStatus.OK,
                     body: Buffer.from(lines.join('\r\n')) };
    if (!late) {
      return Promise.resolve(answer);
    }
    return new Promise(function (resolve) {
      setImmediate(function () {
        resolve(answer);
      });
    });
  };
  config.setOverride('global.mode', 'product');
  config.setOverride('authn.allowOptionalSecondFactor', 'true');
  config.setOverride('authn.allowOptionalAttestedHardware', 'true');
  config.setOverride('risk.breachCheck', 'on');
  try {
    // The realm's attribute policy (#396) requires givenName, sn and mail of
    // every person in product mode, and product invents none of them.
    ldap.createUser('bp-carol', { invent: false, attributes: {
      givenName: 'Carol', sn: 'bp-carol', mail: 'bp-carol@example.test' } });

    // --- A. k-anonymity ----------------------------------------------------
    const first = await breached.screen(BREACHED);
    const again = await breached.screen(BREACHED);
    t.check(first.checked && first.breached && first.count === 42 &&
            asked.length === 1 &&
            asked[0] === String(config.value('risk.breachApiUrl')) +
                         bad.slice(0, 5),
            'A1. only the five-character prefix is sent, the suffix is ' +
            'matched here, and the second screen is answered from the cache',
            JSON.stringify({ asked: asked, first: first, again: again }));
    t.check(asked.every(function (url) {
      return url.indexOf(bad.slice(5)) < 0 && url.indexOf(BREACHED) < 0;
    }), 'A2. neither the password nor the rest of its digest is ever sent');

    // --- B. the rule ---------------------------------------------------------
    const refused = credentials.setPassword('bp-carol', BREACHED);
    t.check(!refused.ok && refused.reason === 'breached',
            'B1. a screened, breached password is refused in product mode ' +
            '(STS-AUTHN-0222)', JSON.stringify(refused));
    await breached.screen(CLEAN);
    t.check(credentials.setPassword('bp-carol', CLEAN).ok,
            'B2. a screened password that is not listed is set');
    const padded = await breached.screen(DECOY);
    t.check(padded.checked && !padded.breached,
            'B3. a padding decoy, listed with a count of 0, is not a breach',
            JSON.stringify(padded));

    // --- C. nothing decided without an answer ------------------------------
    breached.forget();
    answering = false;
    const unanswered = await breached.screen('Another-Passphrase-512');
    t.check(!unanswered.checked &&
            credentials.setPassword('bp-carol', 'Another-Passphrase-512').ok,
            'C1. an API that does not answer decides nothing: the password ' +
            'is set', JSON.stringify(unanswered));
    answering = true;
    t.check(credentials.setPassword('bp-carol', 'Never-Screened-Pass-88').ok,
            'C2. a door that did not screen sets the password too — and is ' +
            'logged (STS-AUTHN-0223) so it is found');

    // --- D. off --------------------------------------------------------------
    config.setOverride('risk.breachCheck', 'off');
    const off = await breached.screen(BREACHED);
    config.setOverride('risk.breachCheck', 'on');
    config.setOverride('global.mode', 'development');
    const dev = await breached.screen(BREACHED);
    config.setOverride('global.mode', 'product');
    t.check(!off.checked && !dev.checked,
            'D1. risk.breachCheck off, and development mode, screen nothing');

    // --- E. generated --------------------------------------------------------
    await breached.screen(BREACHED);
    t.check(credentials.setPassword('bp-carol', BREACHED,
                                    { generated: true }).ok,
            'E1. a password the service generated is not asked about');

    // --- F. a dispatched LDAP modify (#622) ------------------------------
    breached.forget();
    late = true;
    const dn = ldap.objectFor('bp-carol').entry.dn;
    const modify = function (password) {
      log.debug("Entering modify().");
      log.debug("Leaving modify().");
      return ldap.performOperation('modify', {
        dn: dn, boundDn: dn, channel: 'ldaps',
        changes: [{ operation: 'replace',
                    modification: { type: 'userPassword',
                                    values: [password] } }] });
    };
    // An operator's opt-in since #1465: an LDAP modify proves no current password.
    config.setOverride('ldap.selfWritableAttributes', 'userPassword');
    const askedBefore = asked.length;
    const breachedModify = await Promise.resolve(modify(BREACHED));
    t.check(breachedModify.ok === false && asked.length > askedBefore &&
            breachedModify.errorName !== 'OperationsError' &&
            !/without sending a result/.test(String(breachedModify.error)),
            'F1. a dispatched modify setting a breached password is ' +
            'answered with the screened handler\'s refusal, not an ' +
            'operation that ended nothing',
            JSON.stringify(breachedModify));
    const cleanModify = await Promise.resolve(modify(FRESH));
    t.check(cleanModify.ok === true &&
            credentials.verify('bp-carol', FRESH).ok,
            'F2. a dispatched modify setting a clean password is answered ' +
            'success once the screened handler has applied it',
            JSON.stringify(cleanModify));

    // --- G. the bundled list (#3040) -----------------------------------------
    breached.forget();
    answering = false;
    const listedFrom = asked.length;
    const onList = await breached.screen(LISTED);
    const refusedListed = credentials.setPassword('bp-carol', LISTED);
    t.check(onList.checked && onList.breached && onList.listed &&
            asked.length === listedFrom && !refusedListed.ok &&
            refusedListed.reason === 'breached' &&
            errorCodes.codeOf(refusedListed) === 'STS-AUTHN-0222',
            'G1. a password on the bundled list is refused with the API ' +
            'down (STS-AUTHN-0222), matched in lower case, and the API is ' +
            'not asked', JSON.stringify({ onList: onList,
                                           refused: refusedListed,
                                           asked: asked.length - listedFrom }));
    const unscreenedListed = credentials.setPassword('bp-carol', LISTED_TOO);
    t.check(!unscreenedListed.ok && unscreenedListed.reason === 'breached',
            'G2. a listed password a door never screened is refused all the ' +
            'same', JSON.stringify(unscreenedListed));
    const shipped = fs.readFileSync(path.join(__dirname, '..', 'common',
                                              'common_passwords.txt'), 'utf8')
      .split(/\r?\n/).filter(function (line) {
        return line !== '';
      });
    t.check(shipped.length >= 3000 && breached.listed('PASSWORD') &&
            breached.listed(shipped[shipped.length - 1]) &&
            !breached.listed(CLEAN) && !breached.listed(''),
            'G3. the shipped list holds at least the 3,000 most common ' +
            'passwords and is the one checked', String(shipped.length));
    // G4. the common passwords product mode's length rule accepts (#3635).
    const minimum = 12;
    const long = fs.readFileSync(path.join(__dirname, '..', 'common',
                                           'common_passwords_long.txt'),
                                 'utf8').trim().split('\n');
    t.check(long.length >= 3000 && new Set(long).size === long.length &&
            long.every(function (line) {
              return line.length >= minimum && line === line.toLowerCase();
            }),
            'G4. the second list holds at least 3,000 common passwords of ' +
            '12 characters or more, each once and in lower case',
            String(long.length));
    t.check(long.every(function (line) {
      return breached.listed(line);
    }) && breached.listed('Qwerty123456'), 'G4. ... and is checked too');
    const longScreen = await breached.screen('Q1w2e3r4t5y6');
    const longRefused = credentials.setPassword('bp-carol', 'Q1w2e3r4t5y6');
    t.check(longScreen.breached && longScreen.listed && !longRefused.ok &&
            errorCodes.codeOf(longRefused) === 'STS-AUTHN-0222',
            'G4. one is refused with the API down (STS-AUTHN-0222)',
            JSON.stringify(longRefused));
    answering = true;

    // --- H. failing closed (#3040) -------------------------------------------
    // A screener of its own, so its log can be read. It is not installed
    // (the composition root's instance stays): the verdicts it leaves are
    // the module's one per-process map, which the installed instance's
    // `verdictOf()` — what `preparePassword()` reads — answers from.
    const warned = [];
    const quiet = function () {
      return undefined;
    };
    const screener = new breached.BreachedPasswords(Object.assign(
      breached.BreachedPasswords.defaultDeps(), {
        log: { debug: quiet, info: quiet,
               warn: function (line) {
                 warned.push(String(line));
               } } }));
    try {
      breached.forget();
      answering = false;
      config.setOverride('risk.breachCheckFailClosed', 'true');
      const closedScreen = await screener.screen('Unlisted-Outage-Phrase-41');
      const closed = credentials.setPassword('bp-carol',
                                             'Unlisted-Outage-Phrase-41');
      t.check(!closedScreen.checked && closedScreen.unanswered &&
              !closed.ok && closed.reason === 'breach-unscreened' &&
              errorCodes.codeOf(closed) === 'STS-AUTHN-0646' &&
              /try again/i.test(JSON.stringify(closed.errors)),
              'H1. with the API down and risk.breachCheckFailClosed on, an ' +
              'unlisted password is refused, retryably (STS-AUTHN-0646)',
              JSON.stringify(closed));
      config.clearOverride('risk.breachCheckFailClosed');
      warned.length = 0;
      const openScreen = await screener.screen('Unlisted-Outage-Phrase-42');
      const opened = credentials.setPassword('bp-carol',
                                             'Unlisted-Outage-Phrase-42');
      t.check(config.value('risk.breachCheckFailClosed') === false &&
              !openScreen.checked && opened.ok &&
              warned.some(function (line) {
                return /STS-AUTHN-0224/.test(line) &&
                  /set unscreened/.test(line);
              }),
              'H2. with it off — the default — the same outage sets the ' +
              'password and logs STS-AUTHN-0224',
              JSON.stringify({ opened: opened, warned: warned }));
    } finally {
      answering = true;
      config.clearOverride('risk.breachCheckFailClosed');
    }
  } finally {
    late = false;
    federationHttp.fetchPublished = original;
    config.clearOverride('ldap.selfWritableAttributes');
    config.clearOverride('global.mode');
    config.clearOverride('authn.allowOptionalSecondFactor');
    config.clearOverride('authn.allowOptionalAttestedHardware');
    config.clearOverride('risk.breachCheck');
    breached.forget();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'breached_passwords',
  describe: 'a password known from a data breach refused (#62 P6): only a ' +
            'five-character SHA-1 prefix sent to the Pwned Passwords range ' +
            'API (stubbed), refused in product mode, set when unanswered or ' +
            'unscreened, nothing screened in development or when off, and a ' +
            'generated password not asked about, and a dispatched LDAP ' +
            'modify answered only after its screen (#622), the bundled list ' +
            'of common passwords refused with the API down, and ' +
            'risk.breachCheckFailClosed refusing an unscreened password ' +
            '(#3040)',
  run: run
};
