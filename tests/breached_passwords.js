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
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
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
            'modify answered only after its screen (#622)',
  run: run
};
