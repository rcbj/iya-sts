// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: attested_hardware_product.js
//
// ===========================================================================
// PRODUCT MODE'S PHISHING-RESISTANT HARDWARE FACTOR (#2547, ASVS 5.0.0
// 6.3.3 Level 3), in process.
//
// The stored policy stays `no` unless an administrator saved `always`.
// Product mode asks on its own only where authn.allowOptionalAttestedHardware
// is off; it is on by default (#2573). What is held here:
//
//   A. THE PREDICATE is off by default in either mode, on in product with
//      the setting off, and never on in development.
//   B. WHAT SATISFIES IT: a WebAuthn ceremony, a smart card, Kerberos
//      that carries `sc`, or `hwk` without `pop` on a factor that is not
//      a wallet, a certificate, Kerberos or federation.
//   C. WHO IS ASKED: a password on the sign-in screen is held; a door
//      that cannot draw the step is refused STS-AUTHN-0594. Federation,
//      the built-in administrator, an exempt service account, a program
//      session, an anonymous sign-in and a door that names no credential
//      are not asked. A stored `always` is left to the register test.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const mode = require('../common/mode');
const authnModule = require('../authn/authn');

const log = require('bunyan').createLogger({
  name: 'attested_hardware_product',
  level: process.env.LOG_LEVEL || 'info' });

function withMode(name, waiver, fn) {
  log.debug('Entering withMode().');
  config.setOverride('global.mode', name);
  if (waiver === undefined) {
    config.clearOverride('authn.allowOptionalAttestedHardware');
  } else {
    config.setOverride('authn.allowOptionalAttestedHardware', waiver);
  }
  try {
    return fn();
  } finally {
    config.clearOverride('global.mode');
    config.clearOverride('authn.allowOptionalAttestedHardware');
    log.debug('Leaving withMode().');
  }
}

function predicate(t) {
  log.debug('Entering predicate().');
  withMode('development', undefined, function () {
    t.equal(mode.requiresAttestedHardwareOfEveryone(), false,
            'A1. development does not require the hardware factor');
  });
  withMode('development', 'true', function () {
    t.equal(mode.requiresAttestedHardwareOfEveryone(), false,
            'A2. the opt-out does not turn it on in development');
  });
  // The row's own default: this suite's env/npm-tests.js layer sets the
  // setting on as well, so the value read here could not tell them apart.
  const row = config.SETTINGS.find(function (one) {
    return one.key === 'authn.allowOptionalAttestedHardware';
  });
  t.equal(row && row.dflt, true,
          'A3. the setting is on by default (#2573), so product accepts ' +
          'the second factors it accepted before #2547');
  withMode('development', 'false', function () {
    t.equal(mode.requiresAttestedHardwareOfEveryone(), false,
            'A3b. development never requires it, the setting off');
  });
  withMode('product', 'true', function () {
    t.equal(mode.requiresAttestedHardwareOfEveryone(), false,
            'A4. authn.allowOptionalAttestedHardware turns it off');
  });
  withMode('product', 'false', function () {
    t.equal(mode.requiresAttestedHardwareOfEveryone(), true,
            'A5. the setting off makes product require it');
  });
  log.debug('Leaving predicate().');
}

function satisfied(t) {
  log.debug('Entering satisfied().');
  const ask = authnModule.Authn.hardwareFactorSatisfied;
  t.equal(ask(['pwd'], { kind: 'webauthn' }), true,
          'B1. a WebAuthn ceremony satisfies the factor');
  t.equal(ask(['hwk', 'sc'],
              { kind: 'certificate', smartCard: true }), true,
          'B2. a smart card satisfies the factor');
  t.equal(ask(['swk'], { kind: 'certificate' }), false,
          'B3. a generic certificate does not');
  t.equal(ask(['hwk', 'sc'], { kind: 'kerberos' }), true,
          'B4. Kerberos that carries sc satisfies the factor');
  t.equal(ask(['pwd'], { kind: 'kerberos' }), false,
          'B5. a plain Kerberos ticket does not');
  t.equal(ask(['pwd', 'hwk'], { kind: 'password' }), true,
          'B6. hwk without pop on a password still counts');
  t.equal(ask(['pwd', 'hwk', 'pop'], { kind: 'password' }), false,
          'B7. hwk together with pop does not');
  t.equal(ask(['hwk', 'pop'], { kind: 'wallet' }), false,
          'B8. a wallet is not this factor');
  t.equal(ask(['hwk'], { kind: 'federation' }), false,
          'B9. federation is not a local hardware factor');
  t.equal(ask(['pwd'], { kind: 'password' }), false,
          'B10. a password alone does not');
  log.debug('Leaving satisfied().');
}

function unmet(t) {
  log.debug('Entering unmet().');
  const Authn = authnModule.Authn;
  const ask = function (extra, amr, options) {
    const opts = options || {};
    return Authn.prototype.productHardwareUnmet.call({
      deps: {
        log: log,
        mode: {
          requiresAttestedHardwareOfEveryone: function () {
            return opts.required !== false;
          }
        },
        authnPolicy: {
          requireAttestedHardware: function () {
            return opts.stored || 'no';
          }
        },
        credentials: opts.credentials
      },
      builtInAdministrator: function () {
        return !!opts.builtIn;
      }
    }, amr || ['pwd'], extra, opts.username || 'someone', 'loa',
       'password');
  };
  const password = { credential: { kind: 'password' },
                     postLoginHold: true, request: {} };
  t.equal(ask(Object.assign({}, password), ['pwd'],
              { required: false }), '',
          'C1. the predicate off means the sign-in is not asked');
  t.equal(ask(Object.assign({}, password), ['pwd'],
              { stored: 'always' }), '',
          'C2. a stored always is left to the register test');
  t.equal(ask({ credential: { kind: 'federation' },
                postLoginHold: true, request: {} }), '',
          'C3. a federated sign-in is not asked');
  t.equal(ask({ postLoginHold: true, request: {} }), '',
          'C4. a door that names no credential is not asked');
  t.equal(ask({ credential: { kind: 'password' },
                authenticated: false, postLoginHold: true,
                request: {} }), '',
          'C5. an anonymous sign-in is not asked');
  t.equal(ask({ credential: { kind: 'password' }, key: 'session-key',
                postLoginHold: true, request: {} }), '',
          'C6. a program session is not asked');
  t.equal(ask(Object.assign({}, password), ['pwd'],
              { builtIn: true }), '',
          'C7. the built-in administrator is not asked');
  t.equal(ask(Object.assign({}, password), ['pwd'], {
    credentials: {
      mfaRequirementFor: function () {
        return { exemptServiceAccount: true };
      }
    }
  }), '', 'C8. an exempt service account is not asked');
  const held = Object.assign({}, password);
  t.equal(ask(held), 'hold',
          'C9. a browser password sign-in is held for the factor');
  t.equal(held.refusedWith, 'STS-AUTHN-0594',
          'C10. the hold names STS-AUTHN-0594');
  t.check(held.hardwareFactor &&
          held.hardwareFactor.amr.join(',') === 'pwd' &&
          held.hardwareFactor.acr === 'loa' &&
          held.hardwareFactor.via === 'password',
          'C11. the hold keeps the methods the screen continues with',
          JSON.stringify(held.hardwareFactor));
  const refused = { credential: { kind: 'password' },
                    postLoginHold: true };
  t.equal(ask(refused), 'STS-AUTHN-0594',
          'C12. a hold with no request is refused');
  t.equal(refused.refusedWith, 'STS-AUTHN-0594',
          'C13. and the refusal is recorded on the sign-in');
  t.equal(refused.hardwareFactor, undefined,
          'C14. a refusal does not draw a step');
  const plain = { credential: { kind: 'password' } };
  t.equal(ask(plain), 'STS-AUTHN-0594',
          'C15. a door that cannot draw the step is refused');
  t.equal(ask({ credential: { kind: 'webauthn' },
                postLoginHold: true, request: {} }, ['fido']), '',
          'C16. a WebAuthn ceremony is not asked again');
  t.equal(ask({ credential: { kind: 'certificate' },
                postLoginHold: true, request: {} }, ['swk']), 'hold',
          'C17. a generic certificate is held when the screen can ask');
  t.equal(ask({ credential: { kind: 'kerberos' },
                postLoginHold: true, request: {} }, ['pwd']),
          'hold',
          'C18. plain Kerberos is held when the screen can ask');
  const thrown = Object.assign({}, password);
  t.equal(ask(thrown, ['pwd'], { credentials: undefined }), 'hold',
          'C19. a directory that cannot be asked proves no exemption');
  log.debug('Leaving unmet().');
}

module.exports = {
  name: 'attested hardware in product',
  describe: 'Product mode requires a phishing-resistant hardware factor ' +
            'unless the operator opts out (#2547): the predicate, what ' +
            'satisfies it, and who is asked',
  run: async function (t) {
    log.debug('Entering run().');
    predicate(t);
    satisfied(t);
    unmet(t);
    log.debug('Leaving run().');
  }
};
