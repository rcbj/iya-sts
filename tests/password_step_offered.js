// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: password_step_offered.js
//
// ===========================================================================
// A PASSWORD ANSWERS A SECOND STEP ONLY WHERE THE STEP OFFERED IT.
//
// The page draws no link to `/authn/password` for a step after a federation
// partner, nor for one whose risk demands a security key, and an address that
// is not drawn is still an address. `Authn.stepProblem()` is what every door
// of that page asks.
// ===========================================================================

const log = require('bunyan').createLogger({ name: 'password_step_offered',
  level: process.env.LOG_LEVEL || 'info' });
const authn = require('../authn/authn');

/**
 * Asks whether a password answers one pending step.
 *
 * @param {any} step - the step
 * @returns {any} `{ step }` or `{ problem }`
 */
function asked(step) {
  log.debug("Entering asked().");
  const self = Object.create(authn.Authn.prototype);
  self.deps = { log: log };
  self.mfaStepFor = function () { return step; };
  self.firstAmrOf = function (one) { return one.firstAmr; };
  log.debug("Leaving asked().");
  return self.stepProblem('mfa-1', 'password');
}

/**
 * Runs the checks.
 *
 * @param {any} t - the harness
 */
async function run(t) {
  log.debug("Entering run().");
  const refused = function (out) {
    log.debug("Entering refused().");
    log.debug("Leaving refused().");
    return !!out.problem && out.problem.code === 'STS-AUTHN-0019';
  };
  t.check(refused(asked({ factor: 'totp', firstAmr: ['federated'] })),
          'a step that offers only the held factor takes no password');
  t.check(!!asked({ factor: 'totp', firstAmr: ['pop'],
                    passwordAlternate: true }).step,
          'one that offers the password beside it does');
  t.check(!!asked({ factor: 'password', firstAmr: ['pop'] }).step,
          'and so does a step for the password itself');
  t.check(refused(asked({ factor: 'password', firstAmr: ['pwd'] })),
          'never twice: not after a password');
  t.check(refused(asked(null)), 'nor with no step at all');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'password_step_offered',
  description: 'a password answers a second step only where the step ' +
    'offered it',
  run: run
};
