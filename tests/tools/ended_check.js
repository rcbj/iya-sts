// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ended_check.js
//
// ---------------------------------------------------------------------------
// THE ENDED-CLIENT CHECK, FOR A TEST THAT RUNS WITHOUT THE COMPOSITION ROOT
// (#3426). `oauth-oidc/dpop.ts` asks a slot whether a token's client's tokens
// have ended, and in product an unfilled slot refuses every token
// (STS-OAUTH-1062). The service fills it from oauth2's `registerRoutes()`,
// which only the composition root calls, so a test that loads modules by
// itself and runs in product needs it filled, or it passes or fails by
// whether another file loaded the root earlier in the same process.
//
// Requiring this file installs the SAME check, oauth2's exported
// `endedTokenCode`, and nothing else: no route, no stack. Where the slot is
// already filled (the root was loaded), it does nothing.
// ---------------------------------------------------------------------------

const dpop = require('../../oauth-oidc/dpop');
const oauth2 = require('../../oauth-oidc/oauth2');

const log = require('bunyan').createLogger({
  name: 'ended_check', level: process.env.LOG_LEVEL || 'info' });

function fillEndedCheck() {
  log.debug('Entering fillEndedCheck().');
  if (dpop.hasEndedCheck()) {
    log.debug('Leaving fillEndedCheck(). Already filled.');
    return;
  }
  dpop.setEndedCheck(oauth2.endedTokenCode);
  log.debug('Leaving fillEndedCheck().');
}

fillEndedCheck();

module.exports = { fillEndedCheck: fillEndedCheck };
