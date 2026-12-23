// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/delegators_hold_all.js
//
// ---------------------------------------------------------------------------
// EVERY DELEGATOR EXISTS AND HOLDS WHAT IS ASKED, for one test file (#3028).
//
// A grant is refused unless its delegator is an entry of this realm that
// holds the scopes, and a file about directions, depth or a decision names
// delegators that are entries of nothing. Such a file wraps its run() in
// this. What a delegator really holds is `agent_delegation_authority.js`,
// which wraps nothing.
// ---------------------------------------------------------------------------

const authority = require('../../common/delegator_authority');

const log = require('bunyan').createLogger({
  name: 'delegators_hold_all',
  level: process.env.LOG_LEVEL || 'info'
});

function holdAll(_party, scopes, operations, targets) {
  log.debug('Entering holdAll().');
  log.debug('Leaving holdAll().');
  return { stands: true, scopes: scopes.slice(),
           operations: operations.slice(),
           audiences: ((targets || {}).audiences || []).slice(),
           resources: ((targets || {}).resources || []).slice() };
}

// And answers for it, where a delegation names it as the sponsor.
function stands(party) {
  log.debug('Entering stands().');
  log.debug('Leaving stands().');
  return party ? 'enabled' : 'gone';
}

/**
 * Runs a test file with every delegator holding what is asked.
 *
 * @param run - the file's run()
 * @returns a run() that puts the real answer back afterwards
 */
function during(run) {
  log.debug('Entering during().');
  log.debug('Leaving during().');
  return async function (t) {
    const real = { holding: authority.holding, standing: authority.standing };
    authority.holding = holdAll;
    authority.standing = stands;
    try {
      await run(t);
    } finally {
      Object.assign(authority, real);
    }
  };
}

module.exports = { during: during };
