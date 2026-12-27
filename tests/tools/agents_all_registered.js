// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/agents_all_registered.js
//
// ---------------------------------------------------------------------------
// EVERY AGENT NAMED IS REGISTERED, for one test file (#3028).
//
// A delegation is made only to an agent of the realm's register, and a file
// about chains, processes or what a delegator holds names agents that are
// entries of nothing. Such a file wraps its run() in this. That an agent has
// to be registered is `agent_governance.js`, section 8, which does not.
// ---------------------------------------------------------------------------

const agents = require('../../common/agents');

const log = require('bunyan').createLogger({
  name: 'agents_all_registered',
  level: process.env.LOG_LEVEL || 'info'
});

/**
 * Runs a test file with every agent it names registered.
 *
 * @param run - the file's run()
 * @returns a run() that puts the real answer back afterwards
 */
function during(run) {
  log.debug('Entering during().');
  log.debug('Leaving during().');
  return async function (t) {
    const real = agents.registered;
    const stands = agents.lifecycleOf;
    agents.registered = function () {
      return true;
    };
    // One that delegates has to be active too.
    agents.lifecycleOf = function (party) {
      const now = stands(party);
      return now === 'missing' ? 'active' : now;
    };
    try {
      await run(t);
    } finally {
      agents.registered = real;
      agents.lifecycleOf = stands;
    }
  };
}

module.exports = { during: during };
