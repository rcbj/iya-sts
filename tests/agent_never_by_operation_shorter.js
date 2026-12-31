// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_never_by_operation_shorter.js
//
// ===========================================================================
// AN OPERATION IS NOT BARRED BY THE IDENTIFIER OF AN API AT A SHORTER PREFIX
// OF ITS ADDRESS (#3028, section 23; #3690). The two APIs of
// `agent_never_by_operation_nearer.js`, and the identifier entry of the one
// at the bare origin: every door answers about the other's permission as it
// did with nothing barred, and an entry by name still bars it. What is asked
// is in the header of `agent_never_by_operation.js`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const kit = require('./tools/agent_never_kit');

const log = require('bunyan').createLogger({
  name: 'agent_never_by_operation_shorter',
  level: process.env.LOG_LEVEL || 'info' });

async function run(t) {
  log.debug('Entering run().');
  await kit.inApis(async function (k, lists) {
    await kit.onOneHost(t, k, lists, kit.ORDA);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_never_by_operation_shorter',
  describe: 'of two APIs on one host, the identifier of the one at the ' +
            'shorter prefix does not bar the other\'s operation (#3028)',
  run: run
};
