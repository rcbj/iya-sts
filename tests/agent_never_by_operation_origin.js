// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_never_by_operation_origin.js
//
// ===========================================================================
// AN OPERATION BARRED BY NAME OR BY ITS IDENTIFIER, AT AN API WHOSE AUDIENCE
// IS ITS BARE ORIGIN (#3028, section 23; #3690): 1 to 5 of
// `agent_never_by_operation.js`, whose header says what is asked. The API's
// identifier entry is its own, and is asked at a resource beneath its
// audience, the audience's host written four ways.
// ===========================================================================

delete process.env.CONFIG_FILE;

const kit = require('./tools/agent_never_kit');

const log = require('bunyan').createLogger({
  name: 'agent_never_by_operation_origin',
  level: process.env.LOG_LEVEL || 'info' });

async function run(t) {
  log.debug('Entering run().');
  await kit.inApis(async function (k, lists) {
    await kit.everySpelling(t, k, lists, kit.ORIGIN, kit.ORIGIN,
      kit.hosts(kit.ORIGIN));
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_never_by_operation_origin',
  describe: 'an operation barred by name or by its identifier is barred at ' +
            'every door of an API at its bare origin (#3028)',
  run: run
};
