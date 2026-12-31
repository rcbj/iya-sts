// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_never_by_operation_nearer.js
//
// ===========================================================================
// AN OPERATION BARRED BY THE IDENTIFIER OF THE API NEARER ITS ADDRESS (#3028,
// section 23; #3690). Two APIs are on one host, one at its bare origin and
// one at a path beneath it whose host is written in capitals. An address
// beneath the second, its host in lower case, is at the second, so the
// second's identifier entry bars its permission there. The entry of the
// first is `agent_never_by_operation_shorter.js`; what is asked is in the
// header of `agent_never_by_operation.js`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const kit = require('./tools/agent_never_kit');

const log = require('bunyan').createLogger({
  name: 'agent_never_by_operation_nearer',
  level: process.env.LOG_LEVEL || 'info' });

async function run(t) {
  log.debug('Entering run().');
  await kit.inApis(async function (k, lists) {
    await kit.onOneHost(t, k, lists, kit.ORDB);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_never_by_operation_nearer',
  describe: 'of two APIs on one host, the identifier of the one nearer the ' +
            'address bars the operation there (#3028)',
  run: run
};
