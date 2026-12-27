// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/operation_classes.js
//
// ---------------------------------------------------------------------------
// WHAT AN OPERATION DOES, for one test file (#3028, section 23).
//
// An operation the realm does not classify needs an approval, so a file about
// something else says what its operations do and wraps its run() in this. Not
// by the environment alone: the configuration reads that once, and every file
// of a run shares one process.
// ---------------------------------------------------------------------------

const KEY = 'agents.operationClasses';

const log = require('bunyan').createLogger({
  name: 'operation_classes',
  level: process.env.LOG_LEVEL || 'info'
});

/**
 * Runs a test file with its operations classified, in the default realm and
 * in every realm that says nothing else.
 *
 * @param classes - `operation=class`, comma-separated
 * @param run - the file's run()
 * @returns a run() that takes the setting back afterwards
 */
function during(classes, run) {
  log.debug('Entering during(). ' + classes);
  log.debug('Leaving during().');
  return async function (t) {
    const config = require('../../common/config');
    const set = config.setOverride(KEY, classes);
    t.check(!!set && set.ok !== false, 'fixture: the operations have a class',
            JSON.stringify(set));
    try {
      await run(t);
    } finally {
      config.clearOverride(KEY);
    }
  };
}

module.exports = { during: during };
