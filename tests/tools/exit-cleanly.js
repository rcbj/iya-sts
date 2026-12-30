// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// ===========================================================================
// tests/tools/exit-cleanly.js — A PROCESS A TEST STARTS CAN EXIT (#3562).
//
// PRELOADED, never required by a test: `tests/run.js` and `run-report.js` put
// `--require <this file>` on NODE_OPTIONS, so every node process under them
// turns off the two background compilers `common/background_compilers.js`
// argues about. NODE_OPTIONS itself does not accept V8's flags for them.
//
// `add()` is what those two call. It appends, because a coverage run and the
// other preloads have options of their own there, and adds itself once.
// ===========================================================================

require('../../common/background_compilers').off();

function add(env) {
  const mine = '--require ' + __filename;
  const already = String(env.NODE_OPTIONS || '');
  if (already.indexOf(mine) < 0) {
    env.NODE_OPTIONS = already ? already + ' ' + mine : mine;
  }
  return env;
}

module.exports = { add: add };
