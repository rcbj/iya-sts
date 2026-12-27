// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: own_process.js
//
// ===========================================================================
// A TEST FILE THAT LOADS THE WHOLE STACK, IN A PROCESS OF ITS OWN (#3028).
// `common/protocol_stack` installs every module's instance, and refuses where
// an earlier test file already used one. A test that needs the stack exports
// `inside(t)` beside `run`, and its `run` is `ownProcess(t, __filename, n)`:
// each row of the child is a row here, and fewer than `n` is a failure.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'own_process',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');
const LIMIT_MS = 240000;

// Runs in the child.
function childMain() {
  const rows = [];
  const check = function (ok, what, detail) {
    rows.push({ ok: !!ok, what: what,
      detail: detail === undefined ? '' : String(detail).slice(0, 1500) });
  };
  const t = { check: check, equal: function (got, expected, what) {
    check(got === expected, what, 'expected ' + JSON.stringify(expected) +
      ', got ' + JSON.stringify(got));
  } };
  const finish = function () {
    require('fs').writeFileSync(process.env.OWN_PROCESS_OUT,
                                JSON.stringify(rows));
    process.exit(0);
  };
  Promise.resolve().then(function () {
    return require(process.env.OWN_PROCESS_FILE).inside(t);
  }).catch(function (e) {
    check(false, 'the test ran to its end', e && e.stack);
  }).then(finish);
}

/**
 * Runs `inside()` of a test file in a node process of its own.
 *
 * @param {object} t - the runner's
 * @param {string} file - the test file
 * @param {number} least - how many rows it has at the least
 */
function ownProcess(t, file, least) {
  log.debug('Entering ownProcess(). ' + file);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'own-'));
  const out = path.join(dir, 'out.json');
  const child = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'],
    { cwd: ROOT, encoding: 'utf8', timeout: LIMIT_MS, maxBuffer: 1 << 28,
      env: Object.assign({}, process.env, { OWN_PROCESS_FILE: file,
                                            OWN_PROCESS_OUT: out }) });
  let rows = [];
  try {
    rows = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug('Caught in ownProcess(): ' + ((e && e.message) || e));
    t.check(false, 'the child process answered', String(child.stderr ||
      child.stdout).slice(-1500));
  }
  rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.check(rows.length >= least, 'every row ran', rows.length);
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug('Leaving ownProcess().');
}

module.exports = { ownProcess: ownProcess };
