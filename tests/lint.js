// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: lint.js
//
// ===========================================================================
// THE LINTER, AS A TEST (#2744, 2026-12-14).
//
// `.oxlintrc.json` at the package root is the rule set; this file runs oxlint
// over the tree with it and fails on ANY diagnostic, warning or error, so the
// tree that #2744 brought to zero stays there. A new unused variable, an
// unreachable statement, a duplicate key or a catch that drops what it caught
// fails `npm test` like any other broken assertion.
//
// **WHY OXLINT AND NOT ESLINT.** typescript-eslint parses TypeScript through
// the compiler's JavaScript API, and `tests/package.json` pins TypeScript 7,
// the native compiler, which has none. oxlint parses TypeScript itself,
// implements ESLint's core rules and typescript-eslint's and unicorn's under
// the same names, is one pinned package with no other dependency, and lints
// the whole tree in well under a second.
//
// Two things are held here, because each is how the step would quietly stop
// meaning anything, as in `typecheck.js`:
//
//   * oxlint is really there. It is a dependency of `tests/package.json` (the
//     root package omits devDependencies), and a missing binary FAILS naming
//     that file rather than passing an empty check;
//   * it really linted the tree: a run that reports far fewer files than the
//     tree holds (a bad ignore pattern, the wrong working directory) fails.
//
// In the tests image the tree is `STS_TYPECHECK_ROOT`, the pristine copy taken
// before `build-typescript.sh` compiled each `x.ts` to an `x.js` beside it,
// which would otherwise be linted as a second copy of every converted module.
// ===========================================================================

const fs = require('fs');
const path = require('path');
const childProcess = require('child_process');

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for.
const log = require('bunyan').createLogger({ name: 'lint',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = process.env.STS_TYPECHECK_ROOT || path.join(__dirname, '..');
const OXLINT = path.join(ROOT, 'tests', 'node_modules', 'oxlint', 'bin',
                         'oxlint');
const CONFIG = path.join(ROOT, '.oxlintrc.json');

// The fewest files a real run lints. The tree held 2,987 when this was
// written; the floor is far enough below to survive any reorganisation and
// far enough above zero to catch a run that linted one directory.
const FEWEST_FILES = 1500;

// One diagnostic as a line a reader can go to: file:line rule message.
function describe(diagnostic) {
  log.debug("Entering describe().");
  const label = (diagnostic.labels || [])[0];
  const line = label && label.span ? label.span.line : '?';
  log.debug("Leaving describe().");
  return diagnostic.filename + ':' + line + ' ' + diagnostic.code + ' ' +
    diagnostic.message;
}

function run(t) {
  log.debug("Entering run().");
  t.log.info('=== oxlint finds nothing ===');
  if (!fs.existsSync(OXLINT)) {
    t.bad('the linter is installed',
          OXLINT + ' is missing. It is a dependency of tests/package.json; ' +
          'run `npm install --prefix tests`.');
    log.debug("Leaving run(). No linter.");
    return;
  }
  const started = Date.now();
  const result = childProcess.spawnSync(process.execPath,
    [OXLINT, '-c', CONFIG, '--format', 'json', '.'],
    { cwd: ROOT, encoding: 'utf8', timeout: 300000,
      maxBuffer: 256 * 1024 * 1024 });
  let report = null;
  try {
    report = JSON.parse(String(result.stdout || ''));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // Not JSON: oxlint refused before linting (a bad config, an unknown
    // rule). Its stderr says why, and that is the failure to show.
  }
  if (!report || !Array.isArray(report.diagnostics)) {
    t.bad('oxlint ran and answered a report',
          'exit ' + result.status + ': ' +
          String(result.stderr || result.stdout || '').slice(0, 4000));
    log.debug("Leaving run(). No report.");
    return;
  }
  const files = Number(report.number_of_files) || 0;
  t.check(files >= FEWEST_FILES,
          'oxlint linted the tree (' + files + ' files, ' +
          (Date.now() - started) + 'ms)',
          'expected at least ' + FEWEST_FILES + ' files under ' + ROOT);
  // `check` rather than `equal`, whose detail is only the two counts: the
  // failure has to name each file and line.
  const found = report.diagnostics.length;
  t.check(found === 0,
          'and reports no diagnostic under .oxlintrc.json',
          found + ' diagnostic(s), the first 40:\n' +
          report.diagnostics.slice(0, 40).map(describe).join('\n'));
  log.debug("Leaving run().");
}

module.exports = { run: run };
