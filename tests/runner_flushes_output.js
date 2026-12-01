// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/runner_flushes_output.js
//
// ===========================================================================
// THE RUNNER EXITS ONLY ONCE ITS OUTPUT IS WRITTEN (#2381).
//
// `tests/run.js` called `process.exit()` straight after its summary line.
// Writes to a pipe are asynchronous in node and an exit drops what is still
// queued, so a file that logs a lot — `tests/xacml_alfa.js`, two lines of
// over 100 KB per template — ended the run with no summary line and exit 0
// under `./docker-npm-test.sh`, and CI's report counted the 7 assertions
// that had made it through, of 92, and called the file passed.
//
//   R1. `run.js --only=xacml_alfa`, its stdout a pipe that is NOT READ for
//       two seconds (so the pipe fills and the runner's writes queue, which
//       is what a busy reader does), still delivers every assertion line
//       and the summary, once the pipe is read.
//   R2. the summary's count is the file's whole count, not a prefix of it.
// ===========================================================================

const childProcess = require('child_process');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'runner_flushes_output',
  level: process.env.LOG_LEVEL || 'info' });

function runPaused() {
  log.debug("Entering runPaused().");
  log.debug("Leaving runPaused().");
  return new Promise(function (resolve) {
    const child = childProcess.spawn(process.execPath,
      [path.join(__dirname, 'run.js'), '--only=xacml_alfa'], {
        cwd: path.join(__dirname, '..'),
        env: Object.assign({}, process.env),
        stdio: ['ignore', 'pipe', 'pipe']
      });
    const out = [];
    child.stdout.pause();
    child.stderr.resume();
    child.stdout.on('data', function (chunk) {
      out.push(chunk);
    });
    // A busy reader: nothing is read for two seconds, so the pipe fills and
    // the runner's writes queue behind it.
    const pausedFor = setTimeout(function () {
      child.stdout.resume();
    }, 2000);
    const bound = setTimeout(function () {
      child.kill('SIGKILL');
    }, 120000);
    child.on('close', function (code) {
      clearTimeout(pausedFor);
      clearTimeout(bound);
      resolve({ code: code, text: Buffer.concat(out).toString('utf8') });
    });
  });
}

async function run(t) {
  log.debug("Entering run().");
  const result = await runPaused();
  const summary = /"msg":"1 test file\(s\), (\d+) assertion\(s\) passed, (\d+) failed\./
    .exec(result.text);
  const ticks = (result.text.match(/"msg":"  ✓ /g) || []).length;
  t.check(!!summary && result.code === 0,
          'R1. the runner\'s summary arrives through a pipe that was not ' +
          'read for two seconds, and it exits 0',
          JSON.stringify({ code: result.code, bytes: result.text.length,
                           ticks: ticks }));
  t.check(!!summary && Number(summary[1]) === ticks && ticks > 50 &&
          summary[2] === '0',
          'R2. every assertion line arrived: the summary counts ' +
          (summary ? summary[1] : 'nothing') + ' and ' + ticks +
          ' were read', result.text.slice(-300));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'runner_flushes_output',
  describe: 'tests/run.js exits only once its output is written, so a ' +
            'file that logs a lot still reports every line and the summary ' +
            'through a pipe (#2381)',
  run: run
};
