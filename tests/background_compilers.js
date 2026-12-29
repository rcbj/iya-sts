// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: tests/background_compilers.js
//
// A PROCESS THAT CALLS `process.exit()` EXITS (#3562). Two of V8's background
// compilers could wait for a garbage collection the exiting main thread never
// runs, and `common/background_compilers.js` turns them off.
//
// The hang itself is about one exit in 300 on a loaded machine, so this holds
// the CAUSE instead: V8's own trace shows Maglev running in a control and not
// after `off()`, on the main thread and in a worker thread. Concurrent
// Sparkplug has no trace of its own and is held by name. And as source, that the service calls it, and after the re-exec
// that would undo it. To see the hang: 400 runs of
// `node tests/run.js --only=cell_enrollment_placement`, twenty at a time on
// eight processors, each given 60 seconds.

const fs = require('fs');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'background_compilers',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const MODULE = path.join(ROOT, 'common', 'background_compilers.js');

// Runs in a `node -e` child: a function hot enough for every compiler, for a
// second, on this thread or on a worker thread.
function hot() {
  const work = function () {
    const add = function (list) {
      let sum = 0;
      for (let i = 0; i < list.length; i++) {
        sum += list[i] * 2;
      }
      return sum;
    };
    const list = Array.from({ length: 2000 }, function (_, i) { return i; });
    const until = Date.now() + 1000;
    let total = 0;
    while (Date.now() < until) {
      total += add(list);
    }
    return total;
  };
  if (process.env.BGC_OFF) {
    require(process.env.BGC_OFF).off();
  }
  if (process.env.BGC_WORKER) {
    new (require('worker_threads').Worker)('(' + work.toString() + ')()',
                                           { eval: true });
  } else {
    work();
  }
}

function traced(settings) {
  log.debug("Entering traced().");
  const env = Object.assign({}, process.env, settings);
  // The preload this runner gives every child would answer for the control.
  delete env.NODE_OPTIONS;
  const r = childProcess.spawnSync(process.execPath, ['--trace-opt',
    '-e', '(' + hot.toString() + ')()'],
  { env: env, encoding: 'utf8', timeout: 60000,
    maxBuffer: 64 * 1024 * 1024 });
  const out = String(r.stdout || '');
  const count = function (re) {
    return (out.match(re) || []).length;
  };
  log.debug("Leaving traced().");
  return { status: r.status, maglev: count(/MAGLEV/g),
           turbofan: count(/TURBOFAN/g) };
}

function run(t) {
  log.debug("Entering run().");
  [['the main thread', {}], ['a worker thread', { BGC_WORKER: '1' }]]
    .forEach(function (one) {
      const before = traced(one[1]);
      t.check(before.status === 0 && before.maglev > 0,
              'a control on ' + one[0] + ': Maglev runs',
              JSON.stringify(before));
      const after = traced(Object.assign({ BGC_OFF: MODULE }, one[1]));
      t.check(after.status === 0 && after.maglev === 0,
              'after off(), it does not run on ' + one[0],
              JSON.stringify(after));
      t.check(after.turbofan > 0, 'and hot code is still optimised on ' +
              one[0], JSON.stringify(after));
    });
  t.equal(require(MODULE).FLAGS.join(' '),
          '--no-maglev --no-concurrent-sparkplug',
          'both compilers seen in a hung process are named');
  const server = fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8');
  const reexec = server.indexOf("process_memory').reexecWithHeapLimit()");
  const off = server.indexOf("background_compilers').off()");
  t.check(reexec > 0 && off > reexec &&
          off < server.indexOf("require('./common/app')"),
          'server.js turns them off after its re-exec and before the ' +
          'service is loaded', reexec + ' ' + off);
  t.check(/exit-cleanly\.js/.test(String(process.env.NODE_OPTIONS || '')),
          'a process a test starts is given the same',
          process.env.NODE_OPTIONS);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'background_compilers',
  describe: 'the background compilers that could keep process.exit() from ' +
            'returning are off in the service and in the tests',
  run: run
};
