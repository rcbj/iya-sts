// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: background_compilers.js
//
// ---------------------------------------------------------------------------
// THE TWO V8 COMPILERS THAT CAN KEEP A PROCESS FROM EXITING ARE TURNED OFF
// (#3562, 2026-12-29).
//
// Node 24's V8 (13.6) compiles hot functions on worker threads with Maglev,
// and baseline code with concurrent Sparkplug. Both allocate the code they
// make ON THE HEAP, from that thread. When the heap is full the thread parks
// until the main thread has collected (`CollectionBarrier::
// AwaitCollectionBackground`). `process.exit()` runs no more JavaScript and no
// collection: it JOINS those threads (`WorkerThreadsTaskRunner::Shutdown`).
// Each waits for the other, for ever, and the process has to be killed. It
// was seen about once in 300 exits of a loaded machine: a test that had passed
// was killed at its time limit, and a service told to stop, or refusing to
// start, would hold its container the same way. Every native stack taken
// showed one of these two compilers.
//
// `off()` takes both away for the process and every worker thread it starts:
// V8's flags are the process's, and it reads these two each time it decides
// what to compile. What is left is the interpreter, Sparkplug on the main
// thread, and Turbofan, which hands its result to the main thread to
// allocate.
//
// **WHY HERE AND NOT ON THE COMMAND LINE.** Node refuses both flags in
// NODE_OPTIONS, and a flag on each command line is a list with an entry to
// forget: the image's CMD, the compose files, ECS, the healthchecks, the
// runner and every child a test starts. So it is a call, made first by
// `server.js` and `tests/run.js`, and by `tests/tools/exit-cleanly.js`, which
// the runners preload into the processes they start.
//
// Remove it when a node release no longer waits there: `tests/
// background_compilers.js` says how the hang was reproduced.
//
// **NO LOGGER, AND THEREFORE NO Entering/Leaving LINES**, for
// `config_file.js`'s reason: this runs before anything that could make one,
// and must not require anything of this service.
// ---------------------------------------------------------------------------

const v8 = require('v8');

const FLAGS = Object.freeze(['--no-maglev', '--no-concurrent-sparkplug']);

function off() {
  FLAGS.forEach(function (flag) {
    v8.setFlagsFromString(flag);
  });
}

module.exports = { FLAGS: FLAGS, off: off };
