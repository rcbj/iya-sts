// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/moved_clock.js
//
// ---------------------------------------------------------------------------
// THE CLOCK OF A PROCESS A TEST STARTED, MOVED BY A FILE (#3028).
//
// Preloaded (`--require`) into a service a job owns, and into the job, so that
// both tell one time. `MOVED_CLOCK_FILE` holds how many milliseconds they are
// ahead; it is read every tenth of a second. What it moves is `Date`. A timer
// still waits as long as it says.
//
// No service has a setting or an endpoint for this. A job that is handed a
// running service cannot use it.
// ---------------------------------------------------------------------------

const fs = require('fs');

const Real = Date;
const file = process.env.MOVED_CLOCK_FILE || '';
let ahead = 0;

// No log line: it runs ten times a second, before any logger there is.
function read() {
  try {
    ahead = Number(fs.readFileSync(file, 'utf8')) || 0;
  } catch (e) {
    // No file is a clock nobody has moved, and any other failure shows as one.
    ahead = e && e.code === 'ENOENT' ? 0 : ahead;
  }
}

function now() {
  return Real.now() + ahead;
}

if (file) {
  read();
  setInterval(read, 100).unref();
  global.Date = new Proxy(Real, {
    construct: function (target, args, made) {
      return Reflect.construct(target, args.length ? args : [now()], made);
    },
    apply: function () {
      return new Real(now()).toString();
    },
    get: function (target, name) {
      return name === 'now' ? now : Reflect.get(target, name);
    }
  });
}
