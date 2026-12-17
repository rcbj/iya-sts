#!/usr/bin/env node
// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release-floats.js
//
// ---------------------------------------------------------------------------
// WHICH FLOATING IMAGE TAGS A RELEASE MAY MOVE (#2806, rcbj 2026-12-17).
//
//   gh api --paginate "repos/<owner>/<repo>/releases" \
//       --jq '.[] | select(.draft == false and .prerelease == false)
//             | .tag_name' |
//     node tests/tools/release-floats.js --release M.N.O \
//       [--current M.N.O[.<build>]]
//
// prints two lines on stdout, in the form `$GITHUB_OUTPUT` takes, and
// nothing else:
//
//   latest=true|false   may this release move `latest`
//   line=true|false     may it move `M.N`, its own line's floating tag
//
// SEVERAL RELEASE LINES ARE PATCHED AT ONCE: main publishes the newest
// line, and each maintenance branch `M.N.x` publishes the patches of an
// older one (1.1.x and 1.2.x beside a main at 2.0, say).
// `.github/workflows/build-container.yml` asks this before it pushes a
// floating tag, so that no release moves one BACKWARDS:
//
//   1. `latest` names the highest RELEASED version of all. A release moves
//      it only when it is at least as high as every released version: as
//      far as the releases go, 1.1.1 may move it while 1.2.0 is unreleased
//      (rule 4 may still hold it back), and 1.1.2 after 1.2.0, 1.2.1 after
//      2.0.0, may not.
//   2. `M.N` names the newest release of line M.N, and is moved only by a
//      release of that line, and only when it is at least as high as every
//      released version of the line. Another line's releases never count.
//   3. EQUAL COUNTS AS HIGHEST, so a re-run of a published release moves the
//      tags to the image it has just pushed again, as it did the first time.
//   4. `latest` NEVER MOVES TO AN OLDER RELEASE THAN THE ONE IT NAMES.
//      `--current` is the version the registry's `latest` image reports
//      now (its version.json, read by the job that moves it, which runs
//      for one release at a time across every line and main). A release
//      below its M.N.O does not move `latest`, whatever has been
//      published: two lines releasing at once (1.1.2 and 1.2.1, in either
//      order) leave `latest` at 1.2.1, and today's `latest`, a build of
//      1.2.0 from main whose GitHub release is still a draft, holds 1.1.1
//      back. Only M.N.O is compared; its build number never counts, so a
//      rebuild of the same release moves it. No `--current` (nothing
//      published as `latest` yet) holds nothing back.
//   5. RELEASED MEANS A PUBLISHED GITHUB RELEASE, not a tag. A `vM.N.O` tag
//      exists before its release is published (main makes a DRAFT for rcbj
//      to review, and a maintenance release's tag is pushed by hand before
//      the build), so a tag alone would let an unreleased version hold
//      `latest` back. The input is the tag names of the published,
//      non-prerelease releases; anything that is not exactly `vX.Y.Z` (a
//      build's four-component tag, `-candidate`) is ignored, as
//      tests/tools/release-number.js ignores it.
//
// Versions are compared component by component as NUMBERS (1.10.0 is above
// 1.9.9). A `--release` that is not M.N.O is refused, exit 1, printing
// nothing on stdout.
//
// A LEAF that requires only node's own modules, because the workflow runs it
// on the runner before any install, as release-number.js; its log goes to
// STDERR. `tests/release_floats.js` holds the rule.
// ---------------------------------------------------------------------------

const fs = require('fs');

var DEBUG = false;
var LOG_TAG = '[release-floats]';
var log = {
  debug: function (...args) {
    if (!DEBUG) return;
    console.error(LOG_TAG, ...args);
  },
  info: function (...args) {
    console.error(LOG_TAG, ...args);
  }
};

// M.N.O, as `common/version.js` reads VERSION.
const RELEASE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

// A release tag: `v` and exactly that.
const RELEASE_TAG = /^v((0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*))$/;

/**
 * Compares two [major, minor, patch] triples as numbers.
 * @param {number[]} a - the first
 * @param {number[]} b - the second
 * @returns {number} negative, zero or positive, as a sort comparator
 */
function compare(a, b) {
  log.debug('Entering compare().');
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) {
      log.debug('Leaving compare().');
      return a[i] - b[i];
    }
  }
  log.debug('Leaving compare().');
  return 0;
}

// What `latest` reports now: M.N.O with an optional build number.
const CURRENT = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(\.\d+)?$/;

/**
 * Decides which floating tags a release may move, by the rule in this
 * file's header.
 * @param {{ release: string, released: string[], current?: string }} input
 *   - the release being published, the tag names of every published
 *   release, and the version `latest` names now (empty when none)
 * @returns {{ ok: true, latest: boolean, line: boolean, why: string } |
 *   { ok: false, problem: string }}
 */
function releaseFloats(input) {
  log.debug('Entering releaseFloats().');
  const written = String(input.release || '').trim();
  const r = written.match(RELEASE);
  if (!r) {
    log.debug('Leaving releaseFloats(). Not M.N.O.');
    return { ok: false,
      problem: 'the release is "' + written + '"; it must be M.N.O exactly' };
  }
  const mine = [Number(r[1]), Number(r[2]), Number(r[3])];
  const currentText = String(input.current || '').trim();
  /** @type {number[] | null} */
  let current = null;
  if (currentText) {
    const c = currentText.match(CURRENT);
    if (!c) {
      log.debug('Leaving releaseFloats(). Current not a version.');
      return { ok: false, problem: '`latest` reports "' + currentText +
        '"; it must be M.N.O or M.N.O.<build>' };
    }
    current = [Number(c[1]), Number(c[2]), Number(c[3])];
  }
  /** @type {number[] | null} */
  let highest = null;
  /** @type {number[] | null} */
  let lineHighest = null;
  (input.released || []).forEach(function (name) {
    const m = String(name).trim().match(RELEASE_TAG);
    if (!m) {
      return;
    }
    const v = [Number(m[2]), Number(m[3]), Number(m[4])];
    if (highest === null || compare(v, highest) > 0) {
      highest = v;
    }
    if (v[0] === mine[0] && v[1] === mine[1] &&
        (lineHighest === null || compare(v, lineHighest) > 0)) {
      lineHighest = v;
    }
  });
  const latest = (highest === null || compare(mine, highest) >= 0) &&
    (current === null || compare(mine, current) >= 0);
  const line = lineHighest === null || compare(mine, lineHighest) >= 0;
  const why = 'highest released ' +
    (highest === null ? 'none' : 'v' + highest.join('.')) +
    ', of line ' + mine[0] + '.' + mine[1] + ' ' +
    (lineHighest === null ? 'none' : 'v' + lineHighest.join('.')) +
    ', `latest` now ' + (current === null ? 'none' : current.join('.'));
  log.debug('Leaving releaseFloats().');
  return { ok: true, latest: latest, line: line, why: why };
}

/**
 * The command line: the released tags on stdin, two lines on stdout.
 * @param {string[]} args - the arguments after the script's name
 * @param {string} stdin - what was piped in
 * @returns {number} the exit status
 */
function main(args, stdin) {
  log.debug('Entering main().');
  let release = '';
  let current = '';
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--release') {
      release = args[++i] || '';
    } else if (args[i] === '--current') {
      current = args[++i] || '';
    }
  }
  const decided = releaseFloats({ release: release, current: current,
    released: String(stdin || '').split('\n') });
  if (!decided.ok) {
    log.info(decided.problem);
    log.debug('Leaving main(). Refused.');
    return 1;
  }
  log.info(release + ': latest ' + decided.latest + ', line ' +
           decided.line + ' (' + decided.why + ')');
  process.stdout.write('latest=' + decided.latest + '\n' +
                       'line=' + decided.line + '\n');
  log.debug('Leaving main().');
  return 0;
}

module.exports = { compare, releaseFloats, main };

if (require.main === module) {
  let stdin = '';
  try {
    stdin = fs.readFileSync(0, 'utf8');
  } catch (e) {
    // Nothing piped in reads as no published release, which moves every
    // tag; said, because a pipe that failed upstream looks the same.
    log.debug('Caught reading stdin: ' + ((e && e.message) || e));
    log.info('no releases on stdin: ' + ((e && e.message) || e));
  }
  process.exitCode = main(process.argv.slice(2), stdin);
}
