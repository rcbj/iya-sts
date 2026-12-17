// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release_floats.js
//
// ===========================================================================
// WHICH FLOATING IMAGE TAGS A RELEASE MAY MOVE (#2806, rcbj 2026-12-17).
//
// `tests/tools/release-floats.js` decides, for a release being published
// from main or from a maintenance branch `M.N.x`, whether it may move
// `latest` (only when it is at least as high as every published release)
// and its line's `M.N` (only when it is at least as high as every published
// release of that line). Several lines are patched at once, so the cases
// are a release of an older line after a newer one is out.
//
// WHY IN PROCESS: the rule runs in a CI workflow before anything is pushed,
// and every case below is a set of releases no running service could be
// asked about. The command line is driven in a child too, with the release
// tags on its stdin, because that is the form the workflow runs.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const cp = require('child_process');

const rf = require('./tools/release-floats');

const log = require('bunyan').createLogger({ name: 'release_floats',
  level: process.env.LOG_LEVEL || 'info' });

function run(t) {
  log.debug("Entering run().");
  t.log.info('=== the rule ===');
  const cases = [
    { what: 'nothing released yet: both move',
      release: '1.0.0', released: [], latest: true, line: true },
    { what: '1.1.1 while 1.2.0 is unreleased: both move',
      release: '1.1.1', released: ['v1.0.0', 'v1.1.0'],
      latest: true, line: true },
    { what: '1.1.2 after 1.2.0: its line, not latest',
      release: '1.1.2', released: ['v1.0.0', 'v1.1.0', 'v1.1.1', 'v1.2.0'],
      latest: false, line: true },
    { what: '1.2.1 after 2.0.0: its line, not latest',
      release: '1.2.1',
      released: ['v1.1.2', 'v1.2.0', 'v2.0.0', 'v1.1.1'],
      latest: false, line: true },
    { what: '2.0.0 itself, with 1.1.x and 1.2.x lines out: both move',
      release: '2.0.0', released: ['v1.1.3', 'v1.2.4', 'v1.2.0'],
      latest: true, line: true },
    { what: 'a patch of the newest line: both move',
      release: '2.0.1', released: ['v2.0.0', 'v1.2.5'],
      latest: true, line: true },
    { what: 'a release older than its own line\'s newest moves neither',
      release: '1.1.1', released: ['v1.1.2', 'v1.2.0'],
      latest: false, line: false },
    { what: 'a re-run of the published highest release: equal moves both',
      release: '1.2.0', released: ['v1.1.0', 'v1.2.0'],
      latest: true, line: true },
    { what: 'a re-run of an older line\'s newest: its line only',
      release: '1.1.2', released: ['v1.1.2', 'v1.2.0'],
      latest: false, line: true },
    { what: 'compared as numbers, not as text (1.10.0 above 1.9.9)',
      release: '1.10.0', released: ['v1.9.9', 'v1.2.0'],
      latest: true, line: true },
    { what: 'and 1.9.10 above 1.9.9 in its line, under 1.10.0 overall',
      release: '1.9.10', released: ['v1.9.9', 'v1.10.0'],
      latest: false, line: true },
    { what: 'another line never counts for M.N, either way',
      release: '1.1.0', released: ['v1.0.9', 'v2.1.0', 'v0.9.9'],
      latest: false, line: true },
    { what: 'build, candidate and malformed tags are ignored',
      release: '1.1.1',
      released: ['v1.1.0', 'v1.2.0.20261214144905', 'v1.2.0-candidate',
                 '1.3.0', 'v1.04.0', 'release-9.0.0', 'v2.0', '', '  '],
      latest: true, line: true },
    { what: 'whitespace around a tag is trimmed',
      release: '1.1.1', released: ['  v1.2.0 \r'],
      latest: false, line: true }
  ];
  cases.forEach(function (c) {
    const got = rf.releaseFloats({ release: c.release, released: c.released });
    t.check(got.ok === true && got.latest === c.latest &&
            got.line === c.line,
            c.what + ' -> latest ' + c.latest + ', line ' + c.line,
            JSON.stringify(got));
  });
  t.log.info('=== what `latest` names now ===');
  const currentCases = [
    { what: 'today: `latest` a 1.2.0 build from main, its release a ' +
        'draft: 1.1.1 moves its line, not latest',
      release: '1.1.1', released: ['v1.0.0', 'v1.1.0'],
      current: '1.2.0.20261127085500', latest: false, line: true },
    { what: 'a release above what `latest` names moves it',
      release: '1.2.1', released: ['v1.1.0'],
      current: '1.2.0.20261127085500', latest: true, line: true },
    { what: 'a rebuild of the release `latest` names moves it (the build ' +
        'number never counts)',
      release: '1.2.0', released: ['v1.1.0'],
      current: '1.2.0.20261127085500', latest: true, line: true },
    { what: 'a bare M.N.O as the current version is read too',
      release: '1.1.9', released: [], current: '1.2.0',
      latest: false, line: true },
    { what: 'and the releases still hold it back when the registry does ' +
        'not',
      release: '1.1.2', released: ['v1.2.0'], current: '1.1.1.0',
      latest: false, line: true }
  ];
  currentCases.forEach(function (c) {
    const got = rf.releaseFloats({ release: c.release, released: c.released,
                                   current: c.current });
    t.check(got.ok === true && got.latest === c.latest &&
            got.line === c.line,
            c.what + ' -> latest ' + c.latest + ', line ' + c.line,
            JSON.stringify(got));
  });
  ['latest', '1.2', 'v1.2.0', '1.2.0-candidate'].forEach(function (bad) {
    const got = rf.releaseFloats({ release: '1.2.1', released: [],
                                   current: bad });
    t.check(got.ok === false && /latest/.test(got.problem),
            'a current version of ' + JSON.stringify(bad) + ' is refused',
            JSON.stringify(got));
  });

  // TWO LINES RELEASING AT ONCE (#2806). Release concurrency is per line,
  // so 1.1.2 and 1.2.1 can both reach the step that moves `latest`; that
  // step runs one at a time across every line, and asks the registry what
  // `latest` names each time. Neither 1.2 release is published yet (main's
  // drafts), so the releases alone would let 1.1.2 move `latest` back.
  t.log.info('=== two lines at once, in either order ===');
  [['1.1.2', '1.2.1'], ['1.2.1', '1.1.2']].forEach(function (order) {
    let latestNow = '1.1.1.0';
    const moved = [];
    order.forEach(function (release) {
      const got = rf.releaseFloats({ release: release,
        released: ['v1.0.0', 'v1.1.0', 'v1.1.1'], current: latestNow });
      if (got.ok && got.latest) {
        latestNow = release + '.0';
        moved.push(release);
      }
    });
    t.check(latestNow === '1.2.1.0',
            order.join(' then ') + ': `latest` ends at 1.2.1 (moved by ' +
            moved.join(', ') + ')', latestNow);
  });

  ['v1.1.1', '1.1', '1.1.1-rc.1', '', '01.1.1', '1.1.x'].forEach(
    function (bad) {
      const got = rf.releaseFloats({ release: bad, released: [] });
      t.check(got.ok === false && /M\.N\.O/.test(got.problem),
              'a release of ' + JSON.stringify(bad) + ' is refused',
              JSON.stringify(got));
    });

  t.log.info('=== the command line ===');
  const cli = path.join(__dirname, 'tools', 'release-floats.js');
  const tags = 'v1.0.0\nv1.1.0\nv1.1.1\nv1.2.0\n';
  const older = cp.spawnSync(process.execPath, [cli, '--release', '1.1.2'],
    { input: tags, encoding: 'utf8' });
  t.check(older.status === 0 &&
          older.stdout === 'latest=false\nline=true\n',
          'the command prints the two outputs and nothing else on stdout',
          'status ' + older.status + ': ' + JSON.stringify(older.stdout) +
          ' ' + older.stderr.trim());
  const newest = cp.spawnSync(process.execPath, [cli, '--release', '1.3.0'],
    { input: tags, encoding: 'utf8' });
  t.check(newest.status === 0 &&
          newest.stdout === 'latest=true\nline=true\n',
          'a new highest release moves both', JSON.stringify(newest.stdout));
  const none = cp.spawnSync(process.execPath, [cli, '--release', '1.0.0'],
    { input: '', encoding: 'utf8' });
  t.check(none.status === 0 && none.stdout === 'latest=true\nline=true\n',
          'no published release on stdin moves both',
          JSON.stringify(none.stdout));
  const bad = cp.spawnSync(process.execPath, [cli, '--release', 'v1.1.2'],
    { input: tags, encoding: 'utf8' });
  t.check(bad.status !== 0 && bad.stdout === '' &&
          /M\.N\.O/.test(bad.stderr),
          'a malformed release exits non-zero, printing nothing on stdout',
          'status ' + bad.status + ': ' + bad.stderr.trim());
  const held = cp.spawnSync(process.execPath,
    [cli, '--release', '1.3.0', '--current', '2.0.0.20270101000000'],
    { input: tags, encoding: 'utf8' });
  t.check(held.status === 0 &&
          held.stdout === 'latest=false\nline=true\n',
          '--current holds `latest` back on the command line',
          JSON.stringify(held.stdout));
  const missing = cp.spawnSync(process.execPath, [cli],
    { input: tags, encoding: 'utf8' });
  t.check(missing.status !== 0 && missing.stdout === '',
          'no --release exits non-zero', 'status ' + missing.status);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'release_floats',
  describe: 'which floating image tags (latest, M.N) a release may move, ' +
            'from the published releases',
  run: run
};
