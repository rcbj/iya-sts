// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release_floats.js
//
// ===========================================================================
// WHICH FLOATING IMAGE TAGS A PUBLISHED RELEASE MAY MOVE (#2806, rcbj
// 2026-12-17).
//
// `tests/tools/release-floats.js` decides, when a GitHub release is
// published, whether it may move `latest` and its line's `M.N`: only a
// published release moves anything; `latest` only when it is at least every
// published release; `M.N` only when it is at least every published release
// of its line; and neither ever to a lower M.N.O than the image it names now
// (released or not, its build number ignored). It also says whether a
// maintenance line is below main's. Several lines are patched at once, so
// the cases are a release of an older line beside a newer one.
//
// WHY IN PROCESS: the rule runs in a CI workflow, and every case below is a
// set of releases and registry states no running service could be asked
// about. The command line is driven in a child too, with the release tags on
// its stdin, because that is the form the workflow runs.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const cp = require('child_process');

const rf = require('./tools/release-floats');

const log = require('bunyan').createLogger({ name: 'release_floats',
  level: process.env.LOG_LEVEL || 'info' });

// 2026-12-17: `latest` names the 1.2.0 candidate, whose release is a draft.
const CANDIDATE_120 = '1.2.0.20261214144905';

function run(t) {
  log.debug("Entering run().");
  t.log.info('=== the rule ===');
  const cases = [
    { what: 'the first release, nothing published before and no tags yet',
      release: '1.0.0', released: ['v1.0.0'], latest: true, line: true },
    { what: 'a draft (not published) moves nothing',
      release: '1.1.1', released: ['v1.0.0', 'v1.1.0'],
      latest: false, line: false },
    { what: '1.1.1 published, 1.2.0 unreleased, `latest` on 1.1.0: both ' +
        'move',
      release: '1.1.1', released: ['v1.0.0', 'v1.1.0', 'v1.1.1'],
      currentLatest: '1.1.0.20261120072409', currentLine: '',
      latest: true, line: true },
    { what: '1.1.1 published while `latest` is the 1.2.0 candidate: `1.1` ' +
        'moves, `latest` stays on the candidate',
      release: '1.1.1', released: ['v1.0.0', 'v1.1.0', 'v1.1.1'],
      currentLatest: CANDIDATE_120, currentLine: '',
      latest: false, line: true },
    { what: '1.2.0 then published while `latest` is its own candidate: ' +
        'equal M.N.O, so both move',
      release: '1.2.0', released: ['v1.1.0', 'v1.1.1', 'v1.2.0'],
      currentLatest: CANDIDATE_120, currentLine: '',
      latest: true, line: true },
    { what: '1.1.2 after 1.2.0: its line, not latest',
      release: '1.1.2',
      released: ['v1.0.0', 'v1.1.0', 'v1.1.1', 'v1.2.0', 'v1.1.2'],
      currentLatest: '1.2.0.0', currentLine: '1.1.1.0',
      latest: false, line: true },
    { what: '1.2.1 after 2.0.0: its line, not latest',
      release: '1.2.1',
      released: ['v1.1.2', 'v1.2.0', 'v2.0.0', 'v1.2.1'],
      currentLatest: '2.0.0.0', currentLine: '1.2.0.0',
      latest: false, line: true },
    { what: '2.0.0 itself, with the 1.1 and 1.2 lines out: both move',
      release: '2.0.0', released: ['v1.1.3', 'v1.2.4', 'v2.0.0'],
      currentLatest: '1.2.4.0', currentLine: '',
      latest: true, line: true },
    { what: 'a release below its own line\'s newest moves neither',
      release: '1.1.1', released: ['v1.1.1', 'v1.1.2', 'v1.2.0'],
      currentLatest: '1.2.0.0', currentLine: '1.1.2.0',
      latest: false, line: false },
    { what: 'a re-run of the highest published release: equal moves both',
      release: '1.2.0', released: ['v1.1.0', 'v1.2.0'],
      currentLatest: '1.2.0.0', currentLine: '1.2.0.0',
      latest: true, line: true },
    { what: 'a re-run of an OLDER run of the line, after the line moved ' +
        'on: neither moves back',
      release: '1.1.1', released: ['v1.1.1', 'v1.1.2'],
      currentLatest: '1.1.2.0', currentLine: '1.1.2.0',
      latest: false, line: false },
    { what: '`M.N` holding an unreleased higher patch is not taken back ' +
        'either (main and a same-line branch at once)',
      release: '1.2.4', released: ['v1.2.4'],
      currentLatest: '', currentLine: '1.2.5.20270101000000',
      latest: true, line: false },
    { what: 'a `M.N` image of another line holds nothing back',
      release: '1.1.3', released: ['v1.1.3'],
      currentLatest: '', currentLine: '1.2.0.0',
      latest: true, line: true },
    { what: 'compared as numbers, not as text (1.10.0 above 1.9.9)',
      release: '1.10.0', released: ['v1.9.9', 'v1.2.0', 'v1.10.0'],
      currentLatest: '1.9.9.0', latest: true, line: true },
    { what: 'and 1.9.10 above 1.9.9 in its line, under 1.10.0 overall',
      release: '1.9.10', released: ['v1.9.9', 'v1.10.0', 'v1.9.10'],
      currentLatest: '1.10.0.0', currentLine: '1.9.9.0',
      latest: false, line: true },
    { what: 'build, candidate and malformed tags are not releases',
      release: '1.1.1',
      released: ['v1.1.0', 'v1.1.1', 'v1.2.0.20261214144905',
                 'v1.2.0-candidate', '1.3.0', 'v1.04.0', 'release-9.0.0',
                 'v2.0', '', '  '],
      latest: true, line: true },
    { what: 'whitespace around a tag is trimmed',
      release: '1.1.1', released: ['v1.1.1', '  v1.2.0 \r'],
      latest: false, line: true }
  ];
  cases.forEach(function (c) {
    const got = rf.releaseFloats({ release: c.release, released: c.released,
      currentLatest: c.currentLatest, currentLine: c.currentLine });
    t.check(got.ok === true && got.latest === c.latest &&
            got.line === c.line,
            c.what + ' -> latest ' + c.latest + ', line ' + c.line,
            JSON.stringify(got));
  });
  ['v1.1.1', '1.1', '1.1.1-rc.1', '', '01.1.1', '1.1.x'].forEach(
    function (bad) {
      const got = rf.releaseFloats({ release: bad, released: [] });
      t.check(got.ok === false && /M\.N\.O/.test(got.problem),
              'a release of ' + JSON.stringify(bad) + ' is refused',
              JSON.stringify(got));
    });
  ['latest', '1.2', 'v1.2.0', '1.2.0-candidate'].forEach(function (bad) {
    const got = rf.releaseFloats({ release: '1.2.1', released: ['v1.2.1'],
                                   currentLatest: bad });
    t.check(got.ok === false && /current/.test(got.problem),
            'a current version of ' + JSON.stringify(bad) + ' is refused',
            JSON.stringify(got));
  });

  // TWO LINES PUBLISHED AT ONCE (#2806). The job that moves the tags runs
  // one release at a time across every line, and reads the registry and
  // the published releases afresh each time. Both 1.1.2 and 1.2.1 are
  // published before either job runs, so each sees the other's release.
  t.log.info('=== two lines at once, in either order ===');
  const both = ['v1.1.0', 'v1.1.1', 'v1.2.0', 'v1.1.2', 'v1.2.1'];
  [['1.1.2', '1.2.1'], ['1.2.1', '1.1.2']].forEach(function (order) {
    let latestNow = '1.2.0.0';
    /** @type {Record<string, string>} */
    const lineNow = { '1.1': '1.1.1.0', '1.2': '1.2.0.0' };
    const moved = [];
    order.forEach(function (release) {
      const line = release.split('.').slice(0, 2).join('.');
      const got = rf.releaseFloats({ release: release, released: both,
        currentLatest: latestNow, currentLine: lineNow[line] });
      if (got.ok && got.latest) {
        latestNow = release + '.0';
        moved.push('latest');
      }
      if (got.ok && got.line) {
        lineNow[line] = release + '.0';
        moved.push(line);
      }
    });
    t.check(latestNow === '1.2.1.0' && lineNow['1.1'] === '1.1.2.0' &&
            lineNow['1.2'] === '1.2.1.0',
            order.join(' then ') + ': `latest` and `1.2` end at 1.2.1, ' +
            '`1.1` at 1.1.2 (moved: ' + moved.join(', ') + ')',
            latestNow + ' ' + JSON.stringify(lineNow));
  });
  // And when the releases list misses the higher release (read before it
  // was published, or its release deleted), the registry alone still holds
  // `latest`.
  const registryOnly = rf.releaseFloats({ release: '1.1.2',
    released: ['v1.1.2'], currentLatest: '1.2.1.0' });
  t.check(registryOnly.ok === true && registryOnly.latest === false,
          'the registry holds `latest` even when the releases list is ' +
          'missing the higher one', JSON.stringify(registryOnly));

  t.log.info('=== a maintenance line is below main\'s ===');
  [['1.1', '1.2.0', true], ['1.1', '2.0.0', true], ['1.9', '1.10.3', true],
   ['1.2', '1.2.0', false], ['1.2', '1.2.7', false], ['3.0', '2.0.0', false],
   ['1.10', '1.9.0', false]].forEach(function (c) {
    const got = rf.lineBelowMain(String(c[0]), String(c[1]));
    t.check(got.ok === true && got.below === c[2],
            c[0] + '.x beside a main at ' + c[1] + ' -> ' +
            (c[2] ? 'may' : 'may NOT') + ' release', JSON.stringify(got));
  });
  [['1.1.x', '1.2.0'], ['1', '1.2.0'], ['1.1', 'v1.2.0'], ['', '']]
    .forEach(function (c) {
      const got = rf.lineBelowMain(c[0], c[1]);
      t.check(got.ok === false, 'a line ' + JSON.stringify(c[0]) +
              ' with main ' + JSON.stringify(c[1]) + ' is refused',
              JSON.stringify(got));
    });

  t.log.info('=== the command line ===');
  const cli = path.join(__dirname, 'tools', 'release-floats.js');
  const tags = 'v1.0.0\nv1.1.0\nv1.1.1\nv1.2.0\nv1.1.2\n';
  const older = cp.spawnSync(process.execPath, [cli, '--release', '1.1.2',
    '--current-latest', '1.2.0.0', '--current-line', '1.1.1.0'],
    { input: tags, encoding: 'utf8' });
  t.check(older.status === 0 &&
          older.stdout === 'latest=false\nline=true\n',
          'the command prints the two outputs and nothing else on stdout',
          'status ' + older.status + ': ' + JSON.stringify(older.stdout) +
          ' ' + older.stderr.trim());
  const held = cp.spawnSync(process.execPath, [cli, '--release', '1.1.1',
    '--current-latest', CANDIDATE_120],
    { input: 'v1.1.0\nv1.1.1\n', encoding: 'utf8' });
  t.check(held.status === 0 && held.stdout === 'latest=false\nline=true\n',
          '--current-latest naming the 1.2.0 candidate holds 1.1.1 back',
          JSON.stringify(held.stdout));
  const none = cp.spawnSync(process.execPath, [cli, '--release', '1.0.0'],
    { input: '', encoding: 'utf8' });
  t.check(none.status === 0 && none.stdout === 'latest=false\nline=false\n',
          'no published release on stdin moves nothing',
          JSON.stringify(none.stdout));
  const bad = cp.spawnSync(process.execPath, [cli, '--release', 'v1.1.2'],
    { input: tags, encoding: 'utf8' });
  t.check(bad.status !== 0 && bad.stdout === '' &&
          /M\.N\.O/.test(bad.stderr),
          'a malformed release exits non-zero, printing nothing on stdout',
          'status ' + bad.status + ': ' + bad.stderr.trim());
  const missing = cp.spawnSync(process.execPath, [cli],
    { input: tags, encoding: 'utf8' });
  t.check(missing.status !== 0 && missing.stdout === '',
          'no --release exits non-zero', 'status ' + missing.status);
  const below = cp.spawnSync(process.execPath,
    [cli, '--line', '1.1', '--main-version', '1.2.0'], { encoding: 'utf8' });
  t.check(below.status === 0 && below.stdout === 'below=true\n',
          '--line below main exits 0', JSON.stringify(below.stdout));
  const notBelow = cp.spawnSync(process.execPath,
    [cli, '--line', '1.2', '--main-version', '1.2.0'], { encoding: 'utf8' });
  t.check(notBelow.status === 1 && notBelow.stdout === 'below=false\n',
          '--line at main\'s line exits 1', JSON.stringify(notBelow.stdout));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'release_floats',
  describe: 'which floating image tags (latest, M.N) a published release ' +
            'may move, and which maintenance lines may release',
  run: run
};
