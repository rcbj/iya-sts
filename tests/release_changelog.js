// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release_changelog.js
//
// ===========================================================================
// THE CHANGELOG A RELEASE PRINTS (rcbj, 2026-11-20).
//
// `tests/tools/release-changelog.js` rewrites GitHub's generated release
// notes: every ticket is `#NNNN` linked to the ticket, and each entry
// starts with its pull request and names that one number. Since
// 2026-12-18 (rcbj) an entry carries no author and no "1.1.x:" prefix and
// starts with a capital; documentation-only pull requests fold into one
// line and CI / release tooling / test-only ones into another, decided by
// their files; and the merger's batches of ports are dropped. The build
// workflow runs it for a candidate's summary, the draft release of main and
// a maintenance release's published notes.
//
// WHY IN PROCESS: it runs in a CI workflow on text GitHub generates; no
// running service is involved. The command line is driven in a child too,
// with the notes on its stdin, because that is the form the workflow runs.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const cp = require('child_process');

const rc = require('./tools/release-changelog');

const log = require('bunyan').createLogger({ name: 'release_changelog',
  level: process.env.LOG_LEVEL || 'info' });

const REPO = 'rcbj/iya-sts';
const PULL = 'https://github.com/rcbj/iya-sts/pull/';
const ISSUE = 'https://github.com/rcbj/iya-sts/issues/';

/**
 * The 2026-12-18 format (rcbj): the line prefixes, the package names, the
 * two folded lines decided by files, the batches, and the heading; the 1.1.1
 * notes as GitHub generated them are the worked case.
 */
function formatSections(t, cli, full) {
  log.debug("Entering formatSections().");
  t.log.info('=== the 2026-12-18 format ===');
  const port = rc.rewriteLine('* 1.1.x: a deleted device leaves its ' +
    'groups by @x in ' + PULL + '2819', REPO);
  t.check(port === '* [#2819](' + PULL + '2819) A deleted device leaves ' +
          'its groups', 'a port\'s "1.1.x: " goes', port);
  const ci = rc.cleanTitle('1.1.x CI: fetch the Samba tarball');
  t.check(ci === 'Fetch the Samba tarball', 'and so does "1.1.x CI: "', ci);
  const line = rc.cleanTitle('A token is never kept (#2863, 1.1.x)');
  t.check(line === 'A token is never kept',
          'a bracket of a ticket and the line goes', line);
  const ported = rc.cleanTitle('the key-agreement test (#1381 port)');
  t.check(ported === 'The key-agreement test',
          'a bracket of a ticket and "port" goes', ported);
  const pkg = rc.cleanTitle('1.1.x: protobufjs 7.6.6');
  t.check(pkg === 'protobufjs 7.6.6',
          'a title that starts with a package and its version keeps its ' +
          'case', pkg);

  const kinds = [
    [{ headRefName: 'merger/1.1.1-batch1', files: [{ path: 'common/x' }] },
      'batch', 'a merger batch branch is a batch'],
    [{ headRefName: 'release/prepare-1.1.1',
      files: [{ path: 'VERSION' }, { path: 'package.json' }] },
    'docs', 'a release\'s prepare pull request is documentation'],
    [{ headRefName: 'x', files: [{ path: 'docs/a.md' },
      { path: 'common/CLAUDE.md' }] },
    'docs', 'only docs/ and .md files is documentation'],
    [{ headRefName: 'x', files: [{ path: '.github/workflows/t.yml' },
      { path: 'tests/a.js' }, { path: 'run-tests.sh' },
      { path: 'docker-compose-run-tests.yml' }, { path: 'REUSE.toml' },
      { path: '.dockerignore' }, { path: 'tests/CLAUDE.md' }] },
    'pipeline', 'workflows, tests, root scripts and the compose files are ' +
      'the pipeline'],
    [{ headRefName: 'x', files: [{ path: 'package-lock.json' }] },
      'entry', 'a dependency bump is an entry'],
    [{ headRefName: 'x', files: [{ path: 'tests/a.js' },
      { path: 'common/b.js' }] },
    'entry', 'a change to the service with its test is an entry'],
    [{ headRefName: 'x', files: [] }, 'entry',
      'a pull request whose files are not known is an entry'],
    [{ headRefName: 'x', files: new Array(100).fill({ path: 'docs/a.md' }) },
      'entry', 'a list GitHub may have cut at 100 is not judged'],
    [undefined, 'entry', 'a pull request nobody described is an entry']
  ];
  kinds.forEach(function (k) {
    const got = rc.fileKind(k[0]);
    t.check(got === k[1], k[2], got);
  });

  const gen = '## What\'s Changed\n' +
    '* 1.1.x: CI: test maintenance branches by @x in ' + PULL + '2805\n' +
    '* 1.1.x: GNAP: bind an approval by @x in ' + PULL + '2802\n' +
    '* 1.1.1: twelve approved ports in one batch by @x in ' + PULL +
    '2850\n' +
    '* 1.1.x: protobufjs 7.6.6 by @x in ' + PULL + '2823\n' +
    '* Release 1.1.1 by @x in ' + PULL + '2893\n' +
    '* 1.1.x: the debug log writes no credential by @x in ' + PULL +
    '2815\n\n' + full + '\n';
  const prs = [
    { number: 2805, headRefName: 'ci/tests-on-1.1.x',
      files: [{ path: '.github/workflows/tests.yml' }] },
    { number: 2802, headRefName: 'fix/2799', files: [{ path: 'gnap/a.ts' }] },
    { number: 2850, headRefName: 'merger/1.1.1-batch1',
      files: [{ path: 'common/a.js' }] },
    { number: 2823, headRefName: 'fix/2820',
      files: [{ path: 'package-lock.json' }] },
    { number: 2893, headRefName: 'release/prepare-1.1.1',
      files: [{ path: 'VERSION' }, { path: 'docs/v1.1.0/release-notes.md' }] },
    { number: 2815, headRefName: 'fix/2403',
      files: [{ path: 'common/b.js' }, { path: 'tests/b.js' }] }
  ];
  const want = '## What\'s changed in 1.1.1\n' +
    '* [#2802](' + PULL + '2802) GNAP: bind an approval\n' +
    '* [#2823](' + PULL + '2823) protobufjs 7.6.6\n' +
    '* [#2815](' + PULL + '2815) The debug log writes no credential\n' +
    '* Documentation updates: [#2893](' + PULL + '2893)\n' +
    '* CI / CD / CT pipeline updates: [#2805](' + PULL + '2805)\n\n' +
    full + '\n';
  const got = rc.rewrite(gen, REPO, prs, 'What\'s changed in 1.1.1');
  t.check(got === want,
          'the batch goes; the documentation and the pipeline fold into a ' +
          'line each, last in the section, before Full Changelog; the ' +
          'heading names the release', JSON.stringify(got));
  const unfolded = rc.rewrite(gen, REPO);
  t.check(/2805\) CI: test maintenance branches/.test(unfolded) &&
          /2850\) 1\.1\.1: twelve/.test(unfolded) &&
          !/Documentation updates/.test(unfolded),
          'without --prs nothing is folded or dropped: what cannot be ' +
          'judged is shown', unfolded);

  const fs = require('fs');
  const os = require('os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'changelog-'));
  const file = path.join(dir, 'prs.json');
  fs.writeFileSync(file, JSON.stringify(prs));
  const out = cp.spawnSync(process.execPath, [cli, '--repo', REPO, '--prs',
    file, '--heading', 'What\'s changed in 1.1.1'],
  { input: gen, encoding: 'utf8' });
  t.check(out.status === 0 && out.stdout === want,
          'the command line takes --prs and --heading',
          JSON.stringify(out.stdout) + out.stderr);
  fs.writeFileSync(file, '{"not":"a list"}');
  const bad = cp.spawnSync(process.execPath, [cli, '--repo', REPO, '--prs',
    file], { input: gen, encoding: 'utf8' });
  t.check(bad.status !== 0 && bad.stdout === '',
          'a --prs that is not a JSON array is refused, printing nothing',
          'status ' + bad.status);
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug("Leaving formatSections().");
}

function run(t) {
  log.debug("Entering run().");
  const plain = rc.rewriteLine('* A secret setting opens here by ' +
    '@rcbjBlueMars in ' + PULL + '1641', REPO);
  t.check(plain === '* [#1641](' + PULL + '1641) A secret setting opens ' +
          'here',
          'an entry starts with its pull request as #NNNN, linked, and ' +
          'names no author', plain);

  const named = rc.rewriteLine('* ws-trust: encrypt named elements (#1668) ' +
    'by @rcbjBlueMars in ' + PULL + '1908', REPO);
  t.check(named === '* [#1908](' + PULL + '1908) Ws-trust: encrypt named ' +
          'elements' && named.indexOf('1668') < 0,
          'a bracketed issue number is dropped, so the line names one ' +
          'ticket', named);

  const two = rc.rewriteLine('* Credential signer SAN (#1878, #1880) by @x ' +
    'in ' + PULL + '1890', REPO);
  t.check(two === '* [#1890](' + PULL + '1890) Credential signer SAN',
          'a bracket of several ticket numbers is dropped too', two);

  const inline = rc.rewriteLine('* and the #1390 gaps are closed. by @x in ' +
    PULL + '1655', REPO);
  t.check(inline === '* [#1655](' + PULL + '1655) And the [#1390](' +
          ISSUE + '1390) gaps are closed.',
          'a ticket named inside the sentence is linked where it stands, ' +
          'and the title starts with a capital',
          inline);

  const words = rc.rewriteLine('* A flush race (#877 race) by @x in ' +
    PULL + '1670', REPO);
  t.check(words === '* [#1670](' + PULL + '1670) A flush race ([#877](' +
          ISSUE + '877) race)',
          'a bracket with words in it is part of the sentence, and kept',
          words);

  const notTickets = rc.rewriteLine('* C# and a#1 and &#39; by @x in ' +
    PULL + '7', REPO);
  t.check(notTickets === '* [#7](' + PULL + '7) C# and a#1 and &#39;',
          'a # inside a word or an entity is not a ticket', notTickets);

  const full = '**Full Changelog**: https://github.com/rcbj/iya-sts/' +
    'compare/v1.0.0...v1.1.0';
  t.check(rc.rewriteLine(full, REPO) === full,
          'the Full Changelog line is passed through');
  const firstTime = rc.rewriteLine('* @someone made their first ' +
    'contribution in ' + PULL + '12', REPO);
  t.check(firstTime === '* @someone made their first contribution in ' +
          '[#12](' + PULL + '12)',
          'a pull request URL on any other line is written #NNNN, linked',
          firstTime);
  const foreign = '* A fix by @x in https://github.com/other/repo/pull/5';
  t.check(rc.rewriteLine(foreign, REPO) === foreign,
          'another repository\'s pull request is left as it is');
  t.check(rc.rewriteLine('## What\'s Changed', REPO) === '## What\'s Changed',
          'a heading is passed through');

  let refused = '';
  try {
    rc.rewrite('* x by @y in ' + PULL + '1', 'not a repo');
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    refused = (e && e.message) || String(e);
  }
  t.check(/owner\/name/.test(refused), 'a malformed --repo is refused',
          refused);

  const cli = path.join(__dirname, 'tools', 'release-changelog.js');
  const body = '## What\'s Changed\n* One (#3) by @x in ' + PULL + '9\n' +
    '* Two by @x in ' + PULL + '10\n\n' + full + '\n';
  const out = cp.spawnSync(process.execPath, [cli, '--repo', REPO],
    { input: body, encoding: 'utf8' });
  t.check(out.status === 0 && out.stdout === '## What\'s Changed\n' +
          '* [#9](' + PULL + '9) One\n' +
          '* [#10](' + PULL + '10) Two\n\n' + full + '\n',
          'the command line rewrites stdin to stdout',
          JSON.stringify(out.stdout));
  const bad = cp.spawnSync(process.execPath, [cli], { input: body,
    encoding: 'utf8' });
  t.check(bad.status !== 0 && bad.stdout === '',
          'with no --repo it exits non-zero and prints nothing',
          'status ' + bad.status);
  formatSections(t, cli, full);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'release_changelog',
  describe: 'the changelog a release prints: each entry starts with its ' +
            'pull request as #NNNN and names no author; the documentation ' +
            'and the pipeline fold into a line each, and batches go',
  run: run
};
