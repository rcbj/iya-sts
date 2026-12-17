// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release_start.js
//
// ===========================================================================
// WHICH RUN STARTS A RELEASE (#2806; the merger's review of #2885).
//
// `tests/tools/release-start.js` is the whole of build-container.yml's
// `starts` job (release_gate.js holds that), so its rule is held here:
// decide() case by case, and the command line against a TEMPORARY
// repository (a bare `origin` with main, 1.1.x and tags), reading the
// push's diff and the tags with git as the job does. The tests image has
// no git, so there only decide() runs; on a workstation or a runner with
// git both do.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const cp = require('child_process');

const start = require('./tools/release-start.js');

const log = require('bunyan').createLogger({ name: 'release_start',
  level: process.env.LOG_LEVEL || 'info' });

const CLI = path.join(__dirname, 'tools', 'release-start.js');
const A = 'a'.repeat(40);

function tag(name) {
  log.debug("Entering tag().");
  log.debug("Leaving tag().");
  return { name: name, sha: A };
}

const TAGS = [tag('v1.1.0'), tag('v1.2.0'), tag('v1.2.0.20261214144905'),
  tag('v1.2.0-candidate')];

function decideSection(t) {
  log.debug("Entering decideSection().");
  t.log.info('=== decide() ===');
  const push = { event: 'push', ticked: false, changed: true, tags: TAGS };
  const cases = [
    ['a push to main changing VERSION to an untagged 1.3.0',
      { ref: 'refs/heads/main', refName: 'main', written: '1.3.0\n' }, true],
    ['the same push not changing VERSION',
      { ref: 'refs/heads/main', refName: 'main', written: '1.3.0',
        changed: false }, false],
    ['a push to 1.1.x changing VERSION to 1.1.1',
      { ref: 'refs/heads/1.1.x', refName: '1.1.x', written: '1.1.1' }, true],
    ['a push to develop changing VERSION',
      { ref: 'refs/heads/develop', refName: 'develop', written: '1.3.0' },
      false],
    ['a push to a branch named like a line but not one (1.1.y)',
      { ref: 'refs/heads/1.1.y', refName: '1.1.y', written: '1.1.1' }, false],
    ['a tag ref named like a line',
      { ref: 'refs/tags/1.1.x', refName: '1.1.x', written: '1.1.1' }, false],
    ['a push changing VERSION to a TAGGED 1.2.0 (built only)',
      { ref: 'refs/heads/main', refName: 'main', written: '1.2.0' }, false],
    ['a dispatch on 1.1.x with VERSION untagged',
      { event: 'workflow_dispatch', changed: false, ref: 'refs/heads/1.1.x',
        refName: '1.1.x', written: '1.1.1' }, true],
    ['a candidate dispatch on develop',
      { event: 'workflow_dispatch', ticked: true, ref: 'refs/heads/develop',
        refName: 'develop', written: '1.3.0' }, false],
    ['a candidate dispatch on 1.1.x',
      { event: 'workflow_dispatch', ticked: true, ref: 'refs/heads/1.1.x',
        refName: '1.1.x', written: '1.1.1' }, false],
    ['on main, the newest line itself (1.2.1)',
      { ref: 'refs/heads/main', refName: 'main', written: '1.2.1' }, true],
    ['on main, 1.10.0 (numbers, not text)',
      { ref: 'refs/heads/main', refName: 'main', written: '1.10.0' }, true],
    ['on 1.1.x, an older line is its own to release',
      { ref: 'refs/heads/1.1.x', refName: '1.1.x', written: '1.1.9' }, true]
  ];
  cases.forEach(function (c) {
    const got = start.decide(Object.assign({}, push, c[1]));
    t.check(got.ok === true && got.starts === c[2],
            c[0] + ': starts=' + c[2], JSON.stringify(got));
  });
  const refused = [
    ['main lowered to an untagged 1.1.9 (racing 1.1.x)',
      { ref: 'refs/heads/main', refName: 'main', written: '1.1.9' },
      /below the newest release line 1\.2/],
    ['main lowered to 0.9.0',
      { ref: 'refs/heads/main', refName: 'main', written: '0.9.0' },
      /below the newest release line 1\.2/],
    ['main DISPATCHED at 1.1.9',
      { event: 'workflow_dispatch', changed: false, ref: 'refs/heads/main',
        refName: 'main', written: '1.1.9' },
      /below the newest release line/],
    ['a dispatch on main with candidate ticked',
      { event: 'workflow_dispatch', ticked: true, ref: 'refs/heads/main',
        refName: 'main', written: '1.3.0' }, /candidate is not published/],
    ['a dispatch of a released version',
      { event: 'workflow_dispatch', changed: false, ref: 'refs/heads/1.1.x',
        refName: '1.1.x', written: '1.1.0' }, /v1\.1\.0 already exists/],
    ['a malformed VERSION on a release push',
      { ref: 'refs/heads/1.1.x', refName: '1.1.x', written: 'v1.1.1' },
      /not M\.N\.O/]
  ];
  refused.forEach(function (c) {
    const got = start.decide(Object.assign({}, push, c[1]));
    t.check(got.ok === false && c[2].test(got.problem),
            c[0] + ': refused', JSON.stringify(got));
  });
  log.debug("Leaving decideSection().");
}

function hasGit() {
  log.debug("Entering hasGit().");
  const r = cp.spawnSync('git', ['--version'], { encoding: 'utf8' });
  log.debug("Leaving hasGit().");
  return r.status === 0;
}

function git(dir, args) {
  log.debug("Entering git().");
  const r = cp.spawnSync('git', args, { cwd: dir, encoding: 'utf8',
    env: Object.assign({}, process.env, { GIT_AUTHOR_NAME: 't',
      GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't',
      GIT_COMMITTER_EMAIL: 't@example.invalid' }) });
  if (r.status !== 0) {
    log.debug("Leaving git(). Failed.");
    throw new Error('git ' + args.join(' ') + ': ' + r.stderr);
  }
  log.debug("Leaving git().");
  return r.stdout.trim();
}

function cliSection(t) {
  log.debug("Entering cliSection().");
  t.log.info('=== the command line, against a temporary repository ===');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-release-start-'));
  try {
    const origin = path.join(dir, 'origin.git');
    const work = path.join(dir, 'work');
    git(dir, ['init', '-q', '--bare', origin]);
    git(dir, ['clone', '-q', origin, work]);
    git(work, ['checkout', '-q', '-b', 'main']);
    fs.writeFileSync(path.join(work, 'VERSION'), '1.2.0\n');
    git(work, ['add', 'VERSION']);
    git(work, ['commit', '-q', '-m', 'one']);
    const one = git(work, ['rev-parse', 'HEAD']);
    git(work, ['tag', 'v1.2.0']);
    git(work, ['tag', 'v1.1.0']);
    fs.writeFileSync(path.join(work, 'README'), 'x\n');
    git(work, ['add', 'README']);
    git(work, ['commit', '-q', '-m', 'two']);
    const two = git(work, ['rev-parse', 'HEAD']);
    fs.writeFileSync(path.join(work, 'VERSION'), '1.3.0\n');
    git(work, ['commit', '-q', '-am', 'three']);
    const three = git(work, ['rev-parse', 'HEAD']);
    fs.writeFileSync(path.join(work, 'VERSION'), '1.1.9\n');
    git(work, ['commit', '-q', '-am', 'four']);
    const four = git(work, ['rev-parse', 'HEAD']);
    // A file that merely ends in VERSION is not VERSION (the re-review).
    fs.mkdirSync(path.join(work, 'docs'));
    fs.writeFileSync(path.join(work, 'docs', 'VERSION'), '9.9.9\n');
    git(work, ['add', 'docs/VERSION']);
    git(work, ['commit', '-q', '-m', 'five']);
    const five = git(work, ['rev-parse', 'HEAD']);
    git(work, ['push', '-q', 'origin', 'main', '--tags']);
    function run(sha, before, extra) {
      log.debug("Entering run().");
      git(work, ['checkout', '-q', sha]);
      const out = path.join(dir, 'output');
      fs.writeFileSync(out, '');
      const r = cp.spawnSync(process.execPath, [CLI], { cwd: work,
        encoding: 'utf8', env: Object.assign({}, process.env, {
          EVENT: 'push', REF: 'refs/heads/main', REF_NAME: 'main',
          BEFORE: before, SHA: sha, TICKED: 'false', GITHUB_OUTPUT: out
        }, extra || {}) });
      log.debug("Leaving run().");
      return { status: r.status, out: fs.readFileSync(out, 'utf8'),
        stdout: r.stdout };
    }
    const same = run(two, one);
    t.check(same.status === 0 && same.out === 'starts=false\n',
            'a push to main that does not change VERSION: starts=false',
            JSON.stringify(same));
    const bump = run(three, two);
    t.check(bump.status === 0 && bump.out === 'starts=true\n',
            'a push to main changing VERSION to 1.3.0, read by git diff ' +
            'and ls-remote: starts=true', JSON.stringify(bump));
    const lower = run(four, three);
    t.check(lower.status === 1 && lower.out === '' &&
            /::error::.*below the newest release line 1\.2/.test(
              lower.stdout),
            'a push lowering main to 1.1.9: refused, no output written',
            JSON.stringify(lower));
    const fresh = run(three, '0'.repeat(40));
    t.check(fresh.status === 0 && fresh.out === 'starts=false\n',
            'a new branch (BEFORE all zeros): no diff, starts=false',
            JSON.stringify(fresh));
    const dispatched = run(three, '', { EVENT: 'workflow_dispatch' });
    t.check(dispatched.status === 0 && dispatched.out === 'starts=true\n',
            'a dispatch on main at an untagged 1.3.0: starts=true',
            JSON.stringify(dispatched));
    const gone = run(three, 'b'.repeat(40));
    t.check(gone.status === 1 && /::error::git fetch/.test(gone.stdout),
            'a BEFORE that cannot be fetched fails, rather than reading ' +
            'as "no change"', JSON.stringify(gone));
    const docs = run(five, four);
    t.check(docs.status === 0 && docs.out === 'starts=false\n',
            'a push changing docs/VERSION alone: not VERSION, starts=false',
            JSON.stringify(docs));
    // The tags unreadable: a dispatch (no fetch) whose ls-remote fails is
    // refused, never read as "no tags", which would let it start a
    // release of a version that is already tagged.
    git(work, ['remote', 'set-url', 'origin',
      path.join(dir, 'no-such-origin.git')]);
    const blind = run(three, '', { EVENT: 'workflow_dispatch' });
    t.check(blind.status === 1 && blind.out === '' &&
            /::error::git ls-remote/.test(blind.stdout),
            'a failed git ls-remote is refused with nothing written, not ' +
            'read as no tags', JSON.stringify(blind));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving cliSection().");
}

function run(t) {
  log.debug("Entering run().");
  decideSection(t);
  if (hasGit()) {
    cliSection(t);
  } else {
    t.log.warn('no git here: the command line section is skipped (it runs ' +
               'on a workstation or a runner with git)');
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'release_start',
  describe: 'release-start.js: which run starts a release, by decide() ' +
            'and against a temporary repository',
  run: run
};
