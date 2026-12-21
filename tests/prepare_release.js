// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: prepare_release.js
//
// ===========================================================================
// PREPARING A RELEASE PUBLISHES NOTHING, AND REFUSES WHAT IT CANNOT PREPARE
// (#2806, rcbj 2026-12-17).
//
// `tests/tools/prepare-release.sh LINE` opens the one pull request whose
// merge starts a release (build-container.yml, *Does this push start a
// release?*). This drives it with --dry-run against a TEMPORARY repository
// (a bare `origin` and a clone of it, with branches main, develop and 1.1.x,
// a v1.1.0 tag and pull requests served by a stub `gh`), and holds:
//
//   1. a LINE that is neither `main` nor M.N.x is refused before anything;
//   2. 1.1.x: VERSION becomes 1.1.1, the manifests and tests/version.js's
//      pin follow it, and the `## 1.1.1` section is made above `## 1.1.0`
//      from the pull requests merged since v1.1.0's commit (a `None` note
//      and one merged before the tag left out) and the develop note whose
//      `backport` names 1.1.x and whose port carried no note of its own;
//   3. a develop note naming 1.1.x that no merged pull request answers is a
//      backport OWED, refused unless --allow-owed;
//   4. main: develop is merged in, VERSION is develop's, and the section's
//      Liquid loop is folded into the notes, by kind, with the fragments
//      folder removed;
//   5. refused: an unclean tree, a release whose tag exists, an empty
//      section, a prepare branch already on origin;
//   6. a dry run pushes nothing (origin's refs unchanged), calls no `gh pr
//      create`, leaves no worktree and no local branch behind, and prints
//      the pull request's body.
//   7. a section over a pull request's 65,536 characters (#3112): the
//      body carries every note's heading and link to the page on the
//      branch, under the ceiling, and the page every note whole.
//   And `tests/tools/release-prepare-notes.js` directly: the fold's order,
//   a body note's bounds, the section check, and `body` (#3112): a section
//   that fits carried byte for byte, one over a GitHub release's ceiling
//   as its headings in order, a change log linked, headings cut with a
//   count, and a BEFORE that leaves no room refused.
//
// WHY IN PROCESS: a git repository in a temporary directory and a stub `gh`
// stand in for GitHub; nothing is pushed anywhere real. THE TESTS IMAGE HAS
// NO git, so there the sections that need one are reported as not run (the
// refusals before git, and the notes tool, still run); on a workstation or
// a runner with git every section runs.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const cp = require('child_process');

const notes = require('./tools/release-prepare-notes.js');

const log = require('bunyan').createLogger({ name: 'prepare_release',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const SCRIPT = path.join(__dirname, 'tools', 'prepare-release.sh');

// The stub `gh`: `pr list` answers the JSON in GH_PRS; anything else is
// recorded and fails, so a `pr create` cannot pass unseen.
const GH = [
  '#!/bin/bash',
  'echo "gh $*" >> "${STUB_DIR}/gh-calls"',
  'case "$1 $2" in',
  '  "pr list") cat "${GH_PRS}" ;;',
  '  *) exit 1 ;;',
  'esac'
].join('\n') + '\n';

function hasGit() {
  log.debug("Entering hasGit().");
  const r = cp.spawnSync('git', ['--version'], { encoding: 'utf8' });
  log.debug("Leaving hasGit().");
  return r.status === 0;
}

function git(dir, args, env) {
  log.debug("Entering git().");
  const r = cp.spawnSync('git', args, { cwd: dir, encoding: 'utf8',
    env: Object.assign({}, process.env, env || {}) });
  if (r.status !== 0) {
    log.debug("Leaving git(). Failed.");
    throw new Error('git ' + args.join(' ') + ': ' + r.stderr);
  }
  log.debug("Leaving git().");
  return r.stdout.trim();
}

function write(dir, rel, text) {
  log.debug("Entering write().");
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), text);
  log.debug("Leaving write().");
}

const LOOP = [
  '<!--',
  '  1.2.0\'s entries are not on this page.',
  '-->',
  '{%- assign rn_notes = site.release_notes | where_exp: "n", ' +
    '"n.relative_path contains \'/v1.2.0/\'" %}',
  '{%- for rn in rn_notes %}',
  '',
  '### {{ rn.title }}',
  '',
  '{{ rn.content }}',
  '{%- endfor %}'
].join('\n');

function fragment(issue, kind, title, backport, body) {
  log.debug("Entering fragment().");
  log.debug("Leaving fragment().");
  return '---\ntitle: "' + title + '"\nkind: ' + kind + '\nissue: ' + issue +
    '\n' + (backport ? 'backport: "' + backport + '"\n' : '') + '---\n' +
    body + '\n';
}

/**
 * The temporary repository: a bare origin and a clone, with main (1.1.0,
 * tagged v1.1.0 on 2026-11-20), 1.1.x after it, and develop at 1.2.0 with
 * its loop and fragments. Returns the paths.
 */
function makeRepo(opts) {
  log.debug("Entering makeRepo().");
  opts = opts || {};
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'prepare-release-'));
  const origin = path.join(dir, 'origin.git');
  const seed = path.join(dir, 'seed');
  const env = { GIT_AUTHOR_NAME: 'T', GIT_AUTHOR_EMAIL: 't@example.org',
    GIT_COMMITTER_NAME: 'T', GIT_COMMITTER_EMAIL: 't@example.org' };
  function at(date) {
    log.debug("Entering at().");
    log.debug("Leaving at().");
    return Object.assign({ GIT_AUTHOR_DATE: date,
      GIT_COMMITTER_DATE: date }, env);
  }
  git(dir, ['init', '-q', '--bare', origin]);
  git(dir, ['init', '-q', '-b', 'main', seed]);
  write(seed, 'VERSION', '1.1.0\n');
  write(seed, 'package.json', JSON.stringify({ name: 'iya-sts',
    version: '1.1.0', private: true }, null, 2) + '\n');
  write(seed, 'common/version.js',
    fs.readFileSync(path.join(ROOT, 'common', 'version.js'), 'utf8'));
  write(seed, 'tests/version.js', "  t.equal(raw.trim(), '1.1.0',\n" +
    "          'and it says the release this branch builds');\n");
  write(seed, 'docs/v1.1.0/release-notes.md', '---\ntitle: Release notes\n' +
    '---\n\n# Release notes\n\n## 1.1.0\n\nThe first.\n');
  if (opts.pages) {
    // Every release's own page (rcbj, 2026-12-18), on the line too.
    write(seed, 'docs/release-notes/v1.1.0.md', notes.skeleton('1.1.0') +
      '\n## 1.1.0\n\nThe first.\n');
  }
  git(seed, ['add', '-A']);
  git(seed, ['commit', '-q', '-m', 'v1.1.0'], at('2026-11-20T07:00:00Z'));
  git(seed, ['tag', 'v1.1.0']);
  git(seed, ['branch', '1.1.x']);
  git(seed, ['switch', '-q', '-c', 'develop']);
  write(seed, 'VERSION', '1.2.0\n');
  write(seed, 'docs/v1.2.x/release-notes.md', '---\ntitle: Release notes\n' +
    '---\n\n# Release notes\n\n## 1.2.0\n\n' + LOOP + '\n\n## 1.1.0\n\n' +
    'The first.\n');
  // Develop's page of line 1.1 (#2897), where the website shows 1.1.x's
  // notes and a maintenance release's section goes as a prerelease (#2908).
  write(seed, 'docs/v1.1.x/release-notes.md', '---\ntitle: Release notes\n' +
    '---\n\n# Release notes\n\n## 1.1.0\n\nThe first.\n');
  if (opts.pages) {
    write(seed, 'docs/release-notes/v1.2.0.md', notes.skeleton('1.2.0') +
      '\n## 1.2.0\n\n' + LOOP + '\n');
  }
  write(seed, 'docs/_release_notes/v1.2.0/2700-new-thing.md',
    fragment(2700, 'added', 'A new thing', '', 'See [it](ldap.md#it).'));
  write(seed, 'docs/_release_notes/v1.2.0/2600-changed-default.md',
    fragment(2600, 'behaviour-change', 'A default changed', '',
      'It changed.'));
  if (opts.big) {
    // A section over a pull request's 65,536 characters (#3112).
    for (let n = 0; n < 90; n++) {
      write(seed, 'docs/_release_notes/v1.2.0/' + (3000 + n) + '-big.md',
        fragment(3000 + n, n % 2 ? 'fixed' : 'security', 'Big note ' + n,
          n % 2 ? '' : 'none — a test', 'y'.repeat(1000))
          .replace('\n---\n', '\npr: ' + (4000 + n) + '\n---\n'));
    }
  }
  git(seed, ['add', '-A']);
  git(seed, ['commit', '-q', '-m', 'develop 1.2.0'],
    at('2026-12-01T00:00:00Z'));
  // Each note naming 1.1.x reaches develop as GitHub merges a pull request
  // (#2908: a port answers the pull request that ADDED the note): the
  // merge's subject names it. One is committed straight to develop, so no
  // pull request can be found for it.
  function merged(pr, rel, text, date) {
    log.debug("Entering merged().");
    git(seed, ['switch', '-q', '-c', 'pr-' + pr]);
    write(seed, rel, text);
    git(seed, ['add', '-A']);
    git(seed, ['commit', '-q', '-m', 'the change of #' + pr], at(date));
    git(seed, ['switch', '-q', 'develop']);
    git(seed, ['merge', '-q', '--no-ff', '-m', 'Merge pull request #' + pr +
      ' from rcbj/pr-' + pr, 'pr-' + pr], at(date));
    git(seed, ['branch', '-q', '-D', 'pr-' + pr]);
    log.debug("Leaving merged().");
  }
  merged(2801, 'docs/_release_notes/v1.2.0/2799-approval-shown.md',
    fragment(2799, 'security', 'An approval covers what was shown', '1.1.x',
      'Approve what you saw.'), '2026-12-02T00:00:00Z');
  if (opts.owed) {
    merged(2806, 'docs/_release_notes/v1.2.0/2805-owed-fix.md',
      fragment(2805, 'security', 'A fix not yet ported', '1.1.x',
        'Owed.'), '2026-12-03T00:00:00Z');
  }
  if (opts.direct) {
    write(seed, 'docs/_release_notes/v1.2.0/2810-direct.md',
      fragment(2810, 'security', 'A note committed directly', '1.1.x',
        'Direct.'));
    git(seed, ['add', '-A']);
    git(seed, ['commit', '-q', '-m', 'a note straight on develop'],
      at('2026-12-04T00:00:00Z'));
  }
  git(seed, ['switch', '-q', '1.1.x']);
  write(seed, 'fix.txt', 'a fix\n');
  git(seed, ['add', '-A']);
  git(seed, ['commit', '-q', '-m', 'a 1.1.x fix'], at('2026-12-10T00:00:00Z'));
  const tags = ['v1.1.0'];
  if (opts.released) {
    // 1.1.1 is released, and the line has moved on.
    git(seed, ['tag', 'v1.1.1']);
    tags.push('v1.1.1');
    write(seed, 'fix.txt', 'a later fix\n');
    git(seed, ['add', '-A']);
    git(seed, ['commit', '-q', '-m', 'a later 1.1.x fix'],
      at('2026-12-14T00:00:00Z'));
  }
  git(seed, ['remote', 'add', 'origin', origin]);
  git(seed, ['push', '-q', 'origin', 'main', 'develop', '1.1.x']
    .concat(tags));
  const work = path.join(dir, 'work');
  git(dir, ['clone', '-q', origin, work]);
  git(work, ['config', 'user.name', 'T']);
  git(work, ['config', 'user.email', 't@example.org']);
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'gh'), GH, { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'gh-calls'), '');
  log.debug("Leaving makeRepo().");
  return { dir: dir, origin: origin, work: work, bin: bin };
}

// The pull requests merged into 1.1.x the stub answers.
const PRS = [
  { number: 9, title: 'Before the tag', mergedAt: '2026-11-19T00:00:00Z',
    url: 'u', files: [], body: '## 1.1.1 release note\n\n### Old\n\nOld.' },
  // The line's form, `## 1.1.x release note` (#2908).
  { number: 10, title: 'A 1.1.x fix', mergedAt: '2026-12-10T00:00:00Z',
    url: 'u', files: [{ path: 'fix.txt' }],
    body: 'Fixes it.\n\n## 1.1.x release note\n\n### Fixed: A thing is fixed\n\n' +
      'Text of the fix.\n\n🤖 Generated with [Claude Code](x)\n' },
  { number: 11, title: 'CI only', mergedAt: '2026-12-11T00:00:00Z',
    url: 'u', files: [],
    body: '## 1.1.1 release note\n\nNone (release tooling)\n' },
  // A port names the develop pull request that added the note (#2908).
  { number: 12, title: 'Approval covers what was shown (#2799, 1.1.x)',
    mergedAt: '2026-12-12T00:00:00Z', url: 'u', files: [],
    body: 'Port.\n\nports: #2801\n' }
];
// An unrelated port naming the owed note's ISSUE, #2805, and not its
// develop pull request, #2806: until #2908 that answered it.
const UNRELATED = { number: 13, title: 'Something else, for #2805',
  mergedAt: '2026-12-13T00:00:00Z', url: 'u', files: [],
  body: 'Part of #2805.\n\n## 1.1.x release note\n\nNone\n' };

function prepare(repo, args, prs) {
  log.debug("Entering prepare().");
  const prsFile = path.join(repo.dir, 'prs.json');
  fs.writeFileSync(prsFile, JSON.stringify(prs || []));
  const r = cp.spawnSync('bash', [SCRIPT].concat(args), {
    cwd: repo.work, encoding: 'utf8',
    env: Object.assign({}, process.env, {
      PATH: repo.bin + ':' + path.dirname(process.execPath) + ':' +
        process.env.PATH,
      STUB_DIR: repo.dir, GH_PRS: prsFile,
      GIT_AUTHOR_NAME: 'T', GIT_AUTHOR_EMAIL: 't@example.org',
      GIT_COMMITTER_NAME: 'T', GIT_COMMITTER_EMAIL: 't@example.org'
    })
  });
  log.debug("Leaving prepare().");
  return { status: r.status, out: r.stdout, err: r.stderr,
    gh: fs.readFileSync(path.join(repo.dir, 'gh-calls'), 'utf8') };
}

function refs(repo) {
  log.debug("Entering refs().");
  log.debug("Leaving refs().");
  return git(repo.origin, ['for-each-ref',
    '--format=%(refname) %(objectname)']);
}

function nothingLeft(t, repo, before, what) {
  log.debug("Entering nothingLeft().");
  t.equal(refs(repo), before, what + ': origin\'s refs are unchanged');
  t.check(git(repo.work, ['worktree', 'list']).split('\n').length === 1,
          what + ': no worktree is left behind');
  t.check(!/release\/prepare/.test(git(repo.work, ['branch', '--list'])),
          what + ': no local branch is left behind');
  log.debug("Leaving nothingLeft().");
}

function notesSections(t) {
  log.debug("Entering notesSections().");
  t.log.info('=== release-prepare-notes.js ===');
  const note = notes.bodyNote('x\n## 1.1.1 release note\n\n### H\n\nB.\n\n' +
    '## Tests\n\nmore\n', '1.1.1');
  t.equal(note, '### H\n\nB.', 'a body note ends at the next `##` heading');
  t.equal(notes.bodyNote('## 1.1.2 release note\nx', '1.1.1'), null,
          'another release\'s note is not this one\'s');
  t.equal(notes.bodyNote('ports: #1\n\n## 1.1.x release note\n\n### L\n\n' +
          'Line.\n', '1.1.2'), '### L\n\nLine.',
  'a `## 1.1.x release note`, the line\'s form, is read for any patch ' +
  '(#2908)');
  t.equal(notes.bodyNote('## 1.2.x release note\nx', '1.1.2'), null,
          'another line\'s is not');
  t.equal(notes.otherPatchNotes('## 1.1.1 release note\nx\n## 1.1.2 ' +
          'release note\ny\n## 1.2.0 release note\n', '1.1.2').join(','),
  '1.1.1', 'a note for another patch of the line is found, not one for ' +
  'this patch or another line');

  t.log.info('=== the prerelease marker on develop\'s page (#2908) ===');
  const devPage = '# R\n\nIntro.\n\n## 1.1.1\n\nOld.\n\n## 1.1.0\n\nFirst.\n';
  const pre = notes.prerelease(devPage, '1.1.2', '### Fixed\n\nIt.\n');
  t.equal(pre.ok ? pre.text : pre.problem, '# R\n\nIntro.\n\n## 1.1.2\n\n' +
          notes.PRERELEASE_MARKER + '\n\n### Fixed\n\nIt.\n\n## 1.1.1' +
          '\n\nOld.\n\n## 1.1.0\n\nFirst.\n',
  'the section, under the marker, above the line\'s newest section');
  const again = pre.ok ? notes.prerelease(pre.text, '1.1.2',
    '### Fixed\n\nIt.\n') : pre;
  t.check(pre.ok && again.ok && again.text === pre.text,
          'written twice, it changes nothing');
  t.check(!notes.prerelease(devPage, '1.1.2', '  \n').ok,
          'an empty section is refused');

  t.log.info('=== the marker taken off once published (#2908) ===');
  // release-notes-published.js is develop's alone (a maintenance branch
  // carries no copy of the workflow that runs it), so this half runs only
  // where the tool is.
  if (fs.existsSync(path.join(__dirname, 'tools',
    'release-notes-published.js'))) {
    const published = require('./tools/release-notes-published.js');
    const docs = fs.mkdtempSync(path.join(os.tmpdir(), 'unmark-'));
    try {
      write(docs, 'v1.1.x/release-notes.md', pre.ok ? pre.text : '');
      write(docs, 'v1.0.0/release-notes.md', '# R\n\n## 1.0.0\n\nOld.\n');
      write(docs, 'v1.2.x/release-notes.md', '# R\n\n## 1.2.1\n\n' +
        notes.PRERELEASE_MARKER + '\n\nNext.\n\n## 1.2.0\n\nA.\n');
      const found = published.marked(docs);
      t.equal(found.map(function (f) {
        return f.release + ' ' + path.relative(docs, f.page);
      }).join(', '), '1.1.2 v1.1.x/release-notes.md, ' +
              '1.2.1 v1.2.x/release-notes.md',
      'every marker on a docs/v*/ page is found, with its release');
      const rel = [{ tagName: 'v1.1.2', isDraft: false },
        { tagName: 'v1.2.1', isDraft: true }];
      const why = function (branches, open) {
        log.debug("Entering why().");
        log.debug("Leaving why().");
        return published.plan(found, rel, branches, open).map(function (x) {
          return x.release + ':' + (x.why || 'unmark');
        }).join(', ');
      };
      t.equal(why('', []), '1.1.2:unmark, 1.2.1:v1.2.1 is not a published ' +
              'release', 'a published release is unmarked; a draft is not');
      t.equal(why('abc\trefs/heads/release/notes-published-1.1.2\n', []),
              '1.1.2:release/notes-published-1.1.2 is on origin already, ' +
              '1.2.1:v1.2.1 is not a published release',
      'not while its branch is on origin');
      t.equal(why('', [{ headRefName: 'release/notes-published-1.1.2' }]),
              '1.1.2:a pull request from release/notes-published-1.1.2 is ' +
              'open, 1.2.1:v1.2.1 is not a published release',
      'nor while its pull request is open');
      const page = path.join(docs, 'v1.1.x', 'release-notes.md');
      const off = published.unmark(fs.readFileSync(page, 'utf8'), '1.1.2');
      t.equal(off, devPage.replace('## 1.1.1', '## 1.1.2\n\n### Fixed\n\n' +
              'It.\n\n## 1.1.1'),
      'unmark takes off the marker line, and nothing else');
      t.equal(published.unmark(off || '', '1.1.2'), null,
              'and finds none the second time');
      fs.writeFileSync(path.join(docs, 'r.json'), JSON.stringify(rel));
      fs.writeFileSync(path.join(docs, 'b.txt'), '');
      fs.writeFileSync(path.join(docs, 'o.json'), '[]');
      const tool = path.join(__dirname, 'tools', 'release-notes-published.js');
      const planned = cp.spawnSync(process.execPath, [tool, 'plan', docs,
        path.join(docs, 'r.json'), path.join(docs, 'b.txt'),
        path.join(docs, 'o.json')], { encoding: 'utf8' });
      const cut = cp.spawnSync(process.execPath, [tool, 'unmark', page,
        '1.1.2'], { encoding: 'utf8' });
      t.check(planned.status === 0 && planned.stdout === '1.1.2 ' + page +
              '\n' && cut.status === 0 &&
              fs.readFileSync(page, 'utf8') === off,
      'the workflow\'s two calls: `plan` prints what to unmark, `unmark` ' +
      'writes the page', planned.stdout + planned.stderr + cut.stderr);
    } finally {
      fs.rmSync(docs, { recursive: true, force: true });
    }
  } else {
    t.log.info('release-notes-published.js is develop\'s: not here');
  }

  t.log.info('=== a waiting run gone stale (#2908) ===');
  const P = 'docs/v1.1.0/release-notes.md';
  function pr(n, body, files, oid) {
    log.debug("Entering pr().");
    log.debug("Leaving pr().");
    return { number: n, title: 'PR ' + n, body: body,
      files: (files || []).map(function (f) {
        return { path: f };
      }), mergeCommit: { oid: oid || 'c' + n } };
  }
  const built = pr(1, '## 1.1.1 release note\n\n### X\n\nX.', [P], 'run');
  t.equal(notes.stale({ release: '1.1.1', pagePath: P, exclude: ['run'],
    prs: [built] }).stale.length, 0,
  'the run\'s own commit (the prepare pull request) is not stale');
  t.equal(notes.stale({ release: '1.1.1', pagePath: P, exclude: ['run'],
    prs: [built, pr(2, '## 1.1.x release note\n\n### Y\n\nY.')] })
    .stale.join(), '#2 (PR 2) carries a 1.1.1 release note',
  'a pull request merged after it with a note makes it stale');
  t.equal(notes.stale({ release: '1.1.1', pagePath: P, exclude: [],
    prs: [pr(3, 'x', [P])] }).stale.join(), '#3 (PR 3) changed ' + P,
  'and so does one that changed the line\'s page');
  t.equal(notes.stale({ release: '1.1.1', pagePath: P, exclude: [],
    prs: [pr(4, '## 1.1.x release note\n\nNone (CI)'),
      pr(5, 'CI only.', ['.github/workflows/tests.yml'])] }).stale.length, 0,
  'one saying `None`, and one that only touches CI with no note, do not');
  const staleDir = fs.mkdtempSync(path.join(os.tmpdir(), 'stale-'));
  try {
    const cli = function (prs, exclude) {
      log.debug("Entering cli().");
      fs.writeFileSync(path.join(staleDir, 'prs.json'), JSON.stringify(prs));
      fs.writeFileSync(path.join(staleDir, 'ex.txt'), exclude.join('\n'));
      const got = cp.spawnSync(process.execPath, [path.join(__dirname,
        'tools', 'release-prepare-notes.js'), 'stale', P, '1.1.1',
      path.join(staleDir, 'prs.json'), path.join(staleDir, 'ex.txt')],
      { encoding: 'utf8' });
      log.debug("Leaving cli().");
      return got;
    };
    const no = cli([built, pr(4, '## 1.1.1 release note\n\nNone')], ['run']);
    const yes = cli([built, pr(2, '## 1.1.x release note\n\n### Y\n\nY.')],
      ['run']);
    t.check(no.status === 0 && yes.status === 1 &&
            /STALE[\s\S]*#2 \(PR 2\) carries a 1\.1\.1 release note/
              .test(yes.stdout),
    '`stale` exits 0, and 1 naming the pull request', no.stdout + yes.stdout);
  } finally {
    fs.rmSync(staleDir, { recursive: true, force: true });
  }

  t.log.info('=== a backport owed, by the develop pull request (#2908) ===');
  const frag = { file: 'v1.2.0/7-x.md', body: 'B.\n',
    fields: { title: 'x', kind: 'security', issue: '7', backport: '1.1.x' } };
  function owedBy(prs, developPrs) {
    log.debug("Entering owedBy().");
    log.debug("Leaving owedBy().");
    return notes.gather({ pageText: '# R\n\n## 1.1.0\n\nA.\n',
      pagePath: P, release: '1.1.1', line: '1.1.x', allowOwed: false,
      fragments: [frag], developPrs: developPrs,
      prs: [{ number: 30, title: 'A', body: '## 1.1.x release note\n\n' +
        '### A\n\nA.' }].concat(prs) }).owed.length;
  }
  t.equal(owedBy([{ number: 31, title: 'Port (#7)', body: 'For #7.' }],
    { 'v1.2.0/7-x.md': { pr: 8 } }), 1,
  'a port naming the note\'s ISSUE does not answer it');
  t.equal(owedBy([{ number: 31, title: 'Port', body: 'ports: #8' }],
    { 'v1.2.0/7-x.md': { pr: 8 } }), 0, '`ports: #8` does');
  t.equal(owedBy([{ number: 31, title: 'Port', body: 'ports: #8' }], {}), 1,
          'and a note whose develop pull request is not known is owed');
  t.log.info('=== the section in rcbj\'s format of 2026-12-18 ===');
  const U = 'https://github.com/rcbj/iya-sts/pull/';
  const grouped = '# R\n\n## 1.1.1\n\n### Security\n\n' +
    '#### The debug log keeps no credential ([#15](' + U + '15))\n\nD.\n\n' +
    '### Fixes\n\n#### A remembered browser is recognised again ([#13](' +
    U + '13))\n\nR.\n\n## 1.1.0\n\nold\n';
  function gatherInto(page, prs, fragments, developPrs) {
    log.debug("Entering gatherInto().");
    log.debug("Leaving gatherInto().");
    return notes.gather({ pageText: page, pagePath: P, release: '1.1.1',
      line: '1.1.x', allowOwed: false, fragments: fragments || [],
      developPrs: developPrs || {}, prs: prs });
  }
  const same = gatherInto(grouped, [
    { number: 15, title: 'P', url: U + '15', body: '## 1.1.x release note' +
      '\n\n### Security: the debug log keeps no credential\n\nD.' },
    { number: 13, title: 'P', url: U + '13', body: '## 1.1.x release note' +
      '\n\n### Fixed: a remembered browser is recognised again\n\nR.' },
    { number: 14, title: 'P', url: U + '14', body: '## 1.1.x release note' +
      '\n\n### Fixed: A Remembered Browser Is Recognised Again\n\nR.' }]);
  t.check(same.ok && same.added === 0 && same.text === grouped,
    'a port whose entry is in the grouped section already (by its link, ' +
    'or by its heading without the label, in any case) adds nothing',
    same.report + '\n' + same.problem);
  const placed = gatherInto(grouped, [
    { number: 21, title: 'P', url: U + '21', body: '## 1.1.x release note' +
      '\n\n### Security: a new refusal\n\nS.\n\n#### Upgrading\n\nU.' },
    { number: 22, title: 'P', url: U + '22', body: '## 1.1.x release note' +
      '\n\n### protobufjs 7.7.0\n\nB.\n\n### Fixed: a new fix\n\nF.' }]);
  const heads = placed.text.split('\n').filter(function (l) {
    return /^#{2,5} /.test(l);
  });
  t.equal(heads.join(' | '), '## 1.1.1 | ### Security | ' +
    '#### The debug log keeps no credential ([#15](' + U + '15)) | ' +
    '#### A new refusal ([#21](' + U + '21)) | ##### Upgrading | ' +
    '### Fixes | #### A remembered browser is recognised again ([#13](' +
    U + '13)) | #### A new fix ([#22](' + U + '22)) | ### Dependencies | ' +
    '#### protobufjs 7.7.0 ([#22](' + U + '22)) | ## 1.1.0',
  'a new note goes into its group as a #### entry with its pull request, ' +
  'a group not there yet is made in order, and the rest stays');
  t.check(placed.ok && placed.added === 3 && /\n\nS\.\n\n##### Upgrading/
    .test(placed.text), 'with its body and its sub-heading one level down',
  placed.problem);
  const refused = gatherInto(grouped, [
    { number: 31, title: 'P', url: U + '31', body: '## 1.1.x release note' +
      '\n\n### Something nobody labelled\n\nX.' },
    { number: 32, title: 'P', url: U + '32', body: '## 1.1.x release note' +
      '\n\nA paragraph under no heading.' }]);
  t.check(!refused.ok && refused.unplaced.length === 2 &&
          refused.text === grouped,
    'a note nothing places in a group is refused by name, and the page ' +
    'is left as it was', refused.report);
  const port = gatherInto(grouped, [{ number: 41, title: 'Port',
    url: U + '41', body: 'ports: #40' }], [{ file: 'v1.2.0/9-s.md',
    body: 'Sec.\n', fields: { title: 'a ported refusal', kind: 'security',
      issue: '9', backport: '1.1.x' } }], { 'v1.2.0/9-s.md': { pr: 40 } });
  t.check(port.ok && port.added === 1 && /### Security\n[\s\S]*#### A ported refusal \(\[#41\]\([^)]*\/pull\/41\)\)\n\nSec\.\n\n### Fixes/
    .test(port.text),
  'a develop note a port carried with no note of its own goes into its ' +
  'kind\'s group, with the port\'s pull request', port.text);
  const old = gatherInto('# R\n\n## 1.1.1\n\n### Fixed: a thing\n\nT.\n',
    [{ number: 51, title: 'P', url: U + '51', body: '## 1.1.x release ' +
      'note\n\n### Fixed: another\n\nA.' }]);
  t.check(!old.ok && /not one of its groups/.test(String(old.problem)),
    'a section in the form before 2026-12-18 is refused, not mixed',
    String(old.problem));
  // Metadata (rcbj, 2026-12-19): a `### Metadata:` note, such as #2859's
  // release-line image tags, goes into a group of its own, after
  // Dependencies; a section with none draws no such group.
  t.check(placed.ok && !/^### Metadata/m.test(placed.text),
    'a section with no metadata note draws no Metadata group',
    placed.text);
  const meta = gatherInto(grouped, [
    { number: 61, title: 'P', url: U + '61', body: '## 1.1.x release note' +
      '\n\n### Metadata: release-line image tags\n\nM.' },
    { number: 62, title: 'P', url: U + '62', body: '## 1.1.x release note' +
      '\n\n### protobufjs 7.7.0\n\nB.' }]);
  t.equal(meta.text.split('\n').filter(function (l) {
    return /^#{2,4} /.test(l);
  }).join(' | '), '## 1.1.1 | ### Security | ' +
    '#### The debug log keeps no credential ([#15](' + U + '15)) | ' +
    '### Fixes | #### A remembered browser is recognised again ([#13](' +
    U + '13)) | ### Dependencies | #### protobufjs 7.7.0 ([#62](' + U +
    '62)) | ### Metadata | #### Release-line image tags ([#61](' + U +
    '61)) | ## 1.1.0',
  'a `### Metadata:` note goes into a Metadata group, after Security, ' +
  'Fixes and Dependencies, without its label', meta.problem);
  t.check(meta.ok && meta.added === 2 && /\n\nM\.\n\n## 1\.1\.0/
    .test(meta.text), 'with its body', meta.problem);
  const metaAgain = gatherInto(meta.text, [
    { number: 61, title: 'P', url: U + '61', body: '## 1.1.x release note' +
      '\n\n### Metadata: release-line image tags\n\nM.' }]);
  t.check(metaAgain.ok && metaAgain.added === 0 &&
    metaAgain.text === meta.text,
    'and a metadata note in the section already adds nothing',
    metaAgain.report + '\n' + metaAgain.problem);
  t.equal(notes.groupOfHeading('### metadata: x'), 'Metadata',
    'the label is read in any case');

  t.check(!notes.section('## 1.2.0\n\n{%- for x %}\n## 1.1.0', '1.2.0').ok &&
          !notes.section('## 1.2.0\n\n## 1.1.0', '1.2.0').ok &&
          !notes.section('## 1.1.0\n\nx', '1.2.0').ok &&
          notes.section('## 1.2.0\n\n### A\n\nB\n## 1.1.0', '1.2.0').ok,
  'the section check refuses Liquid, empty and missing, and takes text');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fold-'));
  write(dir, 'v1.2.0/2-b.md', fragment(2, 'fixed', 'Fixed b', '', 'B.'));
  write(dir, 'v1.2.0/1-a.md', fragment(1, 'fixed', 'Fixed a', '', 'A.'));
  write(dir, 'v1.2.0/9-s.md', fragment(9, 'security', 'Sec', '1.1.x', 'S.'));
  write(dir, 'v1.2.0/5-h.md', '---\ntitle: "New thing"\nkind: added\n' +
    'issue: 5\npr: 50\n---\nH.\n\n#### Inside\n\nI.\n');
  write(dir, 'v1.2.0/6-d.md', fragment(6, 'dependency', 'node-forge 1.4.4',
    '', 'D.'));
  const folded = notes.fold('# R\n\n## 1.2.0\n\n' + LOOP + '\n\n## 1.1.0\n' +
    '\nold\n', '1.2.0', dir);
  const hs = folded.ok ? folded.text.split('\n').filter(function (l) {
    return /^#{3,5} /.test(l);
  }) : [];
  t.equal(hs.join(' | '), '### Security | #### Sec | ### New features | ' +
          '#### New thing ([#50](https://github.com/rcbj/iya-sts/pull/50)) | ' +
          '##### Inside | ### Fixes | #### Fixed a | #### Fixed b | ' +
          '### Dependencies | #### node-forge 1.4.4',
  'the fold draws the loop\'s groups (rcbj, 2026-12-18): a ### heading ' +
  'for each kind that has notes, in order; each note a #### heading by ' +
  'issue, ending with its pull request when it names one; a #### in a ' +
  'body drawn as #####');
  t.check(folded.ok && !/\{%|<!--/.test(folded.text) &&
          /## 1\.1\.0\n\nold\n$/.test(folded.text),
  'the fold leaves no Liquid or comment, and the next section as it was',
  folded.ok ? folded.text : folded.problem);
  t.check(hs.indexOf('### Metadata') < 0,
    'the fold draws no Metadata group when no note is metadata');
  write(dir, 'v1.2.0/3-m.md', fragment(3, 'metadata', 'Image tags', '',
    'M.'));
  const foldedMeta = notes.fold('# R\n\n## 1.2.0\n\n' + LOOP +
    '\n\n## 1.1.0\n\nold\n', '1.2.0', dir);
  t.equal((foldedMeta.ok ? foldedMeta.text.split('\n') : []).filter(
    function (l) {
      return /^### /.test(l);
    }).join(' | '), '### Security | ### New features | ### Fixes | ' +
    '### Dependencies | ### Metadata',
  'a metadata note is folded into a Metadata group, after Dependencies ' +
  '(rcbj, 2026-12-19)');
  fs.rmSync(dir, { recursive: true, force: true });
  // The line's page (#2897): docs/vM.N.x/ when the tree has it, the
  // docs/vM.N.0/ a maintenance branch cut before the rename keeps otherwise.
  const pages = fs.mkdtempSync(path.join(os.tmpdir(), 'page-'));
  const cwd = process.cwd();
  try {
    process.chdir(pages);
    write(pages, 'docs/v1.1.0/release-notes.md', '# R\n');
    t.equal(notes.pageOf('1.1.1'), 'docs/v1.1.0/release-notes.md',
            'a branch with only docs/v1.1.0/ is given that page');
    write(pages, 'docs/v1.1.x/release-notes.md', '# R\n');
    t.equal(notes.pageOf('1.1.1'), 'docs/v1.1.x/release-notes.md',
            'docs/v1.1.x/ is taken over docs/v1.1.0/ when both are there');
    t.equal(notes.pageOf('1.3.0'), '', 'a line with no page is refused');
    t.equal(notes.pageOf('1.1'), '', 'what is not M.N.O is refused');
    fs.mkdirSync(path.join(pages, 'docs', 'release-notes'));
    t.equal(notes.pageOf('1.1.1'), 'docs/release-notes/v1.1.1.md',
            'with docs/release-notes/, a release is given its own page ' +
            '(rcbj, 2026-12-18), before it exists');
    t.equal(notes.pageOf('1.3.0'), 'docs/release-notes/v1.3.0.md',
            'a release of any line is');
    t.equal(notes.pageOf('1.1'), '', 'what is not M.N.O is still refused');
    t.check(notes.isNotesPage('docs/v1.1.0/release-notes.md',
      'docs/release-notes/v1.1.1.md') &&
      notes.isNotesPage('docs/release-notes/v1.1.1.md',
        'docs/release-notes/v1.1.1.md') &&
      !notes.isNotesPage('docs/v1.1.x/ldap.md', 'docs/release-notes/v1.1.1.md'),
    'a port that changed a line\'s old page wrote its note, as one that ' +
    'changed the release\'s own page did');
  } finally {
    process.chdir(cwd);
    fs.rmSync(pages, { recursive: true, force: true });
  }
  log.debug("Leaving notesSections().");
}

// A section of COUNT notes in three groups, each note BODY bytes long, as
// the fold writes one (#3112); `heads` are its note headings in its order.
function bigSection(count, body) {
  log.debug("Entering bigSection().");
  const groups = ['Security', 'Fixes', 'Dependencies'];
  const out = [];
  const heads = [];
  groups.forEach(function (g, k) {
    out.push('### ' + g + '\n');
    for (let n = k; n < count; n += groups.length) {
      const h = 'Note ' + n + ' does a thing ([#' + (1000 + n) +
        '](https://github.com/rcbj/iya-sts/pull/' + (1000 + n) + '))';
      heads.push(h);
      out.push('#### ' + h + '\n\n' + 'x'.repeat(body) +
        '\n\n##### Inside\n\nMore.\n');
    }
  });
  log.debug("Leaving bigSection().");
  return { text: out.join('\n').trim(), heads: heads, groups: groups };
}

// The headings of a body, `* ` items, in order.
function itemsOf(text) {
  log.debug("Entering itemsOf().");
  log.debug("Leaving itemsOf().");
  return text.split('\n').filter(function (l) {
    return /^\* /.test(l);
  }).map(function (l) {
    return l.slice(2);
  });
}

// THE BODIES THAT CARRY A SECTION FIT THEIR CEILINGS (#3112): 1.2.0's
// section is 472,848 characters, a GitHub release takes 125,000 and a pull
// request 65,536.
function releaseBodies(t) {
  log.debug("Entering releaseBodies().");
  t.log.info('=== release-prepare-notes.js body (#3112) ===');
  const URL = 'https://rcbj.github.io/iya-sts/release-notes/v1.2.0.html';
  const before = '## Images\n\n| Image | Digest |\n|---|---|\n| a | b |\n\n' +
    '## Release notes\n\n';
  const changelog = '\n## What\'s changed in 1.2.0\n\n* one by @x in ' +
    'https://github.com/rcbj/iya-sts/pull/1\n\n**Full Changelog**: ' +
    'https://github.com/rcbj/iya-sts/compare/v1.1.1...v1.2.0\n';
  const budget = notes.BODY_LIMITS.release.budget;
  t.check(notes.BODY_LIMITS.release.limit === 125000 &&
    notes.BODY_LIMITS['pull-request'].limit === 65536 &&
    Object.keys(notes.BODY_LIMITS).every(function (k) {
      return notes.BODY_LIMITS[k].budget < notes.BODY_LIMITS[k].limit;
    }), 'each ceiling is GitHub\'s, and each budget leaves a margin under it',
  JSON.stringify(notes.BODY_LIMITS));

  const small = bigSection(9, 200);
  const same = notes.fitBody({ before: before, section: small.text,
    after: changelog, afterUrl: 'u', url: URL, budget: budget });
  t.check(same.ok && same.form === 'whole' &&
    same.text === before + small.text + '\n' + changelog,
  'a section that fits is carried byte for byte as before: the table, the ' +
  'section as `section` prints it, the change log',
  same.ok ? same.form : same.problem);

  const big = bigSection(450, 1100);
  t.check(notes.sizeOf(big.text) > notes.BODY_LIMITS.release.limit,
    'the fixture is over a release\'s ceiling', notes.sizeOf(big.text));
  const cut = notes.fitBody({ before: before, section: big.text,
    after: changelog, afterUrl: 'u', url: URL, budget: budget });
  t.check(cut.ok && notes.sizeOf(cut.text) <= budget &&
    cut.form === 'headings' && cut.text.indexOf(before) === 0 &&
    cut.text.indexOf('](' + URL + ')') > 0 &&
    cut.text.slice(-changelog.length) === changelog &&
    cut.text.indexOf('xxxxxxxx') < 0 && cut.text.indexOf('#####') < 0,
  'over the ceiling: the table, a link to the notes page, the headings, ' +
  'the change log, and no body', cut.ok ? cut.form + ' ' +
    notes.sizeOf(cut.text) : cut.problem);
  // The change log's own items are left out: it ends the body.
  const items = cut.ok ?
    itemsOf(cut.text.slice(0, cut.text.length - changelog.length)) : [];
  t.equal(items.join('\n'), big.heads.join('\n'),
    'every heading, with its pull request\'s link, in the section\'s order');
  t.check(cut.ok && big.groups.map(function (g) {
    return cut.text.indexOf('\n### ' + g + '\n');
  }).every(function (at, k, all) {
    return at > 0 && (k === 0 || at > all[k - 1]);
  }), 'under the same group headings, in the same order',
  cut.ok ? cut.text.slice(0, 600) : '');

  const longLog = '\n## What\'s changed in 1.2.0\n\n' +
    '* a change\n'.repeat(15000) + '\n**Full Changelog**: ' +
    'https://github.com/rcbj/iya-sts/compare/v1.1.1...v1.2.0\n';
  const logged = notes.fitBody({ before: before, section: small.text,
    after: longLog, afterUrl: 'https://github.com/rcbj/iya-sts/commits/v1',
    url: URL, budget: budget });
  t.check(logged.ok && logged.form === 'whole, change log linked' &&
    logged.text.indexOf(before + small.text + '\n') === 0 &&
    /## What's changed in 1\.2\.0\n\nThe change log is too long[^\n]*\(https:\/\/github\.com\/rcbj\/iya-sts\/compare\/v1\.1\.1\.\.\.v1\.2\.0\)/
      .test(logged.text) && notes.sizeOf(logged.text) <= budget,
  'a change log that is what does not fit is linked, its Full Changelog ' +
  'comparison, and the section kept whole', logged.ok ? logged.form :
    logged.problem);

  const huge = bigSection(3000, 10);
  const prBudget = notes.BODY_LIMITS['pull-request'].budget;
  const trimmed = notes.fitBody({ before: before, section: huge.text,
    after: '\nPrepared by x.\n', url: URL, budget: prBudget });
  const shown = trimmed.ok ? itemsOf(trimmed.text) : [];
  const more = trimmed.ok ?
    trimmed.text.match(/\n…and ([0-9]+) more notes, on \[the release notes page\]\(([^)]+)\)\.\n/) :
    null;
  t.check(trimmed.ok && trimmed.form === 'headings, cut' &&
    notes.sizeOf(trimmed.text) <= prBudget &&
    shown.length > 100 && shown.length < huge.heads.length &&
    more !== null && Number(more[1]) === huge.heads.length - shown.length &&
    more[2] === URL && /\nPrepared by x\.\n$/.test(trimmed.text),
  'headings over the budget are cut, in order, with a count of the rest ' +
  'and the page that has them; an AFTER with no URL is kept',
  trimmed.ok ? trimmed.form + ' ' + shown.length + ' ' +
    notes.sizeOf(trimmed.text) : trimmed.problem);
  t.equal(shown.join('\n'), huge.heads.slice(0, shown.length).join('\n'),
  'the headings kept are the first ones, in the section\'s order');
  t.check(!notes.fitBody({ before: 'b'.repeat(prBudget), section: 'x',
    after: '', url: URL, budget: prBudget }).ok,
  'a BEFORE that leaves no room is refused rather than overrun');

  t.equal(notes.notesUrlOf('1.2.0', 'rcbj/iya-sts', path.join(ROOT, 'docs')),
    URL, 'the notes page is the site\'s, from docs/_config.yml');
  t.equal(notes.notesUrlOf('1.2', 'rcbj/iya-sts'), '',
    'and a malformed release has none');

  // The command, end to end, as the workflow calls it.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'release-body-'));
  const page = path.join(dir, 'v1.2.0.md');
  fs.writeFileSync(page, '# Release notes\n\n## 1.2.0\n\n' + big.text +
    '\n\n## 1.1.0\n\nOld.\n');
  fs.writeFileSync(path.join(dir, 'before.md'), before);
  fs.writeFileSync(path.join(dir, 'after.md'), changelog);
  const r = cp.spawnSync(process.execPath, [path.join(__dirname, 'tools',
    'release-prepare-notes.js'), 'body', page, '1.2.0', 'release', URL,
  path.join(dir, 'before.md'), path.join(dir, 'after.md'), 'u'],
  { encoding: 'utf8' });
  t.check(r.status === 0 && cut.ok && r.stdout === cut.text &&
    /release body: [0-9]+ bytes of 120000 \(the ceiling is 125000\), headings, 450 of 450 notes/
      .test(r.stderr),
  '`body` prints what fitBody() makes and says how big it is', r.stderr);
  const bad = cp.spawnSync(process.execPath, [path.join(__dirname, 'tools',
    'release-prepare-notes.js'), 'body', page, '1.2.0', 'tweet', URL,
  path.join(dir, 'before.md'), path.join(dir, 'after.md')],
  { encoding: 'utf8' });
  t.check(bad.status === 2, 'an unknown ceiling is a usage error', bad.stderr);
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug("Leaving releaseBodies().");
}

function run(t) {
  log.debug("Entering run().");
  notesSections(t);
  releaseBodies(t);

  t.log.info('=== refused before anything: a LINE that is not one ===');
  ['1.1', 'develop', '1.1.x.y', 'v1.1.x'].forEach(function (bad) {
    const r = cp.spawnSync('bash', [SCRIPT, bad, '--dry-run'],
      { encoding: 'utf8', cwd: os.tmpdir() });
    t.check(r.status !== 0 && /neither main nor a maintenance branch/
      .test(r.stderr), 'the line ' + JSON.stringify(bad) + ' is refused',
    r.stderr);
  });
  const none = cp.spawnSync('bash', [SCRIPT], { encoding: 'utf8' });
  t.check(none.status !== 0 && /usage/.test(none.stderr),
          'no LINE is refused with the usage', none.stderr);

  if (!hasGit()) {
    t.log.warn('NO git HERE (the tests image has none): the sections ' +
               'against a temporary repository are not run. Run this file ' +
               'where git is installed.');
    log.debug("Leaving run(). No git.");
    return;
  }

  t.log.info('=== 1.1.x: the next patch, its notes gathered ===');
  const repo = makeRepo();
  const before = refs(repo);
  const r = prepare(repo, ['1.1.x', '--dry-run'], PRS);
  t.check(r.status === 0, 'a dry run of 1.1.x succeeds', r.err);
  t.check(/^-1\.1\.0\n\+1\.1\.1$/m.test(r.out),
          'VERSION goes from 1.1.0 to 1.1.1');
  t.check(/^\+\+\+ b\/docs\/v1\.1\.0\/release-notes\.md$/m.test(r.out),
          '1.1.x, cut before #2897, keeps its docs/v1.1.0/ page', r.out);
  t.check(/^\+ {2}"version": "1\.1\.1",$/m.test(r.out),
          'package.json follows (--sync-manifests)');
  t.check(/^\+ {2}t\.equal\(raw\.trim\(\), '1\.1\.1',$/m.test(r.out),
          'tests/version.js\'s pin follows');
  const pinDiff = r.out.slice(r.out.indexOf('diff --git a/tests/version.js'))
    .split(/\n(?=diff --git |=== )/)[0];
  t.check(pinDiff.indexOf('+  t.equal') >= 0 &&
          !/^\+.*1\.1\.0/m.test(pinDiff),
  'and no line it writes there names the previous release', pinDiff);
  const DEV = '=== develop\'s page: release/notes-1.1.1 -> develop ===';
  const lineOut = r.out.indexOf(DEV) >= 0 ?
    r.out.slice(0, r.out.indexOf(DEV)) : r.out;
  const devOut = r.out.indexOf(DEV) >= 0 ?
    r.out.slice(r.out.indexOf(DEV)) : '';
  const added = lineOut.split('\n').filter(function (l) {
    return /^\+#{3,4} /.test(l);
  });
  t.equal(added.join(' | '), '+### Security | +#### An approval covers ' +
          'what was shown ([#12](u)) | +### Fixes | +#### A thing is fixed ' +
          '([#10](u))',
  'the section holds the note merged after the tag and the develop note ' +
  'whose port carried none; not the `None` note, not the one before the ' +
  'tag, not develop\'s notes for other lines', r.out);
  t.check(/^\+## 1\.1\.1$/m.test(r.out) &&
          r.out.indexOf('+## 1.1.1') < r.out.indexOf('## 1.1.0'),
  'the `## 1.1.1` section is made above `## 1.1.0`');
  t.check(/#10 \(A 1\.1\.x fix\): note added/.test(r.out),
          'a `## 1.1.x release note` body, the line\'s form, is gathered ' +
          '(#2908)', r.out);
  t.check(/2799-approval-shown\.md \(#2799, .*develop #2801\): ported in #12/
    .test(r.out), 'the develop note is answered by the port naming its ' +
    'develop pull request, `ports: #2801` (#2908)', r.out);
  // #2908: the same section on develop's page of the line, a prerelease.
  const devAdded = devOut.split('\n').filter(function (l) {
    return /^\+(## |#{3,4} |\*Prerelease)/.test(l);
  });
  t.equal(devAdded.join(' | '), '+## 1.1.1 | +' +
          notes.PRERELEASE_MARKER + ' | +### Security | +#### An approval ' +
          'covers what was shown ([#12](u)) | +### Fixes | +#### A thing is ' +
          'fixed ([#10](u))',
  'the develop pull request carries the section, under the prerelease ' +
  'marker (#2908)', devOut);
  t.check(/^\+\+\+ b\/docs\/v1\.1\.x\/release-notes\.md$/m.test(devOut) &&
          devOut.indexOf('+## 1.1.1') < devOut.indexOf(' ## 1.1.0'),
  'on develop\'s docs/v1.1.x/ page, above `## 1.1.0`', devOut);
  t.check(/=== the pull request: release\/notes-1\.1\.1 -> develop ===/
    .test(devOut) && /marked\nas a prerelease/.test(devOut),
  'and its pull request\'s body is printed', devOut);
  t.check(/Prepares release \*\*1\.1\.1\*\* of `1\.1\.x`/.test(r.out) &&
          /one approval/.test(r.out) && /#11 \(CI only\): no note/
    .test(r.out), 'the pull request\'s body is printed, with what merging ' +
    'it starts and what was gathered');
  t.check(!/pr create/.test(r.gh) && /gh pr list --base 1\.1\.x --state merged/
    .test(r.gh), 'the dry run lists the merged pull requests and opens none',
  r.gh);
  nothingLeft(t, repo, before, 'the 1.1.x dry run');

  t.log.info('=== refused: an unclean tree ===');
  fs.writeFileSync(path.join(repo.work, 'stray.txt'), 'x');
  const dirty = prepare(repo, ['1.1.x', '--dry-run'], PRS);
  t.check(dirty.status !== 0 && /not clean/.test(dirty.err),
          'an untracked file refuses', dirty.err);
  fs.unlinkSync(path.join(repo.work, 'stray.txt'));

  t.log.info('=== refused: an empty section ===');
  const empty = prepare(repo, ['1.1.x', '--dry-run'], [PRS[2]]);
  t.check(empty.status !== 0 && /empty/.test(empty.err),
          'no note since the tag refuses', empty.err);

  t.log.info('=== refused: a prepare branch already on origin ===');
  git(repo.work, ['push', '-q', 'origin',
    'origin/1.1.x:refs/heads/release/prepare-1.1.1']);
  const taken = prepare(repo, ['1.1.x', '--dry-run'], PRS);
  t.check(taken.status !== 0 && /already on origin/.test(taken.err),
          'release/prepare-1.1.1 on origin refuses', taken.err);
  git(repo.work, ['push', '-q', 'origin', ':refs/heads/release/prepare-1.1.1']);

  t.log.info('=== refused: a develop notes branch already on origin ===');
  git(repo.work, ['push', '-q', 'origin',
    'origin/develop:refs/heads/release/notes-1.1.1']);
  const takenNotes = prepare(repo, ['1.1.x', '--dry-run'], PRS);
  t.check(takenNotes.status !== 0 &&
          /release\/notes-1\.1\.1 is already on origin/.test(takenNotes.err),
  'release/notes-1.1.1 on origin refuses, as release/prepare does (#2908)',
  takenNotes.err);
  git(repo.work, ['push', '-q', 'origin', ':refs/heads/release/notes-1.1.1']);

  t.log.info('=== main: develop merged, its loop folded ===');
  const before2 = refs(repo);
  const m = prepare(repo, ['main', '--dry-run'], []);
  t.check(m.status === 0, 'a dry run of main succeeds', m.err);
  t.check(/^-1\.1\.0\n\+1\.2\.0$/m.test(m.out) || /the merge of develop/
    .test(m.out), 'VERSION is develop\'s 1.2.0 (by the merge)');
  const mh = m.out.split('\n').filter(function (l) {
    return /^\+#{3,4} /.test(l);
  });
  t.equal(mh.join(' | '), '+### Security | +#### An approval covers what ' +
          'was shown | +### Behaviour changes | +#### A default changed | ' +
          '+### New features | +#### A new thing',
  'the loop is folded into the notes, by kind', m.out);
  t.check(/^\+\+\+ b\/docs\/v1\.2\.x\/release-notes\.md$/m.test(m.out),
          'develop\'s page is its docs/v1.2.x/ (#2897)', m.out);
  t.check(/^deleted file mode/m.test(m.out) &&
          /_release_notes\/v1\.2\.0\/2700-new-thing\.md/.test(m.out),
  'the fragments folder is removed with the fold');
  t.check(/merge of `develop` into `main`/.test(m.out),
          'the body says the pull request is the develop -> main merge');
  nothingLeft(t, repo, before2, 'the main dry run');

  t.log.info('=== refused: main below the newest release line ===');
  git(repo.work, ['push', '-q', 'origin', 'origin/main:refs/tags/v1.3.0']);
  const below = prepare(repo, ['main', '--dry-run'], []);
  t.check(below.status !== 0 &&
          /below the newest release line 1\.3/.test(below.err),
          'v1.3.0 on origin refuses main\'s 1.2.0 (release-number.js ' +
          '--main)', below.err);
  git(repo.work, ['push', '-q', 'origin', ':refs/tags/v1.3.0']);

  t.log.info('=== refused: a release whose tag exists ===');
  git(repo.work, ['push', '-q', 'origin', 'origin/develop:refs/tags/v1.2.0']);
  const tagged = prepare(repo, ['main', '--dry-run'], []);
  t.check(tagged.status !== 0 && /v1\.2\.0 already exists/.test(tagged.err),
          'v1.2.0 on origin refuses main\'s 1.2.0', tagged.err);
  fs.rmSync(repo.dir, { recursive: true, force: true });

  t.log.info('=== a backport owed ===');
  const owedRepo = makeRepo({ owed: true, direct: true });
  const owed = prepare(owedRepo, ['1.1.x', '--dry-run'],
    PRS.concat([UNRELATED]));
  t.check(owed.status !== 0 && /OWED/.test(owed.err) &&
          /2805-owed-fix\.md \(#2805, [^)]*\): no pull request merged into 1\.1\.x names its develop pull request #2806/
            .test(owed.err),
  'a develop note naming 1.1.x refuses, and is named, though a merged ' +
  'pull request names its ISSUE: only its develop pull request answers ' +
  'it (#2908)', owed.err);
  t.check(/2810-direct\.md \(#2810, [^)]*\): its develop pull request is not known/
    .test(owed.err),
  'a note whose develop pull request cannot be found is OWED, and says why',
  owed.err);
  t.check(!/2799-approval-shown\.md[^\n]*OWED|\* v1\.2\.0\/2799/
    .test(owed.err.split('OWED')[1] || ''),
  'the note `ports: #2801` answers is not among them', owed.err);
  const allowed = prepare(owedRepo, ['1.1.x', '--dry-run', '--allow-owed'],
    PRS.concat([UNRELATED]));
  t.check(allowed.status === 0 && /OWED/.test(allowed.out) &&
          !/Not yet ported/.test(allowed.out),
  '--allow-owed prepares it, lists the owed note in the body and does not ' +
  'add its text', allowed.err);
  const ported = prepare(owedRepo, ['1.1.x', '--dry-run', '--allow-owed'],
    PRS.concat([UNRELATED, { number: 14, title: 'The owed fix, ported',
      mergedAt: '2026-12-13T00:00:00Z', url: 'u', files: [],
      body: 'ports: #2806\n' }]));
  t.check(ported.status === 0 && /2805-owed-fix\.md[^\n]*ported in #14/
    .test(ported.out) && !/2805-owed-fix\.md[^\n]*: no pull request/
    .test(ported.out),
  '`ports: #2806` answers it', ported.out);
  fs.rmSync(owedRepo.dir, { recursive: true, force: true });

  t.log.info('=== refused: a note for a patch already released ===');
  const later = makeRepo({ released: true });
  // #2801's port, merged before v1.1.1: released, so answered, not owed.
  const early = Object.assign({}, PRS[3], { mergedAt: '2026-12-09T00:00:00Z' });
  const late = [
    early,
    { number: 20, title: 'Written for 1.1.1', mergedAt: '2026-12-15T00:00:00Z',
      url: 'u', files: [], body: '## 1.1.1 release note\n\n### Late\n\nL.' },
    { number: 21, title: 'Written for the line',
      mergedAt: '2026-12-15T00:00:00Z', url: 'u', files: [],
      body: '## 1.1.x release note\n\n### Fixed: On time\n\nO.' }
  ];
  const before3 = refs(later);
  const lateR = prepare(later, ['1.1.x', '--dry-run'], late);
  t.check(lateR.status !== 0 && /REFUSED: a release note for another patch/
    .test(lateR.err) && /#20 \(Written for 1\.1\.1\): `## 1\.1\.1 release note`/
    .test(lateR.err) && /## 1\.1\.x release note/.test(lateR.err),
  'preparing 1.1.2 after v1.1.1, a merged `## 1.1.1 release note` refuses ' +
  'and names the pull request and the line\'s form (#2908)', lateR.err);
  const lineOnly = prepare(later, ['1.1.x', '--dry-run'], [early, late[2]]);
  t.check(lineOnly.status === 0 && /^\+## 1\.1\.2$/m.test(lineOnly.out) &&
          /^\+#### On time \(\[#21\]/m.test(lineOnly.out),
  'and the line\'s form alone prepares 1.1.2 with it', lineOnly.err);
  t.check(/2799-approval-shown\.md[^\n]*ported in #12, before the last release tag/
    .test(lineOnly.out) && !/^\+### Security: An approval/m.test(lineOnly.out),
  'a port released in 1.1.1 answers its develop note for 1.1.2, which ' +
  'neither owes it nor repeats it', lineOnly.out);
  nothingLeft(t, later, before3, 'the 1.1.2 dry runs');
  fs.rmSync(later.dir, { recursive: true, force: true });

  t.log.info('=== every release its own page (rcbj, 2026-12-18) ===');
  const own = makeRepo({ pages: true });
  const before4 = refs(own);
  const o = prepare(own, ['1.1.x', '--dry-run'], PRS);
  t.check(o.status === 0, 'a dry run of 1.1.x with release pages succeeds',
    o.err);
  const oLine = o.out.indexOf(DEV) >= 0 ? o.out.slice(0, o.out.indexOf(DEV)) :
    o.out;
  const oDev = o.out.indexOf(DEV) >= 0 ? o.out.slice(o.out.indexOf(DEV)) : '';
  t.check(/^\+\+\+ b\/docs\/release-notes\/v1\.1\.1\.md$/m.test(oLine) &&
    /^new file mode/m.test(oLine) && !/docs\/v1\.1\.0\/release-notes/
      .test(oLine) && /^\+release_order: 1001001$/m.test(oLine) &&
    /^\+## 1\.1\.1$/m.test(oLine),
  'the patch gets a page of its own, made with its front matter, and the ' +
  'line\'s old page is left alone', oLine);
  t.check(/^\+\+\+ b\/docs\/release-notes\/v1\.1\.1\.md$/m.test(oDev) &&
    oDev.indexOf('+' + notes.PRERELEASE_MARKER) >= 0 &&
    !/docs\/v1\.1\.x\/release-notes/.test(oDev),
  'and develop gets the same page, marked as a prerelease', oDev);
  const om = prepare(own, ['main', '--dry-run'], []);
  t.check(om.status === 0 &&
    /^\+\+\+ b\/docs\/release-notes\/v1\.2\.0\.md$/m.test(om.out) &&
    /^\+See \[it\]\(\.\.\/v1\.2\.x\/ldap\.md#it\)\.$/m.test(om.out),
  'main folds 1.2.0\'s own page, each note\'s link pointed at its line\'s ' +
  'pages', om.err + om.out);
  nothingLeft(t, own, before4, 'the release-page dry runs');
  fs.rmSync(own.dir, { recursive: true, force: true });

  t.log.info('=== a section over a pull request\'s ceiling (#3112) ===');
  const big = makeRepo({ pages: true, big: true });
  const before5 = refs(big);
  const b = prepare(big, ['main', '--dry-run'], []);
  const PR = '=== the pull request: ';
  const bBody = b.out.indexOf(PR) >= 0 ?
    b.out.slice(b.out.indexOf('\n', b.out.indexOf(PR)) + 1) : '';
  t.check(b.status === 0 && /^\+y{1000}$/m.test(b.out),
    'the page still gets every note whole', b.err);
  t.check(bBody.length < 65536 && notes.sizeOf(bBody) <=
    notes.BODY_LIMITS['pull-request'].budget + 40 &&
    bBody.indexOf('](https://github.com/rcbj/iya-sts/blob/' +
      'release/prepare-1.2.0/docs/release-notes/v1.2.0.md)') > 0 &&
    bBody.indexOf('yyyyyyyy') < 0 &&
    /^\* Big note 0 \(\[#4000\]\(https:\/\/github\.com\/rcbj\/iya-sts\/pull\/4000\)\)$/m
      .test(bBody) &&
    /\n<\/details>\n\nPrepared by `tests\/tools\/prepare-release\.sh main`\.\n$/
      .test(bBody),
  'the pull request\'s body fits, links the page on the branch, and keeps ' +
  'each note\'s heading and link, without the bodies', b.err + '\n' +
    bBody.length + '\n' + bBody.slice(0, 1500));
  t.equal(bBody.split('\n').filter(function (l) {
    return /^\* Big note /.test(l);
  }).length, 90, 'all ninety headings are there');
  nothingLeft(t, big, before5, 'the oversized dry run');
  fs.rmSync(big.dir, { recursive: true, force: true });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'prepare_release',
  describe: 'prepare-release.sh --dry-run against a temporary repository: ' +
            'the version, the notes, the refusals, and nothing pushed',
  run: run
};
