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
//   And `tests/tools/release-prepare-notes.js` directly: the fold's order,
//   a body note's bounds, and the section check.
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
function makeRepo(withOwed) {
  log.debug("Entering makeRepo().");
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
  git(seed, ['add', '-A']);
  git(seed, ['commit', '-q', '-m', 'v1.1.0'], at('2026-11-20T07:00:00Z'));
  git(seed, ['tag', 'v1.1.0']);
  git(seed, ['branch', '1.1.x']);
  git(seed, ['switch', '-q', '-c', 'develop']);
  write(seed, 'VERSION', '1.2.0\n');
  write(seed, 'docs/v1.2.x/release-notes.md', '---\ntitle: Release notes\n' +
    '---\n\n# Release notes\n\n## 1.2.0\n\n' + LOOP + '\n\n## 1.1.0\n\n' +
    'The first.\n');
  write(seed, 'docs/_release_notes/v1.2.0/2799-approval-shown.md',
    fragment(2799, 'security', 'An approval covers what was shown', '1.1.x',
      'Approve what you saw.'));
  write(seed, 'docs/_release_notes/v1.2.0/2700-new-thing.md',
    fragment(2700, 'added', 'A new thing', '', 'It is new.'));
  write(seed, 'docs/_release_notes/v1.2.0/2600-changed-default.md',
    fragment(2600, 'behaviour-change', 'A default changed', '',
      'It changed.'));
  if (withOwed) {
    write(seed, 'docs/_release_notes/v1.2.0/2801-owed-fix.md',
      fragment(2801, 'security', 'A fix not yet ported', '1.1.x',
        'Owed.'));
  }
  git(seed, ['add', '-A']);
  git(seed, ['commit', '-q', '-m', 'develop 1.2.0'],
    at('2026-12-01T00:00:00Z'));
  git(seed, ['switch', '-q', '1.1.x']);
  write(seed, 'fix.txt', 'a fix\n');
  git(seed, ['add', '-A']);
  git(seed, ['commit', '-q', '-m', 'a 1.1.x fix'], at('2026-12-10T00:00:00Z'));
  git(seed, ['remote', 'add', 'origin', origin]);
  git(seed, ['push', '-q', 'origin', 'main', 'develop', '1.1.x', 'v1.1.0']);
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
  { number: 10, title: 'A 1.1.x fix', mergedAt: '2026-12-10T00:00:00Z',
    url: 'u', files: [{ path: 'fix.txt' }],
    body: 'Fixes it.\n\n## 1.1.1 release note\n\n### A thing is fixed\n\n' +
      'Text of the fix.\n\n🤖 Generated with [Claude Code](x)\n' },
  { number: 11, title: 'CI only', mergedAt: '2026-12-11T00:00:00Z',
    url: 'u', files: [],
    body: '## 1.1.1 release note\n\nNone (release tooling)\n' },
  { number: 12, title: 'Approval covers what was shown (#2799, 1.1.x)',
    mergedAt: '2026-12-12T00:00:00Z', url: 'u', files: [], body: 'Port.' }
];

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
  t.check(!notes.section('## 1.2.0\n\n{%- for x %}\n## 1.1.0', '1.2.0').ok &&
          !notes.section('## 1.2.0\n\n## 1.1.0', '1.2.0').ok &&
          !notes.section('## 1.1.0\n\nx', '1.2.0').ok &&
          notes.section('## 1.2.0\n\n### A\n\nB\n## 1.1.0', '1.2.0').ok,
  'the section check refuses Liquid, empty and missing, and takes text');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fold-'));
  write(dir, 'v1.2.0/2-b.md', fragment(2, 'fixed', 'Fixed b', '', 'B.'));
  write(dir, 'v1.2.0/1-a.md', fragment(1, 'fixed', 'Fixed a', '', 'A.'));
  write(dir, 'v1.2.0/9-s.md', fragment(9, 'security', 'Sec', '1.1.x', 'S.'));
  write(dir, 'v1.2.0/5-h.md', '---\ntitle: "x"\nkind: added\nissue: 5\n' +
    'heading: "Own heading"\n---\nH.\n');
  const folded = notes.fold('# R\n\n## 1.2.0\n\n' + LOOP + '\n\n## 1.1.0\n' +
    '\nold\n', '1.2.0', dir);
  const hs = folded.ok ? folded.text.split('\n').filter(function (l) {
    return /^### /.test(l);
  }) : [];
  t.equal(hs.join(' | '), '### Security: Sec | ### Own heading | ' +
          '### Fixed: Fixed a | ### Fixed: Fixed b',
  'the fold draws the loop\'s order: by kind, then by issue, a heading ' +
  'that is given replacing the drawn one');
  t.check(folded.ok && !/\{%|<!--/.test(folded.text) &&
          /## 1\.1\.0\n\nold\n$/.test(folded.text),
  'the fold leaves no Liquid or comment, and the next section as it was',
  folded.ok ? folded.text : folded.problem);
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
  } finally {
    process.chdir(cwd);
    fs.rmSync(pages, { recursive: true, force: true });
  }
  log.debug("Leaving notesSections().");
}

function run(t) {
  log.debug("Entering run().");
  notesSections(t);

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
  const repo = makeRepo(false);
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
  const added = r.out.split('\n').filter(function (l) {
    return /^\+### /.test(l);
  });
  t.equal(added.join(' | '), '+### A thing is fixed | ' +
          '+### Security: An approval covers what was shown',
  'the section holds the note merged after the tag and the develop note ' +
  'whose port carried none; not the `None` note, not the one before the ' +
  'tag, not develop\'s notes for other lines', r.out);
  t.check(/^\+## 1\.1\.1$/m.test(r.out) &&
          r.out.indexOf('+## 1.1.1') < r.out.indexOf('## 1.1.0'),
  'the `## 1.1.1` section is made above `## 1.1.0`');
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

  t.log.info('=== main: develop merged, its loop folded ===');
  const before2 = refs(repo);
  const m = prepare(repo, ['main', '--dry-run'], []);
  t.check(m.status === 0, 'a dry run of main succeeds', m.err);
  t.check(/^-1\.1\.0\n\+1\.2\.0$/m.test(m.out) || /the merge of develop/
    .test(m.out), 'VERSION is develop\'s 1.2.0 (by the merge)');
  const mh = m.out.split('\n').filter(function (l) {
    return /^\+### /.test(l);
  });
  t.equal(mh.join(' | '), '+### Behaviour change: A default changed | ' +
          '+### Security: An approval covers what was shown | ' +
          '+### New: A new thing',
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
  const owedRepo = makeRepo(true);
  const owed = prepare(owedRepo, ['1.1.x', '--dry-run'], PRS);
  t.check(owed.status !== 0 && /OWED/.test(owed.err) &&
          /2801-owed-fix\.md/.test(owed.err),
  'a develop note naming 1.1.x with no merged port refuses, and names it',
  owed.err);
  const allowed = prepare(owedRepo, ['1.1.x', '--dry-run', '--allow-owed'],
    PRS);
  t.check(allowed.status === 0 && /OWED/.test(allowed.out) &&
          !/Not yet ported/.test(allowed.out),
  '--allow-owed prepares it, lists the owed note in the body and does not ' +
  'add its text', allowed.err);
  fs.rmSync(owedRepo.dir, { recursive: true, force: true });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'prepare_release',
  describe: 'prepare-release.sh --dry-run against a temporary repository: ' +
            'the version, the notes, the refusals, and nothing pushed',
  run: run
};
