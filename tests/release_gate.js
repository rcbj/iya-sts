// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release_gate.js
//
// ===========================================================================
// NOTHING IRREVERSIBLE HAPPENS FOR A RELEASE WITHOUT AN APPROVAL (#2806,
// rcbj 2026-12-17: "since we can't undo a release on several platforms,
// let's have control gates").
//
// A repository environment `release` holds a job until its required
// reviewer approves it. This holds, for the two workflows on the release
// path (.github/workflows/build-container.yml and release-published.yml):
//
//   1. every job with a step that pushes an image or a registry tag, makes
//      or moves a git tag, or creates or edits a GitHub release, declares
//      `environment: release`;
//   2. the ONE exception is build-container.yml's `candidate` job, which
//      must never wait (a release candidate publishes no release and moves
//      no release or floating tag): it has no environment, and its `if`
//      admits a candidate and nothing else;
//   3. the `build` job, which every develop and maintenance push runs,
//      publishes nothing at all, and the `release` job's `if` never admits
//      a candidate;
//   4. the checks find what they are for: a workflow with the environment
//      line removed, a push added to `build`, or `candidate` widened, is
//      reported.
//
// Comments are left out before a step is read, so prose that NAMES a push
// is not one. The patterns are the commands the workflows use and the
// subcommands of tests/tools/publish-images.sh that do any of those things.
//
// WHY IN PROCESS: it reads files of the repository; nothing runs. GitHub
// enforces the environment; this keeps a job from being added outside it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'release_gate',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const BUILD = '.github/workflows/build-container.yml';
const PUBLISHED = '.github/workflows/release-published.yml';

// What a release cannot take back.
const IRREVERSIBLE = [
  /\bdocker\s+push\b/,
  /\bimagetools\s+create\b/,
  /\boras\s+push\b/,
  /\bgh\s+release\s+(create|edit|upload|delete)\b/,
  /git\/refs/,
  /\bgit\s+push\b/,
  /\bgit\s+tag\b/,
  /publish-images\.sh\s+(push|git-tag|artifacthub)\b/,
  /uses:\s*docker\/build-push-action[\s\S]*?\n\s+push:\s*true/
];

const CANDIDATE_IF = "${{ needs.build.outputs.kind == 'candidate' }}";

function read(rel) {
  log.debug("Entering read().");
  log.debug("Leaving read().");
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

/**
 * Splits a workflow into its jobs: name -> the job's lines, comments out.
 */
function jobsOf(text) {
  log.debug("Entering jobsOf().");
  const lines = text.split('\n');
  const start = lines.indexOf('jobs:');
  const jobs = {};
  let name = null;
  for (let i = start + 1; start >= 0 && i < lines.length; i++) {
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(lines[i]);
    if (m) {
      name = m[1];
      jobs[name] = [];
      continue;
    }
    if (name && !/^\s*#/.test(lines[i])) {
      jobs[name].push(lines[i]);
    }
  }
  log.debug("Leaving jobsOf().");
  return jobs;
}

/**
 * The job's `if`, folded onto one line.
 */
function ifOf(jobLines) {
  log.debug("Entering ifOf().");
  const at = jobLines.findIndex(function (l) {
    return /^ {4}if:/.test(l);
  });
  if (at < 0) {
    log.debug("Leaving ifOf(). None.");
    return '';
  }
  const parts = [jobLines[at].replace(/^ {4}if:\s*(>-)?\s*/, '')];
  for (let i = at + 1; i < jobLines.length && /^ {6,}\S/.test(jobLines[i]);
       i++) {
    parts.push(jobLines[i].trim());
  }
  log.debug("Leaving ifOf().");
  return parts.join(' ').replace(/\s+/g, ' ').trim();
}

/**
 * Every finding against the rule, for one workflow's text.
 */
function findings(rel, text) {
  log.debug("Entering findings().");
  const out = [];
  const jobs = jobsOf(text);
  Object.keys(jobs).forEach(function (name) {
    const body = jobs[name].join('\n');
    const gated = /^ {4}environment:\s*release\s*$/m.test(body);
    const risky = IRREVERSIBLE.filter(function (re) {
      return re.test(body);
    }).map(String);
    const isCandidate = rel === BUILD && name === 'candidate';
    if (isCandidate) {
      if (/^ {4}environment:/m.test(body)) {
        out.push(rel + ': `candidate` must not wait for an approval');
      }
      if (ifOf(jobs[name]) !== CANDIDATE_IF) {
        out.push(rel + ': `candidate`\'s if is "' + ifOf(jobs[name]) +
                 '", not exactly a candidate\'s');
      }
      return;
    }
    if (risky.length && !gated) {
      out.push(rel + ': job `' + name + '` ' + risky.join(', ') +
               ' without `environment: release`');
    }
    if (rel === BUILD && name === 'build' && risky.length) {
      out.push(rel + ': `build` publishes (' + risky.join(', ') + ')');
    }
    if (rel === BUILD && name === 'release' &&
        /candidate/.test(ifOf(jobs[name]))) {
      out.push(rel + ': `release`\'s if admits a candidate');
    }
  });
  log.debug("Leaving findings().");
  return out;
}

function run(t) {
  log.debug("Entering run().");
  t.log.info('=== the two workflows on the release path ===');
  const build = read(BUILD);
  const published = read(PUBLISHED);
  const buildJobs = jobsOf(build);
  t.check(['build', 'release', 'candidate'].every(function (j) {
    return buildJobs[j];
  }), BUILD + ' has its build, release and candidate jobs',
  Object.keys(buildJobs).join(', '));
  t.check(/^ {4}environment:\s*release\s*$/m.test(
    (buildJobs.release || []).join('\n')),
  'the `release` job declares environment: release');
  t.check(/^ {4}environment:\s*release\s*$/m.test(
    (jobsOf(published).floats || []).join('\n')),
  'the job that moves M.N and latest declares environment: release');
  const found = findings(BUILD, build).concat(findings(PUBLISHED, published));
  t.check(found.length === 0,
          'every job that pushes, tags or makes a release waits for the ' +
          'release environment, the candidate job excepted and held to ' +
          'candidates, and `build` publishes nothing', found.join('; '));

  t.log.info('=== the checks can fail ===');
  const ungated = build.replace(/^ {4}environment:\s*release\s*\n/m, '');
  t.check(findings(BUILD, ungated).some(function (f) {
    return /job `release`.*without/.test(f);
  }), 'a release job without the environment is reported');
  const pushing = build.replace(/(\n {2}build:\n)/,
    '$1    # pushes\n    steps-x: |\n      docker push x\n');
  t.check(findings(BUILD, pushing).some(function (f) {
    return /`build` publishes/.test(f);
  }), 'a push in `build` is reported');
  const widened = build.replace(CANDIDATE_IF,
    "${{ needs.build.outputs.kind == 'candidate' || true }}");
  t.check(findings(BUILD, widened).some(function (f) {
    return /candidate`'s if/.test(f);
  }), 'a `candidate` job admitting more than a candidate is reported');
  const unfloated = published.replace(/^ {4}environment:\s*release\s*\n/m,
    '');
  t.check(findings(PUBLISHED, unfloated).some(function (f) {
    return /job `floats`/.test(f);
  }), 'the floating-tag job without the environment is reported');
  t.check(findings(BUILD,
    'jobs:\n  x:\n    steps:\n      # docker push is only named here\n')
    .length === 0, 'a comment naming a push is not a push');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'release_gate',
  describe: 'every step that pushes, tags or makes a release runs behind ' +
            'the `release` environment; candidates and develop never wait',
  run: run
};
