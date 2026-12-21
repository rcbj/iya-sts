#!/usr/bin/env node
// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release-start.js
//
// ---------------------------------------------------------------------------
// DOES THIS RUN START A RELEASE? (#2806; the merger's review of #2885)
//
//   node tests/tools/release-start.js
//
// is the WHOLE of build-container.yml's first job, `starts`, and that job's
// answer decides two things: whether the run is a release, and the build
// job's concurrency group (`release-<branch>` for a release, a group of its
// own run otherwise). Only a run that starts a release joins its line's
// group, so an ordinary push can never cancel a waiting release run (GitHub
// keeps one pending run per group) and never waits behind one.
//
// It reads the event from the environment (EVENT, REF, REF_NAME, BEFORE,
// SHA, TICKED: the `candidate` input), VERSION from the checkout, the
// push's diff from git (fetching BEFORE alone, the checkout being shallow)
// and the tags from `git ls-remote`. It writes `starts=true|false` to
// $GITHUB_OUTPUT, or prints `::error::` and exits 1. The rule is decide(),
// held by tests/release_start.js; tests/release_gate.js holds that the job
// runs this and nothing else.
//
// THE RULE:
//   1. A dispatch on main with `candidate` ticked is REFUSED: a dispatch on
//      main is its release fallback, and a candidate is never main's.
//   2. Only `main` and `M.N.x` release; a candidate dispatch never does.
//   3. A push starts one only when its diff changes VERSION; a dispatch
//      always asks.
//   4. VERSION must be M.N.O, and on main its line must not be BELOW the
//      newest release line any tag names (release-number.js's rule 5):
//      refused, since lowering main's VERSION to an untagged 1.1.9 would
//      race 1.1.x for line 1.1.
//   5. v<VERSION> must not exist: a push finds it and only builds (with a
//      notice); a dispatch is refused, saying what to do instead.
//
// A LEAF beside release-number.js, which it uses; node's own modules only,
// because it runs before any install.
// ---------------------------------------------------------------------------

const fs = require('fs');
const cp = require('child_process');
const releaseNumber = require('./release-number.js');

var LOG_TAG = '[release-start]';
var log = {
  debug: function (..._args) {
  },
  info: function (...args) {
    console.error(LOG_TAG, ...args);
  }
};

const MAIN = 'refs/heads/main';
const LINE_BRANCH = /^[0-9]+\.[0-9]+\.x$/;
const RELEASE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

/**
 * The rule in this file's header.
 * @param {{ event: string, ref: string, refName: string, ticked: boolean,
 *   changed: boolean, written: string,
 *   tags: { name: string, sha: string }[] }} input
 * @returns {{ ok: true, starts: boolean, why: string } |
 *   { ok: false, problem: string }}
 */
function decide(input) {
  log.debug('Entering decide().');
  const dispatch = input.event === 'workflow_dispatch';
  const onMain = input.ref === MAIN;
  if (dispatch && input.ticked && onMain) {
    log.debug('Leaving decide(). Candidate on main.');
    return { ok: false, problem: 'a candidate is not published from main; ' +
      'a dispatch on main starts its release. Nothing was built.' };
  }
  if (dispatch && input.ticked) {
    log.debug('Leaving decide(). Candidate.');
    return { ok: true, starts: false, why: 'a candidate' };
  }
  const releases = onMain || (/^refs\/heads\//.test(input.ref) &&
    input.ref === 'refs/heads/' + input.refName &&
    LINE_BRANCH.test(input.refName));
  if (!releases) {
    log.debug('Leaving decide(). Not a release branch.');
    return { ok: true, starts: false, why: input.ref + ' never releases' };
  }
  if (!dispatch && !(input.event === 'push' && input.changed)) {
    log.debug('Leaving decide(). VERSION unchanged.');
    return { ok: true, starts: false, why: 'the push does not change VERSION' };
  }
  const written = String(input.written || '').trim();
  if (!RELEASE.test(written)) {
    log.debug('Leaving decide(). VERSION malformed.');
    return { ok: false, problem: 'VERSION is "' + written + '", not M.N.O.' };
  }
  if (onMain) {
    const below = releaseNumber.belowNewestLine(written, input.tags);
    if (below) {
      log.debug('Leaving decide(). Below the newest line.');
      return { ok: false, problem: below + '. Nothing was built.' };
    }
  }
  const tagged = (input.tags || []).some(function (t) {
    return t.name === 'v' + written;
  });
  if (tagged && dispatch) {
    log.debug('Leaving decide(). Dispatch of a released version.');
    return { ok: false, problem: 'v' + written + ' already exists: ' +
      written + ' is released, and nothing was built. To finish a failed ' +
      'publish use Re-run failed jobs on its run; to move M.N or latest, ' +
      'release-published.yml; to release again, set VERSION to the next ' +
      'release (prepare-release.sh).' };
  }
  if (tagged) {
    log.debug('Leaving decide(). Push of a released version.');
    return { ok: true, starts: false, why: 'VERSION changed to ' + written +
      ', which is already tagged v' + written + ': built and checked only' };
  }
  log.debug('Leaving decide(). Starts.');
  return { ok: true, starts: true, why: 'release ' + written +
    (dispatch ? ' (dispatched)' : ' (VERSION changed)') };
}

/**
 * Runs git and returns its stdout, or throws with its stderr.
 * @param {string[]} args - git's arguments
 * @returns {string}
 */
function git(args) {
  log.debug('Entering git().');
  const r = cp.spawnSync('git', args, { encoding: 'utf8' });
  if (r.status !== 0) {
    log.debug('Leaving git(). Failed.');
    throw new Error('git ' + args.join(' ') + ': ' +
      String(r.stderr || r.error || '').trim());
  }
  log.debug('Leaving git().');
  return r.stdout;
}

/**
 * The command line: the workflow's environment in, `starts=` out.
 * @param {NodeJS.ProcessEnv} env - the environment
 * @returns {number} the exit status
 */
function main(env) {
  log.debug('Entering main().');
  const event = env.EVENT || '';
  const before = env.BEFORE || '';
  const sha = env.SHA || '';
  let changed = false;
  let written = '';
  let tags = [];
  try {
    written = fs.readFileSync('VERSION', 'utf8');
    if (event === 'push' && before && !/^0+$/.test(before)) {
      git(['fetch', '-q', '--depth=1', 'origin', before]);
      changed = git(['diff', '--name-only', before, sha, '--', 'VERSION'])
        .trim() === 'VERSION';
    }
    tags = releaseNumber.parseLsRemote(
      git(['ls-remote', '--tags', 'origin', 'refs/tags/v*']));
  } catch (e) {
    log.debug('Caught in main(): ' + ((e && e.message) || e));
    console.log('::error::' + ((e && e.message) || e));
    log.debug('Leaving main(). Could not read.');
    return 1;
  }
  const d = decide({ event: event, ref: env.REF || '',
    refName: env.REF_NAME || '', ticked: env.TICKED === 'true',
    changed: changed, written: written, tags: tags });
  if (!d.ok) {
    console.log('::error::' + d.problem);
    log.debug('Leaving main(). Refused.');
    return 1;
  }
  if (/already tagged/.test(d.why)) {
    console.log('::notice::' + d.why + '.');
  }
  fs.appendFileSync(env.GITHUB_OUTPUT || '/dev/null',
    'starts=' + d.starts + '\n');
  console.log('This run starts a release: ' + d.starts + ' (' + d.why + ').');
  log.debug('Leaving main().');
  return 0;
}

module.exports = { decide, main };

if (require.main === module) {
  process.exitCode = main(process.env);
}
