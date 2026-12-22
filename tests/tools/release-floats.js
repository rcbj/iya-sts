#!/usr/bin/env node
// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release-floats.js
//
// ---------------------------------------------------------------------------
// WHICH FLOATING IMAGE TAGS A PUBLISHED RELEASE MAY MOVE, AND WHICH LINES A
// MAINTENANCE BRANCH MAY RELEASE (#2806, rcbj 2026-12-17).
//
//   gh api --paginate "repos/<owner>/<repo>/releases" \
//       --jq '.[] | select(.draft == false and .prerelease == false)
//             | .tag_name' |
//     node tests/tools/release-floats.js --release M.N.O \
//       [--current-latest M.N.O[.<build>]] [--current-line M.N.O[.<build>]]
//
// prints two lines on stdout, in the form `$GITHUB_OUTPUT` takes, and
// nothing else:
//
//   latest=true|false   may this release move `latest`
//   line=true|false     may it move `M.N`, its own line's floating tag
//
//   node tests/tools/release-floats.js --line M.N --main-version X.Y.Z \
//       --develop-version A.B.C
//
// prints `allowed=true` and exits 0 when maintenance line M.N may release
// beside main's VERSION X.Y.Z and develop's A.B.C (rule 6), and prints
// `allowed=false` and exits 1 otherwise, a missing or malformed version
// included.
//
//   node tests/tools/release-floats.js --main-release M.N.O
//
// prints `allowed=true` and exits 0 when main may release M.N.O: when
// origin has no maintenance branch `M.N.x` (rule 6's main-side half). It
// asks `git ls-remote --heads origin refs/heads/M.N.x` itself, from the
// checkout it runs in, and prints `allowed=false` and exits 1 when the
// branch is there, when git fails, or when its answer is not ls-remote's.
//
//   node tests/tools/release-floats.js --point M.N.O.<build> \
//       [--current-latest M.N.O[.<build>]]
//
// prints `latest=true` and exits 0 when `latest` may be pointed at the image
// reporting M.N.O.<build>, and prints `latest=false` and exits 1 otherwise:
// rule 4 alone, for `publish-images.sh point-latest`, the operator's
// override (`.github/workflows/point-latest.yml`, rcbj 2026-12-17), which
// needs no published release but may still never take `latest` back.
//
// SEVERAL RELEASE LINES ARE PATCHED AT ONCE: main publishes the newest
// line, and each maintenance branch `M.N.x` publishes the patches of an
// older one. `.github/workflows/release-published.yml` asks the first form
// when a GitHub release is PUBLISHED (the build makes it a draft), one
// release at a time across every line, just before it retags; the second
// is asked by `.github/workflows/build-container.yml` before a maintenance
// release is built.
//
// THE RULE (rcbj's decision of 2026-12-17: `latest` is the NEWEST REAL
// RELEASE):
//
//   1. A REAL RELEASE IS A PUBLISHED GITHUB RELEASE, non-draft and
//      non-prerelease, whose tag is exactly `vX.Y.Z`. A release that is not
//      itself published moves nothing, so a draft's build never moves a
//      floating tag; a build's four-component tag and `-candidate` are
//      ignored, as tests/tools/release-number.js ignores them.
//   2. `latest` names the highest real release of all. A release moves it
//      only when it is at least every real release: 1.1.2 after 1.2.0, or
//      1.2.1 after 2.0.0, does not.
//   3. `M.N` names the highest real release of line M.N, moved only by a
//      release of that line that is at least every real release of the
//      line. Another line's releases never count.
//   4. NEITHER EVER MOVES TO A LOWER VERSION THAN THE ONE IT HOLDS NOW
//      (rcbj, 2026-12-17). `--current-latest` and `--current-line` are what
//      the registries' `latest` and `M.N` images report now (their
//      version.json), and a release below that M.N.O does not move that
//      tag, WHETHER OR NOT the current one is a published release: only
//      M.N.O is compared, and a candidate's build number is ignored. So a
//      re-run of an older run, or two lines published at once, cannot take
//      a tag back, and while `latest` holds an unreleased candidate (on
//      2026-12-17 the 1.2.0 candidate 1.2.0.20261214144905, put there by
//      hand) publishing 1.1.1 moves `1.1` only; `latest` stays on the
//      candidate until 1.2.0 is published, which moves it (equal M.N.O, and
//      a published release).
//   5. EQUAL COUNTS AS HIGHEST, so publishing again, or re-running, moves
//      the tags to the release's image again.
//   6. A MAINTENANCE LINE M.N MAY RELEASE WHEN IT IS BELOW MAIN'S LINE
//      (the M.N of main's VERSION), OR WHEN IT IS MAIN'S LINE AND DEVELOP'S
//      VERSION IS ON A HIGHER ONE (rcbj, 2026-12-21, #3119). 1.1.x beside a
//      main at 1.2.0 may release. 1.2.x beside a main at 1.2.0 may release
//      once develop reads 1.3.0 (or 2.0.0): main's next release is then
//      that higher line, so main can no longer race the branch for 1.2's
//      patches, and 1.2.1 need not wait for 1.3.0. While develop still
//      reads 1.2.x it may not, because main's next release would be a 1.2
//      patch too. 3.0.x beside a main at 2.0.0 may never: it would claim a
//      line main has not reached. Until #3119 only BELOW was allowed, which
//      held 1.2.1 back until 1.3.0 was out.
//      AND THE MAIN-SIDE HALF, WHICH IS WHAT MAKES "CANNOT RACE" TRUE (the
//      reviews of #3122 and #3123): main may not release line M.N while
//      origin has a maintenance branch `M.N.x`. Once a line has its branch,
//      its patches come from there only. Without it, a hotfix setting
//      main's VERSION to 1.2.1 beside a 1.2.x preparing 1.2.1 would pass
//      both runs (no tag yet, and each branch has its own concurrency
//      group) and build two images for one M.N.O. A new line (1.3.0 beside
//      1.2.x) is untouched. `--main-release` asks it, and anything but a
//      clear answer from origin refuses. A main release of M.N.0 is
//      finished before its branch is cut, which is the order a branch is
//      made in anyway (from the release's tag).
//
// Versions are compared component by component as NUMBERS (1.10.0 is above
// 1.9.9). Anything malformed is refused, exit 1, printing nothing on stdout
// (the first form) or `allowed=false` (the second).
//
// A LEAF that requires only node's own modules, because the workflows run
// it on the runner before any install, as release-number.js; its log goes
// to STDERR. `tests/release_floats.js` holds the rule.
// ---------------------------------------------------------------------------

const cp = require('child_process');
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

// What a floating tag's image reports: M.N.O with an optional build number.
const CURRENT = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(\.\d+)?$/;

// A line: M.N.
const LINE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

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

/**
 * Reads what a floating tag's image reports, when it was given.
 * @param {string | undefined} text - M.N.O or M.N.O.<build>, or empty
 * @returns {{ ok: true, v: number[] | null } | { ok: false }}
 */
function readCurrent(text) {
  log.debug('Entering readCurrent().');
  const t = String(text || '').trim();
  if (!t) {
    log.debug('Leaving readCurrent(). None.');
    return { ok: true, v: null };
  }
  const c = t.match(CURRENT);
  if (!c) {
    log.debug('Leaving readCurrent(). Malformed.');
    return { ok: false };
  }
  log.debug('Leaving readCurrent().');
  return { ok: true, v: [Number(c[1]), Number(c[2]), Number(c[3])] };
}

/**
 * Decides which floating tags a published release may move, by the rule in
 * this file's header.
 * @param {{ release: string, released: string[], currentLatest?: string,
 *   currentLine?: string }} input - the release, the tag names of every
 *   published release, and what `latest` and `M.N` report now (empty when
 *   the tag does not exist)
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
  const curLatest = readCurrent(input.currentLatest);
  const curLine = readCurrent(input.currentLine);
  if (!curLatest.ok || !curLine.ok) {
    log.debug('Leaving releaseFloats(). Current malformed.');
    return { ok: false, problem: 'a current version (latest "' +
      (input.currentLatest || '') + '", line "' + (input.currentLine || '') +
      '") must be M.N.O or M.N.O.<build>' };
  }
  /** @type {Set<string>} */
  const real = new Set();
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
    real.add(v.join('.'));
    if (highest === null || compare(v, highest) > 0) {
      highest = v;
    }
    if (v[0] === mine[0] && v[1] === mine[1] &&
        (lineHighest === null || compare(v, lineHighest) > 0)) {
      lineHighest = v;
    }
  });
  const published = real.has(mine.join('.'));
  // Rule 4: what a tag holds now holds it back, released or not; for
  // `M.N`, only an image of this line (anything else under `M.N` is not
  // this rule's to keep).
  const holdsLatest = curLatest.v !== null && compare(mine, curLatest.v) < 0;
  const holdsLine = curLine.v !== null &&
    curLine.v[0] === mine[0] && curLine.v[1] === mine[1] &&
    compare(mine, curLine.v) < 0;
  const latest = published &&
    (highest === null || compare(mine, highest) >= 0) && !holdsLatest;
  const line = published &&
    (lineHighest === null || compare(mine, lineHighest) >= 0) && !holdsLine;
  const why = (published ? 'published' : 'NOT a published release') +
    '; highest released ' +
    (highest === null ? 'none' : 'v' + highest.join('.')) +
    ', of line ' + mine[0] + '.' + mine[1] + ' ' +
    (lineHighest === null ? 'none' : 'v' + lineHighest.join('.')) +
    '; `latest` now ' +
    (curLatest.v === null ? 'none' : curLatest.v.join('.')) +
    (holdsLatest ? ' (holds it back)' : '') + ', `' + mine[0] + '.' +
    mine[1] + '` now ' + (curLine.v === null ? 'none' : curLine.v.join('.')) +
    (holdsLine ? ' (holds it back)' : '');
  log.debug('Leaving releaseFloats().');
  return { ok: true, latest: latest, line: line, why: why };
}

/**
 * Rule 6's first half: is maintenance line M.N below the line of main's
 * VERSION? lineMayRelease() is the whole rule, and what the workflow asks.
 * @param {string} line - the branch's M.N
 * @param {string} mainVersion - main's VERSION, M.N.O
 * @returns {{ ok: true, below: boolean } | { ok: false, problem: string }}
 */
function lineBelowMain(line, mainVersion) {
  log.debug('Entering lineBelowMain().');
  const l = String(line || '').trim().match(LINE);
  const m = String(mainVersion || '').trim().match(RELEASE);
  if (!l || !m) {
    log.debug('Leaving lineBelowMain(). Malformed.');
    return { ok: false, problem: 'the line is "' + line + '" (M.N) and ' +
      'main\'s VERSION "' + mainVersion + '" (M.N.O)' };
  }
  const below = compare([Number(l[1]), Number(l[2]), 0],
                        [Number(m[1]), Number(m[2]), 0]) < 0;
  log.debug('Leaving lineBelowMain().');
  return { ok: true, below: below };
}

/**
 * Rule 6 whole (#3119): may maintenance line M.N release beside main's and
 * develop's VERSIONs? Below main's line it may, as lineBelowMain() says. At
 * main's line it may only when develop's line is above it, because then
 * main's next release is a higher line and cannot take M.N's next patch.
 * Above main's line it may not. Both versions are REQUIRED: an unread
 * develop is refused rather than read as "not above", so the workflow
 * fails closed whichever answer a missing value would have given.
 * @param {string} line - the branch's M.N
 * @param {string} mainVersion - main's VERSION, M.N.O
 * @param {string} developVersion - develop's VERSION, M.N.O
 * @returns {{ ok: true, allowed: boolean, why: string } |
 *   { ok: false, problem: string }}
 */
function lineMayRelease(line, mainVersion, developVersion) {
  log.debug('Entering lineMayRelease().');
  const l = String(line || '').trim().match(LINE);
  const m = String(mainVersion || '').trim().match(RELEASE);
  const d = String(developVersion || '').trim().match(RELEASE);
  if (!l || !m || !d) {
    log.debug('Leaving lineMayRelease(). Malformed.');
    return { ok: false, problem: 'the line is "' + (line || '') + '" ' +
      '(M.N), main\'s VERSION "' + (mainVersion || '') + '" and ' +
      'develop\'s "' + (developVersion || '') + '" (M.N.O)' };
  }
  const mine = [Number(l[1]), Number(l[2]), 0];
  const mains = [Number(m[1]), Number(m[2]), 0];
  const develops = [Number(d[1]), Number(d[2]), 0];
  const vsMain = compare(mine, mains);
  const developAbove = compare(develops, mine) > 0;
  const allowed = vsMain < 0 || (vsMain === 0 && developAbove);
  // The lines as `M.N`, for the log.
  const lineOf = mine.slice(0, 2).join('.');
  const mainOf = mains.slice(0, 2).join('.');
  const developOf = develops.slice(0, 2).join('.');
  const why = 'line ' + lineOf + (vsMain < 0 ?
    ' is below main\'s ' + mainOf :
    vsMain > 0 ? ' is above main\'s ' + mainOf :
      ' is main\'s line, and develop\'s ' + developOf +
      (developAbove ? ' is above it' : ' is not above it'));
  log.debug('Leaving lineMayRelease().');
  return { ok: true, allowed: allowed, why: why };
}

/**
 * Rule 6's main-side half (#3119): may main release RELEASE, given what
 * `git ls-remote --heads origin refs/heads/M.N.x` answered? Only when no
 * line of the answer names `refs/heads/M.N.x`, the line's maintenance
 * branch. A line that is not `<object id> TAB refs/heads/<name>` is refused
 * as an answer this cannot read, rather than skipped.
 * @param {string} release - main's VERSION, M.N.O
 * @param {string} heads - ls-remote's stdout
 * @returns {{ ok: true, allowed: boolean, why: string } |
 *   { ok: false, problem: string }}
 */
function mainLineFree(release, heads) {
  log.debug('Entering mainLineFree().');
  const r = String(release || '').trim().match(RELEASE);
  if (!r) {
    log.debug('Leaving mainLineFree(). Malformed release.');
    return { ok: false, problem: 'main\'s VERSION is "' + (release || '') +
      '" and must be M.N.O' };
  }
  const branch = r[1] + '.' + r[2] + '.x';
  const lines = String(heads === undefined || heads === null ? '' : heads)
    .split('\n').filter(function (l) {
      return l.trim() !== '';
    });
  const unread = lines.filter(function (l) {
    return !/^[0-9a-f]{40,64}\trefs\/heads\/\S+$/.test(l.trim());
  });
  if (unread.length) {
    log.debug('Leaving mainLineFree(). Unreadable answer.');
    return { ok: false, problem: 'ls-remote answered a line that is not ' +
      'a branch: ' + JSON.stringify(unread[0]) };
  }
  const held = lines.some(function (l) {
    return l.trim().split('\t')[1] === 'refs/heads/' + branch;
  });
  log.debug('Leaving mainLineFree().');
  return { ok: true, allowed: !held, why: held ?
    'line ' + r[1] + '.' + r[2] + ' has its maintenance branch ' + branch +
    ', and its patches come from there only' :
    'origin has no branch ' + branch };
}

/**
 * The question mainLineFree() answers, asked of origin: `git ls-remote
 * --heads origin refs/heads/M.N.x` in the current directory. A git that
 * cannot be started, or exits non-zero, is a refusal (fail closed).
 * @param {string} release - main's VERSION, M.N.O
 * @returns {{ ok: true, allowed: boolean, why: string } |
 *   { ok: false, problem: string }}
 */
function mainMayRelease(release) {
  log.debug('Entering mainMayRelease().');
  const r = String(release || '').trim().match(RELEASE);
  if (!r) {
    log.debug('Leaving mainMayRelease(). Malformed release.');
    return mainLineFree(release, '');
  }
  const asked = cp.spawnSync('git', ['ls-remote', '--heads', 'origin',
    'refs/heads/' + r[1] + '.' + r[2] + '.x'],
  { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  if (asked.error || asked.status !== 0) {
    log.debug('Leaving mainMayRelease(). ls-remote failed.');
    return { ok: false, problem: 'git ls-remote could not be asked for ' +
      r[1] + '.' + r[2] + '.x: ' + (asked.error ? asked.error.message :
      'exit ' + asked.status + ' ' + String(asked.stderr || '').trim()) };
  }
  log.debug('Leaving mainMayRelease().');
  return mainLineFree(release, asked.stdout);
}

/**
 * Rule 4 alone, for the operator's override (point-latest.yml): may
 * `latest` be pointed at the image reporting VERSION, given what it reports
 * now? Only M.N.O is compared and EQUAL goes through (rule 5), so the 1.2.0
 * candidate may replace another build of 1.2.0, and nothing below what
 * `latest` holds may.
 * @param {string} version - what the image to point at reports, M.N.O.<build>
 * @param {string | undefined} currentLatest - what `latest` reports now, or
 *   empty when there is no `latest`
 * @returns {{ ok: true, latest: boolean, why: string } |
 *   { ok: false, problem: string }}
 */
function pointLatest(version, currentLatest) {
  log.debug('Entering pointLatest().');
  const t = String(version || '').trim();
  const c = t.match(CURRENT);
  if (!c || c[4] === undefined) {
    log.debug('Leaving pointLatest(). Malformed.');
    return { ok: false, problem: 'the image reports "' + t + '"; it must ' +
      'be M.N.O.<build>' };
  }
  const mine = [Number(c[1]), Number(c[2]), Number(c[3])];
  const cur = readCurrent(currentLatest);
  if (!cur.ok) {
    log.debug('Leaving pointLatest(). Current malformed.');
    return { ok: false, problem: 'the current version (latest "' +
      (currentLatest || '') + '") must be M.N.O or M.N.O.<build>' };
  }
  const lower = cur.v !== null && compare(mine, cur.v) < 0;
  log.debug('Leaving pointLatest().');
  return { ok: true, latest: !lower, why: '`latest` now ' +
    (cur.v === null ? 'none' : cur.v.join('.')) +
    (lower ? ', above ' + mine.join('.') + ' (holds it back)' : '') };
}

/**
 * The command line: the released tags on stdin and the floats on stdout, or
 * the line check.
 * @param {string[]} args - the arguments after the script's name
 * @param {string} stdin - what was piped in
 * @returns {number} the exit status
 */
function main(args, stdin) {
  log.debug('Entering main().');
  /** @type {Record<string, string>} */
  const opt = {};
  for (let i = 0; i < args.length; i++) {
    if (/^--/.test(args[i])) {
      opt[args[i].slice(2)] = args[++i] || '';
    }
  }
  if (opt.point !== undefined) {
    const pointed = pointLatest(opt.point, opt['current-latest']);
    if (!pointed.ok) {
      log.info(pointed.problem);
      process.stdout.write('latest=false\n');
      log.debug('Leaving main(). Malformed point.');
      return 1;
    }
    log.info('point ' + opt.point + ': latest ' + pointed.latest + ' (' +
             pointed.why + ')');
    process.stdout.write('latest=' + pointed.latest + '\n');
    log.debug('Leaving main(). Point checked.');
    return pointed.latest ? 0 : 1;
  }
  if (opt['main-release'] !== undefined) {
    const decided = mainMayRelease(opt['main-release']);
    if (!decided.ok) {
      log.info(decided.problem);
      process.stdout.write('allowed=false\n');
      log.debug('Leaving main(). Main release not decided.');
      return 1;
    }
    log.info('main ' + opt['main-release'] + ': ' + decided.why + ': it ' +
             (decided.allowed ? 'may' : 'may NOT') + ' release');
    process.stdout.write('allowed=' + decided.allowed + '\n');
    log.debug('Leaving main(). Main release checked.');
    return decided.allowed ? 0 : 1;
  }
  if (opt.line !== undefined) {
    const checked = lineMayRelease(opt.line, opt['main-version'],
      opt['develop-version']);
    if (!checked.ok) {
      log.info(checked.problem);
      process.stdout.write('allowed=false\n');
      log.debug('Leaving main(). Malformed line.');
      return 1;
    }
    log.info(checked.why + ': it ' + (checked.allowed ? 'may' : 'may NOT') +
             ' release');
    process.stdout.write('allowed=' + checked.allowed + '\n');
    log.debug('Leaving main(). Line checked.');
    return checked.allowed ? 0 : 1;
  }
  const release = opt.release || '';
  const decided = releaseFloats({ release: release,
    currentLatest: opt['current-latest'], currentLine: opt['current-line'],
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

module.exports = { compare, releaseFloats, lineBelowMain, lineMayRelease,
  mainLineFree, mainMayRelease, pointLatest, main };

if (require.main === module) {
  let stdin = '';
  try {
    stdin = fs.readFileSync(0, 'utf8');
  } catch (e) {
    // Nothing piped in reads as no published release, which moves
    // nothing (rule 1); said, because a pipe that failed upstream looks
    // the same.
    log.debug('Caught reading stdin: ' + ((e && e.message) || e));
    log.info('no releases on stdin: ' + ((e && e.message) || e));
  }
  process.exitCode = main(process.argv.slice(2), stdin);
}
