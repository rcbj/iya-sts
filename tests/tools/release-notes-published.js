#!/usr/bin/env node
// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release-notes-published.js
//
// ---------------------------------------------------------------------------
// A PUBLISHED MAINTENANCE RELEASE LOSES ITS PRERELEASE MARKER ON DEVELOP'S
// PAGE (#2908, rcbj 2026-12-17).
//
// `tests/tools/prepare-release.sh M.N.x` puts the release's `## M.N.O`
// section on develop's page of the line too, the page the website is built
// from, with release-prepare-notes.js's PRERELEASE_MARKER directly under
// the heading. .github/workflows/release-notes-published.yml runs this,
// hourly and on dispatch, to take the marker off once vM.N.O is a
// PUBLISHED GitHub release. The workflow's run block only reads GitHub and
// pushes; every decision is here, where tests/prepare_release.js drives it
// with fixtures:
//
//   node release-notes-published.js plan DOCS RELEASES_JSON BRANCHES PRS_JSON
//
//     Prints `M.N.O PAGE`, one a line, for each marker on a page
//     DOCS/release-notes/vM.N.O.md (each release's own page, rcbj
//     2026-12-18) or DOCS/v*/release-notes.md whose release has a published GitHub release
//     (RELEASES_JSON, `gh release list --json tagName,isDraft`: a draft is
//     not published) and is not being unmarked already: no branch
//     release/notes-published-M.N.O on origin (BRANCHES, `git ls-remote
//     --heads` output) and no open pull request from one (PRS_JSON, `gh pr
//     list --state open --json headRefName`). Every docs/v*/ page is read,
//     not only docs/vM.N.x/: before #2897 a line's page on develop is
//     docs/vM.N.0/ (release-prepare-notes.js `page`), and a marker is only
//     ever where prepare-release.sh wrote one.
//
//   node release-notes-published.js unmark PAGE RELEASE
//
//     Removes RELEASE's marker from PAGE, with the blank line after it.
//     Exits 1 when there is none.
//
// A LEAF that requires only node's own modules and the marker's one
// definition; its log goes to STDERR.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const notes = require('./release-prepare-notes.js');

var DEBUG = false;
var LOG_TAG = '[release-notes-published]';
var log = {
  debug: function (...args) {
    if (!DEBUG) return;
    console.error(LOG_TAG, ...args);
  },
  info: function (...args) {
    console.error(LOG_TAG, ...args);
  }
};

const RELEASE_HEADING = /^## ((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$/;
const BRANCH_PREFIX = 'release/notes-published-';

/**
 * Each marker on a page: the release whose `## M.N.O` section it is the
 * first line of, and its line index.
 * @param {string} text - the page
 * @returns {{ release: string, at: number }[]}
 */
function markersIn(text) {
  log.debug('Entering markersIn().');
  const lines = text.split('\n');
  const out = [];
  for (let k = 0; k < lines.length; k++) {
    const m = RELEASE_HEADING.exec(lines[k]);
    if (!m) {
      continue;
    }
    let j = k + 1;
    while (j < lines.length && !lines[j].trim()) {
      j++;
    }
    if (j < lines.length && lines[j] === notes.PRERELEASE_MARKER) {
      out.push({ release: m[1], at: j });
    }
  }
  log.debug('Leaving markersIn().');
  return out;
}

/**
 * Every marked release under a docs folder, with its page.
 * @param {string} docs - the docs folder
 * @returns {{ release: string, page: string }[]}
 */
function marked(docs) {
  log.debug('Entering marked().');
  const out = [];
  /** @type {string[]} */
  const pages = [];
  // Each release's own page (rcbj, 2026-12-18), and a line's page of the
  // arrangement before it.
  const own = path.join(docs, path.basename(notes.RELEASE_PAGES));
  if (fs.existsSync(own)) {
    fs.readdirSync(own).sort().forEach(function (f) {
      if (/^v[0-9][0-9.]*\.md$/.test(f)) {
        pages.push(path.join(own, f));
      }
    });
  }
  fs.readdirSync(docs).sort().forEach(function (d) {
    const page = path.join(docs, d, 'release-notes.md');
    if (/^v[0-9]/.test(d) && fs.existsSync(page)) {
      pages.push(page);
    }
  });
  pages.forEach(function (page) {
    markersIn(fs.readFileSync(page, 'utf8')).forEach(function (m) {
      out.push({ release: m.release, page: page });
    });
  });
  log.debug('Leaving marked().');
  return out;
}

/**
 * The marked releases to unmark now.
 * @param {{ release: string, page: string }[]} found - marked()
 * @param {{ tagName: string, isDraft: boolean }[]} releases - GitHub's
 * @param {string} branches - `git ls-remote --heads` output
 * @param {{ headRefName: string }[]} open - the open pull requests
 * @returns {{ release: string, page: string, why: string }[]} each one,
 *   and for a release left alone, why
 */
function plan(found, releases, branches, open) {
  log.debug('Entering plan().');
  const published = new Set((releases || []).filter(function (r) {
    return r && r.isDraft === false;
  }).map(function (r) {
    return String(r.tagName);
  }));
  const heads = new Set(String(branches || '').split('\n').map(function (l) {
    return l.trim().split(/\s+/)[1] || '';
  }).filter(Boolean).map(function (ref) {
    return ref.replace(/^refs\/heads\//, '');
  }));
  const prs = new Set((open || []).map(function (p) {
    return String(p && p.headRefName);
  }));
  const out = found.map(function (f) {
    const branch = BRANCH_PREFIX + f.release;
    let why = '';
    if (!published.has('v' + f.release)) {
      why = 'v' + f.release + ' is not a published release';
    } else if (heads.has(branch)) {
      why = branch + ' is on origin already';
    } else if (prs.has(branch)) {
      why = 'a pull request from ' + branch + ' is open';
    }
    return { release: f.release, page: f.page, why: why };
  });
  log.debug('Leaving plan().');
  return out;
}

/**
 * PAGE without RELEASE's marker, or null when it has none.
 * @param {string} text - the page
 * @param {string} release - M.N.O
 * @returns {string | null}
 */
function unmark(text, release) {
  log.debug('Entering unmark().');
  const lines = text.split('\n');
  const m = markersIn(text).find(function (x) {
    return x.release === release;
  });
  if (!m) {
    log.debug('Leaving unmark(). No marker.');
    return null;
  }
  const drop = m.at + 1 < lines.length && !lines[m.at + 1].trim() ? 2 : 1;
  lines.splice(m.at, drop);
  log.debug('Leaving unmark().');
  return lines.join('\n');
}

/**
 * The command line.
 * @param {string[]} args - the arguments after the script's name
 * @returns {number} the exit status
 */
function main(args) {
  log.debug('Entering main().');
  if (args[0] === 'plan' && args.length === 5) {
    const steps = plan(marked(args[1]),
      JSON.parse(fs.readFileSync(args[2], 'utf8')),
      fs.readFileSync(args[3], 'utf8'),
      JSON.parse(fs.readFileSync(args[4], 'utf8')));
    steps.forEach(function (s) {
      if (s.why) {
        log.info(s.release + ' (' + s.page + ') left: ' + s.why);
      } else {
        process.stdout.write(s.release + ' ' + s.page + '\n');
      }
    });
    log.debug('Leaving main(). Planned.');
    return 0;
  }
  if (args[0] === 'unmark' && args.length === 3) {
    const got = unmark(fs.readFileSync(args[1], 'utf8'), args[2]);
    if (got === null) {
      log.info(args[1] + ' has no prerelease marker for ' + args[2]);
      log.debug('Leaving main(). No marker.');
      return 1;
    }
    fs.writeFileSync(args[1], got);
    log.debug('Leaving main(). Unmarked.');
    return 0;
  }
  log.info('usage: plan DOCS RELEASES_JSON BRANCHES PRS_JSON | ' +
           'unmark PAGE M.N.O');
  log.debug('Leaving main(). Usage.');
  return 2;
}

module.exports = { BRANCH_PREFIX, markersIn, marked, plan, unmark, main };

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
