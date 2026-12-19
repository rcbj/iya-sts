#!/usr/bin/env node
// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release-changelog.js
//
// ---------------------------------------------------------------------------
// THE CHANGELOG A RELEASE PRINTS (rcbj, 2026-11-20; its format 2026-12-18).
//
//   gh api -X POST repos/<owner>/<repo>/releases/generate-notes ... \
//       --jq .body |
//     node tests/tools/release-changelog.js --repo <owner>/<repo> \
//       [--prs PRS_JSON] [--heading TEXT]
//
// rewrites GitHub's generated release notes, read on stdin, and prints the
// result on stdout. rcbj's rules:
//
//   1. A TICKET IS WRITTEN `#NNNN`, linked to the ticket. GitHub prints a
//      pull request as its full URL; here it is `[#NNNN](url)`.
//   2. EACH ENTRY STARTS WITH ITS PULL REQUEST, AND NAMES THAT ONE NUMBER
//      ONLY: the pull request, never the issue (rcbj, restated 2026-12-18).
//      This repository's titles name their issue in a bracket, "...
//      (#1668)", or their line, "(#1590, 1.1.x)", "(#1381 port)", which is
//      dropped. A ticket the sentence itself names ("the #1390 gaps") is
//      what it says, and is linked where it stands.
//   3. NO AUTHOR, AND NO LINE PREFIX (rcbj, 2026-12-18: "it isn't necessary
//      to list rcbjBlueMars for every single PR"): " by @name" goes, and so
//      does a port's "1.1.x: " or "1.1.x CI: ". The title then starts with
//      a capital, unless it starts with a package and its version
//      ("protobufjs 7.6.6"), whose name keeps its own case.
//   4. ONE LINE FOR THE DOCUMENTATION AND ONE FOR THE PIPELINE (rcbj,
//      2026-12-18), with --prs: a pull request that changes only
//      documentation, or is a release's own prepare or notes pull request
//      (prepare-release.sh's release/prepare-* and release/notes-*
//      branches), is folded into `* Documentation updates: #a, #b`; one
//      that changes only the CI, the release tooling or the tests is folded
//      into `* CI / CD / CT pipeline updates: #a, #b`. Each is decided by
//      the FILES it changes (fileKind(), below), never its title. Both
//      lines come last in their section, before *Full Changelog*, which
//      still lists everything ("the full change log can list everything").
//   5. A BATCH IS DROPPED (rcbj, 2026-12-18), with --prs: the merger's
//      batches of approved ports (a `merger/...batch...` branch) only
//      gather pull requests the list names one by one already.
//
// PRS_JSON is a JSON array of `gh pr view N --json number,headRefName,files`
// for the pull requests the notes name (publish-images.sh `changelog`
// gathers it). A pull request it does not describe, or one whose files are
// not all known (GitHub lists at most 100), is an entry like any other:
// what cannot be judged is shown, never folded away.
//
// Every other line (the headings, *Full Changelog*, *New Contributors*) is
// passed through, a pull request URL in it written as `#NNNN` the same way;
// --heading TEXT replaces the `## What's Changed` heading with `## TEXT`.
// A line this does not recognise is passed through unchanged, so a change in
// GitHub's format costs a plainer line, never a lost one.
//
// `.github/workflows/build-container.yml` runs it for a candidate's run
// summary, the draft release of a build of main and a maintenance
// release's published notes. A LEAF on node's own modules, run on the
// runner before any install, with a console-backed `log` on STDERR, as
// `release-number.js` is. `tests/release_changelog.js` holds the rules.
// ---------------------------------------------------------------------------

const fs = require('fs');

var DEBUG = false;
var LOG_TAG = '[release-changelog]';
var log = {
  debug: function (...args) {
    if (!DEBUG) return;
    console.error(LOG_TAG, ...args);
  },
  info: function (...args) {
    console.error(LOG_TAG, ...args);
  }
};

// owner/name, as GitHub spells a repository.
const REPO = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

// A ticket named in text: `#` and digits, not inside a word or a URL.
const TICKET = /(^|[^\w/&#])#(\d+)\b/g;

// A bracket that says only which tickets and which line: "(#1668)",
// "(#1878, #1880)", "(#1590, 1.1.x)", "(#1381 port)".
const NUMBERS_BRACKET = new RegExp('\\s*\\(\\s*(?:#\\d+|\\d+\\.\\d+\\.x|' +
  'port)(?:[\\s,]+(?:#\\d+|\\d+\\.\\d+\\.x|port))*\\s*\\)', 'g');

// A port's line prefix: "1.1.x: ", "1.1.x CI: ".
const LINE_PREFIX = /^\d+\.\d+\.x(?:\s+CI)?:\s*/;

// A title that starts with a package and its version keeps its case.
const PACKAGE_FIRST = /^[a-z0-9@][\w.@/-]*\s+v?\d+(?:\.\d+)+\b/;

// The merger's batch branches (rule 5).
const BATCH_BRANCH = /^merger\/.*batch/;

// prepare-release.sh's branches: a release's own notes (rule 4).
const RELEASE_BRANCH = /^release\/(?:prepare|notes)-/;

// What the CI, the release tooling and the tests are, by path (rule 4).
const PIPELINE_FILE = [
  /^\.github\//,
  /^tests\//,
  /^[^/]+\.sh$/,
  /^docker-compose[^/]*\.ya?ml$/,
  /^REUSE\.toml$/,
  /^\.dockerignore$/
];

// What documentation is, by path (rule 4).
const DOC_FILE = [/^docs\//, /\.md$/];

// GitHub lists at most this many of a pull request's files.
const FILES_LISTED = 100;

const DOCS_LINE = 'Documentation updates';
const PIPELINE_LINE = 'CI / CD / CT pipeline updates';

function escapeRegExp(s) {
  log.debug('Entering escapeRegExp().');
  const out = String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  log.debug('Leaving escapeRegExp().');
  return out;
}

// Every `#NNNN` in the text, linked to the ticket. GitHub sends an issue
// URL that names a pull request on to the pull request, so one form serves
// both.
function linkTickets(text, repo) {
  log.debug('Entering linkTickets().');
  const linked = String(text).replace(TICKET, function (all, before, n) {
    return before + '[#' + n + '](https://github.com/' + repo +
      '/issues/' + n + ')';
  });
  log.debug('Leaving linkTickets().');
  return linked;
}

// A pull request's title as an entry shows it (rules 2 and 3).
function cleanTitle(title) {
  log.debug('Entering cleanTitle().');
  let t = String(title).replace(LINE_PREFIX, '')
    .replace(NUMBERS_BRACKET, '').trim();
  if (t && !PACKAGE_FIRST.test(t)) {
    t = t.charAt(0).toUpperCase() + t.slice(1);
  }
  log.debug('Leaving cleanTitle().');
  return t;
}

function anyOf(patterns, file) {
  log.debug('Entering anyOf().');
  const hit = patterns.some(function (p) {
    return p.test(file);
  });
  log.debug('Leaving anyOf().');
  return hit;
}

/**
 * What a pull request is, for rules 4 and 5: 'batch', 'docs', 'pipeline',
 * or 'entry' (a change of the product, and anything that cannot be
 * judged).
 * @param {any} pr - `gh pr view --json number,headRefName,files`, or
 *   undefined
 * @returns {string}
 */
function fileKind(pr) {
  log.debug('Entering fileKind().');
  if (!pr) {
    log.debug('Leaving fileKind(). Not described.');
    return 'entry';
  }
  const branch = String(pr.headRefName || '');
  if (BATCH_BRANCH.test(branch)) {
    log.debug('Leaving fileKind(). A batch.');
    return 'batch';
  }
  if (RELEASE_BRANCH.test(branch)) {
    log.debug('Leaving fileKind(). A release\'s own notes.');
    return 'docs';
  }
  const files = (Array.isArray(pr.files) ? pr.files : []).map(function (f) {
    return String((f && f.path) || '');
  });
  // A list GitHub may have cut is not judged.
  if (!files.length || files.length >= FILES_LISTED ||
      files.some(function (f) {
        return !f;
      })) {
    log.debug('Leaving fileKind(). Files not all known.');
    return 'entry';
  }
  if (files.every(function (f) {
    return anyOf(DOC_FILE, f);
  })) {
    log.debug('Leaving fileKind(). Documentation.');
    return 'docs';
  }
  if (files.every(function (f) {
    return anyOf(PIPELINE_FILE, f) || anyOf(DOC_FILE, f);
  })) {
    log.debug('Leaving fileKind(). The pipeline.');
    return 'pipeline';
  }
  log.debug('Leaving fileKind().');
  return 'entry';
}

// One line of GitHub's generated notes, rewritten.
function rewriteLine(line, repo) {
  log.debug('Entering rewriteLine().');
  const pull = 'https://github\\.com/' + escapeRegExp(repo) +
    '/pull/(\\d+)';
  const entry = new RegExp('^(\\s*[*-] )(.+) by (@[\\w-]+) in ' + pull +
                           '\\s*$');
  const m = line.match(entry);
  if (m) {
    log.debug('Leaving rewriteLine(). The pull request.');
    return m[1] + '[#' + m[4] + '](https://github.com/' + repo + '/pull/' +
      m[4] + ') ' + linkTickets(cleanTitle(m[2]), repo);
  }
  // Anything else: a pull request URL becomes #NNNN, and the rest stays.
  const out = line.replace(new RegExp(pull + '(?![\\w/])', 'g'),
    function (url, n) {
      return '[#' + n + '](' + url + ')';
    });
  log.debug('Leaving rewriteLine().');
  return out;
}

// `* LABEL: #a, #b`, ascending, or nothing when there are none (rule 4).
function foldedLine(label, numbers, repo) {
  log.debug('Entering foldedLine().');
  if (!numbers.length) {
    log.debug('Leaving foldedLine(). None.');
    return [];
  }
  const links = numbers.slice().sort(function (a, b) {
    return a - b;
  }).map(function (n) {
    return '[#' + n + '](https://github.com/' + repo + '/pull/' + n + ')';
  });
  log.debug('Leaving foldedLine().');
  return ['* ' + label + ': ' + links.join(', ')];
}

/**
 * The notes, rewritten.
 * @param {string} body - GitHub's generated notes
 * @param {string} repo - owner/name
 * @param {any[]} [prs] - `gh pr view --json number,headRefName,files` of
 *   the pull requests the notes name; without it nothing is folded
 * @param {string} [heading] - the text for `## What's Changed`
 * @returns {string}
 */
function rewrite(body, repo, prs, heading) {
  log.debug('Entering rewrite().');
  if (!REPO.test(String(repo || ''))) {
    log.debug('Leaving rewrite(). No repository.');
    throw new Error('--repo must be owner/name, and it is "' + repo + '"');
  }
  /** @type {Map<number, any>} */
  const byNumber = new Map();
  (prs || []).forEach(function (pr) {
    if (pr && Number.isInteger(pr.number)) {
      byNumber.set(pr.number, pr);
    }
  });
  const entry = new RegExp('^\\s*[*-] .+ by @[\\w-]+ in https://github\\.' +
    'com/' + escapeRegExp(repo) + '/pull/(\\d+)\\s*$');
  /** @type {string[]} */
  const out = [];
  /** @type {{ [kind: string]: number[] }} */
  let folded = { docs: [], pipeline: [] };
  // Where the section's folded lines go: after its last entry; -1 when the
  // section has had no pull request yet.
  let after = -1;
  const flush = function () {
    log.debug('Entering flush().');
    if (after >= 0) {
      out.splice(after + 1, 0,
        ...foldedLine(DOCS_LINE, folded.docs, repo),
        ...foldedLine(PIPELINE_LINE, folded.pipeline, repo));
    }
    folded = { docs: [], pipeline: [] };
    after = -1;
    log.debug('Leaving flush().');
  };
  String(body || '').split('\n').forEach(function (line) {
    const m = line.match(entry);
    if (m) {
      const n = Number(m[1]);
      const kind = fileKind(byNumber.get(n));
      if (kind === 'batch') {
        return;
      }
      if (kind === 'docs' || kind === 'pipeline') {
        folded[kind].push(n);
        if (after < 0) {
          after = out.length - 1;
        }
        return;
      }
      out.push(rewriteLine(line, repo));
      after = out.length - 1;
      return;
    }
    if (/^#{1,6}\s/.test(line) || /^\*\*Full Changelog\*\*/.test(line)) {
      flush();
    }
    if (heading && /^## What's Changed\s*$/.test(line)) {
      out.push('## ' + heading);
      return;
    }
    out.push(rewriteLine(line, repo));
  });
  flush();
  log.debug('Leaving rewrite().');
  return out.join('\n');
}

function main(args, stdin) {
  log.debug('Entering main().');
  let repo = '';
  let prsFile = '';
  let heading = '';
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--repo') {
      repo = args[++i] || '';
    } else if (args[i] === '--prs') {
      prsFile = args[++i] || '';
    } else if (args[i] === '--heading') {
      heading = args[++i] || '';
    }
  }
  let out;
  try {
    let prs;
    if (prsFile) {
      prs = JSON.parse(fs.readFileSync(prsFile, 'utf8'));
      if (!Array.isArray(prs)) {
        throw new Error('--prs ' + prsFile + ' is not a JSON array');
      }
    }
    out = rewrite(stdin, repo, prs, heading);
  } catch (e) {
    log.debug('Caught in main(): ' + ((e && e.message) || e));
    log.info((e && e.message) || e);
    log.debug('Leaving main(). Refused.');
    return 2;
  }
  process.stdout.write(out.endsWith('\n') || !out ? out : out + '\n');
  log.debug('Leaving main().');
  return 0;
}

module.exports = { linkTickets, cleanTitle, fileKind, rewriteLine, rewrite,
  main };

if (require.main === module) {
  let stdin = '';
  try {
    stdin = fs.readFileSync(0, 'utf8');
  } catch (e) {
    // Nothing piped in prints nothing; said, because a pipe that failed
    // upstream looks the same.
    log.debug('Caught reading stdin: ' + ((e && e.message) || e));
    log.info('no notes on stdin: ' + ((e && e.message) || e));
  }
  process.exitCode = main(process.argv.slice(2), stdin);
}
