#!/usr/bin/env node
// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release-prepare-notes.js
//
// ---------------------------------------------------------------------------
// THE RELEASE NOTES OF A RELEASE BEING PREPARED (#2806, rcbj 2026-12-17).
//
// `tests/tools/prepare-release.sh` calls this to write the `## M.N.O`
// section of a line's release-notes.md (`page`, below) before the pull request
// that releases it is opened. The build refuses to publish a release whose
// section is missing, empty or still a Liquid loop
// (`.github/workflows/build-container.yml`, *Work out the release*), so this
// is where the section is made text:
//
//   node release-prepare-notes.js fold PAGE RELEASE FRAGMENTS_ROOT
//
//     main's release. Replaces the Liquid loop in PAGE's `## RELEASE`
//     section with the text it renders: every fragment under
//     FRAGMENTS_ROOT/<folder>/ (the folder the loop's `where_exp` names),
//     under a `###` heading per kind in the loop's order, each note a
//     `####` heading ending with its pull request and by issue within a
//     kind, each body as written but for its `####` headings, made `#####`
//     (grouped(); docs/CLAUDE.md, *Making the next release's snapshot*).
//     Prints the folder folded, one line.
//
//   node release-prepare-notes.js gather PAGE RELEASE LINE PRS_JSON
//       FRAGMENTS_ROOT DEVELOP_PRS_JSON --allow-owed|-- PAGE_PATH
//       [EARLIER_JSON]
//
//     A maintenance release. PRS_JSON is `gh pr list --base LINE --state
//     merged --json number,title,body,url,files` already filtered to the
//     pull requests merged since the line's last release tag. Appends to
//     PAGE's `## RELEASE` section (made, above the line's previous section,
//     when it is not there):
//       * each pull request's release note from its body (bodyNote(): a
//         `## M.N.x release note` section, the form a port is written with,
//         or `## RELEASE release note`), unless it says `None` or every
//         `###` heading it has is in the section already (written into the
//         page by the change itself);
//       * each develop fragment under FRAGMENTS_ROOT whose front matter
//         `backport` names LINE, when a merged pull request names its
//         DEVELOP PULL REQUEST (`#N`, written `ports: #N`) and carried no
//         note of its own: neither a body section nor a change to PAGE.
//     DEVELOP_PRS_JSON maps each such fragment (its path under
//     FRAGMENTS_ROOT) to `{ "pr": N }`, the pull request that ADDED the file
//     to develop, or `{ "pr": null, "why": "…" }` when prepare-release.sh
//     could not find it (#2908). A fragment naming LINE whose develop pull
//     request NO merged pull request names, or whose develop pull request
//     is not known, is a backport OWED (docs/v1.2.x/branching.md, *Security
//     fixes and older releases*: matched before a patch is tagged), and
//     refuses (exit 3) unless --allow-owed. Until #2908 it was matched by
//     the ISSUE, and #1590 has more than twenty ports: any one of them
//     answered every #1590 note, so a port nobody made read as made. A
//     port in EARLIER_JSON (merged into LINE before the last release tag)
//     answers its note as released already; until #2908 only the pull
//     requests since the tag were asked, so a 1.1.2 would have found every
//     note 1.1.1 carried owed again.
//     A merged pull request whose body has a note for ANOTHER patch of the
//     line (`## 1.1.1 release note` while 1.1.2 is prepared) refuses
//     (exit 1) and is named: it was written for a release that shipped
//     without it, and until #2908 it was left out with nothing failing.
//     Prints the report for the pull request's body.
//
//   node release-prepare-notes.js section PAGE RELEASE
//
//     Prints the `## RELEASE` section, and exits 1 when it is missing, empty
//     or still holds Liquid.
//
//   node release-prepare-notes.js body PAGE RELEASE KIND URL BEFORE_FILE
//       AFTER_FILE [AFTER_URL]
//
//     A body that carries the `## RELEASE` section and fits KIND's ceiling
//     (#3112): `release` (a GitHub release, 125,000 characters),
//     `pull-request` (65,536) or `summary` (a step summary, 1 MiB), each
//     with a margin (BODY_LIMITS). Prints BEFORE_FILE's text, the section,
//     then AFTER_FILE's, exactly as `section` between them would, whenever
//     that fits. When it does not (1.2.0's section is 472,848 characters),
//     AFTER is replaced by a link to AFTER_URL if AFTER is what did not
//     fit, and otherwise the section is replaced by a line naming URL, the
//     page with every note, and every note's heading under its group in
//     the page's order, each with its pull request; when even those do not
//     fit, as many as do and a count of the rest (fitBody()). Logs the
//     size and the form chosen; exits 1 like `section`, or when BEFORE
//     leaves no room.
//
//   node release-prepare-notes.js notes-url RELEASE OWNER/NAME
//
//     Prints the address of RELEASE's notes page on the published site,
//     from docs/_config.yml (notesUrlOf()): for this repository,
//     https://rcbj.github.io/iya-sts/release-notes/vRELEASE.html.
//
//   node release-prepare-notes.js backports FRAGMENTS_ROOT LINE
//
//     Prints, one a line, the path under FRAGMENTS_ROOT of every fragment
//     whose `backport` names LINE: the ones prepare-release.sh looks up the
//     develop pull request of (#2908).
//
//   node release-prepare-notes.js prerelease PAGE RELEASE SECTION_FILE
//
//     A maintenance release's notes on DEVELOP's page of its line, where
//     the website is built from (#2908). Writes `## RELEASE`, the
//     PRERELEASE_MARKER line under it, and SECTION_FILE's text into PAGE,
//     above the line's newest `## M.N.P` section; a `## RELEASE` section
//     already there is replaced, so writing it twice changes nothing. The
//     marker is removed once `vRELEASE` is a published GitHub release, by
//     develop's .github/workflows/release-notes-published.yml
//     (tests/tools/release-notes-published.js).
//
//   node release-prepare-notes.js stale PAGE RELEASE PRS_JSON [EXCLUDE]
//
//     Whether a WAITING release run has gone stale (#2908): PRS_JSON is
//     `gh pr list --base LINE --state merged --json
//     number,title,body,files,mergeCommit` from the run's commit's day on,
//     and EXCLUDE a file of merge commits, one a line, that are the run's
//     commit or its ancestors (build-container.yml's *Check the release is
//     still this run's* works them out with git). Exits 1, naming them,
//     when any other pull request carries a note for RELEASE: a body note
//     bodyNote() reads that is not `None`, or a change to PAGE. The same
//     bodyNote() as `gather`, so what would be gathered and what makes a
//     run stale cannot disagree.
//
//   node release-prepare-notes.js page RELEASE
//
//     Prints the path of RELEASE's release-notes page in the current
//     directory's tree: its own page, docs/release-notes/vRELEASE.md, since
//     rcbj's decision of 2026-12-18 that every release has one, in one
//     place for every line (printed whether it exists yet or not: `gather`
//     and `prerelease` make it). In a tree without docs/release-notes/, the
//     line's release-notes.md, and exit 1 when there is none. THE DOCS FOLDERS
//     ARE NAMED BY LINE SINCE #2897 (rcbj 2026-12-17: "refer to it as
//     1.1.x, 1.2.x"): docs/vM.N.x/ on develop and main, while a maintenance
//     branch cut before the rename keeps docs/vM.N.0/ (1.1.x: the site is
//     never built from it). So the .x folder is taken when it is there and
//     the .0 folder otherwise, and the one place that decides it is here,
//     for prepare-release.sh and both of build-container.yml's readers.
//
//   node release-prepare-notes.js title RELEASE VERSION
//
//     Prints the GitHub release's title, `vRELEASE (VERSION)`, with ` LTS`
//     after it when RELEASE's line has `lts: true` in docs/_data/versions.yml
//     (#2992). build-container.yml's *Publish the GitHub release* reads it.
//
// A LEAF that requires only node's own modules, because it runs on the
// workstation that prepares the release, where tests/node_modules may not
// be installed; its log goes to STDERR. `tests/prepare_release.js` holds it.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

var DEBUG = false;
var LOG_TAG = '[release-prepare-notes]';
var log = {
  debug: function (...args) {
    if (!DEBUG) return;
    console.error(LOG_TAG, ...args);
  },
  info: function (...args) {
    console.error(LOG_TAG, ...args);
  }
};

// The kinds in the order the loop draws them, and each group's heading
// (rcbj, 2026-12-18: Security, Behaviour changes, New features, Changes,
// Fixes, Dependencies; docs/CLAUDE.md, *Release notes*;
// tests/release_notes.js holds both). Metadata (rcbj, 2026-12-19) is last:
// a change to what describes the release, such as an image's tags, is the
// least urgent thing in the section for an operator.
const KINDS = {
  security: 'Security',
  'behaviour-change': 'Behaviour changes',
  added: 'New features',
  changed: 'Changes',
  fixed: 'Fixes',
  dependency: 'Dependencies',
  metadata: 'Metadata'
};

// Where a note's pull request is (its `pr`).
const PULL_URL = 'https://github.com/rcbj/iya-sts/pull/';

const RELEASE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const LINE = /^[0-9]+\.[0-9]+\.x$/;

// THE PRERELEASE MARKER (#2908): the one line, directly under a `## M.N.O`
// heading of develop's page of a line, that says the release is prepared
// and not yet published. prepare-release.sh writes it with the section
// (`prerelease`), and release-notes-published.yml removes it once vM.N.O is
// a published GitHub release. Found by exact match of the whole line, so
// its text is fixed: change it here and nowhere else, and only when no page
// on develop holds the old one.
const PRERELEASE_MARKER = '*Prerelease: not yet published.*';

// WHERE EVERY RELEASE'S OWN PAGE IS (rcbj, 2026-12-18: "it should be its
// own release notes page (in common place)"): docs/release-notes/vM.N.O.md,
// one page per release of every line, beside index.md, which lists them
// (docs/CLAUDE.md, *Release notes*). Relative to the repository's top.
const RELEASE_PAGES = 'docs/release-notes';
// The documentation versions, whose `lts: true` titleOf() reads.
const VERSIONS_FILE = 'docs/_data/versions.yml';

/**
 * A release's page before it has any notes: the front matter the site's
 * lists sort by (`release_order`, M, N and O at a thousand each) and the
 * title. `gather` and `prerelease` start from it when the page is not there.
 * @param {string} release - M.N.O
 * @returns {string} the page
 */
function skeleton(release) {
  log.debug('Entering skeleton().');
  const order = release.split('.').reduce(function (a, n) {
    return a * 1000 + Number(n);
  }, 0);
  log.debug('Leaving skeleton().');
  return '---\ntitle: "Release notes: ' + release + '"\nrelease: "' +
    release + '"\nrelease_order: ' + order + '\n---\n\n# Release notes\n';
}

/**
 * Whether a pull request's file is a release-notes page: the release's own
 * page, or any page of the older arrangement (a line's release-notes.md),
 * which a port written before the release pages existed changed instead.
 * @param {string} file - a path, as a pull request's files name it
 * @param {string} pagePath - the release's page
 * @returns {boolean}
 */
function isNotesPage(file, pagePath) {
  log.debug('Entering isNotesPage().');
  const yes = file === pagePath ||
    /^docs\/(release-notes\/v[0-9.]+\.md|v[^/]+\/release-notes\.md)$/
      .test(String(file || ''));
  log.debug('Leaving isNotesPage().');
  return yes;
}

/**
 * A release's line, `M.N.x`.
 * @param {string} release - M.N.O
 * @returns {string} M.N.x
 */
function lineOf(release) {
  log.debug('Entering lineOf().');
  log.debug('Leaving lineOf().');
  return release.replace(/\.[0-9]+$/, '.x');
}

/**
 * One scalar of a fragment's small YAML front matter, as
 * tests/release_notes.js reads it.
 * @param {string} raw - the text after `key:`
 * @returns {string} the value
 */
function scalar(raw) {
  log.debug('Entering scalar().');
  const v = raw.trim();
  if (v.startsWith('"')) {
    log.debug('Leaving scalar(). Double-quoted.');
    return JSON.parse(v);
  }
  if (v.startsWith("'")) {
    const m = /^'((?:[^']|'')*)'\s*(?:#.*)?$/.exec(v);
    if (!m) {
      log.debug('Leaving scalar(). Unterminated.');
      throw new Error('unterminated quoted value: ' + v);
    }
    log.debug('Leaving scalar(). Single-quoted.');
    return m[1].replace(/''/g, "'");
  }
  log.debug('Leaving scalar().');
  return v.replace(/\s+#.*$/, '').trim();
}

/**
 * A fragment's front matter and body.
 * @param {string} text - the file
 * @returns {{ fields: Record<string, string>, body: string }}
 */
function parseFragment(text) {
  log.debug('Entering parseFragment().');
  const m = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(text);
  if (!m) {
    log.debug('Leaving parseFragment(). No front matter.');
    throw new Error('no front matter block');
  }
  /** @type {Record<string, string>} */
  const fields = {};
  m[1].split('\n').forEach(function (line) {
    const kv = /^([A-Za-z_][A-Za-z0-9_-]*):(.*)$/.exec(line);
    if (kv) {
      fields[kv[1]] = scalar(kv[2]);
    }
  });
  log.debug('Leaving parseFragment().');
  return { fields: fields, body: m[2] };
}

/**
 * The heading the page's loop draws for a fragment: its title, and its
 * pull request when it names one (rcbj, 2026-12-18: no kind label, the
 * group says it; the pull request's number only, never the issue).
 * @param {Record<string, string>} fields - its front matter
 * @returns {string} the heading text
 */
function headingOf(fields) {
  log.debug('Entering headingOf().');
  const pr = /^[1-9][0-9]*$/.test(String(fields.pr || '')) ?
    ' ([#' + fields.pr + '](' + PULL_URL + fields.pr + '))' : '';
  log.debug('Leaving headingOf().');
  return fields.title + pr;
}

/**
 * Every fragment of a folder, in the loop's order: by kind, then by issue,
 * then by file name (the loop leaves two of one issue in no fixed order).
 * @param {string} dir - the folder
 * @returns {{ file: string, fields: Record<string, string>,
 *   body: string }[]}
 */
function fragmentsIn(dir) {
  log.debug('Entering fragmentsIn().');
  if (!fs.existsSync(dir)) {
    log.debug('Leaving fragmentsIn(). No folder.');
    return [];
  }
  const order = Object.keys(KINDS);
  const all = fs.readdirSync(dir).filter(function (f) {
    return /\.md$/.test(f);
  }).map(function (f) {
    const p = parseFragment(fs.readFileSync(path.join(dir, f), 'utf8'));
    return { file: f, fields: p.fields, body: p.body };
  });
  all.sort(function (a, b) {
    const k = order.indexOf(a.fields.kind) - order.indexOf(b.fields.kind);
    if (k !== 0) {
      return k;
    }
    const i = Number(a.fields.issue) - Number(b.fields.issue);
    if (i !== 0) {
      return i;
    }
    return a.file < b.file ? -1 : (a.file > b.file ? 1 : 0);
  });
  log.debug('Leaving fragmentsIn().');
  return all;
}

/**
 * One fragment as the page shows it: its heading and its body as written.
 * @param {{ fields: Record<string, string>, body: string }} f - a fragment
 * @returns {string} markdown
 */
function render(f) {
  log.debug('Entering render().');
  log.debug('Leaving render().');
  return '### ' + headingOf(f.fields) + '\n\n' + f.body.trim() + '\n';
}

/**
 * The fragments as the page's loop draws them (rcbj, 2026-12-18): a `###`
 * heading per kind that has notes, in the loop's order, and each note a
 * `####` heading over its body, whose own `####` headings become `#####`
 * (the loop does the same to the HTML).
 * @param {{ fields: Record<string, string>, body: string }[]} notes - in
 *   the loop's order (fragmentsIn())
 * @param {string} [linkBase] - what a note's relative link is prefixed
 *   with (rebase())
 * @returns {string} markdown
 */
function grouped(notes, linkBase) {
  log.debug('Entering grouped().');
  /** @type {string[]} */
  const out = [];
  Object.keys(KINDS).forEach(function (kind) {
    const these = notes.filter(function (f) {
      return f.fields.kind === kind;
    });
    if (!these.length) {
      return;
    }
    out.push('### ' + KINDS[kind] + '\n');
    these.forEach(function (f) {
      out.push('#### ' + headingOf(f.fields) + '\n\n' +
        rebase(f.body.trim().replace(/^#### /gm, '##### '), linkBase) +
        '\n');
    });
  });
  log.debug('Leaving grouped().');
  return out.join('\n');
}

/**
 * A note's relative links, made relative to a page somewhere else. A note
 * is written beside its line's pages (`[LDAP](ldap.md#limits)` names
 * docs/v1.2.x/ldap.md) and drawn on its release's own page in
 * docs/release-notes/, so each link that is not absolute, a fragment or a
 * `../` path already gets BASE in front (`../v1.2.x/`), as the page's loop
 * does to the HTML. An empty BASE changes nothing.
 * @param {string} text - markdown
 * @param {string} [base] - the prefix, ending in `/`
 * @returns {string} markdown
 */
function rebase(text, base) {
  log.debug('Entering rebase().');
  if (!base) {
    log.debug('Leaving rebase(). Unchanged.');
    return text;
  }
  const out = text.replace(/\]\(([^)\s]+)\)/g, function (m, target) {
    if (/^([a-z][a-z0-9+.-]*:|\/|#|\.\.\/)/i.test(target)) {
      return m;
    }
    return '](' + base + target + ')';
  });
  log.debug('Leaving rebase().');
  return out;
}

/**
 * Where PAGE's `## RELEASE` section is: the heading's line index and the
 * index of the next `## ` heading (or the end).
 * @param {string[]} lines - the page
 * @param {string} release - M.N.O
 * @returns {{ at: number, end: number }} at is -1 when there is none
 */
function sectionOf(lines, release) {
  log.debug('Entering sectionOf().');
  const h = '## ' + release;
  const at = lines.findIndex(function (l) {
    return l === h || l.indexOf(h + ' ') === 0;
  });
  let end = lines.length;
  if (at >= 0) {
    for (let k = at + 1; k < lines.length; k++) {
      if (/^## /.test(lines[k])) {
        end = k;
        break;
      }
    }
  }
  log.debug('Leaving sectionOf().');
  return { at: at, end: end };
}

/**
 * The loop in a section, folded into text (main's release).
 * @param {string} pageText - the page
 * @param {string} release - M.N.O
 * @param {string} fragmentsRoot - docs/_release_notes
 * @param {string} [linkBase] - the prefix of a note's relative link
 *   (rebase()): `../vM.N.x/` on a release's own page
 * @returns {{ ok: true, text: string, folder: string, count: number } |
 *   { ok: false, problem: string }}
 */
function fold(pageText, release, fragmentsRoot, linkBase) {
  log.debug('Entering fold().');
  const lines = pageText.split('\n');
  const s = sectionOf(lines, release);
  if (s.at < 0) {
    log.debug('Leaving fold(). No section.');
    return { ok: false, problem: 'the page has no `## ' + release +
      '` section' };
  }
  const body = lines.slice(s.at + 1, s.end);
  const liquid = body.map(function (l, k) {
    return /\{%/.test(l) ? k : -1;
  }).filter(function (k) {
    return k >= 0;
  });
  if (!liquid.length) {
    log.debug('Leaving fold(). Already text.');
    return { ok: true, text: pageText, folder: '', count: 0 };
  }
  const where = /where_exp:[^\n]*'\/([^/']+)\/'/.exec(body.join('\n'));
  if (!where) {
    log.debug('Leaving fold(). No folder.');
    return { ok: false, problem: 'the `## ' + release + '` loop names no ' +
      'folder (`where_exp: … \'/vM.N.O/\'`)' };
  }
  const folder = where[1];
  const notes = fragmentsIn(path.join(fragmentsRoot, folder));
  if (!notes.length) {
    log.debug('Leaving fold(). No fragments.');
    return { ok: false, problem: 'no fragment under ' +
      path.join(fragmentsRoot, folder) };
  }
  // From the explanatory comment above the loop (when there is one) to the
  // loop's last line: what the site drew there, and nothing else, is what
  // replaces it.
  let first = liquid[0];
  for (let k = first - 1; k >= 0; k--) {
    if (/^<!--/.test(body[k].trim())) {
      first = k;
      break;
    }
    if (body[k].trim() && !/-->$/.test(body[k].trim()) &&
        !/^\s/.test(body[k])) {
      break;
    }
  }
  const last = liquid[liquid.length - 1];
  const drawn = grouped(notes, linkBase);
  const before = body.slice(0, first);
  const after = body.slice(last + 1);
  while (before.length && !before[before.length - 1].trim()) {
    before.pop();
  }
  while (after.length && !after[0].trim()) {
    after.shift();
  }
  const out = lines.slice(0, s.at + 1)
    .concat(before, [''], drawn.split('\n'),
      after.length ? after : [], lines.slice(s.end));
  log.debug('Leaving fold().');
  return { ok: true, text: out.join('\n'), folder: folder,
    count: notes.length };
}

/**
 * The release note in a pull request's body, or null: the section headed
 * `## M.N.x release note` (the release's line: the form a port into a
 * maintenance branch is written with since #2908, because nobody knows
 * which patch a port will ship in when it is written) or
 * `## RELEASE release note`, whichever comes first.
 * @param {string} body - the pull request's body
 * @param {string} release - M.N.O
 * @returns {string | null} the note's text, trimmed
 */
function bodyNote(body, release) {
  log.debug('Entering bodyNote().');
  const lines = String(body || '').replace(/\r/g, '').split('\n');
  const forms = [release, lineOf(release)].map(function (v) {
    return v.replace(/\./g, '\\.');
  }).join('|');
  const head = new RegExp('^#{1,2}\\s+(?:' + forms +
    ')\\s+release\\s+note\\s*$', 'i');
  const at = lines.findIndex(function (l) {
    return head.test(l.trim());
  });
  if (at < 0) {
    log.debug('Leaving bodyNote(). None.');
    return null;
  }
  const out = [];
  for (let k = at + 1; k < lines.length; k++) {
    if (/^#{1,2}\s/.test(lines[k]) || /^🤖 Generated with/.test(lines[k])) {
      break;
    }
    out.push(lines[k]);
  }
  log.debug('Leaving bodyNote().');
  return out.join('\n').trim();
}

/**
 * The other patches of RELEASE's line that a pull request's body has a
 * `## M.N.P release note` for (#2908): `1.1.1` in a body read for 1.1.2.
 * @param {string} body - the pull request's body
 * @param {string} release - M.N.O
 * @returns {string[]} each such M.N.P, as written
 */
function otherPatchNotes(body, release) {
  log.debug('Entering otherPatchNotes().');
  const mn = release.replace(/\.[0-9]+$/, '').replace(/\./g, '\\.');
  const head = new RegExp('^#{1,2}\\s+(' + mn +
    '\\.[0-9]+)\\s+release\\s+note\\s*$', 'i');
  const out = [];
  String(body || '').replace(/\r/g, '').split('\n').forEach(function (l) {
    const m = head.exec(l.trim());
    if (m && m[1] !== release && out.indexOf(m[1]) < 0) {
      out.push(m[1]);
    }
  });
  log.debug('Leaving otherPatchNotes().');
  return out;
}

/**
 * Whether a pull request's title or body names pull request N as `#N`.
 * @param {any} pr - a pull request
 * @param {number} n - the number
 * @returns {boolean}
 */
function mentions(pr, n) {
  log.debug('Entering mentions().');
  const re = new RegExp('#' + n + '(?![0-9])');
  log.debug('Leaving mentions().');
  return re.test(String(pr.title || '')) || re.test(String(pr.body || ''));
}

/**
 * A note's `###` headings, as written.
 * @param {string} text - markdown
 * @returns {string[]}
 */
function headingsOf(text) {
  log.debug('Entering headingsOf().');
  log.debug('Leaving headingsOf().');
  return String(text).split('\n').filter(function (l) {
    return /^### \S/.test(l);
  }).map(function (l) {
    return l.trim();
  });
}

// A MAINTENANCE RELEASE'S SECTION IN rcbj's FORMAT (2026-12-18): `###`
// groups in this order, each entry a `####` heading ending with its pull
// request, `([#N](…/pull/N))`, and no "Security:" or "Fixed:" label (the
// group says it). gather() reads a section in that form and adds to it in
// that form; docs/CLAUDE.md, *Release notes*, is the format. Metadata
// (rcbj, 2026-12-19) goes after Dependencies, because what describes the
// release (an image's tags, say) is the least urgent for an operator.
const SECTION_GROUPS = ['Security', 'Behaviour changes', 'New features',
  'Changes', 'Fixes', 'Dependencies', 'Metadata'];

// The group of a develop note's `kind`.
const KIND_GROUP = {
  security: 'Security',
  'behaviour-change': 'Behaviour changes',
  added: 'New features',
  changed: 'Changes',
  fixed: 'Fixes',
  dependency: 'Dependencies',
  metadata: 'Metadata'
};

// The pull request a heading ends with, and the label a port's heading may
// still begin with (the form before 2026-12-18; `Metadata:` since
// 2026-12-19).
const HEADING_PR = /\s*\(\[#([1-9][0-9]*)\]\([^)]*\/pull\/([1-9][0-9]*)\)\)\s*$/;
const HEADING_LABEL = /^(security|fixed|metadata)\s*:\s*/i;

// The group each label says.
/** @type {Record<string, string>} */
const LABEL_GROUP = {
  security: 'Security',
  fixed: 'Fixes',
  metadata: 'Metadata'
};

// Where a pull request is, when its JSON carries no `url`.
const SECTION_PULL_URL = 'https://github.com/rcbj/iya-sts/pull/';

// A dependency's note is titled with the package and its version, as
// "node-forge 1.4.4" or "protobufjs 7.6.6".
const PACKAGE_VERSION = /^@?[a-z0-9][a-z0-9._/-]*\s+v?[0-9]+(\.[0-9]+)+\S*$/;

/**
 * A heading's text with no `#`, no pull request link and no label, in
 * lower case: what two spellings of one entry have in common.
 * @param {string} h - a heading line, or its text
 * @returns {string}
 */
function plainHeading(h) {
  log.debug('Entering plainHeading().');
  const text = String(h).replace(/^#+\s*/, '').replace(HEADING_PR, '')
    .replace(HEADING_LABEL, '').replace(/\s+/g, ' ').trim().toLowerCase();
  log.debug('Leaving plainHeading().');
  return text;
}

/**
 * The pull requests a section's entries end with.
 * @param {string} section - the section's text
 * @returns {Set<number>}
 */
function linkedPrs(section) {
  log.debug('Entering linkedPrs().');
  /** @type {Set<number>} */
  const out = new Set();
  String(section).split('\n').forEach(function (l) {
    const m = /^#{3,5} /.test(l) ? HEADING_PR.exec(l) : null;
    if (m && m[1] === m[2]) {
      out.add(Number(m[1]));
    }
  });
  log.debug('Leaving linkedPrs().');
  return out;
}

/**
 * The group a port's note heading belongs in, from its label or its title;
 * null when neither says (the person preparing the release chooses).
 * @param {string} heading - a `### ` heading line
 * @returns {string | null}
 */
function groupOfHeading(heading) {
  log.debug('Entering groupOfHeading().');
  const text = String(heading).replace(/^#+\s*/, '').replace(HEADING_PR, '')
    .trim();
  const label = HEADING_LABEL.exec(text);
  let group = null;
  if (label) {
    group = LABEL_GROUP[label[1].toLowerCase()];
  } else if (PACKAGE_VERSION.test(text)) {
    group = 'Dependencies';
  }
  log.debug('Leaving groupOfHeading().');
  return group;
}

/**
 * One entry as the section shows it: `#### TITLE ([#N](URL))`, its body
 * below, the body's own `####` headings made `#####`.
 * @param {string} title - the title, label and link already gone
 * @param {string} body - the body
 * @param {number} pr - its pull request
 * @param {string} url - its pull request's address
 * @returns {string} markdown
 */
function sectionEntry(title, body, pr, url) {
  log.debug('Entering sectionEntry().');
  let t = title.trim();
  if (!PACKAGE_VERSION.test(t)) {
    t = t.charAt(0).toUpperCase() + t.slice(1);
  }
  const text = '#### ' + t + ' ([#' + pr + '](' + url + '))\n\n' +
    String(body).trim().replace(/^#### /gm, '##### ') + '\n';
  log.debug('Leaving sectionEntry().');
  return text;
}

/**
 * A port's note as entries of the section, each in its group; a note
 * whose text is not all under `###` headings, or a heading whose group
 * nothing says, is refused by name (never guessed).
 * @param {string} note - the note, as bodyNote() gives it
 * @param {number} pr - the pull request
 * @param {string} url - its address
 * @returns {{ entries: { group: string, text: string }[],
 *   problem: string | null }}
 */
function noteEntries(note, pr, url) {
  log.debug('Entering noteEntries().');
  /** @type {{ group: string, text: string }[]} */
  const entries = [];
  const lines = String(note).split('\n');
  let k = 0;
  while (k < lines.length && !/^### \S/.test(lines[k])) {
    if (lines[k].trim()) {
      log.debug('Leaving noteEntries(). Text outside an entry.');
      return { entries: [], problem: 'its note has text that is under no ' +
        '`###` heading, so no entry and no group can be made of it: give ' +
        'it a `### Security: …`, `### Fixed: …`, `### Metadata: …` or ' +
        '`### <package> <version>` heading, or write it into the section ' +
        'by hand' };
    }
    k++;
  }
  while (k < lines.length) {
    const head = lines[k];
    const body = [];
    k++;
    while (k < lines.length && !/^### \S/.test(lines[k])) {
      body.push(lines[k]);
      k++;
    }
    const group = groupOfHeading(head);
    if (!group) {
      log.debug('Leaving noteEntries(). No group.');
      return { entries: [], problem: 'nothing says which group `' + head +
        '` belongs in: begin it `### Security:`, `### Fixed:` or ' +
        '`### Metadata:` (or title it `<package> <version>`), or write it ' +
        'into the section by hand' };
    }
    const title = head.replace(/^#+\s*/, '').replace(HEADING_PR, '')
      .replace(HEADING_LABEL, '');
    entries.push({ group: group, text: sectionEntry(title, body.join('\n'),
      pr, url) });
  }
  log.debug('Leaving noteEntries().');
  return { entries: entries, problem: null };
}

/**
 * A section's lines with entries added, each at the end of its group, a
 * group that is not there yet made in SECTION_GROUPS' order. A section
 * holding a `###` heading that is not a group is in the form before
 * 2026-12-18 and is refused.
 * @param {string[]} kept - the section's lines (no `## ` heading)
 * @param {{ group: string, text: string }[]} entries - to add
 * @returns {{ lines: string[], problem: string | null }}
 */
function intoGroups(kept, entries) {
  log.debug('Entering intoGroups().');
  /** @type {string[]} */
  const preface = [];
  /** @type {Record<string, string[]>} */
  const groups = {};
  /** @type {string | null} */
  let current = null;
  for (let k = 0; k < kept.length; k++) {
    const m = /^### (.+?)\s*$/.exec(kept[k]);
    if (m) {
      if (SECTION_GROUPS.indexOf(m[1]) < 0) {
        log.debug('Leaving intoGroups(). Not grouped.');
        return { lines: kept, problem: 'the section has `' + kept[k] +
          '`, which is not one of its groups (' + SECTION_GROUPS.join(', ') +
          '): put its entries into groups by hand (docs/CLAUDE.md, ' +
          '*Release notes*), then prepare again' };
      }
      current = m[1];
      groups[current] = groups[current] || [];
      continue;
    }
    if (current === null) {
      preface.push(kept[k]);
    } else {
      groups[current].push(kept[k]);
    }
  }
  entries.forEach(function (e) {
    const g = groups[e.group] = groups[e.group] || [];
    while (g.length && !g[g.length - 1].trim()) {
      g.pop();
    }
    g.push('');
    e.text.replace(/\n+$/, '').split('\n').forEach(function (l) {
      g.push(l);
    });
  });
  /** @type {string[]} */
  let out = preface.slice();
  while (out.length && !out[out.length - 1].trim()) {
    out.pop();
  }
  SECTION_GROUPS.forEach(function (name) {
    const g = groups[name];
    if (!g) {
      return;
    }
    while (g.length && !g[0].trim()) {
      g.shift();
    }
    while (g.length && !g[g.length - 1].trim()) {
      g.pop();
    }
    if (out.length) {
      out.push('');
    }
    out = out.concat(['### ' + name, ''], g);
  });
  log.debug('Leaving intoGroups().');
  return { lines: out, problem: null };
}

/**
 * A maintenance release's notes gathered into its section.
 * @param {{ pageText: string, pagePath: string, release: string,
 *   line: string, prs: any[], fragments: { file: string,
 *   fields: Record<string, string>, body: string }[],
 *   developPrs: Record<string, { pr: number | null, why?: string }>,
 *   earlier?: any[], allowOwed: boolean, linkBase?: string }} input -
 *   the page (and its path
 *   relative to the repository, as a pull request's files name it), the
 *   release, the line, the pull requests merged since the last release
 *   tag, every develop fragment, the develop pull request that added each
 *   fragment naming the line (by its path under the fragments root), and
 *   the pull requests merged into the line BEFORE the last release tag
 *   (a port among them was released already: not owed, not added), and
 *   the prefix of an added note's relative link (rebase(): `../vM.N.x/`
 *   on a release's own page, where a note written beside the line's
 *   pages is drawn)
 * @returns {{ ok: boolean, text: string, report: string, owed: string[],
 *   misnoted: string[], unplaced: string[], added: number,
 *   problem?: string }}
 */
function gather(input) {
  log.debug('Entering gather().');
  const release = input.release;
  const lines = input.pageText.split('\n');
  let s = sectionOf(lines, release);
  if (s.at < 0) {
    // Above the line's newest section: the first `## ` after the title.
    let k = lines.findIndex(function (l) {
      return /^## /.test(l);
    });
    if (k < 0) {
      k = lines.length;
    }
    lines.splice(k, 0, '## ' + release, '');
    s = sectionOf(lines, release);
  }
  const section = lines.slice(s.at + 1, s.end).join('\n');
  // What the section holds already, in rcbj's format of 2026-12-18 or the
  // form before it: each entry's plain heading, and the pull request each
  // entry ends with (a port's note is answered by either).
  const have = new Set(section.split('\n').filter(function (l) {
    return /^#{3,5} \S/.test(l);
  }).map(plainHeading));
  const linked = linkedPrs(section);
  /** @type {{ group: string, text: string }[]} */
  const add = [];
  /** @type {string[]} */
  const unplaced = [];
  /** @type {string[]} */
  const report = [];
  /** @type {Record<string, boolean>} */
  const decided = {};
  const prs = (input.prs || []).slice().sort(function (a, b) {
    return a.number - b.number;
  });
  /** @type {string[]} */
  const misnoted = [];
  prs.forEach(function (pr) {
    const other = otherPatchNotes(pr.body, release);
    if (other.length) {
      misnoted.push('#' + pr.number + ' (' + pr.title + '): `## ' +
        other.join(' release note`, `## ') + ' release note`');
    }
    const note = bodyNote(pr.body, release);
    const touched = (pr.files || []).some(function (f) {
      return f && isNotesPage(f.path, input.pagePath);
    });
    decided[pr.number] = note !== null || touched;
    const ref = '#' + pr.number + ' (' + pr.title + ')';
    if (note === null) {
      report.push('* ' + ref + ': ' + (touched ? 'wrote its note into ' +
        'the page' : 'no `' + release + ' release note` section'));
      return;
    }
    if (!note || /^none\b/i.test(note)) {
      report.push('* ' + ref + ': no note (`' +
        (note.split('\n')[0] || 'empty') + '`)');
      return;
    }
    const hs = headingsOf(note);
    if (linked.has(pr.number) || (hs.length && hs.every(function (h) {
      return have.has(plainHeading(h));
    }))) {
      report.push('* ' + ref + ': its note is in the page already');
      return;
    }
    const got = noteEntries(note, pr.number,
      pr.url || SECTION_PULL_URL + pr.number);
    if (got.problem) {
      unplaced.push(ref + ': ' + got.problem);
      report.push('* ' + ref + ': REFUSED, ' + got.problem);
      return;
    }
    got.entries.forEach(function (e) {
      add.push({ group: e.group, text: rebase(e.text, input.linkBase) });
    });
    hs.forEach(function (h) {
      have.add(plainHeading(h));
    });
    linked.add(pr.number);
    report.push('* ' + ref + ': note added' +
      (hs.length ? ' (' + hs.join('; ').replace(/### /g, '') + ')' : ''));
  });
  /** @type {string[]} */
  const owed = [];
  (input.fragments || []).forEach(function (f) {
    const names = String(f.fields.backport || '').split(',').map(
      function (x) {
        return x.trim();
      });
    if (names.indexOf(input.line) < 0) {
      return;
    }
    const issue = String(f.fields.issue || '');
    // Matched by the DEVELOP PULL REQUEST, never the issue (#2908).
    const dev = (input.developPrs || {})[f.file] || { pr: null,
      why: 'prepare-release.sh looked up no develop pull request for it' };
    let what = f.file + ' (#' + issue + ', ' + headingOf(f.fields) + ')';
    if (!dev.pr) {
      owed.push(what + ': its develop pull request is not known (' +
        (dev.why || 'no reason given') + '), so no port can answer it');
      return;
    }
    const devPr = Number(dev.pr);
    const by = prs.filter(function (pr) {
      return mentions(pr, devPr);
    });
    const before = (input.earlier || []).filter(function (pr) {
      return mentions(pr, devPr);
    });
    if (!by.length && before.length) {
      // Ported, and released in an earlier patch of the line (#2908: until
      // then every note ported before the last tag read as owed again).
      report.push('* develop ' + what + ': ported in ' + before.map(
        function (pr) {
          return '#' + pr.number;
        }).join(', ') + ', before the last release tag');
      return;
    }
    if (!by.length) {
      owed.push(what + ': no pull request merged into ' + input.line +
        ' names its develop pull request #' + devPr + ' (`ports: #' +
        devPr + '`)');
      return;
    }
    what = what.replace(/\)$/, ', develop #' + devPr + ')');
    if (by.some(function (pr) {
      return decided[pr.number];
    })) {
      report.push('* develop ' + what + ': ported in ' + by.map(
        function (pr) {
          return '#' + pr.number;
        }).join(', ') + ', whose own note stands');
      return;
    }
    const plain = plainHeading(f.fields.title || headingOf(f.fields));
    if (have.has(plain) || by.some(function (pr) {
      return linked.has(pr.number);
    })) {
      report.push('* develop ' + what + ': in the page already');
      return;
    }
    const group = KIND_GROUP[f.fields.kind];
    if (!group) {
      unplaced.push('develop ' + what + ': its kind `' + f.fields.kind +
        '` names no group of the section');
      report.push('* develop ' + what + ': REFUSED, its kind names no group');
      return;
    }
    add.push({ group: group, text: rebase(sectionEntry(f.fields.title ||
      headingOf(f.fields), f.body, by[0].number,
      by[0].url || SECTION_PULL_URL + by[0].number), input.linkBase) });
    have.add(plain);
    report.push('* develop ' + what + ': ported in ' + by.map(
      function (pr) {
        return '#' + pr.number;
      }).join(', ') + ' with no note of its own; the develop note added');
  });
  if (owed.length) {
    report.push('');
    report.push('Backports OWED (a develop note names ' + input.line +
      ', and no pull request merged into it names the develop pull ' +
      'request that added the note):');
    owed.forEach(function (o) {
      report.push('* ' + o);
    });
  }
  if (misnoted.length) {
    report.push('');
    report.push('REFUSED: a release note for another patch of ' +
      input.line + ' (' + release + ' is being prepared). Edit each pull ' +
      'request\'s body to say `## ' + input.line + ' release note`, the ' +
      'form a port is written with, and prepare again:');
    misnoted.forEach(function (o) {
      report.push('* ' + o);
    });
  }
  // The section's existing text, then each new note, one blank line apart.
  const kept = lines.slice(s.at + 1, s.end);
  while (kept.length && !kept[kept.length - 1].trim()) {
    kept.pop();
  }
  let merged = kept.slice();
  /** @type {string | null} */
  let grouping = null;
  if (add.length && !unplaced.length) {
    const into = intoGroups(kept, add);
    grouping = into.problem;
    merged = into.lines.slice();
  }
  merged.push('');
  while (merged.length && !merged[0].trim()) {
    merged.shift();
  }
  const out = lines.slice(0, s.at + 1).concat([''], merged,
    lines.slice(s.end));
  const text = out.join('\n');
  const now = sectionOf(text.split('\n'), release);
  const filled = text.split('\n').slice(now.at + 1, now.end)
    .some(function (l) {
      return /\S/.test(l);
    });
  let problem;
  if (unplaced.length) {
    report.push('');
    report.push('REFUSED: a note this cannot place in a group of the ' +
      'section:');
    unplaced.forEach(function (o) {
      report.push('* ' + o);
    });
  }
  if (grouping) {
    problem = grouping;
  } else if (unplaced.length) {
    problem = unplaced.length + ' note(s) could not be placed in a group ' +
      '(listed); give each a group, or write it in by hand';
  } else if (misnoted.length) {
    problem = misnoted.length + ' merged pull request(s) carry a note for ' +
      'another patch of ' + input.line + ' (listed: ' + misnoted.map(
      function (m) {
        return m.split(' ')[0];
      }).join(', ') + '); make each `## ' + input.line + ' release note`';
  } else if (!filled) {
    problem = 'the `## ' + release + '` section is empty: no pull request ' +
      'merged into ' + input.line + ' since the last release carries a note';
  } else if (owed.length && !input.allowOwed) {
    problem = owed.length + ' backport(s) owed to ' + input.line +
      ' (listed); merge them first, or pass --allow-owed';
  }
  log.debug('Leaving gather().');
  return { ok: !problem, text: text, report: report.join('\n'),
    owed: owed, misnoted: misnoted, unplaced: unplaced, added: add.length,
    problem: problem };
}

/**
 * A maintenance release's section on develop's page of its line, marked
 * as a prerelease (#2908): `## RELEASE`, PRERELEASE_MARKER, and the
 * section's text, above the line's newest `## M.N.P` section (the first
 * `## ` heading when the page has none), or in place of a `## RELEASE`
 * section that is there already, so that writing it again changes nothing.
 * @param {string} pageText - develop's page of the line
 * @param {string} release - M.N.O
 * @param {string} text - the section's text, as `section` prints it
 * @returns {{ ok: true, text: string } | { ok: false, problem: string }}
 */
function prerelease(pageText, release, text) {
  log.debug('Entering prerelease().');
  const body = String(text || '').trim();
  if (!body || /\{%/.test(body)) {
    log.debug('Leaving prerelease(). No text.');
    return { ok: false, problem: 'the `## ' + release + '` section to ' +
      'write is empty or Liquid' };
  }
  const lines = pageText.split('\n');
  const block = ['## ' + release, '', PRERELEASE_MARKER, ''].concat(
    body.split('\n'), ['']);
  const s = sectionOf(lines, release);
  let out;
  if (s.at >= 0) {
    out = lines.slice(0, s.at).concat(block, lines.slice(s.end));
  } else {
    const mn = release.replace(/\.[0-9]+$/, '').replace(/\./g, '\\.');
    const ofLine = new RegExp('^## ' + mn + '\\.[0-9]+(\\s|$)');
    let k = lines.findIndex(function (l) {
      return ofLine.test(l);
    });
    if (k < 0) {
      k = lines.findIndex(function (l) {
        return /^## /.test(l);
      });
    }
    if (k < 0) {
      k = lines.length;
    }
    out = lines.slice(0, k).concat(block, lines.slice(k));
  }
  log.debug('Leaving prerelease().');
  return { ok: true, text: out.join('\n') };
}

/**
 * Whether a waiting release run has gone stale (#2908): the pull requests
 * merged into its branch after its commit that carry a note for RELEASE.
 * @param {{ release: string, pagePath: string, prs: any[],
 *   exclude: string[] }} input - the release, its line's page (as a pull
 *   request's files name it), the pull requests merged from the run's
 *   commit's day on, and the merge commits that are the run's commit or
 *   its ancestors
 * @returns {{ stale: string[], report: string }}
 */
function stale(input) {
  log.debug('Entering stale().');
  const exclude = new Set((input.exclude || []).map(function (x) {
    return String(x).trim();
  }).filter(Boolean));
  /** @type {string[]} */
  const out = [];
  /** @type {string[]} */
  const report = [];
  (input.prs || []).slice().sort(function (a, b) {
    return a.number - b.number;
  }).forEach(function (pr) {
    const oid = pr.mergeCommit && pr.mergeCommit.oid ?
      String(pr.mergeCommit.oid) : '';
    const ref = '#' + pr.number + ' (' + pr.title + ')';
    if (oid && exclude.has(oid)) {
      report.push(ref + ': in the run\'s commit');
      return;
    }
    const note = bodyNote(pr.body, input.release);
    const touched = (pr.files || []).some(function (f) {
      return f && isNotesPage(f.path, input.pagePath);
    });
    if (touched) {
      out.push(ref + ' changed ' + input.pagePath);
    } else if (note && !/^none\b/i.test(note)) {
      out.push(ref + ' carries a ' + input.release + ' release note');
    } else {
      report.push(ref + ': merged after the run\'s commit, with no note');
    }
  });
  log.debug('Leaving stale().');
  return { stale: out, report: report.join('\n') };
}

/**
 * The fragments whose `backport` names a line, by path under the root.
 * @param {string} root - docs/_release_notes
 * @param {string} line - M.N.x
 * @returns {string[]}
 */
function backportsTo(root, line) {
  log.debug('Entering backportsTo().');
  const out = allFragments(root).filter(function (f) {
    return String(f.fields.backport || '').split(',').map(function (x) {
      return x.trim();
    }).indexOf(line) >= 0;
  }).map(function (f) {
    return f.file;
  });
  log.debug('Leaving backportsTo().');
  return out;
}

/**
 * The `## RELEASE` section's text, or a problem.
 * @param {string} pageText - the page
 * @param {string} release - M.N.O
 * @returns {{ ok: true, text: string } | { ok: false, problem: string }}
 */
function section(pageText, release) {
  log.debug('Entering section().');
  const lines = pageText.split('\n');
  const s = sectionOf(lines, release);
  if (s.at < 0) {
    log.debug('Leaving section(). Missing.');
    return { ok: false, problem: 'no `## ' + release + '` section' };
  }
  const text = lines.slice(s.at + 1, s.end).join('\n').trim();
  if (!text) {
    log.debug('Leaving section(). Empty.');
    return { ok: false, problem: 'the `## ' + release + '` section is empty' };
  }
  if (/\{%/.test(text)) {
    log.debug('Leaving section(). Liquid.');
    return { ok: false, problem: 'the `## ' + release + '` section is ' +
      'still a Liquid loop' };
  }
  log.debug('Leaving section().');
  return { ok: true, text: text };
}

/**
 * Every develop fragment under a root, each folder's in the loop's order.
 * @param {string} root - docs/_release_notes, or empty
 * @returns {{ file: string, fields: Record<string, string>,
 *   body: string }[]}
 */
function allFragments(root) {
  log.debug('Entering allFragments().');
  if (!root || !fs.existsSync(root)) {
    log.debug('Leaving allFragments(). None.');
    return [];
  }
  /** @type {{ file: string, fields: Record<string, string>,
   *   body: string }[]} */
  let out = [];
  fs.readdirSync(root).sort().forEach(function (d) {
    if (fs.statSync(path.join(root, d)).isDirectory()) {
      out = out.concat(fragmentsIn(path.join(root, d)).map(function (f) {
        return { file: d + '/' + f.file, fields: f.fields, body: f.body };
      }));
    }
  });
  log.debug('Leaving allFragments().');
  return out;
}

/**
 * A release's release-notes page, relative to the current directory.
 * EVERY RELEASE HAS A PAGE OF ITS OWN (rcbj, 2026-12-18), in one place for
 * every line: docs/release-notes/vM.N.O.md, answered whenever
 * docs/release-notes/ exists, whether the page does yet or not (`gather`
 * and `prerelease` make it, skeleton()). A tree without that folder (a
 * branch from before it) keeps its line's page: docs/vM.N.x/release-notes.md
 * when it exists, else docs/vM.N.0/release-notes.md (a maintenance branch
 * cut before #2897).
 * @param {string} release - M.N.O
 * @returns {string} the path, or '' when it is not a release or there is
 *   no page for it
 */
function pageOf(release) {
  log.debug('Entering pageOf().');
  if (!RELEASE.test(release)) {
    log.debug('Leaving pageOf(). Not a release.');
    return '';
  }
  if (fs.existsSync(RELEASE_PAGES)) {
    log.debug('Leaving pageOf(). Its own page.');
    return RELEASE_PAGES + '/v' + release + '.md';
  }
  const mn = release.replace(/\.[0-9]+$/, '');
  const found = ['x', '0'].map(function (last) {
    return 'docs/v' + mn + '.' + last + '/release-notes.md';
  }).find(function (p) {
    return fs.existsSync(p);
  }) || '';
  log.debug('Leaving pageOf().');
  return found;
}

/**
 * The title of a release's GitHub release: `vM.N.O (VERSION)`, and ` LTS`
 * after it when the release's line is a long-term support line (#2992,
 * rcbj 2026-12-19/20: "add the word LTS"). The line is the row of
 * docs/_data/versions.yml whose `label` is "M.N.x", and it is LTS when that
 * row carries `lts: true`. The rows are one flow mapping per line, written
 * here, so a line is read with a pattern rather than a YAML parser (this
 * file is a leaf, see its header). A tree without the file (a maintenance
 * branch cut before #2992) or without the row answers no LTS: the title is
 * what it always was.
 * @param {string} release - M.N.O
 * @param {string} version - M.N.O.<build>
 * @param {string} [file] - the versions file; docs/_data/versions.yml
 * @returns {string} the title, or '' when either argument is malformed
 */
function titleOf(release, version, file) {
  log.debug('Entering titleOf().');
  if (!RELEASE.test(String(release || '')) ||
      String(version || '').indexOf(release + '.') !== 0 ||
      !/^[0-9]+$/.test(String(version).slice(release.length + 1))) {
    log.debug('Leaving titleOf(). Malformed.');
    return '';
  }
  const where = file || VERSIONS_FILE;
  const line = release.replace(/\.[0-9]+$/, '') + '.x';
  let lts = false;
  if (fs.existsSync(where)) {
    lts = fs.readFileSync(where, 'utf8').split('\n').some(function (l) {
      return /^-\s*\{/.test(l) &&
        l.indexOf('label: "' + line + '"') >= 0 &&
        /[{,]\s*lts:\s*true\s*[,}]/.test(l);
    });
  }
  log.debug('Leaving titleOf().');
  return 'v' + release + ' (' + version + ')' + (lts ? ' LTS' : '');
}

// WHAT A BODY MAY HOLD, AND HOW MUCH OF IT WE LET IT HOLD (#3112, the 1.2.0
// release, 2026-12-21). 1.2.0's section alone is 472,848 characters: 442
// notes folded in. Each place a section is sent has a ceiling, and the
// release's own one is met AFTER the images are pushed and the git tags
// made, so a body over it would leave the release half published and every
// re-run refused the same way:
//   * `release`: a GitHub release's body. The REST API refuses a body over
//     125,000 characters (`body is too long`, 422). GitHub's release pages
//     do not print the number; the refusal is the documentation:
//     https://github.com/intuit/auto/issues/2418 (the API's answer quoted),
//     and the clients that cut a body to fit it, release-it's "Truncate
//     github release notes body > 124k characters" and
//     softprops/action-gh-release v2.4.2's "generated release notes can't
//     exceed 125000 characters".
//   * `pull-request`: a pull request's body. `gh pr create` answered
//     prepare-release.sh with "Body is too long (maximum is 65536
//     characters)" when it opened 1.2.0's, so #3111 was opened by hand.
//   * `summary`: a step's $GITHUB_STEP_SUMMARY, 1 MiB a step ("Job
//     summaries", GitHub's Actions documentation: "the maximum size of a job
//     summary is 1MiB" per step); over it the summary is not uploaded.
// A body is measured in UTF-8 BYTES, which are never fewer than its
// characters however GitHub counts them, and kept under `budget`, which
// leaves a margin for what GitHub adds (a line ending, an escape).
const BODY_LIMITS = {
  release: { limit: 125000, budget: 120000 },
  'pull-request': { limit: 65536, budget: 60000 },
  summary: { limit: 1048576, budget: 1000000 }
};

/**
 * A text's size as a body's ceiling counts it (BODY_LIMITS).
 * @param {string} text - the text
 * @returns {number} its UTF-8 bytes
 */
function sizeOf(text) {
  log.debug('Entering sizeOf().');
  log.debug('Leaving sizeOf().');
  return Buffer.byteLength(text, 'utf8');
}

/**
 * Where a release's notes page is on the published site: the page
 * docs/release-notes/vRELEASE.md that every release has on develop, whose
 * tree the site is built from (rcbj, 2026-12-18; a maintenance branch's own
 * tree may still keep its line's page, but the site does not show it), and
 * which carries no `permalink`, so Jekyll serves it as `.html` under the
 * site's `baseurl`. The site is the one docs/_config.yml's `url` names, or
 * docs/CNAME's host, and otherwise the repository's GitHub Pages address,
 * https://OWNER.github.io, with `baseurl` (the repository's name when the
 * file sets none).
 * @param {string} release - M.N.O
 * @param {string} repo - OWNER/NAME
 * @param {string} [docs] - the docs folder; `docs`
 * @returns {string} the URL, or '' when RELEASE or REPO is malformed
 */
function notesUrlOf(release, repo, docs) {
  log.debug('Entering notesUrlOf().');
  const m = String(repo || '').match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
  if (!RELEASE.test(String(release || '')) || !m) {
    log.debug('Leaving notesUrlOf(). Malformed.');
    return '';
  }
  const dir = docs || 'docs';
  const config = path.join(dir, '_config.yml');
  const cname = path.join(dir, 'CNAME');
  const text = fs.existsSync(config) ? fs.readFileSync(config, 'utf8') : '';
  /** @param {string} key @returns {string|null} a top-level scalar */
  const top = function (key) {
    const got = text.match(new RegExp('^' + key + ':[ \\t]*(.*)$', 'm'));
    return got ? scalar(got[1]) : null;
  };
  let site = top('url') || '';
  if (!site && fs.existsSync(cname)) {
    const host = fs.readFileSync(cname, 'utf8').trim().split('\n')[0];
    site = host ? 'https://' + host : '';
  }
  let base = top('baseurl');
  if (!site) {
    site = 'https://' + m[1].toLowerCase() + '.github.io';
    if (base === null) {
      base = '/' + m[2];
    }
  }
  const out = site.replace(/\/+$/, '') +
    String(base || '').replace(/\/+$/, '') + '/' +
    path.basename(RELEASE_PAGES) + '/v' + release + '.html';
  log.debug('Leaving notesUrlOf().');
  return out;
}

/**
 * A section as its headings only (#3112): every `###` group heading and
 * every `####` note heading, in the section's order, each note one list
 * item that keeps its heading's text and so its pull request's link. The
 * bodies, and any `#####` inside one, are left out.
 * @param {string} text - the section, as section() answers it
 * @returns {{ group: string, items: string[] }[]} the groups, in order; a
 *   note before any group heading is under group ''
 */
function headingsOutline(text) {
  log.debug('Entering headingsOutline().');
  /** @type {{ group: string, items: string[] }[]} */
  const out = [];
  let fence = false;
  String(text).split('\n').forEach(function (l) {
    if (/^\s*(```|~~~)/.test(l)) {
      fence = !fence;
      return;
    }
    if (fence) {
      return;
    }
    if (/^### /.test(l)) {
      out.push({ group: l.slice(4).trim(), items: [] });
    } else if (/^#### /.test(l)) {
      if (!out.length) {
        out.push({ group: '', items: [] });
      }
      out[out.length - 1].items.push(l.slice(5).trim());
    }
  });
  log.debug('Leaving headingsOutline().');
  return out.filter(function (g) {
    return g.items.length > 0;
  });
}

/**
 * The headings of a section (headingsOutline()) as markdown, as many of
 * them as fit in ROOM bytes: in order, a group's heading only with at least
 * one of its notes, and when they do not all fit, a last line counting the
 * notes left out and naming the page that has them.
 * @param {{ group: string, items: string[] }[]} groups - the outline
 * @param {number} room - the bytes it may take
 * @param {string} url - the notes page
 * @returns {{ text: string, shown: number, total: number }}
 */
function outlineText(groups, room, url) {
  log.debug('Entering outlineText().');
  const total = groups.reduce(function (n, g) {
    return n + g.items.length;
  }, 0);
  /** @param {number} n @returns {string} the line for N left out */
  const more = function (n) {
    return '\n…and ' + n + ' more note' + (n === 1 ? '' : 's') +
      ', on [the release notes page](' + url + ').\n';
  };
  /** @type {string[]} */
  const parts = [];
  let used = 0;
  let shown = 0;
  let full = false;
  groups.forEach(function (g) {
    g.items.forEach(function (item, k) {
      if (full) {
        return;
      }
      const head = k === 0 && g.group ? '### ' + g.group + '\n\n' : '';
      const lead = k === 0 && parts.length ? '\n' : '';
      const piece = lead + head + '* ' + item + '\n';
      const left = total - shown - 1;
      const tail = left > 0 ? sizeOf(more(total)) : 0;
      if (used + sizeOf(piece) + tail > room) {
        full = true;
        return;
      }
      parts.push(piece);
      used += sizeOf(piece);
      shown++;
    });
  });
  if (shown < total) {
    parts.push(more(total - shown));
  }
  log.debug('Leaving outlineText().');
  return { text: parts.join(''), shown: shown, total: total };
}

/**
 * What stands for AFTER (a release's change log) when it is the part that
 * does not fit: its own heading, if it starts with one, and a link to the
 * whole of it, the `**Full Changelog**` comparison GitHub's generated notes
 * end with when AFTER has one, and URL otherwise.
 * @param {string} after - the text it stands for
 * @param {string} url - where the whole of it is
 * @returns {string} markdown
 */
function afterLinkOf(after, url) {
  log.debug('Entering afterLinkOf().');
  const lines = String(after).split('\n');
  const head = lines.find(function (l) {
    return l.trim() !== '';
  }) || '';
  const full = String(after).match(/\*\*Full Changelog\*\*:\s*(\S+)/);
  const out = '\n' + (/^#{1,6} /.test(head) ? head + '\n\n' : '') +
    'The change log is too long to be carried here: it is [on GitHub](' +
    (full ? full[1] : url) + ').\n';
  log.debug('Leaving afterLinkOf().');
  return out;
}

/**
 * A body that holds a release's notes section and fits its ceiling (#3112):
 * BEFORE, the section, then AFTER. The first of these that fits BUDGET:
 *   1. the whole section and AFTER, byte for byte what the body was before
 *      #3112;
 *   2. the whole section and, for AFTER, a link to it (afterLinkOf()),
 *      when AFTER may be replaced (AFTER_URL given) and is what did not fit;
 *   3. a line naming the notes page (URL), then every note's heading under
 *      its group in the page's order (headingsOutline()), and AFTER;
 *   4. the same with AFTER's link;
 *   5. as many of those headings as fit, and a line counting the rest.
 * BEFORE is always kept whole; a BEFORE (and an AFTER that may not be
 * replaced) too large to leave room answers a problem.
 * @param {{ before: string, section: string, after: string,
 *   afterUrl?: string, url: string, budget: number }} input
 * @returns {{ ok: true, text: string, form: string, shown: number,
 *   total: number } | { ok: false, problem: string }}
 */
function fitBody(input) {
  log.debug('Entering fitBody().');
  const before = String(input.before || '');
  const section = String(input.section || '').replace(/\n*$/, '\n');
  const after = String(input.after || '');
  const budget = input.budget;
  const groups = headingsOutline(section);
  const total = groups.reduce(function (n, g) {
    return n + g.items.length;
  }, 0);
  /** @type {string[]} */
  const afters = [after];
  if (input.afterUrl) {
    const link = afterLinkOf(after, input.afterUrl);
    if (sizeOf(link) < sizeOf(after)) {
      afters.push(link);
    }
  }
  for (let k = 0; k < afters.length; k++) {
    const text = before + section + afters[k];
    if (sizeOf(text) <= budget) {
      log.debug('Leaving fitBody(). Whole.');
      return { ok: true, text: text, form: k ? 'whole, change log linked' :
        'whole', shown: total, total: total };
    }
  }
  const lead = 'These notes are too long to be carried here in full: ' +
    'every one is on [the release notes page](' + input.url + '). ' +
    'Below is each note\'s heading, in the page\'s order.\n\n';
  /** @type {{ ok: true, text: string, form: string, shown: number,
   *   total: number } | null} */
  let best = null;
  for (let k = 0; k < afters.length; k++) {
    const room = budget - sizeOf(before + lead + afters[k]);
    if (room <= 0) {
      continue;
    }
    const got = outlineText(groups, room, input.url);
    const body = { ok: /** @type {true} */ (true),
      text: before + lead + got.text + afters[k],
      form: (got.shown === got.total ? 'headings' : 'headings, cut') +
        (k ? ', change log linked' : ''), shown: got.shown,
      total: got.total };
    if (got.shown === got.total) {
      log.debug('Leaving fitBody(). Headings.');
      return body;
    }
    if (!best || got.shown > best.shown) {
      best = body;
    }
  }
  if (best) {
    log.debug('Leaving fitBody(). Headings, cut.');
    return best;
  }
  log.debug('Leaving fitBody(). No room.');
  return { ok: false, problem: 'what surrounds the notes is ' +
    sizeOf(before + afters[afters.length - 1]) + ' bytes, and leaves no ' +
    'room under ' + budget };
}

/**
 * The command line.
 * @param {string[]} args - the arguments after the script's name
 * @returns {number} the exit status
 */
function main(args) {
  log.debug('Entering main().');
  const cmd = args[0];
  if (cmd === 'page') {
    const found = pageOf(String(args[1] || ''));
    if (!found) {
      log.info('no release-notes.md for ' + args[1] + ' under docs/');
      log.debug('Leaving main(). No page.');
      return RELEASE.test(String(args[1] || '')) ? 1 : 2;
    }
    process.stdout.write(found + '\n');
    log.debug('Leaving main(). Page.');
    return 0;
  }
  if (cmd === 'title') {
    const got = titleOf(String(args[1] || ''), String(args[2] || ''));
    if (!got) {
      log.info('usage: title M.N.O M.N.O.<build>');
      log.debug('Leaving main(). Usage.');
      return 2;
    }
    process.stdout.write(got + '\n');
    log.debug('Leaving main(). Title.');
    return 0;
  }
  if (cmd === 'backports') {
    if (!args[1] || !LINE.test(String(args[2] || ''))) {
      log.info('usage: backports ROOT M.N.x');
      log.debug('Leaving main(). Usage.');
      return 2;
    }
    backportsTo(args[1], args[2]).forEach(function (f) {
      process.stdout.write(f + '\n');
    });
    log.debug('Leaving main(). Backports.');
    return 0;
  }
  if (cmd === 'notes-url') {
    const got = notesUrlOf(String(args[1] || ''), String(args[2] || ''));
    if (!got) {
      log.info('usage: notes-url M.N.O OWNER/NAME');
      log.debug('Leaving main(). Usage.');
      return 2;
    }
    process.stdout.write(got + '\n');
    log.debug('Leaving main(). Notes URL.');
    return 0;
  }
  const page = args[1];
  const release = args[2];
  if (!page || !RELEASE.test(String(release || ''))) {
    log.info('usage: fold PAGE M.N.O ROOT | gather PAGE M.N.O LINE ' +
             'PRS_JSON ROOT DEVELOP_PRS_JSON [--allow-owed|--] ' +
             '[PAGE_PATH] | section PAGE M.N.O | page M.N.O | ' +
             'backports ROOT M.N.x | title M.N.O VERSION | ' +
             'prerelease PAGE M.N.O SECTION_FILE | ' +
             'body PAGE M.N.O KIND URL BEFORE AFTER [AFTER_URL] | ' +
             'notes-url M.N.O OWNER/NAME | ' +
             'stale PAGE M.N.O PRS_JSON [EXCLUDE]');
    log.debug('Leaving main(). Usage.');
    return 2;
  }
  if (cmd === 'stale') {
    // PAGE is only compared with the pull requests' files: it need not
    // exist where this runs.
    if (!args[3]) {
      log.info('usage: stale PAGE M.N.O PRS_JSON [EXCLUDE]');
      log.debug('Leaving main(). Usage.');
      return 2;
    }
    const got = stale({ release: release, pagePath: page,
      prs: JSON.parse(fs.readFileSync(args[3], 'utf8')),
      exclude: args[4] ? fs.readFileSync(args[4], 'utf8').split('\n') : [] });
    if (got.report) {
      process.stdout.write(got.report + '\n');
    }
    if (got.stale.length) {
      process.stdout.write('STALE: merged after this run\'s commit, with ' +
        'a note for ' + release + ':\n' + got.stale.map(function (x) {
        return '* ' + x;
      }).join('\n') + '\n');
      log.debug('Leaving main(). Stale.');
      return 1;
    }
    log.debug('Leaving main(). Not stale.');
    return 0;
  }
  // A release's own page that is not there yet starts as skeleton(), for
  // the two commands that write a section into it.
  const text = !fs.existsSync(page) &&
    (cmd === 'prerelease' || cmd === 'gather') &&
    path.basename(path.dirname(path.resolve(page))) ===
      path.basename(RELEASE_PAGES) ?
    skeleton(release) : fs.readFileSync(page, 'utf8');
  if (cmd === 'prerelease') {
    const got = prerelease(text, release,
      args[3] ? fs.readFileSync(args[3], 'utf8') : '');
    if (!got.ok) {
      log.info(page + ': ' + got.problem);
      log.debug('Leaving main(). No prerelease.');
      return 1;
    }
    fs.writeFileSync(page, got.text);
    log.debug('Leaving main(). Prerelease.');
    return 0;
  }
  if (cmd === 'section') {
    const got = section(text, release);
    if (!got.ok) {
      log.info(page + ': ' + got.problem);
      log.debug('Leaving main(). No section.');
      return 1;
    }
    process.stdout.write(got.text + '\n');
    log.debug('Leaving main(). Section.');
    return 0;
  }
  if (cmd === 'body') {
    const limits = BODY_LIMITS[String(args[3] || '')];
    if (!limits || !args[4] || !args[5] || !args[6]) {
      log.info('usage: body PAGE M.N.O release|pull-request|summary URL ' +
               'BEFORE_FILE AFTER_FILE [AFTER_URL]');
      log.debug('Leaving main(). Usage.');
      return 2;
    }
    const sec = section(text, release);
    if (!sec.ok) {
      log.info(page + ': ' + sec.problem);
      log.debug('Leaving main(). No section.');
      return 1;
    }
    const got = fitBody({ before: fs.readFileSync(args[5], 'utf8'),
      section: sec.text, after: fs.readFileSync(args[6], 'utf8'),
      afterUrl: args[7] || '', url: args[4], budget: limits.budget });
    if (!got.ok) {
      log.info(args[3] + ' body: ' + got.problem);
      log.debug('Leaving main(). No room.');
      return 1;
    }
    process.stdout.write(got.text);
    log.info(args[3] + ' body: ' + sizeOf(got.text) + ' bytes of ' +
             limits.budget + ' (the ceiling is ' + limits.limit + '), ' +
             got.form + ', ' + got.shown + ' of ' + got.total + ' notes');
    log.debug('Leaving main(). Body.');
    return 0;
  }
  if (cmd === 'fold') {
    const ownPage = path.basename(path.dirname(path.resolve(page))) ===
      path.basename(RELEASE_PAGES);
    const got = fold(text, release, args[3] || '', ownPage ?
      '../v' + release.replace(/\.[0-9]+$/, '') + '.x/' : '');
    if (!got.ok) {
      log.info(page + ': ' + got.problem);
      log.debug('Leaving main(). Not folded.');
      return 1;
    }
    fs.writeFileSync(page, got.text);
    process.stdout.write((got.folder || '-') + ' ' + got.count + '\n');
    log.debug('Leaving main(). Folded.');
    return 0;
  }
  if (cmd === 'gather') {
    const line = args[3];
    if (!LINE.test(String(line || ''))) {
      log.info('the line is "' + line + '", not M.N.x');
      log.debug('Leaving main(). Line.');
      return 2;
    }
    const prs = JSON.parse(fs.readFileSync(args[4], 'utf8'));
    const developPrs = args[6] && args[6] !== '--' &&
      args[6] !== '--allow-owed' ?
      JSON.parse(fs.readFileSync(args[6], 'utf8')) : {};
    const got = gather({ pageText: text, pagePath: args[8] ||
      path.relative(process.cwd(), page), release: release, line: line,
      prs: prs, fragments: allFragments(args[5] || ''),
      developPrs: developPrs, earlier: args[9] ?
        JSON.parse(fs.readFileSync(args[9], 'utf8')) : [],
      allowOwed: args.indexOf('--allow-owed') >= 0,
      linkBase: path.basename(path.dirname(path.resolve(page))) ===
        path.basename(RELEASE_PAGES) ?
        '../v' + release.replace(/\.[0-9]+$/, '') + '.x/' : '' });
    process.stdout.write(got.report + '\n');
    if (!got.ok) {
      log.info(got.problem);
      log.debug('Leaving main(). Refused.');
      return /backport\(s\) owed/.test(String(got.problem)) ? 3 : 1;
    }
    fs.writeFileSync(page, got.text);
    log.debug('Leaving main(). Gathered.');
    return 0;
  }
  log.info('unknown command ' + cmd);
  log.debug('Leaving main(). Unknown.');
  return 2;
}

module.exports = { KINDS, SECTION_GROUPS, PRERELEASE_MARKER, parseFragment,
  headingOf, plainHeading, linkedPrs, groupOfHeading, noteEntries,
  intoGroups, grouped, fragmentsIn, render, sectionOf, fold, bodyNote,
  otherPatchNotes, gather,
  prerelease, stale, backportsTo, section, allFragments, pageOf, lineOf,
  skeleton, rebase, isNotesPage, RELEASE_PAGES, titleOf, BODY_LIMITS,
  sizeOf, notesUrlOf, headingsOutline, outlineText, afterLinkOf, fitBody,
  main };

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
