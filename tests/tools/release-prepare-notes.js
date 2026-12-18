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
//     Prints the path of RELEASE's line's release-notes.md in the current
//     directory's tree, and exits 1 when there is none. THE DOCS FOLDERS
//     ARE NAMED BY LINE SINCE #2897 (rcbj 2026-12-17: "refer to it as
//     1.1.x, 1.2.x"): docs/vM.N.x/ on develop and main, while a maintenance
//     branch cut before the rename keeps docs/vM.N.0/ (1.1.x: the site is
//     never built from it). So the .x folder is taken when it is there and
//     the .0 folder otherwise, and the one place that decides it is here,
//     for prepare-release.sh and both of build-container.yml's readers.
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
// tests/release_notes.js holds both).
const KINDS = {
  security: 'Security',
  'behaviour-change': 'Behaviour changes',
  added: 'New features',
  changed: 'Changes',
  fixed: 'Fixes',
  dependency: 'Dependencies'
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
 * @returns {string} markdown
 */
function grouped(notes) {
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
        f.body.trim().replace(/^#### /gm, '##### ') + '\n');
    });
  });
  log.debug('Leaving grouped().');
  return out.join('\n');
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
 * @returns {{ ok: true, text: string, folder: string, count: number } |
 *   { ok: false, problem: string }}
 */
function fold(pageText, release, fragmentsRoot) {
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
  const drawn = grouped(notes);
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

/**
 * A maintenance release's notes gathered into its section.
 * @param {{ pageText: string, pagePath: string, release: string,
 *   line: string, prs: any[], fragments: { file: string,
 *   fields: Record<string, string>, body: string }[],
 *   developPrs: Record<string, { pr: number | null, why?: string }>,
 *   earlier?: any[], allowOwed: boolean }} input - the page (and its path
 *   relative to the repository, as a pull request's files name it), the
 *   release, the line, the pull requests merged since the last release
 *   tag, every develop fragment, the develop pull request that added each
 *   fragment naming the line (by its path under the fragments root), and
 *   the pull requests merged into the line BEFORE the last release tag
 *   (a port among them was released already: not owed, not added)
 * @returns {{ ok: boolean, text: string, report: string, owed: string[],
 *   misnoted: string[], added: number, problem?: string }}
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
  const have = new Set(headingsOf(section));
  /** @type {string[]} */
  const add = [];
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
      return f && f.path === input.pagePath;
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
    if (hs.length && hs.every(function (h) {
      return have.has(h);
    })) {
      report.push('* ' + ref + ': its note is in the page already');
      return;
    }
    add.push(note + '\n');
    hs.forEach(function (h) {
      have.add(h);
    });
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
    const h = '### ' + headingOf(f.fields);
    if (have.has(h)) {
      report.push('* develop ' + what + ': in the page already');
      return;
    }
    add.push(render(f));
    have.add(h);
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
  if (add.length) {
    if (merged.length) {
      merged.push('');
    }
    merged = merged.concat(add.join('\n').replace(/\n+$/, '').split('\n'));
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
  if (misnoted.length) {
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
    owed: owed, misnoted: misnoted, added: add.length, problem: problem };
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
      return f && f.path === input.pagePath;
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
 * The release-notes page of a release's line, relative to the current
 * directory: docs/vM.N.x/release-notes.md when it exists, else
 * docs/vM.N.0/release-notes.md (a maintenance branch cut before #2897).
 * @param {string} release - M.N.O
 * @returns {string} the path, or '' when it is not a release or neither
 *   page exists
 */
function pageOf(release) {
  log.debug('Entering pageOf().');
  if (!RELEASE.test(release)) {
    log.debug('Leaving pageOf(). Not a release.');
    return '';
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
  const page = args[1];
  const release = args[2];
  if (!page || !RELEASE.test(String(release || ''))) {
    log.info('usage: fold PAGE M.N.O ROOT | gather PAGE M.N.O LINE ' +
             'PRS_JSON ROOT DEVELOP_PRS_JSON [--allow-owed|--] ' +
             '[PAGE_PATH] | section PAGE M.N.O | page M.N.O | ' +
             'backports ROOT M.N.x | prerelease PAGE M.N.O SECTION_FILE | ' +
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
  const text = fs.readFileSync(page, 'utf8');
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
  if (cmd === 'fold') {
    const got = fold(text, release, args[3] || '');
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
      allowOwed: args.indexOf('--allow-owed') >= 0 });
    process.stdout.write(got.report + '\n');
    if (!got.ok) {
      log.info(got.problem);
      log.debug('Leaving main(). Refused.');
      return got.owed.length && !/empty/.test(String(got.problem)) ? 3 : 1;
    }
    fs.writeFileSync(page, got.text);
    log.debug('Leaving main(). Gathered.');
    return 0;
  }
  log.info('unknown command ' + cmd);
  log.debug('Leaving main(). Unknown.');
  return 2;
}

module.exports = { KINDS, PRERELEASE_MARKER, parseFragment, headingOf,
  grouped, fragmentsIn, render, sectionOf, fold, bodyNote, otherPatchNotes, gather,
  prerelease, stale, backportsTo, section, allFragments, pageOf, lineOf,
  main };

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
