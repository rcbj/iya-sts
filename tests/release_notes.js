// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release_notes.js
//
// ===========================================================================
// RELEASE NOTES ARE ONE FILE PER CHANGE (#2218, rcbj 2026-11-25).
//
// Almost every pull request that dropped out of the develop merge queue on
// 2026-11-24/25 dropped on a conflict in docs/v1.2.x/release-notes.md,
// because every change appended at the same spot. So the release being
// written keeps each entry in a file of its own,
// docs/_release_notes/v1.3.0/<issue>-<slug>.md, and the page gathers them
// with a Liquid loop when the site is built (docs/CLAUDE.md, *Release
// notes*). This holds:
//
//   1. each fragment's name, and its front matter: a title, a known kind,
//      an issue that is the number its name starts with, a `pr` when it
//      names one (a number), and nothing else but `backport`;
//   2. its body: present, no heading at the page's own levels, and every
//      relative link naming a page of the latest version;
//   3. no two fragments drawing the same heading (the anchor would be
//      ambiguous), and no slug used for two issues;
//   4. the page: the loop is there, over this folder and the same kinds,
//      drawing a `###` heading per group and a `####` heading per note
//      (rcbj, 2026-12-18: Security, Behaviour changes, New features,
//      Changes, Fixes, Dependencies; Metadata after them, 2026-12-19), and
//      no 1.3.0 entry is left inline;
//   5. the collection is declared in _config.yml, never output;
//   6. a `security` fragment says which maintained releases need the fix
//      too (`backport`, rcbj 2026-12-16): one or more maintenance branches
//      (`1.1.x`), each owing a pull request there, or `none — ` and why. So
//      a patch release is never assembled by reading develop's history.
//   7. folding the page (tests/tools/prepare-release.sh main, #2806) draws
//      every fragment under the loop's heading, in its order; and once the
//      page IS folded (the pull request that prepares 1.3.0, where the
//      fragments folder is gone), the section is held to being text with
//      entries in it instead of to 1-4;
//   8. a release with no note yet: develop has just moved on to it, and
//      git keeps no empty folder, so its fragments folder is ABSENT while
//      its page holds the loop. That is not a fold: 1-5 still hold of the
//      page, and folding it is refused (prepare-release.sh stops on a
//      section with nothing in it), so the release cannot be prepared
//      empty. The folder comes with the first note.
//
// WHY IN PROCESS: it reads files of the repository; nothing runs. The site
// itself is built by GitHub's Pages action, which this cannot run.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');

const notesTool = require('./tools/release-prepare-notes.js');

const log = require('bunyan').createLogger({ name: 'release_notes',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
// The release being written: its pages and its fragments. A released
// version's page is static text and is never checked (docs/CLAUDE.md).
const DOCS = path.join(ROOT, 'docs', 'v1.3.x');
const FRAGMENTS = path.join(ROOT, 'docs', '_release_notes', 'v1.3.0');
// Each release has a page of its own (rcbj, 2026-12-18), in one place for
// every line: 1.3.0's is the one that gathers the notes (develop moved on
// to 1.3.0 once 1.2.0 shipped; 1.2.0's page was folded into text then).
const PAGES = path.join(ROOT, 'docs', 'release-notes');
const PAGE = path.join(PAGES, 'v1.3.0.md');
const CONFIG = path.join(ROOT, 'docs', '_config.yml');

// The kinds, in the order the page draws them, with each group's heading
// (rcbj, 2026-12-18; Metadata, last, 2026-12-19).
const KINDS = {
  security: 'Security',
  'behaviour-change': 'Behaviour changes',
  added: 'New features',
  changed: 'Changes',
  fixed: 'Fixes',
  dependency: 'Dependencies',
  metadata: 'Metadata'
};
const KEYS = { title: true, kind: true, issue: true, pr: true,
               backport: true };
// `backport`: maintenance branches (`1.1.x, 1.0.x`), or `none — ` and a
// reason.
const BACKPORT = /^(?:[1-9][0-9]*\.[0-9]+\.x(?:, [1-9][0-9]*\.[0-9]+\.x)*|none — \S.*)$/;
const NAME = /^([1-9][0-9]*)-([a-z0-9]+(?:-[a-z0-9]+)*)\.md$/;

// One scalar of the small YAML a fragment's front matter is: a double- or
// single-quoted string, or a plain value that may carry a `# comment`.
function scalar(raw) {
  log.debug("Entering scalar().");
  const v = raw.trim();
  if (v.startsWith('"')) {
    log.debug("Leaving scalar().");
    return JSON.parse(v);
  }
  if (v.startsWith("'")) {
    const m = /^'((?:[^']|'')*)'\s*(?:#.*)?$/.exec(v);
    if (!m) {
      log.debug("Leaving scalar().");
      throw new Error('unterminated quoted value: ' + v);
    }
    log.debug("Leaving scalar().");
    return m[1].replace(/''/g, "'");
  }
  log.debug("Leaving scalar().");
  return v.replace(/\s+#.*$/, '').trim();
}

// A fragment as { fields, body, problems }.
function parse(text) {
  log.debug("Entering parse().");
  const problems = [];
  const fields = {};
  const m = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(text);
  if (!m) {
    log.debug("Leaving parse().");
    return { fields: fields, body: '', problems: ['no front matter block'] };
  }
  m[1].split('\n').forEach(function (line) {
    if (!line.trim() || /^\s*#/.test(line)) {
      return;
    }
    const kv = /^([A-Za-z_][A-Za-z0-9_-]*):(.*)$/.exec(line);
    if (!kv) {
      problems.push('not a key: value line: ' + JSON.stringify(line));
      return;
    }
    try {
      fields[kv[1]] = scalar(kv[2]);
    } catch (e) {
      log.debug("Caught in parse(): " + ((e && e.message) || e));
      problems.push(kv[1] + ': ' + ((e && e.message) || e));
    }
  });
  log.debug("Leaving parse().");
  return { fields: fields, body: m[2], problems: problems };
}

// The heading the page draws for a fragment: the tool's, so the page and
// the fold cannot disagree.
function headingOf(fields) {
  log.debug("Entering headingOf().");
  log.debug("Leaving headingOf().");
  return notesTool.headingOf(fields);
}

function checkFragments(t) {
  log.debug("Entering checkFragments().");
  // Absent until the release's first note (8, above).
  const files = fs.existsSync(FRAGMENTS) ?
    fs.readdirSync(FRAGMENTS).sort() :
    [];
  if (files.length === 0) {
    t.log.info('=== no 1.3.0 note yet: the first one makes the folder ===');
  }
  const bad = [];
  const headings = {};
  const slugs = {};
  files.forEach(function (file) {
    const name = NAME.exec(file);
    if (!name) {
      bad.push(file + ': not <issue>-<slug>.md');
      return;
    }
    const p = parse(fs.readFileSync(path.join(FRAGMENTS, file), 'utf8'));
    p.problems.forEach(function (x) {
      bad.push(file + ': ' + x);
    });
    const f = p.fields;
    Object.keys(f).forEach(function (k) {
      if (!KEYS[k]) {
        bad.push(file + ': unknown front matter key ' + k);
      }
    });
    if (typeof f.title !== 'string' || !f.title.trim()) {
      bad.push(file + ': no title');
    }
    if (!Object.prototype.hasOwnProperty.call(KINDS, f.kind)) {
      bad.push(file + ': kind ' + JSON.stringify(f.kind) + ' is not one of ' +
               Object.keys(KINDS).join(' | '));
    }
    if (String(f.issue) !== name[1] || !/^[1-9][0-9]*$/.test(f.issue)) {
      bad.push(file + ': issue ' + JSON.stringify(f.issue) +
               ' is not the number its name starts with');
    }
    if (f.kind === 'security' && !BACKPORT.test(String(f.backport || ''))) {
      bad.push(file + ': a security note names the maintenance branches ' +
               'that need the fix (backport: "1.1.x") or says why none ' +
               'does (backport: "none — the code is new in 1.2.0"), not ' +
               JSON.stringify(f.backport));
    }
    if (f.pr !== undefined && !/^[1-9][0-9]*$/.test(String(f.pr))) {
      bad.push(file + ': pr ' + JSON.stringify(f.pr) + ' is not a pull ' +
               'request number');
    }
    if (typeof f.title === 'string' && /^[a-z]/.test(f.title) &&
        !/^[a-z0-9@][\w.@/-]*\s+v?\d+(?:\.\d+)+\b/.test(f.title)) {
      bad.push(file + ': the title starts with a capital (a package and ' +
               'its version keep their case): ' + f.title);
    }
    const body = p.body.trim();
    if (!body) {
      bad.push(file + ': no body');
    }
    body.split('\n').forEach(function (line) {
      if (/^#{1,3}(\s|$)/.test(line)) {
        bad.push(file + ': a heading at the page\'s own levels: ' + line);
      }
    });
    const links = /\]\(([^)\s]+)\)/g;
    let l;
    while ((l = links.exec(body)) !== null) {
      const target = l[1].split('#')[0];
      if (!target || /^[a-z]+:/.test(target)) {
        continue;
      }
      if (!fs.existsSync(path.join(DOCS, target))) {
        bad.push(file + ': a link to ' + target + ', which is not a page ' +
                 'of docs/v1.3.x/ (links are relative to that folder)');
      }
    }
    const h = headingOf(f);
    (headings[h] = headings[h] || []).push(file);
    (slugs[name[2]] = slugs[name[2]] || []).push(name[1]);
  });
  t.check(bad.length === 0, 'every fragment has a valid name, front ' +
          'matter, a known kind and a body whose links resolve',
          bad.join('; '));
  const dupH = Object.keys(headings).filter(function (h) {
    return headings[h].length > 1;
  }).map(function (h) {
    return headings[h].join(' and ');
  });
  t.check(dupH.length === 0, 'no two fragments draw the same heading',
          dupH.join('; '));
  const dupS = Object.keys(slugs).filter(function (s) {
    return slugs[s].length > 1;
  }).map(function (s) {
    return s + ' (' + slugs[s].join(', ') + ')';
  });
  t.check(dupS.length === 0, 'no slug is used for two issues',
          dupS.join('; '));
  log.debug("Leaving checkFragments().");
}

function checkPage(t) {
  log.debug("Entering checkPage().");
  const lines = fs.readFileSync(PAGE, 'utf8').split('\n');
  const s = lines.indexOf('## 1.3.0');
  const e = lines.length;
  t.check(s > 0 && lines.slice(s + 1).every(function (l) {
    return !/^## /.test(l);
  }), 'the page has its 1.3.0 section and no other', String(s));
  const section = lines.slice(s + 1, e);
  const text = section.join('\n');
  t.check(/site\.release_notes\s*\|\s*where_exp:[^\n]*'\/v1\.3\.0\/'/
            .test(text),
          'the 1.3.0 section gathers the collection\'s v1.3.0 notes');
  const kinds = /"([a-z,-]+)"\s*\|\s*split:\s*","/.exec(text);
  t.check(kinds !== null &&
          kinds[1] === Object.keys(KINDS).join(','),
          'the page draws the kinds this test knows, in the same order',
          kinds && kinds[1]);
  Object.keys(KINDS).forEach(function (k) {
    t.check(text.indexOf('{%- when "' + k + '" %}{% assign rn_label = "' +
                         KINDS[k] + '" %}') >= 0,
            'the page labels ' + k + ' "' + KINDS[k] + '"');
  });
  const inline = section.filter(function (line) {
    return /^#{3,6}\s+\S/.test(line) && !/^#+\s+\{[{%]/.test(line);
  });
  t.check(inline.length === 0, 'no 1.3.0 entry is left inline on the page',
          inline.join(' | '));
  t.check(section.filter(function (line) {
    return /^### \{\{ rn_label \}\}$/.test(line);
  }).length === 1 && section.filter(function (line) {
    return /^#### \{\{ rn\.title \}\}/.test(line);
  }).length === 1 && /rn_group\.size > 0/.test(text),
  'the loop draws a group\'s heading only when it has notes, and each ' +
  'note under a #### heading of its own');
  t.check(/#### \{\{ rn\.title \}\}\{% if rn\.pr %\} \(\[#\{\{ rn\.pr \}\}\]/
    .test(text) && /replace: "<h4", "<h5"/.test(text),
  'each note\'s heading ends with its pull request, and a heading in its ' +
  'body is drawn a level down');
  t.check(text.indexOf('replace: \'href="\', \'href="../v1.3.x/\'') >= 0 &&
    text.indexOf('replace: \'href="../v1.3.x/http\', \'href="http\'') >= 0 &&
    text.indexOf('replace: \'href="../v1.3.x/#\', \'href="#\'') >= 0,
  'a note\'s relative link, written beside docs/v1.3.x/, is pointed there ' +
  'from the release\'s own page');
  log.debug("Leaving checkPage().");
}

/**
 * EVERY RELEASE HAS A PAGE OF ITS OWN (rcbj, 2026-12-18): each
 * docs/release-notes/vM.N.O.md carries its release and the order the
 * site's lists sort by in its front matter, and one `## M.N.O` section,
 * its own. A line's old release-notes.md only sends the reader on.
 */
function checkReleasePages(t) {
  log.debug("Entering checkReleasePages().");
  const files = fs.readdirSync(PAGES).filter(function (f) {
    return /^v.*\.md$/.test(f);
  });
  t.check(files.length >= 4 && fs.existsSync(path.join(PAGES, 'index.md')),
          'docs/release-notes/ has an index and a page per release',
          files.join(' '));
  files.forEach(function (f) {
    const release = f.replace(/^v/, '').replace(/\.md$/, '');
    const text = fs.readFileSync(path.join(PAGES, f), 'utf8');
    const skel = notesTool.skeleton(release);
    const sections = text.split('\n').filter(function (l) {
      return /^## /.test(l);
    });
    t.check(text.indexOf(skel.split('\n# ')[0]) === 0 &&
            sections.length === 1 && sections[0] === '## ' + release,
            f + ' carries its release, its order and its one section',
            sections.join(' | '));
  });
  ['v1.3.x', 'v1.2.x', 'v1.1.x', 'v1.0.0'].forEach(function (d) {
    const old = fs.readFileSync(path.join(ROOT, 'docs', d,
      'release-notes.md'), 'utf8');
    t.check(old.indexOf('../release-notes/index.md') >= 0 &&
            !/^## /m.test(old),
            d + '/release-notes.md sends the reader to the release pages');
  });
  log.debug("Leaving checkReleasePages().");
}

function checkConfig(t) {
  log.debug("Entering checkConfig().");
  const text = fs.readFileSync(CONFIG, 'utf8');
  t.check(/^collections:\n {2}release_notes:\n {4}output: false$/m.test(text),
          '_config.yml declares the release_notes collection, not output');
  log.debug("Leaving checkConfig().");
}

/**
 * THE PAGE AFTER THE FOLD (#2806): on the pull request that prepares 1.3.0
 * for main (tests/tools/prepare-release.sh main), the loop is replaced by
 * the text it draws and the fragments folder is removed. That page is held
 * to being text: the section is there, holds entries and no Liquid.
 */
function checkFolded(t) {
  log.debug("Entering checkFolded().");
  const text = fs.readFileSync(PAGE, 'utf8');
  const got = notesTool.section(text, '1.3.0');
  t.check(got.ok, 'the folded 1.3.0 section is text (no loop) and not ' +
          'empty', got.ok ? '' : got.problem);
  t.check(got.ok && /^#### \S/m.test(got.text),
          'the folded 1.3.0 section holds its entries');
  log.debug("Leaving checkFolded().");
}

/**
 * The fold of the fragments as they stand draws one entry per fragment,
 * under the heading the loop draws, in the loop's order: what the site
 * shows before the fold is what the release carries after it.
 */
function checkFold(t) {
  log.debug("Entering checkFold().");
  const text = fs.readFileSync(PAGE, 'utf8');
  const folded = notesTool.fold(text, '1.3.0',
    path.join(ROOT, 'docs', '_release_notes'), '../v1.3.x/');
  if (notesTool.fragmentsIn(FRAGMENTS).length === 0) {
    // 8, above: nothing to draw, and the fold says so rather than
    // drawing an empty section.
    t.check(!folded.ok && /no fragment/.test(folded.problem || ''),
            'with no note yet, folding the page is refused',
            folded.ok ? 'it folded' : folded.problem);
    log.debug("Leaving checkFold().");
    return;
  }
  const want = notesTool.fragmentsIn(FRAGMENTS).map(function (f) {
    return '#### ' + headingOf(f.fields);
  });
  const got = folded.ok ? notesTool.section(folded.text, '1.3.0') : folded;
  const drawn = got.ok ? got.text.split('\n').filter(function (l) {
    return /^#### \S/.test(l);
  }) : [];
  const groups = got.ok ? got.text.split('\n').filter(function (l) {
    return /^### \S/.test(l);
  }) : [];
  const present = Object.keys(KINDS).filter(function (k) {
    return notesTool.fragmentsIn(FRAGMENTS).some(function (f) {
      return f.fields.kind === k;
    });
  }).map(function (k) {
    return '### ' + KINDS[k];
  });
  t.check(groups.join('|') === present.join('|'),
          'the fold draws a ### heading for each group that has notes, in ' +
          'the order Security, Behaviour changes, New features, Changes, ' +
          'Fixes, Dependencies, Metadata', groups.join(' | '));
  const order = Object.keys(KINDS);
  const kinds = notesTool.fragmentsIn(FRAGMENTS).map(function (f) {
    return order.indexOf(f.fields.kind);
  });
  t.check(got.ok && want.every(function (h, k) {
    return drawn.indexOf(h) >= 0 && (k === 0 || kinds[k] >= kinds[k - 1]);
  }) && !/\{%/.test(got.text),
  'folding the page (prepare-release.sh main) draws every fragment, under ' +
  'its heading, by kind, and leaves no Liquid', got.ok ? want.filter(
    function (h) {
      return drawn.indexOf(h) < 0;
    }).join('; ') : got.problem);
  log.debug("Leaving checkFold().");
}

/**
 * The GitHub release's title (#2992): ` LTS` after it exactly when the
 * release's line has `lts: true`, on this tree's versions file and on
 * written ones; the title as it always was where there is no file or no
 * row, and nothing for a malformed release or version.
 */
function checkTitle(t) {
  log.debug("Entering checkTitle().");
  const os = require('os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'release-title-'));
  const file = path.join(dir, 'versions.yml');
  fs.writeFileSync(file, '# lts: true in a comment counts for nothing\n' +
    '- { folder: v2.0.x, label: "2.0.x", lts: true }\n' +
    '- { folder: v1.9.x, label: "1.9.x", note: "lts: true" }\n' +
    '- { folder: v1.8.x, label: "1.8.x", lts: false }\n');
  const title = notesTool.titleOf;
  const cases = [
    [title('2.0.3', '2.0.3.20270101000000', file),
      'v2.0.3 (2.0.3.20270101000000) LTS'],
    [title('1.9.0', '1.9.0.1', file), 'v1.9.0 (1.9.0.1)'],
    [title('1.8.0', '1.8.0.1', file), 'v1.8.0 (1.8.0.1)'],
    [title('3.0.0', '3.0.0.1', file), 'v3.0.0 (3.0.0.1)'],
    [title('1.2.0', '1.2.0.1', path.join(dir, 'absent.yml')),
      'v1.2.0 (1.2.0.1)'],
    [title('1.2.0', '1.3.0.1', file), ''],
    [title('1.2', '1.2.0.1', file), ''],
    [title('1.2.0', '1.2.0.x', file), '']
  ];
  fs.rmSync(dir, { recursive: true, force: true });
  const wrong = cases.filter(function (c) {
    return c[0] !== c[1];
  });
  t.check(wrong.length === 0, 'the release title carries LTS exactly when ' +
          'its line has lts: true', JSON.stringify(wrong));
  const here = notesTool.titleOf('1.2.0', '1.2.0.1',
    path.join(ROOT, 'docs', '_data', 'versions.yml'));
  t.check(here === 'v1.2.0 (1.2.0.1) LTS', '1.2.x, the first LTS line, ' +
          'is titled LTS from this tree\'s versions file', here);
  const flow = fs.readFileSync(path.join(ROOT, '.github', 'workflows',
    'build-container.yml'), 'utf8');
  t.check(/release-prepare-notes\.js title \\\n\s*"\$\{RELEASE_TAG\}" "\$\{VERSION\}"\)"/
            .test(flow) && flow.indexOf('--title "${title}"') >= 0,
          'build-container.yml publishes the release under that title');
  log.debug("Leaving checkTitle().");
}

function run(t) {
  log.debug("Entering run().");
  if (!fs.existsSync(FRAGMENTS) &&
      !/\{%/.test(fs.readFileSync(PAGE, 'utf8'))) {
    t.log.info('=== 1.3.0 is folded (a release being prepared) ===');
    checkFolded(t);
  } else {
    checkFragments(t);
    checkPage(t);
    checkFold(t);
  }
  checkConfig(t);
  checkReleasePages(t);
  checkTitle(t);
  const kind = parse('---\ntitle: "A: b"\nkind: security   # comment\n' +
                     'issue: 7\n---\nBody.\n');
  t.check(kind.fields.kind === 'security' && kind.fields.title === 'A: b' &&
          kind.fields.issue === '7',
          'a plain value may carry a comment, a quoted one a colon',
          JSON.stringify(kind.fields));
  const good = ['1.1.x', '1.1.x, 1.0.x', 'none — the code is new in 1.2.0'];
  const poor = ['', 'none', 'none —', '1.1', 'develop', '1.1.x,1.0.x'];
  t.check(good.every(function (v) {
    return BACKPORT.test(v);
  }) && !poor.some(function (v) {
    return BACKPORT.test(v);
  }), 'backport takes maintenance branches or none and a reason, nothing ' +
     'else');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'release_notes',
  describe: 'release notes are one file per change: each 1.3.0 fragment ' +
            'is valid, and the page gathers them with none left inline',
  run: run
};
