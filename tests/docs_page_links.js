// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: docs_page_links.js
//
// ===========================================================================
// EVERY LINK OF THE DOCUMENTATION SITE NAMES A PAGE, NOT ITS SOURCE.
//
// `jekyll-relative-links` does not see a link whose text runs over the end of
// a line, and leaves `page.md` in its address.
// .github/scripts/docs-page-links.js corrects the built site. This holds:
//
//   1. such an address becomes the page's, with its fragment, and nothing
//      else on the page changes: an address of another site, one that is no
//      page's, an address in the text. A link from a version that lacks the
//      page goes to the newest version that has it;
//   2. a page that is not in any version is reported and left as it was, and
//      the script then fails;
//   3. every folder of the site is read, the API reference is not;
//   4. pages.yml runs it before anything copies a page;
//   5. no line of a page starts with a word in angle brackets, as `<id>` and
//      `<the application>` did where a line was wrapped there. It is read as
//      the start of an HTML element, and the rest of the page, its headings
//      included, is then not read as Markdown. v1.0.0 is frozen and is not
//      looked at.
//
// WHY IN PROCESS: the script is plain node. The site itself is built by
// GitHub's Pages action, which this cannot run.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'docs_page_links',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const SCRIPT = path.join(ROOT, '.github', 'scripts', 'docs-page-links.js');
const links = require(SCRIPT);

function checkOne(t) {
  log.debug("Entering checkOne().");
  const there = (page) => page !== 'gone.html';
  const same = ['<a href="https://example.com/a.md">x</a>',
    '<a href="//example.com/a.md">x</a>', '<a href="/v1/a.md">x</a>',
    '<a href="a.html#b">x</a>', '<a href="a.mdx">x</a>',
    '<code>[text](a.md)</code>', '<img src="a.md">'];
  const got = links.corrected('<p><a class="k" href="a.md#the-part">two\n' +
    'lines</a> <a href="../x/b.md">b</a></p>' + same.join(''), there);
  t.equal(got.html, '<p><a class="k" href="a.html#the-part">two\nlines</a> ' +
    '<a href="../x/b.html">b</a></p>' + same.join(''),
  '1. a link over two lines names the page, and nothing else changes');
  t.equal(got.fixed, 2, '1. two were corrected');
  const gone = links.corrected('<a href="gone.md">x</a>', there);
  t.check(gone.html === '<a href="gone.md">x</a>' &&
          gone.broken.join() === 'gone.md', '2. a page that is not there is ' +
          'reported', JSON.stringify(gone));
  log.debug("Leaving checkOne().");
}

function checkSite(t) {
  log.debug("Entering checkSite().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'docs-page-links-'));
  const write = function (name, text) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  };
  const read = (name) => fs.readFileSync(path.join(dir, name), 'utf8');
  const start = () => childProcess.spawnSync(process.execPath,
    [SCRIPT, dir], { encoding: 'utf8' });
  try {
    write('index.html', '<a href="v2/a.md">a</a>');
    write('v2/a.html', '<a href="deep/b.md#c">b</a>');
    write('v2/deep/b.html', '<a href="../a.md">a</a>');
    write('v2/api/index.html', '<a href="nothing.md">x</a>');
    const good = start();
    t.equal(good.status, 0, '3. a site that is whole passes');
    t.check(read('index.html') === '<a href="v2/a.html">a</a>' &&
            read('v2/a.html') === '<a href="deep/b.html#c">b</a>' &&
            read('v2/deep/b.html') === '<a href="../a.html">a</a>',
    '3. each folder\'s pages are corrected', good.stdout);
    t.equal(read('v2/api/index.html'), '<a href="nothing.md">x</a>',
      '3. the API reference is not read');
    write('v1.1.x/mail.html', '<a href="openpgp.md#encrypted-mail">mail</a>');
    write('v1.2.x/openpgp.html', '');
    write('v1.3.x/openpgp.html', '');
    const newer = start();
    t.check(newer.status === 0 &&
            read('v1.1.x/mail.html') ===
              '<a href="../v1.3.x/openpgp.html#encrypted-mail">mail</a>',
            '3. a missing page resolves to the newest version that has it',
            newer.stderr);
    write('v2/c.html', '<a href="missing.md">x</a>');
    const bad = start();
    t.check(bad.status === 1 && /v2\/c\.html: missing\.md/.test(bad.stderr),
      '2. a link to no page fails the build and is named', bad.stderr);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving checkSite().");
}

function checkLines(t) {
  log.debug("Entering checkLines().");
  const known = new RegExp('^(a|b|i|u|p|br|hr|em|strong|code|pre|table|' +
    'thead|tbody|tr|td|th|ul|ol|li|div|span|img|h[1-6]|details|summary|' +
    'sup|sub|kbd|video|source|iframe|blockquote|dl|dt|dd|figure|' +
    'figcaption|svg|script|noscript|style|nav|section|https?:.*)$', 'i');
  const docs = path.join(ROOT, 'docs');
  const found = [];
  let pages = 0;
  const walk = function (dir) {
    fs.readdirSync(dir, { withFileTypes: true }).forEach(function (entry) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (file !== path.join(docs, 'v1.0.0')) {
          walk(file);
        }
        return;
      }
      if (!/\.md$/.test(entry.name) || entry.name === 'CLAUDE.md') {
        return;
      }
      pages += 1;
      let fenced = false;
      fs.readFileSync(file, 'utf8').split('\n').forEach(function (line, at) {
        if (/^\s*(```|~~~)/.test(line)) {
          fenced = !fenced;
          return;
        }
        const tag = /^ *<\/?([A-Za-z][^\s>]*)/.exec(line);
        if (!fenced && tag && !known.test(tag[1])) {
          found.push(path.relative(ROOT, file) + ':' + (at + 1));
        }
      });
    });
  };
  walk(docs);
  t.check(pages > 100 && !found.length, '5. no line starts with a word in ' +
          'angle brackets (' + pages + ' pages read)', found.join(', '));
  log.debug("Leaving checkLines().");
}

function run(t) {
  log.debug("Entering run().");
  checkLines(t);
  checkOne(t);
  checkSite(t);
  const workflow = fs.readFileSync(path.join(ROOT, '.github', 'workflows',
    'pages.yml'), 'utf8');
  const at = workflow.indexOf('docs-page-links.js _site');
  t.check(at > 0 && at < workflow.indexOf('renamed-version-redirects.sh _site'),
    '4. the Pages build runs it before a page is copied');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'docs_page_links',
  describe: 'a link of the documentation site names the page and not its ' +
            'source, also where its text runs over a line end',
  run: run
};
