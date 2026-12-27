// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: docs_layout.js
//
// ===========================================================================
// THE DOCUMENTATION READING LAYOUT (#2312), on the latest and 1.1.x LINES.
//
// The guides are a reference manual. The presentation lives in the shared
// Jekyll theme, not in a version folder and not in an MkDocs stylesheet:
// one type scale, a 740px measure, a 250px sidebar whose sections are
// <details>, a theme switch, and an overview that leads with the short
// sections. The heading anchors other pages already link to stay. The
// 1.1.x overview and sidebar follow the latest's order and sections for
// the pages 1.1.x has (rcbj, 2026-12-17: 1.2.x's, then the latest; it is
// 1.3.x since 1.2.0 shipped); the frozen 1.0.0 overview is not reordered.
// The 1.2.x snapshot is held to nothing here, as docs/CLAUDE.md has the
// frozen folders.
//
// WHY IN PROCESS: it reads the site's source. The Pages build is what
// renders it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'docs_layout',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const DOCS = path.join(ROOT, 'docs');

function read(rel) {
  log.debug("Entering read().");
  const text = fs.readFileSync(path.join(DOCS, rel), 'utf8');
  log.debug("Leaving read().");
  return text;
}

function run(t) {
  log.debug("Entering run().");
  const scss = read('assets/main.scss');
  t.check(scss.indexOf('font-size: 16.5px') >= 0 &&
          scss.indexOf('font-size: 32px') >= 0 &&
          scss.indexOf('font-size: 24px') >= 0 &&
          scss.indexOf('font-size: 19px') >= 0 &&
          scss.indexOf('$article-width: 740px') >= 0 &&
          scss.indexOf('$sidebar-width: 250px') >= 0 &&
          scss.indexOf('#172b43') >= 0 &&
          scss.indexOf('#f5f7fa') >= 0 &&
          scss.indexOf('"JetBrains Mono"') >= 0 &&
          scss.indexOf('fonts/inter-latin.woff2') >= 0,
          'the stylesheet carries the type scale, the measure and the ' +
          'palette');
  t.check(scss.indexOf('.page-content div.highlighter-rouge') >= 0,
          'a code frame is the fenced block, not inline code');
  const chrome = read('assets/docs-chrome.js');
  t.check(chrome.indexOf('div.highlighter-rouge') >= 0,
          'the copy button is added to a fenced block');
  const sidebar = read('_includes/sidebar.html');
  t.check(sidebar.indexOf('<details class="sidebar-section"') >= 0 &&
          sidebar.indexOf('section_open') >= 0 &&
          sidebar.indexOf('<summary class="sidebar-heading">') >= 0,
          'a version sidebar collapses to the section that contains the ' +
          'current page');
  const layout = read('_layouts/default.html');
  t.check(layout.indexOf('id="page-toc"') >= 0 &&
          layout.indexOf('iya-docs-theme') >= 0 &&
          layout.indexOf('docs-chrome.js') >= 0,
          'the layout carries the theme, the contents list and the chrome');
  const header = read('_includes/header.html');
  t.check(header.indexOf('theme-toggle') >= 0,
          'the header offers the theme switch');
  const marks = ['## Two operating modes', '## Architecture',
                 '## Supported protocols', '## Start here',
                 '## Where to read',
                 '### Protocols, by the admin console\'s Protocols menu',
                 '## What it speaks',
                 '## The four things to know before you rely on it'];
  t.check(inOrder(read('v1.3.x/index.md'), marks),
          'the 1.3.x overview leads with the short sections and keeps ' +
          'the anchors other pages link to');
  // 1.1.x has no Supported protocols section: its layout follows, its
  // text does not grow.
  t.check(inOrder(read('v1.1.x/index.md'), marks.filter(function (mark) {
    return mark !== '## Supported protocols';
  })), 'the 1.1.x overview has the latest\'s order');
  t.check(read('v1.0.0/index.md').indexOf('## Two operating modes') < 0,
          'the frozen 1.0.0 overview is not reordered');
  t.check(sections('_data/navigation/v1-1-x.yml').join('|') ===
          sections('_data/navigation/v1-3-x.yml').filter(function (name) {
            return name !== 'Smart cards' && name !== 'Agent identity';
          }).join('|'),
          'the 1.1.x sidebar has the latest\'s sections, in its order, ' +
          'less Smart cards and Agent identity, which 1.1.x has no page for',
          sections('_data/navigation/v1-1-x.yml').join('|'));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'docs_layout',
  describe: 'the documentation reading layout (#2312): type, measure, ' +
            'collapsed sidebar, and the latest and 1.1.x overview order',
  run: run
};

function inOrder(text, marks) {
  log.debug("Entering inOrder().");
  const at = marks.map(function (mark) {
    return text.indexOf(mark);
  });
  const ordered = at.slice().sort(function (a, b) {
    return a - b;
  });
  const result = at.every(function (n) {
    return n >= 0;
  }) && at.join(',') === ordered.join(',');
  log.debug("Leaving inOrder().");
  return result;
}

function sections(rel) {
  log.debug("Entering sections().");
  const names = read(rel).split('\n').map(function (line) {
    const found = /^- section: *(.+?)\s*$/.exec(line);
    return found ? found[1] : '';
  }).filter(function (name) {
    return name !== '';
  });
  log.debug("Leaving sections().");
  return names;
}
