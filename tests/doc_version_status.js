// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: doc_version_status.js
//
// ===========================================================================
// A VERSION STILL IN DEVELOPMENT SAYS PRERELEASE (#2307), AND A SHIPPED
// ONE DOES NOT.
//
// The version switcher draws a row's `status` beside its label; a line
// still in development carries Prerelease there and on the landing page.
// 1.3.x is that line now: its row carries Prerelease, and the landing page
// marks its row, and only its row, Prerelease. 1.2.x shipped as 1.2.0 on
// 2026-12-21, and it, 1.1.x and 1.0.0 carry no status.
//
// AND A LONG-TERM SUPPORT LINE SAYS LTS (#2992, rcbj 2026-12-19). The
// 1.2.x row carries `lts: true`, which stays now that the line has
// shipped; 1.3.x, 1.1.x and 1.0.0 are standard lines and carry none. The switcher, the landing list,
// the release-notes list and the layout's line on a release's own notes
// page draw it, and the support policy page names 1.2.x as LTS.
//
// WHY IN PROCESS: it reads the site's source. The Pages build is what
// renders it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'doc_version_status',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const DOCS = path.join(ROOT, 'docs');

function read(rel) {
  log.debug("Entering read().");
  const text = fs.readFileSync(path.join(DOCS, rel), 'utf8');
  log.debug("Leaving read().");
  return text;
}

function row(text, folder) {
  log.debug("Entering row().");
  const found = text.split('\n').filter(function (line) {
    return line.indexOf('folder: ' + folder) >= 0 &&
      /^\s*-\s*\{/.test(line);
  });
  log.debug("Leaving row().");
  return found[0] || '';
}

function run(t) {
  log.debug("Entering run().");
  const versions = read('_data/versions.yml');
  const current = row(versions, 'v1.3.x');
  const lts = row(versions, 'v1.2.x');
  t.check(/status:\s*"Prerelease"/.test(current),
          'the 1.3.x row carries status Prerelease', current);
  t.check(!/status:/.test(lts) &&
          !/status:/.test(row(versions, 'v1.1.x')) &&
          !/status:/.test(row(versions, 'v1.0.0')),
          'a shipped version has no status', lts);
  const header = read('_includes/header.html');
  t.check(header.indexOf('v.status') >= 0 &&
          header.indexOf('version-status') >= 0,
          'the version switcher draws a row\'s status beside its label');
  const sidebar = read('_includes/sidebar.html');
  t.check(sidebar.indexOf('v.status') >= 0,
          'the landing version list draws the same status');
  const layout = read('_layouts/default.html');
  t.check(layout.indexOf('doc_latest.status') >= 0,
          'an older version\'s page names the latest with its status');
  const landing = read('index.md');
  const prerelease = landing.split('\n').filter(function (line) {
    return line.indexOf('**Prerelease.**') >= 0;
  });
  t.check(prerelease.length === 1 &&
          prerelease[0].indexOf('| [1.3.x](v1.3.x/index.md) |') === 0 &&
          landing.indexOf('[1.2.x](v1.2.x/index.md)') >= 0,
          'the landing page marks 1.3.x, and only it, Prerelease',
          prerelease.join(' | '));
  t.check(/lts:\s*true/.test(lts) && !/lts:/.test(current) &&
          !/lts:/.test(row(versions, 'v1.1.x')) &&
          !/lts:/.test(row(versions, 'v1.0.0')),
          'the 1.2.x row, and only it, carries lts: true', lts);
  t.check(header.indexOf('v.lts') >= 0 &&
          header.indexOf('version-lts') >= 0,
          'the version switcher labels an LTS line');
  t.check(sidebar.indexOf('v.lts') >= 0,
          'the landing version list labels an LTS line');
  t.check(layout.indexOf('doc_latest.lts') >= 0 &&
          layout.indexOf('rel_row.lts') >= 0 &&
          layout.indexOf('/support-policy.html') >= 0,
          'an older version\'s page and a release\'s notes page of an ' +
          'LTS line say so, the latter linking the support policy');
  t.check(read('release-notes/index.md').indexOf('v.lts') >= 0,
          'the release-notes list labels an LTS line');
  t.check(landing.indexOf('**LTS.**') >= 0 &&
          landing.indexOf('v1.2.x/support-policy.md') >= 0,
          'the landing page marks 1.2.x LTS and links the support policy');
  const policy = read('v1.3.x/support-policy.md');
  t.check(/\| \*\*1\.2\.x\*\* \| \*\*LTS\*\* \|/.test(policy) &&
          /\| 1\.1\.x \| Standard \|/.test(policy),
          'the support policy\'s table labels 1.2.x LTS and 1.1.x standard');
  t.check(read('assets/main.scss').indexOf('.version-lts') >= 0,
          'the LTS label is styled');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'doc_version_status',
  describe: 'the 1.3.x tab shows Prerelease, from the version row\'s ' +
            'status, a shipped version none, and the 1.2.x tab shows ' +
            'LTS, from its lts',
  run: run
};
