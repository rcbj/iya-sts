// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: doc_version_status.js
//
// ===========================================================================
// THE 1.2.0 DOCUMENTATION TAB SAYS PRERELEASE (#2307).
//
// 1.2.0 is the development line. The version switcher draws a row's
// `status` beside its label, and that row's status is Prerelease. The
// shipped versions have none. The landing page and the line on an older
// version's pages use the same word.
//
// AND A LONG-TERM SUPPORT LINE SAYS LTS (#2992, rcbj 2026-12-19). The
// 1.2.x row carries `lts: true`, which stays when the line ships; 1.1.x and
// 1.0.0 are standard lines and carry none. The switcher, the landing list,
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
  const current = row(versions, 'v1.2.x');
  t.check(/status:\s*"Prerelease"/.test(current),
          'the 1.2.x row carries status Prerelease', current);
  t.check(!/status:/.test(row(versions, 'v1.1.x')) &&
          !/status:/.test(row(versions, 'v1.0.0')),
          'a shipped version has no status');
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
  t.check(landing.indexOf('**Prerelease.**') >= 0 &&
          landing.indexOf('[1.2.x](v1.2.x/index.md)') >= 0,
          'the landing page marks 1.2.x Prerelease');
  t.check(/lts:\s*true/.test(current) &&
          !/lts:/.test(row(versions, 'v1.1.x')) &&
          !/lts:/.test(row(versions, 'v1.0.0')),
          'the 1.2.x row, and only it, carries lts: true', current);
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
  const policy = read('v1.2.x/support-policy.md');
  t.check(/\| \*\*1\.2\.x\*\* \| \*\*LTS\*\* \|/.test(policy) &&
          /\| 1\.1\.x \| Standard \|/.test(policy),
          'the support policy\'s table labels 1.2.x LTS and 1.1.x standard');
  t.check(read('assets/main.scss').indexOf('.version-lts') >= 0,
          'the LTS label is styled');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'doc_version_status',
  describe: 'the 1.2.x documentation tab shows Prerelease, from the ' +
            'version row\'s status, and LTS, from its lts',
  run: run
};
