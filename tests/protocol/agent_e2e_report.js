// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_e2e_report.js
//
// ---------------------------------------------------------------------------
// WHAT ONE RUN OF AN AGENT SCENARIO SHOWED (#3028), as one page a person
// reads: the paper's steps in order, each with who did what, what the
// service decided and why, what the tool received, and the screenshot where
// there was a page.
//
// It is written after every step, so a run that fails leaves the steps up to
// there. The words come from the call that checked them
// (`agent_e2e_kit.js`, `step()`), so the page says nothing that was not
// asserted.
//
// NOTHING USABLE IS IN IT. A token is shown as its claims. `write()` refuses
// a page with a token or any of the run's secrets in it.
//
// `<report directory>/agent-e2e/<scenario>/<gateway>/index.html`; the
// directory is the run's own (`STS_TEST_REPORT_DIR`), or tests/report.
//
// Not a job.
// ---------------------------------------------------------------------------

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'agent_e2e_report',
  level: process.env.LOG_LEVEL || 'info' });

const STYLE = 'body{font:16px/1.5 system-ui,sans-serif;max-width:60rem;' +
  'margin:2rem auto;padding:0 1rem;color:#1a1a1a}h1{font-size:1.6rem}' +
  'section{border-top:1px solid #ccc;padding:1rem 0}h2{font-size:1.15rem;' +
  'margin:0 0 .4rem}dl{display:grid;grid-template-columns:11rem 1fr;' +
  'gap:.3rem 1rem;margin:.6rem 0}dt{font-weight:600}dd{margin:0;' +
  'overflow-wrap:anywhere}pre{background:#f5f5f5;padding:.8rem;' +
  'overflow:auto;font-size:.8rem}img{max-width:100%;border:1px solid #ccc}' +
  '.gap{background:#fff6e0}.failed{background:#fdeaea}' +
  '.gap,.failed{padding:1rem}';

function esc(value) {
  log.debug('Entering esc().');
  log.debug('Leaving esc().');
  return String(value === undefined || value === null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * One run's page.
 *
 * @param {object} about - `scenario`, `paper`, `title`, `gateway`, `gatewayTitle`,
 *   `version`, `limits`
 * @param {Function} secrets - answers the run's secrets, by name
 * @returns {object} `{ directory, add, fail, picture }`
 */
function open(about, secrets) {
  log.debug('Entering open(). ' + about.scenario + ' ' + about.gateway);
  const directory = path.join(process.env.STS_TEST_REPORT_DIR ||
    path.join(__dirname, '..', 'report'), 'agent-e2e', about.scenario,
  about.gateway);
  fs.rmSync(directory, { recursive: true, force: true });
  fs.mkdirSync(directory, { recursive: true });
  const parts = [];
  let pictures = 0;

  function write() {
    log.debug('Entering write().');
    const html = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">' +
      '<title>' + esc(about.title) + ' (' + esc(about.gatewayTitle) +
      ')</title><style>' + STYLE + '</style></head><body><h1>' +
      esc(about.paper) + ' ' + esc(about.title) + '</h1><dl><dt>Gateway</dt>' +
      '<dd>' + esc(about.gatewayTitle) + ', ' + esc(about.version) +
      '</dd><dt>What to know of it</dt><dd>' + about.limits.map(esc)
      .join('<br>') + '</dd><dt>Run</dt><dd>' + esc(about.at) +
      '</dd></dl>' + parts.join('') + '</body></html>\n';
    assert.ok(!/eyJ[A-Za-z0-9_-]{10,}\./.test(html), 'a token is in the ' +
      'report');
    const held = secrets();
    Object.keys(held).forEach(function (name) {
      assert.ok(html.indexOf(held[name]) < 0, name + ' is in the report');
    });
    fs.writeFileSync(path.join(directory, 'index.html'), html);
    log.debug('Leaving write().');
  }

  /** Keeps a screenshot, and answers its file's name. */
  function picture(image) {
    log.debug('Entering picture().');
    pictures += 1;
    const name = 'page-' + String(pictures).padStart(2, '0') + '.png';
    fs.writeFileSync(path.join(directory, name), image);
    log.debug('Leaving picture(). ' + name);
    return name;
  }

  /**
   * Adds a part.
   *
   * @param {object} part - `heading`, `say`, `rows` of `[name, text]`,
   *   `claims` by whose token, `pictures` of `[file, what it shows]`, and
   *   `kind`, '' or `gap` or `failed`
   */
  function add(part) {
    log.debug('Entering add(). ' + part.heading);
    parts.push('<section class="' + esc(part.kind || '') + '"><h2>' +
      esc(part.heading) + '</h2><p>' + esc(part.say) + '</p>' +
      ((part.rows || []).length ? '<dl>' + part.rows.map(function (row) {
        return '<dt>' + esc(row[0]) + '</dt><dd>' + esc(row[1]) + '</dd>';
      }).join('') + '</dl>' : '') +
      Object.keys(part.claims || {}).map(function (name) {
        return '<details><summary>' + esc(name) + '</summary><pre>' +
          esc(JSON.stringify(part.claims[name], null, 2)) +
          '</pre></details>';
      }).join('') + (part.pictures || []).map(function (one) {
        return '<details open><summary>' + esc(one[1]) + '</summary><img ' +
          'src="' + esc(one[0]) + '" alt="' + esc(one[1]) + '"></details>';
      }).join('') + '</section>');
    write();
    log.debug('Leaving add().');
  }

  about.at = new Date().toISOString();
  write();
  log.debug('Leaving open().');
  return { directory: directory, add: add, picture: picture };
}

module.exports = { open: open };
