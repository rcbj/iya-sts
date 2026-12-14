// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: supported_algorithms_page.js
//
// ===========================================================================
// THE SUPPORTED-ALGORITHMS PAGE IS WHAT THE REGISTRY SAYS (#2684).
//
// `docs/v1.2.0/supported-algorithms.md` is generated from
// `common/crypto_impl/algorithm_registry.js` by `algorithm_docs.js --docs`.
// Three claims:
//
//   A. the page is exactly what the generator writes now, so a row added to
//      the registry without a regeneration fails here;
//   B. every protocol page's *Post-quantum support* section links to an
//      anchor the generated page has (one per surface, from its headings),
//      so renaming a surface's heading cannot leave a protocol page pointing
//      at the top of the page;
//   C. every post-quantum JOSE algorithm and COSE number the registry has is
//      named on the page, the claim rcbj asked the page to make plainly.
// ===========================================================================

const fs = require('fs');
const path = require('path');
const log = require('bunyan').createLogger({
  name: 'supported_algorithms_page',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const docsGen = require('../common/crypto_impl/algorithm_docs.js');
const registry = require('../common/crypto_impl/algorithm_registry.js');

// The pages with a *Post-quantum support* section, every one of which links
// to the generated page.
function sectionPages() {
  log.debug("Entering sectionPages().");
  const dir = path.join(ROOT, 'docs', 'v1.2.0');
  const out = fs.readdirSync(dir).filter(function (name) {
    return /\.md$/.test(name) &&
      fs.readFileSync(path.join(dir, name), 'utf8')
        .indexOf('\n## Post-quantum support\n') >= 0;
  });
  log.debug("Leaving sectionPages(). " + out.length);
  return out;
}

function pageCheck(t) {
  log.debug("Entering pageCheck().");
  const page = fs.readFileSync(docsGen.DOC_FILE, 'utf8');
  t.check(docsGen.pageWith(page) === page,
          'A: docs/v1.2.0/supported-algorithms.md is what the registry ' +
          'writes (node common/crypto_impl/algorithm_docs.js --docs)', '');
  log.debug("Leaving pageCheck().");
}

function anchorCheck(t) {
  log.debug("Entering anchorCheck().");
  const page = fs.readFileSync(docsGen.DOC_FILE, 'utf8');
  const anchors = {};
  page.split('\n').forEach(function (line) {
    const m = /^##+ (.+)$/.exec(line);
    if (m) {
      anchors[docsGen.anchorOf(m[1])] = true;
    }
  });
  const pages = sectionPages();
  t.check(pages.length >= 25, 'B: the protocol pages carry a Post-quantum ' +
          'support section', String(pages.length));
  const bad = [];
  pages.forEach(function (name) {
    const text = fs.readFileSync(path.join(ROOT, 'docs', 'v1.2.0', name),
                                 'utf8');
    const section = text.split('\n## Post-quantum support\n')[1]
      .split('\n## ')[0];
    if (section.indexOf('(supported-algorithms.md') < 0) {
      bad.push(name + ': no link to supported-algorithms.md');
    }
    if (section.indexOf('(post-quantum.md)') < 0) {
      bad.push(name + ': no link to post-quantum.md');
    }
    const re = /\(supported-algorithms\.md#([a-z0-9-]+)\)/g;
    let m = re.exec(section);
    while (m) {
      if (!anchors[m[1]]) {
        bad.push(name + ': #' + m[1]);
      }
      m = re.exec(section);
    }
  });
  t.check(bad.length === 0, 'B: every link from a Post-quantum support ' +
          'section lands on a heading of the generated page', bad.join(', '));
  log.debug("Leaving anchorCheck().");
}

function namesCheck(t) {
  log.debug("Entering namesCheck().");
  const page = fs.readFileSync(docsGen.DOC_FILE, 'utf8');
  const missing = [];
  registry.ROWS.filter(function (row) {
    return row.pqc !== null;
  }).forEach(function (row) {
    if (row.jose && page.indexOf('`' + row.jose + '`') < 0) {
      missing.push('JOSE ' + row.jose);
    }
    if (row.cose !== null && page.indexOf('`' + row.cose + '`') < 0) {
      missing.push('COSE ' + row.cose);
    }
  });
  t.check(missing.length === 0, 'C: every post-quantum JOSE name and COSE ' +
          'number is on the page', missing.join(', '));
  log.debug("Leaving namesCheck().");
}

function run(t) {
  log.debug("Entering run().");
  pageCheck(t);
  anchorCheck(t);
  namesCheck(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'supported_algorithms_page',
  describe: 'the supported-algorithms page is generated from the algorithm ' +
    'registry, and every protocol page\'s Post-quantum support section ' +
    'links to a surface it has',
  run: run
};
