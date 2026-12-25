#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: .github/scripts/docs-page-links.js
//
// ---------------------------------------------------------------------------
// EVERY LINK TO A PAGE OF THE BUILT SITE NAMES THE PAGE, NOT ITS SOURCE.
//
//   node .github/scripts/docs-page-links.js <site-dir>
//
// A page links to another as `[text](page.md#part)`, which works in the
// repository too, and `jekyll-relative-links` turns `page.md` into
// `page.html`. It reads the source a line at a time, so a link whose TEXT
// runs over the end of a line kept `.md` in its address, and answered 404
// on the site. The pages are wrapped at 80 columns, so there were many, and
// joining the lines by hand would have to be done again with each edit.
//
// So the address is corrected here, once, in the rendered page, where a link
// is an element and not a pattern over lines. Only the address of an <a> is
// read, only one that is relative, and only where the page is there. ONE THAT
// NAMES A PAGE THAT IS NOT THERE FAILS THE BUILD: it would answer 404.
//
// <folder>/api/ is the TypeDoc reference, which nobody writes by hand, and is
// skipped. pages.yml runs this after Jekyll and before the redirects, which
// copy what it corrected, under sudo, because the Jekyll action wrote _site
// as root. No bunyan: the Pages job has not installed this repository.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const ANCHOR = /(<a\b[^>]*?\shref=")([^"]*)(")/g;
const SOURCE = /^([^#?]+)\.md(#.*)?$/;

/**
 * The page with its links corrected, and what could not be.
 *
 * @param html - the rendered page
 * @param there - whether a page exists, by its path from this page's folder
 * @returns `{ html, fixed, broken }`
 */
function corrected(html, there) {
  const broken = [];
  let fixed = 0;
  const out = html.replace(ANCHOR, function (all, before, href, after) {
    const found = SOURCE.exec(href);
    if (!found || /^([a-z][a-z0-9+.-]*:|\/)/i.test(href)) {
      return all;
    }
    const page = found[1] + '.html';
    if (!there(decodeURIComponent(page))) {
      broken.push(href);
      return all;
    }
    fixed += 1;
    return before + page + (found[2] || '') + after;
  });
  return { html: out, fixed: fixed, broken: broken };
}

/**
 * Corrects every page under a built site.
 *
 * @param site - the site's directory
 * @returns `{ pages, fixed, broken }`
 */
function run(site) {
  const total = { pages: 0, fixed: 0, broken: [] };
  const walk = function (dir, depth) {
    fs.readdirSync(dir, { withFileTypes: true }).forEach(function (entry) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!(depth === 1 && entry.name === 'api')) {
          walk(file, depth + 1);
        }
        return;
      }
      if (!/\.html$/.test(entry.name)) {
        return;
      }
      const html = fs.readFileSync(file, 'utf8');
      const done = corrected(html, function (page) {
        return fs.existsSync(path.resolve(dir, page));
      });
      if (done.fixed) {
        fs.writeFileSync(file, done.html);
      }
      total.pages += 1;
      total.fixed += done.fixed;
      done.broken.forEach(function (href) {
        total.broken.push(path.relative(site, file) + ': ' + href);
      });
    });
  };
  walk(site, 0);
  return total;
}

if (require.main === module) {
  const site = process.argv[2];
  if (!site || !fs.existsSync(site)) {
    console.error('usage: docs-page-links.js <site-dir>');
    process.exit(1);
  }
  const total = run(site);
  console.log('docs-page-links.js: ' + total.fixed + ' link(s) corrected in ' +
              total.pages + ' page(s).');
  total.broken.forEach(function (one) {
    console.error('No such page: ' + one);
  });
  process.exit(total.broken.length ? 1 : 0);
}

module.exports = { corrected: corrected, run: run };
