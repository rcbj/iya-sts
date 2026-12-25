// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: off_screen_elements.js
//
// ---------------------------------------------------------------------------
// AN ELEMENT MOVED OFF THE SCREEN IS MOVED OFF ITS START EDGE (#3353).
//
// A page does not scroll past the edge its text starts at, so what stands
// there is out of sight and adds nothing to the page's width. `left` is that
// edge only on a page read from left to right: in Arabic the console's hidden
// default button at `left:-10000px` made every page with a filter ten
// thousand pixels wide. `inset-inline-start` is the start edge in both.
//
//   A. The scanner refuses each physical offset and passes the logical one,
//      a small offset and a comment.
//   B. No source of this service moves an element off the screen by a
//      physical edge.
//   C. The console's default button is moved off the start edge.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'off_screen_elements',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

const SKIP = ['node_modules', 'tests', 'docs', 'node-ldapjs', 'rust', 'embedded',
              'types', 'deploy', 'apidocs', 'sdk'];

// A physical offset of three digits or more, in any unit.
const PHYSICAL =
  /(?:^|[^-\w])(?:margin-)?(?:left|right|text-indent)\s*:\s*-\d{3,}/;

/**
 * Finds the physical offsets that move an element off the screen.
 *
 * @param text - the source
 * @returns the lines refused, trimmed
 */
function refusedIn(text) {
  log.debug('Entering refusedIn().');
  const out = text.split('\n').map(function (line) {
    return line.trim();
  }).filter(function (line) {
    return !/^(\/\/|\/?\*)/.test(line) && PHYSICAL.test(line);
  }).map(function (line) {
    return line.slice(0, 120);
  });
  log.debug('Leaving refusedIn(). ' + out.length);
  return out;
}

/**
 * Lists the sources that may hold a style.
 *
 * @param dir - the directory
 * @param into - the list so far
 * @returns the list
 */
function sources(dir, into) {
  log.debug('Entering sources().');
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (one) {
    const full = path.join(dir, one.name);
    if (one.isDirectory()) {
      if (SKIP.indexOf(one.name) < 0 && one.name[0] !== '.') {
        sources(full, into);
      }
    } else if (/\.(ts|js|css|html)$/.test(one.name)) {
      into.push(full);
    }
  });
  log.debug('Leaving sources().');
  return into;
}

function run(t) {
  log.debug('Entering run().');
  t.equal(refusedIn("'.a{position:absolute;left:-10000px;}' +\n" +
                    '.b { right: -9999px }\n.c{text-indent:-999em}\n' +
                    '.d{margin-left:-5000px}').length, 4,
          'A1. an offset from a physical edge is refused');
  t.equal(refusedIn("'.a{inset-inline-start:-10000px;}' +\n" +
                    '.b{left:-12px}\n// left:-10000px').length, 0,
          'A2. the logical edge, a small offset and a comment are not');
  const files = sources(ROOT, []);
  const refused = [];
  files.forEach(function (file) {
    refusedIn(fs.readFileSync(file, 'utf8')).forEach(function (one) {
      refused.push(path.relative(ROOT, file) + ': ' + one);
    });
  });
  t.check(files.length > 300, 'B1. the scan reads the sources',
          String(files.length));
  t.check(refused.length === 0,
          'B2. nothing is moved off the screen by a physical edge, which a ' +
          'page read from right to left scrolls to', refused.join('; '));
  t.check(/\.default-submit\{position:absolute;inset-inline-start:-\d{4,}px/
    .test(fs.readFileSync(path.join(ROOT, 'admin-ui', 'admin.ts'), 'utf8')),
          'C. the console\'s default button stands off the start edge');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'off_screen_elements',
  describe: 'an element hidden off the screen is moved off the start edge, ' +
            'so a page read from right to left keeps its width (#3353)',
  run: run
};
