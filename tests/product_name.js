// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/product_name.js
//
// ---------------------------------------------------------------------------
// THE PRODUCT'S NAME IS WRITTEN Iya-STS (#3255, rcbj, 2026-12-24).
//
// It was written in four other ways, all of them with the same letters: in
// capitals, or with a space for the hyphen. This walks the tree and fails on
// any of them, also where the name is broken over two lines.
//
// IDENTIFIERS ARE NOT THE NAME. `iya-sts` in small letters (images, client
// ids, URNs, headers, paths) is not looked for, and neither is the name with
// an underscore (`..._STS_TAG`, a constant).
//
// ALLOWED is what keeps an older spelling, each with its reason. An entry
// that matches nothing fails, so that the list stays true.
//
// IT WALKS THE FILE SYSTEM, because it runs in the tests image, which has no
// .git.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({
  name: 'product_name',
  level: process.env.STS_LOG_LEVEL || 'info'
});

const ROOT = path.resolve(__dirname, '..');
const NAME = 'Iya-STS';

// The letters in capitals with either sign between them, or as they should
// be with a space. The second half may follow on the next line, after what
// begins a comment or a string there.
const BREAK = '(?:[ \\t]*\\r?\\n[ \\t]*(?:[/*#|+\'"]+[ \\t]*)*)';
const OTHER = new RegExp('(?<![A-Za-z0-9_/])(?:IY' + 'A(?:[ -]|-?' + BREAK +
  ')STS|[Ii]ya(?: |' + BREAK + ')STS)(?![A-Za-z_])', 'g');

const SKIP_DIRS = new Set(['node_modules', '.git', '.terraform', 'coverage',
                           '__pycache__']);
const SKIP_PATHS = ['.claude', 'node-ldapjs', 'debugger/embedded',
                    'tests/report', 'data', 'apidocs', 'rust/target'];
const BINARY = /\.(png|jpe?g|gif|ico|pdf|mp4|webm|wav|woff2?|zip|gz|p12)$/i;

/** @type {Array<{ why: string, where: RegExp, line: RegExp }>} */
const ALLOWED = [
  { why: 'a certificate\'s subject is built from it (the mdoc issuing ' +
         'authority), and every mdoc carries it',
    where: /^(oid4vc\/(mdoc_authority|vc_mdoc_issue)\.ts|env\/defaults\.js)$/,
    line: /mdocIssuingAuthority/ },
  { why: 'the same setting\'s default', where: /^common\/config\.js$/,
    line: /^\s*dflt: '[^']+', runtime: true,$/ },
  { why: 'the message of a test event, which a filter at the receiver may ' +
         'compare', where: /^(common\/audit_export\.ts|docs\/.*)$/,
    line: /message|audit export test|audit\.export\.test/ },
  { why: 'the narration and captions of a published video',
    where: /^docs\/v1\.[23]\.x\/[^/]+\.md$/, line: /^\| *\d+ \|/ },
  { why: 'the settings of that release, or this one that stays',
    where: /^docs\/v1\.[123]\.x\/[^/]+\.md$/,
    line: /`oid4vci\.mdocIssuingAuthority`/ },
  { why: 'the defaults of that release',
    where: /^docs\/v1\.[12]\.x\/[^/]+\.md$/,
    line: /`(webauthn\.rpName|oid4vci\.issuerDisplayName)`/ },
  { why: 'the OpenAPI document that release serves',
    where: /^docs\/v1\.[12]\.x\/openapi\/admin-(console-)?api\.md$/,
    line: /^The management API of / },
  { why: 'the pages of 1.0.0 are frozen', where: /^docs\/v1\.0\.0\//,
    line: /./ }
];

let checks = 0;
let failures = 0;

function note(ok, what) {
  log.debug('Entering note().');
  checks++;
  if (ok) {
    log.info('ok ' + checks + ' - ' + what);
  } else {
    failures++;
    log.error('FAILED: ' + what);
  }
  log.debug('Leaving note().');
}

// Every file under the root, less what is somebody else's or generated. The
// compiled x.js beside an x.ts is left out.
function walk() {
  log.debug('Entering walk().');
  const out = [];
  const stack = [''];
  while (stack.length) {
    const dir = String(stack.pop());
    fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })
      .forEach(function (entry) {
        const rel = dir ? dir + '/' + entry.name : entry.name;
        if (entry.isDirectory()) {
          if (!SKIP_DIRS.has(entry.name) && SKIP_PATHS.indexOf(rel) < 0) {
            stack.push(rel);
          }
          return;
        }
        if (entry.isFile() && !BINARY.test(rel) && !(/\.js$/.test(rel) &&
            fs.existsSync(path.join(ROOT, rel.replace(/\.js$/, '.ts'))))) {
          out.push(rel);
        }
      });
  }
  log.debug('Leaving walk().');
  return out.sort();
}

// `[{ line, text }]`: where a text has another spelling.
function found(text) {
  log.debug('Entering found().');
  const out = [];
  for (const m of text.matchAll(OTHER)) {
    const at = m.index || 0;
    const start = text.lastIndexOf('\n', at - 1) + 1;
    const end = text.indexOf('\n', at);
    out.push({ line: text.slice(0, at).split('\n').length,
               text: text.slice(at ? start : 0, end < 0 ? undefined : end) });
  }
  log.debug('Leaving found(). ' + out.length);
  return out;
}

function main() {
  log.debug('Entering main().');
  // 1. What the scan sees, and what it leaves.
  const caps = 'IY' + 'A';
  [caps + ' STS', caps + '-STS', 'Iya' + ' STS', 'iya' + ' STS',
    'the ' + caps + '\n// STS here'].forEach(function (text) {
    note(found(text).length === 1, '1. seen: ' + JSON.stringify(text));
  });
  [NAME, 'iya-sts', 'urn:iya-sts:metadata', caps + '_STS_TAG',
    'Iya CyberSecurity Solutions'].forEach(function (text) {
    note(found(text).length === 0, '1. left: ' + text);
  });

  // 2. The tree.
  const used = ALLOWED.map(function () {
    return 0;
  });
  const wrong = [];
  const files = walk();
  files.forEach(function (rel) {
    found(fs.readFileSync(path.join(ROOT, rel), 'utf8'))
      .forEach(function (one) {
        const i = ALLOWED.findIndex(function (rule) {
          return rule.where.test(rel) && rule.line.test(one.text);
        });
        if (i >= 0) {
          used[i]++;
        } else {
          wrong.push(rel + ':' + one.line + ' ' + one.text.trim()
            .slice(0, 100));
        }
      });
  });
  note(files.length > 1000, '2. the tree was read: ' + files.length +
    ' files');
  note(wrong.length === 0, '2. the name is written ' + NAME +
    ' everywhere' + (wrong.length ? ', but not at:\n  ' +
      wrong.slice(0, 40).join('\n  ') : ''));

  // 3. The exceptions.
  const documented = files.some(function (rel) {
    return rel.indexOf('docs/v1.3.x/') === 0;
  });
  ALLOWED.forEach(function (rule, i) {
    if (!documented && /docs/.test(String(rule.where))) {
      log.info('the documentation is not in this tree: ' + rule.why);
      return;
    }
    note(used[i] > 0, '3. still needed: ' + rule.why + ' (' + used[i] + ')');
  });

  if (failures) {
    log.error(failures + ' of ' + checks + ' checks failed.');
    process.exitCode = 1;
  } else {
    log.info(checks + ' checks passed.');
  }
  log.debug('Leaving main().');
}

main();
