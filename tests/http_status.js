// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: http_status.js
//
// ---------------------------------------------------------------------------
// THE HTTP STATUS NAMES STAY THE TABLE, AND THE NUMBERS STAY OUT OF THE
// CALLS.
//
// `common/http_status.ts` is the table. `tests/tools/http_status_rules.js`
// is where a bare number still counts as a status, so this test and a
// rewrite cannot disagree. Three claims:
//
//   A. every static field is one code in that reader, every code in the
//      reader is one field, and no two fields share a value. When the
//      image has compiled the class, the runtime values are the same.
//   B. a walk of the source finds no bare code left where a response's
//      status is named: `.status(`, `writeHead`, `sendStatus`, `redirect`'s
//      status argument, a comparison or assignment of `status` or
//      `statusCode`, an object property of those names, an assertion of
//      one, and the argument of a parameter named `status`. A range edge
//      (`status < 100`, `status <= 599`) is not one of those positions.
//   C. the API explorer's script holds no `require`. It is the one script
//      served to a browser as it is written, so requiring HttpStatus there
//      threw when an answer was shown (2026-12-16), and only a browser run
//      found it.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const rules = require('./tools/http_status_rules');

const log = require('bunyan').createLogger({ name: 'http_status',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const SOURCE = path.join(ROOT, 'common', 'http_status.ts');
const COMPILED = path.join(ROOT, 'common', 'http_status.js');

// The fields the class source declares, name to number.
function fieldsOf(text) {
  log.debug("Entering fieldsOf().");
  const found = {};
  const re = /static readonly ([A-Z0-9_]+) = (\d+);/g;
  let match = re.exec(text);
  while (match) {
    found[match[1]] = Number(match[2]);
    match = re.exec(text);
  }
  log.debug("Leaving fieldsOf().");
  return found;
}

// A value used twice, as "NAME and NAME".
function sharedValue(found) {
  log.debug("Entering sharedValue().");
  const byValue = {};
  Object.keys(found).forEach(function (name) {
    const value = String(found[name]);
    if (!byValue[value]) {
      byValue[value] = [];
    }
    byValue[value].push(name);
  });
  let shared = '';
  Object.keys(byValue).forEach(function (value) {
    if (byValue[value].length > 1 && shared === '') {
      shared = byValue[value].join(' and ') + ' are both ' + value;
    }
  });
  log.debug("Leaving sharedValue().");
  return shared;
}

function checkTable(t) {
  log.debug("Entering checkTable().");
  t.log.info('=== A. the class and the reader name the same codes ===');
  const found = fieldsOf(fs.readFileSync(SOURCE, 'utf8'));
  const codes = rules.CODES;
  const missing = [];
  Object.keys(codes).forEach(function (value) {
    const name = codes[value];
    if (found[name] !== Number(value)) {
      missing.push(value + ' ' + name);
    }
  });
  const extra = [];
  Object.keys(found).forEach(function (name) {
    if (codes[String(found[name])] !== name) {
      extra.push(name + '=' + found[name]);
    }
  });
  t.check(missing.length === 0 && extra.length === 0,
          'every code in the reader is a field, and every field is one ' +
          'of those codes',
          'missing ' + missing.join(', ') + '; extra ' + extra.join(', '));
  const shared = sharedValue(found);
  t.check(shared === '', 'no two fields share a value', shared);
  log.debug("Leaving checkTable().");
}

function checkRuntime(t) {
  log.debug("Entering checkRuntime().");
  if (!fs.existsSync(COMPILED)) {
    t.check(true, 'no compiled http_status.js beside the source; the ' +
             'source table is the check on this tree', '');
    log.debug("Leaving checkRuntime(). No compiled class.");
    return;
  }
  const HttpStatus = require(COMPILED);
  const codes = rules.CODES;
  const drifted = [];
  Object.keys(codes).forEach(function (value) {
    if (HttpStatus[codes[value]] !== Number(value)) {
      drifted.push(codes[value]);
    }
  });
  t.check(drifted.length === 0,
          'the compiled class returns each code the reader names',
          drifted.join(', '));
  log.debug("Leaving checkRuntime().");
}

// One leak as "file:line NAME".
function leakText(file, text, hit) {
  log.debug("Entering leakText().");
  let line = 1;
  const end = Math.min(hit.start, text.length);
  for (let i = 0; i < end; i++) {
    if (text[i] === '\n') {
      line++;
    }
  }
  log.debug("Leaving leakText().");
  return path.relative(ROOT, file) + ':' + line + ' ' + hit.name;
}

function checkTree(t) {
  log.debug("Entering checkTree().");
  t.log.info('=== B. no bare status number is left in a status position ===');
  const files = rules.sourceFiles(ROOT);
  const globalMethods = new Map();
  files.forEach(function (file) {
    let text;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch (e) {
      log.debug("Caught in checkTree(): " + ((e && e.message) || e));
      return;
    }
    const local = rules.collectSignatures(rules.tokenize(text));
    local.methods.forEach(function (index, key) {
      globalMethods.set(key, index);
    });
  });
  const leaks = [];
  files.forEach(function (file) {
    let text;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch (e) {
      log.debug("Caught in checkTree(): " + ((e && e.message) || e));
      return;
    }
    const hits = rules.findReplacements(text, globalMethods);
    hits.forEach(function (hit) {
      if (leaks.length < 20) {
        leaks.push(leakText(file, text, hit));
      }
    });
  });
  t.check(leaks.length === 0,
          'a status position names HttpStatus, not a bare code',
          leaks.join('\n'));
  log.debug("Leaving checkTree().");
}

function checkExplorer(t) {
  log.debug("Entering checkExplorer().");
  t.log.info('=== C. the API explorer has no module system to reach ===');
  const text = fs.readFileSync(
    path.join(ROOT, 'mgmt-api', 'admin_api_explorer.js'), 'utf8');
  // Comments may say `require`; a call in the code may not be there.
  const calls = rules.tokenize(text).filter(function (token, i, all) {
    return token.text === 'require' && all[i + 1] &&
      all[i + 1].text === '(';
  });
  t.check(calls.length === 0 && text.length > 2000,
          'mgmt-api/admin_api_explorer.js calls no require()',
          calls.length + ' call(s)');
  log.debug("Leaving checkExplorer().");
}

function run(t) {
  log.debug("Entering run().");
  checkTable(t);
  checkRuntime(t);
  checkTree(t);
  checkExplorer(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'http_status',
  describe: 'HTTP statuses are HttpStatus fields, and a bare code does ' +
            'not return to a status position',
  run: run
};
