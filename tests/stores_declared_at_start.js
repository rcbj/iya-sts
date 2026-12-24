// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: stores_declared_at_start.js
//
// ===========================================================================
// EVERY STORE THE SOURCE DECLARES IS DECLARED ONCE THE SERVICE HAS LOADED.
//
// A start restores the rows of the stores that are declared by then, and a
// change made by another process is applied to a declared store only. One
// whose module is first loaded by a request keeps neither, and nothing says
// so. A module that declares a store is therefore loaded by
// `common/protocol_stack.ts`, or by something it loads.
//
// The service is loaded in a child, because in this process another test may
// have loaded a module already.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'stores_declared_at_start',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const CHILD = 'STORES_DECLARED_CHILD';
const MARK = 'HANDLES ';
const AWAY = /^(node_modules|tests|companion|debugger|deploy|docs|models|sdk)$/;

// A store that may be declared later, by its handle, with the reason. None.
const LATER = {};

// Every `persist:` of the source: a literal, or a constant of its own file.
// One that ends in a separator is the first part of several names.
function declaredIn(dir, out) {
  log.debug('Entering declaredIn().');
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (one) {
    const file = path.join(dir, one.name);
    if (one.isDirectory()) {
      if (one.name[0] !== '.' && !AWAY.test(one.name)) {
        declaredIn(file, out);
      }
      return;
    }
    if (!/\.js$/.test(one.name)) {
      return;
    }
    const text = fs.readFileSync(file, 'utf8').replace(/^\s*\/\/.*$/gm, '');
    const from = path.relative(ROOT, file);
    for (const found of text.matchAll(
      /\bpersist:\s*(?:'([A-Za-z0-9_.:-]+)'|([A-Z][A-Z0-9_]+)\b)/g)) {
      const named = found[2] && new RegExp('\\b' + found[2] +
        '\\s*=\\s*\'([^\']+)\'').exec(text);
      out.set(found[1] || (named ? named[1] : 'unread ' + found[2]), from);
    }
  });
  log.debug('Leaving declaredIn().');
  return out;
}

function handlesOfTheService() {
  log.debug('Entering handlesOfTheService().');
  const env = Object.assign({}, process.env, { [CHILD]: '1',
                                               LOG_LEVEL: 'fatal' });
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: ROOT, env: env, encoding: 'utf8', timeout: 120000,
      maxBuffer: 64 * 1024 * 1024 });
  const line = String(child.stdout || '').split('\n').find(function (one) {
    return one.indexOf(MARK) === 0;
  });
  log.debug('Leaving handlesOfTheService().');
  return line ? JSON.parse(line.slice(MARK.length))
    : { error: 'status ' + child.status + ': ' +
        String(child.stderr || '').slice(-1500) };
}

function run(t) {
  log.debug('Entering run().');
  const held = handlesOfTheService();
  t.check(Array.isArray(held), 'the service loads in a process of its own',
    held.error || held.length + ' store(s)');
  const names = Array.isArray(held) ? held : [];
  const wanted = declaredIn(ROOT, new Map());
  t.check(wanted.size > 100, 'the scan found the stores of the source',
    String(wanted.size));
  const late = Array.from(wanted).filter(function (one) {
    return !names.some(function (name) {
      return /[.:-]$/.test(one[0]) ? name.indexOf(one[0]) === 0
        : name === one[0];
    });
  });
  const unargued = late.filter(function (one) {
    return !LATER[one[0]];
  });
  t.check(!unargued.length, 'each is declared once the service has loaded',
    unargued.map(function (one) {
      return one[0] + ' (' + one[1] + ')';
    }).join(', ') || 'all');
  const stale = Object.keys(LATER).filter(function (name) {
    return !late.some(function (one) {
      return one[0] === name;
    });
  });
  t.check(!stale.length, 'and no exception is out of date',
    stale.join(', ') || 'none');
  log.debug('Leaving run().');
}

if (require.main === module && process.env[CHILD]) {
  delete process.env.CONFIG_FILE;
  require('../common/protocol_stack');
  process.stdout.write('\n' + MARK + JSON.stringify(
    require('../common/realms').handles().map(function (row) {
      return row.handle;
    })) + '\n', function () {
    process.exit(0);
  });
}

module.exports = {
  name: 'stores_declared_at_start',
  describe: 'every store the source declares is declared once the service ' +
            'has loaded, so that a start restores it',
  run: run
};
