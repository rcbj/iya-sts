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

// A family of stores whose names are made at run time, by its prefix, with
// the reason nobody can ask for each at the start. None: a family made from a
// list of the source is not one, and each of its names is asked for.
const MADE_LATER = {};

// What follows `persist:`: a literal, a constant, or a prefix and a name.
const NAMED = new RegExp('\\bpersist:\\s*(?:' + [
  '\'([^\']+)\'\\s*\\+\\s*([A-Za-z_$][\\w$]*)\\s*(?=[,}])',
  '\'([^\']+)\'\\s*(?=[,}])',
  '([A-Z][A-Z0-9_]+)\\s*(?=[,}])',
  '([^\\n]*)'].join('|') + ')', 'g');

// The names a variable takes where it goes over a list of the same file:
// `LIST.forEach(function (one)`, `LIST.forEach((one) =>`, `for (const one of
// LIST)`. Empty when the source does not say.
function namesOf(text, variable) {
  log.debug('Entering namesOf().');
  const one = variable.replace(/\$/g, '\\$&');
  const list = new RegExp('\\b([A-Za-z_$][\\w$]*)\\.forEach\\(\\s*' +
    '(?:function\\s*\\w*\\s*)?\\(?\\s*' + one + '\\b').exec(text) ||
    new RegExp('\\bfor\\s*\\(\\s*(?:const|let|var)\\s+' + one +
      '\\s+of\\s+([A-Za-z_$][\\w$]*)\\s*\\)').exec(text);
  const held = list && new RegExp('\\b' + list[1].replace(/\$/g, '\\$&') +
    '\\s*=\\s*\\[([^\\]]*)\\]').exec(text);
  const items = held ? held[1].split(',').map(function (item) {
    return item.trim();
  }).filter(Boolean) : [];
  const read = items.every(function (item) {
    return /^'[^']+'$/.test(item);
  });
  log.debug('Leaving namesOf(). ' + items.length);
  return read ? items.map(function (item) {
    return item.slice(1, -1);
  }) : [];
}

// The stores one file declares. One this cannot read is `unread ...`, which no
// service declares, so it fails until it is read or argued.
function storesOf(source) {
  log.debug('Entering storesOf().');
  // A comment starts its line here, and a string may hold the two marks.
  const text = source.replace(/^\s*\/\*[\s\S]*?\*\//gm, '')
    .replace(/^\s*\/\/.*$/gm, '');
  const out = [];
  for (const found of text.matchAll(NAMED)) {
    if (found[1]) {
      const names = namesOf(text, found[2]);
      names.forEach(function (name) {
        out.push(found[1] + name);
      });
      if (!names.length) {
        out.push(found[1] + '*');
      }
    } else if (found[3]) {
      out.push(found[3]);
    } else if (found[4]) {
      const named = new RegExp('\\b' + found[4] +
        '\\s*=\\s*\'([^\']+)\'').exec(text);
      out.push(named ? named[1] : 'unread ' + found[4]);
    } else {
      out.push('unread ' + found[5].trim().slice(0, 60));
    }
  }
  log.debug('Leaving storesOf(). ' + out.length);
  return out;
}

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
    storesOf(fs.readFileSync(file, 'utf8')).forEach(function (name) {
      out.set(name, path.relative(ROOT, file));
    });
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

// That the scan asks for each member, on sources of its own.
function reads(t) {
  log.debug('Entering reads().');
  const of = (source) => storesOf(source).join();
  const store = 'm({ persist: \'fam.\' + one, merge: \'own\' });';
  const list = 'const ALL = [\'a\', \'b\'];\n';
  t.equal(of(list + 'ALL.forEach(function (one) { ' + store + ' });'),
    'fam.a,fam.b', 'each member of a family is asked for');
  t.equal(of(list + 'for (const one of ALL) { ' + store + ' }'),
    'fam.a,fam.b', 'in a loop too');
  t.equal(of('function f(one) { ' + store + ' }'), 'fam.*',
    'a family made at run time has to be argued');
  t.equal(of('const ALL = [\'a\', NAME];\nfor (const one of ALL) { ' +
    store + ' }'), 'fam.*', 'and so has one with a name it cannot read');
  t.equal(of('const KEY = \'x.y\';\nm({ persist: KEY });\n' +
    '// persist: \'no\'\nm({ persist: options.name });'),
  'x.y,unread options.name });', 'nothing it cannot read is passed over');
  log.debug('Leaving reads().');
}

function run(t) {
  log.debug('Entering run().');
  reads(t);
  const held = handlesOfTheService();
  t.check(Array.isArray(held), 'the service loads in a process of its own',
    held.error || held.length + ' store(s)');
  const names = Array.isArray(held) ? held : [];
  const wanted = declaredIn(ROOT, new Map());
  t.check(wanted.size > 100, 'the scan found the stores of the source',
    String(wanted.size));
  const late = Array.from(wanted).filter(function (one) {
    return names.indexOf(one[0]) < 0;
  });
  const argued = Object.assign({}, LATER);
  Object.keys(MADE_LATER).forEach(function (prefix) {
    argued[prefix + '*'] = MADE_LATER[prefix];
  });
  const unargued = late.filter(function (one) {
    return !argued[one[0]];
  });
  t.check(!unargued.length, 'each is declared once the service has loaded',
    unargued.map(function (one) {
      return one[0] + ' (' + one[1] + ')';
    }).join(', ') || 'all');
  const stale = Object.keys(argued).filter(function (name) {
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
