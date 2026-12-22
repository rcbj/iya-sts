// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: no_rotating_file_stream.js
//
// ===========================================================================
// NO BUNYAN ROTATING-FILE STREAM, BECAUSE ITS `mv` IS GIVEN A rimraf IT
// CANNOT CALL (#2974, rcbj's option (b), 2026-12-19).
//
// bunyan 1.8.15's optional `mv` 2.1.1 pulled in rimraf 2.4.5 and, through
// it, glob 6.0.4, which has GHSA-c6wh-w8c3-cv3g and no fixed 6.x or 7.x. npm
// 11 has no way to drop an optional dependency through `overrides` that
// `npm ci` then accepts, so package.json's `overrides` moves rimraf UNDER
// bunyan's mv to ^6.1.4, whose glob is past the fix. rimraf 6 has no
// callback API. mv calls `rimraf(path, callback)` only in its
// cross-filesystem fallback (a copy and then a removal), and bunyan calls mv
// only from its `rotating-file` stream. So that stream must never be
// configured here: rotating a log across file systems would throw inside mv
// instead of removing the old file. tests/CLAUDE.md, *THE ROOT package.json's
// `overrides`*, says the same thing.
//
// This holds the trap shut, and fails if any of it stops being true:
//
//   * no source file of the tree configures a `rotating-file` stream or
//     names bunyan's RotatingFileStream (a synthetic one is caught);
//   * the override is there, and the lockfile's shipped (non-dev) rimraf
//     and glob are the patched lines: rimraf >= 6.1.4, glob >= 14.0.6, and
//     no glob 6 anywhere outside the dev tree;
//   * bunyan still loads and logs a record.
//
// WHY IN PROCESS: every claim is about files in this repository, and the
// last one is the logger every process already loads.
// ===========================================================================

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'no_rotating_file_stream',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = process.env.STS_TYPECHECK_ROOT || path.join(__dirname, '..');
// What is not this service's source: dependencies, the LDAP fork (its own
// repository), build output, prose, and this file, which names the stream
// in order to forbid it.
const SKIP_DIRS = ['node_modules', 'node-ldapjs', '.git', 'docs',
  'apidocs', 'embedded', 'target', 'coverage'];
const EXTENSIONS = ['.js', '.ts', '.mjs', '.cjs', '.json', '.yml', '.yaml',
  '.sh'];
const SELF = path.join('tests', 'no_rotating_file_stream.js');
const RUNTIME_LOCKFILES = ['package-lock.json'];
// A configured stream, in any spelling bunyan accepts.
const ROTATING = /rotating-file|RotatingFileStream/;

// Every source file under the root, relative to it.
function sourceFiles(dir, rel, out) {
  log.debug("Entering sourceFiles().");
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (entry) {
    const relPath = rel ? path.join(rel, entry.name) : entry.name;
    if (entry.isDirectory()) {
      if (SKIP_DIRS.indexOf(entry.name) < 0) {
        sourceFiles(path.join(dir, entry.name), relPath, out);
      }
    } else if (entry.isFile() &&
               EXTENSIONS.indexOf(path.extname(entry.name)) >= 0 &&
               relPath !== SELF &&
               RUNTIME_LOCKFILES.indexOf(relPath) < 0) {
      out.push(relPath);
    }
  });
  log.debug("Leaving sourceFiles().");
  return out;
}

// The lines of one text that configure the stream, as "file:line".
function rotatingLines(rel, text) {
  log.debug("Entering rotatingLines().");
  const out = [];
  text.split('\n').forEach(function (line, i) {
    if (ROTATING.test(line)) {
      out.push(rel + ':' + (i + 1));
    }
  });
  log.debug("Leaving rotatingLines().");
  return out;
}

// A version string as three numbers, for a comparison.
function parts(version) {
  log.debug("Entering parts().");
  log.debug("Leaving parts().");
  return String(version).split('-')[0].split('.').map(Number);
}

function atLeast(version, floor) {
  log.debug("Entering atLeast().");
  const a = parts(version);
  const b = parts(floor);
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) {
      log.debug("Leaving atLeast().");
      return a[i] > b[i];
    }
  }
  log.debug("Leaving atLeast().");
  return true;
}

function checkNoStream(t) {
  log.debug("Entering checkNoStream().");
  const files = sourceFiles(ROOT, '', []);
  const found = [];
  files.forEach(function (rel) {
    Array.prototype.push.apply(found,
      rotatingLines(rel, fs.readFileSync(path.join(ROOT, rel), 'utf8')));
  });
  t.check(files.length > 500 && found.length === 0,
          'no source file configures a bunyan rotating-file stream (its mv ' +
          'would call rimraf 6 through the callback API it no longer has)',
          files.length + ' file(s) read; found: ' + found.join(', '));
  const synthetic = [
    "  streams: [{ type: 'rotating-file', path: '/var/log/sts.log' }]",
    'new bunyan.RotatingFileStream({ path: p })',
    '{"type":"rotating-file","period":"1d"}'
  ];
  t.check(synthetic.every(function (line) {
    return rotatingLines('synthetic', line).length === 1;
  }), 'a rotating-file stream written three ways is caught');
  log.debug("Leaving checkNoStream().");
}

function checkLockfile(t) {
  log.debug("Entering checkLockfile().");
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'),
                                         'utf8'));
  const override = pkg.overrides && pkg.overrides.bunyan &&
    pkg.overrides.bunyan.mv && pkg.overrides.bunyan.mv.rimraf;
  t.equal(override, '^6.1.4',
          'package.json overrides rimraf under bunyan\'s mv to ^6.1.4');
  const lock = JSON.parse(fs.readFileSync(path.join(ROOT,
    'package-lock.json'), 'utf8')).packages;
  const shipped = function (name) {
    return Object.keys(lock).filter(function (k) {
      return (k === 'node_modules/' + name ||
              k.endsWith('/node_modules/' + name)) && !lock[k].dev;
    }).map(function (k) {
      return lock[k].version;
    });
  };
  const rimraf = shipped('rimraf');
  const glob = shipped('glob');
  t.check(rimraf.length > 0 && rimraf.every(function (v) {
    return atLeast(v, '6.1.4');
  }) && glob.length > 0 && glob.every(function (v) {
    return atLeast(v, '14.0.6');
  }), 'the shipped tree\'s rimraf is >= 6.1.4 and its glob >= 14.0.6, ' +
      'past GHSA-c6wh-w8c3-cv3g; no glob 6 is left',
      'rimraf ' + rimraf.join(' ') + ', glob ' + glob.join(' '));
  log.debug("Leaving checkLockfile().");
}

function checkLogger(t) {
  log.debug("Entering checkLogger().");
  const bunyan = require('bunyan');
  const ring = new bunyan.RingBuffer({ limit: 4 });
  const logger = bunyan.createLogger({ name: 'probe', streams: [
    { type: 'raw', stream: ring, level: 'info' }] });
  logger.info({ probe: 1 }, 'the logger logs');
  const record = ring.records[0] || {};
  t.check(record.msg === 'the logger logs' && record.probe === 1 &&
          record.name === 'probe',
          'bunyan loads, and a logger it makes writes a record',
          JSON.stringify(record));
  log.debug("Leaving checkLogger().");
}

function run(t) {
  log.debug("Entering run().");
  checkNoStream(t);
  checkLockfile(t);
  checkLogger(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'no_rotating_file_stream',
  describe: 'no bunyan rotating-file stream (its mv is given rimraf 6, ' +
            'which has no callback API), the patched rimraf and glob in ' +
            'the shipped tree, and the logger loading and logging',
  run: run
};
