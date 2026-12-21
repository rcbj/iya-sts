// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/biscuit_oracle.js
//
// ---------------------------------------------------------------------------
// THE REFERENCE BISCUIT ENGINE, AS A TEST ORACLE (#2413).
//
// `@biscuit-auth/biscuit-wasm` is the official Rust crate compiled to
// WebAssembly. This service's own engine (common/crypto_impl/biscuit/)
// replaced it; the tests keep it as the other implementation the native one
// is compared with — tokens either one mints, verified, attenuated and
// authorized by the other. It is loaded the way `common/crypto.js` loaded it
// until #2413: the package is built for a bundler, so its WebAssembly is
// compiled and instantiated by hand, and its first rule-applying evaluation
// is primed (the run-limit refusal its loader comment describes).
//
// In `tools/` because `run.js` would otherwise run it as a test. Not
// `module.paths` from here alone: the package moves to tests/package.json
// with #2413, and the lookup walks both trees.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const url = require('url');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'biscuit_oracle',
  level: process.env.STS_LOG_LEVEL || 'info' });

const PACKAGE = '@biscuit-auth/biscuit-wasm';
let loading = null;

function packageDir() {
  log.debug("Entering packageDir().");
  const dirs = [path.join(__dirname, '..', 'node_modules'),
                path.join(__dirname, '..', '..', 'node_modules')]
    .concat(module.paths);
  for (let i = 0; i < dirs.length; i++) {
    const candidate = path.join(dirs[i], PACKAGE);
    if (fs.existsSync(path.join(candidate, 'package.json'))) {
      log.debug("Leaving packageDir().");
      return candidate;
    }
  }
  log.debug("Leaving packageDir(). Not installed.");
  return null;
}

async function instantiate() {
  log.debug("Entering instantiate().");
  const dir = packageDir();
  if (!dir) {
    log.debug("Leaving instantiate(). Not installed.");
    throw new Error(PACKAGE + ' is not installed');
  }
  const moduleDir = path.join(dir, 'module');
  const compiled = await WebAssembly.compile(
    fs.readFileSync(path.join(moduleDir, 'biscuit_bg.wasm')));
  const imports = {};
  const wanted = WebAssembly.Module.imports(compiled);
  for (let i = 0; i < wanted.length; i++) {
    if (!imports[wanted[i].module]) {
      imports[wanted[i].module] = await import(url.pathToFileURL(
        path.join(moduleDir, wanted[i].module)).href);
    }
  }
  const bg = imports['./biscuit_bg.js'];
  const instance = await WebAssembly.instantiate(compiled, imports);
  bg.__wbg_set_wasm(instance.exports);
  const original = console.log;
  console.log = function () {
    log.debug('biscuit-wasm: ' + Array.prototype.join.call(arguments, ' '));
  };
  try {
    instance.exports.__wbindgen_start();
  } finally {
    console.log = original;
  }
  try {
    const builder = new bg.AuthorizerBuilder();
    builder.addCode('prime(1); primed($x) <- prime($x); allow if true;');
    builder.buildUnauthenticated().authorizeWithLimits(
      { max_facts: 1000, max_iterations: 100, max_time_micro: 250000 });
  } catch (e) {
    // The first evaluation may be refused on its run limits; that is what
    // the priming absorbs.
    log.debug("Caught in instantiate(): " + JSON.stringify(e));
  }
  log.debug("Leaving instantiate().");
  return bg;
}

/**
 * The oracle's library handle, loaded once per process.
 *
 * @returns a promise of the package's glue module
 */
function oracle() {
  log.debug("Entering oracle().");
  if (!loading) {
    loading = instantiate();
  }
  log.debug("Leaving oracle().");
  return loading;
}

module.exports = { oracle: oracle, installed: function () {
  log.debug("Entering installed().");
  log.debug("Leaving installed().");
  return packageDir() !== null;
} };
