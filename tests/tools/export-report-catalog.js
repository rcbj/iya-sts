#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: export-report-catalog.js
//
// ---------------------------------------------------------------------------
// THE CATALOG OF THE REPORTS, FOR `sts-report` (#444): every source of
// `report/catalog.ts` with its fields, its marks and its predefined queries,
// the operators each field type takes, what an AuthZEN search is asked with,
// and the credential attributes no source may name. The Rust port reads
// Node's own sentences from
// `rust/crates/sts-report/src/generated/catalog.json`, so no sentence is
// written twice.
//
// `report/catalog.ts` is TypeScript, so it runs where that is compiled: the
// tests image.
//
//   node tests/tools/export-report-catalog.js [file]    write it
//   node tests/tools/export-report-catalog.js --check   exit 1 when stale
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'export-report-catalog',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');
const FILE = path.join(ROOT, 'rust', 'crates', 'sts-report', 'src',
                       'generated', 'catalog.json');

/**
 * The catalog, as the Rust crate reads it.
 *
 * @returns {any} the export
 */
function exported() {
  log.debug("Entering exported().");
  const Catalog = require(path.join(ROOT, 'report', 'catalog'));
  const catalog = new Catalog();
  const operators = {};
  ['string', 'number', 'boolean', 'timestamp'].forEach(function (type) {
    operators[type] = Catalog.operatorsFor(type);
  });
  const inputs = {};
  catalog.list().forEach(function (source) {
    const asked = catalog.authzenInputs(source.id);
    if (asked) {
      inputs[source.id] = asked;
    }
  });
  const out = { sources: catalog.list(), operators: operators,
                authzenInputs: inputs, credentials: Catalog.credentialIds() };
  log.debug("Leaving exported().");
  return out;
}

/**
 * Whether the crate's copy is what this service's catalog is now.
 *
 * @returns {boolean} true when it has to be written again
 */
function stale() {
  log.debug("Entering stale().");
  const held = fs.existsSync(FILE) ? fs.readFileSync(FILE, 'utf8') : '';
  log.debug("Leaving stale().");
  return held !== JSON.stringify(exported(), null, 1) + '\n';
}

if (require.main === module) {
  if (process.argv.indexOf('--check') >= 0) {
    if (stale()) {
      log.error('catalog.json is stale: run ' + path.basename(__filename));
      process.exit(1);
    }
    process.exit(0);
  }
  fs.writeFileSync(process.argv[2] || FILE,
                   JSON.stringify(exported(), null, 1) + '\n');
  process.exit(0);
}

module.exports = { stale: stale };
