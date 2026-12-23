#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: export-scim-surface.js
//
// ---------------------------------------------------------------------------
// WHAT SCIM SAYS OF ITSELF, FOR `sts-scim` (#444): the sentences
// `scim/scim.ts`'s `description()` is made of, the attribute mapping as
// `describeMapping()` publishes it, the operations `common/admin_stats.js`
// counts, and the rows `protocolEndpoints` carries for /admin/scim. They are
// data, so the Rust port reads Node's own from
// `rust/crates/sts-scim/src/generated/surface.json` and no sentence is
// written twice.
//
// It loads the whole stack, so it runs where TypeScript is compiled: the
// tests image.
//
//   node tests/tools/export-scim-surface.js [file]    write it, there or here
//   node tests/tools/export-scim-surface.js --check   exit 1 when stale
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'export-scim-surface',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');
const FILE = path.join(ROOT, 'rust', 'crates', 'sts-scim', 'src', 'generated',
                       'surface.json');

/**
 * The document, as the Rust crate reads it.
 *
 * @returns {any} the export
 */
function surface() {
  log.debug("Entering surface().");
  const mod = function (name) {
    return require(path.join(ROOT, name));
  };
  mod('common/protocol_stack');
  const scim = mod('scim/scim');
  const stats = mod('common/admin_stats');
  const base = 'https://marker.invalid';
  const req = { headers: { host: 'marker.invalid' }, protocol: 'https',
                secure: true, socket: {}, connection: {}, query: {},
                get: function (name) {
                  return this.headers[String(name).toLowerCase()];
                } };
  const said = scim.description(req);
  // The sentences with their placeholders, by `scim.<table>.<key>`.
  const prose = scim.Scim.prose();
  const table = function (name) {
    const start = 'scim.' + name + '.';
    const out = {};
    Object.keys(prose).forEach(function (key) {
      if (key.indexOf(start) === 0) {
        out[key.slice(start.length)] = prose[key];
      }
    });
    return out;
  };
  const negatives = [];
  const found = table('negatives');
  Object.keys(found).forEach(function (key) {
    const at = key.lastIndexOf('.');
    const name = key.slice(0, at);
    let row = negatives.filter(function (one) {
      return one.key === name;
    })[0];
    if (!row) {
      row = { key: name };
      negatives.push(row);
    }
    row[key.slice(at + 1)] = found[key];
  });
  // An answer that is a bare status is not a sentence to translate, so the
  // catalog has none.
  negatives.forEach(function (row, at) {
    if (row.answer === undefined) {
      row.answer = said.reachableNegatives[at].answer;
    }
  });
  const what = table('endpoints');
  const page = mod('admin-core/protocol_endpoints').forPage(req,
                                                            '/admin/scim');
  const out = {
    specifications: said.specifications,
    doesNotDo: table('doesNotDo'),
    endpoints: said.endpoints.map(function (row) {
      // The one sentence with a placeholder is the setting's.
      return Object.assign({}, row,
        { what: /\/Bulk$/.test(row.path) ? what.bulk : row.what });
    }),
    negatives: negatives,
    description: table('description'),
    mapping: { user: said.mapping.user, group: said.mapping.group },
    operations: stats.SCIM_OPERATIONS,
    resourceTypes: stats.scimSnapshot().resourceTypes.map(function (row) {
      return row.resourceType;
    }),
    protocolEndpoints: (page || []).filter(function (row) {
      return !row.transport;
    }).map(function (row) {
      return Object.assign({}, row,
                           { url: String(row.url).replace(base, '') });
    })
  };
  log.debug("Leaving surface().");
  return out;
}

const text = JSON.stringify(surface(), null, 1) + '\n';
if (process.argv.indexOf('--check') >= 0) {
  const held = fs.existsSync(FILE) ? fs.readFileSync(FILE, 'utf8') : '';
  if (held !== text) {
    log.error('surface.json is stale: run ' + path.basename(__filename));
    process.exit(1);
  }
  process.exit(0);
}
fs.writeFileSync(process.argv[2] || FILE, text);
process.exit(0);
