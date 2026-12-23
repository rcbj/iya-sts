#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: export-ssf-surface.js
//
// ---------------------------------------------------------------------------
// WHAT SHARED SIGNALS SAYS OF ITSELF, FOR `sts-ssf` (#444): the document
// `GET /ssf` answers, as `ssf/ssf.ts`'s `description()` builds it, without
// what a realm's settings and streams decide, and the endpoints
// `admin-core/protocol_endpoints.ts` lists for /admin/ssf. The Rust port reads Node's own
// sentences from `rust/crates/sts-ssf/src/generated/surface.json` and no
// sentence is written twice.
//
// It loads the whole stack, so it runs where TypeScript is compiled: the
// tests image.
//
//   node tests/tools/export-ssf-surface.js [file]    write it, there or here
//   node tests/tools/export-ssf-surface.js --check   exit 1 when stale
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'export-ssf-surface',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');
const FILE = path.join(ROOT, 'rust', 'crates', 'sts-ssf', 'src', 'generated',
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
  const base = 'https://marker.invalid';
  const req = { headers: { host: 'marker.invalid' }, protocol: 'https',
                secure: true, socket: {}, connection: {}, query: {},
                get: function (name) {
                  return this.headers[String(name).toLowerCase()];
                } };
  const said = mod('ssf/ssf').description(req);
  const page = mod('admin-core/protocol_endpoints').forPage(req,
                                                            '/admin/ssf');
  const out = {
    delivery: said.delivery,
    push: { note: said.push.note, transport: said.push.transport },
    eventTypes: said.eventTypes,
    subjectFormats: said.subjectFormats,
    complexSubjectMembers: said.complexSubjectMembers,
    authentication: said.authentication,
    endpoints: said.endpoints.map(function (row) {
      return Object.assign({}, row, { path: row.path.replace(base, '') });
    }),
    reachableNegatives: said.reachableNegatives,
    doesNotDo: said.doesNotDo,
    // What `GET /admin-api/ssf` adds as `protocolEndpoints`.
    protocolEndpoints: (page || []).map(function (row) {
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
