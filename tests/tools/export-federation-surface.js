#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: export-federation-surface.js
//
// ---------------------------------------------------------------------------
// WHAT FEDERATION KNOWS OF ITSELF, FOR `sts-federation` (#444): the
// relationship's schema with what each attribute may hold, the roles,
// protocols, mechanisms and subject policies, the encryption algorithms and
// which key does which, the consumer providers' profiles, and the default
// attribute map. They are data, so the Rust port reads Node's own from
// `rust/crates/sts-federation/src/generated/surface.json` and no table and no
// sentence is written twice.
//
// It loads the real modules, so it runs where TypeScript is compiled: the
// tests image.
//
//   node tests/tools/export-federation-surface.js [file]  write it
//   node tests/tools/export-federation-surface.js --check exit 1 when stale
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'export-federation-surface',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');
const FILE = path.join(ROOT, 'rust', 'crates', 'sts-federation', 'src',
                       'generated', 'surface.json');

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
  const federation = mod('federation/federation');
  const map = mod('federation/federation_map');
  const providers = mod('federation/consumer_providers');
  const sourced = mod('common/sourced_attributes');
  const properties = mod('federation/properties');
  const numbers = {};
  Object.getOwnPropertyNames(properties).forEach(function (name) {
    if (typeof properties[name] === 'number' && /^[A-Z]/.test(name)) {
      numbers[name] = properties[name];
    }
  });
  const out = {
    schema: federation.SCHEMA,
    roles: federation.ROLES,
    protocols: federation.PROTOCOLS,
    mechanisms: federation.MECHANISMS,
    subjectPolicies: federation.SUBJECT_POLICIES,
    signalFields: federation.SIGNAL_FIELDS,
    discoveredFields: federation.DISCOVERED_FIELDS,
    reservedAuthorizeParams: federation.RESERVED_AUTHORIZE_PARAMS,
    paths: federation.PATHS,
    encryption: {
      protocols: federation.ENCRYPTING_PROTOCOLS,
      keyTypes: federation.ENCRYPTION_KEY_TYPES,
      joseOnlyKeyTypes: federation.JOSE_ONLY_KEY_TYPES,
      xmlKeyManagement: federation.XML_KEY_MANAGEMENT,
      joseKeyManagement: federation.JOSE_KEY_MANAGEMENT,
      xmlContent: federation.XML_CONTENT_ENCRYPTION,
      joseContent: federation.JOSE_CONTENT_ENCRYPTION,
      refused: federation.REFUSED_ALGORITHMS,
      managementForKey: federation.MANAGEMENT_FOR_KEY
    },
    defaultMap: map.DEFAULT_MAP,
    sourced: sourced.rule(),
    providers: providers.ids().map(function (id) {
      return providers.profileFor(id);
    }),
    numbers: numbers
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
