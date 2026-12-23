#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: export-federation-map-key.js
//
// ---------------------------------------------------------------------------
// THE KEY BESIDE THE FEDERATION PICTURE, FOR `sts-federation` (#444):
// `federationMapKey()` of `admin-core/admin_views.ts`, which draws its
// swatches with the picture's own renderer. It is the same markup for every
// realm but for one sentence, which says whether the sign-in screen checks a
// password, so both are written to
// `rust/crates/sts-federation/src/generated/map_key.json`.
//
// It loads the whole stack, so it runs where TypeScript is compiled: the
// tests image.
//
//   node tests/tools/export-federation-map-key.js [file]  write it
//   node tests/tools/export-federation-map-key.js --check exit 1 when stale
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'export-federation-map-key',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');
const FILE = path.join(ROOT, 'rust', 'crates', 'sts-federation', 'src',
                       'generated', 'map_key.json');

/**
 * The key, by whether the realm verifies the credentials it is shown.
 *
 * @returns {{verifies: string, believes: string}} the two
 */
function keys() {
  log.debug("Entering keys().");
  require(path.join(ROOT, 'common', 'protocol_stack'));
  const mode = require(path.join(ROOT, 'common', 'mode'));
  const views = require(path.join(ROOT, 'admin-core', 'admin_views'));
  const asked = mode.verifiesCredentials;
  const drawn = function (verifies) {
    log.debug("Entering drawn(). " + verifies);
    mode.verifiesCredentials = function () { return verifies; };
    log.debug("Leaving drawn().");
    return views.federationMapKey();
  };
  const out = { verifies: drawn(true), believes: drawn(false) };
  mode.verifiesCredentials = asked;
  log.debug("Leaving keys().");
  return out;
}

const text = JSON.stringify(keys(), null, 1) + '\n';
if (process.argv.indexOf('--check') >= 0) {
  const held = fs.existsSync(FILE) ? fs.readFileSync(FILE, 'utf8') : '';
  if (held !== text) {
    log.error('map_key.json is stale: run ' + path.basename(__filename));
    process.exit(1);
  }
  process.exit(0);
}
fs.writeFileSync(process.argv[2] || FILE, text);
process.exit(0);
