#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: export-authorization-server-members.js
//
// ---------------------------------------------------------------------------
// THE MEMBERS A NAMED AUTHORIZATION SERVER MAY OVERRIDE, FOR `sts-oauth`
// (#444, phase 4).
//
// `oauth-oidc/authorization_servers.ts` keeps the catalogue the console's two
// menus are drawn from and `/admin-api/authorization-servers` answers: each
// member's group, what it means, and the check here that reads it. This
// writes it to `rust/crates/sts-oauth/src/generated/`, so that both answer
// one text.
//
// It loads the whole stack, so it runs where TypeScript is compiled: the
// tests image.
//
//   node tests/tools/export-authorization-server-members.js          write
//   node tests/tools/export-authorization-server-members.js --check  exit 1
//                                                                    if stale
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({
  name: 'export-authorization-server-members',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');
const FILE = path.join(ROOT, 'rust', 'crates', 'sts-oauth', 'src',
                       'generated', 'authorization_server_members.json');

/**
 * The text the file should hold.
 *
 * @returns {string} the text
 */
function rendered() {
  log.debug("Entering rendered().");
  require(path.join(ROOT, 'common', 'protocol_stack'));
  const servers = require(path.join(ROOT, 'oauth-oidc',
                                    'authorization_servers'));
  const text = JSON.stringify(servers.MEMBERS, null, 1) + '\n';
  log.debug("Leaving rendered().");
  return text;
}

if (require.main === module) {
  const text = rendered();
  if (process.argv.indexOf('--check') >= 0) {
    let current = null;
    try {
      current = fs.readFileSync(FILE, 'utf8');
    } catch (e) {
      log.debug("Caught in export-authorization-server-members.js: " +
                ((e && e.message) || e));
      current = null;
    }
    if (current !== text) {
      console.error('stale: ' + path.relative(ROOT, FILE) + ' — run node ' +
                    'tests/tools/export-authorization-server-members.js');
      process.exit(1);
    }
    console.log('the authorization server members are current');
    process.exit(0);
  }
  const out = process.argv[2] || FILE;
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, text);
  console.log('wrote ' + out);
  process.exit(0);
}

module.exports = { rendered: rendered };
