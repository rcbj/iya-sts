// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: console_footer_kept.js
//
// ===========================================================================
// WHAT THE CONSOLE'S FOOTER SAYS A RESTART LEAVES (#3600). In process.
//
//   A. The shell's answer carries what each layer says of itself: the store
//      that is open, whether the keystore keeps its keys, and whether what is
//      issued is written down. Issued records without the keys are not
//      something a restart reads back, and no store keeps nothing.
//   B. The footer draws one sentence for each case, and no other.
// ===========================================================================

delete process.env.CONFIG_FILE;

const bunyan = require('bunyan');
require('../common/i18n');
const WebShell = require('../admin-ui/web_shell');
const admin = require('../admin-ui/admin');
const keystore = require('../common/keystore');
const persistence = require('../persistence/persistence');
const minted = require('../persistence/persistence_minted');

const log = bunyan.createLogger({ name: 'console_footer_kept',
  level: process.env.LOG_LEVEL || 'info' });

const LOST = 'Everything this service MINTS is still held in memory';
const KEYS = 'so do the keys this service signs with';
const ISSUED = 'So do the sessions, the tokens';
const MEMORY = 'Everything on these pages is held in memory';

// store, keys, issued: what each layer answers; then what the footer says.
const CASES = [
  ['a store alone', true, false, false, LOST],
  ['a store and the keys', true, true, false, KEYS],
  ['a store, the keys and what is issued', true, true, true, ISSUED],
  ['issued records under a key of this run', true, false, true, LOST],
  ['no store', false, true, true, MEMORY]
];

// The shell's answer while the three layers answer this.
function shellWhere(store, keys, issued) {
  log.debug("Entering shellWhere().");
  const was = [persistence.status, keystore.persists, minted.enabled];
  persistence.status = function () {
    return { enabled: store, mode: store ? 'postgres' : 'memory' };
  };
  keystore.persists = function () {
    return keys;
  };
  minted.enabled = function () {
    return issued;
  };
  try {
    log.debug("Leaving shellWhere().");
    return admin.shellJson(null, null, null);
  } finally {
    [persistence.status, keystore.persists, minted.enabled] = was;
  }
}

async function run(t) {
  log.debug("Entering run().");
  CASES.forEach(function (one) {
    const [name, store, keys, issued, said] = one;
    const shell = shellWhere(store, keys, issued);
    t.equal(JSON.stringify(shell.persistence), JSON.stringify({
      enabled: store, mode: store ? 'postgres' : '',
      keepsSigningKeys: store && keys,
      keepsIssued: store && keys && issued }), 'A. ' + name);
    const html = WebShell.frame(shell, { title: 'Users',
      active: '/admin/users', up: null, inner: '<p>x</p>',
      path: '/admin/users' });
    t.equal([LOST, KEYS, ISSUED, MEMORY].filter(function (words) {
      return html.indexOf(words) >= 0;
    }).join(' | '), said, 'B. ' + name);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'console_footer_kept',
  describe: 'the console\'s footer says what a restart leaves',
  run: run
};
