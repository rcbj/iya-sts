// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: other_node_first.js
//
// ---------------------------------------------------------------------------
// A STORE ANOTHER NODE WRITES TO AS WELL, for a test of what this process
// does when that node was there first and its change has not been read here.
//
// `install()` gives this process a store of claims (one winner per key while
// the row lives, a release pinned to its reservation) and a change log:
// `wrote(fn)` is what the other node has committed, made here when this
// process next catches up (`persistence.syncNow()`) and not before;
// `unread(true)` is a log that cannot be read, `away(true)` a store that
// answers no claim. `restore()` puts the process's own back.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({ name: 'other_node_first',
  level: process.env.LOG_LEVEL || 'info' });

function install() {
  log.debug("Entering install().");
  const persistence = require('../../persistence/persistence');
  const own = { clusterStore: persistence.clusterStore,
                syncNow: persistence.syncNow };
  const rows = new Map();
  let written = [];
  let unread = false;
  let away = false;
  const keyOf = function (scope, realm, key) {
    return [scope, realm, key].join(' ');
  };
  const store = {
    claimOnce: async function (scope, realm, key, opts) {
      if (away) {
        throw new Error('the database is not answering');
      }
      const row = rows.get(keyOf(scope, realm, key));
      if (row && row.expiresAt > Date.now()) {
        return { claimed: false, existing: row };
      }
      rows.set(keyOf(scope, realm, key),
               { reservation: opts.reservation, origin: 'here',
                 claimedAt: Date.now(), expiresAt: Date.now() + opts.ttlMs });
      return { claimed: true };
    },
    releaseClaim: async function (scope, realm, key, reservation) {
      const row = rows.get(keyOf(scope, realm, key));
      return !!row && row.reservation === reservation &&
        rows.delete(keyOf(scope, realm, key));
    },
    purgeClaims: async function () {
      return 0;
    }
  };
  persistence.clusterStore = function () {
    return store;
  };
  persistence.syncNow = async function () {
    if (!unread) {
      written.splice(0).forEach(function (fn) {
        fn();
      });
    }
    return { caughtUp: !unread, coordinating: true, applied: 0 };
  };
  log.debug("Leaving install().");
  return {
    wrote: function (fn) {
      written.push(fn);
    },
    unread: function (on) {
      unread = on;
    },
    away: function (on) {
      away = on;
    },
    // How many claims of a kind are held now.
    held: function (scope) {
      return Array.from(rows.keys()).filter(function (key) {
        return key.indexOf(scope + ' ') === 0;
      }).length;
    },
    restore: function () {
      written = [];
      Object.assign(persistence, own);
    }
  };
}

module.exports = { install: install };
