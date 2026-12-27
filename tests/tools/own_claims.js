// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: own_claims.js
//
// One-time claims of a test's own, in the shape of `cluster/cluster_claims`.
// The service's are the process's, so a case that claims what an earlier one
// claimed would be told that it lost.

const log = require('bunyan').createLogger({ name: 'own_claims',
  level: process.env.LOG_LEVEL || 'info' });

function ownClaims() {
  log.debug('Entering ownClaims().');
  const held = new Set();
  log.debug('Leaving ownClaims().');
  return {
    claim: function (asked) {
      const key = [asked.realm, asked.scope, asked.value].join('\n');
      const used = held.has(key);
      held.add(key);
      return Promise.resolve(used ? { ok: false, reason: 'used' }
        : { ok: true, handle: key });
    },
    release: function (key) {
      return Promise.resolve(held.delete(key));
    }
  };
}

module.exports = ownClaims;
