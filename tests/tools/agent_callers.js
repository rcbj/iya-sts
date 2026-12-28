// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/agent_callers.js
//
// The caller the management API's gate leaves on a response, for the tests
// of the agent operations (#3028). The gate gives a caller the roles its
// scopes carry and its subject holds, and an agent operation reads those
// roles and never the scopes. It also names the realm that issued the token,
// which is the one the request is in unless a test says another.

const log = require('bunyan').createLogger({ name: 'agent_callers',
  level: process.env.LOG_LEVEL || 'info' });

const ROLES = { 'admin:read': 'ADMIN_READ', 'admin:write': 'ADMIN_WRITE',
  'admin:security': 'SECURITY_ADMIN', 'owner:read': 'OWNER_READ',
  'owner:write': 'OWNER_WRITE' };

/**
 * A gate's caller with the roles of its scopes, all of which it holds.
 *
 * @param caller - the caller, with `scopes` or without
 * @returns the caller, `roles` added where it has scopes, and `realm` where
 *   the test names none
 */
function gated(caller) {
  log.debug('Entering gated().');
  const out = Object.assign({
    realm: require('../../common/realms').currentId() }, caller);
  if (Array.isArray(out.scopes) && !out.roles) {
    out.roles = out.scopes.map(function (scope) {
      return ROLES[scope];
    }).filter(Boolean);
  }
  log.debug('Leaving gated().');
  return out;
}

module.exports = { gated: gated };
