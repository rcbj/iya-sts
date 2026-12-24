// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_schemas_open.js
//
// ---------------------------------------------------------------------------
// SCHEMAS THAT REFUSE NOTHING (#3267), for a test of the approvals whose
// agents are in no register. `tests/agent_schemas.js` has the real ones.
// ---------------------------------------------------------------------------

const ONE = { version: 1, digest: 'a-digest' };

module.exports = {
  check: function (_agentId, transaction) {
    return Promise.resolve({ ok: true, warned: false,
      used: { request: ONE, issued: ONE, pending: ONE },
      unchecked: Object.keys(transaction.details || {}) });
  },
  used: function () {
    return undefined;
  }
};
