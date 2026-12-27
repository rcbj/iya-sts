// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_transaction.js
//
// ---------------------------------------------------------------------------
// THE `agent_transaction` THE AUTHORIZATION TESTS ASK ABOUT (#3028, section
// 10), in one place: its members are section 12's, and a test of the decision
// that reads an approval names none of them. When they change, this changes.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({ name: 'agent_transaction',
  level: process.env.LOG_LEVEL || 'info' });

const TYPE = 'agent_transaction';

// A whole one, as an `authorization_details` entry: by default for the
// operation and the resource the tests' delegation covers.
function whole(id, operation, resource) {
  log.debug('Entering whole(). ' + id);
  log.debug('Leaving whole().');
  return { type: TYPE, transaction_id: id, actions: [operation || 'read'],
           identifier: resource || 'https://payroll.example/api',
           details: { month: '2026-11' } };
}

// The one of the same id that says something else.
function other(id, operation, resource) {
  log.debug('Entering other(). ' + id);
  log.debug('Leaving other().');
  return Object.assign(whole(id, operation, resource),
    { details: { month: '2026-12' } });
}

// One with a member missing.
function partial(id, operation, resource) {
  log.debug('Entering partial(). ' + id);
  const out = whole(id, operation, resource);
  delete out.identifier;
  log.debug('Leaving partial().');
  return out;
}

// The id a row of the portal's list was asked under.
function idOf(row) {
  log.debug('Entering idOf().');
  log.debug('Leaving idOf().');
  return row.transactionId;
}

module.exports = { whole: whole, other: other, partial: partial, idOf: idOf };
