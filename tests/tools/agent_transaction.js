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

// A whole one, as an `authorization_details` entry.
function whole(id) {
  log.debug('Entering whole(). ' + id);
  log.debug('Leaving whole().');
  return { type: TYPE, payment_id: id, payee: 'Acme Ltd',
           amount: '125.00', currency: 'EUR' };
}

// The one of the same id that says something else.
function other(id) {
  log.debug('Entering other(). ' + id);
  log.debug('Leaving other().');
  return Object.assign(whole(id), { amount: '125.01' });
}

// One with a member missing.
function partial(id) {
  log.debug('Entering partial(). ' + id);
  const out = whole(id);
  delete out.payee;
  log.debug('Leaving partial().');
  return out;
}

// The id a row of the portal's list was asked under.
function idOf(row) {
  log.debug('Entering idOf().');
  log.debug('Leaving idOf().');
  return row.paymentId;
}

module.exports = { whole: whole, other: other, partial: partial, idOf: idOf };
