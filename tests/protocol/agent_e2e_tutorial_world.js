// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_e2e_tutorial_world.js
//
// ---------------------------------------------------------------------------
// THE TUTORIAL'S WORLD (#3028): Alice, Dana, the payroll assistant, the
// payroll service with its two tools, and what the assistant says. One
// copy, read by the tutorial job (sts_agent_e2e_tutorial.js) and by the
// local demonstration (tests/agent-gateways/agentgateway-demo.sh), so the
// demonstration is the world the job checks.
//
// Not a job.
// ---------------------------------------------------------------------------

const TASK = 'Summarize this week\'s payroll exceptions.';
const PAY = 'Pay Acme for invoice 1042.';
const BILL = { payee: 'Acme Ltd', amount: '100.00', currency: 'USD',
               invoice: '1042' };
const FOUND = 'Two overtime entries lack a manager\'s approval.';
const SERVER = 'payroll-as';
// The gateways that exchange at the Resource Authorization Server:
// agentgateway's and ContextForge's configurations name that server's token
// endpoint, and the lab's own gateway exchanges where the assistant
// redeemed its assertion, as a published gateway does (rcbj, 2026-12-28).
const AT_SERVER = ['agentgateway', 'contextforge', 'lab'];
const MAILPIT = String(process.env.MAILPIT_API_URL || '').replace(/\/+$/,
  '');
const MAIL = MAILPIT ? { 'mail.transport': 'smtp',
  'mail.smtpHost': process.env.MAILPIT_SMTP_HOST || 'mailpit',
  'mail.smtpPort': process.env.MAILPIT_SMTP_PORT || '1025',
  'mail.smtpTls': 'starttls', 'mail.smtpAuth': 'none',
  'mail.smtpCaFile': process.env.MAILPIT_CA_FILE ||
    '/run/sts-test/mailpit/server.crt' } : {};

const WORLD = {
  // Both gateways exchange at the payroll Resource Authorization Server
  // (AT_SERVER).
  exchangesAt: SERVER,
  people: ['alice', 'dana'],
  // One client: Alice signs in to the assistant's, and it exchanges there.
  signsInAs: 'assistant',
  agents: ['assistant'],
  classes: ['payroll.read=read', 'payroll.pay=consequential'],
  // Paying is a scope and an operation of one name, so a person approves it
  // where the token for it is issued (rcbj, 2026-12-28), and no gateway
  // holds the call: the realm's, or the payroll service's server.
  overrides: Object.assign({}, MAIL),
  services: [{ name: 'payroll', tools: [
    { name: 'payroll-read', description: 'Reads payroll exceptions.',
      scope: 'payroll.read', operation: 'payroll.read',
      collection: 'exceptions' },
    { name: 'payroll-pay', description: 'Pays somebody.',
      scope: 'payroll.pay', operation: 'payroll.pay', gatewayAsks: true,
      effect: 'append', collection: 'payments' }],
  records: { exceptions: [{ id: 'ex-1', text: FOUND }], payments: [] } }],
  rules: [{ when: TASK, calls: [{ tool: 'payroll-read', arguments: {} }],
            say: 'This week: {results}' },
  { when: PAY, calls: [{ tool: 'payroll-pay', arguments: BILL }],
    say: '{results}' }]
};

module.exports = { WORLD: WORLD, TASK: TASK, PAY: PAY, BILL: BILL,
  FOUND: FOUND, SERVER: SERVER, AT_SERVER: AT_SERVER, MAIL: MAIL,
  MAILPIT: MAILPIT };
