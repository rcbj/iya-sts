// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_approval_nodes.js
//
// ===========================================================================
// AN APPROVAL IS SPENT ONCE, WHEREVER IT IS SPENT (#3028, section 12), OVER
// HTTP AND THE STORE THE SERVICE RUNS ON.
//
// Alice approves one transaction, and the agent exchanges for it many times at
// the same moment: at both nodes where `STS_TEST_NODE_URLS` names two, else at
// the one address, whose request workers share them out. One exchange is
// issued a token. That is done over and over, because one round can miss the
// moment.
//
// 1. In every round one exchange is issued a token, and the rest are refused.
// 2. The audit log holds one row of a spent approval for each round.
// 3. The attempts did reach two nodes, or two workers of one: each audit row
//    names the process that recorded it. Without a shared store there is one
//    process, no row names it, and this is not asked.
//
// `tests/agent_approvals_nodes.js` arranges the order itself, on a store
// double; here it is the real database that decides. `local: true`: the
// register is ours. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const portalSignin = require('./portal_signin.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_approval_nodes', level: process.env.LOG_LEVEL || 'info' });

const ROOT = chain.serviceBase();
const NODES = String(process.env.STS_TEST_NODE_URLS || '').split(',')
  .map(function (one) {
    return one.trim().replace(/\/+$/, '');
  }).filter(Boolean);
const REALM = ('agn' + kit.stamp()).replace(/[^a-z0-9]/g, '').slice(0, 30);
const PATH = '/realm/' + REALM;
const BASE = ROOT + PATH;
const ROUNDS = 12;
const AT_ONCE = 12;
const SPENT = 'STS-AGENT-0495';

const job = kit.counter(log);

function details(w, id) {
  log.debug('Entering details(). ' + id);
  log.debug('Leaving details().');
  return JSON.stringify([{ type: 'agent_transaction', transaction_id: id,
    actions: ['pay'], identifier: w.audience + 'accounts/1',
    payee: 'Acme Ltd', amount: '125.00', currency: 'EUR' }]);
}

// One exchange, at the node `at` names.
function exchange(w, client, subject, id, at) {
  log.debug('Entering exchange(). ' + id + ' at ' + at);
  log.debug('Leaving exchange().');
  return kit.call('POST', at + PATH + '/oauth2/token', new URLSearchParams({
    grant_type: exchangeKit.EXCHANGE, client_id: client,
    client_secret: w.secretOf(client), subject_token: subject,
    subject_token_type: exchangeKit.TYPE + 'access_token',
    resource: w.audience, scope: w.scope,
    authorization_details: details(w, id) }));
}

function refused(r, error) {
  log.debug('Entering refused(). ' + error);
  log.debug('Leaving refused().');
  return r.status === HttpStatus.BAD_REQUEST && r.json.error === error &&
    !r.json.access_token && r.text.indexOf('STS-') < 0;
}

// One transaction asked for and approved, then spent by everybody at once.
async function round(w, alice, client, id) {
  log.debug('Entering round(). ' + id);
  const subject = await w.signIn();
  const asked = await exchange(w, client, subject, id, ROOT);
  assert.ok(refused(asked, 'authorization_pending'),
            id + ': ' + asked.text.slice(0, 300));
  const page = await alice.page('/portal/agent-approvals');
  const row = (page.json.rows || []).filter(function (one) {
    return one.transactionId === id;
  })[0];
  assert.ok(row, id + ' is not in the portal: ' + page.text.slice(0, 300));
  const said = await alice.api('POST', '/account-api/agent-approvals',
                               { action: 'approve', id: row.id });
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  const at = NODES.length > 1 ? NODES : [ROOT];
  const all = await Promise.all(Array.from({ length: AT_ONCE },
    function (none, i) {
      return exchange(w, client, subject, id, at[i % at.length]);
    }));
  log.debug('Leaving round().');
  return { issued: all.filter(exchangeKit.issued).length,
    refused: all.filter(function (r) {
      return refused(r, 'invalid_grant');
    }).length,
    said: all.map(function (r) {
      return r.status + ' ' + (r.json.error || 'issued');
    }).join(', ') };
}

// Where the attempts were decided. An origin is `n:<node>:<slot>`.
async function places(ids) {
  log.debug('Entering places().');
  const spent = await kit.auditRows(BASE,
    'per=500&action=agent.approval.spent', function (rows) {
      return rows.length >= ids.length;
    });
  const late = await kit.auditRows(BASE, 'per=500&code=' + SPENT,
    function (rows) {
      return rows.length >= ids.length * (AT_ONCE - 1);
    });
  const counts = ids.map(function (id) {
    return spent.rows.filter(function (row) {
      return row.detail && row.detail.transactionId === id;
    }).length;
  });
  job.check('2. the audit log has each approval spent once', function () {
    assert.deepStrictEqual(counts, ids.map(function () {
      return 1;
    }));
  });
  const origins = new Set(spent.rows.concat(late.rows).map(function (row) {
    return String(row.origin || '');
  }));
  const seen = Array.from(origins).sort().join(' ');
  log.info('  the attempts were decided by: ' + (seen || '(one process)'));
  if (NODES.length > 1) {
    job.check('3. by two nodes', function () {
      assert.ok(new Set(Array.from(origins).map(function (one) {
        return one.split(':').slice(0, 2).join(':');
      })).size >= 2, seen);
    });
  } else if (/^[^ ]*:front$/.test(seen)) {
    // The cells mode runs one process a cell, without request workers.
    log.info('  - 3. this service has no request workers');
  } else if (seen) {
    job.check('3. by two request workers', function () {
      assert.ok(origins.size >= 2, seen);
    });
  }
  log.debug('Leaving places().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'one approval, two nodes (#3028)',
    overrides: { 'mail.transport': 'off' } });
  const w = await exchangeKit.world(BASE);
  const alice = await portalSignin.signInToThePortal(BASE, w.username, null,
    { password: w.password });
  const agent = await w.agent('nodes', true);
  await kit.delegate(BASE, w.dn, agent.urn, w.dn, { scopes: [w.scope],
    heldScopes: [w.scope], audiences: [w.audience], operations: ['pay'],
    approval: 'ciba' });
  const ids = Array.from({ length: ROUNDS }, function (none, i) {
    return 'round-' + (i + 1);
  });
  for (const id of ids) {
    const r = await round(w, alice, agent.client, id);
    job.check('1. ' + id + ': of ' + AT_ONCE + ' at once one is issued',
      function () {
        assert.deepStrictEqual([r.issued, r.refused], [1, AT_ONCE - 1],
                               r.said);
      });
  }
  await places(ids);
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
