// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// AN APPROVAL ASKED FOR OVER CIBA, AT TWO NODES (#3322).
//
// An agent's client asks at the backchannel authentication endpoint for the
// approval of one transaction, at every node at once, and polls every node.
//
// 1. However many requests arrive together, the person has one to answer.
// 2. Nobody is issued anything before the answer.
// 3. Of an approval and a denial sent at once, a denial that is taken wins:
//    it stands, or it withdraws what was approved and nobody has spent.
// 4. An approved request is worth one token, however many poll for it.
// 5. The token names the transaction and the delegation, and no refresh token
//    and no ID Token comes with it.
//
// The nodes are those of STS_TEST_NODE_URLS, or the one there is. `local:
// true`: the register is ours. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const portalSignin = require('./portal_signin.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_ciba_approval', level: process.env.LOG_LEVEL || 'info' });

const ROOT = chain.serviceBase();
const NODES = String(process.env.STS_TEST_NODE_URLS || '').split(',')
  .map(function (one) {
    return one.trim().replace(/\/+$/, '');
  }).filter(Boolean);
const AT = NODES.length > 1 ? NODES : [ROOT];
const REALM = ('agc' + kit.stamp()).replace(/[^a-z0-9]/g, '').slice(0, 30);
const PATH = '/realm/' + REALM;
const BASE = ROOT + PATH;
const GRANT = 'urn:openid:params:grant-type:ciba';
const ROUNDS = 6;
const AT_ONCE = 6;

const job = kit.counter(log);

function post(w, client, at, path, form) {
  log.debug('Entering post(). ' + at + path);
  log.debug('Leaving post().');
  return kit.call('POST', at + PATH + path, new URLSearchParams(Object.assign({
    client_id: client, client_secret: w.secretOf(client) }, form)));
}

function ask(w, client, id, at) {
  log.debug('Entering ask(). ' + id);
  log.debug('Leaving ask().');
  return post(w, client, at, '/oauth2/bc-authorize', {
    scope: 'openid ' + w.scope, login_hint: w.username, resource: w.audience,
    binding_message: 'Order ' + id,
    authorization_details: JSON.stringify([{ type: 'agent_transaction',
      transaction_id: id, actions: ['pay'],
      identifier: w.audience + 'accounts/1', payee: 'Acme Ltd',
      amount: '125.00', currency: 'EUR' }]) });
}

// Everybody at once, spread over the nodes.
function together(count, one) {
  log.debug('Entering together(). ' + count);
  log.debug('Leaving together().');
  return Promise.all(Array.from({ length: count }, function (none, i) {
    return one(AT[i % AT.length], i);
  }));
}

async function mine(alice, id) {
  log.debug('Entering mine(). ' + id);
  const page = await alice.page('/portal/agent-approvals');
  log.debug('Leaving mine().');
  return (page.json.rows || []).filter(function (one) {
    return one.transactionId === id;
  });
}

async function round(w, alice, client, id) {
  log.debug('Entering round(). ' + id);
  const asked = (await together(AT_ONCE, function (at) {
    return ask(w, client, id, at);
  }));
  const taken = asked.filter(function (r) {
    return r.status === HttpStatus.OK && r.json.auth_req_id;
  });
  const rows = await mine(alice, id);
  job.check('1. ' + id + ': one request to answer, with its message',
    function () {
      assert.ok(taken.length > 0 && asked.every(function (r) {
        return taken.indexOf(r) >= 0 ||
          r.status === HttpStatus.SERVICE_UNAVAILABLE;
      }), asked.map((r) => r.text).join(' | ').slice(0, 600));
      assert.deepStrictEqual(rows.map((one) => one.message),
                             ['Order ' + id]);
    });
  const poll = function (at, i) {
    return post(w, client, at, '/oauth2/token', { grant_type: GRANT,
      auth_req_id: taken[i % taken.length].json.auth_req_id });
  };
  const early = await poll(AT[0], 0);
  job.check('2. ' + id + ': nothing before the answer', function () {
    assert.strictEqual(early.json.error, 'authorization_pending', early.text);
  });
  const deny = id.endsWith('both');
  const said = await Promise.all((deny ? ['approve', 'deny'] : ['approve'])
    .map(function (action) {
      return alice.api('POST', '/account-api/agent-approvals',
                       { action: action, id: rows[0].id });
    }));
  // An approval that nobody spent can be withdrawn. So where both answers
  // were taken, the approval came first and the denial withdrew it.
  const denied = deny && said[1].status === HttpStatus.OK;
  const yes = said[0].status === HttpStatus.OK && !denied;
  if (deny) {
    job.check('3. ' + id + ': an answer is taken, and the other is refused ' +
      'or withdraws it', function () {
      assert.ok(yes || denied,
        said.map((r) => r.text).join(' | ').slice(0, 400));
    });
  } else {
    assert.ok(yes, said[0].text.slice(0, 300));
  }
  const got = [];
  // The answer reaches every node, and a poll that came too soon waits.
  for (let i = 0; i < 20 && !got.some(exchangeKit.issued); i++) {
    got.push(...await together(AT_ONCE, poll));
    if (!yes && got.some((r) => r.json.error === 'access_denied')) {
      break;
    }
    await new Promise((done) => setTimeout(done, 1000));
  }
  got.push(...await together(AT_ONCE, poll));
  const issued = got.filter(exchangeKit.issued);
  job.check('4. ' + id + ': ' + (yes ? 'one token' : 'no token'), function () {
    assert.strictEqual(issued.length, yes ? 1 : 0, got.map(function (r) {
      return r.status + ' ' + (r.json.error || 'issued');
    }).join(', '));
  });
  if (yes) {
    const claims = exchangeKit.claimsOf(issued[0].json.access_token);
    job.check('5. ' + id + ': for that transaction alone', function () {
      assert.ok(JSON.stringify(claims.authorization_details || '')
        .indexOf('"' + id + '"') > 0, JSON.stringify(claims).slice(0, 600));
      assert.ok(claims.relationshipId && !issued[0].json.refresh_token &&
        !issued[0].json.id_token, Object.keys(issued[0].json).join(' '));
    });
  }
  log.debug('Leaving round().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'approvals over CIBA (#3322)',
    overrides: { 'mail.transport': 'off', 'oauth2.ciba': true } });
  const w = await exchangeKit.world(BASE);
  const alice = await portalSignin.signInToThePortal(BASE, w.username, null,
    { password: w.password });
  const agent = await w.agent('ciba', true);
  await kit.admin(BASE, '/applications/set', { application: agent.client,
    attribute: 'oauthBackchannelTokenDeliveryMode', value: 'poll' });
  await kit.admin(BASE, '/applications/add', { application: agent.client,
    attribute: 'oauthGrantType', value: GRANT });
  await kit.delegate(BASE, w.dn, agent.urn, w.dn, { scopes: [w.scope],
    heldScopes: [w.scope], audiences: [w.audience], operations: ['pay'],
    approval: 'ciba' });
  for (let i = 1; i <= ROUNDS; i++) {
    await round(w, alice, agent.client, 'round-' + i +
      (i % 2 ? '' : '-both'));
  }
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
