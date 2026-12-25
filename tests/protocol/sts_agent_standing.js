// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_standing.js
//
// ===========================================================================
// STANDING APPROVALS (#3028, section 13), OVER HTTP.
//
// In a realm this job creates. The activity is an agent deleting export
// files: `reason` is fixed, `megabytes` has a ceiling. The payment is step 7.
//
//   1. no operation grants one, counts a run or turns them on, and one that
//      is not there says so;
//   2. until a security administrator's policy allows it, the page offers no
//      repeat and an approval asking for one is refused and stays unanswered;
//   3. naming an agent's policy needs `admin:security`, not `admin:write`,
//      and so does making, changing or deleting one, over the management API
//      and over LDAPS; any other XACML policy needs `admin:write`;
//   4. more than 90 days or 100 runs is refused; saying neither gives both;
//   5. the approval and 99 runs, eight at a time: 100 tokens and no more,
//      and the next asks the person;
//   6. another operation, resource, reason or size asks the person about
//      that one action, and so does a detail left out or added; a repeated
//      transaction id is refused and is no run;
//   7. a payment: its payee is fixed and its amount is a ceiling;
//   8. a hold issues nothing, takes no run, and ends nothing;
//   9. a new kind of error ends it, a review restores it with its runs, and
//      the same kind of error does not end it again;
//  10. an administrator shortens it and cannot lengthen it;
//  11. nobody else revokes it; the person does, and the next run asks;
//  12. withdrawing the approval that started one ends it;
//  13. a HIGH risk ends one, and it does not come back with a LOW risk: not
//      where the realm's policy refuses the run first, not once a review
//      restored it, and not at the other node of `STS_TEST_NODE_URLS`;
//  14. the policy made off asks the person at the next run.
//
// `local: true`: the operations are ours. The realm is removed.
// ===========================================================================

const assert = require('assert');
const ldapjs = require('ldapjs');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const portalSignin = require('./portal_signin.js');
const registry = require('./sts_applications.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_standing',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('std' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
// Where the next run after a refused one is asked for: the other node, where
// there are two.
const NEXT = (String(process.env.STS_TEST_NODE_URLS || '').split(',')
  .map(function (one) {
    return one.trim().replace(/\/+$/, '');
  }).filter(Boolean)[1] || ROOT) + '/realm/' + REALM;
const STANDING = '/admin-api/agent-standing';
const POLICY = 'repeat';
const DAY_MS = 86400000;
const DAYS = 90;
const RUNS = 100;
const AT_ONCE = 8;
const CHECKS = 61;
const NO_ACCESS = 50;

const job = kit.counter(log);
let transactions = 0;

function fresh() {
  log.debug('Entering fresh().');
  transactions += 1;
  log.debug('Leaving fresh().');
  return 'run-' + transactions;
}

function pending(r) {
  log.debug('Entering pending().');
  log.debug('Leaving pending().');
  return r.status === HttpStatus.BAD_REQUEST &&
    r.json.error === 'authorization_pending' && !r.json.access_token &&
    r.text.indexOf('STS-') < 0;
}

function asks(r, what) {
  log.debug('Entering asks().');
  job.check(what, function () {
    assert.ok(pending(r), r.status + ' ' + r.text.slice(0, 300));
  });
  log.debug('Leaving asks().');
}

function runs(r, what) {
  log.debug('Entering runs().');
  job.check(what, function () {
    assert.ok(exchangeKit.issued(r), r.status + ' ' + r.text.slice(0, 300));
    assert.ok(!r.json.refresh_token, 'a refresh token was issued');
  });
  log.debug('Leaving runs().');
}

async function policy(changed) {
  log.debug('Entering policy().');
  const answers = Object.assign({ personChooses: 'yes',
    administratorChooses: 'yes', maxDays: DAYS, maxRuns: RUNS },
  changed || {});
  const body = { template: 'agent-approval', name: POLICY };
  Object.keys(answers).forEach(function (name) {
    body['p_' + name] = String(answers[name]);
  });
  await kit.admin(BASE, '/xacml/create-from-template', body);
  log.debug('Leaving policy().');
}

// The standing approvals of one agent, as an administrator reads them.
async function rowsOf(agent) {
  log.debug('Entering rowsOf().');
  const r = await kit.call('GET', BASE + STANDING);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving rowsOf().');
  return r.json.standing.filter(function (row) {
    return row.agentId === agent.urn;
  });
}

async function page(portal) {
  log.debug('Entering page().');
  const r = await portal.page('/portal/agent-approvals');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving page().');
  return r.json;
}

function answer(portal, action, id, extra) {
  log.debug('Entering answer(). ' + action);
  log.debug('Leaving answer().');
  return portal.api('POST', '/account-api/agent-approvals',
                    Object.assign({ action: action, id: id }, extra || {}));
}

// An agent that deletes export files, under a delegation of the person's.
async function agentFor(w, name, named) {
  log.debug('Entering agentFor(). ' + name);
  const agent = await w.agent(name, true);
  agent.delegation = (await kit.delegate(BASE, w.dn, agent.urn, w.dn, {
    scopes: [w.scope], heldScopes: [w.scope],
    audiences: [w.audience], approval: 'ciba',
    operations: ['delete', 'archive', 'pay'] })).id;
  if (named) {
    await kit.admin(BASE, '/agents/setApprovalPolicy',
      { id: agent.id, policy: POLICY });
  }
  const subject = await w.signIn();
  agent.act = function (changed, extra, at) {
    const detail = Object.assign({ type: 'agent_transaction',
      transaction_id: fresh(), actions: ['delete'],
      identifier: w.audience + 'exports',
      details: { reason: 'expired', megabytes: '500' } }, changed || {});
    const form = Object.assign({
      authorization_details: JSON.stringify([detail]) }, extra || {});
    return at ? kit.call('POST', at + '/oauth2/token', new URLSearchParams(
      Object.assign({ grant_type: exchangeKit.EXCHANGE,
        client_id: agent.client, client_secret: w.secretOf(agent.client),
        subject_token: subject,
        subject_token_type: exchangeKit.TYPE + 'access_token',
        resource: w.audience, scope: w.scope }, form)))
      : w.exchange(agent.client, subject, form);
  };
  log.debug('Leaving agentFor().');
  return agent;
}

// Asks for one action and approves it, letting it repeat.
async function given(alice, agent, extra, changed) {
  log.debug('Entering given().');
  const detail = Object.assign({ transaction_id: fresh() }, changed || {});
  const asked = await agent.act(detail);
  assert.ok(pending(asked), asked.text.slice(0, 300));
  const task = (await page(alice)).rows.filter(function (row) {
    return row.transactionId === detail.transaction_id;
  })[0];
  assert.ok(task, 'the request is not in the portal');
  const said = await answer(alice, 'approve', task.id,
    Object.assign({ standing: 'yes' }, extra || {}));
  log.debug('Leaving given().');
  return { task: task, said: said, go: function () {
    return agent.act(detail);
  } };
}

async function started(alice, agent, extra, changed) {
  log.debug('Entering started().');
  const made = await given(alice, agent, extra, changed);
  assert.strictEqual(made.said.status, HttpStatus.OK,
                     made.said.text.slice(0, 300));
  const first = await made.go();
  assert.ok(exchangeKit.issued(first), first.text.slice(0, 300));
  log.debug('Leaving started().');
  return made;
}

async function noWayIn(agent) {
  log.debug('Entering noWayIn().');
  for (const gone of ['enable', 'grant', 'run']) {
    const r = await kit.call('POST', BASE + STANDING + '/' + gone,
      { enabled: true, agentId: agent.urn });
    job.check('1. there is no operation to ' + gone + ' one', function () {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST,
                         r.text.slice(0, 300));
      assert.ok(String(r.json.errors[0]).indexOf('Unknown action "' + gone +
        '"') === 0, r.text.slice(0, 300));
    });
  }
  for (const act of ['revoke', 'restore', 'schedule']) {
    const r = await kit.call('POST', BASE + STANDING + '/' + act,
      { id: 'mine' });
    job.check('1. ' + act + ' of one that is not there is 404', function () {
      assert.strictEqual(r.status, HttpStatus.NOT_FOUND,
                         r.text.slice(0, 300));
      assert.ok(r.text.indexOf('STS-') < 0, r.text.slice(0, 300));
    });
  }
  log.debug('Leaving noWayIn().');
}

async function offByDefault(w, alice) {
  log.debug('Entering offByDefault().');
  const agent = await agentFor(w, 'plain', false);
  let asked = null;
  await kit.refusedAs(BASE, 'STS-AGENT-0201', async function () {
    asked = await given(alice, agent);
    return asked.said;
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST;
  });
  job.check('2. with no policy that allows it, none can be given',
    function () {
      assert.ok(!asked.task.repeat, JSON.stringify(asked.task.repeat));
    });
  asks(await asked.go(), '2. and the request still waits');
  const once = await answer(alice, 'approve', asked.task.id);
  assert.strictEqual(once.status, HttpStatus.OK, once.text.slice(0, 300));
  runs(await asked.go(), '2. approved for once, it is issued once');
  asks(await agent.act(), '2. and the next one asks again');
  log.debug('Leaving offByDefault().');
  return agent;
}

// A token of the machine client that carries admin:write and not
// admin:security, as a header.
async function writeOnly() {
  log.debug('Entering writeOnly().');
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET || '';
  assert.ok(secret, 'STS_ADMIN_API_CLIENT_SECRET is set');
  const minted = await kit.call('POST', ROOT + '/oauth2/token',
    new URLSearchParams({ grant_type: 'client_credentials',
      client_id: 'sts-api-client', client_secret: secret,
      scope: 'admin:read admin:write', resource: ROOT + '/admin-api' }));
  assert.ok(minted.json.access_token, minted.text.slice(0, 300));
  log.debug('Leaving writeOnly().');
  return { Authorization: 'Bearer ' + minted.json.access_token };
}

async function whoNames(agent, weak) {
  log.debug('Entering whoNames().');
  const r = await kit.call('POST', BASE + '/admin-api/agents/' +
    'setApprovalPolicy', { id: agent.id, policy: POLICY }, weak);
  job.check('3. naming a policy needs admin:security', function () {
    assert.strictEqual(r.status, HttpStatus.FORBIDDEN, r.text.slice(0, 300));
    assert.ok(r.text.indexOf('STS-') < 0, r.text.slice(0, 300));
  });
  await kit.refusedAs(BASE, 'STS-AGENT-0513', function () {
    return kit.call('POST', BASE + '/admin-api/agents/setApprovalPolicy',
      { id: agent.id, policy: 'nobody-made-this' });
  }, function (one) {
    return one.status === HttpStatus.BAD_REQUEST;
  });
  job.check('3. and one the realm holds', function () {});
  log.debug('Leaving whoNames().');
}

// Who makes, changes and deletes the policy, once it is there.
async function whoWrites(w, weak) {
  log.debug('Entering whoWrites().');
  const write = function (action, body) {
    log.debug('Entering write(). ' + action);
    log.debug('Leaving write().');
    return kit.call('POST', BASE + '/admin-api/xacml/' + action, body, weak);
  };
  for (const row of [
    ['create-from-template', { template: 'agent-approval', name: 'slipped' }],
    ['create-from-template', { template: 'agent-authorization',
                               name: 'agent-approval' }],
    ['create-from-template', { template: 'agent-approval', name: POLICY,
                               p_maxRuns: '1000' }],
    ['add-rule', { policy: POLICY, path: '' }],
    ['disable', { name: POLICY }], ['delete', { name: POLICY }]]) {
    await kit.refusedAs(BASE, 'STS-API-0138', function () {
      return write(row[0], row[1]);
    }, function (r) {
      return r.status === HttpStatus.FORBIDDEN;
    });
    job.check('3. ' + row[0] + ' of ' + (row[1].name || row[1].policy) +
              ' needs admin:security', function () {});
  }
  const other = { template: 'agent-authorization', name: 'ordinary' };
  for (const row of [['create-from-template', other],
    ['disable', { name: 'ordinary' }], ['delete', { name: 'ordinary' }],
    ['create-from-template', other]]) {
    const r = await write(row[0], row[1]);
    job.check('3. ' + row[0] + ' of another policy is admin:write\'s',
      function () {
        assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
      });
  }

  const name = 'std-writer-' + STAMP;
  await registry.ensurePerson(BASE, name, w.password);
  await kit.admin(BASE, '/rbac/grant', { username: name, role: 'write' });
  const dn = await kit.personDn(BASE, name);
  const at = function (entry) {
    log.debug('Entering at().');
    log.debug('Leaving at().');
    return 'cn=' + entry + ',ou=policies,' + dn.split(',').slice(2).join(',');
  };
  const host = new URL(ROOT).hostname;
  const client = ldapjs.createClient({ url: process.env.STS_LDAPS_URL ||
    'ldaps://' + host + ':' + (process.env.STS_LDAPS_PORT || 636),
  reconnect: false, timeout: 20000, connectTimeout: 15000,
  // Verified where the launcher has the run verify; `sts_ldaps.js` asserts it.
  tlsOptions: { servername: host, rejectUnauthorized:
    process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0' } });
  client.on('error', function (e) {
    // The operation in flight reports it.
    log.debug('The LDAP client emitted an error: ' + e.message);
  });
  const settle = function (fn) {
    log.debug('Entering settle().');
    log.debug('Leaving settle().');
    return new Promise(function (resolve) {
      fn(function (e) {
        resolve(e ? e.code || String(e.message) : 0);
      });
    });
  };
  try {
    const bound = await settle((done) => client.bind(dn, w.password, done));
    assert.strictEqual(bound, 0, 'the bind over LDAPS: ' + bound);
    const refused = await settle((done) => client.del(at(POLICY), done));
    job.check('3. nor does Admin Write delete it over LDAPS', function () {
      assert.strictEqual(refused, NO_ACCESS);
    });
    const gone = await settle((done) => client.del(at('ordinary'), done));
    job.check('3. where it deletes another policy', function () {
      assert.strictEqual(gone, 0);
    });
  } finally {
    client.destroy();
  }
  log.debug('Leaving whoWrites().');
}

async function hundred(w, alice) {
  log.debug('Entering hundred().');
  const agent = await agentFor(w, 'hundred', true);
  let last = null;
  for (const beyond of [{ days: String(DAYS + 1) },
    { runs: String(RUNS + 1) }]) {
    await kit.refusedAs(BASE, 'STS-AGENT-0204', async function () {
      last = await given(alice, agent, beyond);
      return last.said;
    }, function (r) {
      return r.status === HttpStatus.BAD_REQUEST;
    });
    job.check('4. refused: ' + JSON.stringify(beyond), function () {
      assert.deepStrictEqual([last.task.repeat.days, last.task.repeat.runs],
                             [DAYS, RUNS]);
    });
  }
  const said = await answer(alice, 'approve', last.task.id,
    { standing: 'yes', limits: ['exact:reason', 'up-to:megabytes'] });
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  const row = (await rowsOf(agent))[0];
  job.check('4. with neither said, it has both, and fixes the rest',
    function () {
      assert.strictEqual(row.maxRuns, RUNS);
      assert.strictEqual(Date.parse(row.endsAt) - Date.parse(row.at),
                         DAYS * DAY_MS);
      assert.deepStrictEqual([row.operation, row.resource, row.chosenBy],
        ['delete', w.audience + 'exports', w.username]);
      assert.deepStrictEqual(row.limits.map(function (one) {
        return [one.name, one.value, one.limit];
      }).sort(), [['megabytes', '500', 'up-to'],
        ['reason', 'expired', 'exact']]);
    });
  runs(await last.go(), '5. the approved action is the first run');
  let issued = 1;
  let asked = 0;
  let other = '';
  while (asked === 0 && issued <= RUNS + AT_ONCE && !other) {
    const got = await Promise.all(Array.from({ length: AT_ONCE },
      function () {
        return agent.act({ details: { reason: 'expired',
                                      megabytes: '120' } });
      }));
    got.forEach(function (r) {
      if (exchangeKit.issued(r)) {
        issued += 1;
      } else if (pending(r)) {
        asked += 1;
      } else {
        other = r.status + ' ' + r.text.slice(0, 300);
      }
    });
  }
  job.check('5. a hundred runs, eight at a time, are a hundred tokens',
    function () {
      assert.strictEqual(other, '');
      assert.strictEqual(issued, RUNS);
      assert.ok(asked > 0);
    });
  asks(await agent.act(), '5. the next one asks her');
  const over = (await rowsOf(agent))[0];
  job.check('5. and it says that its runs ended it', function () {
    assert.deepStrictEqual([over.state, over.reason, over.runs],
                           ['ended', 'runs', RUNS]);
  });
  log.debug('Leaving hundred().');
}

async function limits(w, alice) {
  log.debug('Entering limits().');
  const agent = await agentFor(w, 'limits', true);
  await started(alice, agent, { days: '30', runs: '20',
    limits: ['exact:reason', 'up-to:megabytes'] });
  const small = { reason: 'expired', megabytes: '1' };
  for (const changed of [{ actions: ['archive'] },
    { identifier: w.audience + 'invoices' },
    { details: { reason: 'cancelled', megabytes: '1' } },
    { details: { reason: 'expired', megabytes: '500.01' } },
    { details: { megabytes: '1' } }, { details: { reason: 'expired' } },
    { details: { reason: 'expired', megabytes: '1', force: 'yes' } }]) {
    const id = fresh();
    asks(await agent.act(Object.assign({ transaction_id: id }, changed)),
      '6. asks her: ' + JSON.stringify(changed).replace(w.audience, ''));
    const task = (await page(alice)).rows.filter(function (row) {
      return row.transactionId === id;
    })[0];
    assert.ok(task, id + ' is not in the portal');
    await answer(alice, 'deny', task.id);
  }
  runs(await agent.act({ transaction_id: 'one-of-them', details: small }),
    '6. and what is inside asks nobody');
  const again = await agent.act({ transaction_id: 'one-of-them',
                                  details: small });
  job.check('6. the same transaction is not run twice', function () {
    assert.ok(!exchangeKit.issued(again), again.text.slice(0, 300));
  });
  const row = (await rowsOf(agent))[0];
  job.check('6. none of which was a run but the one', function () {
    assert.deepStrictEqual([row.state, row.runs], ['active', 2]);
  });
  log.debug('Leaving limits().');
  return agent;
}

async function payment(w, alice) {
  log.debug('Entering payment().');
  const agent = await agentFor(w, 'payer', true);
  const pay = function (amount, payee) {
    return { actions: ['pay'], identifier: w.audience + 'accounts/1',
      details: undefined, payee: payee || 'Acme Ltd', amount: amount,
      currency: 'EUR' };
  };
  await started(alice, agent, {}, pay('400.00'));
  runs(await agent.act(pay('400')), '7. the same payment is a run');
  runs(await agent.act(pay('399.99')), '7. and so is a smaller one');
  asks(await agent.act(pay('450.00')), '7. a larger one asks her');
  asks(await agent.act(pay('400.00', 'Another Ltd')),
    '7. and so does another payee');
  log.debug('Leaving payment().');
}

async function heldAndFailed(w, alice, agent) {
  log.debug('Entering heldAndFailed().');
  const inside = { details: { reason: 'expired', megabytes: '2' } };
  const holdId = await kit.hold(BASE, w.dn, agent.host);
  const stopped = await agent.act(inside);
  const holds = await kit.call('GET', BASE + '/admin-api/agent-holds?host=' +
    agent.host);
  await kit.admin(BASE, '/agent-holds/restore', { holdId: holdId });
  let row = (await rowsOf(agent))[0];
  job.check('8. a hold names the standing approval it stops', function () {
    assert.strictEqual(holds.status, HttpStatus.OK, holds.text.slice(0, 300));
    const hold = holds.json.holds.filter(function (one) {
      return one.id === holdId;
    })[0];
    assert.deepStrictEqual(hold.standingApprovalIds, [row.id],
                           holds.text.slice(0, 600));
  });
  job.check('8. a hold issues nothing, and takes no run', function () {
    assert.ok(!exchangeKit.issued(stopped) && !pending(stopped),
              stopped.text.slice(0, 300));
    assert.deepStrictEqual([row.state, row.runs], ['active', 2]);
  });
  runs(await agent.act(inside), '8. and once lifted, it goes on');
  // An API this client may reach, and that the delegation does not name.
  const other = 'std-other-' + STAMP;
  const elsewhere = 'https://' + other + '.example.com';
  await w.application(other, { oauthAudience: [elsewhere],
    oauthDelegatedPermission: [],
    appAllowedToActOnBehalfOf: [w.web, agent.client] });
  const wrong = function () {
    return agent.act(inside, { resource: elsewhere, scope: 'openid' });
  };
  const failed = await wrong();
  row = (await rowsOf(agent))[0];
  job.check('9. a new kind of error ends it', function () {
    assert.ok(!exchangeKit.issued(failed), failed.text.slice(0, 300));
    assert.deepStrictEqual([row.state, row.reason, row.runs],
                           ['ended', 'error', 3]);
  });
  asks(await agent.act(inside), '9. so the next run asks her');
  await kit.admin(BASE, '/agent-standing/restore', { id: row.id });
  runs(await agent.act(inside), '9. a review restores it');
  await wrong();
  row = (await rowsOf(agent))[0];
  job.check('9. with its runs, and that kind of error is known now',
    function () {
      assert.deepStrictEqual([row.state, row.runs], ['active', 4]);
    });
  log.debug('Leaving heldAndFailed().');
}

async function risen(w, alice) {
  log.debug('Entering risen().');
  const agent = await agentFor(w, 'risen', true);
  await started(alice, agent);
  const assess = (score) => kit.admin(BASE, '/agent-risk/assess',
    { agent: agent.id, score: score });
  await assess(3);
  runs(await agent.act(), '13. a MEDIUM risk ends nothing');
  // Only the agent's own policy is asked otherwise, and it refuses HIGH.
  const agents = (level) => kit.admin(BASE, '/xacml/create-from-template',
    { template: 'agent-authorization', name: 'agent-authorization',
      p_refuseRisk: level });
  await agents('none');
  await assess(10);
  asks(await agent.act(), '13. at a HIGH one the next run asks her');
  await assess(1);
  await agents('HIGH');
  const row = (await rowsOf(agent))[0];
  job.check('13. and it has ended', function () {
    assert.deepStrictEqual([row.state, row.reason], ['ended', 'risk']);
  });
  asks(await agent.act(), '13. so at a LOW risk the next run asks her');
  log.debug('Leaving risen().');
}

// The realm's own policy refuses a run at a HIGH risk, as it ships, and so
// before the standing approval is asked for.
async function risenAsShipped(w, alice) {
  log.debug('Entering risenAsShipped().');
  const agent = await agentFor(w, 'shipped', true);
  await started(alice, agent);
  const assess = (score) => kit.admin(BASE, '/agent-risk/assess',
    { agent: agent.id, score: score });
  // The first refusal is a new kind of error too. A review makes it a known
  // one, and then only the risk can end the approval.
  for (const [when, reason] of [['', 'error'], [' after a review', 'risk']]) {
    runs(await agent.act({}, {}, NEXT), '13.' + when + ' it runs');
    await assess(10);
    const denied = await agent.act();
    await assess(1);
    const next = await agent.act({}, {}, NEXT);
    const row = (await rowsOf(agent))[0];
    job.check('13.' + when + ' a run the policy refuses at a HIGH risk ends ' +
      'it', function () {
      assert.ok(!exchangeKit.issued(denied) && !pending(denied),
                denied.text.slice(0, 300));
      assert.deepStrictEqual([row.state, row.reason], ['ended', reason]);
    });
    asks(next, '13.' + when + ' and at a LOW risk the next asks her');
    await kit.admin(BASE, '/agent-standing/restore', { id: row.id });
  }
  log.debug('Leaving risenAsShipped().');
}

async function ended(w, alice, bob, agent) {
  log.debug('Entering ended().');
  const inside = { details: { reason: 'expired', megabytes: '3' } };
  let row = (await rowsOf(agent))[0];
  await kit.admin(BASE, '/agent-standing/schedule',
    { id: row.id, days: 10, runs: 10 });
  const longer = await kit.call('POST', BASE + STANDING + '/schedule',
    { id: row.id, runs: 11 });
  const after = (await rowsOf(agent))[0];
  job.check('10. an administrator shortens it, and cannot lengthen it',
    function () {
      assert.strictEqual(longer.status, HttpStatus.BAD_REQUEST,
                         longer.text.slice(0, 300));
      assert.strictEqual(after.maxRuns, 10);
      assert.strictEqual(Date.parse(after.endsAt) - Date.parse(after.at),
                         10 * DAY_MS);
    });
  const other = await answer(bob, 'revoke', row.id);
  const theirs = await page(bob);
  job.check('11. another person neither sees nor revokes it', function () {
    assert.strictEqual(other.status, HttpStatus.BAD_REQUEST,
                       other.text.slice(0, 300));
    assert.deepStrictEqual(theirs.standing, []);
  });
  runs(await agent.act(inside), '11. so it goes on');
  const hers = (await page(alice)).standing.filter(function (one) {
    return one.id === row.id;
  });
  const revoked = await answer(alice, 'revoke', row.id);
  row = (await rowsOf(agent))[0];
  job.check('11. she sees it and revokes it', function () {
    assert.strictEqual(hers.length, 1);
    assert.strictEqual(revoked.status, HttpStatus.OK,
                       revoked.text.slice(0, 300));
    assert.strictEqual(row.state, 'revoked');
  });
  asks(await agent.act(inside), '11. and the next run asks her');
  const back = await kit.call('POST', BASE + STANDING + '/restore',
    { id: row.id });
  job.check('11. nobody restores what she revoked', function () {
    assert.strictEqual(back.status, HttpStatus.BAD_REQUEST,
                       back.text.slice(0, 300));
  });
  const second = await agentFor(w, 'second', true);
  const made = await given(alice, second);
  assert.strictEqual(made.said.status, HttpStatus.OK, made.said.text);
  const gone = await answer(alice, 'deny', made.task.id);
  const withdrawn = (await rowsOf(second))[0];
  job.check('12. withdrawing the approval ends what it started',
    function () {
      assert.strictEqual(gone.status, HttpStatus.OK,
                         gone.text.slice(0, 300));
      assert.strictEqual(withdrawn.state, 'revoked');
    });
  asks(await second.act(), '12. so the next one asks her');
  const third = await agentFor(w, 'third', true);
  await started(alice, third);
  runs(await third.act(), '14. one more runs');
  await risen(w, alice);
  await risenAsShipped(w, alice);
  await kit.admin(BASE, '/xacml/delete', { name: POLICY });
  asks(await third.act(), '14. until there is no such policy');
  log.debug('Leaving ended().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'standing approvals (#3028)',
    overrides: { 'mail.transport': 'off' } });
  const w = await exchangeKit.world(BASE);
  const bobName = 'std-bob-' + STAMP;
  await registry.ensurePerson(BASE, bobName, w.password);
  const alice = await portalSignin.signInToThePortal(BASE, w.username, null,
    { password: w.password });
  const bob = await portalSignin.signInToThePortal(BASE, bobName, null,
    { password: w.password });
  const plain = await offByDefault(w, alice);
  await noWayIn(plain);
  await policy();
  const weak = await writeOnly();
  await whoNames(plain, weak);
  await whoWrites(w, weak);
  await hundred(w, alice);
  const agent = await limits(w, alice);
  await payment(w, alice);
  await heldAndFailed(w, alice, agent);
  await ended(w, alice, bob, agent);
  assert.ok(job.checks >= CHECKS, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
