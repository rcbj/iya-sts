// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_audit.js
//
// ===========================================================================
// ONE ID LEADS TO THE WHOLE RUN OF AN AGENT (#3028, section 11), OVER HTTP.
//
// An agent of the companion's lab reads a note through a gateway, and sends an
// order Alice has to approve. An auditor has one id, the session the tool was
// called in, and asks `GET /admin-api/agent-sessions?session=`.
//
// 1. The answer holds the person, the sponsor and the chain, and a `trail` of
//    both agents' sessions in the order they began.
// 2. In them: each agent, the host it runs on, the approval, the tokens
//    issued, and the decision about the tool call with the policy and its
//    revision. The decision's request id is the one the tool was called with.
// 3. A hold on the person, and a suspended delegation, are in the sessions
//    they were about, and in no other agent's.
// 4. The id of the agent's own session answers the same trail.
// 5. No token is in the answer, and none in the audit log's rows of it.
// 6. Another realm knows neither id, and a reader without the administration
//    scope is refused.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const labs = require('./agent_lab_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const portalSignin = require('./portal_signin.js');
const transactions = require('../tools/agent_transaction.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_audit',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const REALM = ('agu' + kit.stamp()).replace(/[^a-z0-9]/g, '').slice(0, 30);

const job = kit.counter(log);
const world = {};
const READ = 'notes.read';
const SEND = 'orders.send';
const ID = 'agu-1';

// What a transaction says of itself, as the arguments a tool is sent.
function argumentsOf(transaction) {
  log.debug('Entering argumentsOf().');
  log.debug('Leaving argumentsOf().');
  return Object.assign({}, transaction.details);
}

// The person approves what waits for them under this id.
async function approve(lab, id) {
  log.debug('Entering approve(). ' + id);
  const portal = await portalSignin.signInToThePortal(lab.base, lab.username,
    null, { password: lab.password });
  const page = await portal.page('/portal/agent-approvals');
  const row = (page.json.rows || []).filter(function (one) {
    return transactions.idOf(one) === id;
  })[0];
  assert.ok(row, id + ' does not wait: ' + page.text.slice(0, 300));
  const said = await portal.api('POST', '/account-api/agent-approvals',
    { action: 'approve', id: row.id });
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  log.debug('Leaving approve().');
  return row.id;
}

function kinds(hop, kind) {
  log.debug('Entering kinds(). ' + kind);
  log.debug('Leaving kinds().');
  return hop.events.filter(function (one) {
    return one.kind === kind;
  }).map(function (one) {
    return one.ref;
  });
}

// Plays the two scripts, and keeps what the tools were called with.
async function acted() {
  log.debug('Entering acted().');
  const lab = await labs.lab(ROOT, REALM);
  const transaction = transactions.whole(ID, 'send',
    lab.tool(SEND).resource);
  const sent = await lab.run('careful', { script: 'call-needs-approval',
    subjectToken: await lab.signIn(), tool: SEND, transaction: transaction,
    arguments: argumentsOf(transaction) });
  world.approval = await approve(lab, ID);
  const done = await lab.run('careful', { run: sent.run });
  assert.ok(done.steps[1].ok, JSON.stringify(done.steps).slice(0, 400));
  const read = await lab.run('worker', { script: 'list-and-read',
    subjectToken: await lab.signIn(), tool: READ, arguments: { note: '1' } });
  assert.ok(read.steps[1].ok, JSON.stringify(read.steps).slice(0, 400));
  world.lab = lab;
  world.calls = (await lab.calls()).filter(function (one) {
    return one.kind === 'tool' && one.ok;
  });
  assert.strictEqual(world.calls.length, 2, JSON.stringify(world.calls));
  log.debug('Leaving acted().');
}

async function whole() {
  log.debug('Entering whole().');
  const lab = world.lab;
  const call = world.calls[0];
  const got = (await kit.session(lab.base, call.session)).correlation;
  const trail = got.trail;
  job.check('1. the person, the sponsor and the chain', function () {
    assert.strictEqual(got.person.toLowerCase(), lab.dn.toLowerCase());
    assert.strictEqual(got.sponsor.toLowerCase(), lab.dn.toLowerCase());
    assert.deepStrictEqual(got.chain[1], lab.agents.careful.delegation,
                           JSON.stringify(got.chain));
  });
  job.check('1. both agents\' sessions, the first one first', function () {
    assert.deepStrictEqual(trail.map(function (hop) {
      return [hop.agent, hop.audience, hop.person.toLowerCase()];
    }), [[lab.agents.careful.urn, lab.gateway, lab.dn.toLowerCase()],
      [lab.agents.gateway.urn, lab.tool(SEND).audience,
        lab.dn.toLowerCase()]], JSON.stringify(trail).slice(0, 800));
    assert.strictEqual(trail[1].session, call.session);
  });
  job.check('2. the host each runs on and what it was issued', function () {
    assert.deepStrictEqual([kinds(trail[0], 'workload'),
      kinds(trail[1], 'workload')], [[lab.agents.careful.host],
      [lab.agents.gateway.host]]);
    trail.forEach(function (hop) {
      assert.ok(kinds(hop, 'issuance').length > 0, JSON.stringify(hop));
    });
  });
  job.check('2. the approval, where it was spent', function () {
    assert.deepStrictEqual(kinds(trail[1], 'approval'), [world.approval]);
  });
  const decided = trail[0].decisions.filter(function (one) {
    return one.requestId === call.requestId;
  });
  job.check('2. and the tool call, with the policy that permitted it',
    function () {
      assert.strictEqual(decided.length, 1, JSON.stringify(trail[0]
        .decisions).slice(0, 600));
      assert.deepStrictEqual([decided[0].operation, decided[0].resource,
        decided[0].outcome, decided[0].policy.name],
      ['send', lab.tool(SEND).resource, 'permit', 'agent-authorization']);
      assert.ok(decided[0].policy.revision >= 1, JSON.stringify(decided));
    });
  world.trail = trail;
  log.debug('Leaving whole().');
}

async function signals() {
  log.debug('Entering signals().');
  const lab = world.lab;
  const hold = await kit.hold(lab.base, lab.username,
                              lab.agents.careful.host);
  await kit.admin(lab.base, '/agent-holds/restore', { holdId: hold });
  await kit.admin(lab.base, '/agent-delegations/suspend',
    { id: lab.agents.careful.delegation });
  const trail = (await kit.session(lab.base, world.trail[1].session))
    .correlation.trail;
  const other = (await kit.session(lab.base, world.calls[1].session))
    .correlation.trail;
  job.check('3. a hold and its end, and a suspension, are told in the ' +
    'session they were about', function () {
    const told = kinds(trail[0], 'signal');
    ['hold-placed ' + hold, 'hold-restored ' + hold, 'delegation-suspended ' +
      lab.agents.careful.delegation].forEach(function (one) {
      assert.ok(told.indexOf(one) >= 0, one + ' in ' + JSON.stringify(told));
    });
  });
  job.check('3. and in no other agent\'s', function () {
    assert.strictEqual(other[0].agent, lab.agents.worker.urn);
    assert.deepStrictEqual(kinds(other[0], 'signal'), []);
  });
  const first = (await kit.session(lab.base, trail[0].session)).correlation;
  job.check('4. the first session\'s id answers the same trail', function () {
    assert.deepStrictEqual(first.trail.map(function (hop) {
      return hop.session;
    }), trail.map(function (hop) {
      return hop.session;
    }));
  });
  const rows = await kit.auditRows(lab.base,
    'per=200&session=' + trail[1].session, function (all, text) {
      return text.indexOf(trail[1].session) >= 0;
    });
  job.check('5. no token is in the trail or in the audit rows', function () {
    assert.ok(rows.text.indexOf(trail[1].session) >= 0,
              rows.text.slice(0, 300));
    [JSON.stringify(trail), rows.text].forEach(function (text) {
      assert.ok(!/eyJ[A-Za-z0-9_-]{8,}\./.test(text) &&
        !/access_token=(?!\[)/.test(text), text.slice(0, 400));
    });
  });
  log.debug('Leaving signals().');
}

async function others() {
  log.debug('Entering others().');
  const path = '/admin-api/agent-sessions?session=' + world.trail[1].session;
  const elsewhere = await kit.call('GET', ROOT + path);
  const agent = await kit.call('GET', world.lab.base + path, undefined,
    { Authorization: 'Bearer ' + await world.lab.signIn() });
  job.check('6. another realm has no such session, and a person\'s token ' +
    'reads none', function () {
    assert.strictEqual(elsewhere.status, HttpStatus.NOT_FOUND,
                       elsewhere.text.slice(0, 300));
    assert.ok(agent.status === HttpStatus.UNAUTHORIZED ||
      agent.status === HttpStatus.FORBIDDEN, String(agent.status));
  });
  log.debug('Leaving others().');
}

async function main() {
  log.debug('Entering main().');
  if (labs.declines()) {
    log.debug('Leaving main(). Skipped.');
    return;
  }
  await acted();
  await whole();
  await signals();
  await others();
  assert.ok(job.checks >= 9, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
