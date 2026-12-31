// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gateway_approval.js
//
// ===========================================================================
// A TOOL GATEWAY THAT ASKS FOR THE APPROVAL ITSELF (#3028), OVER HTTP.
//
// By default the agent asks: `sts_agent_mcp.js` and `sts_agent_e2e_approval.js`
// hold that. Here the lab's gateway is told to (`approvals: "gateway"`). The
// agent sends one call with its ordinary token. The gateway names the call in
// its own token exchange, Alice is asked, and the agent is answered MCP's
// `input_required` and sends the same call again.
//
// Played twice, in a realm each: the gateway as an application the agent's
// own names in `oauthDownstreamDelegationActor`, which is how one is set up,
// and as an agent with a delegation below the agent's.
//
// 1. The call waits, nothing reaches the tool, and Alice sees the operation,
//    the tool and what it is called with.
// 2. The same call again asks nobody twice.
// 3. With other arguments it is refused, and no more is asked.
// 4. Approved, the tool is called with a token for that call, which names
//    the agent behind the gateway and what Alice approved.
// 5. The approval is good once. Another call asks again.
// 6. Denied, it is not made.
// 7. A caller that does not speak MCP 2026-07-28 is told to ask itself.
// 8. The reason a consequential operation has to give is the agent's, and
//    the gateway invents none: a call without one asks nobody.
//
// `local: true`. Each realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const labs = require('./agent_lab_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const portalSignin = require('./portal_signin.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_gateway_approval', level: process.env.LOG_LEVEL ||
    'info' });

const ROOT = chain.serviceBase();
const SEND = 'orders.send';
const MODERN = { 'MCP-Protocol-Version': '2026-07-28' };
// Every permission the lab issues is the operation of its own name: the
// reads and the gateway's own permission to be called (`agl.enter`) run
// alone, and sending is consequential, so a person approves it. Setting the
// classes replaces the lab's, so the gateway's is named here too.
const CLASSES = ['list=read', 'read=read', 'search=read',
  labs.ENTER + '=read', 'send=consequential'].join(',');
const FORMS = ['application', 'agent'];
const job = kit.counter(log);

async function realm(form) {
  log.debug('Entering realm(). ' + form);
  const id = ('agw' + form.slice(0, 2) + kit.stamp())
    .replace(/[^a-z0-9]/g, '').slice(0, 30);
  const lab = await labs.lab(ROOT, id, { application: form ===
    'application' });
  await kit.classify(lab.base, CLASSES);
  const set = await lab.setup({ gateway: { audience: lab.gateway,
    scope: lab.enter, client: lab.door, pep: lab.pep,
    approvals: 'gateway' } });
  assert.strictEqual(set.status, HttpStatus.OK, set.text.slice(0, 400));
  log.debug('Leaving realm().');
  return lab;
}

// What waits for Alice, and her answer to one of them.
async function waiting(lab) {
  log.debug('Entering waiting().');
  const portal = await portalSignin.signInToThePortal(lab.base, lab.username,
    null, { password: lab.password });
  const page = await portal.page('/portal/agent-approvals');
  log.debug('Leaving waiting().');
  return { rows: page.json.rows || [], text: page.text,
    answer: async function (action, row) {
      log.debug('Entering answer(). ' + action);
      const said = await portal.api('POST', '/account-api/agent-approvals',
        { action: action, id: row.id });
      assert.strictEqual(said.status, HttpStatus.OK,
                         said.text.slice(0, 300));
      log.debug('Leaving answer().');
    } };
}

async function toolCalls(lab) {
  log.debug('Entering toolCalls().');
  const all = await lab.calls();
  log.debug('Leaving toolCalls().');
  return all.filter(function (one) {
    return one.kind === 'tool' && one.ok === true;
  });
}

async function play(form) {
  log.debug('Entering play(). ' + form);
  log.info('=== the gateway registered as an ' + form + ' ===');
  const lab = await realm(form);
  const token = await lab.own(lab.gateway, lab.enter);
  const call = async function (args, state, headers) {
    log.debug('Entering call().');
    const r = await lab.mcp(token, 'tools/call', Object.assign({
      name: SEND, arguments: args }, state ? { requestState: state } : {}),
    headers || MODERN);
    const result = r.json.result || {};
    log.debug('Leaving call().');
    return { text: r.text, state: result.resultType === 'input_required'
      ? result.requestState : '',
    data: (r.json.error || {}).data || {}, result: result };
  };
  const WHY = 'Month end';
  const args = { month: '2026-11', copies: '2', reason: WHY };

  const first = await call(args);
  const asked = await waiting(lab);
  job.check('1. the call waits, and nothing reached the tool', function () {
    assert.ok(first.state, first.text);
  });
  const none = await toolCalls(lab);
  job.check('1. Alice is asked about that call', function () {
    assert.strictEqual(none.length, 0, JSON.stringify(none));
    assert.strictEqual(asked.rows.length, 1, asked.text.slice(0, 600));
    const shown = JSON.stringify(asked.rows[0]);
    ['send', lab.tool(SEND).resource, '2026-11'].forEach(function (one) {
      assert.ok(shown.indexOf(one) >= 0, one + ' in ' + shown);
    });
  });

  const again = await call(args, first.state);
  const still = await waiting(lab);
  job.check('2. the same call again asks nobody twice', function () {
    assert.strictEqual(again.state, first.state, again.text);
    assert.strictEqual(still.rows.length, 1);
  });

  await still.answer('approve', still.rows[0]);
  const changed = await call(Object.assign({}, args,
    { month: '2026-12' }), first.state);
  const after = await toolCalls(lab);
  job.check('3. what she approved is not good for other arguments',
    function () {
      assert.strictEqual(changed.data.reason, 'not-approved', changed.text);
      assert.strictEqual(after.length, 0);
    });

  const done = await call(args, first.state);
  const ran = await toolCalls(lab);
  job.check('4. approved, the tool is called once', function () {
    assert.strictEqual(done.result.isError, false, done.text);
    assert.strictEqual(ran.length, 1, JSON.stringify(ran));
  });
  job.check('4. with a token that names the agent and what was approved',
    function () {
      const said = JSON.stringify(done.result) + JSON.stringify(ran[0]);
      assert.ok(said.indexOf(lab.agents.own.urn) >= 0, said);
      const got = done.result.structuredContent || {};
      assert.deepStrictEqual(got.arguments, args, done.text);
      assert.strictEqual(got.transaction.details.month, '2026-11',
                         done.text);
      assert.deepStrictEqual(got.transaction.actions, ['send']);
    });

  const twice = await call(args, first.state);
  const once = await toolCalls(lab);
  job.check('5. the approval is good once', function () {
    assert.ok(!twice.state && twice.data.reason, twice.text);
    assert.strictEqual(once.length, 1);
  });

  const january = { month: '2027-01', reason: WHY };
  const other = await call(january);
  const next = await waiting(lab);
  job.check('5. another call asks again', function () {
    assert.ok(other.state && other.state !== first.state, other.text);
    assert.strictEqual(next.rows.length, 1);
  });
  await next.answer('deny', next.rows[0]);
  const denied = await call(january, other.state);
  const last = await toolCalls(lab);
  job.check('6. denied, it is not made', function () {
    assert.ok(!denied.state && denied.data.reason, denied.text);
    assert.strictEqual(last.length, 1);
  });

  const old = await call(args, '', {});
  const quiet = await waiting(lab);
  job.check('7. a caller that could not send it again is told to ask itself',
    function () {
      assert.strictEqual(old.data.error, 'approval_required', old.text);
      assert.strictEqual(quiet.rows.length, 0);
    });
  const mute = await call({ month: '2027-02' });
  const nobody = await waiting(lab);
  job.check('8. a call that gives no reason asks nobody', function () {
    assert.deepStrictEqual([mute.data.reason, mute.data.error],
      ['not-exchanged', 'invalid_authorization_details'], mute.text);
    assert.strictEqual(nobody.rows.length, 0);
  });
  await kit.admin(ROOT, '/realms/remove', { id: lab.realm });
  log.debug('Leaving play().');
}

async function main() {
  log.debug('Entering main().');
  if (labs.declines()) {
    log.debug('Leaving main(). Skipped.');
    return;
  }
  for (const form of FORMS) {
    await play(form);
  }
  assert.strictEqual(job.checks, 22, job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
