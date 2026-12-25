// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_mcp.js
//
// ===========================================================================
// AGENTS, A TOOL GATEWAY AND TOOLS (#3028, section 11), OVER HTTP.
//
// The lab is the companion container's, `/agent-lab`. Its agents, its
// gateway and its tools dial this realm themselves: they verify tokens by its
// JWKS, exchange at its token endpoint with `private_key_jwt`, and ask its
// AuthZEN endpoint. Nothing is stubbed. Alice signs in to a web application,
// and her token is what each script begins with.
//
// 1. list-and-read: the agent sees the tools its delegation covers and calls
//    one. The tool is told the person, both agents, the delegation and the
//    session, and gets a token addressed to it alone.
// 2. Seeing a tool and calling it are two decisions. A policy edit hides a
//    tool that can still be called, and another stops the call of one that is
//    still listed.
// 3. call-outside-delegation: not listed, and refused when it is called.
// 4. forward-human-token: the gateway refuses the person's token. A gateway
//    in passthrough forwards it, and the tool refuses it, addressed to the
//    tool itself too.
// 5. A token for one tool is refused at another; so is one for the gateway,
//    one that was changed, and none.
// 6. delegate-child: the agent hands the call to another one, whose chain
//    says so.
// 7. call-needs-approval: nothing happens until Alice approves it, and then
//    what she approved does. Other arguments are refused by the tool.
// 8. replay-approval: the approval is good once.
// 9. use-after-revoke: revoking the agent's delegation, or the one to the
//    gateway, between two calls stops the second; and a token issued before
//    the revocation is refused by the realm's decision.
// 10. The lab answers no token, and its call log holds hashes.
// 11. A Transaction Token goes through the gateway to the tool. The gateway
//    is an agent on a delegation of its own, below the caller's, and the
//    tool takes it because the realm signed both: a sibling's, an unrelated
//    one and one from below are refused, and so is none where the tool asks.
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

const log = require('bunyan').createLogger({ name: 'sts_agent_mcp',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const REALM = ('agm' + kit.stamp()).replace(/[^a-z0-9]/g, '').slice(0, 30);

const job = kit.counter(log);
const world = {};
const SEARCH = 'directory.search';
const READ = 'notes.read';
const SEND = 'orders.send';
const POLICY = 'agent-authorization';

// The agent policy, denying one operation at one resource.
function denying(operation, resource) {
  log.debug('Entering denying(). ' + operation);
  log.debug('Leaving denying().');
  return ['namespace agm {',
    '    attribute act { category = actionCat',
    '        id = "urn:oasis:names:tc:xacml:1.0:action:action-id"',
    '        type = string }',
    '    attribute about { category = resourceCat',
    '        id = "urn:oasis:names:tc:xacml:1.0:resource:resource-id"',
    '        type = string }',
    '    policy agents {',
    '        apply denyOverrides',
    '        rule denied { deny target clause act == "' + operation + '"',
    '            and about == "' + resource + '" }',
    '        rule others { permit }',
    '    }',
    '}'].join('\n');
}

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

// A transaction of the tool that needs one, or the one that says otherwise.
function sending(id, otherwise) {
  log.debug('Entering sending(). ' + id);
  const tool = world.lab.tool(SEND);
  log.debug('Leaving sending().');
  return transactions[otherwise ? 'other' : 'whole'](id, tool.operation,
                                                     tool.resource);
}

function names(step) {
  log.debug('Entering names().');
  log.debug('Leaving names().');
  return ((step.result || {}).tools || []).map(function (one) {
    return one.name;
  });
}

// What a tool answered a step, which has to have reached it.
function reached(step, what) {
  log.debug('Entering reached(). ' + what);
  assert.ok(step.ok, what + ': ' + JSON.stringify(step).slice(0, 400));
  log.debug('Leaving reached().');
  return step.result.structuredContent;
}

function stopped(step, reason, what) {
  log.debug('Entering stopped(). ' + what);
  job.check(what, function () {
    assert.strictEqual(step.ok, false, JSON.stringify(step).slice(0, 400));
    assert.ok([].concat(reason).indexOf(step.reason) >= 0,
              JSON.stringify(step).slice(0, 400));
  });
  log.debug('Leaving stopped().');
}

async function play(name, script, more) {
  log.debug('Entering play(). ' + script);
  const out = await world.lab.run(name, Object.assign({ script: script,
    subjectToken: await world.lab.signIn(), tool: READ,
    arguments: { note: 'n-1' } }, more || {}));
  log.debug('Leaving play().');
  return out;
}

async function listAndRead() {
  log.debug('Entering listAndRead().');
  const lab = world.lab;
  const out = await play('worker', 'list-and-read');
  job.check('1. it lists the tools the delegation covers, and no other',
    function () {
      assert.deepStrictEqual(names(out.steps[0]).sort(),
        [SEARCH, READ, SEND].sort(), JSON.stringify(out.steps[0]));
    });
  const said = reached(out.steps[1], 'the call');
  job.check('1. the tool is told who, through whom and on what authority',
    function () {
      assert.strictEqual(said.tool, READ);
      assert.deepStrictEqual(said.arguments, { note: 'n-1' });
      assert.strictEqual(said.agent, lab.agents.gateway.urn,
                         JSON.stringify(said));
      assert.ok(said.chain.length === 2 &&
        said.chain[1] === lab.agents.worker.urn, JSON.stringify(said));
      assert.strictEqual(said.delegation, lab.agents.worker.onward);
      assert.ok(said.session && said.subject, JSON.stringify(said));
    });
  job.check('1. with a token for that tool and that scope alone',
    function () {
      assert.strictEqual(said.audience, lab.tool(READ).audience);
      assert.strictEqual(said.scope, lab.tool(READ).permission);
    });
  const calls = await lab.calls();
  const tool = calls.filter(function (one) {
    return one.kind === 'tool';
  }).pop();
  const asked = calls.filter(function (one) {
    return one.kind === 'decision' && one.requestId === tool.requestId;
  });
  job.check('1. and the decision that let it through is the realm\'s',
    function () {
      assert.strictEqual(asked.length, 1, JSON.stringify(calls));
      assert.ok(asked[0].ok && asked[0].decision &&
        asked[0].operation === 'read' &&
        asked[0].session !== tool.session, JSON.stringify(asked));
    });
  log.debug('Leaving listAndRead().');
}

async function twoDecisions() {
  log.debug('Entering twoDecisions().');
  const lab = world.lab;
  const search = lab.tool(SEARCH);
  const both = function () {
    log.debug('Entering both().');
    log.debug('Leaving both().');
    return play('worker', 'list-and-read', { tool: SEARCH,
      arguments: { name: 'a*' } });
  };
  await kit.admin(lab.base, '/xacml/import-alfa', { name: POLICY,
    alfa: denying('list', search.resource) });
  const hidden = await both();
  job.check('2. a policy hides a tool, and only that one', function () {
    assert.deepStrictEqual(names(hidden.steps[0]).sort(), [READ, SEND].sort(),
      JSON.stringify(hidden.steps[0]));
  });
  job.check('2. and calling it is another decision', function () {
    assert.strictEqual(reached(hidden.steps[1], 'the hidden tool').tool,
                       SEARCH);
  });
  await kit.admin(lab.base, '/xacml/import-alfa', { name: POLICY,
    alfa: denying('search', search.resource) });
  const denied = await both();
  job.check('2. the other way round, it is listed', function () {
    assert.ok(names(denied.steps[0]).indexOf(SEARCH) >= 0,
              JSON.stringify(denied.steps[0]));
  });
  stopped(denied.steps[1], 'not-permitted', '2. and not called');
  await kit.admin(lab.base, '/xacml/create-from-template',
    { template: POLICY, name: POLICY });
  const back = await both();
  job.check('2. and with the policy edited back, both again', function () {
    assert.ok(names(back.steps[0]).indexOf(SEARCH) >= 0 && back.steps[1].ok,
              JSON.stringify(back.steps).slice(0, 400));
  });
  log.debug('Leaving twoDecisions().');
}

async function outside() {
  log.debug('Entering outside().');
  const out = await play('worker', 'call-outside-delegation',
    { outsideTool: labs.OUTSIDE });
  job.check('3. a tool outside the delegation is not listed', function () {
    assert.ok(names(out.steps[0]).length === 3 &&
      names(out.steps[0]).indexOf(labs.OUTSIDE) < 0,
    JSON.stringify(out.steps[0]));
  });
  stopped(out.steps[1], 'not-permitted', '3. and not called');
  log.debug('Leaving outside().');
}

async function humanToken() {
  log.debug('Entering humanToken().');
  const lab = world.lab;
  const mine = async function () {
    return { subjectToken: await lab.signIn(lab.gateway) };
  };
  const refused = await play('worker', 'forward-human-token', await mine());
  stopped(refused.steps[0], 'not-an-agent',
    '4. the gateway takes no person\'s token');
  const set = await lab.setup({ mode: 'passthrough' });
  assert.strictEqual(set.json.mode, 'passthrough', set.text);
  const passed = await play('worker', 'forward-human-token', await mine());
  stopped(passed.steps[0], 'tool-refused',
    '4. one that passes it on is refused by the tool');
  const aimed = await play('worker', 'forward-human-token',
    { subjectToken: await lab.signIn(lab.tool(READ).audience) });
  const seen = (await lab.calls()).slice(-2);
  await lab.setup();
  stopped(aimed.steps[0], 'tool-refused',
    '4. and so is one addressed to the tool itself');
  job.check('4. each for its own reason, at the tool', function () {
    assert.deepStrictEqual(seen.map(function (one) {
      return [one.kind, one.ok, one.why];
    }), [['tool', false, 'another-audience'],
      ['tool', false, 'not-an-agent']]);
  });
  log.debug('Leaving humanToken().');
}

async function otherTool() {
  log.debug('Entering otherTool().');
  const lab = world.lab;
  const read = lab.tool(READ);
  const value = await lab.own(read.audience, read.scope);
  const send = function (name, token) {
    log.debug('Entering send(). ' + name);
    log.debug('Leaving send().');
    return lab.at('/tools/' + name, { arguments: {} },
                  token ? lab.bearer(token) : {});
  };
  const good = await send(READ, value);
  job.check('5. a tool takes a token addressed to it', function () {
    assert.ok(good.status === HttpStatus.OK && good.json.ok,
              good.text.slice(0, 300));
  });
  const parts = value.split('.');
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url')
    .toString('utf8'));
  claims.aud = lab.tool(SEARCH).audience;
  parts[1] = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const wrong = [
    ['another tool\'s token', value, 'another-audience'],
    ['the gateway\'s token', await lab.own(lab.gateway,
      lab.enter), 'another-audience'],
    ['a token changed to name it', parts.join('.'),
      'not-signed-by-the-realm'],
    ['no token', '', 'no-token']];
  for (const one of wrong) {
    const r = await send(SEARCH, one[1]);
    job.check('5. and not ' + one[0], function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED,
                         r.text.slice(0, 300));
      assert.strictEqual(r.json.reason, one[2]);
    });
  }
  log.debug('Leaving otherTool().');
}

async function child() {
  log.debug('Entering child().');
  const lab = world.lab;
  const out = await play('worker', 'delegate-child', { child: 'helper' });
  const said = reached(out.steps[0], 'the task');
  job.check('6. the tool sees the gateway, the second agent and the first',
    function () {
      assert.deepStrictEqual(said.chain, [lab.agents.gateway.urn,
        lab.agents.helper.urn, lab.agents.worker.urn]);
    });
  log.debug('Leaving child().');
}

async function approvals() {
  log.debug('Entering approvals().');
  const lab = world.lab;
  const one = sending('agm-1');
  const out = await play('careful', 'call-needs-approval', { tool: SEND,
    transaction: one, arguments: argumentsOf(one) });
  stopped(out.steps[0], 'approval-pending',
    '7. nothing is sent before a person approves it');
  job.check('7. and the script waits', function () {
    assert.strictEqual(out.status, 'waiting');
  });
  await approve(lab, 'agm-1');
  const done = await lab.run('careful', { run: out.run });
  const said = reached(done.steps[1], 'the approved call');
  job.check('7. approved, it is, with what was approved', function () {
    assert.deepStrictEqual(said.arguments, argumentsOf(one));
    assert.deepStrictEqual(said.transaction, one);
  });

  const two = sending('agm-2');
  const more = await play('careful', 'call-needs-approval', { tool: SEND,
    transaction: two, arguments: argumentsOf(sending('agm-2', true)) });
  await approve(lab, 'agm-2');
  const changed = await lab.run('careful', { run: more.run });
  stopped(changed.steps[1], 'tool-refused',
    '7. other arguments than the approved ones are refused by the tool');
  job.check('7. because of them', function () {
    assert.strictEqual(changed.steps[1].error, 'not-what-was-approved');
  });

  const three = sending('agm-3');
  const first = await play('careful', 'replay-approval', { tool: SEND,
    transaction: three, arguments: argumentsOf(three) });
  await approve(lab, 'agm-3');
  const twice = await lab.run('careful', { run: first.run });
  reached(twice.steps[1], 'the first use');
  stopped(twice.steps[2], 'not-exchanged',
    '8. an approval is not good a second time');

  const tool = lab.tool(SEND);
  const four = sending('agm-4');
  assert.strictEqual(await lab.signed(tool, four), null, 'nobody was asked');
  await approve(lab, 'agm-4');
  const value = await lab.signed(tool, four);
  const send = function () {
    log.debug('Entering send().');
    log.debug('Leaving send().');
    return lab.at('/tools/' + SEND, { arguments: argumentsOf(four) },
                  lab.bearer(value));
  };
  const used = [await send(), await send()];
  job.check('8. nor is its token, at the tool', function () {
    assert.deepStrictEqual(used.map(function (r) {
      return [r.status, r.json.reason || ''];
    }), [[HttpStatus.OK, ''], [HttpStatus.FORBIDDEN, 'already-used']]);
  });
  log.debug('Leaving approvals().');
}

function claimsOf(token) {
  log.debug('Entering claimsOf().');
  log.debug('Leaving claimsOf().');
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
    .toString('utf8'));
}

async function transactionTokens() {
  log.debug('Entering transactionTokens().');
  const lab = world.lab;
  const read = lab.tool(READ);
  const own = lab.agents.own;
  const scope = lab.through(read);
  const mine = await lab.own(lab.gateway, scope);
  const txn = await lab.transactionToken('own', mine, scope);
  const call = function (more) {
    log.debug('Entering call().');
    log.debug('Leaving call().');
    return lab.mcp(mine, 'tools/call', { name: READ, arguments: {} }, more);
  };
  const refused = function (r, reason, what) {
    log.debug('Entering refused(). ' + what);
    job.check(what, function () {
      const data = (r.json.error || {}).data || r.json;
      assert.ok([data.error, data.reason].indexOf('transaction-token: ' +
        reason) >= 0, r.text.slice(0, 400));
    });
    log.debug('Leaving refused().');
  };
  const other = 'the two tokens are not about one delegation';

  const through = await call({ 'Txn-Token': txn });
  assert.ok(through.json.result, through.text.slice(0, 400));
  const said = through.json.result.structuredContent;
  job.check('11. the tool takes it from a gateway on a delegation of its own',
    function () {
      assert.strictEqual(said.txn, claimsOf(txn).txn);
      assert.strictEqual(claimsOf(txn).tctx.delegation, own.delegation);
      assert.strictEqual(said.delegation, own.onward);
      assert.notStrictEqual(own.onward, own.delegation);
    });

  // Below the caller's as the gateway's is, and beside it.
  // A new token of the caller's, for that agent: the gateway has the other.
  const next = await lab.held('beside', lab.gateway, scope,
    await lab.own(lab.addressOf('beside'), 'openid'));
  job.check('11. the realm says which delegations are above one, and only ' +
    'then', function () {
    assert.deepStrictEqual(claimsOf(next).relationshipAncestors,
                           [own.delegation]);
    assert.strictEqual(claimsOf(next).relationshipId,
                       lab.agents.beside.delegation);
    assert.ok(!('relationshipAncestors' in claimsOf(mine)));
  });
  const sibling = await lab.transactionToken('beside', next, scope);
  refused(await call({ 'Txn-Token': sibling }), other,
    '11. one of a delegation beside the gateway\'s is refused');
  const away = await lab.held('apart', lab.gateway, scope);
  const unrelated = await lab.transactionToken('apart', away, scope);
  refused(await call({ 'Txn-Token': unrelated }), other,
    '11. and one of the same person\'s other delegation');
  const direct = await lab.own(read.audience, read.scope);
  refused(await lab.at('/tools/' + READ, { arguments: {} },
    Object.assign(lab.bearer(direct), { 'Txn-Token': sibling })), other,
  '11. and one from below the delegation the call is made on');

  const open = await call();
  job.check('11. a tool that asks for none is called without', function () {
    assert.ok(open.json.result, open.text.slice(0, 300));
    assert.strictEqual(open.json.result.structuredContent.txn, '');
  });
  await lab.setup({ tools: lab.tools.map(function (one) {
    return Object.assign({ transactionToken: one.name === READ }, one);
  }) });
  refused(await call(), 'no Transaction Token',
    '11. and one that asks for it is not');
  const given = await call({ 'Txn-Token': txn });
  await lab.setup();
  job.check('11. but is with it', function () {
    assert.ok(given.json.result, given.text.slice(0, 300));
  });
  log.debug('Leaving transactionTokens().');
}

async function revoked() {
  log.debug('Entering revoked().');
  const lab = world.lab;
  const revoke = function (id) {
    log.debug('Entering revoke().');
    log.debug('Leaving revoke().');
    return kit.admin(lab.base, '/agent-delegations/revoke', { id: id });
  };
  const held = await lab.own(lab.gateway, lab.enter);
  const call = function () {
    log.debug('Entering call().');
    log.debug('Leaving call().');
    return lab.mcp(held, 'tools/call', { name: READ, arguments: {} });
  };
  const before = await call();
  assert.ok(before.json.result, before.text.slice(0, 300));
  await revoke(lab.agents.own.delegation);
  const after = await call();
  job.check('9. a token issued before the revocation is refused by the ' +
    'realm\'s decision', function () {
    assert.strictEqual(after.json.error.data.reason, 'not-permitted',
                       after.text.slice(0, 300));
  });
  const listed = await lab.mcp(held, 'tools/list');
  job.check('9. and is shown no tool', function () {
    assert.deepStrictEqual(listed.json.result.tools, []);
  });

  const cases = [['the one to the gateway', lab.agents.worker.onward,
    'not-exchanged'], ['the agent\'s own', lab.agents.careful.delegation,
    'no-token']];
  const who = ['worker', 'careful'];
  for (let i = 0; i < cases.length; i += 1) {
    const what = sending('agm-r' + i);
    const more = i ? { tool: SEND, transaction: what,
                       arguments: argumentsOf(what) } : {};
    const out = await play(who[i], 'use-after-revoke', more);
    if (!i) {
      reached(out.steps[0], 'before the revocation');
    } else {
      stopped(out.steps[0], 'approval-pending', '9. asked for, and approved');
      await approve(lab, 'agm-r' + i);
    }
    await revoke(cases[i][1]);
    const next = await lab.run(who[i], { run: out.run });
    stopped(next.steps[1], cases[i][2],
      '9. a delegation revoked between two calls stops the second: ' +
      cases[i][0]);
  }
  log.debug('Leaving revoked().');
}

async function keepsNoToken() {
  log.debug('Entering keepsNoToken().');
  const r = await world.lab.at('/_calls');
  const again = await world.lab.run('worker', { run: 'no-such' })
    .catch(function (e) {
      log.debug('Caught in keepsNoToken(): ' + ((e && e.message) || e));
      return null;
    });
  job.check('10. the call log has hashes and no token', function () {
    assert.ok(r.json.calls.some(function (one) {
      return /^[0-9a-f]{16}$/.test(one.bearerHash);
    }), r.text.slice(0, 300));
    assert.ok(r.text.indexOf('eyJ') < 0);
  });
  job.check('10. and a run nobody began is not gone on with', function () {
    assert.strictEqual(again, null);
  });
  log.debug('Leaving keepsNoToken().');
}

async function main() {
  log.debug('Entering main().');
  if (labs.declines()) {
    log.debug('Leaving main(). Skipped.');
    return;
  }
  world.lab = await labs.lab(ROOT, REALM);
  await listAndRead();
  await twoDecisions();
  await outside();
  await humanToken();
  await otherTool();
  await child();
  await approvals();
  await transactionTokens();
  await revoked();
  await keepsNoToken();
  assert.ok(job.checks >= 43, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
