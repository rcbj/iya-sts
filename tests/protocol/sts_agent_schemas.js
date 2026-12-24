// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_schemas.js
//
// ===========================================================================
// WHAT AN AGENT'S REQUESTS MUST HOLD (#3267), OVER HTTP: versioned JSON
// Schemas on its entry, which nobody supplied and nobody changes.
//
// 1. An agent is registered with version 1, and its registration says
//    nothing of it. A delegation makes the schemas of its operations.
// 2. A consequential operation that does not say why is refused before a
//    person is asked; with a reason the person is asked, and is shown that
//    nobody described the reason to the service.
// 3. A Security Administrator registers a tool's input schema: the next
//    version. The request that waits keeps its own, is approved and issued;
//    a new one is held to the new version, and is shown as checked.
// 4. Registering is `admin:security`'s, and a schema that is not one is
//    refused and leaves the versions as they were.
// 5. Eight registered at once have eight numbers.
// 6. Over LDAPS, Admin Write writes a note on the agent and can neither add,
//    replace nor remove a version.
// 7. The delegation ended, the version is there and permits nothing.
// 8. The audit log says who registered which version, and what was refused.
//
// `local: true`. The realm is removed.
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

const log = require('bunyan').createLogger({ name: 'sts_agent_schemas',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('ags' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const OPERATION = 'delete_record';
const REQUESTS = 'stsAgentRequestSchema';
const NO_ACCESS = 50;
const AT_ONCE = 8;
const MANY = 30;
const CHECKS = 24;
const TOOL = { type: 'object', properties: {
  count: { type: 'integer', minimum: 1, maximum: 50 },
  table: { type: 'string', enum: ['orders', 'carts'] } },
required: ['count', 'table'] };

const job = kit.counter(log);

async function schemas(id) {
  log.debug('Entering schemas(). ' + id);
  const r = await kit.call('GET', BASE + '/admin-api/agents?agent=' + id);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving schemas().');
  return r.json.schemas;
}

async function versions(id, operation) {
  log.debug('Entering versions(). ' + operation);
  const all = (await schemas(id)).versions;
  log.debug('Leaving versions().');
  return all.filter((one) => one.operation === operation &&
    one.use === 'request');
}

function register(id, schema, who, more) {
  log.debug('Entering register().');
  log.debug('Leaving register().');
  return kit.call('POST', BASE + '/admin-api/agents/registerSchema',
    Object.assign({ id: id, operation: OPERATION, source: 'mcp',
      schema: typeof schema === 'string' ? schema : JSON.stringify(schema) },
    more || {}), who);
}

// A token of the machine client with these scopes and no others.
async function machine(scope) {
  log.debug('Entering machine(). ' + scope);
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET || '';
  assert.ok(secret, 'STS_ADMIN_API_CLIENT_SECRET is set');
  const minted = await kit.call('POST', ROOT + '/oauth2/token',
    new URLSearchParams({ grant_type: 'client_credentials',
      client_id: 'sts-api-client', client_secret: secret,
      scope: scope, resource: ROOT + '/admin-api' }));
  assert.ok(minted.json.access_token, minted.text.slice(0, 300));
  log.debug('Leaving machine().');
  return { Authorization: 'Bearer ' + minted.json.access_token };
}

function saying(error) {
  log.debug('Entering saying(). ' + error);
  log.debug('Leaving saying().');
  return function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.error === error &&
      !r.json.access_token && r.text.indexOf('STS-') < 0;
  };
}

function refused(r, error, what) {
  log.debug('Entering refused().');
  job.check(what, function () {
    assert.ok(saying(error)(r), r.status + ' ' + r.text.slice(0, 300));
  });
  log.debug('Leaving refused().');
}

async function waiting(portal, id) {
  log.debug('Entering waiting(). ' + id);
  const r = await portal.page('/portal/agent-approvals');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving waiting().');
  return r.json.rows.filter((row) => row.transactionId === id)[0] || null;
}

async function approve(portal, id) {
  log.debug('Entering approve(). ' + id);
  const said = await portal.api('POST', '/account-api/agent-approvals',
    { action: 'approve', id: (await waiting(portal, id)).id });
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  log.debug('Leaving approve().');
}

// The agent, its delegation, and a way to ask for one deletion.
async function acting(w) {
  log.debug('Entering acting().');
  const agent = await w.agent('schemas', true);
  const born = await versions(agent.id, '*');
  const listed = await kit.call('GET', BASE + '/admin-api/agents');
  job.check('1. an agent is registered with version 1 of what its requests ' +
    'hold', function () {
    assert.deepStrictEqual(born.map((one) => [one.version, one.source,
      one.reason]), [[1, 'generated', 'required']]);
    assert.strictEqual(JSON.parse(born[0].schema).$schema,
      'https://json-schema.org/draft/2020-12/schema');
  });
  job.check('1. and the list of agents says nothing of it', function () {
    assert.ok(listed.text.indexOf(born[0].digest) < 0 &&
      !listed.json.schemas, listed.text.slice(0, 300));
  });
  agent.delegation = (await kit.delegate(BASE, w.dn, agent.urn, w.dn, {
    scopes: [w.scope], heldScopes: [w.scope], audiences: [w.audience],
    operations: [OPERATION], operationClasses: [OPERATION +
      '=consequential'], approval: 'ciba' })).id;
  const subject = await w.signIn();
  agent.ask = function (id, details) {
    return w.exchange(agent.client, subject, { authorization_details:
      JSON.stringify([Object.assign({ type: 'agent_transaction',
        transaction_id: id, actions: [OPERATION],
        identifier: w.audience + 'records' },
      details ? { details: details } : {})]) });
  };
  log.debug('Leaving acting().');
  return agent;
}

async function reasons(portal, agent) {
  log.debug('Entering reasons().');
  await kit.refusedAs(BASE, 'STS-AGENT-0852', function () {
    return agent.ask('none', { count: '3' });
  }, saying('invalid_authorization_details'));
  const none = await waiting(portal, 'none');
  job.check('2. with no reason nobody is asked', function () {
    assert.strictEqual(none, null);
  });
  const made = await versions(agent.id, OPERATION);
  job.check('1. the operation of its delegation has a schema of its own',
    function () {
      assert.strictEqual(made.length, 1, JSON.stringify(made));
      assert.strictEqual(made[0].by, 'iya-sts');
    });
  refused(await agent.ask('first', { reason: 'Copies' }),
    'authorization_pending', '2. with a reason a person is');
  const row = await waiting(portal, 'first');
  job.check('2. and sees that the reason is only what the agent wrote',
    function () {
      assert.deepStrictEqual(row.details,
        [{ name: 'reason', value: 'Copies', checked: false }]);
    });
  const before = JSON.stringify(await schemas(agent.id));
  await Promise.all(Array.from({ length: MANY }, (_one, i) =>
    agent.ask('many-' + i, { ['d' + i]: 'x' })));
  const after = JSON.stringify(await schemas(agent.id));
  job.check('2. and many different requests store no version', function () {
    assert.strictEqual(after, before);
  });
  log.debug('Leaving reasons().');
  return made[0];
}

async function closer(portal, agent, first) {
  log.debug('Entering closer().');
  const weak = await machine('admin:read admin:write');
  const strong = await machine('admin:read admin:security');
  const no = await register(agent.id, TOOL, weak);
  job.check('4. registering a schema needs admin:security', function () {
    assert.strictEqual(no.status, HttpStatus.FORBIDDEN,
                       no.text.slice(0, 300));
  });
  const yes = await register(agent.id, TOOL, strong);
  const now = await versions(agent.id, OPERATION);
  job.check('3. a tool\'s input schema is the next version', function () {
    assert.strictEqual(yes.status, HttpStatus.OK, yes.text.slice(0, 300));
    assert.deepStrictEqual(now.map((one) => [one.version, one.current,
      one.source]), [[2, true, 'mcp'], [1, false, 'generated']]);
  });
  job.check('3. and the first is as it was', function () {
    assert.deepStrictEqual([now[1].digest, now[1].schema],
                           [first.digest, first.schema]);
  });
  await approve(portal, 'first');
  const got = await agent.ask('first', { reason: 'Copies' });
  job.check('3. the request that waited is issued by its own version',
    function () {
      assert.ok(exchangeKit.issued(got), got.text.slice(0, 300));
    });
  const good = { count: '12', table: 'orders', reason: 'Copies' };
  for (const row of [['too many', { count: '51' }],
    ['another table', { table: 'people' }],
    ['a member nobody described', { also: 'this' }]]) {
    refused(await agent.ask('bad', Object.assign({}, good, row[1])),
      'invalid_authorization_details', '3. a new one is held to the new: ' +
      row[0] + ' is refused');
  }
  refused(await agent.ask('good', good), 'authorization_pending',
    '3. and what it takes is asked about');
  const row = await waiting(portal, 'good');
  const drawn = await portal.draw('/portal/agent-approvals');
  job.check('3. with every detail shown as checked', function () {
    assert.ok(row.details.length === 3 &&
      row.details.every((one) => one.checked === true),
    JSON.stringify(row.details));
    assert.ok(drawn.html.indexOf('data-detail="table"') >= 0 &&
      drawn.html.indexOf('agent-details-unchecked') < 0,
    drawn.html.slice(0, 1500));
  });
  await kit.refusedAs(BASE, 'STS-AGENT-0855', function () {
    return register(agent.id, { type: 'object', properties: {
      a: { $ref: 'https://elsewhere.example/schema' } }, required: ['a'] });
  }, (r) => r.status === HttpStatus.BAD_REQUEST);
  const after = await versions(agent.id, OPERATION);
  job.check('4. a schema that names another is refused, and nothing is ' +
    'stored', function () {
    assert.strictEqual(after.length, 2);
  });
  log.debug('Leaving closer().');
}

async function atOnce(agent) {
  log.debug('Entering atOnce().');
  const before = (await versions(agent.id, OPERATION)).length;
  const said = await Promise.all(Array.from({ length: AT_ONCE },
    (_one, i) => register(agent.id, { type: 'object', properties: {
      ['n' + i]: { type: 'string' } } })));
  const all = await versions(agent.id, OPERATION);
  job.check('5. eight registered at once have eight numbers', function () {
    assert.ok(said.every((r) => r.status === HttpStatus.OK),
      said.map((r) => r.status + r.text.slice(0, 200)).join());
    assert.deepStrictEqual(all.map((one) => one.version).sort((a, b) =>
      a - b), Array.from({ length: before + AT_ONCE }, (_one, i) => i + 1));
  });
  log.debug('Leaving atOnce().');
}

function overLdaps(client, how, args) {
  log.debug('Entering overLdaps(). ' + how);
  log.debug('Leaving overLdaps().');
  return new Promise(function (resolve) {
    client[how].apply(client, args.concat(function (e) {
      resolve(e ? e.code || String(e.message) : 0);
    }));
  });
}

async function overTheSocket(w, agent) {
  log.debug('Entering overTheSocket().');
  const name = 'ags-writer-' + STAMP;
  await registry.ensurePerson(BASE, name, w.password);
  await kit.admin(BASE, '/rbac/grant', { username: name, role: 'write' });
  const dn = await kit.personDn(BASE, name);
  const target = 'cn=' + agent.id + ',ou=agents,' +
    dn.split(',').slice(2).join(',');
  const held = JSON.stringify(await schemas(agent.id));
  const host = new URL(ROOT).hostname;
  const client = ldapjs.createClient({ url: process.env.STS_LDAPS_URL ||
    'ldaps://' + host + ':' + (process.env.STS_LDAPS_PORT || 636),
  reconnect: false, timeout: 20000, connectTimeout: 15000,
  // Verified where the launcher has the run verify; `sts_ldaps.js` asserts it.
  tlsOptions: { servername: host, rejectUnauthorized:
    process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0' } });
  client.on('error', function (e) {
    log.debug('Caught in overTheSocket(): ' + ((e && e.message) || e));
  });
  const write = function (operation, type, values) {
    return overLdaps(client, 'modify', [target, new ldapjs.Change({
      operation: operation, modification: new ldapjs.Attribute(
        { type: type, values: values }) })]);
  };
  try {
    const bound = await overLdaps(client, 'bind', [dn, w.password]);
    assert.strictEqual(bound, 0, 'the bind over LDAPS: ' + bound);
    const said = [await write('replace', 'description', ['a note']),
      await write('add', REQUESTS, ['{"version":99}']),
      await write('replace', REQUESTS, ['{"version":99}']),
      await write('delete', REQUESTS, [])];
    job.check('6. over LDAPS Admin Write writes a note, and no version',
      function () {
        assert.deepStrictEqual(said, [0, NO_ACCESS, NO_ACCESS, NO_ACCESS]);
      });
  } finally {
    client.destroy();
  }
  const after = JSON.stringify(await schemas(agent.id));
  job.check('6. and they are as they were', function () {
    assert.strictEqual(after, held);
  });
  log.debug('Leaving overTheSocket().');
}

async function audited(agent) {
  log.debug('Entering audited().');
  const rows = async function (action, wanted) {
    return (await kit.auditRows(BASE, 'per=200&action=' + action,
      (all) => all.filter(of).length >= wanted)).rows.filter(of);
  };
  const of = (row) => String(row.target).indexOf(agent.id) >= 0;
  const registered = await rows('agent.schema.registered', 2);
  // Its own realm, so every row with the code is this agent's.
  const stopped = (await kit.auditRows(BASE, 'per=200&code=STS-AGENT-0852',
    (all) => all.length >= 1)).rows;
  job.check('8. each version is on the audit log, with who made it',
    function () {
      const actors = registered.map((row) => row.actor);
      assert.ok(actors.indexOf('iya-sts') >= 0 &&
        actors.some((one) => one !== 'iya-sts'), actors.join());
    });
  job.check('8. and so is a request that was refused', function () {
    assert.ok(stopped.length >= 1);
    assert.ok(JSON.stringify(stopped).indexOf('people') < 0,
              'the row says what was sent');
  });
  log.debug('Leaving audited().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent schemas (#3267)',
    overrides: { 'mail.transport': 'off' } });
  const w = await exchangeKit.world(BASE);
  const portal = await portalSignin.signInToThePortal(BASE, w.username, null,
    { password: w.password });
  const agent = await acting(w);
  const first = await reasons(portal, agent);
  await closer(portal, agent, first);
  await atOnce(agent);
  await overTheSocket(w, agent);
  const ended = await kit.call('POST', BASE +
    '/admin-api/agent-delegations/revoke', { id: agent.delegation });
  assert.strictEqual(ended.status, HttpStatus.OK, ended.text.slice(0, 300));
  const late = await agent.ask('late', { n7: 'x', reason: 'Copies' });
  const kept = await versions(agent.id, OPERATION);
  job.check('7. the delegation ended, its versions are there and permit ' +
    'nothing', function () {
    assert.ok(!exchangeKit.issued(late) && late.text.indexOf('STS-') < 0,
              late.text.slice(0, 300));
    assert.ok(kept.length > 2);
  });
  await audited(agent);
  assert.ok(job.checks >= CHECKS, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
