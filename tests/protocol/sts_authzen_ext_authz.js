// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_authzen_ext_authz.js
//
// ===========================================================================
// EXTERNAL AUTHORIZATION, ASKED AS A GATEWAY ASKS IT (#3257): the gRPC method
// envoy.service.auth.v3.Authorization/Check on the service's own HTTPS port,
// with the certificate a realm issued to the gateway.
//
// 1. A session, the list and a call of an MCP server, each a yes by the
//    policy from the template, with no realm named anywhere but in the
//    certificate.
// 2. A tool the policy does not permit, a request with no rule, a body with
//    a member twice, no token, and a token for something else: each refused,
//    with the status the gateway's client gets, and with no error code.
// 3. A call that needs an approval: refused, and it says so; approved in the
//    portal, good for that call, once; and again refused.
// 4. A revoked delegation refuses the next call.
// 5. Off, the method is not implemented. No certificate is nobody.
// 6. Two hundred checks at once on one connection, a third of them refused:
//    each gets its own answer, and /healthcheck answers meanwhile.
// 7. The audit log has a row for each, with the code that was not sent.
// 8. The rules of several MCP servers, added at the same moment, all stay.
//
// `local: true`: the API is ours. The realm is removed when the job passed.
// ===========================================================================

const assert = require('assert');
const path = require('path');
const grpc = require('@grpc/grpc-js');
const protoLoader = require('@grpc/proto-loader');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const extAuthz = require('./ext_authz_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_authzen_ext_authz',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = chain.serviceBase();
const CHECK = '/envoy.service.auth.v3.Authorization/Check';
const AT_ONCE = 200;
const job = kit.counter(log);

const METHOD = protoLoader.loadSync(path.join(__dirname, '..', '..',
  'authzen', 'protos', 'ext_authz.proto'), { keepCase: true, longs: String,
  defaults: true, oneofs: true })['envoy.service.auth.v3.Authorization'].Check;

// A connection as a gateway has one, with its certificate or with none.
function connect(gateway) {
  log.debug('Entering connect().');
  const at = new URL(ROOT);
  const target = at.hostname + ':' + (at.port || 443);
  const client = new grpc.Client(target, grpc.credentials.createSsl(
    Buffer.from([].concat(serviceTrust.trustedCa()).join('\n')),
    gateway ? Buffer.from(gateway.key) : null,
    gateway ? Buffer.from(gateway.cert) : null));
  log.debug('Leaving connect().');
  return client;
}

// One check about one request: `{ ok, status, body }`, or `{ grpc }`.
function check(client, http) {
  log.debug('Entering check().');
  log.debug('Leaving check().');
  return new Promise(function (resolve) {
    client.makeUnaryRequest(CHECK, METHOD.requestSerialize,
      METHOD.responseDeserialize, { attributes: { request: { http: http } } },
      new grpc.Metadata(), { deadline: Date.now() + 60000 },
      function (e, answer) {
        if (e) {
          log.debug('Caught in check(): ' + e.message);
          resolve({ grpc: e.code, text: e.message });
          return;
        }
        const denied = answer.denied_response;
        resolve({ ok: answer.http_response === 'ok_response',
          status: denied ? denied.status.code : HttpStatus.OK,
          body: denied ? JSON.parse(denied.body) : {},
          text: JSON.stringify(answer) });
      });
  });
}

function rpc(token, message) {
  log.debug('Entering rpc().');
  const raw = Buffer.from(typeof message === 'string' ? message
    : JSON.stringify(Object.assign({ jsonrpc: '2.0', id: 1 }, message)));
  const headers = { 'content-type': 'application/json',
                    'content-length': String(raw.length) };
  if (token) {
    headers.authorization = 'Bearer ' + token;
  }
  log.debug('Leaving rpc().');
  return { id: '1', method: 'POST', path: '/mcp', host: 'mcp.example.com',
           scheme: 'https', protocol: 'HTTP/1.1', headers: headers,
           size: String(raw.length), raw_body: raw };
}

function tool(token, name, args) {
  log.debug('Entering tool(). ' + name);
  log.debug('Leaving tool().');
  return rpc(token, { method: 'tools/call',
                      params: { name: name, arguments: args || {} } });
}

function permitted(what, r) {
  log.debug('Entering permitted().');
  job.check(what, function () {
    assert.strictEqual(r.ok, true, r.text);
  });
  log.debug('Leaving permitted().');
}

function refused(what, r, status, error) {
  log.debug('Entering refused().');
  job.check(what, function () {
    assert.strictEqual(r.ok, false, r.text);
    assert.deepStrictEqual([r.status, r.body.error], [status, error],
                           r.text);
    assert.ok(r.text.indexOf('STS-') < 0, 'a code was sent: ' + r.text);
  });
  log.debug('Leaving refused().');
}

function failed(what, r, code) {
  log.debug('Entering failed().');
  job.check(what, function () {
    assert.strictEqual(r.grpc, code, r.text);
    assert.ok(r.text.indexOf('STS-') < 0, 'a code was sent: ' + r.text);
  });
  log.debug('Leaving failed().');
}

async function plain(w, client) {
  log.debug('Entering plain().');
  const agent = await w.agent('free');
  const token = await w.free(agent);
  permitted('1. a session is opened', await check(client, rpc(token, {
    method: 'initialize', params: { protocolVersion: '2025-06-18',
      capabilities: {}, clientInfo: { name: 'a', version: '1' } } })));
  permitted('1. the tools are listed',
            await check(client, rpc(token, { method: 'tools/list' })));
  permitted('1. a tool is called',
            await check(client, tool(token, 'look', { at: 'it' })));
  refused('2. a tool the policy does not permit',
          await check(client, tool(token, 'remove')), HttpStatus.FORBIDDEN,
          'access_denied');
  refused('2. a method no rule is for',
          await check(client, rpc(token, { method: 'resources/read' })),
          HttpStatus.FORBIDDEN, 'request_refused');
  refused('2. a path no rule is for', await check(client, Object.assign(
    tool(token, 'look'), { path: '/admin' })), HttpStatus.FORBIDDEN,
  'request_refused');
  refused('2. a body that names two methods', await check(client, rpc(token,
    '{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}')),
  HttpStatus.FORBIDDEN, 'request_refused');
  refused('2. no token', await check(client, tool('', 'look')),
          HttpStatus.UNAUTHORIZED, 'token_required');
  refused('2. the person\'s own token, which is for something else',
          await check(client, tool(await w.world.signIn(), 'look')),
          HttpStatus.UNAUTHORIZED, 'invalid_token');
  log.debug('Leaving plain().');
  return { agent: agent, token: token };
}

async function approval(w, client) {
  log.debug('Entering approval().');
  const agent = await w.agent('asks', { approval: 'ciba' });
  const args = { invoice: 'inv-7', payee: 'Acme', amount: '125.00',
                currency: 'EUR' };
  const waits = await w.token(agent);
  job.check('3. this agent gets no token that names no call', function () {
    assert.ok(!waits.json.access_token, waits.text.slice(0, 300));
  });
  const token = await w.approved(agent, 'pay', args);
  refused('3. approved for one call, another one needs an approval',
          await check(client, tool(token, 'look')), HttpStatus.FORBIDDEN,
          'approval_required');
  refused('3. nor is it good for other arguments', await check(client,
    tool(token, 'pay', Object.assign({}, args, { amount: '999.00' }))),
  HttpStatus.FORBIDDEN, 'access_denied');
  permitted('3. it is good for the call that was approved',
            await check(client, tool(token, 'pay', args)));
  refused('3. once', await check(client, tool(token, 'pay', args)),
          HttpStatus.FORBIDDEN, 'access_denied');
  const again = await w.approved(agent, 'pay', args);
  const many = await Promise.all(Array.from({ length: 10 }, function () {
    return check(client, tool(again, 'pay', args));
  }));
  job.check('3. approved again and asked ten times at once: one yes',
    function () {
      assert.strictEqual(many.filter(function (one) {
        return one.ok;
      }).length, 1, JSON.stringify(many));
    });
  log.debug('Leaving approval().');
}

// SIX ACTS AT ONCE, two of them for one server, are each done, and nothing of
// any is lost, whichever process each is served by. It does not prove the
// guard of the act: the store merges the values of a list one by one, so they
// stay without it. What the guard is for, rules that together clash or are
// too many, is in tests/authzen_ext_authz.js, K.
async function rules(w) {
  log.debug('Entering rules().');
  const at = Array.from({ length: 6 }, function (_one, i) {
    return '/at-once-' + (i % 5) + '/mcp';
  });
  const said = await Promise.all(at.map(function (one) {
    return kit.call('POST', w.base +
      '/admin-api/applications/add-mcp-gateway-rules',
    { application: w.application, path: one });
  }));
  const entry = await kit.call('GET', w.base +
    '/admin-api/applications?application=' +
    encodeURIComponent(w.application));
  job.check('8. the rules of five servers added at once are all there',
    function () {
      said.forEach(function (one) {
        assert.strictEqual(one.status, HttpStatus.OK, one.text.slice(0, 300));
      });
      // The list as it is stored, wherever the answer has it.
      const lists = [];
      JSON.stringify(entry.json, function (_key, value) {
        if (Array.isArray(value) && value.some(function (one) {
          return typeof one === 'string' && one.indexOf('/at-once-') > 0;
        })) {
          lists.push(value);
        }
        return value;
      });
      assert.ok(lists.length > 0, entry.text.slice(0, 300));
      lists.forEach(function (list) {
        assert.strictEqual(new Set(list).size, list.length, 'a rule twice');
        new Set(at).forEach(function (one) {
          assert.strictEqual(list.filter(function (rule) {
            return String(rule).indexOf('"' + one + '"') > 0;
          }).length, 8, one);
        });
      });
    });
  log.debug('Leaving rules().');
}

async function crowd(client, token) {
  log.debug('Entering crowd().');
  const names = ['look', 'pay', 'remove'];
  let slowest = 0;
  let over = false;
  const health = (async function () {
    while (!over) {
      const from = Date.now();
      const r = await fetch(ROOT + '/healthcheck');
      assert.strictEqual(r.status, HttpStatus.OK);
      await r.text();
      slowest = Math.max(slowest, Date.now() - from);
    }
  })();
  const from = Date.now();
  const all = await Promise.all(Array.from({ length: AT_ONCE },
    function (_one, i) {
      return check(client, tool(token, names[i % names.length]));
    }));
  const took = Date.now() - from;
  over = true;
  await health;
  job.check('6. two hundred at once each get their own answer', function () {
    all.forEach(function (one, i) {
      assert.strictEqual(one.ok, i % names.length !== 2, i + ': ' +
        one.text);
    });
  });
  log.info(AT_ONCE + ' checks at once took ' + took + ' ms; the slowest ' +
    '/healthcheck meanwhile took ' + slowest + ' ms.');
  log.debug('Leaving crowd().');
}

async function audited(w) {
  log.debug('Entering audited().');
  const wanted = ['0186', '0188', '0189', '0192', '0194', '0196'].map(
    function (one) {
      return 'STS-AUTHZEN-' + one;
    });
  const r = await kit.auditRows(w.base, 'per=200&action=authzen.decision',
    function (all) {
      return wanted.every(function (code) {
        return all.some(function (row) {
          return row.errorCode === code;
        });
      });
    });
  job.check('7. the audit log says why each was refused', function () {
    wanted.forEach(function (code) {
      assert.ok(r.rows.some(function (row) {
        return row.errorCode === code &&
          String(row.actor).indexOf(w.gateway.name) >= 0;
      }), code + ' is on no row');
    });
  });
  log.debug('Leaving audited().');
}

async function main() {
  log.debug('Entering main().');
  const w = await extAuthz.realm(ROOT, 'xaz', '/mcp');
  const client = connect(w.gateway);
  const nobody = connect(null);
  const free = await plain(w, client);
  await approval(w, client);
  await kit.admin(w.base, '/agent-delegations/revoke',
                  { id: free.agent.delegation });
  refused('4. a revoked delegation refuses the next call',
          await check(client, tool(free.token, 'look')),
          HttpStatus.UNAUTHORIZED, 'invalid_token');
  await audited(w);
  // After the audit log is read, because it fills a page of that.
  await crowd(client, await w.free(await w.agent('many')));
  await rules(w);
  failed('5. with no certificate it is the default realm\'s, which is off',
         await check(nobody, tool(free.token, 'look')),
         grpc.status.UNIMPLEMENTED);
  await w.setting('authzen.extAuthz', false);
  failed('5. and off here, it is not implemented here',
         await check(client, tool(free.token, 'look')),
         grpc.status.UNIMPLEMENTED);
  client.close();
  nobody.close();
  await w.remove();
  assert.ok(job.checks >= 21, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error((e && e.stack) || String(e));
  process.exitCode = 1;
});
