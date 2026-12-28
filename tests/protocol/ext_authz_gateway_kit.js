// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ext_authz_gateway_kit.js
//
// ---------------------------------------------------------------------------
// ONE REAL GATEWAY THAT ASKS BY EXTERNAL AUTHORIZATION (#3257): what
// `sts_ext_authz_envoy.js` and `sts_ext_authz_agentgateway.js` hold of their
// gateway, which is the project's own image, unmodified, configured by the
// file of its name in tests/agent-gateways/.
//
// 1. An agent opens a session with the MCP server behind the gateway, lists
//    its tools and calls one, also in a body sent in chunks. The server gets
//    the agent's own token, as the gateway got it: nothing here exchanges it.
// 2. A tool the policy does not permit, no token, a token for something else,
//    a batch, a member that is there twice and a body over the gateway's
//    limit: none of them reaches the server.
// 3. A call that needs an approval is refused, and the agent is told so; it
//    is approved in the portal, runs once, and is refused again. Approved
//    again and called twenty times at once, it runs once.
// 4. With external authorization turned off in the realm, nothing gets
//    through. Nor does it when Iya-STS stops while the gateway is connected
//    to it (the second port asks through a relay, which is cut).
// 5. A revoked delegation stops the next call.
// 6. (#3328) With `authzen.extAuthzHoldCalls` on, a call that a person has to
//    approve is answered "input required" to a client of MCP 2026-07-28,
//    through the gateway, and does not reach the server. The person sees one
//    request, however often it is sent. Approved, the same call sent again
//    runs once; another amount does not. A denied one does not run. A client
//    that does not say its version is refused as before.
//
// Not a job. The realm is removed when the job passed.
// ---------------------------------------------------------------------------

const assert = require('assert');
const http = require('http');
const net = require('net');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const jobKit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const gateways = require('./agent_gateway_kit.js');
const toolServers = require('./agent_gateway_tools.js');
const extAuthz = require('./ext_authz_kit.js');

const log = require('bunyan').createLogger({ name: 'ext_authz_gateway_kit',
  level: process.env.LOG_LEVEL || 'info' });

const PATH = '/files/mcp';
const OVER = 70000;
const AT_ONCE = 20;

// The version of MCP in which a call can be answered "input required".
const WAITS_IN = '2026-07-28';

// A relay of bytes to this service. `stop()` ends what is open and leaves
// nobody at the address, as a service that stopped does; `start()` puts it
// back at the same one.
async function relayTo(host, port) {
  log.debug('Entering relayTo(). ' + host + ':' + port);
  const open = new Set();
  let listener = null;
  let at = 0;
  const start = async function () {
    log.debug('Entering start().');
    listener = net.createServer(function (near) {
      const far = net.connect(port, host);
      [[near, far], [far, near]].forEach(function (pair) {
        open.add(pair[0]);
        pair[0].pipe(pair[1]);
        pair[0].on('error', function (e) {
          log.debug('Caught in relayTo(): ' + e.message);
        });
        pair[0].on('close', function () {
          open.delete(pair[0]);
          pair[1].destroy();
        });
      });
    });
    await new Promise(function (resolve, reject) {
      listener.once('error', reject);
      listener.listen(at, '0.0.0.0', resolve);
    });
    at = listener.address().port;
    log.debug('Leaving start().');
  };
  await start();
  log.debug('Leaving relayTo().');
  return { port: at, start: start, stop: async function () {
    log.debug('Entering stop(). ' + open.size);
    const closed = new Promise(function (resolve) {
      listener.close(resolve);
    });
    open.forEach(function (socket) {
      socket.destroy();
    });
    await closed;
    log.debug('Leaving stop().');
  } };
}

/**
 * Runs the job.
 *
 * @param {object} gateway - `name`, the gateway; `template`, its
 *   configuration in tests/agent-gateways/; `file`, the name it reads it by;
 *   `begin()`, what is done once that is written
 * @param {object} jobLog - the job's logger
 */
async function play(gateway, jobLog) {
  log.debug('Entering play(). ' + gateway.name);
  const root = chain.serviceBase();
  const job = jobKit.counter(jobLog);
  const name = gateway.name;
  let tools = null;
  let relay = null;

  async function steps() {
    log.debug('Entering steps().');
    jobLog.info(name + ' ' + gateways.version(name));
    const w = await extAuthz.realm(root, 'xag', PATH);
    tools = await toolServers.start();
    tools.serve({ issuer: w.base, introspect: w.world.introspect,
      servers: [{ name: 'files', audience: w.audience, scopes: [],
        tools: ['look', 'pay', 'remove', 'transfer'].map(function (one) {
          return { name: one, operation: one };
        }) }] });
    const at = new URL(root);
    const behind = new URL(tools.url('files'));
    relay = await relayTo(at.hostname, Number(at.port || 443));
    gateways.place(name, 'ca.pem', await serviceTrust.serviceRoot(root));
    gateways.place(name, 'gateway.crt', w.gateway.cert);
    gateways.place(name, 'gateway.key', w.gateway.key);
    gateways.place(name, gateway.file, gateways.template(gateway.template, {
      STS_HOST: at.hostname, STS_PORT: at.port || '443',
      RELAY_HOST: behind.hostname, RELAY_PORT: String(relay.port),
      TOOLS_HOST: behind.hostname, TOOLS_PORT: behind.port }));
    gateway.begin();
    const url = gateways.gatewayUrl(name);
    const client = function (token, port) {
      return gateways.mcp((port ? url.replace(/:\d+$/, ':' + port) : url) +
        PATH, token ? { Authorization: 'Bearer ' + token } : {});
    };
    await gateways.until(name + ' answers with its configuration', 90,
      async function () {
        const r = await client('').request('ping');
        assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED,
                           r.status + ' ' + r.text.slice(0, 300));
        return true;
      });

    // A request that must not arrive, and what its sender is told.
    const stops = async function (what, send, status, error) {
      const before = tools.seen.length;
      const r = await send();
      job.check(what, function () {
        assert.strictEqual(tools.seen.length, before, 'it reached the ' +
          'server: ' + r.status + ' ' + r.text.slice(0, 300));
        assert.ok(status ? r.status === status
          : r.status >= HttpStatus.BAD_REQUEST, r.status + ' ' +
          r.text.slice(0, 300));
        assert.ok(!error || r.text.indexOf(error) >= 0,
                  r.text.slice(0, 300));
        assert.ok(r.text.indexOf('STS-') < 0, 'a code was sent');
      });
      jobLog.info('    the caller got ' + r.status + ' ' +
        r.text.slice(0, 160));
      return r;
    };
    const raw = function (token, text) {
      return async function () {
        const r = await fetch(url + PATH, { method: 'POST',
          headers: { 'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            Authorization: 'Bearer ' + token }, body: text });
        return { status: r.status, text: await r.text() };
      };
    };
    const calls = async function (what, mcp, tool, args, token) {
      const before = tools.ran.length;
      const r = await mcp.call(tool, args);
      job.check(what, function () {
        assert.ok(r.ok, r.status + ' ' + r.text.slice(0, 300));
        assert.strictEqual(tools.ran.length, before + 1);
        assert.strictEqual(tools.ran[before].tool, tool);
        assert.strictEqual(tools.seen[tools.seen.length - 1]
          .headers.authorization, 'Bearer ' + token);
      });
    };

    const free = await w.agent('free');
    const token = await w.free(free);
    const mcp = client(token);
    const opened = await mcp.open();
    const listed = await mcp.list();
    job.check('1. the agent opens a session and lists the tools',
      function () {
        assert.ok(opened.json.result, opened.status + ' ' +
          opened.text.slice(0, 300));
        assert.deepStrictEqual(listed.names, ['look', 'pay', 'remove',
          'transfer'], listed.text.slice(0, 300));
      });
    await calls('1. a tool runs, called with the agent\'s own token', mcp,
                'look', { at: 'it' }, token);

    // With no Content-Length: Envoy then says -1 for the body's size.
    const chunks = tools.ran.length;
    const unsaid = await new Promise(function (resolve, reject) {
      const at = new URL(url + PATH);
      const request = http.request({ host: at.hostname, port: at.port,
        path: at.pathname, method: 'POST', headers: {
          'Content-Type': 'application/json', 'Transfer-Encoding': 'chunked',
          Accept: 'application/json, text/event-stream',
          Authorization: 'Bearer ' + token } }, function (answer) {
        answer.resume().on('end', function () {
          resolve(answer.statusCode);
        });
      });
      request.on('error', reject);
      request.write('{"jsonrpc":"2.0","id":1,"method":"tools/call",');
      request.end('"params":{"name":"look","arguments":{}}}');
    });
    job.check('1. so does one whose length the request does not say',
      function () {
        assert.strictEqual(unsaid, HttpStatus.OK);
        assert.strictEqual(tools.ran.length, chunks + 1);
      });

    await stops('2. a tool the policy does not permit', function () {
      return mcp.call('remove');
    }, HttpStatus.FORBIDDEN, 'access_denied');
    await stops('2. no token', function () {
      return client('').call('look');
    }, HttpStatus.UNAUTHORIZED, 'token_required');
    const person = await w.world.signIn();
    await stops('2. a token for something else', function () {
      return client(person).call('look');
    }, HttpStatus.UNAUTHORIZED, 'invalid_token');
    const call = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":' +
      '{"name":"look","arguments":{}}}';
    await stops('2. a batch', raw(token, '[' + call + ']'),
                HttpStatus.FORBIDDEN, 'request_refused');
    await stops('2. a call that names two tools', raw(token, call.replace(
      '"name":"look"', '"name":"look","name":"remove"')),
    HttpStatus.FORBIDDEN, 'request_refused');
    await stops('2. a body over the gateway\'s limit', raw(token,
      call.replace('{}', '{"at":"' + 'x'.repeat(OVER) + '"}')));

    const asks = await w.agent('asks', { approval: 'ciba' });
    const args = { invoice: 'inv-7', payee: 'Acme', amount: '125.00',
                  currency: 'EUR' };
    const paying = await w.approved(asks, 'pay', args);
    const payer = client(paying);
    await stops('3. a call that nobody approved says that it needs an ' +
      'approval', function () {
      return payer.call('look');
    }, HttpStatus.FORBIDDEN, 'approval_required');
    await calls('3. the approved call runs', payer, 'pay', args, paying);
    await stops('3. and does not run again', function () {
      return payer.call('pay', args);
    }, HttpStatus.FORBIDDEN, 'access_denied');

    const many = client(await w.approved(asks, 'pay', args));
    const before = tools.ran.length;
    const answers = await Promise.all(Array.from({ length: AT_ONCE },
      function () {
        return many.call('pay', args);
      }));
    job.check('3. approved again and called twenty times at once, it runs ' +
      'once', function () {
      assert.strictEqual(tools.ran.length, before + 1);
      assert.strictEqual(answers.filter(function (one) {
        return one.ok;
      }).length, 1);
      assert.ok(answers.every(function (one) {
        return one.ok || one.status === HttpStatus.FORBIDDEN;
      }), answers.map(function (one) {
        return one.status;
      }).join());
    });

    const second = client(token, 3001);
    await calls('4. the second port asks too', second, 'look', {}, token);
    await relay.stop();
    for (const what of ['', ', nor the time after']) {
      await stops('4. Iya-STS stopped: nothing gets through' + what,
                  function () {
                    return second.call('look');
                  });
    }
    await relay.start();
    await gateways.until(name + ' asks again', 60, async function () {
      return (await second.call('look')).ok;
    });
    await w.setting('authzen.extAuthz', false);
    await stops('4. turned off: nothing gets through', function () {
      return mcp.call('look');
    });
    await w.setting('authzen.extAuthz', true);
    await calls('4. and on again, it does', mcp, 'look', {}, token);

    await jobKit.admin(w.base, '/agent-delegations/revoke',
                       { id: free.delegation });
    await stops('5. a revoked delegation stops the next call', function () {
      return mcp.call('look');
    }, HttpStatus.UNAUTHORIZED, 'invalid_token');
    await holds(w, url);
    assert.ok(job.checks >= 27, 'only ' + job.checks + ' checks ran');
    await w.remove();
    log.debug('Leaving steps().');
  }

  // 6. A call that waits for a person.
  async function holds(w, url) {
    log.debug('Entering holds().');
    const held = await w.holding();
    const token = await w.free(held.agent);
    let id = 100;
    const send = async function (args, state, headers) {
      id += 1;
      const said = { 'MCP-Protocol-Version': WAITS_IN,
                     'Mcp-Method': 'tools/call', 'Mcp-Name': held.tool };
      const r = await fetch(url + PATH, { method: 'POST',
        headers: Object.assign({ 'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: 'Bearer ' + token }, headers || said),
        body: JSON.stringify({ jsonrpc: '2.0', id: id, method: 'tools/call',
          params: Object.assign({ name: held.tool, arguments: args,
            _meta: { 'io.modelcontextprotocol/protocolVersion': WAITS_IN,
              'io.modelcontextprotocol/clientCapabilities': {} } },
          state ? { requestState: state } : {}) }) });
      const text = await r.text();
      let json = {};
      try {
        json = JSON.parse(text);
      } catch (e) {
        log.debug('Caught in send(): ' + ((e && e.message) || e));
        // Not a message; `text` says what it was.
      }
      return { status: r.status, text: text, id: id,
               result: json.result || {} };
    };
    const waits = function (r) {
      assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
      assert.strictEqual(r.result.resultType, 'input_required',
                         r.text.slice(0, 300));
      assert.ok(r.result.requestState, r.text.slice(0, 300));
      assert.strictEqual(JSON.parse(r.text).id, r.id);
    };
    const refused = function (r, error) {
      assert.strictEqual(r.status, HttpStatus.FORBIDDEN,
                         r.text.slice(0, 300));
      assert.ok(r.text.indexOf(error) >= 0, r.text.slice(0, 300));
    };
    const args = { payee: 'Acme', amount: '40.00', currency: 'EUR',
                   invoice: 'inv-9' };
    const before = tools.ran.length;
    const seen = tools.seen.length;
    const old = await send(args, '', {});
    job.check('6. a client that does not say its version is refused as ' +
      'before', function () {
      refused(old, 'approval_required');
    });
    const first = await send(args);
    job.check('6. a call that needs a person waits, through the gateway',
      function () {
        waits(first);
      });
    const again = await send(args, first.result.requestState);
    const third = await send(args);
    const portal = await w.person();
    const rows = await portal.waiting();
    job.check('6. sent again it still waits, and the person has one request',
      function () {
        waits(again);
        waits(third);
        assert.strictEqual(rows.length, 1, JSON.stringify(rows));
        assert.strictEqual(rows[0].operation, held.tool);
        assert.strictEqual(rows[0].payee, 'Acme');
        assert.strictEqual(rows[0].amount, '40.00');
      });
    job.check('6. nothing of it has reached the server', function () {
      assert.strictEqual(tools.seen.length, seen);
    });
    await portal.answer(rows[0], 'approve');
    const other = await send(Object.assign({}, args, { amount: '41.00' }),
                             first.result.requestState);
    job.check('6. approved, and another amount does not run', function () {
      refused(other, 'not_approved');
      assert.strictEqual(tools.ran.length, before);
    });
    const many = await Promise.all(Array.from({ length: AT_ONCE },
      function () {
        return send(args, first.result.requestState);
      }));
    job.check('6. the same call sent twenty times at once runs once',
      function () {
        assert.strictEqual(tools.ran.length, before + 1, many.map(
          function (one) {
            return one.status + one.text.slice(0, 80);
          }).join());
        assert.deepStrictEqual(tools.ran[before].arguments, args);
        assert.strictEqual(tools.ran[before].tool, held.tool);
      });
    const next = await send(Object.assign({}, args, { invoice: 'inv-10' }));
    const two = await portal.waiting();
    job.check('6. another call is another request', function () {
      waits(next);
      assert.strictEqual(two.filter(function (one) {
        return one.state === 'pending';
      }).length, 1, JSON.stringify(two));
    });
    await portal.answer(two.filter(function (one) {
      return one.state === 'pending';
    })[0], 'deny');
    const denied = await send(Object.assign({}, args, { invoice: 'inv-10' }),
                              next.result.requestState);
    job.check('6. denied, it does not run', function () {
      refused(denied, 'not_approved');
      assert.strictEqual(tools.ran.length, before + 1);
    });
    log.debug('Leaving holds().');
  }

  try {
    if (!gateways.declines(name)) {
      await steps();
      jobLog.info(job.checks + ' checks passed. Test completed ' +
        'successfully.');
    }
  } catch (e) {
    jobLog.error((e && e.stack) || String(e));
    process.exitCode = 1;
  }
  if (relay) {
    await relay.stop();
  }
  if (tools) {
    await tools.close();
  }
  log.debug('Leaving play().');
}

module.exports = { play: play };
