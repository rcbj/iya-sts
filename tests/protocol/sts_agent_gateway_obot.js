// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gateway_obot.js
//
// ===========================================================================
// OBOT IN FRONT OF THE TOOLS, AND THIS SERVICE BEHIND IT (#3028, section
// 19). The container is the project's own image, unmodified, set up here
// through its own management API.
//
// WHAT IT CAN DO SHAPES THE JOB. It exchanges no token and does not take
// this realm's token at its own door: an agent presents a key Obot made for
// it. For each tool server it sends one person to the realm, holds the
// access token issued to IT, an agent that person delegated to, and uses it
// for every caller it lets in. So the chain a tool sees has one agent in it.
// It asks no policy decision point, so the tool servers ask the realm.
//
// IT WILL NOT START WITHOUT A CONTAINER RUNTIME, which it needs only for the
// tool servers it runs itself, and this job has none of those. It is given
// an address in this process that says there are no containers and refuses
// to make one, never the host's own runtime. The job holds that it asked for
// none.
//
// 1. Nobody without the agent's key gets in.
// 2. Before the person signed in at the realm, the agent gets nothing.
// 3. What the agent sees and what it may call are two answers of the
//    realm's.
// 4. The tool gets the token issued for it, with the person and the gateway
//    in it. The agent's key and the client's secret reach no tool.
// 5. A denied tool does not run.
// 6. A hold stops the next call; so does a revoked delegation.
// 7. Where the realm cannot be asked, by the gateway or by the tool, nothing
//    runs.
//
// `local: true`. The realm is removed when the job passed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const http = require('http');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const jobKit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const gateways = require('./agent_gateway_kit.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_gateway_obot',
  level: process.env.LOG_LEVEL || 'info' });

const NAME = 'obot';
const ROOT = chain.serviceBase();
const job = jobKit.counter(log);
const w = { entries: {}, components: {} };

function secret() {
  log.debug('Entering secret().');
  log.debug('Leaving secret().');
  return crypto.randomBytes(24).toString('hex');
}

/**
 * A container runtime with no containers in it, in the few answers Obot asks
 * for as it starts. Anything else is refused and kept in `asked`.
 *
 * @returns {Promise<object>} `{ port, asked, close }`
 */
async function noContainers() {
  log.debug('Entering noContainers().');
  const asked = [];
  const listener = http.createServer(function (req, res) {
    const path = req.url.replace(/^\/v[0-9.]+/, '').replace(/\?.*$/, '');
    const json = { 'Content-Type': 'application/json' };
    if (path === '/_ping') {
      res.writeHead(HttpStatus.OK, { 'Api-Version': '1.47' });
      res.end();
    } else if (path === '/containers/json' && req.method === 'GET') {
      res.writeHead(HttpStatus.OK, json);
      res.end('[]');
    } else if (path === '/events' && req.method === 'GET') {
      // A stream on which nothing ever happens.
      res.writeHead(HttpStatus.OK, json);
      res.flushHeaders();
    } else {
      if (req.method !== 'GET') {
        asked.push(req.method + ' ' + path);
      }
      res.writeHead(HttpStatus.NOT_FOUND, json);
      res.end('{"message":"there are no containers here"}');
    }
  });
  await new Promise(function (resolve, reject) {
    listener.once('error', reject);
    listener.listen(0, '0.0.0.0', resolve);
  });
  log.debug('Leaving noContainers().');
  return { port: listener.address().port, asked: asked,
    close: function () {
      listener.closeAllConnections();
      listener.close();
    } };
}

function browser() {
  log.debug('Entering browser().');
  log.debug('Leaving browser().');
  return { Authorization: 'Bearer ' + w.token };
}

function manage(method, path, body) {
  log.debug('Entering manage(). ' + path);
  log.debug('Leaving manage().');
  return jobKit.call(method, gateways.gatewayUrl(NAME) + path, body,
                     browser());
}

// Its own controllers write the same records, and a change that met one of
// theirs is answered 409 with "please try again".
async function managed(method, path, body) {
  log.debug('Entering managed(). ' + path);
  let r = await manage(method, path, body);
  for (let i = 0; i < 20 && r.status === HttpStatus.CONFLICT &&
       /try again/.test(r.text); i += 1) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 250);
    });
    r = await manage(method, path, body);
  }
  assert.ok(r.status >= HttpStatus.OK &&
    r.status < HttpStatus.MULTIPLE_CHOICES, method + ' ' + path + ': ' +
    r.status + ' ' + r.text.slice(0, 500));
  log.debug('Leaving managed().');
  return r.json;
}

async function setUp() {
  log.debug('Entering setUp().');
  w.token = secret();
  w.runtime = await noContainers();
  await gateways.realm(ROOT, w, { tag: 'ob', direct: true, asks: true,
    byAddress: true, gatewayFields: {
      oauthRedirectUri: [gateways.gatewayUrl(NAME) + '/oauth/mcp/callback'],
      oauthGrantType: ['authorization_code'], oauthResponseType: ['code'] } });
  gateways.place(NAME, 'ca.pem', await serviceTrust.serviceRoot(ROOT));
  gateways.start(NAME, {
    SSL_CERT_FILE: '/gateway/ca.pem',
    GATEWAY_STATE: '/data',
    OBOT_SERVER_HOSTNAME: gateways.gatewayUrl(NAME),
    OBOT_SERVER_ENABLE_AUTHENTICATION: 'true',
    OBOT_BOOTSTRAP_TOKEN: w.token,
    OBOT_SERVER_AIRGAP: 'true',
    OBOT_SERVER_DISALLOW_PRIVATE_IPMCP: 'false',
    OBOT_DEFAULT_SKILL_REPO_URL: '',
    DOCKER_HOST: 'tcp://' + gateways.here() + ':' + w.runtime.port });
  await gateways.until('obot answers its administrator', 300,
    async function () {
      return (await manage('GET', '/api/mcp-catalogs/default')).status ===
        HttpStatus.OK;
    });

  const agent = await managed('POST', '/api/agents',
                              { displayName: 'worker' });
  w.key = (await managed('POST', '/api/agents/' + agent.id + '/api-keys',
    { name: 'worker', mcpServerIds: ['*'] })).key;
  for (const server of ['docs', 'calendar']) {
    w.entries[server] = (await managed('POST',
      '/api/mcp-catalogs/default/entries', { name: server,
        description: 'The ' + server + ' tools.', runtime: 'remote',
        remoteConfig: { fixedURL: w.tools.url(server),
                        staticOAuthRequired: true } })).id;
    // A 409 on the entry can come after the credentials were stored, so what
    // decides is whether they are there, and not one answer.
    const at = '/api/mcp-catalogs/default/entries/' + w.entries[server] +
      '/oauth-credentials';
    await gateways.until('obot holds its client for ' + server, 30,
      async function () {
        const r = await manage('POST', at, {
          clientID: w.realm.clients.gateway,
          clientSecret: w.realm.secrets[w.realm.clients.gateway] });
        if (r.status >= HttpStatus.MULTIPLE_CHOICES) {
          await manage('DELETE', at);
        }
        return r.status < HttpStatus.MULTIPLE_CHOICES;
      });
  }
  const wanted = { displayName: 'tools',
    components: ['docs', 'calendar'].map(function (server) {
      return { name: server, mcpCatalogID: 'default',
        mcpServerCatalogEntryID: w.entries[server],
        toolPrefix: server + '_' };
    }),
    profiles: [{ name: 'agents', subjects: [{ type: 'agent',
                                              id: agent.id }],
    vmcpPermissions: { allowAllComponents: true } }] };
  // Its controllers note on the entry, a moment later, that the client is
  // there. Until then it refuses the entry with these words.
  const made = await gateways.until('obot takes both entries', 60,
    async function () {
      const r = await manage('POST', '/api/vmcps', wanted);
      assert.ok(r.status < HttpStatus.MULTIPLE_CHOICES ||
        /requires administrator OAuth configuration/.test(r.text),
      r.status + ' ' + r.text.slice(0, 300));
      return r.status < HttpStatus.MULTIPLE_CHOICES ? r.json : null;
    });
  made.components.forEach(function (one) {
    w.components[one.name] = '/api/vmcps/' + made.id + '/components/' +
      one.id + '/preconfigured-oauth';
  });
  w.url = gateways.gatewayUrl(NAME) + '/mcp-connect/' + made.id;
  w.mcp = gateways.mcp(w.url, { Authorization: 'Bearer ' + w.key });
  log.debug('Leaving setUp().');
}

async function doors() {
  log.debug('Entering doors().');
  for (const one of [['no key', {}], ['a key it did not make',
    { Authorization: 'Bearer ' + w.key.slice(0, -8) + 'AAAAAAAA' }]]) {
    const opened = await gateways.mcp(w.url, one[1]).open();
    job.check('1. ' + one[0] + ' does not get in', function () {
      assert.strictEqual(opened.status, HttpStatus.UNAUTHORIZED,
                         opened.text.slice(0, 300));
    });
  }
  await closed('2. before a person signed in, the agent is refused');
  log.debug('Leaving doors().');
}

// The agent is refused, and no tool server is given anything for it.
async function closed(what) {
  log.debug('Entering closed(). ' + what);
  const seen = w.tools.seen.length;
  const opened = await w.mcp.open();
  job.check(what, function () {
    assert.strictEqual(opened.status, HttpStatus.CONFLICT,
                       opened.text.slice(0, 300));
    assert.strictEqual(opened.json.result, undefined);
    assert.ok(w.tools.seen.slice(seen).every(function (row) {
      return row.why === 'no-token';
    }), 'a tool server was given something');
  });
  log.debug('Leaving closed().');
}

// The person signs in at the realm for one tool server.
async function connect(server) {
  log.debug('Entering connect(). ' + server);
  const begun = await managed('POST', w.components[server], {});
  const asked = new URL(begun.authURL);
  job.check('2. it asks the realm for a token for ' + server + ' alone, ' +
    'with PKCE', function () {
    assert.strictEqual(asked.searchParams.get('resource'),
                       w.realm.server(server).audience);
    assert.strictEqual(asked.searchParams.get('code_challenge_method'),
                       'S256');
  });
  const landed = await w.realm.visit(begun.authURL, browser());
  const state = await managed('GET', w.components[server]);
  job.check('2. and holds what the realm issued for ' + server,
    function () {
      assert.strictEqual(state.state, 'authorized', landed.callback.search +
        ' ' + landed.status + ' ' + landed.text.slice(0, 300));
    });
  log.debug('Leaving connect().');
}

async function refused(what, name) {
  log.debug('Entering refused(). ' + what);
  const before = w.tools.ran.length;
  const r = await w.mcp.call(name);
  job.check(what, function () {
    assert.ok(!r.ok, r.status + ' ' + r.text.slice(0, 300));
    assert.strictEqual(w.tools.ran.length, before, 'the tool ran');
  });
  log.debug('Leaving refused().');
}

async function runs(what, name) {
  log.debug('Entering runs(). ' + what);
  const before = w.tools.ran.length;
  const r = await w.mcp.call(name, { text: 'hello' });
  job.check(what, function () {
    assert.ok(r.ok, r.status + ' ' + r.text.slice(0, 400));
    assert.strictEqual(w.tools.ran.length, before + 1);
    assert.strictEqual(w.tools.ran[before].tool, name.split('_')[1]);
    gateways.carries(w.realm, w.tools.ran[before], null);
  });
  log.debug('Leaving runs().');
}

async function using() {
  log.debug('Entering using().');
  await connect('docs');
  await connect('calendar');
  await w.mcp.open();
  const listed = await w.mcp.list();
  job.check('3. the agent sees what the realm lets the gateway see',
    function () {
      assert.deepStrictEqual(listed.names, ['calendar_book', 'docs_publish',
        'docs_search'], listed.text.slice(0, 600));
    });
  await runs('4. a permitted tool gets the token issued for it',
             'docs_search');
  await runs('4. and the other server\'s gets another', 'calendar_book');
  await refused('5. a tool the agent saw is not run when the realm says no',
                'docs_publish');
  await refused('5. nor is one it was not shown', 'docs_purge');
  log.debug('Leaving using().');
}

async function stopped() {
  log.debug('Entering stopped().');
  // Both tool servers were called, one of them at least twice.
  await runs('4. a second call goes through', 'docs_search');
  const held = await gateways.sessions(w.realm, w.tools.ran);
  job.check('4. the calls to a tool server stay in one execution session',
    function () {
      assert.strictEqual(held, 2);
    });
  w.tools.unreachable(true);
  await refused('7. a tool that cannot ask the realm runs nothing',
                'docs_search');
  w.tools.unreachable(false);
  const hold = await jobKit.hold(w.realm.base, w.realm.dn,
                                 w.realm.agents.gateway.host);
  await refused('6. a hold stops the next call', 'docs_search');
  await jobKit.admin(w.realm.base, '/agent-holds/restore',
                     { holdId: hold });
  await jobKit.admin(w.realm.base, '/agent-delegations/revoke',
                     { id: w.realm.agents.gateway.delegation });
  await refused('6. a revoked delegation stops the next call',
                'docs_search');

  // The gateway has to go to the realm again, where nothing answers.
  const away = new URL(w.realm.metadata.issuer);
  away.port = '9';
  await managed('DELETE', w.components.calendar);
  w.tools.elsewhere(away.toString());
  const begun = await manage('POST', w.components.calendar, {});
  job.check('7. a gateway that cannot reach the realm starts no sign-in',
    function () {
      assert.ok(begun.status >= HttpStatus.BAD_REQUEST && !begun.json.authURL,
                begun.status + ' ' + begun.text.slice(0, 300));
    });
  await closed('7. and refuses the agent');
  log.debug('Leaving stopped().');
}

gateways.play(NAME, log, w, async function () {
  try {
    await setUp();
    await doors();
    await using();
    await stopped();
    job.check('4. neither a key nor a secret reached a tool', function () {
      gateways.kept(w.tools, { 'the agent\'s key': w.key,
        'the administrator\'s token': w.token,
        'the gateway\'s secret':
          w.realm.secrets[w.realm.clients.gateway] });
    });
    job.check('it asked for no container', function () {
      assert.deepStrictEqual(w.runtime.asked, []);
    });
  } finally {
    if (w.runtime) {
      w.runtime.close();
    }
  }
  assert.ok(job.checks >= 20, 'only ' + job.checks + ' checks ran');
  return job.checks;
});
