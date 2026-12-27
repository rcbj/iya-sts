// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_introspection_nodes.js
//
// ===========================================================================
// INTROSPECTION ANSWERS THE SAME IN EVERY PROCESS (#3028; rcbj, 2026-12-23).
//
// Two node processes over one store. Each runs the whole protocol stack, the
// real persistence, change log and directory, and an http listener; the store
// is `cluster_lww_stores.js`'s database double, held by this process and
// reached over IPC, one statement at a time.
//
// One process issues an agent's token. A process introspects it, so it has
// read everything it rests on. The OTHER process then revokes the delegation,
// suspends the agent, or ends the execution session, and the first one has to
// answer `active: false`. Each way is tried in both directions: the process
// that issued the token is no better placed to know.
//
// AND A TOKEN MINTED WHILE ITS CLIENT BECOMES AN AGENT'S. One process records
// the client on the agent; the other has not heard of it and issues the client
// one more ordinary token. No process accepts it afterwards, nor the token the
// client held before, in either direction.
//
// AND WHAT THE CONSOLE SAYS BEFOREHAND: either process counts the token the
// other issued among those the client would lose, and revokes none by it.
//
// The reader applies the change log before it answers (`syncNow()`), which is
// what the cluster's read barrier does before any request
// (`cluster_barrier_throughput.js` holds that). So a red row here is a
// process that answered from something it kept.
// ===========================================================================

// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const childProcess = require('child_process');
const fs = require('fs');
const nodeCrypto = require('crypto');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'agent_introspection_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const ROLE = 'STS_TEST_AGENT_NODE';
const DEADLINE_MS = 240000;
const WAYS = ['revoke', 'suspend', 'terminate'];

// ---------------------------------------------------------------------------
// The store: what the double does not play, then the double.
// ---------------------------------------------------------------------------
function sharedStore() {
  log.debug('Entering sharedStore().');
  const db = require('./cluster_lww_stores').fakeDatabase();
  const keys = new Map();
  const secrets = new Map();
  const claims = new Set();
  const rows = function (list) {
    return { rows: list, rowCount: list.length };
  };
  const keyRow = function (realm) {
    return { realm: realm, material: keys.get(realm) };
  };
  const minted = function (row) {
    return Object.assign({ expires_at: null, key_sealed: '' }, row);
  };
  const own = function (text, p) {
    if (/^SELECT realm, material FROM sts_keys/.test(text)) {
      return rows(Array.from(keys.keys()).filter(function (realm) {
        return !/LIKE 'dek/.test(text) || realm.indexOf('dek:') === 0;
      }).map(keyRow));
    }
    if (/^SELECT material FROM sts_keys/.test(text)) {
      return rows(keys.has(p[0]) ? [keyRow(p[0])] : []);
    }
    if (/^(INSERT INTO|UPDATE) sts_keys/.test(text)) {
      if (/DO NOTHING/.test(text) && keys.has(p[0])) {
        return rows([]);
      }
      keys.set(p[0], p[1]);
      return { rows: [], rowCount: 1 };
    }
    if (/^DELETE FROM sts_keys/.test(text)) {
      return { rows: [], rowCount: keys.delete(p[0]) ? 1 : 0 };
    }
    if (/insert into "?sts_cluster_secrets/i.test(text)) {
      const at = /\(([^)]*)\)/.exec(text)[1].replace(/["\s]/g, '').split(',')
        .filter(function (column) {
          // The database's clock, so not a parameter.
          return column !== 'created_at';
        });
      const name = p[at.indexOf('name')];
      const first = !secrets.has(name);
      if (first) {
        secrets.set(name, { name: name, material: p[at.indexOf('material')],
                            created_by: 'node', created_at: Date.now() });
      }
      return { rows: [], rowCount: first ? 1 : 0 };
    }
    if (/from "?sts_cluster_secrets/i.test(text)) {
      return rows(secrets.has(p[0]) ? [secrets.get(p[0])] : []);
    }
    if (/^SELECT name FROM sts_cluster_locks WHERE name = ANY/.test(text)) {
      return rows(p[0].map(function (name) {
        return { name: name };
      }));
    }
    // Neither node goes while this runs, so a claim is held by its first
    // claimant and every fence finds its own.
    if (/INSERT INTO sts_cluster_claims/.test(text)) {
      const key = [p[0], p[1], p[2]].join('\n');
      const taken = claims.has(key);
      claims.add(key);
      return rows(taken ? [] : [{ claimed_at: Date.now(),
                                  expires_at: Date.now() + 60000 }]);
    }
    if (/^(SELECT 1 FROM|UPDATE) sts_cluster_(claims|locks|nodes)/
          .test(text)) {
      return rows([{ held: 1 }]);
    }
    if (/^(INSERT INTO|UPDATE) sts_used_assertions/.test(text)) {
      return rows([{ key: p[1] }]);
    }
    if (/FROM sts_minted m JOIN \(VALUES/.test(text)) {
      const found = [];
      for (let i = 0; i + 2 < p.length; i += 3) {
        const row = Array.from(db.minted.values()).find(function (one) {
          return one.handle === p[i] && one.realm === p[i + 1] &&
            one.key === p[i + 2];
        });
        if (row) {
          found.push(row);
        }
      }
      return rows(found);
    }
    if (/^SELECT handle, realm, key, body, .* FROM sts_minted (WHERE |$)/
          .test(text) && !/WHERE handle = \$1 AND realm/.test(text)) {
      return rows(Array.from(db.minted.values()).map(minted));
    }
    return null;
  };
  log.debug('Leaving sharedStore().');
  return {
    query: function (sql, params) {
      const text = String(sql).replace(/^\s*\/\*.*?\*\//, '')
        .replace(/\s+/g, ' ').trim();
      const answer = own(text, params || []);
      // The double reads a minted flush from a query config.
      return answer ? Promise.resolve(answer) : db.query(
        /^\/\* sts:minted-flush/.test(sql) ? { text: sql, values: params }
          : sql, params);
    }
  };
}

// ---------------------------------------------------------------------------
// One node: a child of this file.
// ---------------------------------------------------------------------------
async function nodeMain() {
  log.debug('Entering nodeMain().');
  const waiting = new Map();
  const orders = [];
  let wake = null;
  let next = 1;
  process.on('message', function (message) {
    if (message.answer) {
      const one = waiting.get(message.id);
      waiting.delete(message.id);
      if (message.error) {
        one.reject(new Error(message.error));
      } else {
        one.resolve(message.value);
      }
      return;
    }
    orders.push(message);
    if (wake) {
      wake();
    }
  });
  let deaf = false;
  const query = function (sql, params) {
    const asked = typeof sql === 'object' ? sql.text : String(sql);
    if (deaf && /^\s*(\/\*.*?\*\/\s*)?select\b[^]*\bsts_changes\b/i
      .test(asked) && !/max\(|exists/i.test(asked)) {
      return Promise.resolve({ rows: [], rowCount: 0 });
    }
    return new Promise(function (resolve, reject) {
      const id = next;
      next += 1;
      waiting.set(id, { resolve: resolve, reject: reject });
      process.send({ query: true, id: id,
                     sql: typeof sql === 'object' ? sql.text : String(sql),
                     params: params || (sql && sql.values) || [] });
    });
  };
  function Client() {}
  function Pool() {}
  const done = function () {
    return Promise.resolve();
  };
  [Client, Pool].forEach(function (type) {
    Object.assign(type.prototype, { query: query, on: function () {},
      release: function () {}, removeListener: function () {}, end: done });
  });
  Client.prototype.connect = done;
  Pool.prototype.connect = function () {
    return Promise.resolve(new Client());
  };
  require('./tools/store_double').install({ Pool: Pool, Client: Client });

  // No synchronous reads over a connection of their own, as on MariaDB.
  const postgres = require('../persistence/persistence_postgres');
  const create = postgres.create;
  postgres.create = function () {
    const driver = create.apply(postgres, arguments);
    delete driver.bridgeConnection;
    return driver;
  };

  require('../common/protocol_stack');
  await require('../common/service_state').start({});
  const persistence = require('../persistence/persistence');
  const minted = require('../persistence/persistence_minted');
  const server = require('http').createServer(require('../common/app'));
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  const base = 'http://127.0.0.1:' + server.address().port;
  const post = async function (where, form) {
    const r = await fetch(base + where, { method: 'POST',
      headers: { Accept: 'application/json' },
      body: new URLSearchParams(form) });
    const text = await r.text();
    try {
      return JSON.parse(text);
    } catch (e) {
      throw new Error(where + ' answered ' + r.status + ' ' +
                      text.slice(0, 300), { cause: e });
    }
  };
  const written = async function () {
    await minted.flush();
    await persistence.flush();
  };
  const acts = {
    make: function (order) {
      return issueFor(order.ways, base, post);
    },
    read: async function (order) {
      await persistence.syncNow();
      const answer = await post('/oauth2/introspect',
                                { token: order.token });
      return answer.active;
    },
    revoke: function (order) {
      return require('../common/agent_delegations')
        .revoke(order.relationship);
    },
    suspend: function (order) {
      return require('../common/agents').act('suspend', { id: order.agent },
                                             'ain');
    },
    terminate: function (order) {
      return require('../common/agent_sessions').terminate(order.session);
    },
    bind: function (order) {
      return require('../common/agents').act('issueCredential', {
        id: order.agent, kind: 'oauth-client', ref: order.client }, 'ain');
    },
    count: async function (order) {
      await persistence.syncNow();
      const said = await require('../common/agents').clientTokensAtStake(
        { id: order.agent, ref: order.client }, 'ain');
      return [said.ok, said.tokens, said.people, said.more].join(' ');
    },
    // From here on nothing the other process writes is heard of.
    deafen: function () {
      deaf = true;
      return { ok: true };
    },
    mint: async function (order) {
      const got = await post('/oauth2/token', { client_id: order.client,
        client_secret: 'secret-' + order.client,
        grant_type: 'client_credentials' });
      deaf = false;
      return got.access_token || JSON.stringify(got);
    }
  };
  await written();
  process.send({ ready: true, minted: minted.enabled() });
  for (;;) {
    while (!orders.length) {
      await new Promise(function (resolve) {
        wake = resolve;
      });
    }
    const order = orders.shift();
    if (['make', 'read', 'mint', 'count'].indexOf(order.act) >= 0) {
      process.send({ result: await acts[order.act](order) });
    } else {
      // What the other process changed is here before this one changes it.
      await persistence.syncNow();
      const said = await acts[order.act](order);
      await written();
      process.send({ result: !!(said && said.ok === true),
                     detail: JSON.stringify(said).slice(0, 300) });
    }
    if (order.act === 'make' || order.act === 'mint') {
      await written();
      process.send({ result: true });
    }
  }
}

// A token per way, each an agent's own: an ordinary client is given a token
// for the person, on an RFC 7523 assertion, and the agent's exchanges it.
async function issueFor(ways, base, post) {
  log.debug('Entering issueFor().');
  const ldap = require('../ldap/ldap_server');
  const applications = require('../common/applications');
  const agents = require('../common/agents');
  const delegations = require('../common/agent_delegations');
  const hosts = require('../common/agent_hosts');
  const issuer = 'urn:test:ain';
  const audience = 'https://api.example/ain';
  const grant = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
  const pair = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                            { kid: 'ain', alg: 'RS256', use: 'sig' });
  const person = ldap.createUser('ain-alice', { invent: false, attributes: {
    cn: 'ain-alice', givenName: 'A', sn: 'Nodes',
    mail: 'ain-alice@example.test' } }).dn;
  const must = function (what, answer) {
    if (!answer || answer.ok !== true) {
      throw new Error(what + ': ' + JSON.stringify(answer).slice(0, 400));
    }
    return answer;
  };
  must('the issuer', applications.createApplication({ identifier:
    'ain-issuer', protocols: ['oauth2'], fields: {
    oauthClientId: ['ain-issuer'], oauthAssertionIssuer: issuer,
    oauthJwks: JSON.stringify({ keys: [jwk] }) } }));
  must('the API', applications.createApplication({ identifier: 'ain-api',
    protocols: ['oauth2'], fields: { oauthClientId: ['ain-api'],
                                     oauthAudience: [audience] } }));
  const part = function (value) {
    return Buffer.from(JSON.stringify(value)).toString('base64url');
  };
  const exchange = 'urn:ietf:params:oauth:grant-type:token-exchange';
  const clientOf = function (client, type) {
    must('a client', applications.createApplication({ identifier: client,
      protocols: ['oauth2'], fields: { oauthClientId: [client],
        oauthClientSecret: 'secret-' + client,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthAllowedScope: ['ain.read'], oauthGrantType: [type] } }));
  };
  const asked = async function (client, form) {
    const got = await post('/oauth2/token', Object.assign({
      client_id: client, client_secret: 'secret-' + client,
      resource: audience, scope: 'ain.read' }, form));
    if (!got.access_token) {
      throw new Error('no token: ' + JSON.stringify(got));
    }
    return got.access_token;
  };
  clientOf('ain-web', grant);
  const out = [];
  for (let i = 0; i < ways.length; i += 1) {
    const client = 'ain-client-' + i;
    clientOf(client, exchange);
    const id = must('an agent', agents.act('create', { owner: 'ain-alice',
      sponsor: 'ain-alice', purpose: 'node ' + i }, 'ain')).agent.id;
    must('its start', agents.act('activate', { id: id }, 'ain'));
    must('its client', await agents.act('issueCredential', { id: id,
      kind: 'oauth-client', ref: client }, 'ain'));
    must('its host', hosts.create({ administrator: true, name: 'ain',
      realm: 'example' }, { displayName: 'host ' + i, owners: [person],
                            clientId: client }));
    must('its delegation', delegations.grant({ delegator: person,
      delegate: 'urn:uuid:' + id, sponsor: person,
      operations: ['read'], scopes: ['ain.read'],
      heldScopes: ['ain.read'], audiences: [audience],
      resources: [audience], expiresAt: '2099-01-01T00:00:00Z' }));
    const now = Math.floor(Date.now() / 1000);
    const signed = part({ alg: 'RS256', typ: 'JWT', kid: 'ain' }) + '.' +
      part({ iss: issuer, sub: 'ain-alice', aud: base + '/oauth2/token',
             iat: now, exp: now + 120, scope: 'ain.read', jti: 'ain-' + i });
    const theirs = await asked('ain-web', { grant_type: grant,
      assertion: signed + '.' + nodeCrypto.sign('sha256',
        Buffer.from(signed), pair.privateKey).toString('base64url') });
    const token = await asked(client, { grant_type: exchange,
      subject_token: theirs,
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token' });
    const claims = JSON.parse(Buffer.from(token.split('.')[1],
                                          'base64url').toString('utf8'));
    out.push({ way: ways[i], token: token, agent: id,
               relationship: claims.relationshipId,
               session: claims.sessionId });
  }
  for (const client of ['ain-late-A', 'ain-late-B']) {
    clientOf(client, 'client_credentials');
    const id = must('an agent', agents.act('create', { owner: 'ain-alice',
      sponsor: 'ain-alice', purpose: client }, 'ain')).agent.id;
    must('its start', agents.act('activate', { id: id }, 'ain'));
    out.push({ way: 'bind', client: client, agent: id,
      token: (await post('/oauth2/token', { client_id: client,
        client_secret: 'secret-' + client,
        grant_type: 'client_credentials' })).access_token });
  }
  log.debug('Leaving issueFor().');
  return out;
}

// ---------------------------------------------------------------------------
// The parent: the store, and the two nodes in order.
// ---------------------------------------------------------------------------
function startNode(store, env) {
  log.debug('Entering startNode().');
  const child = childProcess.fork(__filename, [], { cwd: ROOT, env: env,
    silent: true, serialization: 'advanced' });
  const heard = [];
  let waiter = null;
  let problem = '';
  let stderr = '';
  const settle = function () {
    if (waiter && (heard.length || problem)) {
      const one = waiter;
      waiter = null;
      if (heard.length) {
        one.resolve(heard.shift());
      } else {
        one.reject(new Error(problem));
      }
    }
  };
  child.stdout.on('data', function (chunk) {
    stderr = (stderr + chunk).slice(-3000);
  });
  child.stderr.on('data', function (chunk) {
    stderr = (stderr + chunk).slice(-3000);
  });
  child.on('message', function (message) {
    if (!message.query) {
      heard.push(message);
      settle();
      return;
    }
    store.query(message.sql, message.params).then(function (value) {
      return { answer: true, id: message.id,
               value: { rows: value.rows, rowCount: value.rowCount } };
    }, function (e) {
      return { answer: true, id: message.id,
               error: String((e && e.message) || e) };
    }).then(function (reply) {
      if (child.connected) {
        // The node may be stopped with a statement of its own under way.
        child.send(reply, function (e) {
          log.debug('Sent in startNode(): ' + ((e && e.message) || 'ok'));
        });
      }
    });
  });
  child.on('close', function (code, signal) {
    problem = 'the node exited ' + code + ' ' + signal + ': ' + stderr;
    settle();
  });
  log.debug('Leaving startNode().');
  return {
    child: child,
    heard: function () {
      return new Promise(function (resolve, reject) {
        waiter = { resolve: resolve, reject: reject };
        settle();
      });
    },
    ask: function (order) {
      child.send(order);
      return this.heard();
    }
  };
}

async function drive(t, nodes, store, env) {
  log.debug('Entering drive().');
  // The second starts once the first has written its keys and its directory.
  for (const name of ['A', 'B']) {
    nodes[name] = startNode(store,
      Object.assign({}, env, { STS_CLUSTER_NODE_NAME: 'ain-' + name }));
    const ready = await nodes[name].heard();
    t.check(ready.ready === true && ready.minted === true,
            'node ' + name + ' runs over the shared store',
            JSON.stringify(ready));
  }
  const made = (await nodes.A.ask({ act: 'make',
    ways: WAYS.concat(WAYS) })).result;
  await nodes.A.heard();
  const late = made.splice(2 * WAYS.length);
  for (let i = 0; i < made.length; i += 1) {
    const one = made[i];
    const reader = i < WAYS.length ? 'B' : 'A';
    const other = reader === 'B' ? 'A' : 'B';
    const before = await nodes[reader].ask({ act: 'read',
                                             token: one.token });
    const again = await nodes[reader].ask({ act: 'read', token: one.token });
    const acted = await nodes[other].ask(Object.assign({}, one,
                                                       { act: one.way }));
    const after = await nodes[reader].ask({ act: 'read', token: one.token });
    const there = await nodes[other].ask({ act: 'read', token: one.token });
    t.check(before.result === true && again.result === true &&
            acted.result === true && after.result === false,
            one.way + ' in node ' + other + ' is inactive in node ' + reader +
            ', which had read the token',
            JSON.stringify([before, again, acted, after]));
    t.check(there.result === false, one.way + ' in node ' + other +
            ' is inactive there', JSON.stringify(there));
  }
  for (const one of late) {
    const minter = late.indexOf(one) ? 'A' : 'B';
    const binder = minter === 'B' ? 'A' : 'B';
    const read = function (name, token) {
      return nodes[name].ask({ act: 'read', token: token });
    };
    const counted = [];
    for (const name of ['A', 'B']) {
      counted.push((await nodes[name].ask(Object.assign({}, one,
        { act: 'count' }))).result);
    }
    t.check(counted.every(function (said) {
      return said === 'true 1 0 false';
    }), 'both nodes count the one token ' + one.client + ' holds',
            JSON.stringify(counted));
    const before = [await read(minter, one.token),
                    await read(binder, one.token)];
    await nodes[minter].ask({ act: 'deafen' });
    const bound = await nodes[binder].ask(Object.assign({}, one,
                                                        { act: 'bind' }));
    const second = (await nodes[minter].ask({ act: 'mint',
      client: one.client })).result;
    await nodes[minter].heard();
    const claims = second.split('.').length === 3 ? JSON.parse(
      Buffer.from(second.split('.')[1], 'base64url').toString('utf8')) : {};
    t.check(bound.result === true && claims.client_id === one.client &&
            !claims.sts_agent, 'node ' + minter + ' issued an ordinary ' +
            'token while node ' + binder + ' made the client an agent\'s',
            JSON.stringify([bound.result, claims]));
    const after = [await read(minter, one.token),
                   await read(binder, one.token),
                   await read(minter, second), await read(binder, second)];
    t.check(before.every(function (r) {
      return r.result === true;
    }) && after.every(function (r) {
      return r.result === false;
    }), 'and neither it nor the earlier one is active in any node (' +
      binder + ' bound)', JSON.stringify([before, after]));
  }
  log.debug('Leaving drive().');
}

async function run(t) {
  log.debug('Entering run().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-agent-nodes-'));
  const kek = path.join(dir, 'kek');
  fs.writeFileSync(kek, nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  Object.assign(env, { LOG_LEVEL: 'error', STS_LOG_LEVEL: 'error',
    STS_PERSISTENCE_MODE: 'postgres', STS_PERSISTENCE_COORDINATE: 'true',
    STS_PERSISTENCE_MINTED: 'true', STS_KEYS_SOURCE: 'persisted',
    STS_KEYS_KEK_PROVIDER: 'file', STS_KEYS_KEK_FILE: kek,
    STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true',
    // Everything whole in memory: the double answers no synchronous read.
    LDAP_WORKER_DIRECTORY: 'memory', STS_AUTHN_SESSION_WINDOW: 'off',
    // Several processes answer one address: what they mint is shared. No
    // request here is on the path, so each node answers its own.
    STS_WORKERS_REQUEST_COUNT: '1', STS_WORKERS_DISPATCH: '/not-a-path' });
  env[ROLE] = '1';
  const nodes = {};
  let timer = null;
  try {
    await Promise.race([drive(t, nodes, sharedStore(), env),
      new Promise(function (_resolve, reject) {
        timer = setTimeout(function () {
          reject(new Error('the nodes did not finish'));
        }, DEADLINE_MS);
      })]);
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
    t.bad('the two nodes ran to the end', (e && e.stack) || String(e));
  } finally {
    clearTimeout(timer);
    Object.keys(nodes).forEach(function (name) {
      nodes[name].child.kill('SIGKILL');
    });
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_introspection_nodes',
  describe: 'An agent\'s token ended in one process is inactive in every ' +
            'other, whatever that one had read (#3028)',
  run: require('./tools/operation_classes').during('read=read',
    run)
};

if (require.main === module && process.env[ROLE]) {
  nodeMain().catch(function (e) {
    log.debug('Caught in nodeMain(): ' + ((e && e.message) || e));
    process.stderr.write((e && e.stack) || String(e));
    process.exit(3);
  });
}
