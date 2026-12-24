// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_session_doors.js
//
// ===========================================================================
// EVERY DOOR THAT ANSWERS AN EXECUTION SESSION ANSWERS A WHOLE ONE (#3028).
//
// `AgentSessionView` is the model of three modules' answers, and a member
// was added to it that one of them filled in. The other two answered 500 for
// an agent or a delegation that had a session (STS-API-0139), and every test
// passed, because none asked them about one that had.
//
// The operations are read from the published document, which writes the model
// out wherever it is used: each whose 200 model holds what
// `openAgentSession`'s calls `session`, however deep. Each has to have a row in
// `CALLS`, so a door added later fails here until it is asked too. Its
// answer, about an agent with an open session, is held to the document with
// the validator the service runs (`ResponseModels.problemOf()`), and has to
// have the session in it: an answer with none would pass any model.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const HttpStatus = require('../common/http_status');
const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'agent_session_doors',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const AUDIENCE = 'https://ledger.example/api';

// What each door is sent, over the fixture. One that answers two ways has a
// row for each. The last is the one that ends the session.
const CALLS = [
  ['getAgents', (w) => ({ agent: w.id })],
  ['getAgentDelegation', (w) => ({ relationship: w.delegation })],
  ['getAgentSessions', () => ({})],
  ['getAgentSessions', (w) => ({ session: w.session })],
  ['openAgentSession', (w) => ({ agentId: w.urn,
    delegationId: w.delegation, audience: AUDIENCE })],
  ['terminateAgentSession', (w) => ({ id: w.session })]
];

// Whether a schema reaches the view. Called for every node of a document:
// no Entering/Leaving pair, which would drown the log.
function reaches(doc, node, view, seen) {
  if (!node || typeof node !== 'object') {
    return false;
  }
  if (node.type === 'object' && JSON.stringify(node) === view) {
    return true;
  }
  if (typeof node.$ref === 'string') {
    if (seen.has(node.$ref)) {
      return false;
    }
    seen.add(node.$ref);
    return reaches(doc, node.$ref.slice(2).split('/').reduce(
      (at, key) => (at || {})[key], doc), view, seen);
  }
  return Object.keys(node).some((key) => reaches(doc, node[key], view,
    seen));
}

function operations(doc) {
  log.debug('Entering operations().');
  const out = [];
  const view = JSON.stringify(doc.paths['/admin-api/agent-sessions/open']
    .post.responses['200'].content['application/json'].schema.properties
    .session);
  Object.keys(doc.paths).forEach(function (path) {
    Object.keys(doc.paths[path]).forEach(function (method) {
      const op = doc.paths[path][method];
      if (reaches(doc, ((op || {}).responses || {})['200'], view,
                  new Set())) {
        out.push({ id: op.operationId, method: method.toUpperCase(),
                   path: path });
      }
    });
  });
  log.debug('Leaving operations(). ' + out.length);
  return out;
}

function fixture() {
  log.debug('Entering fixture().');
  const ldap = require('../ldap/ldap_server');
  const agents = require('../common/agents');
  const name = 'asd-' + STAMP;
  const person = ldap.createUser(name, { invent: false, attributes: {
    cn: name, givenName: 'Asd', sn: 'Person',
    mail: name + '@example.test' } });
  const made = agents.act('create', { owner: name, sponsor: name,
    purpose: 'answers', displayName: 'Clerk' }, ADMIN);
  const id = made.ok ? made.agent.id : '';
  agents.act('activate', { id: id }, ADMIN);
  const urn = 'urn:uuid:' + id;
  const granted = require('../common/agent_delegations').grant({
    delegator: String((person && person.dn) || ''), delegate: urn,
    sponsor: String((person && person.dn) || ''), scopes: ['ledger.read'],
    heldScopes: ['ledger.read'], audiences: [AUDIENCE],
    expiresAt: '2099-01-01T00:00:00Z', operations: ['read'] });
  const delegation = granted.ok ? granted.relationship.id : '';
  const opened = require('../common/agent_sessions').open({ agentId: urn,
    delegationId: delegation, audience: AUDIENCE });
  if (!opened.ok) {
    throw new Error('the fixture was refused: ' +
      JSON.stringify([made, granted, opened]).slice(0, 900));
  }
  log.debug('Leaving fixture().');
  return { id: id, urn: urn, delegation: delegation,
           session: opened.session.id };
}

// One operation as the gate hands it over.
async function call(row, sent) {
  log.debug('Entering call(). ' + row.operationId);
  const out = { status: 0, type: 'application/json', text: '' };
  await new Promise(function (resolve, reject) {
    const res = { locals: { apiCaller: { kind: 'person', realm: 'default',
      scopes: ['admin:write'], roles: ['ADMIN_WRITE'], name: ADMIN.name },
    apiTokenClaims: { username: ADMIN.name } },
    status: function (code) {
      out.status = code;
      return res;
    },
    type: function () {
      return res;
    },
    set: function () {
      return res;
    },
    send: function (text) {
      out.text = String(text);
      resolve();
      return res;
    } };
    const get = row.method === 'GET';
    Promise.resolve(row.handler({ method: row.method,
      query: get ? sent : {},
      params: { action: String(row.path).split('/').pop() },
      headers: { 'content-type': 'application/json' },
      body: get ? '' : JSON.stringify(sent) }, res)).catch(reject);
  });
  log.debug('Leaving call(). ' + out.status);
  return out;
}

async function body(t) {
  log.debug('Entering body().');
  require('../common/protocol_stack');
  const { ResponseModels } = require('../common/response_models');
  const adminApi = require('../mgmt-api/admin_api');
  const doc = require('../mgmt-api/admin_api_spec').buildSpec(adminApi.ROUTES,
    { authRequired: true });
  const models = new ResponseModels({
    log: { debug: function () {}, error: function () {} },
    mark: function () {} });
  const installed = models.installed(function () {
    return doc;
  });
  const found = operations(doc);
  t.equal(found.map((one) => one.id).sort().join(), Array.from(new Set(
    CALLS.map((one) => one[0]))).sort().join(),
  '1. every operation that answers a session is asked here');

  const w = fixture();
  for (const [id, sent] of CALLS) {
    const op = found.find((one) => one.id === id) || {};
    const row = adminApi.ROUTES.find((one) => one.operationId === id);
    t.check(!!row, '2. ' + id + ' has a handler');
    if (!row) {
      continue;
    }
    const answer = await call(row, sent(w));
    const said = JSON.parse(answer.text);
    const sessions = [].concat(said.session || [], said.sessions || []);
    const problem = models.problemOf(installed, { method: op.method,
      baseUrl: '', path: op.path }, { statusCode: answer.status,
      get: function () {
        return answer.type;
      } }, answer.text);
    const what = '2. ' + id + ' ' + JSON.stringify(Object.keys(sent(w)));
    t.check(answer.status === HttpStatus.OK && sessions.length > 0,
      what + ' answers a session', answer.text.slice(0, 600));
    t.check(!problem, what + ' answers what its model says',
      JSON.stringify(problem));
    t.check(sessions.every((one) => JSON.stringify(one.agents) ===
      JSON.stringify([w.urn])), what + ' names the agents of each',
    JSON.stringify(sessions).slice(0, 600));
  }
  log.debug('Leaving body().');
}

// In a process of its own: the composition root refuses to install where an
// earlier test file has used one of its modules.
function run(t) {
  log.debug('Entering run().');
  harness.runInChild(t, __filename, 1 + 4 * CALLS.length);
  log.debug('Leaving run().');
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(require('./tools/delegators_hold_all').during(body));
}

module.exports = {
  name: 'agent_session_doors',
  describe: 'Every operation that answers an execution session answers what ' +
    'its model says, with the agents it came through (#3028)',
  run: run
};
