// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_identity.js
//
// ===========================================================================
// AN AGENT IS A DIRECTORY ENTRY (#3028), OVER HTTP.
//
// In a realm this job creates and removes: a create starts pending, a
// body id is ignored, the owner and the sponsor are a person, a group,
// or an application (the same principal may be both), an agent cannot
// own or sponsor an agent, and an explicit act is the only way the
// lifecycle moves. Effective expiry is what a reader sees. A refusal's
// sentence is the answer; the JSON never carries an STS- code. Every
// agent call sends an access token. A token without admin:write is
// refused. An agent's own client id, urn:uuid of its id, and a stored
// SPIFFE ID do not administer the register.
//
// Credentials and a workload attestation are sts_agent_credentials.js
// and sts_agent_workload.js. Delegation and a session have no HTTP
// door here. A sign-in covers an owner and an administrator
// who is also listed as an operator.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const ownPassword = require('./own_password');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE. A hand-run without one still
  // loads, and the log says why.
  appconfigProblem = e;
  appconfig = {};
}

const bunyan = require('bunyan');
const log = bunyan.createLogger({
  name: 'sts_agent_identity',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info'
});
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + ((appconfigProblem && appconfigProblem.message) ||
    appconfigProblem));
}

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const base = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const STAMP = Date.now().toString(36) +
  crypto.randomBytes(3).toString('hex');
const REALM = ('agt' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const REALM_B = ('b' + REALM).slice(0, 30);
const ALICE = ('agta' + STAMP).slice(0, 32);
const BOB = ('agtb' + STAMP).slice(0, 32);
const PAST = '2000-01-01T00:00:00Z';
const FUTURE = '2099-01-01T00:00:00Z';
const NAME_OWNER = 'Name an owner. The owner is a person.';
const NOT_OWNER = 'The owner is not a person, a group, or an ' +
  'application in this realm.';
const NOT_SPONSOR = 'The sponsor is one enabled person in this realm.';
const SELF = 'An agent cannot own or sponsor an agent, including itself.';
const NOT_ADMIN = 'An agent does not administer the register.';
const NOT_ALLOWED = 'That lifecycle act is not allowed from the agent\'s ' +
  'current state.';
const TERMINAL = 'The agent is in a terminal state, so it cannot be ' +
  'changed that way.';
const NOT_ACTIVE_OWNER = 'The agent\'s owner is not an active person.';
const BAD_PURPOSE = 'The purpose was rejected.';
const BAD_EXPIRY = 'The expiry must be an ISO-8601 instant in UTC, such ' +
  'as 2026-12-19T00:00:00Z.';
const ACTIONS = 'create, update, activate, suspend, resume, restrict, ' +
  'unrestrict, expire, revoke, terminate, quarantine, releaseQuarantine, ' +
  'askSponsor, review, runDrill, setApprovalPolicy, setUnassessedRisk, ' +
  'setAuthorizationTier, registerSchema, ' +
  'issueCredential, ' +
  'rotateCredential, activateCredential, suspendCredential, ' +
  'revokeCredential, attestWorkload, resolveCredential';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

let checks = 0;
let realmMade = false;
let realmBMade = false;
let prefix = '';
let writer = '';
let reader = '';

function check(what, fn) {
  log.debug('Entering check().');
  fn();
  checks += 1;
  log.info('  ok ' + what);
  log.debug('Leaving check().');
}

function noCode(text) {
  log.debug('Entering noCode().');
  assert.ok(String(text || '').indexOf('STS-') < 0,
    String(text || '').slice(0, 400));
  log.debug('Leaving noCode().');
}

function site() {
  log.debug('Entering site().');
  log.debug('Leaving site().');
  return base + prefix;
}

async function call(method, path, payload, headers) {
  log.debug('Entering call(). ' + method + ' ' + path);
  const options = { method: method, redirect: 'manual', headers: {} };
  if (writer) {
    options.headers.authorization = 'Bearer ' + writer;
  }
  const extra = headers || {};
  Object.keys(extra).forEach(function (key) {
    options.headers[key] = extra[key];
  });
  if (payload !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(site() + path, options);
  const text = await response.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in call(): ' + ((e && e.message) || e));
    // An HTML shell is not JSON. The status is what the check reads.
    body = null;
  }
  log.debug('Leaving call(). status=' + response.status);
  return { status: response.status, body: body, text: text };
}

function says(answer, sentence) {
  log.debug('Entering says().');
  const errors = (answer.body && answer.body.errors) || [];
  assert.deepStrictEqual(errors, [sentence], JSON.stringify(errors));
  log.debug('Leaving says().');
}

async function person(username) {
  log.debug('Entering person(). ' + username);
  const answer = await call('POST', '/admin-api/users/create', {
    username: username, invent: false,
    attributes: {
      cn: username, givenName: 'Agent', sn: username,
      mail: username + '@' + REALM + '.example.net'
    }
  });
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  assert.ok(answer.body && answer.body.ok !== false,
    answer.text.slice(0, 400));
  log.debug('Leaving person().');
}

async function act(action, payload, headers) {
  log.debug('Entering act(). ' + action);
  const answer = await call('POST', '/admin-api/agents/' + action,
    payload, headers);
  noCode(answer.text);
  log.debug('Leaving act().');
  return answer;
}

async function one(id) {
  log.debug('Entering one().');
  const answer = await call('GET', '/admin-api/agents?agent=' +
    encodeURIComponent(id));
  noCode(answer.text);
  log.debug('Leaving one().');
  return answer;
}

function people() {
  log.debug('Entering people().');
  log.debug('Leaving people().');
  return { owner: ALICE, sponsor: ALICE };
}

function bearer(token) {
  log.debug('Entering bearer().');
  log.debug('Leaving bearer().');
  return { authorization: 'Bearer ' + token };
}

async function mint(url, id, secret, scope, resource, basic) {
  log.debug('Entering mint().');
  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    scope: scope,
    resource: resource
  });
  const headers = {
    'content-type': 'application/x-www-form-urlencoded'
  };
  if (basic) {
    headers.authorization = 'Basic ' +
      Buffer.from(id + ':' + secret).toString('base64');
  } else {
    form.set('client_id', id);
    form.set('client_secret', secret);
  }
  const response = await fetch(url, {
    method: 'POST', redirect: 'manual', headers: headers,
    body: form.toString()
  });
  const text = await response.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in mint(): ' + ((e && e.message) || e));
    body = null;
  }
  assert.strictEqual(response.status, HttpStatus.OK, text.slice(0, 400));
  assert.ok(body && body.access_token, text.slice(0, 300));
  log.debug('Leaving mint().');
  return body.access_token;
}

async function adminTokens() {
  log.debug('Entering adminTokens().');
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET || '';
  assert.ok(secret, 'STS_ADMIN_API_CLIENT_SECRET or ' +
    'ADMIN_API_CLIENT_SECRET is set');
  const resource = base + '/admin-api';
  const url = base + '/oauth2/token';
  writer = await mint(url, 'sts-api-client', secret,
    'admin:read admin:write', resource, true);
  reader = await mint(url, 'sts-api-client', secret, 'admin:read',
    resource, true);
  log.debug('Leaving adminTokens().');
}

async function admit(id, secret) {
  log.debug('Entering admit().');
  const made = await call('POST', '/admin-api/applications/create', {
    identifier: id, name: id.slice(0, 64), protocols: ['oauth2'],
    fields: {
      oauthClientId: [id],
      oauthClientSecret: secret,
      oauthGrantType: ['client_credentials'],
      oauthTokenEndpointAuthMethod: 'client_secret_post'
    }
  });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 400));
  const read = await call('POST',
    '/admin-api/permissions/grant-permission', {
      client: id, permission: 'urn:sts:admin-api:admin:read'
    });
  assert.strictEqual(read.status, HttpStatus.OK, read.text.slice(0, 400));
  const write = await call('POST',
    '/admin-api/permissions/grant-permission', {
      client: id, permission: 'urn:sts:admin-api:admin:write'
    });
  assert.strictEqual(write.status, HttpStatus.OK,
    write.text.slice(0, 400));
  const roleRead = await call('POST', '/admin-api/roles/add-member', {
    role: 'ADMIN_READ', kind: 'application', member: id
  });
  assert.strictEqual(roleRead.status, HttpStatus.OK,
    roleRead.text.slice(0, 400));
  const roleWrite = await call('POST', '/admin-api/roles/add-member', {
    role: 'ADMIN_WRITE', kind: 'application', member: id
  });
  assert.strictEqual(roleWrite.status, HttpStatus.OK,
    roleWrite.text.slice(0, 400));
  const token = await mint(site() + '/oauth2/token', id, secret,
    'admin:read admin:write', site() + '/admin-api', false);
  log.debug('Leaving admit().');
  return token;
}

function needsWrite(answer, scope) {
  log.debug('Entering needsWrite().');
  assert.strictEqual(answer.status, HttpStatus.FORBIDDEN,
    answer.text.slice(0, 400));
  const errors = (answer.body && answer.body.errors) || [];
  assert.ok(errors.join('\n').indexOf(scope || 'admin:write') >= 0,
    answer.text.slice(0, 400));
  log.debug('Leaving needsWrite().');
}

async function refusedWrite(id) {
  log.debug('Entering refusedWrite().');
  const headers = bearer(reader);
  const created = await act('create', Object.assign(people(), {
    purpose: 'denied ' + STAMP
  }), headers);
  check('a token without admin:write does not register', function () {
    needsWrite(created);
  });
  const updated = await act('update', {
    id: id, purpose: 'denied update ' + STAMP
  }, headers);
  check('a token without admin:write does not update', function () {
    needsWrite(updated);
  });
  const suspended = await act('suspend', { id: id }, headers);
  check('a token without admin:write does not suspend', function () {
    needsWrite(suspended);
  });
  log.debug('Leaving refusedWrite().');
}

async function ownCaller(hostId) {
  log.debug('Entering ownCaller().');
  const secret = crypto.randomBytes(24).toString('hex');
  const client = ('agtc' + STAMP).slice(0, 32);
  const before = await admit(client, secret);
  // An agent of its own, active, or its client is issued nothing.
  const made = await act('create', Object.assign(people(), {
    purpose: 'own caller ' + STAMP }));
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 400));
  const own = made.body.agent.id;
  for (const step of [['activate', { id: own }],
    ['issueCredential', { id: own, kind: 'oauth-client', ref: client }]]) {
    const done = await act(step[0], step[1]);
    assert.strictEqual(done.status, HttpStatus.OK, done.text.slice(0, 400));
  }
  const old = await act('update', { id: hostId, owner: BOB },
    bearer(before));
  check('a token from before the client was the agent\'s is not accepted',
    function () {
      assert.strictEqual(old.status, HttpStatus.UNAUTHORIZED,
        old.text.slice(0, 400));
    });
  const token = await mint(site() + '/oauth2/token', client, secret,
    'admin:read admin:write', site() + '/admin-api', false);
  const headers = bearer(token);
  const created = await act('create', Object.assign(people(), {
    purpose: 'own client ' + STAMP
  }), headers);
  check('the agent\'s own client id does not register', function () {
    assert.strictEqual(created.status, HttpStatus.BAD_REQUEST,
      created.text.slice(0, 400));
    says(created, NOT_ADMIN);
  });
  const changed = await act('update', { id: hostId, owner: BOB }, headers);
  check('the agent\'s own client id does not change an owner', function () {
    assert.strictEqual(changed.status, HttpStatus.BAD_REQUEST,
      changed.text.slice(0, 400));
    says(changed, NOT_ADMIN);
  });
  log.debug('Leaving ownCaller().');
}

async function urnCaller(hostId) {
  log.debug('Entering urnCaller().');
  const secret = crypto.randomBytes(24).toString('hex');
  const client = 'urn:uuid:' + hostId;
  const token = await admit(client, secret);
  const headers = bearer(token);
  const created = await act('create', Object.assign(people(), {
    purpose: 'urn ' + STAMP
  }), headers);
  check('urn:uuid of the agent id does not register', function () {
    assert.strictEqual(created.status, HttpStatus.BAD_REQUEST,
      created.text.slice(0, 400));
    says(created, NOT_ADMIN);
  });
  const changed = await act('update', { id: hostId, owner: BOB }, headers);
  check('urn:uuid of the agent id does not change an owner', function () {
    assert.strictEqual(changed.status, HttpStatus.BAD_REQUEST,
      changed.text.slice(0, 400));
    says(changed, NOT_ADMIN);
  });
  log.debug('Leaving urnCaller().');
}

async function spiffeCaller(hostId) {
  log.debug('Entering spiffeCaller().');
  const secret = crypto.randomBytes(24).toString('hex');
  const client = 'spiffe://example.test/w/' + STAMP.slice(0, 12);
  const token = await admit(client, secret);
  const recorded = await act('issueCredential', {
    id: hostId, kind: 'spiffe', ref: client
  });
  assert.strictEqual(recorded.status, HttpStatus.OK,
    recorded.text.slice(0, 400));
  const headers = bearer(token);
  const created = await act('create', Object.assign(people(), {
    purpose: 'spiffe ' + STAMP
  }), headers);
  check('a stored SPIFFE ID does not register', function () {
    assert.strictEqual(created.status, HttpStatus.BAD_REQUEST,
      created.text.slice(0, 400));
    says(created, NOT_ADMIN);
  });
  const changed = await act('update', { id: hostId, owner: BOB }, headers);
  check('a stored SPIFFE ID does not change an owner', function () {
    assert.strictEqual(changed.status, HttpStatus.BAD_REQUEST,
      changed.text.slice(0, 400));
    says(changed, NOT_ADMIN);
  });
  log.debug('Leaving spiffeCaller().');
}

async function otherPrincipals() {
  log.debug('Entering otherPrincipals().');
  const group = ('agtg' + STAMP).slice(0, 32);
  const madeGroup = await call('POST', '/admin-api/groups/create',
    { group: group });
  assert.strictEqual(madeGroup.status, HttpStatus.OK,
    madeGroup.text.slice(0, 400));
  const owned = await act('create', {
    owner: group, sponsor: ALICE, displayName: 'group ' + STAMP,
    purpose: 'group owner ' + STAMP
  });
  check('a group can own an agent', function () {
    assert.strictEqual(owned.status, HttpStatus.OK,
      owned.text.slice(0, 400));
    assert.ok(String(owned.body.agent.owner).indexOf(group) >= 0,
      owned.body.agent.owner);
  });
  const app = ('agts' + STAMP).slice(0, 32);
  const madeApp = await call('POST', '/admin-api/applications/create', {
    identifier: app, name: app, protocols: ['oauth2']
  });
  assert.strictEqual(madeApp.status, HttpStatus.OK,
    madeApp.text.slice(0, 400));
  const sponsored = await act('create', {
    owner: ALICE, sponsor: app, purpose: 'app sponsor ' + STAMP
  });
  check('an application cannot sponsor an agent', function () {
    assert.strictEqual(sponsored.status, HttpStatus.BAD_REQUEST,
      sponsored.text.slice(0, 400));
    says(sponsored, NOT_SPONSOR);
  });
  log.debug('Leaving otherPrincipals().');
}

async function otherRealm(agentId, displayName) {
  log.debug('Entering otherRealm().');
  const saved = prefix;
  prefix = '';
  const made = await call('POST', '/admin-api/realms/create', {
    id: REALM_B, domain: REALM_B + '.example.net',
    name: 'agents B (#3028)',
    overrides: { 'mail.transport': 'off' }
  });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 400));
  realmBMade = true;
  prefix = '/realm/' + REALM_B;
  await person(BOB);
  const missing = await one(agentId);
  check('realm B does not return realm A\'s agent', function () {
    assert.strictEqual(missing.status, HttpStatus.NOT_FOUND,
      missing.text.slice(0, 400));
    assert.strictEqual(missing.body.found, false);
    assert.strictEqual(missing.body.agent, null);
  });
  const other = await act('create', {
    owner: BOB, sponsor: BOB, displayName: displayName,
    purpose: 'realm b ' + STAMP
  });
  check('the same display name in realm B is a different agent',
    function () {
      assert.strictEqual(other.status, HttpStatus.OK,
        other.text.slice(0, 400));
      assert.notStrictEqual(other.body.agent.id, agentId);
    });
  const still = await one(agentId);
  check('realm A\'s id is still missing in realm B', function () {
    assert.strictEqual(still.status, HttpStatus.NOT_FOUND,
      still.text.slice(0, 400));
  });
  prefix = saved;
  log.debug('Leaving otherRealm().');
}

async function directoryEntry(id) {
  log.debug('Entering directoryEntry().');
  const answer = await call('GET', '/admin-api/ldap/directory?q=' +
    encodeURIComponent(id) + '&per=20');
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  const rows = (answer.body && answer.body.entries) || [];
  const want = 'cn=' + String(id).toLowerCase() + ',';
  let found = null;
  rows.forEach(function (row) {
    const dn = String((row && row.dn) || '').toLowerCase();
    if (dn.indexOf(want) === 0) {
      found = row;
    }
  });
  assert.ok(found, 'no directory row for ' + id);
  log.debug('Leaving directoryEntry().');
  return found;
}

function attr(entry, name) {
  log.debug('Entering attr().');
  const attributes = (entry && entry.attributes) || {};
  const held = {};
  Object.keys(attributes).forEach(function (key) {
    held[String(key).toLowerCase()] = [].concat(attributes[key]);
  });
  const values = held[String(name).toLowerCase()] || [];
  log.debug('Leaving attr().');
  return String(values[0] || '');
}

function storedHistory(entry) {
  log.debug('Entering storedHistory().');
  const raw = attr(entry, 'stsagentlifecyclechange');
  const parsed = JSON.parse(raw);
  const history = (parsed && parsed.history) || [];
  log.debug('Leaving storedHistory().');
  return { change: parsed, history: history };
}

// This job sends a token of its own.
function reads(path) {
  log.debug('Entering reads().');
  log.debug('Leaving reads().');
  return call('GET', path);
}

async function lifecycleAudit(id) {
  log.debug('Entering lifecycleAudit().');
  const answer = await kit.auditRows('', 'per=50&action=' +
    encodeURIComponent('agent.lifecycle') + '&q=' +
    encodeURIComponent(id), function (rows) {
    return rows.length >= 7 && rows.some(function (row) {
      return row.target === id && row.summary === 'active to expired';
    });
  }, reads);
  log.debug('Leaving lifecycleAudit().');
  return answer;
}

async function setPassword(username, value) {
  log.debug('Entering setPassword().');
  const answer = await call('POST', '/admin-api/users/set-password', {
    user: username, password: value
  });
  log.debug('Leaving setPassword().');
  return answer;
}

async function withPassword(username, password) {
  log.debug('Entering withPassword(). ' + username);
  const made = await call('POST', '/admin-api/users/create', {
    username: username, invent: false,
    credential: 'password',
    password: ownPassword.temporaryFor(password),
    attributes: {
      cn: username, givenName: 'Agent', sn: username,
      mail: username + '@' + REALM + '.example.net'
    }
  });
  assert.strictEqual(made.status, HttpStatus.OK,
    made.text.slice(0, 400));
  assert.ok(made.body && made.body.ok !== false,
    made.text.slice(0, 400));
  await ownPassword.ownPassword(site(), username, password,
    setPassword);
  log.debug('Leaving withPassword().');
}

async function signInClient(name) {
  log.debug('Entering signInClient().');
  const id = ('agt-' + (name || 'pw') + '-' + STAMP).slice(0, 48);
  const redirectUri = 'https://' + id + '.example.net/cb';
  const secret = crypto.randomBytes(24).toString('hex');
  const made = await call('POST', '/admin-api/applications/create', {
    identifier: id, kind: 'oauth2-client', name: id,
    protocols: ['oauth2', 'oidc'],
    fields: {
      oauthClientId: [id],
      oauthClientSecret: secret,
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthGrantType: ['authorization_code'],
      oauthResponseType: ['code'],
      oauthAllowedScope: ['openid', 'admin:read', 'admin:write',
        'owner:read', 'owner:write'],
      oauthRedirectUri: [redirectUri],
      oauthDelegatedPermission: [
        'urn:sts:admin-api:admin:read',
        'urn:sts:admin-api:admin:write',
        'urn:sts:admin-api:owner:read',
        'urn:sts:admin-api:owner:write'
      ]
    }
  });
  assert.strictEqual(made.status, HttpStatus.OK,
    made.text.slice(0, 400));
  log.debug('Leaving signInClient().');
  return { id: id, secret: secret, redirectUri: redirectUri };
}

async function personToken(username, password, client, scope) {
  log.debug('Entering personToken(). ' + username);
  const value = await kit.personToken(site(), { client: client.id,
    secret: client.secret, redirectUri: client.redirectUri,
    username: username, password: password,
    scope: scope || 'openid admin:read admin:write',
    resource: site() + '/admin-api' });
  log.debug('Leaving personToken().');
  return value;
}

async function grantWrite(username) {
  log.debug('Entering grantWrite(). ' + username);
  const answer = await call('POST', '/admin-api/rbac/grant', {
    username: username, role: 'write'
  });
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  assert.ok(answer.body && answer.body.ok !== false,
    answer.text.slice(0, 400));
  log.debug('Leaving grantWrite().');
}

async function fresh(purpose) {
  log.debug('Entering fresh().');
  const made = await act('create', Object.assign(people(), {
    purpose: purpose
  }));
  assert.strictEqual(made.status, HttpStatus.OK,
    made.text.slice(0, 300));
  log.debug('Leaving fresh().');
  return made.body.agent.id;
}

async function toState(id, state) {
  log.debug('Entering toState(). ' + state);
  if (state === 'pending') {
    log.debug('Leaving toState().');
    return;
  }
  const activated = await act('activate', { id: id });
  assert.strictEqual(activated.status, HttpStatus.OK,
    activated.text.slice(0, 300));
  if (state === 'active') {
    log.debug('Leaving toState().');
    return;
  }
  const action = {
    suspended: 'suspend',
    restricted: 'restrict',
    expired: 'expire',
    revoked: 'revoke',
    terminated: 'terminate'
  }[state];
  const moved = await act(action, { id: id });
  assert.strictEqual(moved.status, HttpStatus.OK,
    moved.text.slice(0, 300));
  assert.strictEqual(moved.body.agent.lifecycle, state);
  log.debug('Leaving toState().');
}

async function storesLife(label, id, action, want) {
  log.debug('Entering storesLife().');
  const moved = await act(action, { id: id });
  check(label + ' stores ' + want, function () {
    assert.strictEqual(moved.status, HttpStatus.OK,
      moved.text.slice(0, 300));
    assert.strictEqual(moved.body.agent.lifecycle, want);
    assert.strictEqual(moved.body.agent.lifecycleChange.history,
      undefined);
  });
  log.debug('Leaving storesLife().');
}

async function terminalEdges() {
  log.debug('Entering terminalEdges().');
  const edges = [
    ['suspended', 'expire', 'expired'],
    ['suspended', 'revoke', 'revoked'],
    ['suspended', 'terminate', 'terminated'],
    ['restricted', 'expire', 'expired'],
    ['restricted', 'revoke', 'revoked'],
    ['restricted', 'terminate', 'terminated'],
    ['active', 'terminate', 'terminated'],
    ['expired', 'expire', 'expired'],
    ['revoked', 'revoke', 'revoked'],
    ['revoked', 'terminate', 'terminated'],
    ['terminated', 'terminate', 'terminated'],
    ['expired', 'revoke', 'revoked'],
    ['expired', 'terminate', 'terminated'],
    ['pending', 'revoke', 'revoked'],
    ['pending', 'terminate', 'terminated']
  ];
  for (let i = 0; i < edges.length; i += 1) {
    const from = edges[i][0];
    const action = edges[i][1];
    const want = edges[i][2];
    const id = await fresh(from + '-' + action + ' ' + STAMP);
    await toState(id, from);
    await storesLife(from + ' ' + action, id, action, want);
  }
  // An end is not made weaker.
  for (const back of [['revoked', 'expire'], ['terminated', 'expire'],
                      ['terminated', 'revoke']]) {
    const id = await fresh(back.join('-') + ' ' + STAMP);
    await toState(id, back[0]);
    const weaker = await act(back[1], { id: id });
    const left = await one(id);
    check(back[1] + ' of a ' + back[0] + ' agent is refused, and it stays ' +
          back[0], function () {
      assert.strictEqual(weaker.status, HttpStatus.BAD_REQUEST,
        weaker.text.slice(0, 300));
      says(weaker, NOT_ALLOWED);
      assert.strictEqual(left.body.agent.lifecycle, back[0]);
    });
  }
  log.debug('Leaving terminalEdges().');
}

async function disabledOwner() {
  log.debug('Entering disabledOwner().');
  // Another sponsor: one who leaves suspends the agent.
  const name = ('agtlock' + STAMP).slice(0, 32);
  await person(name);
  const made = await act('create', {
    owner: name, sponsor: ALICE, purpose: 'lock ' + STAMP
  });
  const id = made.body.agent.id;
  await act('activate', { id: id });
  const other = await act('create', {
    owner: name, sponsor: ALICE, purpose: 'lock-other ' + STAMP
  });
  const disabled = await call('POST', '/admin-api/users/disable',
    { user: name });
  assert.strictEqual(disabled.status, HttpStatus.OK,
    disabled.text.slice(0, 400));
  assert.ok(disabled.body && disabled.body.ok !== false,
    disabled.text.slice(0, 400));
  const expired = await act('expire', { id: id });
  check('a disabled owner blocks expire', function () {
    assert.strictEqual(expired.status, HttpStatus.BAD_REQUEST,
      expired.text.slice(0, 300));
    says(expired, NOT_ACTIVE_OWNER);
  });
  const restricted = await act('restrict', { id: id });
  check('a disabled owner blocks restrict', function () {
    assert.strictEqual(restricted.status, HttpStatus.BAD_REQUEST,
      restricted.text.slice(0, 300));
    says(restricted, NOT_ACTIVE_OWNER);
  });
  const suspended = await act('suspend', { id: id });
  check('a disabled owner does not block suspend', function () {
    assert.strictEqual(suspended.status, HttpStatus.OK,
      suspended.text.slice(0, 300));
    assert.strictEqual(suspended.body.agent.lifecycle, 'suspended');
    assert.strictEqual(suspended.body.agent.lifecycleChange.from,
      'active');
    assert.strictEqual(suspended.body.agent.lifecycleChange.to,
      'suspended');
    assert.strictEqual(suspended.body.agent.lifecycleChange.history,
      undefined);
  });
  const moved = await act('update', { id: id, owner: ALICE });
  check('a disabled owner does not block reassignment', function () {
    assert.strictEqual(moved.status, HttpStatus.OK,
      moved.text.slice(0, 300));
    assert.ok(String(moved.body.agent.owner).indexOf(ALICE) >= 0,
      moved.body.agent.owner);
    assert.strictEqual(moved.body.agent.lifecycleChange.from, 'active');
    assert.strictEqual(moved.body.agent.lifecycleChange.to,
      'suspended');
    assert.strictEqual(moved.body.agent.lifecycleChange.history,
      undefined);
  });
  const stored = storedHistory(await directoryEntry(id));
  const event = stored.history.filter(function (row) {
    return row.kind === 'reassign';
  })[0];
  check('reassignment records the previous and the next DN',
    function () {
      assert.ok(event, JSON.stringify(stored.history).slice(0, 400));
      assert.ok(String(event.from).indexOf(name) >= 0, event.from);
      assert.ok(String(event.to).indexOf(ALICE) >= 0, event.to);
    });
  const revoked = await act('revoke', { id: other.body.agent.id });
  check('a disabled owner does not block revoke', function () {
    assert.strictEqual(revoked.status, HttpStatus.OK,
      revoked.text.slice(0, 300));
    assert.strictEqual(revoked.body.agent.lifecycle, 'revoked');
  });
  log.debug('Leaving disabledOwner().');
}

async function deletedOwner() {
  log.debug('Entering deletedOwner().');
  const name = ('agtgone' + STAMP).slice(0, 32);
  await person(name);
  const ended = await act('create', {
    owner: name, sponsor: ALICE, purpose: 'gone-end ' + STAMP
  });
  const movedAgent = await act('create', {
    owner: name, sponsor: ALICE, purpose: 'gone-own ' + STAMP
  });
  const removed = await call('POST', '/admin-api/users/delete',
    { user: name });
  assert.strictEqual(removed.status, HttpStatus.OK,
    removed.text.slice(0, 400));
  assert.ok(removed.body && removed.body.ok !== false,
    removed.text.slice(0, 400));
  const terminated = await act('terminate',
    { id: ended.body.agent.id });
  check('a deleted owner does not block terminate', function () {
    assert.strictEqual(terminated.status, HttpStatus.OK,
      terminated.text.slice(0, 300));
    assert.strictEqual(terminated.body.agent.lifecycle, 'terminated');
  });
  const moved = await act('update', {
    id: movedAgent.body.agent.id, owner: ALICE
  });
  check('a deleted owner does not block reassignment', function () {
    assert.strictEqual(moved.status, HttpStatus.OK,
      moved.text.slice(0, 300));
    assert.ok(String(moved.body.agent.owner).indexOf(ALICE) >= 0,
      moved.body.agent.owner);
    assert.strictEqual(moved.body.agent.lifecycleChange.history,
      undefined);
  });
  const stored = storedHistory(
    await directoryEntry(movedAgent.body.agent.id));
  const event = stored.history.filter(function (row) {
    return row.kind === 'reassign';
  })[0];
  check('that reassignment records both distinguished names',
    function () {
      assert.ok(event, JSON.stringify(stored.history).slice(0, 400));
      assert.ok(String(event.from).indexOf(name) >= 0, event.from);
      assert.ok(String(event.to).indexOf(ALICE) >= 0, event.to);
    });
  log.debug('Leaving deletedOwner().');
}

async function passwordActors() {
  log.debug('Entering passwordActors().');
  const ownerName = ('agtown' + STAMP).slice(0, 32);
  const opName = ('agtop' + STAMP).slice(0, 32);
  const password = 'Agt-' +
    crypto.randomBytes(18).toString('base64url');
  const opPassword = 'Agt-' +
    crypto.randomBytes(18).toString('base64url');
  await withPassword(ownerName, password);
  await withPassword(opName, opPassword);
  await grantWrite(ownerName);
  await grantWrite(opName);
  const client = await signInClient();
  const ownerToken = await personToken(ownerName, password, client);
  const opToken = await personToken(opName, opPassword, client);
  const owned = await act('create', {
    owner: ownerName, sponsor: ALICE,
    purpose: 'owner-token ' + STAMP
  });
  const updated = await act('update', {
    id: owned.body.agent.id, sponsor: BOB, operators: [BOB]
  }, bearer(ownerToken));
  check('an owner token that also has admin:write can change the ' +
    'sponsor and add an operator', function () {
    assert.strictEqual(updated.status, HttpStatus.OK,
      updated.text.slice(0, 300));
    assert.ok(String(updated.body.agent.sponsor).indexOf(BOB) >= 0,
      updated.body.agent.sponsor);
    assert.ok(updated.body.agent.operators.join('\n').indexOf(BOB) >= 0,
      updated.text.slice(0, 300));
  });
  const operated = await act('create', {
    owner: ALICE, sponsor: ALICE, operators: [opName],
    purpose: 'admin-op ' + STAMP
  });
  const changed = await act('update', {
    id: operated.body.agent.id, sponsor: BOB
  }, bearer(opToken));
  check('a realm administrator who is also an operator can change ' +
    'the sponsor', function () {
    assert.strictEqual(changed.status, HttpStatus.OK,
      changed.text.slice(0, 300));
    assert.ok(String(changed.body.agent.sponsor).indexOf(BOB) >= 0,
      changed.body.agent.sponsor);
    assert.ok(String(changed.body.agent.owner).indexOf(ALICE) >= 0,
      changed.body.agent.owner);
  });
  log.debug('Leaving passwordActors().');
}

async function laterLife() {
  log.debug('Entering laterLife().');
  await terminalEdges();
  await disabledOwner();
  await deletedOwner();
  await passwordActors();
  log.debug('Leaving laterLife().');
}

// Every write there is, on a token without admin:write, and the audit row
// each refusal leaves.
async function everyAct(id) {
  log.debug('Entering everyAct().');
  const before = (await one(id)).body.agent;
  const names = ACTIONS.split(', ').filter(function (name) {
    // A release has a sentence of its own: `sts_agent_governance.js`.
    return ['resolveCredential', 'releaseQuarantine'].indexOf(name) < 0;
  });
  for (const name of names) {
    const answer = await act(name, name === 'create'
      ? Object.assign(people(), { purpose: 'no ' + STAMP }) : { id: id },
    bearer(reader));
    const refusals = function (all) {
      return all.filter(function (row) {
        return row.outcome === 'refused' && !!row.errorCode &&
          String(row.target).split('/').pop() === name;
      });
    };
    const said = await kit.auditRows('', 'per=20&q=' +
      encodeURIComponent('/admin-api/agents/' + name), function (all) {
      return refusals(all).length > 0;
    }, reads);
    check('without admin:write ' + name + ' is refused and audited',
      function () {
        // Naming what an agent may do without asking is a Security
        // Administrator's act.
        needsWrite(answer, ['setApprovalPolicy',
          'setUnassessedRisk', 'setAuthorizationTier',
          'registerSchema'].indexOf(name) >= 0 ? 'admin:security' :
          'admin:write');
        assert.ok(refusals(said.rows).length > 0, said.text.slice(0, 400));
      });
  }
  const after = (await one(id)).body.agent;
  check('and none of them changed the agent', function () {
    assert.deepStrictEqual(after, before);
  });
  log.debug('Leaving everyAct().');
}

async function dnOf(username) {
  log.debug('Entering dnOf().');
  log.debug('Leaving dnOf().');
  return kit.personDn(site(), username);
}

// A delegation from ALICE, and its stored record.
async function delegation(id, sponsor, extra) {
  log.debug('Entering delegation().');
  const made = await kit.delegate(site(), await dnOf(ALICE),
    'urn:uuid:' + id, sponsor, Object.assign({ scopes: ['openid'],
      heldScopes: ['openid'], audiences: ['https://agt.example.com'] },
    extra || {}));
  log.debug('Leaving delegation().');
  return made.id;
}

async function relationship(id) {
  log.debug('Entering relationship().');
  const answer = await call('GET',
    '/admin-api/agent-delegations?relationship=' + encodeURIComponent(id));
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 300));
  log.debug('Leaving relationship().');
  return answer.body.relationship;
}

// AN OWNER, AN OPERATOR AND A STRANGER, NONE AN ADMINISTRATOR, each on an
// access token of their own carrying the owner scopes and no other.
async function stewards() {
  log.debug('Entering stewards().');
  const secret = 'Agt-' + crypto.randomBytes(18).toString('base64url');
  const names = {};
  for (const role of ['own', 'opr', 'str']) {
    names[role] = ('agt' + role + 'x' + STAMP).slice(0, 32);
    await withPassword(names[role], secret);
  }
  const made = await act('create', { owner: names.own, sponsor: ALICE,
    operators: [names.opr], purpose: 'steward ' + STAMP });
  const id = made.body.agent.id;
  await act('activate', { id: id });
  // The stranger owns another agent, so the token is an owner's token.
  await act('create', { owner: names.str, sponsor: ALICE,
    purpose: 'stranger ' + STAMP });
  const client = await signInClient('own');
  const token = {};
  for (const role of Object.keys(names)) {
    token[role] = bearer(await personToken(names[role], secret, client,
      'openid owner:read owner:write'));
  }
  const readOnly = bearer(await personToken(names.own, secret, client,
    'openid owner:read'));
  const read = await call('GET', '/admin-api/agents?agent=' + id, undefined,
    token.opr);
  const listed = await call('GET', '/admin-api/agents', undefined,
    token.own);
  check('an operator reads the agent, and an owner lists no register',
    function () {
      assert.strictEqual(read.status, HttpStatus.OK,
        read.text.slice(0, 300));
      assert.strictEqual(read.body.agent.id, id);
      assert.strictEqual(listed.status, HttpStatus.FORBIDDEN,
        listed.text.slice(0, 300));
    });
  const sponsored = await act('update', { id: id, sponsor: BOB,
    operators: [names.opr, BOB] }, token.own);
  check('an owner who is no administrator changes the sponsor and adds an ' +
    'operator', function () {
    assert.strictEqual(sponsored.status, HttpStatus.OK,
      sponsored.text.slice(0, 400));
    assert.ok(sponsored.body.agent.sponsor.indexOf(BOB) >= 0);
    assert.strictEqual(sponsored.body.agent.operators.length, 2);
  });
  for (const row of [['sponsor', { sponsor: ALICE }],
    ['owner', { owner: names.opr }], ['operators', { operators: [] }]]) {
    await kit.refusedAs(site(), 'STS-AGENT-0064', function () {
      return kit.call('POST', site() + '/admin-api/agents/update',
        Object.assign({ id: id }, row[1]), token.opr);
    }, function (r) {
      return r.status >= HttpStatus.BAD_REQUEST && r.json.ok !== true;
    });
    check('an operator does not change the ' + row[0], function () {});
  }
  const held = await act('suspend', { id: id }, token.opr);
  const back = await act('resume', { id: id }, token.opr);
  check('and suspends and resumes the agent', function () {
    assert.strictEqual(held.status, HttpStatus.OK, held.text.slice(0, 400));
    assert.strictEqual(held.body.agent.lifecycle, 'suspended');
    assert.strictEqual(back.body.agent.lifecycle, 'active');
  });
  const foreign = [await act('suspend', { id: id }, token.str),
    await act('update', { id: id, purpose: 'taken' }, token.str),
    await call('GET', '/admin-api/agents?agent=' + id, undefined,
      token.str),
    await act('suspend', { id: id }, readOnly),
    await act('create', { owner: names.own, sponsor: names.own,
      purpose: 'by an owner ' + STAMP }, token.own)];
  const after = await one(id);
  check('another agent\'s owner, an owner\'s read token, and an owner who ' +
    'would register one are refused', function () {
    foreign.forEach(function (answer) {
      assert.strictEqual(answer.status, HttpStatus.FORBIDDEN,
        answer.text.slice(0, 300));
    });
    assert.strictEqual(after.body.agent.lifecycle, 'active');
    assert.strictEqual(after.body.agent.owner.indexOf(names.own) >= 0, true);
  });
  await kit.refusedAs(site(), 'STS-AGENT-0370', function () {
    return kit.call('POST', site() + '/admin-api/agents/issueCredential',
      { id: id, kind: 'oauth-client', ref: client.id }, token.own);
  }, function (r) {
    return r.status >= HttpStatus.BAD_REQUEST && r.json.ok !== true;
  });
  check('an owner does not bind a client that is not theirs',
    function () {});
  const stored = storedHistory(await directoryEntry(id)).history;
  check('the sponsor\'s change is in the history with both names',
    function () {
      const event = stored.filter(function (row) {
        return row.kind === 'reassign-sponsor';
      })[0];
      assert.ok(event && event.from.indexOf(ALICE) >= 0 &&
        event.to.indexOf(BOB) >= 0, JSON.stringify(stored).slice(0, 500));
    });
  log.debug('Leaving stewards().');
}

// WHAT A LIFECYCLE ACT STORES on the delegations and the credentials.
async function cascades() {
  log.debug('Entering cascades().');
  const sponsor = await dnOf(BOB);
  const id = await fresh('cascade ' + STAMP);
  const below = await fresh('below ' + STAMP);
  await act('activate', { id: id });
  await act('activate', { id: below });
  const issued = await act('issueCredential', { id: id, kind: 'spiffe',
    ref: 'spiffe://example.test/cascade/' + STAMP });
  const credential = issued.body.agent.credentials[0].id;
  const parent = await delegation(id, sponsor, { depth: 2,
    delegates: ['urn:uuid:' + below] });
  const childBody = { delegator: 'urn:uuid:' + id,
    delegate: 'urn:uuid:' + below, sponsor: sponsor, parent: parent,
    scopes: ['openid'], audiences: ['https://agt.example.com'],
    resources: ['https://agt.example.com'], operations: ['read'],
    expiresAt: '2098-01-01T00:00:00Z', depth: 1 };
  const child = (await kit.admin(site(), '/agent-delegations/grant',
    childBody)).relationship.id;
  const states = async function () {
    const agent = (await one(id)).body.agent;
    return [agent.lifecycle, agent.credentials.filter(function (row) {
      return row.id === credential;
    })[0].status, (await relationship(parent)).status].join(' ');
  };
  await act('suspend', { id: id });
  const suspended = await states();
  await act('resume', { id: id });
  const resumed = await states();
  check('suspending stores the delegation and the credential suspended, ' +
    'and resuming the agent resumes neither', function () {
    assert.ok(/^suspended \S+ suspended$/.test(suspended), suspended);
    assert.notStrictEqual(suspended.split(' ')[1], 'active');
    assert.strictEqual(resumed, suspended.replace('suspended', 'active'));
  });
  await kit.admin(site(), '/agent-delegations/resume', { id: parent });
  await act('activateCredential', { id: id, credential: credential });
  const explicit = await states();
  check('each is brought back by an act of its own', function () {
    assert.strictEqual(explicit, 'active active active');
  });
  await act('restrict', { id: id });
  const further = await call('POST', '/admin-api/agent-delegations/grant',
    Object.assign({}, childBody, { scopes: ['openid'] }));
  check('a restricted agent delegates no further', function () {
    noCode(further.text);
    assert.strictEqual(further.status, HttpStatus.BAD_REQUEST,
      further.text.slice(0, 300));
  });
  await act('revoke', { id: id });
  const ended = [(await relationship(parent)).status,
    (await relationship(child)).status];
  const again = await act('activate', { id: id });
  check('revoking stores the delegation revoked and the one below it, and ' +
    'the agent never comes back', function () {
    assert.deepStrictEqual(ended, ['revoked', 'revoked']);
    assert.strictEqual(again.status, HttpStatus.BAD_REQUEST,
      again.text.slice(0, 300));
  });
  const said = await kit.auditRows('', 'per=50&action=' +
    'agent.delegation.cascaded&q=' + encodeURIComponent(parent),
  function (all) {
    return all.length >= 2;
  }, reads);
  check('each delegation the agent\'s act changed has an audit row',
    function () {
      assert.ok(said.rows.length >= 2, said.text.slice(0, 400));
    });
  for (const row of [['terminate', 'revoked'], ['expire', 'suspended']]) {
    const other = await fresh(row[0] + ' cascade ' + STAMP);
    await act('activate', { id: other });
    const held = await delegation(other, sponsor);
    await act(row[0], { id: other });
    const status = (await relationship(held)).status;
    check(row[0] + ' stores the delegation ' + row[1], function () {
      assert.strictEqual(status, row[1]);
    });
  }
  log.debug('Leaving cascades().');
}

// A SPONSOR WHO GOES, AND A SPONSOR WHO GAINS A ROLE.
async function sponsors() {
  log.debug('Entering sponsors().');
  for (const how of ['disable', 'delete']) {
    const name = ('agtsp' + how.slice(0, 3) + STAMP).slice(0, 32);
    await person(name);
    const dn = await dnOf(name);
    const id = await fresh('sponsor ' + how + ' ' + STAMP);
    await act('activate', { id: id });
    const theirs = await delegation(id, dn);
    const other = await fresh('other sponsor ' + how + ' ' + STAMP);
    await act('activate', { id: other });
    const kept = await delegation(other, await dnOf(BOB));
    const role = 'agt-role-' + how + '-' + STAMP;
    const before = await relationship(theirs);
    await kit.admin(site(), '/roles/create-role', { role: role });
    await kit.admin(site(), '/roles/add-member', { role: role, kind: 'user',
      member: name });
    await kit.admin(site(), '/roles/add-member', { role: role, kind: 'user',
      member: ALICE });
    const after = await relationship(theirs);
    check('a role given to the owner and the sponsor changes no delegation',
      function () {
        ['scopes', 'audiences', 'resources', 'status'].forEach(
          function (key) {
            assert.deepStrictEqual(after[key], before[key], key);
          });
      });
    await kit.admin(site(), '/users/' + how, { user: name });
    let states = [];
    for (let i = 0; i < 20 && states[0] !== 'suspended'; i += 1) {
      states = [(await relationship(theirs)).status,
        (await relationship(kept)).status];
      if (states[0] !== 'suspended') {
        await new Promise(function (resolve) {
          setTimeout(resolve, 250);
        });
      }
    }
    check('to ' + how + ' the sponsor suspends the delegation naming them ' +
      'and no other', function () {
      assert.deepStrictEqual(states, ['suspended', 'active']);
    });
    if (how === 'disable') {
      await kit.admin(site(), '/users/enable', { user: name });
      const enabled = (await relationship(theirs)).status;
      check('and enabling them again resumes nothing', function () {
        assert.strictEqual(enabled, 'suspended');
      });
    }
  }
  log.debug('Leaving sponsors().');
}

// Realm A's id offered to every write in realm B, where an agent of the
// same display name lives.
async function otherRealmWrites(agentId) {
  log.debug('Entering otherRealmWrites().');
  const before = (await one(agentId)).body.agent;
  const saved = prefix;
  prefix = '/realm/' + REALM_B;
  const answers = [];
  for (const row of [['update', { owner: BOB }], ['activate', {}],
    ['suspend', {}], ['revoke', {}], ['terminate', {}],
    ['issueCredential', { kind: 'spiffe',
      ref: 'spiffe://example.test/b/' + STAMP }]]) {
    answers.push([row[0], await act(row[0], Object.assign({ id: agentId },
      row[1]))]);
  }
  prefix = saved;
  const after = (await one(agentId)).body.agent;
  check('realm B refuses every write to realm A\'s agent', function () {
    answers.forEach(function (row) {
      assert.ok(row[1].status === HttpStatus.BAD_REQUEST ||
        row[1].status === HttpStatus.NOT_FOUND,
      row[0] + ' ' + row[1].status + ' ' + row[1].text.slice(0, 200));
      assert.notStrictEqual(row[1].body && row[1].body.ok, true);
    });
    assert.deepStrictEqual(after, before);
  });
  log.debug('Leaving otherRealmWrites().');
}

// A THOUSAND IN ONE REALM. The last ones are registered, read and moved in
// about the time the first ones were: an act that listed the register would
// grow with it.
async function thousand() {
  log.debug('Entering thousand().');
  const total = 1000;
  const at = 20;
  const ids = [];
  const started = Date.now();
  for (let i = 0; i < total; i += at) {
    const made = await Promise.all(Array.from({ length: at },
      function (_none, n) {
        return act('create', Object.assign(people(), {
          purpose: 'many ' + (i + n) + ' ' + STAMP }));
      }));
    made.forEach(function (answer) {
      assert.strictEqual(answer.status, HttpStatus.OK,
        answer.text.slice(0, 300));
      ids.push(answer.body.agent.id);
    });
  }
  const tookMs = Date.now() - started;
  const last = ids[ids.length - 1];
  const from = Date.now();
  const read = await one(last);
  const active = await act('activate', { id: last });
  const actsMs = Date.now() - from;
  log.info('  ' + total + ' agents in ' + tookMs + ' ms; then a read and ' +
    'an activation in ' + actsMs + ' ms');
  check('a thousand agents are registered, and the last is read and ' +
    'activated', function () {
    assert.strictEqual(new Set(ids).size, total);
    assert.strictEqual(read.body.agent.purpose,
      'many ' + (total - 1) + ' ' + STAMP);
    assert.strictEqual(active.body.agent.lifecycle, 'active');
  });
  log.debug('Leaving thousand().');
}

async function main() {
  log.debug('Entering main().');
  await adminTokens();
  const made = await call('POST', '/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.net',
    name: 'agents (#3028)',
    overrides: { 'mail.transport': 'off' }
  });
  check('the realm is created', function () {
    assert.strictEqual(made.status, HttpStatus.OK,
      made.text.slice(0, 400));
  });
  realmMade = true;
  prefix = '/realm/' + REALM;
  await kit.classify(base + prefix);
  await person(ALICE);
  await person(BOB);
  // The API the delegations are for.
  await kit.admin(site(), '/applications/create', {
    identifier: 'agt-api-' + STAMP, kind: 'oauth2-client',
    name: 'agt-api-' + STAMP, protocols: ['oauth2'],
    fields: { oauthClientId: ['agt-api-' + STAMP],
              oauthAudience: ['https://agt.example.com'] } });

  const unnamed = await act('create', {});
  check('a create with no owner names an owner', function () {
    assert.strictEqual(unnamed.status, HttpStatus.BAD_REQUEST,
      unnamed.text.slice(0, 300));
    says(unnamed, NAME_OWNER);
  });

  const blankOwner = await act('create', {
    owner: '   ', sponsor: ALICE, purpose: 'blank ' + STAMP
  });
  check('a whitespace owner is a missing owner', function () {
    assert.strictEqual(blankOwner.status, HttpStatus.BAD_REQUEST,
      blankOwner.text.slice(0, 300));
    says(blankOwner, NAME_OWNER);
  });

  const unknownOwner = await act('create', {
    owner: 'nobody-' + STAMP, sponsor: ALICE,
    purpose: 'unknown ' + STAMP
  });
  check('an unknown owner is not a person', function () {
    assert.strictEqual(unknownOwner.status, HttpStatus.BAD_REQUEST,
      unknownOwner.text.slice(0, 300));
    says(unknownOwner, NOT_OWNER);
  });

  const unknownSponsor = await act('create', Object.assign(people(), {
    sponsor: 'nobody-' + STAMP, purpose: 'sponsor ' + STAMP
  }));
  check('an unknown sponsor is not a person', function () {
    assert.strictEqual(unknownSponsor.status, HttpStatus.BAD_REQUEST,
      unknownSponsor.text.slice(0, 300));
    says(unknownSponsor, NOT_SPONSOR);
  });

  const badExpiry = await act('create', Object.assign(people(), {
    expiresAt: 'tomorrow', purpose: 'when ' + STAMP
  }));
  check('an expiry that is not an instant is refused', function () {
    assert.strictEqual(badExpiry.status, HttpStatus.BAD_REQUEST,
      badExpiry.text.slice(0, 300));
    says(badExpiry, BAD_EXPIRY);
  });

  const badPurpose = await act('create', Object.assign(people(), {
    purpose: 'line\n' + STAMP
  }));
  check('a purpose with a newline is refused', function () {
    assert.strictEqual(badPurpose.status, HttpStatus.BAD_REQUEST,
      badPurpose.text.slice(0, 300));
    says(badPurpose, BAD_PURPOSE);
  });

  const created = await act('create', Object.assign(people(), {
    id: 'client-chosen', displayName: '   ', purpose: 'desk ' + STAMP,
    description: 'note'
  }));
  let first = null;
  check('a create starts pending and ignores a body id', function () {
    assert.strictEqual(created.status, HttpStatus.OK,
      created.text.slice(0, 400));
    assert.strictEqual(created.body.ok, true, created.text.slice(0, 300));
    first = created.body.agent;
    assert.ok(UUID.test(first.id), first.id);
    assert.notStrictEqual(first.id, 'client-chosen');
    assert.strictEqual(first.lifecycle, 'pending');
    assert.strictEqual(first.effectiveLifecycle, 'pending');
    assert.strictEqual(first.displayName, null);
    assert.strictEqual(first.purpose, 'desk ' + STAMP);
    assert.strictEqual(first.owner, first.sponsor);
    assert.ok(String(first.owner).indexOf(ALICE) >= 0, first.owner);
    assert.ok(String(first.dn).indexOf(',ou=agents,') >= 0, first.dn);
    assert.strictEqual(first.createdBy.length > 0, true);
    assert.notStrictEqual(first.createdBy, 'forged');
    assert.strictEqual(first.lifecycleChange.from, '');
    assert.strictEqual(first.lifecycleChange.to, 'pending');
    assert.strictEqual(first.lifecycleChange.reason, null);
    assert.strictEqual(created.body.message,
      'The agent ' + first.id + ' was registered and is pending.');
    assert.strictEqual(created.body.kind, undefined);
  });

  const owned = await act('create', {
    owner: first.dn, sponsor: ALICE, purpose: 'self ' + STAMP
  });
  check('an agent cannot own an agent', function () {
    assert.strictEqual(owned.status, HttpStatus.BAD_REQUEST,
      owned.text.slice(0, 300));
    says(owned, SELF);
  });

  const container = first.dn.slice(first.dn.indexOf(',') + 1);
  const contained = await act('create', {
    owner: container, sponsor: ALICE, purpose: 'box ' + STAMP
  });
  check('the agents container cannot own an agent', function () {
    assert.strictEqual(contained.status, HttpStatus.BAD_REQUEST,
      contained.text.slice(0, 300));
    says(contained, SELF);
  });

  const bare = await act('create', {
    owner: first.id, sponsor: ALICE, purpose: 'bare ' + STAMP
  });
  check('an agent id is not a person, and is not self-administration',
    function () {
      assert.strictEqual(bare.status, HttpStatus.BAD_REQUEST,
        bare.text.slice(0, 300));
      says(bare, NOT_OWNER);
    });

  const steps = ['activate', 'suspend', 'resume', 'restrict',
    'unrestrict', 'expire'];
  const expect = ['active', 'suspended', 'active', 'restricted', 'active',
    'expired'];
  for (let i = 0; i < steps.length; i += 1) {
    const moved = await act(steps[i], { id: first.id });
    const want = expect[i];
    check(steps[i] + ' stores ' + want, function () {
      assert.strictEqual(moved.status, HttpStatus.OK,
        moved.text.slice(0, 300));
      assert.strictEqual(moved.body.agent.lifecycle, want);
      assert.strictEqual(moved.body.agent.effectiveLifecycle, want);
      assert.strictEqual(moved.body.message,
        'The agent ' + first.id + ' is ' + want + '.');
    });
  }
  const readFirst = await one(first.id);
  check('the public lifecycle change has no history', function () {
    assert.strictEqual(readFirst.status, HttpStatus.OK,
      readFirst.text.slice(0, 300));
    assert.strictEqual(readFirst.body.agent.lifecycle, 'expired');
    assert.strictEqual(readFirst.body.agent.lifecycleChange.history,
      undefined);
  });
  const firstStored = storedHistory(await directoryEntry(first.id));
  check('the directory keeps each lifecycle transition', function () {
    assert.ok(firstStored.history.length >= 7,
      String(firstStored.history.length));
    assert.strictEqual(firstStored.history[0].from, '');
    assert.strictEqual(firstStored.history[0].to, 'pending');
    const last = firstStored.history[firstStored.history.length - 1];
    assert.strictEqual(last.from, 'active');
    assert.strictEqual(last.to, 'expired');
  });
  const audited = await lifecycleAudit(first.id);
  check('each lifecycle transition has its own audit row', function () {
    const rows = audited.rows.filter(function (row) {
      return row.target === first.id && row.action === 'agent.lifecycle';
    });
    assert.ok(rows.length >= 7, String(rows.length));
    const summaries = rows.map(function (row) {
      return row.summary;
    });
    assert.ok(summaries.indexOf('none to pending') >= 0,
      summaries.join(', '));
    assert.ok(summaries.indexOf('active to expired') >= 0,
      summaries.join(', '));
    rows.forEach(function (row) {
      assert.strictEqual(row.outcome, 'success', row.summary);
      assert.ok(!row.errorCode, row.summary);
    });
  });
  const resumeExpired = await act('resume', { id: first.id });
  check('a stored expired agent cannot be resumed', function () {
    assert.strictEqual(resumeExpired.status, HttpStatus.BAD_REQUEST,
      resumeExpired.text.slice(0, 300));
    says(resumeExpired, TERMINAL);
  });
  const suspendExpired = await act('suspend', { id: first.id });
  check('a stored expired agent cannot be suspended', function () {
    assert.strictEqual(suspendExpired.status, HttpStatus.BAD_REQUEST,
      suspendExpired.text.slice(0, 300));
    says(suspendExpired, NOT_ALLOWED);
  });
  const expireAgain = await act('expire', { id: first.id });
  check('expire of an expired agent stores expired', function () {
    assert.strictEqual(expireAgain.status, HttpStatus.OK,
      expireAgain.text.slice(0, 300));
    assert.strictEqual(expireAgain.body.agent.lifecycle, 'expired');
  });

  const pendingPast = await act('create', Object.assign(people(), {
    purpose: 'past ' + STAMP, expiresAt: PAST
  }));
  check('a pending agent past its expiry is still pending', function () {
    assert.strictEqual(pendingPast.status, HttpStatus.OK,
      pendingPast.text.slice(0, 300));
    assert.strictEqual(pendingPast.body.agent.lifecycle, 'pending');
    assert.strictEqual(pendingPast.body.agent.effectiveLifecycle,
      'expired');
  });
  const pastId = pendingPast.body.agent.id;
  const pendingExpire = await act('create', Object.assign(people(), {
    purpose: 'pending-expire ' + STAMP
  }));
  const pendingExpireId = pendingExpire.body.agent.id;
  const expiredPending = await act('expire', { id: pendingExpireId });
  check('expire of a pending agent stores expired', function () {
    assert.strictEqual(expiredPending.status, HttpStatus.OK,
      expiredPending.text.slice(0, 300));
    assert.strictEqual(expiredPending.body.agent.lifecycle, 'expired');
    assert.strictEqual(
      expiredPending.body.agent.lifecycleChange.history, undefined);
  });
  const resumePending = await act('resume', { id: pendingExpireId });
  check('an expired pending agent cannot be resumed', function () {
    assert.strictEqual(resumePending.status, HttpStatus.BAD_REQUEST,
      resumePending.text.slice(0, 300));
    says(resumePending, TERMINAL);
  });
  const activatePending = await act('activate', { id: pendingExpireId });
  check('an expired pending agent cannot be activated', function () {
    assert.strictEqual(activatePending.status, HttpStatus.BAD_REQUEST,
      activatePending.text.slice(0, 300));
    says(activatePending, NOT_ALLOWED);
  });
  const pendingStored = storedHistory(
    await directoryEntry(pendingExpireId));
  check('a pending expiry is kept in the directory history',
    function () {
      assert.ok(pendingStored.history.length >= 2,
        String(pendingStored.history.length));
      assert.strictEqual(pendingStored.history[0].from, '');
      assert.strictEqual(pendingStored.history[0].to, 'pending');
      const last = pendingStored.history[
        pendingStored.history.length - 1];
      assert.strictEqual(last.from, 'pending');
      assert.strictEqual(last.to, 'expired');
    });
  const activatedPast = await act('activate', { id: pastId });
  check('activating a past agent stores active and reads expired',
    function () {
      assert.strictEqual(activatedPast.status, HttpStatus.OK,
        activatedPast.text.slice(0, 300));
      assert.strictEqual(activatedPast.body.agent.lifecycle, 'active');
      assert.strictEqual(activatedPast.body.agent.effectiveLifecycle,
        'expired');
    });
  const still = await act('update', {
    id: pastId, displayName: 'still'
  });
  check('an active agent past its expiry can still be updated',
    function () {
      assert.strictEqual(still.status, HttpStatus.OK,
        still.text.slice(0, 300));
      assert.strictEqual(still.body.agent.displayName, 'still');
      assert.strictEqual(still.body.agent.lifecycle, 'active');
      assert.strictEqual(still.body.agent.effectiveLifecycle, 'expired');
    });
  const extended = await act('update', {
    id: pastId, expiresAt: FUTURE
  });
  check('a future expiry makes that agent active again', function () {
    assert.strictEqual(extended.status, HttpStatus.OK,
      extended.text.slice(0, 300));
    assert.strictEqual(extended.body.agent.effectiveLifecycle, 'active');
  });

  const held = await act('create', Object.assign(people(), {
    purpose: 'hold ' + STAMP
  }));
  const heldId = held.body.agent.id;
  await act('activate', { id: heldId });
  await act('suspend', { id: heldId });
  const heldPast = await act('update', { id: heldId, expiresAt: PAST });
  check('a suspended agent past its expiry stays suspended', function () {
    assert.strictEqual(heldPast.status, HttpStatus.OK,
      heldPast.text.slice(0, 300));
    assert.strictEqual(heldPast.body.agent.lifecycle, 'suspended');
    assert.strictEqual(heldPast.body.agent.effectiveLifecycle,
      'suspended');
  });
  const heldResume = await act('resume', { id: heldId });
  check('that suspended agent can be resumed', function () {
    assert.strictEqual(heldResume.status, HttpStatus.OK,
      heldResume.text.slice(0, 300));
    assert.strictEqual(heldResume.body.agent.lifecycle, 'active');
    assert.strictEqual(heldResume.body.agent.effectiveLifecycle,
      'expired');
  });

  const tight = await act('create', Object.assign(people(), {
    purpose: 'tight ' + STAMP
  }));
  const tightId = tight.body.agent.id;
  await act('activate', { id: tightId });
  await act('restrict', { id: tightId });
  await act('update', { id: tightId, expiresAt: PAST });
  const tightResume = await act('resume', { id: tightId });
  check('a restricted agent past its expiry cannot be resumed',
    function () {
      assert.strictEqual(tightResume.status, HttpStatus.BAD_REQUEST,
        tightResume.text.slice(0, 300));
      says(tightResume, TERMINAL);
    });

  const leaving = await act('create', Object.assign(people(), {
    purpose: 'left ' + STAMP
  }));
  const leftId = leaving.body.agent.id;
  await act('activate', { id: leftId });
  const revoked = await act('revoke', { id: leftId, reason: 'left' });
  check('revoke stores the reason and the lifecycle', function () {
    assert.strictEqual(revoked.status, HttpStatus.OK,
      revoked.text.slice(0, 300));
    assert.strictEqual(revoked.body.agent.lifecycle, 'revoked');
    assert.strictEqual(revoked.body.agent.lifecycleChange.reason, 'left');
    assert.strictEqual(revoked.body.agent.lifecycleChange.to, 'revoked');
  });
  const revokeAgain = await act('revoke', { id: leftId });
  check('revoke of a revoked agent stores revoked', function () {
    assert.strictEqual(revokeAgain.status, HttpStatus.OK,
      revokeAgain.text.slice(0, 300));
    assert.strictEqual(revokeAgain.body.agent.lifecycle, 'revoked');
  });
  const resumeRevoked = await act('resume', { id: leftId });
  check('a revoked agent cannot be resumed', function () {
    assert.strictEqual(resumeRevoked.status, HttpStatus.BAD_REQUEST,
      resumeRevoked.text.slice(0, 300));
    says(resumeRevoked, TERMINAL);
  });
  const activateRevoked = await act('activate', { id: leftId });
  check('a revoked agent cannot be activated', function () {
    assert.strictEqual(activateRevoked.status, HttpStatus.BAD_REQUEST,
      activateRevoked.text.slice(0, 300));
    says(activateRevoked, NOT_ALLOWED);
  });
  const updateRevoked = await act('update', {
    id: leftId, displayName: 'no'
  });
  check('a revoked agent cannot be updated', function () {
    assert.strictEqual(updateRevoked.status, HttpStatus.BAD_REQUEST,
      updateRevoked.text.slice(0, 300));
    says(updateRevoked, TERMINAL);
  });
  const terminated = await act('terminate', { id: leftId });
  check('terminate is the act a revoked agent still has', function () {
    assert.strictEqual(terminated.status, HttpStatus.OK,
      terminated.text.slice(0, 300));
    assert.strictEqual(terminated.body.agent.lifecycle, 'terminated');
  });
  const resumeTerminated = await act('resume', { id: leftId });
  check('a terminated agent cannot be resumed', function () {
    assert.strictEqual(resumeTerminated.status, HttpStatus.BAD_REQUEST,
      resumeTerminated.text.slice(0, 300));
    says(resumeTerminated, TERMINAL);
  });
  const terminateAgain = await act('terminate', { id: leftId });
  check('terminate of a terminated agent stores terminated',
    function () {
      assert.strictEqual(terminateAgain.status, HttpStatus.OK,
        terminateAgain.text.slice(0, 300));
      assert.strictEqual(terminateAgain.body.agent.lifecycle,
        'terminated');
    });
  const expireTerminated = await act('expire', { id: leftId });
  check('a terminated agent does not expire', function () {
    assert.strictEqual(expireTerminated.status, HttpStatus.BAD_REQUEST,
      expireTerminated.text.slice(0, 300));
    says(expireTerminated, NOT_ALLOWED);
  });
  const resumeAfter = await act('resume', { id: leftId });
  check('nor can it be resumed after that', function () {
    assert.strictEqual(resumeAfter.status, HttpStatus.BAD_REQUEST,
      resumeAfter.text.slice(0, 300));
    says(resumeAfter, TERMINAL);
  });
  const activateAfter = await act('activate', { id: leftId });
  check('nor activated', function () {
    assert.strictEqual(activateAfter.status, HttpStatus.BAD_REQUEST,
      activateAfter.text.slice(0, 300));
    says(activateAfter, NOT_ALLOWED);
  });

  const kept = await act('create', Object.assign(people(), {
    displayName: 'Kept', purpose: 'keep ' + STAMP, description: 'note'
  }));
  const keptId = kept.body.agent.id;
  const retitled = await act('update', {
    id: keptId, purpose: 'kept ' + STAMP
  });
  check('an omitted field is kept', function () {
    assert.strictEqual(retitled.status, HttpStatus.OK,
      retitled.text.slice(0, 300));
    assert.strictEqual(retitled.body.agent.displayName, 'Kept');
    assert.strictEqual(retitled.body.agent.purpose, 'kept ' + STAMP);
    assert.strictEqual(retitled.body.agent.description, 'note');
  });
  const cleared = await act('update', { id: keptId, displayName: '' });
  check('an empty display name clears it', function () {
    assert.strictEqual(cleared.status, HttpStatus.OK,
      cleared.text.slice(0, 300));
    assert.strictEqual(cleared.body.agent.displayName, null);
    assert.strictEqual(cleared.body.agent.purpose, 'kept ' + STAMP);
  });
  const clearOwner = await act('update', { id: keptId, owner: '' });
  check('an empty owner is not a clear', function () {
    assert.strictEqual(clearOwner.status, HttpStatus.BAD_REQUEST,
      clearOwner.text.slice(0, 300));
    says(clearOwner, NAME_OWNER);
  });
  const sponsored = await act('update', { id: keptId, sponsor: BOB });
  check('the sponsor can change while the owner stays', function () {
    assert.strictEqual(sponsored.status, HttpStatus.OK,
      sponsored.text.slice(0, 300));
    assert.ok(String(sponsored.body.agent.owner).indexOf(ALICE) >= 0,
      sponsored.body.agent.owner);
    assert.ok(String(sponsored.body.agent.sponsor).indexOf(BOB) >= 0,
      sponsored.body.agent.sponsor);
  });
  await act('update', { id: keptId, expiresAt: FUTURE });
  const clearedExpiry = await act('update', {
    id: keptId, expiresAt: ''
  });
  check('an empty expiry clears it', function () {
    assert.strictEqual(clearedExpiry.status, HttpStatus.OK,
      clearedExpiry.text.slice(0, 300));
    assert.strictEqual(clearedExpiry.body.agent.expiresAt, null);
  });

  await act('create', {
    owner: BOB, sponsor: BOB, purpose: 'bowner ' + STAMP
  });

  const listed = await call('GET', '/admin-api/agents?q=' +
    encodeURIComponent(STAMP) + '&per=1&page=9999');
  check('a page past the end is the last page', function () {
    noCode(listed.text);
    assert.strictEqual(listed.status, HttpStatus.OK,
      listed.text.slice(0, 300));
    assert.strictEqual(listed.body.page, listed.body.pages);
    assert.strictEqual(listed.body.agents.length, 1);
    assert.strictEqual(listed.body.agentsPaging.total,
      listed.body.matched);
    assert.strictEqual(listed.body.total, listed.body.matched);
    assert.ok(listed.body.pages >= 2, String(listed.body.pages));
    assert.strictEqual(listed.body.kind, undefined);
  });

  const unknownLife = await call('GET', '/admin-api/agents?q=' +
    encodeURIComponent(STAMP) + '&lifecycle=not-a-state');
  check('an unknown lifecycle matches nothing', function () {
    noCode(unknownLife.text);
    assert.strictEqual(unknownLife.status, HttpStatus.OK,
      unknownLife.text.slice(0, 300));
    assert.strictEqual(unknownLife.body.matched, 0);
    assert.strictEqual(unknownLife.body.agents.length, 0);
  });

  const fetched = await one(pastId);
  check('one agent is that agent', function () {
    assert.strictEqual(fetched.status, HttpStatus.OK,
      fetched.text.slice(0, 300));
    assert.strictEqual(fetched.body.found, true);
    assert.strictEqual(fetched.body.agent.id, pastId);
    assert.strictEqual(fetched.body.kind, undefined);
  });

  const missing = await one('missing-door');
  check('a missing agent is not found', function () {
    assert.strictEqual(missing.status, HttpStatus.NOT_FOUND,
      missing.text.slice(0, 300));
    assert.strictEqual(missing.body.found, false);
    assert.strictEqual(missing.body.agent, null);
    says(missing, 'No such agent.');
    assert.strictEqual(missing.body.kind, undefined);
  });

  const blankQuery = await call('GET', '/admin-api/agents?agent=%20%20%20');
  check('a blank agent query is the list', function () {
    noCode(blankQuery.text);
    assert.strictEqual(blankQuery.status, HttpStatus.OK,
      blankQuery.text.slice(0, 300));
    assert.ok(Array.isArray(blankQuery.body.agents),
      blankQuery.text.slice(0, 200));
  });

  const byOwner = await call('GET', '/admin-api/agents?q=' +
    encodeURIComponent(STAMP) + '&owner=' + encodeURIComponent(ALICE) +
    '&per=50');
  check('the owner filter keeps that person\'s agents', function () {
    noCode(byOwner.text);
    assert.strictEqual(byOwner.status, HttpStatus.OK,
      byOwner.text.slice(0, 300));
    assert.ok(byOwner.body.agents.length >= 1,
      String(byOwner.body.matched));
    byOwner.body.agents.forEach(function (row) {
      assert.ok(String(row.owner).indexOf(ALICE) >= 0, row.owner);
      assert.ok(String(row.owner).indexOf(BOB) < 0, row.owner);
      assert.ok(String(row.purpose || '').indexOf('bowner') < 0,
        row.purpose);
    });
  });

  const expired = await call('GET', '/admin-api/agents?q=' +
    encodeURIComponent(STAMP) + '&lifecycle=expired&per=50');
  check('the lifecycle filter is the lifecycle a reader sees',
    function () {
      noCode(expired.text);
      assert.strictEqual(expired.status, HttpStatus.OK,
        expired.text.slice(0, 300));
      assert.ok(expired.body.matched >= 1, String(expired.body.matched));
      expired.body.agents.forEach(function (row) {
        assert.strictEqual(row.effectiveLifecycle, 'expired');
      });
    });

  const unknown = await act('nope', {});
  check('an unknown action names the actions', function () {
    assert.strictEqual(unknown.status, HttpStatus.BAD_REQUEST,
      unknown.text.slice(0, 300));
    says(unknown, 'Unknown action "nope". The actions are: ' +
      ACTIONS + ', clientTokens.');
  });

  const hostMade = await act('create', Object.assign(people(), {
    displayName: 'Shared ' + STAMP, purpose: 'host ' + STAMP
  }));
  const hostId = hostMade.body.agent.id;
  await refusedWrite(hostId);
  await ownCaller(hostId);
  await urnCaller(hostId);
  await spiffeCaller(hostId);
  await otherPrincipals();
  await otherRealm(hostId, 'Shared ' + STAMP);
  await laterLife();
  await everyAct(hostId);
  await stewards();
  await cascades();
  await sponsors();
  await otherRealmWrites(hostId);
  await thousand();

  assert.ok(checks >= 70, 'only ' + checks + ' checks ran');
  log.info('sts_agent_identity: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

async function cleanup() {
  log.debug('Entering cleanup().');
  prefix = '';
  if (realmBMade) {
    const gone = await call('POST', '/admin-api/realms/remove',
      { id: REALM_B });
    log.info('removed the realm ' + REALM_B + ' (' + gone.status + ')');
  }
  if (realmMade) {
    const answer = await call('POST', '/admin-api/realms/remove',
      { id: REALM });
    log.info('removed the realm ' + REALM + ' (' + answer.status + ')');
  }
  log.debug('Leaving cleanup().');
}

async function run() {
  log.debug('Entering run().');
  try {
    await main();
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
    log.error('FAILED after ' + checks + ' check(s): ' +
      ((e && e.stack) || e));
    try {
      await cleanup();
    } catch (clean) {
      log.debug('Caught in run(): ' +
        ((clean && clean.message) || clean));
      // The failure above is the verdict. Cleanup is said and left.
      log.warn('could not clean up: ' +
        ((clean && clean.message) || clean));
    }
    log.debug('Leaving run(). Failed.');
    process.exit(1);
  }
  try {
    await cleanup();
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
    log.warn('could not clean up: ' + ((e && e.message) || e));
  }
  log.info('Test completed successfully.');
  log.debug('Leaving run().');
  process.exit(process.exitCode || 0);
}

run();
