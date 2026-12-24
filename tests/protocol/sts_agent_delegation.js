// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_delegation.js
//
// ===========================================================================
// DELEGATION RELATIONSHIPS (#3028, SECTIONS 6 AND 7), OVER HTTP.
//
// In a realm this job creates and removes: an administrator grants,
// suspends, resumes, revokes and reads a relationship. A token without
// admin:write is refused those writes. The read shows the delegator,
// the delegate, the sponsor, the constraints and the history. One
// direction is not the other direction. A child cannot widen. Depth,
// a cycle and a delegate the parent did not name are refused. Revoking
// the parent stores the child revoked, and resuming an agent does not
// resume it. A missing expiry is refused. The JSON never carries an STS-
// code. Every call sends an access token.
//
// WHAT THE DELEGATOR HOLDS IS THIS SERVICE'S ANSWER. The realm defines two
// permissions, one of them gated by a role. The person cannot delegate the
// gated one without the role, whatever heldScopes in the body says, and
// once the role is taken away the agent they gave it to cannot pass it on.
//
// An audience is asked the same way: the application registered with it
// names a role, and only a person who holds that role may delegate it.
//
// THE PERSON DOES IT THEMSELVES AS WELL. Signed in to the portal, they
// grant, read, suspend, resume and revoke their own, and cannot see or touch
// anybody else's. Each change is a success row in the audit log and an entry
// of the history, with who made it and by which door.
//
// SEVERAL AT ONCE: two children granted while the parent is revoked leave no
// child active under it. The longest chain is granted and one more hop is
// refused.
//
// The routes are the ones `mgmt-api/agent_delegations_api.ts` registers
// with `registerRoutes`. This job calls those paths. Issued-token
// intersection is `sts_agent_token.js`, which is a later job.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const agentKit = require('./agent_job_kit.js');
const portal = require('./portal_signin.js');
const registry = require('./sts_applications.js');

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
  name: 'sts_agent_delegation',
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
const REALM = ('del' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const ALICE = ('dela' + STAMP).slice(0, 32);
const BOB = ('delb' + STAMP).slice(0, 32);
const FUTURE = '2099-01-01T00:00:00Z';
const SOONER = '2098-06-01T00:00:00Z';
const LATER = '2099-06-01T00:00:00Z';
const AUDIENCE = 'https://payroll.example/api';
const OTHER = 'https://other.example/api';
const API = 'https://payroll-' + STAMP + '.example/';
const READ = API + 'read';
const PAY = API + 'pay';
const RESOURCE = 'payroll-api-' + STAMP;
const ROLE = 'payroll-payers-' + STAMP;
const VAULT = 'payroll-vault-' + STAMP;
const VAULT_API = 'https://vault-' + STAMP + '.example/api';
const KEEPER = 'payroll-keepers-' + STAMP;
const CARLA = ('delc' + STAMP).slice(0, 32);
const DAVE = ('deld' + STAMP).slice(0, 32);
const PASSWORD = 'Deleg-' + STAMP + '-9a!B';
const OWN = '/account-api/agent-delegations';
// `AgentDelegations.DEPTH_MAX`.
const DEPTH_MAX = 64;
const EXTRA = 'urn:uuid:00000000-0000-4000-8000-00000000c0de';
const PARTY = 'That party is not a person, a group, an application, ' +
  'or an agent.';
const DELEGATE = 'The delegate is not an agent registered in this realm.';
const DIRECTION = 'There is no delegation in that direction.';
const ALREADY = 'There is already a delegation in that direction.';
const WIDEN = 'A child delegation cannot widen a scope, an audience, ' +
  'a resource, an operation, an approval, a time, or the downstream list.';
const DEPTH = 'That delegation is deeper than the parent allows.';
const CYCLE = 'That delegation would repeat an agent already on ' +
  'the chain.';
const NAMED = 'That delegate is not one the parent delegation names.';
const EXPIRED = 'That delegation is expired or revoked.';
const NO_EXPIRY = 'A delegation must say when it expires.';
const HELD = 'That scope is not one the delegator holds.';
const TARGET = 'That audience or resource is not one the delegator may use.';
const STANDING = 'The delegator is not an enabled entry of this realm.';
const NAME = 'Name the relationship.';
const ACTIONS = 'grant, suspend, resume, complete, revoke';

let checks = 0;
let realmMade = false;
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

function bearer(token) {
  log.debug('Entering bearer().');
  log.debug('Leaving bearer().');
  return { authorization: 'Bearer ' + token };
}

function directAgent(dn) {
  log.debug('Entering directAgent().');
  const parts = String(dn || '').split(',');
  const yes = parts.length >= 2 &&
    parts[1].trim().toLowerCase() === 'ou=agents';
  log.debug('Leaving directAgent().');
  return yes;
}

async function mint(url, id, secret, scope, resource) {
  log.debug('Entering mint().');
  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    scope: scope,
    resource: resource
  });
  const response = await fetch(url, {
    method: 'POST', redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: 'Basic ' +
        Buffer.from(id + ':' + secret).toString('base64')
    },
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
    'admin:read admin:write', resource);
  reader = await mint(url, 'sts-api-client', secret, 'admin:read',
    resource);
  log.debug('Leaving adminTokens().');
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
  assert.ok(answer.body && answer.body.dn, answer.text.slice(0, 400));
  log.debug('Leaving person().');
  return answer.body.dn;
}

async function agent(owner, sponsor) {
  log.debug('Entering agent().');
  const made = await call('POST', '/admin-api/agents/create', {
    owner: owner, sponsor: sponsor,
    purpose: 'delegation ' + STAMP
  });
  noCode(made.text);
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 400));
  const row = made.body && made.body.agent;
  assert.ok(row && row.id && directAgent(row.dn), made.text.slice(0, 400));
  const activated = await call('POST', '/admin-api/agents/activate', {
    id: row.id
  });
  noCode(activated.text);
  assert.strictEqual(activated.status, HttpStatus.OK,
    activated.text.slice(0, 400));
  assert.strictEqual(activated.body.agent.lifecycle, 'active',
    activated.text.slice(0, 300));
  log.debug('Leaving agent().');
  return row;
}

async function act(action, payload, headers) {
  log.debug('Entering act(). ' + action);
  const answer = await call('POST',
    '/admin-api/agent-delegations/' + action, payload, headers);
  noCode(answer.text);
  log.debug('Leaving act().');
  return answer;
}

async function read(id, headers) {
  log.debug('Entering read().');
  const path = id ? '/admin-api/agent-delegations?relationship=' +
    encodeURIComponent(id) : '/admin-api/agent-delegations';
  const answer = await call('GET', path, undefined, headers);
  noCode(answer.text);
  log.debug('Leaving read().');
  return answer;
}

function root(delegator, delegate, sponsor, extra) {
  log.debug('Entering root().');
  const body = Object.assign({
    delegator: delegator,
    delegate: delegate,
    sponsor: sponsor,
    scopes: [READ],
    heldScopes: [READ],
    audiences: [AUDIENCE],
    operations: ['read'],
    expiresAt: FUTURE,
    approval: 'ciba',
    depth: 3,
    delegates: []
  }, extra || {});
  log.debug('Leaving root().');
  return body;
}

function refused(answer, status, sentence) {
  log.debug('Entering refused().');
  assert.strictEqual(answer.status, status, answer.text.slice(0, 400));
  says(answer, sentence);
  log.debug('Leaving refused().');
}

// A write with a token that lacks admin:write. The access policy refuses it
// before the operation is reached, in words that are the policy's own, so
// what is checked is the refusal; the read below checks nothing changed.
function deniedWrite(answer) {
  log.debug('Entering deniedWrite().');
  assert.strictEqual(answer.status, HttpStatus.FORBIDDEN,
    answer.text.slice(0, 400));
  assert.ok(!(answer.body && (answer.body.ok === true ||
    answer.body.relationship)), answer.text.slice(0, 400));
  log.debug('Leaving deniedWrite().');
}

async function done(path, payload) {
  log.debug('Entering done(). ' + path);
  const answer = await call('POST', '/admin-api/' + path, payload);
  assert.strictEqual(answer.status, HttpStatus.OK,
    path + ': ' + answer.text.slice(0, 400));
  log.debug('Leaving done().');
}

// The payroll API: `read` is anybody's to consent to, `pay` needs a role.
async function payrollApi() {
  log.debug('Entering payrollApi().');
  await done('applications/create', { identifier: RESOURCE,
    protocols: ['oauth2'], fields: { oauthClientId: RESOURCE,
      oauthAudience: [AUDIENCE],
      oauthPermissionBaseUri: API, oauthPermission: ['read', 'pay'] } });
  await done('applications/add', { application: RESOURCE,
    attribute: 'oauthRoleGatedPermission', value: 'pay' });
  await done('roles/create-role', { role: ROLE });
  await done('roles/add-permission', { role: ROLE, permission: PAY });
  await done('roles/create-role', { role: KEEPER });
  await done('applications/create', { identifier: VAULT,
    protocols: ['oauth2'], fields: { oauthAudience: [VAULT_API],
      appRequiredRole: [KEEPER] } });
  log.debug('Leaving payrollApi().');
}

async function heldAuthority(aliceDn, bobDn) {
  log.debug('Entering heldAuthority().');
  const first = await agent(ALICE, BOB);
  const second = await agent(ALICE, BOB);
  const urnFirst = 'urn:uuid:' + first.id;
  const urnSecond = 'urn:uuid:' + second.id;
  const wanted = root(aliceDn, urnFirst, bobDn, {
    scopes: [READ, PAY], heldScopes: [READ, PAY], delegates: [urnSecond] });
  const claimed = await act('grant', wanted);
  check('a role-gated scope is refused without the role, though the body ' +
    'says it is held', function () {
    refused(claimed, HttpStatus.BAD_REQUEST, HELD);
  });
  const holder = { role: ROLE, kind: 'user', member: ALICE };
  await done('roles/add-member', holder);
  delete wanted.heldScopes;
  const given = await act('grant', wanted);
  check('with the role it is granted, and the body need not say it is held',
    function () {
      assert.strictEqual(given.status, HttpStatus.OK,
        given.text.slice(0, 400));
      assert.deepStrictEqual(given.body.relationship.scopes, [READ, PAY]);
    });
  const child = { delegator: urnFirst, delegate: urnSecond,
    sponsor: bobDn, parent: given.body.relationship.id,
    scopes: [PAY], operations: ['read'], expiresAt: SOONER, depth: 1 };
  await done('roles/remove-member', holder);
  const lost = await act('grant', child);
  check('once the role is gone the agent cannot pass the scope on',
    function () {
      refused(lost, HttpStatus.BAD_REQUEST, HELD);
    });
  const rest = await act('grant', Object.assign({}, child,
    { scopes: [READ] }));
  check('and still passes on the scope that needs no role', function () {
    assert.strictEqual(rest.status, HttpStatus.OK, rest.text.slice(0, 400));
  });
  await act('revoke', { id: rest.body.relationship.id });
  await done('roles/add-member', holder);
  const back = await act('grant', child);
  check('the role back, the scope can be passed on again', function () {
    assert.strictEqual(back.status, HttpStatus.OK, back.text.slice(0, 400));
    assert.deepStrictEqual(back.body.relationship.scopes, [PAY]);
  });
  const nobody = await act('grant', root(aliceDn.replace(ALICE,
    'nobody' + STAMP), urnSecond, bobDn));
  check('a delegator who is not in the directory is refused', function () {
    refused(nobody, HttpStatus.BAD_REQUEST, STANDING);
  });
  log.debug('Leaving heldAuthority().');
}

// The audience twin of heldAuthority().
async function heldAudience(aliceDn, bobDn) {
  log.debug('Entering heldAudience().');
  const first = 'urn:uuid:' + (await agent(ALICE, BOB)).id;
  const second = 'urn:uuid:' + (await agent(ALICE, BOB)).id;
  const wanted = root(aliceDn, first, bobDn, { delegates: [second],
    audiences: [AUDIENCE, VAULT_API], resources: [VAULT_API] });
  const without = await act('grant', wanted);
  const asResource = await act('grant', root(aliceDn, first, bobDn,
    { resources: [VAULT_API] }));
  check('an audience, and a resource, is refused without the role its ' +
    'application requires', function () {
    refused(without, HttpStatus.BAD_REQUEST, TARGET);
    refused(asResource, HttpStatus.BAD_REQUEST, TARGET);
  });
  const holder = { role: KEEPER, kind: 'user', member: ALICE };
  await done('roles/add-member', holder);
  const given = await act('grant', wanted);
  check('with the role it is granted', function () {
    assert.strictEqual(given.status, HttpStatus.OK,
      given.text.slice(0, 400));
    assert.deepStrictEqual(given.body.relationship.audiences,
      [AUDIENCE, VAULT_API]);
  });
  const id = given.body.relationship.id;
  const child = { delegator: first, delegate: second, sponsor: bobDn,
    parent: id, scopes: [READ], audiences: [VAULT_API],
    operations: ['read'], expiresAt: SOONER, depth: 1 };
  await done('roles/remove-member', holder);
  const lost = await act('grant', child);
  const row = await read(id);
  check('once the role is gone nothing passes it on', function () {
    // Its only resource went with it, so nothing at all is left.
    refused(lost, HttpStatus.BAD_REQUEST, TARGET);
    assert.strictEqual(row.body.passesOn, null, row.text.slice(0, 600));
    assert.deepStrictEqual(row.body.relationship.audiences,
      [AUDIENCE, VAULT_API]);
  });
  await done('roles/add-member', holder);
  const back = await act('grant', child);
  const now = await read(id);
  check('the role back, the audience can be passed on again', function () {
    assert.strictEqual(back.status, HttpStatus.OK, back.text.slice(0, 400));
    assert.deepStrictEqual(now.body.passesOn.audiences,
      [AUDIENCE, VAULT_API]);
  });
  log.debug('Leaving heldAudience().');
}

// The success rows of one relationship, oldest first.
async function auditedChanges(id, count) {
  log.debug('Entering auditedChanges().');
  let rows = [];
  for (let i = 0; i < 20 && rows.length < count; i += 1) {
    const answer = await call('GET', '/admin-api/audit?per=500&q=' + id);
    assert.strictEqual(answer.status, HttpStatus.OK,
      answer.text.slice(0, 300));
    rows = (answer.body.rows || answer.body.events || [])
      .filter(function (one) {
        return one.target === id && one.outcome === 'success' &&
          /^delegation\./.test(one.action);
      });
    if (rows.length < count) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 250);
      });
    }
  }
  log.debug('Leaving auditedChanges().');
  return rows.reverse();
}

async function asThemselves() {
  log.debug('Entering asThemselves().');
  for (const name of [CARLA, DAVE]) {
    await registry.ensurePerson(site(), name, PASSWORD);
  }
  const helper = 'urn:uuid:' + (await agent(CARLA, CARLA)).id;
  const carla = await portal.signInToThePortal(site(), CARLA, log,
    { password: PASSWORD });
  const dave = await portal.signInToThePortal(site(), DAVE, log,
    { password: PASSWORD });
  const terms = { agent: helper, scopes: [READ], audiences: [AUDIENCE],
    operations: ['read'], expiresInDays: 30 };
  const over = await carla.act('/portal/agent-delegations',
    Object.assign({}, terms, { scopes: [READ, PAY] }));
  const vault = await carla.act('/portal/agent-delegations',
    Object.assign({}, terms, { audiences: [VAULT_API] }));
  const endless = Object.assign({}, terms);
  delete endless.expiresInDays;
  const open = await carla.act('/portal/agent-delegations', endless);
  check('a person cannot delegate a scope or an audience they do not ' +
    'have, or without an expiry', function () {
    [over, vault, open].forEach(function (one) {
      assert.strictEqual(one.status, HttpStatus.BAD_REQUEST,
        JSON.stringify(one.json));
      noCode(JSON.stringify(one.json));
    });
    says({ body: over.json }, HELD);
    says({ body: vault.json }, TARGET);
  });
  const made = await carla.act('/portal/agent-delegations', terms);
  assert.strictEqual(made.status, HttpStatus.OK, JSON.stringify(made.json));
  const id = made.json.id;
  const stored = await read(id);
  check('a person grants a delegation from themselves', function () {
    const row = stored.body.relationship;
    assert.ok(row.delegator.toLowerCase().indexOf(CARLA) >= 0,
      row.delegator);
    assert.strictEqual(row.sponsor, row.delegator);
    assert.strictEqual(row.delegate, helper);
    assert.strictEqual(row.status, 'active');
  });
  const own = await carla.api('GET', OWN);
  const his = await dave.api('GET', OWN);
  const peek = await dave.api('GET', OWN + '/delegation?id=' + id);
  const meddle = await dave.act('/portal/agent-delegations/delegation',
    { id: id, action: 'revoke' });
  check('each person sees and changes only their own', function () {
    assert.deepStrictEqual(own.json.rows.map(function (one) {
      return one.id;
    }), [id]);
    assert.deepStrictEqual(his.json.rows, []);
    assert.strictEqual(peek.status, HttpStatus.NOT_FOUND);
    assert.strictEqual(meddle.status, HttpStatus.NOT_FOUND);
  });
  const states = [];
  for (const action of ['suspend', 'resume', 'suspend']) {
    const done1 = await carla.act('/portal/agent-delegations/delegation',
      { id: id, action: action });
    assert.strictEqual(done1.status, HttpStatus.OK,
      JSON.stringify(done1.json));
    states.push((await read(id)).body.relationship.status);
  }
  check('they suspend it and resume it', function () {
    assert.deepStrictEqual(states, ['suspended', 'active', 'suspended']);
  });
  await act('suspend', { id: id });
  const denied = await carla.act('/portal/agent-delegations/delegation',
    { id: id, action: 'resume' });
  check('and do not resume what an administrator suspended', function () {
    assert.strictEqual(denied.status, HttpStatus.FORBIDDEN,
      JSON.stringify(denied.json));
  });
  const last = await carla.act('/portal/agent-delegations/delegation',
    { id: id, action: 'revoke' });
  const page = await carla.api('GET', OWN + '/delegation?id=' + id);
  check('they revoke it, and still read it with its history', function () {
    assert.strictEqual(last.status, HttpStatus.OK,
      JSON.stringify(last.json));
    assert.strictEqual(page.json.delegation.status, 'revoked');
    assert.deepStrictEqual(page.json.delegation.history.map(function (one) {
      return one.act + ' ' + one.yours;
    }), ['grant true', 'suspend true', 'resume true', 'suspend true',
      'suspend false', 'revoke true']);
  });
  const history = (await read(id)).body.relationship.history;
  const rows = await auditedChanges(id, history.length);
  check('the history and the audit log say each change and who made it',
    function () {
      assert.deepStrictEqual(history.map(function (one) {
        return one.act + ' ' + one.through;
      }), ['grant portal', 'suspend portal', 'resume portal',
        'suspend portal', 'suspend management', 'revoke portal']);
      assert.deepStrictEqual(rows.map(function (one) {
        return [one.action, one.actor].join(' ');
      }), history.map(function (one) {
        return ['delegation.' + one.act, one.actor].join(' ');
      }));
      assert.strictEqual(history[0].actor, CARLA);
      assert.ok(history[4].actor && history[4].actor !== CARLA,
        JSON.stringify(history[4]));
    });
  log.debug('Leaving asThemselves().');
}

// Each limit a child may not pass, beside the ones main() asks.
async function widening(aliceDn, bobDn) {
  log.debug('Entering widening().');
  const a = 'urn:uuid:' + (await agent(ALICE, BOB)).id;
  const b = 'urn:uuid:' + (await agent(ALICE, BOB)).id;
  const parent = await act('grant', root(aliceDn, a, bobDn, {
    delegates: [b], resources: [AUDIENCE], operations: ['list'],
    notBefore: '2020-06-01T00:00:00Z' }));
  assert.strictEqual(parent.status, HttpStatus.OK,
    parent.text.slice(0, 400));
  const child = { delegator: a, delegate: b, sponsor: bobDn,
    parent: parent.body.relationship.id, scopes: [READ],
    operations: ['list'], expiresAt: SOONER };
  const wider = [{ resources: [AUDIENCE, OTHER] },
    { operations: ['list', 'delete'] },
    { notBefore: '2020-01-01T00:00:00Z' }];
  for (const one of wider) {
    const answer = await act('grant', Object.assign({}, child, one));
    check('a child that widens ' + Object.keys(one)[0] + ' is refused',
      function () {
        refused(answer, HttpStatus.BAD_REQUEST, WIDEN);
      });
  }
  log.debug('Leaving widening().');
}

async function longestChain(aliceDn, bobDn) {
  log.debug('Entering longestChain().');
  const chain = [];
  for (let i = 0; i <= DEPTH_MAX; i += 1) {
    chain.push('urn:uuid:' + (await agent(ALICE, BOB)).id);
  }
  const over = await act('grant', root(aliceDn, chain[0], bobDn,
    { depth: DEPTH_MAX + 1 }));
  check('a delegation deeper than the most allowed is refused',
    function () {
      refused(over, HttpStatus.BAD_REQUEST, DEPTH);
    });
  let from = aliceDn;
  let parent = '';
  for (let i = 0; i < DEPTH_MAX; i += 1) {
    const answer = await act('grant', Object.assign(root(from, chain[i],
      bobDn, { depth: DEPTH_MAX - i, delegates: chain.slice(i + 1) }),
    parent ? { parent: parent } : {}));
    assert.strictEqual(answer.status, HttpStatus.OK, 'hop ' + (i + 1) +
      ': ' + answer.text.slice(0, 300));
    from = chain[i];
    parent = answer.body.relationship.id;
  }
  const row = await read(parent);
  const next = await act('grant', root(from, chain[DEPTH_MAX], bobDn,
    { depth: 1, parent: parent }));
  check('a chain of ' + DEPTH_MAX + ' is live at its end, and the next ' +
    'delegation is refused', function () {
    assert.deepStrictEqual(row.body.passesOn.scopes, [READ],
      row.text.slice(0, 400));
    refused(next, HttpStatus.BAD_REQUEST, DEPTH);
  });
  log.debug('Leaving longestChain().');
}

async function atOnce(aliceDn, bobDn) {
  log.debug('Entering atOnce().');
  const a = 'urn:uuid:' + (await agent(ALICE, BOB)).id;
  const kids = ['urn:uuid:' + (await agent(ALICE, BOB)).id,
    'urn:uuid:' + (await agent(ALICE, BOB)).id];
  const parent = await act('grant', root(aliceDn, a, bobDn,
    { delegates: kids }));
  const id = parent.body.relationship.id;
  const child = function (to) {
    return act('grant', { delegator: a, delegate: to, sponsor: bobDn,
      parent: id, scopes: [READ], operations: ['read'],
      expiresAt: SOONER, depth: 1 });
  };
  const all = await Promise.all([child(kids[0]), act('revoke', { id: id }),
    child(kids[1])]);
  const after = [];
  for (const one of [all[0], all[2]]) {
    if (one.status === HttpStatus.OK) {
      after.push(await read(one.body.relationship.id));
    }
  }
  const late = await child(kids[0]);
  check('two children granted while the parent is revoked are refused or ' +
    'unusable', function () {
    assert.strictEqual(all[1].status, HttpStatus.OK,
      all[1].text.slice(0, 300));
    [all[0], all[2]].forEach(function (one) {
      if (one.status !== HttpStatus.OK) {
        refused(one, HttpStatus.BAD_REQUEST, EXPIRED);
      }
    });
    after.forEach(function (one) {
      assert.strictEqual(one.body.passesOn, null, one.text.slice(0, 400));
    });
    refused(late, HttpStatus.BAD_REQUEST, EXPIRED);
  });
  log.debug('Leaving atOnce().');
}

async function main() {
  log.debug('Entering main().');
  await adminTokens();
  const made = await call('POST', '/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.net',
    name: 'delegations (#3028)',
    overrides: { 'mail.transport': 'off' }
  });
  check('the realm is created', function () {
    assert.strictEqual(made.status, HttpStatus.OK,
      made.text.slice(0, 400));
  });
  realmMade = true;
  prefix = '/realm/' + REALM;
  await agentKit.classify(base + prefix);
  await payrollApi();
  const aliceDn = await person(ALICE);
  const bobDn = await person(BOB);
  const agentA = await agent(ALICE, BOB);
  const agentB = await agent(ALICE, BOB);
  const urnA = 'urn:uuid:' + agentA.id;
  const urnB = 'urn:uuid:' + agentB.id;

  const noExpiry = Object.assign(root(aliceDn, urnA, bobDn), {});
  delete noExpiry.expiresAt;
  const missingExpiry = await act('grant', noExpiry);
  check('a grant with no expiry is refused', function () {
    refused(missingExpiry, HttpStatus.BAD_REQUEST, NO_EXPIRY);
  });

  const client = await act('grant', root('payroll-client', urnA, bobDn));
  check('a client id is not an agent', function () {
    refused(client, HttpStatus.BAD_REQUEST, PARTY);
  });
  const secret = await act('grant', root(
    'cn=carol,ou=secret-agents,dc=example,dc=com', urnA, bobDn));
  check('ou=secret-agents is not an agent', function () {
    refused(secret, HttpStatus.BAD_REQUEST, PARTY);
  });
  const smith = await act('grant', root(aliceDn,
    'cn=carol,ou=agentsmith,dc=example,dc=com', bobDn));
  check('ou=agentsmith is not an agent', function () {
    refused(smith, HttpStatus.BAD_REQUEST, PARTY);
  });
  const bare = await act('grant', root(aliceDn, agentA.id, bobDn));
  check('a bare UUID is not an agent id', function () {
    refused(bare, HttpStatus.BAD_REQUEST, PARTY);
  });

  const otherHeld = root(aliceDn, urnA, bobDn);
  otherHeld.heldScopes = [PAY];
  const notHeld = await act('grant', otherHeld);
  check('a scope the body does not list as held is refused', function () {
    refused(notHeld, HttpStatus.BAD_REQUEST, HELD);
  });

  const parentBody = root(aliceDn, urnA, bobDn, {
    delegates: [urnB, urnA]
  });
  const parent = await act('grant', parentBody);
  check('a person-to-agent grant stores that direction', function () {
    assert.strictEqual(parent.status, HttpStatus.OK,
      parent.text.slice(0, 400));
    const row = parent.body.relationship;
    assert.strictEqual(parent.body.ok, true);
    assert.strictEqual(parent.body.authority, false);
    assert.strictEqual(row.delegator, aliceDn);
    assert.strictEqual(row.delegate, urnA);
    assert.strictEqual(row.sponsor, bobDn);
    assert.deepStrictEqual(row.scopes, [READ]);
    assert.strictEqual(row.approval, 'ciba');
    assert.strictEqual(row.expiresAt, FUTURE);
    assert.strictEqual(row.status, 'active');
    assert.strictEqual(row.history.length, 1);
    assert.strictEqual(row.history[0].act, 'grant');
    assert.strictEqual(row.history[0].to, 'active');
  });
  const parentId = parent.body.relationship.id;

  const seen = await read(parentId);
  check('the read shows the delegator, the delegate and the history',
    function () {
      assert.strictEqual(seen.status, HttpStatus.OK,
        seen.text.slice(0, 400));
      const row = seen.body.relationship;
      assert.strictEqual(seen.body.authority, false);
      assert.strictEqual(row.delegator, aliceDn);
      assert.strictEqual(row.delegate, urnA);
      assert.strictEqual(row.sponsor, bobDn);
      assert.deepStrictEqual(row.scopes, [READ]);
      assert.deepStrictEqual(row.audiences, [AUDIENCE]);
      assert.strictEqual(row.history[0].act, 'grant');
    });

  const headers = bearer(reader);
  const denied = await act('grant', parentBody, headers);
  check('a token without admin:write does not grant', function () {
    deniedWrite(denied);
  });
  const denySuspend = await act('suspend', { id: parentId }, headers);
  check('a token without admin:write does not suspend', function () {
    deniedWrite(denySuspend);
  });
  const denyResume = await act('resume', { id: parentId }, headers);
  check('a token without admin:write does not resume', function () {
    deniedWrite(denyResume);
  });
  const denyRevoke = await act('revoke', { id: parentId }, headers);
  check('a token without admin:write does not revoke', function () {
    deniedWrite(denyRevoke);
  });
  const readable = await read(parentId, headers);
  check('a reader token can read the relationship', function () {
    assert.strictEqual(readable.status, HttpStatus.OK,
      readable.text.slice(0, 400));
    assert.strictEqual(readable.body.relationship.id, parentId);
    assert.strictEqual(readable.body.relationship.status, 'active');
    // None of the four refused writes above left a mark on it.
    assert.deepStrictEqual(readable.body.relationship,
      seen.body.relationship);
  });

  const again = await act('grant', parentBody);
  check('a second grant of the same direction is refused', function () {
    refused(again, HttpStatus.BAD_REQUEST, ALREADY);
  });
  const sameDn = await act('grant', root(aliceDn, agentA.dn, bobDn, {
    delegates: [urnB, urnA]
  }));
  check('the agent DN is the same delegate as the urn', function () {
    refused(sameDn, HttpStatus.BAD_REQUEST, ALREADY);
  });
  const reverse = await act('grant', root(urnA, aliceDn, bobDn));
  check('a grant from the agent back to the person is refused',
    function () {
      refused(reverse, HttpStatus.BAD_REQUEST, DELEGATE);
    });
  const forward = await read(parentId);
  check('the refused reverse does not rewrite the forward row',
    function () {
      assert.strictEqual(forward.status, HttpStatus.OK,
        forward.text.slice(0, 400));
      assert.strictEqual(forward.body.relationship.delegator, aliceDn);
      assert.strictEqual(forward.body.relationship.delegate, urnA);
    });

  const childBase = {
    delegator: agentA.dn,
    delegate: urnB,
    sponsor: bobDn,
    parent: parentId,
    scopes: [READ],
    heldScopes: [READ],
    operations: ['read'],
    expiresAt: SOONER
  };
  const wider = await act('grant', Object.assign({}, childBase, {
    scopes: [READ, PAY]
  }));
  check('a child that widens a scope is refused', function () {
    refused(wider, HttpStatus.BAD_REQUEST, WIDEN);
  });
  const widerAudience = await act('grant', Object.assign({}, childBase, {
    audiences: [AUDIENCE, OTHER]
  }));
  check('a child that widens an audience is refused', function () {
    refused(widerAudience, HttpStatus.BAD_REQUEST, WIDEN);
  });
  const weaker = await act('grant', Object.assign({}, childBase, {
    approval: 'none'
  }));
  check('a child that weakens approval is refused', function () {
    refused(weaker, HttpStatus.BAD_REQUEST, WIDEN);
  });
  const later = await act('grant', Object.assign({}, childBase, {
    expiresAt: LATER
  }));
  check('a child that outlasts the parent is refused', function () {
    refused(later, HttpStatus.BAD_REQUEST, WIDEN);
  });
  const downstream = await act('grant', Object.assign({}, childBase, {
    delegates: [urnB, EXTRA]
  }));
  check('a child that widens the downstream list is refused',
    function () {
      refused(downstream, HttpStatus.BAD_REQUEST, WIDEN);
    });
  // An agent that exists, so what is refused is that the parent does not
  // name it and not the agent.
  const stranger = await agent(ALICE, BOB);
  const unnamed = await act('grant', Object.assign({}, childBase, {
    delegate: 'urn:uuid:' + stranger.id
  }));
  check('a delegate the parent did not name is refused', function () {
    refused(unnamed, HttpStatus.BAD_REQUEST, NAMED);
  });
  const tooDeep = await act('grant', Object.assign({}, childBase, {
    depth: 4
  }));
  check('a child past the parent depth is refused', function () {
    refused(tooDeep, HttpStatus.BAD_REQUEST, DEPTH);
  });

  // Two hops deep, so the repeated agent below is refused for being
  // repeated and not for being one hop too many.
  const child = await act('grant', Object.assign({}, childBase, {
    depth: 2
  }));
  check('a contained child is granted', function () {
    assert.strictEqual(child.status, HttpStatus.OK,
      child.text.slice(0, 400));
    assert.strictEqual(child.body.authority, false);
    assert.strictEqual(child.body.relationship.delegator, agentA.dn);
    assert.strictEqual(child.body.relationship.delegate, urnB);
    assert.strictEqual(child.body.relationship.parent, parentId);
    assert.strictEqual(child.body.relationship.depth, 2);
    assert.strictEqual(child.body.relationship.status, 'active');
  });
  const childId = child.body.relationship.id;
  const loop = await act('grant', {
    delegator: urnB,
    delegate: urnA,
    sponsor: bobDn,
    parent: childId,
    scopes: [READ],
    heldScopes: [READ],
    operations: ['read'],
    expiresAt: SOONER,
    depth: 1
  });
  check('a cycle is refused', function () {
    refused(loop, HttpStatus.BAD_REQUEST, CYCLE);
  });

  const suspended = await act('suspend', { relationship: childId });
  check('suspend stores suspended on that relationship', function () {
    assert.strictEqual(suspended.status, HttpStatus.OK,
      suspended.text.slice(0, 400));
    assert.strictEqual(suspended.body.relationship.status, 'suspended');
  });
  const agentDown = await call('POST', '/admin-api/agents/suspend', {
    id: agentB.id
  });
  noCode(agentDown.text);
  assert.strictEqual(agentDown.status, HttpStatus.OK,
    agentDown.text.slice(0, 400));
  const agentUp = await call('POST', '/admin-api/agents/resume', {
    id: agentB.id
  });
  noCode(agentUp.text);
  check('resuming the agent does not resume the relationship',
    function () {
      assert.strictEqual(agentUp.status, HttpStatus.OK,
        agentUp.text.slice(0, 400));
      assert.strictEqual(agentUp.body.agent.lifecycle, 'active');
    });
  const still = await read(childId);
  check('the relationship stays suspended', function () {
    assert.strictEqual(still.status, HttpStatus.OK,
      still.text.slice(0, 400));
    assert.strictEqual(still.body.relationship.status, 'suspended');
  });
  const resumed = await act('resume', { id: childId });
  check('resume of the relationship id stores active', function () {
    assert.strictEqual(resumed.status, HttpStatus.OK,
      resumed.text.slice(0, 400));
    assert.strictEqual(resumed.body.relationship.status, 'active');
    assert.strictEqual(resumed.body.authority, false);
  });

  const revoked = await act('revoke', { id: parentId });
  check('revoke of the parent stores it revoked', function () {
    assert.strictEqual(revoked.status, HttpStatus.OK,
      revoked.text.slice(0, 400));
    assert.strictEqual(revoked.body.relationship.status, 'revoked');
  });
  const childRevoked = await read(childId);
  check('the child is stored revoked with the parent', function () {
    assert.strictEqual(childRevoked.status, HttpStatus.OK,
      childRevoked.text.slice(0, 400));
    assert.strictEqual(childRevoked.body.relationship.status, 'revoked');
  });
  const hold = await call('POST', '/admin-api/agents/suspend', {
    id: agentA.id
  });
  noCode(hold.text);
  assert.strictEqual(hold.status, HttpStatus.OK, hold.text.slice(0, 400));
  const release = await call('POST', '/admin-api/agents/resume', {
    id: agentA.id
  });
  noCode(release.text);
  assert.strictEqual(release.status, HttpStatus.OK,
    release.text.slice(0, 400));
  const afterAgent = await read(childId);
  check('resuming the parent agent does not revive the child',
    function () {
      assert.strictEqual(afterAgent.status, HttpStatus.OK,
        afterAgent.text.slice(0, 400));
      assert.strictEqual(afterAgent.body.relationship.status, 'revoked');
    });
  const revive = await act('resume', { id: childId });
  check('a revoked child is not resumed by its relationship id',
    function () {
      refused(revive, HttpStatus.BAD_REQUEST, EXPIRED);
    });

  const unnamedRead = await read('');
  check('a read that names nothing is a page of the newest', function () {
    assert.strictEqual(unnamedRead.status, HttpStatus.OK,
      unnamedRead.text.slice(0, 400));
    const ids = unnamedRead.body.relationships.map((one) => one.id);
    assert.ok(ids.indexOf(childId) >= 0, JSON.stringify(ids));
    assert.strictEqual(unnamedRead.body.paging.total, ids.length);
    assert.strictEqual(unnamedRead.body.relationship, undefined);
  });
  const missing = await read('00000000-0000-4000-8000-00000000ffff');
  check('a read of an unknown relationship is not found', function () {
    refused(missing, HttpStatus.NOT_FOUND, DIRECTION);
  });
  const blank = await act('suspend', {});
  check('a suspend with no relationship id is refused', function () {
    refused(blank, HttpStatus.BAD_REQUEST, NAME);
  });
  const unknown = await act('nope', {});
  check('an unknown action names the actions', function () {
    refused(unknown, HttpStatus.BAD_REQUEST,
      'Unknown action "nope". The actions are: ' + ACTIONS + '.');
  });

  await heldAuthority(aliceDn, bobDn);
  await heldAudience(aliceDn, bobDn);
  await widening(aliceDn, bobDn);
  await atOnce(aliceDn, bobDn);
  await longestChain(aliceDn, bobDn);
  await asThemselves();

  assert.ok(checks >= 62, 'only ' + checks + ' checks ran');
  log.info('sts_agent_delegation: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

async function cleanup() {
  log.debug('Entering cleanup().');
  prefix = '';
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
