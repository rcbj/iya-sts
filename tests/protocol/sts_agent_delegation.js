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
// The routes are the ones `mgmt-api/agent_delegations_api.ts` registers
// with `registerRoutes`. This job calls those paths. Issued-token
// intersection is `sts_agent_token.js`, which is a later job.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');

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
const EXTRA = 'urn:uuid:00000000-0000-4000-8000-00000000c0de';
const PARTY = 'That party is not a person, a group, an application, ' +
  'or an agent.';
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
const STANDING = 'The delegator is not an enabled entry of this realm.';
const NAME = 'Name the relationship.';
const ACTIONS = 'grant, suspend, resume, revoke';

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
      oauthPermissionBaseUri: API, oauthPermission: ['read', 'pay'] } });
  await done('applications/add', { application: RESOURCE,
    attribute: 'oauthRoleGatedPermission', value: 'pay' });
  await done('roles/create-role', { role: ROLE });
  await done('roles/add-permission', { role: ROLE, permission: PAY });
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
    scopes: [PAY], expiresAt: SOONER, depth: 1 };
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
      refused(reverse, HttpStatus.BAD_REQUEST, DIRECTION);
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
  check('a read with no relationship id is refused', function () {
    refused(unnamedRead, HttpStatus.BAD_REQUEST, NAME);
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

  assert.ok(checks >= 45, 'only ' + checks + ' checks ran');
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
