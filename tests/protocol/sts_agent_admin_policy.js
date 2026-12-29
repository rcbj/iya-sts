// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_admin_policy.js
//
// ===========================================================================
// WHO ADMINISTERS AN AGENT IS THE REALM'S ACCESS-CONTROL POLICY (#3028), OVER
// HTTP. An owner, an operator, a stranger and an administrator, each with a
// token of their own, and the policy edited between two askings of the same
// thing.
//
// 1. With the built-in policy: the owner and an operator change an agent, a
//    stranger does not, and an operator changes neither its sponsor nor its
//    operators. An administrator does not lift the hold on themselves.
// 2. The realm stores the policy with other answers, and each answer above
//    turns over. The stored one deleted, they are what they were.
// 3. The stored policy disabled, nothing decides: an agent operation is
//    refused, to an administrator too, who may still suspend an agent and
//    place a hold. What is not about agents answers as before.
// 4. The user portal asks the same policy.
//
// The rules one by one are `tests/agent_admin_policy.js`'s. `local: true`.
// The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const ownPassword = require('./own_password');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_admin_policy',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('aap' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const PASSWORD = 'Policy-' + crypto.randomBytes(12).toString('base64url') +
  '-9a!';
const SECRET = crypto.randomBytes(24).toString('hex');
const CLIENT = 'aap-login-' + STAMP;
const REDIRECT = 'https://' + CLIENT + '.example.net/cb';
const POLICY = 'access-control';
const NO_POLICY = 'STS-AGENT-0518';

const job = kit.counter(log);
const world = { tokens: {} };

async function person(name) {
  log.debug('Entering person(). ' + name);
  const username = 'aap-' + name + '-' + STAMP;
  await kit.admin(BASE, '/users/create', { username: username,
    invent: false, credential: 'password',
    password: ownPassword.temporaryFor(PASSWORD), attributes: {
      cn: username, sn: name, givenName: name,
      mail: username + '@example.com' } });
  await ownPassword.ownPassword(BASE, username, PASSWORD,
    function (user, value) {
      return kit.call('POST', BASE + '/admin-api/users/set-password',
        { user: user, password: value });
    });
  world[name] = { name: username, dn: await kit.personDn(BASE, username) };
  log.debug('Leaving person().');
}

async function tokenOf(name, scope, api) {
  log.debug('Entering tokenOf(). ' + name);
  const value = await kit.personToken(BASE, { client: CLIENT,
    secret: SECRET, redirectUri: REDIRECT, username: world[name].name,
    password: PASSWORD, scope: scope, resource: BASE + api });
  log.debug('Leaving tokenOf().');
  return { authorization: 'Bearer ' + value };
}

function api(path, body, who) {
  log.debug('Entering api(). ' + path);
  log.debug('Leaving api().');
  return kit.call(body ? 'POST' : 'GET', BASE + '/admin-api' + path, body,
    who && world.tokens[who]);
}

// Stores the realm's own access-control policy, with these answers.
function policy(answers) {
  log.debug('Entering policy().');
  const body = { template: POLICY, name: POLICY };
  Object.keys(answers).forEach(function (name) {
    body['p_' + name] = answers[name];
  });
  log.debug('Leaving policy().');
  return kit.admin(BASE, '/xacml/create-from-template', body);
}

function permits(r, what) {
  log.debug('Entering permits(). ' + what);
  job.check(what, function () {
    assert.ok(r.status === HttpStatus.OK && r.json.ok !== false,
      r.status + ' ' + r.text.slice(0, 400));
  });
  log.debug('Leaving permits().');
}

function refuses(r, what) {
  log.debug('Entering refuses(). ' + what);
  job.check(what, function () {
    assert.ok([HttpStatus.FORBIDDEN, HttpStatus.BAD_REQUEST]
      .indexOf(r.status) >= 0 && r.json.ok !== true,
    r.status + ' ' + r.text.slice(0, 400));
    assert.ok(r.text.indexOf('STS-') < 0, 'a code was sent: ' + r.text);
  });
  log.debug('Leaving refuses().');
}

// A refusal recorded under its code, which the answer does not carry.
async function refusesAs(code, fn, what) {
  log.debug('Entering refusesAs(). ' + what);
  await kit.refusedAs(BASE, code, fn, function (r) {
    return [HttpStatus.FORBIDDEN, HttpStatus.BAD_REQUEST]
      .indexOf(r.status) >= 0;
  });
  job.check(what + ' (' + code + ')', function () {
    log.debug('The kit has read the answer and the audit row.');
  });
  log.debug('Leaving refusesAs().');
}

function purpose(who, text) {
  log.debug('Entering purpose(). ' + who);
  log.debug('Leaving purpose().');
  return api('/agents/update', { id: world.agent, purpose: text }, who);
}

// The operators, with one more. A list that is what the agent has already is
// no change, and no question.
function operators(who, added) {
  log.debug('Entering operators(). ' + who);
  log.debug('Leaving operators().');
  return api('/agents/update', { id: world.agent,
    operators: [world.oper.name, world[added].name] }, who);
}

function restore(who, id) {
  log.debug('Entering restore(). ' + who);
  log.debug('Leaving restore().');
  return api('/agent-holds/restore', { holdId: id }, who);
}

async function setUp() {
  log.debug('Entering setUp().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent administration (#3028)',
    overrides: { 'mail.transport': 'off' } });
  for (const name of ['owner', 'oper', 'nell', 'ada']) {
    await person(name);
  }
  await kit.admin(BASE, '/rbac/grant', { username: world.ada.name,
    role: 'write' });
  await kit.admin(BASE, '/applications/create', { identifier: CLIENT,
    kind: 'oauth2-client', name: CLIENT,
    protocols: ['oauth2', 'oidc'], fields: {
      oauthClientId: [CLIENT], oauthClientSecret: SECRET,
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthGrantType: ['authorization_code'], oauthResponseType: ['code'],
      oauthAllowedScope: ['openid', 'owner:read', 'owner:write',
        'admin:read', 'admin:write', 'account:manage'],
      oauthDelegatedPermission: ['urn:sts:admin-api:owner:read',
        'urn:sts:admin-api:owner:write', 'urn:sts:admin-api:admin:read',
        'urn:sts:admin-api:admin:write',
        'urn:sts:account-api:account:manage'],
      oauthRedirectUri: [REDIRECT] } });
  const made = await kit.admin(BASE, '/agents/create', {
    owner: world.owner.name, sponsor: world.owner.name,
    operators: [world.oper.name], purpose: 'policy ' + STAMP });
  world.agent = made.agent.id;
  await kit.admin(BASE, '/agents/activate', { id: world.agent });
  // The host runs an application of its own (#3521).
  const host = await kit.admin(BASE, '/agent-hosts/create', {
    displayName: 'policy ' + STAMP, owners: [world.owner.dn],
    operators: [world.oper.dn],
    application: await kit.hostApplication(BASE, CLIENT + '-host') });
  world.host = host.host.id;
  for (const name of ['owner', 'oper', 'nell']) {
    world.tokens[name] = await tokenOf(name, 'openid owner:read owner:write',
      '/admin-api');
  }
  world.tokens.ada = await tokenOf('ada', 'openid admin:read admin:write',
    '/admin-api');
  world.portal = await tokenOf('owner', 'openid account:manage',
    '/account-api');
  log.debug('Leaving setUp().');
}

async function builtIn() {
  log.debug('Entering builtIn().');
  permits(await purpose('owner', 'one'), '1. the owner changes the agent');
  permits(await purpose('oper', 'two'), '1. and so does an operator');
  refuses(await purpose('nell', 'three'), '1. a stranger does not');
  refuses(await api('/agents/update', { id: world.agent,
    sponsor: world.oper.name }, 'oper'),
  '1. an operator does not change the sponsor');
  refuses(await operators('oper', 'ada'), '1. nor the operators');
  const hold = await kit.hold(BASE, world.ada.dn, world.host);
  await refusesAs('STS-AGENT-0471', function () {
    return restore('ada', hold);
  }, '1. an administrator does not lift the hold on themselves');
  permits(await restore('oper', hold), '1. an operator of the host does');
  log.debug('Leaving builtIn().');
}

async function edited() {
  log.debug('Entering edited().');
  await policy({ ownerAgentActions: 'read' });
  refuses(await purpose('owner', 'four'),
    '2. a policy that lists no update refuses the owner');
  permits(await purpose('ada', 'five'), '2. and not an administrator');
  await policy({ operatorProtectedAttributes: 'owner, sponsor',
                 forbidLiftingOwnHold: 'no' });
  permits(await operators('oper', 'ada'),
    '2. a policy that does not keep the operators lets an operator');
  const hold = await kit.hold(BASE, world.ada.dn, world.host);
  permits(await restore('ada', hold),
    '2. and one that lets a person lift their own hold does');
  await kit.admin(BASE, '/xacml/delete', { name: POLICY });
  refuses(await operators('oper', 'nell'),
    '2. the stored policy deleted, the answer is what it was');
  permits(await purpose('owner', 'six'), '2. for the owner too');
  log.debug('Leaving edited().');
}

function delegations() {
  log.debug('Entering delegations().');
  log.debug('Leaving delegations().');
  return kit.call('GET', BASE + '/account-api/agent-delegations', undefined,
    world.portal);
}

async function none() {
  log.debug('Entering none().');
  permits(await delegations(), '4. a person reads their delegations');
  await policy({});
  await kit.admin(BASE, '/xacml/disable', { name: POLICY });
  await refusesAs(NO_POLICY, function () {
    return purpose('ada', 'seven');
  }, '3. with no policy, an administrator does not change an agent');
  // A host that names an application of its own (#3521), so that what
  // refuses it is the policy.
  const another = await kit.hostApplication(BASE, CLIENT + '-another');
  await refusesAs(NO_POLICY, function () {
    return api('/agent-hosts/create', { displayName: 'x',
      owners: [world.owner.dn], application: another }, 'ada');
  }, '3. nor create a host');
  await refusesAs(NO_POLICY, function () {
    return api('/agent-evidence/offer', { agentId: world.agent,
      addresseeDn: world.owner.dn }, 'ada');
  }, '3. nor have a workload-evidence link sent');
  refuses(await purpose('owner', 'eight'), '3. nor does the owner');
  permits(await api('/agents/suspend', { id: world.agent }, 'ada'),
    '3. an administrator still suspends an agent');
  const hold = await api('/agent-holds/place', { userId: world.nell.dn,
    hostId: world.host }, 'ada');
  permits(hold, '3. and places a hold');
  await refusesAs(NO_POLICY, function () {
    return restore('ada', hold.json.hold.id);
  }, '3. and does not lift it');
  permits(await api('/users', undefined, 'ada'),
    '3. what is not about agents answers as before');
  refuses(await delegations(), '4. the portal is refused with no policy');

  await policy({ permitAgentAdministration: 'no' });
  refuses(await purpose('ada', 'nine'),
    '3. switched off by the policy, an administrator is refused too');
  await kit.admin(BASE, '/xacml/delete', { name: POLICY });
  permits(await delegations(), '4. and the built-in policy lets them again');
  log.debug('Leaving none().');
}

async function main() {
  log.debug('Entering main().');
  await setUp();
  await builtIn();
  await edited();
  await none();
  assert.ok(job.checks >= 25, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
