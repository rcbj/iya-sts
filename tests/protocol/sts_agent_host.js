// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_host.js
//
// ===========================================================================
// AN AGENT RUNS ON A HOST, AND A HOLD STOPS IT THERE (#3028), OVER HTTP.
//
// Token exchange by an agent's own client, for the person who delegated
// to it, is what shows it:
//
//   * no host stores the client: refused
//   * a host does: a token is issued
//   * the person is held on that host: refused, whichever worker or node
//     answers, from the first request after the hold was placed
//   * another person's hold is not this one's
//   * restored: issued again
//   * the host is deleted: refused
//
// WHO PLACES AND RESTORES, AND WHO IS TOLD. An operator of the host, on
// owner:write and no administrator, does both; the owner of another host
// does neither, and nor does the operator held. A second restore is
// refused, and of several at once one is made. The person held and an
// administrator each read one notice for each act on /account-api, and are
// mailed one message; a refused act tells nobody.
//
// And the operations themselves: only admin:write creates, changes or
// deletes; the last owner stays; an owner the directory does not hold is
// refused; a request body opens no session; a hold names a host and a
// person this realm has, whatever `hosts` the body sends; the evidence
// link's addressee is what the register says and not what the body says.
//
// The mailed evidence link itself needs a mailbox and is
// `tests/agent_evidence_routes.js`'s. `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const ownPassword = require('./own_password');
const agentKit = require('./agent_job_kit.js');
const kit = require('./token_exchange_chain_kit');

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
  name: 'sts_agent_host',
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
const REALM = ('agth' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const ALICE = 'agth-alice-' + STAMP;
const BOB = 'agth-bob-' + STAMP;
const ADA = 'agth-ada-' + STAMP;
const EVE = 'agth-eve-' + STAMP;
const PASSWORD = 'Host-' + crypto.randomBytes(12).toString('base64url') +
  '-9a!';
const CLIENT = 'agth-agent-' + STAMP;
const LOGIN = 'agth-login-' + STAMP;
const OWNERS = 'agth-owners-' + STAMP;
const SECRET = crypto.randomBytes(24).toString('hex');
const PAYROLL = 'agth-payroll-' + STAMP;
// The application Eve's host runs (#3521).
const ELSEWHERE = 'agth-elsewhere-' + STAMP;
const AUDIENCE = 'https://payroll-' + STAMP + '.example.net/';
// A permission of the payroll's API, as a request and a delegation name it.
const SCOPE_NAME = 'payroll.read';
const SCOPE = AUDIENCE + SCOPE_NAME;
// The suite's mail catcher, over STARTTLS as sts_email_factor.js uses it.
// Product mode has no other transport for a job; without one the messages
// are captured, which development allows.
const MAIL = process.env.MAILPIT_API_URL ? {
  'mail.transport': 'smtp',
  'mail.smtpHost': process.env.MAILPIT_SMTP_HOST || 'mailpit',
  'mail.smtpPort': process.env.MAILPIT_SMTP_PORT || '1025',
  'mail.smtpTls': 'starttls', 'mail.smtpAuth': 'none',
  'mail.smtpCaFile': process.env.MAILPIT_CA_FILE ||
    '/run/sts-test/mailpit/server.crt',
  'mail.ratePerCategory': '30', 'mail.ratePerRecipient': '30'
} : { 'mail.transport': 'capture' };
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
// An access token names no session, and an agent's exchange needs one.
const TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id_token';
const CALLBACK = 'https://' + LOGIN + '.example.net/cb';
const HOSTS = '/admin-api/agent-hosts';
const HOLDS = '/admin-api/agent-holds';
const EVIDENCE = '/admin-api/agent-evidence';
const HELD = 'That agent is held on this host.';
const NO_HOST = 'Name the agent host.';
// Asked this many times in a row, so more than one worker or node answers.
const TIMES = 6;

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

function site() {
  log.debug('Entering site().');
  log.debug('Leaving site().');
  return base + prefix;
}

async function read(response) {
  log.debug('Entering read().');
  const text = await response.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in read(): ' + ((e && e.message) || e));
    // An HTML shell is not JSON. The status is what the check reads.
    body = null;
  }
  assert.ok(text.indexOf('STS-') < 0, text.slice(0, 400));
  log.debug('Leaving read(). status=' + response.status);
  return { status: response.status, body: body, text: text };
}

async function call(method, path, payload, token) {
  log.debug('Entering call(). ' + method + ' ' + path);
  const options = { method: method, redirect: 'manual',
    headers: { authorization: 'Bearer ' + (token || writer) } };
  if (payload !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(payload);
  }
  const answer = await read(await fetch(site() + path, options));
  log.debug('Leaving call().');
  return answer;
}

async function done(path, payload) {
  log.debug('Entering done(). ' + path);
  const answer = await call('POST', path, payload);
  assert.strictEqual(answer.status, HttpStatus.OK,
    path + ': ' + answer.text.slice(0, 400));
  assert.ok(answer.body && answer.body.ok !== false,
    answer.text.slice(0, 400));
  log.debug('Leaving done().');
  return answer.body;
}

function refused(answer, status, sentence) {
  log.debug('Entering refused().');
  assert.strictEqual(answer.status, status, answer.text.slice(0, 400));
  if (sentence) {
    assert.deepStrictEqual(answer.body && answer.body.errors, [sentence]);
  }
  log.debug('Leaving refused().');
}

async function token(where, fields, basic) {
  log.debug('Entering token().');
  const headers = { 'content-type': 'application/x-www-form-urlencoded' };
  if (basic) {
    headers.authorization = 'Basic ' +
      Buffer.from(basic).toString('base64');
  }
  const answer = await read(await fetch(where + '/oauth2/token', {
    method: 'POST', redirect: 'manual', headers: headers,
    body: new URLSearchParams(fields).toString()
  }));
  log.debug('Leaving token().');
  return answer;
}

async function adminToken(scope) {
  log.debug('Entering adminToken().');
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET || '';
  assert.ok(secret, 'STS_ADMIN_API_CLIENT_SECRET or ' +
    'ADMIN_API_CLIENT_SECRET is set');
  const answer = await token(base, { grant_type: 'client_credentials',
    scope: scope, resource: base + '/admin-api' },
  'sts-api-client:' + secret);
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  log.debug('Leaving adminToken().');
  return answer.body.access_token;
}

async function person(username) {
  log.debug('Entering person(). ' + username);
  const made = await done('/admin-api/users/create', {
    username: username, invent: false, credential: 'password',
    password: ownPassword.temporaryFor(PASSWORD),
    attributes: { cn: username, givenName: 'Agent', sn: username,
                  mail: username + '@' + REALM + '.example.net' }
  });
  await ownPassword.ownPassword(site(), username, PASSWORD,
    function (user, value) {
      return call('POST', '/admin-api/users/set-password',
        { user: user, password: value });
    });
  log.debug('Leaving person().');
  return made.dn;
}

async function client(identifier, grant, more) {
  log.debug('Entering client(). ' + identifier);
  await done('/admin-api/applications/create', {
    identifier: identifier, kind: 'oauth2-client', name: identifier,
    protocols: ['oauth2', 'oidc'],
    fields: Object.assign({
      oauthClientId: [identifier],
      oauthClientSecret: SECRET,
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthGrantType: [grant],
      oauthAllowedScope: ['openid', SCOPE],
      oauthRedirectUri: ['https://' + identifier + '.example.net/cb']
    }, more || {})
  });
  log.debug('Leaving client().');
}

// A person's own token for one of this service's two APIs.
async function personToken(username, api, scope) {
  log.debug('Entering personToken(). ' + username);
  const value = await agentKit.personToken(site(), { client: OWNERS,
    secret: SECRET, redirectUri: 'https://' + OWNERS + '.example.net/cb',
    username: username, password: PASSWORD, scope: scope,
    resource: site() + api });
  log.debug('Leaving personToken().');
  return value;
}

// What a person was told, by kind, as the portal's page reads it.
async function told(username) {
  log.debug('Entering told(). ' + username);
  const answer = await call('GET', '/account-api/agent-notifications',
    undefined, await personToken(username, '/account-api',
      'openid account:manage'));
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  log.debug('Leaving told().');
  return answer.body.rows;
}

// How many messages of a template were mailed to a person.
async function mailed(username, template) {
  log.debug('Entering mailed(). ' + username);
  const answer = await call('GET', '/admin-api/mail/outbox?q=' + username);
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  log.debug('Leaving mailed().');
  return answer.body.rows.filter(function (row) {
    return row.template === template && row.username === username;
  }).length;
}

// The agent asks for a token for the person, TIMES times.
async function exchanges(subject) {
  log.debug('Entering exchanges().');
  const out = [];
  for (let i = 0; i < TIMES; i += 1) {
    out.push(await token(site(), {
      grant_type: EXCHANGE, client_id: CLIENT, client_secret: SECRET,
      subject_token: subject, subject_token_type: TOKEN_TYPE,
      audience: AUDIENCE, scope: SCOPE
    }));
  }
  log.debug('Leaving exchanges().');
  return out;
}

function allIssued(answers) {
  log.debug('Entering allIssued().');
  answers.forEach(function (answer) {
    assert.strictEqual(answer.status, HttpStatus.OK,
      answer.text.slice(0, 400));
    assert.ok(answer.body && answer.body.access_token);
  });
  log.debug('Leaving allIssued().');
}

function allRefused(answers, sentence) {
  log.debug('Entering allRefused().');
  answers.forEach(function (answer) {
    assert.ok(answer.status >= HttpStatus.BAD_REQUEST &&
      answer.status < HttpStatus.INTERNAL_SERVER_ERROR,
    answer.status + ' ' + answer.text.slice(0, 400));
    assert.ok(!(answer.body && answer.body.access_token));
    assert.strictEqual(answer.body.error_description, sentence);
  });
  log.debug('Leaving allRefused().');
}

async function setUp() {
  log.debug('Entering setUp().');
  writer = await adminToken('admin:read admin:write');
  reader = await adminToken('admin:read');
  await done('/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.net', name: 'agent hosts (#3028)',
    overrides: MAIL
  });
  realmMade = true;
  prefix = '/realm/' + REALM;
  await agentKit.classify(base + prefix);
  const cast = { alice: await person(ALICE), bob: await person(BOB),
    ada: await person(ADA), eve: await person(EVE) };
  await done('/admin-api/rbac/grant', { username: ADA, role: 'write' });
  // The payroll's API defines the permission and accepts the agent's client.
  // The person's application delegates to it, so what the person signed in
  // for there can be exchanged for a token at the payroll.
  await client(PAYROLL, 'client_credentials', { oauthAudience: [AUDIENCE],
    oauthPermissionBaseUri: AUDIENCE, oauthPermission: [SCOPE_NAME] });
  await client(CLIENT, EXCHANGE, { oauthDelegatedPermission: [SCOPE],
    appDelegationSemantics: ['delegation', 'impersonation'],
    appAllowedToDelegateTo: [PAYROLL] });
  await done('/admin-api/applications/add', { application: PAYROLL,
    attribute: 'appAllowedToActOnBehalfOf', value: CLIENT });
  await client(LOGIN, 'authorization_code',
    { appAllowedToDelegateTo: [PAYROLL] });
  await client(OWNERS, 'authorization_code', {
    oauthAllowedScope: ['openid', 'owner:read', 'owner:write',
                        'account:manage'],
    oauthDelegatedPermission: ['urn:sts:admin-api:owner:read',
      'urn:sts:admin-api:owner:write',
      'urn:sts:account-api:account:manage']
  });
  const made = await done('/admin-api/agents/create', {
    owner: ALICE, sponsor: BOB, purpose: 'host ' + STAMP });
  cast.agent = made.agent.id;
  await done('/admin-api/agents/activate', { id: cast.agent });
  await done('/admin-api/agents/issueCredential', {
    id: cast.agent, kind: 'oauth-client', ref: CLIENT });
  await done('/admin-api/agent-delegations/grant', {
    delegator: cast.alice, delegate: 'urn:uuid:' + cast.agent,
    sponsor: cast.bob, scopes: [SCOPE], heldScopes: [SCOPE],
    audiences: [AUDIENCE], operations: ['read'],
    expiresAt: '2099-01-01T00:00:00Z',
    approval: 'none'
  });
  const granted = await kit.authorizationCode(site(), {
    clientId: LOGIN, redirectUri: CALLBACK, username: ALICE,
    password: PASSWORD, scope: 'openid' });
  const signed = await token(site(), { grant_type: 'authorization_code',
    code: granted.code, code_verifier: granted.verifier,
    redirect_uri: CALLBACK, client_id: LOGIN, client_secret: SECRET });
  assert.strictEqual(signed.status, HttpStatus.OK,
    signed.text.slice(0, 400));
  cast.token = signed.body.id_token;
  assert.ok(cast.token, 'an ID Token was issued');
  log.debug('Leaving setUp().');
  return cast;
}

async function hostRules(cast) {
  log.debug('Entering hostRules().');
  const wanted = { displayName: 'Gateway', owners: [ALICE],
                   clientId: CLIENT };
  const weak = await call('POST', HOSTS + '/create', wanted, reader);
  check('a token without admin:write creates no host', function () {
    assert.ok([HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN]
      .indexOf(weak.status) >= 0, weak.text.slice(0, 300));
  });
  const nobody = await call('POST', HOSTS + '/create',
    Object.assign({}, wanted, { owners: ['nobody-' + STAMP] }));
  check('an owner the directory does not hold is refused', function () {
    refused(nobody, HttpStatus.BAD_REQUEST, 'An owner, an operator or a ' +
      'supervisor has to be a person or a group in this directory.');
  });
  const none = await call('GET', HOSTS);
  check('neither left a host', function () {
    assert.deepStrictEqual(none.body.hosts, []);
  });
  const made = await done(HOSTS + '/create', Object.assign({
    id: 'chosen', realm: 'default', sessionId: 'from-the-body' }, wanted));
  const id = made.host.id;
  check('an administrator creates a host, and the body chooses neither ' +
    'its id nor its realm', function () {
    assert.ok(/^[0-9a-f-]{36}$/.test(id), id);
    assert.strictEqual(made.host.realm, REALM);
    assert.strictEqual(made.host.owners[0].toLowerCase(),
      cast.alice.toLowerCase());
    assert.strictEqual(made.host.live, 0);
  });
  const last = await call('POST', HOSTS + '/update',
    { host: id, owners: [] });
  check('the last owner cannot be removed', function () {
    refused(last, HttpStatus.BAD_REQUEST,
      'The last owner cannot be removed.');
  });
  const renamed = await done(HOSTS + '/update',
    { host: id, displayName: 'Gateway West', operators: [BOB] });
  const one = await call('GET', HOSTS + '?host=' + id);
  check('an administrator changes the host, and the next read says so',
    function () {
      assert.strictEqual(renamed.host.displayName, 'Gateway West');
      assert.strictEqual(one.body.host.displayName, 'Gateway West');
      assert.strictEqual(one.body.host.operators.length, 1);
    });
  await done(HOSTS + '/update', { host: id, displayName: 'Gateway West',
    authenticated: true, sessionId: 'from-the-body' });
  const after = await call('GET', HOSTS + '?host=' + id);
  check('a request body that claims a session opens none', function () {
    assert.strictEqual(after.body.host.live, 0);
    assert.strictEqual(after.body.host.unique, 0);
  });
  prefix = '';
  const elsewhere = await call('GET', HOSTS + '?host=' + id);
  prefix = '/realm/' + REALM;
  check('another realm does not know the host', function () {
    assert.strictEqual(elsewhere.status, HttpStatus.NOT_FOUND,
      elsewhere.text.slice(0, 300));
  });
  log.debug('Leaving hostRules().');
  return id;
}

async function holdRules(cast, id) {
  log.debug('Entering holdRules().');
  const forged = 'forged-' + STAMP;
  const unknown = await call('POST', HOLDS + '/place',
    { userId: ALICE, hostId: forged, hosts: [{ id: forged }] });
  check('a host only the body lists cannot be held', function () {
    refused(unknown, HttpStatus.BAD_REQUEST,
      'That host is not an agent host.');
  });
  const nobody = await call('POST', HOLDS + '/place',
    { userId: 'nobody-' + STAMP, hostId: id });
  check('nor can a person this realm does not have', function () {
    refused(nobody, HttpStatus.BAD_REQUEST, 'No such user.');
  });
  const weak = await call('POST', HOLDS + '/place',
    { userId: ALICE, hostId: id }, reader);
  check('a token without admin:write places no hold', function () {
    assert.ok([HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN]
      .indexOf(weak.status) >= 0, weak.text.slice(0, 300));
  });

  const placed = await done(HOLDS + '/place',
    { userId: ALICE, hostId: id.toUpperCase(), actor: 'forged',
      agentId: 'another', standingApprovalIds: ['forged'] });
  const held = await exchanges(cast.token);
  check('the person is held, whatever agent and approvals the body names, ' +
    'and every exchange from then on is refused',
    function () {
      assert.ok(!('agentIds' in placed.hold));
      assert.ok(JSON.stringify(placed.hold).indexOf('forged') < 0);
      assert.strictEqual(placed.hold.status, 'held');
      assert.notStrictEqual(placed.hold.actor, 'forged');
      allRefused(held, HELD);
    });
  const again = await done(HOLDS + '/place',
    { userId: cast.alice, hostId: id });
  const listed = await call('GET', HOLDS + '?host=' + id);
  check('a username and a DN are one person, with one hold', function () {
    assert.strictEqual(again.hold.id, placed.hold.id);
    assert.strictEqual(listed.body.total, 1, listed.text.slice(0, 400));
  });
  const asked = await call('POST', HOLDS + '/check',
    { agentId: cast.agent, userId: ALICE, hostId: id });
  const other = await call('POST', HOLDS + '/check',
    { agentId: cast.agent, userId: BOB, hostId: id });
  const hostless = await call('POST', HOLDS + '/check',
    { agentId: cast.agent, userId: BOB });
  check('the check says so, for that person only, and not without a host',
    function () {
      refused(asked, HttpStatus.BAD_REQUEST, HELD);
      assert.strictEqual(other.status, HttpStatus.OK,
        other.text.slice(0, 300));
      assert.strictEqual(other.body.held, false);
      refused(hostless, HttpStatus.BAD_REQUEST, NO_HOST);
    });
  const restored = await done(HOLDS + '/restore',
    { holdId: placed.hold.id });
  const freed = await exchanges(cast.token);
  check('restored, the agent proceeds', function () {
    assert.strictEqual(restored.hold.status, 'cleared');
    allIssued(freed);
  });
  const twice = await call('POST', HOLDS + '/restore',
    { holdId: placed.hold.id });
  check('a second restore is refused', function () {
    refused(twice, HttpStatus.BAD_REQUEST, 'That hold is already lifted.');
  });
  await toldOf(placed.hold.id, id);
  log.debug('Leaving holdRules().');
}

// After one placed, one placed again, one restored and one refused: one
// notice and one message of each kind, for the person and an administrator.
async function toldOf(holdId, hostId) {
  log.debug('Entering toldOf().');
  const seen = {};
  for (const name of [ALICE, ADA, BOB]) {
    seen[name] = (await told(name)).filter(function (row) {
      return row.ref === holdId;
    });
  }
  check('the person held and an administrator each read one notice of the ' +
    'hold and one of the restore, and nobody else any', function () {
    [ALICE, ADA].forEach(function (name) {
      assert.deepStrictEqual(seen[name].map(function (row) {
        return row.kind;
      }).sort(), ['hold-placed', 'hold-restored'],
      name + ': ' + JSON.stringify(seen[name]));
      seen[name].forEach(function (row) {
        assert.ok(row.summary.indexOf(ALICE) >= 0 &&
          row.summary.indexOf('Gateway West') >= 0 &&
          row.summary.indexOf(hostId) < 0, row.summary);
      });
    });
    assert.deepStrictEqual(seen[BOB], []);
  });
  const mail = [];
  for (const name of [ALICE, ADA, BOB]) {
    for (const template of ['agent-hold-placed', 'agent-hold-restored']) {
      mail.push(await mailed(name, template));
    }
  }
  check('and each is mailed one message of each', function () {
    assert.deepStrictEqual(mail, [1, 1, 1, 1, 0, 0]);
  });
  log.debug('Leaving toldOf().');
}

// Bob operates the host and administers nothing. Eve owns another one.
async function operatorRules(cast, id) {
  log.debug('Entering operatorRules().');
  await done(HOSTS + '/create', { displayName: 'Elsewhere',
    owners: [EVE],
    application: await agentKit.hostApplication(site(), ELSEWHERE) });
  const owner = 'openid owner:read owner:write';
  const bob = await personToken(BOB, '/admin-api', owner);
  const eve = await personToken(EVE, '/admin-api', owner);
  const body = { userId: ALICE, hostId: id };
  const strange = await call('POST', HOLDS + '/place', body, eve);
  const placed = await call('POST', HOLDS + '/place', body, bob);
  const held = await exchanges(cast.token);
  check('an operator of the host holds the person, and another host\'s ' +
    'owner does not', function () {
    refused(strange, HttpStatus.FORBIDDEN);
    assert.strictEqual(placed.status, HttpStatus.OK,
      placed.text.slice(0, 400));
    assert.strictEqual(placed.body.hold.actor, BOB);
    allRefused(held, HELD);
  });
  const asked = { holdId: placed.body.hold.id };
  const lift = await call('POST', HOLDS + '/restore', asked, eve);
  const mine = await call('GET', HOLDS + '?host=' + id, undefined, bob);
  const every = await call('GET', HOLDS, undefined, bob);
  check('nor restores it; an operator lists that host\'s holds and not ' +
    'the realm\'s', function () {
    refused(lift, HttpStatus.FORBIDDEN);
    assert.strictEqual(mine.status, HttpStatus.OK, mine.text.slice(0, 400));
    assert.strictEqual(mine.body.total, 1);
    refused(every, HttpStatus.FORBIDDEN);
  });
  const all = await Promise.all(Array.from({ length: TIMES }, function () {
    return call('POST', HOLDS + '/restore', asked, bob);
  }));
  const freed = await exchanges(cast.token);
  const notices = (await told(ALICE)).filter(function (row) {
    return row.kind === 'hold-restored';
  });
  check('of several restores at once one is made and told of', function () {
    const statuses = all.map(function (answer) {
      return answer.status;
    }).sort();
    assert.deepStrictEqual(statuses, [HttpStatus.OK].concat(
      new Array(TIMES - 1).fill(HttpStatus.BAD_REQUEST)),
    all.map(function (answer) {
      return answer.text.slice(0, 200);
    }).join(' '));
    assert.strictEqual(notices.length, 2, JSON.stringify(notices));
    allIssued(freed);
  });
  const own = await done(HOLDS + '/place', { userId: BOB, hostId: id });
  const self = await call('POST', HOLDS + '/restore',
    { holdId: own.hold.id }, bob);
  const passes = await exchanges(cast.token);
  await done(HOLDS + '/restore', { holdId: own.hold.id });
  check('an operator does not restore the hold on themselves, and it ' +
    'stops nobody else', function () {
    refused(self, HttpStatus.FORBIDDEN);
    allIssued(passes);
  });
  log.debug('Leaving operatorRules().');
}

async function evidenceRules(cast) {
  log.debug('Entering evidenceRules().');
  const stranger = await call('POST', EVIDENCE + '/offer', {
    agentId: cast.agent, addresseeDn: BOB, addresseeRole: 'owner' });
  check('a person the body calls the owner is not mailed a link',
    function () {
      refused(stranger, HttpStatus.BAD_REQUEST);
    });
  const unknown = await call('POST', EVIDENCE + '/offer', {
    agentId: crypto.randomUUID(), addresseeDn: ALICE });
  check('an agent the register does not hold has no link', function () {
    refused(unknown, HttpStatus.BAD_REQUEST, 'No such agent.');
  });
  log.debug('Leaving evidenceRules().');
}

async function main() {
  log.debug('Entering main().');
  const cast = await setUp();
  const before = await exchanges(cast.token);
  check('an agent whose client is on no host is refused', function () {
    allRefused(before, NO_HOST);
  });
  const id = await hostRules(cast);
  const onHost = await exchanges(cast.token);
  check('on a host, it exchanges the person\'s token', function () {
    allIssued(onHost);
  });
  await holdRules(cast, id);
  await operatorRules(cast, id);
  await evidenceRules(cast);
  await done(HOLDS + '/place', { userId: ALICE, hostId: id });
  const weak = await call('POST', HOSTS + '/delete', { host: id }, reader);
  await done(HOSTS + '/delete', { host: id });
  const gone = await exchanges(cast.token);
  const left = await call('GET', HOLDS);
  check('deleted by an administrator only, the host is no host again, and ' +
    'its holds went with it', function () {
    assert.ok([HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN]
      .indexOf(weak.status) >= 0, weak.text.slice(0, 300));
    allRefused(gone, NO_HOST);
    assert.strictEqual(left.body.total, 0, left.text.slice(0, 300));
  });
  assert.strictEqual(checks, 27, checks + ' checks ran');
  log.info('sts_agent_host: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

// The realm goes when the job passed; a failure leaves it to be read.
async function cleanup() {
  log.debug('Entering cleanup().');
  prefix = '';
  const answer = await call('POST', '/admin-api/realms/remove',
    { id: REALM });
  log.info('removed the realm ' + REALM + ' (' + answer.status + ')');
  log.debug('Leaving cleanup().');
}

async function run() {
  log.debug('Entering run().');
  try {
    await main();
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
    log.error('FAILED after ' + checks + ' check(s)' +
      (realmMade ? ', leaving the realm ' + REALM : '') + ': ' +
      ((e && e.stack) || e));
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
