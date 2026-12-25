// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_registration.js
//
// ===========================================================================
// AN AGENT REGISTERS ITSELF OVER HTTP (#3309): RFC 7591 AND ONE MEMBER
//
// `docs/v1.3.x/agent-registration.md` is the specification this follows, as a
// client would that knows nothing else of this service. The software's
// publisher signs the statement with a key of its own.
//
// 1. Off, the default: no version in the metadata, a client and no agent.
// 2. On: the metadata names the version, and one request makes a client and a
//    pending agent. The realm's person answers for it.
// 3. A pending agent gets no token. Activated by an administrator, the same
//    request is answered with one.
// 4. Each refusal, under its own code and with no code sent.
// 5. The registration access token reads, and changes and deletes nothing.
// 6. One instance sent several times at once is one agent.
// 7. A statement that was altered, or that nobody trusted signed, registers
//    nothing, and a registration that describes no agent is as it was.
//
// `local: true`: the extension is ours. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const platforms = require('./agent_platform_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const registry = require('./sts_applications.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_registration',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('agr' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const PUBLISHER = 'agr-publisher-' + STAMP;
const KEEPER = 'agr-keeper-' + STAMP;

const job = kit.counter(log);
const state = {};

function described(more) {
  log.debug('Entering described().');
  log.debug('Leaving described().');
  return Object.assign({ version: '1', name: 'Night assistant',
    purpose: 'Reads what is waiting.' }, more || {});
}

// Registers the client whose publisher describes the agent as `member`.
function register(member, beside) {
  log.debug('Entering register().');
  log.debug('Leaving register().');
  return kit.call('POST', BASE + '/oauth2/register', Object.assign({
    client_name: 'Night assistant', grant_types: ['client_credentials'],
    token_endpoint_auth_method: 'client_secret_post',
    software_statement: state.publisher.sign({ aud: state.about.issuer,
      software_id: 'agr-software', agent_registration: member },
    { typ: 'JWT' }) }, beside || {}));
}

function agentOf(answer) {
  log.debug('Entering agentOf().');
  log.debug('Leaving agentOf().');
  return (answer.json.agent_registration || {}).agent_id;
}

async function about() {
  log.debug('Entering about().');
  const r = await kit.call('GET', BASE +
    '/.well-known/oauth-authorization-server');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving about().');
  return r.json;
}

async function agentRow(urn) {
  log.debug('Entering agentRow().');
  const r = await kit.call('GET', BASE + '/admin-api/agents?agent=' +
    encodeURIComponent(String(urn).replace('urn:uuid:', '')));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving agentRow().');
  return r.json.agent || (r.json.agents || [])[0];
}

function refused(status, error) {
  log.debug('Entering refused(). ' + error);
  log.debug('Leaving refused().');
  return function (r) {
    return r.status === status && r.json.error === error &&
      !r.json.client_id;
  };
}

async function setUp() {
  log.debug('Entering setUp().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agents register (#3309)',
    overrides: { 'mail.transport': 'off' } });
  await registry.ensurePerson(BASE, KEEPER, 'Keeper-' + STAMP + '-Aa1!');
  state.publisher = platforms.issuer('https://publisher-' + STAMP +
    '.example.com');
  await kit.admin(BASE, '/applications/create', { identifier: PUBLISHER,
    kind: 'oauth2-client', name: PUBLISHER, protocols: ['oauth2'],
    fields: { oauthClientId: [PUBLISHER],
      oauthSoftwareStatementIssuer: [state.publisher.issuer],
      oauthJwks: JSON.stringify(state.publisher.jwks) } });
  state.about = await about();
  log.debug('Leaving setUp().');
}

async function off() {
  log.debug('Entering off().');
  const r = await register(described());
  job.check('1. off, a client is registered and no agent', function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.text.slice(0, 400));
    assert.ok(r.json.client_id);
    assert.strictEqual(agentOf(r), undefined);
    assert.strictEqual(state.about.agent_registration_versions_supported,
      undefined);
  });
  log.debug('Leaving off().');
}

async function on() {
  log.debug('Entering on().');
  await kit.admin(BASE, '/config/set', { key: 'agents.registrationSponsor',
                                         value: KEEPER });
  const now = await about();
  job.check('2. the metadata names the version and the endpoint', function () {
    assert.deepStrictEqual(now.agent_registration_versions_supported, ['1']);
    assert.strictEqual(now.registration_endpoint, BASE + '/oauth2/register');
  });
  const r = await register(described({ operations: ['read'],
    resources: ['https://records.example.com/'], sponsor: 'nobody-here' }));
  job.check('2. one request makes a client and names its agent', function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.text.slice(0, 400));
    assert.ok(/^urn:uuid:[0-9a-f-]{36}$/.test(agentOf(r)), r.text);
    assert.strictEqual(r.json.agent_registration.agent_status, 'pending');
    assert.deepStrictEqual(r.json.agent_registration.operations, ['read']);
  });
  state.first = r.json;
  const row = await agentRow(agentOf(r));
  const keeper = (await kit.personDn(BASE, KEEPER)).toLowerCase();
  job.check('2. it is pending, holds the client, and the realm\'s person ' +
    'answers for it', function () {
    assert.strictEqual(row.lifecycle, 'pending');
    assert.strictEqual(String(row.owner).toLowerCase(), keeper);
    assert.strictEqual(String(row.sponsor).toLowerCase(), keeper);
    assert.ok(row.credentials.some((one) => one.kind === 'oauth-client' &&
      one.ref === r.json.client_id), JSON.stringify(row.credentials));
  });
  log.debug('Leaving on().');
}

async function tokens() {
  log.debug('Entering tokens().');
  const ask = function () {
    return kit.call('POST', BASE + '/oauth2/token', new URLSearchParams({
      grant_type: 'client_credentials', client_id: state.first.client_id,
      client_secret: state.first.client_secret }));
  };
  const id = agentOf({ json: state.first }).replace('urn:uuid:', '');
  const before = await ask();
  await kit.admin(BASE, '/agents/activate', { id: id });
  const between = await ask();
  const row = await agentRow(agentOf({ json: state.first }));
  await kit.admin(BASE, '/agents/activateCredential', { id: id,
    credential: row.credentials.filter((one) =>
      one.kind === 'oauth-client')[0].id });
  const after = await ask();
  // A credential recorded for a pending agent starts inactive, whoever
  // recorded it, and activating the agent does not turn it on.
  job.check('3. an active agent\'s client still gets none until it is ' +
    'activated too', function () {
    assert.ok(between.status >= HttpStatus.BAD_REQUEST &&
      !between.json.access_token, between.text.slice(0, 300));
  });
  job.check('3. pending it gets no token, and with both activated it does',
    function () {
    assert.ok(before.status >= HttpStatus.BAD_REQUEST &&
      !before.json.access_token, before.text.slice(0, 300));
    assert.ok(before.text.indexOf('STS-') < 0, before.text.slice(0, 300));
    assert.strictEqual(after.status, HttpStatus.OK, after.text.slice(0, 300));
    assert.ok(after.json.access_token);
  });
  log.debug('Leaving tokens().');
}

async function refusals() {
  log.debug('Entering refusals().');
  const bad = refused(HttpStatus.BAD_REQUEST, 'invalid_client_metadata');
  const cases = [
    ['STS-AGENT-0891', 'another version', described({ version: '2' })],
    ['STS-AGENT-0891', 'no purpose', described({ purpose: undefined })],
    ['STS-AGENT-0891', 'a member nobody defined',
      described({ lifecycle: 'active' })],
    ['STS-AGENT-0891', 'a list where an object is', [described()]]
  ];
  for (const [code, what, member] of cases) {
    await kit.refusedAs(BASE, code, () => register(member), bad);
    job.check('4. ' + what + ' is refused', function () {});
  }
  await kit.refusedAs(BASE, 'STS-AGENT-0890', function () {
    return kit.call('POST', BASE + '/oauth2/register', {
      grant_types: ['client_credentials'],
      software_statement: state.publisher.sign({ aud: state.about.issuer,
        software_id: 'agr-software' }, { typ: 'JWT' }),
      agent_registration: described() });
  }, refused(HttpStatus.FORBIDDEN, 'access_denied'));
  job.check('4. an agent its publisher did not describe is refused',
    function () {});
  await kit.admin(BASE, '/config/set', { key: 'agents.registrationsWaiting',
                                         value: '1' });
  const last = await register(described());
  assert.strictEqual(last.status, HttpStatus.CREATED, last.text.slice(0, 300));
  await kit.refusedAs(BASE, 'STS-AGENT-0895', () => register(described()),
    refused(HttpStatus.SERVICE_UNAVAILABLE, 'temporarily_unavailable'));
  job.check('4. one more than may wait is refused', function () {});
  await kit.admin(BASE, '/config/set', { key: 'agents.registrationsWaiting',
                                         value: '100' });
  log.debug('Leaving refusals().');
}

async function managed() {
  log.debug('Entering managed().');
  const path = BASE + '/oauth2/register/' + state.first.client_id;
  const bearer = { authorization: 'Bearer ' +
    state.first.registration_access_token };
  const read = await kit.call('GET', path, undefined, bearer);
  const put = await kit.call('PUT', path, { client_id: state.first.client_id,
    client_name: 'Another name', grant_types: ['client_credentials'] },
  bearer);
  const gone = await kit.call('DELETE', path, undefined, bearer);
  const again = await kit.call('GET', path, undefined, bearer);
  job.check('5. the registration access token reads and nothing else',
    function () {
      assert.strictEqual(read.status, HttpStatus.OK, read.text.slice(0, 300));
      assert.strictEqual(agentOf(read), agentOf({ json: state.first }));
      assert.strictEqual(put.status, HttpStatus.FORBIDDEN,
        put.text.slice(0, 300));
      assert.strictEqual(gone.status, HttpStatus.FORBIDDEN,
        gone.text.slice(0, 300));
      assert.strictEqual(again.json.client_name, 'Night assistant');
    });
  log.debug('Leaving managed().');
}

async function atOnce() {
  log.debug('Entering atOnce().');
  const member = described({ instance_id: 'i-' + STAMP });
  const all = await Promise.all([1, 2, 3, 4].map(() => register(member)));
  const made = all.filter((r) => r.status === HttpStatus.CREATED);
  job.check('6. one instance sent four times at once is one agent',
    function () {
      assert.strictEqual(made.length, 1,
        all.map((r) => r.status + ' ' + r.text.slice(0, 120)).join(' | '));
      assert.ok(all.every((r) => [HttpStatus.CREATED, HttpStatus.BAD_REQUEST,
        HttpStatus.SERVICE_UNAVAILABLE].indexOf(r.status) >= 0));
    });
  await kit.refusedAs(BASE, 'STS-AGENT-0896', () => register(member),
    refused(HttpStatus.BAD_REQUEST, 'invalid_client_metadata'));
  job.check('6. and sent once more it is refused', function () {});
  log.debug('Leaving atOnce().');
}

async function statements() {
  log.debug('Entering statements().');
  const send = function (text) {
    return kit.call('POST', BASE + '/oauth2/register', {
      client_name: 'Night assistant', grant_types: ['client_credentials'],
      token_endpoint_auth_method: 'client_secret_post',
      software_statement: text });
  };
  const claims = { aud: state.about.issuer, software_id: 'agr-software',
    agent_registration: described() };
  const parts = state.publisher.sign(claims, { typ: 'JWT' }).split('.');
  const body = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
  body.agent_registration.name = 'Altered';
  parts[1] = Buffer.from(JSON.stringify(body)).toString('base64url');
  const altered = await send(parts.join('.'));
  const stranger = await send(platforms.issuer('https://stranger-' + STAMP +
    '.example.com').sign(claims, { typ: 'JWT' }));
  job.check('7. an altered statement, and a stranger\'s, register nothing',
    function () {
      assert.ok(refused(HttpStatus.BAD_REQUEST,
        'invalid_software_statement')(altered), altered.text.slice(0, 300));
      assert.ok(refused(HttpStatus.BAD_REQUEST,
        'unapproved_software_statement')(stranger),
      stranger.text.slice(0, 300));
    });
  const usual = await kit.call('POST', BASE + '/oauth2/register', {
    client_name: 'No agent', grant_types: ['client_credentials'],
    token_endpoint_auth_method: 'client_secret_post' });
  job.check('7. a registration that describes no agent makes none',
    function () {
      assert.strictEqual(usual.status, HttpStatus.CREATED,
        usual.text.slice(0, 300));
      assert.ok(usual.json.client_id && usual.json.client_secret);
      assert.strictEqual(usual.json.agent_registration, undefined);
    });
  log.debug('Leaving statements().');
}

async function main() {
  log.debug('Entering main().');
  await setUp();
  await off();
  await on();
  await tokens();
  await refusals();
  await managed();
  await atOnce();
  await statements();
  assert.ok(job.checks >= 16, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
