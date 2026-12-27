// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_client_tokens_console.js
//
// ===========================================================================
// THE CONSOLE SAYS WHAT RECORDING A CLIENT WILL REVOKE (#3028), IN A BROWSER.
//
// In development mode and in product mode, each in a throwaway realm of its
// own that overrides the mode, with a person who signed in to two of its
// clients and an administrator at the console's page of an agent:
//
//   1. a client nobody signed in to is recorded, and nothing is asked;
//   2. one with tokens is asked about, with how many and for how many people.
//      Declined, nothing is recorded and the tokens stay live;
//   3. accepted, it is recorded and the tokens are not live;
//   4. a rotation to another client with tokens is asked about too;
//   5. what cannot be counted is said, and still asked;
//   6. the management API gives numbers and nothing else, one answer for a
//      client that is an agent's and one that is not there, and records a
//      client without asking.
//
// The page's `confirm` is replaced, so that this reads what it is given and
// answers it. EVERY CHECK RUNS, and the job fails at the end with all that
// did not hold.
//
// `local: true`. The runner removes the realms when the job passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const people = require('./agent_e2e_people.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_client_tokens_console',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const STAMP = kit.stamp().toLowerCase().replace(/[^a-z0-9]/g, '');
const MODES = ['development', 'product'];
const PAGE = '/admin/agents';
const COUNT = '/admin-api/agents/clientTokens';
const REDIRECT = 'https://client.example.com/callback';
const LEDGER = 'https://ledger-' + STAMP + '.example.com';
const SECRET = 'Client-' + kit.stamp() + '-9a!B';

let checks = 0;
let mode = '';
let base = '';
const failed = [];

function check(what, fn) {
  log.debug('Entering check().');
  checks += 1;
  try {
    fn();
    log.info('  ok [' + mode + '] ' + what);
  } catch (e) {
    log.error('  NOT [' + mode + '] ' + what + ': ' + ((e && e.message) || e));
    failed.push('[' + mode + '] ' + what);
  }
  log.debug('Leaving check().');
}

// A client people sign in to and that also has tokens of its own, or the
// resource server they are all for.
async function client(name, fields) {
  log.debug('Entering client(). ' + name);
  const id = name + '-' + STAMP;
  await kit.admin(base, '/applications/create', { identifier: id,
    kind: 'oauth2-client', name: name, protocols: ['oauth2', 'oidc'],
    fields: Object.assign({ oauthClientId: [id], oauthClientSecret: SECRET,
      oauthConfidential: 'TRUE',
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthGrantType: ['client_credentials'] }, fields || {
      oauthRedirectUri: [REDIRECT], oauthResponseType: ['code'],
      oauthGrantType: ['authorization_code', 'client_credentials'] }) });
  log.debug('Leaving client().');
  return id;
}

// The client's own token, and one of a person who signs in to it.
async function tokens(id, person) {
  log.debug('Entering tokens(). ' + id);
  const own = await kit.call('POST', base + '/oauth2/token',
    new URLSearchParams({ grant_type: 'client_credentials', client_id: id,
                          client_secret: SECRET, resource: LEDGER }));
  assert.ok(own.json.access_token, id + '\'s own token: ' +
    own.text.slice(0, 400));
  const out = [own.json.access_token, await kit.personToken(base, {
    client: id, redirectUri: REDIRECT, secret: SECRET, scope: 'openid',
    resource: LEDGER, username: person.username,
    password: person.password })];
  log.debug('Leaving tokens().');
  return out;
}

// Whether each token is live, as the resource server they are for is told.
async function live(ledger, list) {
  log.debug('Entering live().');
  const out = [];
  for (const token of list) {
    const r = await kit.call('POST', base + '/oauth2/introspect',
      new URLSearchParams({ token: token, client_id: ledger,
                            client_secret: SECRET }));
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    out.push(r.json.active);
  }
  log.debug('Leaving live().');
  return out;
}

function counted(agent, id) {
  log.debug('Entering counted().');
  log.debug('Leaving counted().');
  return kit.call('POST', base + COUNT, { id: agent, ref: id });
}

async function credentials(agent) {
  log.debug('Entering credentials().');
  const r = await kit.call('GET', base + '/admin-api/agents?agent=' + agent);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving credentials().');
  return r.json.agent.credentials;
}

// Presses a form that goes through. One that does not says what was asked.
async function sent(who, what, hidden, values) {
  log.debug('Entering sent(). ' + what);
  try {
    await who.press(what, { hidden: hidden, values: values });
  } catch (e) {
    throw new Error(what + ': asked ' + JSON.stringify(await asked(who)) +
      ', told ' + JSON.stringify(await who.told()), { cause: e });
  }
  log.debug('Leaving sent().');
}

// The page of an agent whose `confirm` answers `agreed` and keeps what it
// was given.
async function ready(who, agent, agreed) {
  log.debug('Entering ready(). ' + agreed);
  await who.open(PAGE + '?agent=' + agent);
  await who.script('window.asked = []; const yes = arguments[0];' +
    ' window.confirm = function (text) { window.asked.push(text);' +
    ' return yes; };', agreed);
  log.debug('Leaving ready().');
}

function asked(who) {
  log.debug('Entering asked().');
  log.debug('Leaving asked().');
  return who.script('return window.asked;');
}

// Sends a form that will be declined: no new page is drawn, so the question
// is waited for.
async function declined(who, hidden, values) {
  log.debug('Entering declined(). ' + hidden.action);
  const said = await who.script(`
    const form = Array.from(document.querySelectorAll('form'))
      .filter(function (one) {
        return Object.keys(this).every(function (name) {
          return one.elements[name] && one.elements[name].value === this[name];
        }, this);
      }, arguments[0])[0];
    if (!form) { return 'no such form'; }
    Object.keys(arguments[1]).forEach(function (name) {
      form.elements[name].value = this[name];
    }, arguments[1]);
    form.querySelector('button').click();
    return '';`, hidden, values);
  assert.strictEqual(said, '');
  await who.until('the console asks', async function () {
    return (await asked(who)).length > 0;
  });
  log.debug('Leaving declined().');
  return asked(who);
}

const NUMBERS = function (tokensFound, peopleFound) {
  return new RegExp('found: ' + tokensFound + '\\n[^\\n]*: ' + peopleFound +
    '\\n');
};

async function theConsole(who, w) {
  log.debug('Entering theConsole().');
  const issue = { action: 'issueCredential', id: w.agent };
  const oauth = function (ref) {
    return { kind: 'oauth-client', ref: ref };
  };

  await ready(who, w.agent, false);
  await sent(who, 'a client with no token', issue, oauth(w.quiet));
  const first = await asked(who);
  const has = await credentials(w.agent);
  check('1. a client nobody signed in to is recorded, and nothing is asked',
    function () {
      assert.deepStrictEqual(first, []);
      assert.deepStrictEqual(has.map(function (one) {
        return one.ref;
      }), [w.quiet]);
    });

  await ready(who, w.agent, false);
  const no = await declined(who, issue, oauth(w.desk));
  const still = await credentials(w.agent);
  const kept = await live(w.ledger, w.held);
  check('2. a client with tokens is asked about once, with the numbers',
    function () {
      assert.strictEqual(no.length, 1);
      assert.ok(NUMBERS(2, 1).test(no[0]), no[0]);
      assert.ok(no[0].indexOf(w.person) < 0, no[0]);
    });
  check('2. declined, nothing is recorded and the tokens are live',
    function () {
      assert.strictEqual(still.length, 1);
      assert.deepStrictEqual(kept, [true, true]);
    });

  await ready(who, w.agent, true);
  await sent(who, 'a client with tokens', issue, oauth(w.desk));
  const yes = await asked(who);
  const now = await credentials(w.agent);
  const gone = await live(w.ledger, w.held);
  check('3. accepted, it is recorded and the tokens are not live',
    function () {
      assert.strictEqual(yes.length, 1);
      assert.strictEqual(now.length, 2);
      assert.deepStrictEqual(gone, [false, false]);
    });

  const card = now.filter(function (one) {
    return one.ref === w.quiet;
  })[0].id;
  const rotate = { action: 'rotateCredential', id: w.agent,
                   credential: card };
  await ready(who, w.agent, false);
  const turned = await declined(who, rotate, { ref: w.till });
  const same = await credentials(w.agent);
  check('4. a rotation to a client with tokens is asked about', function () {
    assert.ok(NUMBERS(2, 1).test(turned[0]), turned[0]);
    assert.strictEqual(same.length, 2);
  });

  await ready(who, w.agent, false);
  await who.script('const real = Response.prototype.json;' +
    ' const at = arguments[0]; Response.prototype.json = function () {' +
    ' return this.url.indexOf(at) >= 0 ? Promise.reject(new TypeError(' +
    '"cut off")) : real.apply(this, arguments); };', COUNT);
  const unknown = await declined(who, issue, oauth(w.till));
  check('5. what cannot be counted is said, and still asked', function () {
    assert.ok(/could not be counted/.test(unknown[0]), unknown[0]);
  });
  log.debug('Leaving theConsole().');
}

async function theApi(w) {
  log.debug('Entering theApi().');
  const till = await counted(w.agent, w.till);
  const mine = await counted(w.other, w.desk);
  const none = await counted(w.other, 'nobody-' + STAMP);
  const nobody = await counted('0', w.till);
  check('6. the API gives the numbers and nothing else', function () {
    assert.strictEqual(till.status, HttpStatus.OK, till.text);
    assert.deepStrictEqual(till.json,
      { ok: true, tokens: 2, people: 1, more: false });
  });
  check('6. an agent\'s client and one that is not there get one answer',
    function () {
      assert.strictEqual(mine.status, HttpStatus.NOT_FOUND, mine.text);
      assert.strictEqual(none.status, HttpStatus.NOT_FOUND, none.text);
      assert.strictEqual(mine.text, none.text);
      assert.ok(none.text.indexOf('STS-') < 0, none.text);
    });
  check('6. no such agent', function () {
    assert.strictEqual(nobody.status, HttpStatus.NOT_FOUND, nobody.text);
  });
  await kit.admin(base, '/agents/issueCredential', { id: w.other,
    kind: 'oauth-client', ref: w.till });
  const gone = await live(w.ledger, w.spare);
  check('6. the act itself asks nothing and revokes them', function () {
    assert.deepStrictEqual(gone, [false, false]);
  });
  log.debug('Leaving theApi().');
}

async function inMode() {
  log.debug('Entering inMode(). ' + mode);
  const realm = ('ct' + mode[0] + STAMP).slice(0, 30);
  base = root + '/realm/' + realm;
  await kit.admin(root, '/realms/create', { id: realm,
    domain: realm + '.example.net', name: 'Client tokens, ' + mode,
    // As the suite's own stacks: these acts come from a program, which has no
    // transaction identifier and no second factor, and which the risk score
    // takes for a robot.
    overrides: { 'global.mode': mode, 'risk.assessSignIns': false,
                 'authn.allowOptionalSecondFactor': true,
                 'transactions.enforce': 'warn' } });
  const someone = async function (name) {
    const username = name + '-' + STAMP;
    const password = 'Person-' + kit.stamp() + '-9a!B';
    await registry.ensurePerson(base, username, password);
    return { username: username, password: password };
  };
  const alice = await someone('alice');
  const admin = await someone('admin');
  await kit.admin(base, '/rbac/grant', { username: admin.username,
                                         role: 'write' });
  const agent = async function (purpose) {
    const made = await kit.admin(base, '/agents/create', {
      owner: alice.username, sponsor: alice.username, purpose: purpose });
    await kit.admin(base, '/agents/activate', { id: made.agent.id });
    return made.agent.id;
  };
  const w = { person: alice.username,
    ledger: await client('ledger', { oauthAudience: [LEDGER] }),
    quiet: await client('quiet'), desk: await client('desk'),
    till: await client('till'), agent: await agent('Reconciles the ledger'),
    other: await agent('Watches the till') };
  w.held = await tokens(w.desk, alice);
  w.spare = await tokens(w.till, alice);
  assert.deepStrictEqual(await live(w.ledger, w.held.concat(w.spare)),
    [true, true, true, true], 'the tokens are live to begin with');
  // A product realm's console signs in only at an address registered for it,
  // and a service with no global.publicBaseUrl (the suite's memory mode)
  // registered none: an operator does.
  const callback = base + '/admin/callback';
  const held = await kit.call('GET', base +
    '/admin-api/applications?application=sts-admin-console');
  assert.strictEqual(held.status, HttpStatus.OK, held.text.slice(0, 300));
  if (mode === 'product' && held.text.indexOf(callback) < 0) {
    await kit.admin(base, '/applications/add', {
      application: 'sts-admin-console', attribute: 'oauthRedirectUri',
      value: callback });
  }
  const who = people.person(Object.assign({ base: base, name: 'admin' },
                                          admin));
  try {
    await theConsole(who, w);
  } finally {
    await who.close();
  }
  await theApi(w);
  log.debug('Leaving inMode().');
}

async function main() {
  log.debug('Entering main().');
  for (const one of MODES) {
    mode = one;
    await inMode();
  }
  assert.deepStrictEqual(failed, [], failed.length + ' of ' + checks +
    ' checks failed');
  assert.ok(checks >= 10 * MODES.length, 'only ' + checks + ' checks ran');
  log.info('sts_agent_client_tokens_console: ' + checks +
    ' check(s) passed.');
  log.debug('Leaving main().');
}

main().then(function () {
  process.exit(0);
}, function (e) {
  log.error('sts_agent_client_tokens_console failed: ' +
    ((e && e.stack) || e));
  process.exit(1);
});
