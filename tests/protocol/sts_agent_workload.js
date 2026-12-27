// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_workload.js
//
// ===========================================================================
// A WORKLOAD ATTESTATION IS A DIGEST (#3028), OVER HTTP.
//
// A SPIFFE ID is a credential reference. It is not required to exist in
// the SPIRE registry. The attestation bytes are hashed and not stored.
// The same digest is refused on every agent. A trust domain alone, and
// the reserved path, are refused. The digest confers no authority.
// A missing or garbage expiry is refused. A revoked SPIFFE credential
// cannot record a digest. Every call sends an access token.
//
// THE SAME DIGEST FROM AN EMAILED LINK (section 18): the offer goes to the
// address the directory holds, the message is read from Mailpit, its link is
// followed to the portal, and the person who signs in there records what
// they wrote, once. Without MAILPIT_API_URL that section is skipped, and
// says so.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const registry = require('./sts_applications.js');
const portalSignin = require('./portal_signin.js');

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
  name: 'sts_agent_workload',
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
const REALM = ('agtw' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const ALICE = ('agtw' + STAMP).slice(0, 32);
const CLIENT = ('agt-work-' + STAMP).slice(0, 64);
const SPIFFE = 'spiffe://example.test/workload/' + STAMP;
const FUTURE = '2099-01-01T00:00:00Z';
const PAST = '2000-01-01T00:00:00Z';
const NO_CREDENTIAL = 'No such credential.';
const NOT_SPIFFE = 'That is not a SPIFFE ID.';
const NO_WORKLOAD = 'That SPIFFE ID does not name a workload.';
const RESERVED_ID = 'That SPIFFE ID is reserved.';
const NOT_BINDING = 'That credential is not a SPIFFE binding.';
const REPLAY = 'That attestation was already presented.';
const BAD_ATT_EXP = 'The attestation expiry must be an ISO-8601 ' +
  'instant in UTC, in the future.';
const USABLE = 'The credential is usable as evidence. It confers no ' +
  'authority.';
const OPTION = 'agents.requireAttestation';
const CRED_ACT = 'That credential act is not allowed from the ' +
  'credential\'s current state.';

const MAILPIT = String(process.env.MAILPIT_API_URL || '')
  .replace(/\/+$/, '');
const CA_FILE = process.env.MAILPIT_CA_FILE ||
  '/run/sts-test/mailpit/server.crt';
const OFFER = '/admin-api/agent-evidence/offer';
const PAGE = '/portal/agent-evidence';
const FOLLOWED = '/account-api/agent-evidence';

let checks = 0;
let skipped = 0;
let realmMade = false;
let prefix = '';
let writer = '';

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

async function call(method, path, payload) {
  log.debug('Entering call(). ' + method + ' ' + path);
  const options = { method: method, redirect: 'manual', headers: {} };
  if (writer) {
    options.headers.authorization = 'Bearer ' + writer;
  }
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
  log.debug('Leaving person().');
}

async function application(identifier) {
  log.debug('Entering application(). ' + identifier);
  const answer = await call('POST', '/admin-api/applications/create', {
    identifier: identifier
  });
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  log.debug('Leaving application().');
}

async function act(action, payload) {
  log.debug('Entering act(). ' + action);
  const answer = await call('POST', '/admin-api/agents/' + action,
    payload);
  noCode(answer.text);
  log.debug('Leaving act().');
  return answer;
}

async function adminTokens(scope) {
  log.debug('Entering adminTokens().');
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET || '';
  assert.ok(secret, 'STS_ADMIN_API_CLIENT_SECRET or ' +
    'ADMIN_API_CLIENT_SECRET is set');
  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    scope: scope || 'admin:read admin:write',
    resource: base + '/admin-api'
  });
  const response = await fetch(base + '/oauth2/token', {
    method: 'POST', redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: 'Basic ' +
        Buffer.from('sts-api-client:' + secret).toString('base64')
    },
    body: form.toString()
  });
  const text = await response.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in adminTokens(): ' + ((e && e.message) || e));
    body = null;
  }
  assert.strictEqual(response.status, HttpStatus.OK, text.slice(0, 400));
  assert.ok(body && body.access_token, text.slice(0, 300));
  writer = body.access_token;
  log.debug('Leaving adminTokens().');
}

// One digest offered for several agents at once. On a deployment with
// request workers, or with several nodes, the requests are not all one
// process's, and one of them is stored.
async function replayedAtOnce() {
  log.debug('Entering replayedAtOnce().');
  const many = 8;
  const held = [];
  for (let i = 0; i < many; i += 1) {
    const made = await act('create', { owner: ALICE, sponsor: ALICE,
      purpose: 'race ' + i + ' ' + STAMP });
    const id = made.body.agent.id;
    await act('activate', { id: id });
    const issued = await act('issueCredential', { id: id, kind: 'spiffe',
      ref: 'spiffe://example.test/race/' + STAMP + '/' + i });
    held.push({ id: id, credential: issued.body.agent.credentials[0].id });
  }
  const answers = await Promise.all(held.map(function (one) {
    return act('attestWorkload', { id: one.id, credential: one.credential,
      attestation: 'raced-' + STAMP, expiresAt: FUTURE });
  }));
  let stored = 0;
  for (const one of held) {
    stored += (await agentOf(one.id)).body.agent.attestations.length;
  }
  check('of one digest offered for ' + many + ' agents at once, one is ' +
    'stored', function () {
    const ok = answers.filter(function (one) {
      return one.status === HttpStatus.OK;
    });
    assert.strictEqual(ok.length, 1, answers.map(function (one) {
      return one.status;
    }).join(' '));
    answers.forEach(function (one) {
      if (one.status !== HttpStatus.OK) {
        says(one, REPLAY);
      }
    });
    assert.strictEqual(stored, 1);
  });
  log.debug('Leaving replayedAtOnce().');
}

// WHO SETS THE OPTION, AND WHAT IT DOES TO A USE. `bearer` is the token the
// call is made with.
async function setOption(path, body, bearer) {
  log.debug('Entering setOption(). ' + path);
  const mine = writer;
  writer = bearer;
  try {
    return await call('POST', '/admin-api' + path, body);
  } finally {
    writer = mine;
    log.debug('Leaving setOption().');
  }
}

async function option() {
  log.debug('Entering option().');
  const plain = writer;
  await adminTokens('admin:read admin:security');
  const security = writer;
  writer = plain;
  const world = await exchangeKit.world(site());
  const bare = await world.agent('bare');
  const before = await world.exchange(bare.client, await world.signIn());
  check('the option is off by default: an agent with no attestation is ' +
    'issued a token', function () {
    assert.ok(exchangeKit.issued(before), before.text.slice(0, 300));
  });
  const refused = await setOption('/config/set', { key: OPTION,
    value: 'true' }, plain);
  const many = {};
  many[OPTION] = 'true';
  const refusedMany = await setOption('/config/set-many', many, plain);
  const still = await world.exchange(bare.client, await world.signIn());
  check('an administrator who is no security administrator does not turn ' +
    'it on', function () {
    [refused, refusedMany].forEach(function (one) {
      assert.strictEqual(one.status, HttpStatus.FORBIDDEN,
        one.text.slice(0, 300));
      noCode(one.text);
    });
    assert.ok(exchangeKit.issued(still), still.text.slice(0, 300));
  });
  const on = await setOption('/config/set', { key: OPTION, value: 'true' },
    security);
  check('a security administrator does', function () {
    assert.strictEqual(on.status, HttpStatus.OK, on.text.slice(0, 300));
  });
  const stale = function (r) {
    return r.status === HttpStatus.BAD_REQUEST && !r.json.access_token;
  };
  await kit.refusedAs(site(), 'STS-AGENT-0372', async function () {
    return world.exchange(bare.client, await world.signIn());
  }, stale);
  check('and an agent with no attestation is then issued nothing',
    function () {});
  const issued = await act('issueCredential', { id: bare.id, kind: 'spiffe',
    ref: 'spiffe://example.test/option/' + STAMP });
  const credential = issued.body.agent.credentials.filter(function (one) {
    return one.kind === 'spiffe';
  })[0].id;
  const until = Date.now() + 8000;
  const attested = await act('attestWorkload', { id: bare.id,
    credential: credential, attestation: 'option-' + STAMP,
    expiresAt: new Date(until).toISOString() });
  const fresh = await world.exchange(bare.client, await world.signIn());
  const inTime = Date.now() < until;
  check('with a current one it is issued a token', function () {
    assert.strictEqual(attested.status, HttpStatus.OK,
      attested.text.slice(0, 300));
    assert.ok(!inTime || exchangeKit.issued(fresh),
      fresh.text.slice(0, 300));
    assert.ok(inTime, 'the exchange took longer than the attestation lasts');
  });
  const offered = await setOption('/config/reset', { key: OPTION }, plain);
  const off = await setOption('/config/reset', { key: OPTION }, security);
  check('nor does that administrator turn it off', function () {
    assert.strictEqual(offered.status, HttpStatus.FORBIDDEN,
      offered.text.slice(0, 300));
    assert.strictEqual(off.status, HttpStatus.OK, off.text.slice(0, 300));
  });
  await new Promise(function (resolve) {
    setTimeout(resolve, Math.max(0, until + 1000 - Date.now()));
  });
  await kit.refusedAs(site(), 'STS-AGENT-0372', async function () {
    return world.exchange(bare.client, await world.signIn());
  }, stale);
  check('an agent whose attestation has lapsed is issued nothing, the ' +
    'option off', function () {});
  log.debug('Leaving option().');
}

// One message to an address that carries a link to the evidence page and that
// this run has not read yet, from the catcher, or null. Another notice to the
// same person (their password was set) is passed over. `wait` is how long to
// go on asking.
async function message(address, seen, wait) {
  log.debug('Entering message(). ' + address);
  const until = Date.now() + wait;
  let found = null;
  do {
    const answer = await fetch(MAILPIT + '/api/v1/search?query=' +
      encodeURIComponent('to:' + address));
    for (const one of (await answer.json()).messages || []) {
      if (found || seen.indexOf(one.ID) >= 0) {
        continue;
      }
      seen.push(one.ID);
      const whole = await (await fetch(MAILPIT + '/api/v1/message/' +
        one.ID)).json();
      found = String(whole.Text).indexOf(PAGE) >= 0 ? whole : null;
    }
    if (!found) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 500);
      });
    }
  } while (!found && Date.now() < until);
  log.debug('Leaving message(). ' + !!found);
  return found;
}

// THE EMAILED LINK, as a person uses it: the message in the catcher, the
// address in it, a sign-in at the portal, and the page's own operations.
async function emailedLink() {
  log.debug('Entering emailedLink().');
  if (!MAILPIT) {
    skipped += 1;
    log.warn('  [skip] the emailed link — MAILPIT_API_URL is not set, so ' +
      'there is no mail catcher to read');
    log.debug('Leaving emailedLink(). Skipped.');
    return;
  }
  const set = await call('POST', '/admin-api/config/set-many', {
    'mail.transport': 'smtp',
    'mail.smtpHost': process.env.MAILPIT_SMTP_HOST || 'mailpit',
    'mail.smtpPort': process.env.MAILPIT_SMTP_PORT || '1025',
    'mail.smtpTls': 'starttls', 'mail.smtpCaFile': CA_FILE,
    'mail.smtpAuth': 'none', 'mail.ratePerCategory': '30',
    'mail.ratePerRecipient': '30' });
  assert.strictEqual(set.status, HttpStatus.OK, set.text.slice(0, 300));
  const owner = ('agtwo' + STAMP).slice(0, 30);
  const other = ('agtwx' + STAMP).slice(0, 30);
  const password = 'Agent-' + STAMP + '-9a!B';
  await registry.ensurePerson(site(), owner, password);
  await registry.ensurePerson(site(), other, password);
  const mailbox = owner + '@suite.example.test';
  const elsewhere = 'taken-' + STAMP + '@suite.example.test';
  const seen = [];
  const made = await act('create', { owner: owner, sponsor: owner,
    purpose: 'mailed ' + STAMP });
  const id = made.body.agent.id;
  await act('activate', { id: id });
  const spiffe = 'spiffe://example.test/mailed/' + STAMP;
  const bound = await act('issueCredential', { id: id, kind: 'spiffe',
    ref: spiffe });
  const credential = bound.body.agent.credentials[0].id;
  // The token is what the message carries, so nothing else may.
  const offer = async function (extra) {
    log.debug('Entering offer().');
    const answer = await call('POST', OFFER, Object.assign({ agentId: id,
      addresseeDn: owner }, extra || {}));
    noCode(answer.text);
    log.debug('Leaving offer().');
    return answer;
  };

  const wrong = [
    ['an address on the offer', { email: elsewhere }],
    ['a digest that is somebody else\'s', { digest: 'a'.repeat(64) }],
    ['a person who is nothing to the agent', { addresseeDn: other }]
  ];
  for (const [what, extra] of wrong) {
    const answer = await offer(extra);
    check(what + ' is refused', function () {
      assert.strictEqual(answer.status, HttpStatus.BAD_REQUEST,
        answer.text.slice(0, 300));
    });
  }
  const offered = await offer();
  assert.strictEqual(offered.status, HttpStatus.OK,
    offered.text.slice(0, 300));
  const mailed = await message(mailbox, seen, 30000);
  assert.ok(mailed, 'no message reached ' + mailbox + ' in the catcher');
  const link = (String(mailed.Text).match(/https?:\/\/\S+/g) || [])
    .filter(function (one) {
      return one.indexOf(PAGE) > 0;
    })[0] || '';
  const url = new URL(link || base);
  const token = new URLSearchParams(url.hash.slice(1)).get('token') || '';
  check('the message reaches the address the directory holds, with a ' +
    'link to this realm\'s portal', function () {
    assert.strictEqual(url.origin + url.pathname, site() + PAGE, link);
    assert.ok(token.length > 40, 'a token in the fragment');
    assert.strictEqual(url.search, '');
    assert.ok(mailed.Text.indexOf(id) >= 0, 'it names the agent');
  });
  check('the offer\'s answer does not carry the token, and the link lasts ' +
    'fifteen minutes', function () {
    assert.ok(offered.text.indexOf(token) < 0);
    const left = offered.body.expiresAt - Date.now();
    assert.ok(left > 10 * 60000 && left <= 15 * 60000 + 5000,
      String(left));
  });
  const stray = await message(elsewhere, seen, 1);
  const unrelated = await message(other + '@suite.example.test', seen, 1);
  check('and nobody else is mailed', function () {
    assert.ok(!stray && !unrelated);
  });

  const hers = await portalSignin.signInToThePortal(site(), owner, log,
    { password: password });
  const theirs = await portalSignin.signInToThePortal(site(), other, log,
    { password: password });
  const follow = function (session, value) {
    return session.api('GET', FOLLOWED, undefined,
      { 'X-Link-Token': value });
  };
  const evidence = function (value, extra) {
    return Object.assign({ token: value, credential: credential,
      text: 'mailed evidence ' + crypto.randomBytes(8).toString('hex'),
      expiresInDays: 7 }, extra || {});
  };
  const nobody = await call('GET', FOLLOWED);
  const stolen = await follow(theirs, token);
  const taken = await theirs.act(PAGE, evidence(token));
  check('the link signs nobody in, and is no use to somebody else',
    function () {
      assert.notStrictEqual(nobody.status, HttpStatus.OK);
      assert.strictEqual(stolen.status, HttpStatus.FORBIDDEN,
        stolen.text.slice(0, 300));
      assert.strictEqual(taken.status, HttpStatus.FORBIDDEN,
        taken.text.slice(0, 300));
      noCode(stolen.text + taken.text);
      assert.ok(stolen.text.indexOf(id) < 0, 'the agent is not named');
    });
  const page = await follow(hers, token);
  check('the person it was sent to is shown the agent\'s SPIFFE credential',
    function () {
      assert.strictEqual(page.status, HttpStatus.OK,
        page.text.slice(0, 300));
      assert.strictEqual(page.json.agent, id);
      assert.deepStrictEqual(page.json.credentials,
        [{ id: credential, ref: spiffe }]);
    });
  const mistyped = await hers.act(PAGE, evidence(token,
    { credential: 'no-such-credential' }));
  const text = 'what I know of it ' + STAMP;
  const recorded = await hers.act(PAGE, evidence(token, { text: text }));
  const held = await agentOf(id);
  check('they record their own words, as a digest on the agent',
    function () {
      assert.strictEqual(mistyped.status, HttpStatus.BAD_REQUEST,
        mistyped.text.slice(0, 300));
      assert.strictEqual(recorded.status, HttpStatus.OK,
        recorded.text.slice(0, 300));
      const rows = held.body.agent.attestations;
      assert.strictEqual(rows.length, 1, JSON.stringify(rows));
      assert.strictEqual(rows[0].digest, crypto.createHash('sha256')
        .update(text).digest('hex'));
      assert.strictEqual(rows[0].credentialId, credential);
      assert.strictEqual(rows[0].fresh, true);
      assert.ok((recorded.text + held.text).indexOf(text) < 0,
        'the text is not kept');
    });
  let rows = [];
  for (let i = 0; i < 20 && !rows.length; i += 1) {
    const audited = await call('GET', '/admin-api/audit?per=200&action=' +
      'agent.attestation');
    rows = (audited.body.rows || audited.body.events || [])
      .filter(function (one) {
        return one.target === id;
      });
    if (!rows.length) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 250);
      });
    }
  }
  check('the audit log names them as who recorded it', function () {
    assert.strictEqual(rows.length, 1, JSON.stringify(rows));
    assert.strictEqual(rows[0].actor, owner);
  });
  const again = await hers.act(PAGE, evidence(token));
  check('the link works once', function () {
    assert.strictEqual(again.status, HttpStatus.BAD_REQUEST,
      again.text.slice(0, 300));
    noCode(again.text);
  });

  // The same link used eight times at once, which on a deployment with
  // request workers or several nodes is not all one process's.
  assert.strictEqual((await offer()).status, HttpStatus.OK);
  const next = await message(mailbox, seen, 30000);
  assert.ok(next, 'a second message reached ' + mailbox);
  const second = new URLSearchParams(new URL((String(next.Text)
    .match(/https?:\/\/\S+/g) || []).filter(function (one) {
    return one.indexOf(PAGE) > 0;
  })[0]).hash.slice(1)).get('token');
  const raced = await Promise.all([1, 2, 3, 4, 5, 6, 7, 8]
    .map(function () {
      return hers.act(PAGE, evidence(second));
    }));
  const after = await agentOf(id);
  check('and for one of eight at once', function () {
    assert.strictEqual(raced.filter(function (one) {
      return one.status === HttpStatus.OK;
    }).length, 1, raced.map(function (one) {
      return one.status;
    }).join(' '));
    assert.strictEqual(after.body.agent.attestations.length, 2);
  });
  log.debug('Leaving emailedLink().');
}

async function agentOf(id) {
  log.debug('Entering agentOf().');
  const answer = await call('GET', '/admin-api/agents?agent=' +
    encodeURIComponent(id));
  noCode(answer.text);
  log.debug('Leaving agentOf().');
  return answer;
}

async function main() {
  log.debug('Entering main().');
  await adminTokens();
  const made = await call('POST', '/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.net',
    name: 'agent workload (#3028)',
    // The public address is given with the realm, so that its own clients are
    // registered at it. One set later is pinned, and a pinned address is not
    // learned from a request.
    overrides: { 'mail.transport': 'off', 'global.publicBaseUrl': base }
  });
  check('the realm is created', function () {
    assert.strictEqual(made.status, HttpStatus.OK,
      made.text.slice(0, 400));
  });
  realmMade = true;
  prefix = '/realm/' + REALM;
  await person(ALICE);
  await application(CLIENT);

  const created = await act('create', {
    owner: ALICE, sponsor: ALICE, purpose: 'work ' + STAMP
  });
  const id = created.body.agent.id;
  await act('activate', { id: id });

  const bad = await act('issueCredential', {
    id: id, kind: 'spiffe', ref: 'not-a-spiffe'
  });
  check('a SPIFFE credential must be a SPIFFE ID', function () {
    assert.strictEqual(bad.status, HttpStatus.BAD_REQUEST,
      bad.text.slice(0, 300));
    says(bad, NOT_SPIFFE);
  });
  const domain = await act('issueCredential', {
    id: id, kind: 'spiffe', ref: 'spiffe://example.test'
  });
  check('a trust domain alone does not name a workload', function () {
    assert.strictEqual(domain.status, HttpStatus.BAD_REQUEST,
      domain.text.slice(0, 300));
    says(domain, NO_WORKLOAD);
  });
  const reserved = await act('issueCredential', {
    id: id, kind: 'spiffe', ref: 'spiffe://example.test/spire/server'
  });
  check('a reserved SPIFFE path is refused', function () {
    assert.strictEqual(reserved.status, HttpStatus.BAD_REQUEST,
      reserved.text.slice(0, 300));
    says(reserved, RESERVED_ID);
  });

  const issued = await act('issueCredential', {
    id: id, kind: 'spiffe', ref: SPIFFE
  });
  let cred = null;
  check('the SPIFFE ID is stored and confers no authority', function () {
    assert.strictEqual(issued.status, HttpStatus.OK,
      issued.text.slice(0, 300));
    cred = issued.body.agent.credentials.filter(function (row) {
      return row.ref === SPIFFE;
    })[0];
    assert.ok(cred, issued.text.slice(0, 300));
    assert.strictEqual(cred.kind, 'spiffe');
    assert.strictEqual(cred.status, 'active');
    assert.strictEqual(cred.authority, false);
    assert.strictEqual(cred.usable, true);
  });

  const client = await act('issueCredential', {
    id: id, kind: 'oauth-client', ref: CLIENT
  });
  const clientCred = client.body.agent.credentials.filter(function (row) {
    return row.ref === CLIENT;
  })[0];
  const wrong = await act('attestWorkload', {
    id: id, credential: clientCred.id,
    attestation: 'not-a-workload-' + STAMP, expiresAt: FUTURE
  });
  check('an attestation names a SPIFFE credential', function () {
    assert.strictEqual(wrong.status, HttpStatus.BAD_REQUEST,
      wrong.text.slice(0, 300));
    says(wrong, NOT_BINDING);
  });

  const material = 'workload-attestation-' + STAMP;
  const digest = crypto.createHash('sha256').update(material)
    .digest('hex');
  const attested = await act('attestWorkload', {
    id: id, credential: cred.id, attestation: material, expiresAt: FUTURE
  });
  check('the attestation is a digest and the bytes are not stored',
    function () {
      assert.strictEqual(attested.status, HttpStatus.OK,
        attested.text.slice(0, 300));
      assert.ok(attested.text.indexOf(material) < 0, 'the bytes');
      const row = attested.body.agent.attestations.filter(function (one) {
        return one.digest === digest;
      })[0];
      assert.ok(row, attested.text.slice(0, 300));
      assert.strictEqual(row.credentialId, cred.id);
      assert.strictEqual(row.fresh, true);
      assert.strictEqual(row.expiresAt, FUTURE);
      assert.strictEqual(attested.body.message,
        'The attestation ' + row.id + ' was recorded.');
    });

  const stale = await act('attestWorkload', {
    id: id, credential: cred.id, attestation: 'later-' + STAMP,
    expiresAt: PAST
  });
  check('an attestation expiry in the past is refused', function () {
    assert.strictEqual(stale.status, HttpStatus.BAD_REQUEST,
      stale.text.slice(0, 300));
    says(stale, BAD_ATT_EXP);
  });

  const missingExpiry = await act('attestWorkload', {
    id: id, credential: cred.id, attestation: 'missing-' + STAMP
  });
  const afterMissing = await agentOf(id);
  check('a missing attestation expiry is refused', function () {
    assert.strictEqual(missingExpiry.status, HttpStatus.BAD_REQUEST,
      missingExpiry.text.slice(0, 300));
    says(missingExpiry, BAD_ATT_EXP);
    assert.strictEqual(afterMissing.body.agent.attestations.length, 1,
      afterMissing.text.slice(0, 300));
  });
  const garbage = await act('attestWorkload', {
    id: id, credential: cred.id, attestation: 'garbage-' + STAMP,
    expiresAt: 'not-a-date'
  });
  const afterGarbage = await agentOf(id);
  check('a garbage attestation expiry is refused', function () {
    assert.strictEqual(garbage.status, HttpStatus.BAD_REQUEST,
      garbage.text.slice(0, 300));
    says(garbage, BAD_ATT_EXP);
    assert.strictEqual(afterGarbage.body.agent.attestations.length, 1,
      afterGarbage.text.slice(0, 300));
  });
  const resolved = await act('resolveCredential', {
    kind: 'spiffe', ref: SPIFFE
  });
  check('resolving the SPIFFE ID names the agent and no authority',
    function () {
      assert.strictEqual(resolved.status, HttpStatus.OK,
        resolved.text.slice(0, 300));
      assert.strictEqual(resolved.body.agent.id, id);
      assert.strictEqual(resolved.body.message, USABLE);
    });

  const revoked = await act('revokeCredential', {
    id: id, credential: cred.id
  });
  const afterRevoke = await act('attestWorkload', {
    id: id, credential: cred.id, attestation: 'revoked-' + STAMP,
    expiresAt: FUTURE
  });
  const stillOne = await agentOf(id);
  check('a revoked SPIFFE credential cannot record a digest',
    function () {
      assert.strictEqual(revoked.status, HttpStatus.OK,
        revoked.text.slice(0, 300));
      assert.strictEqual(afterRevoke.status, HttpStatus.BAD_REQUEST,
        afterRevoke.text.slice(0, 300));
      says(afterRevoke, CRED_ACT);
      assert.strictEqual(stillOne.body.agent.attestations.length, 1,
        stillOne.text.slice(0, 300));
    });

  const second = await act('create', {
    owner: ALICE, sponsor: ALICE, purpose: 'replay ' + STAMP
  });
  const secondId = second.body.agent.id;
  await act('activate', { id: secondId });
  const secondIssued = await act('issueCredential', {
    id: secondId, kind: 'spiffe',
    ref: 'spiffe://example.test/other/' + STAMP
  });
  const secondCred = secondIssued.body.agent.credentials[0];
  const replay = await act('attestWorkload', {
    id: secondId, credential: secondCred.id, attestation: material,
    expiresAt: FUTURE
  });
  check('the same digest is refused on another agent', function () {
    assert.strictEqual(replay.status, HttpStatus.BAD_REQUEST,
      replay.text.slice(0, 300));
    says(replay, REPLAY);
  });

  const gone = await act('resolveCredential', {
    kind: 'spiffe', ref: SPIFFE
  });
  check('a revoked SPIFFE credential resolves to nobody', function () {
    assert.strictEqual(gone.status, HttpStatus.BAD_REQUEST,
      gone.text.slice(0, 300));
    says(gone, NO_CREDENTIAL);
    assert.ok(!gone.body.agent, gone.text.slice(0, 300));
  });

  await replayedAtOnce();
  await option();
  await emailedLink();

  assert.ok(checks >= (skipped ? 22 : 34), 'only ' + checks +
    ' checks ran');
  log.info('sts_agent_workload: ' + checks + ' check(s) passed, ' +
    skipped + ' section(s) skipped.');
  log.debug('Leaving main().');
}

async function cleanup() {
  log.debug('Entering cleanup().');
  if (realmMade) {
    prefix = '';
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
