// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: contextforge_demo.js
//
// ---------------------------------------------------------------------------
// THE CONTEXTFORGE TUTORIAL, SET UP FOR A PERSON TO PLAY BY HAND (#3656).
// Started by contextforge-demo.sh (through contextforge-demo-run.sh) in a
// container of the service's image, in the service's network namespace.
//
// It builds the world of the ContextForge films in a realm of its own, in
// PRODUCT MODE, with ContextForge REGISTERED AS AN AGENT as well as an
// application (the world's agent form, rcbj 2026-12-30): its agent is bound
// to its client, on a host of its own, and each exchange it makes carries a
// token about itself as the actor token, which it gets with client
// credentials. The assistant's sign-in application asks the realm for an
// identity assertion with Alice's ID Token, redeems it at the payroll
// Resource Authorization Server for a token for ContextForge, bound to the
// assistant's key, and calls ContextForge with it. ContextForge trusts that
// server's tokens and exchanges each at that server for a token for the
// payroll service, on a delegation of its own that the assistant hands it
// below Alice's (`handOn()`). A payment the realm wants Alice to approve is
// asked for there, with its transaction, and spent there once she has; her
// approval counts for ContextForge's agent too, directly below the
// assistant (#3585).
//
// CONTEXTFORGE IS SET UP ONCE, with no step for any person: the realm is its
// single sign-on provider with a default role (`provider_metadata.
// default_role`), so a person it never saw has that role from their first
// call (the adapter, tests/protocol/agent_e2e_gateways.js). Alice's first
// question is that first call.
//
// THE PEOPLE SIGN IN FOR REAL: a password and an authenticator app. Each
// one's app is enrolled here, at their first sign-in, as a person would at
// the realm's own page; the secret it showed is written down for the person
// at the keyboard, and the codes are reckoned here (RFC 6238) only to finish
// that enrolment.
//
// As agentgateway_demo.js does, it then STAYS UP: it holds the world's
// secrets and serves the assistant's page Alice talks to, and writes what a
// person needs to /state/instructions.txt, or /state/failed.
// ---------------------------------------------------------------------------

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { Builder, By } = require('selenium-webdriver');
const chrome = require('selenium-webdriver/chrome');

const PROTOCOL = path.join(__dirname, '..', 'protocol');
const HttpStatus = require(path.join(__dirname, '..', '..', 'common',
                                     'http_status'));
const kit = require(path.join(PROTOCOL, 'agent_job_kit.js'));
const chain = require(path.join(PROTOCOL, 'token_exchange_chain_kit.js'));
const worlds = require(path.join(PROTOCOL, 'agent_e2e_world.js'));
const adapters = require(path.join(PROTOCOL, 'agent_e2e_gateways.js'));
const tutorial = require(path.join(PROTOCOL, 'agent_e2e_tutorial_world.js'));
const browserFlags = require(path.join(PROTOCOL, 'browser_flags.js'));

const log = require('bunyan').createLogger({ name: 'contextforge_demo',
  level: process.env.LOG_LEVEL || 'info' });

const { WORLD, TASK, PAY, BILL, SERVER, MAILPIT } = tutorial;
const NAME = 'Payroll assistant';
const SUPERVISORS = 'agent-supervisors';
const FEDERATION = 'payroll-idp';
const TYPE = 'urn:ietf:params:oauth:token-type:';
const ID_TOKEN_TYPE = TYPE + 'id_token';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
// What an identity assertion bound to a key is redeemed with: a product realm
// refuses a grant the client does not declare.
const JWT_DPOP = 'urn:ietf:params:oauth:grant-type:jwt-dpop';
const CLASSICAL = ['RSA', 'EC', 'OKP'];
const STATE = process.env.DEMO_STATE_DIR || '/state';
const PAGE = String(process.env.DEMO_ASSISTANT_URL ||
  'http://localhost:9900').replace(/\/+$/, '');
const INNER_PORT = Number(process.env.DEMO_ASSISTANT_INNER_PORT || 9900);
// Sign-ins started on the page and not yet back. Bounded on insert.
const PENDING_MAX = 20;
const PENDING_MS = 10 * 60 * 1000;
// A person at a desktop, as agent_e2e_people.js says it: headless Chrome's
// own name says that a program drives it.
const AGENT = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';
const BROWSER_MS = 60000;
// RFC 4648 base32, the alphabet of an authenticator app's secret.
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// ------------------------------------------------------------- helpers

function esc(text) {
  log.debug('Entering esc().');
  log.debug('Leaving esc().');
  return String(text === undefined || text === null ? '' : text)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Nothing a page shows may carry a token, even in an error that quotes one.
function untokened(text) {
  log.debug('Entering untokened().');
  log.debug('Leaving untokened().');
  return String(text || '').replace(/eyJ[A-Za-z0-9_.-]+/g, '(a token)');
}

function writeState(name, text) {
  log.debug('Entering writeState(). ' + name);
  const target = path.join(STATE, name);
  // Read by the person who ran `up`, as whom the directory is theirs alone
  // (0700): the driver writes as root.
  fs.writeFileSync(target + '.new', text, { mode: 0o644 });
  fs.renameSync(target + '.new', target);
  log.debug('Leaving writeState().');
}

async function admins(base, where) {
  log.debug('Entering admins(). ' + where);
  let r = await kit.call('GET', base + '/admin-api' + where);
  if (r.status === HttpStatus.UNAUTHORIZED && globalThis.stsAdminApiToken) {
    // The runner's token lasts as long as the service says; this process
    // outlives it, so it mints another the same way and asks once more.
    await globalThis.stsAdminApiToken.refresh();
    r = await kit.call('GET', base + '/admin-api' + where);
  }
  assert.strictEqual(r.status, HttpStatus.OK, where + ': ' +
                     r.text.slice(0, 300));
  log.debug('Leaving admins().');
  return r.json;
}

// Every value of an attribute on an application, wherever the answer has it.
function valuesOf(entry, name) {
  log.debug('Entering valuesOf(). ' + name);
  let found;
  // `walk` runs once for every node of the answer: no Entering/Leaving
  // pair, which would drown the log.
  (function walk(o) {
    if (found !== undefined || !o || typeof o !== 'object') {
      return;
    }
    if (Object.prototype.hasOwnProperty.call(o, name) && o[name] !== null) {
      found = o[name];
      return;
    }
    Object.keys(o).forEach(function (k) {
      walk(o[k]);
    });
  })(entry);
  log.debug('Leaving valuesOf().');
  return [].concat(found === undefined ? [] : found).map(String);
}

// ------------------------------------------------- the authenticator app

function base32(text) {
  log.debug('Entering base32().');
  let bits = '';
  String(text).replace(/[\s=]/g, '').toUpperCase().split('')
    .forEach(function (c) {
      const at = BASE32.indexOf(c);
      assert.ok(at >= 0, 'not base32: ' + c);
      bits += at.toString(2).padStart(5, '0');
    });
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  log.debug('Leaving base32().');
  return Buffer.from(bytes);
}

/**
 * The code an authenticator app shows now (RFC 6238, over RFC 4226).
 *
 * @param {object} app - `{ secret, algorithm, digits, period }`
 * @param {number} [at] - the time, in milliseconds
 * @returns {string} the code
 */
function totp(app, at) {
  log.debug('Entering totp().');
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor((at || Date.now()) / 1000 /
                                             app.period)));
  const mac = crypto.createHmac(app.algorithm.replace('-', '')
    .toLowerCase(), base32(app.secret)).update(counter).digest();
  const offset = mac[mac.length - 1] & 0xf;
  const value = (mac.readUInt32BE(offset) & 0x7fffffff) %
    Math.pow(10, app.digits);
  log.debug('Leaving totp().');
  return String(value).padStart(app.digits, '0');
}

/**
 * Signs one person in to their portal for the first time, in a browser of
 * its own, and sets up their authenticator app where the realm asks for a
 * second factor, as a person does. Answers the app's settings.
 *
 * @param {object} w - the world
 * @param {object} who - one of `w.people`
 * @returns {Promise<object>} `{ secret, algorithm, digits, period }`
 */
async function enrol(w, who) {
  log.debug('Entering enrol(). ' + who.name);
  const options = new chrome.Options();
  options.addArguments('--headless=new', '--no-sandbox',
    '--disable-dev-shm-usage', '--window-size=1400,1300',
    '--user-agent=' + AGENT);
  browserFlags.addBrowserAccessFlags(options, new URL(w.base).origin);
  const driver = await new Builder().forBrowser('chrome')
    .setChromeOptions(options).build();
  const present = function (css) {
    return driver.executeScript('return !!document.querySelector(' +
      'arguments[0]);', css);
  };
  const text = function () {
    return driver.executeScript('return document.body ? ' +
      'document.body.innerText : "";');
  };
  let app = null;
  try {
    await driver.get(w.base + '/portal');
    const end = Date.now() + BROWSER_MS;
    let sent = '';
    let done = false;
    while (!done) {
      assert.ok(Date.now() < end, who.name + '\'s first sign-in did not ' +
        'finish: ' + String(await text()).replace(/\s+/g, ' ').slice(0, 600));
      if (await present('#username') && sent !== 'login') {
        sent = 'login';
        const name = await driver.findElement(By.css('#username'));
        await name.clear();
        await name.sendKeys(who.username);
        await driver.findElement(By.css('input[name=password]'))
          .sendKeys(who.password);
        await driver.findElement(By.id('kc-login')).click();
      } else if (await present('#mfa-setup-confirm') && sent !== 'confirm') {
        // The secret is the page's `<code>` of base32, and the rest is
        // said after it: "(HMAC-SHA-1, 6 digits, every 30 seconds)".
        const said = String(await text());
        const shown = String(await driver.executeScript(
          'return Array.prototype.map.call(document.querySelectorAll(' +
          '"code"), function (c) { return c.textContent; }).filter(' +
          'function (t) { return /^[A-Z2-7 =]{16,}$/i.test(t.trim()); })' +
          '[0] || "";'));
        const how =
          /\((?:HMAC-)?(SHA-?\d+), (\d+) digits?, every (\d+) seconds?/i
          .exec(said);
        assert.ok(shown && how, 'the page shows no secret for ' + who.name +
          ': ' + said.replace(/\s+/g, ' ').slice(0, 600));
        app = {
          secret:
            shown.replace(/[\s=]/g, '').toUpperCase(),
          algorithm: how[1].toUpperCase(), digits: Number(how[2]),
          period: Number(how[3]) };
        sent = 'confirm';
        await driver.findElement(By.css('#code')).sendKeys(totp(app));
        await driver.findElement(By.id('mfa-setup-confirm')).click();
      } else if (await present('#mfa-setup-totp') && sent !== 'totp') {
        sent = 'totp';
        await driver.findElement(By.id('mfa-setup-totp')).click();
      } else if (app && sent === 'confirm' && /\/portal(\/|$|\?)/.test(
        new URL(await driver.getCurrentUrl()).pathname)) {
        // Back at the portal, signed in: the factor is set up.
        done = true;
      }
      await new Promise(function (resolve) {
        setTimeout(resolve, 300);
      });
    }
  } finally {
    await driver.quit();
  }
  log.debug('Leaving enrol(). ' + who.name);
  return app;
}

// ------------------------------------------- what the administrator did

// The payroll Resource Authorization Server, made by the administrator.
// A path nobody configured is made, with the defaults, when it is first
// asked for: an unconfigured one made that way is removed and made again.
async function createdServer(base) {
  log.debug('Entering createdServer().');
  const asked = { id: SERVER, label: 'Payroll resource authorization server' };
  const api = base + '/admin-api/authorization-servers';
  const made = await kit.call('POST', api + '/create', asked);
  if (made.status !== HttpStatus.OK || made.json.ok === false) {
    const listed = await kit.call('GET', api);
    // Wherever the answer lists it.
    const find = function (value) {
      if (!value || typeof value !== 'object') {
        return null;
      }
      if (value.id === SERVER && 'autoCreated' in value) {
        return value;
      }
      return Object.keys(value).map(function (key) {
        return find(value[key]);
      }).filter(Boolean)[0] || null;
    };
    const one = find(listed.json);
    assert.ok(one && one.autoCreated === true && !one.memberCount,
      'create ' + made.status + ' ' + made.text.slice(0, 300) + ' ' +
      listed.text.slice(0, 600));
    await kit.admin(base, '/authorization-servers/delete', { id: SERVER });
    await kit.admin(base, '/authorization-servers/create', asked);
  }
  log.debug('Leaving createdServer().');
}

/**
 * What the administrator did before Alice arrives, as acts on the realm's
 * API: the films show the same on the console. The assistant, the
 * supervisors, the application Alice signs in to, the payroll Resource
 * Authorization Server, and the assistant's identity assertion there.
 *
 * @param {object} w - the world
 * @returns {Promise<object>} `{ own, ras }`: this realm's own resource, and
 *   the server's discovery document
 */
async function administrator(w) {
  log.debug('Entering administrator().');
  const base = w.base;
  if (MAILPIT) {
    // Mailpit takes any address; these are what its page lists.
    for (const who of ['alice', 'dana']) {
      await kit.admin(base, '/users/set-mail', {
        username: w.people[who].username,
        mail: w.people[who].username.replace(/@.*$/, '') +
          '@payroll.example.test' });
    }
  }
  // 1. The assistant, owned and sponsored by Alice, and active; and the
  // supervisors, with Dana among them.
  const agent = w.agents.assistant;
  await w.hosted('assistant');
  const made = await kit.agent(base, w.people.alice.username, agent.client,
    'Answers questions about payroll', NAME);
  Object.assign(agent, { id: made.id, urn: made.urn, displayName: NAME });
  await kit.admin(base, '/groups/create', { group: SUPERVISORS });
  await kit.admin(base, '/groups/add-member', { group: SUPERVISORS,
    member: w.people.dana.username });
  await kit.admin(base, '/config/set', {
    key: 'roles.agentSupervisorGroup', value: SUPERVISORS });
  // 2. The first read of a realm's keys makes them (#3251).
  const jwks = (await kit.call('GET', w.metadata.jwks_uri)).json;
  // 3. The application Alice signs in to, which is the assistant's client.
  const p384 = (jwks.keys || []).some(function (one) {
    return one.crv === 'P-384' && one.use !== 'enc';
  });
  if (p384) {
    await kit.admin(base, '/applications/set', { application: w.web,
      attribute: 'oauthIdTokenSignedResponseAlg', value: 'ES384' });
  }
  const before = valuesOf(await admins(base, '/applications?application=' +
    encodeURIComponent(w.web)), 'oauthGrantType');
  for (const value of [EXCHANGE, JWT_BEARER, JWT_DPOP]) {
    if (before.indexOf(value) < 0) {
      await kit.admin(base, '/applications/add', { application: w.web,
        attribute: 'oauthGrantType', value: value });
    }
  }
  await kit.admin(base, '/applications/add', { application: w.web,
    attribute: 'appAllowedToDelegateTo', value: 'sts-resource' });
  // It is the assistant's one client (the world's `signsInAs`): already
  // its credential, the client its host runs it on, and named the gateway.
  // This page is where her sign-in comes back to.
  await kit.admin(base, '/applications/add', { application: w.web,
    attribute: 'oauthRedirectUri', value: PAGE + '/callback' });
  const own = valuesOf(await admins(base,
    '/applications?application=sts-resource'), 'oauthAudience')[0];
  assert.ok(own, 'this realm\'s own resource has no audience');
  // 4. The payroll Resource Authorization Server. ContextForge trusts its
  // tokens and exchanges there.
  const person = await admins(base, '/users?user=' +
                              encodeURIComponent(w.people.alice.username));
  const svc = w.services.payroll;
  const scopes = w.permissions(w.audience, ['payroll.read', 'payroll.pay']);
  await kit.admin(base, '/federation/create', { id: FEDERATION,
    role: 'service-provider', protocol: 'oidc', peer: w.metadata.issuer });
  await kit.admin(base, '/agent-platforms/register', { name: 'This realm',
    profile: 'id-jag', issuer: w.metadata.issuer,
    // Its classical keys: the post-quantum ones are larger than the field.
    jwks: JSON.stringify({ keys: jwks.keys.filter(function (one) {
      return CLASSICAL.indexOf(one.kty) >= 0;
    }) }), federation: FEDERATION, scopes: scopes,
    audiences: [w.audience] });
  await createdServer(base);
  const resource = base + '/payroll';
  await kit.admin(base, '/authorization-servers/set', { id: SERVER,
    member: 'resource_authorization', value: {
      issuers: [{ issuer: w.metadata.issuer, federation: FEDERATION }],
      policy: { scopes: scopes },
      protectedResources: [{ resource: resource, scopes: scopes,
        resourceName: 'Payroll', bearerMethods: ['header'] }] } });
  await kit.admin(base, '/users/federation-link', {
    user: w.people.alice.username, relationship: FEDERATION,
    subject: person.subject });
  await kit.admin(base, '/applications/set', { application: svc.client,
    attribute: 'oauthResourceAuthorizationServer', value: SERVER });
  // ContextForge is that server's resource too: the assistant redeems its
  // identity assertion there for ContextForge's token (draft section 4.4).
  await kit.admin(base, '/applications/set', { application: w.gatewayApp,
    attribute: 'oauthResourceAuthorizationServer', value: SERVER });
  const disc = await kit.call('GET', base +
    '/.well-known/oauth-authorization-server/' + SERVER);
  assert.strictEqual(disc.status, HttpStatus.OK, disc.text.slice(0, 300));
  // The sign-in application may be issued identity assertions for this
  // server, and for no other: an application lists each one (#3492).
  await kit.admin(base, '/applications/add', { application: w.web,
    attribute: 'oauthIdentityAssertionAudience', value: base + '/' + SERVER });
  // The companion's assistant asks with the ID Token and redeems there, and
  // its payroll service accepts that server's tokens too.
  // In a realm that asks every client for a public key the assistant signs
  // in to both with a key of its own, which the application then lists
  // beside this program's.
  const film = await w.at('/film-identity', Object.assign({ client: w.web,
    audience: disc.json.issuer, issue: base + '/oauth2/token',
    redeem: disc.json.token_endpoint, redeems: true }, w.strict ? {} : {
    // (tests/agent_gateways_compose.js reads a value on the same line as
    // the word for a secret as one written down.)
    secret:
      w.secretOf(w.web) }));
  assert.strictEqual(film.status, HttpStatus.OK, film.text.slice(0, 200));
  if (w.strict) {
    assert.ok(film.json.jwk, 'the assistant has no key: ' +
              film.text.slice(0, 200));
    await kit.admin(base, '/applications/set', { application: w.web,
      attribute: 'oauthJwks', value: JSON.stringify({ keys: [
        w.keyFor(w.web).jwk, film.json.jwk] }) });
  }
  log.debug('Leaving administrator().');
  return { own: own, ras: disc.json };
}

/**
 * ContextForge, set up once through its own API: the realm's single sign-on
 * provider, trusted for the tokens of the payroll Resource Authorization
 * Server, with its default role; the payroll service, whose calls it
 * exchanges at that server; and the model.
 *
 * @param {object} w - the world
 */
async function gatewaySetUp(w) {
  log.debug('Entering gatewaySetUp().');
  // ContextForge's application is granted the payroll service's permissions,
  // so that it may be issued them for a person: what the realm asks before
  // a call through it is whether that application may (a delegated
  // permission grant, docs/v1.3.x/downstream-delegation-actors.md).
  for (const service of Object.values(w.services)) {
    const names = service.tools.map(function (one) {
      return one.scope;
    });
    for (const value of w.permissions(service.audience, names)) {
      await kit.admin(w.base, '/applications/add', {
        application: w.gatewayClient, attribute: 'oauthDelegatedPermission',
        value: value });
    }
  }
  // The world's `exchangesAt` has the adapter name payroll-as as the issuer
  // of its callers' tokens and the token endpoint of its gateways.
  await w.gateway.setUp(w);
  log.debug('Leaving gatewaySetUp().');
}

// What Alice types on the portal's form by hand ("Delegate by typing"), for
// the two delegations of the films: reading, and reading and paying.
function grantTerms(w, own, names, operations, approval) {
  log.debug('Entering grantTerms().');
  const svc = w.services.payroll;
  const audiences = [w.audience, svc.audience];
  log.debug('Leaving grantTerms().');
  return Object.assign({ scopes: w.permissions(audiences, names)
    .concat('openid'), audiences: audiences.concat(own),
  resources: audiences.concat(own),
  operations: [worlds.SEEING].concat(operations),
  expiresInDays: 1, depth: 2,
  // The agent form: she lets the assistant hand this on to ContextForge's
  // agent, and to nobody else.
  delegates: [w.agents.gateway.id] },
  approval ? { approval: approval } : {});
}

// The form's own labels (common/locales/portalAgents/en.json).
const LABELS = { scopes: 'Scopes', audiences: 'Audiences',
  resources: 'Resources', operations: 'Operations',
  expiresInDays: 'Days until it expires', depth: 'Agents in a row',
  delegates: 'Agents it may pass this to', approval: 'Approval' };

function termsText(terms) {
  log.debug('Entering termsText().');
  log.debug('Leaving termsText().');
  return Object.keys(terms).map(function (name) {
    return '      ' + (LABELS[name] || name) + ': ' +
      [].concat(terms[name]).join(' ');
  }).join('\n');
}

function instructions(w, set, apps) {
  log.debug('Entering instructions().');
  const p = w.people;
  const read = grantTerms(w, set.own, ['payroll.read'], ['payroll.read']);
  const pay = grantTerms(w, set.own, ['payroll.read', 'payroll.pay'],
                         ['payroll.read', 'payroll.pay']);
  const env = process.env;
  const person = function (label, key, note) {
    const app = apps[key];
    return ['  ' + label, '      username   ' + p[key].username,
      '      password   ' + p[key].password,
      '      app secret ' + app.secret + '   (' + app.algorithm + ', ' +
        app.digits + ' digits, every ' + app.period + ' seconds)' +
        (note ? '\n      ' + note : '')].join('\n');
  };
  const text = [
    'THE CONTEXTFORGE TUTORIAL, RUNNING AND READY FOR YOU TO TRY',
    '',
    'Iya-STS runs in product mode: each person signs in with a password and',
    'a code from an authenticator app. Add each app secret below to an',
    'authenticator app, or ask oathtool for the code:',
    '  oathtool --totp -b <app secret>',
    'Its certificate is its own, so the browser warns once; accept it for',
    w.root + '. The realm keeps one sign-in per browser: use one browser',
    'profile for Alice (her portal and the assistant\'s page) and another,',
    'or a private window, for Dana and the administrator.',
    '',
    'THE REALM',
    '  base URL           ' + w.base,
    '  discovery          ' + w.base + '/.well-known/openid-configuration',
    '  portal             ' + w.base + '/portal',
    '  delegations        ' + w.base + '/portal/agent-delegations',
    '  approvals          ' + w.base + '/portal/agent-approvals',
    '  console            ' + w.base + '/admin',
    '',
    'THE PEOPLE',
    person('Alice', 'alice'),
    person('Dana, supervisor', 'dana'),
    person('administrator', 'admin', '(the console)'),
    person('auditor', 'auditor', '(reads the console)'),
    '',
    'THE PARTIES',
    '  the assistant      ' + PAGE + '   <- Alice talks to it here',
    '  ContextForge       ' + (env.DEMO_GATEWAY_URL || '') +
      '   (its API; its administrator is in ' + STATE.replace(/^\/state$/,
      'the run directory') + ')',
    '  the companion      ' + (env.DEMO_COMPANION_URL || '') +
      '/agent-lab/labs/' + w.id + '/   (the payroll service, the model)',
    '  Mailpit            ' + (env.DEMO_MAILPIT_URL || '') +
      '   (what Alice and Dana are mailed)',
    '',
    'WHAT THE ADMINISTRATOR ALREADY DID',
    '  registered "' + NAME + '" (active, owned and sponsored by Alice),',
    '  named the group ' + SUPERVISORS + ' with Dana in it as the realm\'s',
    '  agent supervisors, set up the application Alice signs in to, the',
    '  payroll Resource Authorization Server (' + SERVER + '), and',
    '  ContextForge: registered as an agent too ("' +
      w.agents.gateway.displayName + '", id',
    '  ' + w.agents.gateway.id + '), bound to its client and on a',
    '  host of its own. The realm is its sign-in provider, whose default',
    '  role every person gets at their first call, and it reaches the',
    '  payroll service with a token exchanged at ' + SERVER + ', sending a',
    '  token about itself as the actor token (actor token source: client',
    '  credentials).',
    '',
    'THE STORY (the page\'s steps 4 to 9, in the order of the hands-on film)',
    ' 4. Alice delegates reading. Signed in as Alice, open',
    '      ' + w.base + '/portal/agent-delegations?agent=' +
      encodeURIComponent(w.agents.assistant.id),
    '    (Resources I own, Agents, Delegations) and pick "' + NAME + '".',
    '    Tick "Read payroll entries", leave "Pay somebody" unticked; under',
    '    "How it may act" untick payroll.pay; "For how long?" 1 day; press',
    '    "Allow ' + NAME + '". The same terms, for "Technical details":',
    termsText(read),
    '    The assistant then hands ContextForge\'s agent a delegation of its',
    '    own, below hers: this program does that for it, before her next',
    '    question.',
    ' 5. In Alice\'s browser, open ' + PAGE + ' and press',
    '      "' + TASK + '"',
    '    The assistant signs her in to its application (the first time the',
    '    realm asks her whether it may know who she is), asks for an',
    '    identity assertion, redeems it at ' + SERVER + ', and calls the',
    '    payroll tool through ContextForge, which exchanges the token with',
    '    its own as the actor token. It is ContextForge\'s first call for',
    '    her: she gets its default role then.',
    '    Then press "' + PAY + '": she allowed reading only, so it is',
    '    refused, and nobody is paid.',
    ' 6. On the portal, open the delegation and press "Suspend"; ask again:',
    '    the assistant gets no token. Press "Resume". Then, signed in as',
    '    Dana in the other browser profile, open the portal\'s Agents,',
    '    "Supervision", find Alice, open the assistant and press "Place a',
    '    hold" with a reason; ask again as Alice: refused. Dana presses',
    '    "Lift the hold", and the assistant works again.',
    ' 7. Alice opens the delegation and presses "Revoke"; ask again: the',
    '    realm refuses, and nothing is read.',
    ' 8. Alice delegates again, on the same form: tick "Read payroll',
    '    entries" and "Pay somebody", and list, payroll.read and payroll.pay',
    '    under "How it may act"; 1 day; "Allow ' + NAME + '". For',
    '    "Technical details":',
    termsText(pay),
    '    Ask "' + PAY + '": the payment waits for her.',
    '    She is told on her portal, and Mailpit has the message. She',
    '    approves it on ' + w.base + '/portal/agent-approvals',
    '    ("Approve", then her password and a code again).',
    '    Press "Ask again" on the assistant\'s page: ' + BILL.payee + ' is',
    '    paid ' + BILL.amount + ' ' + BILL.currency + ', once. Ask "' + PAY +
      '"',
    '    again: it waits again; she presses "Deny", and nothing is paid',
    '    twice.',
    ' 9. The record: the console\'s delegation map and audit log, as the',
    '    administrator.',
    '',
    'Stop it all with: tests/agent-gateways/contextforge-demo.sh down',
    ''].join('\n');
  log.debug('Leaving instructions().');
  return text;
}

// ------------------------------------------------- the assistant's page

/**
 * Serves the page Alice talks to the assistant on.
 *
 * @param {object} w - the world
 * @param {object} set - what `administrator()` answered
 * @returns {Promise<object>} the listener
 */
async function assistantPage(w, set) {
  log.debug('Entering assistantPage().');
  const csrf = crypto.randomBytes(24).toString('base64url');
  const pending = new Map();
  // One person at a time, as one assistant on one desk: the one who signed
  // in here last.
  let held = null;
  let last = null;
  let problem = '';
  let busy = false;
  // How many tasks it did, so a reader can tell a new answer from the last.
  let tasks = 0;

  // The world's `w.signIn()` drives a browser; here the person already
  // signed in, in theirs, and what they were issued is the answer.
  w.signIn = async function () {
    log.debug('Entering signIn(). Held.');
    assert.ok(held, 'nobody is signed in to the assistant');
    w.rawIdToken =
      held.identity;
    log.debug('Leaving signIn().');
    return held.access;
  };

  // The scopes the assistant asks ContextForge for: what Alice's live
  // delegations to it hold.
  async function delegated() {
    log.debug('Entering delegated().');
    const agent = w.agents.assistant;
    const listed = await admins(w.base, '/agent-delegations?' +
      new URLSearchParams({ agent: agent.id,
        person: w.people.alice.username }));
    const kept = [];
    for (const one of listed.relationships || []) {
      if (String(one.state) !== 'active') {
        continue;
      }
      const row = await admins(w.base, '/agent-delegations?relationship=' +
                               encodeURIComponent(one.id));
      [].concat((row.relationship || {}).scopes || []).forEach(
        function (scope) {
          kept.push(String(scope));
        });
    }
    const names = w.scopes.filter(function (name) {
      return kept.some(function (scope) {
        return scope === name || scope.endsWith('/' + name);
      });
    });
    log.debug('Leaving delegated(). ' + names.join(' '));
    return names.length ? names : ['payroll.read'];
  }

  /**
   * What the assistant does each time Alice delegates to it: it hands
   * ContextForge's agent a delegation below hers, with her terms as stored,
   * one hop, so that ContextForge's exchanges are decided on a delegation of
   * its own (the agent form). The films' script does the same right after
   * she presses Delegate; here it is done before her next question, once for
   * each of her live delegations that has none below it for ContextForge.
   * Her revoking hers ends it with hers.
   */
  async function handOn() {
    log.debug('Entering handOn().');
    const agent = w.agents.assistant;
    const gateway = w.agents.gateway;
    const mine = await admins(w.base, '/agent-delegations?' +
      new URLSearchParams({ agent: agent.id,
        person: w.people.alice.username }));
    const named = function (list) {
      return [].concat(list || []).some(function (one) {
        return one === gateway.urn || one === gateway.id;
      });
    };
    let made = 0;
    for (const one of mine.relationships || []) {
      if (String(one.state) !== 'active') {
        continue;
      }
      const read = await admins(w.base, '/agent-delegations?relationship=' +
                                encodeURIComponent(one.id));
      const row = read.relationship || {};
      if (row.delegate !== agent.urn || !named(row.delegates)) {
        // She did not let the assistant pass this one on to ContextForge,
        // so ContextForge cannot act on it, and the realm will say so.
        continue;
      }
      if ((read.onward || []).some(function (below) {
        return String(below.state) === 'active' && named([below.delegate]);
      })) {
        continue;
      }
      await kit.delegate(w.base, agent.urn, gateway.urn,
        w.people.alice.dn, { parent: row.id, depth: 1,
          scopes: row.scopes, heldScopes: row.scopes,
          audiences: row.audiences, resources: row.resources,
          operations: row.operations, approval: row.approval,
          expiresAt: row.expiresAt });
      made += 1;
    }
    log.debug('Leaving handOn(). ' + made);
  }

  async function ask(message) {
    log.debug('Entering ask().');
    await handOn();
    w.grants.assistant = { scopes: await delegated() };
    // Her first question is ContextForge's first call for her: it makes her
    // there, with its default role, and fills its catalog from her own
    // exchange. Nobody did anything for her in ContextForge before.
    if (!(w.product.met.alice || []).length) {
      await w.connect('alice', 'assistant');
    }
    const asked = { person: 'alice', message: message,
      services: ['payroll'], subjectTokenType: ID_TOKEN_TYPE };
    const said = await w.ask('assistant', asked);
    log.debug('Leaving ask(). ' + said.status);
    return said;
  }

  function page() {
    log.debug('Entering page().');
    const who = held ? held.name + ' (' + held.username + ')' : 'nobody';
    const lines = ['<!DOCTYPE html><html lang="en"><head>',
      '<meta charset="utf-8"><title>' + esc(NAME) + '</title></head><body>',
      '<h1>' + esc(NAME) + '</h1>',
      '<p>The assistant of the ContextForge tutorial, in realm <code>' +
        esc(w.id) + '</code>. It calls the payroll service through ' +
        'ContextForge, for whoever signed in here.</p>',
      '<p>Signed in: <strong>' + esc(who) + '</strong>. Each question ' +
        'signs in again first, as the assistant\'s application does; with ' +
        'the realm\'s sign-in in this browser it asks nothing.</p><p>',
      '<a href="/signin">Sign in</a>' + (held
        ? ' &middot; <a href="/signout">Forget the sign-in</a>' : '') +
        '</p>'];
    if (problem) {
      lines.push('<p><strong>Problem:</strong> ' + esc(problem) + '</p>');
    }
    lines.push('<form method="post" action="/ask">',
      '<input type="hidden" name="csrf" value="' + csrf + '">',
      '<p><button name="message" value="' + esc(TASK) + '">' + esc(TASK) +
        '</button></p>',
      '<p><button name="message" value="' + esc(PAY) + '">' + esc(PAY) +
        '</button></p></form>');
    if (last) {
      lines.push('<h2>What it did (task ' + last.number + ')</h2>',
        '<p>You asked: ' + esc(last.message) + '</p>',
        '<p>Status: <strong>' + esc(last.said.status) + '</strong></p>',
        '<p>Answer: ' + esc(untokened(last.said.answer)) + '</p>',
        '<ol>' + (last.said.steps || []).map(function (one) {
          return '<li>' + [one.step, one.place, one.tool,
            one.ok === undefined ? '' : one.ok ? 'ok' : 'refused',
            untokened(one.error || '')].filter(Boolean).map(esc)
            .join(' &middot; ') + '</li>';
        }).join('') + '</ol>');
      if (last.said.status === 'waiting' && last.said.run) {
        lines.push('<form method="post" action="/go-on">',
          '<input type="hidden" name="csrf" value="' + csrf + '">',
          '<p>It waits. Once Alice has answered on the portal\'s ' +
            'approvals page:</p><p><button>Ask again</button></p></form>');
      }
    }
    lines.push('</body></html>');
    log.debug('Leaving page().');
    return lines.join('\n');
  }

  function send(res, status, body, headers) {
    log.debug('Entering send(). ' + status);
    res.writeHead(status, Object.assign({
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      // A question is a form whose answer sends the browser to the realm
      // to sign in, and a browser holds a redirect after a form to
      // `form-action` too: the realm's origin is listed beside this page's.
      'Content-Security-Policy': 'default-src \'none\'; ' +
        'frame-ancestors \'none\'; base-uri \'none\'; form-action ' +
        '\'self\' ' + new URL(w.base).origin,
      // `same-origin`, not `no-referrer`: under `no-referrer` a browser
      // sends `Origin: null` with a form, and `form()` would refuse every
      // one of this page's own. Nothing is sent to another origin.
      'Referrer-Policy': 'same-origin',
      'X-Content-Type-Options': 'nosniff' }, headers || {}));
    res.end(body);
    log.debug('Leaving send().');
  }

  function back(res) {
    log.debug('Entering back().');
    send(res, HttpStatus.SEE_OTHER, '', { Location: '/' });
    log.debug('Leaving back().');
  }

  // A sign-in in the person's browser. EVERY TASK STARTS WITH ONE: an ID
  // Token names the execution session of its sign-in, and once Alice
  // revokes, that session is over. With the realm's session in her browser
  // the sign-in asks her nothing, and `message` is what she asked, done on
  // return.
  async function signIn(res, message) {
    log.debug('Entering signIn(). Started.');
    const verifier = crypto.randomBytes(32).toString('base64url');
    const state = crypto.randomBytes(16).toString('base64url');
    const nonce = crypto.randomBytes(16).toString('base64url');
    for (const [key, one] of pending) {
      if (pending.size < PENDING_MAX && one.at > Date.now() - PENDING_MS) {
        break;
      }
      pending.delete(key);
    }
    pending.set(state, { verifier: verifier, nonce: nonce, at: Date.now(),
                         message: message || '' });
    // An authorization code for the application, for `openid` at the
    // realm's own resource.
    const address = await w.authorizeAt({ response_type: 'code',
      client_id: w.web, redirect_uri: PAGE + '/callback', scope: 'openid',
      state: state, nonce: nonce, code_challenge: crypto.createHash('sha256')
        .update(verifier).digest('base64url'),
      code_challenge_method: 'S256', resource: set.own });
    send(res, HttpStatus.SEE_OTHER, '', { Location: address });
    log.debug('Leaving signIn(). Started.');
  }

  async function landed(res, query) {
    log.debug('Entering landed().');
    const state = String(query.get('state') || '');
    const one = pending.get(state);
    pending.delete(state);
    if (one && one.message) {
      // What it did last is not what was just asked: a sign-in the realm
      // refuses is a task refused.
      last = null;
    }
    if (!one || one.at < Date.now() - PENDING_MS) {
      problem = 'That sign-in is not one this page started, or it is ' +
        'too old. Sign in again.';
      back(res);
      log.debug('Leaving landed(). Unknown state.');
      return;
    }
    if (query.get('error')) {
      problem = 'The sign-in ended with ' + query.get('error') + ': ' +
        String(query.get('error_description') || '');
      back(res);
      log.debug('Leaving landed(). Refused.');
      return;
    }
    const got = await w.token(w.web, { grant_type: 'authorization_code',
      code: String(query.get('code') || ''),
      redirect_uri: PAGE + '/callback', code_verifier: one.verifier });
    assert.ok(got.json && got.json.access_token && got.json.id_token,
              'the token endpoint: ' + got.status + ' ' +
              untokened(got.text).slice(0, 300));
    // OpenID Connect Core 1.0 section 3.1.3.7, as the world's application.
    const checked = await w.checksIdToken(got.json.id_token, one.nonce);
    const sub = checked.claims.sub;
    // Who that is, by the subject the realm names its people by.
    let name = 'someone';
    let username = sub;
    for (const key of Object.keys(w.people)) {
      const known = await admins(w.base, '/users?user=' +
        encodeURIComponent(w.people[key].username));
      if (known.subject === sub) {
        name = key.charAt(0).toUpperCase() + key.slice(1);
        username = w.people[key].username;
        break;
      }
    }
    held = { access: got.json.access_token, identity: got.json.id_token,
      exp: Number(checked.claims.exp) * 1000, name: name,
      username: username };
    w.nonce = one.nonce;
    problem = '';
    if (one.message) {
      await act(res, async function () {
        return { message: one.message, said: await ask(one.message) };
      });
      log.debug('Leaving landed(). Asked.');
      return;
    }
    back(res);
    log.debug('Leaving landed().');
  }

  async function form(req) {
    log.debug('Entering form().');
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      assert.ok(size <= 8192, 'the form is too large');
      chunks.push(chunk);
    }
    const body = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
    // A form from this page only: its own token, and its own origin when
    // the browser says one.
    const origin = String(req.headers.origin || '');
    const given = Buffer.from(String(body.get('csrf') || ''));
    const mine = Buffer.from(csrf);
    assert.ok(given.length === mine.length &&
              crypto.timingSafeEqual(given, mine) &&
              (!origin || origin === new URL(PAGE).origin),
              'that form is not this page\'s');
    log.debug('Leaving form().');
    return body;
  }

  async function act(res, what) {
    log.debug('Entering act().');
    if (busy) {
      problem = 'It is still working on the last thing you asked.';
      back(res);
      log.debug('Leaving act(). Busy.');
      return;
    }
    if (!held || held.exp <= Date.now()) {
      held = null;
      problem = 'Sign in first (an ID Token lasts as long as the realm ' +
        'says, and then it is signed in again).';
      back(res);
      log.debug('Leaving act(). Nobody.');
      return;
    }
    busy = true;
    try {
      last = Object.assign({ number: ++tasks }, await what());
      problem = '';
    } finally {
      busy = false;
    }
    back(res);
    log.debug('Leaving act().');
  }

  async function handle(req, res) {
    log.debug('Entering handle(). ' + req.method);
    const url = new URL(req.url, PAGE);
    try {
      if (req.method === 'GET' && url.pathname === '/') {
        send(res, HttpStatus.OK, page());
      } else if (req.method === 'GET' && url.pathname === '/signin') {
        await signIn(res);
      } else if (req.method === 'GET' && url.pathname === '/callback') {
        await landed(res, url.searchParams);
      } else if (req.method === 'GET' && url.pathname === '/signout') {
        held = null;
        last = null;
        back(res);
      } else if (req.method === 'POST' && url.pathname === '/ask') {
        const body = await form(req);
        const message = String(body.get('message') || '');
        assert.ok(message === TASK || message === PAY, 'the assistant ' +
                  'knows two sentences');
        assert.ok(!busy, 'it is still working on the last thing you asked');
        await signIn(res, message);
      } else if (req.method === 'POST' && url.pathname === '/go-on') {
        await form(req);
        assert.ok(last && last.said.status === 'waiting', 'nothing waits');
        const before = last;
        await act(res, async function () {
          return { message: before.message,
            said: await w.goOn('assistant', before.said) };
        });
      } else {
        send(res, HttpStatus.NOT_FOUND, 'Not here.');
      }
    } catch (e) {
      log.warn('the assistant\'s page: ' + ((e && e.stack) || e));
      problem = untokened((e && e.message) || e).slice(0, 1500);
      if (!res.headersSent) {
        back(res);
      }
    }
    log.debug('Leaving handle().');
  }

  const listener = http.createServer(function (req, res) {
    handle(req, res).catch(function (e) {
      log.error('the assistant\'s page failed: ' + ((e && e.stack) || e));
      if (!res.headersSent) {
        res.writeHead(HttpStatus.INTERNAL_SERVER_ERROR);
      }
      res.end();
    });
  });
  await new Promise(function (resolve, reject) {
    listener.once('error', reject);
    listener.listen(INNER_PORT, '0.0.0.0', resolve);
  });
  log.debug('Leaving assistantPage().');
  return listener;
}

// ----------------------------------------------------------------- main

async function main() {
  log.debug('Entering main().');
  const gateway = adapters.all.filter(function (one) {
    return one.name === 'contextforge';
  })[0];
  assert.ok(gateway && gateway.here(), 'AGENT_GATEWAY_CONTEXTFORGE_URL is ' +
            'not set, so there is no ContextForge to set up');
  assert.ok(worlds.COMPANION, 'STS_COMPANION_URL is not set');
  // The realm asks Alice for her consent, as product mode ships it.
  delete gateway.overrides['oauth2.consentRequired'];
  const root = chain.serviceBase();
  // The agent form: ContextForge is an application and an agent, and sends
  // an actor token in each exchange (rcbj, 2026-12-30).
  const spec = Object.assign({ title: 'The ContextForge tutorial',
    strict: true }, WORLD, { gatewayForm: 'agent' });
  const w = await worlds.make(root, spec, gateway, {});
  assert.strictEqual(w.mode, 'product', 'the service is not in product mode');
  // The assistant's application asks with the ID Token.
  w.subjectTokenType = ID_TOKEN_TYPE;
  const set = await administrator(w);
  await gatewaySetUp(w);
  // Each person's first sign-in sets up their authenticator app.
  const apps = {};
  for (const name of ['alice', 'dana', 'admin', 'auditor']) {
    apps[name] = await enrol(w, w.people[name]);
  }
  const held = w.product.password;
  writeState('contextforge-admin.txt', 'ContextForge\'s administrator: ' +
    'admin@example.com\nIts password is ' + held + '\n');
  await assistantPage(w, set);
  writeState('instructions.txt', instructions(w, set, apps));
  log.info('ready: ' + w.base + ' (the assistant at ' + PAGE + ')');
  log.debug('Leaving main().');
}

function stop(signal) {
  log.debug('Entering stop(). ' + signal);
  log.info('stopping on ' + signal);
  log.debug('Leaving stop().');
  process.exit(0);
}

process.on('SIGTERM', stop);
process.on('SIGINT', stop);

main().catch(function (e) {
  log.error((e && e.stack) || String(e));
  try {
    writeState('failed', untokened((e && e.stack) || e).slice(0, 4000) +
               '\n');
  } catch (x) {
    log.error('could not say so in ' + STATE + ': ' +
              ((x && x.message) || x));
  }
  process.exit(1);
});
