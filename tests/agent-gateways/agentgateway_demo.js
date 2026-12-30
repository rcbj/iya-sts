// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agentgateway_demo.js
//
// ---------------------------------------------------------------------------
// THE AGENTGATEWAY TUTORIAL, SET UP FOR A PERSON TO PLAY BY HAND (#3028).
// Started by agentgateway-demo.sh (through agentgateway-demo-run.sh) in a
// container of the service's image, in the service's network namespace.
//
// It builds the tutorial's world (`tests/protocol/agent_e2e_tutorial_world.js`,
// the one the tutorial job checks) in front of agentgateway, does what the
// administrator does in the video before Alice arrives, and then STAYS UP:
//
//   * the world's own parts live in this process: the HTTPS fronts in front
//     of the companion (`agent_e2e_front.js`), which the realm was told of,
//     and the clients' secrets, which are nowhere else;
//   * the assistant has no page of its own in the companion (its agents are
//     driven over HTTP by a job), so this process serves one: Alice signs in
//     to the assistant's application there, in her own browser, and types
//     what the video's Alice says. It asks the companion's assistant exactly
//     as the job's `w.ask()` does, with her ID Token as the subject.
//
// What a person does by hand is what the video shows a person doing: Alice
// delegates on the portal, suspends, resumes, revokes and approves there;
// Dana holds the agent on the portal's supervision page; the administrator
// looks on the console. Nothing here signs anybody in for them.
//
// It writes what a person needs to /state/instructions.txt, which `up`
// prints, or /state/failed when it could not set up. The realm is left in
// place: the containers are the whole of it, and `down` removes them.
//
// DEVELOPMENT MODE ONLY: no password is checked and nobody needs a second
// factor, so a person can follow it with no passkey (which this never
// simulates).
// ---------------------------------------------------------------------------

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');

const PROTOCOL = path.join(__dirname, '..', 'protocol');
const HttpStatus = require(path.join(__dirname, '..', '..', 'common',
                                     'http_status'));
const kit = require(path.join(PROTOCOL, 'agent_job_kit.js'));
const chain = require(path.join(PROTOCOL, 'token_exchange_chain_kit.js'));
const worlds = require(path.join(PROTOCOL, 'agent_e2e_world.js'));
const adapters = require(path.join(PROTOCOL, 'agent_e2e_gateways.js'));
const tutorial = require(path.join(PROTOCOL, 'agent_e2e_tutorial_world.js'));

const log = require('bunyan').createLogger({ name: 'agentgateway_demo',
  level: process.env.LOG_LEVEL || 'info' });

const { WORLD, TASK, PAY, BILL, SERVER, AT_SERVER, MAILPIT } = tutorial;
const NAME = 'Payroll assistant';
const SUPERVISORS = 'agent-supervisors';
const FEDERATION = 'payroll-idp';
const TYPE = 'urn:ietf:params:oauth:token-type:';
const ID_TOKEN_TYPE = TYPE + 'id_token';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
// The MCP version a call that waits for a person is made in.
const MCP_LATEST = '2026-07-28';
// The agent's own id for the bill, as in the job.
const INVOICE = 'invoice-1042';
const CLASSICAL = ['RSA', 'EC', 'OKP'];
const STATE = process.env.DEMO_STATE_DIR || '/state';
const PAGE = String(process.env.DEMO_ASSISTANT_URL ||
  'http://localhost:9900').replace(/\/+$/, '');
const INNER_PORT = Number(process.env.DEMO_ASSISTANT_INNER_PORT || 9900);
// Sign-ins started on the page and not yet back. Bounded on insert.
const PENDING_MAX = 20;
const PENDING_MS = 10 * 60 * 1000;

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

// The payroll Resource Authorization Server, made by the administrator.
// The gateway trusts its key set from the start, and a path nobody
// configured is made, with the defaults, when it is first asked for: an
// unconfigured one made that way is removed and made again, as the
// administrator would.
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

function writeState(name, text) {
  log.debug('Entering writeState(). ' + name);
  const target = path.join(STATE, name);
  fs.writeFileSync(target + '.new', text, { mode: 0o644 });
  fs.renameSync(target + '.new', target);
  log.debug('Leaving writeState().');
}

// ------------------------------------------- what the administrator did
// The video's set-up before Alice arrives: the tutorial job's scenes 1, 3
// and 4, as acts and without their checks. The job is the proof that each
// does what it says; this only has to leave the realm the way the video
// shows it.
async function administrator(w) {
  log.debug('Entering administrator().');
  const base = w.base;
  if (MAILPIT) {
    // Mailpit takes any address; these are what its page lists.
    for (const who of ['alice', 'dana']) {
      await kit.admin(base, '/users/set-mail', {
        username: w.people[who].username,
        mail: w.people[who].username + '@payroll.example.test' });
    }
  }
  // 1. The assistant, registered on the console as the video does, and the
  // supervisors with Dana among them.
  await w.register('assistant', { displayName: NAME,
    purpose: 'Answers questions about payroll', owner: 'alice',
    sponsor: 'alice' });
  await kit.admin(base, '/groups/create', { group: SUPERVISORS });
  await kit.admin(base, '/groups/add-member', { group: SUPERVISORS,
    member: w.people.dana.username });
  await kit.admin(base, '/config/set', {
    key: 'roles.agentSupervisorGroup', value: SUPERVISORS });
  // 2. The first read of a realm's keys makes them (#3251).
  const jwks = (await kit.call('GET', w.metadata.jwks_uri)).json;
  // 3. The application Alice signs in to.
  const p384 = (jwks.keys || []).some(function (one) {
    return one.crv === 'P-384' && one.use !== 'enc';
  });
  if (p384) {
    await kit.admin(base, '/applications/set', { application: w.web,
      attribute: 'oauthIdTokenSignedResponseAlg', value: 'ES384' });
  }
  const before = valuesOf(await admins(base, '/applications?application=' +
    encodeURIComponent(w.web)), 'oauthGrantType');
  for (const value of [EXCHANGE, JWT_BEARER]) {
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
  // 4. The payroll Resource Authorization Server, which agentgateway
  // exchanges at.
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
  assert.ok(AT_SERVER.indexOf(w.gateway.name) >= 0, 'agentgateway is not ' +
            'one of the gateways that exchange at ' + SERVER);
  await kit.admin(base, '/applications/set', { application: svc.client,
    attribute: 'oauthResourceAuthorizationServer', value: SERVER });
  // The gateway is that server's resource too: the assistant redeems its
  // identity assertion there for the gateway's token (draft section 4.4).
  await kit.admin(base, '/applications/set', { application: w.gatewayApp,
    attribute: 'oauthResourceAuthorizationServer', value: SERVER });
  const disc = await kit.call('GET', base +
    '/.well-known/oauth-authorization-server/' + SERVER);
  // The sign-in application may be issued identity assertions for this
  // server, and for no other: an application lists each one (#3492).
  await kit.admin(base, '/applications/add', { application: w.web,
    attribute: 'oauthIdentityAssertionAudience', value: base + '/' + SERVER });
  assert.strictEqual(disc.status, HttpStatus.OK, disc.text.slice(0, 300));
  // The companion's assistant asks with the ID Token, and its payroll
  // service accepts that server's tokens too.
  const film = await w.at('/film-identity', { client: w.web,
    // (tests/agent_gateways_compose.js reads a value on the same line as
    // the word for a secret as one written down.)
    secret:
      w.secretOf(w.web), audience: disc.json.issuer,
    issue: base + '/oauth2/token', redeem: disc.json.token_endpoint,
    redeems: true });
  assert.strictEqual(film.status, HttpStatus.OK, film.text.slice(0, 200));
  log.debug('Leaving administrator().');
  return { own: own, ras: disc.json.issuer };
}

// What Alice types on the portal's form by hand ("Delegate by typing"), for
// the two delegations of the video: reading, and reading and paying.
function grantTerms(w, own, names, operations) {
  log.debug('Entering grantTerms().');
  const svc = w.services.payroll;
  const audiences = [w.audience, svc.audience];
  log.debug('Leaving grantTerms().');
  return { scopes: w.permissions(audiences, names).concat('openid'),
    audiences: audiences.concat(own), resources: audiences.concat(own),
    operations: [worlds.SEEING].concat(operations),
    expiresInDays: 1, depth: 2 };
}

// The form's own labels (common/locales/portalAgents/en.json).
const LABELS = { scopes: 'Scopes', audiences: 'Audiences',
  resources: 'Resources', operations: 'Operations',
  expiresInDays: 'Days until it expires', depth: 'Agents in a row',
  approval: 'Approval' };

function termsText(terms) {
  log.debug('Entering termsText().');
  log.debug('Leaving termsText().');
  return Object.keys(terms).map(function (name) {
    return '      ' + (LABELS[name] || name) + ': ' +
      [].concat(terms[name]).join(' ');
  }).join('\n');
}

function instructions(w, set) {
  log.debug('Entering instructions().');
  const p = w.people;
  const read = grantTerms(w, set.own, ['payroll.read'], ['payroll.read']);
  const pay = grantTerms(w, set.own, ['payroll.read', 'payroll.pay'],
                         ['payroll.read', 'pay']);
  const env = process.env;
  const text = [
    'THE AGENTGATEWAY TUTORIAL, RUNNING AND READY FOR YOU TO TRY',
    '',
    'Iya-STS runs in development mode: no password is checked and nobody',
    'needs a second factor (no TOTP, no passkey). Its certificate is its own,',
    'so the browser warns once; accept it for ' + w.root + '.',
    'The realm keeps one sign-in per browser: use one browser profile for',
    'Alice (her portal and the assistant\'s page) and another, or a private',
    'window, for Dana.',
    '',
    'THE REALM',
    '  base URL           ' + w.base,
    '  discovery          ' + w.base + '/.well-known/openid-configuration',
    '  portal             ' + w.base + '/portal',
    '  delegations        ' + w.base + '/portal/agent-delegations',
    '  approvals          ' + w.base + '/portal/agent-approvals',
    '  supervision        ' + w.base + '/portal/agent-supervision',
    '  console            ' + w.base + '/admin',
    '',
    'THE PEOPLE (any password)',
    '  Alice              ' + p.alice.username,
    '  Dana, supervisor   ' + p.dana.username,
    '  administrator      ' + p.admin.username + '   (the console)',
    '  auditor            ' + p.auditor.username + '   (reads the console)',
    '',
    'THE PARTIES',
    '  the assistant      ' + PAGE + '   <- Alice talks to it here',
    '  agentgateway       ' + (env.DEMO_GATEWAY_URL || '') + '/payroll/mcp',
    '  the companion      ' + (env.DEMO_COMPANION_URL || '') +
      '/agent-lab/labs/' + w.id + '/   (the payroll service, the model)',
    '  Mailpit            ' + (env.DEMO_MAILPIT_URL || '') +
      '   (what Alice and Dana are mailed)',
    '',
    'WHAT THE ADMINISTRATOR ALREADY DID (see it on the console)',
    '  registered "' + NAME + '" (active, owned and sponsored by Alice),',
    '  named the group ' + SUPERVISORS + ' with Dana in it as the realm\'s',
    '  agent supervisors, set up the application Alice signs in to,',
    '  and the payroll Resource Authorization Server (' + SERVER + ').',
    '',
    'THE STORY',
    ' 1. Alice delegates reading. Signed in as Alice, open',
    '      ' + w.base + '/portal/agent-delegations?agent=' +
      encodeURIComponent(w.agents.assistant.id),
    '    unfold "Technical details", enter these and press Delegate',
    '    (Approval: "This delegation does not ask you"):',
    termsText(read),
    ' 2. In Alice\'s browser, open ' + PAGE + ' and press',
    '      "' + TASK + '"',
    '    Each question signs her in to the assistant\'s application first',
    '    (she is asked nothing while her portal sign-in lasts), and the',
    '    assistant reads payroll through agentgateway. Where the realm',
    '    refuses that sign-in, the page says why.',
    ' 3. Ask it to pay, which she did not delegate:',
    '      "' + PAY + '"',
    '    agentgateway is told no, and nobody is paid.',
    ' 4. Suspend the delegation on its portal page: the assistant stops.',
    '    Resume it: it reads again.',
    ' 5. As Dana, on ' + w.base + '/portal/agent-supervision, find Alice,',
    '    open the assistant and place a hold: it stops for Alice, and Alice',
    '    is mailed. Restore it from "held": it reads again.',
    ' 6. Revoke the delegation: the next call is refused.',
    ' 7. Alice delegates reading and paying, on the same form, with:',
    termsText(pay),
    '    Ask "' + PAY + '" again: the payment waits for her.',
    '    "Ask again" on the assistant\'s page still waits and asks her',
    '    nothing new. She approves on ' + w.base +
      '/portal/agent-approvals',
    '    (Mailpit has the request), "Ask again" goes on, and ' + BILL.payee,
    '    is paid ' + BILL.amount + ' ' + BILL.currency + ' once. The same ' +
      'bill again waits again;',
    '    deny it, and it is not paid twice.',
    ' 8. The record: the console\'s delegation map and audit log.',
    '',
    'Stop it all with: tests/agent-gateways/agentgateway-demo.sh down',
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

  // The job's `w.signIn()` drives a browser; here the person already
  // signed in, in theirs, and what they were issued is the answer.
  w.signIn = async function () {
    log.debug('Entering signIn(). Held.');
    assert.ok(held, 'nobody is signed in to the assistant');
    w.rawIdToken =
      held.identity;
    log.debug('Leaving signIn().');
    return held.access;
  };

  // The scopes the assistant asks the gateway for: what Alice's live
  // delegations to it hold, as the job's `w.grants` says them.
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

  async function ask(message) {
    log.debug('Entering ask().');
    w.grants.assistant = { scopes: await delegated() };
    const asked = { person: 'alice', message: message,
      services: ['payroll'], subjectTokenType: ID_TOKEN_TYPE };
    if (message === PAY) {
      // A call a person approves says what it does: the transaction, in
      // the call's `_meta.authorization_details` (the kit's
      // `s.transaction()`).
      const tool = w.services.payroll.tools.filter(function (one) {
        return one.name === 'payroll-pay';
      })[0];
      asked.version = MCP_LATEST;
      asked.meta = { 'payroll-pay': { authorization_details: [{
        type: 'agent_transaction', transaction_id: INVOICE,
        actions: [tool.operation], identifier: w.resource('payroll-pay'),
        payee: BILL.payee, amount: BILL.amount, currency: BILL.currency,
        details: { invoice: BILL.invoice } }] } };
    }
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
      '<p>The assistant of the agentgateway tutorial, in realm <code>' +
        esc(w.id) + '</code>. It asks the payroll service through ' +
        'agentgateway, with the ID Token of whoever signed in here.</p>',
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

  // A sign-in in the person's browser. EVERY TASK STARTS WITH ONE, as the
  // job's `w.signIn()` does before each `ask()`: an ID Token names the
  // execution session of its sign-in, and once Alice suspends, revokes or is
  // held, that session is over and its ID Token names it still
  // (STS-AGENT-0394). With the realm's session in her browser the sign-in
  // asks her nothing, and `message` is what she asked, done on return.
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
    // As the video's sign-in: an authorization code for the application,
    // for `openid` at the realm's own resource.
    const address = w.metadata.authorization_endpoint + '?' +
      new URLSearchParams({ response_type: 'code', client_id: w.web,
        redirect_uri: PAGE + '/callback', scope: 'openid', state: state,
        nonce: nonce, code_challenge: crypto.createHash('sha256')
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
      // refuses (a suspended delegation, a hold) is a task refused.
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
    // OpenID Connect Core 1.0 section 3.1.3.7, as the job's application.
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
    // What she was issued, by what each is: her access token and ID Token.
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
    return one.name === 'agentgateway';
  })[0];
  assert.ok(gateway && gateway.here(), 'AGENT_GATEWAY_AGENTGATEWAY_URL is ' +
            'not set, so there is no agentgateway to set up');
  assert.ok(worlds.COMPANION, 'STS_COMPANION_URL is not set');
  const root = chain.serviceBase();
  const spec = Object.assign({ title: 'The agentgateway tutorial' }, WORLD);
  const state = {};
  const w = await worlds.make(root, spec, gateway, state);
  await gateway.setUp(w);
  const set = await administrator(w);
  await w.connect('alice', 'assistant');
  // The browsers that did the administrator's part are done; the people
  // from here on are the person at the keyboard.
  for (const name of Object.keys(w.people)) {
    await w.people[name].close();
  }
  await assistantPage(w, set);
  const text = instructions(w, set);
  writeState('instructions.txt', text);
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
