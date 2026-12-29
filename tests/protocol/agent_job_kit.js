// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_job_kit.js
//
// ---------------------------------------------------------------------------
// WHAT THE THREE AGENT ISSUANCE JOBS SHARE (#3028): an agent with an OAuth
// client credential, the host it runs on, and a person's delegation to it,
// each written through /admin-api. Nothing from the service.
// `tools/attach-admin-token.js` puts the run's token on each call.
// ---------------------------------------------------------------------------

const assert = require('assert');
const crypto = require('crypto');
const bunyan = require('bunyan');
const HttpStatus = require('../../common/http_status');
const registry = require('./sts_applications.js');
const authnSignin = require('./authn_signin.js');
const consoleSignin = require('./console_signin.js');
const fixtures = require('./oauth_fixtures.js');

const log = bunyan.createLogger({
  name: 'agent_job_kit',
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).LOG_LEVEL || 'info';
    } catch {
      // A hand run without CONFIG_FILE still loads; the level falls back.
      return 'info';
    }
  })()
});

const FUTURE = '2099-01-01T00:00:00Z';

// `check(what, fn)` that counts and says what passed.
function counter(jobLog) {
  log.debug('Entering counter().');
  const state = { checks: 0 };
  state.check = function (what, fn) {
    fn();
    state.checks += 1;
    jobLog.info('  ok ' + what);
  };
  log.debug('Leaving counter().');
  return state;
}

async function call(method, target, body, headers) {
  log.debug('Entering call(). ' + method + ' ' + target);
  const form = body instanceof URLSearchParams;
  const response = await fetch(target, { method: method, redirect: 'manual',
    headers: Object.assign({ 'Content-Type': form
      ? 'application/x-www-form-urlencoded' : 'application/json' },
    headers || {}),
    body: body === undefined ? undefined
      : (form ? body.toString() : JSON.stringify(body)) });
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in call(): ' + ((e && e.message) || e));
    // Not JSON; `text` carries it into whatever message names it.
    json = null;
  }
  log.debug('Leaving call(). ' + response.status);
  return { status: response.status, json: json || {}, text: text };
}

async function admin(base, path, body) {
  log.debug('Entering admin(). ' + path);
  const r = await call('POST', base + '/admin-api' + path, body);
  assert.ok(r.status === HttpStatus.OK && r.json.ok !== false,
    path + ': ' + r.status + ' ' + r.text.slice(0, 400));
  log.debug('Leaving admin().');
  return r.json;
}

// The audit rows a query names, read again until `ready(rows)` or the time is
// up; the caller asserts on what is answered. **AN ANSWER IS NOT HELD FOR ITS
// AUDIT ROW**: where several processes share a store, the one that answered
// writes its row to `sts_audit` a turn later, and the one asked here may read
// the table before it (persistence/CLAUDE.md, *The audit log, append-only*).
// So one read says nothing of a row that is missing. `read(path)` asks for a
// job that sends a token of its own.
const AUDIT_WITHIN_MS = 15000;
async function auditRows(base, query, ready, read) {
  log.debug('Entering auditRows(). ' + query);
  const until = Date.now() + AUDIT_WITHIN_MS;
  let r = null;
  let rows = [];
  do {
    r = await (read ? read('/admin-api/audit?' + query)
      : call('GET', base + '/admin-api/audit?' + query));
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    const body = r.json || r.body || {};
    rows = body.rows || body.events || [];
  } while (!ready(rows, r.text) && Date.now() < until);
  log.debug('Leaving auditRows(). ' + rows.length);
  return { rows: rows, text: r.text };
}

// The DN of a person the directory holds. Each entry that names the person
// matches too, so theirs may be on a later page.
async function personDn(base, username) {
  log.debug('Entering personDn(). ' + username);
  const want = username.toLowerCase();
  let row = null;
  let r = null;
  for (let page = 1; !row && (!r || page <= r.json.pages); page += 1) {
    r = await call('GET', base + '/admin-api/ldap/directory?q=' +
      encodeURIComponent(username) + '&per=50&page=' + page);
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    row = (r.json.entries || []).filter(function (one) {
      const rdn = String(one.dn || '').toLowerCase();
      return rdn.split(',')[0].split('=')[1] === want &&
        rdn.indexOf(',ou=users,') > 0;
    })[0];
  }
  assert.ok(row, 'no directory entry for ' + username + ': ' +
    r.text.slice(0, 300));
  log.debug('Leaving personDn().');
  return row.dn;
}

// An active agent whose OAuth client credential is `client`.
async function agent(base, owner, client, purpose, displayName) {
  log.debug('Entering agent(). ' + purpose);
  const made = await admin(base, '/agents/create', Object.assign({
    owner: owner, sponsor: owner, purpose: purpose },
  displayName ? { displayName: displayName } : {}));
  const id = made.agent.id;
  await admin(base, '/agents/activate', { id: id });
  const held = await admin(base, '/agents/issueCredential', { id: id,
    kind: 'oauth-client', ref: client });
  const credential = held.agent.credentials.filter(function (one) {
    return one.ref === client;
  })[0];
  assert.strictEqual(credential.status, 'active');
  log.debug('Leaving agent().');
  return { id: id, urn: 'urn:uuid:' + id, client: client,
           credential: credential.id };
}

// The application one host names (#3521), by its identifier, which it
// also registers as its OAuth client id: a host is found by a client id
// its application registers (`hostForClient`), and a host names one
// application, never another host's. Made where the realm has none of
// that name; one that is there is left as it is. A GNAP party needs none
// of this: its host names it (`applicationHost()`), and its agent is found
// through its identifier (#3586).
async function hostApplication(base, identifier) {
  log.debug('Entering hostApplication(). ' + identifier);
  const entry = await registry.entryOf(base, identifier);
  if (!entry) {
    await admin(base, '/applications/create', { identifier: identifier,
      name: identifier, protocols: ['oauth2'],
      fields: { oauthClientId: [identifier] } });
  }
  log.debug('Leaving hostApplication().');
  return identifier;
}

// The host an agent's client runs on. Nothing is issued to an agent whose
// host the service does not know. It names the one application that
// registers `client` (#3521); `hostApplication()` makes one that does.
async function host(base, ownerDn, client) {
  log.debug('Entering host(). ' + client);
  const made = await admin(base, '/agent-hosts/create', {
    displayName: 'host of ' + client, owners: [ownerDn], clientId: client });
  log.debug('Leaving host().');
  return made.host;
}

// The host of an application the realm already has, named by its
// identifier (#3521): a GNAP party, which registers no OAuth client id,
// and whose agent is found on the host through that identifier (#3586).
async function applicationHost(base, ownerDn, identifier) {
  log.debug('Entering applicationHost(). ' + identifier);
  const made = await admin(base, '/agent-hosts/create', {
    displayName: 'host of ' + identifier, owners: [ownerDn],
    application: identifier });
  log.debug('Leaving applicationHost().');
  return made.host;
}

// A delegation, as `{ id }`; `terms` is what differs from a plain one.
async function delegate(base, from, to, sponsor, terms) {
  log.debug('Entering delegate().');
  const made = await admin(base, '/agent-delegations/grant', Object.assign({
    delegator: from, delegate: to, sponsor: sponsor, expiresAt: FUTURE,
    // An RFC 8707 `resource` is compared with this list, not the audiences.
    resources: terms.audiences,
    // A delegation that lists no operation is issued no token.
    operations: ['read']
  }, terms));
  log.debug('Leaving delegate().');
  return made.relationship;
}

// What a GNAP cast's APIs are for, as permissions: each resource server
// defines `actions` at its own address, which ends in a slash as a
// permission's base URI does. A person holds what an application defines,
// and in product mode nothing else, so a delegation names `cast.esb.uri +
// 'read'`. `addresses()` is for before the cast is provisioned, and
// `permissions()` for after.
function addresses(cast) {
  log.debug('Entering addresses().');
  cast.tiers.forEach(function (tier) {
    if (tier.resourceServer && !/\/$/.test(tier.uri)) {
      tier.uri += '/';
    }
  });
  log.debug('Leaving addresses().');
}

async function permissions(base, cast, actions) {
  log.debug('Entering permissions().');
  for (const tier of cast.tiers) {
    if (tier.resourceServer) {
      await admin(base, '/applications/set', { application: tier.identifier,
        attribute: 'oauthPermissionBaseUri', value: tier.uri });
      for (const action of actions) {
        await admin(base, '/applications/add', {
          application: tier.identifier, attribute: 'oauthPermission',
          value: action });
      }
    }
  }
  log.debug('Leaving permissions().');
}

// The permission a WS-Trust agent's delegation names, as its identifier: the
// target defines it (see `permissions()`), and both ends may carry it.
async function soapPermission(base, tier, target, name) {
  log.debug('Entering soapPermission(). ' + target.identifier);
  const right = target.appliesTo + '/' + name;
  await admin(base, '/applications/set', { application: target.identifier,
    attribute: 'oauthPermissionBaseUri', value: target.appliesTo + '/' });
  await admin(base, '/applications/add', { application: target.identifier,
    attribute: 'oauthPermission', value: name });
  for (const one of [tier, target]) {
    for (const attribute of ['oauthAllowedScope', 'wstrustJwtScope']) {
      await admin(base, '/applications/add', { application: one.identifier,
        attribute: attribute, value: right });
    }
    // The two the chain kit gave it are scopes the delegation does not have.
    for (const other of [name, 'chain.undeclared']) {
      await admin(base, '/applications/remove', { application: one.identifier,
        attribute: 'wstrustJwtScope', value: other });
    }
  }
  log.debug('Leaving soapPermission().');
  return right;
}

// A person's own access token for one API, by the code flow at a client that
// authenticates with `client_secret_post`. The password grant would be
// shorter, and product mode refuses it (RFC 9700 section 2.4).
async function personToken(base, how) {
  log.debug('Entering personToken(). ' + how.username);
  // Required here: that kit and this one are loaded by the same jobs.
  const chain = require('./token_exchange_chain_kit.js');
  const granted = await chain.authorizationCode(base, {
    clientId: how.client, redirectUri: how.redirectUri,
    username: how.username, password: how.password, scope: how.scope,
    extra: { resource: how.resource } });
  const r = await call('POST', base + '/oauth2/token', new URLSearchParams({
    grant_type: 'authorization_code', code: granted.code,
    code_verifier: granted.verifier, redirect_uri: how.redirectUri,
    client_id: how.client, client_secret: how.secret }));
  assert.ok(r.status === HttpStatus.OK && r.json.access_token,
    how.username + '\'s token: ' + r.status + ' ' + r.text.slice(0, 400));
  log.debug('Leaving personToken().');
  return r.json.access_token;
}

// A restriction hold on one person's agents at one host, as its id.
async function hold(base, person, hostId) {
  log.debug('Entering hold().');
  const placed = await admin(base, '/agent-holds/place',
    { userId: person, hostId: hostId });
  log.debug('Leaving hold().');
  return placed.hold.id;
}

// An execution session of an agent's, opened by an administrator.
async function openSession(base, agentUrn, delegationId, audience) {
  log.debug('Entering openSession().');
  const made = await admin(base, '/agent-sessions/open', {
    agentId: agentUrn, delegationId: delegationId, audience: audience });
  log.debug('Leaving openSession().');
  return made.session;
}

// The sessions a host's client has opened, once `ready` accepts them, or as
// they last were. Another process's arrive with its change log.
async function hostSessions(base, hostId, ready) {
  log.debug('Entering hostSessions().');
  const end = Date.now() + 15000;
  let rows = [];
  for (;;) {
    const r = await call('GET', base + '/admin-api/metrics');
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    rows = r.json.agents.hostSessions.rows.filter(function (row) {
      return row.host === hostId;
    });
    if (!ready || ready(rows) || Date.now() >= end) {
      break;
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 250);
    });
  }
  log.debug('Leaving hostSessions().');
  return rows;
}

// One session as the administrator reads it, with what it correlates.
async function session(base, id) {
  log.debug('Entering session().');
  const r = await call('GET', base + '/admin-api/agent-sessions?session=' +
    encodeURIComponent(id));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving session().');
  return r.json;
}

// How many audit rows carry `code`, and a wait until there is a new one. A
// code is recorded and never sent.
async function coded(base, code) {
  log.debug('Entering coded(). ' + code);
  const r = await call('GET', base + '/admin-api/audit?per=500&code=' +
    encodeURIComponent(code));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving coded().');
  return (r.json.rows || r.json.events || []).length;
}

// Runs `fn`, whose answer `refused(answer)` must accept, and holds that the
// answer carries no code and the audit log a new row with `code`.
async function refusedAs(base, code, fn, refused) {
  log.debug('Entering refusedAs(). ' + code);
  const before = await coded(base, code);
  const r = await fn();
  assert.ok(refused(r), 'expected a refusal under ' + code + ': ' +
    r.status + ' ' + r.text.replace(/\s+/g, ' ').slice(0, 500));
  assert.ok(r.text.indexOf('STS-') < 0, 'a code was sent: ' +
    r.text.slice(0, 400));
  let after = before;
  for (let i = 0; i < 20 && after <= before; i += 1) {
    after = await coded(base, code);
    if (after <= before) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 250);
      });
    }
  }
  assert.ok(after > before, 'no new audit row carries ' + code + ' (' +
    before + ' before, ' + after + ' after): ' + r.status + ' ' +
    r.text.replace(/\s+/g, ' ').slice(0, 300));
  log.debug('Leaving refusedAs().');
  return r;
}

// Until a development realm's bootstrap administrator signs in to its console,
// everybody signed in is its administrator.
// `base` is the realm's. It asks nothing of a console that is claimed.
async function claimConsole(base) {
  log.debug('Entering claimConsole().');
  // The realm learns the application's callback at the name this run uses
  // when the application is opened, as a browser does first.
  const opened = await fetch(base + '/report');
  assert.strictEqual(opened.status, HttpStatus.OK, 'GET /report answered ' +
                     opened.status);
  const before = await call('GET', base + '/admin-api/rbac');
  if (before.json.openToAnyone === false) {
    log.debug('Leaving claimConsole(). It is.');
    return;
  }
  const mark = stamp();
  const pkce = fixtures.pkce();
  const query = new URLSearchParams({ response_type: 'code',
    client_id: 'sts-report', redirect_uri: base + '/report/callback',
    scope: 'openid', code_challenge: pkce.challenge,
    code_challenge_method: 'S256', state: 'claim-' + mark });
  const at = await fetch(base + '/oauth2/authorize?' + query.toString(),
                         { redirect: 'manual' });
  const where = new URL(String(at.headers.get('location') || ''),
                        base + '/').toString();
  const password = 'Claim-' + mark + '-Aa1!-console';
  const said = await authnSignin.signIn(base, where,
    { action: 'login', username: 'admin', password: 'anything' }, {});
  if (said.next === 'password-change') {
    await authnSignin.changePassword(base, said.location,
      { new_password: password, confirm_password: password },
      { cookie: said.cookie });
  }
  await consoleSignin.signInToTheConsole(base, 'admin', null,
                                         { password: password });
  const roster = await call('GET', base + '/admin-api/rbac');
  assert.strictEqual(roster.json.openToAnyone, false,
                     roster.text.slice(0, 300));
  log.debug('Leaving claimConsole().');
}

/**
 * Takes a person out of a group, over SCIM: `/admin-api` adds a member and
 * removes none. A membership is a protected field, so the caller is somebody
 * made for it who holds Admin Write.
 *
 * @param base - the realm's base URL
 * @param group - the group's name
 * @param who - `{ username, password }` of the member; the caller gets the
 *   same password
 */
async function leaveGroup(base, group, who) {
  log.debug('Entering leaveGroup(). ' + group);
  const caller = 'leaving-' + stamp();
  await registry.ensurePerson(base, caller, who.password);
  await admin(base, '/rbac/grant', { username: caller, role: 'write' });
  const headers = { authorization: 'Basic ' + Buffer.from(caller + ':' +
    who.password).toString('base64') };
  const idOf = async function (type, name, value) {
    const r = await call('GET', base + '/scim/v2/' + type + '?filter=' +
      encodeURIComponent(name + ' eq "' + value + '"'), undefined, headers);
    assert.ok(r.json.Resources && r.json.Resources.length === 1,
      type + ' ' + value + ': ' + r.status + ' ' + r.text.slice(0, 300));
    return r.json.Resources[0].id;
  };
  const id = await idOf('Groups', 'displayName', group);
  const member = await idOf('Users', 'userName', who.username);
  const r = await call('PATCH', base + '/scim/v2/Groups/' + id, {
    schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
    Operations: [{ op: 'remove', path: 'members[value eq "' + member +
      '"]' }] }, headers);
  assert.ok(r.status === HttpStatus.OK || r.status === HttpStatus.NO_CONTENT,
    'leaving the group: ' + r.status + ' ' + r.text.slice(0, 300));
  log.debug('Leaving leaveGroup().');
}

function stamp() {
  log.debug('Entering stamp().');
  const out = Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
  log.debug('Leaving stamp().');
  return out;
}

// The operations these jobs' agents run with nobody asked. The realm says what
// an operation does, and one it does not list needs a person's approval
// (`xacml/agent_class_rule.ts`). A scope that is an application's permission
// is the operation of that name, so the permissions the jobs make for an agent
// to use unasked are here too, with this service's own that an agent's client
// administers it by. One that needs an approval, `pay` say, is not.
const CLASSES = ['read', 'list', 'agw.read', 'agw.write', 'notes', 'provision',
  'agx.read', 'agx.write', 'ses.read', 'chain.read', 'payroll.read',
  'admin:read', 'admin:write', 'admin:security', 'scim:read', 'scim:write']
  .map((one) => one + '=read').join(',');

/**
 * Classifies the operations a job uses, in the realm it uses them in. The two
 * jobs that run in the default realm set this same value and leave it: one
 * that took it back would do so under the other.
 *
 * @param base - the realm's base URL
 * @param classes - `operation=class`, comma separated
 */
async function classify(base, classes) {
  log.debug('Entering classify().');
  await admin(base, '/config/set', { key: 'agents.operationClasses',
                                     value: classes || CLASSES });
  log.debug('Leaving classify().');
}

// THE SAME, FOR A JOB THAT WORKS IN THE DEFAULT REALM, which outlives it: the
// setting goes back however the job ended. A failure to put it back fails a
// job that had passed, and never hides why another failed.
async function classified(base, run) {
  log.debug('Entering classified().');
  let failure = null;
  try {
    await run();
  } catch (e) {
    log.debug('Caught in classified(): ' + ((e && e.message) || e));
    failure = e;
  }
  try {
    await admin(base, '/config/reset', { key: 'agents.operationClasses' });
  } catch (e) {
    log.error('agents.operationClasses was not put back: ' +
      ((e && e.message) || e));
    failure = failure || e;
  }
  if (failure) {
    log.debug('Leaving classified(). It failed.');
    throw failure;
  }
  log.debug('Leaving classified().');
}

module.exports = {
  applicationHost: applicationHost,
  claimConsole: claimConsole,
  CLASSES: CLASSES,
  classify: classify,
  classified: classified,
  leaveGroup: leaveGroup,
  counter: counter,
  call: call,
  admin: admin,
  personDn: personDn,
  auditRows: auditRows,
  agent: agent,
  host: host,
  hostApplication: hostApplication,
  delegate: delegate,
  addresses: addresses,
  permissions: permissions,
  personToken: personToken,
  soapPermission: soapPermission,
  hold: hold,
  openSession: openSession,
  hostSessions: hostSessions,
  session: session,
  coded: coded,
  refusedAs: refusedAs,
  stamp: stamp
};
