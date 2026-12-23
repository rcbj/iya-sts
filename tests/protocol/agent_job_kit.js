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

// The DN of a person the directory holds.
async function personDn(base, username) {
  log.debug('Entering personDn(). ' + username);
  const r = await call('GET', base + '/admin-api/ldap/directory?q=' +
    encodeURIComponent(username) + '&per=50');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  const want = username.toLowerCase();
  const row = (r.json.entries || []).filter(function (one) {
    const rdn = String(one.dn || '').toLowerCase();
    return rdn.split(',')[0].split('=')[1] === want &&
      rdn.indexOf(',ou=users,') > 0;
  })[0];
  assert.ok(row, 'no directory entry for ' + username + ': ' +
    r.text.slice(0, 300));
  log.debug('Leaving personDn().');
  return row.dn;
}

// An active agent whose OAuth client credential is `client`.
async function agent(base, owner, client, purpose) {
  log.debug('Entering agent(). ' + purpose);
  const made = await admin(base, '/agents/create', { owner: owner,
    sponsor: owner, purpose: purpose });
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

// The host an agent's client runs on. Nothing is issued to an agent whose
// host the service does not know.
async function host(base, ownerDn, client) {
  log.debug('Entering host(). ' + client);
  const made = await admin(base, '/agent-hosts/create', {
    displayName: 'host of ' + client, owners: [ownerDn], clientId: client });
  log.debug('Leaving host().');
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

function stamp() {
  log.debug('Entering stamp().');
  const out = Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
  log.debug('Leaving stamp().');
  return out;
}

module.exports = {
  counter: counter,
  call: call,
  admin: admin,
  personDn: personDn,
  agent: agent,
  host: host,
  delegate: delegate,
  hold: hold,
  openSession: openSession,
  hostSessions: hostSessions,
  session: session,
  coded: coded,
  refusedAs: refusedAs,
  stamp: stamp
};
