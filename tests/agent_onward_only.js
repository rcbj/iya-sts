// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_onward_only.js
//
// ===========================================================================
// AN AGENT THAT TAKES A DELEGATION ONLY FROM ANOTHER AGENT (#3676), in
// process.
//
// The directory, the roles, the agent register, the delegation register, the
// boundary policy and the audit log are the real modules. The `/admin-api`
// and `/account-api` operations are the ones those doors serve, called as the
// gate and the account API hand them over.
//
//  1. THE DEFAULT. A new agent is not onward only: its view says false, its
//     entry has no stsAgentOnwardOnly, the portal offers it, and a person
//     delegates to it directly.
//  2. THE MARK. Only a Security Administrator sets it through
//     `/admin-api/agents/setOnwardOnly`; Admin Write is refused and nothing
//     changes. A value that is not a boolean is refused (STS-AGENT-1049). A
//     change is stored on the entry, shown on the view and audited once; the
//     same value again records nothing.
//  3. THE PORTAL does not offer an onward-only agent under "Which agent?",
//     and still offers the agent beside it.
//  4. EVERY DOOR a person's direct delegation can come through refuses it
//     with STS-AGENT-1048 and stores nothing: the portal's form, the
//     `/admin-api` grant (an administrator acting for a person),
//     `agents.delegate()` (what the agent platform grant and every other
//     register door calls), and the register's own `grant()`.
//  5. AN ONWARD HAND-OFF still works: a person delegates to the first agent,
//     which hands the delegation on to the onward-only one, and the second
//     agent may be issued on it.
//  6. A DELEGATION MADE BEFORE THE MARK is kept as stored and is not honoured
//     while the mark is on: its issuance is refused with STS-AGENT-1048 and
//     the agent the person delegated to can no longer hand it on. Taking the
//     mark off honours it again.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const agents = require('../common/agents');
const audit = require('../common/audit');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');
const agentsApi = require('../mgmt-api/agents_api');
const delegationsApi = require('../mgmt-api/agent_delegations_api');
const portal = require('../portal/portal_agent_delegations');

const log = require('bunyan').createLogger({ name: 'agent_onward_only',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(4).toString('hex');
const INTERNAL = 'aoo-admin-' + RUN;
const AUDIENCE = 'https://aoo-' + RUN + '.example';
const FUTURE = '2099-01-01T00:00:00Z';
const ONWARD = 'STS-AGENT-1048';
const NOT_BOOLEAN = 'STS-AGENT-1049';
const LIST = '/account-api/agent-delegations';
const SECURITY = { name: 'aoo-security-' + RUN, scopes: ['admin:security'],
                   roles: ['SECURITY_ADMIN'] };
const WRITER = { name: 'aoo-writer-' + RUN, scopes: ['admin:write'],
                 roles: ['ADMIN_WRITE'] };

function person(tag) {
  log.debug('Entering person().');
  const name = 'aoo-' + tag + '-' + RUN;
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Aoo', sn: tag, cn: 'Aoo ' + tag,
    mail: name + '@example.test' } });
  log.debug('Leaving person().');
  return { name: name, dn: made && made.dn ? made.dn : '' };
}

function agentOf(owner, purpose) {
  log.debug('Entering agentOf().');
  const made = agents.act('create', { owner: owner.dn, sponsor: owner.dn,
    purpose: purpose, displayName: purpose }, INTERNAL);
  const id = made && made.agent ? made.agent.id : '';
  agents.act('activate', { id: id }, INTERNAL);
  log.debug('Leaving agentOf().');
  return { id: id, urn: 'urn:uuid:' + id };
}

function terms(from, to, extra) {
  log.debug('Entering terms().');
  log.debug('Leaving terms().');
  return Object.assign({ delegator: from.dn, delegate: to.urn,
    sponsor: from.dn, scopes: ['openid'], operations: ['read'],
    audiences: [AUDIENCE], resources: [AUDIENCE], expiresAt: FUTURE },
  extra || {});
}

// One management operation as the gate hands it over.
async function call(table, path, body, caller) {
  log.debug('Entering call(). ' + path);
  const out = { status: 0, body: null, code: '' };
  const res = {
    locals: { apiCaller: Object.assign({ kind: 'person', realm: 'default' },
      caller), apiTokenClaims: { username: caller.name } },
    status: function (code) {
      out.status = code;
      return res;
    },
    type: function () {
      return res;
    },
    set: function () {
      return res;
    },
    send: function (text) {
      out.body = JSON.parse(text);
      return res;
    }
  };
  const full = '/admin-api' + path;
  const row = table.ROUTES.find(function (one) {
    return one.method === 'POST' && (one.path === full ||
      one.route === full.replace(/[^/]+$/, ':action'));
  });
  await row.handler({ method: 'POST', query: {},
    params: { action: full.split('/').pop() },
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body) }, res, function (e) {
    out.thrown = String((e && e.message) || e);
  });
  out.code = errorCodes.codeOf(res) || '';
  log.debug('Leaving call(). ' + out.status);
  return out;
}

// One `/account-api` operation, its body checked by the model first.
function account(who, method, given) {
  log.debug('Entering account(). ' + method);
  let last = null;
  const op = portal.accountOperations({ BASE: '/account-api',
    PORTAL: '/portal', errorCodes: errorCodes,
    translatorFor: function () {
      return { text: function (key) {
        return key;
      } };
    },
    json: function (_res, status, body) {
      last = { status: status, body: body, code: '' };
      return body;
    },
    refuse: function (_res, status, code, errors) {
      last = { status: status, body: { ok: false, errors: errors },
               code: code };
      return last.body;
    } }).filter(function (one) {
    return one.method === method && one.path === LIST;
  })[0];
  const schema = method === 'GET' ? op.query : op.body;
  const read = schema.safeParse(given || {});
  last = { status: HttpStatus.BAD_REQUEST, body: null, code: 'the model' };
  if (read.success) {
    const input = { query: method === 'GET' ? read.data : {},
                    body: method === 'GET' ? {} : read.data };
    op.handler({}, {}, { username: who.name, realm: 'default' }, input);
  }
  log.debug('Leaving account(). ' + last.status);
  return last;
}

function offered(who) {
  log.debug('Entering offered().');
  const got = account(who, 'GET', {});
  const ids = ((got.body && got.body.agents) || [])
    .map(function (one) {
      return String(one.id).replace(/^urn:uuid:/, '');
    });
  log.debug('Leaving offered(). ' + ids.length);
  return ids;
}

// The rows a pair has, whatever their status.
function rowsBetween(from, to) {
  log.debug('Entering rowsBetween().');
  const read = delegations.delegatesOf(from.dn);
  const out = ((read && read.relationships) || []).filter(function (row) {
    return row.delegate === to.urn;
  });
  log.debug('Leaving rowsBetween(). ' + out.length);
  return out;
}

function changes(id) {
  log.debug('Entering changes().');
  const out = audit.list().filter(function (row) {
    return row.action === 'agent.update' && row.target === id &&
      /onwardOnly/.test(JSON.stringify(row));
  });
  log.debug('Leaving changes(). ' + out.length);
  return out;
}

function mark(id, value) {
  log.debug('Entering mark().');
  log.debug('Leaving mark().');
  return call(agentsApi, '/agents/setOnwardOnly',
              { id: id, onwardOnly: value }, SECURITY);
}

async function defaults(t, alice) {
  log.debug('Entering defaults().');
  t.log.info('=== 1. the default ===');
  const plain = agentOf(alice, 'plain ' + RUN);
  const view = agents.views().find(function (one) {
    return one.id === plain.id;
  }) || {};
  t.equal(view.onwardOnly, false, '1. a new agent is not onward only',
    JSON.stringify(view));
  const entry = ldap.entries.get(ldap.normalizeDn(String(view.dn || '')));
  t.check(!!entry && !entry.attributes.stsagentonwardonly,
    '1. and its entry has no stsAgentOnwardOnly');
  t.check(offered(alice).indexOf(plain.id) >= 0,
    '1. the portal offers it');
  const direct = account(alice, 'POST', { agent: plain.urn,
    scopes: ['openid'], operations: ['read'], audiences: [AUDIENCE],
    expiresInDays: 30 });
  t.equal(direct.status, HttpStatus.OK,
    '1. and a person delegates to it directly', JSON.stringify(direct));
  log.debug('Leaving defaults().');
}

async function marking(t, specialist) {
  log.debug('Entering marking().');
  t.log.info('=== 2. the mark ===');
  const before = changes(specialist.id).length;
  const writer = await call(agentsApi, '/agents/setOnwardOnly',
    { id: specialist.id, onwardOnly: true }, WRITER);
  t.check(writer.status === HttpStatus.FORBIDDEN &&
    writer.code === 'STS-AGENT-0514' &&
    agents.one(specialist.id).onwardOnly === '',
  '2. Admin Write does not mark an agent', JSON.stringify(writer));
  const odd = agents.act('setOnwardOnly', { id: specialist.id,
    onwardOnly: 'yes' }, INTERNAL);
  t.check(odd.ok === false && errorCodes.codeOf(odd) === NOT_BOOLEAN &&
    agents.one(specialist.id).onwardOnly === '',
  '2. a value that is not a boolean is refused', JSON.stringify(odd));
  const done = await mark(specialist.id, true);
  t.check(done.status === HttpStatus.OK && done.body.agent.onwardOnly === true,
    '2. a Security Administrator does', JSON.stringify(done));
  const entry = ldap.entries.get(ldap.normalizeDn(done.body.agent.dn));
  t.equal(String(entry && entry.attributes.stsagentonwardonly), 'TRUE',
    '2. it is on the entry');
  t.equal(changes(specialist.id).length, before + 1, '2. and audited once');
  const again = await mark(specialist.id, true);
  t.check(again.status === HttpStatus.OK &&
    changes(specialist.id).length === before + 1,
  '2. the same value again records nothing');
  log.debug('Leaving marking().');
}

// An agent of its own for each door, so that what one door stored cannot be
// the reason the next refuses (one delegation per pair).
async function marked(t, alice, tag) {
  log.debug('Entering marked(). ' + tag);
  const agent = agentOf(alice, tag + ' ' + RUN);
  const done = await mark(agent.id, true);
  t.check(done.status === HttpStatus.OK, 'fixture: ' + tag + ' is marked',
    JSON.stringify(done.body));
  log.debug('Leaving marked().');
  return agent;
}

async function doors(t, alice, specialist) {
  log.debug('Entering doors().');
  t.log.info('=== 3, 4. the portal and every door ===');
  const ids = offered(alice);
  t.check(ids.indexOf(specialist.id) < 0,
    '3. the portal does not offer an onward-only agent', ids.join());
  const form = account(alice, 'POST', { agent: specialist.urn,
    scopes: ['openid'], operations: ['read'], audiences: [AUDIENCE],
    expiresInDays: 30 });
  t.check(form.status === HttpStatus.BAD_REQUEST && form.code === ONWARD,
    '4. the portal\'s form refuses a grant to it', JSON.stringify(form));
  const viaApi = await marked(t, alice, 'by the management API');
  const api = await call(delegationsApi, '/agent-delegations/grant',
    terms(alice, viaApi), WRITER);
  t.check(api.status === HttpStatus.BAD_REQUEST && api.code === ONWARD,
    '4. so does /admin-api, an administrator acting for a person',
    JSON.stringify(api));
  const viaRegister = await marked(t, alice, 'by the register');
  const register = agents.delegate(terms(alice, viaRegister),
    { actor: INTERNAL, through: 'management' });
  t.check(register.ok === false && errorCodes.codeOf(register) === ONWARD,
    '4. so does agents.delegate()', JSON.stringify(register));
  const viaEngine = await marked(t, alice, 'by the engine');
  const engine = delegations.grant(terms(alice, viaEngine));
  t.check(engine.ok === false && errorCodes.codeOf(engine) === ONWARD,
    '4. and the register\'s own grant()', JSON.stringify(engine));
  const stored = [specialist, viaApi, viaRegister, viaEngine].map(
    function (one) {
      return rowsBetween(alice, one).length;
    });
  t.equal(stored.join(), '0,0,0,0', '4. and nothing was stored');
  log.debug('Leaving doors().');
}

function onward(t, alice, first, specialist) {
  log.debug('Entering onward().');
  t.log.info('=== 5. an onward hand-off ===');
  const root = agents.delegate(terms(alice, first,
    { depth: 2, delegates: [specialist.urn] }),
  { actor: INTERNAL, through: 'management' });
  t.check(root.ok === true, 'fixture: a person delegates to the first agent',
    JSON.stringify(root));
  const handed = agents.delegate({ delegator: first.urn,
    delegate: specialist.urn, sponsor: alice.dn, parent: root.relationship.id,
    scopes: ['openid'], operations: ['read'], audiences: [AUDIENCE],
    resources: [AUDIENCE], depth: 1 },
  { actor: INTERNAL, through: 'management' });
  t.check(handed.ok === true, '5. the first agent hands it on to the ' +
    'onward-only one', JSON.stringify(handed));
  const issued = agents.issuanceRefusal(specialist.urn, handed.relationship);
  t.check(issued === null, '5. and the onward-only agent is issued on it',
    JSON.stringify(issued));
  log.debug('Leaving onward().');
}

async function earlier(t, alice) {
  log.debug('Entering earlier().');
  t.log.info('=== 6. a delegation made before the mark ===');
  const later = agentOf(alice, 'marked later ' + RUN);
  const next = agentOf(alice, 'below ' + RUN);
  const made = agents.delegate(terms(alice, later,
    { depth: 2, delegates: [next.urn] }),
  { actor: INTERNAL, through: 'management' });
  t.check(made.ok === true, 'fixture: a person delegates directly',
    JSON.stringify(made));
  const id = made.relationship.id;
  t.equal(agents.issuanceRefusal(later.urn, made.relationship), null,
    '6. it is honoured while the agent is not marked');
  await mark(later.id, true);
  const refused = agents.issuanceRefusal(later.urn, made.relationship);
  t.check(!!refused && errorCodes.codeOf(refused) === ONWARD,
    '6. once the agent is marked it is not honoured', JSON.stringify(refused));
  t.equal(delegations.read(id).relationship.status, 'active',
    '6. and it is kept as it was stored');
  const handed = agents.delegate({ delegator: later.urn, delegate: next.urn,
    sponsor: alice.dn, parent: id, scopes: ['openid'], operations: ['read'],
    audiences: [AUDIENCE], resources: [AUDIENCE], depth: 1 },
  { actor: INTERNAL, through: 'management' });
  t.check(handed.ok === false && errorCodes.codeOf(handed) === ONWARD,
    '6. nor can that agent hand it on', JSON.stringify(handed));
  await mark(later.id, false);
  t.equal(agents.issuanceRefusal(later.urn, made.relationship), null,
    '6. taking the mark off honours it again');
  log.debug('Leaving earlier().');
}

async function run(t) {
  log.debug('Entering run().');
  const alice = person('alice');
  t.check(!!alice.dn, 'fixture: a person');
  await defaults(t, alice);
  const first = agentOf(alice, 'first ' + RUN);
  const specialist = agentOf(alice, 'specialist ' + RUN);
  t.check(offered(alice).indexOf(specialist.id) >= 0,
    'fixture: the portal offers both agents before the mark');
  await marking(t, specialist);
  await doors(t, alice, specialist);
  t.check(offered(alice).indexOf(first.id) >= 0,
    '3. and still offers the agent beside it');
  onward(t, alice, first, specialist);
  await earlier(t, alice);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_onward_only',
  describe: 'An agent that takes a delegation only from another agent: the ' +
    'default, the mark, the portal, every door, an onward hand-off and a ' +
    'delegation made before the mark (#3676)',
  run: run
};
