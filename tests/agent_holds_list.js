// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_holds_list.js
//
// ===========================================================================
// A PAGE OF THE RESTRICTION HOLDS (#3028, section 14).
//
// 1. Which holds a page is of: every host's, one host's, one person's and
//    one state's, and those at the hosts of an agent, of a delegation's
//    agent and of a platform. The hosts of an agent are the ones the token
//    doors ask about.
// 2. What the caller may do is asked of the policy for the rows of the page
//    and the hosts named and for no other, as a preview, which records
//    nothing. A person is not offered the hold on themselves.
// 3. The reason of a place and of a restore is kept and audited, and one
//    that is not one line of text changes nothing.
// 4. A register that cannot be read is a refusal and not an empty list.
// 5. Where an agent runs, and which agents run at a host (#3271): from the
//    index, with a credential that is suspended and without one revoked.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const administration = require('../common/agent_administration');
const agents = require('../common/agents');
const applications = require('../common/applications');
const audit = require('../common/audit');
const credentials = require('../common/credentials');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');
const hosts = require('../common/agent_hosts');
const HttpStatus = require('../common/http_status');
const ldap = require('../ldap/ldap_server');
const question = require('../common/agent_question');
const monitor = require('../xacml/xacml_monitor');
const AgentDoor = require('../mgmt-api/agent_door');
const api = require('../mgmt-api/agent_holds_api');

const log = require('bunyan').createLogger({ name: 'agent_holds_list',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const WHY = 'Odd payments <b>seen</b>';

function same(t, got, want, what) {
  log.debug('Entering same().');
  t.equal(JSON.stringify(got), JSON.stringify(want), what);
  log.debug('Leaving same().');
}

function person(tag) {
  log.debug('Entering person().');
  const name = 'ahl-' + tag + '-' + STAMP;
  const made = ldap.createUser(name, { invent: false, attributes: {
    cn: name, givenName: 'Ahl', sn: tag, mail: name + '@example.test' } });
  log.debug('Leaving person().');
  return { name: name, dn: String((made && made.dn) || '') };
}

// A host of a client, or with none, a host of an application of its own
// whose client no agent here holds: every host names an application
// (#3521).
function host(owner, client) {
  log.debug('Entering host().');
  let named = { clientId: client };
  if (!client) {
    const own = 'ahl-host-' + STAMP;
    applications.createApplication({ identifier: own,
      protocols: ['oauth2'], fields: { oauthClientId: [own] } });
    named = { application: own };
  }
  const made = hosts.create({ dn: 'uid=the-admin,ou=users,dc=example,dc=com',
    administrator: true }, Object.assign({ displayName: 'host ' + client,
    owners: [owner.dn] }, named));
  if (!made.ok) {
    throw new Error('a fixture was refused: ' + JSON.stringify(made));
  }
  log.debug('Leaving host().');
  return made.host.id;
}

function agent(owner, clients) {
  log.debug('Entering agent().');
  const made = agents.act('create', { owner: owner.name,
    sponsor: owner.name, purpose: 'held ' + STAMP }, ADMIN);
  const id = made.ok ? made.agent.id : '';
  let held = [];
  agents.act('activate', { id: id }, ADMIN);
  for (const client of clients) {
    applications.createApplication({ identifier: client,
      protocols: ['oauth2'], fields: { oauthClientId: [client] } });
    const bound = agents.act('issueCredential', { id: id,
      kind: 'oauth-client', ref: client }, ADMIN);
    if (!bound.ok) {
      throw new Error('a fixture was refused: ' + JSON.stringify(bound));
    }
    held = bound.agent.credentials;
  }
  log.debug('Leaving agent().');
  return { id: id, urn: 'urn:uuid:' + id, credentials: held };
}

// One operation as the gate hands it over, by somebody of the directory.
async function call(who, action, sent, handler) {
  log.debug('Entering call(). ' + action);
  const out = { status: 0, body: null };
  const res = {
    locals: { apiCaller: { kind: 'person', realm: 'default', dn: who.dn,
      scopes: ['admin:write'], roles: ['ADMIN_WRITE'], name: who.name },
    apiTokenClaims: { username: who.name } },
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
  const row = api.ROUTES.find((one) => one.path === '/admin-api/agent-holds' +
    (action ? '/' + action : ''));
  await (handler || row.handler)({ method: action ? 'POST' : 'GET',
    query: action ? {} : sent,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(sent) }, res, function (e) {
    out.thrown = String((e && e.message) || e);
  });
  out.code = errorCodes.codeOf(res) || '';
  log.debug('Leaving call(). ' + out.status);
  return out;
}

async function place(who, on, at, reason) {
  log.debug('Entering place().');
  const said = await call(who, 'place', { userId: on.name, hostId: at,
                                          reason: reason });
  if (said.status !== HttpStatus.OK) {
    throw new Error('a hold was refused: ' + JSON.stringify(said));
  }
  log.debug('Leaving place().');
  return said.body.hold.id;
}

async function ids(w, query) {
  log.debug('Entering ids().');
  const said = await call(w.ada, '', query);
  log.debug('Leaving ids().');
  return said.status === HttpStatus.OK
    ? said.body.holds.map((one) => one.id) : said;
}

async function pages(t, w) {
  log.debug('Entering pages().');
  const three = [w.ann1, w.bob1, w.ann2].sort();
  const sorted = async (query) => (await ids(w, query)).slice().sort();
  same(t, await ids(w, { host: w.one }), [w.bob1, w.ann1],
       '1. one host\'s, the one placed last first');
  same(t, await sorted({ person: w.ann.name }), [w.ann1, w.ann2].sort(),
       '1. one person\'s, by username');
  same(t, await ids(w, { person: w.ann.dn, host: w.two }), [w.ann2],
       '1. a person at a host');
  same(t, [await ids(w, { person: 'ahl-nobody' }),
           await ids(w, { host: w.none }), await ids(w, { state: 'odd' }),
           await ids(w, { agent: 'nobody' }),
           await ids(w, { delegation: 'nobody' }),
           await ids(w, { platform: 'nobody' })], [[], [], [], [], [], []],
       '1. what names nothing matches nothing');
  same(t, await sorted({ agent: w.agent.id }), three,
       '1. an agent\'s: at every host of its client');
  same(t, question.hostsOf(w.agent.urn).sort(), [w.one, w.two].sort(),
       '1. and those are the hosts the token doors ask about');
  const by = await call(w.ada, '', { delegation: w.delegation });
  same(t, [by.body.holds.length, by.body.person], [3, w.ann.dn],
       '1. a delegation\'s: its agent\'s, and who it begins with');
  same(t, (await call(w.ada, '', { delegation: w.passed })).body.person,
       w.ann.dn, '1. the first of the chain, not the last');
  const other = await call(w.ada, '', { host: w.one, per: '1',
                                        page: '2' });
  same(t, [other.body.holds.map((one) => one.id), other.body.total,
           other.body.paging.pages], [[w.ann1], 2, 2], '1. page by page');
  const past = (await call(w.ada, '', { host: w.one, per: '1',
                                        page: '99' })).body;
  same(t, [past.holds.map((one) => one.id), past.paging.page],
       [[w.ann1], 2], '1. past the last page is the last page');
  const every = await sorted({});
  t.check(three.every((one) => every.indexOf(one) >= 0),
          '1. and with nothing named every host\'s', JSON.stringify(every));
  log.debug('Leaving pages().');
}

async function platform(t, w) {
  log.debug('Entering platform().');
  const deps = api.AgentHoldsApi.defaultDeps();
  deps.loadPlatforms = function () {
    return { list: function () {
      return [{ id: 'p1', host: w.two }, { id: 'p2', host: '' }];
    } };
  };
  const other = new api.AgentHoldsApi(deps);
  const at = async function (id) {
    const said = await call(w.ada, '', { platform: id },
                            other.list.bind(other));
    return [said.body.holds.map((one) => one.id),
            said.body.hosts.map((one) => one.id)];
  };
  same(t, [await at('p1'), await at('p2')], [[[w.ann2], [w.two]], [[], []]],
       '1. a platform\'s: at the host its registration names');
  log.debug('Leaving platform().');
}

async function offers(t, w) {
  log.debug('Entering offers().');
  const asked = [];
  const counted = () => monitor.snapshot().rows.find(
    (one) => one.id === 'access').decisions;
  const real = administration.decide;
  const deps = AgentDoor.defaultDeps();
  deps.administration = function () {
    return Object.assign({}, administration, { decide: function (one) {
      asked.push([one.act, one.id, one.preview]);
      return real(one);
    } });
  };
  const mine = api.AgentHoldsApi.defaultDeps();
  mine.door = new AgentDoor(deps);
  const door = new api.AgentHoldsApi(mine);
  const tally = counted();
  const before = new Set(audit.list().map((one) => JSON.stringify(one)));
  const said = await call(w.ann, '', { host: w.one, per: '1' },
                          door.list.bind(door));
  same(t, asked, [['restore', w.one, true], ['place', w.one, true]],
       '2. one question for the row of the page and one for the host');
  same(t, [said.body.holds[0].id, said.body.holds[0].mayRestore,
           said.body.hosts[0].mayPlace], [w.bob1, true, true],
       '2. an administrator is offered the hold on somebody else');
  const own = (await call(w.ann, '', { person: w.ann.name })).body.holds;
  same(t, own.map((one) => one.mayRestore), [false, false],
       '2. and not the ones on themselves');
  same(t, audit.list().filter((one) => !before.has(JSON.stringify(one)))
    .map((one) => [one.action, one.summary]), [],
  '2. nothing was recorded by asking');
  t.equal(counted(), tally, '2. or counted');
  // The policy point is told that nothing is being done.
  const seen = [];
  const plain = administration.AgentAdministration.defaultDeps();
  const held = new administration.AgentAdministration(Object.assign({},
    plain, { check: function (one) {
      seen.push(one.preview);
      return plain.check(one);
    } }));
  const by = { kind: 'person', name: w.ada.name, dn: w.ada.dn,
               standing: ['administrator'], door: 'management' };
  held.decide({ kind: 'agent-hold', id: w.one, act: 'place', caller: by,
                preview: true });
  held.decide({ kind: 'agent-hold', id: w.one, act: 'place', caller: by });
  t.equal(counted(), tally + 1, '2. and asking to do it is counted');
  same(t, seen, [true, false], '2. a preview is one at the policy point');
  log.debug('Leaving offers().');
}

// The console reads with a token that carries no write scope.
async function readToken(t, w) {
  log.debug('Entering readToken().');
  const res = { locals: { apiCaller: { kind: 'person', realm: 'default',
    scopes: ['admin:read'], roles: ['ADMIN_READ'], name: w.ada.name },
  apiTokenClaims: { username: w.ada.name } } };
  const door = new AgentDoor(AgentDoor.defaultDeps());
  const asked = { kind: 'agent-hold', id: w.one, act: 'place',
                  stewards: true, refusedAs: '' };
  const as = function (held) {
    return door.may(door.callerOf(
      { headers: {}, adminApiHeldRoles: () => held }, res), asked);
  };
  same(t, [as(['ADMIN_READ', 'ADMIN_WRITE']), as(['ADMIN_READ'])],
       [true, false], '2. what the reader holds is what is offered');
  const refused = {};
  const sent = Object.assign({ status: (code) => {
    refused.status = code;
    return sent;
  }, type: () => sent, set: () => sent, send: () => sent }, res);
  same(t, [door.admit({ headers: {},
    adminApiHeldRoles: () => ['ADMIN_WRITE'] }, sent, asked),
  refused.status], [null, HttpStatus.FORBIDDEN],
  '2. and the act still needs the token to carry it');
  log.debug('Leaving readToken().');
}

async function reasons(t, w) {
  log.debug('Entering reasons().');
  const row = (await call(w.ada, '', { person: w.ann.name,
                                       host: w.one })).body.holds[0];
  same(t, [row.events[0].actor, row.events[0].reason], [w.ada.name, WHY],
       '3. a hold keeps who placed it and why');
  for (const wrong of ['x'.repeat(1025), 'one\ntwo', 7, { a: 1 }]) {
    const said = await call(w.ada, 'restore', { holdId: w.ann1,
                                                reason: wrong });
    same(t, [said.status, said.code, await ids(w, { host: w.one,
      state: 'held', person: w.ann.name })],
    [HttpStatus.BAD_REQUEST, 'STS-AGENT-0742', [w.ann1]],
    '3. refused, and still held: ' + JSON.stringify(wrong).slice(0, 12));
  }
  const over = await call(w.ada, 'restore', { holdId: w.ann1,
                                              reason: ' Reviewed ' });
  same(t, over.body.hold.events.map((one) => one.reason),
       [WHY, 'Reviewed'], '3. and a restore keeps both');
  same(t, [await ids(w, { person: w.ann.name, state: 'cleared' }),
           await ids(w, { person: w.ann.name, state: 'held' }),
           await ids(w, { person: w.ann.name })],
       [[w.ann1], [w.ann2], [w.ann2, w.ann1]],
       '3. it is found as restored, after the ones held');
  const listed = (await call(w.ada, '', { person: w.ann.name })).body.holds;
  same(t, listed.map((one) => one.mayRestore), [true, false],
       '3. and a restored one is not offered again');
  // Not the notices of it, which are rows of their own.
  same(t, audit.list().filter((one) => one.target === w.ann1 &&
    /^agent\.hold\./.test(one.action)).map(
    (one) => [one.action, one.detail && one.detail.reason]).sort(),
  [['agent.hold.placed', WHY], ['agent.hold.restored', 'Reviewed']],
  '3. the audit rows have them');
  log.debug('Leaving reasons().');
}

async function unreadable(t, w) {
  log.debug('Entering unreadable().');
  const deps = api.AgentHoldsApi.defaultDeps();
  deps.hostsOf = function () {
    return null;
  };
  const broken = new api.AgentHoldsApi(deps);
  for (const query of [{ agent: w.agent.id },
                       { delegation: w.delegation }]) {
    const said = await call(w.ada, '', query, broken.list.bind(broken));
    same(t, [said.status, said.code, said.body.ok],
         [HttpStatus.SERVICE_UNAVAILABLE, 'STS-AGENT-0743', false],
         '4. refused, not empty: ' + Object.keys(query)[0]);
  }
  const real = hosts.hostsOfClient;
  hosts.hostsOfClient = function () {
    throw new Error('the register is down');
  };
  try {
    same(t, question.hostsOf(w.agent.id), null,
         '4. hosts that cannot be read are not none');
  } finally {
    hosts.hostsOfClient = real;
  }
  log.debug('Leaving unreadable().');
}

function moveCredential(holder, action) {
  log.debug('Entering moveCredential(). ' + action);
  const moved = agents.act(action, { id: holder.id,
    credential: holder.credentials[0].id }, ADMIN);
  if (!moved.ok) {
    throw new Error('a fixture was refused: ' + JSON.stringify(moved));
  }
  log.debug('Leaving moveCredential().');
}

function places(t, w) {
  log.debug('Entering places().');
  // A client is one agent's, so a page of several is over several clients.
  const at = [1, 2, 3, 4].map((n) => 'ahl-at-' + STAMP + '-' + n);
  const one = agent(w.ann, [at[0]]);
  const two = agent(w.ann, [at[1]]);
  const both = agent(w.ann, [at[2], at[3]]);
  const here = host(w.ann, at[2]);
  const running = function (clients, offset, limit) {
    log.debug('Entering running(). ' + clients.join());
    const page = agents.running(clients.map(agents.clientRef), offset, limit);
    log.debug('Leaving running().');
    return [page.rows.map((row) => row.id), page.total];
  };
  const order = [one.id, two.id, both.id, both.id];
  same(t, running(at, 0, 50), [order, 4], '5. the agents of the clients');
  same(t, [running(at, 0, 3), running(at, 3, 3), running(at, 6, 3)],
       [[order.slice(0, 3), 4], [order.slice(3), 4], [[], 4]],
       '5. in pages, each with the count of all');
  same(t, running([at[0] + '-none'], 0, 50), [[], 0],
       '5. a client of nobody');
  const found = (id) => question.placesOf(id).map((place) =>
    [place.kind, place.ref, place.hosts.map((where) => where.id).join()])
    .sort();
  same(t, found(both.id), [['oauth-client', at[2], here],
                           ['oauth-client', at[3], '']],
       '5. the hosts of an agent, and a client without one');
  moveCredential(one, 'suspendCredential');
  moveCredential(two, 'revokeCredential');
  same(t, [running(at, 0, 50), found(one.id).length, found(two.id).length],
       [[[one.id, both.id, both.id], 3], 1, 0],
       '5. a suspended credential counts, a revoked one does not');
  const real = hosts.hostsOfClient;
  const store = credentials.agentStore;
  let told = '';
  hosts.hostsOfClient = function () {
    throw new Error('the register is down');
  };
  credentials.agentStore = function (operation, args) {
    return operation === 'agentEntriesBySlot' ? null
      : store.call(credentials, operation, args);
  };
  try {
    same(t, question.placesOf(both.id), null,
         '5. hosts that cannot be read are not none');
    running(at, 0, 50);
  } catch (e) {
    told = errorCodes.codeOf(e);
  } finally {
    hosts.hostsOfClient = real;
    credentials.agentStore = store;
  }
  t.check(/^STS-AGENT-/.test(told), '5. nor are agents that cannot be read',
          told);
  log.debug('Leaving places().');
}

async function run(t) {
  log.debug('Entering run().');
  const w = { ada: person('ada'), ann: person('ann'), bob: person('bob') };
  const client = 'ahl-' + STAMP;
  w.agent = agent(w.ann, [client, client + '-2']);
  w.helper = agent(w.ann, [client + '-3']);
  w.one = host(w.ann, client);
  w.none = host(w.ann, '');
  w.two = host(w.ann, client + '-2');
  const terms = { sponsor: w.ann.dn, scopes: ['x'], heldScopes: ['x'],
    audiences: ['https://x.example'], expiresAt: '2099-01-01T00:00:00Z',
    operations: ['read'] };
  const first = delegations.grant(Object.assign({ delegator: w.ann.dn,
    delegate: w.helper.urn, depth: 2, delegates: [w.agent.urn] }, terms));
  const next = delegations.grant(Object.assign({ delegator: w.helper.urn,
    delegate: w.agent.urn, parent: first.ok && first.relationship.id },
  terms));
  const plain = delegations.grant(Object.assign({ delegator: w.ann.dn,
    delegate: w.agent.urn }, terms));
  t.check(first.ok && next.ok && plain.ok, 'fixture: three delegations',
          JSON.stringify([first, next, plain]).slice(0, 600));
  w.passed = next.relationship.id;
  w.delegation = plain.relationship.id;
  w.ann1 = await place(w.ada, w.ann, w.one, WHY);
  w.bob1 = await place(w.ada, w.bob, w.one, '');
  w.ann2 = await place(w.ada, w.ann, w.two, '');
  await pages(t, w);
  await platform(t, w);
  await offers(t, w);
  await readToken(t, w);
  await unreadable(t, w);
  await reasons(t, w);
  places(t, w);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_holds_list',
  describe: 'A page of the restriction holds is of the hosts that stop an ' +
    'agent, offers only what the caller may do, and keeps the reason (#3028)',
  run: require('./tools/delegators_hold_all').during(run)
};
