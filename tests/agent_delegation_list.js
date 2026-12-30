// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_delegation_list.js
//
// ===========================================================================
// A PAGE OF THE DELEGATIONS, AND WHY ONE WAS CHANGED (#3028).
//
// 1. The index: which rows, in which order, in which state now, and how far
//    a page looks: the newest of the realm, and the newest of one party.
// 2. The management API over the real directory: by agent, by person, by
//    both and by state. Only the page's entries are read, and the register
//    is never listed. Another realm's are not found.
// 3. One delegation with its chain, what was passed on, its open sessions,
//    its waiting requests and its standing approvals.
// 4. The reason of a suspension, a resumption and a revocation: kept for the
//    row and for what ended with it, on the audit row, and refused where it
//    is not one line of text.
// 5. A register that cannot be read is a refusal and not an empty list.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const agents = require('../common/agents');
const audit = require('../common/audit');
const credentials = require('../common/credentials');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');
const Index = require('../common/agent_delegation_index');
const ldap = require('../ldap/ldap_server');
const realms = require('../common/realms');
const sessions = require('../common/agent_sessions');
const api = require('../mgmt-api/agent_delegations_api');

const log = require('bunyan').createLogger({ name: 'agent_delegation_list',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const HELPER = 'Helper' + STAMP;
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const FUTURE = '2099-01-01T00:00:00Z';
const NOW = Date.parse('2026-12-23T00:00:00Z');
const AUDIENCE = 'https://ledger.example/api';
const WHY = 'Asked by <b>Finance</b>';

function same(t, got, want, what) {
  log.debug('Entering same().');
  t.equal(JSON.stringify(got), JSON.stringify(want), what);
  log.debug('Leaving same().');
}

function dn(name) {
  log.debug('Entering dn().');
  log.debug('Leaving dn().');
  return 'uid=' + name + ',ou=users,dc=example';
}

function party(name) {
  log.debug('Entering party().');
  log.debug('Leaving party().');
  return Index.party(name).identity;
}

function numbered(n) {
  // Asked of thousands of rows: no Entering/Leaving pair.
  return String(n).padStart(6, '0');
}

function theIndex(t) {
  log.debug('Entering theIndex().');
  const index = new Index();
  const put = function (key, created, more) {
    index.put(key, Object.assign({ delegator: dn('ann'),
      delegate: dn('robot'), sponsor: dn('ann'), status: 'active',
      expiresAt: FUTURE, created: created }, more));
  };
  const asked = function (more, offset, limit) {
    const page = index.page(Object.assign({ party: '', other: '',
      parent: '', state: '' }, more), offset || 0, limit || 50, NOW);
    return page.keys.join(' ') + ' of ' + page.total +
      (page.more ? ' and more' : '');
  };
  put('b', '2');
  put('d', '4', { status: 'suspended' });
  put('a', '1', { expiresAt: '2026-01-01T00:00:00Z' });
  put('c', '3', { delegator: dn('bea'), sponsor: dn('cat'),
                  parent: 'b' });
  put('e', '5', { status: 'revoked', expiresAt: '2026-01-01T00:00:00Z',
                  sponsor: dn('dan') });
  const ann = { party: party(dn('ann')) };
  same(t, asked({}), 'e d c b a of 5', '1. the newest first, however filed');
  same(t, asked(ann), 'e d b a of 4', '1. one party');
  same(t, asked({ party: party(dn('cat')) }), 'c of 1',
       '1. a party that is only the sponsor');
  same(t, asked({ party: party(dn('robot')), other: party(dn('dan')) }),
       'e of 1', '1. two parties, whichever is named first');
  same(t, asked({ party: party(dn('dan')), other: party(dn('robot')) }),
       'e of 1', '1. and the other way round');
  same(t, asked({ party: party(dn('bea')), other: party(dn('dan')) }),
       ' of 0', '1. two that share none');
  same(t, asked({ parent: 'b' }), 'c of 1', '1. what was passed on');
  same(t, [asked({ party: party(dn('bea')), parent: 'b' }),
           asked({ party: party(dn('ann')), parent: 'b' })],
       ['c of 1', ' of 0'], '1. and by whom');
  same(t, ['active', 'suspended', 'expired', 'revoked', 'other'].map(
    (state) => asked({ state: state })).join('; '),
  'c b of 2; d of 1; a of 1; e of 1;  of 0',
  '1. a state is what the row is now, and revoked stays revoked');
  same(t, [0, 2, 4, 40].map((from) => asked({}, from, 2)).join('; '),
       'e d of 5; c b of 5; a of 5; a of 5',
       '1. pages, and one past the end is the last');
  same(t, [asked({ among: [party(dn('bea')), party(dn('dan'))] }),
           asked({ among: [party(dn('ann'))], state: 'suspended' }),
           asked({ party: party(dn('bea')), among: [party(dn('dan'))] }),
           asked({ among: [party(dn('nobody'))] })],
       ['e c of 2', 'd of 1', ' of 0', ' of 0'],
       '1. any of several parties, and nothing where they are on no row');
  put('b', '9', { status: 'suspended' });
  same(t, asked({ state: 'suspended' }), 'd b of 2',
       '1. a row that changed is found by its new state, in its old place');
  index.drop('d');
  same(t, asked({}), 'e c b a of 4', '1. a row that went is in no list');

  // More rows than are kept in order.
  const many = new Index();
  const add = function (n) {
    many.put('k' + n, { delegator: dn('busy'), delegate: dn('robot'),
      sponsor: dn('s' + n), status: 'active', expiresAt: FUTURE,
      created: numbered(n) });
  };
  const newest = function () {
    const page = many.page({ party: '', other: '', parent: '', state: '' },
                           0, 300, NOW);
    return [page.keys[0], page.keys[page.keys.length - 1], page.total,
            page.more].join(' ');
  };
  const top = Index.PARTY_MAX + 5;
  for (let n = 1; n <= top; n += 1) {
    add(n);
  }
  const kept = Index.RECENT_MAX;
  same(t, newest(), ['k' + top, 'k' + (top - kept + 1), kept, true].join(' '),
       '1. with nobody named, the newest ' + kept + ', and that there are ' +
         'more');
  many.drop('k' + top);
  add(top - kept);
  add(1);
  same(t, newest(), ['k' + (top - 1), 'k' + (top - kept + 1), kept - 1,
                     true].join(' '),
       '1. when one goes, an older one is not taken for the next newest');
  const busy = many.page({ party: party(dn('busy')), other: '', parent: '',
                           state: '' }, 0, 1, NOW);
  same(t, [busy.keys[0], busy.total, busy.more],
       ['k' + (top - 1), Index.PARTY_MAX, true],
       '1. of one party the newest ' + Index.PARTY_MAX + ' are looked at');
  same(t, many.page({ party: party(dn('busy')), other: party(dn('s3')),
                      parent: '', state: '' }, 0, 1, NOW),
       { keys: ['k3'], total: 1, more: false },
       '1. and with a second party named an old one is found');
  log.debug('Leaving theIndex().');
}

function person(tag) {
  log.debug('Entering person().');
  const name = 'adl-' + tag + '-' + STAMP;
  const made = ldap.createUser(name, { invent: false, attributes: {
    cn: name, givenName: 'Adl', sn: tag, mail: name + '@example.test' } });
  log.debug('Leaving person().');
  return { name: name, dn: String((made && made.dn) || '') };
}

function agent(owner, name) {
  log.debug('Entering agent().');
  const made = agents.act('create', { owner: owner.name,
    sponsor: owner.name, purpose: 'lists', displayName: name }, ADMIN);
  const id = made.ok ? made.agent.id : '';
  agents.act('activate', { id: id }, ADMIN);
  log.debug('Leaving agent().');
  return { id: id, urn: 'urn:uuid:' + id };
}

function grant(from, to, sponsor, more) {
  log.debug('Entering grant().');
  const made = delegations.grant(Object.assign({ delegator: from,
    delegate: to.urn, sponsor: sponsor.dn, scopes: ['ledger.read'],
    heldScopes: ['ledger.read'], audiences: [AUDIENCE], expiresAt: FUTURE,
    operations: ['read'] }, more));
  if (!made.ok) {
    throw new Error('a fixture was refused: ' + JSON.stringify(made));
  }
  log.debug('Leaving grant().');
  return made.relationship.id;
}

// One operation as the gate hands it over.
async function call(method, action, sent) {
  log.debug('Entering call(). ' + method + ' ' + action);
  const out = { status: 0, body: null };
  const res = {
    locals: { apiCaller: { kind: 'person', realm: 'default',
      scopes: ['admin:write'], roles: ['ADMIN_WRITE'], name: ADMIN.name },
    apiTokenClaims: { username: ADMIN.name } },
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
  const row = api.ROUTES.find((one) => one.method === method);
  await row.handler({ method: method, query: method === 'GET' ? sent : {},
    params: { action: action },
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(sent) }, res);
  out.code = errorCodes.codeOf(res) || '';
  log.debug('Leaving call(). ' + out.status);
  return out;
}

async function ids(query) {
  log.debug('Entering ids().');
  const said = await call('GET', '', query);
  log.debug('Leaving ids().');
  return said.status === HttpStatus.OK
    ? said.body.relationships.map((one) => one.id).sort() : said;
}

async function theList(t, w) {
  log.debug('Entering theList().');
  const directory = credentials.directoryInstalled();
  const real = { page: directory.pageDelegationEntries,
                 list: directory.listDelegationEntries };
  const read = [];
  let lists = 0;
  directory.pageDelegationEntries = function () {
    const page = real.page.apply(null, arguments);
    read.push(page.entries.length);
    return page;
  };
  directory.listDelegationEntries = function () {
    lists += 1;
    return real.list.apply(null, arguments);
  };
  try {
    const all = [w.root, w.child, w.bobs].sort();
    same(t, await ids({ agent: w.clerk.id }), all, '2. by an agent\'s id');
    same(t, await ids({ agent: w.clerk.urn, person: w.bob.name }), [w.bobs],
         '2. by its urn and a person\'s username');
    same(t, await ids({ person: w.ann.dn }), [w.root, w.child].sort(),
         '2. by a person\'s distinguished name: delegator and sponsor');
    same(t, [await ids({ person: 'adl-nobody' }),
             await ids({ agent: 'a-client-id' }),
             await ids({ agent: w.clerk.id, state: 'strange' })],
         [[], [], []], '2. what names nobody matches nothing');
    // `lists` below holds that a search reads no more than a filter does.
    // The helper's name is this run's own: another test's agent in the realm
    // may be called Helper too.
    same(t, [await ids({ q: 'hELPer' + STAMP.toUpperCase() }),
             await ids({ q: w.ann.name }),
             await ids({ q: w.ann.name.slice(0, -1), agent: w.helper.id }),
             await ids({ q: w.child }), await ids({ q: 'adl-nobody' }),
             await ids({ q: 'Clerk', person: w.bob.name })],
         [[w.child], [w.root, w.child].sort(), [w.child], [w.child], [],
          [w.bobs]],
         '2. by the name of an agent, a username or a part of one, or its id');
    delegations.suspend(w.bobs);
    same(t, [await ids({ agent: w.clerk.id, state: 'suspended' }),
             await ids({ agent: w.clerk.id, state: 'active' })],
         [[w.bobs], [w.root, w.child].sort()], '2. by state, as it is now');
    delegations.resume(w.bobs);
    const open = await call('GET', '', {});
    t.check(all.every((id) => open.body.relationships.some(
      (one) => one.id === id)), '2. with nobody named, the newest',
    JSON.stringify(open.body).slice(0, 300));
    read.length = 0;
    const page = await call('GET', '', { agent: w.clerk.id, per: '2',
                                         page: '2' });
    same(t, [read, page.body.relationships.length, page.body.paging.total,
             page.body.paging.pages, page.body.paging.page],
         [[1], 1, 3, 2, 2], '2. only the entries of the page are read');
    same(t, Object.keys(page.body.paging).sort(), ['firstRow', 'lastRow',
      'noun', 'page', 'pages', 'param', 'perPage', 'total'],
    '2. and the paging says what every list here does');
    const one = page.body.relationships.concat(open.body.relationships)
      .find((row) => row.id === w.child);
    same(t, [one.delegatorName, one.delegateName, one.state],
         ['Clerk', HELPER, 'active'], '2. a row names its agents');
    same(t, lists, 0, '2. the register was not listed');
  } finally {
    directory.pageDelegationEntries = real.page;
    directory.listDelegationEntries = real.list;
  }
  const realm = 'adl-' + STAMP;
  const made = realms.create({ id: realm, name: realm,
                               domain: realm + '.example' });
  const there = await realms.run(realm, async function () {
    return [await ids({}), await ids({ agent: w.clerk.id }),
            (await call('GET', '', { relationship: w.root })).status];
  });
  t.check(made && made.ok !== false, 'fixture: a second realm',
    JSON.stringify(made).slice(0, 200));
  same(t, there, [[], [], HttpStatus.NOT_FOUND],
       '2. another realm has none of them');
  log.debug('Leaving theList().');
}

async function theOne(t, w) {
  log.debug('Entering theOne().');
  const session = sessions.open({ agentId: w.clerk.urn,
    delegationId: w.root, audience: AUDIENCE });
  const root = (await call('GET', '', { relationship: w.root })).body;
  const child = (await call('GET', '', { relationship: w.child })).body;
  same(t, [child.chain.map((one) => one.id), child.onward],
       [[w.root, w.child], []], '3. the chain, the first delegation first');
  same(t, [root.onward.map((one) => one.id), root.onwardTotal, root.state],
       [[w.child], 1, 'active'], '3. what was passed on from it');
  same(t, [session.ok, root.sessions.map((one) => one.id)],
       [true, [session.session.id]], '3. its open session');
  same(t, [root.waiting, root.standing, root.passesOn.scopes],
       [[], [], ['ledger.read']], '3. and what it passes on now');
  sessions.terminate(session.session.id);
  same(t, (await call('GET', '', { relationship: w.root })).body.sessions,
       [], '3. a session that ended is not among them');
  same(t, sessions.recentOf(w.clerk.id, 5).map((one) => [one.id, one.live]),
       [[session.session.id, false]], '3. but among the agent\'s newest');
  log.debug('Leaving theOne().');
}

async function theReason(t, w) {
  log.debug('Entering theReason().');
  const last = function (id) {
    const row = delegations.read(id).relationship;
    const item = row.history[row.history.length - 1];
    return [row.status, item.act, item.actor, item.through, item.reason];
  };
  for (const wrong of ['x'.repeat(1025), 'one\ntwo', 'bell\u0007', 7, ['a'],
                       { a: 1 }]) {
    const said = await call('POST', 'suspend', { id: w.root,
                                                 reason: wrong });
    same(t, [said.status, said.code, last(w.root)[0]],
         [HttpStatus.BAD_REQUEST, 'STS-AGENT-0741', 'active'],
         '4. refused, and nothing changed: ' +
           JSON.stringify(wrong).slice(0, 20));
  }
  const full = 'y'.repeat(1024);
  await call('POST', 'suspend', { id: w.root, reason: '  ' + WHY + ' ' });
  same(t, last(w.root), ['suspended', 'suspend', ADMIN.name, 'management',
                         WHY], '4. a suspension keeps who and why');
  await call('POST', 'resume', { id: w.root, reason: full });
  same(t, last(w.root), ['active', 'resume', ADMIN.name, 'management',
                         full], '4. a resumption, with the longest reason');
  await call('POST', 'revoke', { id: w.root, reason: 'Over' });
  same(t, [last(w.root)[4], last(w.child)], ['Over', ['revoked', 'revoke',
    ADMIN.name, 'management', 'Over']],
  '4. a revocation, and what ended with it');
  await call('POST', 'suspend', { id: w.bobs });
  same(t, last(w.bobs)[4], '', '4. none is asked for');
  const rows = audit.list().filter((row) => row.target === w.root &&
    row.action === 'delegation.suspend');
  same(t, rows.map((row) => row.detail && row.detail.reason), [WHY],
       '4. the audit row has it');
  log.debug('Leaving theReason().');
}

async function unreadable(t, w) {
  log.debug('Entering unreadable().');
  const directory = credentials.directoryInstalled();
  const real = directory.pageDelegationEntries;
  directory.pageDelegationEntries = function () {
    throw new Error('the directory is down');
  };
  try {
    for (const query of [{}, { agent: w.clerk.id },
                         { relationship: w.root }]) {
      const said = await call('GET', '', query);
      same(t, [said.status, said.code, said.body.ok],
           [HttpStatus.SERVICE_UNAVAILABLE, 'STS-AGENT-0330', false],
           '5. refused, not empty: ' + JSON.stringify(Object.keys(query)));
    }
  } finally {
    directory.pageDelegationEntries = real;
  }
  log.debug('Leaving unreadable().');
}

async function run(t) {
  log.debug('Entering run().');
  theIndex(t);
  const ann = person('ann');
  const bob = person('bob');
  const clerk = agent(ann, 'Clerk');
  const helper = agent(ann, HELPER);
  const w = { ann: ann, bob: bob, clerk: clerk, helper: helper };
  w.root = grant(ann.dn, clerk, ann, { depth: 2, delegates: [helper.urn] });
  w.child = grant(clerk.urn, helper, ann, { parent: w.root });
  w.bobs = grant(bob.dn, clerk, bob);
  await theList(t, w);
  await theOne(t, w);
  await unreadable(t, w);
  await theReason(t, w);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_delegation_list',
  describe: 'A page of the delegations is read from the index and not from ' +
    'the register, and the reason of a change is kept (#3028)',
  run: require('./tools/delegators_hold_all').during(run)
};
