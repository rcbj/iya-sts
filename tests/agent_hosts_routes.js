// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hosts_routes.js
//
// ===========================================================================
// AGENT HOST ROUTES (#3028, section 17), in process.
//
// The handlers, called with a fake request and response, against the
// real host store. A control that is reversed fails here: an operator
// who also holds admin:write cannot set owners, the last owner cannot
// be removed, no operation opens a session, create and update ignore
// the body's authenticated flag and session id, create without
// admin:write on a presented token is forbidden, and a group
// distinguished name can still change configuration.
// ===========================================================================

delete process.env.CONFIG_FILE;

const hosts = require('../common/agent_hosts');
const api = require('../mgmt-api/agent_hosts_api');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');
const realms = require('../common/realms');
const { gated } = require('./tools/agent_callers');
const writeScope = require('../persistence/write_scope');

const log = require('bunyan').createLogger({ name: 'agent_hosts_routes',
  level: process.env.LOG_LEVEL || 'info' });

// Another realm, which there is: a caller of one there is not cannot be read.
const ELSEWHERE = 'ahr' + process.pid;

const ALICE = 'cn=Alice,ou=people,dc=example,dc=com';
const BOB = 'cn=Bob,ou=people,dc=example,dc=com';
const DANA = 'cn=Dana,ou=people,dc=example,dc=com';
const ADMIN = 'cn=Admin,ou=people,dc=example,dc=com';
const OPS = 'cn=Ops,ou=groups,dc=example,dc=com';
const CLIENT = 'sts-agent-gateway';

const NEEDS_WRITE = 'This operation needs admin:write.';
const ADMIN_CREATE = 'Only an administrator can create a host.';
const NO_HOST = 'No such host.';
const CLIENT_TAKEN = 'Another agent host already has that application.';
const LAST_OWNER = 'The last owner cannot be removed.';
const NO_CONFIGURE = 'You cannot configure this host.';

const CREATE = '/admin-api/agent-hosts/create';
const UPDATE = '/admin-api/agent-hosts/update';
const DELETE = '/admin-api/agent-hosts/delete';
const END = '/admin-api/agent-hosts/end-session';
const LIST = '/admin-api/agent-hosts';

const WRITE = 'STS-AGENT-0071';
const MISSING = 'STS-AGENT-0248';
const TAKEN_CODE = 'STS-AGENT-0926';
const LAST_CODE = 'STS-AGENT-0253';
const CONFIG_CODE = 'STS-AGENT-0254';
const CREATE_CODE = 'STS-AGENT-0246';
const HELD_DELETE_CODE = 'STS-AGENT-0988';
const HELD_MOVE_CODE = 'STS-AGENT-0989';
const HELD_DELETE = 'A restriction hold is in force at this host. Lift it ' +
  'before the host is deleted.';
const HELD_MOVE = 'A restriction hold is in force at this host. Lift it ' +
  'before the host names another application or client.';

const NOBODY = 'uid=nobody,ou=users,dc=example,dc=com';
const forgotten = [];
const running = { rows: [], platforms: [], broken: false, asked: null };
const audited = [];

function fresh() {
  log.debug('Entering fresh().');
  const store = new hosts.constructor(
    hosts.constructor.localStores());
  log.debug('Leaving fresh().');
  return store;
}

function tableFor(store) {
  log.debug('Entering tableFor().');
  const deps = api.AgentHostsApi.defaultDeps();
  deps.loadHosts = function () {
    log.debug('Entering loadHosts().');
    log.debug('Leaving loadHosts().');
    return store;
  };
  // Any DN here is somebody, except the one no directory holds. RUNNING is
  // what the agent register finds for a host.
  deps.loadAgents = function () {
    return {
      person: function (value) {
        return { kind: 'person', dn: value };
      },
      principal: function (value) {
        return value === NOBODY ? { kind: 'none', dn: '' }
          : { kind: value === OPS ? 'group' : 'person', dn: value };
      },
      pageOf: require('../common/agents').pageOf,
      clientRef: function (client) {
        return 'client ' + client;
      },
      platformRef: function (issuer, tenant) {
        return 'platform ' + issuer + ' ' + tenant;
      },
      hostRef: function (id) {
        return 'host ' + id;
      },
      running: function (refs, offset, limit) {
        running.asked = { refs: refs, offset: offset, limit: limit };
        if (running.broken) {
          throw new Error('the agents could not be read');
        }
        return { rows: running.rows.slice(offset, offset + limit),
                 total: running.rows.length };
      }
    };
  };
  deps.loadPlatforms = function () {
    return { list: function () {
      return running.platforms;
    } };
  };
  deps.loadHolds = function () {
    return { forgetHost: function (id) {
      forgotten.push(id);
    } };
  };
  deps.audit = { audit: function (row) {
    audited.push(row);
  } };
  const door = new api.AgentHostsApi(deps);
  const table = door.buildRoutes();
  log.debug('Leaving tableFor().');
  return table;
}

function handler(table, method, path) {
  log.debug('Entering handler().');
  let found = null;
  (table || []).forEach(function (row) {
    if (row && row.method === method && row.path === path) {
      found = row.handler;
    }
  });
  log.debug('Leaving handler().');
  return found;
}

function person(dn, extra) {
  log.debug('Entering person().');
  const add = extra || {};
  const caller = {
    dn: dn,
    name: add.name || '',
    sub: add.sub || '',
    administrator: add.administrator === true,
    groups: add.groups || [],
    realm: add.realm || ELSEWHERE
  };
  if (add.scopes) {
    caller.scopes = add.scopes;
  }
  log.debug('Leaving person().');
  return caller;
}

function adminCaller() {
  log.debug('Entering adminCaller().');
  const caller = person(ADMIN, {
    name: 'admin',
    scopes: ['admin:write']
  });
  log.debug('Leaving adminCaller().');
  return caller;
}

async function call(fn, opts) {
  log.debug('Entering call().');
  const options = opts || {};
  const captured = { status: 0, text: '', cache: '' };
  const headers = { 'content-type': 'application/json' };
  if (options.authorization) {
    headers.authorization = options.authorization;
  }
  const req = {
    method: options.method || 'POST',
    headers: headers,
    body: JSON.stringify(options.body || {}),
    query: options.query || {},
    params: {}
  };
  const res = {
    locals: {},
    status: function (code) {
      log.debug('Entering status().');
      captured.status = code;
      log.debug('Leaving status().');
      return res;
    },
    type: function () {
      log.debug('Entering type().');
      log.debug('Leaving type().');
      return res;
    },
    set: function (name, value) {
      log.debug('Entering set().');
      if (String(name).toLowerCase() === 'cache-control') {
        captured.cache = value;
      }
      log.debug('Leaving set().');
      return res;
    },
    send: function (text) {
      log.debug('Entering send().');
      captured.text = String(text || '');
      log.debug('Leaving send().');
      return res;
    }
  };
  if (options.caller) {
    res.locals.apiCaller = gated(options.caller);
  }
  let thrown = null;
  try {
    await fn(req, res, function (err) {
      log.debug('Entering next().');
      thrown = err || new Error('next');
      log.debug('Leaving next().');
    });
  } catch (e) {
    log.debug('Caught in call(): ' + ((e && e.message) || e));
    thrown = e;
  }
  let body = null;
  try {
    body = JSON.parse(captured.text || 'null');
  } catch (e) {
    log.debug('Caught in call(): ' + ((e && e.message) || e));
    body = { raw: captured.text };
  }
  const out = {
    status: captured.status,
    body: body,
    cache: captured.cache,
    code: errorCodes.codeOf(res) || '',
    thrown: thrown
  };
  log.debug('Leaving call().');
  return out;
}

function clean(body) {
  log.debug('Entering clean().');
  const text = JSON.stringify(body);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function refused(t, answered, status, code, sentence, what) {
  log.debug('Entering refused().');
  const errors = answered.body && answered.body.errors;
  t.check(!answered.thrown && answered.status === status &&
    answered.body && answered.body.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(answered.body) && answered.code === code &&
    answered.cache === 'no-store',
    what, JSON.stringify({
      status: answered.status,
      code: answered.code,
      cache: answered.cache,
      body: answered.body,
      thrown: answered.thrown && String(answered.thrown.message ||
        answered.thrown)
    }));
  log.debug('Leaving refused().');
}

function liveOf(store, id) {
  log.debug('Entering liveOf().');
  const got = store.get(id);
  const live = got && got.ok && got.host ? got.host.live : -1;
  log.debug('Leaving liveOf().');
  return live;
}

function uniqueOf(store, id) {
  log.debug('Entering uniqueOf().');
  const got = store.get(id);
  const unique = got && got.ok && got.host ? got.host.unique : -1;
  log.debug('Leaving uniqueOf().');
  return unique;
}

function routes(t) {
  log.debug('Entering routes().');
  const store = fresh();
  const table = tableFor(store);
  const exported = api.ROUTES;
  const wanted = [
    ['GET', LIST],
    ['GET', LIST + '/new'],
    ['POST', CREATE],
    ['POST', UPDATE],
    ['POST', DELETE],
    ['POST', END]
  ];
  let same = table.length === wanted.length &&
    exported.length === wanted.length;
  for (let i = 0; i < wanted.length; i += 1) {
    const row = table[i];
    const published = exported[i];
    if (!row || row.method !== wanted[i][0] ||
        row.path !== wanted[i][1] ||
        typeof row.handler !== 'function' ||
        !published || published.method !== wanted[i][0] ||
        published.path !== wanted[i][1]) {
      same = false;
    }
  }
  t.check(same, '1. the six routes are the table, and none of them opens a ' +
    'session',
    JSON.stringify(table.map(function (row) {
      return row.method + ' ' + row.path;
    })));
  log.debug('Leaving routes().');
}

async function created(t, store) {
  log.debug('Entering created().');
  const table = tableFor(store);
  const before = store.find('').length;
  const openApi = await call(handler(table, 'POST', CREATE), {
    caller: person(ADMIN, { name: 'admin' }),
    body: {
      displayName: 'Gateway',
      owners: [ALICE],
      administrator: true
    }
  });
  refused(t, openApi, HttpStatus.BAD_REQUEST, CREATE_CODE,
    ADMIN_CREATE, '2a. no Authorization header is not an ' +
    'administrator, and it is not forbidden');
  t.check(store.find('').length === before,
    '2b. the open API did not create a host',
    String(store.find('').length));
  const denied = await call(handler(table, 'POST', CREATE), {
    caller: person(ADMIN, {
      name: 'admin',
      scopes: ['admin:read']
    }),
    body: {
      displayName: 'Gateway',
      owners: [ALICE],
      administrator: true,
      groups: [OPS]
    }
  });
  refused(t, denied, HttpStatus.FORBIDDEN, WRITE, NEEDS_WRITE,
    '2c. a presented token without admin:write cannot create');
  const header = await call(handler(table, 'POST', CREATE), {
    caller: person(ADMIN, { name: 'admin' }),
    authorization: 'Bearer not-a-token',
    body: {
      displayName: 'Gateway',
      owners: [ALICE],
      administrator: true
    }
  });
  refused(t, header, HttpStatus.FORBIDDEN, WRITE, NEEDS_WRITE,
    '2d. an Authorization header without admin:write cannot create');
  t.check(store.find('').length === before,
    '2e. neither refusal left a host',
    String(store.find('').length));
  const made = await call(handler(table, 'POST', CREATE), {
    caller: adminCaller(),
    body: {
      displayName: 'Gateway',
      owners: [ALICE],
      clientId: CLIENT,
      realm: 'other-realm',
      administrator: true,
      authenticated: true,
      sessionId: 'from-create',
      id: 'chosen-by-the-body'
    }
  });
  const host = made.body && made.body.host;
  t.check(!made.thrown && made.status === HttpStatus.OK &&
    made.cache === 'no-store' && made.body && made.body.ok === true &&
    clean(made.body) && host && host.displayName === 'Gateway' &&
    host.owners.length === 1 && host.owners[0] === ALICE &&
    host.clientId === CLIENT && host.realm === 'default' &&
    host.live === 0 && host.unique === 0 &&
    host.id !== 'chosen-by-the-body' &&
    host.id !== 'from-create' &&
    store.reportSession(host.id, 'from-create').ok !== true &&
    /^[0-9a-f-]{36}$/.test(host.id),
    '2f. admin:write creates a host, and the body does not choose ' +
    'the id, the realm, or a session',
    JSON.stringify(made.body));
  log.debug('Leaving created().');
  return { table: table, id: host && host.id };
}

async function removed(t, store, table, id) {
  log.debug('Entering removed().');
  const denied = await call(handler(table, 'POST', DELETE), {
    caller: person(ALICE, {
      name: 'alice',
      scopes: ['admin:read']
    }),
    body: { host: id, administrator: true }
  });
  refused(t, denied, HttpStatus.FORBIDDEN, WRITE, NEEDS_WRITE,
    '3a. a presented token without admin:write cannot delete');
  t.check(store.get(id).ok === true,
    '3b. the refused delete left the host',
    JSON.stringify(store.get(id)));
  log.debug('Leaving removed().');
}

async function configuration(t, store, table, id) {
  log.debug('Entering configuration().');
  const before = JSON.stringify(store.get(id).host);
  const operator = await call(handler(table, 'POST', UPDATE), {
    caller: person(BOB, { name: 'bob', scopes: ['admin:read'] }),
    body: { host: id, displayName: 'Taken', administrator: true }
  });
  refused(t, operator, HttpStatus.FORBIDDEN, WRITE, NEEDS_WRITE,
    '4a. an operator without admin:write is refused here (the portal ' +
    'is where they manage a host)');
  const nobody = await call(handler(table, 'POST', UPDATE), {
    body: { host: id, displayName: 'Taken', administrator: true }
  });
  refused(t, nobody, HttpStatus.BAD_REQUEST, CONFIG_CODE, NO_CONFIGURE,
    '4b. a request that names nobody configures nothing');
  const unknown = await call(handler(table, 'POST', UPDATE), {
    caller: adminCaller(),
    body: { host: id, owners: [NOBODY] }
  });
  refused(t, unknown, HttpStatus.BAD_REQUEST, 'STS-AGENT-0313',
    'An owner, an operator or a supervisor has to be a person or a group ' +
    'in this directory.',
    '4c. an owner the directory does not hold is refused');
  t.check(JSON.stringify(store.get(id).host) === before,
    '4d. none of them changed the host',
    JSON.stringify(store.get(id).host));
  const changed = await call(handler(table, 'POST', UPDATE), {
    caller: adminCaller(),
    body: { host: id, displayName: 'Gateway West', operators: [DANA] }
  });
  const host = changed.body && changed.body.host;
  const row = audited[audited.length - 1] || {};
  t.check(!changed.thrown && changed.status === HttpStatus.OK &&
    host && host.displayName === 'Gateway West' &&
    host.operators.length === 1 && host.operators[0] === DANA &&
    host.owners[0] === OPS && clean(changed.body),
    '4e. an administrator changes the name and the operators',
    JSON.stringify(changed.body));
  t.check(row.action === 'agent.host.updated' && row.actor === 'admin' &&
    row.outcome === 'success' && row.target === id,
    '4f. and the audit row names the administrator', JSON.stringify(row));
  log.debug('Leaving configuration().');
}

async function deleted(t, store, table, id) {
  log.debug('Entering deleted().');
  const answered = await call(handler(table, 'POST', DELETE), {
    caller: adminCaller(),
    body: { host: id }
  });
  t.check(answered.status === HttpStatus.OK && answered.body.ok === true &&
    store.get(id).ok === false && forgotten.indexOf(id) >= 0,
    '9. an administrator deletes the host, and its holds go with it',
    JSON.stringify({ body: answered.body, forgotten: forgotten }));
  log.debug('Leaving deleted().');
}

async function lastOwner(t, store, table) {
  log.debug('Entering lastOwner().');
  const made = await call(handler(table, 'POST', CREATE), {
    caller: adminCaller(),
    body: { displayName: 'Solo', owners: [ALICE], application: 'solo' }
  });
  const id = made.body && made.body.host && made.body.host.id;
  t.check(made.body && made.body.ok === true && !!id,
    '5 precondition: one owner', JSON.stringify(made.body));
  const cleared = await call(handler(table, 'POST', UPDATE), {
    caller: adminCaller(),
    body: { host: id, owners: [] }
  });
  refused(t, cleared, HttpStatus.BAD_REQUEST, LAST_CODE, LAST_OWNER,
    '5a. the last owner cannot be removed');
  const still = store.get(id);
  t.check(still.ok === true && still.host.owners.length === 1 &&
    still.host.owners[0] === ALICE,
    '5b. the last owner is still there',
    JSON.stringify(still.host && still.host.owners));
  log.debug('Leaving lastOwner().');
}

async function sessions(t, store, table, id) {
  log.debug('Entering sessions().');
  const changed = await call(handler(table, 'POST', UPDATE), {
    caller: adminCaller(),
    body: { host: id, authenticated: true, sessionId: 'from-the-body',
            session: 'from-the-body' }
  });
  const planted = store.reportSession(id, 'from-the-body');
  t.check(changed.status === HttpStatus.OK &&
    liveOf(store, id) === 0 && uniqueOf(store, id) === 0 &&
    planted.ok !== true,
    '6a. a body that says the host is authenticated and names a session ' +
    'changes the host and opens no session',
    JSON.stringify({
      status: changed.status,
      live: liveOf(store, id),
      unique: uniqueOf(store, id),
      session: planted
    }));
  const missing = await call(handler(table, 'GET', LIST), {
    method: 'GET',
    query: { host: 'no-such-host' }
  });
  refused(t, missing, HttpStatus.NOT_FOUND, MISSING, NO_HOST,
    '6b. an unknown host is the module\'s not-found refusal');
  log.debug('Leaving sessions().');
}

// The list and the parts of one host, a page at a time (#3271).
async function pages(t) {
  log.debug('Entering pages().');
  const store = fresh();
  const table = tableFor(store);
  const ids = [];
  for (let i = 0; i < 60; i += 1) {
    ids.push(store.create({ administrator: true, name: 'admin' }, {
      displayName: 'Paged ' + i, owners: [ALICE],
      application: i ? 'paged-' + i : 'paged-client',
      clientId: i ? '' : 'paged-client' }).host.id);
  }
  const get = async function (query) {
    log.debug('Entering get().');
    const got = await call(handler(table, 'GET', LIST),
                           { method: 'GET', query: query });
    log.debug('Leaving get().');
    return got.body;
  };
  const first = await get({});
  const second = await get({ page: '2' });
  const few = await get({ per: '7', page: '99' });
  const most = await get({ per: '100000' });
  t.check(first.hosts.length === 50 && second.hosts.length === 10 &&
    first.paging.total === 60 && first.paging.pages === 2 &&
    first.paging.param === 'page' &&
    new Set(first.hosts.concat(second.hosts).map((one) => one.id)).size ===
      60,
    '9a. a request that names no page is answered one of the usual size',
    JSON.stringify([first.hosts.length, first.paging]));
  t.check(few.hosts.length === 4 && few.paging.page === 9 &&
    most.paging.perPage === 300 && most.hosts.length === 60,
    '9b. the size asked for is used up to the largest, and a page past the ' +
    'end is the last one', JSON.stringify([few.paging, most.paging]));
  const read = [];
  const reports = store.reports;
  store.reports = function (some) {
    read.push(some.length);
    return reports.call(store, some);
  };
  const found = await get({ q: 'paged-client' });
  const odd = await get({ q: ['a', 'b'] });
  t.check(found.hosts.length === 1 && found.hosts[0].id === ids[0] &&
    found.filter.q === 'paged-client' && read[0] === 1 && read[1] === 50 &&
    odd.filter.q === '',
    '9c. only the hosts of the page are read', JSON.stringify(read));
  delete store.reports;
  const secret = 'a-token-of-the-host';
  for (let i = 0; i < 3; i += 1) {
    store.openSession(ids[0], { authenticated: true, sessionId: 'open-' + i,
                                accessToken: secret, refreshToken: secret });
  }
  running.rows = Array.from({ length: 5 }, function (none, i) {
    return { id: 'a' + i, displayName: 'agent ' + i, lifecycle: 'active' };
  });
  running.platforms = [];
  const one = await get({ host: ids[0], per: '2', agentsPage: '3',
                          sessionsPage: '2' });
  t.check(one.sessions.length === 1 && one.sessionsPaging.total === 3 &&
    one.sessionsPaging.param === 'sessionsPage' && !one.hosts &&
    one.agents.length === 1 && one.agentsPaging.total === 5 &&
    one.agentsPaging.param === 'agentsPage' &&
    running.asked.refs.join() === 'client paged-client,host ' + ids[0],
    '9d. one host has a page of its live sessions and one of its agents',
    JSON.stringify(one));
  t.check(Object.keys(one.sessions[0]).sort().join() ===
    'how,id,openedAt,usedAt' &&
    JSON.stringify(one).indexOf(secret) < 0,
    '9e. a session is listed by an id, how and when, and nothing else',
    JSON.stringify(one.sessions[0]));
  const none = await get({ host: ids[1] });
  running.broken = true;
  const unread = await get({ host: ids[0] });
  running.broken = false;
  t.check(running.asked && Array.isArray(none.agents) &&
    none.sessions.length === 0 && unread.ok === true &&
    unread.agents === null && unread.agentsPaging === null &&
    unread.sessions.length === 3,
    '9f. agents that could not be read are null, and the host is answered',
    JSON.stringify([none.agents, unread.agents]));
  const form = await call(handler(table, 'GET', LIST + '/new'),
                          { method: 'GET' });
  t.check(form.body.createFields.filter((row) => row.required)
    .map((row) => row.name).join() === 'displayName,owners,application' &&
    store.find('').length === 60,
    '9g. the create form names what is required, and creates nothing',
    JSON.stringify(form.body));
  log.debug('Leaving pages().');
}

// Another node has just taken a client: only the claim says so.
async function claimed(t, store, table) {
  log.debug('Entering claimed().');
  const claims = require('../cluster/cluster_claims');
  const take = function (client) {
    // The default realm has no instant of its own.
    // A host holds its application's claim (#3521); here each client id
    // is its own application's.
    return claims.claim({ scope: 'agent-host-client',
                          value: JSON.stringify(['app:' + client, 0]),
                          ttlMs: 60000 });
  };
  await take(CLIENT + '-away');
  const made = await call(handler(table, 'POST', CREATE), {
    caller: adminCaller(),
    body: { displayName: 'Late', owners: [OPS], clientId: CLIENT + '-away' }
  });
  refused(t, made, HttpStatus.BAD_REQUEST, TAKEN_CODE, CLIENT_TAKEN,
    '10a. a client another node is giving a host is refused at create');
  const own = await call(handler(table, 'POST', CREATE), {
    caller: adminCaller(),
    body: { displayName: 'Own', owners: [OPS], clientId: CLIENT + '-own' }
  });
  const id = own.body.host.id;
  const moved = await call(handler(table, 'POST', UPDATE), {
    caller: adminCaller(), body: { host: id, clientId: CLIENT + '-away' }
  });
  refused(t, moved, HttpStatus.BAD_REQUEST, TAKEN_CODE, CLIENT_TAKEN,
    '10b. and at update');
  const before = await take(CLIENT + '-own');
  // In a unit of writes, as a request is: the act ends before the claim is
  // given back, or it would wait for itself.
  const unit = writeScope.begin('agent_hosts_routes');
  const gone = await Promise.race([
    writeScope.run(unit, function () {
      return call(handler(table, 'POST', DELETE), {
        caller: adminCaller(), body: { host: id } });
    }),
    new Promise(function (resolve) {
      setTimeout(resolve, 5000, { body: {} });
    })]);
  writeScope.end(unit, 'commit');
  let after = { ok: false };
  for (let i = 0; i < 50 && !after.ok; i += 1) {
    after = await take(CLIENT + '-own');
    await new Promise(function (resolve) {
      setTimeout(resolve, 20);
    });
  }
  t.check(!before.ok && gone.body.ok === true && after.ok === true,
    '10c. a delete is answered, and gives the client back',
    JSON.stringify([before, gone.body, after.ok]));
  log.debug('Leaving claimed().');
}

// A host with a hold in force at it is neither deleted nor given another
// application at the door. HELD is what the hold register says.
async function heldHost(t) {
  log.debug('Entering heldHost().');
  const held = { ids: new Set(), broken: false };
  const store = new hosts.constructor(Object.assign(
    hosts.constructor.localStores(), {
      heldAt: function (id) {
        if (held.broken) {
          throw new Error('the holds could not be read');
        }
        return held.ids.has(id);
      }
    }));
  const table = tableFor(store);
  const made = await call(handler(table, 'POST', CREATE), {
    caller: adminCaller(),
    body: { displayName: 'Held', owners: [OPS], clientId: CLIENT + '-held' }
  });
  const id = made.body && made.body.host && made.body.host.id;
  t.check(!!id, '11 precondition: a host', JSON.stringify(made.body));
  held.ids.add(id);
  const gone = await call(handler(table, 'POST', DELETE), {
    caller: adminCaller(), body: { host: id } });
  refused(t, gone, HttpStatus.BAD_REQUEST, HELD_DELETE_CODE, HELD_DELETE,
    '11a. a host with a hold in force at it is not deleted');
  t.check(forgotten.indexOf(id) < 0 && store.get(id).ok === true,
    '11b. the refused delete left the host and its holds');
  const moved = await call(handler(table, 'POST', UPDATE), {
    caller: adminCaller(), body: { host: id, clientId: CLIENT + '-moved' } });
  refused(t, moved, HttpStatus.BAD_REQUEST, HELD_MOVE_CODE, HELD_MOVE,
    '11c. nor given another application');
  const named = await call(handler(table, 'POST', UPDATE), {
    caller: adminCaller(), body: { host: id, displayName: 'Held still' } });
  t.check(named.status === HttpStatus.OK && named.body.ok === true &&
    named.body.host.clientId === CLIENT + '-held',
  '11d. a change that keeps the application is answered',
  JSON.stringify(named.body));
  held.ids.delete(id);
  held.broken = true;
  const unread = await call(handler(table, 'POST', DELETE), {
    caller: adminCaller(), body: { host: id } });
  refused(t, unread, HttpStatus.BAD_REQUEST, HELD_DELETE_CODE, HELD_DELETE,
    '11e. a hold register that cannot be read keeps the host');
  held.broken = false;
  const movedNow = await call(handler(table, 'POST', UPDATE), {
    caller: adminCaller(), body: { host: id, clientId: CLIENT + '-moved' } });
  t.check(movedNow.status === HttpStatus.OK && movedNow.body.ok === true &&
    movedNow.body.host.clientId === CLIENT + '-moved',
  '11f. with no hold, the host may name another application',
  JSON.stringify(movedNow.body));
  const goneNow = await call(handler(table, 'POST', DELETE), {
    caller: adminCaller(), body: { host: id } });
  t.check(goneNow.status === HttpStatus.OK && goneNow.body.ok === true &&
    forgotten.indexOf(id) >= 0,
  '11g. and may be deleted', JSON.stringify(goneNow.body));
  log.debug('Leaving heldHost().');
}

async function body(t) {
  log.debug('Entering body().');
  t.log.info('=== 1. the route table is not a second list ===');
  routes(t);
  const store = fresh();
  t.log.info('=== 2. create is an administrator ===');
  const made = await created(t, store);
  const owned = await call(handler(made.table, 'POST', CREATE), {
    caller: adminCaller(),
    body: {
      displayName: 'Gateway',
      owners: [OPS],
      operators: [BOB],
      clientId: CLIENT + '-two'
    }
  });
  const id = owned.body && owned.body.host && owned.body.host.id;
  t.check(owned.body && owned.body.ok === true && !!id,
    '3 precondition: a group-owned host', JSON.stringify(owned.body));
  t.log.info('=== 3. delete needs admin:write ===');
  await removed(t, store, made.table, id);
  t.log.info('=== 4. configuration is an administrator\'s ===');
  await configuration(t, store, made.table, id);
  t.log.info('=== 5. the last owner stays ===');
  await lastOwner(t, store, made.table);
  t.log.info('=== 6. the body does not authenticate a host ===');
  await sessions(t, store, made.table, id);
  const listed = await call(handler(made.table, 'GET', LIST), {
    method: 'GET'
  });
  let seen = false;
  const rows = listed.body && listed.body.hosts;
  if (rows) {
    rows.forEach(function (row) {
      if (row && row.id === id) {
        seen = true;
      }
    });
  }
  t.check(!listed.thrown && listed.status === HttpStatus.OK &&
    listed.cache === 'no-store' && listed.body &&
    listed.body.ok === true && seen,
    '7. the list is the store\'s counters, with no-store',
    JSON.stringify(listed.body));
  const barred = await call(handler(made.table, 'POST', END), {
    caller: person(ALICE, { name: 'alice', scopes: ['admin:read'] }),
    body: { host: id, sessionId: 'never-opened' }
  });
  refused(t, barred, HttpStatus.FORBIDDEN, WRITE, NEEDS_WRITE,
    '8a. ending a session needs admin:write');
  const ended = await call(handler(made.table, 'POST', END), {
    body: { host: id, sessionId: 'never-opened' }
  });
  refused(t, ended, HttpStatus.BAD_REQUEST, MISSING, 'No such session.',
    '8. ending a session the body names, and that was not opened, ' +
    'is the module\'s refusal');
  await pages(t);
  await deleted(t, store, made.table, id);
  await claimed(t, store, made.table);
  t.log.info('=== 11. a held host stays ===');
  await heldHost(t);
  log.debug('Leaving body().');
}

async function run(t) {
  log.debug('Entering run().');
  const made = realms.create({ id: ELSEWHERE, name: ELSEWHERE });
  t.check(made.ok === true, 'fixture: another realm',
    JSON.stringify(made.errors));
  try {
    await body(t);
  } finally {
    realms.remove(ELSEWHERE);
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_hosts_routes',
  describe: 'Agent host routes (#3028): handlers refuse a reversed ' +
    'owner, a removed last owner, a session opened from the body, ' +
    'and a create without admin:write',
  run: run
};
