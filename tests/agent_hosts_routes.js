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
// be removed, authenticated true with a session id from the body does
// not open a session (live stays 0; passing that flag with the id
// would store a session), authenticated true with only a client id is
// STS-AGENT-0255 rather than STS-AGENT-0258, authenticated false does
// not open, create ignores the body's authenticated flag and session
// id, create without admin:write on a presented token is forbidden,
// and a group distinguished name can still change configuration.
// ===========================================================================

delete process.env.CONFIG_FILE;

const hosts = require('../common/agent_hosts');
const api = require('../mgmt-api/agent_hosts_api');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({ name: 'agent_hosts_routes',
  level: process.env.LOG_LEVEL || 'info' });

const ALICE = 'cn=Alice,ou=people,dc=example,dc=com';
const BOB = 'cn=Bob,ou=people,dc=example,dc=com';
const CARA = 'cn=Cara,ou=people,dc=example,dc=com';
const DANA = 'cn=Dana,ou=people,dc=example,dc=com';
const ADMIN = 'cn=Admin,ou=people,dc=example,dc=com';
const OPS = 'cn=Ops,ou=groups,dc=example,dc=com';
const CLIENT = 'sts-agent-gateway';

const NEEDS_WRITE = 'This operation needs admin:write.';
const ADMIN_CREATE = 'Only an administrator can create a host.';
const NO_HOST = 'No such host.';
const OP_OWNERS = 'An operator cannot change the owners.';
const LAST_OWNER = 'The last owner cannot be removed.';
const NO_CONFIGURE = 'You cannot configure this host.';
const NOT_AUTH = 'Authenticate the host before opening a session.';

const CREATE = '/admin-api/agent-hosts/create';
const UPDATE = '/admin-api/agent-hosts/update';
const DELETE = '/admin-api/agent-hosts/delete';
const OPEN = '/admin-api/agent-hosts/open-session';
const END = '/admin-api/agent-hosts/end-session';
const LIST = '/admin-api/agent-hosts';

const WRITE = 'STS-AGENT-0071';
const MISSING = 'STS-AGENT-0248';
const OP_CODE = 'STS-AGENT-0250';
const LAST_CODE = 'STS-AGENT-0253';
const CONFIG_CODE = 'STS-AGENT-0254';
const AUTH_CODE = 'STS-AGENT-0255';
const CREATE_CODE = 'STS-AGENT-0246';

function fresh() {
  log.debug('Entering fresh().');
  const store = new hosts.constructor();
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
    realm: add.realm || 'example'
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

function call(fn, opts) {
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
    res.locals.apiCaller = options.caller;
  }
  let thrown = null;
  try {
    fn(req, res, function (err) {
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
    ['POST', CREATE],
    ['POST', UPDATE],
    ['POST', DELETE],
    ['POST', OPEN],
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
  t.check(same, '1. the six routes are the table, and nothing else',
    JSON.stringify(table.map(function (row) {
      return row.method + ' ' + row.path;
    })));
  log.debug('Leaving routes().');
}

function created(t, store) {
  log.debug('Entering created().');
  const table = tableFor(store);
  const before = store.reports().hosts.length;
  const openApi = call(handler(table, 'POST', CREATE), {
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
  t.check(store.reports().hosts.length === before,
    '2b. the open API did not create a host',
    String(store.reports().hosts.length));
  const denied = call(handler(table, 'POST', CREATE), {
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
  const header = call(handler(table, 'POST', CREATE), {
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
  t.check(store.reports().hosts.length === before,
    '2e. neither refusal left a host',
    String(store.reports().hosts.length));
  const made = call(handler(table, 'POST', CREATE), {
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
    host.clientId === CLIENT && host.realm === 'example' &&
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

function removed(t, store, table, id) {
  log.debug('Entering removed().');
  const denied = call(handler(table, 'POST', DELETE), {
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

function configuration(t, store, table, id) {
  log.debug('Entering configuration().');
  const cara = person(CARA, {
    name: 'cara',
    groups: ['CN=Ops, OU=Groups, DC=Example, DC=Com'],
    scopes: ['admin:read']
  });
  const renamed = call(handler(table, 'POST', UPDATE), {
    caller: cara,
    body: {
      host: id,
      displayName: 'Gateway West',
      administrator: true,
      groups: [OPS]
    }
  });
  const host = renamed.body && renamed.body.host;
  t.check(!renamed.thrown && renamed.status === HttpStatus.OK &&
    renamed.cache === 'no-store' && renamed.body &&
    renamed.body.ok === true && clean(renamed.body) &&
    host && host.displayName === 'Gateway West' &&
    host.owners.length === 1 && host.owners[0] === OPS,
    '4a. a group distinguished name configures the host without ' +
    'admin:write',
    JSON.stringify(renamed.body));
  const operator = person(BOB, {
    name: 'bob',
    scopes: ['admin:write']
  });
  const owners = call(handler(table, 'POST', UPDATE), {
    caller: operator,
    body: { host: id, owners: [BOB, DANA], displayName: 'Taken' }
  });
  refused(t, owners, HttpStatus.BAD_REQUEST, OP_CODE, OP_OWNERS,
    '4b. an operator who also has admin:write cannot set owners');
  const still = store.get(id);
  t.check(still.ok === true && still.host.displayName === 'Gateway West' &&
    still.host.owners.length === 1 && still.host.owners[0] === OPS,
    '4c. the operator\'s body left the owners and the name',
    JSON.stringify(still.host));
  const configured = call(handler(table, 'POST', UPDATE), {
    caller: operator,
    body: { host: id, displayName: 'Operator may rename' }
  });
  t.check(!configured.thrown && configured.status === HttpStatus.OK &&
    configured.body && configured.body.ok === true &&
    configured.body.host.displayName === 'Operator may rename' &&
    configured.body.host.owners.length === 1,
    '4d. that operator may still change configuration',
    JSON.stringify(configured.body));
  const stranger = call(handler(table, 'POST', UPDATE), {
    caller: person(DANA, {
      name: 'dana',
      scopes: ['admin:write']
    }),
    body: {
      host: id,
      displayName: 'Stolen',
      groups: [OPS],
      administrator: true
    }
  });
  refused(t, stranger, HttpStatus.BAD_REQUEST, CONFIG_CODE, NO_CONFIGURE,
    '4e. admin:write does not make a stranger an administrator');
  t.check(store.get(id).host.displayName === 'Operator may rename',
    '4f. the stranger\'s body did not rename the host',
    store.get(id).host.displayName);
  log.debug('Leaving configuration().');
}

function lastOwner(t, store, table) {
  log.debug('Entering lastOwner().');
  const made = call(handler(table, 'POST', CREATE), {
    caller: adminCaller(),
    body: { displayName: 'Solo', owners: [ALICE] }
  });
  const id = made.body && made.body.host && made.body.host.id;
  t.check(made.body && made.body.ok === true && !!id,
    '5 precondition: one owner', JSON.stringify(made.body));
  const cleared = call(handler(table, 'POST', UPDATE), {
    caller: person(ALICE, {
      name: 'alice',
      scopes: ['admin:write']
    }),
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

function sessions(t, store, table, id) {
  log.debug('Entering sessions().');
  const unauthenticated = call(handler(table, 'POST', OPEN), {
    body: { host: id, authenticated: false }
  });
  refused(t, unauthenticated, HttpStatus.BAD_REQUEST, AUTH_CODE,
    NOT_AUTH, '6a. authenticated false does not open a session');
  t.check(liveOf(store, id) === 0 && uniqueOf(store, id) === 0,
    '6b. that refusal counted nothing',
    JSON.stringify(store.get(id).host));
  const fromBody = call(handler(table, 'POST', OPEN), {
    body: {
      host: id,
      authenticated: true,
      sessionId: 'from-the-body'
    }
  });
  refused(t, fromBody, HttpStatus.BAD_REQUEST, AUTH_CODE, NOT_AUTH,
    '6c. authenticated true and a session id from the body do not ' +
    'open a session');
  const planted = store.reportSession(id, 'from-the-body');
  t.check(liveOf(store, id) === 0 && uniqueOf(store, id) === 0 &&
    planted.ok !== true,
    '6d. live stays 0. Passing authenticated true with that ' +
    'session id would leave a session',
    JSON.stringify({
      live: liveOf(store, id),
      unique: uniqueOf(store, id),
      session: planted
    }));
  const client = call(handler(table, 'POST', OPEN), {
    body: { host: id, authenticated: true, clientId: CLIENT }
  });
  refused(t, client, HttpStatus.BAD_REQUEST, AUTH_CODE, NOT_AUTH,
    '6e. authenticated true and a client id are not authentication ' +
    '(STS-AGENT-0255, not a client id treated as a session)');
  t.check(liveOf(store, id) === 0 && uniqueOf(store, id) === 0,
    '6f. the client id was not counted',
    JSON.stringify(store.get(id).host));
  const missing = call(handler(table, 'GET', LIST), {
    method: 'GET',
    query: { host: 'no-such-host' }
  });
  refused(t, missing, HttpStatus.NOT_FOUND, MISSING, NO_HOST,
    '6g. an unknown host is the module\'s not-found refusal');
  log.debug('Leaving sessions().');
}

function run(t) {
  log.debug('Entering run().');
  t.log.info('=== 1. the route table is not a second list ===');
  routes(t);
  const store = fresh();
  t.log.info('=== 2. create is an administrator ===');
  const made = created(t, store);
  const owned = call(handler(made.table, 'POST', CREATE), {
    caller: adminCaller(),
    body: {
      displayName: 'Gateway',
      owners: [OPS],
      operators: [BOB],
      clientId: CLIENT
    }
  });
  const id = owned.body && owned.body.host && owned.body.host.id;
  t.check(owned.body && owned.body.ok === true && !!id,
    '3 precondition: a group-owned host', JSON.stringify(owned.body));
  t.log.info('=== 3. delete needs admin:write ===');
  removed(t, store, made.table, id);
  t.log.info('=== 4. roles, not the scope ===');
  configuration(t, store, made.table, id);
  t.log.info('=== 5. the last owner stays ===');
  lastOwner(t, store, made.table);
  t.log.info('=== 6. the body does not authenticate a host ===');
  sessions(t, store, made.table, id);
  const listed = call(handler(made.table, 'GET', LIST), {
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
  const ended = call(handler(made.table, 'POST', END), {
    body: { host: id, sessionId: 'never-opened' }
  });
  refused(t, ended, HttpStatus.BAD_REQUEST, MISSING, 'No such session.',
    '8. ending a session the body names, and that was not opened, ' +
    'is the module\'s refusal');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_hosts_routes',
  describe: 'Agent host routes (#3028): handlers refuse a reversed ' +
    'owner, a removed last owner, a session opened from the body, ' +
    'and a create without admin:write',
  run: run
};
