// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_holds_routes.js
//
// ===========================================================================
// RESTRICTION-HOLD ROUTES (#3028, section 14), in process.
//
// The handlers, called with a fake request and response, against the
// real hold store. A control that is reversed fails here: a missing
// host and one only the body lists are refusals, restore clears the row
// without an approvals field, a second restore is refused and tells
// nobody, the notify hook is told the caller rather than the body's
// actor, and a presented token without admin:write is forbidden and
// places nothing. No Authorization header is the open API, not a 403.
// Owners, operators and agents are `tests/agent_hold_operators.js`'s.
// ===========================================================================

delete process.env.CONFIG_FILE;

const api = require('../mgmt-api/agent_holds_api');
const agents = require('../common/agents');
const holds = require('../common/agent_holds');
const ownClaims = require('./tools/own_claims');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');
const AgentDoor = require('../mgmt-api/agent_door');
const { gated } = require('./tools/agent_callers');

const log = require('bunyan').createLogger({
  name: 'agent_holds_routes',
  level: process.env.LOG_LEVEL || 'info'
});

const NAME_HOST = 'Name the agent host.';
const NOT_HOST = 'That host is not an agent host.';
const NO_USER = 'No such user.';
const NAME_CALLER = 'Name the caller.';
const HELD = 'That agent is held on this host.';
const NEEDS_WRITE = 'This operation needs admin:write.';

const CODE_HOST = 'STS-AGENT-0215';
const CODE_NOT_HOST = 'STS-AGENT-0217';
const CODE_USER = 'STS-AGENT-0312';
const CODE_CALLER = 'STS-AGENT-0218';
const CODE_HELD = 'STS-AGENT-0223';
const WRITE = 'STS-AGENT-0071';

const ALICE = 'uid=alice,ou=users,dc=example,dc=com';
const LIST = '/admin-api/agent-holds';
const PLACE = '/admin-api/agent-holds/place';
const RESTORE = '/admin-api/agent-holds/restore';
const CHECK = '/admin-api/agent-holds/check';

// A list the caller sends. The door does not read it: this one names a
// host the register does not hold.
function hostList() {
  log.debug('Entering hostList().');
  const list = [{ id: 'Host-1' }, { id: 'Host-2' },
    { id: 'Host-forged' }];
  log.debug('Leaving hostList().');
  return list;
}

// The register this door reads.
function hostsStub() {
  log.debug('Entering hostsStub().');
  const known = { 'host-1': 'Host-1', 'host-2': 'Host-2' };
  const stub = {
    get: function (id) {
      const found = known[String(id).toLowerCase()];
      return found ? { ok: true, host: { id: found } }
        : { ok: false, errors: ['No such host.'] };
    }
  };
  log.debug('Leaving hostsStub().');
  return stub;
}

// The directory this door reads. `alice` is one person, by either name.
function directoryStub() {
  log.debug('Entering directoryStub().');
  const stub = {
    Agents: agents.Agents,
    person: function (value) {
      const text = String(value).toLowerCase();
      return text === 'alice' || text === ALICE
        ? { kind: 'person', dn: ALICE } : { kind: 'none', dn: '' };
    },
    pageOf: agents.pageOf,
    actorIsAgent: function () {
      return false;
    }
  };
  log.debug('Leaving directoryStub().');
  return stub;
}

function placeBody() {
  log.debug('Entering placeBody().');
  const body = {
    userId: 'alice',
    hostId: ' host-1 ',
    hosts: hostList(),
    actor: 'forged',
    status: 'cleared',
    standingApprovalIds: ['keep-me', 'also'],
    agentId: 'agent-1'
  };
  log.debug('Leaving placeBody().');
  return body;
}

function restoreBody(id, extra) {
  log.debug('Entering restoreBody().');
  const body = {
    holdId: id,
    hosts: hostList(),
    actor: 'forged',
    status: 'held'
  };
  const given = extra || {};
  const names = Object.keys(given);
  for (let i = 0; i < names.length; i += 1) {
    body[names[i]] = given[names[i]];
  }
  log.debug('Leaving restoreBody().');
  return body;
}

function openCaller(name) {
  log.debug('Entering openCaller().');
  const caller = { name: name };
  log.debug('Leaving openCaller().');
  return caller;
}

function build() {
  log.debug('Entering build().');
  const notices = [];
  const rows = [];
  const deps = api.AgentHoldsApi.defaultDeps();
  const store = new holds.constructor({
    holds: holds.constructor.localStore(),
    claims: ownClaims(),
    person: function (value) {
      return directoryStub().person(value).dn;
    },
    standing: function () {
      return ['keep-me', 'also'];
    },
    notify: function (notice) {
      notices.push(notice);
    }
  });
  deps.loadHolds = function () {
    return store;
  };
  deps.loadHosts = hostsStub;
  deps.loadAgents = directoryStub;
  deps.audit = {
    audit: function (event) {
      rows.push(event);
    }
  };
  deps.door = new AgentDoor(Object.assign(AgentDoor.defaultDeps(),
    { audit: deps.audit }));
  const door = new api.AgentHoldsApi(deps);
  const handlers = {};
  door.buildRoutes().forEach(function (row) {
    handlers[row.path] = row.handler;
  });
  const out = {
    notices: notices,
    rows: rows,
    handlers: handlers
  };
  log.debug('Leaving build().');
  return out;
}

async function call(fn, options) {
  log.debug('Entering call().');
  const opts = options || {};
  const captured = { status: 0, text: '', cache: '' };
  const headers = { 'content-type': 'application/json' };
  if (opts.authorization) {
    headers.authorization = opts.authorization;
  }
  const req = {
    method: 'POST',
    headers: headers,
    body: JSON.stringify(opts.body || {}),
    query: opts.query || {}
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
  if (opts.caller) {
    res.locals.apiCaller = gated(opts.caller);
  }
  let thrown = null;
  if (typeof fn === 'function') {
    try {
      await fn(req, res, function (err) {
        thrown = err || new Error('next');
      });
    } catch (e) {
      log.debug('Caught in call(): ' + ((e && e.message) || e));
      thrown = e;
    }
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

function approvalsOf(hold) {
  log.debug('Entering approvalsOf().');
  const ids = hold && hold.standingApprovalIds;
  const text = JSON.stringify(Array.isArray(ids) ? ids : null);
  log.debug('Leaving approvalsOf().');
  return text;
}

function noticeAt(built, index) {
  log.debug('Entering noticeAt().');
  const list = built && built.notices;
  const notice = (list && list[index]) || {};
  log.debug('Leaving noticeAt().');
  return notice;
}

function routes(t) {
  log.debug('Entering routes().');
  const built = build();
  const wanted = [LIST, PLACE, RESTORE, CHECK].sort();
  const got = Object.keys(built.handlers).sort();
  const exported = api.ROUTES.map(function (row) {
    return row.path;
  }).sort();
  t.check(got.join('\n') === wanted.join('\n') &&
    exported.join('\n') === wanted.join('\n') &&
    api.ROUTES.every(function (row) {
      return typeof row.handler === 'function';
    }),
    'the list and the three hold posts are the table',
    JSON.stringify({ got: got, exported: exported }));
  log.debug('Leaving routes().');
}

async function missingHost(t) {
  log.debug('Entering missingHost().');
  const built = build();
  const placed = await call(built.handlers[PLACE], {
    caller: openCaller('ada'),
    body: {
      userId: 'alice',
      agentId: 'agent-1',
      actor: 'forged'
    }
  });
  refused(t, placed, HttpStatus.BAD_REQUEST, CODE_HOST, NAME_HOST,
    'a missing host is refused, and the body actor is not enough');
  const looked = await call(built.handlers[CHECK], {
    caller: openCaller('ada'),
    body: {
      agentId: 'agent-1',
      userId: 'alice',
      hosts: hostList()
    }
  });
  refused(t, looked, HttpStatus.BAD_REQUEST, CODE_HOST, NAME_HOST,
    'check refuses a missing host');
  t.check(built.notices.length === 0,
    'a missing host does not notify',
    JSON.stringify(built.notices));
  log.debug('Leaving missingHost().');
}

async function serverFacts(t) {
  log.debug('Entering serverFacts().');
  const built = build();
  const placed = await call(built.handlers[PLACE], {
    caller: openCaller('ada'),
    body: {
      userId: 'alice',
      agentId: 'agent-1',
      hostId: 'Host-forged',
      hosts: hostList()
    }
  });
  refused(t, placed, HttpStatus.BAD_REQUEST, CODE_NOT_HOST, NOT_HOST,
    'a host only the body lists is not a host');
  const looked = await call(built.handlers[CHECK], {
    caller: openCaller('ada'),
    body: {
      agentId: 'agent-1',
      hostId: 'Host-forged',
      hosts: hostList()
    }
  });
  refused(t, looked, HttpStatus.BAD_REQUEST, CODE_NOT_HOST, NOT_HOST,
    'and check does not pass it');
  const nobodys = await call(built.handlers[PLACE], {
    caller: openCaller('ada'),
    body: { userId: 'alcie', hostId: 'Host-1', agentId: 'agent-1' }
  });
  refused(t, nobodys, HttpStatus.BAD_REQUEST, CODE_USER, NO_USER,
    'a hold on a name the directory does not hold is refused');
  t.check(built.notices.length === 0,
    'none of them notifies',
    JSON.stringify(built.notices));
  log.debug('Leaving serverFacts().');
}

async function listed(t) {
  log.debug('Entering listed().');
  const built = build();
  for (const id of ['Host-1', 'Host-2']) {
    await call(built.handlers[PLACE], {
      caller: openCaller('ada'),
      body: { userId: 'alice', hostId: id }
    });
  }
  const every = await call(built.handlers[LIST], {});
  const one = await call(built.handlers[LIST], { query: { host: 'host-2' } });
  t.check(every.status === HttpStatus.OK && every.body.ok === true &&
    every.body.total === 2 && every.body.holds.length === 2 &&
    every.cache === 'no-store',
    'the list is every hold', JSON.stringify(every.body));
  t.check(one.status === HttpStatus.OK && one.body.holds.length === 1 &&
    one.body.holds[0].hostId === 'Host-2',
    'and ?host= is that host\'s', JSON.stringify(one.body));
  log.debug('Leaving listed().');
}

async function roundTrip(t) {
  log.debug('Entering roundTrip().');
  const built = build();
  const placed = await call(built.handlers[PLACE], {
    caller: openCaller('ada'),
    body: placeBody()
  });
  const hold = placed.body && placed.body.hold;
  const told = noticeAt(built, 0);
  const toldHold = told.hold || {};
  const audited = built.rows[0] || {};
  t.check(!placed.thrown && placed.status === HttpStatus.OK &&
    placed.body && placed.body.ok === true &&
    clean(placed.body) && placed.cache === 'no-store' &&
    hold && hold.actor === 'ada' && hold.actor !== 'forged' &&
    hold.hostId === 'Host-1' && hold.status === 'held' &&
    hold.userId === ALICE &&
    approvalsOf(hold) === '["keep-me","also"]' &&
    built.notices.length === 1 &&
    told.kind === 'hold-placed' && told.actor === 'ada' &&
    told.actor !== 'forged' && toldHold.userId === ALICE &&
    audited.actor === 'ada' && audited.actor !== 'forged' &&
    audited.action === 'agent.hold.placed' &&
    audited.outcome === 'success',
    'place records the caller, not the body, and notifies that caller',
    JSON.stringify({
      status: placed.status,
      body: placed.body,
      notices: built.notices,
      rows: built.rows
    }));
  const held = await call(built.handlers[CHECK], {
    caller: openCaller('ada'),
    body: {
      agentId: 'agent-1',
      userId: 'alice',
      hostId: 'Host-1',
      hosts: hostList()
    }
  });
  refused(t, held, HttpStatus.BAD_REQUEST, CODE_HELD, HELD,
    'check refuses the agent the place is holding');
  const omitted = restoreBody(hold ? hold.id : '');
  const cleared = await call(built.handlers[RESTORE], {
    caller: openCaller('bea'),
    body: omitted
  });
  const again = cleared.body && cleared.body.hold;
  const toldAgain = noticeAt(built, 1);
  const auditedAgain = built.rows[1] || {};
  t.check(!Object.prototype.hasOwnProperty.call(omitted,
    'standingApprovalIds') &&
    !cleared.thrown && cleared.status === HttpStatus.OK &&
    cleared.body && cleared.body.ok === true &&
    clean(cleared.body) && cleared.cache === 'no-store' &&
    again && again.status === 'cleared' && again.actor === 'bea' &&
    again.actor !== 'forged' &&
    approvalsOf(again) === '["keep-me","also"]' &&
    built.notices.length === 2 &&
    toldAgain.kind === 'hold-restored' &&
    toldAgain.actor === 'bea' && toldAgain.actor !== 'forged' &&
    auditedAgain.actor === 'bea' &&
    auditedAgain.action === 'agent.hold.restored',
    'restore needs no approvals field, keeps them, and names the ' +
      'caller',
    JSON.stringify({
      body: cleared.body,
      notices: built.notices,
      rows: built.rows
    }));
  const read = await call(built.handlers[CHECK], {
    caller: openCaller('ada'),
    body: {
      agentId: 'agent-1',
      userId: 'alice',
      hostId: 'host-1',
      hosts: hostList(),
      holdId: hold ? hold.id : ''
    }
  });
  const readHold = read.body || {};
  t.check(!read.thrown && read.status === HttpStatus.OK &&
    readHold.ok === true && readHold.held === false &&
    readHold.status === 'cleared' && clean(read.body),
    'check after restore is not a hold',
    JSON.stringify(read.body));
  const wiped = await call(built.handlers[RESTORE], {
    caller: openCaller('cara'),
    body: restoreBody(hold ? hold.id : '', {
      standingApprovalIds: []
    })
  });
  refused(t, wiped, HttpStatus.BAD_REQUEST, 'STS-AGENT-0466',
    'That hold is already restored.', 'a second restore is refused');
  t.check(built.notices.length === 2 && built.rows.length === 2,
    'and tells nobody', JSON.stringify(built.notices));
  log.debug('Leaving roundTrip().');
}

async function noWrite(t) {
  log.debug('Entering noWrite().');
  const built = build();
  const denied = await call(built.handlers[PLACE], {
    caller: { name: 'ada', scopes: ['admin:read'] },
    body: placeBody()
  });
  refused(t, denied, HttpStatus.FORBIDDEN, WRITE, NEEDS_WRITE,
    'a scope list without admin:write is forbidden with no ' +
      'Authorization header');
  const row = built.rows[0] || {};
  t.check(row.actor === 'ada' && row.actor !== 'forged' &&
    row.action === 'agent.hold.administration.refused' &&
    row.errorCode === WRITE,
    'the refusal names the caller, not the body',
    JSON.stringify(built.rows));
  const gated = await call(built.handlers[CHECK], {
    caller: { name: 'ada', scopes: ['admin:read'] },
    body: {
      agentId: 'agent-1',
      userId: 'alice',
      hostId: 'Host-1',
      hosts: hostList()
    }
  });
  refused(t, gated, HttpStatus.FORBIDDEN, WRITE, NEEDS_WRITE,
    'check refuses a presented token without admin:write');
  const looked = await call(built.handlers[CHECK], {
    caller: openCaller('ada'),
    body: {
      agentId: 'agent-1',
      userId: 'alice',
      hostId: 'Host-1',
      hosts: hostList()
    }
  });
  t.check(!looked.thrown && looked.status === HttpStatus.OK &&
    looked.body && looked.body.ok === true &&
    looked.body.held === false && built.notices.length === 0,
    'the forbidden place did not hold the agent',
    JSON.stringify(looked.body));
  log.debug('Leaving noWrite().');
}

async function bearer(t) {
  log.debug('Entering bearer().');
  const built = build();
  const denied = await call(built.handlers[PLACE], {
    caller: openCaller('ada'),
    authorization: 'Bearer not-a-token',
    body: placeBody()
  });
  refused(t, denied, HttpStatus.FORBIDDEN, WRITE, NEEDS_WRITE,
    'a bearer token without admin:write is forbidden');
  t.check(built.notices.length === 0,
    'an unverified token does not place the hold',
    JSON.stringify(built.notices));
  const writer = build();
  const made = await call(writer.handlers[PLACE], {
    caller: { name: 'cara', scopes: ['admin:write'] },
    authorization: 'Bearer not-a-token',
    body: placeBody()
  });
  const hold = made.body && made.body.hold;
  const told = noticeAt(writer, 0);
  t.check(!made.thrown && made.status === HttpStatus.OK &&
    made.body && made.body.ok === true &&
    hold && hold.actor === 'cara' && hold.actor !== 'forged' &&
    hold.status === 'held' &&
    writer.notices.length === 1 && told.actor === 'cara',
    'admin:write on the gate is enough, and the actor is the caller',
    JSON.stringify(made.body));
  log.debug('Leaving bearer().');
}

async function nobody(t) {
  log.debug('Entering nobody().');
  const built = build();
  const answered = await call(built.handlers[PLACE], {
    body: placeBody()
  });
  refused(t, answered, HttpStatus.BAD_REQUEST, CODE_CALLER,
    NAME_CALLER,
    'no caller is a refusal, and the body actor is not a caller');
  t.check(answered.status !== HttpStatus.FORBIDDEN &&
    built.notices.length === 0,
    'a request with no Authorization header is not forbidden',
    JSON.stringify({
      status: answered.status,
      body: answered.body
    }));
  log.debug('Leaving nobody().');
}

async function run(t) {
  log.debug('Entering run().');
  t.log.info('=== 1. the routes ===');
  routes(t);
  t.log.info('=== 2. a missing host is refused ===');
  await missingHost(t);
  t.log.info('=== 3. the host and the user are the server\'s ===');
  await serverFacts(t);
  await listed(t);
  t.log.info('=== 4. place, then restore ===');
  await roundTrip(t);
  t.log.info('=== 5. admin:write is required of a presented token ===');
  await noWrite(t);
  t.log.info('=== 6. a bearer token is not the open API ===');
  await bearer(t);
  t.log.info('=== 7. no caller is not a 403 ===');
  await nobody(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_holds_routes',
  describe: 'Restriction-hold routes (#3028): a missing or unknown ' +
    'host is refused, restore keeps standing approvals, the caller ' +
    'is the actor who is notified, and a token without admin:write ' +
    'is forbidden',
  run: run
};
