// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_act_chain.js
//
// ===========================================================================
// THE GRANDCHILD act CHAIN (#3028, section 7), in process.
//
// The injected reader is the rows of a call. Reversing a control fails
// the assertion that names it. One case uses AgentDelegations.grant on
// a memory store, which does not need a directory. presentedAct is
// passed and must not become the chain. The chain is not authority.
// ===========================================================================

delete process.env.CONFIG_FILE;

const chain = require('../oauth-oidc/agent_act_chain');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_act_chain',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const H = 'uid=helen,ou=users,' + BASE;
const SPONSOR = 'uid=sam,ou=users,' + BASE;
const P = 'urn:uuid:00000000-0000-4000-8000-0000000000aa';
const M = 'urn:uuid:00000000-0000-4000-8000-0000000000bb';
const C = 'urn:uuid:00000000-0000-4000-8000-0000000000cc';
const C_DN = 'cn=00000000-0000-4000-8000-0000000000cc,ou=agents,' +
  BASE;
const CLIENT = 'portal';
const CLIENT_URN = 'urn:sts:client:portal';
const ISS = 'https://idp.example/realm';
const EVIL = 'urn:uuid:00000000-0000-4000-8000-0000000000ee';
const EVIL_ISS = 'https://evil.example';
const FUTURE = '2099-01-01T00:00:00Z';
const PAST = '2000-01-01T00:00:00Z';
const WAITING = '2098-01-01T00:00:00Z';

function expectAct(t, built, act, what) {
  log.debug('Entering expectAct().');
  const same = JSON.stringify(built && built.act) === JSON.stringify(act);
  t.check(!!built && built.ok === true && built.authority === undefined &&
    built.errors === undefined && built.allowed === undefined && same,
    what, JSON.stringify(built));
  log.debug('Leaving expectAct().');
}

function hop(delegator, delegate, extra) {
  log.debug('Entering hop().');
  const body = {
    delegator: delegator,
    delegate: delegate,
    status: 'active',
    expiresAt: FUTURE
  };
  const over = extra || {};
  Object.keys(over).forEach(function (key) {
    if (over[key] === null) {
      delete body[key];
    } else {
      body[key] = over[key];
    }
  });
  log.debug('Leaving hop().');
  return body;
}

function forward() {
  log.debug('Entering forward().');
  const rows = [hop(H, P), hop(P, C)];
  log.debug('Leaving forward().');
  return rows;
}

function ask(over) {
  log.debug('Entering ask().');
  const body = {
    subject: C,
    iss: ISS,
    clientId: CLIENT,
    read: forward
  };
  const extra = over || {};
  Object.keys(extra).forEach(function (key) {
    body[key] = extra[key];
  });
  const built = chain.build(body);
  log.debug('Leaving ask().');
  return built;
}

function forwardChain(t) {
  log.debug('Entering forwardChain().');
  t.log.info('=== 1. human, parent agent, child agent ===');
  const built = ask({});
  expectAct(t, built, {
    sub: P,
    iss: ISS,
    act: { sub: H, iss: ISS }
  }, '1. outer sub is P and inner sub is H');
  t.check(built.act && built.act.sub !== H && built.act.act &&
    built.act.act.sub !== P,
    '1. reversing the entries fails this chain', JSON.stringify(built));
  const dn = ask({ subject: C_DN });
  expectAct(t, dn, {
    sub: P,
    iss: ISS,
    act: { sub: H, iss: ISS }
  }, '1. the child DN and the child urn are one subject');
  log.debug('Leaving forwardChain().');
}

function reversed(t) {
  log.debug('Entering reversed().');
  t.log.info('=== 2. the reverse relationships ===');
  const back = ask({
    read: function () {
      return [hop(C, P), hop(P, H)];
    }
  });
  expectAct(t, back, null,
    '2. the reverse rows do not yield outer P and inner H');
  const parent = ask({ subject: P });
  expectAct(t, parent, { sub: H, iss: ISS },
    '2. parent to child does not make the child the actor');
  log.debug('Leaving reversed().');
}

function client(t) {
  log.debug('Entering client().');
  t.log.info('=== 3. a client id is not an actor ===');
  const only = ask({
    read: function () {
      return [hop(CLIENT_URN, C), hop(H, CLIENT_URN)];
    }
  });
  expectAct(t, only, null,
    '3. a client parent is not an actor and is not spliced');
  const bare = ask({
    read: function () {
      return [hop(CLIENT, C), hop(H, CLIENT)];
    }
  });
  expectAct(t, bare, null,
    '3. a delegator equal to clientId is not an actor');
  const upper = ask({
    read: function () {
      return [hop('URN:STS:CLIENT:portal', C)];
    }
  });
  expectAct(t, upper, null, '3. the client urn is folded');
  const inner = ask({
    read: function () {
      return [hop(CLIENT_URN, P), hop(H, P), hop(P, C)];
    }
  });
  expectAct(t, inner, {
    sub: P,
    iss: ISS,
    act: { sub: H, iss: ISS }
  }, '3. the client row is dropped and the human remains');
  const text = JSON.stringify(inner);
  t.check(text.indexOf('urn:sts:client:') < 0 &&
    text.indexOf(CLIENT) < 0,
    '3. the chain text names no client', text);
  log.debug('Leaving client().');
}

function none(t) {
  log.debug('Entering none().');
  t.log.info('=== 4. no live parent ===');
  const empty = chain.build({
    subject: C,
    iss: ISS,
    clientId: CLIENT,
    read: function () {
      return [];
    }
  });
  expectAct(t, empty, null, '4. no parent yields act null and ok true');
  const human = ask({ subject: H });
  expectAct(t, human, null, '4. the human delegator is not a grandchild');
  const dead = ask({
    read: function () {
      return [hop(P, C, { status: 'suspended' })];
    }
  });
  expectAct(t, dead, null, '4. a non-live parent is not a parent');
  let thrown = null;
  try {
    thrown = chain.build({
      subject: C,
      iss: ISS,
      read: function () {
        throw new Error('down');
      }
    });
  } catch (e) {
    // A throw would refuse issuance. The assertion below wants the
    // ok result, so a throw is recorded as no result and fails it.
    log.debug('Caught in none(): ' + ((e && e.message) || e));
    thrown = null;
  }
  expectAct(t, thrown, null, '4. a reader that throws does not refuse');
  log.debug('Leaving none().');
}

function presented(t) {
  log.debug('Entering presented().');
  t.log.info('=== 5. presentedAct and a foreign iss ===');
  const built = chain.build({
    subject: C,
    clientId: CLIENT,
    request: { iss: 'https://request.example' },
    body: { iss: 'https://body.example' },
    credential: { iss: 'https://credential.example' },
    presentedAct: {
      sub: EVIL,
      iss: EVIL_ISS,
      act: { sub: H, iss: ISS }
    },
    read: forward
  });
  expectAct(t, built, {
    sub: P,
    act: { sub: H }
  }, '5. iss is not taken from request, body, or credential');
  const text = JSON.stringify(built);
  t.check(text.indexOf('request.example') < 0 &&
    text.indexOf('body.example') < 0 &&
    text.indexOf('credential.example') < 0 &&
    text.indexOf(EVIL_ISS) < 0 && text.indexOf(EVIL) < 0,
    '5. presentedAct is ignored', text);
  const kept = chain.build({
    subject: C,
    iss: ISS,
    clientId: CLIENT,
    request: { iss: 'https://request.example' },
    body: { iss: 'https://body.example' },
    credential: { iss: EVIL_ISS },
    presentedAct: { sub: EVIL, iss: EVIL_ISS },
    read: function () {
      return [];
    }
  });
  expectAct(t, kept, null,
    '5. presentedAct alone does not yield the chain');
  log.debug('Leaving presented().');
}

function engine() {
  log.debug('Entering engine().');
  const rows = new Map();
  const store = {
    list: function () {
      const out = [];
      rows.forEach(function (row) {
        out.push(row);
      });
      return out;
    },
    write: function (row) {
      rows.set(row.id, row);
    },
    read: function (id) {
      let row = null;
      if (rows.has(id)) {
        row = rows.get(id);
      }
      return row;
    },
    delete: function (id) {
      rows.delete(id);
    }
  };
  const eng = new delegations.AgentDelegations({
    log: log,
    errorCodes: errorCodes,
    store: store
  });
  log.debug('Leaving engine().');
  return eng;
}

function stored(t) {
  log.debug('Entering stored().');
  t.log.info('=== 6. AgentDelegations.grant on a memory store ===');
  const eng = engine();
  const root = eng.grant({
    delegator: H,
    delegate: P,
    sponsor: SPONSOR,
    expiresAt: FUTURE,
    depth: 2,
    delegates: [C]
  });
  let child = { ok: false };
  if (root.ok === true) {
    child = eng.grant({
      delegator: P,
      delegate: C,
      sponsor: SPONSOR,
      parent: root.relationship.id,
      expiresAt: FUTURE
    });
  }
  t.check(root.ok === true && child.ok === true,
    '6. grant stores the two hops without ldap',
    JSON.stringify({ root: root, child: child }));
  const built = chain.build({
    subject: C,
    iss: ISS,
    clientId: CLIENT,
    presentedAct: { sub: EVIL, iss: EVIL_ISS, act: { sub: H, iss: ISS } },
    read: eng
  });
  expectAct(t, built, {
    sub: P,
    iss: ISS,
    act: { sub: H, iss: ISS }
  }, '6. the stored chain is outer P and inner H');
  const parent = chain.build({
    subject: P,
    iss: ISS,
    clientId: CLIENT,
    read: eng
  });
  expectAct(t, parent, { sub: H, iss: ISS },
    '6. the child is not an actor of the parent');
  const human = chain.build({
    subject: H,
    iss: ISS,
    clientId: CLIENT,
    read: eng
  });
  expectAct(t, human, null, '6. the human has no live parent');
  log.debug('Leaving stored().');
}

function deeper(t) {
  log.debug('Entering deeper().');
  t.log.info('=== 7. one level per stored hop ===');
  const three = ask({
    read: function () {
      return [hop(H, P), hop(P, M), hop(M, C)];
    }
  });
  expectAct(t, three, {
    sub: M,
    iss: ISS,
    act: {
      sub: P,
      iss: ISS,
      act: { sub: H, iss: ISS }
    }
  }, '7. three live hops are three entries');
  const gap = ask({
    read: function () {
      return [
        hop(H, P),
        hop(P, M, { status: 'revoked' }),
        hop(M, C)
      ];
    }
  });
  expectAct(t, gap, { sub: M, iss: ISS },
    '7. a revoked hop is not spliced over');
  const missing = ask({
    read: function () {
      return [hop(P, C, { expiresAt: null }), hop(H, P)];
    }
  });
  expectAct(t, missing, null, '7. a missing expiry is skipped');
  const past = ask({
    read: function () {
      return [hop(P, C, { expiresAt: PAST })];
    }
  });
  expectAct(t, past, null, '7. an expired row is skipped');
  const waiting = ask({
    read: function () {
      return [hop(P, C, { notBefore: WAITING })];
    }
  });
  expectAct(t, waiting, null, '7. a row that has not started is skipped');
  const cycle = ask({
    read: function () {
      return [hop(P, C), hop(C, P)];
    }
  });
  expectAct(t, cycle, { sub: P, iss: ISS },
    '7. a cycle is skipped and not nested');
  log.debug('Leaving deeper().');
}

function namesOf(value) {
  log.debug('Entering namesOf().');
  const names = [];
  let proto = value;
  while (proto && proto !== Object.prototype) {
    Object.getOwnPropertyNames(proto).forEach(function (name) {
      names.push(name);
    });
    proto = Object.getPrototypeOf(proto);
  }
  log.debug('Leaving namesOf().');
  return names;
}

function exported(t) {
  log.debug('Entering exported().');
  t.log.info('=== 8. the export ===');
  const names = namesOf(chain);
  t.check(typeof chain.build === 'function' &&
    names.indexOf('decide') < 0 && names.indexOf('accept') < 0 &&
    names.indexOf('grant') < 0,
    '8. nothing exported is named decide, accept, or grant',
    names.join(','));
  log.debug('Leaving exported().');
}

function run(t) {
  log.debug('Entering run().');
  forwardChain(t);
  reversed(t);
  client(t);
  none(t);
  presented(t);
  stored(t);
  deeper(t);
  exported(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_act_chain',
  describe: 'Grandchild act chain (#3028 section 7): stored ' +
    'delegation hops nested current-actor outside, not authority',
  run: run
};
