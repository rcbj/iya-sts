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
// delegatorsOf answers one delegate. A second call does not list the
// store. A walk with no reader asks that index once per hop.
// issuedAct is the entry token issuance calls. It walks only an agent
// the register accepts, or a DN directly under ou=agents. A person,
// a person's urn, a client id, a client urn, and a username keep the
// object they were given. No live parent, and a throw, do too.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const chain = require('../oauth-oidc/agent_act_chain');
const DelegationIndex = require('../common/agent_delegation_index');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');
const stats = require('../common/admin_stats');
const { GnapTokens } = require('../gnap/gnap_tokens');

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

function countedEngine() {
  log.debug('Entering countedEngine().');
  const rows = new Map();
  const stats = { lists: 0 };
  const index = new DelegationIndex();
  const store = {
    list: function () {
      stats.lists += 1;
      const out = [];
      rows.forEach(function (row) {
        out.push(row);
      });
      return out;
    },
    // The store keeps the index, as the directory does.
    find: function (by, value) {
      return index.find(by, value).map(function (id) {
        return rows.get(id);
      });
    },
    write: function (row) {
      rows.set(row.id, row);
      index.put(row.id, row);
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
  log.debug('Leaving countedEngine().');
  return { eng: eng, stats: stats };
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
    delegates: [C], operations: ['read']
  });
  let child = { ok: false };
  if (root.ok === true) {
    child = eng.grant({
      delegator: P,
      delegate: C,
      sponsor: SPONSOR,
      parent: root.relationship.id,
      expiresAt: FUTURE, operations: ['read']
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

function delegateIndex(t) {
  log.debug('Entering delegateIndex().');
  t.log.info('=== 9. delegatorsOf is one delegate, not the store ===');
  const made = countedEngine();
  const eng = made.eng;
  const stats = made.stats;
  const root = eng.grant({
    delegator: H,
    delegate: P,
    sponsor: SPONSOR,
    expiresAt: FUTURE,
    depth: 2,
    delegates: [C], operations: ['read']
  });
  let child = { ok: false };
  if (root.ok === true) {
    child = eng.grant({
      delegator: P,
      delegate: C,
      sponsor: SPONSOR,
      parent: root.relationship.id,
      expiresAt: FUTURE, operations: ['read']
    });
  }
  let other = { ok: false };
  if (child.ok === true) {
    other = eng.grant({
      delegator: H,
      delegate: EVIL,
      sponsor: SPONSOR,
      expiresAt: FUTURE, operations: ['read']
    });
  }
  let second = { ok: false };
  if (other.ok === true) {
    second = eng.grant({
      delegator: SPONSOR,
      delegate: EVIL,
      sponsor: H,
      expiresAt: FUTURE, operations: ['read']
    });
  }
  t.check(root.ok === true && child.ok === true &&
    other.ok === true && second.ok === true,
    '9. grant stores the rows without ldap',
    JSON.stringify({
      root: root,
      child: child,
      other: other,
      second: second
    }));
  const rootId = root.ok === true ? root.relationship.id : '';
  const childId = child.ok === true ? child.relationship.id : '';
  const otherId = other.ok === true ? other.relationship.id : '';
  const secondId = second.ok === true ? second.relationship.id : '';
  const before = stats.lists;
  const ofC = eng.delegatorsOf(C);
  const once = stats.lists;
  const ofDn = eng.delegatorsOf(C_DN);
  const ofP = eng.delegatorsOf(P);
  const ofH = eng.delegatorsOf(H);
  const ofClient = eng.delegatorsOf(CLIENT);
  const ofUrn = eng.delegatorsOf(CLIENT_URN);
  const ofName = eng.delegatorsOf('helen');
  const ofEvil = eng.delegatorsOf(EVIL);
  const after = stats.lists;
  const cRows = ofC.relationships || [];
  t.check(ofC.ok === true && ofC.authority === false &&
    cRows.length === 1 && cRows[0].id === childId &&
    cRows[0].delegator === P && cRows[0].delegate === C,
    '9. delegatorsOf(C) is only P to C', JSON.stringify(ofC));
  const dnRows = ofDn.relationships || [];
  t.check(ofDn.ok === true && ofDn.authority === false &&
    dnRows.length === 1 && dnRows[0].id === childId &&
    dnRows[0].delegate === C,
    '9. the child DN and the child urn are one delegate',
    JSON.stringify(ofDn));
  const pRows = ofP.relationships || [];
  t.check(ofP.ok === true && ofP.authority === false &&
    pRows.length === 1 && pRows[0].id === rootId &&
    pRows[0].delegator === H && pRows[0].delegate === P,
    '9. delegatorsOf(P) is only H to P', JSON.stringify(ofP));
  const hRows = ofH.relationships || [];
  t.check(ofH.ok === true && ofH.authority === false &&
    hRows.length === 0 && errorCodes.codeOf(ofH) === '',
    '9. the human with no incoming row is an empty answer',
    JSON.stringify(ofH));
  const clientRows = ofClient.relationships || [];
  t.check(ofClient.ok === true && ofClient.authority === false &&
    clientRows.length === 0 && errorCodes.codeOf(ofClient) === '',
    '9. a client id is an empty answer, not an agent',
    JSON.stringify(ofClient));
  const urnRows = ofUrn.relationships || [];
  t.check(ofUrn.ok === true && ofUrn.authority === false &&
    urnRows.length === 0 && errorCodes.codeOf(ofUrn) === '',
    '9. a client urn is an empty answer, not an agent',
    JSON.stringify(ofUrn));
  const nameRows = ofName.relationships || [];
  t.check(ofName.ok === true && ofName.authority === false &&
    nameRows.length === 0 && errorCodes.codeOf(ofName) === '',
    '9. a bare username is an empty answer, not an agent',
    JSON.stringify(ofName));
  const evilRows = ofEvil.relationships || [];
  t.check(ofEvil.ok === true && ofEvil.authority === false &&
    evilRows.length === 2 && evilRows[0].id === otherId &&
    evilRows[0].delegator === H && evilRows[1].id === secondId &&
    evilRows[1].delegator === SPONSOR,
    '9. the first delegator of the unrelated delegate stays first',
    JSON.stringify(ofEvil));
  t.check(once === before && after === before,
    '9. delegatorsOf does not list the store',
    String(before) + ',' + String(once) + ',' + String(after));
  const listed = eng.list();
  const found = {};
  const rows = listed.relationships || [];
  for (let i = 0; i < rows.length; i++) {
    found[rows[i].id] = true;
  }
  t.check(listed.ok === true && listed.authority === false &&
    rows.length === 4 && found[rootId] === true &&
    found[childId] === true && found[otherId] === true &&
    found[secondId] === true,
    '9. list still returns every planted row', JSON.stringify(rows));
  const revoked = eng.revoke(otherId);
  const kept = eng.delegatorsOf(EVIL);
  const keptRows = kept.relationships || [];
  t.check(revoked.ok === true && kept.ok === true &&
    kept.authority === false && keptRows.length === 2 &&
    keptRows[0].id === otherId && keptRows[0].status === 'revoked' &&
    keptRows[1].id === secondId,
    '9. a revoked row stays, and the first stays first',
    JSON.stringify(kept));
  log.debug('Leaving delegateIndex().');
}

function defaultWalk(t) {
  log.debug('Entering defaultWalk().');
  t.log.info('=== 10. no reader asks delegatorsOf per hop ===');
  // installInstance cannot put the default instance back, so it is
  // not called. build() with no reader calls the facade. Point that
  // facade at these rows and restore it even when a build throws.
  // The process instance stays the default. list() is not the store.
  const previousOf = delegations.delegatorsOf;
  const previousList = delegations.list;
  const calls = [];
  let lists = 0;
  try {
    delegations.list = function () {
      lists += 1;
      return { ok: true, authority: false, relationships: [] };
    };
    delegations.delegatorsOf = function (who) {
      calls.push(who);
      return { ok: true, authority: false, relationships: [] };
    };
    const supplied = chain.build({
      subject: C,
      iss: ISS,
      clientId: CLIENT,
      read: function () {
        return [hop(H, P), hop(P, C)];
      }
    });
    expectAct(t, supplied, {
      sub: P,
      iss: ISS,
      act: { sub: H, iss: ISS }
    }, '10. a passed reader is still one read, not the index');
    const named = chain.build({
      subject: C,
      iss: ISS,
      clientId: CLIENT,
      relationships: [hop(H, P), hop(P, C)]
    });
    expectAct(t, named, {
      sub: P,
      iss: ISS,
      act: { sub: H, iss: ISS }
    }, '10. passed relationships are still that array');
    t.check(calls.length === 0 && lists === 0,
      '10. a passed reader does not ask delegatorsOf or list',
      calls.join(',') + ' lists ' + String(lists));
    calls.length = 0;
    delegations.delegatorsOf = function (who) {
      calls.push(who);
      let relationships = [];
      if (who === C) {
        relationships = [hop(CLIENT_URN, C), hop(M, C)];
      } else if (who === M) {
        relationships = [hop(P, M)];
      } else if (who === P) {
        relationships = [hop(H, P)];
      }
      return {
        ok: true,
        authority: false,
        relationships: relationships
      };
    };
    const built = chain.build({
      subject: C,
      iss: ISS,
      clientId: CLIENT
    });
    expectAct(t, built, {
      sub: M,
      iss: ISS,
      act: {
        sub: P,
        iss: ISS,
        act: { sub: H, iss: ISS }
      }
    }, '10. no reader nests outer M, middle P, inner H');
    const text = JSON.stringify(built);
    t.check(lists === 0 && calls.join(',') === [C, M, P, H].join(',') &&
      text.indexOf('urn:sts:client:') < 0 && text.indexOf(CLIENT) < 0,
      '10. each hop asks for that delegate and does not list',
      calls.join(',') + ' lists ' + String(lists) + ' ' + text);
    calls.length = 0;
    delegations.delegatorsOf = function (who) {
      calls.push(who);
      if (who === C) {
        return {
          ok: true,
          authority: false,
          relationships: [hop(CLIENT_URN, C), hop(H, CLIENT_URN)]
        };
      }
      return {
        ok: true,
        authority: false,
        relationships: [hop(H, who)]
      };
    };
    const spliced = chain.build({
      subject: C,
      iss: ISS,
      clientId: CLIENT
    });
    expectAct(t, spliced, null,
      '10. a client parent is not spliced to its delegator');
    t.check(calls.join(',') === C && lists === 0,
      '10. the walk does not continue through the client',
      calls.join(',') + ' lists ' + String(lists));
    delegations.delegatorsOf = function () {
      throw new Error('down');
    };
    let thrown = null;
    try {
      thrown = chain.build({
        subject: C,
        iss: ISS,
        clientId: CLIENT
      });
    } catch (e) {
      // A throw would refuse issuance. The assertion wants ok.
      log.debug('Caught in defaultWalk(): ' + ((e && e.message) || e));
      thrown = null;
    }
    expectAct(t, thrown, null,
      '10. the first hop throwing is act null, not a refusal');
    delegations.delegatorsOf = function (who) {
      if (who === M) {
        throw new Error('down');
      }
      if (who === C) {
        return {
          ok: true,
          authority: false,
          relationships: [hop(M, C)]
        };
      }
      return { ok: true, authority: false, relationships: [] };
    };
    let partial = null;
    try {
      partial = chain.build({
        subject: C,
        iss: ISS,
        clientId: CLIENT
      });
    } catch (e) {
      // The actors already found have to survive the throw.
      log.debug('Caught in defaultWalk(): ' + ((e && e.message) || e));
      partial = null;
    }
    expectAct(t, partial, { sub: M, iss: ISS },
      '10. a later hop throwing keeps the actor already found');
    t.check(lists === 0 && delegations.instanceOrigin() === 'default',
      '10. the walk never lists and the process instance stays',
      String(lists) + ' ' + delegations.instanceOrigin());
  } finally {
    delegations.delegatorsOf = previousOf;
    delegations.list = previousList;
  }
  t.check(delegations.delegatorsOf === previousOf &&
    delegations.list === previousList,
    '10. the facade is restored',
    typeof delegations.delegatorsOf);
  log.debug('Leaving defaultWalk().');
}

function issued(t) {
  log.debug('Entering issued().');
  t.log.info('=== 11. issuedAct ===');
  // The process facade, not installInstance. build() with no reader
  // asks delegatorsOf. A non-agent must not. Restore even on a throw.
  const previousOf = delegations.delegatorsOf;
  const previousList = delegations.list;
  const previousBuild = chain.build;
  const calls = [];
  let lists = 0;
  const presented = {
    sub: EVIL,
    iss: EVIL_ISS,
    act: { sub: H, iss: ISS }
  };
  try {
    delegations.list = function () {
      lists += 1;
      return { ok: true, authority: false, relationships: [] };
    };
    delegations.delegatorsOf = function (who) {
      calls.push(who);
      return { ok: true, authority: false, relationships: [] };
    };
    const person = chain.issuedAct(presented, H, ISS, CLIENT);
    t.check(person === presented && calls.length === 0 && lists === 0,
      '11. a person DN returns the same object and does not call ' +
      'delegatorsOf',
      JSON.stringify(person) + ' ' + calls.join(','));
    const clientId = chain.issuedAct(presented, CLIENT, ISS, CLIENT);
    t.check(clientId === presented && calls.length === 0 && lists === 0,
      '11. a client id returns the same object and does not call ' +
      'delegatorsOf',
      JSON.stringify(clientId) + ' ' + calls.join(','));
    const clientUrn = chain.issuedAct(presented, CLIENT_URN, ISS, CLIENT);
    t.check(clientUrn === presented && calls.length === 0 && lists === 0,
      '11. a client urn returns the same object and does not call ' +
      'delegatorsOf',
      JSON.stringify(clientUrn) + ' ' + calls.join(','));
    const username = chain.issuedAct(presented, 'helen', ISS, CLIENT);
    t.check(username === presented && calls.length === 0 && lists === 0,
      '11. a bare username returns the same object and does not call ' +
      'delegatorsOf',
      JSON.stringify(username) + ' ' + calls.join(','));
    const personUrn = chain.issuedAct(presented, EVIL, ISS, CLIENT);
    t.check(personUrn === presented && calls.length === 0 && lists === 0,
      '11. a person urn is not an agent and does not call delegatorsOf',
      JSON.stringify(personUrn) + ' ' + calls.join(','));
    calls.length = 0;
    delegations.delegatorsOf = function (who) {
      calls.push(who);
      let relationships = [];
      if (who === C || who === C_DN) {
        relationships = [hop(CLIENT_URN, C), hop(P, C)];
      } else if (who === P) {
        relationships = [hop(H, P)];
      }
      return {
        ok: true,
        authority: false,
        relationships: relationships
      };
    };
    const nested = chain.issuedAct(presented, C_DN, ISS, CLIENT);
    const want = {
      sub: P,
      iss: ISS,
      act: { sub: H, iss: ISS }
    };
    const nestedText = JSON.stringify(nested);
    t.check(nested !== presented &&
      nestedText === JSON.stringify(want) &&
      nested.ok === undefined && nested.authority === undefined &&
      calls.join(',') === [C_DN, P, H].join(',') && lists === 0,
      '11. an agent with a live parent returns the stored nested act',
      nestedText + ' ' + calls.join(','));
    t.check(nestedText.indexOf(EVIL) < 0 &&
      nestedText.indexOf(EVIL_ISS) < 0 &&
      nestedText.indexOf('urn:sts:client:') < 0 &&
      nestedText.indexOf(CLIENT) < 0 &&
      nested.act !== presented && nested.act !== presented.act,
      '11. the presented act is not copied through',
      nestedText);
    calls.length = 0;
    delegations.delegatorsOf = function (who) {
      calls.push(who);
      return { ok: true, authority: false, relationships: [] };
    };
    const noneParent = chain.issuedAct(presented, C_DN, ISS, CLIENT);
    t.check(noneParent === presented && calls.join(',') === C_DN &&
      lists === 0,
      '11. an agent with no live parent returns the existing object',
      JSON.stringify(noneParent) + ' ' + calls.join(','));
    delegations.delegatorsOf = function () {
      throw new Error('down');
    };
    let thrown = null;
    try {
      thrown = chain.issuedAct(presented, C_DN, ISS, CLIENT);
    } catch (e) {
      // A throw would refuse issuance. The existing act has to come
      // back, so a throw is recorded as no result and fails it.
      log.debug('Caught in issued(): ' + ((e && e.message) || e));
      thrown = null;
    }
    t.check(thrown === presented,
      '11. a throw from delegatorsOf returns the existing object',
      JSON.stringify(thrown));
    chain.build = function () {
      throw new Error('down');
    };
    let blew = null;
    try {
      blew = chain.issuedAct(presented, C_DN, ISS, CLIENT);
    } catch (e) {
      // issuedAct has to catch this. A throw is not a refusal.
      log.debug('Caught in issued(): ' + ((e && e.message) || e));
      blew = null;
    }
    t.check(blew === presented,
      '11. a throw from build returns the existing object',
      JSON.stringify(blew));
  } finally {
    delegations.delegatorsOf = previousOf;
    delegations.list = previousList;
    chain.build = previousBuild;
  }
  t.check(delegations.delegatorsOf === previousOf &&
    delegations.list === previousList &&
    chain.build === previousBuild,
    '11. the facade is restored',
    typeof delegations.delegatorsOf);
  log.debug('Leaving issued().');
}

// The token of an exchange is explained by the relationship it stands on.
function onRelationship(t) {
  log.debug('Entering onRelationship().');
  t.log.info('=== 12. the relationship the token was issued on ===');
  // Of the directory: a relationship names who has the DN.
  ['sam', 'helen'].forEach(function (name) {
    require('../ldap/ldap_server').createUser(name, { invent: false,
      attributes: { cn: name, givenName: name, sn: 'Chain',
        mail: name + '@example.test' } });
  });
  const made = [];
  const grant = function (from, to, more) {
    const out = delegations.grant(Object.assign({ delegator: from,
      delegate: to, sponsor: SPONSOR,
      operations: ['read'], scopes: ['read'], expiresAt: FUTURE },
    more || {}));
    made.push(out);
    return out.ok === true ? out.relationship.id : '';
  };
  const a = 'urn:uuid:00000000-0000-4000-8000-00000000012a';
  const b = 'urn:uuid:00000000-0000-4000-8000-00000000012b';
  const bDn = 'cn=00000000-0000-4000-8000-00000000012b,ou=agents,' + BASE;
  const wide = { depth: 2, delegates: [b] };
  // Two people delegated to the parent agent, and each has a child row.
  grant(SPONSOR, a, wide);
  const mine = grant(H, a, wide);
  const child = grant(a, bDn, { parent: mine });
  t.check(made.every(function (one) {
    return one.ok === true;
  }), 'fixture: two people, one agent, and its delegate',
  JSON.stringify(made));
  const presented = { sub: EVIL, iss: EVIL_ISS, act: { sub: P } };
  const act = function (subject, id, existing) {
    return JSON.stringify(chain.onRelationship(
      existing === undefined ? presented : existing, subject, ISS, CLIENT,
      id));
  };
  const both = JSON.stringify({ sub: b, iss: ISS,
    act: { sub: a, iss: ISS } });
  t.equal(act(H, child), both,
    '12. a person\'s token names both agents, the presenter outside');
  t.equal(act(H, child, null), both,
    '12. and so when the exchange itself named nobody');
  t.equal(act(H, mine), JSON.stringify({ sub: a, iss: ISS }),
    '12. the first agent\'s token names that agent');
  t.equal(act(a, child), JSON.stringify({ sub: b, iss: ISS,
    act: { sub: H, iss: ISS } }),
  '12. the first agent\'s own token keeps its presenter, and names the ' +
    'person of that relationship and not the other one');
  t.equal(chain.onRelationship(presented, H, ISS, CLIENT, 'missing'),
    presented, '12. a relationship that cannot be read names nobody new');
  t.equal(JSON.stringify([chain.ancestors(child), chain.ancestors(mine)]),
    JSON.stringify([[mine], []]),
    '13. a delegation names the ones above it, and the first one none');
  made.forEach(function (one) {
    delegations.revoke(one.relationship.id);
  });
  const again = grant(H, a, wide);
  const next = grant(a, bDn, { parent: again });
  t.check(again !== mine && JSON.stringify(chain.ancestors(next)) ===
    JSON.stringify([again]) && act(H, next) === both,
  '13. one made again between the same parties is another, though `act` ' +
    'is the same');
  t.equal(JSON.stringify([chain.ancestors('missing'), chain.ancestors(''),
    chain.ancestors({ id: child })]), '[[],[],[]]',
  '13. and one that cannot be read names none');
  const own = ['sts_agent', 'relationshipId', 'relationshipAncestors',
    'sessionId', 'situation', 'operations', 'sts_origin'];
  const may = function (set, name) {
    return stats.checkClaimEntries(set, [{ name: name, value: 'x' }]).ok;
  };
  ['access_token', 'id_token', 'gnap_access_token'].forEach(function (set) {
    t.check(own.every((name) => !may(set, name)) &&
      ['team', 'subject', 'actor'].every((name) => may(set, name)),
    '13. no configured claim of ' + set + ' can say what this service says ' +
      'of an agent');
  });
  t.check(own.every((name) => may('userinfo', name)),
    '13. UserInfo is no token, and may');
  // One configured before there were agents.
  const claims = stats.CLAIM_SETS.access_token.claims;
  try {
    stats.CLAIM_SETS.access_token.claims = own.concat('team').map(
      (name) => ({ name: name, value: 'x' }));
    t.equal(JSON.stringify(stats.jwtClaims('access_token',
      { username: 'nobody-' + H.slice(-6) })), '{"team":"x"}',
    '13. and one that is stored is left off the token');
  } finally {
    stats.CLAIM_SETS.access_token.claims = claims;
  }
  // A GNAP token, minted from its record.
  const gnap = new GnapTokens({ helpers: { log: log }, stats: {} });
  const minted = [next, again].map(function (id) {
    return gnap.claimsOf({ relationshipId: id }).relationshipAncestors;
  });
  t.check(JSON.stringify(minted[0]) === JSON.stringify([again]) &&
    minted[1] === undefined, '13. a GNAP token names them too',
  JSON.stringify(minted));
  [again, next].forEach(function (id) {
    delegations.revoke(id);
  });
  log.debug('Leaving onRelationship().');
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
  delegateIndex(t);
  defaultWalk(t);
  issued(t);
  onRelationship(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_act_chain',
  describe: 'Grandchild act chain (#3028 section 7): stored ' +
    'delegation hops nested current-actor outside, not authority',
  run: require('./tools/operation_classes').during('read=read',
    require('./tools/delegators_hold_all').during(
      require('./tools/agents_all_registered').during(run)))
};
