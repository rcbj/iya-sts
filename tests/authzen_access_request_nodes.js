// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authzen_access_request_nodes.js
//
// ===========================================================================
// AN ACCESS REQUEST IS DECIDED ONCE, ON EVERY NODE (#1590).
//
// `decide()` read the task, saw it pending and wrote it whole, so an
// approval at one node and a denial at another were both answered OK and
// the later flush stood: a denial its approver was told had worked could be
// overturned into access.
//
//   A  the merge of two nodes' copies (`AccessRequests.mergeTasks()`): the
//      same from either side, settled after one, the finished over the
//      pending, the claimed decision over the unclaimed, of two unclaimed
//      the one that grants nothing, a revocation final, the delivery that
//      went further
//   B  an approval here and a denial at a node that has not heard of it:
//      the second is refused STS-AUTHZEN-0089, either order
//   C  an administrator's cancellation against an approval, the same
//   D  a refused act gives the claim back
//   E  a claim store that cannot be asked decides nothing (STS-AUTHZEN-0161)
//   F  an approval counts only on an approved task (`verify()`)
//   G  a revocation, and a callback's write-back of the copy before it
//   H  CONCURRENCY: twenty requests, each approved at one node and denied
//      at the other at once
//
// A NODE HERE is an instance with task rows of its own; the claims are in a
// table both share (`cluster_single_use_credentials.js`'s, with postgres's
// semantics). What a database does with two nodes' rows is the merge (A).
// ===========================================================================

delete process.env.CONFIG_FILE;

const persistence = require('../persistence/persistence');
const claims = require('../cluster/cluster_claims');
const { AccessRequests } =
  require('../authzen/authzen_access_request');

const log = require('bunyan').createLogger({
  name: 'authzen_access_request_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HOUR_S = 3600;

let serial = 0;

// A store of one node's rows: what `tasks` and `index` are asked.
function rows() {
  log.debug("Entering rows().");
  const map = new Map();
  log.debug("Leaving rows().");
  return {
    get: function (key) {
      return map.get(key);
    },
    set: function (key, value) {
      map.set(key, value);
    },
    delete: function (key) {
      return map.delete(key);
    },
    has: function (key) {
      return map.has(key);
    },
    keys: function () {
      return map.keys();
    },
    values: function () {
      return map.values();
    },
    forEach: function (fn) {
      map.forEach(fn);
    },
    get size() {
      return map.size;
    }
  };
}

// One node: its own rows, the policy answering yes unless the approver is
// `mallory`, and no mail.
function node() {
  log.debug("Entering node().");
  const deps = Object.assign(AccessRequests.defaultDeps(),
                             { tasks: rows(), index: rows() });
  const one = new AccessRequests(deps);
  one.mayDecide = function (_task, approver) {
    return approver.username === 'mallory'
      ? { allowed: false, why: 'not mallory' } : { allowed: true };
  };
  one.mayRevoke = one.mayDecide;
  one.mailRequester = function () {
    return undefined;
  };
  log.debug("Leaving node().");
  return { deps: deps, ar: one };
}

// A pending task, written to each node given as it would arrive there.
function pending(nodes) {
  log.debug("Entering pending().");
  serial += 1;
  const now = Math.floor(Date.now() / 1000);
  const task = { id: 'tsk_nodes_' + serial + '_' + process.pid,
                 status: 'pending', requester: 'azpep',
                 application: 'todo-app', createdAt: now,
                 expiresAt: now + HOUR_S, subject: { type: 'user',
                                                     id: 'azalice' },
                 base: 'https://sts.test' };
  nodes.forEach(function (n) {
    n.deps.tasks.set(task.id, JSON.parse(JSON.stringify(task)));
  });
  log.debug("Leaving pending().");
  return task.id;
}

function copyOf(n, id) {
  log.debug("Entering copyOf().");
  log.debug("Leaving copyOf().");
  return JSON.parse(JSON.stringify(n.deps.tasks.get(id)));
}

function sectionA(t) {
  log.debug("Entering sectionA().");
  const merge = AccessRequests.mergeTasks;
  const text = AccessRequests.canonical;
  const base = { id: 't', requester: 'p', createdAt: 1, expiresAt: 9 };
  const of = function (fields) {
    return Object.assign({}, base, fields);
  };
  const approval = { id: 'apr', approvedUntil: 100, approver: 'a' };
  const copies = [
    of({ status: 'pending' }),
    of({ status: 'approved', finishedAt: 5, decidedOnce: true,
         approval: approval }),
    of({ status: 'approved', finishedAt: 4, approval: approval }),
    of({ status: 'denied', finishedAt: 6, decidedOnce: true }),
    of({ status: 'denied', finishedAt: 7 }),
    of({ status: 'cancelled', finishedAt: 3 }),
    of({ status: 'expired', finishedAt: 8 }),
    of({ status: 'approved', finishedAt: 5, decidedOnce: true,
         approval: Object.assign({}, approval, { revokedAt: 20 }) }),
    of({ status: 'approved', finishedAt: 5, decidedOnce: true,
         approval: approval, callbackDelivery: { state: 'delivered',
                                                 attempts: [1] } }),
    of({ status: 'approved', finishedAt: 5, decidedOnce: true,
         approval: approval, callbackDelivery: { state: 'pending',
                                                 attempts: [1, 2] } })];
  const bad = [];
  copies.forEach(function (a, i) {
    copies.forEach(function (b, j) {
      const ab = merge(a, b);
      if (text(merge(b, a)) !== text(ab) || text(merge(ab, a)) !== text(ab) ||
          text(merge(b, ab)) !== text(ab)) {
        bad.push(i + '/' + j);
      }
    });
  });
  t.check(bad.length === 0, 'A1. the merge is the same from either side, ' +
          'and settled after one', JSON.stringify(bad));
  const pendingCopy = copies[0];
  t.check(copies.slice(1).every(function (c) {
    return merge(pendingCopy, c).status === c.status;
  }), 'A2. a finished copy beats a pending one', '');
  t.check(merge(copies[1], copies[4]).status === 'approved' &&
          merge(copies[3], copies[2]).status === 'denied',
          'A3. a decision made under the task\'s claim beats one that was ' +
          'not, whatever it decided', '');
  t.check(merge(copies[2], copies[4]).status === 'denied' &&
          merge(copies[2], copies[6]).status === 'expired',
          'A4. of two unclaimed decisions, the one that grants nothing', '');
  const revoked = merge(copies[1], copies[7]);
  const late = merge(copies[7], copies[8]);
  t.check(revoked.approval.revokedAt === 20 &&
          late.approval.revokedAt === 20 &&
          late.callbackDelivery.state === 'delivered',
          'A5. a revocation is kept against a copy written before it, and ' +
          'the delivered callback against one still pending',
          JSON.stringify([revoked.approval, late]));
  t.check(merge(copies[8], copies[9]).callbackDelivery.state === 'delivered',
          'A6. a delivery that went further stands', '');
  log.debug("Leaving sectionA().");
}

async function sectionB(t) {
  log.debug("Entering sectionB().");
  const here = node();
  const there = node();
  const results = [];
  for (const order of [0, 1]) {
    const id = pending([here, there]);
    const approve = function () {
      return here.ar.decideOnce(id, 'approve',
                                { username: 'alice', door: 'portal' });
    };
    const deny = function () {
      return there.ar.decideOnce(id, 'deny',
                                 { username: 'bob', door: 'admin-api',
                                   roles: ['ADMIN_WRITE'] });
    };
    const first = order === 0 ? await approve() : await deny();
    const second = order === 0 ? await deny() : await approve();
    const merged = AccessRequests.mergeTasks(copyOf(here, id),
                                             copyOf(there, id));
    results.push({ first: first.ok, second: second.ok,
                   code: second.__errorCode || second.errorCode ||
                         JSON.stringify(second.errors),
                   here: copyOf(here, id).status,
                   there: copyOf(there, id).status,
                   merged: merged.status,
                   wanted: order === 0 ? 'approved' : 'denied' });
  }
  t.check(results.every(function (r) {
    return r.first === true && r.second === false && r.merged === r.wanted;
  }), 'B1. an approval here and a denial at a node that has not heard of ' +
      'it: the second is refused, either order, and the first stands ' +
      'merged', JSON.stringify(results));
  t.check(results.every(function (r) {
    return (r.wanted === 'approved' ? r.there : r.here) === 'pending';
  }), 'B2. the refused node wrote nothing to its copy',
      JSON.stringify(results));
  log.debug("Leaving sectionB().");
}

async function sectionC(t) {
  log.debug("Entering sectionC().");
  const here = node();
  const there = node();
  const id = pending([here, there]);
  const approved = await here.ar.decideOnce(id, 'approve',
    { username: 'alice', door: 'portal' });
  const cancelled = await there.ar.cancelByAdministratorOnce(id, 'carol');
  t.check(approved.ok && !cancelled.ok &&
          copyOf(there, id).status === 'pending',
          'C1. an administrator\'s cancellation at a node that has not ' +
          'heard of an approval is refused', JSON.stringify(cancelled));
  log.debug("Leaving sectionC().");
}

async function sectionD(t) {
  log.debug("Entering sectionD().");
  const here = node();
  const there = node();
  const id = pending([here, there]);
  const refused = await here.ar.decideOnce(id, 'approve',
    { username: 'mallory', door: 'portal' });
  const then = await there.ar.decideOnce(id, 'deny',
    { username: 'bob', door: 'portal' });
  t.check(!refused.ok && then.ok && copyOf(there, id).status === 'denied' &&
          copyOf(there, id).decidedOnce === true,
          'D1. an act the policy refused gives the claim back, and the ' +
          'request is decided at the other node',
          JSON.stringify([refused, copyOf(there, id)]));
  log.debug("Leaving sectionD().");
}

async function sectionE(t, shared) {
  log.debug("Entering sectionE().");
  const here = node();
  const id = pending([here]);
  shared.failing = true;
  let out;
  try {
    out = await here.ar.decideOnce(id, 'deny',
                                   { username: 'bob', door: 'portal' });
  } finally {
    shared.failing = false;
  }
  const code = require('../common/error_codes').codeOf(out);
  t.check(!out.ok && code === 'STS-AUTHZEN-0161' &&
          copyOf(here, id).status === 'pending',
          'E1. a claim store that cannot be asked decides nothing',
          JSON.stringify([out, code]));
  const after = await here.ar.decideOnce(id, 'deny',
                                         { username: 'bob', door: 'portal' });
  t.check(after.ok && copyOf(here, id).status === 'denied',
          'E2. and the request is decided once it can be',
          JSON.stringify(after));
  log.debug("Leaving sectionE().");
}

function sectionF(t) {
  log.debug("Entering sectionF().");
  const here = node();
  const id = pending([here]);
  const row = here.deps.tasks.get(id);
  row.status = 'denied';
  row.approval = { id: 'apr_overtaken', approvedUntil:
                     Math.floor(Date.now() / 1000) + HOUR_S };
  here.ar.recalled = function () {
    return { task: id };
  };
  const verdict = here.ar.verify({ id: 'apr_overtaken' }, {}, 'azpep',
                                 'todo-app');
  row.status = 'approved';
  const live = here.ar.verify({ id: 'apr_overtaken' }, {}, 'azpep',
                              'todo-app');
  t.check(!verdict.ok && verdict.reason === 'approval_unverifiable' &&
          live.reason !== 'approval_unverifiable',
          'F1. an approval on a task a denial overtook is unverifiable; on ' +
          'the approved task it is read on', JSON.stringify([verdict,
                                                             live.reason]));
  log.debug("Leaving sectionF().");
}

async function sectionG(t) {
  log.debug("Entering sectionG().");
  const here = node();
  const there = node();
  const id = pending([here]);
  const approved = await here.ar.decideOnce(id, 'approve',
    { username: 'alice', door: 'portal' });
  // The other node heard of the approval, and its callback's write-back
  // saves that copy after the revocation here.
  const before = copyOf(here, id);
  before.callbackDelivery = { state: 'delivered', attempts: [1] };
  there.deps.tasks.set(id, before);
  const revoked = await here.ar.decideOnce(id, 'revoke',
    { username: 'alice', door: 'portal' });
  const merged = AccessRequests.mergeTasks(copyOf(there, id),
                                           copyOf(here, id));
  t.check(approved.ok && revoked.ok && merged.approval.revokedAt > 0 &&
          merged.callbackDelivery.state === 'delivered',
          'G1. a revocation stands against a callback\'s write-back of the ' +
          'copy before it, and the delivery is kept', JSON.stringify(merged));
  log.debug("Leaving sectionG().");
}

async function sectionH(t) {
  log.debug("Entering sectionH().");
  const here = node();
  const there = node();
  const ids = [];
  for (let i = 0; i < 20; i++) {
    ids.push(pending([here, there]));
  }
  const answers = await Promise.all(ids.map(function (id, i) {
    const approve = here.ar.decideOnce(id, 'approve',
                                       { username: 'alice', door: 'portal' });
    const deny = there.ar.decideOnce(id, 'deny',
                                     { username: 'bob', door: 'portal' });
    return Promise.all(i % 2 ? [deny, approve] : [approve, deny]);
  }));
  const wrong = [];
  ids.forEach(function (id, i) {
    const pair = i % 2 ? answers[i].slice().reverse() : answers[i];
    const merged = AccessRequests.mergeTasks(copyOf(here, id),
                                             copyOf(there, id));
    const okCount = pair.filter(function (a) {
      return a.ok;
    }).length;
    const wanted = pair[0].ok ? 'approved' : 'denied';
    if (okCount !== 1 || merged.status !== wanted) {
      wrong.push(i + ':' + okCount + ':' + merged.status);
    }
  });
  t.check(wrong.length === 0, 'H1. twenty requests approved at one node ' +
          'and denied at the other at once: one answer OK each, and the ' +
          'merged task is what it said', JSON.stringify(wrong));
  log.debug("Leaving sectionH().");
}

async function run(t) {
  log.debug("Entering run().");
  const shared = require('./cluster_single_use_credentials').sharedStore();
  const clusterStore = persistence.clusterStore;
  persistence.clusterStore = function () {
    return shared;
  };
  claims.reset();
  try {
    sectionA(t);
    await sectionB(t);
    await sectionC(t);
    await sectionD(t);
    await sectionE(t, shared);
    sectionF(t);
    await sectionG(t);
    await sectionH(t);
  } finally {
    persistence.clusterStore = clusterStore;
    claims.reset();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'authzen_access_request_nodes',
  describe: 'an AuthZEN access request is decided once on every node: an ' +
            'approval and a denial at two nodes, a cancellation, a refused ' +
            'act, a claim store that cannot be asked, an overtaken ' +
            'approval, a revocation, and twenty at once (#1590)',
  run: run
};
