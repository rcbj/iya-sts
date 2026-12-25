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
//   I  a PEP's cancellation, of one request and of a bulk request's items,
//      at a node that has not heard of an approval: refused, and the
//      approval stands
//   J  a person deleted at one node while an approval is decided at the
//      other: the merge revokes the approval (#1612)
//   K  a callback delivered for an expiry, merged with an approval decided
//      under the claim: the approval's callback is still owed
//   L  the merge of any three copies is associative, whatever their
//      revocations, deliveries and deletions (a seeded fuzz)
//   M  an act that THROWS gives the claim back
//   N  an act rolled back with its unit gives the claim back
//      (`writeScope.compensate()`)
//   O  the task store is declared with the merge (`mergeRow`,
//      `mergeOnApply`), not only the function tested above
//   P  `/admin-api` and the portal answer a claim store that cannot be
//      asked 503
//   Q  the signed approval survives whichever copy stands (R9); the
//      earliest deletion and the earliest revocation stand, either order
//   R  the PEP's cancellation route hands a throw to next(e)
//   S  A BULK REQUEST'S CALLBACK (#2022): its two items finished at two
//      nodes at once, each node notifying: one POST; a node that has not
//      heard of the delivery notifies later and sends nothing (the
//      claim); twenty bundles the same
//   T  A STANDING SUBSCRIPTION AND A SHARED SIGNALS EVENT (#2022): one
//      request finished at two nodes, each notifying and signalling at
//      once: one POST and one event; a node that has not heard sends
//      nothing; twenty the same; and the merge keeps `signalled`
//
// A NODE HERE is an instance with task rows of its own; the claims are in a
// table both share (`cluster_single_use_credentials.js`'s, with postgres's
// semantics). What a database does with two nodes' rows is the merge (A).
// ===========================================================================

delete process.env.CONFIG_FILE;

const persistence = require('../persistence/persistence');
const HttpStatus = require('../common/http_status');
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

// A response that records what was sent.
function response() {
  log.debug("Entering response().");
  const r = { code: 0, body: null, locals: {}, req: { headers: {} } };
  r.status = function (c) {
    r.code = c;
    return r;
  };
  r.type = function () {
    return r;
  };
  r.set = function () {
    return r;
  };
  r.setHeader = function () {
    return r;
  };
  r.send = function (b) {
    r.body = b;
    return r;
  };
  r.json = function (b) {
    r.body = b;
    return r;
  };
  log.debug("Leaving response().");
  return r;
}

async function sectionI(t) {
  log.debug("Entering sectionI().");
  const here = node();
  const there = node();
  const one = pending([here, there]);
  const bulk = [pending([here, there]), pending([here, there])];
  const approved = await here.ar.decideOnce(one, 'approve',
    { username: 'alice', door: 'portal' });
  const bulkApproved = await Promise.all(bulk.map(function (id) {
    return here.ar.decideOnce(id, 'approve',
                              { username: 'alice', door: 'portal' });
  }));
  there.ar.callersTask = function (_res, _caller, id) {
    return copyOf(there, id);
  };
  there.ar.callersBundle = function () {
    return { tasks: bulk.map(function (id) {
      return copyOf(there, id);
    }) };
  };
  there.ar.bundleOf = function () {
    return {};
  };
  there.ar.bundleBody = function () {
    return {};
  };
  const single = response();
  await there.ar.cancel(single, { name: 'azpep' }, one, {});
  const many = response();
  await there.ar.cancel(many, { name: 'azpep' }, 'arb_nodes', {});
  const merged = [one].concat(bulk).map(function (id) {
    return AccessRequests.mergeTasks(copyOf(here, id), copyOf(there, id))
      .status;
  });
  t.check(approved.ok && bulkApproved.every(function (a) {
    return a.ok;
  }) && single.code === 409 && copyOf(there, one).status === 'pending',
          'I1. a PEP\'s cancellation at a node that has not heard of an ' +
          'approval is refused 409', JSON.stringify([single.code]));
  t.check(many.code === 409 && bulk.every(function (id) {
    return copyOf(there, id).status === 'pending';
  }) && merged.every(function (s) {
    return s === 'approved';
  }), 'I2. and so is a bulk request\'s cancellation, item by item; every ' +
      'approval stands merged', JSON.stringify([many.code, merged]));
  log.debug("Leaving sectionI().");
}

async function sectionJ(t) {
  log.debug("Entering sectionJ().");
  const here = node();
  const there = node();
  const id = pending([here, there]);
  there.deps.index.set(AccessRequests.subjectKey('azalice'),
                       { tasks: [id] });
  const approved = await here.ar.decideOnce(id, 'approve',
    { username: 'alice', door: 'portal' });
  const ended = there.ar.forgetSubject('azalice');
  const merged = AccessRequests.mergeTasks(copyOf(here, id),
                                           copyOf(there, id));
  here.deps.tasks.set(id, merged);
  here.ar.recalled = function () {
    return { task: id };
  };
  const verdict = here.ar.verify({ id: merged.approval &&
                                       merged.approval.id }, {}, 'azpep',
                                 'todo-app');
  t.check(approved.ok && ended === 1 && merged.status === 'approved' &&
          merged.approval.revokedAt > 0 && merged.subjectForgottenAt > 0 &&
          !verdict.ok,
          'J1. a person deleted at one node while an approval is decided at ' +
          'the other: the merged approval is revoked and does not verify',
          JSON.stringify([merged.approval, verdict]));
  log.debug("Leaving sectionJ().");
}

async function sectionK(t) {
  log.debug("Entering sectionK().");
  const here = node();
  const there = node();
  const id = pending([here, there]);
  const callback = { url: 'https://pep.test/cb', events: ['approved',
    'expired'], attempts: 3, backoffS: 60 };
  [here, there].forEach(function (n) {
    n.deps.tasks.get(id).callback = callback;
  });
  const approved = await here.ar.decideOnce(id, 'approve',
    { username: 'alice', door: 'portal' });
  const expired = there.deps.tasks.get(id);
  expired.status = 'expired';
  expired.finishedAt = Math.floor(Date.now() / 1000);
  there.ar.ensureDelivery(expired);
  expired.callbackDelivery.state = 'delivered';
  expired.callbackDelivery.attempts = [{ at: 1, ok: true }];
  const merged = AccessRequests.mergeTasks(copyOf(here, id),
                                           copyOf(there, id));
  here.deps.tasks.set(id, merged);
  const owed = here.ar.deliveryOutstanding(merged);
  const fresh = here.ar.ensureDelivery(JSON.parse(JSON.stringify(merged)));
  t.check(approved.ok && merged.status === 'approved' && owed &&
          fresh.state === 'pending' && fresh.forStatus === 'approved' &&
          merged.otherDeliveries &&
          merged.otherDeliveries.expired.state === 'delivered',
          'K1. an expiry\'s delivered callback is not taken for the ' +
          'approval\'s: the approval\'s is still owed',
          JSON.stringify([owed, fresh, merged.otherDeliveries]));
  log.debug("Leaving sectionK().");
}

// A seeded generator, so a failure is the same failure next time.
function seeded(seed) {
  log.debug("Entering seeded().");
  let x = seed >>> 0;
  log.debug("Leaving seeded().");
  return function (n) {
    x = (x * 1103515245 + 12345) >>> 0;
    return (x >>> 8) % n;
  };
}

function sectionL(t) {
  log.debug("Entering sectionL().");
  const merge = AccessRequests.mergeTasks;
  const text = AccessRequests.canonical;
  const pick = seeded(1590);
  const statuses = ['pending', 'approved', 'denied', 'cancelled',
                    'expired'];
  const copy = function () {
    const status = statuses[pick(statuses.length)];
    const c = { id: 't', requester: 'p', status: status };
    if (status !== 'pending') {
      c.finishedAt = 5 + pick(2);
      if (pick(2)) {
        c.decidedOnce = true;
      }
      if (pick(2)) {
        c.decidedBy = ['a', 'b'][pick(2)];
      }
    }
    if (status === 'approved') {
      c.approval = { id: 'apr' + pick(2), approvedUntil: 100 };
      if (pick(2)) {
        // Before, at and after the deletions below.
        c.approval.revokedAt = 20 + pick(15);
      }
      if (pick(2)) {
        c.approval.state = 'jws-' + c.approval.id + '-' + pick(2);
      }
      if (pick(2)) {
        c.keepUntil = 1 + pick(2);
      }
    }
    if (pick(3) === 0) {
      c.subjectForgottenAt = 30 + pick(3);
    }
    if (status !== 'pending' && pick(2)) {
      c.callbackDelivery = { forStatus: status,
                             state: ['pending', 'delivered',
                                     'failed'][pick(3)],
                             attempts: new Array(pick(3)).fill(1) };
    }
    return c;
  };
  const failures = { assoc: 0, commute: 0, settled: 0 };
  for (let i = 0; i < 20000; i++) {
    const a = copy();
    const b = copy();
    const c = copy();
    if (text(merge(merge(a, b), c)) !== text(merge(a, merge(b, c)))) {
      failures.assoc += 1;
    }
    if (text(merge(a, b)) !== text(merge(b, a))) {
      failures.commute += 1;
    }
    const ab = merge(a, b);
    if (text(merge(ab, ab)) !== text(ab) ||
        text(merge(a, ab)) !== text(ab)) {
      failures.settled += 1;
    }
  }
  t.check(failures.assoc === 0 && failures.commute === 0 &&
          failures.settled === 0,
          'L1. twenty thousand triples of copies: the merge is associative, ' +
          'the same from either side, and settled after one',
          JSON.stringify(failures));
  log.debug("Leaving sectionL().");
}

async function sectionM(t) {
  log.debug("Entering sectionM().");
  const here = node();
  const there = node();
  const id = pending([here, there]);
  const decide = here.ar.decide;
  here.ar.decide = function () {
    throw new Error('the act threw');
  };
  let threw = false;
  try {
    await here.ar.decideOnce(id, 'deny', { username: 'bob', door: 'portal' });
  } catch (e) {
    threw = /the act threw/.test(String((e && e.message) || e));
  } finally {
    here.ar.decide = decide;
  }
  const after = await there.ar.decideOnce(id, 'approve',
    { username: 'alice', door: 'portal' });
  t.check(threw && after.ok && copyOf(there, id).status === 'approved',
          'M1. an act that threw gives the claim back: the request is ' +
          'decided at the other node', JSON.stringify(after));
  log.debug("Leaving sectionM().");
}

async function sectionN(t) {
  log.debug("Entering sectionN().");
  const writeScope = require('../persistence/write_scope');
  const here = node();
  const there = node();
  const id = pending([here, there]);
  let decided = null;
  let aborted = false;
  try {
    await writeScope.unit('authzen_nodes_rollback', async function () {
      decided = await here.ar.decideOnce(id, 'deny',
        { username: 'bob', door: 'portal' });
      throw new Error('the unit aborts');
    });
  } catch (e) {
    aborted = /the unit aborts/.test(String((e && e.message) || e));
  }
  await new Promise(function (resolve) {
    setImmediate(resolve);
  });
  const after = await there.ar.decideOnce(id, 'approve',
    { username: 'alice', door: 'portal' });
  t.check(decided && decided.ok && aborted && after.ok,
          'N1. a decision rolled back with its unit gives the claim back: ' +
          'the request is decided at the other node',
          JSON.stringify([decided, aborted, after]));
  log.debug("Leaving sectionN().");
}

function sectionO(t) {
  log.debug("Entering sectionO().");
  const realms = require('../common/realms');
  const handle = realms.handleFor('authzen.accessRequests') || {};
  const claimed = { id: 't', status: 'approved', finishedAt: 5,
                    decidedOnce: true, approval: { id: 'apr' } };
  const unclaimed = { id: 't', status: 'denied', finishedAt: 4 };
  const merged = typeof handle.mergeRow === 'function'
    ? handle.mergeRow(unclaimed, claimed) : null;
  const reversed = typeof handle.mergeRow === 'function'
    ? handle.mergeRow(claimed, unclaimed) : null;
  t.check(handle.mergeOnApply === true && merged && reversed &&
          merged.status === 'approved' && reversed.status === 'approved',
          'O1. the task store is declared with the merge, and merges what ' +
          'arrives into what is held', JSON.stringify({
            mergeOnApply: handle.mergeOnApply,
            merged: merged && merged.status }));
  log.debug("Leaving sectionO().");
}

async function sectionP(t) {
  log.debug("Entering sectionP().");
  const errorCodes = require('../common/error_codes');
  const { AuthzenApi } = require('../mgmt-api/authzen_api');
  const api = new AuthzenApi(Object.assign(AuthzenApi.defaultDeps(), {
    loadAdmin: function () {
      return {
        act: function () {
          return Promise.resolve(errorCodes.mark({ ok: false,
            errors: ['nothing was decided'] }, 'STS-AUTHZEN-0161'));
        }
      };
    }
  }));
  const rows = api.buildRoutes();
  const action = rows.find(function (r) {
    return /:action$/.test(String(r.path || r.route || ''));
  });
  const res = response();
  await action.handler({ params: { action: 'deny-access-request' },
                         body: {}, headers: {}, query: {},
                         adminApiCaller: { name: 'carol', roles: [],
                           realm: require('../common/realms')
                             .currentId() } },
                       res);
  const { PortalAccessRequests } =
    require('../portal/portal_access_requests');
  const portal = Object.create(PortalAccessRequests.prototype);
  portal.deps = { log: log, accessRequests: function () {
    return { decideOnce: function () {
      return Promise.resolve(errorCodes.mark({ ok: false,
        errors: ['nothing was decided'] }, 'STS-AUTHZEN-0161'));
    } };
  } };
  let portalStatus = 0;
  const ctx = { errorCodes: errorCodes,
                refuse: function (_res, status) {
                  portalStatus = status;
                  return null;
                } };
  await portal.decide(ctx, response(), { username: 'alice' },
                      { request: 'tsk_x', action: 'deny' });
  t.check(res.code === 503 && portalStatus === 503,
          'P1. a claim store that cannot be asked is answered 503 at ' +
          '/admin-api and at the portal', JSON.stringify([res.code,
                                                          portalStatus]));
  log.debug("Leaving sectionP().");
}

function sectionQ(t) {
  log.debug("Entering sectionQ().");
  const merge = AccessRequests.mergeTasks;
  const approved = function (fields, approval) {
    return Object.assign({ id: 't', requester: 'p', status: 'approved',
                           finishedAt: 5, decidedOnce: true,
                           approval: Object.assign({ id: 'apr',
                             approvedUntil: 100 }, approval || {}) },
                         fields || {});
  };
  // R9: the signed approval written after the approval (keys in the HSM).
  const signed = approved({ keepUntil: 1 }, { state: 'eyJ.signed.jws' });
  const unsigned = approved({ keepUntil: 2 });
  const third = approved({ keepUntil: 3 });
  const kept = [merge(signed, unsigned), merge(unsigned, signed),
                merge(merge(unsigned, third), signed),
                merge(unsigned, merge(third, signed))].map(function (m) {
    return m.approval.state;
  });
  t.check(kept.every(function (one) {
    return one === 'eyJ.signed.jws';
  }), 'Q1. the signed approval is kept whichever copy of the approval ' +
      'stands (R9)', JSON.stringify(kept));
  // MA: the earliest deletion; MB: the earliest revocation.
  const early = approved({ subjectForgottenAt: 30 });
  const late = approved({ subjectForgottenAt: 40 });
  const deleted = [merge(early, late), merge(late, early)].map(function (m) {
    return [m.subjectForgottenAt, m.approval.revokedAt];
  });
  const first = approved({}, { revokedAt: 20 });
  const second = approved({}, { revokedAt: 25 });
  const revoked = [merge(first, second), merge(second, first)]
    .map(function (m) {
      return m.approval.revokedAt;
    });
  t.check(JSON.stringify(deleted) === '[[30,30],[30,30]]' &&
          JSON.stringify(revoked) === '[20,20]',
          'Q2. the earliest deletion and the earliest revocation stand, ' +
          'either order', JSON.stringify([deleted, revoked]));
  log.debug("Leaving sectionQ().");
}

async function sectionR(t) {
  log.debug("Entering sectionR().");
  const { AuthzenSurface } = require('../authzen/authzen');
  const thrown = new Error('the cancellation threw');
  const ar = {
    REQUESTS_PATH: '/access/v1/requests',
    enabled: function () {
      return true;
    },
    problem: function () {
      return undefined;
    },
    cancel: function () {
      return Promise.reject(thrown);
    }
  };
  const surface = new AuthzenSurface(Object.assign(
    AuthzenSurface.defaultDeps(), { accessRequests: Object.assign(
      Object.create(AuthzenSurface.defaultDeps().accessRequests), ar) }));
  surface.requestId = function () {
    return 'r';
  };
  surface.offCheck = function () {
    return false;
  };
  surface.admit = function () {
    return { name: 'azpep' };
  };
  const routes = [];
  const app = new Proxy({}, {
    get: function (_target, method) {
      return function (path) {
        routes.push({ method: String(method), path: String(path),
                      handlers: Array.prototype.slice.call(arguments, 1) });
        return app;
      };
    }
  });
  surface.registerRoutes(app);
  const route = routes.find(function (r) {
    return r.method === 'post' && /\/:id\/cancel$/.test(r.path);
  });
  let passed = null;
  if (route) {
    const handler = route.handlers[route.handlers.length - 1];
    await handler({ method: 'POST', params: { id: 'tsk_x' }, headers: {},
                    body: '' }, response(), function (e) {
      passed = e;
    });
  }
  t.check(!!route && passed === thrown,
          'R1. a cancellation that throws reaches Express\'s error path ' +
          '(next(e)) rather than leaving the request unanswered',
          String(route && route.path) + ' ' + String(passed));
  log.debug("Leaving sectionR().");
}

// A bundle of two items at both nodes, the first carrying the callback.
function bundle(nodes) {
  log.debug("Entering bundle().");
  serial += 1;
  const id = 'arb_nodes_' + serial + '_' + process.pid;
  const items = [pending(nodes), pending(nodes)];
  const now = Math.floor(Date.now() / 1000);
  nodes.forEach(function (n) {
    n.deps.index.set('bundle:' +
      require('../common/crypto').credentialDigest(id),
      { id: id, tasks: items, until: now + HOUR_S, requester: 'azpep' });
    items.forEach(function (one, i) {
      const row = n.deps.tasks.get(one);
      row.bundle = id;
      row.position = i;
      if (i === 0) {
        row.bundleCallback = { bundle: id, url: 'https://pep.test/cb',
                               events: ['partial', 'approved'],
                               attempts: 3, backoffS: 60 };
      }
    });
  });
  log.debug("Leaving bundle().");
  return { id: id, items: items };
}

// Every POST either node makes, counted by bundle.
function counting(nodes, sent) {
  log.debug("Entering counting().");
  nodes.forEach(function (n) {
    n.ar.sendCallback = function (row, isBundle, event) {
      const key = String((row.bundleCallback || {}).bundle) + '#' + event;
      sent[key] = (sent[key] || 0) + (isBundle ? 1 : 0);
      return new Promise(function (ok) {
        setTimeout(function () {
          ok({ ok: true, status: HttpStatus.NO_CONTENT, kind: '',
               why: '' });
        }, 5);
      });
    };
  });
  log.debug("Leaving counting().");
}

// The other item finished at each node, as it would arrive there.
function finishedBoth(nodes, b) {
  log.debug("Entering finishedBoth().");
  const now = Math.floor(Date.now() / 1000);
  nodes.forEach(function (n) {
    const first = n.deps.tasks.get(b.items[0]);
    const second = n.deps.tasks.get(b.items[1]);
    first.status = 'approved';
    second.status = 'denied';
    first.finishedAt = now;
    second.finishedAt = now;
  });
  log.debug("Leaving finishedBoth().");
}

async function sectionS(t) {
  log.debug("Entering sectionS().");
  const here = node();
  const there = node();
  const sent = {};
  counting([here, there], sent);
  const b = bundle([here, there]);
  const early = await here.ar.notify(copyOf(here, b.items[0]), true);
  finishedBoth([here, there], b);
  const both = await Promise.all([
    here.ar.notify(copyOf(here, b.items[0]), true),
    there.ar.notify(copyOf(there, b.items[0]), true)]);
  t.check(early === false && sent[b.id + '#partial'] === 1 &&
          both.filter(Boolean).length === 1 &&
          !sent[b.id + '#pending'],
          'S1. nothing is sent while an item is pending; two nodes ' +
          'notifying the finished bundle at once POST once',
          JSON.stringify([early, both, sent]));
  const later = node();
  counting([later], sent);
  const c = bundle([here, later]);
  finishedBoth([here, later], c);
  const first = await here.ar.notify(copyOf(here, c.items[0]), true);
  const second = await later.ar.notify(copyOf(later, c.items[0]), true);
  const merged = AccessRequests.mergeTasks(copyOf(here, c.items[0]),
                                           copyOf(later, c.items[0]));
  t.check(first === true && second === false &&
          sent[c.id + '#partial'] === 1 &&
          merged.bundleDeliveries.partial.state === 'delivered',
          'S2. a node that has not heard of the delivery sends nothing ' +
          'after it (the claim), and the merge keeps the delivered one',
          JSON.stringify([first, second, sent[c.id + '#partial'],
                          merged.bundleDeliveries]));
  const many = [];
  for (let i = 0; i < 20; i += 1) {
    many.push(bundle([here, there]));
  }
  many.forEach(function (one) {
    finishedBoth([here, there], one);
  });
  await Promise.all(many.map(function (one) {
    return Promise.all([
      here.ar.notify(copyOf(here, one.items[0]), true),
      there.ar.notify(copyOf(there, one.items[0]), true)]);
  }));
  const wrong = many.filter(function (one) {
    return sent[one.id + '#partial'] !== 1;
  });
  t.check(wrong.length === 0, 'S3. twenty bundles, each notified at two ' +
          'nodes at once: one POST each', JSON.stringify(wrong));
  log.debug("Leaving sectionS().");
}

// A node whose application requests go to a stubbed Shared Signals relay
// and a counted callback, as `authzen.accessRequestSignals` and a
// standing subscription would send them.
function subscribing(nodes, sent) {
  log.debug("Entering subscribing().");
  nodes.forEach(function (n) {
    n.ar.signalsOn = function () {
      return true;
    };
    n.ar.callbackCaller = function () {
      return { kind: 'application', name: 'todo-app' };
    };
    n.deps.loadSignals = function () {
      return { accessRequestFinished: function (notice) {
        const key = 'signal#' + notice.taskId + '#' + notice.status;
        sent[key] = (sent[key] || 0) + 1;
        return Promise.resolve(1);
      } };
    };
    n.ar.sendCallback = function (row, isBundle, event) {
      const key = 'post#' + row.id + '#' + event;
      sent[key] = (sent[key] || 0) + (isBundle ? 0 : 1);
      return new Promise(function (ok) {
        setTimeout(function () {
          ok({ ok: true, status: HttpStatus.NO_CONTENT, kind: '',
               why: '' });
        }, 5);
      });
    };
  });
  log.debug("Leaving subscribing().");
}

// A pending application request with a standing subscription, finished
// (denied) at each node given.
function standing(nodes) {
  log.debug("Entering standing().");
  const id = pending(nodes);
  const now = Math.floor(Date.now() / 1000);
  nodes.forEach(function (n) {
    const row = n.deps.tasks.get(id);
    row.requesterKind = 'application';
    row.callback = { endpoint: 'https://pep.test/standing', attempts: 3,
                     backoffS: 60, standing: true,
                     events: ['approved', 'denied', 'expired', 'cancelled',
                              'failed'] };
    row.status = 'denied';
    row.finishedAt = now;
    row.keepUntil = now + HOUR_S;
  });
  log.debug("Leaving standing().");
  return id;
}

async function sectionT(t) {
  log.debug("Entering sectionT().");
  const here = node();
  const there = node();
  const sent = {};
  subscribing([here, there], sent);
  const one = standing([here, there]);
  const both = await Promise.all([
    here.ar.notify(copyOf(here, one)), there.ar.notify(copyOf(there, one)),
    here.ar.signal(copyOf(here, one)), there.ar.signal(copyOf(there, one))]);
  t.check(sent['post#' + one + '#denied'] === 1 &&
          sent['signal#' + one + '#denied'] === 1 &&
          both.slice(2).filter(Boolean).length === 1,
          'T1. a request finished at two nodes, each notifying and ' +
          'signalling at once: one POST to the standing subscription and ' +
          'one Shared Signals event', JSON.stringify([both, sent]));
  const later = node();
  subscribing([later], sent);
  const two = standing([here, later]);
  await here.ar.notify(copyOf(here, two));
  await here.ar.signal(copyOf(here, two));
  const lateNotify = await later.ar.notify(copyOf(later, two));
  const lateSignal = await later.ar.signal(copyOf(later, two));
  const merged = AccessRequests.mergeTasks(copyOf(here, two),
                                           { id: two, status: 'denied',
                                             finishedAt: 1 });
  t.check(lateNotify === false && lateSignal === false &&
          sent['post#' + two + '#denied'] === 1 &&
          sent['signal#' + two + '#denied'] === 1 &&
          merged.signalled && merged.signalled.denied === true,
          'T2. a node that has not heard of either sends neither (the ' +
          'claims), and the merge keeps signalled',
          JSON.stringify([lateNotify, lateSignal, merged.signalled]));
  const many = [];
  for (let i = 0; i < 20; i += 1) {
    many.push(standing([here, there]));
  }
  await Promise.all(many.map(function (id) {
    return Promise.all([
      here.ar.notify(copyOf(here, id)), there.ar.notify(copyOf(there, id)),
      here.ar.signal(copyOf(here, id)), there.ar.signal(copyOf(there, id))]);
  }));
  const wrong = many.filter(function (id) {
    return sent['post#' + id + '#denied'] !== 1 ||
           sent['signal#' + id + '#denied'] !== 1;
  });
  t.check(wrong.length === 0, 'T3. twenty requests, each notified and ' +
          'signalled at two nodes at once: one POST and one event each',
          JSON.stringify(wrong));
  log.debug("Leaving sectionT().");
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
    await sectionI(t);
    await sectionJ(t);
    await sectionK(t);
    sectionL(t);
    await sectionM(t);
    await sectionN(t);
    sectionO(t);
    await sectionP(t);
    sectionQ(t);
    await sectionR(t);
    await sectionS(t);
    await sectionT(t);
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
            'approval, a revocation, a PEP\'s cancellation, a deleted ' +
            'person, a callback of another status, an associative merge, ' +
            'a throw, a rollback, the store\'s wiring, the 503s, and ' +
            'twenty at once (#1590); a bulk request\'s callback sent ' +
            'once from two nodes, and a standing subscription\'s POST ' +
            'and a Shared Signals event once from two nodes (#2022)',
  run: run
};
