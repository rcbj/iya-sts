// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: dual_control_one_decision.js
//
// ===========================================================================
// A HELD ADMINISTRATOR ACT IS DECIDED ONCE, WHOEVER DECIDES IT AND WHERE
// (#1590, two-person approval #2166).
//
// On two nodes over one PostgreSQL an act was run twice when it was approved
// at both at once, and run while its requester was told it was withdrawn.
//
//   A  two decisions at once at two nodes, every pair of them, and the same
//      approver twice: one is taken, the other is 409 and says how it was
//      decided, the act runs at most once and the record says what happened
//   B  expiry is one of the deciders
//   C  an approval that is rolled back: what the act changed is undone, the
//      record says so, and it cannot be approved again
//   D  a refusal or withdrawal that is rolled back can be made again
//   E  a node that stops halfway through an act
//   F  a claim store that cannot be asked, and an approval it cannot save:
//      503, and nothing runs
//   G  an act that fails is undone and the record of it stands; one that is
//      refused keeps what it wrote
//   H  acts held at two nodes at once are both pending
//
// A NODE HERE is an instance with rows of its own; `sync()` is replication,
// and the claims are in a table both share
// (`cluster_single_use_credentials.js`'s, with postgres's semantics).
// ===========================================================================

delete process.env.CONFIG_FILE;

const HttpStatus = require('../common/http_status');
const persistence = require('../persistence/persistence');
const scope = require('../persistence/write_scope');
const claims = require('../cluster/cluster_claims');
const { DualControl } = require('../admin-core/dual_control');

const log = require('bunyan').createLogger({
  name: 'dual_control_one_decision',
  level: process.env.LOG_LEVEL || 'info' });

const ALICE = { kind: 'person', name: 'alice', roles: ['ADMIN_WRITE'] };
const BOB = { kind: 'person', name: 'bob', roles: ['ADMIN_WRITE'] };
const CAROL = { kind: 'person', name: 'carol', roles: ['ADMIN_WRITE'] };
const HOUR = 3600 * 1000;

// What an act in these tests changes: a row of a store an operation's
// rollback undoes, which is every persisted one.
const changed = DualControl.defaultDeps().requests;

// The clock every node reads, moved by the tests of the deadline.
let ahead = 0;

// The starts of the test nodes that have stopped.
const down = new Set();
let starts = 0;

// One node. `audited` is what it recorded; `other.rows` is merged by sync().
function node(over) {
  log.debug("Entering node().");
  const rows = new Map();
  const audited = [];
  const start = 'start-' + (++starts);
  const deps = Object.assign(DualControl.defaultDeps(), {
    runner: function () { return { node: '', start: start }; },
    runnerAlive: function (runner) {
      return runner && runner.start ? !down.has(runner.start) : null;
    },
    requests: rows,
    now: function () { return Date.now() + ahead; },
    audit: { audit: function (row) { audited.push(row); } },
    loadRbac: function () {
      return { rosterFor: function () {
        return { members: [{ username: 'alice' }, { username: 'bob' },
                           { username: 'carol' }] };
      } };
    },
    loadRolePermissions: function () {
      return { effectiveRoles: function () {
        return { roles: ['ADMIN_WRITE'] };
      } };
    }
  }, over);
  const out = { dc: new DualControl(deps), rows: deps.requests,
                audited: audited, start: start };
  // Catching up is what a decision that came second does to read the first.
  if (!over || !over.loadPersistence) {
    deps.loadPersistence = function () {
      return Object.assign({}, persistence, { syncNow: function () {
        (out.peers || []).forEach(function (peer) { sync(peer, out); });
        return Promise.resolve({ caughtUp: true });
      } });
    };
  }
  log.debug("Leaving node().");
  return out;
}

function pair() {
  log.debug("Entering pair().");
  const a = node();
  const b = node();
  a.peers = [b];
  b.peers = [a];
  log.debug("Leaving pair().");
  return [a, b];
}

// Replication, for rows written once each: a decided row replaces one that is
// pending, as the change log's later row does.
function sync(from, to) {
  log.debug("Entering sync().");
  from.rows.forEach(function (row, id) {
    const there = to.rows.get(id);
    if (!there || there.status === 'pending' || there.status === 'approved') {
      to.rows.set(id, row);
    }
  });
  log.debug("Leaving sync().");
}

function hold(at) {
  log.debug("Entering hold().");
  const held = at.dc.hold({ row: at.dc.rowOf('rotateKek'),
    operationId: 'rotateKek', route: '/admin-api/encryption/:action',
    action: 'rotate-kek', body: {}, caller: ALICE,
    authority: 'ADMIN_WRITE' });
  log.debug("Leaving hold().");
  return held.request.id;
}

// A decision, and the act it runs: `ran` collects one line per run.
function decider(verb, who, ran, answer) {
  log.debug("Entering decider(). " + verb);
  log.debug("Leaving decider().");
  return function (at, id) {
    if (verb === 'approve') {
      return at.dc.approve(id, who, async function () {
        ran.push(who.name);
        changed.set('act', { by: who.name });
        await settle();
        return answer || { status: HttpStatus.OK, body: { ok: true } };
      });
    }
    if (verb === 'expire') {
      return at.dc.sweep();
    }
    return at.dc[verb](id, who, '');
  };
}

// A few turns, for a claim given back on a later one.
async function settle() {
  log.debug("Entering settle().");
  for (let i = 0; i < 6; i += 1) {
    await new Promise(function (resolve) { setImmediate(resolve); });
  }
  log.debug("Leaving settle().");
}

// `fn` in an operation that ends as `how`.
async function within(how, fn) {
  log.debug("Entering within(). " + how);
  const unit = scope.begin('dual_control_one_decision', null);
  const out = await scope.run(unit, fn);
  scope.end(unit, how, 'the test');
  await settle();
  log.debug("Leaving within().");
  return out;
}

// An instance over the service's own store, whose rows a rollback undoes.
function real(over) {
  log.debug("Entering real().");
  log.debug("Leaving real().");
  return node(Object.assign({
    requests: DualControl.defaultDeps().requests }, over));
}

async function raceAll(t) {
  log.debug("Entering raceAll().");
  const cases = [
    ['approve', BOB, 'approve', CAROL], ['approve', BOB, 'approve', BOB],
    ['approve', BOB, 'refuse', CAROL], ['approve', BOB, 'withdraw', ALICE],
    ['refuse', BOB, 'approve', CAROL], ['withdraw', ALICE, 'approve', BOB],
    ['refuse', BOB, 'withdraw', ALICE]
  ];
  const RESTS = { approve: 'done', refuse: 'refused', withdraw: 'withdrawn' };
  for (const c of cases) {
    for (const oneNode of [false, true]) {
      const [a, b] = pair();
      const at = oneNode ? a : b;
      const id = hold(a);
      sync(a, b);
      const ran = [];
      const out = await Promise.all([
        decider(c[0], c[1], ran)(a, id), decider(c[2], c[3], ran)(at, id)]);
      sync(a, b);
      sync(b, a);
      const winner = out[0].ok ? 0 : 1;
      const lost = out[1 - winner];
      const verb = c[winner * 2];
      const rest = a.dc.get(id);
      t.check(out[winner].ok === true && lost.ok === false &&
              lost.status === HttpStatus.CONFLICT &&
              lost.errorCode === 'STS-ADMIN-0978' &&
              lost.errors[0].indexOf('already ' +
                (verb === 'approve' ? 'approved'
                  : RESTS[verb]) + ' by ' + c[winner * 2 + 1].name) >= 0 &&
              ran.length === (verb === 'approve' ? 1 : 0) &&
              rest.status === RESTS[verb] &&
              b.dc.get(id).status === RESTS[verb],
              'A. ' + c[0] + ' by ' + c[1].name + ' and ' + c[2] + ' by ' +
              c[3].name + ' at once ' + (oneNode ? 'on one node'
                : 'on two nodes') + ': one is taken, the other is told 409 ' +
              'and how it was decided, and the record is what happened',
              JSON.stringify({ out: out, ran: ran, rest: rest.status }));
    }
  }
  log.debug("Leaving raceAll().");
}

async function expiry(t) {
  log.debug("Entering expiry().");
  // Somebody is approving it when the job comes to expire it.
  const [a, b] = pair();
  const id = hold(a);
  sync(a, b);
  const ran = [];
  let job = null;
  const approved = await a.dc.approve(id, BOB, async function () {
    ran.push('bob');
    ahead = 24 * HOUR + 60000;
    job = await b.dc.sweep();
    ahead = 0;
    return { status: HttpStatus.OK, body: { ok: true } };
  });
  sync(a, b);
  t.check(approved.ok && ran.length === 1 && job.summary === '' &&
          b.dc.get(id).status === 'done',
          'B1. an act being approved when its deadline passes is left to its ' +
          'approver: it is done, and never expired', JSON.stringify(job));
  // The job ended it first, at a node the approver has not heard from.
  const second = hold(a);
  sync(a, b);
  ahead = 25 * HOUR;
  await b.dc.sweep();
  ahead = 0;
  const late = await decider('approve', BOB, ran)(a, second);
  t.check(late.status === HttpStatus.CONFLICT &&
          late.errorCode === 'STS-ADMIN-0974' && ran.length === 1,
          'B2. one the job expired at another node cannot be approved',
          JSON.stringify(late));
  // A reader past the deadline is told, and changes nothing.
  const third = hold(a);
  ahead = 25 * HOUR;
  const seen = a.dc.get(third).status + ' ' + a.rows.get(third).status;
  ahead = 0;
  t.equal(seen, 'expired pending',
          'B3. a read past the deadline answers expired and writes nothing');
  log.debug("Leaving expiry().");
}

async function rollbacks(t) {
  log.debug("Entering rollbacks().");
  const n = real();
  const ran = [];
  const id = hold(n);
  changed.delete('act');
  await within('abort', function () {
    return decider('approve', BOB, ran)(n, id);
  });
  const row = n.dc.get(id);
  const again = await within('commit', function () {
    return decider('approve', CAROL, ran)(n, id);
  });
  t.check(ran.length === 1 && changed.get('act') === undefined &&
          row.status === 'failed' && /undone/.test(row.reason) &&
          n.audited.some(function (one) {
            return one.errorCode === 'STS-ADMIN-0986';
          }) && !n.audited.some(function (one) {
            return one.action === 'admin.dual-control.approved';
          }) && again.status === HttpStatus.CONFLICT,
          'C. an approval rolled back after the act ran: what it changed is ' +
          'undone, the record and the audit log say so and nothing says it ' +
          'ran, and it cannot be approved again',
          JSON.stringify({ row: row, again: again, ran: ran }));
  for (const [verb, who, rest] of [['refuse', BOB, 'refused'],
                                   ['withdraw', ALICE, 'withdrawn']]) {
    const one = hold(n);
    await within('abort', function () { return n.dc[verb](one, who, ''); });
    const between = n.dc.get(one).status;
    const made = await within('commit', function () {
      return n.dc[verb](one, who, '');
    });
    t.equal([between, made.ok, n.dc.get(one).status].join(' '),
            'pending true ' + rest,
            'D. a request to ' + verb + ' that is rolled back leaves the act ' +
            'pending, and can be made again');
  }
  log.debug("Leaving rollbacks().");
}

async function stopped(t) {
  log.debug("Entering stopped().");
  const [a, b] = pair();
  const id = hold(a);
  sync(a, b);
  // The node that approved it never comes back from the act.
  let begun = null;
  const started = new Promise(function (resolve) { begun = resolve; });
  a.dc.approve(id, BOB, function () {
    begun();
    return new Promise(function () {});
  });
  await started;
  sync(a, b);
  down.add(a.start);
  const during = b.dc.get(id).status;
  const other = await decider('approve', CAROL, [])(b, id);
  await b.dc.sweep();
  const young = b.dc.get(id).status;
  ahead = HOUR;
  await b.dc.sweep();
  ahead = 0;
  const ended = b.dc.get(id);
  const ran = [];
  const after = await decider('approve', CAROL, ran)(b, id);
  t.check(during === 'approved' && other.status === HttpStatus.CONFLICT &&
          /approved by bob and is being run/.test(other.errors[0]) &&
          young === 'approved' && ended.status === 'failed' &&
          ended.decidedBy === 'bob' && /not known/.test(ended.reason) &&
          after.status === HttpStatus.CONFLICT && ran.length === 0,
          'E1. a node that stops while the act runs: the record says it was ' +
          'approved, then that the outcome is not known, and nobody can ' +
          'approve it again', JSON.stringify({ during: during, other: other,
            young: young, ended: ended, after: after }));
  // It stopped after its claim and before the approval was recorded.
  const lost = hold(b);
  await b.dc.take(b.rows.get(lost), 'approve');
  ahead = 24 * HOUR + 60000;
  await b.dc.sweep();
  const waiting = b.rows.get(lost).status;
  ahead = 25 * HOUR;
  await b.dc.sweep();
  ahead = 0;
  t.equal(waiting + ' ' + b.rows.get(lost).status, 'pending expired',
          'E2. one whose decider stopped before recording anything expires, ' +
          'once no decider can still be at work');
  log.debug("Leaving stopped().");
}

async function unavailable(t, shared) {
  log.debug("Entering unavailable().");
  const [a] = pair();
  const ran = [];
  for (const [verb, who] of [['approve', BOB], ['refuse', BOB],
                             ['withdraw', ALICE]]) {
    const id = hold(a);
    shared.failing = true;
    const out = await decider(verb, who, ran)(a, id);
    shared.failing = false;
    t.check(out.status === HttpStatus.SERVICE_UNAVAILABLE &&
            out.errorCode === 'STS-ADMIN-0984' && ran.length === 0 &&
            a.dc.get(id).status === 'pending',
            'F1. ' + verb + ' while the claim store cannot be asked is 503, ' +
            'and nothing is decided or run', JSON.stringify(out));
  }
  let broken = true;
  const n = node({ loadPersistence: function () {
    return { writeGeneration: function () { return {}; },
             syncNow: function () { return Promise.resolve(); },
             commitThrough: function () {
               const out = broken ? [{ error: 'connection refused' }] : [];
               broken = false;
               return Promise.resolve(out);
             } };
  } });
  const id = hold(n);
  const out = await decider('approve', BOB, ran)(n, id);
  const between = n.dc.get(id).status + ' ' + ran.length;
  const again = await decider('approve', BOB, ran)(n, id);
  t.check(out.status === HttpStatus.SERVICE_UNAVAILABLE &&
          between === 'pending 0' && again.ok && ran.length === 1,
          'F2. an approval that cannot be saved runs nothing, and can be ' +
          'made again', JSON.stringify({ out: out, between: between,
                                         again: again }));
  // Its save fails, and so does putting the request back.
  let failures = 2;
  const m = node({ loadPersistence: function () {
    return { writeGeneration: function () { return {}; },
             syncNow: function () { return Promise.resolve(); },
             commitThrough: function () {
               const out = failures > 0 ? [{ error: 'connection refused' }]
                 : [];
               failures -= 1;
               return Promise.resolve(out);
             } };
  } });
  const twice = hold(m);
  const ranBefore = ran.length;
  const refused = await decider('approve', BOB, ran)(m, twice);
  const next = await decider('approve', CAROL, ran)(m, twice);
  t.check(refused.status === HttpStatus.SERVICE_UNAVAILABLE &&
          refused.errorCode === 'STS-ADMIN-0984' &&
          /could not be taken back/.test(refused.errors[0]) &&
          !/try again/i.test(refused.errors[0]) && next.ok &&
          ran.length === ranBefore + 1,
          'F3. an approval whose save and undo both fail says so rather ' +
          'than "try again", runs nothing, and leaves the request free to ' +
          'decide', JSON.stringify({ refused: refused, next: next }));
  log.debug("Leaving unavailable().");
}

// An act past the approval's time limit: the replay's answer at the limit,
// and the one the act gives when it ends.
async function slow(t) {
  log.debug("Entering slow().");
  for (const [late, rest] of [[HttpStatus.OK, 'done'],
                              [HttpStatus.INTERNAL_SERVER_ERROR, 'failed']]) {
    const [a, b] = pair();
    const id = hold(a);
    sync(a, b);
    changed.delete('early');
    changed.delete('late');
    let end = null;
    const finished = new Promise(function (resolve) { end = resolve; });
    const out = await within('commit', function () {
      return a.dc.approve(id, BOB, async function () {
        changed.set('early', { by: 'bob' });
        return { status: 0, body: null, timedOut: true, finished: finished };
      });
    });
    sync(a, b);
    const during = a.dc.get(id).status;
    const other = await decider('approve', CAROL, [])(b, id);
    changed.set('late', { by: 'bob' });
    end({ status: late, body: { ok: late === HttpStatus.OK } });
    await settle();
    const ended = a.dc.get(id);
    const said = a.audited.filter(function (one) {
      return one.action === 'admin.dual-control.approved';
    });
    t.check(out.status === HttpStatus.ACCEPTED &&
            out.errorCode === 'STS-ADMIN-0987' && during === 'approved' &&
            other.status === HttpStatus.CONFLICT &&
            !!changed.get('early') && !!changed.get('late') &&
            ended.status === rest && said.length === 1 &&
            /after 120 seconds/.test(said[0].summary) &&
            (late === HttpStatus.OK || /not undone/.test(ended.reason)),
            'I. an act still running at the time limit: answered 202, ' +
            'nothing it wrote undone, nobody can approve it meanwhile, and ' +
            'its end recorded as ' + rest,
            JSON.stringify({ out: out, ended: ended, said: said }));
  }
  log.debug("Leaving slow().");
}

// A slow act on a node that is alive, past the job's fifteen minutes.
async function runningLong(t) {
  log.debug("Entering runningLong().");
  const [a, b] = pair();
  const id = hold(a);
  sync(a, b);
  let end = null;
  const finished = new Promise(function (resolve) { end = resolve; });
  await within('commit', function () {
    return a.dc.approve(id, BOB, async function () {
      return { status: 0, body: null, timedOut: true, finished: finished };
    });
  });
  sync(a, b);
  ahead = HOUR;
  await b.dc.sweep();
  const left = b.dc.get(id).status;
  ahead = 25 * HOUR;
  await b.dc.sweep();
  ahead = 0;
  const ended = b.dc.get(id);
  t.check(left === 'approved' && ended.status === 'failed' &&
          /may still be running/.test(ended.reason),
          'K1. the job leaves an act running on a node that is alive, and ' +
          'past a day ends it as may still be running, never as stopped',
          JSON.stringify({ left: left, ended: ended }));
  // The act ends after the job ended its request.
  sync(b, a);
  end({ status: HttpStatus.OK, body: { ok: true } });
  await settle();
  const said = a.audited.filter(function (one) {
    return one.action === 'admin.dual-control.approved';
  });
  t.check(a.dc.get(id).status === 'failed' && said.length === 1 &&
          /after the request had been ended as failed/.test(said[0].summary),
          'K2. an act that ends after its request was ended leaves the ' +
          'record as it is, and says how it ended in the audit log only',
          JSON.stringify({ row: a.dc.get(id), said: said }));
  log.debug("Leaving runningLong().");
}

// An act past the time limit, and then the approval's own save fails.
async function slowRolledBack(t) {
  log.debug("Entering slowRolledBack().");
  const n = real();
  const id = hold(n);
  let end = null;
  const finished = new Promise(function (resolve) { end = resolve; });
  await within('abort', function () {
    return n.dc.approve(id, BOB, async function () {
      return { status: 0, body: null, timedOut: true, finished: finished };
    });
  });
  const row = n.dc.get(id);
  end({ status: HttpStatus.OK, body: { ok: true } });
  await settle();
  const after = n.dc.get(id);
  t.check(row.status === 'failed' && /not known/.test(row.reason) &&
          !/undone/.test(row.reason) && after.status === 'failed' &&
          after.reason === row.reason,
          'L. an approval rolled back while its act was still running says ' +
          'the outcome is not known, not undone, and stays so when the act ' +
          'ends', JSON.stringify({ row: row, after: after }));
  log.debug("Leaving slowRolledBack().");
}

// The claim is held, the winner reads as decided, and the row still reads
// pending here: its decision has not arrived.
async function unarrived(t) {
  log.debug("Entering unarrived().");
  const [a] = pair();
  const id = hold(a);
  await a.dc.take(a.rows.get(id), 'approve');
  a.dc.winnerOf = function () {
    return Promise.resolve({ status: 'done' });
  };
  const ran = [];
  const out = await decider('approve', BOB, ran)(a, id);
  t.check(out.status === HttpStatus.CONFLICT &&
          out.errorCode === 'STS-ADMIN-0983' && ran.length === 0,
          'J. a decision that came second while the first has not arrived ' +
          'is 409, never a 500', JSON.stringify(out));
  log.debug("Leaving unarrived().");
}

async function outcomes(t) {
  log.debug("Entering outcomes().");
  const n = real();
  for (const [status, kept] of [[HttpStatus.INTERNAL_SERVER_ERROR, false],
                                [HttpStatus.BAD_REQUEST, true]]) {
    changed.delete('act');
    const id = hold(n);
    const ran = [];
    const out = await within('commit', function () {
      return decider('approve', BOB, ran, { status: status,
        body: { ok: false, errors: ['no'] } })(n, id);
    });
    const said = n.audited.filter(function (one) {
      return one.target === id &&
        one.action === 'admin.dual-control.approved';
    }).map(function (one) { return one.errorCode + ' ' + one.summary; });
    const code = kept ? 'STS-ADMIN-0980' : 'STS-ADMIN-0988';
    t.check(out.ok === false && out.approval.status === 'failed' &&
            n.dc.get(id).status === 'failed' &&
            !!changed.get('act') === kept && said.length === 1 &&
            said[0].indexOf(code) === 0 &&
            (kept ? /refused when it ran/ : /failed when it ran, and what it changed was undone/)
              .test(said[0] + ' ' + n.dc.get(id).reason),
            'G. an act answered ' + status + ': recorded as failed, and ' +
            'what it wrote is ' + (kept ? 'kept, and the record says refused'
                                        : 'undone, and the record says so'),
            JSON.stringify({ out: out, said: said }));
  }
  log.debug("Leaving outcomes().");
}

async function listed(t) {
  log.debug("Entering listed().");
  const [a, b] = pair();
  const first = hold(a);
  const second = hold(b);
  sync(a, b);
  sync(b, a);
  await b.dc.refuse(second, BOB, '');
  const third = hold(a);
  sync(b, a);
  const pending = a.dc.list().filter(function (one) {
    return one.status === 'pending';
  }).map(function (one) { return one.id; }).sort();
  t.check(JSON.stringify(pending) === JSON.stringify([first, third].sort()) &&
          a.dc.state().pending === 2,
          'H. acts held at two nodes while another is decided are all ' +
          'counted, and the decided one is not', JSON.stringify(pending));
  log.debug("Leaving listed().");
}

async function run(t) {
  log.debug("Entering run().");
  const shared = require('./cluster_single_use_credentials').sharedStore();
  const clusterStore = persistence.clusterStore;
  persistence.clusterStore = function () { return shared; };
  claims.reset();
  try {
    await raceAll(t);
    await expiry(t);
    await rollbacks(t);
    await stopped(t);
    await unavailable(t, shared);
    await outcomes(t);
    await slow(t);
    await runningLong(t);
    await slowRolledBack(t);
    await unarrived(t);
    await listed(t);
  } finally {
    ahead = 0;
    persistence.clusterStore = clusterStore;
    claims.reset();
    require('../admin-core/dual_control').resetForTests();
  }
  log.debug("Leaving run().");
}

// ASKED AS PRODUCT ASKS IT (#3670): development asks no second
// administrator (`dual_control_kit.js`).
module.exports = {
  name: 'dual_control_one_decision',
  describe: 'an administrator act held for approval is decided once, on any ' +
            'node: approved, refused, withdrawn or expired, rolled back or ' +
            'left by a node that stopped (#1590)',
  run: function (t) {
    return require('./dual_control_kit').inProduct(t, run);
  }
};
