// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: holder_lock_cluster.js
//
// ===========================================================================
// ONE ISSUANCE PER HOLDER AT A TIME, ACROSS PROCESSES (#2373's review), in
// process: two `holder_lock.create()` instances over ONE claims double that
// keeps `sts_cluster_claims`' contract (a claim taken once until released or
// expired, a release that gives back only the reservation that took it), each
// with a persistence double of its own whose commit the test holds open.
//
//   L1. A takes a person's lock; B, naming the person in another case, is
//       refused STS-PKI-0317, 429.
//   L2. A's release waits for A's commit — the minted rows included: while
//       the commit is held open B is still refused, and once it lands B
//       takes the lock (the review's finding: the claim used to go in the
//       directory flush, before the minted count committed).
//   L3. A commit that fails still gives the lock back (STS-PKI-0323).
//   L4. A store that cannot be asked refuses, STS-PKI-0318, 503.
//   L5. A lock is held for its purposes until TTL_MS - SAFETY_MS.
//   L6. Each acquire catches up first (syncNow) where the store is shared.
//   L7. THE CAP RACE: two processes issuing against one shared count, a
//       yield between the read and the write. Without the lock (the
//       control) the count passes the cap; with it, never.
// ===========================================================================

delete process.env.CONFIG_FILE;

const HolderLock = require('../common/holder_lock');

const log = require('bunyan').createLogger({ name: 'holder_lock_cluster',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

// `sts_cluster_claims`, as `cluster_claims.js`' claim() and release() answer.
function claimsDouble() {
  log.debug("Entering claimsDouble().");
  const rows = new Map();
  let next = 0;
  const store = {
    rows: rows,
    broken: false,
    claim: function (o) {
      if (store.broken) {
        return Promise.resolve({ ok: false, reason: 'store',
                                 why: 'the store is away' });
      }
      const key = String(o.scope) + '|' + String(o.realm || '') + '|' +
                  String(o.value);
      if (rows.has(key)) {
        return Promise.resolve({ ok: false, reason: 'used' });
      }
      next += 1;
      const handle = { key: key, reservation: 'r' + next };
      rows.set(key, handle.reservation);
      return Promise.resolve({ ok: true, handle: handle });
    },
    release: function (handle) {
      if (rows.get(handle.key) === handle.reservation) {
        rows.delete(handle.key);
        return Promise.resolve(true);
      }
      return Promise.resolve(false);
    }
  };
  log.debug("Leaving claimsDouble().");
  return store;
}

// One process's store: its commit answers when the test says.
function persistenceDouble() {
  log.debug("Entering persistenceDouble().");
  const p = {
    syncs: 0,
    answer: [],
    gate: null,
    clusterStore: function () {
      return true;
    },
    syncNow: function () {
      p.syncs += 1;
      return Promise.resolve();
    },
    writeGeneration: function () {
      return { directory: 1, minted: 1 };
    },
    commitThrough: function () {
      return (p.gate || Promise.resolve()).then(function () {
        return p.answer;
      });
    }
  };
  log.debug("Leaving persistenceDouble().");
  return p;
}

function processOver(claims, persistence, clock) {
  log.debug("Entering processOver().");
  log.debug("Leaving processOver().");
  return HolderLock.create({
    claims: function () {
      return claims;
    },
    persistence: function () {
      return persistence;
    },
    now: function () {
      return clock.at;
    }
  });
}

function spec(holder) {
  log.debug("Entering spec().");
  log.debug("Leaving spec().");
  return { realm: 'r1', kind: 'tls', purpose: 'tls-client',
           holderKind: 'person', holder: holder, noun: 'certificate' };
}

async function run(t) {
  log.debug("Entering run().");
  const clock = { at: Date.parse('2026-11-30T12:00:00Z') };
  const claims = claimsDouble();
  const pa = persistenceDouble();
  const pb = persistenceDouble();
  const a = processOver(claims, pa, clock);
  const b = processOver(claims, pb, clock);

  const lockA = await a.acquire(spec('Alice'));
  const refusedB = await b.acquire(spec('alice'));
  t.check(lockA.ok && !refusedB.ok && refusedB.refusal
    .status === HttpStatus.TOO_MANY_REQUESTS &&
          refusedB.refusal.errorCode === 'STS-PKI-0317',
          'L1. a second process naming the same person (another case) is ' +
          'refused STS-PKI-0317, 429', JSON.stringify(refusedB));
  t.check(pa.syncs === 1,
          'L6. the process that took the lock caught up with the store first',
          String(pa.syncs));

  // L2: A's commit is held open.
  let open = null;
  pa.gate = new Promise(function (resolve) {
    open = resolve;
  });
  const released = a.release(lockA);
  await new Promise(function (resolve) {
    setImmediate(resolve);
  });
  const whileCommitting = await b.acquire(spec('alice'));
  t.check(!whileCommitting.ok,
          'L2. while A\'s writes have not committed, B is still refused',
          JSON.stringify(whileCommitting));
  open();
  await released;
  const lockB = await b.acquire(spec('alice'));
  t.check(lockB.ok, 'L2. once they have, B takes the lock',
          JSON.stringify(lockB));
  pa.gate = null;

  // L3: B's commit fails; the lock is given back anyway.
  pb.answer = [{ error: 'the flush failed' }];
  await b.release(lockB);
  pb.answer = [];
  const afterFailure = await a.acquire(spec('alice'));
  t.check(afterFailure.ok,
          'L3. a commit that fails still gives the lock back (STS-PKI-0323)',
          JSON.stringify(afterFailure));

  // L5: held until TTL_MS - SAFETY_MS.
  t.check(a.stillHeld(afterFailure),
          'L5. a lock just taken is held for its purposes');
  clock.at += HolderLock.TTL_MS - HolderLock.SAFETY_MS;
  t.check(!a.stillHeld(afterFailure),
          'L5. and not once TTL_MS - SAFETY_MS has passed, before the claim ' +
          'itself lapses');
  await a.release(afterFailure);

  // L4: no store.
  claims.broken = true;
  const noStore = await a.acquire(spec('bob'));
  t.check(!noStore.ok && noStore.refusal
    .status === HttpStatus.SERVICE_UNAVAILABLE &&
          noStore.refusal.errorCode === 'STS-PKI-0318',
          'L4. a store that cannot be asked refuses, STS-PKI-0318, 503',
          JSON.stringify(noStore));
  claims.broken = false;

  // L7: the cap race over one shared count, read and written with a yield
  // between, as a count and a write are across nodes.
  const most = 3;
  const race = async function (withLock) {
    const shared = { count: 0 };
    const issue = async function (_lock) {
      const seen = shared.count;
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
      if (seen >= most) {
        return { ok: false };
      }
      shared.count += 1;
      return { ok: true };
    };
    const attempts = [];
    for (let i = 0; i < 6; i++) {
      const who = i % 2 ? a : b;
      attempts.push(withLock
        ? who.withLock(spec('carol'), issue)
        : issue(null));
    }
    const answers = await Promise.all(attempts);
    // Then the refused ones try again, one after another, as a person would.
    for (let i = 0; i < 6; i++) {
      const who = i % 2 ? a : b;
      answers.push(withLock ? await who.withLock(spec('carol'), issue)
                            : await issue(null));
    }
    return shared.count;
  };
  const control = await race(false);
  t.check(control > most,
          'L7. (the control) without the lock, two processes counting at ' +
          'once pass the cap', String(control));
  const held = await race(true);
  t.equal(held, most,
          'L7. with the lock, the count stops at the cap however the ' +
          'issuances interleave');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'holder_lock_cluster',
  describe: 'one issuance per holder at a time across processes over one ' +
            'claims table (#2373): refused while held, given back only ' +
            'after the commit (or a failed one), fenced by time, and the ' +
            'cap held under a race',
  run: run
};
