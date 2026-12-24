// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: user_upload_quotas.js
//
// ===========================================================================
// PER-PERSON QUOTAS ON WHAT A PERSON STORES (ASVS 5.0.0 5.2.4, #2321), in
// process.
//
//   A. The risk upload quota on this process's ledger (no shared store): the
//      defaults, the count and the bytes per person, the realm's count, a
//      lease given back once however often it is released.
//   B. Two processes sharing one store: two quotas over ONE budget double
//      that keeps `sts_cluster_budgets`' contract (a spend within its
//      limits under the row, a refund, an expiry that only moves later, a
//      purge of expired rows). A place taken in one is refused in the
//      other; given back in one, it is free in the other; a process that
//      dies holding a lease frees it once its row expires, and a lease
//      renewed is not purged.
//   C. A shared store that cannot be asked refuses (STS-RISK-0060).
//   D. The upload itself: refused 429 STS-RISK-0059 at the quota with
//      nothing stored, admitted below it, and its lease given back when its
//      import ends and when it is refused after admission (an empty file).
//   E. The report results a person holds: the tally kept by job, a queue
//      refused at the count (STS-REPORT-0063), a run refused before it reads
//      and a result refused before it is stored on the bytes, the tally
//      released when a result expires, and rebuilt from the job rows.
//
// The SSH user certificate cap is `tests/ssh_user_ca.js`' checkPersonCap().
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const stream = require('stream');

const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const RiskUploadQuota = require('../risk/risk_upload_quota');

const log = require('bunyan').createLogger({ name: 'user_upload_quotas',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'user-upload-quotas-'));

// A clock a test moves.
function clock(start) {
  log.debug("Entering clock().");
  const c = { at: start, now: function () {
    return c.at;
  } };
  log.debug("Leaving clock().");
  return c;
}

// `sts_cluster_budgets`, as `cluster_counters.js`' budget calls see it: the
// postgres statement's contract over a Map, every call answering at once.
function budgetStore(time) {
  log.debug("Entering budgetStore().");
  const rows = new Map();
  const store = {
    rows: rows,
    broken: false,
    sharesBudgets: function () {
      return true;
    },
    spendBudget: function (o) {
      if (store.broken) {
        return Promise.resolve({ ok: false, reason: 'store',
                                 why: 'the store is away' });
      }
      const key = o.scope + '|' + o.realm + '|' + o.key;
      const period = Number(o.period) || 0;
      let row = rows.get(key) ||
        { period: period, amount: 0, count: 0, expiresAt: 0 };
      // The budget's period rule: an older period is refused, a newer one
      // starts the row again.
      if (period < row.period) {
        return Promise.resolve({ ok: false, reason: 'over',
                                 why: 'an older period' });
      }
      if (period > row.period) {
        row = { period: period, amount: 0, count: 0, expiresAt: 0 };
      }
      const amount = row.amount + Number(o.amount);
      const count = row.count + Number(o.count);
      if ((o.limitAmount !== null && amount > Number(o.limitAmount)) ||
          (o.limitCount !== null && count > Number(o.limitCount))) {
        return Promise.resolve({ ok: false, reason: 'over',
                                 why: 'the spend would pass a limit' });
      }
      rows.set(key, { period: period, amount: amount, count: count,
                      expiresAt: Math.max(row.expiresAt,
                                          Number(o.expiresAtMs) || 0) });
      return Promise.resolve({ ok: true, amount: BigInt(amount),
                               count: count });
    },
    refundBudget: function (o) {
      const key = o.scope + '|' + o.realm + '|' + o.key;
      const row = rows.get(key);
      if (!row || row.period !== (Number(o.period) || 0) ||
          row.amount < Number(o.amount) || row.count < Number(o.count)) {
        return Promise.resolve({ ok: true, refunded: false });
      }
      row.amount -= Number(o.amount);
      row.count -= Number(o.count);
      return Promise.resolve({ ok: true, refunded: true });
    },
    purgeBudgets: function (scope, realm) {
      let gone = 0;
      Array.from(rows.keys()).forEach(function (key) {
        if (key.indexOf(scope + '|' + realm + '|') === 0 &&
            rows.get(key).expiresAt <= time.now()) {
          rows.delete(key);
          gone += 1;
        }
      });
      return Promise.resolve(gone);
    }
  };
  log.debug("Leaving budgetStore().");
  return store;
}

// No store is shared: the ledger is the process's.
function noSharedStore() {
  log.debug("Entering noSharedStore().");
  log.debug("Leaving noSharedStore().");
  return {
    sharesBudgets: function () {
      return false;
    },
    spendBudget: function () {
      throw new Error('a memory ledger asked the store');
    },
    refundBudget: function () {
      throw new Error('a memory ledger asked the store');
    },
    purgeBudgets: function () {
      throw new Error('a memory ledger asked the store');
    }
  };
}

function quotaOver(budgets, time, realm) {
  log.debug("Entering quotaOver().");
  log.debug("Leaving quotaOver().");
  return new RiskUploadQuota(Object.assign(RiskUploadQuota.defaultDeps(), {
    budgets: budgets,
    now: time ? time.now : Date.now,
    realmId: function () {
      return realm || 'r1';
    }
  }));
}

const GiB = 1024 * 1024 * 1024;

async function partA(t) {
  log.debug("Entering partA().");
  t.equal(Number(config.value('risk.uploadsInProgressPerPerson')), 2,
          'A1. two uploads in progress per person by default');
  t.equal(Number(config.value('risk.uploadBytesInProgressPerPerson')),
          4 * GiB, 'A2. 4 GiB in progress per person by default');
  t.equal(Number(config.value('risk.uploadsInProgressPerRealm')), 4,
          'A3. four per realm by default');
  t.equal(Number(config.value('risk.uploadBytesInProgressPerRealm')),
          8 * GiB, 'A4. 8 GiB per realm by default');
  t.equal(Number(config.value('report.artifactsPerPerson')), 20,
          'A5. twenty report results per person by default');
  t.equal(Number(config.value('report.artifactBytesPerPerson')), 256000000,
          'A6. 256 MB of report results per person by default');
  t.equal(Number(config.value('pki.personSshCertificateMax')), 20,
          'A7. twenty SSH user certificates per person by default');
  const q = quotaOver(noSharedStore());
  const one = await q.acquire('ada', 2 * GiB);
  const two = await q.acquire('ada', GiB);
  const three = await q.acquire('ada', 1);
  t.check(one.ok && two.ok, 'A8. two uploads of one person are admitted',
          JSON.stringify([one, two]));
  t.check(!three.ok && three.code === 'STS-RISK-0059' &&
          three.status === HttpStatus.TOO_MANY_REQUESTS,
          'A9. the third in progress is refused STS-RISK-0059, 429',
          JSON.stringify(three));
  t.equal(JSON.stringify(q.heldInMemory('r1', 'ada')),
          JSON.stringify({ count: 2, bytes: 3 * GiB }),
          'A10. the ledger holds both, counts and bytes');
  await q.release(one.lease);
  await q.release(one.lease);
  t.equal(q.heldInMemory('r1', 'ada').count, 1,
          'A11. a lease given back twice is given back once');
  const big = await q.acquire('ada', 3 * GiB + 1);
  t.check(!big.ok && big.code === 'STS-RISK-0059',
          'A12. an upload that would take the person past their bytes is ' +
          'refused', JSON.stringify(big));
  const bob = await q.acquire('bob', GiB);
  const cy = await q.acquire('cy', GiB);
  const dee = await q.acquire('dee', GiB);
  const eve = await q.acquire('eve', GiB);
  t.check(bob.ok && cy.ok && dee.ok && !eve.ok &&
          eve.code === 'STS-RISK-0059' && /realm/i.test(eve.why),
          'A13. the realm\'s fourth upload in progress is admitted and its ' +
          'fifth refused, named as the realm\'s', JSON.stringify(eve));
  const other = quotaOver(noSharedStore(), null, 'r2');
  t.check((await other.acquire('eve', GiB)).ok,
          'A14. another realm counts its own');
  log.debug("Leaving partA().");
}

async function partB(t) {
  log.debug("Entering partB().");
  const time = clock(Date.parse('2026-11-30T12:00:00Z'));
  const shared = budgetStore(time);
  const p1 = quotaOver(shared, time);
  const p2 = quotaOver(shared, time);
  const a = await p1.acquire('ada', GiB);
  const b = await p2.acquire('ada', GiB);
  const c = await p1.acquire('ada', GiB);
  const d = await p2.acquire('ada', GiB);
  t.check(a.ok && b.ok && !c.ok && !d.ok && c.code === 'STS-RISK-0059',
          'B1. two processes sharing a store admit two of one person\'s ' +
          'uploads between them, and both refuse the third',
          JSON.stringify([c, d]));
  t.equal(p1.heldInMemory('r1', 'ada').count, 0,
          'B2. and neither counted in its own memory');
  await p2.release(b.lease);
  const e = await p1.acquire('ada', GiB);
  t.check(e.ok, 'B3. a place given back in one process is free in the ' +
          'other', JSON.stringify(e));
  // p1 DIES holding `a` and `e`: nothing is refunded.
  const stalled = await p2.acquire('ada', GiB);
  t.check(!stalled.ok, 'B4. a dead process\'s leases still count while ' +
          'their period lasts', JSON.stringify(stalled));
  // Two periods of risk.importStallMinutes (15) and the dead leases are out
  // of every row.
  time.at += 31 * 60000;
  const after = await p2.acquire('ada', GiB);
  t.check(after.ok, 'B5. once two periods of risk.importStallMinutes have ' +
          'passed with no renewal, the dead process\'s leases no longer ' +
          'count', JSON.stringify(after));
  const f = await p2.acquire('ada', GiB);
  t.check(f.ok, 'B6. (a second place, with nothing of the dead process ' +
          'left)', JSON.stringify(f));
  for (let i = 0; i < 4; i++) {
    time.at += 10 * 60000;
    await p2.renew(after.lease);
    await p2.renew(f.lease);
  }
  const renewed = await p1.acquire('ada', GiB);
  t.check(!renewed.ok && renewed.code === 'STS-RISK-0059',
          'B7. a lease its process keeps renewing goes on counting, period ' +
          'after period', JSON.stringify(renewed));
  await p2.release(after.lease);
  await p2.release(f.lease);
  const current = Math.floor(time.now() / (15 * 60000));
  const row = shared.rows.get(RiskUploadQuota.SCOPE + '|r1|person:ada#' +
                              String(current % 2));
  t.check(row && row.count === 0 && row.amount === 0,
          'B8. and every lease released leaves the current row at nothing',
          JSON.stringify(row));
  const bob = await p1.acquire('bob', GiB);
  const realmRow = shared.rows.get(RiskUploadQuota.SCOPE + '|r1|realm#' +
                                   String(current % 2));
  t.check(bob.ok && realmRow && realmRow.count === 1,
          'B9. the realm\'s row counts every person in it',
          JSON.stringify(realmRow));
  // A BUSY REALM DOES NOT KEEP A DEAD LEASE (#2373's review): a dead
  // process's lease beside a live one that is renewed every ten minutes
  // leaves the realm's count after two periods, where the row's expiry,
  // moved forward by every renewal, used to keep it for ever.
  config.setOverride('risk.uploadsInProgressPerRealm', '2');
  try {
    const p3 = quotaOver(shared, time);
    const dead = await p3.acquire('dee', GiB);
    // p3 dies holding `dead`; bob's lease is renewed and stays.
    const full = await p2.acquire('eve', GiB);
    t.check(dead.ok && !full.ok && /realm/i.test(full.why),
            'B11. the realm is full with a live lease and a dead one',
            JSON.stringify([dead, full]));
    for (let i = 0; i < 4; i++) {
      time.at += 8 * 60000;
      await p1.renew(bob.lease);
    }
    const room = await p2.acquire('eve', GiB);
    t.check(room.ok, 'B12. two periods later the dead lease has left the ' +
            'realm\'s count while the live one kept renewing it',
            JSON.stringify(room));
    await p2.release(room.lease);
  } finally {
    config.clearOverride('risk.uploadsInProgressPerRealm');
  }
  await p1.release(bob.lease);
  config.setOverride('risk.uploadsInProgressPerRealm', '1');
  try {
    const held = await p1.acquire('bo', GiB);
    const cy = await p2.acquire('cy', GiB);
    const now = Math.floor(time.now() / (15 * 60000));
    const cyRows = [now, now + 1].map(function (period) {
      return shared.rows.get(RiskUploadQuota.SCOPE + '|r1|person:cy#' +
                             String(period % 2));
    });
    await p1.release(held.lease);
    t.check(held.ok && !cy.ok && /realm/i.test(cy.why) &&
            cyRows.every(function (one) {
              return one && one.count === 0;
            }),
            'B10. refused on the realm\'s count, the person\'s spend is ' +
            'refunded', JSON.stringify([cy, cyRows]));
  } finally {
    config.clearOverride('risk.uploadsInProgressPerRealm');
  }
  log.debug("Leaving partB().");
}

async function partC(t) {
  log.debug("Entering partC().");
  const time = clock(Date.now());
  const shared = budgetStore(time);
  shared.broken = true;
  const q = quotaOver(shared, time);
  const refused = await q.acquire('ada', 10);
  t.check(!refused.ok && refused.code === 'STS-RISK-0060' &&
          refused.status === HttpStatus.SERVICE_UNAVAILABLE,
          'C1. a shared store that cannot be asked refuses the upload ' +
          '(STS-RISK-0060)', JSON.stringify(refused));
  log.debug("Leaving partC().");
}

// A request the API door reads.
function apiRequest(body, query) {
  log.debug("Entering apiRequest().");
  const req = stream.Readable.from([body]);
  req.headers = { 'content-type': 'application/octet-stream',
                  'content-length': String(body.length) };
  req.query = query;
  req.method = 'POST';
  req.originalUrl = '/admin-api/risk/upload';
  log.debug("Leaving apiRequest().");
  return req;
}

function apiDoor() {
  log.debug("Entering apiDoor().");
  log.debug("Leaving apiDoor().");
  return {
    via: 'the management API', source: 'upload', actor: 'quota-test',
    csrf: null,
    scope: function () {
      return null;
    }
  };
}

function uploadsIn() {
  log.debug("Entering uploadsIn().");
  log.debug("Leaving uploadsIn().");
  return fs.readdirSync(DIR).filter(function (n) {
    return /^risk-upload-/.test(n);
  });
}

async function eventually(test) {
  log.debug("Entering eventually().");
  for (let i = 0; i < 400 && !test(); i++) {
    await new Promise(function (r) {
      setTimeout(r, 25);
    });
  }
  log.debug("Leaving eventually().");
  return test();
}

async function partD(t) {
  log.debug("Entering partD().");
  const riskStore = require('../risk/risk_store');
  const riskDatasets = require('../risk/risk_datasets');
  const riskUpload = require('../risk/risk_upload');
  riskStore.reset();
  riskDatasets.forget();
  const quota = quotaOver(noSharedStore(), null, 'r1');
  const uploader = new riskUpload.RiskUpload(Object.assign(
    riskUpload.RiskUpload.defaultDeps(), { quota: quota }));
  const fields = { dataset: 'iplist.operator-deny', format: 'ip-list',
                   realm: 'default' };
  config.setOverride('risk.uploadsInProgressPerPerson', '1');
  try {
    const held = await quota.acquire('quota-test', 10);
    const refused = await uploader.receiveRaw(apiRequest(
      Buffer.from('# D1\n198.18.0.1\n'), fields), apiDoor());
    t.check(refused.status === HttpStatus.TOO_MANY_REQUESTS && refused
      .code === 'STS-RISK-0059' &&
            refused.close === true && uploadsIn().length === 0,
            'D1. an upload past the person\'s uploads in progress is ' +
            'refused 429 STS-RISK-0059 and nothing is stored',
            JSON.stringify(refused));
    t.check(errorCodes.codeOf(refused.body) === 'STS-RISK-0059',
            'D2. the code is marked on the answer, for the door to record');
    await quota.release(held.lease);
    const admitted = await uploader.receiveRaw(apiRequest(
      Buffer.from('# D3\n198.18.0.2\n198.18.0.3\n'), fields), apiDoor());
    t.check(admitted.status === HttpStatus.ACCEPTED,
            'D3. below the quota the upload is admitted',
            JSON.stringify(admitted));
    const released = await eventually(function () {
      return quota.heldInMemory('r1', 'quota-test').count === 0 &&
             uploadsIn().length === 0;
    });
    t.check(released, 'D4. its lease is given back when its import ends',
            JSON.stringify(quota.heldInMemory('r1', 'quota-test')));
    const empty = await uploader.receiveRaw(apiRequest(Buffer.alloc(0),
      fields), apiDoor());
    t.check(empty.status === HttpStatus.BAD_REQUEST &&
            quota.heldInMemory('r1', 'quota-test').count === 0,
            'D5. an upload refused after it was admitted (an empty file) ' +
            'gives its lease back', JSON.stringify([empty,
              quota.heldInMemory('r1', 'quota-test')]));
  } finally {
    config.clearOverride('risk.uploadsInProgressPerPerson');
  }
  log.debug("Leaving partD().");
}

async function partE(t) {
  log.debug("Entering partE().");
  const stores = require('../report/stores');
  const Holdings = require('../report/holdings');
  const jobs = require('../report/jobs');
  const sources = require('../report/sources');
  const Limits = require('../report/limits');
  const audit = require('../common/audit');
  const realFresh = audit.fresh;
  const realList = audit.list;
  audit.fresh = function () {
    return Promise.resolve();
  };
  audit.list = function () {
    return [{ action: 'authentication', outcome: 'success', actor: 'ada',
      category: 'authentication', at: Date.now(), detail: {} }];
  };
  require('../report/rights').installOwnerCheck(function () {
    return { ok: true, username: 'app' };
  });
  stores.resetForTests();
  const document = { source: 'auditEvents', select: ['actor', 'outcome'],
    limit: 5, mode: 'async', format: 'csv' };
  const job = function (id, owner) {
    return { id: id, status: 'queued', owner: owner || 'app',
      ownerKind: 'application', ownerRealm: '', submittedAt: Date.now(),
      parameters: null, document: document };
  };
  const plan = { source: 'auditEvents', fields: ['actor', 'outcome'],
    format: 'csv' };
  try {
    Holdings.add('app', 'j1', 100);
    Holdings.add('app', 'j1', 100);
    Holdings.add('app', 'j2', 50);
    t.equal(JSON.stringify(Holdings.of('app')),
            JSON.stringify({ count: 2, bytes: 150,
                             jobs: { j1: 100, j2: 50 } }),
            'E1. the tally is kept by job: recorded twice, counted once');
    Holdings.remove('app', 'j1');
    Holdings.remove('app', 'j1');
    t.equal(Holdings.of('app').count, 1, 'E2. and forgotten once');
    const limits = Limits.fixed({ artifactsPerPerson: 3,
                                  artifactBytesPerPerson: 1000 });
    t.equal(Holdings.refusal('app', limits, 1, 0), null,
            'E3. a result and a job in flight leave room under three');
    const full = Holdings.refusal('app', limits, 2, 0);
    t.check(full && full.code === 'STS-REPORT-0063' &&
            full.error === 'quota_exceeded',
            'E4. at the count, with the jobs in flight, the next is ' +
            'refused STS-REPORT-0063', JSON.stringify(full));
    const tooBig = Holdings.refusal('app', limits, 0, 951);
    t.check(tooBig && tooBig.code === 'STS-REPORT-0063',
            'E5. a result that would pass the bytes is refused',
            JSON.stringify(tooBig));
    stores.resetForTests();
    config.setOverride('report.artifactsPerPerson', '1');
    stores.putJob(job('job-1'));
    await sources.runOne(stores.getJob('job-1'), {});
    const first = stores.getJob('job-1') || {};
    t.check(first.status === 'completed' &&
            Holdings.of('app').count === 1 &&
            Holdings.of('app').bytes === first.byteSize,
            'E6. a stored result is counted for its owner, with its size',
            JSON.stringify([first.status, first.error,
                            Holdings.of('app')]));
    const queued = jobs.submit({ owner: 'app', ownerKind: 'application',
      document: document, plan: plan });
    t.check(!queued.ok && queued.code === 'STS-REPORT-0063',
            'E7. a person at report.artifactsPerPerson is refused a new ' +
            'job (STS-REPORT-0063)', JSON.stringify(queued));
    stores.putJob(job('job-2'));
    await sources.runOne(stores.getJob('job-2'), {});
    const second = stores.getJob('job-2') || {};
    t.equal(second.status + ' ' + second.error, 'failed quota_exceeded',
            'E8. a job already queued fails on the quota before it reads');
    config.clearOverride('report.artifactsPerPerson');
    config.setOverride('report.artifactBytesPerPerson',
                       String(Number(first.byteSize) + 1034));
    Holdings.add('app', 'filler', 1024);
    stores.putJob(job('job-3'));
    await sources.runOne(stores.getJob('job-3'), {});
    const third = stores.getJob('job-3') || {};
    const stored = await stores.getArtifact('job-3').catch(function (e) {
      log.debug("Caught reading a refused result: " +
                ((e && e.message) || e));
      return null;
    });
    t.check(third.status === 'failed' && third.error === 'quota_exceeded' &&
            !stored,
            'E9. a result that would take its owner past their bytes is ' +
            'not stored, and its job fails', JSON.stringify([third.status,
              third.error, !!stored]));
    config.clearOverride('report.artifactBytesPerPerson');
    const expired = Object.assign(stores.getJob('job-1'), {
      completedAt: Date.now() - 2 * 86400 * 1000 });
    stores.putJob(expired);
    await jobs.retainNow({ nowMs: Date.now() });
    t.check(!('job-1' in Holdings.of('app').jobs) &&
            !('filler' in Holdings.of('app').jobs),
            'E10. a result that expires is released, and the retention ' +
            'pass rebuilds the tally from the job rows (the filler goes)',
            JSON.stringify(Holdings.of('app')));
    Holdings.add('nobody-now', 'ghost', 5);
    stores.putJob(Object.assign(job('job-g', 'nobody-now'),
      { status: 'failed' }));
    t.equal(Holdings.rewriteFromJobs(stores.listJobs()) >= 1 &&
            Holdings.of('nobody-now').count, 0,
            'E11. a tally with no completed job behind it is cleared');
    // AN OWNER WITH NO JOB LEFT AT ALL (#2373's review): a tally a crash
    // left after its last job was removed was never walked.
    Holdings.add('gone-owner', 'orphan', 7);
    t.equal(Holdings.rewriteFromJobs(stores.listJobs()) >= 1 &&
            Holdings.of('gone-owner').count, 0,
            'E12. a tally whose owner has no job left is cleared');
  } finally {
    require('../report/rights').installOwnerCheck(null);
    config.clearOverride('report.artifactsPerPerson');
    config.clearOverride('report.artifactBytesPerPerson');
    audit.fresh = realFresh;
    audit.list = realList;
    stores.resetForTests();
  }
  log.debug("Leaving partE().");
}

async function run(t) {
  log.debug("Entering run().");
  config.setOverride('risk.uploadDirectory', DIR);
  try {
    await partA(t);
    await partB(t);
    await partC(t);
    await partD(t);
    await partE(t);
  } finally {
    config.clearOverride('risk.uploadDirectory');
    fs.rmSync(DIR, { recursive: true, force: true });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'user_upload_quotas',
  describe: 'per-person quotas on stored files (ASVS 5.0.0 5.2.4, #2321): ' +
            'risk uploads in progress per person and realm across ' +
            'processes sharing a store, released on completion, failure ' +
            'and expiry; report results held per person',
  run: run
};
