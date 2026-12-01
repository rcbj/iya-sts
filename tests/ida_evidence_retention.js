// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ida_evidence_retention.js
//
// ===========================================================================
// IDENTITY-VERIFICATION EVIDENCE EXPIRES (ASVS 5.0.0 14.2.7; rcbj,
// 2026-11-30), in process, over the real identity assurance register (its
// credential store a Map) and the real index store, with a clock the test
// moves.
//
//   A. The shards: a subject's shard is stable and in range, and the next
//      day is the next day across a month and a year.
//   B. What is removed and what is kept: the evidence of a record older
//      than the cutoff goes, `evidenceRemoved` is set, the framework, level,
//      time and claims stay, a newer record is untouched, and the person's
//      identity assurance level does not move.
//   C. The job: evidence older than the setting is removed and newer kept,
//      one audit row per person (no evidence value in it) and one per run,
//      and the index filed again (a person left with none leaves it).
//   D. 0 keeps everything: the job removes nothing and says why it is off.
//   E. The index stays in step: a write files a row under the oldest
//      evidence's day, a record recorded later than it does not move it, a
//      write that drops the evidence removes the row, a delete removes it,
//      and a write of somebody holding no verification asks nothing.
//   F. No full scan: a run asks the index a bounded number of equality
//      questions — the months and days holding rows, then one shard of one
//      day each — and never the directory; the backfill asks only the
//      holders of stsIdaVerification. The job is a cluster job per realm.
//   G. Bounded reads and the cursor (the merger's review of #2375): two
//      hundred people verified on ONE day are read a shard at a time, no
//      lookup answering more than a fraction of them; a row written after
//      the cursor passed its day is filed at or after the cursor and taken
//      by the next run; a person whose evidence could not be removed is
//      filed again at the cutoff and asked again.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'ida_evidence_retention',
  level: process.env.LOG_LEVEL || 'info' });

const DAY = 24 * 60 * 60 * 1000;

function realmId(stem) {
  log.debug('Entering realmId().');
  log.debug('Leaving realmId().');
  return stem + '-' + nodeCrypto.randomBytes(3).toString('hex');
}

async function withRealm(t, overrides, fn) {
  log.debug('Entering withRealm().');
  const realms = require('../common/realms');
  const id = realmId('ida-retention');
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename,
                               overrides: overrides || {} });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug('Leaving withRealm(). Not created.');
    return;
  }
  try {
    await realms.run(made.realm, function () {
      return fn(made.realm);
    });
  } finally {
    realms.remove(id);
  }
  log.debug('Leaving withRealm().');
}

// The register over a Map for a store, and a clock.
function register(clock) {
  log.debug('Entering register().');
  const ia = require('../common/identity_assurance');
  const held = new Map();
  const IA = ia.IdentityAssurance;
  const instance = new IA(Object.assign(IA.defaultDeps(), {
    now: function () {
      return clock.now;
    },
    signals: {
      claimsChanged: function () {
        return null;
      },
      assuranceChanged: function () {
        return null;
      }
    },
    credentials: {
      readIdaVerifications: function (u) {
        return held.get(u) || '';
      },
      writeIdaVerifications: function (u, v) {
        if (v) {
          held.set(u, v);
        } else {
          held.delete(u);
        }
        return true;
      }
    }
  }));
  log.debug('Leaving register().');
  return {
    held: held, instance: instance,
    facade: {
      list: instance.list.bind(instance),
      expireEvidence: instance.expireEvidence.bind(instance),
      holdsEvidence: IA.holdsEvidence,
      verifiedAt: IA.verifiedAt
    }
  };
}

function record(id, timeMs, withEvidence) {
  log.debug('Entering record().');
  const verification = {
    trust_framework: 'nist_800_63A', assurance_level: 'IAL2',
    time: new Date(timeMs).toISOString().replace(/\.\d+Z$/, 'Z'),
    verification_process: 'proc-' + id };
  if (withEvidence) {
    verification.evidence = [{ type: 'document',
      document_details: { type: 'passport', document_number: 'P' + id,
                          issuer: { country: 'US' } } }];
  }
  log.debug('Leaving record().');
  return { id: id, recorded: new Date(timeMs).toISOString(), source: 'admin',
           by: 'admin', verification: verification,
           claims: { given_name: 'Ann', family_name: 'Example' } };
}

// The retention over the register, a counted store, a stub audit and a
// directory that records what it was asked.
function retention(reg, clock, subjects, asked) {
  log.debug('Entering retention().');
  const mod = require('../common/ida_evidence_retention');
  const R = mod.IdaEvidenceRetention;
  const store = mod.store;
  const counted = {
    get: store.get.bind(store), set: store.set.bind(store),
    has: store.has.bind(store), delete: store.delete.bind(store),
    warm: typeof store.warm === 'function' ? store.warm.bind(store)
      : undefined,
    lookupEntriesAsync: function (key) {
      asked.lookups.push(key);
      return Promise.resolve(store.lookupEntriesAsync(key))
        .then(function (rows) {
          asked.most = Math.max(asked.most || 0, (rows || []).length);
          return rows;
        });
    }
  };
  const rows = [];
  const r = new R(Object.assign(R.defaultDeps(), {
    store: counted,
    now: function () {
      return clock.now;
    },
    assurance: function () {
      return reg.facade;
    },
    audit: function () {
      return { record: function (row) {
        rows.push(row);
        return row;
      } };
    },
    directory: function () {
      return {
        passkeyScanAsync: function (ask) {
          asked.scans.push(ask.attribute);
          return Promise.resolve({ next: '', read: 0, done: true });
        },
        usernameOfEntry: function () {
          return '';
        }
      };
    },
    subjectFor: function (u) {
      return subjects[u] || '';
    }
  }));
  log.debug('Leaving retention().');
  return { r: r, audit: rows, store: store };
}

function lookups(t) {
  log.debug('Entering lookups().');
  const mod = require('../common/ida_evidence_retention');
  const R = mod.IdaEvidenceRetention;
  const one = R.shardOf('urn:uuid:aaaaaaaa-0000-4000-8000-000000000001');
  t.check(one === R.shardOf('urn:uuid:aaaaaaaa-0000-4000-8000-000000000001') &&
          one >= 0 && one < mod.SHARDS,
          'A1. a subject\'s shard is stable and in range', String(one));
  const spread = {};
  for (let i = 0; i < 200; i += 1) {
    spread[R.shardOf('urn:uuid:s-' + i)] = true;
  }
  t.check(Object.keys(spread).length > mod.SHARDS / 2,
          'A2. subjects spread over the shards',
          String(Object.keys(spread).length));
  t.check(R.nextDay('2026-01-31') === '2026-02-01' &&
          R.nextDay('2026-12-31') === '2027-01-01',
          'A3. the next day crosses a month and a year');
  log.debug('Leaving lookups().');
}

async function whatIsKept(t) {
  log.debug('Entering whatIsKept().');
  const clock = { now: Date.parse('2030-06-01T00:00:00Z') };
  const reg = register(clock);
  const old = record('old', clock.now - 800 * DAY, true);
  const fresh = record('new', clock.now - 10 * DAY, true);
  reg.held.set('ann', JSON.stringify([fresh, old]));
  const ia = require('../common/identity_assurance');
  const before = ia.assuranceOf(reg.facade.list('ann'));
  const answer = reg.instance.expireEvidence('ann', clock.now - 730 * DAY);
  const after = reg.facade.list('ann');
  const gone = after.filter(function (r) {
    return r.id === 'old';
  })[0];
  const kept = after.filter(function (r) {
    return r.id === 'new';
  })[0];
  t.check(answer.ok && answer.removed.length === 1 &&
          answer.removed[0] === 'old',
          'B1. the record older than the cutoff is the one whose evidence ' +
          'goes', JSON.stringify(answer.removed));
  t.check(gone && !gone.verification.evidence &&
          typeof gone.evidenceRemoved === 'string' &&
          gone.verification.trust_framework === 'nist_800_63A' &&
          gone.verification.assurance_level === 'IAL2' &&
          gone.verification.time === old.verification.time &&
          gone.verification.verification_process === 'proc-old' &&
          gone.claims.given_name === 'Ann',
          'B2. its framework, level, time, process and claims stay, and it ' +
          'says when the evidence went', JSON.stringify(gone));
  t.check(kept && kept.verification.evidence &&
          kept.verification.evidence[0].document_details.document_number ===
            'Pnew' && !kept.evidenceRemoved,
          'B3. a newer record keeps its evidence', JSON.stringify(kept));
  const now = ia.assuranceOf(after);
  t.check(before.level === now.level && before.namespace === now.namespace,
          'B4. the identity assurance level does not move',
          JSON.stringify([before, now]));
  t.check(JSON.stringify(reg.held.get('ann')).indexOf('Pold') < 0,
          'B5. the stored value holds no trace of the removed document ' +
          'number');
  const again = reg.instance.expireEvidence('ann', clock.now - 730 * DAY);
  t.check(again.ok && again.removed.length === 0,
          'B6. asked again, nothing more is removed');
  log.debug('Leaving whatIsKept().');
}

async function theJob(t) {
  log.debug('Entering theJob().');
  await withRealm(t, { 'oauth2.idaEvidenceRetentionDays': 730 },
                  async function () {
    const clock = { now: Date.parse('2031-03-01T00:00:00Z') };
    const reg = register(clock);
    const subjects = {
      ann: 'urn:uuid:aaaaaaaa-0000-4000-8000-000000000001',
      bob: 'urn:uuid:aaaaaaaa-0000-4000-8000-000000000002',
      cy: 'urn:uuid:aaaaaaaa-0000-4000-8000-000000000003' };
    const asked = { lookups: [], scans: [] };
    const job = retention(reg, clock, subjects, asked);
    // ann: one old and one new; bob: old only; cy: new only.
    const annOld = record('a1', clock.now - 900 * DAY, true);
    const annNew = record('a2', clock.now - 100 * DAY, true);
    reg.held.set('ann', JSON.stringify([annNew, annOld]));
    reg.held.set('bob', JSON.stringify([record('b1', clock.now - 731 * DAY,
                                               true)]));
    reg.held.set('cy', JSON.stringify([record('c1', clock.now - 729 * DAY,
                                              true)]));
    for (const u of ['ann', 'bob', 'cy']) {
      await job.r.file({ subject: subjects[u], username: u },
                       reg.facade.list(u));
    }
    const filed = job.store.get(subjects.ann);
    t.check(filed && filed.day === new Date(clock.now - 730 * DAY)
              .toISOString().slice(0, 10),
            'C1. a person whose oldest evidence is already due is filed ' +
            'at the cutoff, never behind it', JSON.stringify(filed));
    const run = await job.r.expireAsync();
    t.check(run.ok && run.people === 2 && run.removed === 2 &&
            run.failed === 0,
            'C2. a run removes the evidence older than the setting from ' +
            'two people', JSON.stringify(run));
    const ann = reg.facade.list('ann');
    t.check(ann.filter(function (r) {
      return r.id === 'a1';
    })[0].verification.evidence === undefined &&
            !!ann.filter(function (r) {
              return r.id === 'a2';
            })[0].verification.evidence,
            'C3. ann\'s old record lost its evidence and her new one kept ' +
            'it');
    t.check(!!reg.facade.list('cy')[0].verification.evidence,
            'C4. evidence a day newer than the setting is kept');
    const annRow = job.store.get(subjects.ann);
    t.check(annRow && annRow.day === new Date(clock.now - 100 * DAY)
              .toISOString().slice(0, 10) && !job.store.has(subjects.bob),
            'C5. the index is filed again: ann under her remaining ' +
            'evidence, bob out of it', JSON.stringify(annRow));
    const perPerson = job.audit.filter(function (row) {
      return row.action === 'identity-assurance.evidence-expired';
    });
    const perRun = job.audit.filter(function (row) {
      return row.action === 'identity-assurance.evidence-retention';
    });
    t.check(perPerson.length === 2 && perRun.length === 1 &&
            perRun[0].detail.records === 2,
            'C6. one audit row per person and one for the run',
            JSON.stringify(job.audit.map(function (r) {
              return r.action;
            })));
    t.check(JSON.stringify(job.audit).indexOf('Pa1') < 0 &&
            JSON.stringify(job.audit).indexOf('passport') < 0,
            'C7. no evidence value is in any audit row');
    const second = await job.r.expireAsync();
    t.check(second.removed === 0,
            'C8. a second run removes nothing', JSON.stringify(second));
    clock.now += 2 * DAY;
    const later = await job.r.expireAsync();
    t.check(later.removed === 1 &&
            !reg.facade.list('cy')[0].verification.evidence,
            'C9. once cy\'s evidence is older than the setting, the next ' +
            'run removes it', JSON.stringify(later));
  });
  log.debug('Leaving theJob().');
}

async function zeroKeeps(t) {
  log.debug('Entering zeroKeeps().');
  await withRealm(t, { 'oauth2.idaEvidenceRetentionDays': 0 },
                  async function (realm) {
    const clock = { now: Date.parse('2035-01-01T00:00:00Z') };
    const reg = register(clock);
    const subjects = { dee: 'urn:uuid:aaaaaaaa-0000-4000-8000-000000000004' };
    const asked = { lookups: [], scans: [] };
    const job = retention(reg, clock, subjects, asked);
    reg.held.set('dee', JSON.stringify([record('d1', clock.now - 3000 * DAY,
                                               true)]));
    await job.r.file({ subject: subjects.dee, username: 'dee' },
                     reg.facade.list('dee'));
    const run = await job.r.expireAsync();
    t.check(run.skipped === 'kept' && run.removed === 0 &&
            !!reg.facade.list('dee')[0].verification.evidence,
            'D1. with 0 nothing is removed, however old',
            JSON.stringify(run));
    t.check(/is 0/.test(job.r.offIn(realm.id)),
            'D2. the job says it is off, and why');
    t.check(job.store.has(subjects.dee),
            'D3. the index is still kept while it is off');
  });
  log.debug('Leaving zeroKeeps().');
}

async function inStep(t) {
  log.debug('Entering inStep().');
  await withRealm(t, {}, async function () {
    const clock = { now: Date.parse('2030-01-01T00:00:00Z') };
    const reg = register(clock);
    const subjects = { eve: 'urn:uuid:aaaaaaaa-0000-4000-8000-000000000005' };
    const asked = { lookups: [], scans: [] };
    const job = retention(reg, clock, subjects, asked);
    const first = record('e1', clock.now - 50 * DAY, true);
    reg.held.set('eve', JSON.stringify([first]));
    const before = { stsidaverification: [] };
    const after = { stsidaverification: [reg.held.get('eve')] };
    await job.r.entryChanged({ subject: subjects.eve, username: 'eve',
                               before: before, after: after });
    const day1 = (job.store.get(subjects.eve) || {}).day;
    t.check(day1 === new Date(clock.now - 50 * DAY).toISOString()
              .slice(0, 10),
            'E1. an entry write files the row under the evidence\'s day',
            day1);
    reg.held.set('eve', JSON.stringify([record('e2', clock.now, true),
                                        first]));
    await job.r.noteRecords('eve', reg.facade.list('eve'));
    t.check(job.store.get(subjects.eve).day === day1,
            'E2. a newer record does not move the row: the oldest decides');
    reg.held.set('eve', JSON.stringify([record('e3', clock.now, false)]));
    await job.r.noteRecords('eve', reg.facade.list('eve'));
    t.check(!job.store.has(subjects.eve),
            'E3. a write that leaves no evidence removes the row');
    reg.held.set('eve', JSON.stringify([first]));
    await job.r.noteRecords('eve', reg.facade.list('eve'));
    await job.r.entryChanged({ subject: subjects.eve, username: 'eve',
                               deleted: true, before: after, after: {} });
    t.check(!job.store.has(subjects.eve),
            'E4. a deleted person takes their row with them');
    const lookupsBefore = asked.lookups.length;
    const answer = await job.r.entryChanged({ subject: 'urn:uuid:x',
      username: 'nobody', before: { uid: ['nobody'] },
      after: { uid: ['nobody2'] } });
    t.check(answer === 'unchanged' && !job.store.has('urn:uuid:x') &&
            asked.lookups.length === lookupsBefore,
            'E5. a write of somebody holding no verification asks nothing');
    const observer = require('../common/entry_observer');
    t.check(observer.watching().indexOf('common/ida_evidence_retention') >= 0,
            'E6. the watcher is registered with the entry observer');
  });
  log.debug('Leaving inStep().');
}

async function noScan(t) {
  log.debug('Entering noScan().');
  await withRealm(t, {}, async function (realm) {
    const clock = { now: Date.parse('2036-07-15T00:00:00Z') };
    const reg = register(clock);
    const asked = { lookups: [], scans: [] };
    const job = retention(reg, clock, {}, asked);
    await job.r.expireAsync();
    t.check(asked.lookups.length > 0 && asked.lookups.length <= 4000 &&
            asked.lookups.every(function (k) {
              return /^(h:m|hd:\d{4}-\d{2}|v:\d{4}-\d{2}-\d{2}:\d{2})$/
                .test(k);
            }),
            'F1. a run asks the index a bounded number of equality ' +
            'questions: the months, the days, one shard of one day each (' +
            asked.lookups.length + ')', asked.lookups.slice(0, 3).join(' '));
    t.check(asked.scans.length === 1 &&
            asked.scans[0] === 'stsIdaVerification',
            'F2. the backfill asks only the holders of stsIdaVerification',
            JSON.stringify(asked.scans));
    const registered = [];
    const mod = require('../common/ida_evidence_retention');
    const R = mod.IdaEvidenceRetention;
    const r = new R(Object.assign(R.defaultDeps(), {
      scheduler: function () {
        return {
          job: function () {
            return null;
          },
          register: function (spec) {
            registered.push(spec);
          }
        };
      }
    }));
    r.registerJobs();
    t.check(registered.length === 1 &&
            registered[0].id === 'identity-assurance.evidence-retention' &&
            registered[0].kind === 'cluster' &&
            registered[0].scope === 'realm' &&
            registered[0].off(realm.id) === '',
            'F3. one cluster job per realm, on with the default',
            JSON.stringify(registered.map(function (s) {
              return [s.id, s.kind, s.scope];
            })));
  });
  log.debug('Leaving noScan().');
}

async function boundedReads(t) {
  log.debug('Entering boundedReads().');
  await withRealm(t, { 'oauth2.idaEvidenceRetentionDays': 30 },
                  async function () {
    const clock = { now: Date.parse('2026-06-01T00:00:00Z') };
    const reg = register(clock);
    const subjects = {};
    const asked = { lookups: [], scans: [] };
    const job = retention(reg, clock, subjects, asked);
    const day = clock.now - 10 * DAY;
    for (let i = 0; i < 200; i += 1) {
      const u = 'g' + i;
      subjects[u] = 'urn:uuid:bbbbbbbb-0000-4000-8000-' +
        String(100000000000 + i);
      reg.held.set(u, JSON.stringify([record('g' + i, day, true)]));
      await job.r.file({ subject: subjects[u], username: u },
                       reg.facade.list(u));
    }
    clock.now += 25 * DAY;
    const capped = await job.r.dueRows(new Date(clock.now - 30 * DAY)
      .toISOString().slice(0, 10), 3);
    t.check(capped.rows.length === 3 && capped.complete === false,
            'G0. a run wanting three people takes three, inside one shard ' +
            'too', JSON.stringify({ rows: capped.rows.length,
                                    complete: capped.complete }));
    asked.most = 0;
    const run = await job.r.expireAsync();
    t.check(run.removed === 200 && asked.most > 0 && asked.most < 40 &&
            run.lookups <= 2 + 32,
            'G1. two hundred people verified on one day are all taken, ' +
            'and no lookup answers more than ' + asked.most + ' rows',
            JSON.stringify({ removed: run.removed, most: asked.most,
                             lookups: run.lookups }));
    // The cursor is at the cutoff now. A person verified long before it,
    // written now, must be filed where a run will read them.
    subjects.late = 'urn:uuid:bbbbbbbb-0000-4000-8000-999999999999';
    reg.held.set('late', JSON.stringify([record('late', clock.now - 90 * DAY,
                                                true)]));
    await job.r.noteRecords('late', reg.facade.list('late'));
    const lateRow = job.store.get(subjects.late) || {};
    t.check(lateRow.day >= run.cursor,
            'G2. a row written after the cursor passed its day is filed at ' +
            'or after the cursor', JSON.stringify([lateRow.day, run.cursor]));
    clock.now += DAY;
    const next = await job.r.expireAsync();
    t.check(next.removed === 1 &&
            !reg.facade.list('late')[0].verification.evidence,
            'G3. and the next run takes it', JSON.stringify(next));
    // A removal that fails is filed again at the cutoff and asked again.
    subjects.stuck = 'urn:uuid:bbbbbbbb-0000-4000-8000-888888888888';
    reg.held.set('stuck', JSON.stringify([record('stuck',
      clock.now - 90 * DAY, true)]));
    await job.r.noteRecords('stuck', reg.facade.list('stuck'));
    const real = reg.facade.expireEvidence;
    reg.facade.expireEvidence = function () {
      return { ok: false, error: 'refused for the test' };
    };
    clock.now += DAY;
    const failing = await job.r.expireAsync();
    reg.facade.expireEvidence = real;
    clock.now += DAY;
    const retried = await job.r.expireAsync();
    t.check(failing.failed === 1 && retried.removed === 1,
            'G4. a person whose evidence could not be removed is asked ' +
            'again by the next run',
            JSON.stringify([failing.failed, retried.removed]));
  });
  log.debug('Leaving boundedReads().');
}

module.exports = {
  name: 'ida_evidence_retention',
  describe: 'Identity-verification evidence expires (ASVS 5.0.0 14.2.7): ' +
            'what is removed and kept, the job, 0 keeps it, the index in ' +
            'step, and no full scan',
  run: async function (t) {
    log.debug('Entering run().');
    lookups(t);
    await whatIsKept(t);
    await theJob(t);
    await zeroKeeps(t);
    await inStep(t);
    await noScan(t);
    await boundedReads(t);
    log.debug('Leaving run().');
  }
};
