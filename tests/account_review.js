// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: account_review.js
//
// ===========================================================================
// DORMANT AND DISABLED ACCOUNTS ARE FLAGGED, NOT DELETED (ASVS 5.0.0 14.2.7;
// rcbj, 2026-11-30), in process, over the real index store, a clock the test
// moves, and stubs for the directory, the console's actions and the audit.
//
//   A. The dormant list: the people with no sign-in for the setting, in
//      (day, subject) order, paged by its cursor until complete, the whole
//      equal to what was filed; a recent sign-in and a disabled account are
//      not on it, and a bad list or cursor is refused.
//   B. The disabled list: disabled for more than its setting, and nobody
//      disabled more recently.
//   C. The index in step: a sign-in moves a person off the dormant list and
//      a second one the same day writes nothing; a create files the
//      person at their createTimestamp; a lock appearing files them
//      disabled and keeps its first instant; an unlock files them back; a
//      rename moves the username; a delete removes the row.
//   D. The backfill files the people before 1.2.0 at their multi-factor
//      sign-in or creation, leaves a row already observed alone, files a
//      locked account disabled from when the backfill began, and is done.
//   E. The delete job does nothing by default; set, it deletes only what has
//      stayed listed the further days, through the administrator's delete,
//      never a service account and never a person counted from before
//      tracking began until a whole period has passed; it audits the run.
//   F. No full scan: a page asks a bounded number of equality questions of
//      the index, and listing never asks the directory. Two jobs, one off.
//   G. The merger's review of #2375:
//      G1. the delete names the subject it expects and passes the name the
//          subject has NOW, never the row's; a subject that names nobody
//          any more loses its row and deletes nobody;
//      G2. a refresh grant or a session used again (`noteActivity()` with a
//          subject) keeps a person off the dormant list and out of the
//          delete, and anybody holding a session or a token is not deleted
//          whatever the index says;
//      G3. administrators, SCIM-provisioned and federated people are listed
//          and not deleted, unless account.deleteIncludes names them;
//      G4. three hundred people on ONE day are read a shard at a time: no
//          lookup answers more than a fraction of them, and the pages hold
//          every one;
//      G5. a watcher row written before the backfill reached a person (a
//          lock) is filed at their creation, never at 0, and a row left at
//          0 is completed by the backfill;
//      G6. an index write that failed is kept and made by the next backfill
//          run.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'account_review',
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
  const id = realmId('account-review');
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

function subjectOf(n) {
  log.debug('Entering subjectOf().');
  log.debug('Leaving subjectOf().');
  return 'urn:uuid:bbbbbbbb-0000-4000-8000-' + String(1000000000000 + n)
    .slice(1);
}

function review(clock, asked, extra) {
  log.debug('Entering review().');
  const mod = require('../common/account_review');
  const R = mod.AccountReview;
  const store = mod.store;
  const counted = {
    get: store.get.bind(store), set: function (k, v) {
      if (asked.failSets > 0 && String(k).charAt(0) !== '$') {
        asked.failSets -= 1;
        throw new Error('the store refused the write, for the test');
      }
      asked.sets.push(k);
      return store.set(k, v);
    },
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
  const audit = [];
  const ex = extra || {};
  const nameOf = function (sub) {
    if (ex.names && Object.prototype.hasOwnProperty.call(ex.names, sub)) {
      return ex.names[sub];
    }
    const found = Object.keys(ex.subjects || {}).filter(function (u) {
      return ex.subjects[u] === sub;
    })[0];
    return found || '';
  };
  const deleted = [];
  const r = new R(Object.assign(R.defaultDeps(), {
    store: counted,
    now: function () {
      return clock.now;
    },
    audit: function () {
      return { record: function (row) {
        audit.push(row);
        return row;
      } };
    },
    actions: function () {
      return { usersAction: function (body, ctx) {
        deleted.push({ user: body.user, action: body.action, ctx: ctx });
        return { ok: true };
      } };
    },
    directory: function () {
      asked.directory += 1;
      return ex.directory || {
        passkeyScanAsync: function () {
          return Promise.resolve({ next: '', read: 0, done: true });
        },
        usernameOfEntry: function (e) {
          return ((e && e.attributes && e.attributes.uid) || [''])[0];
        },
        // The entry a subject names, as the store answers it: a lookup
        // that cannot be answered REJECTS (a spent budget, a store down),
        // nobody is null, and somebody is their entry.
        locateStoredAsync: function (sub) {
          if ((ex.unreadable || []).indexOf(sub) >= 0) {
            return Promise.reject(new Error('the directory budget is spent, ' +
                                            'for the test'));
          }
          if ((ex.nameless || []).indexOf(sub) >= 0) {
            return Promise.resolve({ dn: 'cn=odd', attributes: {} });
          }
          const name = nameOf(sub);
          if (!name) {
            return Promise.resolve(null);
          }
          const extra = (ex.stored || {})[sub] || {};
          return Promise.resolve(Object.assign({ dn: 'uid=' + name,
                                                 origin: 'console' }, extra,
            { attributes: Object.assign({ uid: [name] },
                                        extra.attributes || {}) }));
        }
      };
    },
    roster: function () {
      return { rolesOf: function (name) {
        return { groups: (ex.admins || []).indexOf(name) >= 0
          ? [{ role: 'ADMIN_WRITE' }] : [] };
      } };
    },
    logout: function () {
      return { heldIdsFor: function (names) {
        const out = new Map();
        names.forEach(function (n) {
          out.set(n, String(n).indexOf('key:') === 0
            ? (ex.holding || {})[String(n).slice(4)] || [] : []);
        });
        return out;
      } };
    },
    subjectFor: function (u) {
      return (ex.subjects && ex.subjects[u]) || '';
    },
    keyOf: function (u) {
      // The inventory's identity key, as the sign-out files a person.
      return 'key:' + u;
    },
  }));
  log.debug('Leaving review().');
  return { r: r, audit: audit, deleted: deleted, store: store };
}

function asking() {
  log.debug('Entering asking().');
  log.debug('Leaving asking().');
  return { lookups: [], sets: [], directory: 0 };
}

async function allPages(r, list, per) {
  log.debug('Entering allPages().');
  const out = [];
  let after = '';
  let pages = 0;
  do {
    const page = await r.page({ list: list, per: per, after: after });
    pages += 1;
    page.rows.forEach(function (row) {
      out.push(row);
    });
    after = page.complete ? '' : page.next;
  } while (after && pages < 50);
  log.debug('Leaving allPages().');
  return { rows: out, pages: pages };
}

async function lists(t) {
  log.debug('Entering lists().');
  await withRealm(t, {}, async function () {
    const clock = { now: Date.parse('2030-06-01T12:00:00Z') };
    const asked = asking();
    const job = review(clock, asked);
    // Ten dormant people over several months, one recent, two disabled.
    const dormant = [];
    for (let i = 0; i < 10; i += 1) {
      const s = subjectOf(i);
      dormant.push(s);
      await job.r.file(s, { username: 'p' + i,
        last: clock.now - (400 + i * 17) * DAY, basis: 'sign-in',
        tracked: clock.now - 900 * DAY });
    }
    await job.r.file(subjectOf(50), { username: 'recent',
      last: clock.now - 3 * DAY, basis: 'sign-in' });
    await job.r.file(subjectOf(60), { username: 'off-long',
      last: clock.now - 900 * DAY, basis: 'sign-in',
      disabledAt: clock.now - 200 * DAY });
    await job.r.file(subjectOf(61), { username: 'off-new',
      last: clock.now - 900 * DAY, basis: 'sign-in',
      disabledAt: clock.now - 10 * DAY });
    const directoryBefore = asked.directory;
    const got = await allPages(job.r, 'dormant', 3);
    const names = got.rows.map(function (r) {
      return r.subject;
    });
    t.check(got.rows.length === 10 && got.pages >= 4 &&
            names.slice().sort().join() === dormant.slice().sort().join(),
            'A1. the dormant list, three a page, is the ten people with ' +
            'no sign-in for a year, each once', JSON.stringify(names));
    const R = require('../common/account_review').AccountReview;
    const ordered = got.rows.every(function (r, i, all) {
      if (i === 0) {
        return true;
      }
      const p = all[i - 1];
      const ps = R.shardOf(p.subject);
      const rs = R.shardOf(r.subject);
      return p.day < r.day || (p.day === r.day && (ps < rs ||
        (ps === rs && p.subject < r.subject)));
    });
    t.check(ordered, 'A2. in (day, shard, subject) order across the pages');
    t.check(names.indexOf(subjectOf(50)) < 0 &&
            names.indexOf(subjectOf(60)) < 0,
            'A3. a recent sign-in and a disabled account are not dormant');
    const first = (await job.r.page({ list: 'dormant', per: 50 })).rows[0];
    t.check(first.username === 'p9' && first.basis === 'sign-in' &&
            first.idleDays === 400 + 9 * 17 && first.disabledAt === null &&
            !('at' in first),
            'A4. a row names the person, when they were last seen, the ' +
            'basis and the days, and carries no merge stamps (#1590)',
            JSON.stringify(first));
    const bad = await job.r.page({ list: 'everyone' });
    const badCursor = await job.r.page({ list: 'dormant', after: 'x' });
    t.check(!bad.ok && bad.code === 'STS-RETAIN-0008' && !badCursor.ok,
            'A5. a list other than the two, or a made-up cursor, is ' +
            'refused');
    const disabled = await allPages(job.r, 'disabled', 50);
    t.check(disabled.rows.length === 1 &&
            disabled.rows[0].subject === subjectOf(60) &&
            disabled.rows[0].disabledAt !== null,
            'B1. the disabled list is the account disabled for more than ' +
            'ninety days, not the one disabled ten days ago',
            JSON.stringify(disabled.rows));
    t.check(asked.directory === directoryBefore,
            'F1. listing never asks the directory');
    const view = await job.r.view({ list: 'dormant', per: 2 });
    t.check(view.ok && view.dormantAfterDays === 365 &&
            view.disabledReviewAfterDays === 90 &&
            view.deleteDormantAfterDays === 0 && view.deleting === false &&
            view.rows.length === 2 && view.complete === false,
            'A6. the view carries the settings in force and the delete ' +
            'job off', JSON.stringify(Object.assign({}, view, { rows: 0 })));
  });
  log.debug('Leaving lists().');
}

async function inStep(t) {
  log.debug('Entering inStep().');
  await withRealm(t, {}, async function () {
    const clock = { now: Date.parse('2031-01-10T12:00:00Z') };
    const asked = asking();
    const s = subjectOf(100);
    const job = review(clock, asked, { subjects: { fay: s } });
    await job.r.entryChanged({ kind: 'created', subject: s, username: 'fay',
      before: {}, after: { uid: ['fay'],
                           createtimestamp: ['20290105120000Z'] } });
    const created = job.store.get(s);
    t.check(created && created.basis === 'created' &&
            created.last === Date.UTC(2029, 0, 5, 12, 0, 0) &&
            !created.disabledAt && created.service === false,
            'C1. a create files the person at their createTimestamp',
            JSON.stringify(created));
    let page = await job.r.page({ list: 'dormant', per: 50 });
    t.check(page.rows.some(function (r) {
      return r.subject === s;
    }), 'C2. created two years ago and never seen: dormant');
    await job.r.noteSignIn('fay');
    page = await job.r.page({ list: 'dormant', per: 50 });
    t.check(!page.rows.some(function (r) {
      return r.subject === s;
    }) && job.store.get(s).basis === 'sign-in',
            'C3. a sign-in moves them off the dormant list');
    const sets = asked.sets.length;
    await job.r.noteSignIn('fay');
    t.check(asked.sets.length === sets,
            'C4. a second sign-in the same day writes nothing');
    clock.now += DAY;
    await job.r.entryChanged({ kind: 'updated', subject: s, username: 'fay',
      before: { uid: ['fay'] },
      after: { uid: ['fay'], pwdaccountlockedtime: ['000001010000Z'] } });
    const lockedAt = job.store.get(s).disabledAt;
    t.check(lockedAt === clock.now,
            'C5. a lock files them disabled from when it was seen');
    clock.now += DAY;
    await job.r.entryChanged({ kind: 'updated', subject: s, username: 'fay',
      before: { uid: ['fay'], pwdaccountlockedtime: ['000001010000Z'] },
      after: { uid: ['fay'], pwdaccountlockedtime: ['000001010000Z'],
               mail: ['f@example.com'] } });
    t.check(job.store.get(s).disabledAt === lockedAt,
            'C6. a later write keeps the instant the lock was first seen');
    await job.r.entryChanged({ kind: 'updated', subject: s, username: 'fay2',
      before: { uid: ['fay'], pwdaccountlockedtime: ['000001010000Z'] },
      after: { uid: ['fay2'] } });
    const row = job.store.get(s);
    t.check(row.disabledAt === 0 && row.username === 'fay2',
            'C7. an unlock and a rename are filed', JSON.stringify(row));
    await job.r.entryChanged({ kind: 'deleted:fay2', deleted: true,
      subject: s, username: 'fay2', before: { uid: ['fay2'] }, after: {} });
    t.check(!job.store.has(s), 'C8. a delete removes the row');
    const observer = require('../common/entry_observer');
    t.check(observer.watching().indexOf('common/account_review') >= 0,
            'C9. the watcher is registered with the entry observer');
  });
  log.debug('Leaving inStep().');
}

async function backfill(t) {
  log.debug('Entering backfill().');
  await withRealm(t, {}, async function () {
    const clock = { now: Date.parse('2027-02-01T00:00:00Z') };
    const asked = asking();
    const entries = [
      { dn: 'uid=gil', attributes: { uid: ['gil'],
          entryuuid: ['bbbbbbbb-0000-4000-8000-000000000201'],
          createtimestamp: ['20260901000000Z'],
          mfalastauthtime: ['20261001000000Z'] } },
      { dn: 'uid=hal', attributes: { uid: ['hal'],
          entryuuid: ['bbbbbbbb-0000-4000-8000-000000000202'],
          createtimestamp: ['20260902000000Z'],
          pwdaccountlockedtime: ['000001010000Z'] } },
      { dn: 'uid=ivy', attributes: { uid: ['ivy'],
          entryuuid: ['bbbbbbbb-0000-4000-8000-000000000203'],
          createtimestamp: ['20260903000000Z'] } }];
    const directory = {
      passkeyScanAsync: function (ask) {
        asked.scan = ask.attribute;
        entries.forEach(function (e) {
          ask.accept(ask.rowOf(e));
        });
        return Promise.resolve({ next: 'uid=ivy', read: entries.length,
                                 done: true });
      },
      usernameOfEntry: function (e) {
        return e.attributes.uid[0];
      }
    };
    const job = review(clock, asked, { directory: directory });
    const ivy = 'urn:uuid:bbbbbbbb-0000-4000-8000-000000000203';
    await job.r.file(ivy, { username: 'ivy', last: clock.now - DAY,
                            basis: 'sign-in' });
    const answer = await job.r.backfill();
    const gil = job.store.get('urn:uuid:bbbbbbbb-0000-4000-8000-000000000201');
    const hal = job.store.get('urn:uuid:bbbbbbbb-0000-4000-8000-000000000202');
    t.check(answer.done && answer.filed === 2 && asked.scan === '',
            'D1. the backfill reads the people a slice at a time and files ' +
            'the two with no row', JSON.stringify(answer));
    t.check(gil && gil.basis === 'mfa' &&
            gil.last === Date.UTC(2026, 9, 1) && gil.tracked === clock.now,
            'D2. a person with a multi-factor sign-in is filed at it, ' +
            'tracked from now', JSON.stringify(gil));
    t.check(hal && hal.basis === 'created' &&
            hal.disabledAt >= clock.now &&
            hal.disabledAt < clock.now + 28 * DAY,
            'D3. a locked account is filed disabled from when the ' +
            'backfill began, spread over the next four weeks',
            JSON.stringify(hal));
    t.check(job.store.get(ivy).basis === 'sign-in',
            'D4. a person already observed is left alone');
    const again = await job.r.backfill();
    t.check(again.done && again.read === 0,
            'D5. once done, a run reads nothing');
  });
  log.debug('Leaving backfill().');
}

async function deletes(t) {
  log.debug('Entering deletes().');
  await withRealm(t, {}, async function (realm) {
    const clock = { now: Date.parse('2032-01-01T00:00:00Z') };
    const asked = asking();
    const job = review(clock, asked);
    await job.r.file(subjectOf(300), { username: 'old', basis: 'sign-in',
      last: clock.now - 2000 * DAY, tracked: clock.now - 3000 * DAY });
    const off = await job.r.deleteAsync();
    t.check(off.skipped === 'off' && job.deleted.length === 0 &&
            /is 0/.test(job.r.offIn(realm.id)),
            'E1. by default the job deletes nobody, and says it is off',
            JSON.stringify(off));
  });
  await withRealm(t, { 'account.deleteDormantAfterDays': 30 },
                  async function (realm) {
    const clock = { now: Date.parse('2032-01-01T00:00:00Z') };
    const asked = asking();
    const job = review(clock, asked, { names: {
      [subjectOf(301)]: 'gone', [subjectOf(302)]: 'listed',
      [subjectOf(303)]: 'svc', [subjectOf(304)]: 'upgraded',
      [subjectOf(305)]: 'locked' },
    // The disabled person's entry is locked now: the job asks the entry,
    // not the row (#1590).
    stored: { [subjectOf(305)]: { attributes: {
      pwdAccountLockedTime: ['20311001000000Z'] } } } });
    // due: no sign-in for 365 + 30 days and more.
    await job.r.file(subjectOf(301), { username: 'gone', basis: 'sign-in',
      last: clock.now - 400 * DAY, tracked: clock.now - 900 * DAY });
    // listed, not yet due: 370 days.
    await job.r.file(subjectOf(302), { username: 'listed', basis: 'sign-in',
      last: clock.now - 370 * DAY, tracked: clock.now - 900 * DAY });
    // a service account, long idle.
    await job.r.file(subjectOf(303), { username: 'svc', basis: 'sign-in',
      last: clock.now - 900 * DAY, tracked: clock.now - 900 * DAY,
      service: true });
    // counted from creation, but tracked only since a month ago.
    await job.r.file(subjectOf(304), { username: 'upgraded',
      basis: 'created', last: clock.now - 900 * DAY,
      tracked: clock.now - 30 * DAY });
    // disabled for 90 + 30 days and more.
    await job.r.file(subjectOf(305), { username: 'locked', basis: 'sign-in',
      last: clock.now - 10 * DAY, disabledAt: clock.now - 130 * DAY });
    t.check(job.r.offIn(realm.id) === '',
            'E2. set above 0, the job is on');
    const run = await job.r.deleteAsync();
    const who = job.deleted.map(function (d) {
      return d.user;
    }).sort();
    t.check(who.join() === 'gone,locked',
            'E3. it deletes only the dormant and the disabled account that ' +
            'stayed listed the further days', JSON.stringify(who));
    t.check(job.deleted.every(function (d) {
      return d.action === 'delete' && d.ctx.via === 'job' &&
        /account\.delete-dormant/.test(d.ctx.actor) &&
        /^urn:uuid:/.test(d.ctx.expectSubject);
    }), 'E4. through the administrator\'s delete, as the job, naming ' +
       'the subject it expects');
    t.check(who.indexOf('svc') < 0 && who.indexOf('upgraded') < 0,
            'E5. never a service account, nor a person counted from ' +
            'before tracking began');
    t.check(!job.store.has(subjectOf(301)) && run.deleted === 2,
            'E6. a deleted account leaves the index', JSON.stringify(run));
    const row = job.audit.filter(function (a) {
      return a.action === 'account.dormant-delete';
    })[0];
    t.check(row && row.detail.deleted === 2,
            'E7. the run is audited', JSON.stringify(row));
  });
  log.debug('Leaving deletes().');
}

async function bounded(t) {
  log.debug('Entering bounded().');
  await withRealm(t, {}, async function (realm) {
    const clock = { now: Date.parse('2040-01-01T00:00:00Z') };
    const asked = asking();
    const job = review(clock, asked);
    // One person in each of twenty months, years back.
    for (let i = 0; i < 20; i += 1) {
      await job.r.file(subjectOf(400 + i), { username: 'm' + i,
        basis: 'sign-in', last: Date.UTC(2027, i, 15) });
    }
    asked.lookups.length = 0;
    const page = await job.r.page({ list: 'dormant', per: 500 });
    t.check(asked.lookups.length <= 400 &&
            asked.lookups.every(function (k) {
              return /^(h:a|hd:a:\d{4}-\d{2}|a:\d{4}-\d{2}-\d{2}:\d{2})$/
                .test(k);
            }),
            'F2. a page asks at most 400 equality questions of the index (' +
            asked.lookups.length + ')');
    const all = await allPages(job.r, 'dormant', 500);
    t.check(all.rows.length === 20,
            'F3. a page that ran out of questions hands on a cursor, and ' +
            'the pages together hold every row', String(all.rows.length) +
            ' rows, first page complete=' + page.complete);
    const registered = [];
    const mod = require('../common/account_review');
    const R = mod.AccountReview;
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
    const del = registered.filter(function (s) {
      return s.id === 'account.delete-dormant';
    })[0];
    t.check(registered.length === 2 && del && del.kind === 'cluster' &&
            del.scope === 'realm' && /is 0/.test(del.off(realm.id)),
            'F4. two cluster jobs per realm, the delete off by default',
            JSON.stringify(registered.map(function (s) {
              return s.id;
            })));
  });
  log.debug('Leaving bounded().');
}

async function review2375(t) {
  log.debug('Entering review2375().');
  // G1, G2, G3: one realm with the delete on.
  await withRealm(t, { 'account.deleteDormantAfterDays': 30 },
                  async function () {
    const clock = { now: Date.parse('2033-01-01T00:00:00Z') };
    const asked = asking();
    const old = clock.now - 800 * DAY;
    const s = function (n) {
      return subjectOf(500 + n);
    };
    const job = review(clock, asked, {
      names: { [s(0)]: 'alice-now', [s(1)]: '', [s(2)]: 'refresher',
               [s(3)]: 'holder', [s(4)]: 'admin1', [s(5)]: 'scimmed',
               [s(6)]: 'partnered', [s(7)]: 'plain', [s(8)]: 'busy',
               [s(9)]: '' },
      unreadable: [s(8)],
      nameless: [s(9)],
      subjects: { refresher: s(2) },
      admins: ['admin1'],
      holding: { holder: ['session:1'] },
      stored: { [s(5)]: { origin: 'scim', attributes: {} },
                [s(6)]: { origin: 'authentication', attributes: {
                  stsprovisionedby: ['federation:p1'] } } } });
    for (let n = 0; n < 10; n += 1) {
      await job.r.file(s(n), { username: n === 0 ? 'alice' : 'u' + n,
        last: old, basis: 'sign-in', tracked: old });
    }
    // G2: the refresh grant's activity, by subject, today.
    await job.r.noteActivity('refresher', s(2));
    const page = await allPages(job.r, 'dormant', 50);
    const listed = page.rows.map(function (r) {
      return r.subject;
    });
    t.check(listed.indexOf(s(2)) < 0 && listed.indexOf(s(4)) >= 0 &&
            listed.indexOf(s(5)) >= 0 && listed.indexOf(s(6)) >= 0,
            'G2a. a refresh grant keeps a person off the dormant list; ' +
            'administrators, SCIM and federated people are still listed',
            JSON.stringify(listed));
    const run = await job.r.deleteAsync();
    const who = job.deleted.map(function (d) {
      return d.user;
    }).sort();
    t.check(who.join() === 'alice-now,plain',
            'G1/G3. deleted are only the plain person and alice, under the ' +
            'name her subject has now', JSON.stringify(who));
    const alice = job.deleted.filter(function (d) {
      return d.user === 'alice-now';
    })[0];
    t.check(alice && alice.ctx.expectSubject === s(0),
            'G1a. the delete names the subject it expects',
            JSON.stringify(alice && alice.ctx));
    t.check(!job.store.has(s(1)) && run.gone === 1 &&
            job.deleted.every(function (d) {
              return d.user !== 'u1';
            }),
            'G1b. a subject that names nobody now loses its row and ' +
            'deletes nobody', JSON.stringify(run));
    t.check(job.store.has(s(8)) && job.store.has(s(9)) &&
            run.unresolved === 2 && job.deleted.every(function (d) {
              return d.user !== 'busy' && d.user !== 'u8' &&
                d.user !== 'u9';
            }),
            'N1/N2. a person whose entry cannot be read now (a spent ' +
            'budget, a resolver that threw) or carries no name is neither ' +
            'deleted nor forgotten: the row is kept for the next run',
            JSON.stringify({ unresolved: run.unresolved, gone: run.gone }));
    t.check(run.spared && run.spared.active === 1 &&
            run.spared.administrator === 1 && run.spared.scim === 1 &&
            run.spared.federated === 1,
            'G2b/G3a. a holder of a session, an administrator, a SCIM and ' +
            'a federated person are spared, and the run says why',
            JSON.stringify(run.spared));
    const config = require('../common/config');
    const set = config.setOverride('account.deleteIncludes',
                                   'administrators,scim,federated');
    t.check(!set || set.ok !== false,
            'G3b. account.deleteIncludes takes the three names',
            JSON.stringify(set));
    try {
      job.deleted.length = 0;
      await job.r.deleteAsync();
      const more = job.deleted.map(function (d) {
        return d.user;
      }).sort();
      t.check(more.join() === 'admin1,partnered,scimmed',
              'G3c. named in account.deleteIncludes they are deleted, ' +
              'and the holder of a session still is not',
              JSON.stringify(more));
    } finally {
      config.clearOverride('account.deleteIncludes');
    }
  });
  // G4: a large single-day bucket.
  await withRealm(t, {}, async function () {
    const clock = { now: Date.parse('2034-01-01T00:00:00Z') };
    const asked = asking();
    const job = review(clock, asked);
    const day = Date.parse('2031-06-15T08:00:00Z');
    for (let n = 0; n < 300; n += 1) {
      await job.r.file(subjectOf(600 + n), { username: 'd' + n, last: day,
        basis: 'sign-in', tracked: day });
    }
    asked.most = 0;
    asked.lookups.length = 0;
    const first = await job.r.page({ list: 'dormant', per: 50 });
    const firstLookups = asked.lookups.length;
    const all = await allPages(job.r, 'dormant', 50);
    const distinct = {};
    all.rows.forEach(function (r) {
      distinct[r.subject] = true;
    });
    t.check(asked.most > 0 && asked.most < 40 && firstLookups <= 40 &&
            first.rows.length === 50 &&
            Object.keys(distinct).length === 300 && all.rows.length === 300,
            'G4. three hundred people on one day: no lookup answers more ' +
            'than ' + asked.most + ' rows, the first page asked ' +
            firstLookups + ', and the pages hold each person once',
            JSON.stringify({ most: asked.most, first: firstLookups,
                             rows: all.rows.length }));
  });
  // G5, G6.
  await withRealm(t, {}, async function () {
    const clock = { now: Date.parse('2030-03-01T00:00:00Z') };
    const asked = asking();
    const s = subjectOf(950);
    const legacy = subjectOf(951);
    const entries = [
      { attributes: { uid: ['leg'],
          entryuuid: [legacy.replace(/^urn:uuid:/, '')],
          createtimestamp: ['20260301000000Z'] } }];
    const job = review(clock, asked, { directory: {
      passkeyScanAsync: function (ask) {
        entries.forEach(function (e) {
          ask.accept(ask.rowOf(e));
        });
        return Promise.resolve({ next: 'z', read: entries.length,
                                 done: true });
      },
      usernameOfEntry: function (e) {
        return e.attributes.uid[0];
      }
    } });
    await job.r.entryChanged({ kind: 'updated', subject: s, username: 'pre',
      before: { uid: ['pre'] },
      after: { uid: ['pre'], pwdaccountlockedtime: ['000001010000Z'],
               createtimestamp: ['20260401000000Z'] } });
    const row = job.store.get(s) || {};
    t.check(row.last === Date.UTC(2026, 3, 1) && row.basis === 'created' &&
            row.disabledAt === clock.now,
            'G5a. a lock seen before the backfill files the person at ' +
            'their creation and disabled, on a list, never at 0',
            JSON.stringify(row));
    // A row of the old shape: no last.
    job.store.set(legacy, { subject: legacy, username: 'leg', last: 0,
      basis: 'created', tracked: clock.now, disabledAt: 0, service: false,
      shard: 0 });
    await job.r.backfill();
    const done = job.store.get(legacy) || {};
    t.check(done.last === Date.UTC(2026, 2, 1) && done.basis === 'created',
            'G5b. the backfill completes a row left at 0',
            JSON.stringify(done));
    // G6: the watcher's write fails, and the next backfill makes it.
    const t2 = subjectOf(952);
    asked.failSets = 1;
    await job.r.entryChanged({ kind: 'created', subject: t2,
      username: 'late', before: {},
      after: { uid: ['late'], createtimestamp: ['20300101000000Z'] } });
    t.check(!job.store.has(t2),
            'G6a. the failed write left nothing (the setup)');
    const repaired = await job.r.backfill();
    t.check(job.store.has(t2) && repaired.repaired === 1,
            'G6b. the next backfill run makes the failed write',
            JSON.stringify(repaired));
  });
  log.debug('Leaving review2375().');
}

module.exports = {
  name: 'account_review',
  describe: 'Dormant and disabled accounts are flagged, not deleted (ASVS ' +
            '5.0.0 14.2.7): the paged lists, the index in step, the ' +
            'backfill, the optional delete job, and no full scan',
  run: async function (t) {
    log.debug('Entering run().');
    await lists(t);
    await inStep(t);
    await backfill(t);
    await deletes(t);
    await bounded(t);
    await review2375(t);
    log.debug('Leaving run().');
  }
};
