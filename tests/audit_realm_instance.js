// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/audit_realm_instance.js
//
// ===========================================================================
// A REALM DEFINED AGAIN READS NONE OF THE AUDIT ROWS OF THE ONE THAT WENT
// (#2403). The table keys a row by the realm's id, and since #2403 the purge
// removes only rows older than thirty days, so a realm removed and defined
// again under the same id within that time would otherwise read its
// predecessor's rows. In process, with `persistence/audit_store`'s two read
// doors replaced for the read (a stand-in for the table):
//
//   1. a realm reads the stored rows recorded since it was defined, and
//      not the older ones under its id;
//   2. after a remove and a define again, the earlier instance's rows,
//      older than the new one, are not read;
//   3. the default realm, never removed, reads every row;
//   4. a store whose retention functions predate the thirty-day floor is
//      reported on the audit-append-only requirement.
// ===========================================================================

const path = require('path');
const bunyan = require('bunyan');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');
const log = bunyan.createLogger({ name: 'audit_realm_instance',
  level: process.env.LOG_LEVEL || 'info' });

async function run(t) {
  log.debug("Entering run().");
  const realms = require(ROOT + '/common/realms');
  const audit = require(ROOT + '/common/audit');
  const store = require(ROOT + '/persistence/audit_store');
  const saved = { active: store.active, newest: store.newest };
  const ID = 'audit-instance-2403';
  let table = [];
  store.active = function () {
    return true;
  };
  store.newest = function () {
    return Promise.resolve(table.slice(0));
  };
  const read = async function (realm) {
    log.debug("Entering read().");
    const rows = await realms.run(realm, async function () {
      await audit.fresh();
      return audit.list().filter(function (row) {
        return String(row.origin) === 'stand-in';
      }).map(function (row) {
        return row.action;
      });
    });
    log.debug("Leaving read().");
    return rows;
  };
  try {
    realms.create({ id: ID, name: 'audit instance' });
    const first = realms.get(ID);
    const since = Number(first.createdAt);
    table = [
      { seq: 1, origin: 'stand-in', at: since - 60000, action: 'before' },
      { seq: 2, origin: 'stand-in', at: since + 1, action: 'mine' }];
    t.equal((await read(first)).join(','), 'mine',
            '1: a realm reads its own rows, not older ones under its id');

    realms.remove(ID);
    await new Promise(function (r) {
      setTimeout(r, 5);
    });
    realms.create({ id: ID, name: 'audit instance, again' });
    const second = realms.get(ID);
    t.check(Number(second.createdAt) > since,
            'the realm defined again is a later instance');
    table = [
      { seq: 1, origin: 'stand-in', at: since - 60000, action: 'before' },
      { seq: 2, origin: 'stand-in', at: since + 1, action: 'mine' },
      { seq: 3, origin: 'stand-in', at: Number(second.createdAt) + 1,
        action: 'new' }];
    t.equal((await read(second)).join(','), 'new',
            '2: the earlier instance\'s rows are not read by the new one');

    const all = await read(realms.get(realms.DEFAULT_ID));
    t.equal(all.join(','), 'new,mine,before',
            '3: the default realm reads every row');

    // 4. A store whose functions predate the floor is reported (#2403).
    const mode = require(ROOT + '/common/mode');
    const savedProbe = store.lastProbe;
    const rowOf = function () {
      log.debug("Entering rowOf().");
      log.debug("Leaving rowOf().");
      return mode.report().requirements.filter(function (one) {
        return one.id === 'audit-append-only';
      })[0] || {};
    };
    try {
      store.lastProbe = function () {
        return { present: true, functions: true, writable: false,
                 floor: false };
      };
      t.check((rowOf().waived || []).some(function (one) {
        return one.requirement === 'audit-retention-floor';
      }), '4: functions without the floor are reported not met',
              JSON.stringify(rowOf().waived));
      store.lastProbe = function () {
        return { present: true, functions: true, writable: false,
                 floor: true };
      };
      t.check(!rowOf().waived, '4: with the floor, nothing is reported');
      store.lastProbe = function () {
        return { present: true, functions: true, writable: false,
                 floor: null };
      };
      t.check(!rowOf().waived,
              '4: a driver that cannot say (floor null) is not reported');
    } finally {
      store.lastProbe = savedProbe;
    }
  } finally {
    store.active = saved.active;
    store.newest = saved.newest;
    try {
      realms.remove(ID);
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'audit_realm_instance',
  describe: 'a realm defined again reads none of its predecessor\'s audit ' +
            'rows (#2403)',
  run: run
};
