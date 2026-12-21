// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kerberos/krb5_keytab_backfill.js
//
// ===========================================================================
// THE KEYTABS EXPORTED BEFORE 1.2.0, FOUND IN THE AUDIT LOG (#2404, the
// review of #2408's B1).
//
// rcbj's option B warns a person who exported a keytab that their next
// sign-in with their password derives their Kerberos keys again and the
// keytab stops working. `krb5_person_keys.ts` reads a mark,
// `keytab: { kvno, exportedAt }`, on the person's public key information —
// and only 1.2.0's exports write it. 1.1.0 already had person keytabs
// (#59), and every export made with it is in the audit log as a
// `krb5.keytab.person` row: the principal as `target`, the kvno and the
// source in `detail`. So this job, once per realm and cell, turns those
// rows into marks.
//
// **BOUNDED.** The audit log a realm keeps is its newest `audit.maxEvents`
// rows (the `audit.retain` job's bound), and `audit.fresh()` reads exactly
// those, every process's; this job reads them once, takes each principal's
// newest password-derived export, and marks a person only where that
// export holds the kvno their keys hold now (an export of an older kvno
// stopped working already). The marks are written `SLICE` people at a
// time, a turn of the event loop between, `ctx.stillOwner()` asked before
// each slice; a run that stops is the next run's to finish.
//
// **WHAT A PRUNED LOG LEAVES, AND THE RULE FOR IT.** An export made before
// the oldest row the realm still holds is not found. The record says when
// that row was (`horizon`), and `Krb5PersonKeys.mayHaveExported()` warns a
// person with no mark whose keys are below the wanted count and were derived
// before it: their export, if any, would have been there. A derivation at
// or after the horizon has every export since it in the log, so no mark
// there means none was made. Until this job has run in the realm, every
// such person is warned. So "whoever exported one is warned beforehand"
// holds; the cost is a warning for some who did not.
//
// **WHERE IT IS KEPT.** `krb5.keytabBackfill`, a per-realm persisted map in
// the cell tier: a cell's audit log and people are its own. Two processes
// at once: the scheduler runs a cluster job on one node a slot, the mark
// writes are idempotent (a person already marked is left), and the record
// is written last.
// ===========================================================================

const realms = require('../common/realms');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'sts-krb5-keytab-backfill',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info'
});

// The job's id, and its record's key.
const JOB = 'krb5.keytab-export-backfill';
const RECORD = 'record';
// How often a realm not yet backfilled is tried, and the people a slice.
const KerberosProperties = require('./properties');
const EVERY_MS = KerberosProperties.EVERY_MS;
const SLICE = KerberosProperties.SLICE;

const store = realms.map({ persist: 'krb5.keytabBackfill' });

let installed = false;

/**
 * The ambient realm's backfill record: `{ complete, horizon, at, marked }`,
 * or null before it has been made. `horizon` is when the oldest audit row
 * the realm still held then was written ('' when it held none).
 *
 * @returns the record, or null
 */
function state() {
  log.debug("Entering state().");
  const row = store.get(RECORD) || null;
  log.debug("Leaving state().");
  return row && row.complete ? row : null;
}

/**
 * An audit row's time as milliseconds: rows carry a number, a stored or
 * older one may carry ISO text.
 *
 * @param at - the row's `at`
 * @returns milliseconds, or NaN
 */
function msOf(at) {
  log.debug("Entering msOf().");
  const n = typeof at === 'number' ? at
    : (/^[0-9]+$/.test(String(at || '')) ? Number(at) : Date.parse(String(at)));
  log.debug("Leaving msOf().");
  return n;
}

/**
 * Reads the realm's retained audit rows: each principal's newest
 * password-derived keytab export, and the oldest row's time.
 *
 * @param audit - the audit module
 * @param realm - this realm's Kerberos realm name
 * @returns a promise of `{ exports: Map<username, { kvno, at }>, horizon }`,
 *   `at` in milliseconds and `horizon` ISO text ('' when nothing is held)
 */
async function readExports(audit, realm) {
  log.debug("Entering readExports().");
  await audit.fresh();
  const rows = audit.list();
  let oldest = NaN;
  const exports = new Map();
  rows.forEach(function (row) {
    const at = msOf(row && row.at);
    if (at > 0 && !(oldest <= at)) {
      oldest = at;
    }
    if (!row || row.action !== 'krb5.keytab.person' ||
        row.outcome === 'refused' || row.outcome === 'error') {
      return;
    }
    const detail = row.detail || {};
    if (detail.source !== 'password' || detail.kvno == null) {
      return;
    }
    const target = String(row.target || '');
    const cut = target.lastIndexOf('@');
    if (cut <= 0 || target.slice(cut + 1) !== realm) {
      return;
    }
    const name = target.slice(0, cut);
    const held = exports.get(name);
    if (at > 0 && (!held || at > held.at)) {
      exports.set(name, { kvno: Number(detail.kvno), at: at });
    }
  });
  log.debug("Leaving readExports(). " + exports.size + " export(s).");
  return { exports: exports,
           horizon: oldest > 0 ? new Date(oldest).toISOString() : '' };
}

/**
 * Backfills the ambient realm, once.
 *
 * @param ctx - the scheduler's context (`stillOwner()`), or nothing
 * @returns a promise of `{ marked, already, partial, off }`
 */
async function backfillOnce(ctx) {
  log.debug("Entering backfillOnce().");
  const personKeys = require('./krb5_person_keys');
  if (!personKeys.productKdc()) {
    log.debug("Leaving backfillOnce(). Development KDC.");
    return { off: true };
  }
  if (state()) {
    log.debug("Leaving backfillOnce(). Already.");
    return { already: true, marked: state().marked };
  }
  const principals = require('./krb5_principals.js');
  const audit = require('../common/audit');
  const realmId = String(realms.currentId() || realms.DEFAULT_ID);
  let read;
  try {
    read = await readExports(audit, String(principals.REALM));
  } catch (e) {
    log.error(errorCodes.tag('STS-KRB-0266') + 'krb5: the audit log of ' +
              'realm ' + realmId + ' could not be read for the keytab ' +
              'backfill (' + ((e && e.message) || e) + '); the next run ' +
              'tries again.');
    throw e;
  }
  const names = Array.from(read.exports.keys()).sort();
  let marked = 0;
  for (let i = 0; i < names.length; i++) {
    if (i % SLICE === 0) {
      if (ctx && typeof ctx.stillOwner === 'function' && !ctx.stillOwner()) {
        log.debug("Leaving backfillOnce(). No longer the owner.");
        return { partial: true, marked: marked };
      }
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
    }
    const name = names[i];
    const found = read.exports.get(name);
    const now = personKeys.personKerberosState(name);
    const keys = now && now.keys;
    const kvno = keys && keys.kvno != null ? Number(keys.kvno) : null;
    if (kvno === null || kvno !== found.kvno) {
      continue;
    }
    try {
      if (await personKeys.recordKeytabExport(name, found.kvno,
                                              new Date(found.at),
                                              { backfill: true })) {
        marked += 1;
      }
    } catch (e) {
      log.error(errorCodes.tag('STS-KRB-0266') + 'krb5: the keytab ' +
                'backfill could not mark ' + name + ' in realm ' + realmId +
                ' (' + ((e && e.message) || e) + '); the next run tries ' +
                'again.');
      throw e;
    }
  }
  store.set(RECORD, { complete: true, horizon: read.horizon,
                      at: new Date().toISOString(), marked: marked });
  log.info('krb5: the keytab exports of realm ' + realmId + ' were read ' +
           'from its audit log back to ' + (read.horizon || 'now') + ': ' +
           marked + ' person(s) marked.');
  log.debug("Leaving backfillOnce(). " + marked);
  return { marked: marked };
}

/**
 * Why the job is off in a realm.
 *
 * @param realmId - the realm
 * @returns the reason, or ''
 */
function offReason(realmId) {
  log.debug("Entering offReason().");
  const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
  const done = realms.run(realm, function () {
    return state();
  });
  log.debug("Leaving offReason().");
  return done ? 'backfilled on ' + done.at : '';
}

/**
 * Registers the job. Called from `common/protocol_stack.ts`.
 *
 * @param schedulerInstance - a scheduler to register with (a test's)
 * @returns true when it was registered here
 */
function install(schedulerInstance) {
  log.debug("Entering install().");
  const scheduler = schedulerInstance || require('../cluster/scheduler');
  if ((installed && !schedulerInstance) || scheduler.job(JOB)) {
    installed = true;
    log.debug("Leaving install(). Registered.");
    return false;
  }
  scheduler.register({
    id: JOB,
    title: 'Keytab exports read from the audit log',
    describe: 'Once per realm, marks each person whose keytab, exported ' +
              'before 1.2.0, still holds their current key version, from ' +
              'the krb5.keytab.person rows the audit log keeps, so they are ' +
              'warned before their next sign-in supersedes it; off once the ' +
              'realm is done (#2404).',
    owner: 'kerberos/krb5_keytab_backfill.js',
    kind: 'cluster', scope: 'realm',
    everyMs: function () {
      return EVERY_MS;
    },
    off: function (realmId) {
      return offReason(realmId);
    },
    manual: true,
    run: function (ctx) {
      return backfillOnce(ctx).then(function (done) {
        return Object.assign({}, done, {
          summary: done.off ? 'development KDC'
            : (done.already ? 'already backfilled'
              : (done.partial ? 'continues next run'
                : done.marked + ' person(s) marked'))
        });
      });
    }
  });
  // Set after the registration, never before (`cluster/CLAUDE.md`).
  installed = true;
  log.debug("Leaving install().");
  return true;
}

module.exports = {
  JOB: JOB,
  state: state,
  backfillOnce: backfillOnce,
  install: install
};
