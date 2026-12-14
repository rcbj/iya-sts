// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kerberos/krb5_s2k_grace.js
//
// ===========================================================================
// WHEN A REALM'S GRACE FOR OLD-COUNT KERBEROS KEYS BEGAN (#2618, rcbj's
// decision 1; ASVS 5.0.0 11.4.2 and 11.4.4).
//
// 1.2.0 derives a person's RFC 8009 keys at `krb5.s2kIterations` (600,000 in
// product), and a key made earlier at 32,768 is derived again only when the
// person's password is next in hand here — which a person who signs in only
// with Kerberos never does, since an AS exchange carries no password. rcbj's
// decision: such a key is REFUSED once `krb5.s2kIterationsGraceDays` (90 in
// product) have passed since the upgrade first started, and one verified
// sign-in on the web derives it again. `krb5_person_keys.ts`'s
// `outdatedKeyRefusal()` asks this module when the grace began.
//
// **THE INSTANT IS RECORDED ONCE PER REALM, DURABLY, AND THE FIRST WRITER
// WINS.** `krb5.s2kGraceStart`, a per-realm persisted map in the GLOBAL tier
// (one row, `{ at }`, nobody's data; every cell must refuse alike), written
// by this module's scheduler job (`krb5.s2k-grace`, cluster, realm scope),
// which the scheduler runs on one node a slot. Two nodes at once still
// write one instant: the write takes a claim (`cluster/cluster_claims.js`,
// one atomic insert on a database store), catches up with the change log,
// reads the record again, and writes it in the same turn of the event loop
// only if it is still absent. The claim is KEPT on success, not released,
// so for its ten minutes no other node can write a second instant while
// the first is still on its way through the change log; it is released
// only when the write did not happen. A row once written is never
// rewritten: the job writes nothing while it holds one. The precedent is
// `common/xml_rsa_grandfathered.js`, one claim per step and the mark read
// again after it. **Two CELLS** each run the job against their own store;
// the global-tier row converges to one of the two instants written there,
// minutes apart at most.
//
// **DURABLE OR NOT AT ALL**, as for that precedent: where minted state does
// not persist (`persistence/persistence_minted.js`'s `enabled()` false — a
// memory or ldif store, a lone development process) the instant would be
// written again at every start and the grace would never end, so the job
// does not run there and nothing is refused. A development KDC records
// nothing either, since development never refuses.
//
// **WHY A JOB AND NOT THE KDC'S FIRST ASK.** The grace starts at the
// upgrade's first START, not at the first Kerberos sign-in after it, and an
// AS-REQ must not wait on a claim. The job runs within minutes of a start.
//
// **THE ADMINISTRATOR'S VIEW.** Once the grace has begun, the job counts the
// realm's people whose keys are below the count, at most once a day per
// process, and logs one summary line when any are left (no per-sign-in
// line: `krb5_person_keys.ts` logs a person at most once a day). The
// scheduler page shows the same count as the run's summary, and
// `/admin/kerberos/principals` marks each such person's row.
// ===========================================================================

const realms = require('../common/realms');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'sts-krb5-s2k-grace',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info'
});

// The job's id, and the record's key.
const JOB = 'krb5.s2k-grace';
const RECORD = 'start';
// How often the job runs: soon after a start, and the summary is held to
// once a day below.
const KerberosProperties = require('./properties');
const EVERY_MS = KerberosProperties.EVERY_MS;
// How long the claim is held once the instant is written: long enough for
// the change log to carry the row to every node.
const CLAIM_MS = KerberosProperties.CLAIM_MS;
const DAY_MS = 24 * 60 * 60 * 1000;

const store = realms.map({ persist: 'krb5.s2kGraceStart' });

// THE DAY EACH REALM'S SUMMARY WAS LAST COUNTED IN THIS PROCESS, by realm
// id: bounded by the realms. Read and written with no await between.
const summarised = new Map();

let installed = false;

/**
 * The ambient realm's record: `{ at }`, the ISO instant its grace began, or
 * null before it has been recorded.
 *
 * @returns {{ at: string } | null} the record
 */
function record() {
  log.debug("Entering record().");
  const row = store.get(RECORD) || null;
  log.debug("Leaving record().");
  return row && row.at && !Number.isNaN(Date.parse(String(row.at)))
    ? row : null;
}

/**
 * The grace as it stands in the ambient realm: when it began ('' when not
 * yet recorded), the days configured, when it ends and whether it has.
 *
 * @param {number} [nowMs] - the time to judge at; now by default
 * @returns {{ startedAt: string, days: number, endsAt: string,
 *   passed: boolean }} the state
 */
function state(nowMs) {
  log.debug("Entering state().");
  const row = record();
  const days = Math.max(0, Math.floor(Number(
    config.value('krb5.s2kIterationsGraceDays'))) || 0);
  if (!row) {
    log.debug("Leaving state(). Not begun.");
    return { startedAt: '', days: days, endsAt: '', passed: false };
  }
  const ends = Date.parse(String(row.at)) + days * DAY_MS;
  const now = typeof nowMs === 'number' ? nowMs : Date.now();
  log.debug("Leaving state(). passed=" + (now >= ends));
  return { startedAt: String(row.at), days: days,
           endsAt: new Date(ends).toISOString(), passed: now >= ends };
}

/**
 * Says whether a record written here would survive a restart: whether
 * minted state persists in this process.
 *
 * @returns {boolean} true when it would
 */
function durableHere() {
  log.debug("Entering durableHere().");
  let durable = false;
  try {
    durable = !!require('../persistence/persistence_minted').enabled();
  } catch (e) {
    log.debug("Caught in durableHere(): " + ((e && e.message) || e));
    durable = false;
  }
  log.debug("Leaving durableHere(). " + durable);
  return durable;
}

/**
 * Brings this process's copy of the store up to the change log, so a row
 * another node wrote is seen before this one decides to write.
 *
 * @returns {Promise<void>}
 */
async function catchUp() {
  log.debug("Entering catchUp().");
  try {
    const barrier = require('../cluster/cluster_barrier');
    if (barrier && typeof barrier.catchUp === 'function') {
      await barrier.catchUp('the Kerberos key grace record');
    }
  } catch (e) {
    // A process with no cluster has nothing to catch up with; the claim
    // still decides between two writers.
    log.debug("Caught in catchUp(): " + ((e && e.message) || e));
  }
  log.debug("Leaving catchUp().");
}

/**
 * Records the instant the ambient realm's grace began, once. Safe to call
 * from two processes at once: the claim decides which writes, and the
 * record is read again after it.
 *
 * @param {{ anywhere?: boolean }} [options] - `anywhere`: record even where
 *   the record is not durable (a test, or an operator who knows)
 * @returns {Promise<{ started?: boolean, already?: boolean, busy?: boolean,
 *   off?: boolean, at?: string }>} what happened
 */
async function startOnce(options) {
  log.debug("Entering startOnce().");
  const realmId = String(realms.currentId() || realms.DEFAULT_ID);
  if (!(options && options.anywhere) && !durableHere()) {
    log.debug("Leaving startOnce(). Not durable here.");
    return { off: true };
  }
  const held = record();
  if (held) {
    log.debug("Leaving startOnce(). Already.");
    return { already: true, at: held.at };
  }
  const claims = require('../cluster/cluster_claims');
  const won = await claims.claim({ scope: JOB + '.start', value: realmId,
                                   ttlMs: CLAIM_MS });
  if (!won || !won.ok) {
    log.debug("Leaving startOnce(). Busy.");
    return { busy: true };
  }
  let written = false;
  try {
    await catchUp();
    // READ AGAIN AND WRITTEN IN ONE TURN: nothing between this read and the
    // set below yields.
    const again = record();
    if (again) {
      log.debug("Leaving startOnce(). Recorded meanwhile.");
      return { already: true, at: again.at };
    }
    const at = new Date().toISOString();
    store.set(RECORD, { at: at });
    written = true;
    const now = state();
    log.info('krb5: the grace for Kerberos keys derived below ' +
             'krb5.s2kIterations began in realm ' + realmId + ' at ' + at +
             '; from ' + now.endsAt + ' (' + now.days + ' day(s)) a ' +
             'product KDC refuses such a key until the person signs in on ' +
             'the web once.');
    log.debug("Leaving startOnce(). Started.");
    return { started: true, at: at };
  } finally {
    if (!written) {
      // Given back only when nothing was written, so another process may
      // try; a written record keeps its claim for CLAIM_MS (see the header).
      await Promise.resolve(claims.release(won.handle)).catch(function (e) {
        log.debug("Caught in startOnce(): " + ((e && e.message) || e));
      });
    }
  }
}

/**
 * Counts the ambient realm's people whose keys are below the count a new
 * key gets, from the public key information only.
 *
 * @returns {{ count: number, sample: string[] }} how many, and the first
 *   few names
 */
function countOutdated() {
  log.debug("Entering countOutdated().");
  const personKeys = require('./krb5_person_keys');
  let count = 0;
  const sample = [];
  (personKeys.listPeopleKeys() || []).forEach(function (row) {
    if (personKeys.infoBelowCount(row.info)) {
      count += 1;
      if (sample.length < 5) {
        sample.push(String(row.username));
      }
    }
  });
  log.debug("Leaving countOutdated(). " + count);
  return { count: count, sample: sample };
}

/**
 * The job's body in one realm: records the grace's start, then, once a day
 * per process, counts who still holds an old-count key and logs a summary.
 *
 * @param {{ anywhere?: boolean }} [options] - passed to `startOnce()`
 * @returns {Promise<any>} what happened, with `summary`
 */
async function runOnce(options) {
  log.debug("Entering runOnce().");
  const personKeys = require('./krb5_person_keys');
  if (!personKeys.productKdc()) {
    log.debug("Leaving runOnce(). Development KDC.");
    return { off: true, summary: 'development KDC: nothing is refused' };
  }
  let started;
  try {
    started = await startOnce(options);
  } catch (e) {
    log.error(errorCodes.tag('STS-KRB-0269') + 'krb5: the start of the ' +
              'grace for old-count Kerberos keys could not be recorded in ' +
              'realm ' + realms.currentId() + ' (' + ((e && e.message) || e) +
              '); the next run tries again, and nothing is refused ' +
              'meanwhile.');
    throw e;
  }
  if (started.off || started.busy) {
    log.debug("Leaving runOnce(). " + (started.off ? 'Off.' : 'Busy.'));
    return Object.assign({}, started, {
      summary: started.off ? 'not durable here'
        : 'another process is recording the start' });
  }
  const realmId = String(realms.currentId() || realms.DEFAULT_ID);
  const day = new Date().toISOString().slice(0, 10);
  const grace = state();
  if (summarised.get(realmId) === day) {
    log.debug("Leaving runOnce(). Counted today.");
    return Object.assign({}, started, { grace: grace,
      summary: 'grace began ' + grace.startedAt + ', ends ' +
               grace.endsAt });
  }
  summarised.set(realmId, day);
  const outdated = countOutdated();
  if (outdated.count) {
    log.info('krb5: ' + outdated.count + ' person(s) in realm ' + realmId +
             ' hold Kerberos keys derived below krb5.s2kIterations (' +
             outdated.sample.join(', ') +
             (outdated.count > outdated.sample.length ? ', ...' : '') +
             '); ' + (grace.passed ? 'they are refused since '
               : 'they are refused from ') + grace.endsAt +
             ' until they sign in on the web once.');
  }
  log.debug("Leaving runOnce(). " + outdated.count);
  return Object.assign({}, started, { grace: grace, outdated: outdated.count,
    summary: outdated.count + ' person(s) below the count; ' +
             (grace.passed ? 'refused since ' : 'refused from ') +
             grace.endsAt });
}

/**
 * Why the job is off in a realm.
 *
 * @param {string} _realmId - the realm
 * @returns {string} the reason, or ''
 */
function offReason(_realmId) {
  log.debug("Entering offReason().");
  if (!durableHere()) {
    log.debug("Leaving offReason(). Not durable.");
    return 'minted state does not persist in this process, so the start ' +
           'would be recorded again after a restart; nothing is refused';
  }
  log.debug("Leaving offReason().");
  return '';
}

/**
 * Registers the job. Called from `common/protocol_stack.ts`.
 *
 * @param {any} [schedulerInstance] - a scheduler to register with (a test's)
 * @returns {boolean} true when it was registered here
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
    title: 'Grace for old-count Kerberos keys',
    describe: 'Per realm, records once when the grace for Kerberos keys ' +
              'derived below krb5.s2kIterations began, and counts once a ' +
              'day who still holds one; after ' +
              'krb5.s2kIterationsGraceDays a product KDC refuses those ' +
              'keys (#2618).',
    owner: 'kerberos/krb5_s2k_grace.js',
    kind: 'cluster', scope: 'realm',
    everyMs: function () {
      return EVERY_MS;
    },
    off: function (realmId) {
      return offReason(realmId);
    },
    manual: true,
    run: function () {
      return runOnce();
    }
  });
  // Set after the registration, never before (`cluster/CLAUDE.md`).
  installed = true;
  log.debug("Leaving install().");
  return true;
}

module.exports = {
  JOB: JOB,
  record: record,
  state: state,
  startOnce: startOnce,
  runOnce: runOnce,
  countOutdated: countOutdated,
  install: install
};
