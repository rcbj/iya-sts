// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence/persistence_replication.js
//
// ---------------------------------------------------------------------------
// SEVERAL PROCESSES AGAINST ONE STORE, AND THE SENTENCE THIS REVERSES.
//
// `persistence/CLAUDE.md` and `persistence.js`'s header both said it, in the
// section called THE SEAM: **persistence is not coordination.** Two processes
// pointed at one database each held their own copy of the directory in memory,
// each wrote their own changes down, and neither saw the other's until it
// restarted. That was stated rather than discovered, on purpose, and it was
// the honest description of what existed.
//
// This is the phase that closes it, and it covers EVERY kind of row rather
// than the directory alone — a service where two processes agree about who
// exists and disagree about who is signed in would be worse than one that
// admitted it shared nothing.
//
// ---------------------------------------------------------------------------
// THE ONE SENTENCE: THE CHANGE LOG IS THE CONTRACT, THE NOTIFICATION IS ONLY
// LATENCY.
//
// `sts_changes` is a monotonic log written INSIDE the transaction that made
// each change. A process remembers the highest `seq` it has applied and asks
// for everything after it. `LISTEN`/`NOTIFY` wakes that ask early and is
// allowed to fail in every way a best-effort mechanism can fail — dropped
// connection, at-most-once delivery, an 8000-byte payload limit — because
// losing a notification costs latency and never a change.
//
// **THIS IS THE ARGUMENT `xacml-pep/` ALREADY MAKES ABOUT ITS OWN PULL**, and
// citing it is the point: this repository has run exactly this trade once
// before, in the one other place where the alternative was a push nobody could
// guarantee. The nudge there is an optimisation over the polling interval and
// never a replacement for it. So it is here.
//
// The alternative that gets proposed first is an ORM with change tracking, and
// it does not fit for a reason that is about this service rather than about
// any ORM. **THE AUTHORITY HERE IS AN IN-MEMORY MAP**, read SYNCHRONOUSLY by
// every protocol module inside a request — `ldap_server.js`'s `entries`,
// `authn.js`'s `sessions` — and the database is a write-behind mirror of it.
// What is needed is therefore cache coherence, not data access: something has
// to get another process's write INTO this process's Map. An ORM solves the
// layer below that, would add a second schema definition beside
// `postgres/schema.sql` for the two to drift apart, and routing reads through
// it would make every one of those synchronous lookups an `await` — which is
// not a feature, it is a rewrite of the service.
//
// ---------------------------------------------------------------------------
// LAST WRITER WINS, PER ROW — AND THE TWO SHAPES WHERE THAT IS WRONG.
//
// A row is whole-valued, so a later write replaces an earlier one and both
// processes converge on it. That is EXACTLY the semantics a single process
// already has for two concurrent requests, which is what makes it the safe
// answer: nothing anybody relies on changes.
//
// It is wrong for two shapes, and both are handled by the store DECLARING
// which it is (`merge:` in `common/realms.js`):
//
//   * **A COUNTER.** `nums.callTotal++` is this process's tally. Two processes
//     overwriting each other's row silently loses counts and the number stays
//     plausible, which is what makes it hard to notice. So a counter store
//     writes ONE ROW PER ORIGIN, each process writes only its own, and the
//     console sums them on read.
//   * **AN APPEND-ONLY RING.** The audit log is a sequence of events, not a
//     value. Overwriting would throw away another process's events; merging
//     the arrays in memory and writing the result back would make each process
//     re-report the other's events as its own. So it is the same answer: one
//     row per origin, holding that origin's own events, merged on read.
//
// Both of those are `merge: 'own'` — "this row is MINE and I never write
// anybody else's" — and the fan-in happens where the value is REPORTED rather
// than where it is stored. `remoteRows()` below is that fan-in.
//
// ---------------------------------------------------------------------------
// WHAT STILL DOES NOT COORDINATE, SAID PLAINLY.
//
//   * **THE SOCKETS.** The KDC, the LDAP listeners, the main port, SPIFFE's
//     gRPC sockets and the debugger listener are bound per process.
//     Coordination is about state, and a socket is not state.
//   * ~~**THE REPLAY CACHES AND THE DPoP `jti` SETS CONVERGE RATHER THAN
//     SYNCHRONISE.**~~ No longer, since #46 (2026-09-14): every single-use
//     value — a code, a DPoP `jti`, an artifact, a Kerberos Authenticator — is
//     spent through `cluster/cluster_claims.js`'s atomic claim in the store,
//     so a value one process accepted is refused by every other at once. The
//     window this line described, the size of the convergence lag, is closed
//     (#1319 took the claim out of `/admin/persistence` too).
//   * **`ldap.maxEntries` IS STILL A CEILING ON WHAT THIS PROCESS HOLDS**,
//     which stops meaning "the size of the directory" when the store is
//     shared.
//
// ---------------------------------------------------------------------------
// A LIBRARY, HANDED ITS DRIVER (rule 3). Registers no route, requires
// `persistence.js` for nothing, and takes its appliers as an argument — which
// is what lets `tests/replication.js` drive the whole of it against a stub with
// no database.
// ---------------------------------------------------------------------------

const bunyan = require('bunyan');
const config = require('../common/config');
const realms = require('../common/realms');
// A LEAF with no requires: the failure codes on the log lines below. NOT
// audit.js, which requires THIS file — a require back would close a cycle.
const errorCodes = require('../common/error_codes');
const LogInterval = require('../common/log_interval');
// The table active-active mode is held to. A LEAF.
const capabilities = require('../cluster/cluster_capabilities');
const PersistenceProperties = require('./properties');

// ---------------------------------------------------------------------------
// ONE INSTANCE PER CHANGE LOG (#98, 2026-09-28).
//
// A service deployed as cells has TWO change logs a process follows: its
// cell's own database and the global tier's (`persistence/CLAUDE.md`,
// *Tiers*). Each is the whole contract of this file for its own database —
// its own high-water mark, holes, pull job and trim — and nothing about one
// is true of the other, so this file builds an INSTANCE per log rather than
// teaching one set of variables about two sequences that cannot be compared.
//
// The module's own exports are the instance for the process's main log —
// the cell's, or the only one in single-cell mode — so every caller that
// required this file before cells existed reads exactly what it did.
// `persistence.js` builds the global one with `createReplication('global')`;
// its pull and trim jobs carry the label in their ids.
// ---------------------------------------------------------------------------
/**
 * Builds a follower of one store's change log.
 *
 * @param label - '' for the process's main log, or a name ('global') that
 *   the jobs and the log lines of this instance carry
 * @returns the instance: `start`, `stop`, `syncNow`, `pull`, `wake`,
 *   `status` and the rest of the module's interface
 */
function createReplication(label) {
  const tierLabel = String(label || '');
  const log = bunyan.createLogger({ name: 'sts-persistence-replication' +
                                          (tierLabel ? '-' + tierLabel : '') });
  // REGISTERED SINCE #2101 (2026-12-19), so `global.logLevel` reaches it:
  // it kept the level bunyan gave it (info) whatever the setting said, and
  // the per-row "applied seq" line below, which a stale read across nodes
  // is told by, could never be written.
  config.registerLogger(log);
  log.debug("Entering createReplication(). " + (tierLabel || 'main'));

  // The driver, and the appliers `persistence.js` hands over — one per kind.
  let driver = null;
  let appliers = null;

  // WHO THIS PROCESS IS, from the driver. It is the SECOND place a process's
  // own
  // rows are skipped, and that is belt-and-braces rather than a duplicate: the
  // first is the `origin <> $2` in `changesSince()`'s SQL. A driver that forgot
  // that clause — or a future driver written against this interface — would
  // produce the one failure in this whole feature that is UNBOUNDED. Each
  // process would apply its own write, journal it, flush it, and wake the
  // other,
  // for ever; both services would answer perfectly correctly the whole time,
  // and
  // the only symptom would be a database doing thousands of writes a second
  // while nothing at all is happening. A string comparison per row is a cheap
  // price for making that unreachable from either side.
  let origin = '';

  // The high-water mark: every change up to and including this one has been
  // applied here. `start()` sets it from the seq its caller passes.
  // persistence.js samples that seq when the store opens, before any row is
  // read back (#619, #804), so a commit during the restore stays above it.
  // With no seq, `start()` reads the head at the call.
  //
  // **SINCE 2026-09-14 (#46) IT IS A LOW-WATER MARK AND `highest` IS BESIDE
  // IT.** `applied` is "every seq at or below this is applied or given up on";
  // `highest` is the newest seq applied; the seqs between them that were not
  // yet
  // visible are `gaps`. See page() for why the reader no longer stops at a
  // hole.
  let applied = 0;
  let highest = 0;
  // ---------------------------------------------------------------------------
  // THE NUMBERS THIS PROCESS STEPPED OVER (#46, #677, #3459).
  //
  // Each entry is `{ lo, hi, since, mark, present, presentSum, span }`,
  // lowest first and
  // none overlapping: when this process first saw its numbers missing, what
  // the database said of them last (proveGaps()), and how many rows of the
  // log lie inside it (`present`). An entry and not a number each, because a
  // sequence can jump by millions (a `setval()`, a dump restored out of step)
  // and one entry a number held the event loop until the node left its
  // cluster.
  //
  // A RUN holds missing numbers only, and `present` is 0. A SPAN (`span`) is
  // runs made one to bound what is remembered (boundGaps()): it holds rows
  // this process has applied too, `present` of them when it was last read,
  // or null until it has been. Both are given up by one question: nobody can
  // still write a number of it, and the log holds exactly `present` rows of
  // it, whose numbers add up to `presentSum` (a decimal string): the same
  // count and the same sum, so that a row trimmed from it and a late one
  // committed in it are not taken for no change.
  //
  // One large transaction looks like a jump too (#3459): it takes a number
  // for every row and shows them all at its commit. A wide entry is read from
  // its beginning to its end in every pull, a page at a time, and what was
  // found is taken out of it (readRun()).
  //
  // An entry up to HOLE_SPAN_LIMIT numbers is asked for by its numbers, many
  // entries in one statement; a wider one, and every span, by where it begins.
  // ---------------------------------------------------------------------------
  const HOLE_SPAN_LIMIT = 1000;
  // The poll where the store sends no nudge (#677). See intervalMs().
  const NO_NUDGE_INTERVAL_MS = 1000;
  let gaps = [];
  // How many numbers one statement asks for: each is a bound value, and
  // PostgreSQL takes at most 65,535.
  const NUMBERS_PER_READ = PersistenceProperties.CHANGE_NUMBERS_PER_READ;

  let unwatch = null;
  let running = false;   // one catch-up at a time
  // WHEN A MISSING NUMBER IS GIVEN UP: WHEN THE DATABASE SAYS SO (#3459). A
  // missing number is a transaction still committing, or one that rolled
  // back. An entry that has been missing for GAP_PROOF_AGE_MS is put to the
  // database every GAP_PROOF_EVERY_MS, GAPS_PER_PROOF of them at a time, and
  // is given up only once nobody who could still write a number of it is
  // left and the log holds no row of it beyond the `present` this process
  // has applied (the driver's `changeGapsGone()`). GAP_PROOF_AGE_MS only
  // spares the database the question: the answer is as sound for a younger
  // entry. HOLE_EXPIRE_MS is for a driver that cannot be asked: a double,
  // none of the service's own.
  const GAP_PROOF_AGE_MS = PersistenceProperties.CHANGE_GAP_PROOF_AGE_MS;
  const GAP_PROOF_EVERY_MS = PersistenceProperties.CHANGE_GAP_PROOF_EVERY_MS;
  const GAPS_PER_PROOF = PersistenceProperties.CHANGE_GAPS_PER_PROOF;
  let lastProofAt = 0;
  const HOLE_EXPIRE_MS = 10 * 60 * 1000;
  // THE BOUNDS ON WHAT IS REMEMBERED (boundGaps()): MAX_HOLES numbers asked
  // for one by one, and MAX_WIDE entries read page by page, since each costs
  // statements in every pull. Beyond them NOTHING IS GIVEN UP: the youngest
  // entries become one span, and every older one keeps when it was first
  // seen and what the database said of it, so the oldest are still proven
  // and the position still moves. A row applied twice is harmless, one never
  // applied is not.
  const MAX_HOLES = PersistenceProperties.CHANGE_MISSING_MAX;
  const MAX_WIDE = PersistenceProperties.CHANGE_WIDE_RUNS_MAX;
  let holesAbandoned = 0;
  // How long syncNow() may spend reaching its guarantee. See step() in
  // syncNow().
  const SYNC_DEADLINE_MS = 4600;
  // How many times a change sealed under a data key this process does not
  // hold yet is tried again after the key rows are read again, and the
  // pause between (2026-10-27; applyRows()).
  const SEALED_ROW_RETRIES = 5;
  const SEALED_ROW_RETRY_PAUSE_MS = 200;
  // Rows applied between two turns of the event loop (#704; applyRows()).
  // Small: a turn costs a few microseconds, and a page is at most PAGE rows,
  // so twenty turns a full page add nothing a barrier's deadline would see.
  const APPLY_YIELD_EVERY = 25;
  // Directory changes of a realm this process does not define yet, kept by
  // kind, realm and key until the realm's own row has been applied
  // (2026-10-27; applyRows()), and the time after which one is given up.
  const deferredRows = new Map();
  const DEFERRED_ROW_EXPIRE_MS = 10 * 60 * 1000;
  // How many pulls have STARTED, and the start number of the newest one that
  // FINISHED. See syncNow(): a barrier waits for a pull that began after it
  // read
  // its target.
  let pullsStarted = 0;
  let lastCompletedStartNo = 0;
  // WHEN THAT NEWEST FINISHED PULL STARTED (#2101), for the barrier's line:
  // a request whose barrier was met by a pull that started before the
  // request arrived was met too early, and only the instant can show it.
  let lastCompletedStartedAt = 0;
  // When this process last knew what the others had written: the start, and
  // then each pull that completed, by when it read its last page; and when a
  // running one last applied a row it had not before. `hearing()`.
  let heardAt = 0;
  let progressAt = 0;
  let progress = { from: -1, rows: 0 };

  // Whether an entry is read from where it begins rather than by its
  // numbers. Called for every entry of a bound or a re-check, so no
  // Entering/Leaving pair: the entries number up to MAX_HOLES.
  function isWide(gap) {
    return gap.span === true || gap.hi - gap.lo + 1 > HOLE_SPAN_LIMIT;
  }

  // How many numbers are missing in entries that are not wide.
  function missingNumbers() {
    log.debug("Entering missingNumbers().");
    log.debug("Leaving missingNumbers().");
    return gaps.reduce(function (sum, gap) {
      return isWide(gap) ? sum : sum + gap.hi - gap.lo + 1;
    }, 0);
  }

  // A run of missing numbers, nothing in it applied.
  function runOf(lo, hi, since, mark) {
    log.debug("Entering runOf().");
    log.debug("Leaving runOf().");
    return { lo: lo, hi: hi, since: since, mark: mark, present: 0,
             presentSum: '0',
             span: false };
  }

  // Remembers `lo` to `hi` as missing. Every caller adds above what is there.
  function addGap(lo, hi, now) {
    log.debug("Entering addGap(). " + lo + '..' + hi);
    const gap = runOf(lo, hi, now, null);
    gaps.push(gap);
    if (isWide(gap)) {
      const more = LogInterval.due('STS-STORE-0090');
      if (more !== null) {
        log.info(errorCodes.tag('STS-STORE-0090') + 'persistence: the ' +
                 (hi - lo + 1) + ' change-log numbers from ' + lo + ' to ' +
                 hi + ' are not visible yet and later ones are. A large ' +
                 'transaction is still committing, or the sequence was ' +
                 'moved. They are asked for again with every pull until ' +
                 'they appear or the database says that none of them will; ' +
                 'nothing needs doing.' + more);
      }
    }
    log.debug("Leaving addGap().");
  }

  // Takes the numbers that were applied (`seqs`, lowest first) out of the
  // runs asked for by number. A wide entry is read by readRun(), which takes
  // out what it found itself.
  function closeGaps(seqs) {
    log.debug("Entering closeGaps(). " + seqs.length);
    const left = [];
    let at = 0;
    gaps.forEach(function (gap) {
      if (isWide(gap)) {
        left.push(gap);
        return;
      }
      let lo = gap.lo;
      while (at < seqs.length && seqs[at] < lo) {
        at += 1;
      }
      while (at < seqs.length && seqs[at] <= gap.hi) {
        if (seqs[at] > lo) {
          left.push(runOf(lo, seqs[at] - 1, gap.since, gap.mark));
        }
        lo = seqs[at] + 1;
        at += 1;
      }
      if (lo === gap.lo) {
        left.push(gap);
      } else if (lo <= gap.hi) {
        left.push(runOf(lo, gap.hi, gap.since, gap.mark));
      }
    });
    gaps = left;
    log.debug("Leaving closeGaps().");
  }

  // Puts the entries that have been missing for a while to the database, and
  // drops those of which it says that no number will ever appear. A span not
  // read since it was made is not asked: what it holds is not known yet.
  function proveGaps(now) {
    log.debug("Entering proveGaps().");
    if (!gaps.length) {
      log.debug("Leaving proveGaps(). None.");
      return Promise.resolve();
    }
    if (typeof driver.changeGapsGone !== 'function') {
      dropGaps(gaps.filter(function (gap) {
        return now - gap.since >= HOLE_EXPIRE_MS;
      }));
      log.debug("Leaving proveGaps(). By age: this driver cannot be asked.");
      return Promise.resolve();
    }
    if (now - lastProofAt < GAP_PROOF_EVERY_MS) {
      log.debug("Leaving proveGaps(). Not due.");
      return Promise.resolve();
    }
    const asked = [];
    for (let i = 0; i < gaps.length && asked.length < GAPS_PER_PROOF; i++) {
      if (gaps[i].present !== null && now - gaps[i].since >= GAP_PROOF_AGE_MS) {
        asked.push(gaps[i]);
      }
    }
    if (!asked.length) {
      log.debug("Leaving proveGaps(). None is old enough.");
      return Promise.resolve();
    }
    lastProofAt = now;
    log.debug("Leaving proveGaps().");
    return Promise.resolve(driver.changeGapsGone(asked.map(function (gap) {
      return { lo: gap.lo, hi: gap.hi, mark: gap.mark, present: gap.present,
               presentSum: gap.presentSum };
    }))).then(function (answers) {
      dropGaps(asked.filter(function (gap, i) {
        gap.mark = answers[i].mark;
        return answers[i].gone === true;
      }));
      return noteLongOpen(now);
    }).catch(function (e) {
      // KEPT, NOT GIVEN UP: a number nobody could vouch for may be a commit.
      log.debug("Caught in proveGaps(): " + ((e && e.message) || e));
      const more = LogInterval.due('STS-STORE-0217');
      if (more !== null) {
        log.warn(errorCodes.tag('STS-STORE-0217') + 'persistence: the ' +
                 'database could not say whether ' + asked.length + ' run(s) ' +
                 'of missing change-log numbers were rolled back (' +
                 ((e && e.message) || e) + '). This process goes on asking ' +
                 'for them, so no change is lost; if this line keeps coming, ' +
                 'look at the database.' + more);
      }
    });
  }

  // A transaction left open for long costs nothing here but holds the trim
  // back: said, because only an operator can end it.
  function noteLongOpen(now) {
    log.debug("Entering noteLongOpen().");
    const first = gaps[0];
    if (!first || now - first.since < HOLE_EXPIRE_MS) {
      log.debug("Leaving noteLongOpen(). None.");
      return null;
    }
    const more = LogInterval.due('STS-STORE-0219');
    if (more === null) {
      log.debug("Leaving noteLongOpen(). Said lately.");
      return null;
    }
    log.debug("Leaving noteLongOpen().");
    return Promise.resolve(typeof driver.changeGapHolders === 'function'
      ? driver.changeGapHolders(first) : 'not known').catch(function (e) {
      log.debug("Caught in noteLongOpen(): " + ((e && e.message) || e));
      return 'not known (' + ((e && e.message) || e) + ')';
    }).then(function (holders) {
      log.warn(errorCodes.tag('STS-STORE-0219') + 'persistence: change-log ' +
               'number ' + first.lo + ' has been missing for ' +
               Math.round((now - first.since) / 60000) + ' minutes, and ' +
               'the database cannot rule out that it is still to come. No ' +
               'change is lost, and the change log is not trimmed above it ' +
               'meanwhile. What may hold it: ' + holders + '.' + more);
    });
  }

  function dropGaps(gone) {
    log.debug("Entering dropGaps(). " + gone.length);
    if (!gone.length) {
      log.debug("Leaving dropGaps(). None.");
      return;
    }
    const dropped = new Set(gone);
    // A span's own rows are applied, not given up.
    const numbers = gone.reduce(function (sum, gap) {
      return sum + gap.hi - gap.lo + 1 - (gap.present || 0);
    }, 0);
    gaps = gaps.filter(function (gap) {
      return !dropped.has(gap);
    });
    holesAbandoned += numbers;
    const more = LogInterval.due('STS-STORE-0049');
    if (more !== null) {
      log.info(errorCodes.tag('STS-STORE-0049') + 'persistence: ' + numbers +
               ' change-log number(s), the lowest ' + gone[0].lo + ', belong ' +
               'to no change and are no longer asked for: ' +
               (typeof driver.changeGapsGone === 'function'
                 ? 'nobody who could write them is left and the log has ' +
                   'none of them, so they were rolled back or never used.'
                 : 'none appeared within ' + HOLE_EXPIRE_MS / 60000 +
                   ' minutes.') +
               ' Nothing needs doing.' + more);
    }
    log.debug("Leaving dropGaps().");
  }

  // ---------------------------------------------------------------------------
  // PAST THE BOUNDS, THE YOUNGEST ENTRIES BECOME ONE SPAN (#3459).
  //
  // The oldest entries are kept as they are, as many as MAX_HOLES numbers and
  // MAX_WIDE - 1 wide entries allow, and everything above them is one span,
  // from its lowest number to its highest, a span just below them included.
  // The span keeps the OLDEST time of
  // what it took in, so it is asked as soon as its oldest part would have
  // been, and the marks of what it took in when every one of them had one (a
  // mark names writers that may still write a number of its own entry, so
  // their union is a mark of the span); otherwise it has none and the next
  // question takes one. Its `present` is not known until readRun() has read
  // it, and it is not asked before. What it holds is read again whole by
  // every pull, so a read barrier passed after it holds everything committed.
  //
  // WHY THE YOUNGEST AND NOT ALL: the entries kept go on being proven, so the
  // position moves and the trim with it; the span is the only entry whose mark
  // is taken again while new numbers keep arriving, and once the old ones are
  // gone there is room, readRun() takes runs out of the span again, and it is
  // proven like any other.
  // ---------------------------------------------------------------------------
  function boundGaps() {
    log.debug("Entering boundGaps().");
    let narrow = 0;
    let wide = 0;
    gaps.forEach(function (gap) {
      if (isWide(gap)) {
        wide += 1;
      } else {
        narrow += gap.hi - gap.lo + 1;
      }
    });
    if (narrow <= MAX_HOLES && wide <= MAX_WIDE) {
      log.debug("Leaving boundGaps(). Within the bounds.");
      return;
    }
    narrow = 0;
    wide = 0;
    let keep = 0;
    for (; keep < gaps.length; keep++) {
      const gap = gaps[keep];
      const isW = isWide(gap);
      const n = isW ? 0 : gap.hi - gap.lo + 1;
      if (narrow + n > MAX_HOLES || wide + (isW ? 1 : 0) > MAX_WIDE - 1) {
        break;
      }
      narrow += n;
      wide += isW ? 1 : 0;
    }
    // A span just below what is made one is taken in too, so one span grows
    // rather than a new one beside it every time the bounds are passed again.
    if (keep > 0 && gaps[keep - 1].span === true) {
      keep -= 1;
    }
    const rest = gaps.slice(keep);
    let since = Infinity;
    let marked = true;
    const union = new Set();
    rest.forEach(function (gap) {
      since = Math.min(since, gap.since);
      if (!Array.isArray(gap.mark)) {
        marked = false;
      } else if (marked) {
        gap.mark.forEach(function (id) {
          union.add(id);
        });
      }
    });
    const lo = rest[0].lo;
    const hi = rest[rest.length - 1].hi;
    const more = LogInterval.due('STS-STORE-0218');
    if (more !== null) {
      log.warn(errorCodes.tag('STS-STORE-0218') + 'persistence: more ' +
               'change-log numbers are missing than this process remembers ' +
               'one by one (' + MAX_HOLES + ' numbers, ' + MAX_WIDE +
               ' wide runs), in ' + gaps.length + ' runs, so the ' +
               rest.length + ' youngest, from ' + lo + ' to ' + hi + ', are ' +
               'read again whole by every pull. No change is lost, and the ' +
               'older runs are still given up as the database proves them. ' +
               'If this line keeps coming, look for a transaction that ' +
               'stays open in the database.' + more);
    }
    gaps = gaps.slice(0, keep).concat([{
      lo: lo, hi: hi, since: since,
      mark: marked ? Array.from(union) : null,
      present: null, presentSum: null, span: true
    }]);
    log.debug("Leaving boundGaps(). " + rest.length + " made one.");
  }

  // `applied` is just below the lowest number still missing, or `highest`.
  function settleWatermark() {
    log.debug("Entering settleWatermark().");
    applied = gaps.length ? Math.max(applied, gaps[0].lo - 1) : highest;
    log.debug("Leaving settleWatermark().");
  }

  // THE PULL THAT IS RUNNING, so a caller that needs one CAN WAIT for it rather
  // than being told there is nothing to do. `pull()` answers immediately when
  // one
  // is already in flight — right for a timer, and wrong for `syncNow()`, which
  // is
  // a request waiting to be answered correctly. See syncNow().
  let runningPull = null;
  // WHAT THE LATEST PULL HAS COST, read by STS-STORE-0039's line: the two
  // things it waits on, and the rows it is applying.
  let pullCost = null;
  let pendingWake = false;
  let stopped = false;

  // What /admin/persistence reports.
  let startedAt = null;
  let lastPullAt = null;
  let lastError = '';
  let pulls = 0;
  let failures = 0;
  let rowsApplied = 0;
  let nudges = 0;
  const byKind = {};

  // A page of log rows per query. Bounded because a process that was down for
  // an
  // hour has an hour of log to catch up on, and reading it in one query would
  // be
  // a multi-second stall on the event loop that owns every socket here.
  const PAGE = 500;
  // The most rows a page is extended by to reach the end of one transaction
  // (#1590 P6, page()'s extendToGroupEnd()): ten pages.
  const GROUP_EXTEND_LIMIT = PAGE * 10;
  // How many pages were extended so (status()).
  let groupsExtended = 0;

  function enabled() {
    log.debug("Entering enabled().");
    log.debug("Leaving enabled().");
    return !!driver && !stopped && !!config.value('persistence.coordinate');
  }

  function intervalMs() {
    log.debug("Entering intervalMs().");
    // A STORE THAT SENDS NO NUDGE IS POLLED EVERY SECOND (rcbj on #677) —
    // unless somebody set the interval, which then stands. The five-second
    // default is argued from the nudge arriving first; without one, the
    // interval IS the convergence lag. One indexed read a process a second
    // when nothing changed.
    const noNudge = !!driver && typeof driver.watchChanges !== 'function';
    const source = config.sourceOf('persistence.pollInterval');
    if (noNudge && (source === 'default' || source === 'defaults')) {
      log.debug("Leaving intervalMs(). No nudge, default interval.");
      return NO_NUDGE_INTERVAL_MS;
    }
    log.debug("Leaving intervalMs().");
    return Math.max(250,
                    Number(config.value('persistence.pollInterval')) || 5000);
  }

  // ---------------------------------------------------------------------------
  // Does this driver coordinate at all? Tested by function name for the reason
  // `persistence_minted.js`'s `supports()` is: the ldif driver has none of
  // these
  // and cannot have them — a change log needs a transaction and a sequence, and
  // that driver's unit of writing is a whole file.
  // ---------------------------------------------------------------------------
  /**
   * Tells whether a persistence driver can coordinate through a change log.
   * @param theDriver - the driver to test
   * @returns true when it has `changesSince()` and `latestChangeSeq()`
   */
  function supports(theDriver) {
    log.debug("Entering supports().");
    log.debug("Leaving supports().");
    return !!(theDriver &&
              typeof theDriver.changesSince === 'function' &&
              typeof theDriver.latestChangeSeq === 'function');
  }

  // ---------------------------------------------------------------------------
  // STARTING. Called after the store has been restored. The seq to start
  // from was sampled when the store opened, before that restore (#619):
  // arming the follower earlier would apply into a store not restored yet,
  // and sampling here would miss a commit that landed in between.
  // ---------------------------------------------------------------------------
  /**
   * Starts following one change log.
   *
   * Called after the whole store has been restored. Registers the per-process
   * pull job and the change-log trim job, and listens for the driver's nudge.
   * A change log that cannot be read is not fatal: the process runs
   * uncoordinated and keeps trying.
   * @param theDriver - the persistence driver
   * @param theAppliers - the appliers, by row kind, that take another process's
   * rows into this process's memory
   * @param fromSeq - when a finite number, the high-water to start from
   * instead of the log's current head
   * @param missing - the runs of numbers at or below `fromSeq` that were not
   * visible when it was taken, `{ lo, hi }`, lowest first
   * @returns a promise of `{ coordinating, from }`, or `{ coordinating: false
   * }`
   * with an `error` when coordination is off or failed
   */
  function start(theDriver, theAppliers, fromSeq, missing) {
    log.debug('Entering start().');
    driver = supports(theDriver) ? theDriver : null;
    appliers = theAppliers || {};
    origin = driver && typeof driver.origin === 'function' ? driver.origin()
                                                           : '';
    if (!driver) {
      log.debug('Leaving start(). This driver does not coordinate.');
      return Promise.resolve({ coordinating: false });
    }
    heardAt = Date.now();
    if (!config.value('persistence.coordinate')) {
      log.info('persistence: cross-process coordination is OFF ' +
               '(persistence.coordinate). This process will not see ' +
               'another\'s writes until it restarts, which is what this ' +
               'service did before 2026-09-06.');
      driver = null;
      log.debug('Leaving start(). Turned off.');
      return Promise.resolve({ coordinating: false });
    }

    // A caller that sampled a seq before its restore passes it: the
    // session-index walk (#350), and the head from when the store opened
    // (#619). Commits after that seq stay above it and are applied. With
    // no seq this reads the head now, which is "already restored" only
    // when nothing could commit between the restore's reads and here.
    const pinned = Number.isFinite(fromSeq) ? fromSeq : null;
    const reading = pinned === null ? driver.latestChangeSeq()
                                    : Promise.resolve(pinned);
    // A TRANSACTION OPEN WHEN THE HEAD WAS TAKEN holds numbers below it that
    // no restore has seen (#3459). They are missing from the start, like any
    // number stepped over later.
    const below = pinned !== null || typeof driver.changeGapsBelow !==
      'function' ? Promise.resolve(missing || [])
      : reading.then(function (seq) {
        return driver.changeGapsBelow(seq);
      });
    log.debug("Leaving start().");
    return below.then(function (runs) {
      return reading.then(function (seq) {
        return { seq: seq, runs: runs || [] };
      });
    }).then(function (found) {
      highest = found.seq;
      gaps = [];
      found.runs.forEach(function (run) {
        if (run.lo <= highest) {
          addGap(run.lo, Math.min(run.hi, highest), Date.now());
        }
      });
      boundGaps();
      applied = 0;
      settleWatermark();
      startedAt = new Date().toISOString();
      // THE NUDGE FIRST, THE TIMER SECOND, and neither is load-bearing on its
      // own: the timer is the contract and the listener only makes it prompt.
      unwatch = typeof driver.watchChanges === 'function'
        ? driver.watchChanges(function () { nudges++; wake(); })
        : null;
      schedule();
      // WHERE THIS PROCESS STARTS READING, said before anything is trimmed
      // below it — see RETENTION below. Not awaited: a report that fails is
      // retried after the next pull, and the trim never goes below a reader
      // nobody has declared gone, which a process that has not reported yet is
      // not (the retention period covers it).
      reportPosition(true);
      startRetention();
      log.info('persistence: coordinating with other processes against this ' +
               'store, from change ' + applied + '. The change log is the ' +
               'contract and is polled every ' + intervalMs() + 'ms; a ' +
               'LISTEN/NOTIFY nudge, where the store sends one, only makes ' +
               'it prompt, so losing it costs latency and never a change. ' +
               'THIS DOES NOT SHARE SOCKETS: the KDC, the LDAP listeners, ' +
               'the main port and SPIFFE\'s sockets are per process. A ' +
               'single-use value is spent once across every process, ' +
               'through one atomic claim in the store.');
      log.debug('Leaving start(). Coordinating from ' + applied + '.');
      return { coordinating: true, from: applied };
    }).catch(function (err) {
      // NOT FATAL, unlike the restore. A process that cannot read the change
      // log
      // is exactly the process this service was before this file existed — it
      // holds its own copy and is correct about it — so it starts, says so, and
      // keeps trying on the timer.
      driver = theDriver;
      lastError = err.message;
      log.error(errorCodes.tag('STS-STORE-0037') +
                'persistence: the change log could not be read at startup (' +
                err.message + '). This process is running UNCOORDINATED: it ' +
                'holds its own copy and will not see another process\'s ' +
                'writes. It will keep trying.');
      schedule();
      log.debug('Leaving start(). Uncoordinated for now.');
      return { coordinating: false, error: err.message };
    });
  }

  // THE PULL IS A SCHEDULER JOB (#49 P5, rcbj's directive of 2026-09-21: "a
  // process's own change-log pull" is its example of a per-process job):
  // `persistence.change-log-pull`, PER-PROCESS — every process holds its own
  // copy and applies what others committed — every `persistence.pollInterval`
  // and QUIET, so its run is recorded in the store when its outcome changes or
  // once a minute, not five times a minute per process: a row per pull would be
  // a write the next pull has to fetch. The scheduler ticks at the next due job
  // rather than every scheduler.tickS, so the poll keeps its own interval. The
  // nudge (`wake()`) still pulls at once, off the schedule. Registered once;
  // off while this process does not coordinate or has stopped.
  function schedule() {
    log.debug("Entering schedule().");
    const scheduler = require('../cluster/scheduler');
    if (scheduler.job(PULL_JOB)) {
      log.debug("Leaving schedule(). Registered.");
      return;
    }
    scheduler.register({
      id: PULL_JOB,
      title: tierLabel ? 'Change-log pull (' + tierLabel + ')'
                       : 'Change-log pull',
      describe: 'Applies, in this process, what every other process has ' +
                'committed to the change log since this one last looked. The ' +
                'LISTEN/NOTIFY nudge makes it prompt; this is the contract. ' +
                'While it is switched off, or fails for a minute, this ' +
                'process cannot know which devices were reported lost ' +
                'elsewhere, so in product mode it refuses sign-ins and ' +
                'enrolments with a passkey, client certificate or imported ' +
                'code token.',
      owner: 'persistence/persistence_replication.js',
      kind: 'per-process', quiet: true,
      everyMs: intervalMs,
      off: function () {
        if (stopped) {
          return 'this process has stopped coordinating';
        }
        return driver ? '' : 'this process\'s store does not coordinate';
      },
      run: function () {
        return pull().then(function () {
          // A dead process's contributions go, at most once a minute, on
          // this job rather than a timer of their own (#618).
          return pruneFanIn(false).then(function (pruned) {
            return pruned && pruned.dropped.length
              ? { applied: applied, originsDropped: pruned.dropped.length }
              : { applied: applied };
          });
        }, function (err) {
          log.error(errorCodes.tag('STS-STORE-0038') +
                    'persistence: a scheduled change pull failed: ' +
                    err.message);
          throw err;
        });
      }
    });
    log.debug("Leaving schedule(). On the scheduler.");
  }

  // A nudge arrived. Pull NOW rather than at the next tick — and if one is
  // already running, remember to go round again, because the row that woke us
  // may have been committed after the running pull took its page.
  /**
   * Pulls the change log now, in answer to a nudge.
   *
   * If a pull is already running, another is run when it finishes, since the
   * row that woke this one may have committed after that pull took its page.
   */
  function wake() {
    log.debug("Entering wake().");
    if (!enabled()) {
      log.debug("Leaving wake().");
      return;
    }
    if (running) {
      pendingWake = true;
      log.debug("Leaving wake().");
      return;
    }
    pull().catch(function (err) {
      log.error(errorCodes.tag('STS-STORE-0038') +
                'persistence: a nudged change pull failed: ' + err.message);
    });
    log.debug("Leaving wake().");
  }

  // ---------------------------------------------------------------------------
  // THE PULL. One page at a time, applied in `seq` order, until the log is
  // exhausted.
  //
  // ORDER IS THE WHOLE CORRECTNESS ARGUMENT: two writes to one key have to be
  // applied in the order they were COMMITTED, or the loser of a race wins here.
  // `seq` is a bigserial assigned inside the transaction, so it is the commit
  // order rather than a timestamp taken by whichever process happened to be
  // writing.
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // A READ BARRIER: EVERYTHING COMMITTED BEFORE THIS CALL IS APPLIED WHEN IT
  // RESOLVES (2026-09-07).
  //
  // `pull()` below is the CONVERGENCE path and is deliberately fire-and-forget
  // —
  // it returns at once when a pull is already running, because a second
  // overlapping catch-up would read the same pages twice to no purpose. That is
  // right for the timer and for a nudge, and it is useless as a barrier: a
  // caller
  // that needs to know it is up to date cannot be told "a pull was already in
  // flight" and take that for an answer.
  //
  // So this is the other shape. It reads the log's head ONCE, and then pulls
  // until `applied` has reached it. Two properties follow and both are needed:
  //
  //   * **The target is taken at call time**, so this waits for the writes that
  //     had already committed when it was asked and NOT for whatever is written
  //     while it runs. Waiting for a moving head against a busy writer would
  //     never resolve.
  // * **It waits out a pull already in flight** rather than returning, which is
  //     the whole difference from `pull()`.
  //
  // What it is FOR is read-your-write across processes. `request_pool.js` calls
  // it through a worker before that worker serves a request, when another
  // worker
  // has written since it last caught up — so a client that writes through one
  // worker and reads through another sees its own write, which the polling
  // convergence alone does not promise. That cost is paid by the READER that
  // needs it, once per worker per write, rather than by every write waiting for
  // every process.
  //
  // It resolves rather than rejects on a store that cannot be read: the caller
  // is
  // about to serve a request, and the honest answer is the same one this module
  // gives everywhere else — this process is correct about its own copy and
  // alone
  // with it. `caughtUp` says which, so the caller can decide.
  // ---------------------------------------------------------------------------
  /**
   * Waits until everything committed before the call has been applied here.
   *
   * A read barrier for read-your-write across processes, unlike `pull()`, which
   * returns at once when a pull is already running. Resolves rather than
   * rejects when the log cannot be read.
   * @returns a promise of `{ caughtUp, applied, coordinating }`
   */
  function syncNow() {
    log.debug('Entering syncNow(). applied=' + applied);
    if (!enabled()) {
      log.debug('Leaving syncNow(). Not coordinating.');
      return Promise.resolve({ caughtUp: false, applied: applied,
                               coordinating: false });
    }
    // -------------------------------------------------------------------------
    // NO HEAD QUERY, SINCE 2026-09-14 (#46) — THE PROOF IS THE PULL.
    //
    // This read the log's head first (`latestBlockingChangeSeq()`) and then
    // pulled until `highest` reached it AND a pull that began after the read
    // had
    // finished. The second condition, added on 2026-09-14 for late commits, is
    // a
    // proof on its own and makes the first redundant: a pull that STARTED after
    // this call reads with snapshots taken after it, and every row committed
    // before this call is visible to every such snapshot — so its pages take
    // every such row above `highest`, and its hole re-check takes every such
    // row
    // below it that an earlier pull stepped over. (A seq one of ITS pages steps
    // over was not committed when that page was read, so was not committed
    // before this call either, and is not owed.) When it finishes, everything
    // committed before this call is applied; the head adds nothing.
    //
    // **AND THE HEAD WAS THE MOST EXPENSIVE QUERY A NODE RAN.** It was
    // `MAX(seq) WHERE kind <> 'minted-own' AND origin <> $1` — a backward walk
    // of the primary key past every row this process wrote and every
    // `minted-own` row, which on a node answering alone is every row in the
    // log:
    // measured on one active-active node, a read that took 4ms without the
    // barrier took 23ms, then 68ms as the log grew. Waiting on the target also
    // tied a reader to rows it does not need (rule 1 of cluster_barrier.js is
    // "what was committed before it arrived", and the pull applies exactly
    // that, `minted-own` included — which is what audit read-back needs).
    //
    // What it costs now is one pull: one page query, and a hole query when an
    // earlier pull stepped over a seq that has not appeared yet. Concurrent
    // callers share it (cluster_barrier.js's syncShared()).
    //
    // WHAT IT STILL WAITS FOR, AND WHY: a pull already in flight when this was
    // called is not a proof — its page may have been read before a row
    // committed
    // — so it is waited out and a new one is started; and a pull that FAILS
    // proves nothing either, so the loop below starts another, up to a bound.
    // -------------------------------------------------------------------------
    const needNo = pullsStarted;
    // WHICH PULL ANSWERED, said on the answer for the cluster barrier's
    // line (#2101): the pull this call needed to be passed (`needPull`;
    // any pull numbered above it will do), the one that did (`byPull`) and
    // when that one started. Read by nothing that decides.
    const askedAt = Date.now();
    function which() {
      return { needPull: needNo, byPull: lastCompletedStartNo,
               byPullStartedAt: lastCompletedStartedAt, askedAt: askedAt };
    }

    // THE PULL IN FLIGHT, OR THE DEADLINE, WHICHEVER COMES FIRST
    // (2026-10-07). This waited for the pull alone, and the deadline was read
    // only once it had finished — so a pull that applies a burst of rows held
    // every reader for as long as it ran. In the `cluster` mode the leader
    // rotated the signing keys of dozens of realms at once, the other node's
    // pull of the key and certificate-authority rows took about 17s, and a
    // Kerberos AS-REQ waiting on this barrier was answered 20s late, after its
    // client had given up (`sts_kerberos_rc4`, `KDC ... did not answer within
    // 10000ms`). The pull goes on; only the reader stops waiting for it, and
    // is answered at the deadline from what this process has, as below.
    function settled() {
      log.debug("Entering settled().");
      const finished = (runningPull || Promise.resolve()).catch(function (e) {
        // A pull that failed is the timer's business to report; this only needs
        // to know it has finished.
        log.debug("Caught in syncNow(): a pull in flight failed: " +
                  ((e && e.message) || e));
      });
      const remaining = deadline - Date.now();
      let timer = null;
      const timedOut = new Promise(function (resolve) {
        timer = setTimeout(resolve, Math.max(0, remaining));
        if (timer.unref) {
          timer.unref();
        }
      });
      log.debug("Leaving settled().");
      return Promise.race([finished, timedOut]).then(function () {
        clearTimeout(timer);
      });
    }

    // A DEADLINE, NOT A COUNT OF ATTEMPTS — carried over from develop's
    // 2026-09-15 change when feature/46 was rebased. It was `step(200)`, and a
    // pull that fails (a database that blinked) returns in a millisecond, so
    // two
    // hundred of them could be spent long before the store came back. Develop's
    // version bounded the old wait for a hole; this reader never waits for a
    // hole, so what the deadline bounds here is a run of failing pulls. It
    // stays
    // inside `request_pool.js`'s five-second BARRIER_TIMEOUT_MS so a reader is
    // answered by this rather than abandoned by that.
    const deadline = Date.now() + SYNC_DEADLINE_MS;

    function step() {
      log.debug("Entering step().");
      if (lastCompletedStartNo > needNo) {
        log.debug("Leaving step(). Caught up.");
        return Promise.resolve(Object.assign({ caughtUp: true,
                                               applied: applied,
                                               target: highest,
                                               coordinating: true },
                                             which()));
      }
      if (Date.now() >= deadline) {
        // A BOUND rather than a spin. Reaching it means something is wrong with
        // the store rather than that more time is needed, and a request held
        // for
        // ever is worse than one answered from a copy that is a moment behind.
        log.warn(errorCodes.tag('STS-STORE-0039') +
                 'persistence: a read barrier gave up at ' + highest +
                 ': no change pull started after it completed, and its ' +
                 'caller is told it did not catch up (a request pool ' +
                 'barrier asks again, and refuses once ' +
                 'workers.readBarrierTimeoutMs has passed).' +
                 pullCostText());
        log.debug("Leaving step(). Gave up.");
        return Promise.resolve(Object.assign({ caughtUp: false,
                                               applied: applied,
                                               target: highest,
                                               coordinating: true },
                                             which()));
      }
      log.debug("Leaving step().");
      // WAITED OUT RATHER THAN POLLED. This slept 5ms per turn while a pull
      // ran,
      // which added up to 5ms to every barrier that met one — and under load
      // nearly every barrier meets one. `runningPull` settles when that pull's
      // pages have been applied.
      return settled().then(function () {
        if (lastCompletedStartNo > needNo || Date.now() >= deadline) {
          // Caught up, or out of time with a pull still running: step() says
          // which, and starts no second pull behind the running one.
          return null;
        }
        return pull();
      }).then(function () {
        return step();
      });
    }

    log.debug("Leaving syncNow().");
    return step().catch(function (err) {
      log.warn(errorCodes.tag('STS-STORE-0040') +
               'persistence: a read barrier could not read the change log: ' +
               err.message + '. Its caller is told it did not catch up.');
      return { caughtUp: false, applied: applied, coordinating: true };
    });
  }

  /**
   * Applies, page by page in `seq` order, every change another process has
   * committed since this one last looked.
   *
   * Returns at once when coordination is off or a pull is running. A failure is
   * logged and counted, not thrown, and the next pull retries the same rows.
   * @returns a promise of `{ applied }`, with `error` when the pull failed
   */
  /**
   * Says what the latest pull has cost, for the line a barrier that gave up
   * writes: whether the time went to the store, to applying rows, or neither.
   * @returns the sentence, starting with a space, or an empty string
   */
  function pullCostText() {
    log.debug("Entering pullCostText().");
    if (!pullCost) {
      log.debug("Leaving pullCostText(). No pull.");
      return '';
    }
    const now = Date.now();
    const c = pullCost;
    const kindMs = c.kindMs || {};
    const current = c.current;
    let rowsMs = 0;
    const kinds = Object.keys(c.kinds).map(function (kind) {
      const ms = (kindMs[kind] || 0) +
        (current && current.kind === kind ? now - current.since : 0);
      rowsMs += ms;
      return kind + '=' + c.kinds[kind] + '/' + ms + 'ms';
    }).join(',');
    // WHAT ELSE THE APPLYING TIME WENT TO (2026-11-14): each kind's
    // `prepare` (a page's batched read, for the minted rows), the turns of
    // the event loop, and the remainder nothing timed — so the parts add up
    // to `applying` and a reader can see which one is the time.
    const prepareMs = c.prepareMs || {};
    const preparing = c.preparing;
    let preparedMs = 0;
    const prepared = Object.keys(prepareMs).concat(
      preparing && !(preparing.kind in prepareMs) ? [preparing.kind] : []
    ).map(function (kind) {
      const ms = (prepareMs[kind] || 0) +
        (preparing && preparing.kind === kind ? now - preparing.since : 0);
      preparedMs += ms;
      return kind + '=' + ms + 'ms';
    }).join(',');
    const turnMs = (c.turnMs || 0) + (c.turning ? now - c.turning : 0);
    const turnMax = Math.max(c.turnMaxMs || 0, c.turning ? now - c.turning : 0);
    const applyMs = c.applyMs + (c.applyingSince ? now - c.applyingSince : 0);
    const otherMs = Math.max(0, applyMs - rowsMs - preparedMs - turnMs);
    const holesMs = (c.holesMs || 0) + (c.holing ? now - c.holing : 0);
    // AND WHETHER THE APPLY IN FLIGHT IS WAITING ON THIS PROCESS'S OWN FLUSH
    // (#1934): in run #551 the line named the directory row being applied
    // for 44 minutes and not that what held it was a flush in this very
    // process. An applier that can say so carries `ownFlushWait()`.
    let own = null;
    Object.keys(appliers || {}).forEach(function (kind) {
      const applier = appliers[kind];
      if (!own && applier && typeof applier.ownFlushWait === 'function') {
        own = applier.ownFlushWait();
      }
    });
    log.debug("Leaving pullCostText().");
    return ' The ' + (runningPull ? 'pull in flight' : 'latest pull') +
           ' began ' + (now - c.startedAt) + ' ms ago: ' +
           c.queryMs + ' ms reading pages, ' + applyMs +
           ' ms applying ' + c.rows + ' row(s)' +
           (kinds ? ' (rows/time by kind: ' + kinds + ')' : '') +
           '; of the applying, ' + rowsMs + ' ms in the rows, ' +
           preparedMs + ' ms preparing' +
           (prepared ? ' (' + prepared + ')' : '') + ', ' + turnMs +
           ' ms waiting for ' + (c.turns || 0) + ' turn(s) of this ' +
           'thread\'s event loop (the longest ' + turnMax + ' ms: time other ' +
           'work on this thread held it), ' + otherMs + ' ms otherwise' +
           (holesMs ? '; ' + holesMs + ' ms re-reading holes' : '') +
           (current ? '; applying a "' + current.kind + '" row (' +
            current.key.slice(0, 40) + ') for ' + (now - current.since) +
            ' ms' : '') +
           (preparing ? '; preparing "' + preparing.kind + '" rows for ' +
            (now - preparing.since) + ' ms' : '') +
           (c.turning ? '; waiting for a turn of the event loop for ' +
            (now - c.turning) + ' ms' : '') +
           (own && own.active ? '; WAITING ON THIS PROCESS\'S OWN FLUSH ' +
            'of "' + String(own.key).slice(0, 80) + '" in realm "' +
            (own.realm || 'default') + '" for ' + own.waitedMs + ' ms (' +
            own.count + ' apply(ies) waiting; bounded at ' + own.limitMs +
            ' ms, workers.readBarrierTimeoutMs, past which STS-STORE-0176)'
             : '') +
           (own && !own.active ? '; the latest apply WAITED ON THIS ' +
            'PROCESS\'S OWN FLUSH of "' + String(own.key).slice(0, 80) +
            '" in realm "' + (own.realm || 'default') + '" past its bound ' +
            'of ' + own.limitMs + ' ms (workers.readBarrierTimeoutMs, ' +
            'STS-STORE-0176), and that flush is still out ' + own.waitedMs +
            ' ms after the wait began' : '') + '.';
  }

  function pull() {
    log.debug("Entering pull().");
    if (!enabled() || running) {
      log.debug("Leaving pull().");
      return Promise.resolve({ applied: 0 });
    }
    running = true;
    log.debug('Entering pull(). from=' + applied);
    let settle = null;
    runningPull = new Promise(function (resolve) { settle = resolve; });

    // THE NUMBER OF THIS PULL, for syncNow(): a barrier is satisfied only by a
    // pull that STARTED after it read its target, because only such a pull's
    // queries could see every row committed before that read.
    const startNo = ++pullsStarted;
    // `kindMs` and `current` are kept by applyOne() as each row is applied,
    // so a barrier that gives up while a page is still being applied says
    // which kind of row the time is going to (2026-11-10): `applyMs` alone
    // is added only when a page ends, and read "0 ms" for a stuck one.
    // AND SINCE 2026-11-14 THE REST OF A PAGE'S APPLY IS TIMED TOO: a kind's
    // `prepare` (`prepareMs`, `preparing`), the turns of the event loop the
    // apply yields (`turns`, `turnMs`, the longest in `turnMaxMs`,
    // `turning`), and the hole re-check (`holesMs`, `holing`). In GitHub
    // Actions run 43622250478 a pull "applying" 8,000 rows for 18,643 ms
    // accounted for 508 ms of it by kind, and the line could not say where
    // the other eighteen seconds went; pullCostText() now says, and what is
    // still unaccounted is named as such.
    const cost = { startNo: startNo, startedAt: Date.now(), queryMs: 0,
                   applyMs: 0, rows: 0, kinds: {}, kindMs: {},
                   applyingSince: 0, current: null,
                   prepareMs: {}, preparing: null, turns: 0, turnMs: 0,
                   turnMaxMs: 0, turning: 0, holesMs: 0, holing: 0,
                   askedAt: 0, pageRows: 0 };
    pullCost = cost;

    function page() {
      log.debug("Entering page().");
      log.debug("Leaving page().");
      // -----------------------------------------------------------------------
      // PAST THE HOLES, AND BACK FOR THEM (2026-09-14, #46).
      //
      // `seq` is allocated at INSERT and becomes visible at COMMIT, so a reader
      // can see 105 while 103 is still committing. Until this date the reader
      // took only the unbroken run from `applied + 1`, waited up to four
      // seconds
      // for the hole, then skipped it for ever — correct for one busy process
      // and wrong for a cluster, where several nodes commit at once and there
      // is
      // nearly always a hole: every node's view stalled behind every other
      // node's slowest transaction, and a transaction slower than four seconds
      // was lost in every process that skipped it.
      //
      // Reading past a hole is safe BECAUSE EVERY APPLIER READS THE CURRENT ROW
      // rather than replaying an operation: applying 105 before 103 and 103
      // afterwards leaves exactly the state applying them in order would, since
      // each re-reads what its key holds NOW. So this page takes everything
      // visible above `highest`, remembers each gap it steps over, asks for
      // the gaps again on every pull, and gives one up only when the database
      // says that nothing will appear in it (proveGaps()).
      // -----------------------------------------------------------------------
      const asked = Date.now();
      cost.askedAt = asked;
      let full = false;
      return driver.changesSince(highest, PAGE).then(function (read) {
        full = read.length === PAGE;
        return extendToGroupEnd(read);
      }).then(function (rows) {
        cost.queryMs += Date.now() - asked;
        if (!rows.length) {
          return 0;
        }
        rows.forEach(function (row) {
          cost.kinds[row.kind] = (cost.kinds[row.kind] || 0) + 1;
        });
        cost.rows += rows.length;
        const applying = Date.now();
        cost.applyingSince = applying;
        return applyRows(rows).then(function () {
          cost.applyMs += Date.now() - applying;
          cost.applyingSince = 0;
          // ADVANCED ONLY AFTER THE APPLY, so a failure part-way re-reads the
          // same page rather than skipping it. Applying a row twice is
          // harmless — every applier is idempotent by construction, because it
          // writes a whole value read from the store — and skipping one is not.
          // What the page stepped over is remembered with it, not before, so
          // a page read again does not remember it twice.
          const now = Date.now();
          let expect = highest + 1;
          rows.forEach(function (row) {
            if (row.seq > expect) {
              addGap(expect, row.seq - 1, now);
            }
            expect = row.seq + 1;
          });
          // Bounded as each page is read, not only when the pull ends.
          boundGaps();
          highest = rows[rows.length - 1].seq;
          rowsApplied += rows.length;
          return full ? page() : rows.length;
        });
      });
    }

    // -----------------------------------------------------------------------
    // A PAGE ENDS WHERE ITS TRANSACTIONS END (#1590 P6, ASVS 5.0.0 2.3.3).
    //
    // A unit's rows reach the store in one transaction (P4a), and all of
    // them become visible at its COMMIT. A full page could still stop
    // inside them: this process then applied part of a unit, answered
    // requests, and applied the rest a page later. So a FULL page is
    // extended to the last row of every transaction it holds rows of
    // (`txn`, P5). The rows between belong to other transactions and are
    // taken in seq order, as the next page would take them. Concurrent
    // transactions draw interleaved sequence numbers, so the extension may
    // bring in rows of a transaction that goes further still: it is asked
    // again for those, until no new one appears.
    //
    // A page that was not full read everything visible, and a transaction is
    // visible whole or not at all, so it cannot have stopped inside one. A
    // row without a number (before schema version 35, or the minted flush's
    // single statement) is no group. A driver without
    // `changesThroughGroups()` pages as before, as does an extension past
    // GROUP_EXTEND_LIMIT rows (said at debug), and one that fails.
    //
    // What this does NOT do yet: each applier still reads its own row from
    // the store, so other work can run between two rows of one page. Every
    // row of a transaction now arrives in the same page and is applied in
    // one pass of it.
    // -----------------------------------------------------------------------
    function extendToGroupEnd(read) {
      log.debug("Entering extendToGroupEnd().");
      if (read.length < PAGE ||
          typeof driver.changesThroughGroups !== 'function') {
        log.debug("Leaving extendToGroupEnd(). Nothing to extend.");
        return Promise.resolve(read);
      }
      const asked = new Set();
      const groupsOf = function (rows) {
        log.debug("Entering groupsOf().");
        const fresh = [];
        rows.forEach(function (row) {
          if (row.txn === null || row.txn === undefined) {
            return;
          }
          const id = row.origin + '\u0000' + row.txn;
          if (!asked.has(id)) {
            asked.add(id);
            fresh.push({ origin: row.origin, txn: row.txn });
          }
        });
        log.debug("Leaving groupsOf().");
        return fresh;
      };
      let rows = read;
      const step = function (groups) {
        log.debug("Entering step().");
        if (!groups.length) {
          log.debug("Leaving step(). Every transaction ends here.");
          return Promise.resolve(rows);
        }
        if (rows.length - read.length >= GROUP_EXTEND_LIMIT) {
          log.debug('replication: a page\'s transactions run past ' +
                    GROUP_EXTEND_LIMIT + ' more rows; the rest are ' +
                    'applied in the next page.');
          log.debug("Leaving step(). At the limit.");
          return Promise.resolve(rows);
        }
        const last = rows[rows.length - 1].seq;
        log.debug("Leaving step().");
        return Promise.resolve(driver.changesThroughGroups(last, groups,
          GROUP_EXTEND_LIMIT - (rows.length - read.length)))
          .then(function (more) {
            const tail = more || [];
            if (!tail.length) {
              return rows;
            }
            rows = rows.concat(tail);
            return step(groupsOf(tail));
          });
      };
      log.debug("Leaving extendToGroupEnd().");
      return step(groupsOf(read)).then(function (out) {
        if (out.length > read.length) {
          groupsExtended += 1;
        }
        return out;
      }, function (err) {
        // The page as read: transactions split as before, not a pull lost.
        log.debug("Caught in extendToGroupEnd(): " +
                  ((err && err.message) || err));
        return read;
      });
    }

    // THE GAPS, ASKED FOR AGAIN, all of them and with every pull: a finished
    // pull is what a read barrier takes as proof that everything committed
    // before it is applied, so none may be left for later. What has appeared
    // is applied and taken out; then `applied` moves up to just below the
    // lowest number still missing.
    function recheckHoles() {
      log.debug("Entering recheckHoles().");
      if (!gaps.length) {
        applied = highest;
        log.debug("Leaving recheckHoles(). None.");
        return Promise.resolve(0);
      }
      let total = 0;
      const byNumber = typeof driver.changesAt === 'function';
      const numbers = [];
      const wide = [];
      gaps.forEach(function (gap) {
        if (!byNumber || isWide(gap)) {
          wide.push(gap);
          return;
        }
        for (let seq = gap.lo; seq <= gap.hi; seq++) {
          numbers.push(seq);
        }
      });
      // What readRun() may take out of a wide entry as runs of their own,
      // for the whole of this pull: what the bounds leave (boundGaps()) once
      // the entries asked for by number are counted and each entry read has
      // a place kept for what stays of it.
      const room = { narrow: byNumber ? Math.max(0, MAX_HOLES -
                                                 missingNumbers())
                                      : MAX_HOLES,
                     wide: Math.max(0, MAX_WIDE - wide.length) };
      // Each wide entry read, and what it is replaced by.
      const replaced = new Map();
      const applyFound = function (rows, closing) {
        log.debug("Entering applyFound(). " + rows.length);
        if (!rows.length) {
          log.debug("Leaving applyFound(). None.");
          return Promise.resolve();
        }
        log.debug("Leaving applyFound().");
        return applyRows(rows).then(function () {
          // ONLY AFTER THE APPLY, as `highest` is moved.
          if (closing) {
            closeGaps(rows.map(function (row) {
              return row.seq;
            }));
          }
          total += rows.length;
          rowsApplied += rows.length;
        });
      };
      // An entry from its beginning to its end, a page after another. A
      // driver that cannot be asked for one number has every entry read so.
      // What is still missing in it is taken out as runs that keep its time
      // and mark, as far as `room` allows, and the rest stays one span with
      // the rows it holds counted (`present`).
      const readRun = function (gap) {
        log.debug("Entering readRun(). " + gap.lo + '..' + gap.hi);
        const runs = [];
        let rest = null;
        let restRows = 0;
        // The sums as BigInt: a span's numbers can add up past 2^53.
        let restSum = BigInt(0);
        let lastMissing = 0;
        let sinceMissing = 0;
        let sinceMissingSum = BigInt(0);
        let expect = gap.lo;
        const note = function (lo, hi) {
          log.debug("Entering note(). " + lo + '..' + hi);
          lastMissing = hi;
          sinceMissing = 0;
          sinceMissingSum = BigInt(0);
          if (rest !== null) {
            log.debug("Leaving note(). In the span.");
            return;
          }
          const width = hi - lo + 1;
          if (width > HOLE_SPAN_LIMIT ? room.wide > 0 : room.narrow >= width) {
            if (width > HOLE_SPAN_LIMIT) {
              room.wide -= 1;
            } else {
              room.narrow -= width;
            }
            runs.push(runOf(lo, hi, gap.since, gap.mark));
            log.debug("Leaving note(). A run.");
            return;
          }
          rest = lo;
          log.debug("Leaving note(). The span begins.");
        };
        const count = function (rows) {
          log.debug("Entering count(). " + rows.length);
          rows.forEach(function (row) {
            if (row.seq > expect) {
              note(expect, row.seq - 1);
            }
            if (rest !== null) {
              restRows += 1;
              restSum += BigInt(row.seq);
            }
            sinceMissing += 1;
            sinceMissingSum += BigInt(row.seq);
            expect = row.seq + 1;
          });
          log.debug("Leaving count().");
        };
        let from = gap.lo;
        const next = function () {
          log.debug("Entering next(). " + from);
          let full = false;
          log.debug("Leaving next().");
          return Promise.resolve(driver.changesSince(from - 1, PAGE))
            .then(function (read) {
              full = (read || []).length === PAGE;
              return extendToGroupEnd(read || []);
            }).then(function (read) {
              const rows = read.filter(function (row) {
                return row.seq <= gap.hi;
              });
              return applyFound(rows, false).then(function () {
                count(rows);
                if (!full || rows.length < read.length) {
                  return null;
                }
                from = rows[rows.length - 1].seq + 1;
                return from <= gap.hi ? next() : null;
              });
            });
        };
        log.debug("Leaving readRun().");
        return next().then(function () {
          if (expect <= gap.hi) {
            note(expect, gap.hi);
          }
          if (rest !== null) {
            const present = restRows - sinceMissing;
            const presentSum = String(restSum - sinceMissingSum);
            runs.push({ lo: rest, hi: lastMissing, since: gap.since,
                        mark: gap.mark, present: present,
                        presentSum: presentSum,
                        span: present > 0 ||
                          lastMissing - rest + 1 <= HOLE_SPAN_LIMIT });
          } else {
            // Its place, kept for what stayed of it, is free.
            room.wide += 1;
          }
          // Nothing missing any more: every row of it is applied.
          replaced.set(gap, runs);
        });
      };
      let chain = Promise.resolve();
      for (let i = 0; i < numbers.length; i += NUMBERS_PER_READ) {
        const some = numbers.slice(i, i + NUMBERS_PER_READ);
        chain = chain.then(function () {
          return driver.changesAt(some);
        }).then(function (found) {
          return applyFound(found || [], true);
        });
      }
      // AN ENTRY NOTHING HAS APPEARED IN IS NOT READ AGAIN: where the driver
      // can count the rows of one, an entry whose count is the `present` it
      // was read with holds the rows it held (the driver's
      // `changeGapsMoved()`), so a writer that never ends costs a count a
      // pull and not a read of everything it holds back. A span not read
      // since it was made, and every entry when the count fails, is read.
      const unmoved = function () {
        log.debug("Entering unmoved().");
        const known = wide.filter(function (gap) {
          return typeof gap.present === 'number';
        });
        if (!known.length || typeof driver.changeGapsMoved !== 'function') {
          log.debug("Leaving unmoved(). Nothing to count.");
          return Promise.resolve(new Set());
        }
        log.debug("Leaving unmoved().");
        return Promise.resolve(driver.changeGapsMoved(known.map(function (g) {
          return { lo: g.lo, hi: g.hi, present: g.present,
                   presentSum: g.presentSum };
        }))).then(function (moved) {
          return new Set(known.filter(function (_gap, i) {
            return Array.isArray(moved) && moved[i] === false;
          }));
        }, function (e) {
          log.debug("Caught in unmoved(): " + ((e && e.message) || e));
          return new Set();
        });
      };
      chain = chain.then(unmoved).then(function (still) {
        let reads = Promise.resolve();
        wide.forEach(function (gap) {
          if (still.has(gap)) {
            return;
          }
          reads = reads.then(function () {
            return readRun(gap);
          });
        });
        return reads;
      });
      log.debug("Leaving recheckHoles().");
      return chain.then(function () {
        if (replaced.size) {
          const left = [];
          gaps.forEach(function (gap) {
            const into = replaced.get(gap);
            if (!into) {
              left.push(gap);
              return;
            }
            into.forEach(function (one) {
              left.push(one);
            });
          });
          gaps = left;
        }
        return proveGaps(Date.now());
      }).then(function () {
        boundGaps();
        settleWatermark();
        return total;
      });
    }

    log.debug("Leaving pull().");
    return page().then(function () {
      cost.holing = Date.now();
      return recheckHoles().then(function (n) {
        cost.holesMs += Date.now() - cost.holing;
        cost.holing = 0;
        return n;
      });
    }).then(function () {
      pulls++;
      if (startNo > lastCompletedStartNo) {
        lastCompletedStartNo = startNo;
        lastCompletedStartedAt = cost.startedAt;
        heardAt = cost.askedAt || cost.startedAt;
      }
      lastPullAt = new Date().toISOString();
      lastError = '';
      running = false;
      reportPosition(false);
      if (settle) { settle(); settle = null; runningPull = null; }
      if (pendingWake) {
        pendingWake = false;
        return pull();
      }
      log.debug('Leaving pull(). At ' + applied + '.');
      return { applied: applied };
    }).catch(function (err) {
      failures++;
      lastError = err.message;
      running = false;
      if (settle) { settle(); settle = null; runningPull = null; }
      pendingWake = false;
      // NOT rethrown past the counters, for the reason every failure on this
      // path is swallowed: a database that blinked must not take down a service
      // that is answering perfectly well out of memory. The high-water mark was
      // not advanced, so the next pull retries exactly the same rows.
      // A PULL THAT WAITED OUT THIS PROCESS'S OWN FLUSH (#1934) was said
      // by STS-STORE-0176, once for that flush; a line here for each such
      // pull would be one every workers.readBarrierTimeoutMs while the
      // flush stays out.
      if (errorCodes.codeOf(err) === 'STS-STORE-0176') {
        log.debug('persistence: a pull failed on STS-STORE-0176; the next ' +
                  'one reads the same rows.');
        log.debug('Leaving pull(). It waited out its own flush.');
        return { applied: applied, error: err.message };
      }
      log.error(errorCodes.tag('STS-STORE-0038') +
                'persistence: could not apply another process\'s changes: ' +
                err.message + '. This process is serving its own copy and ' +
                'will retry; it is BEHIND until it succeeds.');
      log.debug('Leaving pull(). It failed.');
      return { applied: applied, error: err.message };
    });
  }

  // ---------------------------------------------------------------------------
  // APPLYING. Each row is a POINTER — a kind, a realm and a key — so this reads
  // what it names and hands it to the applier for that kind.
  //
  // **EVERY APPLY RUNS INSIDE `realms.run()`.** The realm is ambient in this
  // service, and a store written outside a realm context writes the default
  // realm's partition — which for a change that came from realm `acme` would
  // put
  // another realm's session in this one. That is the single most likely bug in
  // this file and it is why the wrapper is here rather than in each applier.
  // ---------------------------------------------------------------------------
  // A directory change of a realm this process does not define yet, held
  // until the realm's row is applied — the last occurrence of a key wins,
  // as in a page — and given up after DEFERRED_ROW_EXPIRE_MS (a realm
  // removed on another node before its rows reached here, for instance).
  function deferForRealm(row) {
    log.debug("Entering deferForRealm(). " + row.realm);
    const id = row.kind + '\u0000' + row.realm + '\u0000' + row.key;
    const held = deferredRows.get(id);
    deferredRows.set(id, { row: row, since: held ? held.since : Date.now() });
    log.debug("Leaving deferForRealm(). " + deferredRows.size + " held.");
  }

  // Drops the held rows of a realm this process has just removed on another
  // node's word (2026-10-27): they arrived behind the removal and will never
  // apply, and the ten-minute drop would otherwise report each one
  // (STS-STORE-0088 232 times for the scheduler job's throwaway realm).
  function forgetDeferred(realmId) {
    log.debug("Entering forgetDeferred(). " + realmId);
    let dropped = 0;
    deferredRows.forEach(function (held, id) {
      if (held.row.realm === String(realmId)) {
        deferredRows.delete(id);
        dropped += 1;
      }
    });
    log.debug("Leaving forgetDeferred(). " + dropped + " dropped.");
    return dropped;
  }

  // The realms the held rows wait for, for `persistence.js`'s realm load:
  // a realm the store no longer lists was removed before this process ever
  // saw its row — the scheduler job's throwaway realm, created and removed
  // between two pulls — and its held rows would otherwise wait the full ten
  // minutes and report STS-STORE-0088 each (232 per cluster node, run #4).
  function heldRealmIds() {
    log.debug("Entering heldRealmIds().");
    const ids = new Set();
    deferredRows.forEach(function (held) {
      ids.add(String(held.row.realm));
    });
    log.debug("Leaving heldRealmIds(). " + ids.size);
    return Array.from(ids);
  }

  // Applies every held row whose realm is defined here now, one after
  // another, and drops the ones that waited too long.
  function applyDeferredRows(applyOne) {
    log.debug("Entering applyDeferredRows(). " + deferredRows.size);
    let chain = Promise.resolve();
    const now = Date.now();
    deferredRows.forEach(function (held, id) {
      const row = held.row;
      if (realms.get(row.realm)) {
        deferredRows.delete(id);
        chain = chain.then(function () {
          return applyOne(row);
        }).catch(function (err) {
          // HELD AGAIN when the apply waited out this process's own flush
          // (#1934, STS-STORE-0176): the page it came from has moved on, so
          // this map is the only place the row still is.
          if (errorCodes.codeOf(err) === 'STS-STORE-0176' &&
              !deferredRows.has(id)) {
            deferredRows.set(id, held);
          }
          throw err;
        });
        return;
      }
      if (now - held.since > DEFERRED_ROW_EXPIRE_MS) {
        deferredRows.delete(id);
        log.warn(errorCodes.tag('STS-STORE-0088') + 'persistence: a "' +
                 row.kind + '" change for "' + row.key + '" in realm "' +
                 row.realm + '" waited ' +
                 Math.round((now - held.since) / 1000) + ' s for that ' +
                 'realm to be defined here, and it never was; the change ' +
                 'is dropped.');
      }
    });
    log.debug("Leaving applyDeferredRows().");
    return chain;
  }

  function applyRows(rows) {
    log.debug("Entering applyRows().");
    // COALESCED: a page can name one directory entry ten times, and re-reading
    // it ten times would be ten queries for one answer. The LAST occurrence
    // wins, which is also the correct one — it is the latest committed state.
    const seen = new Map();
    rows.forEach(function (row) {
      // THIS PROCESS'S OWN ROW, skipped here as well as in the query — see the
      // `origin` binding above for why both are worth having.
      if (origin && row.origin === origin) {
        return;
      }
      seen.set(row.kind + '\u0000' + row.realm + '\u0000' + row.key, row);
    });

    // ---------------------------------------------------------------------
    // A KIND MAY ASK TO SEE THE WHOLE PAGE FIRST (2026-09-07).
    //
    // The loop below is strictly serial and every applier reads what its row
    // names, which is one database round trip per row. That was affordable
    // until
    // minted rows joined the change log and became most of it — a measured page
    // was 500 sequential reads, against a 5000ms read-your-write barrier.
    //
    // `prepare` is optional and advisory: an applier that implements it gets
    // the
    // rows of its kind before any of them is applied and may read them in one
    // query; one that does not is untouched, and so is a driver that cannot
    // batch. Nothing below depends on it having run — a prepare that fails or
    // is
    // absent leaves every applier reading for itself, which is the old path.
    // ---------------------------------------------------------------------
    const byKindRows = new Map();
    seen.forEach(function (row) {
      if (!byKindRows.has(row.kind)) {
        byKindRows.set(row.kind, []);
      }
      byKindRows.get(row.kind).push(row);
    });
    // A CLEAN SLATE FIRST (2026-10-21): the kinds' prepares now add to one
    // page's working set (`persistence_minted.js`'s prefetch()), so what a
    // page that failed part-way left — its `done()` not reached — must not
    // stand in for this page's rows.
    clearPageState(appliers);
    // THE PULL THIS PAGE BELONGS TO, for the timings below (pullCostText()).
    const pageCost = pullCost;
    if (pageCost) {
      pageCost.pageRows = 0;
    }
    let chain = Promise.resolve();
    byKindRows.forEach(function (rowsOfKind, kind) {
      const applier = appliers[kind];
      if (applier && typeof applier.prepare === 'function') {
        chain = chain.then(function () {
          const began = Date.now();
          if (pageCost) {
            pageCost.preparing = { kind: kind, since: began };
          }
          const prepared = function () {
            if (pageCost) {
              pageCost.prepareMs[kind] = (pageCost.prepareMs[kind] || 0) +
                (Date.now() - began);
              pageCost.preparing = null;
            }
          };
          let preparing = null;
          try {
            preparing = Promise.resolve(applier.prepare(rowsOfKind));
          } catch (e) {
            // A prepare that throws synchronously is a prepare that failed,
            // as a rejection is; the rows are applied one at a time.
            log.debug("Caught in applyRows(): " + ((e && e.message) || e));
            preparing = Promise.reject(e);
          }
          return preparing.catch(
            function (e) {
            log.warn(errorCodes.tag('STS-STORE-0041') +
                     'replication: preparing ' + rowsOfKind.length + ' "' +
                     kind + '" row(s) failed (' + e.message + '); they are ' +
                     'applied one at a time.');
          }).then(prepared);
        });
      }
    });
    // THE REALM BEFORE ITS ROWS (2026-10-27). A realm is created in one
    // flush whose directory rows commit before its registry row (they were
    // written in that order until the same day), so a page could carry a
    // realm's entries ahead of the realm. Applied in seq order, a person's
    // row reached a windowed process before it knew the realm's windowed
    // containers and was applied RESIDENT, into the shadow; when the
    // realm's row then made its people windowed the resident copy was
    // forgotten, and the next flush read shadow-has/memory-lacks as a
    // deletion and removed the person from the store — the console
    // bootstrap job's administrator, in every product mode. So a page's
    // realm and settings rows go first, and a directory row of a realm
    // still unknown here is held until its realm arrives.
    const applyOne = function (row) {
      log.debug("Entering applyOne(). " + row.kind);
      byKind[row.kind] = (byKind[row.kind] || 0) + 1;
      // TIMED PER KIND for the barrier's line (pullCostText()); the cost of
      // the pull this row belongs to, held so a later pull's does not get it.
      const cost = pullCost;
      const began = Date.now();
      if (cost && cost.kindMs) {
        cost.current = { kind: row.kind, key: String(row.key || ''),
                         since: began };
      }
      const timed = function (out) {
        if (cost && cost.kindMs) {
          cost.kindMs[row.kind] = (cost.kindMs[row.kind] || 0) +
            (Date.now() - began);
          cost.current = null;
        }
        noteProgress(cost);
        // EACH ROW, BESIDE THE CLUSTER BARRIER'S PASSES (#2101): under
        // STS_LOG_LEVEL=debug a request's pass and the rows its pull
        // applied are in one stream, so a stale read can be told from a
        // row that never arrived. The key is a digest, never the key: a
        // minted change's key can name a credential's stored name.
        // A minted change's key leads with its store's handle
        // (`authn.sessions`), which is said; any other key is only digested.
        if (log.debug()) {
          const parts = String(row.key || '').split('\u0000');
          log.debug('replication: applied seq ' + row.seq + ' ' + row.kind +
                    ' "' + (parts.length > 1 ? parts[0] : '') +
                    '" realm "' + (row.realm || '') + '" key ' +
                    require('../cluster/cluster_barrier')
                      .keyTag(row.key) + ' from ' + row.origin +
                    ' in pull ' + (cost ? cost.startNo : '?') + '.');
        }
        return out;
      };
      const applier = appliers[row.kind];
      if (typeof applier !== 'function') {
        // A kind this build does not know. Ordinary during a rolling upgrade,
        // and counted rather than thrown for that reason: an older process
        // must not fall over because a newer one wrote a kind it has never
        // heard of.
        log.debug('persistence: change kind "' + row.kind + '" has no ' +
                  'applier here; skipped.');
        log.debug("Leaving applyOne(). No applier.");
        return null;
      }
      const realm = realms.get(row.realm) || null;
      log.debug("Leaving applyOne().");
      return Promise.resolve(realms.run(realm, function () {
        // -----------------------------------------------------------------
        // ONE ROW'S FAILURE IS NOT THE PAGE'S. A single entry that will not
        // apply — a value this build cannot parse, a store that refused it —
        // must not stop every other change in the page, because the
        // alternative is one bad row wedging replication for ever at the same
        // `seq` while this process goes on reporting that it is coordinating.
        //
        // **THE `try` IS AROUND THE CALL AND NOT ONLY AROUND THE PROMISE, and
        // that is a defect `tests/replication.js` caught before this
        // shipped.**
        // It was `Promise.resolve(applier(row)).catch(…)`, which handles a
        // REJECTED promise and does nothing at all for a SYNCHRONOUS throw:
        // the throw happens while the argument to `Promise.resolve` is being
        // evaluated, so it escapes the `.catch` that was written for it,
        // propagates out of this function into the chain, and takes every
        // later row in the page with it. Both applier shapes are real —
        // `applyKeysChange()` is synchronous and the rest are not — so the
        // wrong half was the one nothing in this repository would have
        // exercised.
        // -----------------------------------------------------------------
        function failed(err) {
          log.debug("Entering failed().");
          // A WAIT ON THIS PROCESS'S OWN FLUSH THAT RAN OUT (#1934) IS THE
          // PAGE'S FAILURE, NOT THE ROW'S: a row failed here is never applied
          // again, and this one is a committed row this process has merely
          // not been able to look at yet. Rethrown, it fails the pull before
          // `highest` moves, and the next pull reads the same rows.
          // `persistence.js`, `waitForOwnFlush()`, argues the bound.
          if (errorCodes.codeOf(err) === 'STS-STORE-0176') {
            if (cost && cost.kindMs) {
              cost.current = null;
            }
            log.debug("Leaving failed(). The page fails, the row is kept.");
            throw err;
          }
          log.error(errorCodes.tag('STS-STORE-0042') +
                    'persistence: a "' + row.kind + '" change for "' +
                    row.key + '" in realm "' + (row.realm || 'default') +
                    '" could not be applied: ' + err.message +
                    '. The rest of the page is unaffected.');
          log.debug("Leaving failed().");
        }
        // AN ENTRY UNDER A DATA KEY THIS THREAD HAS NOT READ YET is tried
        // once more after the data-key rows are read again (2026-10-02):
        // the ordinary cause is a realm another worker thread made a moment
        // ago, and skipping the row left this thread's directory without
        // it for good — 196 entries of two new realms in the single-node
        // mode of the run on 91341350, its role groups among them.
        function once() {
          log.debug("Entering once().");
          log.debug("Leaving once().");
          try {
            return Promise.resolve(applier(row));
          } catch (err) {
            return Promise.reject(err);
          }
        }
        // AND NOT ONCE BUT A FEW TIMES, A PAUSE BETWEEN (2026-10-27): the
        // key's row may be a transaction still committing when the first
        // re-read runs — the full run on 086c421b dropped a new realm's
        // role groups that way in hundreds of realms (STS-STORE-0042) —
        // and a dropped directory row is never applied again. Bounded: a
        // row sealed under a key this process will never hold is still
        // reported, after SEALED_ROW_RETRIES. A loop, not a chain
        // (tests/no_periodic_timers.js).
        const keyedRetries = async function () {
          log.debug("Entering keyedRetries().");
          let last = null;
          for (let i = 0; i < SEALED_ROW_RETRIES; i++) {
            await require('../common/keystore').refreshDekRows();
            try {
              const out = await once();
              log.debug("Leaving keyedRetries(). Applied.");
              return out;
            } catch (err) {
              if (errorCodes.codeOf(err) !== 'STS-STORE-0072') {
                throw err;
              }
              last = err;
            }
            if (i + 1 < SEALED_ROW_RETRIES) {
              await new Promise(function (resolve) {
                setTimeout(resolve, SEALED_ROW_RETRY_PAUSE_MS);
              });
            }
          }
          log.debug("Leaving keyedRetries(). Still sealed.");
          throw last;
        };
        return once().catch(function (err) {
          if (errorCodes.codeOf(err) !== 'STS-STORE-0072') {
            throw err;
          }
          log.debug("Caught in applyRows(): " + ((err && err.message) ||
                                                  err));
            return keyedRetries();
          }).catch(failed);
        })).then(timed);
    };
    const first = [];
    const rest = [];
    seen.forEach(function (row) {
      if (row.kind === 'realms' || row.kind === 'appconfig') {
        first.push(row);
      } else {
        rest.push(row);
      }
    });
    // A TURN OF THE EVENT LOOP EVERY APPLY_YIELD_EVERY ROWS (#704). The
    // chain is promises, and a synchronous applier resolves in a microtask,
    // so a page of 500 synchronous rows ran start to finish with no request,
    // heartbeat or timer let in between — every 5 s, in every process. The
    // order and the serial apply are unchanged; only the turns are added.
    first.concat(rest).forEach(function (row, i) {
      if (i > 0 && i % APPLY_YIELD_EVERY === 0) {
        chain = chain.then(function () {
          // TIMED (2026-11-14): a turn costs microseconds on an idle loop
          // and whatever else this thread runs on a busy one — a request's
          // synchronous store read, another job. The time is this thread's,
          // not the apply's, and the line says which.
          const began = Date.now();
          if (pageCost) {
            pageCost.turning = began;
          }
          return new Promise(function (resolve) {
            setImmediate(resolve);
          }).then(function () {
            if (pageCost) {
              const ms = Date.now() - began;
              pageCost.turns += 1;
              pageCost.turnMs += ms;
              pageCost.turnMaxMs = Math.max(pageCost.turnMaxMs, ms);
              pageCost.turning = 0;
            }
          });
        });
      }
      chain = chain.then(function () {
        if (row.kind === 'directory' && row.realm && !realms.get(row.realm)) {
          deferForRealm(row);
          return null;
        }
        return applyOne(row);
      });
    });
    chain = chain.then(function () {
      return applyDeferredRows(applyOne);
    });
    log.debug("Leaving applyRows().");
    // THE PAGE'S WORKING SET GOES WITH THE PAGE. A prefetch held past the page
    // it was read for would be this process believing a row is still there
    // because it was there a page ago; see persistence_minted.js's prefetch().
    return chain.then(function () {
      clearPageState(appliers);
    });
  }

  // Every applier's page state dropped (`done()`), at a page's start and at
  // its end.
  function clearPageState(appliers) {
    log.debug("Entering clearPageState().");
    Object.keys(appliers || {}).forEach(function (kind) {
      const applier = appliers[kind];
      if (applier && typeof applier.done === 'function') {
        try {
          applier.done();
        } catch (e) {
          log.warn(errorCodes.tag('STS-STORE-0043') +
                   'replication: clearing the "' + kind + '" page state ' +
                   'failed: ' + e.message);
        }
      }
    });
    log.debug("Leaving clearPageState().");
  }

  // ---------------------------------------------------------------------------
  // THE FAN-IN FOR `merge: 'own'` STORES — the counters and the audit ring.
  //
  // Each process writes ONLY ITS OWN row for these, so what another process
  // contributed is in the store and not in memory. This holds what the appliers
  // have read, and the reporting functions in `admin_stats.js`, `audit.js` and
  // `xacml_monitor.js` ask for it.
  //
  // It is HERE rather than in `persistence_minted.js` because it exists only
  // because there is more than one process: a single process's report is its
  // own
  // memory and always was.
  // ---------------------------------------------------------------------------
  // handle -> realm -> key -> origin -> value. FOUR levels because all four are
  // needed to name one contribution: `admin_stats.calls` is a MAP whose keys
  // are
  // HTTP paths, so "what did the other processes count for GET /oauth2/token in
  // realm acme" needs every one of them. The obj- and arr-shaped stores use the
  // empty string as their key, which is what their own accessors already do.
  const contributions = new Map();

  /**
   * Records what another process contributed to a `merge: 'own'` store.
   * @param handle - the store's handle
   * @param realmId - the realm the row belongs to
   * @param key - the key within the store ('' for an object or array store)
   * @param origin - the process that wrote the row
   * @param value - the row's value; null or undefined removes it
   */
  function contribute(handle, realmId, key, origin, value) {
    log.debug("Entering contribute().");
    const id = String(realmId || '');
    const k = String(key === undefined || key === null ? '' : key);
    if (value === null || value === undefined) {
      // A REMOVAL TAKES ITS EMPTY LEVELS WITH IT, AND MAKES NONE (#618,
      // 2026-10-14). Until then a removal first made any level it lacked,
      // deleted the origin, and left the key's empty Map behind for ever.
      // `admin_stats.users` notes every replicated create in every process
      // and journals the eviction of a note past its MAX_USERS cap, so each
      // person ever added left an empty Map, its backing table and its key
      // string in every other process: 796,728 of 798,858 keys held EMPTY
      // in a request worker's heap at about 974K people on 8081, about 300
      // bytes a person per isolate, and `everyUserRecord()` walked every
      // one of them on each read. A removal whose row was gone before this
      // process read it (an eviction that overtook its note) made the levels
      // just to empty them. Each step below is one lookup, so a removal is
      // still O(1); what is held is bounded by what the other processes
      // HOLD now, not by everything they ever held.
      const holding = contributions.get(handle);
      const keysHeld = holding ? holding.get(id) : undefined;
      const originsHeld = keysHeld ? keysHeld.get(k) : undefined;
      if (!originsHeld) {
        log.debug("Leaving contribute(). Nothing held to remove.");
        return;
      }
      originsHeld.delete(origin);
      if (originsHeld.size === 0) {
        keysHeld.delete(k);
        if (keysHeld.size === 0) {
          holding.delete(id);
          if (holding.size === 0) {
            contributions.delete(handle);
          }
        }
      }
      log.debug("Leaving contribute(). Removed.");
      return;
    }
    let byRealm = contributions.get(handle);
    if (!byRealm) {
      byRealm = new Map();
      contributions.set(handle, byRealm);
    }
    let byKey = byRealm.get(id);
    if (!byKey) {
      byKey = new Map();
      byRealm.set(id, byKey);
    }
    let byOrigin = byKey.get(k);
    if (!byOrigin) {
      byOrigin = new Map();
      byKey.set(k, byOrigin);
    }
    byOrigin.set(origin, value);
    log.debug("Leaving contribute().");
  }

  // ---------------------------------------------------------------------------
  // CONTRIBUTIONS READ WHEN ASKED FOR (2026-10-21, #820). A store declared
  // `contributionsOnRead` (`common/realms.js`) has another process's change
  // NOTED here by the applier rather than read and opened, and the page that
  // reports the store calls `refreshContributions()` before it draws: the
  // noted rows are read in one batch, through the reader
  // `persistence_minted.js` installs, and contributed as the applier would
  // have. A row rewritten many times between two pages is read once.
  //
  // **BOUNDED.** Past STALE_CONTRIBUTIONS_MAX noted rows for one handle the
  // refresh runs on its own, so a process whose page is never drawn holds
  // at most that many notes and still never reads a row per change.
  //
  // **ONE REFRESH AT A TIME**, chained: two overlapping refreshes could each
  // read one row, and the older answer could land second.
  // ---------------------------------------------------------------------------
  // handle -> 'realm\0key\0origin' -> { realm, key, origin, name }
  const staleContributions = new Map();
  const STALE_CONTRIBUTIONS_MAX = 5000;
  // (refs) -> a promise of a Map from each ref's `name` + '\0' + realm to its
  // value, or null where the row is gone; a row that will not open is left
  // out. Installed by `persistence_minted.js`.
  let contributionReader = null;
  let refreshChain = Promise.resolve();
  // The handles with a refresh the bound queued and that has not run yet:
  // one is enough, however many notes arrive while it waits.
  const boundRefreshQueued = new Set();

  /**
   * Installs what reads noted contributions (`persistence_minted.js`).
   * @param reader - (refs) -> a promise of a Map, or null to remove it
   */
  function setContributionReader(reader) {
    log.debug("Entering setContributionReader().");
    contributionReader = typeof reader === 'function' ? reader : null;
    log.debug("Leaving setContributionReader().");
  }

  /**
   * Whether a noted contribution can be read later: a reader is installed.
   * @returns true when `contributionStale()` may be used instead of a read
   */
  function contributionsReadable() {
    log.debug("Entering contributionsReadable().");
    log.debug("Leaving contributionsReadable().");
    return contributionReader !== null;
  }

  /**
   * Notes that another process changed its row of a `contributionsOnRead`
   * store, to be read by the next refresh.
   * @param handle - the store's handle
   * @param realmId - the realm the row belongs to
   * @param key - the key within the store
   * @param origin - the process that wrote the row
   * @param name - the row's stored name, which the reader reads it by
   */
  function contributionStale(handle, realmId, key, origin, name) {
    log.debug("Entering contributionStale().");
    let noted = staleContributions.get(handle);
    if (!noted) {
      noted = new Map();
      staleContributions.set(handle, noted);
    }
    const realm = String(realmId || '');
    noted.set(realm + '\u0000' + key + '\u0000' + origin,
              { realm: realm, key: key, origin: origin, name: name });
    if (noted.size > STALE_CONTRIBUTIONS_MAX &&
        !boundRefreshQueued.has(handle)) {
      // Read now, in the background: the bound, not a page.
      boundRefreshQueued.add(handle);
      refreshContributions([handle]);
    }
    log.debug("Leaving contributionStale().");
  }

  /**
   * Reads every noted contribution of the handles given, in one batch, and
   * contributes what it finds. Never rejects: a failed read notes the rows
   * again, and the page draws what is held.
   * @param handles - the stores' handles
   * @returns a promise of the number of rows read
   */
  function refreshContributions(handles) {
    log.debug("Entering refreshContributions().");
    const run = function () {
      const taken = [];
      (handles || []).forEach(function (handle) {
        boundRefreshQueued.delete(handle);
        const noted = staleContributions.get(handle);
        if (!noted) {
          return;
        }
        staleContributions.delete(handle);
        noted.forEach(function (one) {
          taken.push({ handle: handle, realm: one.realm, key: one.key,
                       origin: one.origin, name: one.name });
        });
      });
      if (!taken.length || !contributionReader) {
        return 0;
      }
      return Promise.resolve(contributionReader(taken)).then(function (read) {
        taken.forEach(function (one) {
          const id = one.handle + '\u0000' + one.realm + '\u0000' + one.name;
          if (read && read.has(id)) {
            contribute(one.handle, one.realm, one.key, one.origin,
                       read.get(id));
          }
        });
        return taken.length;
      }, function (e) {
        log.debug("Caught in refreshContributions(): " +
                  ((e && e.message) || e));
        log.warn(errorCodes.tag('STS-STORE-0087') +
                 'persistence: ' + taken.length + ' noted row(s) of another ' +
                 'process could not be read; they are read at the next ' +
                 'refresh.');
        taken.forEach(function (one) {
          const noted = staleContributions.get(one.handle) || new Map();
          staleContributions.set(one.handle, noted);
          const id = one.realm + '\u0000' + one.key + '\u0000' + one.origin;
          if (!noted.has(id)) {
            noted.set(id, { realm: one.realm, key: one.key,
                            origin: one.origin, name: one.name });
          }
        });
        return 0;
      });
    };
    const mine = refreshChain.then(run);
    refreshChain = mine.then(function () {
      return undefined;
    }, function (e) {
      log.debug("Caught in refreshContributions(): " +
                ((e && e.message) || e));
    });
    log.debug("Leaving refreshContributions().");
    return mine.catch(function (e) {
      log.debug("Caught in refreshContributions(): " +
                ((e && e.message) || e));
      return 0;
    });
  }

  /**
   * How many contributions are noted and not yet read, for the tests.
   * @param handle - the store's handle
   * @returns the count
   */
  function staleContributionCount(handle) {
    log.debug("Entering staleContributionCount().");
    const noted = staleContributions.get(handle);
    log.debug("Leaving staleContributionCount().");
    return noted ? noted.size : 0;
  }

  // How much the fan-in holds: handles, realms, keys and values. For the
  // tests (#618), which count ENTRIES rather than trusting the heap: a
  // removal that leaves an empty level behind holds no value and still costs
  // a Map. Linear in what is held, so never called on a request path.
  /**
   * Counts what the fan-in holds, for the tests.
   * @returns the number of handles, realm maps, key maps and values
   */
  function contributionCounts() {
    log.debug("Entering contributionCounts().");
    const out = { handles: contributions.size, realms: 0, keys: 0,
                  values: 0 };
    contributions.forEach(function (byRealm) {
      out.realms += byRealm.size;
      byRealm.forEach(function (byKey) {
        out.keys += byKey.size;
        byKey.forEach(function (byOrigin) {
          out.values += byOrigin.size;
        });
      });
    });
    log.debug("Leaving contributionCounts().");
    return out;
  }

  // What every OTHER process has contributed under this handle, realm and key,
  // as an array of values. THE CALLER MERGES — a sum for a counter, a
  // concatenation for a ring — because only the caller knows what its own rows
  // mean. This file deliberately has no idea: a generic "merge" here would be a
  // second place the shape of every counter is written down.
  //
  // `realmId` undefined means THE AMBIENT REALM, which is what every caller
  // wants: these are all read from inside a request or a console page, where
  // the
  // realm is already established.
  /**
   * Returns what every other process contributed under a handle, realm and
   * key.
   *
   * The caller merges the values (a sum for a counter, a concatenation for a
   * ring), because only it knows what they mean.
   * @param handle - the store's handle
   * @param realmId - the realm; undefined means the ambient realm
   * @param key - the key within the store
   * @returns an array of the values, one per other process
   */
  function remoteRows(handle, realmId, key) {
    log.debug("Entering remoteRows().");
    const byRealm = contributions.get(handle);
    if (!byRealm) {
      log.debug("Leaving remoteRows().");
      return [];
    }
    const byKey = byRealm.get(String(realmId === undefined
                                     ? realms.currentId() : (realmId || '')));
    if (!byKey) {
      log.debug("Leaving remoteRows().");
      return [];
    }
    const byOrigin = byKey.get(String(key === undefined || key === null
                                      ? '' : key));
    if (!byOrigin) {
      log.debug("Leaving remoteRows().");
      return [];
    }
    log.debug("Leaving remoteRows().");
    return Array.from(byOrigin.values());
  }

  // ---------------------------------------------------------------------------
  // THE SAME FAN-IN FOR A SEGMENTED ARRAY (`realms.arr({ segment })`,
  // 2026-09-14,
  // #46): one array of elements per other process, put back together from that
  // process's segments in position order. A contribution under a segmented
  // handle is `{ start, rows }` per key; a bare array is a whole-array row an
  // older build wrote, and is taken as it is, ahead of any segment.
  //
  // THE CALLER TRIMS. A process drops a stored segment only once every element
  // in it has left its ring (see realms.js), so what comes back can carry up to
  // one segment more than that process holds — `audit.js` keeps the newest
  // `audit.maxEvents` of each.
  // ---------------------------------------------------------------------------
  /**
   * Returns a segmented array store's rows as every other process holds them.
   *
   * Each process's segments are put back together in position order. The
   * caller trims, since the result can carry one segment more than that process
   * holds.
   * @param handle - the store's handle
   * @param realmId - the realm; undefined means the ambient realm
   * @returns one array of elements per other process
   */
  function remoteSegmentedRows(handle, realmId) {
    log.debug("Entering remoteSegmentedRows().");
    const byRealm = contributions.get(handle);
    const byKey = byRealm
      ? byRealm.get(String(realmId === undefined
                           ? realms.currentId() : (realmId || '')))
      : null;
    if (!byKey) {
      log.debug("Leaving remoteSegmentedRows(). None.");
      return [];
    }
    const parts = new Map();
    byKey.forEach(function (byOrigin) {
      byOrigin.forEach(function (value, from) {
        if (!parts.has(from)) {
          parts.set(from, []);
        }
        if (Array.isArray(value)) {
          parts.get(from).push({ start: -Infinity, rows: value });
        } else if (value && Array.isArray(value.rows)) {
          parts.get(from).push({ start: Number(value.start) || 0,
                                 rows: value.rows });
        }
      });
    });
    const out = [];
    parts.forEach(function (segments) {
      segments.sort(function (a, b) {
        return a.start - b.start;
      });
      const rows = [];
      segments.forEach(function (one) {
        one.rows.forEach(function (row) {
          rows.push(row);
        });
      });
      out.push(rows);
    });
    log.debug("Leaving remoteSegmentedRows(). " + out.length + " origin(s).");
    return out;
  }

  // Every key another process has contributed under this handle in this realm.
  // What a MAP-shaped counter store needs before it can ask for each: another
  // process may be counting a path this one has never served.
  /**
   * Returns every key another process has contributed under a handle in a
   * realm.
   * @param handle - the store's handle
   * @param realmId - the realm; undefined means the ambient realm
   * @returns the keys
   */
  function remoteKeys(handle, realmId) {
    log.debug("Entering remoteKeys().");
    const byRealm = contributions.get(handle);
    if (!byRealm) {
      log.debug("Leaving remoteKeys().");
      return [];
    }
    const byKey = byRealm.get(String(realmId === undefined
                                     ? realms.currentId() : (realmId || '')));
    log.debug("Leaving remoteKeys().");
    return byKey ? Array.from(byKey.keys()) : [];
  }

  // Is anything in another process's hands at all? The console asks, so that a
  // single-process deployment can be told it is one rather than being shown an
  // empty fan-in it has to interpret.
  /**
   * Returns every other process's rows of a store in one realm, each with
   * the origin that wrote it (#1001: the index backfill files a per-origin
   * store's foreign rows under their own stored names).
   *
   * @param handle - the store's handle
   * @param realmId - the realm; undefined means the ambient realm
   * @returns `[{ key, origin, value }]`
   */
  function remoteContributions(handle, realmId) {
    log.debug("Entering remoteContributions().");
    const out = [];
    const byRealm = contributions.get(handle);
    const byKey = byRealm
      ? byRealm.get(String(realmId === undefined
                           ? realms.currentId() : (realmId || '')))
      : undefined;
    if (byKey) {
      byKey.forEach(function (byOrigin, key) {
        byOrigin.forEach(function (value, from) {
          out.push({ key: key, origin: from, value: value });
        });
      });
    }
    log.debug("Leaving remoteContributions(). " + out.length + " row(s).");
    return out;
  }

  /**
   * Returns every other process that has contributed a row.
   * @returns the origins, as an array of strings
   */
  function origins() {
    log.debug("Entering origins().");
    const all = new Set();
    contributions.forEach(function (byRealm) {
      byRealm.forEach(function (byKey) {
        byKey.forEach(function (byOrigin) {
          byOrigin.forEach(function (value, origin) { all.add(origin); });
        });
      });
    });
    log.debug("Leaving origins().");
    return Array.from(all);
  }

  // ---------------------------------------------------------------------------
  // A DEAD PROCESS'S CONTRIBUTIONS GO (#618 phase 2, 2026-10-14).
  //
  // The removal fix above bounds the fan-in by what the other processes HOLD
  // — up to a store's cap per ORIGIN — but an origin is a process's start, and
  // a process that died never removes its rows: every process that started
  // under a RANDOM origin (no stable name, or its name still held) and every
  // node that left the cluster left its origin's worth (2,000
  // `admin_stats.users` records, an audit ring, every counter) in every other
  // process for as long as that one ran, and a restored process read all of
  // them back from the store. The number of origins grew with them.
  //
  // So an origin that is no longer a LIVE READER of the change log — the
  // trim's own test: reported within the reader TTL, and naming no cluster
  // node that left (`liveChangeReaders()`) — is dropped from the fan-in once
  // it has been absent for the grace (`fanInGraceMs()`), so a process that
  // has just started and not yet reported, or one whose report failed once,
  // is never dropped.
  //
  // **THE GRACE IS THE READER TTL, AND NEVER LESS THAN FIFTEEN MINUTES**,
  // because most origins are STABLE since 2026-09-18 — a process restarting
  // under its name takes its origin back (`adoptOrigin()` in the postgres
  // driver) and its rows with it — and a contribution dropped while it was
  // away comes back only as it is rewritten (a counter on its next change,
  // an audit segment never) or when this process next restarts and restores.
  // A restart is not a death; fifteen minutes away is. It runs inside the
  // change-log pull's own scheduler job (a
  // per-process job, `schedule()`), at most once a FAN_IN_PRUNE_INTERVAL_MS,
  // which costs one small read of `sts_change_readers` (a row per process)
  // and, when something is dropped, one walk of what the fan-in holds — itself
  // bounded by the live origins times the stores' caps. No timer of its own.
  //
  // A contribution of a dropped origin that arrives later — a lagging pull
  // applying its old rows, or the restore of a restarted process — is held
  // again and dropped again a grace later. What is dropped is only this
  // process's memory: the rows stay in `sts_minted` until
  // `persistence.mintedRetention` removes them.
  // ---------------------------------------------------------------------------
  const FAN_IN_PRUNE_INTERVAL_MS = 60 * 1000;
  const FAN_IN_GRACE_FLOOR_MS = 15 * 60 * 1000;
  // origin -> when this process first saw it held and not live.
  const absentSince = new Map();
  let lastPruneAt = 0;
  let pruning = false;
  let originsDropped = 0;

  function fanInGraceMs() {
    log.debug("Entering fanInGraceMs().");
    log.debug("Leaving fanInGraceMs().");
    return Math.max(FAN_IN_GRACE_FLOOR_MS, readerTtlMs());
  }

  // Every contribution of one origin, removed, and every level it empties.
  function dropOrigin(gone) {
    log.debug("Entering dropOrigin().");
    let removed = 0;
    contributions.forEach(function (byRealm, handle) {
      byRealm.forEach(function (byKey, realmId) {
        byKey.forEach(function (byOrigin, k) {
          if (byOrigin.delete(gone)) {
            removed += 1;
            if (byOrigin.size === 0) {
              byKey.delete(k);
            }
          }
        });
        if (byKey.size === 0) {
          byRealm.delete(realmId);
        }
      });
      if (byRealm.size === 0) {
        contributions.delete(handle);
      }
    });
    log.debug("Leaving dropOrigin(). " + removed + " value(s).");
    return removed;
  }

  /**
   * Drops from the fan-in every origin that has not been a live reader of the
   * change log for the grace period. Runs at most once a minute unless
   * `force`; never rejects.
   * @param force - true to run whatever the interval (the tests)
   * @param now - the time to judge by, in ms (the tests); Date.now() otherwise
   * @returns a promise of `{ held, live, dropped, values }`, or null when it
   *   did not run
   */
  function pruneFanIn(force, now) {
    log.debug("Entering pruneFanIn().");
    const at = typeof now === 'number' ? now : Date.now();
    if (!driver || stopped || pruning ||
        typeof driver.liveChangeReaders !== 'function' ||
        (!force && at - lastPruneAt < FAN_IN_PRUNE_INTERVAL_MS)) {
      log.debug("Leaving pruneFanIn(). Not now.");
      return Promise.resolve(null);
    }
    lastPruneAt = at;
    const held = origins();
    // Nothing held, nothing to judge: no read of the store.
    if (!held.length) {
      absentSince.clear();
      log.debug("Leaving pruneFanIn(). The fan-in is empty.");
      return Promise.resolve({ held: 0, live: 0, dropped: [], values: 0 });
    }
    pruning = true;
    log.debug("Leaving pruneFanIn(). Asking who is live.");
    return Promise.resolve().then(function () {
      return driver.liveChangeReaders({ readerTtlMs: readerTtlMs(),
                                        nodeLiveness: tierLabel !== 'global' });
    }).then(function (liveList) {
      pruning = false;
      const live = new Set(liveList || []);
      const dropped = [];
      let values = 0;
      // An origin no longer held needs no clock.
      const heldSet = new Set(held);
      absentSince.forEach(function (since, o) {
        if (!heldSet.has(o)) {
          absentSince.delete(o);
        }
      });
      held.forEach(function (o) {
        // Live now: whatever clock it had stops.
        if (live.has(o)) {
          absentSince.delete(o);
          return;
        }
        if (!absentSince.has(o)) {
          absentSince.set(o, at);
          return;
        }
        if (at - absentSince.get(o) >= fanInGraceMs()) {
          values += dropOrigin(o);
          absentSince.delete(o);
          dropped.push(o);
        }
      });
      if (dropped.length) {
        originsDropped += dropped.length;
        log.info('persistence: dropped ' + dropped.length + ' dead ' +
                 'process(es) from the fan-in (' + values + ' value(s)): ' +
                 'not a live reader of the change log for ' +
                 Math.round(fanInGraceMs() / 1000) + 's (#618).');
      }
      return { held: held.length, live: live.size, dropped: dropped,
               values: values };
    }, function (e) {
      pruning = false;
      // Nothing is dropped on a failed read: an origin is dropped on the
      // evidence of the readers' table, never on its absence. The next pull
      // tries again a minute later.
      log.warn(errorCodes.tag('STS-STORE-0082') + 'persistence: the live ' +
               'readers of the change log could not be read (' +
               ((e && e.message) || String(e)) + '), so no dead process ' +
               'was dropped from the fan-in this time.');
      return null;
    });
  }

  // ===========================================================================
  // RETENTION: TRIMMING THE LOG BELOW WHAT EVERY READER HAS APPLIED
  // (2026-09-14,
  // #46 section 8).
  //
  // `sts_changes` was never trimmed — `purgeChanges()` in the driver had no
  // caller — so it was the one table that grew for ever, a row per write of
  // every kind by every process. The difficulty is not the DELETE; it is
  // knowing which rows nobody will ask for again, and the only honest source
  // of that is the readers themselves.
  //
  // **EVERY PROCESS THAT READS THE LOG SAYS WHERE IT HAS GOT TO.** A front
  // process AND each of its request workers — a worker is an origin of its own
  // with its own `applied`, and the front process cannot see a worker's
  // position, so the worker must report it itself; routing it through the
  // front would be a second path that could fall behind the first. The report
  // is `applied` — the LOW-water mark, below the oldest hole still asked for —
  // into `sts_change_readers`, at start, after a pull at most every
  // REPORT_INTERVAL_MS, and removed at a clean stop.
  //
  // **THE BOUND.** A row is removed when BOTH hold:
  //
  //   1. its seq is below the lowest `applied` of every reader NOT DECLARED
  //      GONE — and with no reader at all nothing is removed;
  //   2. it is older than `persistence.changeLogRetentionS` by the database's
  //      clock.
  //
  // A reader is gone when it has not reported for READER_TTL (the retention,
  // never less than READER_TTL_FLOOR_MS), or when the cluster node it names is
  // no longer a live member — a node whose membership lapsed exits
  // (`cluster/cluster.js`), and its workers with it. Why each half is needed:
  //
  //   * (1) alone would delete a row that committed LATE, below a reader's mark
  //     only because the reader gave its number up — which it does only once
  //     the database says that nothing will commit there; and one that has
  //     just started and not yet reported sits at `latestChangeSeq()`, which
  //     only rows younger than its start can be above. (2) covers both for as
  //     long as the retention is longer than a start and a hole.
  //   * (2) alone would delete what a live but slow reader has not applied.
  //
  // **A PROCESS THAT WAS DECLARED GONE AND IS NOT** — paused past READER_TTL,
  // with its node still a member — finds its row missing on its next report
  // (`inserted`) and says so, `STS-STORE-0057`: rows it had not applied may
  // have
  // been trimmed, and it should be restarted, which restores from the store.
  // It is not made to exit: a request worker's exit is not a restart here, and
  // a pause that long is already a process nothing else trusts.
  //
  // **ONE TRIM FOR THE CLUSTER**: the scheduler job
  // `persistence.change-log-purge` (#49 P5), on the scheduler's leader — which
  // replaced the lease `ops.change-log-purge` this had of its own. Outside a
  // cluster every FRONT process leads its own scheduler and trims, which is
  // safe because the bound comes from the reports and not from the trimmer —
  // two trims agree. A request worker never trims.
  //
  // **WHAT THIS DOES NOT TRIM**: the `merge: 'own'` rows of `sts_minted` that
  // dead origins wrote (their counters and audit rings) — a separate table with
  // its own `mintedRetention`, and every restart still leaves one more origin's
  // rows behind until that removes them. `persistence/CLAUDE.md` says so.
  // ===========================================================================
  const REPORT_INTERVAL_MS = 15 * 1000;
  const PURGE_INTERVAL_MS = 5 * 60 * 1000;
  const READER_TTL_FLOOR_MS = 2 * 60 * 1000;
  // The pull's and the trim's scheduler jobs (#49 P5): see schedule() and
  // startRetention().
  // The global tier's instance (#98) carries its label in both ids, so the
  // two logs are two rows on /admin/scheduler rather than one job run twice.
  // How long without hearing the others is behind (`hearing()`).
  const BEHIND_MS = PersistenceProperties.BEHIND_MS;
  const PULL_JOB = 'persistence.' + (tierLabel ? tierLabel + '-' : '') +
    'change-log-pull';
  const PURGE_JOB = 'persistence.' + (tierLabel ? tierLabel + '-' : '') +
    'change-log-purge';
  let lastReportAt = 0;
  let reportedOnce = false;
  let reportInFlight = false;
  let lastReportError = '';
  let declaredGoneAt = null;
  let purging = false;
  let lastPurge = null;

  function retentionMs() {
    log.debug("Entering retentionMs().");
    const seconds = Number(config.value('persistence.changeLogRetentionS'));
    log.debug("Leaving retentionMs().");
    // A set retention is never shorter than the floor (#1590 P5): a COMMIT
    // whose answer was lost is resolved by finding its row in the log, and
    // a trim that had already removed it would read "rolled back".
    return Number.isFinite(seconds) && seconds > 0
      ? Math.max(seconds * 1000,
                 PersistenceProperties.CHANGE_LOG_RETENTION_FLOOR_MS)
      : 0;
  }

  function readerTtlMs() {
    log.debug("Entering readerTtlMs().");
    log.debug("Leaving readerTtlMs().");
    return Math.max(READER_TTL_FLOOR_MS, retentionMs());
  }

  // `cluster/cluster.js`, for which node this process is and one leader for the
  // trim. REQUIRED LAZILY: it closes no cycle either way, but it kept
  // `cluster.js` out of the parent project's in-process Kerberos COPY set,
  // which reached this file through `admin_stats.js` (an obligation until
  // #1280; the arrangement stands). Only a process that coordinates reaches
  // it.
  function clusterModule() {
    log.debug("Entering clusterModule().");
    log.debug("Leaving clusterModule().");
    return require('../cluster/cluster');
  }

  function nodeIdOf() {
    log.debug("Entering nodeIdOf().");
    let id = '';
    try {
      const cluster = clusterModule();
      id = cluster.enabled() ? String(cluster.nodeId() || '') : '';
    } catch (e) {
      log.debug("Caught in nodeIdOf(): " + ((e && e.message) || e));
      id = '';
    }
    log.debug("Leaving nodeIdOf().");
    return id;
  }

  // Says where this process has got to. `force` skips the interval — the report
  // at start. Never rejects; returns the promise so a test can wait for it.
  /**
   * Records in the store where this process has got to in the change log.
   *
   * The position is what the trim is bounded by. Never rejects; a report that
   * finds its row was removed means the process was declared gone and should be
   * restarted (`STS-STORE-0057`).
   * @param force - true to report even if the interval has not passed
   * @returns a promise of the driver's answer, or null when nothing was
   * reported
   */
  function reportPosition(force) {
    log.debug("Entering reportPosition().");
    if (!driver || stopped || typeof driver.reportChangeReader !== 'function' ||
        reportInFlight) {
      log.debug("Leaving reportPosition(). Not reporting.");
      return Promise.resolve(null);
    }
    const now = Date.now();
    if (!force && now - lastReportAt < REPORT_INTERVAL_MS) {
      log.debug("Leaving reportPosition(). Not due.");
      return Promise.resolve(null);
    }
    reportInFlight = true;
    lastReportAt = now;
    const position = applied;
    log.debug("Leaving reportPosition(). Reporting " + position + ".");
    return Promise.resolve().then(function () {
      return driver.reportChangeReader(position, nodeIdOf());
    }).then(function (answer) {
      reportInFlight = false;
      lastReportError = '';
      if (answer && answer.inserted && reportedOnce) {
        declaredGoneAt = new Date().toISOString();
        // What was read of an entry no longer holds: the trim may have taken
        // rows out of it meanwhile. Each is read again before it is counted
        // or put to the database (readRun(), proveGaps()).
        gaps.forEach(function (gap) {
          if (isWide(gap)) {
            gap.present = null;
            gap.presentSum = null;
          }
        });
        log.error(errorCodes.tag('STS-STORE-0057') + 'persistence: this ' +
                  'process\'s place in the change log had been REMOVED since ' +
                  'it last reported — another process declared it gone after ' +
                  'it went ' + Math.round(readerTtlMs() / 1000) + 's without ' +
                  'reporting — so changes it had not applied may already ' +
                  'have been trimmed. It is at change ' + position + ' and ' +
                  'carries on, but what it holds may be missing other ' +
                  'processes\' writes: restart it, which restores from the ' +
                  'store.');
      }
      reportedOnce = true;
      return answer;
    }, function (e) {
      reportInFlight = false;
      lastReportError = (e && e.message) || String(e);
      log.warn(errorCodes.tag('STS-STORE-0058') + 'persistence: this ' +
               'process\'s position in the change log could not be reported (' +
               lastReportError + '); it is tried again after the next pull. ' +
               'Until it lands the log is not trimmed past where this ' +
               'process last said it was.');
      return null;
    });
  }

  // One trim. Resolves the driver's answer, or null when there was nothing to
  // do. Never rejects.
  /**
   * Trims the change log once, below the lowest position every live reader
   * reported and older than the retention.
   * @returns a promise of the driver's answer, or null when there was nothing
   * to
   * do or it failed; never rejects
   */
  function purgeOnce() {
    log.debug("Entering purgeOnce().");
    if (!driver || stopped || purging ||
        typeof driver.purgeChangeLog !== 'function') {
      log.debug("Leaving purgeOnce(). Not trimming.");
      return Promise.resolve(null);
    }
    const keep = retentionMs();
    if (!keep) {
      log.debug("Leaving purgeOnce(). Retention is off.");
      return Promise.resolve(null);
    }
    purging = true;
    log.debug("Leaving purgeOnce(). Trimming.");
    return Promise.resolve().then(function () {
      // THE GLOBAL LOG'S READERS ARE NOT JUDGED BY MEMBERSHIP (2026-09-30):
      // a node's membership row is in its CELL database and the global one
      // holds none, so every reader of the global log named a node that was
      // "not live" and every trim declared every cell's processes gone
      // (STS-STORE-0057 on testidpna) — and a trim between their reports
      // could remove changes they had not applied. Only the report's age
      // judges them there.
      return driver.purgeChangeLog({ retentionMs: keep,
                                     readerTtlMs: readerTtlMs(),
                                     nodeLiveness: tierLabel !== 'global' });
    }).then(function (answer) {
      purging = false;
      lastPurge = Object.assign({ at: new Date().toISOString(), error: null },
                                answer || {});
      if (answer && (answer.trimmed || answer.readersGone)) {
        log.info('persistence: trimmed ' + answer.trimmed + ' change-log ' +
                 'row(s) below change ' + answer.bound + ', the lowest ' +
                 'position of ' + answer.readers + ' reader(s); ' +
                 answer.readersGone + ' reader(s) that stopped reporting ' +
                 'were declared gone.');
      }
      return answer;
    }, function (e) {
      purging = false;
      lastPurge = { at: new Date().toISOString(),
                    error: (e && e.message) || String(e) };
      log.warn(errorCodes.tag('STS-STORE-0059') + 'persistence: trimming the ' +
               'change log failed (' + lastPurge.error + '); it is tried ' +
                                                         'again ' +
               'in ' + Math.round(PURGE_INTERVAL_MS / 1000) + 's.');
      return null;
    });
  }

  // Does this process run the trim?
  function trimsHere() {
    log.debug("Entering trimsHere().");
    let answer = false;
    try {
      const scheduler = require('../cluster/scheduler');
      const job = scheduler.job(PURGE_JOB);
      answer = !!job && scheduler.scheduler.isLeading() &&
               !scheduler.scheduler.offReason(job);
    } catch (e) {
      log.debug("Caught in trimsHere(): " + ((e && e.message) || e));
      answer = false;
    }
    log.debug("Leaving trimsHere(). " + answer);
    return answer;
  }

  // Who trims: see RETENTION. Asked once, at start. THE TRIM IS A SCHEDULER JOB
  // (#49 P5): `persistence.change-log-purge`, a CLUSTER job every five minutes
  // on the scheduler's leader. It was a timer of its own on its own lease
  // (`ops.change-log-purge`), which is what the scheduler's leadership is now.
  // A request worker registers it too and never runs it: a cluster job runs on
  // the front process that leads.
  function startRetention() {
    log.debug("Entering startRetention().");
    if (!driver || typeof driver.purgeChangeLog !== 'function') {
      log.debug("Leaving startRetention(). This store does not trim.");
      return;
    }
    const scheduler = require('../cluster/scheduler');
    if (scheduler.job(PURGE_JOB)) {
      log.debug("Leaving startRetention(). Registered.");
      return;
    }
    scheduler.register({
      id: PURGE_JOB,
      title: tierLabel ? 'Change-log trim (' + tierLabel + ')'
                       : 'Change-log trim',
      describe: 'Deletes change-log rows below the lowest position every ' +
                'reader has reported and older than ' +
                'persistence.changeLogRetentionS, and declares gone the ' +
                'readers that stopped reporting.',
      owner: 'persistence/persistence_replication.js',
      everyMs: function () {
        return PURGE_INTERVAL_MS;
      },
      off: function () {
        return retentionMs() ? '' : 'persistence.changeLogRetentionS is 0';
      },
      run: function () {
        return purgeOnce().then(function (answer) {
          return answer || { trimmed: 0 };
        });
      }
    });
    log.debug("Leaving startRetention(). On the scheduler.");
  }

  /**
   * Stops coordinating and removes this process from the change log's readers.
   * @returns a promise that resolves when done; never rejects
   */
  function stop() {
    log.debug('Entering stop().');
    stopped = true;
    if (unwatch) {
      unwatch();
      unwatch = null;
    }
    const leaving = driver && typeof driver.leaveChangeReader === 'function' &&
      reportedOnce ? driver.leaveChangeReader() : null;
    log.debug('Leaving stop().');
    // A clean stop takes this process's place out of the log's readers, so the
    // trim is not held back for READER_TTL by a process that no longer exists.
    return Promise.resolve(leaving).then(function () {
      return undefined;
    }, function (e) {
      log.debug("Caught in stop(): " + ((e && e.message) || e));
      return undefined;
    });
  }

  // A row was applied. It counts as hearing the others only when it is one
  // no earlier try at this page reached, so a page that fails at the same row
  // each time is not progress, and only while this process is not behind
  // already: catching up after an outage ends when a pull completes.
  function noteProgress(theCost) {
    log.debug("Entering noteProgress().");
    if (theCost) {
      theCost.pageRows += 1;
      if (progress.from !== highest) {
        progress = { from: highest, rows: 0 };
      }
      if (theCost.pageRows > progress.rows) {
        progress.rows = theCost.pageRows;
        if (!silentTooLong()) {
          progressAt = Date.now();
        }
      }
    }
    log.debug("Leaving noteProgress().");
  }

  // Whether too long has passed with neither a completed pull nor progress.
  function silentTooLong() {
    log.debug("Entering silentTooLong().");
    log.debug("Leaving silentTooLong().");
    return Date.now() - Math.max(heardAt, progressAt) >
      Math.max(BEHIND_MS, 3 * intervalMs());
  }

  /**
   * Says whether what another process wrote may be missing here (#3147), for
   * a caller whose "no" depends on having heard (`common/device_blocks.ts`).
   *
   * Two reasons. `switched-off`: the scheduler does not run this process's
   * pull, so only a nudge would, and the answer may not depend on whether
   * one happens to arrive. `behind`: no pull has completed for a minute, or
   * three polls where that is longer, and none is making progress. One
   * failed pull is not that, nor is a long one still applying rows.
   *
   * @returns `{ behind, why, lastHeardAt }`, `why` '' when it is not
   */
  function hearing() {
    log.debug("Entering hearing().");
    let why = '';
    if (enabled()) {
      const scheduler = require('../cluster/scheduler');
      const job = scheduler.job(PULL_JOB);
      why = job && scheduler.serviceOffReason(job) ? 'switched-off'
        : silentTooLong() ? 'behind' : '';
    }
    log.debug("Leaving hearing(). " + why);
    return { behind: !!why, why: why,
             lastHeardAt: heardAt ? new Date(heardAt).toISOString() : null };
  }

  /**
   * Describes this process's coordination for the console.
   * @returns the counters, positions, retention state and a note on what
   * coordination does not share
   */
  function status() {
    log.debug("Entering status().");
    log.debug("Leaving status().");
    return {
      coordinating: enabled(),
      supported: supports(driver),
      startedAt: startedAt,
      appliedSeq: applied,
      highestSeq: highest,
      holes: missingNumbers(),
      holeRanges: gaps.filter(isWide).length,
      holesAbandoned: holesAbandoned,
      pollIntervalMs: intervalMs(),
      pulls: pulls,
      nudges: nudges,
      failures: failures,
      rowsApplied: rowsApplied,
      byKind: Object.assign({}, byKind),
      lastPullAt: lastPullAt,
      lastError: lastError || null,
      otherProcesses: origins().length,
      // Dead processes dropped from the fan-in since start (#618).
      originsDropped: originsDropped,
      retention: {
        retentionS: Math.round(retentionMs() / 1000),
        readerTtlS: Math.round(readerTtlMs() / 1000),
        reportedAt: lastReportAt ? new Date(lastReportAt).toISOString() : null,
        reportError: lastReportError || null,
        declaredGoneAt: declaredGoneAt,
        // How long an origin may be absent from the live readers before its
        // contributions leave the fan-in (#618).
        fanInGraceS: Math.round(fanInGraceMs() / 1000),
        // Whether THIS process runs the trim: it is the scheduler's leader
        // and the job is on (#49 P5).
        trimming: trimsHere(),
        lastTrim: lastPurge
      },
      // Said on the page rather than only in a comment, because it is the one
      // thing about this feature that can be got wrong in a way that matters.
      note: 'Coordination shares STATE and not SOCKETS. The KDC, the LDAP ' +
            'listeners, the main port and SPIFFE\'s sockets are bound per ' +
            'process. A single-use value — an authorization code, a DPoP ' +
            'jti, a Kerberos Authenticator — is spent once across every ' +
            'process, through one atomic claim in the store, so there is ' +
            'no window in which a value one process refused is accepted by ' +
            'another.'
    };
  }

  // For the tests, and for the reason `keystore.reset()` is exported.
  /**
   * Clears every piece of state in this module, for the tests.
   */
  function reset() {
    log.debug("Entering reset().");
    deferredRows.clear();
    driver = null;
    appliers = null;
    origin = '';
    applied = 0;
    highest = 0;
    gaps = [];
    lastProofAt = 0;
    holesAbandoned = 0;
    pullsStarted = 0;
    lastCompletedStartNo = 0;
    lastCompletedStartedAt = 0;
    heardAt = 0;
    progressAt = 0;
    progress = { from: -1, rows: 0 };
    groupsExtended = 0;
    stopped = false;
    running = false;
    runningPull = null;
    pullCost = null;
    pendingWake = false;
    contributions.clear();
    staleContributions.clear();
    boundRefreshQueued.clear();
    absentSince.clear();
    lastPruneAt = 0;
    pruning = false;
    originsDropped = 0;
    if (unwatch) {
      unwatch();
      unwatch = null;
    }
    startedAt = null;
    lastPullAt = null;
    lastError = '';
    pulls = 0;
    failures = 0;
    rowsApplied = 0;
    nudges = 0;
    Object.keys(byKind).forEach(function (k) { delete byKind[k]; });
    lastReportAt = 0;
    reportedOnce = false;
    reportInFlight = false;
    lastReportError = '';
    declaredGoneAt = null;
    purging = false;
    lastPurge = null;
    log.debug("Leaving reset().");
  }


  log.debug("Leaving createReplication().");
  return {
    start: start,
    stop: stop,
    syncNow: syncNow,
    // The STS-STORE-0039 breakdown, for tests/read_barrier_slow_apply.js
    // (2026-11-14).
    pullCostText: pullCostText,
    // Pages extended to a transaction's end (#1590 P6); not in status(),
    // whose answer is a closed model.
    groupsExtended: function () {
      log.debug("Entering groupsExtended().");
      log.debug("Leaving groupsExtended().");
      return groupsExtended;
    },
    forgetDeferred: forgetDeferred,
    heldRealmIds: heldRealmIds,
    supports: supports,
    pull: pull,
    wake: wake,
    reportPosition: reportPosition,
    purgeOnce: purgeOnce,
    contribute: contribute,
    setContributionReader: setContributionReader,
    contributionsReadable: contributionsReadable,
    contributionStale: contributionStale,
    refreshContributions: refreshContributions,
    staleContributionCount: staleContributionCount,
    contributionCounts: contributionCounts,
    pruneFanIn: pruneFanIn,
    remoteRows: remoteRows,
    remoteContributions: remoteContributions,
    remoteSegmentedRows: remoteSegmentedRows,
    remoteKeys: remoteKeys,
    origins: origins,
    status: status,
    hearing: hearing,
    reset: reset
  };
}

// AT REQUIRE TIME, like every capability — see cluster/cluster.js. Reading past
// a hole and re-asking for it is what this is (page(), recheckHoles()).
capabilities.provide('replication.late-commits');
// And the log is trimmed below what every reader has applied — RETENTION above.
capabilities.provide('ops.change-log-retention');

/**
 * Coordination of several processes through one store's change log.
 *
 * Each process applies what others committed to `sts_changes`, with
 * LISTEN/NOTIFY only making that prompt, and fans in the rows of
 * `merge: 'own'` stores. It shares state, not sockets.
 * @namespace
 */
module.exports = Object.assign({
  // The factory, for the global tier's log (#98).
  createReplication: createReplication
}, createReplication(''));
