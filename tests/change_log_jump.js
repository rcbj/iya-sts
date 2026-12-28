// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: change_log_jump.js
//
// ===========================================================================
// A JUMP IN THE CHANGE-LOG SEQUENCE, AND A SEQUENCE THAT IS NOT DENSE (#677,
// #3459).
//
// `persistence_replication.js` remembered every number it stepped over, one
// at a time, in a synchronous loop. A gap of ten million (a `setval`, or an
// engine whose generator is sparse) held the event loop until the node's
// heartbeat lapsed. Now a gap wider than HOLE_SPAN_LIMIT is ONE range, asked
// for again with one read a pull, and a late commit inside it is still
// applied. And the postgres driver refuses at open a change log whose
// sequence leaves gaps by design (STS-STORE-0091), on evidence only.
//
// E to K (#3459): a large transaction that commits late is such a jump, and
// every row of it is applied; a missing number is given up when the database
// says so and never by age, and kept where it cannot say; past the bounds on
// what is remembered nothing is forgotten, the oldest are still proven while a
// writer is always there and a new number goes missing at every pull, no
// more wide runs are read in a pull than the bound, and what a writer that
// never ends holds back is counted at each pull rather than read again, by
// count and sum, and read again once this process's place was removed. The
// database's own answer is `change_log_late_commit.js`'s.
// ===========================================================================

delete process.env.CONFIG_FILE;

const replication = require('../persistence/persistence_replication');
const postgres = require('../persistence/persistence_postgres');

const log = require('bunyan').createLogger({ name: 'change_log_jump',
  level: process.env.LOG_LEVEL || 'info' });

// A change log and nothing else: every row after the mark, paged.
function fakeDriver() {
  log.debug("Entering fakeDriver().");
  const rows = [];
  log.debug("Leaving fakeDriver().");
  return {
    rows: rows,
    reads: 0,
    origin: function () {
      log.debug("Entering origin().");
      log.debug("Leaving origin().");
      return 'me';
    },
    latestChangeSeq: function () {
      log.debug("Entering latestChangeSeq().");
      log.debug("Leaving latestChangeSeq().");
      return Promise.resolve(0);
    },
    changesSince: function (after, limit) {
      log.debug("Entering changesSince().");
      this.reads++;
      log.debug("Leaving changesSince().");
      return Promise.resolve(rows.filter(function (row) {
        return row.seq > after;
      }).sort(function (a, b) {
        return a.seq - b.seq;
      }).slice(0, limit));
    },
    changesAt: function (seqs) {
      log.debug("Entering changesAt().");
      log.debug("Leaving changesAt().");
      return Promise.resolve(rows.filter(function (row) {
        return seqs.indexOf(row.seq) >= 0;
      }));
    }
  };
}

// A row from another process.
function row(seq, key) {
  log.debug("Entering row().");
  log.debug("Leaving row().");
  return { seq: seq, origin: 'them', kind: 'directory', realm: '',
           key: key };
}

// A `pg` client double answering only the density probe.
function catalogClient(answer) {
  log.debug("Entering catalogClient().");
  log.debug("Leaving catalogClient().");
  return {
    query: function (sql) {
      log.debug("Entering query().");
      log.debug("Leaving query().");
      return Promise.resolve(/pg_sequence/.test(sql) ? answer : { rows: [] });
    }
  };
}

async function run(t) {
  log.debug("Entering run().");
  process.env.STS_PERSISTENCE_COORDINATE = 'true';
  replication.reset();
  const driver = fakeDriver();
  const seen = [];
  await replication.start(driver, {
    directory: function (change) {
      log.debug("Entering directory().");
      seen.push(change.key);
      log.debug("Leaving directory().");
    }
  });

  t.log.info('=== A. a jump of ten million is one range, not a loop ===');
  driver.rows.push(row(1, 'cn=before'));
  driver.rows.push(row(10000002, 'cn=after'));
  const started = Date.now();
  await replication.pull();
  const took = Date.now() - started;
  const status = replication.status();
  t.check(took < 1000,
          'THE PULL THAT STEPPED OVER TEN MILLION NUMBERS TOOK UNDER A ' +
          'SECOND — it used to hold the event loop for every one of them',
          took + 'ms');
  t.check(status.holeRanges === 1 && status.holes === 0,
          'and the gap is remembered as ONE range, with no hole per number',
          JSON.stringify({ holes: status.holes,
                           holeRanges: status.holeRanges }));
  t.check(seen.join(',') === 'cn=before,cn=after',
          'both visible rows were applied', seen.join(','));
  t.check(status.appliedSeq === 1,
          'and the low-water mark stays below the range',
          String(status.appliedSeq));

  t.log.info('=== B. a late commit inside the range is applied once ===');
  driver.rows.push(row(5000000, 'cn=late'));
  await replication.pull();
  await replication.pull();
  const late = seen.filter(function (key) {
    return key === 'cn=late';
  });
  t.check(late.length === 1,
          'A TRANSACTION THAT TOOK ITS NUMBER BEFORE THE JUMP AND COMMITTED ' +
          'AFTER IT IS APPLIED, AND ONLY ONCE across two pulls',
          seen.join(','));

  t.log.info('=== C. a small gap is still a hole per number ===');
  driver.rows.push(row(10000005, 'cn=small-gap'));
  await replication.pull();
  t.check(replication.status().holes === 2,
          'two missing numbers below HOLE_SPAN_LIMIT are two holes, as ' +
          'before', String(replication.status().holes));
  delete process.env.STS_PERSISTENCE_COORDINATE;
  replication.reset();

  await manyBehindOneJump(t);
  await givenUpWhenProven(t);
  await pastTheBound(t);
  await provenPastTheBound(t);
  await manyWideRuns(t);
  await stuckWriter(t);
  await sameCountOtherRows(t);

  t.log.info('=== D. a sequence that is not dense is refused at open ===');
  const check = function (client) {
    log.debug("Entering check().");
    log.debug("Leaving check().");
    return postgres.checkChangeLogDense(client, log);
  };
  t.check(typeof postgres.checkChangeLogDense === 'function',
          'the driver exposes its density check to this test',
          typeof postgres.checkChangeLogDense);
  let refused = null;
  try {
    await check(catalogClient({ rows: [{ increment: 1, cache: 20 }] }));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    refused = e;
  }
  t.check(refused && /STS-STORE-0091/.test(refused.message),
          'A CACHE OF 20 IS REFUSED with STS-STORE-0091',
          refused ? refused.message : 'not refused');
  refused = null;
  try {
    await check(catalogClient({ rows: [{ increment: 5, cache: 1 }] }));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    refused = e;
  }
  t.check(refused && /STS-STORE-0091/.test(refused.message),
          'an increment of 5 is refused', refused ? refused.message
            : 'not refused');
  let passed = true;
  try {
    await check(catalogClient({ rows: [{ increment: 1, cache: 1 }] }));
    await check(catalogClient({ rows: [] }));
    await check(catalogClient({ rows: [{ one: 1 }] }));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    passed = false;
  }
  t.check(passed,
          'INCREMENT 1 CACHE 1 opens, and so does a server that says ' +
          'nothing or answers a row without the two numbers (a double ' +
          'that answers every statement): the refusal is on evidence only',
          String(passed));
  log.debug("Leaving run().");
}

// E. A transaction of many rows that commits behind a later number: more
// rows inside the range than one page of the log holds.
async function manyBehindOneJump(t) {
  log.debug("Entering manyBehindOneJump().");
  t.log.info('=== E. every row behind a jump is applied, however many ===');
  process.env.STS_PERSISTENCE_COORDINATE = 'true';
  const driver = fakeDriver();
  const seen = new Map();
  await replication.start(driver, {
    directory: function (change) {
      log.debug("Entering directory().");
      seen.set(change.key, (seen.get(change.key) || 0) + 1);
      log.debug("Leaving directory().");
    }
  });
  driver.rows.push(row(1, 'cn=first'));
  driver.rows.push(row(3003, 'cn=later'));
  await replication.pull();
  t.equal(replication.status().holeRanges, 1, 'E1. the numbers of a ' +
          'transaction still committing are one range');
  // It commits, but for three numbers another transaction holds.
  const held = [700, 701, 2500];
  for (let seq = 2; seq <= 3002; seq++) {
    if (held.indexOf(seq) < 0) {
      driver.rows.push(row(seq, 'cn=many-' + seq));
    }
  }
  await replication.pull();
  t.equal(seen.size, 3000, 'E2. EVERY ROW IT WROTE IS APPLIED BY THE NEXT ' +
          'PULL');
  t.equal(replication.status().appliedSeq, 699, 'E3. and the low-water ' +
          'mark is just below the first number still missing');
  held.forEach(function (seq) {
    driver.rows.push(row(seq, 'cn=many-' + seq));
  });
  await replication.pull();
  t.equal(seen.size, 3003, 'E4. the ones that come later still are applied ' +
          'too');
  t.equal(Math.max.apply(null, Array.from(seen.values())), 1,
          'E5. and no row is applied twice');
  t.equal(replication.status().appliedSeq, 3003, 'E6. then nothing is ' +
          'missing and the mark is at the newest row');
  const reads = driver.reads;
  await replication.pull();
  t.equal(driver.reads - reads, 1, 'E7. and nothing is asked for again');
  delete process.env.STS_PERSISTENCE_COORDINATE;
  replication.reset();
  log.debug("Leaving manyBehindOneJump().");
}

// A follower over a driver, and the keys it applied.
async function follow(driver) {
  log.debug("Entering follow().");
  process.env.STS_PERSISTENCE_COORDINATE = 'true';
  const seen = new Set();
  await replication.start(driver, {
    directory: function (change) {
      log.debug("Entering directory().");
      seen.add(change.key);
      log.debug("Leaving directory().");
    }
  });
  log.debug("Leaving follow().");
  return seen;
}

function unfollow() {
  log.debug("Entering unfollow().");
  delete process.env.STS_PERSISTENCE_COORDINATE;
  replication.reset();
  log.debug("Leaving unfollow().");
}

async function givenUpWhenProven(t) {
  log.debug("Entering givenUpWhenProven().");
  t.log.info('=== F. a missing number is given up when that is proven ===');
  const realNow = Date.now;
  const driver = fakeDriver();
  const asked = [];
  let answer = null;
  driver.changeGapsGone = function (gaps) {
    log.debug("Entering changeGapsGone().");
    asked.push(gaps);
    log.debug("Leaving changeGapsGone().");
    return answer ? Promise.resolve(gaps.map(answer))
      : Promise.reject(new Error('the database is away'));
  };
  const named = [];
  driver.changeGapHolders = function (gap) {
    log.debug("Entering changeGapHolders().");
    named.push(gap.lo + ':' + gap.mark);
    log.debug("Leaving changeGapHolders().");
    return Promise.resolve('somebody');
  };
  const seen = await follow(driver);
  const after = function (minutes) {
    log.debug("Entering after().");
    const at = realNow.call(Date) + minutes * 60000;
    Date.now = function () {
      return at;
    };
    log.debug("Leaving after().");
    return replication.pull();
  };
  try {
    driver.rows.push(row(1, 'cn=one'), row(3, 'cn=three'), row(6, 'cn=six'));
    await replication.pull();
    await after(1);
    t.equal(asked.length, 0, 'F1. a number missing for a minute is not put ' +
            'to the database yet');
    await after(30);
    t.check(asked.length === 1 && replication.status().holes === 3,
            'F2. A DATABASE THAT CANNOT SAY LEAVES EVERYTHING ASKED FOR',
            JSON.stringify([asked, replication.status().holes]));
    answer = function (gap) {
      return { mark: gap.mark || ['w1'], gone: gap.lo === 4 };
    };
    await after(31);
    const status = replication.status();
    t.check(status.holes === 1 && status.holesAbandoned === 2 &&
            status.appliedSeq === 1, 'F3. only what the database vouches ' +
            'for is given up, and the position stays below the rest',
            JSON.stringify([status.holes, status.holesAbandoned,
                            status.appliedSeq]));
    await after(32);
    t.equal(JSON.stringify(asked[asked.length - 1]),
            JSON.stringify([{ lo: 2, hi: 2, mark: ['w1'], present: 0,
                              presentSum: '0' }]),
            'F4. and what it said is given back with the next question');
    t.check(named.length > 0 && named.every(function (one) {
      return one === '2:w1';
    }), 'F4a. and who holds the lowest one back is asked for the operator',
            JSON.stringify(named));
    driver.rows.push(row(2, 'cn=two'));
    await after(600);
    t.check(seen.has('cn=two') && replication.status().appliedSeq === 6,
            'F5. TEN HOURS LATER THE CHANGE THAT COMMITS AT LAST IS APPLIED');
  } finally {
    Date.now = realNow;
    unfollow();
  }
  log.debug("Leaving givenUpWhenProven().");
}

// A change log of many rows, read by position, and its writers as
// PostgreSQL has them: a writer draws numbers and holds the table's lock
// until it commits or rolls back, and the question is answered as
// `persistence_postgres.js`'s changeGapsGone() answers it.
function indexedDriver() {
  log.debug("Entering indexedDriver().");
  const driver = fakeDriver();
  const bySeq = new Map();
  const open = new Map();
  let next = 1;
  let names = 0;
  // The first row above `after`, by halving.
  const above = function (after) {
    log.debug("Entering above().");
    let low = 0;
    let high = driver.rows.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (driver.rows[middle].seq > after) {
        high = middle;
      } else {
        low = middle + 1;
      }
    }
    log.debug("Leaving above().");
    return low;
  };
  // Whether the rows from `lo` to `hi` are `present` of them, adding up to
  // `presentSum`, as the driver's statements ask. A caller that sends no sum
  // is answered by the count alone.
  const same = function (gap) {
    log.debug("Entering same().");
    let sum = BigInt(0);
    const from = above(gap.lo - 1);
    const to = above(gap.hi);
    for (let i = from; i < to; i++) {
      sum += BigInt(driver.rows[i].seq);
    }
    log.debug("Leaving same().");
    return to - from === (Number(gap.present) || 0) &&
      (gap.presentSum === undefined || String(sum) === String(gap.presentSum));
  };
  // A committed row taken out, as the trim takes one.
  driver.trim = function (seq) {
    log.debug("Entering trim(). " + seq);
    driver.rows = driver.rows.filter(function (one) {
      return one.seq !== seq;
    });
    bySeq.delete(seq);
    log.debug("Leaving trim().");
  };
  // A committed row, kept in order: one is put in near the end.
  driver.put = function (one) {
    log.debug("Entering put().");
    let at = driver.rows.length;
    while (at > 0 && driver.rows[at - 1].seq > one.seq) {
      at -= 1;
    }
    driver.rows.splice(at, 0, one);
    bySeq.set(one.seq, one);
    next = Math.max(next, one.seq + 1);
    log.debug("Leaving put().");
  };
  // Many committed rows at once, anywhere.
  driver.putAll = function (more) {
    log.debug("Entering putAll(). " + more.length);
    driver.rows = driver.rows.concat(more).sort(function (a, b) {
      return a.seq - b.seq;
    });
    more.forEach(function (one) {
      bySeq.set(one.seq, one);
      next = Math.max(next, one.seq + 1);
    });
    log.debug("Leaving putAll().");
  };
  driver.begin = function () {
    log.debug("Entering begin().");
    names += 1;
    const name = 'w' + names;
    open.set(name, []);
    log.debug("Leaving begin().");
    return name;
  };
  driver.draw = function (name, key) {
    log.debug("Entering draw().");
    const seq = next;
    next += 1;
    open.get(name).push(row(seq, key));
    log.debug("Leaving draw().");
    return seq;
  };
  driver.end = function (name, commit) {
    log.debug("Entering end().");
    if (commit) {
      open.get(name).forEach(driver.put);
    }
    open.delete(name);
    log.debug("Leaving end().");
  };
  driver.changesSince = function (after, limit) {
    log.debug("Entering changesSince().");
    driver.reads++;
    const low = above(after);
    log.debug("Leaving changesSince().");
    return Promise.resolve(driver.rows.slice(low, low + limit));
  };
  driver.changesAt = function (seqs) {
    log.debug("Entering changesAt().");
    const out = [];
    seqs.forEach(function (seq) {
      if (bySeq.has(seq)) {
        out.push(bySeq.get(seq));
      }
    });
    log.debug("Leaving changesAt().");
    return Promise.resolve(out);
  };
  driver.asked = 0;
  driver.changeGapsGone = function (gaps) {
    log.debug("Entering changeGapsGone(). " + gaps.length);
    driver.asked += 1;
    const now = Array.from(open.keys());
    const answers = gaps.map(function (gap) {
      const mark = Array.isArray(gap.mark) ? gap.mark.filter(function (id) {
        return open.has(id);
      }) : now;
      return { mark: mark, gone: !mark.length && same(gap) };
    });
    log.debug("Leaving changeGapsGone().");
    return Promise.resolve(answers);
  };
  // As `persistence_postgres.js`'s changeGapsMoved() answers it.
  driver.counted = 0;
  driver.changeGapsMoved = function (gaps) {
    log.debug("Entering changeGapsMoved(). " + gaps.length);
    driver.counted += 1;
    const moved = gaps.map(function (gap) {
      return !same(gap);
    });
    log.debug("Leaving changeGapsMoved().");
    return Promise.resolve(moved);
  };
  log.debug("Leaving indexedDriver().");
  return driver;
}

// The time a pull is taken at, `seconds` after the test began.
function pullAt(realNow, seconds) {
  log.debug("Entering pullAt(). " + seconds);
  const at = realNow + seconds * 1000;
  Date.now = function () {
    return at;
  };
  log.debug("Leaving pullAt().");
  return replication.pull();
}

async function pastTheBound(t) {
  log.debug("Entering pastTheBound().");
  t.log.info('=== G. more missing than is remembered one by one ===');
  const driver = indexedDriver();
  const all = 101000;
  // Every second number, held by one transaction.
  const held = [];
  for (let i = 0; i < all; i++) {
    held.push(row(2 * i + 1, 'cn=held-' + i));
    driver.put(row(2 * i + 2, 'cn=there-' + i));
  }
  const seen = await follow(driver);
  try {
    await replication.pull();
    const status = replication.status();
    t.check(seen.size === all && status.holes === 100000 &&
            status.holeRanges === 1 && status.holesAbandoned === 0 &&
            status.appliedSeq === 0,
            'G1. past the bound the oldest are kept one by one and the rest ' +
            'are one span; none is given up and the position is below all ' +
            'of them',
            JSON.stringify([seen.size, status.holes, status.holeRanges,
                            status.holesAbandoned, status.appliedSeq]));
    driver.putAll(held);
    await replication.pull();
    t.equal(seen.size, 2 * all, 'G2. EVERY ONE IS APPLIED BY THE FIRST PULL ' +
            'AFTER THE COMMIT');
    t.equal(replication.status().appliedSeq, 2 * all, 'G3. and nothing is ' +
            'missing then');
  } finally {
    unfollow();
  }
  log.debug("Leaving pastTheBound().");
}

// H. Past the bound, numbers that roll back while somebody always writes,
// and a new number missing at every pull.
async function provenPastTheBound(t) {
  log.debug("Entering provenPastTheBound().");
  t.log.info('=== H. past the bound, under writers that never stop ===');
  const realNow = Date.now;
  const begun = realNow.call(Date);
  const driver = indexedDriver();
  const all = 101000;
  const big = driver.begin();
  for (let i = 0; i < all; i++) {
    driver.draw(big, 'cn=rolled-' + i);
    driver.put(row(2 * i + 2, 'cn=there-' + i));
  }
  const seen = await follow(driver);
  const committed = new Set();
  let rolledBack = all;
  let last = null;
  let pulls = 0;
  // One pull 20 s after the one before, a writer open across it that ends
  // before the next one, every other one rolled back, and a row of another
  // writer committed above its number.
  const turn = async function (writing) {
    log.debug("Entering turn().");
    if (last) {
      driver.end(last.name, last.commit);
      if (!last.commit) {
        rolledBack += 1;
      }
      last = null;
    }
    if (writing) {
      const name = driver.begin();
      const key = 'cn=late-' + pulls;
      driver.draw(name, key);
      last = { name: name, commit: pulls % 2 === 0 };
      if (last.commit) {
        committed.add(key);
      }
      const other = driver.begin();
      driver.draw(other, 'cn=next-' + pulls);
      driver.end(other, true);
      committed.add('cn=next-' + pulls);
    }
    pulls += 1;
    await pullAt(begun, pulls * 20);
    log.debug("Leaving turn().");
  };
  try {
    await turn(true);
    t.check(replication.status().holes === 100000 &&
            replication.status().holeRanges === 1,
            'H1. the run is past the bound',
            JSON.stringify(replication.status()));
    driver.end(big, false);
    for (let i = 0; i < 30; i++) {
      await turn(true);
    }
    const midway = replication.status();
    t.check(midway.appliedSeq > 0 && midway.holesAbandoned > 0,
            'H2. TEN MINUTES ON, WITH A WRITER OPEN AT EVERY QUESTION AND A ' +
            'NEW NUMBER MISSING AT EVERY PULL, the numbers rolled back are ' +
            'given up and the position moves',
            JSON.stringify([midway.appliedSeq, midway.holesAbandoned,
                            midway.holes, midway.holeRanges]));
    if (midway.appliedSeq === 0) {
      log.debug("Leaving provenPastTheBound(). Stuck.");
      return;
    }
    for (let i = 0; i < 300 && replication.status().holesAbandoned <
         rolledBack - 1; i++) {
      await turn(true);
    }
    // The stream stops, and the last writer ends.
    for (let i = 0; i < 20; i++) {
      await turn(false);
    }
    const done = replication.status();
    const missed = Array.from(committed).filter(function (key) {
      return !seen.has(key);
    });
    t.check(done.holes === 0 && done.holeRanges === 0 &&
            done.appliedSeq === done.highestSeq,
            'H3. AND ONCE IT STOPS EVERY NUMBER IS APPLIED OR PROVEN, and ' +
            'the position is at the newest row',
            JSON.stringify([done.holes, done.holeRanges, done.appliedSeq,
                            done.highestSeq, pulls]));
    t.check(done.holesAbandoned === rolledBack && missed.length === 0,
            'H4. exactly the numbers rolled back are given up, and every ' +
            'change committed meanwhile is applied',
            JSON.stringify([done.holesAbandoned, rolledBack,
                            missed.slice(0, 5)]));
  } finally {
    Date.now = realNow;
    unfollow();
  }
  log.debug("Leaving provenPastTheBound().");
}

// I. More wide runs than are read one by one in every pull.
async function manyWideRuns(t) {
  log.debug("Entering manyWideRuns().");
  t.log.info('=== I. more wide runs than one pull reads one by one ===');
  const realNow = Date.now;
  const begun = realNow.call(Date);
  const driver = indexedDriver();
  const writers = [];
  for (let i = 0; i < 150; i++) {
    const name = driver.begin();
    for (let j = 0; j < 2000; j++) {
      driver.draw(name, 'cn=wide-' + i + '-' + j);
    }
    writers.push(name);
    const between = driver.begin();
    driver.draw(between, 'cn=between-' + i);
    driver.end(between, true);
  }
  const seen = await follow(driver);
  try {
    await pullAt(begun, 1);
    const reads = driver.reads;
    await pullAt(begun, 2);
    const status = replication.status();
    t.check(status.holeRanges <= 100 && status.holesAbandoned === 0 &&
            status.appliedSeq === 0 && driver.reads - reads <= 101,
            'I1. AT MOST A HUNDRED WIDE ENTRIES ARE READ IN A PULL, and none ' +
            'is given up for it',
            JSON.stringify([status.holeRanges, status.holesAbandoned,
                            status.appliedSeq, driver.reads - reads]));
    writers.forEach(function (name) {
      driver.end(name, true);
    });
    await pullAt(begun, 3);
    t.check(seen.size === 150 * 2001 && replication.status().holeRanges === 0,
            'I2. and every row of them is applied by the pull after their ' +
            'commit', JSON.stringify([seen.size,
                                      replication.status().holeRanges]));
  } finally {
    Date.now = realNow;
    unfollow();
  }
  log.debug("Leaving manyWideRuns().");
}

// J. A writer that never ends, holding numbers past the bound: what it holds
// back is counted at every pull and read again only once something appears.
async function stuckWriter(t) {
  log.debug("Entering stuckWriter().");
  t.log.info('=== J. a writer that never ends costs a count a pull ===');
  const realNow = Date.now;
  const begun = realNow.call(Date);
  const driver = indexedDriver();
  const stuck = driver.begin();
  for (let i = 0; i < 101000; i++) {
    driver.draw(stuck, 'cn=stuck-' + i);
    const other = driver.begin();
    driver.draw(other, 'cn=done-' + i);
    driver.end(other, true);
  }
  const seen = await follow(driver);
  try {
    await pullAt(begun, 1);
    await pullAt(begun, 2);
    const reads = driver.reads;
    const counted = driver.counted;
    for (let i = 3; i < 8; i++) {
      await pullAt(begun, i * 60);
    }
    const status = replication.status();
    t.check(status.holeRanges === 1 && status.appliedSeq === 0 &&
            driver.reads - reads === 5 && driver.counted - counted === 5,
            'J1. FIVE PULLS COST ONE COUNT EACH and the head read, not a ' +
            'read of what the writer holds back',
            JSON.stringify([status.holeRanges, status.appliedSeq,
                            driver.reads - reads, driver.counted - counted]));
    driver.end(stuck, true);
    await pullAt(begun, 600);
    t.check(seen.size === 202000 && replication.status().holeRanges === 0 &&
            replication.status().holes === 0,
            'J2. and once it commits every row of it is applied by the next ' +
            'pull', JSON.stringify([seen.size,
                                    replication.status().holeRanges]));
  } finally {
    Date.now = realNow;
    unfollow();
  }
  log.debug("Leaving stuckWriter().");
}

// K. A process whose place in the log was removed (declared gone): a row
// taken out of what it holds back and a late one committed in it leave the
// count the same, and the late row is still applied; and once the report says
// so, everything it holds back is read again.
async function sameCountOtherRows(t) {
  log.debug("Entering sameCountOtherRows().");
  t.log.info('=== K. the same count of other rows, and a place removed ===');
  const realNow = Date.now;
  const begun = realNow.call(Date);
  const driver = indexedDriver();
  const stuck = driver.begin();
  const late = driver.begin();
  let lateSeq = 0;
  const done = [];
  for (let i = 0; i < 101000; i++) {
    if (i === 100800) {
      lateSeq = driver.draw(late, 'cn=late-row');
    } else {
      driver.draw(stuck, 'cn=stuck-' + i);
    }
    const other = driver.begin();
    done.push(driver.draw(other, 'cn=done-' + i));
    driver.end(other, true);
  }
  let inserted = false;
  driver.reportChangeReader = function () {
    log.debug("Entering reportChangeReader().");
    log.debug("Leaving reportChangeReader().");
    return Promise.resolve({ inserted: inserted });
  };
  const seen = await follow(driver);
  try {
    await pullAt(begun, 1);
    await pullAt(begun, 2);
    driver.trim(done[100900]);
    driver.end(late, true);
    await pullAt(begun, 3);
    t.check(seen.has('cn=late-row') && lateSeq > 0,
            'K1. A LATE ROW IN WHAT IS HELD BACK IS APPLIED when another was ' +
            'taken out of it, the count the same',
            JSON.stringify([lateSeq, seen.has('cn=late-row')]));
    await replication.reportPosition(true);
    inserted = true;
    await replication.reportPosition(true);
    const reads = driver.reads;
    await pullAt(begun, 4);
    t.check(driver.reads - reads > 1,
            'K2. and once its place was found removed, what it holds back is ' +
            'read again rather than counted',
            JSON.stringify([driver.reads - reads]));
  } finally {
    Date.now = realNow;
    unfollow();
  }
  log.debug("Leaving sameCountOtherRows().");
}

module.exports = {
  name: 'change_log_jump',
  describe: 'a jump in the change-log sequence is one range; a sequence ' +
            'that is not dense is refused at open (#677)',
  run: run
};
