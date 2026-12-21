// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: replication_txn_groups.js
//
// ===========================================================================
// A PAGE OF THE CHANGE LOG ENDS WHERE ITS TRANSACTIONS END (ASVS 5.0.0
// 2.3.3, #1590 P6). `persistence_replication.js`, extendToGroupEnd().
//
//   A  a transaction cut by a full page arrives whole in that page, with
//      the rows of other transactions between, and the next page starts
//      after it
//   B  transactions with interleaved sequence numbers: one the extension
//      brings in that goes further still is followed to its end too
//   C  a driver without changesThroughGroups() pages as before: the cut
//      transaction is split (what A and B would see without the change)
//   D  a page that was not full is never extended (no question asked)
//   E  an extension that fails: the page as read, nothing lost
//   F  CONCURRENCY: four thousand rows of three origins' transactions,
//      each open across others, as concurrent commits leave them: every
//      transaction is applied within one page, and every row is applied
//
// In process, over a driver that is a change log and nothing else.
// ===========================================================================

const replication = require('../persistence/persistence_replication');

const log = require('bunyan').createLogger({ name: 'replication_txn_groups',
  level: process.env.LOG_LEVEL || 'info' });

const PAGE = 500;

// A change log with transaction numbers, and changesThroughGroups() as
// persistence_postgres.js answers it.
function groupDriver(options) {
  log.debug("Entering groupDriver().");
  const rows = [];
  let seq = 0;
  const driver = {
    rows: rows,
    groupAsks: 0,
    origin: function () {
      log.debug("Entering origin().");
      log.debug("Leaving origin().");
      return 'me';
    },
    write: function (origin, key, txn) {
      log.debug("Entering write().");
      seq += 1;
      rows.push({ seq: seq, origin: origin, kind: 'g', realm: '', key: key,
                  txn: txn === undefined ? null : txn });
      log.debug("Leaving write().");
      return seq;
    },
    latestChangeSeq: function () {
      log.debug("Entering latestChangeSeq().");
      log.debug("Leaving latestChangeSeq().");
      return Promise.resolve(seq);
    },
    changeCeiling: function () {
      log.debug("Entering changeCeiling().");
      log.debug("Leaving changeCeiling().");
      return Promise.resolve(seq);
    },
    changesSince: function (after, limit) {
      log.debug("Entering changesSince().");
      log.debug("Leaving changesSince().");
      return Promise.resolve(rows.filter(function (row) {
        return row.seq > after;
      }).slice(0, limit));
    }
  };
  if (!options || options.groups !== false) {
    driver.changesThroughGroups = function (after, groups, limit) {
      log.debug("Entering changesThroughGroups().");
      driver.groupAsks += 1;
      if (options && options.fail) {
        log.debug("Leaving changesThroughGroups(). Failing.");
        return Promise.reject(new Error('the store went away'));
      }
      const wanted = new Set(groups.map(function (one) {
        return one.origin + '/' + one.txn;
      }));
      let most = 0;
      rows.forEach(function (row) {
        if (row.seq > after && row.seq <= after + limit &&
            wanted.has(row.origin + '/' + row.txn)) {
          most = Math.max(most, row.seq);
        }
      });
      log.debug("Leaving changesThroughGroups().");
      return Promise.resolve(rows.filter(function (row) {
        return row.seq > after && row.seq <= most;
      }).slice(0, limit));
    };
  }
  log.debug("Leaving groupDriver().");
  return driver;
}

// Starts replication over `driver`, recording each page's keys: a kind's
// `prepare` is handed the rows of its kind once a page.
async function startOver(driver) {
  log.debug("Entering startOver().");
  replication.reset();
  const pages = [];
  const applied = new Set();
  const applier = function (row) {
    applied.add(row.key);
  };
  applier.prepare = function (rowsOfKind) {
    pages.push(rowsOfKind.map(function (row) {
      return row.key;
    }));
  };
  await replication.start(driver, { g: applier });
  log.debug("Leaving startOver().");
  return { pages: pages, applied: applied };
}

function pageOf(pages, key) {
  log.debug("Entering pageOf().");
  log.debug("Leaving pageOf().");
  return pages.findIndex(function (keys) {
    return keys.indexOf(key) >= 0;
  });
}

function fill(driver, n) {
  log.debug("Entering fill().");
  for (let i = 0; i < n; i += 1) {
    driver.write('them', 'n' + i);
  }
  log.debug("Leaving fill().");
}

async function run(t) {
  log.debug("Entering run().");
  const coordinate = process.env.STS_PERSISTENCE_COORDINATE;
  process.env.STS_PERSISTENCE_COORDINATE = 'true';
  try {
    // A.
    let driver = groupDriver();
    let seen = await startOver(driver);
    fill(driver, PAGE - 2);
    driver.write('them', 'a', 7);
    driver.write('them', 'b', 7);
    driver.write('other', 'c', 3);
    driver.write('them', 'd', 7);
    driver.write('them', 'e');
    await replication.pull();
    t.check(pageOf(seen.pages, 'a') === 0 && pageOf(seen.pages, 'b') === 0 &&
            pageOf(seen.pages, 'c') === 0 && pageOf(seen.pages, 'd') === 0 &&
            pageOf(seen.pages, 'e') === 1,
            'A. a transaction cut by a full page arrives whole in it, the ' +
            'row between with it, and the next page starts after it',
            JSON.stringify(seen.pages.map(function (keys) {
              return keys.slice(-5);
            })));
    t.check(replication.groupsExtended() === 1 && seen.applied.size ===
            PAGE + 3, 'A. counted once, and every row applied',
            replication.groupsExtended() + ' ' + seen.applied.size);

    // B.
    driver = groupDriver();
    seen = await startOver(driver);
    fill(driver, PAGE - 2);
    driver.write('them', 'x1', 1);
    driver.write('them', 'y1', 2);
    driver.write('other', 'z1', 9);
    driver.write('them', 'y2', 2);
    driver.write('them', 'x2', 1);
    driver.write('them', 'n-mid');
    driver.write('other', 'z2', 9);
    driver.write('them', 'after');
    await replication.pull();
    t.check(['x1', 'y1', 'z1', 'y2', 'x2', 'z2'].every(function (key) {
      return pageOf(seen.pages, key) === 0;
    }) && pageOf(seen.pages, 'after') === 1 && driver.groupAsks === 2,
            'B. interleaved transactions: one the extension brings in is ' +
            'followed to its end too (asked twice)',
            driver.groupAsks + ' ' + JSON.stringify(seen.pages.map(
              function (keys) {
                return keys.slice(-8);
              })));

    // C.
    driver = groupDriver({ groups: false });
    seen = await startOver(driver);
    fill(driver, PAGE - 2);
    driver.write('them', 'a', 7);
    driver.write('them', 'b', 7);
    driver.write('them', 'd', 7);
    await replication.pull();
    t.check(pageOf(seen.pages, 'b') === 0 && pageOf(seen.pages, 'd') === 1,
            'C. a driver that cannot answer pages as before: the ' +
            'transaction is split, which is what A guards against');

    // D.
    driver = groupDriver();
    seen = await startOver(driver);
    fill(driver, 10);
    driver.write('them', 'a', 7);
    await replication.pull();
    t.check(driver.groupAsks === 0 && seen.applied.has('a'),
            'D. a page that was not full is never extended',
            String(driver.groupAsks));

    // E.
    driver = groupDriver({ fail: true });
    seen = await startOver(driver);
    fill(driver, PAGE - 1);
    driver.write('them', 'a', 7);
    driver.write('them', 'b', 7);
    await replication.pull();
    t.check(driver.groupAsks === 1 && seen.applied.has('a') &&
            seen.applied.has('b') && seen.applied.size === PAGE + 1,
            'E. an extension that fails: the page as read, nothing lost',
            driver.groupAsks + ' ' + seen.applied.size);

    // F.
    driver = groupDriver();
    seen = await startOver(driver);
    const open = [];
    let next = 1;
    let written = 0;
    const members = new Map();
    // A small deterministic generator, so a failure is reproducible.
    let state = 1590;
    const random = function () {
      state = (state * 1103515245 + 12345) % 2147483648;
      return state / 2147483648;
    };
    const origins = ['n1', 'n2', 'n3'];
    while (written < 4000) {
      if (open.length < 4 || random() < 0.2) {
        open.push({ origin: origins[Math.floor(random() * 3)], txn: next,
                    left: 1 + Math.floor(random() * 30) });
        next += 1;
      }
      const at = Math.floor(random() * open.length);
      const group = open[at];
      const key = 'f' + written;
      driver.write(group.origin, key, group.txn);
      const id = group.origin + '/' + group.txn;
      members.set(id, (members.get(id) || []).concat([key]));
      written += 1;
      group.left -= 1;
      if (group.left <= 0) {
        open.splice(at, 1);
      }
    }
    await replication.pull();
    const split = [];
    members.forEach(function (keys, id) {
      const first = pageOf(seen.pages, keys[0]);
      if (!keys.every(function (key) {
        return pageOf(seen.pages, key) === first;
      })) {
        split.push(id);
      }
    });
    t.check(!split.length && seen.applied.size === 4000,
            'F. four thousand rows of interleaved transactions from three ' +
            'origins: every transaction applied within one page, every ' +
            'row applied', 'split ' + split.slice(0, 5).join(',') +
            ' applied ' + seen.applied.size + ' pages ' + seen.pages.length);
  } finally {
    replication.reset();
    if (coordinate === undefined) {
      delete process.env.STS_PERSISTENCE_COORDINATE;
    } else {
      process.env.STS_PERSISTENCE_COORDINATE = coordinate;
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'replication_txn_groups',
  describe: 'a page of the change log ends where its transactions end ' +
            '(#1590 P6): a transaction cut by a full page is applied whole ' +
            'in it, interleaved ones followed to their ends',
  run: run
};
