// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_paging.js
//
// ===========================================================================
// THE LISTS OF THE SHARED SIGNALS PAGES COME A PAGE AT A TIME, OVER THE WIRE
// (#444 D12, phase 9; `tests/ssf_streams_paging.js` and the Shared Signals
// half of `tests/ssf_oidfed_paging.js`).
//
// One development realm with seven streams of two receivers beside this
// service's own, a few accounts told about and a person's sessions, read
// through `/admin-api`:
//
//   A. /caep/sessions and /risc/accounts: every page of the streams walked
//      has each stream once; the counts are of the whole list; streamsPage
//      moves neither the receivers nor the sessions or accounts, and their
//      parameters do not move the streams; a page past the end is the last;
//   B. /ssf: the same of its streams, with streamTotals of the whole
//      transmitter, and `stream` narrowing the list to one, exactly;
//   C. /ssf/transmitters names a page for each of its three lists.
//
// The dead letters' two lists are in `sts_ssf_dead_letter_report.js`.
//
// NOT HERE: what a partner sent, its blocks and its locks walked page by
// page, which stays in process: C reads empty lists.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_ssf_paging");
const S = require("./ssf_wire_kit.js").ssfKit(K);

const log = K.log;
const check = K.check;
const PERSON = "ssp-person-" + K.STAMP;
const PASSWORD = "Ssp-" + K.rand(12) + "-Aa1!";
const OWN = 7;
let realm = null;

function ids(rows) {
  log.debug("Entering ids().");
  log.debug("Leaving ids().");
  return rows.map(function (row) {
    return row.stream_id;
  });
}

// Every page of a list, two rows to one, by the parameter its paging names.
async function walk(path, name, rowsOf) {
  log.debug("Entering walk(). " + path);
  const pages = [];
  let of = 1;
  let param = "";
  for (let page = 1; page <= of; page += 1) {
    const one = await S.read(realm, path + "?per=2" +
      (param ? "&" + param + "=" + page : ""));
    const paging = one.paging[name];
    assert.strictEqual(paging.page, page, JSON.stringify(paging));
    of = paging.pages;
    param = paging.param;
    pages.push({ json: one, rows: rowsOf(one), paging: paging });
  }
  log.debug("Leaving walk(). " + pages.length);
  return pages;
}

function all(pages) {
  log.debug("Entering all().");
  log.debug("Leaving all().");
  return [].concat.apply([], pages.map(function (one) {
    return one.rows;
  }));
}

function wholeOnce(pages, mine) {
  log.debug("Entering wholeOnce().");
  const rows = all(pages);
  const seen = ids(rows);
  assert.strictEqual(new Set(seen).size, seen.length, seen.join(" "));
  assert.strictEqual(pages[0].paging.total, seen.length);
  assert.strictEqual(pages.length, Math.ceil(seen.length / 2));
  mine.forEach(function (id) {
    assert.ok(seen.indexOf(id) >= 0, id + " is on no page");
  });
  log.debug("Leaving wholeOnce().");
  return rows;
}

// One of the two pages of a profile: its streams, its receivers, and its
// sessions or accounts.
async function profile(letter, path, things, mine) {
  log.debug("Entering profile(). " + path);
  log.info("=== " + letter + ". " + path + " ===");
  const streams = await walk(path, "streams", function (one) {
    return one.streams;
  });
  check(letter + "1. a walk of the streams' pages has every stream once",
        function () {
    wholeOnce(streams, mine);
  });
  check(letter + "2. the counts are of the whole list on every page",
        function () {
    const rows = all(streams);
    const taking = rows.filter(function (row) {
      return row.takes.length > 0;
    }).length;
    assert.ok(taking < rows.length, "every stream takes something");
    streams.forEach(function (one) {
      assert.deepStrictEqual(one.json.streamCounts,
                             { total: rows.length, taking: taking });
    });
  });
  const receivers = await walk(path, "applications", function (one) {
    return one.shown.applications;
  });
  const others = await walk(path, things, function (one) {
    return one.shown[things];
  });
  check(letter + "3. each page parameter moves its own list only",
        function () {
    assert.ok(receivers.length > 1 && others.length > 1);
    const first = streams[0];
    streams.forEach(function (one) {
      assert.strictEqual(one.json.paging.applications.page, 1);
      assert.strictEqual(one.json.paging[things].page, 1);
      assert.deepStrictEqual(one.json.shown.applications.map(byName),
                             receivers[0].rows.map(byName));
    });
    receivers.concat(others).forEach(function (one) {
      assert.deepStrictEqual(ids(one.json.streams), ids(first.rows));
    });
    assert.notDeepStrictEqual(receivers[1].rows.map(byName),
                              receivers[0].rows.map(byName));
  });
  const past = await S.read(realm, path + "?per=2&streamsPage=999");
  check(letter + "4. a page past the end is the last one", function () {
    const last = streams[streams.length - 1];
    assert.strictEqual(past.paging.streams.page, streams.length);
    assert.deepStrictEqual(ids(past.streams), ids(last.rows));
  });
  log.debug("Leaving profile().");
}

function byName(row) {
  log.debug("Entering byName().");
  log.debug("Leaving byName().");
  return row.identifier;
}

async function transmitter(mine, sent) {
  log.debug("Entering transmitter().");
  log.info("=== C. /ssf ===");
  const pages = await walk("/ssf", "streams", function (one) {
    return one.streamDetail;
  });
  check("C1. a walk of the streams' pages has every stream once",
        function () {
    wholeOnce(pages, mine);
  });
  check("C2. streamTotals is of the whole transmitter on every page",
        function () {
    const rows = all(pages);
    // This service's own streams are emptied as they fill, so what waits is
    // counted on these seven.
    const waiting = rows.reduce(function (n, row) {
      return n + (mine.indexOf(row.stream_id) < 0 ? 0 : row.queue.length);
    }, 0);
    const enabled = rows.filter(function (row) {
      return row.status === "enabled";
    }).length;
    assert.strictEqual(waiting, sent);
    pages.forEach(function (one) {
      const totals = one.json.streamTotals;
      assert.strictEqual(totals.streams, rows.length);
      assert.strictEqual(totals.enabled, enabled);
      assert.ok(totals.waiting >= waiting, JSON.stringify(totals));
      assert.strictEqual(totals.dead, 0);
    });
  });
  const one = await S.read(realm, "/ssf?per=2&stream=" + mine[5]);
  const none = await S.read(realm, "/ssf?per=2&stream=" +
                                   mine[5].slice(0, 6));
  check("C3. `stream` is one stream, exactly, and the totals stay",
        function () {
    assert.deepStrictEqual(ids(one.streamDetail), [mine[5]]);
    assert.strictEqual(one.streamFilter, mine[5]);
    assert.strictEqual(one.paging.streams.total, 1);
    assert.strictEqual(one.streamTotals.streams, all(pages).length);
    assert.deepStrictEqual(none.streamDetail, []);
  });
  log.debug("Leaving transmitter().");
}

async function test() {
  log.debug("Entering test().");
  realm = await K.realm("ssp", "development", {
    "ssf.applicationStreamScope": "all", "ssf.maxStreams": 10 });
  await K.person(realm, PERSON, PASSWORD);
  const two = [await S.receiver(realm, "ssp-one"),
               await S.receiver(realm, "ssp-two")];
  const mine = [];
  for (let i = 0; i < OWN; i += 1) {
    mine.push(await S.stream(two[i % 2], S.POLL,
      [i % 2 ? S.CAEP + "session-revoked" : S.RISC + "account-disabled"]));
  }
  const sessions = [];
  for (let i = 0; i < 3; i += 1) {
    sessions.push((await S.session(realm, [two[0]], PERSON, PASSWORD)).id);
    const told = await S.emit(realm, "risc", { type: "account-disabled",
      account_id: "ssp-account-" + i });
    assert.strictEqual(told.json && told.json.ok, true, K.shown(told));
  }
  await profile("A", "/caep/sessions", "sessions", mine);
  await profile("B", "/risc/accounts", "accounts", mine);
  // Three accounts, on the four streams that take such an event.
  await transmitter(mine, 12);
  const partners = await S.read(realm, "/ssf/transmitters?receivedPage=9&" +
                                       "blocksPage=9&locksPage=9");
  check("D1. /ssf/transmitters has a page for each of its three lists, and " +
        "an empty list has one", function () {
    for (const name of ["received", "blocks", "locks"]) {
      const paging = partners.paging[name];
      assert.strictEqual(paging.param, name + "Page");
      assert.deepStrictEqual([paging.page, paging.pages, paging.total],
                             [1, 1, 0]);
    }
  });
  log.debug("Leaving test().");
}

K.main(test, 12);
