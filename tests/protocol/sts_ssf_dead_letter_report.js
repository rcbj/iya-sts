// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_dead_letter_report.js
//
// ===========================================================================
// WHAT THE DEAD-LETTER QUEUES OF A REALM HOLD, COUNTED, OVER THE WIRE (#444
// D12, phase 9; `tests/ssf_dead_letter_report.js`).
//
// `GET /admin-api/ssf/dead-letters` of a development realm with four streams
// at an endpoint of this process: one that is refused, one that died of it,
// one that only began to fail and one that delivers.
//
//   A. the letters by cause, code, status, event type, stream and time each
//      add up to what is held, and a letter carries no token;
//   B. dead, half-open and failing streams are told apart, dead first, and a
//      stream that delivers and holds nothing has no row;
//   C. another realm's letters are in that realm's report only;
//   D. dlstream and dlcause are exact, dlq is a part of any of a letter's
//      words, they combine, and the counts above stay the realm's;
//   E. the letters and the streams each have pages of their own;
//   F. the hour is sixty buckets, and a longer retention takes wider ones.
//
// NOT HERE: the causes of a full backlog and of a SET moved at a stream's
// death, which `sts_ssf_dead_letters.js` reads off this report, and the
// history of the sweeps, which stays in process.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_ssf_dead_letter_report");
const S = require("./ssf_wire_kit.js").ssfKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const PERSON = "sdr-person-" + K.STAMP;
const REFUSES = HttpStatus.BAD_REQUEST;

async function realmWith(prefix, far, path) {
  log.debug("Entering realmWith(). " + prefix);
  const id = await K.realm(prefix, "development", Object.assign({}, S.pushing,
    { "ssf.applicationStreamScope": "all", "ssf.deadStreamTimeoutS": 0 }));
  await K.person(id, PERSON, "Sdr-" + K.rand(12) + "-Aa1!");
  const one = await S.receiver(id, prefix + "-receiver");
  const streams = {};
  log.debug("Leaving realmWith().");
  return {
    id: id,
    streams: streams,
    // A stream of one RISC event type, by that name.
    open: async function (type) {
      streams[type] = await S.stream(one, S.pushTo(far.at(path + type)),
                                     [S.RISC + type]);
    },
    // One such event, and its report.
    tell: async function (type, more) {
      const r = await S.emit(id, "risc", Object.assign({ type: type,
        account_id: PERSON }, more || {}));
      return S.reportOf(r, one);
    }
  };
}

function sum(rows, member) {
  log.debug("Entering sum().");
  log.debug("Leaving sum().");
  return rows.reduce(function (n, row) {
    return n + row[member];
  }, 0);
}

function jtis(rows) {
  log.debug("Entering jtis().");
  log.debug("Leaving jtis().");
  return rows.map(function (row) {
    return row.jti;
  }).sort();
}

async function counted(here, all, sent) {
  log.debug("Entering counted().");
  log.info("=== A. the counts ===");
  check("A1. causes, codes, statuses, event types, streams and buckets each " +
        "add up to what is held", function () {
    const held = all.totals.held;
    assert.ok(held >= 8, "held " + held);
    assert.strictEqual(sum(all.causes, "count"), held);
    assert.strictEqual(sum(all.byCode, "count"), held);
    assert.strictEqual(sum(all.byStatus, "count"), held);
    assert.strictEqual(sum(all.byEventType, "count"), held);
    assert.strictEqual(sum(all.streams, "held"), held);
    assert.strictEqual(sum(all.timeline.buckets, "total"), held);
    assert.strictEqual(all.totals.signed + all.totals.unsigned, held);
    assert.strictEqual(all.totals.deadLetteredEver, held);
    assert.strictEqual(all.totals.streamsHolding, 3);
    assert.strictEqual(all.totals.pushStreams, 4);
    assert.strictEqual(all.letters.length, held);
  });
  check("A2. each letter is under what happened to it", function () {
    sent.refused.forEach(function (report) {
      const row = all.letters.filter(function (letter) {
        return letter.jti === report.jti;
      })[0];
      assert.ok(row, "no letter " + report.jti);
      assert.deepStrictEqual([row.cause, row.status, row.signed],
                             ["push-failed", REFUSES, true]);
      assert.strictEqual(row.event.subject.length > 0, true);
    });
    sent.late.forEach(function (report) {
      const row = all.letters.filter(function (letter) {
        return letter.jti === report.jti;
      })[0];
      assert.ok(row, "no letter " + report.jti);
      assert.deepStrictEqual(
        [row.cause, row.status, row.signed, row.errorCode],
        ["dead-stream", 0, false, "STS-SSF-0096"]);
    });
    const failed = all.byStatus.filter(function (row) {
      return row.status === REFUSES;
    })[0];
    assert.strictEqual(failed.count, sent.refused.length);
    all.byCode.forEach(function (row) {
      assert.ok(row.summary, JSON.stringify(row));
    });
  });
  check("A3. no letter carries its token, and nothing here is one",
        function () {
    all.letters.forEach(function (row) {
      assert.strictEqual(row.token, undefined);
      assert.strictEqual(row.claims, undefined);
    });
    assert.ok(!/eyJ[A-Za-z0-9_-]{10}/.test(JSON.stringify(all)));
  });
  check("A4. the newest letter is first", function () {
    const at = all.letters.map(function (row) {
      return row.deadAt;
    });
    assert.deepStrictEqual(at, at.slice().sort().reverse());
    assert.strictEqual(all.totals.newestAt, at[0]);
    assert.strictEqual(all.totals.oldestAt, at[at.length - 1]);
  });
  log.debug("Leaving counted().");
}

async function narrowed(here, all, sent) {
  log.debug("Entering narrowed().");
  log.info("=== D. which letters ===");
  const enabled = here.streams["account-enabled"];
  const disabled = here.streams["account-disabled"];
  const ask = function (query) {
    return S.letters(here.id, new URLSearchParams(query).toString());
  };
  const byStream = await ask({ dlstream: enabled });
  const partial = await ask({ dlstream: enabled.slice(0, 6) });
  const byCause = await ask({ dlcause: "dead-stream" });
  const byCode = await ask({ dlq: "sts-ssf-0096" });
  const byJti = await ask({ dlq: sent.refused[0].jti.slice(2, 14) });
  const byEvent = await ask({ dlq: "ACCOUNT-ENABLED" });
  const both = await ask({ dlstream: disabled, dlcause: "push-failed" });
  const neither = await ask({ dlstream: enabled, dlcause: "dead-stream" });
  check("D1. dlstream is exact, over the letters and the streams",
        function () {
    assert.strictEqual(byStream.matched, 3);
    assert.strictEqual(byStream.streams.length, 1);
    assert.strictEqual(byStream.streams[0].stream_id, enabled);
    assert.strictEqual(partial.matched, 0);
    assert.strictEqual(partial.streams.length, 0);
  });
  check("D2. dlcause is exact, and keeps the streams holding such a letter",
        function () {
    const cause = all.causes.filter(function (row) {
      return row.id === "dead-stream";
    })[0];
    assert.strictEqual(byCause.matched, cause.count);
    assert.deepStrictEqual(byCause.streams.map(function (row) {
      return row.stream_id;
    }), [disabled]);
  });
  check("D3. dlq finds a part of a code, a jti or an event type in either " +
        "case, and leaves the streams whole", function () {
    assert.deepStrictEqual(jtis(byCode.letters), jtis(byCause.letters));
    assert.deepStrictEqual(jtis(byJti.letters), [sent.refused[0].jti]);
    assert.strictEqual(byEvent.matched, 3);
    assert.strictEqual(byEvent.streams.length, all.streams.length);
    assert.strictEqual(byEvent.filter.q, "account-enabled");
  });
  check("D4. they combine, and the counts above stay the realm's",
        function () {
    assert.strictEqual(both.matched, 2);
    assert.strictEqual(neither.matched, 0);
    [byStream, byCause, byCode, both, neither].forEach(function (one) {
      assert.strictEqual(one.totals.held, all.totals.held);
      assert.strictEqual(sum(one.causes, "count"), all.totals.held);
    });
  });
  log.debug("Leaving narrowed().");
}

async function paged(here, all) {
  log.debug("Entering paged().");
  log.info("=== E. the pages ===");
  const held = all.letters.length;
  const at = function (query) {
    return S.read(here.id, "/ssf/dead-letters?per=2&" + query);
  };
  const pages = Math.ceil(held / 2);
  const seen = [];
  for (let page = 1; page <= pages; page += 1) {
    seen.push(await at("lettersPage=" + page));
  }
  const past = await at("lettersPage=999");
  const second = await at("streamsPage=2");
  check("E1. the letters come two to a page, each once and in their order",
        function () {
    assert.deepStrictEqual([].concat.apply([], seen.map(function (one) {
      return one.letters.map(function (row) {
        return row.jti;
      });
    })), all.letters.map(function (row) {
      return row.jti;
    }));
    assert.strictEqual(seen[0].paging.letters.pages, pages);
    assert.strictEqual(seen[0].paging.letters.total, held);
    assert.strictEqual(past.paging.letters.page, pages);
  });
  check("E2. lettersPage moves no stream and streamsPage no letter",
        function () {
    seen.forEach(function (one) {
      assert.deepStrictEqual(one.streams.map(function (row) {
        return row.stream_id;
      }), all.streams.slice(0, 2).map(function (row) {
        return row.stream_id;
      }));
    });
    assert.deepStrictEqual(second.streams.map(function (row) {
      return row.stream_id;
    }), [all.streams[2].stream_id]);
    assert.deepStrictEqual(jtis(second.letters), jtis(seen[0].letters));
  });
  log.debug("Leaving paged().");
}

async function test() {
  log.debug("Entering test().");
  const far = await S.endpoint();
  try {
    const here = await realmWith("sdr", far, "/here/");
    const other = await realmWith("sdo", far, "/other/");
    await other.open("account-disabled");
    for (const type of ["account-enabled", "account-disabled",
                        "sessions-revoked", "account-purged"]) {
      await here.open(type);
    }
    const good = await here.tell("sessions-revoked");
    assert.strictEqual(good.delivered, true, JSON.stringify(good));
    far.answer = REFUSES;
    const sent = { refused: [], late: [] };
    for (let i = 0; i < 3; i += 1) {
      sent.refused.push(await here.tell("account-enabled"));
    }
    await K.set(here.id, "ssf.deadStreamTimeoutS", 1);
    sent.refused.push(await here.tell("account-disabled"));
    await K.sleep(1200);
    sent.refused.push(await here.tell("account-disabled"));
    for (let i = 0; i < 2; i += 1) {
      sent.late.push(await here.tell("account-disabled"));
    }
    const away = await other.tell("account-disabled");
    await K.set(here.id, "ssf.deadStreamTimeoutS", 300);
    const before = await S.letters(here.id);
    await K.set(here.id, "ssf.deadStreamTimeoutS", 1);
    sent.refused.push(await here.tell("account-purged"));
    const all = await S.letters(here.id);
    const there = await S.letters(other.id);

    await counted(here, all, sent);
    log.info("=== B. the streams ===");
    const states = function (report) {
      return report.streams.map(function (row) {
        return [Object.keys(here.streams).filter(function (type) {
          return here.streams[type] === row.stream_id;
        })[0], row.state];
      });
    };
    check("B1. dead, half-open and failing are told apart, dead first, and " +
          "one that delivers has no row", function () {
      assert.deepStrictEqual(states(before), [
        ["account-disabled", "dead"], ["account-enabled", "failing"]]);
      assert.deepStrictEqual(states(all), [
        ["account-disabled", "dead"], ["account-enabled", "half-open"],
        ["account-purged", "failing"]]);
      assert.deepStrictEqual([all.totals.deadStreams,
        all.totals.halfOpenStreams, all.totals.failingStreams], [1, 1, 1]);
    });
    log.info("=== C. another realm ===");
    check("C1. a realm's report holds that realm's letters only",
          function () {
      assert.strictEqual(there.realm, other.id);
      assert.deepStrictEqual(jtis(there.letters), [away.jti]);
      assert.strictEqual(there.totals.held, 1);
      assert.ok(jtis(all.letters).indexOf(away.jti) < 0);
    });
    await narrowed(here, all, sent);
    await paged(here, all);
    log.info("=== F. the timeline ===");
    await K.set(here.id, "ssf.deadLetterRetentionS", 86400);
    const day = await S.letters(here.id);
    check("F1. an hour is sixty buckets of a minute, and a day forty-eight " +
          "of half an hour", function () {
      assert.deepStrictEqual([all.timeline.bucketS,
        all.timeline.buckets.length, all.timeline.windowS], [60, 60, 3600]);
      assert.deepStrictEqual([day.timeline.bucketS,
        day.timeline.buckets.length, day.timeline.windowS],
                             [1800, 48, 86400]);
      assert.strictEqual(sum(day.timeline.buckets, "total"),
                         day.totals.held);
    });
  } finally {
    far.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 13);
