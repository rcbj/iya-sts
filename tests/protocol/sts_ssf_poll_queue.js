// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_poll_queue.js
//
// ===========================================================================
// WHAT WAITS ON A POLL STREAM, OVER THE WIRE (#444 D12, phase 9; section F4
// of `tests/ssf_on_demand.js`, with the poll it is about).
//
// One development realm and one receiver that collects by RFC 8936:
//
//   A. a queue keeps the newest ssf.maxQueuedEvents: the oldest go;
//   B. a poll hands out ssf.pollMaxEvents at most, oldest first, says there
//      are more, and hands out the same again until they are acknowledged;
//      maxEvents of 0 hands out none and still acknowledges;
//   C. a SET the receiver could not process (setErrs) is off the queue, and
//      an acknowledgement of a SET that is not there does nothing;
//   D. ten polls at once that acknowledge the same SETs count each once.
//
// NOT HERE: how the rows are held and read, on demand or whole, which is not
// to be seen from outside.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_ssf_poll_queue");
const S = require("./ssf_wire_kit.js").ssfKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const PERSON = "spq-person-" + K.STAMP;
let realm = null;
let one = null;

// So many events, one after another: their jtis.
async function tell(count) {
  log.debug("Entering tell(). " + count);
  const out = [];
  for (let i = 0; i < count; i += 1) {
    const r = await S.emit(realm, "risc", { type: "account-disabled",
                                            account_id: PERSON });
    const report = S.reportOf(r, one);
    assert.strictEqual(report.ok, true, K.shown(r));
    out.push(report.jti);
  }
  log.debug("Leaving tell().");
  return out;
}

async function poll(stream, body) {
  log.debug("Entering poll().");
  const r = await one.poll(stream, body);
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving poll().");
  return { jtis: Object.keys(r.json.sets), more: r.json.moreAvailable };
}

async function counters(stream) {
  log.debug("Entering counters().");
  const all = await S.read(realm, "/ssf?stream=" + stream);
  log.debug("Leaving counters().");
  return all.streamDetail[0].counters;
}

async function test() {
  log.debug("Entering test().");
  realm = await K.realm("spq", "development", {
    "ssf.applicationStreamScope": "all", "ssf.maxQueuedEvents": 5,
    "ssf.pollMaxEvents": 3 });
  await K.person(realm, PERSON, "Spq-" + K.rand(12) + "-Aa1!");
  one = await S.receiver(realm, "spq-receiver");
  const stream = await S.stream(one, S.POLL, [S.RISC + "account-disabled"]);

  log.info("=== A. the cap ===");
  const sent = await tell(8);
  const kept = sent.slice(3);
  const first = await poll(stream, { maxEvents: 100 });
  check("A1. of eight events the newest five are kept, and a poll hands out " +
        "three of them, oldest first, and says there are more", function () {
    assert.deepStrictEqual(first.jtis, kept.slice(0, 3));
    assert.strictEqual(first.more, true);
  });

  log.info("=== B. polled again ===");
  const again = await poll(stream, {});
  const none = await poll(stream, { maxEvents: 0, ack: [kept[0]] });
  const rest = await poll(stream, { ack: [kept[1]] });
  check("B1. what is not acknowledged is handed out again", function () {
    assert.deepStrictEqual(again.jtis, kept.slice(0, 3));
  });
  check("B2. maxEvents of 0 hands out none, and acknowledges", function () {
    assert.deepStrictEqual(none.jtis, []);
    assert.strictEqual(none.more, true);
    assert.deepStrictEqual(rest.jtis, kept.slice(2));
    assert.strictEqual(rest.more, false);
  });

  log.info("=== C. a SET that could not be processed ===");
  const setErrs = {};
  setErrs[kept[2]] = { err: "authentication_failed", description: "no" };
  const after = await poll(stream, { setErrs: setErrs,
                                     ack: ["spq-never-sent"] });
  const counts = await counters(stream);
  check("C1. it is off the queue and counted as the receiver's error, and " +
        "an acknowledgement of nothing is nothing", function () {
    assert.deepStrictEqual(after.jtis, kept.slice(3));
    assert.strictEqual(counts.receiverErrors, 1);
    assert.strictEqual(counts.acknowledged, 2);
  });

  log.info("=== D. ten at once ===");
  const all = await Promise.all(Array.from({ length: 10 }, function () {
    return poll(stream, { ack: kept.slice(3) });
  }));
  const last = await counters(stream);
  check("D1. ten polls acknowledging the same two count them once, and " +
        "nothing is left", function () {
    all.forEach(function (got) {
      assert.deepStrictEqual(got.jtis, []);
    });
    assert.strictEqual(last.acknowledged, 4);
  });
  log.debug("Leaving test().");
}

K.main(test, 5);
