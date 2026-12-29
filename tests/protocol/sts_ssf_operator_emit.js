// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_operator_emit.js
//
// ===========================================================================
// AN EVENT AN ADMINISTRATOR SENDS TO A PUSH STREAM IS ANSWERED WITH WHAT THE
// RECEIVER SAID, OVER THE WIRE (#444 D12, phase 9;
// `tests/ssf_operator_emit.js`, #1590).
//
// One development realm that pushes to an endpoint of this process:
//
//   A. caep/emit, risc/emit, ssf/transmit and ssf/verify: 200, the report
//      says delivered with the receiver's status, and the receiver HAS the
//      event when the answer arrives;
//   B. a receiver that refuses: the answer says so and why, the act stands,
//      and the SET is a dead letter;
//   C. twenty at once about one session to one stream: each is answered 200
//      and delivered once;
//   D. while a receiver keeps a push waiting, the answer waits with it and
//      nothing else does: another act of an administrator is done meanwhile;
//   E. a stream paused and enabled: the receiver is told of the pause, holds
//      get nothing, and is told it is enabled BEFORE it is sent what was
//      held, in its order, by the time the act is answered.
//
// NOT HERE: an event another operation raises, which is not sent where that
// operation is rolled back: a rollback cannot be asked for from outside.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_ssf_operator_emit");
const S = require("./ssf_wire_kit.js").ssfKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const PERSON = "soe-person-" + K.STAMP;
const PASSWORD = "Soe-" + K.rand(12) + "-Aa1!";
const REVOKED = S.CAEP + "session-revoked";
const DISABLED = S.RISC + "account-disabled";
const UPDATED = S.SSF + "stream-updated";
const AT_ONCE = 20;
let realm = null;
let far = null;
let one = null;

function act(name, body) {
  log.debug("Entering act(). " + name);
  log.debug("Leaving act().");
  return K.send(S.api(realm, "/ssf/" + name), { json: body });
}

function account() {
  log.debug("Entering account().");
  log.debug("Leaving account().");
  return S.emit(realm, "risc", { type: "account-disabled",
                                 account_id: PERSON });
}

function has(path, jti) {
  log.debug("Entering has().");
  log.debug("Leaving has().");
  return far.to(path).filter(function (set) {
    return set.claims.jti === jti;
  }).length;
}

async function delivered(stream, session) {
  log.debug("Entering delivered().");
  log.info("=== A. delivered when it is answered ===");
  const caep = function () {
    return S.emit(realm, "caep", { type: "session-revoked",
                                   session_id: session });
  };
  const asked = [
    ["caep/emit", caep, /^\d+ of \d+ stream\(s\) took the /],
    ["risc/emit", account, /^\d+ of \d+ stream\(s\) took the /],
    ["ssf/transmit", function () {
      return act("transmit", { stream_id: stream, type: DISABLED,
        payload: {}, subject: { format: "opaque", id: "soe-somebody" } });
    }, /^Delivered \S+ to the receiver\.$/],
    ["ssf/verify", function () {
      return act("verify", { stream_id: stream });
    }, /was delivered on /]
  ];
  for (const row of asked) {
    const r = await row[1]();
    const report = r.json && (r.json.report || S.reportOf(r, one));
    const there = report ? has("/one", report.jti) : 0;
    check("A. " + row[0] + ": 200, delivered with the receiver's status, " +
          "and the receiver has it", function () {
      assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
      assert.strictEqual(r.json.ok, true, K.shown(r));
      assert.strictEqual(report.ok, true, JSON.stringify(report));
      assert.strictEqual(report.delivered, true, JSON.stringify(report));
      assert.strictEqual(report.status, HttpStatus.ACCEPTED);
      assert.strictEqual(there, 1);
      assert.ok(row[2].test(r.json.message), r.json.message);
    });
  }
  log.debug("Leaving delivered().");
  return caep;
}

async function refused(stream) {
  log.debug("Entering refused().");
  log.info("=== B. a receiver that refuses ===");
  far.answer = HttpStatus.BAD_REQUEST;
  const r = await account();
  const report = S.reportOf(r, one);
  const by = await act("transmit", { stream_id: stream, type: DISABLED,
    payload: {}, subject: { format: "opaque", id: "soe-somebody" } });
  far.answer = HttpStatus.ACCEPTED;
  const letters = await S.letters(realm, "dlstream=" + stream);
  check("B1. the answer carries the receiver's refusal, and the SET is a " +
        "dead letter", function () {
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    assert.deepStrictEqual([report.ok, report.delivered, report.deadLettered,
                            report.status, report.err],
                           [false, false, true, HttpStatus.BAD_REQUEST,
                            "invalid_request"]);
    assert.ok(report.why, JSON.stringify(report));
    assert.ok(letters.letters.some(function (row) {
      return row.jti === report.jti && row.reason === report.why;
    }), JSON.stringify(letters.letters));
  });
  check("B2. an event for that stream alone is answered as not sent, with " +
        "why", function () {
    log.info("refused alone: " + by.status + " " + by.text.slice(0, 160));
    assert.strictEqual(by.json.ok, false, K.shown(by));
    assert.strictEqual(by.json.errors[0], by.json.report.why);
    assert.strictEqual(by.json.report.deadLettered, true);
  });
  log.debug("Leaving refused().");
}

async function together(caep) {
  log.debug("Entering together().");
  log.info("=== C. " + AT_ONCE + " at once ===");
  const all = await Promise.all(Array.from({ length: AT_ONCE }, caep));
  check("C1. twenty at once are each answered 200 and delivered once",
        function () {
    const sent = all.map(function (r) {
      assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
      const report = S.reportOf(r, one);
      assert.strictEqual(report.delivered, true, JSON.stringify(report));
      return report.jti;
    });
    assert.strictEqual(new Set(sent).size, AT_ONCE);
    sent.forEach(function (jti) {
      assert.strictEqual(has("/one", jti), 1);
    });
  });
  log.debug("Leaving together().");
}

async function slow() {
  log.debug("Entering slow().");
  log.info("=== D. a receiver that takes its time ===");
  const before = far.to("/one").length;
  let answered = false;
  far.holds = true;
  const waits = account().then(function (r) {
    answered = true;
    return r;
  });
  await S.until(async function () {
    return far.to("/one").length > before;
  });
  await K.set(realm, "ssf.maxStreams", 9);
  const early = answered;
  far.holds = false;
  far.release();
  const r = await waits;
  check("D1. the answer waits for the receiver, and another act of an " +
        "administrator does not", function () {
    assert.strictEqual(early, false);
    assert.strictEqual(S.reportOf(r, one).delivered, true, K.shown(r));
  });
  log.debug("Leaving slow().");
}

async function pausedAndBack(stream) {
  log.debug("Entering pausedAndBack().");
  log.info("=== E. paused, and enabled ===");
  const from = far.to("/one").length;
  const paused = await act("status", { stream_id: stream, status: "paused",
                                       reason: "a while" });
  const told = far.to("/one").slice(from);
  const held = [];
  for (let i = 0; i < 3; i += 1) {
    held.push(S.reportOf(await account(), one));
  }
  const kept = far.to("/one").length;
  const back = await act("status", { stream_id: stream, status: "enabled",
                                     reason: "back" });
  const then = far.to("/one").slice(from + told.length);
  check("E1. the receiver is told of the pause by the time it is answered, " +
        "and is sent nothing while it lasts", function () {
    assert.strictEqual(paused.json.report.delivered, true, K.shown(paused));
    assert.ok(/was delivered before the stream stopped/.test(
      paused.json.message), paused.json.message);
    assert.strictEqual(told.length, 1);
    assert.strictEqual(told[0].claims.events[UPDATED].status, "paused");
    held.forEach(function (report) {
      assert.strictEqual(report.held, true, JSON.stringify(report));
    });
    assert.strictEqual(kept, from + 1);
  });
  check("E2. it is told it is enabled first, and then has what was held, in " +
        "its order", function () {
    assert.strictEqual(back.json.report.delivered, true, K.shown(back));
    assert.strictEqual(then.length, 4);
    assert.strictEqual(then[0].claims.events[UPDATED].status, "enabled");
    assert.deepStrictEqual(then.slice(1).map(function (set) {
      return set.claims.jti;
    }), held.map(function (report) {
      return report.jti;
    }));
  });
  log.debug("Leaving pausedAndBack().");
}

async function test() {
  log.debug("Entering test().");
  far = await S.endpoint();
  try {
    realm = await K.realm("soe", "development", Object.assign({}, S.pushing,
      { "ssf.applicationStreamScope": "all", "ssf.pushTimeoutMs": 30000 }));
    await K.person(realm, PERSON, PASSWORD);
    one = await S.receiver(realm, "soe-receiver");
    const stream = await S.stream(one, S.pushTo(far.at("/one")),
                                  [REVOKED, DISABLED]);
    const session = await S.session(realm, [one], PERSON, PASSWORD);
    const caep = await delivered(stream, session.id);
    await refused(stream);
    await together(caep);
    await slow();
    await pausedAndBack(stream);
  } finally {
    far.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 10);
