// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_dead_letters.js
//
// ===========================================================================
// AN UNDELIVERABLE SET GOES TO A DEAD-LETTER QUEUE, A STREAM THAT ONLY FAILS
// IS DECLARED DEAD, AND PUSHES ARE CAPPED, OVER THE WIRE (#444 D12, phase 9;
// `tests/ssf_dead_letters.js`).
//
// One development realm that pushes to an endpoint of this process, which
// accepts, refuses, delays or holds as it is told:
//
//   A. a refused SET is dead-lettered with why; the queue keeps the newest
//      ssf.deadLetterMaxPerStream; deleting the stream takes its letters;
//   B. a first failure does not kill a stream, one ssf.deadStreamTimeoutS
//      later does; a SET for a dead stream is not pushed and its letter is
//      unsigned (STS-SSF-0096); an operator revives it, its letters stay, and
//      a stream that is not dead cannot be revived (STS-SSF-0095);
//   C. what a stream held when it was declared dead goes to the queue
//      (STS-SSF-0093);
//   D. the sweep pushes a dead stream's oldest letter, and a delivery revives
//      the stream and takes that letter off; one with no letter to push is
//      half-open, and ONE failure kills it again;
//   E. ssf.pushConcurrency pushes are in flight and ssf.pushBacklog wait for
//      each receiver; the next is not made (STS-SSF-0092), while another
//      receiver's waits in a queue of its own; all of them arrive once there
//      is room.
//
// THE PUSH CAP IS THE PROCESS'S, so E needs the pushes to itself.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_ssf_dead_letters");
const S = require("./ssf_wire_kit.js").ssfKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const PERSON = "sdl-person-" + K.STAMP;
const DISABLED = S.RISC + "account-disabled";
const ENABLED = S.RISC + "account-enabled";
const REFUSES = HttpStatus.BAD_REQUEST;
let realm = null;
let one = null;
let far = null;

// One event of a type, and what became of it on the receiver's stream.
async function tell(type) {
  log.debug("Entering tell(). " + type);
  const r = await S.emit(realm, "risc", { type: type, account_id: PERSON });
  log.debug("Leaving tell().");
  return S.reportOf(r, one);
}

function act(name, stream, extra) {
  log.debug("Entering act(). " + name);
  log.debug("Leaving act().");
  return K.send(S.api(realm, "/ssf/" + name),
                { json: Object.assign({ stream_id: stream }, extra || {}) });
}

async function remove(stream) {
  log.debug("Entering remove().");
  const r = await one.send("DELETE", "/ssf/stream?stream_id=" + stream);
  assert.strictEqual(r.status, HttpStatus.NO_CONTENT, K.shown(r));
  log.debug("Leaving remove().");
}

async function queue() {
  log.debug("Entering queue().");
  log.info("=== A. the queue ===");
  far.answer = REFUSES;
  const stream = await S.stream(one, S.pushTo(far.at("/a")), [DISABLED]);
  const told = [];
  for (let i = 0; i < 5; i += 1) {
    told.push(await tell("account-disabled"));
  }
  const held = await S.letters(realm, "dlstream=" + stream);
  check("A1. a refused push is reported as dead-lettered, with the " +
        "receiver's status and why", function () {
    told.forEach(function (report) {
      assert.strictEqual(report.ok, false, JSON.stringify(report));
      assert.strictEqual(report.deadLettered, true);
      assert.strictEqual(report.status, REFUSES);
      assert.strictEqual(report.err, "invalid_request");
    });
  });
  check("A2. the queue keeps the newest three (ssf.deadLetterMaxPerStream), " +
        "each signed and with why", function () {
    assert.deepStrictEqual(held.letters.map(function (row) {
      return row.jti;
    }), told.slice(2).reverse().map(function (report) {
      return report.jti;
    }));
    held.letters.forEach(function (row) {
      assert.strictEqual(row.cause, "push-failed");
      assert.strictEqual(row.status, REFUSES);
      assert.strictEqual(row.signed, true);
      assert.strictEqual(row.reason, told[4].why);
    });
    assert.strictEqual(held.streams[0].deadLetteredEver, 5);
  });
  await remove(stream);
  const after = await S.letters(realm);
  check("A3. deleting the stream takes its letters with it", function () {
    assert.strictEqual(after.totals.held, 0);
  });
  log.debug("Leaving queue().");
}

// A stream declared dead: a failure, and another one a timeout later.
async function deadStream(path, type) {
  log.debug("Entering deadStream(). " + path);
  far.answer = REFUSES;
  const stream = await S.stream(one, S.pushTo(far.at(path)), [S.RISC + type]);
  await tell(type);
  const first = await S.stateOf(realm, stream);
  await K.sleep(1200);
  await tell(type);
  const second = await S.stateOf(realm, stream);
  log.debug("Leaving deadStream().");
  return { id: stream, first: first, second: second };
}

async function deadAndRevived() {
  log.debug("Entering deadAndRevived().");
  log.info("=== B. dead, and alive again ===");
  await K.set(realm, "ssf.deadStreamTimeoutS", 1);
  const dead = await deadStream("/b", "account-disabled");
  check("B1. a first failure does not kill a stream, and one " +
        "ssf.deadStreamTimeoutS later does", function () {
    assert.strictEqual(dead.first.state, "failing");
    assert.strictEqual(dead.second.state, "dead");
    assert.ok(dead.second.deadSince && dead.second.deadReason);
  });
  const pushed = far.to("/b").length;
  const late = await tell("account-disabled");
  const held = await S.letters(realm, "dlstream=" + dead.id);
  check("B2. a SET for a dead stream is not pushed, and its letter is " +
        "unsigned", function () {
    assert.strictEqual(far.to("/b").length, pushed);
    assert.strictEqual(late.deadLettered, true);
    assert.strictEqual(late.token, undefined);
    assert.strictEqual(held.letters[0].jti, late.jti);
    assert.strictEqual(held.letters[0].signed, false);
    assert.strictEqual(held.letters[0].errorCode, "STS-SSF-0096");
    assert.strictEqual(held.letters[0].cause, "dead-stream");
  });
  // The receiver is told that its stream is enabled again, after the answer:
  // one that still refused would have the stream failing once more.
  far.answer = HttpStatus.ACCEPTED;
  const revived = await act("revive", dead.id);
  const open = await S.stateOf(realm, dead.id);
  const good = await tell("account-disabled");
  const live = await K.coded(realm, "STS-SSF-0095", function () {
    return act("revive", dead.id);
  });
  check("B3. an operator revives it: it is pushed to again, its letters " +
        "stay, and it is not revived twice", function () {
    assert.strictEqual(revived.status, HttpStatus.OK, K.shown(revived));
    assert.strictEqual(open.state, "healthy");
    assert.strictEqual(open.held, 3);
    assert.strictEqual(good.delivered, true, JSON.stringify(good));
    assert.strictEqual(live.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(live.answer));
    assert.ok(/is not dead/.test(live.answer.text), live.answer.text);
    assert.strictEqual(live.rose, 1);
  });
  await remove(dead.id);
  log.debug("Leaving deadAndRevived().");
}

async function moved() {
  log.debug("Entering moved().");
  log.info("=== C. what was waiting ===");
  far.answer = HttpStatus.ACCEPTED;
  const stream = await S.stream(one, S.pushTo(far.at("/c")), [DISABLED]);
  await act("status", stream, { status: "paused", reason: "a while" });
  const held = [];
  for (let i = 0; i < 4; i += 1) {
    held.push(await tell("account-disabled"));
  }
  // The announcement fails first, then what was held, one by one: the
  // stream's second has gone by before all of them are tried.
  far.answer = REFUSES;
  far.delay = 600;
  await K.set(realm, "ssf.deadLetterMaxPerStream", 100);
  await act("status", stream, { status: "enabled", reason: "back" });
  const all = await S.until(async function () {
    const now = await S.letters(realm, "dlstream=" + stream);
    return now.letters.length >= 5 ? now.letters : null;
  });
  far.delay = 0;
  check("C1. a paused push stream holds its SETs, and what a stream still " +
        "holds when it is declared dead is moved to the queue", function () {
    held.forEach(function (report) {
      assert.strictEqual(report.held, true, JSON.stringify(report));
    });
    assert.ok(all, "the letters did not come");
    const codes = held.map(function (report) {
      const row = all.filter(function (letter) {
        return letter.jti === report.jti;
      })[0];
      return row && row.errorCode;
    });
    assert.strictEqual(codes[3], "STS-SSF-0093", JSON.stringify(codes));
    assert.notStrictEqual(codes[0], "STS-SSF-0093", JSON.stringify(codes));
    assert.strictEqual(far.to("/c").filter(function (set) {
      return set.claims.jti === held[3].jti;
    }).length, 0);
  });
  await remove(stream);
  log.debug("Leaving moved().");
}

// The sweep is every process's own and runs on its schedule only, so it is
// waited for: what is asked is asked until a sweep has made it so.
function swept(ask) {
  log.debug("Entering swept().");
  log.debug("Leaving swept().");
  return S.until(ask, 90000);
}

async function probe() {
  log.debug("Entering probe().");
  log.info("=== D. the sweep's probe ===");
  const dead = await deadStream("/d", "account-disabled");
  const before = await S.letters(realm, "dlstream=" + dead.id);
  const oldest = before.letters[before.letters.length - 1].jti;
  const seen = far.to("/d").length;
  far.answer = HttpStatus.ACCEPTED;
  const now = await swept(async function () {
    const row = await S.stateOf(realm, dead.id);
    return row.state === "healthy" ? row : null;
  });
  const after = await S.letters(realm, "dlstream=" + dead.id);
  check("D1. the sweep pushes the oldest letter as a probe; delivered, it " +
        "revives the stream and leaves the queue", function () {
    assert.strictEqual(dead.second.state, "dead");
    assert.ok(now, "the stream was not revived");
    const sets = far.to("/d").slice(seen);
    assert.strictEqual(sets[0].claims.jti, oldest);
    // And then the receiver is told that its stream goes on.
    sets.slice(1).forEach(function (set) {
      assert.deepStrictEqual(Object.keys(set.claims.events),
                             [S.SSF + "stream-updated"]);
    });
    assert.strictEqual(after.letters.length, before.letters.length - 1);
    assert.ok(after.letters.every(function (row) {
      return row.jti !== oldest;
    }));
  });
  await remove(dead.id);
  const none = await deadStream("/d2", "account-disabled");
  await act("clear-dead-letters", none.id);
  const open = await swept(async function () {
    const row = await S.stateOf(realm, none.id);
    return row.state === "half-open" ? row : null;
  });
  const tried = far.to("/d2").length;
  // The stream was paused when it died and holds what it is sent; a
  // verification is pushed all the same.
  await act("verify", none.id);
  const again = await S.stateOf(realm, none.id);
  check("D2. with no letter to push the stream is half-open, and ONE " +
        "failure kills it again", function () {
    assert.ok(open, "the stream is not half-open");
    assert.strictEqual(open.held, 0);
    assert.strictEqual(far.to("/d2").length, tried + 1);
    assert.strictEqual(again.state, "dead");
  });
  await remove(none.id);
  log.debug("Leaving probe().");
}

async function gate(active, waiting) {
  log.debug("Entering gate().");
  let now = null;
  const there = await S.until(async function () {
    now = (await S.letters(realm)).process.pushes;
    return now.active === active && now.waiting === waiting;
  });
  assert.ok(there, "wanted " + active + " in flight and " + waiting +
                   " waiting: " + JSON.stringify(now));
  log.debug("Leaving gate().");
}

async function cap() {
  log.debug("Entering cap().");
  log.info("=== E. the push cap ===");
  await K.set(realm, "ssf.deadStreamTimeoutS", 0);
  await K.set(realm, "ssf.pushTimeoutMs", 60000);
  await K.set(realm, "ssf.pushConcurrency", 2);
  await K.set(realm, "ssf.pushBacklog", 1);
  far.answer = HttpStatus.ACCEPTED;
  const mine = await S.stream(one, S.pushTo(far.at("/e")), [DISABLED]);
  await S.stream(one, S.pushTo(far.at("/other")), [ENABLED]);
  far.holds = true;
  const sent = [];
  sent.push(tell("account-disabled"));
  await gate(1, 0);
  sent.push(tell("account-disabled"));
  await gate(2, 0);
  sent.push(tell("account-disabled"));
  await gate(2, 1);
  const fourth = await tell("account-disabled");
  const full = await S.letters(realm, "dlstream=" + mine);
  check("E1. with two in flight and one waiting the next push is not made, " +
        "and its SET is a letter", function () {
    assert.strictEqual(fourth.deadLettered, true, JSON.stringify(fourth));
    assert.strictEqual(full.letters.length, 1);
    assert.strictEqual(full.letters[0].errorCode, "STS-SSF-0092");
    assert.strictEqual(full.letters[0].cause, "backlog-full");
    assert.strictEqual(far.to("/e").length, 2);
  });
  sent.push(tell("account-enabled"));
  await gate(2, 2);
  const early = far.to("/other").length;
  far.holds = false;
  far.release();
  const done = await Promise.all(sent);
  check("E2. another receiver's push waits in a queue of its own, and all " +
        "four are delivered once there is room", function () {
    assert.strictEqual(early, 0);
    done.forEach(function (report) {
      assert.strictEqual(report.delivered, true, JSON.stringify(report));
    });
    assert.strictEqual(far.to("/e").length, 3);
    assert.strictEqual(far.to("/other").length, 1);
  });
  log.debug("Leaving cap().");
}

async function test() {
  log.debug("Entering test().");
  far = await S.endpoint();
  try {
    realm = await K.realm("sdl", "development", Object.assign({}, S.pushing,
      { "ssf.applicationStreamScope": "all", "ssf.deadStreamTimeoutS": 0,
        "ssf.deadLetterMaxPerStream": 3 }));
    await K.person(realm, PERSON, "Sdl-" + K.rand(12) + "-Aa1!");
    one = await S.receiver(realm, "sdl-receiver");
    await queue();
    await deadAndRevived();
    await moved();
    await K.ok(S.api("", "/config/set"),
               { key: "ssf.deadLetterSweepS", value: "5" }, "the sweep");
    try {
      await probe();
    } finally {
      await K.ok(S.api("", "/config/reset"),
                 { key: "ssf.deadLetterSweepS" }, "the sweep, as it was");
    }
    await cap();
  } finally {
    far.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 11);
