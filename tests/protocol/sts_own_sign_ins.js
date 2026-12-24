// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: sts_own_sign_ins.js
//
// ===========================================================================
// A PERSON'S RECENT SIGN-INS, OVER THE WIRE (#62; #444 D12): what
// `/account-api/sign-ins` lists, and what an answer about one does.
//
// Each person signs in as the static portal (`portal_signin.js`). The realm
// is a development one whose scoring calls any score MEDIUM, so that a third
// password sign-in, scored against two before it, is:
//
//   1. THE LIST: their own, the newest first, with the window in days and
//      which of them this session is;
//   2. the window is the realm's `audit.authenticationHistoryDays`;
//   3. A PAGE AT A TIME: twenty, and a page past the end is the last;
//   4. ANOTHER PERSON'S: not listed, and an answer about one is refused
//      (STS-PORTAL-0084) and changes nothing;
//   5. "IT WAS ME" from the session asked about is kept, and leaves the
//      person's standing where it was;
//   6. a sign-in is answered once;
//   7. "it was me" from another session of low risk makes the standing LOW;
//   8. "IT WAS NOT ME" makes it HIGH, answers with an empty list, and ends
//      what the person holds: the token of another session is refused.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_own_sign_ins");
const portal = require("./portal_signin.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const PATH = "/account-api/sign-ins";
const ALICE = "osi-alice";
const BOB = "osi-bob";
const PASSWORD = "Osi-Passw0rd!-" + K.rand(3);
const PER_PAGE = 20;
// How long a change that another job makes is waited for.
const TRIES = 60;
let R = null;

async function signIn(who) {
  log.debug("Entering signIn(). " + who);
  const client = await portal.signInToThePortal(K.rb(R), who, null,
                                                { password: PASSWORD });
  log.debug("Leaving signIn().");
  return client;
}

async function list(client, query) {
  log.debug("Entering list().");
  const r = await client.api("GET", PATH + (query || ""));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug("Leaving list().");
  return r.json;
}

function answer(client, action, assessment) {
  log.debug("Entering answer(). " + action);
  log.debug("Leaving answer().");
  return client.api("POST", PATH, { action: action, assessment: assessment });
}

async function level(who) {
  log.debug("Entering level().");
  const r = await K.send(K.rb(R) + "/admin-api/users?user=" + who);
  log.debug("Leaving level().");
  return String(((r.json || {}).risk || {}).level || "");
}

// The standing once it is `wanted`, or what it is after a while.
async function standing(who, wanted) {
  log.debug("Entering standing(). " + wanted);
  let now = await level(who);
  for (let i = 0; i < TRIES && now !== wanted; i += 1) {
    await K.sleep(250);
    now = await level(who);
  }
  log.debug("Leaving standing(). " + now);
  return now;
}

function feedbackOf(page, id) {
  log.debug("Entering feedbackOf().");
  log.debug("Leaving feedbackOf().");
  return (page.rows.find(function (row) {
    return row.id === id;
  }) || {}).feedback;
}

async function setUp() {
  log.debug("Entering setUp().");
  R = await K.realm("osi", "development");
  await K.person(R, ALICE, PASSWORD);
  await K.person(R, BOB, PASSWORD);
  for (const [key, value] of [["risk.assessSignIns", true],
                              ["risk.mediumScorePercent", 1],
                              ["risk.highScorePercent", 1000000],
                              ["risk.minimumHistory", 1]]) {
    await K.set(R, key, value);
  }
  log.debug("Leaving setUp().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  const first = await signIn(ALICE);
  await K.sleep(800);
  await signIn(ALICE);
  await K.sleep(800);
  const last = await signIn(ALICE);
  const mine = await list(last);
  K.check("1. a person's sign-ins are listed, the newest first, this " +
          "session's named", function () {
    assert.strictEqual(mine.days, 30);
    assert.strictEqual(mine.rows.length, 3, JSON.stringify(mine));
    assert.deepStrictEqual(mine.paging, { page: 1, pages: 1, per: PER_PAGE,
                                          total: 3 });
    assert.ok(mine.rows[0].at >= mine.rows[1].at &&
              mine.rows[1].at >= mine.rows[2].at);
    assert.strictEqual(mine.thisSession, mine.rows[0].id);
    assert.ok(mine.rows.every(function (row) {
      return row.application === "sts-user-portal" && row.door &&
             row.feedback === "";
    }), JSON.stringify(mine.rows));
    assert.strictEqual(mine.rows[2].level, "UNSCORED");
    assert.strictEqual(mine.rows[0].level, "MEDIUM");
  });
  const older = await list(first);
  await K.set(R, "audit.authenticationHistoryDays", 7);
  const week = await list(last);
  K.check("2. each session names its own, and the window is the realm's " +
          "setting", function () {
    assert.strictEqual(older.thisSession, mine.rows[2].id);
    assert.strictEqual(week.days, 7);
    assert.strictEqual(week.paging.total, 3);
  });
  let bob = null;
  for (let i = 0; i < PER_PAGE + 1; i += 1) {
    bob = await signIn(BOB);
  }
  const pages = [await list(bob), await list(bob, "?page=2"),
                 await list(bob, "?page=99")];
  K.check("3. twenty a page, and a page past the end is the last",
  function () {
    assert.deepStrictEqual(pages.map(function (one) {
      return [one.rows.length, one.paging.page, one.paging.pages,
              one.paging.total];
    }), [[20, 1, 2, 21], [1, 2, 2, 21], [1, 2, 2, 21]]);
    assert.strictEqual(pages[1].rows[0].id, pages[2].rows[0].id);
    assert.ok(!pages[0].rows.some(function (row) {
      return row.id === pages[1].rows[0].id;
    }));
  });
  const theirs = await K.coded(R, "STS-PORTAL-0084", function () {
    return answer(bob, "deny", mine.rows[1].id);
  });
  const untouched = await list(last);
  K.check("4. another person's sign-ins are not listed, and an answer " +
          "about one is refused 400 (STS-PORTAL-0084) and changes nothing",
  function () {
    const ids = mine.rows.map(function (row) {
      return row.id;
    });
    assert.ok(!pages[0].rows.concat(pages[1].rows).some(function (row) {
      return ids.indexOf(row.id) >= 0;
    }));
    assert.strictEqual(theirs.answer.status, HttpStatus.BAD_REQUEST,
                       theirs.answer.text);
    assert.ok(theirs.rose >= 1);
    assert.strictEqual(feedbackOf(untouched, mine.rows[1].id), "");
  });
  assert.strictEqual(await standing(ALICE, "MEDIUM"), "MEDIUM");
  const own = await answer(last, "confirm", mine.rows[0].id);
  const kept = await list(last);
  const still = await level(ALICE);
  K.check("5. \"it was me\", of the session that says it, is kept and " +
          "leaves the standing where it was", function () {
    assert.strictEqual(own.status, HttpStatus.OK, own.text);
    assert.ok(own.json.ok && own.json.message && !own.json.ended);
    assert.strictEqual(feedbackOf(kept, mine.rows[0].id), "confirmed");
    assert.strictEqual(still, "MEDIUM");
  });
  const twice = await answer(last, "deny", mine.rows[0].id);
  const same = await list(last);
  K.check("6. a sign-in is answered once", function () {
    assert.strictEqual(twice.status, HttpStatus.BAD_REQUEST, twice.text);
    assert.strictEqual(feedbackOf(same, mine.rows[0].id), "confirmed");
  });
  const vouched = await answer(first, "confirm", mine.rows[1].id);
  const low = await standing(ALICE, "LOW");
  K.check("7. from another session, of low risk, it makes the standing LOW",
  function () {
    assert.strictEqual(vouched.status, HttpStatus.OK, vouched.text);
    assert.notStrictEqual(vouched.json.message, own.json.message);
    assert.strictEqual(low, "LOW");
  });
  await K.set(R, "risk.enforceInDevelopment", true);
  const denied = await answer(last, "deny", mine.rows[2].id);
  const high = await standing(ALICE, "HIGH");
  let after = await first.api("GET", PATH);
  for (let i = 0; i < TRIES && after.status === HttpStatus.OK; i += 1) {
    await K.sleep(250);
    after = await first.api("GET", PATH);
  }
  K.check("8. \"it was not me\" makes it HIGH, answers with an empty list " +
          "and ends what the person holds", function () {
    assert.strictEqual(denied.status, HttpStatus.OK, denied.text);
    assert.strictEqual(denied.json.ended, true);
    assert.deepStrictEqual(denied.json.view, { days: 7, thisSession: "",
      rows: [], paging: { page: 1, pages: 1, per: PER_PAGE, total: 0 } });
    assert.ok(/\/portal\/password/.test(denied.json.message),
              denied.json.message);
    assert.strictEqual(high, "HIGH");
    assert.strictEqual(after.status, HttpStatus.UNAUTHORIZED, after.text);
  });
  log.debug("Leaving test().");
}

K.main(test, 8);
