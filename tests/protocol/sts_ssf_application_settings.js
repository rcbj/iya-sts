// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_application_settings.js
//
// ===========================================================================
// A SHARED SIGNALS STREAM IS SENT WITH ITS OWNING APPLICATION'S SETTINGS,
// OVER THE WIRE (#444 D12, phase 9; `tests/ssf_application_settings.js`).
//
// Two receivers of one development realm, one of them with overrides on its
// entry and the other with none, sent the same events:
//
//   A. an override a setting could not hold is refused at the write: at a
//      create, which then makes nothing, and at a change, after which the
//      value held stands;
//   D. ssfMaxStreams of 1 refuses the owner's second stream (STS-SSF-0101),
//      while the other receiver has the realm's number;
//   E. one administrator's event to both: the owner's SET is signed ES256,
//      with no event_timestamp and its reasons keyed "fr"; the other's as the
//      realm says; ssfPollMaxEvents of 1 caps the owner's poll of ten; and an
//      override taken off is the realm's setting again;
//   F. ssfPushRetries of 0 against an endpoint that answers 500: the owner's
//      SET is pushed once, the other's three times.
//
// NOT HERE: B's lookup by `ssfReceiverId` alone and C's list of the twenty
// override rows, which nothing outside sees apart from what D-F do.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_ssf_application_settings");
const S = require("./ssf_wire_kit.js").ssfKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const PERSON = "sas-person-" + K.STAMP;
const PASSWORD = "Sas-" + K.rand(12) + "-Aa1!";
const REVOKED = S.CAEP + "session-revoked";
const DISABLED = S.RISC + "account-disabled";
let realm = null;

function create(identifier, fields) {
  log.debug("Entering create(). " + identifier);
  log.debug("Leaving create().");
  return K.send(S.api(realm, "/applications/create"), { json: {
    identifier: identifier, name: identifier, protocols: ["ssf"],
    fields: fields } });
}

async function held(identifier) {
  log.debug("Entering held(). " + identifier);
  const r = await K.send(S.api(realm, "/applications?application=" +
                                      encodeURIComponent(identifier)));
  log.debug("Leaving held(). " + r.status);
  return r;
}

async function refusals() {
  log.debug("Entering refusals().");
  log.info("=== A. what an override may be ===");
  const wrong = [["ssfSigningAlgorithm", "none"],
                 ["ssfSigningAlgorithm", "HS256"],
                 ["ssfMaxStreams", "many"],
                 ["ssfCaepIncludeReasons", "perhaps"],
                 ["ssfCaepReasonLanguage", "not a tag"]];
  for (const one of wrong) {
    const name = "sas-bad";
    const r = await create(name, { [one[0]]: one[1] });
    const after = await held(name);
    check("A1. an application with " + one[0] + " \"" + one[1] + "\" is " +
          "refused, and nothing is made", function () {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, K.shown(r));
      assert.ok(r.text.indexOf(one[0]) >= 0, r.text);
      assert.ok(!/STS-[A-Z]+-\d{4}/.test(r.text), r.text);
      assert.strictEqual((after.json || {}).found, false, K.shown(after));
    });
  }
}

async function streams(own, plain) {
  log.debug("Entering streams().");
  log.info("=== D. ssf.maxStreams ===");
  const bad = await K.appSet(realm, own.name, "ssfCaepReasonLanguage", "!!");
  check("A2. a change to a value the setting could not hold is refused",
        function () {
    assert.strictEqual(bad.status, HttpStatus.BAD_REQUEST, K.shown(bad));
    assert.ok(/BCP 47/.test(bad.text), bad.text);
  });
  const mine = await S.stream(own, S.POLL, [REVOKED]);
  const over = await K.coded(realm, "STS-SSF-0101", function () {
    return own.open(S.POLL, [REVOKED]);
  });
  const theirs = await S.stream(plain, S.POLL, [REVOKED]);
  await S.stream(plain, S.POLL, [DISABLED]);
  check("D1. the owner's ssfMaxStreams of 1 refuses its second stream, " +
        "while the other receiver has two", function () {
    assert.strictEqual(over.answer.status, HttpStatus.FORBIDDEN,
                       K.shown(over.answer));
    assert.strictEqual(over.answer.json.err, "access_denied");
    assert.ok(!/STS-SSF/.test(over.answer.text), over.answer.text);
    assert.ok(over.rose >= 1, "it rose " + over.rose);
  });
  log.debug("Leaving streams().");
  return { own: mine, plain: theirs };
}

// What is waiting on a stream once it holds the event, or an empty list.
function waiting(one, stream, most) {
  log.debug("Entering waiting().");
  log.debug("Leaving waiting().");
  return S.until(async function () {
    const r = await one.poll(stream, { maxEvents: most });
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    const sets = Object.keys(r.json.sets).map(function (jti) {
      return S.decode(r.json.sets[jti]);
    });
    return sets.length ? { sets: sets, more: r.json.moreAvailable } : null;
  });
}

async function onePayload(own, plain, at) {
  log.debug("Entering onePayload().");
  log.info("=== E. one event, two streams ===");
  const session = await S.session(realm, [own, plain], PERSON,
                                  PASSWORD);
  const event = { type: "session-revoked", session_id: session.id,
                  reason_admin: "Session ended by policy",
                  reason_user: "You were signed out",
                  initiating_entity: "policy" };
  const sent = await S.emit(realm, "caep", event);
  assert.strictEqual(sent.status, HttpStatus.OK, K.shown(sent));
  const mine = (await waiting(own, at.own, 10)).sets[0];
  const theirs = (await waiting(plain, at.plain, 10)).sets[0];
  const said = mine.claims.events[REVOKED];
  const usual = theirs.claims.events[REVOKED];
  check("E1. the owner's SET is signed ES256, and the other's RS256",
        function () {
    assert.strictEqual(mine.header.alg, "ES256");
    assert.strictEqual(theirs.header.alg, "RS256");
  });
  check("E2. the owner's event has no event_timestamp, and the other's has",
        function () {
    assert.strictEqual(said.event_timestamp, undefined, JSON.stringify(said));
    assert.strictEqual(typeof usual.event_timestamp, "number",
                       JSON.stringify(usual));
  });
  check("E3. the owner's reasons are keyed \"fr\" and the other's \"en\", " +
        "and both name who began it", function () {
    assert.deepStrictEqual(said.reason_admin, { fr: event.reason_admin });
    assert.deepStrictEqual(said.reason_user, { fr: event.reason_user });
    assert.deepStrictEqual(usual.reason_admin, { en: event.reason_admin });
    assert.deepStrictEqual(usual.reason_user, { en: event.reason_user });
    assert.strictEqual(said.initiating_entity, "policy");
    assert.strictEqual(usual.initiating_entity, "policy");
  });
  await S.emit(realm, "caep", event);
  const both = await S.until(async function () {
    const r = await waiting(plain, at.plain, 10);
    return r.sets.length >= 2 ? r : null;
  });
  const capped = await waiting(own, at.own, 10);
  check("E4. the owner's ssfPollMaxEvents of 1 caps a poll asking for ten, " +
        "and says there are more", function () {
    assert.ok(both && both.sets.length >= 2);
    assert.strictEqual(capped.sets.length, 1);
    assert.strictEqual(capped.more, true);
  });
  const off = await K.appSet(realm, own.name, "ssfPollMaxEvents", "");
  assert.strictEqual(off.status, HttpStatus.OK, K.shown(off));
  const freed = await waiting(own, at.own, 10);
  check("E5. and with the override taken off the realm's setting decides",
        function () {
    assert.ok(freed.sets.length >= 2, "handed " + freed.sets.length);
  });
  log.debug("Leaving onePayload().");
}

async function retries(far) {
  log.debug("Entering retries().");
  log.info("=== F. ssf.pushRetries ===");
  const once = await S.receiver(realm, "sas-once", { ssfPushRetries: "0" });
  const thrice = await S.receiver(realm, "sas-thrice");
  await S.stream(once, S.pushTo(far.at("/once")), [DISABLED]);
  await S.stream(thrice, S.pushTo(far.at("/thrice")), [DISABLED]);
  await S.session(realm, [once, thrice], PERSON, PASSWORD);
  far.answer = HttpStatus.INTERNAL_SERVER_ERROR;
  const sent = await S.emit(realm, "risc", { type: "account-disabled",
                                             account_id: PERSON });
  await S.until(function () {
    return Promise.resolve(far.to("/thrice").length >= 3);
  });
  await K.sleep(500);
  check("F1. the owner's ssfPushRetries of 0 pushes once, and the realm's 2 " +
        "retries twice after the first, the same SET", function () {
    assert.strictEqual(far.to("/once").length, 1);
    assert.strictEqual(far.to("/thrice").length, 3);
    assert.strictEqual(new Set(far.to("/thrice").map(function (one) {
      return one.token;
    })).size, 1);
    assert.strictEqual(S.reportOf(sent, once).deadLettered, true,
                       sent.text.slice(0, 600));
    assert.strictEqual(S.reportOf(sent, thrice).deadLettered, true);
  });
  log.debug("Leaving retries().");
}

async function test() {
  log.debug("Entering test().");
  const far = await S.endpoint();
  try {
    realm = await K.realm("sas", "development", Object.assign({},
      S.pushing, { "ssf.pushRetries": 2, "ssf.signingAlgorithm": "RS256",
                   "ssf.maxStreams": 5 }));
    await K.person(realm, PERSON, PASSWORD);
    await refusals();
    const own = await S.receiver(realm, "sas-own", {
      ssfCaepReasonLanguage: "fr", ssfCaepOmitEventTimestamp: "TRUE",
      ssfSigningAlgorithm: "ES256", ssfMaxStreams: "1",
      ssfPollMaxEvents: "1" });
    const plain = await S.receiver(realm, "sas-plain");
    await onePayload(own, plain, await streams(own, plain));
    await retries(far);
  } finally {
    far.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 13);
