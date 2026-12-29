// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_person_streams.js
//
// ===========================================================================
// A STREAM MADE WITH A PERSON'S OWN CREDENTIAL IS ABOUT THAT PERSON ONLY,
// OVER THE WIRE (#444 D12, phase 9; `tests/ssf_person_streams.js`).
//
// One development realm, two people, and events an administrator sends about
// each of them. Which SETs a stream is handed is the whole assertion:
//
//   A. a stream made with a person's access token has the account events
//      (iss_sub, and email with risc.subjectFormat) and the session events
//      (a complex subject) about them and none about anybody else, and still
//      has the verification SET, which is about nobody; naming somebody else
//      on it is refused (STS-SSF-0131), naming themselves is not;
//   B. a client's own stream has both people's, and so has the stream of a
//      Basic name that is nobody's, while a Basic name the directory holds
//      owns a person's stream; `ssf.personStreamsSelfOnly` off gives a
//      person's stream everybody's;
//   C. a person's poll stream publishes an inactivity_timeout of a day, a
//      person's push stream and a client's none; the realm's own timeout
//      wins over the person's, and 0 turns the person's off.
//
// NOT HERE: a pairwise and an ephemeral owner, an aliases subject and a
// stream from before owners were recorded, which stay in process.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_ssf_person_streams");
const S = require("./ssf_wire_kit.js").ssfKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const PASSWORD = "Sps-" + K.rand(12) + "-Aa1!";
const ALICE = "sps-alice-" + K.STAMP;
const BOB = "sps-bob-" + K.STAMP;
const REVOKED = S.CAEP + "session-revoked";
const DISABLED = S.RISC + "account-disabled";
const EVENTS = [REVOKED, DISABLED];
let realm = null;

// The accounts and sessions of both people, told once each.
async function tellBoth(sessions) {
  log.debug("Entering tellBoth().");
  for (const one of [ALICE, BOB]) {
    const account = await S.emit(realm, "risc", { type: "account-disabled",
                                                  account_id: one });
    assert.strictEqual(account.status, HttpStatus.OK, K.shown(account));
    const ended = await S.emit(realm, "caep", { type: "session-revoked",
                                                session_id: sessions[one] });
    assert.strictEqual(ended.status, HttpStatus.OK, K.shown(ended));
  }
  log.debug("Leaving tellBoth().");
}

// Whom a stream's SETs are about: "event user", sorted.
function about(sets, names) {
  log.debug("Entering about().");
  const out = sets.map(function (one) {
    const subject = one.claims.sub_id;
    const user = subject.user || subject;
    return Object.keys(one.claims.events)[0].split("/").pop() + " " +
           (names[user.sub || user.email] || JSON.stringify(user));
  }).sort();
  log.debug("Leaving about().");
  return out;
}

async function timeouts(alice, push, client) {
  log.debug("Entering timeouts().");
  log.info("=== C. an abandoned browser's stream ===");
  const published = async function (one, stream) {
    const r = await one.send("GET", "/ssf/stream?stream_id=" + stream);
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    return r.json.inactivity_timeout;
  };
  const usual = [await published(alice, alice.stream),
                 await published(alice, push),
                 await published(client, client.stream)];
  await K.set(realm, "ssf.inactivityTimeoutS", 300);
  const wide = await published(alice, alice.stream);
  await K.unset(realm, "ssf.inactivityTimeoutS");
  await K.set(realm, "ssf.personStreamInactivityTimeoutS", 0);
  const off = await published(alice, alice.stream);
  await K.unset(realm, "ssf.personStreamInactivityTimeoutS");
  check("C1. a person's poll stream publishes a day; their push stream and a " +
        "client's stream publish none", function () {
    assert.deepStrictEqual(usual, [86400, undefined, undefined]);
  });
  check("C2. the realm's own timeout wins, and 0 turns the person's off",
        function () {
    assert.strictEqual(wide, 300);
    assert.strictEqual(off, undefined);
  });
  log.debug("Leaving timeouts().");
}

async function test() {
  log.debug("Entering test().");
  const far = await S.endpoint();
  try {
    realm = await K.realm("sps", "development", Object.assign({}, S.pushing,
      { "ssf.applicationStreamScope": "all", "ssf.maxStreams": 10,
        "ssf.minVerificationInterval": 0 }));
    await K.person(realm, ALICE, PASSWORD);
    await K.person(realm, BOB, PASSWORD);
    for (const one of [ALICE, BOB]) {
      await K.ok(S.api(realm, "/users/set-mail"),
                 { user: one, mail: one + "@sps.example.net" }, "mail");
    }
    const client = await S.receiver(realm, "sps-client");
    const sessions = {};
    const tokens = {};
    const names = {};
    for (const one of [ALICE, BOB]) {
      for (const group of ["ssf-read", "ssf-manage"]) {
        await K.ok(S.api(realm, "/groups/add-member"),
                   { group: group, member: one }, one + " in " + group);
      }
      const made = await S.session(realm, [client], one, PASSWORD, S.SCOPE);
      sessions[one] = made.id;
      tokens[one] = made.tokens[0];
      names[made.sub] = one === ALICE ? "alice" : "bob";
    }

    log.info("=== A. a person's own stream ===");
    const alice = S.as(realm, tokens[ALICE]);
    const nobody = S.as(realm, K.basic("sps-tool", "anything"));
    const bob = S.as(realm, K.basic(BOB, PASSWORD));
    for (const one of [alice, client, nobody, bob]) {
      one.stream = await S.stream(one, S.POLL, EVENTS);
    }
    const push = await S.stream(alice, S.pushTo(far.at("/alice")), EVENTS);
    const everybody = ["account-disabled alice", "account-disabled bob",
                       "session-revoked alice", "session-revoked bob"];
    const hers = ["account-disabled alice", "session-revoked alice"];
    await tellBoth(sessions);
    const got = {};
    got.alice = about(await S.drain(alice, alice.stream), names);
    got.client = about(await S.drain(client, client.stream), names);
    got.nobody = about(await S.drain(nobody, nobody.stream), names);
    got.bob = about(await S.drain(bob, bob.stream), names);
    check("A1. a person's poll stream is told of their account and their " +
          "session, and of nobody else's", function () {
      assert.deepStrictEqual(got.alice, hers);
    });
    check("A2. and so is their push stream", function () {
      assert.deepStrictEqual(about(far.to("/alice"), names), hers);
    });
    const asked = await alice.send("POST", "/ssf/verify",
                                   { stream_id: alice.stream, state: "a3" });
    // It is sent after the 204.
    const verified = await S.until(async function () {
      const sets = await S.drain(alice, alice.stream);
      return sets.length ? sets : null;
    }) || [];
    check("A3. the verification SET, about nobody, still reaches it",
          function () {
      assert.strictEqual(asked.status, HttpStatus.NO_CONTENT, K.shown(asked));
      assert.strictEqual(verified.length, 1);
      assert.strictEqual(verified[0].claims.events[S.SSF + "verification"]
        .state, "a3");
    });
    const issuer = K.rb(realm);
    const named = function (sub) {
      return { stream_id: alice.stream, subject: { format: "iss_sub",
                                                   iss: issuer, sub: sub } };
    };
    const subs = Object.keys(names);
    const other = await K.coded(realm, "STS-SSF-0131", function () {
      return alice.send("POST", "/ssf/subjects/add", named(subs[1]));
    });
    const self = await alice.send("POST", "/ssf/subjects/add",
                                  named(subs[0]));
    check("A4. naming somebody else on it is refused, and naming themselves " +
          "is not", function () {
      assert.strictEqual(other.answer.status, HttpStatus.FORBIDDEN,
                         K.shown(other.answer));
      assert.strictEqual(other.answer.json.err, "access_denied");
      assert.strictEqual(other.rose, 1);
      assert.strictEqual(self.status, HttpStatus.OK, K.shown(self));
    });

    log.info("=== B. whose stream is a person's ===");
    check("B1. a client's own stream is told of both people", function () {
      assert.deepStrictEqual(got.client, everybody);
    });
    check("B2. so is the stream of a Basic name that is nobody's",
          function () {
      assert.deepStrictEqual(got.nobody, everybody);
    });
    check("B3. a Basic name the directory holds owns a person's stream",
          function () {
      assert.deepStrictEqual(got.bob, ["account-disabled bob",
                                       "session-revoked bob"]);
    });
    await K.set(realm, "risc.subjectFormat", "email");
    await tellBoth(sessions);
    await K.unset(realm, "risc.subjectFormat");
    const sets = await S.drain(bob, bob.stream);
    const mail = sets.filter(function (one) {
      return one.claims.sub_id.format === "email";
    });
    const clients = await S.drain(client, client.stream);
    check("B4. an account named by its e-mail address is the owner's or not " +
          "as well", function () {
      assert.strictEqual(mail.length, 1, JSON.stringify(sets.map(
        function (one) {
          return one.claims.sub_id;
        })));
      assert.strictEqual(mail[0].claims.sub_id.email,
                         BOB + "@sps.example.net");
      assert.strictEqual(clients.length, 4);
    });
    await K.set(realm, "ssf.personStreamsSelfOnly", false);
    await tellBoth(sessions);
    const open = about(await S.drain(bob, bob.stream), names);
    await K.unset(realm, "ssf.personStreamsSelfOnly");
    check("B5. with ssf.personStreamsSelfOnly off a person's stream is told " +
          "of everybody", function () {
      assert.deepStrictEqual(open, everybody);
    });
    await timeouts(alice, push, client);
  } finally {
    far.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 11);
