// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_caep_presented_every_protocol.js
//
// ===========================================================================
// A SESSION PRESENTED AGAIN IS REPORTED WHATEVER THE PROTOCOL, OVER THE WIRE
// (#444 D12, phase 9; `tests/caep_presented_every_protocol.js`).
//
// One development realm, one person, and a poll stream for
// session-established and session-presented. The person signs in at one
// application, and the same browser then opens each of the others:
//
//   A. the sign-in is one session-established and no session-presented;
//   B. OAuth 2.0 / OpenID Connect, SAML 2.0, SAML 1.1 and WS-Federation: an
//      answer with no sign-in screen, ONE session-presented for that session
//      and that person, whose words name the protocol, and nothing else;
//   C. a sign-in that begins at SAML 2.0 is one session-established too, and
//      its own way back is not a presentation.
//
// NOT HERE: GNAP (`sts_gnap_signals.js`), and CIBA, Native SSO and the
// pre-authorized offer, each in its own family's jobs.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit(
  "sts_caep_presented_every_protocol");
const S = require("./ssf_wire_kit.js").ssfKit(K);
const W = require("./saml_wire_kit.js").samlKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const PERSON = "scp-person-" + K.STAMP;
const PASSWORD = "Scp-" + K.rand(12) + "-Aa1!";
const ESTABLISHED = S.CAEP + "session-established";
const PRESENTED = S.CAEP + "session-presented";
let realm = null;
let one = null;
let stream = null;

function id(label) {
  log.debug("Entering id().");
  log.debug("Leaving id().");
  return "scp-" + label + "-" + K.STAMP;
}

async function application(label, protocol, fields) {
  log.debug("Entering application(). " + label);
  await K.ok(S.api(realm, "/applications/create"), { identifier: id(label),
    name: label, protocols: [protocol], fields: fields },
  "created " + label);
  log.debug("Leaving application().");
}

// The events that arrive, once one has.
async function told() {
  log.debug("Entering told().");
  const all = [];
  await S.until(async function () {
    all.push.apply(all, await S.drain(one, stream));
    return all.length;
  });
  await K.sleep(500);
  all.push.apply(all, await S.drain(one, stream));
  log.debug("Leaving told().");
  return all.map(function (set) {
    const type = Object.keys(set.claims.events)[0];
    return { type: type, session: set.claims.sub_id.session.id,
             sub: set.claims.sub_id.user.sub,
             words: set.claims.events[type].reason_admin.en };
  });
}

function saml2(sp) {
  log.debug("Entering saml2().");
  log.debug("Leaving saml2().");
  return W.redirect(K.rb(realm) + "/saml2/sso", W.authnRequestXml({
    issuer: sp, acs: "https://" + sp + ".example/acs",
    destination: K.rb(realm) + "/saml2/sso" }).xml);
}

async function test() {
  log.debug("Entering test().");
  realm = await K.realm("scp", "development", {
    "ssf.applicationStreamScope": "all" });
  await K.person(realm, PERSON, PASSWORD);
  one = await S.receiver(realm, "scp-receiver");
  stream = await S.stream(one, S.POLL, [ESTABLISHED, PRESENTED]);
  await application("sp2", "saml2", { samlEntityId: [id("sp2")],
    samlAssertionConsumerService: ["https://" + id("sp2") +
                                   ".example/acs"] });
  await application("sp11", "saml11", { samlEntityId: [id("sp11")],
    samlAssertionConsumerService: ["https://" + id("sp11") +
                                   ".example/shire"] });
  await application("rp", "wsfed", { wsfedRealm: [id("rp")],
    wsfedReplyUrl: ["https://" + id("rp") + ".example/reply"] });

  log.info("=== A. the sign-in ===");
  const session = await S.session(realm, [one], PERSON, PASSWORD);
  const first = await told();
  check("A1. a sign-in is one session-established, and its own way back " +
        "presents nothing", function () {
    assert.strictEqual(first.length, 1, JSON.stringify(first));
    assert.strictEqual(first[0].type, ESTABLISHED);
    assert.strictEqual(first[0].session, session.id);
    assert.strictEqual(first[0].sub, session.sub);
  });

  log.info("=== B. presented at each protocol ===");
  const doors = [
    ["OAuth 2.0 / OIDC", function () {
      return K.rb(realm) + "/oauth2/authorize?" + new URLSearchParams({
        response_type: "code", client_id: one.name, state: "s",
        redirect_uri: "https://" + one.name + ".example/cb",
        scope: "openid", nonce: K.rand(8), code_challenge_method: "S256",
        code_challenge: K.pkce().challenge });
    }, function (got) {
      return K.answerAt(got.final, "https://" + one.name + ".example/cb")
        .get("code");
    }],
    ["SAML 2.0", function () {
      return saml2(id("sp2"));
    }, function (got) {
      return got.response && got.response.codes[0] === "Success";
    }],
    ["SAML 1.1", function () {
      return K.rb(realm) + "/saml11/sso?" + new URLSearchParams({
        providerId: id("sp11"),
        shire: "https://" + id("sp11") + ".example/shire",
        TARGET: "https://" + id("sp11") + ".example/app" });
    }, function (got) {
      return got.response && got.response.codes[0] === "Success";
    }],
    ["WS-Federation", function () {
      return K.rb(realm) + "/wsfed?" + new URLSearchParams({
        wa: "wsignin1.0", wtrealm: id("rp"),
        wreply: "https://" + id("rp") + ".example/reply" });
    }, function (got) {
      return /name="wresult"/.test(got.final.text);
    }]
  ];
  for (const door of doors) {
    const got = await W.drive(realm, session.browser, door[1](), {});
    const events = await told();
    check("B. " + door[0] + ": answered without a sign-in, and told as one " +
          "session-presented there", function () {
      assert.strictEqual(got.screens, 0);
      assert.ok(door[2](got), K.shown(got.final));
      assert.deepStrictEqual(events, [{ type: PRESENTED, session: session.id,
        sub: session.sub, words: "An existing session was presented at " +
          door[0] + " and honoured without a new authentication." }]);
    });
  }

  log.info("=== C. a sign-in at SAML 2.0 ===");
  const other = await W.drive(realm, K.browser(), saml2(id("sp2")),
                              { username: PERSON, password: PASSWORD });
  const began = await told();
  check("C1. a sign-in that begins at SAML 2.0 is one session-established " +
        "of another session", function () {
    assert.strictEqual(other.screens, 1);
    assert.ok(other.response, K.shown(other.final));
    assert.strictEqual(began.length, 1, JSON.stringify(began));
    assert.strictEqual(began[0].type, ESTABLISHED);
    assert.notStrictEqual(began[0].session, session.id);
    assert.strictEqual(began[0].sub, session.sub);
  });
  assert.strictEqual(other.final.status, HttpStatus.OK);
  log.debug("Leaving test().");
}

K.main(test, 6);
