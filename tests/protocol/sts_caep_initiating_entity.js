// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_caep_initiating_entity.js
//
// ===========================================================================
// A session-revoked SAYS WHO ENDED THE SESSION, OVER THE WIRE (#444 D12,
// phase 9; `tests/caep_initiating_entity.js`).
//
// CAEP 1.0 section 2's `initiating_entity` tells a receiver an administrator
// from the person from a policy. One development realm, a person signed in
// anew for each door, and the SET a poll stream is handed when that door ends
// the session:
//
//   A. the person: at /logout, and by RP-Initiated Logout: `user`;
//   B. an administrator: the session's Revoke, the whole of the person's
//      sign-outs, the account disabled, and /logout naming the person (which
//      development mode answers): `admin`;
//   C. nobody: a session found unused too long when it is presented, and one
//      whose lifetime is over when the expiry job looks: `policy`.
//
// Each door's SET is ONE, names the session that ended, and has a
// reason_admin that says what ended it.
//
// NOT HERE: a door that says nothing (`system`, with a warning), and an
// arrival session nobody signed in to, which no request makes.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const authnSignin = require("./authn_signin.js");
const { navigate } = require("./navigation.js");
const K = require("./oauth_wire_kit.js").kit("sts_caep_initiating_entity");
const S = require("./ssf_wire_kit.js").ssfKit(K);
const W = require("./saml_wire_kit.js").samlKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const PASSWORD = "Sci-" + K.rand(12) + "-Aa1!";
const REVOKED = S.CAEP + "session-revoked";
const said = {};
let realm = null;
let one = null;
let stream = null;
let people = 0;

// Somebody new, signed in, with nothing waiting on the stream.
async function signedIn() {
  log.debug("Entering signedIn().");
  people += 1;
  const username = "sci-" + people + "-" + K.STAMP;
  await K.person(realm, username, PASSWORD);
  const session = await S.session(realm, [one], username, PASSWORD);
  await S.drain(one, stream);
  log.debug("Leaving signedIn().");
  return Object.assign({ username: username }, session);
}

// One door: what it does to a session, and the SET that comes of it.
async function door(label, entity, end, words) {
  log.debug("Entering door(). " + label);
  const who = await signedIn();
  await end(who);
  const all = [];
  const ended = function () {
    return all.filter(function (set) {
      const event = set.claims.events[REVOKED];
      return event && set.claims.sub_id.session &&
        set.claims.sub_id.session.id === who.id;
    });
  };
  await S.until(async function () {
    all.push.apply(all, await S.drain(one, stream));
    return ended().length;
  }, 30000);
  // A second one would have been sent by now.
  await K.sleep(500);
  all.push.apply(all, await S.drain(one, stream));
  check(label + ": one SET for the session, by \"" + entity + "\", with a " +
        "sentence that says what ended it", function () {
    const sets = ended();
    assert.strictEqual(sets.length, 1, JSON.stringify(all));
    const claims = sets[0].claims;
    const event = claims.events[REVOKED];
    assert.strictEqual(claims.sub_id.session.id, who.id);
    assert.strictEqual(claims.sub_id.user.sub, who.sub);
    // What the sign-out took with it, a grant's own event, says it too.
    all.forEach(function (set) {
      assert.strictEqual(set.claims.events[REVOKED].initiating_entity, entity,
                         JSON.stringify(set.claims));
    });
    const text = event.reason_admin && event.reason_admin.en;
    log.info(label + ": " + text);
    assert.ok((words || /^The session was ended by [^.]+\.$/).test(text),
              text);
    said[label] = text;
  });
  log.debug("Leaving door().");
}

async function test() {
  log.debug("Entering test().");
  realm = await K.realm("sci", "development", {
    "ssf.applicationStreamScope": "all" });
  one = await S.receiver(realm, "sci-receiver");
  stream = await S.stream(one, S.POLL, [REVOKED]);

  log.info("=== A. the person ===");
  await door("A1. /logout", "user", async function (who) {
    const r = await authnSignin.signOut(K.rb(realm), { scope: "global" },
      { cookie: W.cookieOf(who.browser) });
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  });
  await door("A2. RP-Initiated Logout", "user", async function (who) {
    const r = await navigate(K.rb(realm) + "/oauth2/logout?" +
      new URLSearchParams({ id_token_hint: who.idTokens[0],
                            client_id: one.name }),
      { cookie: W.cookieOf(who.browser) });
    assert.strictEqual(r.status, HttpStatus.OK, await r.text());
  });

  log.info("=== B. an administrator ===");
  await door("B1. the session's Revoke", "admin", async function (who) {
    await K.ok(S.api(realm, "/sessions/revoke"), { key: who.username,
      select: "session:" + who.id }, "revoked");
  });
  await door("B2. a global sign-out", "admin", async function (who) {
    await K.ok(S.api(realm, "/logout/global"), { user: who.username },
               "signed out");
  });
  await door("B3. the account disabled", "admin", async function (who) {
    await K.ok(S.api(realm, "/users/disable"), { user: who.username },
               "disabled");
  });

  await door("B4. /logout naming somebody", "admin", async function (who) {
    const r = await authnSignin.signOut(K.rb(realm),
      { scope: "global", username: who.username }, {});
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  });

  log.info("=== C. a policy ===");
  await door("C1. unused too long", "policy", async function (who) {
    await K.set(realm, "authn.sessionIdleTimeoutS", 1);
    await K.sleep(2500);
    const r = await who.browser.go(K.rb(realm) + "/oauth2/authorize?" +
      new URLSearchParams({ response_type: "code", client_id: one.name,
        redirect_uri: "https://" + one.name + ".example/cb", state: "s",
        scope: "openid", nonce: K.rand(8), code_challenge_method: "S256",
        code_challenge: K.pkce().challenge }));
    await K.unset(realm, "authn.sessionIdleTimeoutS");
    assert.ok(K.toSignIn(r), K.shown(r));
  }, /^The session went unused for longer than /);
  await K.set(realm, "authn.sessionLifetimeS", 60);
  await door("C2. its lifetime over", "policy", async function () {
    await K.sleep(61000);
    await S.runJob(realm, "authn.session-expiry");
  }, /^The session lifetime ran out\. /);
  await K.unset(realm, "authn.sessionLifetimeS");
  check("D1. the words tell the doors apart", function () {
    const words = Object.keys(said).map(function (label) {
      return said[label];
    });
    // Two of the doors are the person's own, and may say it alike.
    assert.ok(new Set(words).size >= words.length - 1, words.join(" | "));
  });
  log.debug("Leaving test().");
}

K.main(test, 9);
