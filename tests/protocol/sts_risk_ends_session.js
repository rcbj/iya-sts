// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_risk_ends_session.js
//
// ===========================================================================
// A RISK THAT RISES ENDS A SESSION THROUGH CONDITIONAL ACCESS, OVER THE WIRE
// (#1396, #62).
//
//   D1. a document that DENIES on MEDIUM ends the session another browser
//       holds when the person's risk becomes that (STS-CA-0010). Whether it
//       was ended is asked with the document removed, since a refusal is not
//       an ending;
//   D2. and somebody else's session is still good.
//
// OWNED HERE (local: true). Its realm is removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_risk_ends_session");

const log = K.log;
const PASSWORD = "Res-Passw0rd!-" + K.rand(3);
const BACK = "https://res-" + K.STAMP + ".example.test/cb";
const APP = "res-app-" + K.STAMP;
let R = null;

async function document(more) {
  log.debug("Entering document().");
  await K.ok(K.rb(R) + "/admin-api/conditional-access/save", {
    policy: Object.assign({ id: "risky", name: "risky", effect: "deny",
      conditions: [{ type: "risk.level", op: "in",
                     values: ["medium", "high"] }],
      actions: [{ type: "deny" }] }, more || {}) }, "saved the document");
  log.debug("Leaving document().");
}

async function noDocument() {
  log.debug("Entering noDocument().");
  await K.ok(K.rb(R) + "/admin-api/conditional-access/remove",
             { id: "risky" }, "removed the document");
  log.debug("Leaving noDocument().");
}

function authorize(b, more) {
  log.debug("Entering authorize().");
  log.debug("Leaving authorize().");
  return b.go(K.rb(R) + "/oauth2/authorize?" + new URLSearchParams(
    Object.assign({ client_id: APP, response_type: "code", scope: "openid",
                    redirect_uri: BACK, state: K.rand(6),
                    code_challenge: K.pkce().challenge,
                    code_challenge_method: "S256" }, more || {})).toString());
}

async function signIn(who) {
  log.debug("Entering signIn(). " + who);
  const b = K.browser();
  await K.signIn(R, b, await authorize(b), who, PASSWORD, { follow: false });
  // An assessment that is not waited for is written after the answer.
  await K.sleep(800);
  log.debug("Leaving signIn().");
  return b;
}

// Whether this browser's session is one the service still knows: `code`, or
// the error a browser that is not to be shown anything is answered.
async function silently(b) {
  log.debug("Entering silently().");
  const r = await authorize(b, { prompt: "none" });
  const at = new URL(r.location || "/", K.base);
  const said = at.searchParams.get("code") ? "code"
    : String(at.searchParams.get("error") || r.status);
  log.debug("Leaving silently(). " + said);
  return said;
}

async function levelOf(who, wanted) {
  log.debug("Entering levelOf(). " + who);
  let level = "";
  for (let i = 0; i < 20 && level !== wanted; i += 1) {
    await K.sleep(250);
    const r = await K.send(K.rb(R) + "/admin-api/users?user=" + who);
    level = String(((r.json || {}).risk || {}).level || "");
  }
  log.debug("Leaving levelOf(). " + level);
  return level;
}

async function test() {
  log.debug("Entering test().");
  R = await K.realm("res", "development",
                    { "conditionalAccess.enabled": true });
  for (const [key, value] of [["risk.assessSignIns", false],
                              ["risk.mediumScorePercent", 999999],
                              ["risk.highScorePercent", 1000000],
                              ["risk.minimumHistory", 1]]) {
    await K.set(R, key, value);
  }
  await K.app(R, APP, { oauthClientId: [APP], oauthRedirectUri: [BACK],
    oauthTokenEndpointAuthMethod: "none" });
  await K.person(R, "res-ann", PASSWORD);
  await K.person(R, "res-bob", PASSWORD);
  const held = { ann: await signIn("res-ann"), bob: await signIn("res-bob") };
  await K.set(R, "risk.assessSignIns", true);
  // The realm has no history at first: the third is the first scored. A risk
  // nobody knows is refused a sign-in, so it is LOW before it is MEDIUM.
  for (let i = 0; i < 3; i += 1) {
    await signIn("res-ann");
  }
  const before = await levelOf("res-ann", "LOW");
  await K.set(R, "risk.mediumScorePercent", 1);
  await document();
  const got = await K.coded(R, "STS-CA-0010", function () {
    return signIn("res-ann");
  });
  const after = await levelOf("res-ann", "MEDIUM");
  await noDocument();
  const ann = await silently(held.ann);
  const bob = await silently(held.bob);
  K.check("D1. a document that denies on MEDIUM ends the live session when " +
          "the person's risk becomes that (STS-CA-0010)", function () {
    assert.strictEqual(before, "LOW");
    assert.strictEqual(after, "MEDIUM");
    assert.ok(got.rose >= 1, "no STS-CA-0010 row");
    assert.strictEqual(ann, "login_required");
  });
  K.check("D2. and nobody else's", function () {
    assert.strictEqual(bob, "code");
  });
  log.debug("Leaving test().");
}

K.main(test, 2);
