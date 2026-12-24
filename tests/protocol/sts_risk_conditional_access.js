// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_risk_conditional_access.js
//
// ===========================================================================
// WHAT CONDITIONAL ACCESS DOES WITH A PERSON'S RISK, OVER THE WIRE (#1396,
// #62; #444 D12).
//
// `tests/conditional_access.js` asks the service class itself. Here it is a
// running service, in a development realm whose scoring calls any score at all
// MEDIUM, a password sign-in moves a person's standing to MEDIUM. Whether a
// session was ended is asked with the document removed, since a refusal is
// not an ending.
//
//   E1. a document that only REPORTS on MEDIUM ends nothing: the session
//       another browser holds is still good;
//   S1. a document that steps up on MEDIUM ends no session. One signed in
//       at MEDIUM before there was a document is refused a code, because
//       the authorization endpoint has no road back for a factor
//       (STS-CA-0005), and is still good without the document;
//   S2. the same session at WS-Federation's initiation link, which has that
//       road: sent to give a second factor, and good after it;
//   U1. where the session's sign-in was not assessed, the risk is NOT KNOWN,
//       which is not "no risk": a document that denies on MEDIUM refuses the
//       issuance (STS-CA-0007), and the session itself is not ended.
//
// OWNED HERE (local: true). Its realms are removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_risk_conditional_access");

const log = K.log;
const PASSWORD = "Rca-Passw0rd!-" + K.rand(3);
const BACK = "https://rca-" + K.STAMP + ".example.test/cb";
const APP = "rca-app-" + K.STAMP;
const RP = "urn:rca:" + K.STAMP;
const REPLY = "https://rca-" + K.STAMP + ".example.test/wsfed";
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

async function setUp() {
  log.debug("Entering setUp().");
  R = await K.realm("rca", "development",
                    { "conditionalAccess.enabled": true });
  for (const [key, value] of [["risk.assessSignIns", false],
                              ["risk.mediumScorePercent", 1],
                              ["risk.highScorePercent", 1000000],
                              ["risk.minimumHistory", 1]]) {
    await K.set(R, key, value);
  }
  await K.app(R, APP, { oauthClientId: [APP], oauthRedirectUri: [BACK],
    oauthTokenEndpointAuthMethod: "none" });
  await K.set(R, "wsfed.idpInitiatedSso", true);
  await K.ok(K.rb(R) + "/admin-api/applications/create", { identifier: RP,
    name: RP, protocols: ["wsfed"], fields: { wsfedRealm: [RP],
      wsfedReplyUrl: [REPLY], wsfedIdpInitiatedSso: "TRUE" } }, "the RP");
  for (const who of ["rca-ann", "rca-cyd", "rca-dee"]) {
    await K.person(R, who, PASSWORD);
  }
  log.debug("Leaving setUp().");
}

async function reporting(held) {
  log.debug("Entering reporting().");
  await document({ mode: "report-only" });
  // The realm has no history at first: the third is the first scored.
  for (let i = 0; i < 3; i += 1) {
    await signIn("rca-ann");
  }
  const annLevel = await levelOf("rca-ann", "MEDIUM");
  await noDocument();
  const reported = await silently(held["rca-ann"]);
  K.check("E1. a document that only reports on MEDIUM ends no session when " +
          "the person's risk becomes that", function () {
    assert.strictEqual(annLevel, "MEDIUM");
    assert.strictEqual(reported, "code");
  });
  log.debug("Leaving reporting().");
}

async function steppingUp() {
  log.debug("Entering steppingUp().");
  const cyd = await signIn("rca-cyd");
  const level = await levelOf("rca-cyd", "MEDIUM");
  const free = await silently(cyd);
  await document({ actions: [{ type: "step-up", factor: "mfa" }] });
  const got = await K.coded(R, "STS-CA-0005", function () {
    return silently(cyd);
  });
  const linked = await cyd.go(K.rb(R) + "/wsfed/initiate/" +
                              encodeURIComponent(RP) + "?wctx=risk");
  await noDocument();
  const still = await silently(cyd);
  K.check("S1. a document that steps up on MEDIUM refuses the live session a " +
          "code (STS-CA-0005) and does not end it",
  function () {
    assert.strictEqual(level, "MEDIUM");
    assert.strictEqual(free, "code");
    assert.strictEqual(got.answer, "access_denied");
    assert.ok(got.rose >= 1, "no STS-CA-0005 row");
    assert.strictEqual(still, "code");
  });
  K.check("S2. WS-Federation's initiation link, which can ask for a factor, " +
          "sends the same session to give one", function () {
    assert.ok(K.toSignIn(linked), K.shown(linked));
  });
  log.debug("Leaving steppingUp().");
}

async function unknown(held) {
  log.debug("Entering unknown().");
  const dee = held["rca-dee"];
  const free = await silently(dee);
  await document();
  const got = await K.coded(R, "STS-CA-0007", function () {
    return silently(dee);
  });
  await noDocument();
  const still = await silently(dee);
  K.check("U1. a risk nobody assessed is not known, which is not \"no " +
          "risk\": the issuance is refused (STS-CA-0007) and the session " +
          "is not ended", function () {
    assert.strictEqual(free, "code");
    assert.strictEqual(got.answer, "access_denied");
    assert.ok(got.rose >= 1, "no STS-CA-0007 row");
    assert.strictEqual(still, "code");
  });
  log.debug("Leaving unknown().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  const held = {};
  for (const who of ["rca-ann", "rca-dee"]) {
    held[who] = await signIn(who);
  }
  await K.set(R, "risk.assessSignIns", true);
  await reporting(held);
  await steppingUp();
  await unknown(held);
  log.debug("Leaving test().");
}

K.main(test, 4);
