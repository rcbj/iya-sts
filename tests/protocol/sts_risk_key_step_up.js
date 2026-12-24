// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: sts_risk_key_step_up.js
//
// ===========================================================================
// A SECURITY KEY DEMANDED ON RISK, OVER THE WIRE (#926; #444 D12).
//
// `tests/risk_key_step_up.js` asks it in process, after a wallet. Here it is
// a password, in a development realm that enforces and whose HIGH line is
// moved so that an automated client is MEDIUM, which is what asks for a
// security key:
//
//   1. somebody holding a key, an authenticator app and recovery codes is
//      sent to the key's step, which offers neither of the others;
//   2. the authenticator's code and a recovery code are refused there
//      (STS-AUTHN-0204), and neither starts a session;
//   3. the key finishes the sign-in, and the session is good;
//   4. somebody holding only an authenticator app is refused rather than
//      asked for a code that would not do.
//
// OWNED HERE (local: true). Its realm is removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_risk_key_step_up");
const risk = require("./risk_wire_kit.js").riskKit(K);
const keys = require("./passkey_wire_kit.js").kit("sts_risk_key_step_up");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const HOLDER = "rks-ann";
const CODES_ONLY = "rks-bob";
let R = null;

// A security key, an authenticator app and a set of recovery codes, enrolled
// at the portal in one session.
async function enrolAll(who) {
  log.debug("Entering enrolAll(). " + who);
  const key = keys.authenticator({});
  const made = await risk.atThePortal(R, who, async function (session) {
    const secret = await risk.totpIn(session);
    const kept = await keys.enrol(session, key, { kind: "security-key" });
    assert.ok(kept.done && kept.done.json && kept.done.json.ok !== false,
              JSON.stringify((kept.done || kept.begun).json));
    const shown = await session.act("/portal/mfa",
                                    { action: "generate-codes" });
    const pending = await session.page("/portal/mfa");
    const at = JSON.stringify([shown.json, pending.json]);
    const handle = (at.match(/"handle":"([^"]+)"/) || [])[1];
    const list = (at.match(/"codes":(\["[^\]]+\])/) || [])[1] || "[]";
    const done = await session.act("/portal/mfa",
                                   { action: "confirm-codes",
                                     handle: handle });
    assert.ok(done.json && done.json.ok, String(done.text).slice(0, 300) +
                                         at.slice(0, 600));
    return { secret: secret, codes: JSON.parse(list) };
  });
  log.debug("Leaving enrolAll().");
  return Object.assign({ key: key }, made);
}

async function holding() {
  log.debug("Entering holding().");
  await K.person(R, HOLDER, risk.PASSWORD);
  const held = await enrolAll(HOLDER);
  const tried = await risk.attempt(R, HOLDER, { agent: risk.SCRIPT });
  const opened = await risk.step(tried);
  K.check("1. MEDIUM on an automated client sends whoever holds a key to " +
          "its step, which offers no code", function () {
    assert.strictEqual(tried.assessed.level, "MEDIUM");
    assert.ok(/\/authn\/webauthn/.test(tried.at), tried.at);
    assert.strictEqual(opened.status, HttpStatus.OK, opened.text);
    assert.ok(!/authn\/(totp|backup-code)/.test(opened.text),
              opened.text.slice(0, 600));
  });
  for (const [op, code] of [["totp", risk.totpCode(held.secret, 1)],
                            ["backup-code", held.codes[0]]]) {
    const got = await K.coded(R, "STS-AUTHN-0204", function () {
      return risk.stepAct(tried, opened, op, { code: code });
    });
    const after = await risk.silently(R, tried.browser);
    K.check("2. its " + op + " is refused there (STS-AUTHN-0204), and " +
            "starts no session", function () {
      assert.ok(code, "no code to send");
      assert.strictEqual(got.answer.status, HttpStatus.BAD_REQUEST,
                         got.answer.text);
      assert.ok(got.rose >= 1, "no STS-AUTHN-0204 row");
      assert.strictEqual(after, "login_required");
    });
  }
  const done = await keys.ceremony(opened, function (armed) {
    return held.key.assert(armed.challenge);
  });
  risk.keep(tried.browser, done.setCookies);
  const after = await risk.silently(R, tried.browser);
  K.check("3. the key finishes the sign-in, and the session is good",
  function () {
    assert.strictEqual(done.next, "redirect", done.text);
    assert.strictEqual(after, "code");
  });
  log.debug("Leaving holding().");
}

async function without() {
  log.debug("Entering without().");
  await K.person(R, CODES_ONLY, risk.PASSWORD);
  await risk.enrolTotp(R, CODES_ONLY);
  const got = await K.coded(R, "STS-RISK-0018", function () {
    return risk.attempt(R, CODES_ONLY, { agent: risk.SCRIPT });
  });
  K.check("4. somebody holding only an authenticator app is refused " +
          "(STS-RISK-0018)", function () {
    assert.strictEqual(got.answer.assessed.level, "MEDIUM");
    assert.strictEqual(got.answer.status, HttpStatus.BAD_REQUEST,
                       got.answer.text);
    assert.ok(got.rose >= 1, "no STS-RISK-0018 row");
  });
  log.debug("Leaving without().");
}

async function test() {
  log.debug("Entering test().");
  R = await risk.riskRealm("rks", { "risk.highScorePercent": 1500,
                                    "risk.enforceInDevelopment": true,
                                    "risk.minimumHistory": 5 });
  await holding();
  await without();
  log.debug("Leaving test().");
}

K.main(test, 5);
