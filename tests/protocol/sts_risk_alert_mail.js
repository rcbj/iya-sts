// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: sts_risk_alert_mail.js
//
// ===========================================================================
// THE MAIL ABOUT A SIGN-IN THAT LOOKED UNUSUAL, OVER THE WIRE (#2162; #444
// D12).
//
// `tests/sign_in_alert_mail.js` and `tests/second_factor_alert_mail.js` hand
// the mail channel a sign-in. Here people sign in, and what is read is the
// realm's outbox:
//
//   1. a MEDIUM sign-in mails the person once, and the same again within
//      the window does not;
//   2. a sign-in that scores under `mail.signInAlertLevel` mails nobody;
//   3. passwords refused up to the limit mail once;
//   4. with `mail.signInAlerts` off, nothing;
//   5. IN PRODUCT a code refused at the second factor mails once in its
//      window, however many are refused; in development none does.
//
// The product realm's transport is one nobody answers, so its message is a
// row the relay refused: product takes no capture transport.
//
// OWNED HERE (local: true). Its realms are removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_risk_alert_mail");
const risk = require("./risk_wire_kit.js").riskKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const WAIT_MS = 1500;

// How many messages of a kind a realm's outbox holds for a person.
async function told(id, who, template) {
  log.debug("Entering told(). " + template);
  await K.sleep(WAIT_MS);
  const r = await K.send(K.rb(id) + "/admin-api/mail/outbox?per=200&q=" + who);
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving told().");
  return r.json.rows.filter(function (row) {
    return row.template === template;
  }).length;
}

async function person(id, who) {
  log.debug("Entering person(). " + who);
  await K.person(id, who, risk.PASSWORD);
  log.debug("Leaving person().");
}

async function unusual(R) {
  log.debug("Entering unusual().");
  await person(R, "ram-ann");
  await person(R, "ram-bob");
  const quiet = await risk.attempt(R, "ram-bob");
  const none = await told(R, "ram-bob", "sign-in-alert");
  await K.set(R, "risk.signalFactors", "automated-client=4");
  const loud = await risk.attempt(R, "ram-ann", { agent: risk.SCRIPT });
  const once = await told(R, "ram-ann", "sign-in-alert");
  await risk.attempt(R, "ram-ann", { agent: risk.SCRIPT });
  const still = await told(R, "ram-ann", "sign-in-alert");
  K.check("1. a MEDIUM sign-in mails its person once in the window",
  function () {
    assert.strictEqual(loud.assessed.level, "MEDIUM");
    assert.deepStrictEqual([once, still], [1, 1]);
  });
  K.check("2. one under the level mails nobody", function () {
    assert.strictEqual(quiet.assessed.level, "UNSCORED");
    assert.strictEqual(none, 0);
  });
  await K.set(R, "mail.signInAlerts", false);
  await person(R, "ram-cat");
  await risk.attempt(R, "ram-cat", { agent: risk.SCRIPT });
  const off = await told(R, "ram-cat", "sign-in-alert");
  await K.unset(R, "mail.signInAlerts");
  await K.unset(R, "risk.signalFactors");
  K.check("4. with mail.signInAlerts off nobody is mailed", function () {
    assert.strictEqual(off, 0);
  });
  log.debug("Leaving unusual().");
}

async function refusals(R) {
  log.debug("Entering refusals().");
  await person(R, "ram-dee");
  const refuse = async function () {
    log.debug("Entering refuse().");
    const r = await risk.attempt(R, "ram-dee", { password: "invalid",
                                                 unassessed: true });
    log.debug("Leaving refuse().");
    return r.status;
  };
  const seen = [await refuse()];
  const before = await told(R, "ram-dee", "sign-in-refusals");
  for (let i = 0; i < 5; i += 1) {
    seen.push(await refuse());
  }
  const after = await told(R, "ram-dee", "sign-in-refusals");
  K.check("3. passwords refused up to the limit mail once, and the first " +
          "does not", function () {
    assert.strictEqual(seen[0], HttpStatus.BAD_REQUEST);
    assert.strictEqual(seen[5], HttpStatus.TOO_MANY_REQUESTS,
                       seen.join(" "));
    assert.deepStrictEqual([before, after], [0, 1]);
  });
  log.debug("Leaving refusals().");
}

// A password and then `times` wrong codes at the second factor.
async function wrongCodes(id, who, times) {
  log.debug("Entering wrongCodes(). " + who);
  const tried = await risk.attempt(id, who, { unassessed: true });
  const opened = await risk.step(tried);
  const statuses = [];
  for (let i = 0; i < times; i += 1) {
    const r = await risk.stepAct(tried, opened, "totp", { code: "000000" });
    statuses.push(r.status);
  }
  log.debug("Leaving wrongCodes().");
  return statuses;
}

async function secondFactor(R) {
  log.debug("Entering secondFactor().");
  await person(R, "ram-eve");
  await risk.enrolTotp(R, "ram-eve");
  const there = await wrongCodes(R, "ram-eve", 1);
  const development = await told(R, "ram-eve", "second-factor-refused");
  // Made in development, so that what is enrolled needs no key-encryption
  // key, and then switched.
  const P = await risk.riskRealm("ramp", { "mail.transport": "smtp",
    "mail.smtpHost": "127.0.0.1", "mail.smtpPort": 1, "mail.attempts": 1,
    "mail.smtpAuth": "none" });
  await person(P, "ram-fay");
  await risk.enrolTotp(P, "ram-fay");
  await K.set(P, "risk.assessSignIns", false);
  await K.set(P, "global.mode", "product");
  const here = await wrongCodes(P, "ram-fay", 2);
  const product = await told(P, "ram-fay", "second-factor-refused");
  K.check("5. in product a code refused at the second factor mails once, " +
          "and in development none does", function () {
    assert.deepStrictEqual(there, [HttpStatus.BAD_REQUEST]);
    assert.deepStrictEqual(here, [HttpStatus.BAD_REQUEST,
                                  HttpStatus.BAD_REQUEST]);
    assert.deepStrictEqual([development, product], [0, 1]);
  });
  log.debug("Leaving secondFactor().");
}

async function test() {
  log.debug("Entering test().");
  const R = await risk.riskRealm("ram", { "mail.transport": "capture" });
  await unusual(R);
  await refusals(R);
  await secondFactor(R);
  log.debug("Leaving test().");
}

K.main(test, 5);
