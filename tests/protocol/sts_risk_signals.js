// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: sts_risk_signals.js
//
// ===========================================================================
// WHAT MOVES THE RISK OF A SIGN-IN, OVER THE WIRE (#62, #226, #311, #499;
// #444 D12).
//
// `tests/risk_engine.js`, `tests/risk_decisions.js` and
// `tests/risk_fingerprinting.js` ask the engine itself. Here people sign in
// to a running service, in a development realm that scores from the second
// sign-in on, and what is read is the assessment each left:
//
//   1. the first is UNSCORED, the next from the same browser LOW, and no
//      address is in either;
//   2. an automated client is a signal of ten: HIGH for a newcomer, which
//      development only observes, and refused where the realm enforces
//      (STS-RISK-0016) with nothing about risk in the answer;
//   3. refused passwords count against the person at
//      `risk.accountFailureThreshold`, and against the network at
//      `risk.networkFailureThreshold`, which the operator's allow list
//      turns off;
//   4. THE OPERATOR'S DENY LIST: HIGH for a newcomer, and for a person
//      known at that address in that browser no more than MEDIUM;
//   5. set aside for a special-purpose address where the realm says so,
//      and the assessment names the list;
//   6. `risk.signalFactors` is the factor used;
//   7. THE BROWSER'S FINGERPRINT: neither asked for nor served until the
//      realm turns it on; then another one is `new-device`, and neither is
//      anywhere in the answer;
//   8. WS-TRUST decides at its door: MEDIUM is refused and assessed again
//      at each attempt, and one that scores LOW is issued;
//   9. A SIGNAL THE POLICY NAMES decides at LOW: the deny list asks for a
//      second factor, not where the realm's own `role-issuance` document
//      names no such signal, and refuses where it says to refuse.
//
// NOT HERE: a Tor exit and the reputation list, which are the whole
// service's and would change what every other job meets.
//
// OWNED HERE (local: true). Its realms are removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_risk_signals");
const risk = require("./risk_wire_kit.js").riskKit(K);
const authnSignin = require("./authn_signin.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const WST = "http://docs.oasis-open.org/ws-sx/ws-trust/200512";
const FINGERPRINTS = ["a1b2c3d4e5f60718293a4b5c6d7e8f90",
                      "ffeeddccbbaa99887766554433221100"];
let R = null;

async function people(names) {
  log.debug("Entering people().");
  for (const name of names) {
    await K.person(R, name, risk.PASSWORD);
  }
  log.debug("Leaving people().");
}

async function history() {
  log.debug("Entering history().");
  await people(["rsg-ann"]);
  const never = await risk.standingOf(R, "rsg-ann");
  const first = await risk.attempt(R, "rsg-ann");
  const next = await risk.attempt(R, "rsg-ann");
  K.check("1. a first sign-in is UNSCORED, and the next from the same " +
          "browser LOW", function () {
    assert.strictEqual(never, null);
    assert.strictEqual(first.status, HttpStatus.SEE_OTHER, first.text);
    assert.strictEqual(first.assessed.level, "UNSCORED");
    assert.strictEqual(risk.signal(first.assessed, "model").score, null);
    assert.deepStrictEqual(risk.evidence(first.assessed), []);
    assert.strictEqual(next.assessed.level, "LOW",
                       JSON.stringify(next.assessed));
    assert.strictEqual(risk.signal(next.assessed, "model").knownContext,
                       true);
    assert.deepStrictEqual([next.assessed.uaFamily, next.assessed.bot],
                           ["Chrome 140", false]);
  });
  K.check("1. an assessment keeps the network and no address", function () {
    assert.ok(/\/(24|48)$/.test(next.assessed.addressPrefix),
              next.assessed.addressPrefix);
    assert.ok(!Object.prototype.hasOwnProperty.call(next.assessed,
                                                    "address"));
    assert.strictEqual(JSON.stringify(next.assessed).indexOf(risk.CHROME),
                       -1);
  });
  log.debug("Leaving history().");
}

async function automated() {
  log.debug("Entering automated().");
  await people(["rsg-bea", "rsg-cat"]);
  const seen = await risk.attempt(R, "rsg-bea", { agent: risk.SCRIPT });
  K.check("2. an automated client is HIGH for a newcomer, and development " +
          "observes what it would have done", function () {
    assert.strictEqual(seen.assessed.level, "HIGH");
    assert.strictEqual(risk.signal(seen.assessed, "automated-client").factor,
                       10);
    assert.strictEqual(seen.assessed.bot, true);
    assert.strictEqual(seen.assessed.decision, "observe:refuse");
    assert.strictEqual(seen.status, HttpStatus.SEE_OTHER, seen.text);
  });
  await K.set(R, "risk.enforceInDevelopment", true);
  const got = await K.coded(R, "STS-RISK-0016", function () {
    return risk.attempt(R, "rsg-cat", { agent: risk.SCRIPT });
  });
  const after = await risk.silently(R, got.answer.browser);
  await K.unset(R, "risk.enforceInDevelopment");
  K.check("2. where the realm enforces, it is refused (STS-RISK-0016), " +
          "holds no session, and the answer says nothing about risk",
  function () {
    assert.strictEqual(got.answer.status, HttpStatus.BAD_REQUEST);
    assert.strictEqual(got.answer.assessed.decision, "refuse");
    assert.strictEqual(got.answer.assessed.sessionId, "");
    assert.ok(got.rose >= 1, "no STS-RISK-0016 row");
    assert.ok(!/automated|\bHIGH\b|score/i.test(got.answer.text),
              got.answer.text);
    assert.strictEqual(after, "login_required");
  });
  log.debug("Leaving automated().");
}

async function failures() {
  log.debug("Entering failures().");
  await people(["rsg-dee", "rsg-eve", "rsg-fay"]);
  await K.set(R, "risk.accountFailureThreshold", 2);
  for (let i = 0; i < 2; i += 1) {
    const no = await risk.attempt(R, "rsg-dee", { password: "invalid",
                                                  unassessed: true });
    assert.strictEqual(no.status, HttpStatus.BAD_REQUEST, no.text);
  }
  await K.sleep(1000);
  const dee = await risk.attempt(R, "rsg-dee");
  await K.unset(R, "risk.accountFailureThreshold");
  K.check("3. passwords refused in the last hour count against the person",
  function () {
    assert.deepStrictEqual(risk.evidence(dee.assessed),
                           ["account-failures"]);
    assert.strictEqual(risk.signal(dee.assessed, "account-failures").factor,
                       3);
    assert.strictEqual(dee.assessed.level, "MEDIUM");
  });
  await K.set(R, "risk.networkFailureThreshold", 1);
  const eve = await risk.attempt(R, "rsg-eve");
  await risk.list(R, risk.ALLOW, risk.EVERYWHERE);
  const fay = await risk.attempt(R, "rsg-fay");
  await risk.list(R, risk.ALLOW, risk.NOWHERE);
  await K.unset(R, "risk.networkFailureThreshold");
  K.check("3. and against a newcomer from the same network, until the " +
          "operator allow-lists it", function () {
    assert.deepStrictEqual(risk.evidence(eve.assessed),
                           ["network-failures"]);
    assert.deepStrictEqual(risk.evidence(fay.assessed), ["operator-allow"]);
    assert.strictEqual(risk.signal(fay.assessed, "operator-allow").factor,
                       0.2);
  });
  log.debug("Leaving failures().");
}

async function lists() {
  log.debug("Entering lists().");
  await people(["rsg-gil", "rsg-hal"]);
  await risk.list(R, risk.DENY, risk.EVERYWHERE);
  const newcomer = await risk.attempt(R, "rsg-gil");
  const known = await risk.attempt(R, "rsg-ann");
  K.check("4. the operator's deny list makes a newcomer HIGH, and a person " +
          "known there in that browser no more than MEDIUM", function () {
    assert.strictEqual(newcomer.assessed.level, "HIGH");
    assert.strictEqual(risk.signal(newcomer.assessed, "operator-deny")
      .factor, 20);
    assert.deepStrictEqual(newcomer.assessed.ipLists, ["operator-deny"]);
    assert.ok(risk.signal(known.assessed, "operator-deny"));
    assert.strictEqual(risk.signal(known.assessed, "model").knownContext,
                       true);
    assert.notStrictEqual(known.assessed.level, "HIGH");
  });
  await K.set(R, "risk.listsMatchSpecialPurpose", false);
  const aside = await risk.attempt(R, "rsg-hal");
  await K.set(R, "risk.listsMatchSpecialPurpose", true);
  await risk.list(R, risk.DENY, risk.NOWHERE);
  K.check("5. set aside for a special-purpose address where the realm says " +
          "so, and the assessment names the list", function () {
    assert.deepStrictEqual(risk.evidence(aside.assessed), []);
    assert.deepStrictEqual(risk.signal(aside.assessed, "model").listsSetAside,
                           ["operator-deny"]);
    assert.strictEqual(aside.assessed.level, "UNSCORED");
  });
  log.debug("Leaving lists().");
}

async function factors() {
  log.debug("Entering factors().");
  await people(["rsg-ivy"]);
  await K.set(R, "risk.signalFactors", "automated-client=4");
  const ivy = await risk.attempt(R, "rsg-ivy", { agent: risk.SCRIPT });
  await K.unset(R, "risk.signalFactors");
  K.check("6. the operator's factor for a signal is the one a sign-in is " +
          "scored with", function () {
    assert.strictEqual(risk.signal(ivy.assessed, "automated-client").factor,
                       4);
    assert.strictEqual(ivy.assessed.score, 4);
    assert.strictEqual(ivy.assessed.level, "MEDIUM");
  });
  log.debug("Leaving factors().");
}

// The sign-in screen's view of a request: whether the browser is to be
// fingerprinted.
async function screen() {
  log.debug("Entering screen().");
  const b = K.browser();
  const begun = await risk.authorize(R, b);
  const opened = await authnSignin.screen(K.rb(R),
    new URL(begun.location, K.base).toString(), { cookie: Object.keys(b.jar)
      .map(function (k) {
        return k + "=" + b.jar[k];
      }).join("; ") });
  const script = await K.send(K.rb(R) + "/authn/fingerprint.js");
  log.debug("Leaving screen().");
  return { asked: (opened.view || {}).fingerprint, script: script };
}

async function fingerprints() {
  log.debug("Entering fingerprints().");
  await people(["rsg-jan"]);
  const off = await screen();
  await K.set(R, "risk.fingerprinting", true);
  const on = await screen();
  K.check("7. a browser is not fingerprinted, nor the script served, until " +
          "the realm turns it on", function () {
    assert.strictEqual(off.asked, false);
    assert.strictEqual(off.script.status, HttpStatus.NOT_FOUND);
    assert.strictEqual(on.asked, true);
    assert.strictEqual(on.script.status, HttpStatus.OK);
    assert.ok(/javascript/.test(on.script.headers.get("content-type")));
    assert.ok(on.script.text.indexOf("monitoring: false") > 0,
              "the script reports to its maker");
  });
  await risk.attempt(R, "rsg-jan", { fields: { device_fp: FINGERPRINTS[0] } });
  const same = await risk.attempt(R, "rsg-jan",
    { fields: { device_fp: FINGERPRINTS[0] } });
  const other = await risk.attempt(R, "rsg-jan",
    { fields: { device_fp: FINGERPRINTS[1] } });
  const kept = JSON.stringify(await risk.rowsOf(R, "rsg-jan"));
  await K.unset(R, "risk.fingerprinting");
  K.check("7. another fingerprint is a new device, and neither is in the " +
          "answer", function () {
    assert.ok(!risk.signal(same.assessed, "new-device"));
    assert.strictEqual(risk.signal(other.assessed, "new-device").factor, 2);
    FINGERPRINTS.forEach(function (one) {
      assert.strictEqual(kept.indexOf(one), -1);
    });
  });
  log.debug("Leaving fingerprints().");
}

// A WS-Trust Issue with a user name and a password.
async function issue(who) {
  log.debug("Entering issue(). " + who);
  const wsse = "http://docs.oasis-open.org/wss/2004/01/" +
    "oasis-200401-wss-wssecurity-secext-1.0.xsd";
  const r = await K.send(K.rb(R) + "/sts", { headers: {
    "Content-Type": "application/soap+xml; charset=utf-8",
    "User-Agent": risk.CHROME },
    raw: '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ' +
      'xmlns:wsse="' + wsse + '"><s:Header><wsse:Security>' +
      '<wsse:UsernameToken><wsse:Username>' + who + '</wsse:Username>' +
      '<wsse:Password>' + risk.PASSWORD + '</wsse:Password>' +
      '</wsse:UsernameToken></wsse:Security></s:Header><s:Body>' +
      '<wst:RequestSecurityToken xmlns:wst="' + WST + '"><wst:RequestType>' +
      WST + '/Issue</wst:RequestType></wst:RequestSecurityToken></s:Body>' +
      '</s:Envelope>' });
  await K.sleep(500);
  log.debug("Leaving issue(). " + r.status);
  return r;
}

async function wsTrust() {
  log.debug("Entering wsTrust().");
  await people(["rsg-kim"]);
  await K.set(R, "risk.enforceInDevelopment", true);
  const first = await issue("rsg-kim");
  await K.set(R, "risk.mediumScorePercent", 1);
  const held = [await issue("rsg-kim"), await issue("rsg-kim")];
  const between = await risk.rowsOf(R, "rsg-kim");
  await K.unset(R, "risk.mediumScorePercent");
  const back = await issue("rsg-kim");
  const rows = await risk.rowsOf(R, "rsg-kim");
  const standing = await risk.standing(R, "rsg-kim", "LOW");
  await K.unset(R, "risk.enforceInDevelopment");
  K.check("8. WS-Trust assesses every Issue: MEDIUM is refused, and " +
          "assessed again at the next attempt", function () {
    assert.strictEqual(first.status, HttpStatus.OK, K.shown(first));
    assert.deepStrictEqual(held.map(function (r) {
      return r.status;
    }), [HttpStatus.FORBIDDEN, HttpStatus.FORBIDDEN]);
    assert.strictEqual(between.length, 3, JSON.stringify(between));
    assert.deepStrictEqual([between[0].level, between[0].decision],
                           ["MEDIUM", "step-up"]);
    assert.ok(/^WS-Trust/.test(between[0].door), between[0].door);
  });
  K.check("8. and one that scores LOW is issued, and the standing is LOW",
  function () {
    assert.strictEqual(back.status, HttpStatus.OK, K.shown(back));
    assert.strictEqual(rows.length, 4);
    assert.strictEqual(rows[0].level, "LOW");
    assert.strictEqual(standing, "LOW");
  });
  log.debug("Leaving wsTrust().");
}

// A newcomer at a listed address whose score is LOW, under a role-issuance
// document made with `answers`, or the built-in one.
async function underPolicy(who, answers) {
  log.debug("Entering underPolicy(). " + who);
  await people([who]);
  if (answers) {
    await K.ok(K.rb(R) + "/admin-api/xacml/create-from-template",
      Object.assign({ template: "role-issuance", name: "role-issuance" },
                    answers), "a role-issuance document");
  }
  const tried = await risk.attempt(R, who);
  if (answers) {
    await K.ok(K.rb(R) + "/admin-api/xacml/delete",
               { name: "role-issuance" }, "removed it");
  }
  log.debug("Leaving underPolicy().");
  return [tried.assessed.level, tried.assessed.decision, tried.status];
}

async function named() {
  log.debug("Entering named().");
  await K.set(R, "risk.enforceInDevelopment", true);
  await K.set(R, "risk.signalFactors", "operator-deny=1.1");
  await risk.list(R, risk.DENY, risk.EVERYWHERE);
  const usual = await underPolicy("rsg-lea", null);
  const none = await underPolicy("rsg-max", { p_stepUpSignals: "none" });
  const refuse = await underPolicy("rsg-ned",
                                   { p_refuseSignals: "operator-deny" });
  await risk.list(R, risk.DENY, risk.NOWHERE);
  await K.unset(R, "risk.signalFactors");
  await K.unset(R, "risk.enforceInDevelopment");
  K.check("9. a signal the policy names decides at LOW, and the realm's " +
          "own document says which", function () {
    assert.deepStrictEqual(usual, ["LOW", "step-up",
                                   HttpStatus.BAD_REQUEST]);
    assert.deepStrictEqual(none, ["LOW", "permit", HttpStatus.SEE_OTHER]);
    assert.deepStrictEqual(refuse, ["LOW", "refuse",
                                    HttpStatus.BAD_REQUEST]);
  });
  log.debug("Leaving named().");
}

async function test() {
  log.debug("Entering test().");
  R = await risk.riskRealm("rsg");
  await history();
  await automated();
  await failures();
  await lists();
  await factors();
  await fingerprints();
  await wsTrust();
  await named();
  log.debug("Leaving test().");
}

K.main(test, 14);
