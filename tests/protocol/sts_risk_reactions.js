// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: sts_risk_reactions.js
//
// ===========================================================================
// WHAT A RISE IN A PERSON'S RISK LEADS TO, OVER THE WIRE (#62 P4, #226;
// #444 D12).
//
// `tests/risk_response.js` and `tests/risk_decisions.js` I hand the engine a
// change of level. Here a running service makes the change itself, in a
// development realm, and what is asked is what people still hold:
//
//   1. in development a rise to HIGH is OBSERVED: the session held before
//      is still good;
//   2. ENFORCED, it ends every session the person held (risk-end-sessions);
//   3. A REALM'S OWN `risk-response` document with a score disables the
//      account, and without the document it is not disabled;
//   4. A LIVE SESSION IS WATCHED: a browser that updated itself is the same
//      browser; the cookie shown by another browser on another system is
//      assessed again, HIGH, and ends what the person held;
//   5. THE JOB `risk.rescore` raises a live session whose address has since
//      been put on a list;
//   6. THE CONSOLE IS NOT LOCKED OUT: HIGH there is permitted with an alarm
//      (STS-RISK-0038) for somebody with no second factor, whose earlier
//      session ends and not the one just begun; it is refused where
//      `risk.refuseProtectedHighWithoutStepUp` is on (STS-RISK-0058); and
//      somebody holding an authenticator app is asked for its code.
//
// OWNED HERE (local: true). Its realms are removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_risk_reactions");
const risk = require("./risk_wire_kit.js").riskKit(K);
const G = require("./gnap_wire_kit.js").gnapKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const CONSOLE = "sts-admin-console";
let R = null;

async function person(name) {
  log.debug("Entering person().");
  await K.person(R, name, risk.PASSWORD);
  log.debug("Leaving person().");
}

function enforce(on) {
  log.debug("Entering enforce(). " + on);
  log.debug("Leaving enforce().");
  return K.set(R, "risk.enforceInDevelopment", on);
}

// A person with a session, and then a sign-in of theirs from a script,
// which is HIGH.
async function rise(name) {
  log.debug("Entering rise(). " + name);
  await person(name);
  const held = await risk.attempt(R, name);
  const before = await risk.silently(R, held.browser);
  const second = await risk.attempt(R, name, { agent: risk.SCRIPT });
  assert.strictEqual(before, "code");
  assert.strictEqual(second.assessed.level, "HIGH",
                     JSON.stringify(second.assessed));
  log.debug("Leaving rise().");
  return { held: held, second: second };
}

async function observed() {
  log.debug("Entering observed().");
  const ann = await rise("rrx-ann");
  await K.sleep(1500);
  const still = await risk.silently(R, ann.held.browser);
  const standing = await risk.standing(R, "rrx-ann", "HIGH");
  K.check("1. in development a rise to HIGH is observed: the standing is " +
          "HIGH and the session held before is still good", function () {
    assert.strictEqual(standing, "HIGH");
    assert.strictEqual(ann.second.assessed.decision, "observe:refuse");
    assert.strictEqual(still, "code");
  });
  log.debug("Leaving observed().");
}

async function enforced() {
  log.debug("Entering enforced().");
  await enforce(true);
  const bob = await rise("rrx-bob");
  const after = await risk.eventually(R, bob.held.browser, "login_required");
  const again = await risk.standingOf(R, "rrx-bob");
  K.check("2. enforced, it is refused and ends the session held before",
  function () {
    assert.strictEqual(bob.second.status, HttpStatus.BAD_REQUEST);
    assert.strictEqual(after, "login_required");
    assert.strictEqual(again.level, "HIGH");
  });
  log.debug("Leaving enforced().");
}

async function isDisabled(name) {
  log.debug("Entering isDisabled(). " + name);
  const r = await K.send(K.rb(R) + "/admin-api/users?user=" + name);
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving isDisabled().");
  return /"disabled": ?true/.test(r.text);
}

async function ownDocument() {
  log.debug("Entering ownDocument().");
  const before = await isDisabled("rrx-bob");
  await K.ok(K.rb(R) + "/admin-api/xacml/create-from-template",
    { template: "risk-response", name: "risk-response",
      p_disableFromScore: "5" }, "a risk-response document");
  await rise("rrx-cyd");
  let disabled = false;
  for (let i = 0; i < 60 && !disabled; i += 1) {
    disabled = await isDisabled("rrx-cyd");
    await K.sleep(disabled ? 0 : 250);
  }
  await K.ok(K.rb(R) + "/admin-api/xacml/delete", { name: "risk-response" },
             "removed it");
  await rise("rrx-dan");
  await K.sleep(1500);
  const without = await isDisabled("rrx-dan");
  K.check("3. a realm's own risk-response document with a score disables " +
          "the account, and without one it is not", function () {
    assert.strictEqual(before, false);
    assert.strictEqual(disabled, true);
    assert.strictEqual(without, false);
  });
  log.debug("Leaving ownDocument().");
}

async function watched() {
  log.debug("Entering watched().");
  await person("rrx-eve");
  const eve = await risk.attempt(R, "rrx-eve");
  const updated = await risk.silently(R, eve.browser,
    risk.CHROME.replace("Chrome/140", "Chrome/141"));
  await K.sleep(1000);
  const one = await risk.rowsOf(R, "rrx-eve");
  K.check("4. a browser that updated itself is the same browser: its " +
          "session is good, and not assessed again", function () {
    assert.strictEqual(updated, "code");
    assert.strictEqual(one.length, 1, JSON.stringify(one));
  });
  await risk.silently(R, eve.browser, risk.FIREFOX);
  const moved = await risk.newer(R, "rrx-eve", 1);
  const after = await risk.eventually(R, eve.browser, "login_required");
  K.check("4. its cookie shown by another browser on another system is " +
          "assessed again, HIGH, and the session is ended", function () {
    assert.strictEqual(moved.phase, "session");
    assert.ok(/device/.test(moved.door), moved.door);
    assert.strictEqual(moved.level, "HIGH");
    assert.strictEqual(after, "login_required");
  });
  log.debug("Leaving watched().");
}

async function rescored() {
  log.debug("Entering rescored().");
  await person("rrx-fay");
  await K.set(R, "risk.signalFactors", "operator-deny=4");
  const fay = await risk.attempt(R, "rrx-fay");
  await risk.list(R, risk.DENY, risk.EVERYWHERE);
  await G.runJob(R, "risk.rescore");
  const level = await risk.standing(R, "rrx-fay", "MEDIUM");
  const refused = await risk.silently(R, fay.browser);
  await risk.list(R, risk.DENY, risk.NOWHERE);
  await K.unset(R, "risk.signalFactors");
  K.check("5. a live session whose address has since been listed is raised " +
          "by the job, and is issued nothing more", function () {
    assert.strictEqual(fay.assessed.level, "UNSCORED");
    assert.strictEqual(level, "MEDIUM");
    assert.notStrictEqual(refused, "code");
  });
  log.debug("Leaving rescored().");
}

// A sign-in at the console's own authorization request.
async function toTheConsole(name) {
  log.debug("Entering toTheConsole(). " + name);
  const b = K.browser();
  await b.go(K.rb(R) + "/admin", { headers: { "User-Agent": risk.CHROME } });
  const begun = await risk.authorize(R, b, risk.CHROME, { client_id: CONSOLE,
    redirect_uri: K.rb(R) + "/admin/callback",
    scope: "openid admin:read admin:write" });
  const tried = await risk.attempt(R, name, { browser: b, begun: begun });
  log.debug("Leaving toTheConsole().");
  return tried;
}

// Where the console's sign-in lands when it is followed.
async function landed(b, at) {
  log.debug("Entering landed().");
  let next = at;
  for (let i = 0; i < 5 && next && !/\/admin\/callback\?/.test(next);
       i += 1) {
    next = (await b.go(next, { headers: { "User-Agent": risk.CHROME } }))
      .location;
  }
  log.debug("Leaving landed().");
  return String(next || "");
}

async function theConsole() {
  log.debug("Entering theConsole().");
  await person("rrx-gil");
  await person("rrx-hal");
  await person("rrx-ivy");
  const secret = await risk.enrolTotp(R, "rrx-ivy");
  const earlier = await risk.attempt(R, "rrx-gil");
  // Nobody here has a history to be known by: a listed address is HIGH.
  await K.set(R, "risk.minimumHistory", 5);
  await risk.list(R, risk.DENY, risk.EVERYWHERE);
  const alarmed = await K.coded(R, "STS-RISK-0038", function () {
    return toTheConsole("rrx-hal");
  });
  const at = await landed(alarmed.answer.browser, alarmed.answer.at);
  K.check("6. HIGH at the console, for somebody with no second factor, is " +
          "permitted, with an alarm (STS-RISK-0038)", function () {
    assert.strictEqual(alarmed.answer.assessed.level, "HIGH");
    assert.ok(/[?&]code=/.test(at), at || alarmed.answer.text);
    assert.strictEqual(alarmed.rose, 1);
  });
  const gil = await toTheConsole("rrx-gil");
  const gone = await risk.eventually(R, earlier.browser, "login_required");
  const gilAt = await landed(gil.browser, gil.at);
  K.check("6. what they held before ends, and not the session just begun",
  function () {
    assert.strictEqual(gil.assessed.level, "HIGH");
    assert.strictEqual(gone, "login_required");
    assert.ok(/[?&]code=/.test(gilAt), gilAt || gil.text);
  });
  await K.set(R, "risk.refuseProtectedHighWithoutStepUp", true);
  const refused = await K.coded(R, "STS-RISK-0058", function () {
    return toTheConsole("rrx-hal");
  });
  K.check("6. it is refused where the realm says so (STS-RISK-0058)",
  function () {
    assert.strictEqual(refused.answer.status, HttpStatus.BAD_REQUEST,
                       refused.answer.text);
    assert.ok(refused.rose >= 1, "no STS-RISK-0058 row");
  });
  const ivy = await toTheConsole("rrx-ivy");
  const opened = await risk.step(ivy, "totp");
  const coded = await risk.stepAct(ivy, opened, "totp",
                                   { code: risk.totpCode(secret, 1) });
  const ivyAt = await landed(ivy.browser, coded.location);
  K.check("6. and somebody holding an authenticator app is asked for its " +
          "code, and is let in with it", function () {
    assert.strictEqual(ivy.assessed.level, "HIGH");
    assert.strictEqual((opened.view || {}).page, "totp", opened.text);
    assert.ok(/[?&]code=/.test(ivyAt), ivyAt || coded.text);
  });
  log.debug("Leaving theConsole().");
}

async function test() {
  log.debug("Entering test().");
  R = await risk.riskRealm("rrx");
  await observed();
  await enforced();
  await ownDocument();
  await watched();
  await rescored();
  await theConsole();
  log.debug("Leaving test().");
}

K.main(test, 10);
