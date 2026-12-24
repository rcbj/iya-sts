// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_risk_owed_reactions.js
//
// ===========================================================================
// A RISE OF RISK THE POLICY COULD NOT ANSWER IS ANSWERED LATER, OVER THE
// WIRE (#62 P4).
//
// The realm's own `risk-response` policy targets an attribute nobody
// supplies, marked must-be-present, so every question it is asked about a
// reaction is Indeterminate. Two people rise to HIGH while it stands.
//
//   O1. neither loses the session another browser holds: nothing was
//       decided;
//   O2. the policy put right, ONE person's next sign-in answers their
//       change: the older session ends, though that sign-in changed no
//       level;
//   O3. the scheduler's `risk.owed-reactions` job answers the other's, who
//       does nothing more;
//   O4. each change is answered ONCE — one `risk.response` row saying the
//       sessions were ended, and a second run of the job adds none;
//   O5. and somebody whose risk never rose keeps their session.
//
// OWNED HERE (local: true). Its realm is removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_risk_owed_reactions");

const log = K.log;
const PASSWORD = "Owe-Passw0rd!-" + K.rand(3);
const BACK = "https://owe-" + K.STAMP + ".example.test/cb";
const APP = "owe-app-" + K.STAMP;
const JOB = "risk.owed-reactions";
const UNDECIDED = [
  "namespace owe {",
  "    attribute opinion { category = environmentCat",
  "        id = \"urn:test:nobody-supplies-this\"",
  "        type = string }",
  "    policy cannotSay {",
  "        id = \"urn:test:cannot-say\"",
  "        target clause opinion[mustbepresent] == \"given\"",
  "        apply denyUnlessPermit",
  "        rule all { permit }",
  "    }",
  "}"
].join("\n");
let R = null;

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

// Whether this browser's session is one the service still knows. At HIGH the
// issuance policy refuses it a code (`access_denied`); only a browser with
// no session at all is told `login_required`.
async function silently(b) {
  log.debug("Entering silently().");
  const r = await authorize(b, { prompt: "none" });
  const at = new URL(r.location || "/", K.base);
  const error = String(at.searchParams.get("error") || "");
  const said = error === "login_required" ? "ended"
    : (at.searchParams.get("code") || error === "access_denied" ? "held"
      : "neither: " + K.shown(r));
  log.debug("Leaving silently(). " + said);
  return said;
}

// silently(), asked until it answers `wanted` or five seconds have gone.
async function becomes(b, wanted) {
  log.debug("Entering becomes(). " + wanted);
  let said = await silently(b);
  for (let i = 0; i < 20 && said !== wanted; i += 1) {
    await K.sleep(250);
    said = await silently(b);
  }
  log.debug("Leaving becomes(). " + said);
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

// The job asked for and waited for. Answers how it ended, or the refusal.
async function runJob() {
  log.debug("Entering runJob().");
  const r = await K.send(K.base + "/admin-api/scheduler/run",
                         { json: { job: JOB } });
  if (!r.json || !r.json.ok) {
    log.debug("Leaving runJob(). Refused.");
    return K.shown(r);
  }
  let state = "";
  for (let i = 0; i < 300 && !/^(succeeded|failed)$/.test(state); i += 1) {
    await K.sleep(200);
    const d = await K.send(K.base + "/admin-api/scheduler?run=" +
                           encodeURIComponent(r.json.runId));
    state = String(((d.json || {}).detail || {}).state || "");
  }
  log.debug("Leaving runJob(). " + state);
  return state;
}

// The `risk.response` rows about one person that say their sessions were
// ended.
async function endings(who) {
  log.debug("Entering endings(). " + who);
  const r = await K.send(K.rb(R) + "/admin-api/audit?per=500&q=" + who);
  const rows = ((r.json || {}).events || (r.json || {}).rows || []);
  const found = rows.filter(function (row) {
    return row.action === "risk.response" && row.target === who &&
           /taken: [^;]*risk-end-sessions/.test(String(row.summary));
  });
  log.debug("Leaving endings(). " + found.length);
  return found.length;
}

async function setUp() {
  log.debug("Entering setUp().");
  R = await K.realm("owe", "development", {});
  for (const [key, value] of [["risk.assessSignIns", false],
                              ["risk.mediumScorePercent", 999999],
                              ["risk.highScorePercent", 1000000],
                              ["risk.minimumHistory", 1],
                              ["risk.enforceInDevelopment", true]]) {
    await K.set(R, key, value);
  }
  await K.app(R, APP, { oauthClientId: [APP], oauthRedirectUri: [BACK],
    oauthTokenEndpointAuthMethod: "none" });
  const held = {};
  for (const who of ["owe-ann", "owe-bea", "owe-cid"]) {
    await K.person(R, who, PASSWORD);
    held[who] = await signIn(who);
  }
  await K.set(R, "risk.assessSignIns", true);
  // The realm has no history at first: the third is the first scored.
  for (const who of ["owe-ann", "owe-bea", "owe-ann", "owe-bea",
                     "owe-ann", "owe-bea"]) {
    await signIn(who);
  }
  assert.strictEqual(await levelOf("owe-ann", "LOW"), "LOW");
  assert.strictEqual(await levelOf("owe-bea", "LOW"), "LOW");
  log.debug("Leaving setUp().");
  return held;
}

async function test() {
  log.debug("Entering test().");
  const held = await setUp();
  await K.ok(K.rb(R) + "/admin-api/xacml/import-alfa",
             { name: "risk-response", alfa: UNDECIDED },
             "a risk-response policy that cannot say");
  await K.set(R, "risk.mediumScorePercent", 1);
  await K.set(R, "risk.highScorePercent", 1);
  await signIn("owe-ann");
  await signIn("owe-bea");
  const rose = [await levelOf("owe-ann", "HIGH"),
                await levelOf("owe-bea", "HIGH")];
  const waiting = [await silently(held["owe-ann"]),
                   await silently(held["owe-bea"])];
  K.check("O1. two people rise to HIGH while the policy cannot say, and " +
          "keep the sessions they held", function () {
    assert.deepStrictEqual(rose, ["HIGH", "HIGH"]);
    assert.deepStrictEqual(waiting, ["held", "held"]);
  });
  await K.ok(K.rb(R) + "/admin-api/xacml/delete", { name: "risk-response" },
             "the built-in policy back");
  // A change is its first attempt's for ten seconds.
  await K.sleep(11000);
  await signIn("owe-ann");
  const ann = await becomes(held["owe-ann"], "ended");
  K.check("O2. the next sign-in answers the change that was waiting: the " +
          "older session ends", function () {
    assert.strictEqual(ann, "ended");
  });
  const ran = await runJob();
  const bea = await becomes(held["owe-bea"], "ended");
  K.check("O3. the " + JOB + " job answers it for somebody who does " +
          "nothing more", function () {
    assert.strictEqual(bea, "ended");
    assert.strictEqual(ran, "succeeded");
  });
  const again = await runJob();
  const counted = [await endings("owe-ann"), await endings("owe-bea")];
  K.check("O4. and each change is answered once", function () {
    assert.strictEqual(again, "succeeded");
    assert.deepStrictEqual(counted, [1, 1]);
  });
  const cid = await silently(held["owe-cid"]);
  K.check("O5. somebody whose risk never rose keeps their session",
          function () {
    assert.strictEqual(cid, "held");
  });
  log.debug("Leaving test().");
}

K.main(test, 5);
