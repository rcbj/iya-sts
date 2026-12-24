// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_own_surfaces.js
//
// ===========================================================================
// WHAT THIS SERVICE'S OWN APPLICATIONS DO WITH A SIGNAL, OVER THE WIRE (#62,
// #1042; #444 D12, phase 7).
//
// `tests/signal_response.js` hands signed SETs to the receiver in a child
// process. Here a person signs in at the portal and at the reports
// application of a development realm, each holding a DPoP-bound token; an
// event about the person is sent on ONE of the three applications' own
// streams (`POST /admin-api/ssf/transmit`), collected by the
// `ssf.internal-poll` job; and the token is presented again:
//
//   C1. with `ssf.actOnSignalsInDevelopment` off, the event is recorded with
//       what the policy permitted and the token still answers;
//   C3, G1, G5. with it on, an administrator's credential-change revokes the
//       token of the application the event was sent to, and neither the
//       person's token at the other application nor anybody else's;
//   C5. an event the policy does not permit (token-claims-change), and C6 a
//       risk-level-change to LOW, revoke nothing; one to HIGH does;
//   G1b. a credential ADDED (change_type create) revokes nothing;
//   G2. nor does an event from before the token was issued;
//   G6. the reports application's signals are shown to the person they are
//       about and to nobody else who is no administrator;
//   G7. an account-disabled about somebody who is ENABLED revokes nothing;
//   G10. an account-credential-change-required, which carries no
//       event_timestamp, is taken to be of its SET's time and revokes.
//
// The portal's and the reports application's refresh tokens are of the same
// client, so a revoked token is one that cannot be renewed either.
//
// NOT HERE: C2's and C4's SET handed to a receiver twice, or with a broken
// signature — the three streams are polled by this service itself, so no
// request puts a SET of the caller's on one; G3's one session of two and G9's
// SET made before the token (its time is the transmitter's own), and G8's
// disabled person, whose token is refused for being disabled whatever the
// signal did. `sts_ssf_foreign_receiver.js` and `sts_ssf_transmitters.js`
// carry the unverified SET.
//
// OWNED HERE (local: true). Its realm is removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const authnSignin = require("./authn_signin");
const consoleSignin = require("./console_signin.js");
const portal = require("./portal_signin.js");
const report = require("./report_signin.js");
const K = require("./oauth_wire_kit.js").kit("sts_ssf_own_surfaces");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const CAEP = "https://schemas.openid.net/secevent/caep/event-type/";
const RISC = "https://schemas.openid.net/secevent/risc/event-type/";
const ACTS = "ssf.actOnSignalsInDevelopment";
const PORTAL = "user-portal";
const REPORT = "report";
const PASSWORD = "Own-Surfaces-Battery.42-" + K.rand(4);
const ERIN = "oss-erin-" + K.rand(2);
const FRANK = "oss-frank-" + K.rand(2);
let REALM = null;
const subjects = {};

async function person(name) {
  log.debug("Entering person(). " + name);
  const at = K.rb(REALM) + "/admin-api";
  await K.ok(at + "/users/create", { username: name, invent: false,
    credential: "password", password: PASSWORD, attributes: { cn: name,
      givenName: "Own", sn: name, mail: name + "@" + REALM +
      ".example.net" } }, "created " + name);
  await K.ok(at + "/groups/add-member", { group: "report-users",
                                          member: name },
             "let " + name + " use the reports");
  log.debug("Leaving person().");
}

// A development realm's console is open to everybody until its bootstrap
// administrator first signs in to it, and until then everybody is an
// administrator of its reports (`sts_report_query.js`, claimConsole()).
async function closeConsole() {
  log.debug("Entering closeConsole().");
  const rb = K.rb(REALM);
  const query = new URLSearchParams({ response_type: "code",
    client_id: "sts-report", redirect_uri: rb + "/report/callback",
    scope: "openid", code_challenge: K.pkce().challenge,
    code_challenge_method: "S256", state: "close-" + K.STAMP });
  const at = await K.send(rb + "/oauth2/authorize?" + query.toString());
  const where = new URL(at.location, rb + "/").toString();
  let answer = await authnSignin.signIn(rb, where,
    { action: "login", username: "admin", password: "anything" }, {});
  if (answer.next === "password-change") {
    answer = await authnSignin.changePassword(rb, answer.location,
      { new_password: PASSWORD, confirm_password: PASSWORD },
      { cookie: answer.cookie });
  }
  await consoleSignin.signInToTheConsole(rb, "admin", null,
                                         { password: PASSWORD });
  const roster = await K.send(rb + "/admin-api/rbac");
  assert.strictEqual(roster.json && roster.json.openToAnyone, false,
                     "the console is still open: " + K.shown(roster));
  log.debug("Leaving closeConsole().");
}

async function atPortal(name) {
  log.debug("Entering atPortal(). " + name);
  const held = await portal.signInToThePortal(K.rb(REALM), name, null,
                                              { password: PASSWORD });
  subjects[name] = K.decode(held.token).payload;
  log.debug("Leaving atPortal().");
  return { held: held, path: "/account-api/me" };
}

async function atReport(name) {
  log.debug("Entering atReport(). " + name);
  const held = await report.signInToReport(K.rb(REALM), name, null,
                                           { password: PASSWORD });
  log.debug("Leaving atReport().");
  return { held: held, path: "/report-api/me" };
}

// A GET with the token as it is held, never renewed: what it answers.
async function ask(one, path) {
  log.debug("Entering ask(). " + path);
  const url = K.rb(REALM) + path;
  let r = null;
  for (let i = 0; i < 2; i += 1) {
    r = await K.send(url, { headers: { authorization: "DPoP " +
      one.held.token, dpop: one.held.key.proof("GET", url, one.held.token) } });
    one.held.key.keepNonce(r);
    if (!/use_dpop_nonce/.test(String(r.headers.get("www-authenticate")))) {
      break;
    }
  }
  log.debug("Leaving ask(). " + r.status);
  return r;
}

async function answers(one) {
  log.debug("Entering answers().");
  const r = await ask(one, one.path);
  assert.ok(r.status === HttpStatus.OK ||
            r.status === HttpStatus.UNAUTHORIZED, K.shown(r));
  log.debug("Leaving answers().");
  return r.status === HttpStatus.OK;
}

function streamOf(surface) {
  log.debug("Entering streamOf(). " + surface);
  log.debug("Leaving streamOf().");
  return "ssf-internal-" + REALM + "-" + surface;
}

// How many SETs wait on one of the three streams.
async function waiting(surface) {
  log.debug("Entering waiting(). " + surface);
  const r = await K.send(K.rb(REALM) + "/admin-api/ssf");
  const row = ((r.json && r.json.streams) || []).filter(function (one) {
    return one.stream_id === streamOf(surface);
  })[0];
  assert.ok(row, "no stream " + streamOf(surface) + ": " + K.shown(r));
  log.debug("Leaving waiting(). " + row.queued);
  return Number(row.queued);
}

// Until the application has collected everything there is for it.
async function collected(surface) {
  log.debug("Entering collected(). " + surface);
  let left = await waiting(surface);
  for (let i = 0; i < 120 && left > 0; i += 1) {
    await K.sleep(250);
    left = await waiting(surface);
  }
  assert.strictEqual(left, 0, surface + " did not collect its stream");
  log.debug("Leaving collected().");
}

// One event about `name`, sent to one application and taken by it.
async function tell(surface, type, name, payload) {
  log.debug("Entering tell(). " + surface + " " + type);
  await K.ok(K.rb(REALM) + "/admin-api/ssf/transmit", {
    stream_id: streamOf(surface), type: type, payload: payload,
    subject: { format: "iss_sub", iss: subjects[name].iss,
               sub: subjects[name].sub } }, "sent " + type);
  await collected(surface);
  log.debug("Leaving tell().");
}

function changed(more) {
  log.debug("Entering changed().");
  log.debug("Leaving changed().");
  return Object.assign({ event_timestamp: Math.floor(Date.now() / 1000),
    initiating_entity: "admin", credential_type: "password",
    change_type: "update" }, more || {});
}

function risk(level) {
  log.debug("Entering risk().");
  log.debug("Leaving risk().");
  return { event_timestamp: Math.floor(Date.now() / 1000),
           principal: "USER", current_level: level,
           previous_level: level === "HIGH" ? "LOW" : "HIGH" };
}

async function test() {
  log.debug("Entering test().");
  REALM = await K.realm("oss", "development");
  await closeConsole();
  await person(ERIN);
  await person(FRANK);
  const erin = await atPortal(ERIN);
  const frank = await atPortal(FRANK);
  const erinReport = await atReport(ERIN);
  const frankReport = await atReport(FRANK);
  // What the sign-ins and the creations themselves sent.
  await collected(PORTAL);
  await collected(REPORT);

  await tell(PORTAL, CAEP + "credential-change", ERIN, changed());
  const observed = await answers(erin);
  const activity = await ask(erin, "/account-api/signals");
  K.check("C1. in development a credential-change is recorded with what the " +
          "policy permitted, and the token still answers", function () {
    assert.ok(observed, "the token was revoked");
    const row = ((activity.json && activity.json.rows) || [])[0] || {};
    assert.strictEqual(row.type, CAEP + "credential-change",
                       K.shown(activity));
    assert.strictEqual(row.verified, true);
    assert.ok((row.reactions || []).length > 0 &&
              row.reactions.every(function (one) {
                return one.observed === true;
              }), JSON.stringify(row.reactions));
  });
  await K.set(REALM, ACTS, true);

  await tell(PORTAL, CAEP + "token-claims-change", ERIN,
             { event_timestamp: Math.floor(Date.now() / 1000),
               claims: { role: "x" } });
  const claims = await answers(erin);
  await tell(PORTAL, CAEP + "risk-level-change", ERIN, risk("LOW"));
  const low = await answers(erin);
  await tell(PORTAL, CAEP + "credential-change", ERIN,
             changed({ change_type: "create" }));
  const added = await answers(erin);
  await tell(PORTAL, CAEP + "credential-change", ERIN,
             changed({ event_timestamp: subjects[ERIN].iat - 60 }));
  const before = await answers(erin);
  await tell(PORTAL, RISC + "account-disabled", ERIN,
             { event_timestamp: Math.floor(Date.now() / 1000) });
  const superseded = await answers(erin);
  K.check("C5, C6. a token-claims-change and a risk-level-change to LOW " +
          "revoke nothing", function () {
    assert.ok(claims, "a token-claims-change revoked the token");
    assert.ok(low, "a risk-level-change to LOW revoked the token");
  });
  K.check("G1b. a credential ADDED (change_type create) revokes nothing",
          function () {
            assert.ok(added, "it revoked the token");
          });
  K.check("G2. an event from before the token was issued revokes nothing",
          function () {
            assert.ok(before, "it revoked the token");
          });
  K.check("G7. an account-disabled about somebody who is enabled revokes " +
          "nothing", function () {
    assert.ok(superseded, "it revoked the token");
  });

  await tell(PORTAL, CAEP + "credential-change", ERIN, changed());
  const revoked = { portal: await answers(erin),
                    report: await answers(erinReport),
                    frank: await answers(frank) };
  const renewed = await erin.held.refresh();
  K.check("G1. an administrator's credential-change sent to the portal " +
          "revokes the person's portal token and what would renew it, not " +
          "their reports token nor anybody else's", function () {
    assert.deepStrictEqual(revoked, { portal: false, report: true,
                                      frank: true });
    assert.notStrictEqual(renewed.status, HttpStatus.OK,
                          JSON.stringify(renewed).slice(0, 300));
  });

  const again = await atPortal(ERIN);
  await tell(REPORT, CAEP + "credential-change", ERIN, changed());
  const other = { portal: await answers(again),
                  report: await answers(erinReport),
                  frank: await answers(frankReport) };
  K.check("G5. sent to the reports application it revokes the token held " +
          "there, and not the person's portal token nor anybody else's",
  function () {
    assert.deepStrictEqual(other, { portal: true, report: false,
                                    frank: true });
  });

  const erinAgain = await atReport(ERIN);
  await collected(REPORT);
  const mine = await ask(erinAgain, "/report-api/signals");
  const theirs = await ask(frankReport, "/report-api/signals");
  K.check("G6. the reports application shows a signal to the person it is " +
          "about, and not to another who is no administrator", function () {
    assert.strictEqual(mine.status, HttpStatus.OK, K.shown(mine));
    assert.strictEqual(theirs.status, HttpStatus.OK, K.shown(theirs));
    assert.ok(mine.text.indexOf(subjects[ERIN].sub) >= 0, K.shown(mine));
    assert.ok(theirs.text.indexOf(subjects[ERIN].sub) < 0, K.shown(theirs));
  });

  await tell(PORTAL, CAEP + "risk-level-change", ERIN, risk("HIGH"));
  const high = await answers(again);
  K.check("C6. a risk-level-change to HIGH revokes the portal token",
          function () {
            assert.ok(!high, "the token still answers");
          });

  const last = await atPortal(ERIN);
  await tell(PORTAL, RISC + "account-credential-change-required", ERIN, {});
  const undated = { erin: await answers(last), frank: await answers(frank) };
  K.check("G10. an account-credential-change-required, which carries no " +
          "time of its own, is of its SET's time and revokes the token",
  function () {
    assert.deepStrictEqual(undated, { erin: false, frank: true });
  });
  log.debug("Leaving test().");
}

K.main(test, 10);
