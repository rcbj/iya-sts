// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_report_notice.js
//
// ---------------------------------------------------------------------------
// WHO IS TOLD THAT A REPORT IS READY (#989, #444), AS THE MAIL OUTBOX SHOWS
// IT.
//
// In a throwaway realm whose mail is captured, people of report-users define
// reports that run every minute, and the realm's report.schedule job is
// waited for (a run asked for by hand tells nobody: whoever asked is there):
//
//   1. the owner of one with Notify on is written to once for a job,
//      `report-ready`, with the report's name and a link to the job in this
//      realm;
//   2. a group it is shared with is written to at the group's own address,
//      and one without an address is an audit row (0037) and no message;
//   3. a report with Notify off tells nobody, nor does a run by hand;
//   4. with no mail transport the job completes, nobody is written to, and
//      that is no failure of the job or of the notice (no 0027).
//
// OWNED HERE (local: true): this repository's own reports API.
// ---------------------------------------------------------------------------

const assert = require("assert");
const names = require("./random_username.js");
const reportSignin = require("./report_signin.js");
const consoleSignin = require("./console_signin.js");
const authnSignin = require("./authn_signin.js");
const fixtures = require("./oauth_fixtures.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_report_notice",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(-10);
const REALM = "rn-" + STAMP;
const RB = base + "/realm/" + REALM;
const PASSWORD = "Rn-" + STAMP + "-Aa1!-pass";
const ADMIN = "rn-admin-" + STAMP;
const USER = "rn-user-" + STAMP;
const ADDRESSED = "rn-told-" + STAMP;
const SILENT = "rn-silent-" + STAMP;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function sleep(ms) {
  log.debug("Entering sleep().");
  log.debug("Leaving sleep().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

async function send(url, options) {
  log.debug("Entering send(). url=" + url);
  const r = await fetch(url, Object.assign({ redirect: "manual" },
                                           options || {}));
  const raw = await r.text();
  let body = null;
  try {
    body = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in send(): " + ((e && e.message) || e));
    // Not JSON — an empty answer or a page; the caller reads `raw`.
    body = null;
  }
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, body: body, raw: raw, headers: r.headers };
}

function postJson(url, payload) {
  log.debug("Entering postJson().");
  log.debug("Leaving postJson().");
  return send(url, { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}) });
}

async function ok(url, payload, what) {
  log.debug("Entering ok().");
  const r = await postJson(url, payload);
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok !== false,
    "POST " + url + " should have " + what + "; it answered " + r.status +
    " " + String(r.raw).slice(0, 400));
  log.debug("Leaving ok().");
  return r.body;
}

// One call to the realm's /report-api with the session's DPoP-bound token
// and a fresh proof, retried once on a nonce the resource server asks for.
async function api(session, method, path, body) {
  log.debug("Entering api(). " + method + " " + path);
  const url = RB + "/report-api" + path;
  let r = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const headers = { Accept: "application/json",
      Authorization: "DPoP " + session.token,
      DPoP: session.key.proof(method, url, session.token) };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    const raw = await fetch(url, { method: method, headers: headers,
      body: body === undefined ? undefined : JSON.stringify(body) });
    session.key.keepNonce(raw);
    const text = await raw.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in api(): " + ((e && e.message) || e));
      // Not JSON; the caller reads `text`.
      json = null;
    }
    r = { status: raw.status, text: text, json: json };
    if (!(raw.status === HttpStatus.UNAUTHORIZED && /use_dpop_nonce/.test(
      String(raw.headers.get("www-authenticate") || "") + text))) {
      break;
    }
  }
  log.debug("Leaving api(). " + r.status);
  return r;
}

function brief(r) {
  log.debug("Entering brief().");
  log.debug("Leaving brief().");
  return r.status + " " + String(r.text || r.raw || "").slice(0, 300);
}

async function codeCount(code) {
  log.debug("Entering codeCount(). " + code);
  const r = await send(RB + "/admin-api/audit?per=500&code=" +
                       encodeURIComponent(code));
  log.debug("Leaving codeCount().");
  return Number((r.body && r.body.matched) || 0);
}

function setting(key, value) {
  log.debug("Entering setting(). " + key + "=" + value);
  log.debug("Leaving setting().");
  return ok(base + "/admin-api/realms/set", { id: REALM, key: key,
    value: String(value) }, "set " + key + " on the realm");
}

// A person with a password, in the groups given.
async function person(name, groups, cn) {
  log.debug("Entering person(). " + name);
  await ok(RB + "/admin-api/users/create", { username: name, invent: false,
    attributes: { cn: cn || ("Person " + name), givenName: "Report",
                  sn: name, mail: name + "@" + REALM + ".example.net" },
    credential: "password", password: PASSWORD }, "created " + name);
  for (const group of groups || []) {
    await ok(RB + "/admin-api/groups/add-member", { group: group,
      member: name }, "put " + name + " in " + group);
  }
  log.debug("Leaving person().");
}

// THE CONSOLE IS CLOSED FIRST. In development a realm's console is open to
// every signed-in person until its bootstrap administrator first signs in
// to it (admin.openWhenEmpty), and since #1038 a console administrator is a
// report administrator — so until then EVERY person holds REPORT_ADMIN and
// no report-users member is confined to their own rows. The bootstrap
// administrator `admin` signs in once here: the forced password change at
// the sign-in screen, then the console's own sign-in, which claims the
// window. The roster is enforced from then on, as in product.
async function claimConsole() {
  log.debug("Entering claimConsole().");
  const pkce = fixtures.pkce();
  const query = new URLSearchParams({ response_type: "code",
    client_id: "sts-report", redirect_uri: RB + "/report/callback",
    scope: "openid", code_challenge: pkce.challenge,
    code_challenge_method: "S256", state: "claim-" + STAMP });
  const at = await fetch(RB + "/oauth2/authorize?" + query.toString(),
                         { redirect: "manual" });
  const where = new URL(String(at.headers.get("location") || ""),
                        RB + "/").toString();
  const NEW = "Claim-" + STAMP + "-Aa1!-console";
  let answer = await authnSignin.signIn(RB, where,
    { action: "login", username: "admin", password: "anything" }, {});
  if (answer.next === "password-change") {
    answer = await authnSignin.changePassword(RB, answer.location,
      { new_password: NEW, confirm_password: NEW },
      { cookie: answer.cookie });
  }
  await consoleSignin.signInToTheConsole(RB, "admin", null,
                                         { password: NEW });
  const roster = await send(RB + "/admin-api/rbac");
  assert.ok(roster.body && roster.body.openToAnyone === false &&
            roster.body.bootstrap && roster.body.bootstrap.claimedAt,
    "precondition: the realm's console is claimed and closed; the roster " +
    "reads " + JSON.stringify(roster.body && {
      open: roster.body.openToAnyone, bootstrap: roster.body.bootstrap }));
  log.debug("Leaving claimConsole().");
}

async function waitJob(session, id) {
  log.debug("Entering waitJob(). " + id);
  let r = null;
  for (let i = 0; i < 120; i += 1) {
    r = await api(session, "GET", "/jobs/" + id);
    if (r.json && r.json.job && !/^(queued|running)$/.test(r.json.job.status)) {
      break;
    }
    await sleep(500);
  }
  log.debug("Leaving waitJob().");
  return r;
}

// The messages made of the report's template that name a report, once none
// waits for its first attempt.
async function notices(name) {
  log.debug("Entering notices(). " + name);
  let r = null;
  for (let i = 0; i < 60; i += 1) {
    r = await send(RB + "/admin-api/mail/outbox?per=500");
    assert.strictEqual(r.status, HttpStatus.OK, brief(r));
    if (!(r.body.rows || []).some(function (row) {
      return row.template === "report-ready" && row.state === "pending";
    })) {
      break;
    }
    await sleep(250);
  }
  const out = [];
  for (const row of r.body.rows || []) {
    if (row.template !== "report-ready") {
      continue;
    }
    const one = await send(RB + "/admin-api/mail/outbox?message=" +
                           encodeURIComponent(row.id));
    if (String(one.body.message.text || "").indexOf(name) >= 0) {
      out.push(one.body.message);
    }
  }
  log.debug("Leaving notices(). " + out.length);
  return out;
}

// The jobs of a definition the schedule queued, once one is complete.
async function scheduled(session, definition, after) {
  log.debug("Entering scheduled(). " + definition);
  let done = [];
  for (let i = 0; i < 200 && !done.length; i += 1) {
    const r = await api(session, "GET", "/jobs?per=100");
    done = ((r.json && r.json.jobs) || []).filter(function (job) {
      return job.definitionId === definition && job.status === "completed" &&
             job.queuedBecause === "schedule" &&
             Date.parse(job.submittedAt) >= (after || 0);
    });
    if (!done.length) {
      await sleep(1000);
    }
  }
  assert.ok(done.length, "a scheduled job of " + definition + " completed");
  log.debug("Leaving scheduled(). " + done.length);
  return done.map(function (job) {
    return job.id;
  });
}

async function define(session, name, notify, groups) {
  log.debug("Entering define(). " + name);
  const made = await api(session, "POST", "/definitions", { name: name,
    document: { source: "users", select: ["username"], limit: 1 },
    schedule: "* * * * *", scheduleEnabled: true, notify: notify });
  assert.ok(made.json && made.json.definition, brief(made));
  const id = made.json.definition.id;
  if (groups) {
    const shared = await api(session, "POST", "/definitions/" + id + "/share",
                             { groups: groups });
    assert.strictEqual(shared.status, HttpStatus.OK, brief(shared));
  }
  log.debug("Leaving define(). " + id);
  return id;
}

async function group(name, mail) {
  log.debug("Entering group(). " + name);
  await ok(RB + "/admin-api/groups/create", { group: name },
           "created the group " + name);
  if (mail) {
    await ok(RB + "/admin-api/groups/set-mail", { group: name, mail: mail },
             "given the group " + name + " its address");
  }
  log.debug("Leaving group().");
}

async function test() {
  log.debug("Entering test().");
  await ok(base + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "Report notice " + STAMP },
    "created the realm");
  await setting("mail.transport", "capture");
  await claimConsole();
  await person(USER, ["report-users"]);
  await person(ADMIN, ["report-admins", "report-users"]);
  await group(ADDRESSED, "team@" + REALM + ".example.net");
  await group(SILENT, "");
  const user = await reportSignin.signInToReport(RB, USER, null,
    { password: PASSWORD });
  const admin = await reportSignin.signInToReport(RB, ADMIN, null,
    { password: PASSWORD });

  const before = await codeCount("STS-REPORT-0037");
  const dns = [];
  for (const name of [ADDRESSED, SILENT]) {
    const found = await api(admin, "GET", "/groups?q=" +
                            encodeURIComponent(name));
    const one = ((found.json && found.json.groups) || []).filter(
      function (each) {
        return each.name === name;
      })[0];
    assert.ok(one, brief(found));
    dns.push(one.dn);
  }
  const mine = await define(user, "Mine " + STAMP, true);
  const shared = await define(admin, "Shared " + STAMP, true, dns);
  const quiet = await define(user, "Quiet " + STAMP, false);
  const hand = await api(user, "POST", "/definitions/" + mine + "/run", {});
  assert.strictEqual(hand.status, HttpStatus.ACCEPTED, brief(hand));
  await waitJob(user, hand.json.job.id);

  log.info("=== 1. the owner ===");
  const ran = await scheduled(user, mine);
  let told = await notices("Mine " + STAMP);
  check("1. the owner of a scheduled job with Notify on is written to once " +
        "at their own address, with a link to the job in this realm",
        function () {
    const about = told.filter(function (one) {
      return one.text.indexOf("/realm/" + REALM + "/report/jobs/" +
                              ran[0]) >= 0;
    });
    assert.strictEqual(about.length, 1, JSON.stringify(told).slice(0, 600));
    assert.strictEqual(about[0].to, USER + "@" + REALM + ".example.net");
  });
  check("3. a run asked for by hand tells nobody", function () {
    assert.ok(!told.some(function (one) {
      return one.text.indexOf(hand.json.job.id) >= 0;
    }), JSON.stringify(told).slice(0, 600));
  });

  log.info("=== 2. the groups it is shared with ===");
  const sharedRan = await scheduled(admin, shared);
  told = (await notices("Shared " + STAMP)).filter(function (one) {
    return one.text.indexOf(sharedRan[0]) >= 0;
  });
  check("2. a shared report writes to its owner and to the group's own " +
        "address", function () {
    assert.deepStrictEqual(told.map(function (one) {
      return one.to;
    }).sort(), [ADMIN + "@" + REALM + ".example.net",
                "team@" + REALM + ".example.net"].sort());
  });
  const missing = await codeCount("STS-REPORT-0037");
  check("2. a group without an address is an audit row (0037)", function () {
    assert.ok(missing > before, missing + " rows");
  });

  log.info("=== 3. and 4. nobody ===");
  await scheduled(user, quiet);
  told = await notices("Quiet " + STAMP);
  check("3. a report with Notify off writes to nobody", function () {
    assert.strictEqual(told.length, 0, JSON.stringify(told).slice(0, 600));
  });
  await setting("mail.transport", "off");
  const off = Date.now();
  const failed = await codeCount("STS-REPORT-0027");
  const later = await scheduled(user, mine, off);
  told = await notices("Mine " + STAMP);
  const still = await codeCount("STS-REPORT-0027");
  check("4. with no mail transport the job completes and writes to nobody, " +
        "which is no failure of the notice (0027)", function () {
    assert.ok(!told.some(function (one) {
      return one.text.indexOf(later[0]) >= 0;
    }), JSON.stringify(told).slice(0, 600));
    assert.strictEqual(still, failed);
  });

  log.info(checks + " checks passed.");
  log.debug("Leaving test().");
}

// REMOVAL IS OPT-IN: with STS_TEST_REMOVE_REALMS=1 (a private probe that
// would otherwise fill its directory) every realm this run made — each id
// carries the run's STAMP — is removed at the end, pass or fail. A suite run
// leaves them standing (tests/CLAUDE.md, *No job removes a realm*).
async function removeRealms() {
  log.debug("Entering removeRealms().");
  if (process.env.STS_TEST_REMOVE_REALMS !== "1") {
    log.debug("Leaving removeRealms(). Not asked to.");
    return;
  }
  const listed = await send(base + "/admin-api/realms?per=500");
  const mine = ((listed.body && listed.body.realms) || []).filter(
    function (one) {
      return one.id !== "default" && one.id.indexOf(STAMP) >= 0;
    });
  for (const one of mine) {
    const r = await postJson(base + "/admin-api/realms/remove",
                             { id: one.id });
    log.info("removed the realm " + one.id + " (" + r.status + ")");
  }
  log.debug("Leaving removeRealms().");
}

async function main() {
  log.debug("Entering main().");
  let failure = null;
  try {
    await test();
  } catch (e) {
    log.debug("Caught in main(): " + ((e && e.message) || e));
    // Reported below, after the realms are removed.
    failure = e;
  }
  try {
    await removeRealms();
  } catch (e) {
    log.debug("Caught in main() removing realms: " +
              ((e && e.message) || e));
    // A removal that fails leaves a realm on a private probe; not a test
    // failure.
    log.info("could not remove the realms: " + ((e && e.message) || e));
  }
  if (failure) {
    log.error("FAILED after " + checks + " check(s): " +
              ((failure && failure.stack) || failure));
    log.debug("Leaving main().");
    process.exit(1);
  }
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving main().");
}

main();
