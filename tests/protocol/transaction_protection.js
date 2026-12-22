// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: transaction_protection.js
//
// ---------------------------------------------------------------------------
// TRANSACTION REPLAY PROTECTION ON /account-api (#2447).
//
// A throwaway realm, a person signed in as the static portal does, and
// then the registry's own doors plus the one api probe:
//
//   1. GET /account-api adds transaction on every row. It is null on an
//      existing operation and { type } on the two probes.
//   2. The probe without Iya-Transaction-ID is 400 transaction_required,
//      and the code is not in the body. The same header on GET
//      /account-api/me is still the undeclared-header 400.
//   3. Create, redeem, redeem again. The second is 409 transaction_replay.
//      A token from another sign-on session is 403 transaction_context.
//      The same identifier on the other probe is 403 transaction_type,
//      and the original operation can still redeem it.
//      Status of the first, after it finished, is COMPLETED.
//   4. Revoke, then redeem: transaction_revoked.
//   5. A token that holds only account:read may create, and is then
//      challenged for account:manage.
//   6. A real marked operation, the password change (#2491): it runs
//      without an identifier under warn and is audited, is
//      refused without one under on, runs once with one, refuses a replay,
//      and of eight concurrent submits of one identifier exactly one runs.
//   7. The same doors on /admin-api (#2447), as a Writer signed in to the
//      realm's console: create, the bare probe refused, the other probe
//      transaction_type, the redeem and its replay, status COMPLETED,
//      and revoke then redeem. Before it, the run's own
//      client-credentials token, which has no sign-on session: it creates
//      an identifier bound to itself (#2761), redeems it once, and is
//      refused the replay. sts_admin_api_operations.js's walk drives
//      a POST only from its example, and these carry none, so its
//      NOT_DRIVEN_HERE names this section.
//
// The portal's own runtime is held to sending identifiers by the
// in-process tests, so this job does not drive the browser. OWNED HERE
// (local: true).
// ---------------------------------------------------------------------------

const assert = require("assert");
const names = require("./random_username.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE. A hand run without one still
  // loads, and the line below says why the configuration is empty.
  appconfigProblem = e;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "transaction_protection",
  level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is " +
    "empty: " + appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(-10);
const portal = require("./portal_signin.js");
const consoleSignIn = require("./console_signin.js");
const ownPassword = require("./own_password");

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function codeFree(text) {
  log.debug("Entering codeFree().");
  log.debug("Leaving codeFree().");
  return !/STS-[A-Z0-9]+-\d{4}/.test(String(text || ""));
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
    // Not JSON. The caller reads raw.
    body = null;
  }
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, body: body, raw: raw, headers: r.headers };
}

function postJson(url, payload, headers) {
  log.debug("Entering postJson().");
  log.debug("Leaving postJson().");
  return send(url, { method: "POST",
    headers: Object.assign({ "Content-Type": "application/json" },
      headers || {}),
    body: JSON.stringify(payload || {}) });
}

async function ok(url, payload, what) {
  log.debug("Entering ok().");
  const r = await postJson(url, payload);
  assert.ok(r.status >= HttpStatus.OK && r
    .status < HttpStatus.MULTIPLE_CHOICES && r.body &&
    r.body.ok !== false,
    "POST " + url + " should have " + what + "; it answered " +
    r.status + " " + String(r.raw).slice(0, 400));
  log.debug("Leaving ok().");
  return r.body;
}

async function makeRealm(id) {
  log.debug("Entering makeRealm(). " + id);
  await ok(base + "/admin-api/realms/create", { id: id,
    domain: id + ".example.net", name: "Txn " + id }, "created " + id);
  log.debug("Leaving makeRealm().");
  return base + "/realm/" + id;
}

function realmSet(id, key, value) {
  log.debug("Entering realmSet().");
  log.debug("Leaving realmSet().");
  return ok(base + "/admin-api/realms/set", { id: id, key: key,
    value: String(value) }, "set " + key);
}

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

async function call(session, method, path, body, extra) {
  log.debug("Entering call().");
  const url = session.base + path;
  let answer = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    const headers = {
      authorization: "DPoP " + session.token,
      dpop: session.key.proof(method, url, session.token),
      accept: "application/json",
      "User-Agent": "iya-sts-transaction-protection"
    };
    Object.keys(extra || {}).forEach(function (name) {
      headers[name] = extra[name];
    });
    const init = { method: method, headers: headers };
    if (body !== undefined) {
      headers["content-type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    const r = await fetch(url, init);
    session.key.keepNonce(r);
    const text = await r.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in call(): " + ((e && e.message) || e));
      // Not JSON. Answered as its text.
      json = null;
    }
    answer = { status: r.status, json: json, text: text,
      headers: r.headers };
    const challenge = String(r.headers.get("www-authenticate") || "");
    if (!(r.status === HttpStatus.UNAUTHORIZED &&
          /use_dpop_nonce/.test(challenge))) {
      break;
    }
  }
  log.debug("Leaving call().");
  return answer;
}

function operation(index, id) {
  log.debug("Entering operation(). " + id);
  const ops = (index.json && index.json.operations) || [];
  let found = null;
  ops.forEach(function (op) {
    if (op.operationId === id) {
      found = op;
    }
  });
  log.debug("Leaving operation().");
  return found;
}

async function settle(session, handle) {
  log.debug("Entering settle().");
  let view = null;
  for (let i = 0; i < 20; i++) {
    view = await call(session, "POST", "/account-api/transactions/status",
      { statusHandle: handle });
    const outcome = view.json && view.json.outcome;
    if (view.status === HttpStatus.OK && outcome && outcome !== "PENDING") {
      break;
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 50);
    });
  }
  log.debug("Leaving settle().");
  return view;
}

async function test() {
  log.debug("Entering test().");
  const realm = "txn" + STAMP;
  const rb = await makeRealm(realm);
  await realmSet(realm, "risk.assessSignIns", false);
  const user = ("txn" + STAMP).slice(0, 30);
  const password = "Q7v#2mL9@xB4sZ";
  await ok(rb + "/admin-api/users/create", { username: user,
    invent: false, attributes: { cn: "Txn " + user, sn: user,
      givenName: "Txn", mail: user + "@example.test" },
    credential: "password", password: ownPassword.temporaryFor(password) },
    "created " + user);
  // THE PASSWORD IS THE PERSON'S OWN (#2160): a typed one is temporary in
  // product, so they choose it at the sign-in screen first
  // (`own_password.js`; in development it is simply set).
  await ownPassword.ownPassword(rb, user, password, function (one, value) {
    return postJson(rb + "/admin-api/users/set-password",
      { user: one, password: value });
  });
  const session = await portal.signInToThePortal(rb, user, log,
    { password: password });
  // ENFORCED FROM HERE (#2491): a new realm takes the stack's default,
  // which is warn in development, and checks 2 to 5 are about `on`. Set
  // after the sign-in, which is not what this job is about; section 6
  // sets warn and on itself.
  await realmSet(realm, "transactions.enforce", "on");

  const index = await portal.nobody(rb, "GET", "/account-api");
  const me = operation(index, "getMe");
  const probe = operation(index, "postTransactionsProbe");
  const nav = operation(index, "postTransactionsProbeNavigation");
  check("1a. the index lists getMe with transaction null", function () {
    assert.strictEqual(index.status, HttpStatus.OK);
    assert.ok(me && Object.prototype.hasOwnProperty.call(me,
      "transaction"), "getMe has no transaction member");
    assert.strictEqual(me.transaction, null);
  });
  check("1b. the api probe is marked api", function () {
    assert.deepStrictEqual(probe && probe.transaction, { type: "api" });
  });
  check("1c. the navigation probe is marked navigation", function () {
    assert.deepStrictEqual(nav && nav.transaction,
      { type: "navigation" });
  });

  const bare = await call(session, "POST",
    "/account-api/transactions/probe");
  check("2a. the probe without an identifier is 400", function () {
    assert.strictEqual(bare.status, HttpStatus.BAD_REQUEST, bare.text.slice(0,
      300));
    assert.strictEqual(bare.json && bare.json.error,
      "transaction_required");
    assert.ok(codeFree(bare.text), bare.text.slice(0, 300));
  });
  const odd = await call(session, "GET", "/account-api/me", undefined,
    { "Iya-Transaction-ID": "not-a-real-transaction-identifier-value" });
  check("2b. the same header on an unmarked read is undeclared",
    function () {
      assert.strictEqual(odd.status, HttpStatus.BAD_REQUEST, odd.text.slice(0,
        300));
      assert.ok(/iya-transaction-id/.test(String(odd.text)),
        odd.text.slice(0, 300));
      assert.ok(codeFree(odd.text), odd.text.slice(0, 300));
    });

  const created = await call(session, "POST", "/account-api/transactions",
    { operation: "postTransactionsProbe", type: "api" });
  check("3a. create returns the identifier once", function () {
    assert.strictEqual(created.status, HttpStatus.OK, created.text.slice(0,
      300));
    assert.ok(/^[A-Za-z0-9_-]{43}$/.test(created.json.transactionId),
      created.text.slice(0, 300));
    assert.ok(created.json.statusHandle);
  });
  const id = created.json.transactionId;
  const handle = created.json.statusHandle;
  const other = await portal.signInToThePortal(rb, user, log,
    { password: password });
  const foreign = await call(other, "POST",
    "/account-api/transactions/probe", undefined,
    { "Iya-Transaction-ID": id });
  check("3b. a token from another sign-on session is transaction_context",
    function () {
      assert.strictEqual(foreign.status, HttpStatus.FORBIDDEN, foreign.text
        .slice(0, 300));
      assert.strictEqual(foreign.json && foreign.json.error,
        "transaction_context");
      assert.ok(codeFree(foreign.text));
    });
  const otherOp = await call(session, "POST",
    "/account-api/transactions/probe-navigation", undefined,
    { "Iya-Transaction-ID": id });
  check("3c. another operation is transaction_type and stays issued",
    function () {
      assert.strictEqual(otherOp.status, HttpStatus.FORBIDDEN, otherOp.text
        .slice(0, 300));
      assert.strictEqual(otherOp.json && otherOp.json.error,
        "transaction_type");
      assert.ok(codeFree(otherOp.text));
    });
  const won = await call(session, "POST",
    "/account-api/transactions/probe", undefined,
    { "Iya-Transaction-ID": id });
  check("3d. the probe redeems it and returns a redemption id",
    function () {
      assert.strictEqual(won.status, HttpStatus.OK, won.text.slice(0, 300));
      assert.strictEqual(won.json && won.json.ok, true);
      assert.ok(won.headers.get("iya-redemption-id"),
        "no Iya-Redemption-ID");
    });
  const again = await call(session, "POST",
    "/account-api/transactions/probe", undefined,
    { "Iya-Transaction-ID": id });
  check("3e. the same identifier again is transaction_replay",
    function () {
      assert.strictEqual(again.status, HttpStatus.CONFLICT, again.text.slice(0,
        300));
      assert.strictEqual(again.json && again.json.error,
        "transaction_replay");
      assert.ok(codeFree(again.text));
    });
  const done = await settle(session, handle);
  check("3f. status of the finished redeem is COMPLETED", function () {
    assert.strictEqual(done.status, HttpStatus.OK, done.text.slice(0, 300));
    assert.strictEqual(done.json.redemption, "REDEEMED");
    assert.strictEqual(done.json.outcome, "COMPLETED");
    assert.ok(codeFree(done.text));
  });

  const second = await call(session, "POST", "/account-api/transactions",
    { operation: "postTransactionsProbe", type: "api" });
  const pulled = await call(session, "POST",
    "/account-api/transactions/revoke",
    { statusHandle: second.json.statusHandle });
  const dead = await call(session, "POST",
    "/account-api/transactions/probe", undefined,
    { "Iya-Transaction-ID": second.json.transactionId });
  check("4. revoke, then redeem, is transaction_revoked", function () {
    assert.strictEqual(second.status, HttpStatus.OK, second.text.slice(0, 200));
    assert.strictEqual(pulled.status, HttpStatus.OK, pulled.text.slice(0, 200));
    assert.strictEqual(dead.status, HttpStatus.BAD_REQUEST, dead.text.slice(0,
      300));
    assert.strictEqual(dead.json && dead.json.error,
      "transaction_revoked");
    assert.ok(codeFree(dead.text));
  });

  const reader = await portal.signInToThePortal(rb, user, log, {
    password: password, scope: "openid account:read" });
  const challenged = await call(reader, "POST",
    "/account-api/transactions",
    { operation: "postTransactionsProbe", type: "api" });
  check("5. account:read may ask, and is challenged for account:manage",
    function () {
      assert.strictEqual(challenged.status, HttpStatus.FORBIDDEN,
        challenged.text.slice(0, 300));
      assert.strictEqual(challenged.json && challenged.json.error,
        "insufficient_scope");
      const www = String(challenged.headers.get("www-authenticate") ||
        "");
      assert.ok(/scope="account:manage"/.test(www), www);
      assert.ok(codeFree(challenged.text));
    });
  await checkTheMarkedOperation(rb, realm, session, password);
  await checkTheManagementApi(rb, realm);
  log.debug("Leaving test().");
}

// 6. A REAL MARKED OPERATION (#2491): the portal's password change. Under
// `warn` — what an upgraded store keeps, set here because product's
// default is `on` and the stack's is the launcher's choice — a call
// without an identifier still runs and is audited;
// under `on` it is refused; with an identifier it runs once, a second use
// is a replay, and of a double submit exactly one runs.
async function checkTheMarkedOperation(rb, realm, session, password) {
  log.debug("Entering checkTheMarkedOperation().");
  const index = await portal.nobody(rb, "GET", "/account-api");
  const change = operation(index, "changePassword");
  check("6a. the index marks changePassword", function () {
    assert.deepStrictEqual(change && change.transaction, { type: "api" });
  });
  const p2 = "Z8k#4nR1@vC6tW";
  const p3 = "M3q#8hD5@yF2pL";
  const p4 = "R6w#1jT7@bN9xK";
  await realmSet(realm, "transactions.enforce", "warn");
  const warned = await call(session, "POST", "/account-api/password",
    { current: password, next: p2, confirm: p2 });
  check("6b. warn: without an identifier it still runs",
    function () {
      assert.strictEqual(warned.status, HttpStatus.OK, warned.text.slice(0,
        300));
    });
  const audit = await send(rb + "/admin-api/audit?action=" +
    "transaction.missing&per=50");
  check("6c. and the audit log records transaction.missing", function () {
    const events = (audit.body && (audit.body.events || audit.body.rows)) ||
      [];
    assert.ok(events.length >= 1, String(audit.raw).slice(0, 400));
  });
  await realmSet(realm, "transactions.enforce", "on");
  const refused = await call(session, "POST", "/account-api/password",
    { current: p2, next: p3, confirm: p3 });
  check("6d. on: without an identifier it is refused", function () {
    assert.strictEqual(refused.status, HttpStatus.BAD_REQUEST, refused.text
      .slice(0, 300));
    assert.strictEqual(refused.json && refused.json.error,
      "transaction_required");
    assert.ok(codeFree(refused.text));
  });
  const made = await call(session, "POST", "/account-api/transactions",
    { operation: "changePassword", type: "api" });
  const id = made.json && made.json.transactionId;
  const first = await call(session, "POST", "/account-api/password",
    { current: p2, next: p3, confirm: p3 }, { "Iya-Transaction-ID": id });
  check("6e. with an identifier it runs", function () {
    assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 300));
    assert.strictEqual(first.status, HttpStatus.OK, first.text.slice(0, 300));
  });
  const replay = await call(session, "POST", "/account-api/password",
    { current: p3, next: p4, confirm: p4 }, { "Iya-Transaction-ID": id });
  check("6f. the same identifier again is transaction_replay", function () {
    assert.strictEqual(replay.status, HttpStatus.CONFLICT, replay.text.slice(0,
      300));
    assert.strictEqual(replay.json && replay.json.error,
      "transaction_replay");
    assert.ok(codeFree(replay.text));
  });
  // A DOUBLE SUBMIT: eight presentations of one identifier at once. Each
  // carries its own DPoP proof (a proof is single-use too), so the
  // registry, and only the registry, decides which runs.
  const raced = await call(session, "POST", "/account-api/transactions",
    { operation: "changePassword", type: "api" });
  const racedId = raced.json && raced.json.transactionId;
  const answers = await Promise.all([0, 1, 2, 3, 4, 5, 6, 7].map(
    function () {
      return call(session, "POST", "/account-api/password",
        { current: p3, next: p4, confirm: p4 },
        { "Iya-Transaction-ID": racedId });
    }));
  check("6g. of eight concurrent submits exactly one runs", function () {
    const ran = answers.filter(function (one) {
      return one.status === HttpStatus.OK;
    }).length;
    const replays = answers.filter(function (one) {
      return one.status === HttpStatus.CONFLICT && one.json &&
        one.json.error === "transaction_replay";
    }).length;
    assert.strictEqual(ran, 1, answers.map(function (one) {
      return one.status;
    }).join(","));
    assert.strictEqual(replays, 7);
  });
  await realmSet(realm, "transactions.enforce", "warn");
  log.debug("Leaving checkTheMarkedOperation().");
}

// 7. THE MANAGEMENT API'S DOORS (#2447), as a PERSON at the realm's
// console. An identifier is bound to the sign-on session of the token that
// asked for it (#2491). The run's own management token is a
// client-credentials token with no session; since #2761 a PROGRAM's
// identifier is bound to its token instead, and redeems once, for its own
// operation — the first checks below. A Writer is signed in to this realm's
// console the way sts_admin_api_gate.js signs its writers in, BEFORE `on` is
// set: that sign-in grants a console role and sets a password through the
// run's token, which are marked acts and would each need an identifier.
async function checkTheManagementApi(rb, realm) {
  log.debug("Entering checkTheManagementApi().");
  const program = await postJson(rb + "/admin-api/transactions",
    { operation: "postAdminTransactionsProbe", type: "api" });
  check("7a0. a program's token, with no sign-on session, can create",
    function () {
      assert.strictEqual(program.status, HttpStatus.OK, String(program.raw)
        .slice(0, 300));
      assert.ok(/^[A-Za-z0-9_-]{43}$/.test(program.body.transactionId),
        String(program.raw).slice(0, 300));
    });
  const programId = { "Iya-Transaction-ID": program.body.transactionId };
  const programWon = await postJson(rb + "/admin-api/transactions/probe", {},
                                    programId);
  const programAgain = await postJson(rb + "/admin-api/transactions/probe",
                                      {}, programId);
  check("7a1. that token redeems it once, and again is transaction_replay",
    function () {
      assert.strictEqual(programWon.status, HttpStatus.OK,
        String(programWon.raw).slice(0, 300));
      assert.strictEqual(programAgain.status, HttpStatus.CONFLICT,
        String(programAgain.raw).slice(0, 300));
      assert.strictEqual(programAgain.body && programAgain.body.error,
        "transaction_replay");
      assert.ok(codeFree(programAgain.raw));
    });
  const writer = await consoleSignIn.signInToTheConsole(rb,
    names.usernameFor("txnadmin"), log, { grant: "write" });
  await realmSet(realm, "transactions.enforce", "on");
  const admin = async function (path, body, headers) {
    log.debug("Entering admin(). path=" + path);
    // An empty object when there is no body, as postJson() sent one.
    const r = await writer.api("POST", rb + "/admin-api" + path,
                               body === undefined ? {} : body, headers);
    log.debug("Leaving admin().");
    return { status: r.status, body: r.json || {}, raw: r.text };
  };
  const created = await admin("/transactions",
    { operation: "postAdminTransactionsProbe", type: "api" });
  check("7a. /admin-api create returns the identifier once", function () {
    assert.strictEqual(created.status, HttpStatus.OK, String(created.raw)
      .slice(0, 300));
    assert.ok(/^[A-Za-z0-9_-]{43}$/.test(created.body.transactionId),
      String(created.raw).slice(0, 300));
    assert.ok(created.body.statusHandle);
  });
  const id = created.body.transactionId;
  const bare = await admin("/transactions/probe");
  check("7b. the /admin-api probe without an identifier is 400",
    function () {
      assert.strictEqual(bare.status, HttpStatus.BAD_REQUEST, String(bare.raw)
        .slice(0, 300));
      assert.strictEqual(bare.body && bare.body.error,
        "transaction_required");
      assert.ok(codeFree(bare.raw), String(bare.raw).slice(0, 300));
    });
  const otherOp = await admin("/transactions/probe-navigation", undefined,
    { "Iya-Transaction-ID": id });
  check("7c. the navigation probe is transaction_type", function () {
    assert.strictEqual(otherOp.status, HttpStatus.FORBIDDEN,
      String(otherOp.raw).slice(0, 300));
    assert.strictEqual(otherOp.body && otherOp.body.error,
      "transaction_type");
  });
  const won = await admin("/transactions/probe", undefined,
    { "Iya-Transaction-ID": id });
  const again = await admin("/transactions/probe", undefined,
    { "Iya-Transaction-ID": id });
  check("7d. the probe redeems it once, and again is transaction_replay",
    function () {
      assert.strictEqual(won.status, HttpStatus.OK, String(won.raw).slice(0,
        300));
      assert.strictEqual(won.body && won.body.ok, true);
      assert.strictEqual(again.status, HttpStatus.CONFLICT, String(again.raw)
        .slice(0, 300));
      assert.strictEqual(again.body && again.body.error,
        "transaction_replay");
      assert.ok(codeFree(again.raw));
    });
  let view = null;
  for (let i = 0; i < 20; i++) {
    view = await admin("/transactions/status",
      { statusHandle: created.body.statusHandle });
    const outcome = view.body && view.body.outcome;
    if (view.status === HttpStatus.OK && outcome && outcome !== "PENDING") {
      break;
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 50);
    });
  }
  check("7e. /admin-api status of the finished redeem is COMPLETED",
    function () {
      assert.strictEqual(view.status, HttpStatus.OK, String(view.raw).slice(0,
        300));
      assert.strictEqual(view.body.redemption, "REDEEMED");
      assert.strictEqual(view.body.outcome, "COMPLETED");
      assert.ok(codeFree(view.raw));
    });
  const second = await admin("/transactions",
    { operation: "postAdminTransactionsProbe", type: "api" });
  const pulled = await admin("/transactions/revoke",
    { statusHandle: second.body && second.body.statusHandle });
  const dead = await admin("/transactions/probe", undefined,
    { "Iya-Transaction-ID": second.body && second.body.transactionId });
  check("7f. /admin-api revoke, then redeem, is transaction_revoked",
    function () {
      assert.strictEqual(second.status, HttpStatus.OK, String(second.raw)
        .slice(0, 200));
      assert.strictEqual(pulled.status, HttpStatus.OK, String(pulled.raw)
        .slice(0, 200));
      assert.strictEqual(dead.status, HttpStatus.BAD_REQUEST, String(dead.raw)
        .slice(0, 300));
      assert.strictEqual(dead.body && dead.body.error,
        "transaction_revoked");
      assert.ok(codeFree(dead.raw));
    });
  await realmSet(realm, "transactions.enforce", "warn");
  log.debug("Leaving checkTheManagementApi().");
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
    // A removal that fails does not hide the test's own verdict.
    log.info("could not remove the realms: " + e.message);
  }
  if (failure) {
    log.error("FAILED after " + checks + " check(s): " +
      (failure.stack || failure));
    log.debug("Leaving main(). Failed.");
    process.exit(1);
  }
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving main().");
}

main();
