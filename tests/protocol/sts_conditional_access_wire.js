// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_conditional_access_wire.js
//
// ===========================================================================
// CONDITIONAL ACCESS, OVER THE WIRE (#1396, D12 of #444).
//
// `tests/conditional_access.js` and `tests/conditional_access_doors.js` hold
// the document, the compiled rules and the doors in process. This job asks a
// running service the same, with nothing but HTTP, in a development realm of
// its own:
//
//   O. THE OPERATIONS: Save, Get, Import (whole or not at all), Export,
//      Simulate (nothing recorded), History, Clear and Remove, and each
//      refusal's code.
//   D. THE DOOR: a document that denies one application refuses its token
//      request, and no other application's. A document that only reports
//      refuses nothing and is in the history. With conditionalAccess.enabled
//      off nothing is asked.
//   R. THE RESTRICTION: a permit that restricts the token caps the lifetime
//      and the scopes of what is issued.
//
// OWNED HERE (local: true): the operations are this service's own.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_conditional_access_wire");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;

const S = K.STAMP.slice(-7).toLowerCase();
const LEDGER = "caw-ledger-" + S;
const OTHER = "caw-other-" + S;
const PERSON = "caw-ann-" + S;
const PASSWORD = "Caw-" + K.rand(12) + "-Aa1!";
const SECRET = "caw-secret-" + K.rand(12);
const LIFETIME_S = 45;
let realm = null;

function api(path) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return K.rb(realm) + "/admin-api" + path;
}

async function act(action, body) {
  log.debug("Entering act(). " + action);
  const r = await K.send(api("/conditional-access/" + action),
                         { json: body || {} });
  log.debug("Leaving act(). " + r.status);
  return r;
}

async function held() {
  log.debug("Entering held().");
  const r = await K.send(api("/conditional-access"));
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving held().");
  return r.json.policies.map(function (one) {
    return one.id;
  }).sort();
}

function policy(id, more) {
  log.debug("Entering policy(). " + id);
  log.debug("Leaving policy().");
  return Object.assign({ id: id, name: id, effect: "deny",
                         assignments: { applications: [LEDGER] },
                         actions: [{ type: "deny" }] }, more || {});
}

async function token(client) {
  log.debug("Entering token(). " + client);
  const r = await K.send(K.rb(realm) + "/oauth2/token", { form: {
    grant_type: "password", client_id: client, client_secret: SECRET,
    username: PERSON, password: PASSWORD, scope: "openid email" } });
  log.debug("Leaving token(). " + r.status);
  return r;
}

function lifeOf(jwt) {
  log.debug("Entering lifeOf().");
  const claims = K.decode(jwt).payload;
  log.debug("Leaving lifeOf().");
  return claims.exp - claims.iat;
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("condacc", "development",
                        { "conditionalAccess.enabled": true });
  for (const id of [LEDGER, OTHER]) {
    await K.ok(api("/applications/create"), { identifier: id, name: id,
      kind: "oauth2-client", protocols: ["oauth2"],
      fields: { oauthClientId: [id], oauthClientSecret: SECRET,
                oauthTokenEndpointAuthMethod: "client_secret_post" } },
      "created " + id);
  }
  await K.ok(api("/users/create"), { username: PERSON, invent: false,
    password: PASSWORD,
    attributes: { cn: PERSON, sn: "Access", givenName: "Ann",
                  mail: PERSON + "@condacc.test" } }, "created " + PERSON);
  log.debug("Leaving setUp().");
}

async function operations() {
  log.debug("Entering operations().");
  log.info("=== O. the operations ===");
  const saved = await act("save", { policy: policy("one") });
  const listed = await held();
  check("O1. a saved document is listed", function () {
    assert.strictEqual(saved.status, HttpStatus.OK, K.shown(saved));
    assert.deepStrictEqual(listed, ["one"]);
  });
  const before = await K.codeCount(realm, "STS-CA-0001");
  const bad = await act("save", { policy: { id: "Not One" } });
  const refused = await K.codeAfter(realm, "STS-CA-0001", before);
  check("O2. a document that is not one is refused with every reason " +
        "(STS-CA-0001), and the code is not sent", function () {
    assert.strictEqual(bad.status, HttpStatus.BAD_REQUEST, K.shown(bad));
    assert.deepStrictEqual(Object.keys(bad.json).sort(), ["errors", "ok"]);
    assert.ok(bad.json.errors.length > 1, K.shown(bad));
    assert.ok(bad.text.indexOf("STS-") < 0, K.shown(bad));
    assert.ok(refused > before, "no STS-CA-0001 row");
  });
  const half = await act("import", { version: 1, replace: true, policies: [
    policy("two"), policy("three", { mode: "sometimes" })] });
  const kept = await held();
  const whole = await act("import", { version: 1, replace: true, policies: [
    policy("two"), policy("three")] });
  const replaced = await held();
  check("O3. an import is whole or not at all", function () {
    assert.strictEqual(half.status, HttpStatus.BAD_REQUEST, K.shown(half));
    assert.deepStrictEqual(kept, ["one"]);
    assert.strictEqual(whole.status, HttpStatus.OK, K.shown(whole));
    assert.deepStrictEqual(replaced, ["three", "two"]);
  });
  const set = await act("export");
  check("O4. an export carries every document", function () {
    assert.strictEqual(set.status, HttpStatus.OK, K.shown(set));
    ["two", "three"].forEach(function (id) {
      assert.ok(set.text.indexOf('"' + id + '"') >= 0, K.shown(set));
    });
  });
  const wouldBe = await act("simulate", { context: {
    subject: { username: PERSON, kind: "user", authenticated: true },
    application: { id: LEDGER } } });
  const history = await act("history");
  check("O5. a simulation decides, names what matched, and is not in the " +
        "history", function () {
    assert.strictEqual(wouldBe.status, HttpStatus.OK, K.shown(wouldBe));
    assert.strictEqual(wouldBe.json.hypothetical, true);
    assert.strictEqual(wouldBe.json.decision, "deny", K.shown(wouldBe));
    assert.deepStrictEqual(wouldBe.json.matched.slice().sort(),
                           ["three", "two"]);
    assert.deepStrictEqual(history.json.history, [], K.shown(history));
  });
  const nobody = await act("clear", { username: "caw-nobody-" + S });
  const somebody = await act("clear", { username: PERSON });
  check("O6. a person is cleared, and nobody is refused", function () {
    assert.strictEqual(nobody.status, HttpStatus.BAD_REQUEST,
                       K.shown(nobody));
    assert.strictEqual(somebody.status, HttpStatus.OK, K.shown(somebody));
  });
  for (const id of ["two", "three"]) {
    await act("remove", { id: id });
  }
  const left = await held();
  check("O7. a removed document is gone", function () {
    assert.deepStrictEqual(left, []);
  });
  log.debug("Leaving operations().");
}

async function doors() {
  log.debug("Entering doors().");
  log.info("=== D. the door ===");
  const free = await token(LEDGER);
  await act("save", { policy: policy("watch", { mode: "report-only" }) });
  const watched = await token(LEDGER);
  const seen = await act("history");
  check("D1. a document that only reports refuses nothing, and is in the " +
        "history", function () {
    assert.strictEqual(free.status, HttpStatus.OK, K.shown(free));
    assert.strictEqual(watched.status, HttpStatus.OK, K.shown(watched));
    assert.ok(seen.json.history.length > 0, K.shown(seen));
    assert.strictEqual(seen.json.history[0].subject, PERSON);
  });
  await act("remove", { id: "watch" });
  await act("save", { policy: policy("deny") });
  const denied = await token(LEDGER);
  const other = await token(OTHER);
  check("D2. a document that denies one application refuses it and no " +
        "other", function () {
    assert.strictEqual(denied.status, HttpStatus.BAD_REQUEST,
                       K.shown(denied));
    assert.strictEqual(denied.json.error, "access_denied", K.shown(denied));
    assert.ok(denied.text.indexOf("STS-") < 0, K.shown(denied));
    assert.strictEqual(other.status, HttpStatus.OK, K.shown(other));
  });
  await K.set(realm, "conditionalAccess.enabled", false);
  const off = await token(LEDGER);
  await K.set(realm, "conditionalAccess.enabled", true);
  const on = await token(LEDGER);
  check("D3. switched off it is not asked, and switched on it is",
        function () {
    assert.strictEqual(off.status, HttpStatus.OK, K.shown(off));
    assert.strictEqual(on.status, HttpStatus.BAD_REQUEST, K.shown(on));
  });
  await act("remove", { id: "deny" });
  log.debug("Leaving doors().");
}

async function restrictions() {
  log.debug("Entering restrictions().");
  log.info("=== R. the restriction ===");
  const saved = await act("save", { policy: policy("cap", {
    effect: "permit",
    actions: [{ type: "restrict-token", maxLifetimeSeconds: LIFETIME_S,
                scopes: ["openid"] }] }) });
  const capped = await token(LEDGER);
  const other = await token(OTHER);
  check("R1. the access token and the ID Token live no longer, and the " +
        "access token carries no other scope", function () {
    assert.strictEqual(saved.status, HttpStatus.OK, K.shown(saved));
    assert.strictEqual(capped.status, HttpStatus.OK, K.shown(capped));
    assert.strictEqual(capped.json.expires_in, LIFETIME_S);
    assert.strictEqual(lifeOf(capped.json.access_token), LIFETIME_S);
    assert.ok(lifeOf(capped.json.id_token) <= LIFETIME_S);
    assert.strictEqual(K.decode(capped.json.access_token).payload.scope,
                       "openid");
  });
  check("R2. another application's are its own", function () {
    assert.strictEqual(other.status, HttpStatus.OK, K.shown(other));
    assert.ok(lifeOf(other.json.access_token) > LIFETIME_S);
  });
  await act("remove", { id: "cap" });
  log.debug("Leaving restrictions().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  await operations();
  await doors();
  await restrictions();
  log.debug("Leaving test().");
}

K.main(test, 12);
