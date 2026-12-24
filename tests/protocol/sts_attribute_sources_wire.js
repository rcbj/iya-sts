// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_attribute_sources_wire.js
//
// ===========================================================================
// WHAT AN ATTRIBUTE SOURCE DECIDES, OVER THE WIRE (#94, D12 of #444).
//
// `tests/attribute_sources.js` holds these decisions in process, with the
// database stubbed. This job asks them of a running service with a real
// database behind it, in a development realm of its own:
//
//   A. a definition's refusals, each by its code
//   T. what a column of each kind reads as, and a key that is SQL text
//      (each dialect that has a URL)
//   B. a sign-in writes the row; a NULL column removes the attribute
//   C. a source that cannot be read: kept, reported on its status, and
//      refused where it says refuse; a slow one holds nobody else
//   D. a `once` source reads a person the first time only
//   E. the scheduled refresh pages through the people
//   F. test-source writes nothing; removing a source keeps what it wrote
//   G. the CA chain as the list shows it, and one that is not a certificate
//
// Skipped, saying why, where no database is supplied (an AWS target,
// ./run-coverage.sh): B to G need PostgreSQL, T takes either.
//
// OWNED HERE (local: true): the operations are this service's own.
// ===========================================================================

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const K = require("./oauth_wire_kit.js").kit("sts_attribute_sources_wire");
const outboundCa = require("./outbound_test_ca.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;

const PG_URL = String(process.env.STS_TEST_ATTRIBUTE_DB_URL || "");
const PG_CA = String(process.env.STS_TEST_PERSISTENCE_DB_CA || "");
const MY_URL = String(process.env.STS_TEST_ATTRIBUTE_MYSQL_URL || "");
const MY_CA = String(process.env.STS_TEST_ATTRIBUTE_MYSQL_CA || "");
const S = K.rand(5);
const DB = "attrwire_" + S;
const READER = DB + "_r";
const DB_PASSWORD = "Db" + K.rand(16);
const CLIENT = "aw-rp-" + S;
const SECRET = "aw-" + K.rand(12);
const REDIRECT = "https://rp.attrwire.example.test/cb";
const PASSWORD = "Aw-" + K.rand(12) + "-Aa1!";
const ANN = "aw-ann-" + S;
const BEN = "aw-ben-" + S;
const CAT = "aw-cat-" + S;
let realm = null;
let passwordFile = "";

function pemAt(where) {
  log.debug("Entering pemAt().");
  const files = fs.statSync(where).isDirectory()
    ? fs.readdirSync(where).filter(function (name) {
      return /\.(crt|pem)$/.test(name);
    }).map(function (name) {
      return path.join(where, name);
    })
    : [where];
  log.debug("Leaving pemAt(). " + files.length);
  return files.map(function (file) {
    return fs.readFileSync(file, "utf8");
  }).join("\n");
}

// Runs statements as the database's administrator, over verified TLS. The
// names and passwords in them are this job's own letters and digits.
async function pg(database, statements) {
  log.debug("Entering pg().");
  const url = new URL(PG_URL);
  if (database) {
    url.pathname = "/" + database;
  }
  const client = require("../../persistence/knex_store").openConnection({
    connectionString: url.toString(),
    ssl: { ca: pemAt(PG_CA), servername: url.hostname } });
  await client.connect();
  try {
    for (const one of statements) {
      await client.query(one);
    }
  } finally {
    await client.end();
  }
  log.debug("Leaving pg().");
}

async function my(statements) {
  log.debug("Entering my().");
  const url = new URL(MY_URL);
  const client = await require("mysql2/promise").createConnection({
    host: url.hostname, port: Number(url.port) || 3306,
    user: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
    ssl: { ca: pemAt(MY_CA), servername: url.hostname } });
  try {
    for (const one of statements) {
      await client.query(one);
    }
  } finally {
    await client.end();
  }
  log.debug("Leaving my().");
}

function api(where) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return K.rb(realm) + "/admin-api" + where;
}

async function act(action, body) {
  log.debug("Entering act(). " + action);
  const r = await K.send(api("/attribute-sources/" + action),
                         { json: body || {} });
  log.debug("Leaving act(). " + r.status);
  return r;
}

async function done(action, body) {
  log.debug("Entering done(). " + action);
  const r = await act(action, body);
  assert.strictEqual(r.status, HttpStatus.OK, action + ": " + K.shown(r));
  log.debug("Leaving done().");
  return r.json;
}

function source(id, more) {
  log.debug("Entering source(). " + id);
  const url = PG_URL ? new URL(PG_URL) : null;
  log.debug("Leaving source().");
  return Object.assign({ id: id, dialect: "postgres",
    host: url ? url.hostname : "db.example.com",
    port: url ? Number(url.port) || 5432 : 5432,
    database: DB, user: READER, passwordProvider: "file",
    passwordRef: passwordFile || "/nowhere/password",
    caCertificates: url && PG_CA ? pemAt(PG_CA) : "",
    table: "people", keyColumn: "login", keyAttribute: "uid",
    columns: { cost_center: "departmentNumber" }, refresh: ["sign-in"] },
    more || {});
}

async function listed(id) {
  log.debug("Entering listed(). " + id);
  const r = await K.send(api("/attribute-sources?per=100"));
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  assert.ok(r.text.indexOf(DB_PASSWORD) < 0, "the list holds a password");
  log.debug("Leaving listed().");
  return r.json.sources.filter(function (one) {
    return one.id === id;
  })[0] || null;
}

// A person's values of one attribute, as the console's editor shows them.
async function values(who, attribute) {
  log.debug("Entering values(). " + attribute);
  const r = await K.send(api("/users?user=" + encodeURIComponent(who)));
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  const row = ((r.json.attributeEditor &&
                r.json.attributeEditor.attributes) || [])
    .filter(function (one) {
      return one.name === attribute;
    })[0];
  log.debug("Leaving values().");
  return (row && row.values) || [];
}

async function signIn(who) {
  log.debug("Entering signIn(). " + who);
  const b = K.browser();
  const first = await b.go(K.rb(realm) + "/oauth2/authorize?" +
    new URLSearchParams({ response_type: "code", client_id: CLIENT,
      redirect_uri: REDIRECT, scope: "openid", state: "s" + K.rand(4),
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256" }).toString());
  const r = await K.signIn(realm, b, first, who, PASSWORD);
  const answer = K.answerAt(r, REDIRECT);
  assert.ok(answer, "the sign-in should reach the client; it answered " +
            r.status + " " + r.location);
  log.debug("Leaving signIn().");
  return answer;
}

async function refused(what, code, action, body, words) {
  log.debug("Entering refused(). " + what);
  const got = await K.coded(realm, code, function () {
    return act(action, body);
  });
  check(what + " is refused (" + code + "), and the code is not sent",
        function () {
    const r = got.answer;
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, K.shown(r));
    assert.strictEqual(r.json.ok, false);
    assert.ok(words.test((r.json.errors || []).join(" ")), K.shown(r));
    assert.ok(r.text.indexOf("STS-") < 0, K.shown(r));
    assert.ok(got.rose > 0, "no " + code + " row");
  });
  log.debug("Leaving refused().");
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("attrwire", "development");
  await K.app(realm, CLIENT, { oauthClientId: [CLIENT],
    oauthClientSecret: SECRET, oauthRedirectUri: [REDIRECT],
    oauthTokenEndpointAuthMethod: "client_secret_post",
    oauthGrantType: ["authorization_code"], oauthResponseType: ["code"],
    oauthAllowedScope: ["openid"] });
  for (const who of [ANN, BEN, CAT]) {
    await K.ok(api("/users/create"), { username: who, invent: false,
      password: PASSWORD, attributes: { cn: who, sn: "Wire",
        givenName: "Attr", mail: who + "@attrwire.test" } },
      "created " + who);
  }
  if (PG_URL) {
    await pg("", ["CREATE DATABASE " + DB,
      "CREATE ROLE " + READER + " LOGIN PASSWORD '" + DB_PASSWORD + "'"]);
    await pg(DB, [
      "CREATE TABLE people (login text PRIMARY KEY, cost_center text, " +
        "grade text, badge text, room text)",
      "INSERT INTO people VALUES ('" + ANN + "', 'CC-1', 'G1', 'B-1', 'R1')",
      "INSERT INTO people VALUES ('" + BEN + "', 'CC-2', NULL, 'B-2', 'R2')",
      "INSERT INTO people VALUES ('" + CAT + "', 'CC-3', 'G3', 'B-3', 'R3')",
      // A row that takes ten seconds to read.
      "CREATE VIEW slow AS SELECT login, room || pg_sleep(10)::text " +
        "AS room FROM people",
      "CREATE TABLE kinds (login text, a_int int, a_big bigint, " +
        "a_num numeric(8,3), a_bool boolean, a_date date, " +
        "a_time timestamptz, a_list text[], a_none text)",
      "INSERT INTO kinds VALUES ('" + ANN + "', 42, 9007199254740993, " +
        "12.500, true, '2026-03-04', '2026-03-04T05:06:07Z', " +
        "'{one,two}', NULL)",
      "INSERT INTO kinds (login) VALUES ('twice'), ('twice')",
      "GRANT SELECT ON people, slow, kinds TO " + READER]);
  }
  if (MY_URL) {
    await my(["CREATE DATABASE " + DB,
      "CREATE TABLE " + DB + ".kinds (login varchar(255), a_int int, " +
        "a_num decimal(8,3), a_none varchar(9))",
      "INSERT INTO " + DB + ".kinds VALUES ('" + ANN + "', 42, 12.500, " +
        "NULL)",
      "INSERT INTO " + DB + ".kinds (login) VALUES ('twice'), ('twice')",
      "CREATE USER '" + READER + "'@'%' IDENTIFIED VIA " +
        "mysql_native_password USING PASSWORD('" + DB_PASSWORD + "')",
      "GRANT SELECT ON " + DB + ".kinds TO '" + READER + "'@'%'"]);
  }
  log.debug("Leaving setUp().");
}

async function tearDown() {
  log.debug("Entering tearDown().");
  if (passwordFile) {
    fs.rmSync(passwordFile, { force: true });
  }
  // The realm stands, as every realm job's does; its sources do not, so the
  // scheduler does not go on dialling a database that is gone.
  if (realm) {
    const r = await K.send(api("/attribute-sources?per=100"));
    for (const one of (r.json && r.json.sources) || []) {
      await act("remove-source", { id: one.id });
    }
  }
  try {
    if (PG_URL) {
      await pg("", ["DROP DATABASE IF EXISTS " + DB + " WITH (FORCE)",
                    "DROP ROLE IF EXISTS " + READER]);
    }
    if (MY_URL) {
      await my(["DROP USER IF EXISTS '" + READER + "'@'%'",
                "DROP DATABASE IF EXISTS " + DB]);
    }
  } catch (e) {
    log.debug("Caught in tearDown(): " + ((e && e.message) || e));
    // Named for this run, and in no volume: left behind it harms nothing.
    log.warn("the test database could not be dropped: " + e.message);
  }
  log.debug("Leaving tearDown().");
}

async function definitions() {
  log.debug("Entering definitions().");
  log.info("=== A. what a definition may not say ===");
  const cases = [
    ["mail", { columns: { email: "mail" } }, "STS-ATTR-0008", /mail/],
    ["a credential", { columns: { x: "stsTotpCredential" } },
     "STS-ATTR-0008", /stsTotpCredential/],
    ["group membership", { columns: { g: "memberOf" } }, "STS-ATTR-0008",
     /memberOf/],
    ["a table that is not a name", { table: "people; drop table x" },
     "STS-ATTR-0005", /people; drop/],
    ["a kind of database nobody reads", { dialect: "mssql" },
     "STS-API-0009", /postgres|dialect/],
    ["one attribute from two columns",
     { columns: { a: "departmentNumber", b: "departmentnumber" } },
     "STS-ATTR-0005",
     /one source writes an attribute from one column/],
    ["an interval under a minute", { scheduleS: 59 }, "STS-API-0009",
     /60/],
    ["a time-out of a minute", { timeoutMs: 60000 }, "STS-API-0009",
     /30000/]
  ];
  for (const one of cases) {
    await refused("A. " + one[0], one[2], "add-source",
                  source("bad", one[1]), one[3]);
  }
  await K.set(realm, "attributeSources.hostPatterns", "*.internal.example");
  await refused("A. a host the realm's patterns do not allow",
                "STS-ATTR-0010", "add-source", source("bad"), /host/i);
  await K.unset(realm, "attributeSources.hostPatterns");
  const none = await listed("bad");
  check("A. none of them was stored", function () {
    assert.strictEqual(none, null);
  });
  log.debug("Leaving definitions().");
}

async function kinds(label, more, expected) {
  log.debug("Entering kinds(). " + label);
  log.info("=== T. " + label + ": what a column reads as ===");
  const columns = {};
  // Eight attributes a source may write; which is which does not matter.
  const targets = ["departmentNumber", "employeeType", "employeeNumber",
                   "roomNumber", "title", "l", "st", "street"];
  Object.keys(expected).forEach(function (name, at) {
    columns[name] = targets[at];
  });
  await done("add-source", source("kinds", Object.assign({
    table: "kinds", columns: columns, refresh: ["on-demand"] }, more)));
  const read = await done("test-source", { id: "kinds", username: ANN });
  check("T. " + label + ": every column as text, a list as its values, a " +
        "NULL as none", function () {
    assert.strictEqual(read.found, true, JSON.stringify(read));
    assert.deepStrictEqual(read.row, expected);
  });
  const sly = await done("test-source", { id: "kinds",
                                          key: "x' OR '1'='1" });
  check("T. " + label + ": a key is a value and never SQL", function () {
    assert.strictEqual(sly.found, false, JSON.stringify(sly));
  });
  const twice = await act("test-source", { id: "kinds", key: "twice" });
  check("T. " + label + ": a key that two rows have names nobody",
        function () {
    assert.strictEqual(twice.status, HttpStatus.BAD_REQUEST,
                       K.shown(twice));
    assert.ok(/more than one row/.test((twice.json.errors || []).join(" ")),
              K.shown(twice));
  });
  await done("remove-source", { id: "kinds" });
  log.debug("Leaving kinds().");
}

async function signIns() {
  log.debug("Entering signIns().");
  log.info("=== B. a sign-in writes the row ===");
  await done("add-source", source("hr", { columns: {
    cost_center: "departmentNumber", grade: "employeeType" },
    refresh: ["sign-in", "schedule", "on-demand"] }));
  await refused("B1. a second source for one attribute", "STS-ATTR-0009",
                "add-source", source("other"), /hr/);
  const went = await signIn(ANN);
  const cost = await values(ANN, "departmentNumber");
  const grade = await values(ANN, "employeeType");
  check("B2. the row is on the entry", function () {
    assert.ok(went.get("code"), went.toString());
    assert.deepStrictEqual([cost, grade], [["CC-1"], ["G1"]]);
  });
  await pg(DB, ["UPDATE people SET grade = NULL WHERE login = '" + ANN +
                "'"]);
  await done("refresh-person", { username: ANN });
  const gone = await values(ANN, "employeeType");
  check("B3. a NULL column removes the attribute", function () {
    assert.deepStrictEqual(gone, []);
  });
  log.debug("Leaving signIns().");
}

async function failures() {
  log.debug("Entering failures().");
  log.info("=== C. a source that cannot be read ===");
  // Port 1: nothing listens there.
  await done("update-source", { id: "hr", port: 1 });
  const kept = await signIn(ANN);
  const cost = await values(ANN, "departmentNumber");
  const row = await listed("hr");
  check("C1. keep: the sign-in goes on with what the entry holds",
        function () {
    assert.ok(kept.get("code"), kept.toString());
    assert.deepStrictEqual(cost, ["CC-1"]);
  });
  check("C2. and the source's status counts and dates the failure",
        function () {
    assert.ok(row.status && row.status.lastError, JSON.stringify(row.status));
    assert.ok(row.status.failures >= 1);
    assert.ok(Date.parse(row.status.lastErrorAt) > 0);
  });
  await done("update-source", { id: "hr", onFailure: "refuse" });
  const denied = await signIn(ANN);
  check("C3. refuse: the client is told access_denied", function () {
    assert.strictEqual(denied.get("error"), "access_denied");
    assert.strictEqual(denied.get("code"), null);
  });
  await done("update-source", { id: "hr", onFailure: "keep",
                                port: source("x").port });
  await done("refresh-person", { username: ANN });
  const cleared = await listed("hr");
  check("C4. a read that succeeds clears the failure", function () {
    assert.ok(!cleared.status.lastError, JSON.stringify(cleared.status));
  });
  await done("add-source", source("slow", { table: "slow", timeoutMs: 1000,
    columns: { room: "roomNumber" }, refresh: ["sign-in"] }));
  await pg(DB, ["UPDATE people SET cost_center = 'CC-20' WHERE login = '" +
                BEN + "'"]);
  const from = Date.now();
  const waiting = signIn(BEN);
  let worst = 0;
  while (Date.now() - from < 900) {
    const at = Date.now();
    await K.send(K.base + "/healthcheck");
    worst = Math.max(worst, Date.now() - at);
  }
  const ben = await waiting;
  const took = Date.now() - from;
  const bens = await values(BEN, "departmentNumber");
  const slow = await listed("slow");
  check("C5. a source slower than its time-out is given up on, and the " +
        "other source's value is written", function () {
    assert.ok(ben.get("code"), ben.toString());
    assert.deepStrictEqual(bens, ["CC-20"]);
    assert.ok(took < 9000, "the sign-in took " + took + " ms");
    assert.ok(slow.status && slow.status.lastError,
              JSON.stringify(slow.status));
  });
  check("C6. and nobody else waits for it", function () {
    assert.ok(worst < 900, "a health check took " + worst + " ms");
  });
  await done("remove-source", { id: "slow" });
  // More sign-ins at once than the source has connections, twice: with the
  // source answering, and with nothing listening.
  await pg(DB, ["UPDATE people SET cost_center = 'CC-25'"]);
  const crowd = function () {
    return Promise.all([ANN, BEN, CAT, ANN, BEN, CAT, ANN, BEN, CAT, ANN]
      .map(signIn));
  };
  await done("update-source", { id: "hr", timeoutMs: 5000 });
  const many = await crowd();
  const now = [];
  for (const who of [ANN, BEN, CAT]) {
    now.push((await values(who, "departmentNumber"))[0]);
  }
  await done("update-source", { id: "hr", port: 1 });
  const without = await crowd();
  await done("update-source", { id: "hr", port: source("x").port });
  check("C7. ten sign-ins at once each go on, the source answering or not",
        function () {
    many.concat(without).forEach(function (one) {
      assert.ok(one.get("code"), one.toString());
    });
    assert.deepStrictEqual(now, ["CC-25", "CC-25", "CC-25"]);
  });
  log.debug("Leaving failures().");
}

async function once() {
  log.debug("Entering once().");
  log.info("=== D. once ===");
  await done("add-source", source("badge", {
    columns: { badge: "employeeNumber" }, refresh: ["once"] }));
  await signIn(BEN);
  const first = await values(BEN, "employeeNumber");
  await pg(DB, ["UPDATE people SET badge = 'B-9'"]);
  await signIn(BEN);
  const second = await values(BEN, "employeeNumber");
  check("D1. a once source reads a person the first time only", function () {
    assert.deepStrictEqual([first, second], [["B-2"], ["B-2"]]);
  });
  log.debug("Leaving once().");
}

async function scheduled() {
  log.debug("Entering scheduled().");
  log.info("=== E. the scheduled refresh ===");
  await K.set(realm, "attributeSources.refreshBatch", 1);
  await pg(DB, ["UPDATE people SET cost_center = 'CC-30'"]);
  const people = [ANN, BEN, CAT];
  let held = [];
  let runs = 0;
  // A page is one person here, so it takes a run for each person at least;
  // the bound is a run that never gets there.
  for (; runs < 60; runs += 1) {
    held = [];
    for (const who of people) {
      held.push((await values(who, "departmentNumber"))[0]);
    }
    if (held.every(function (one) {
      return one === "CC-30";
    })) {
      break;
    }
    const queued = await done("refresh-source", { id: "hr" });
    assert.ok(queued.runId, JSON.stringify(queued));
    let state = "";
    for (let i = 0; i < 300 && state !== "succeeded"; i += 1) {
      await K.sleep(100);
      const d = await K.send(api("/scheduler?run=" +
                                 encodeURIComponent(queued.runId)));
      state = (d.json && d.json.detail && d.json.detail.state) || "";
      assert.notStrictEqual(state, "failed", K.shown(d));
    }
    assert.strictEqual(state, "succeeded", "the run did not end");
  }
  await K.unset(realm, "attributeSources.refreshBatch");
  check("E1. the refresh reaches everybody, a page at a time", function () {
    assert.deepStrictEqual(held, ["CC-30", "CC-30", "CC-30"]);
    assert.ok(runs >= 3, "three people took " + runs + " run(s) of one");
  });
  log.debug("Leaving scheduled().");
}

async function acts() {
  log.debug("Entering acts().");
  log.info("=== F. the acts ===");
  await pg(DB, ["UPDATE people SET cost_center = 'CC-40'"]);
  const tested = await done("test-source", { id: "hr", username: ANN });
  const untouched = await values(ANN, "departmentNumber");
  check("F1. test-source reads the row and writes nothing", function () {
    assert.deepStrictEqual(tested.row.cost_center, ["CC-40"]);
    assert.deepStrictEqual(untouched, ["CC-30"]);
  });
  const odd = await act("frob", {});
  check("F2. an unknown action names the six", function () {
    assert.strictEqual(odd.status, HttpStatus.BAD_REQUEST, K.shown(odd));
    assert.ok(/The six are: add-source, update-source, remove-source, /
      .test((odd.json.errors || []).join(" ")), K.shown(odd));
  });
  for (const action of ["update-source", "remove-source", "test-source",
                        "refresh-source"]) {
    const r = await act(action, { id: "nobody" });
    check("F3. " + action + " of no source is refused", function () {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, K.shown(r));
    });
  }
  await done("remove-source", { id: "badge" });
  const left = await values(BEN, "employeeNumber");
  check("F4. removing a source keeps what it wrote", function () {
    assert.deepStrictEqual(left, ["B-2"]);
  });
  log.debug("Leaving acts().");
}

async function chain() {
  log.debug("Entering chain().");
  log.info("=== G. the CA chain ===");
  const own = await listed("hr");
  check("G1. the chain is described, and trusted alone", function () {
    assert.strictEqual(own.trust.publicRoots, false);
    assert.ok(own.trust.certificates.length >= 1);
    assert.ok(/^[0-9a-f:]+$/.test(own.trust.certificates[0].sha256),
              JSON.stringify(own.trust));
  });
  await done("update-source", { id: "hr", trustPublicRoots: true });
  const both = await listed("hr");
  check("G2. the public roots are added only where the source asks",
        function () {
    assert.strictEqual(both.trust.publicRoots, true);
  });
  await refused("G3. a block that is not a certificate", "STS-ATTR-0015",
                "update-source", { id: "hr", caCertificates:
    "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n" +
    "-----END CERTIFICATE-----" }, /certificate/i);
  log.debug("Leaving chain().");
}

K.main(async function () {
  const shared = outboundCa.caLocation();
  if ((PG_URL && !PG_CA) || (MY_URL && !MY_CA) || !shared ||
      (!PG_URL && !MY_URL)) {
    log.info("SKIPPED: " + (shared ? "no database with its certificate is " +
      "supplied, so there is none this job may create one in."
      : outboundCa.skipReason()));
    check("skipped where no database is supplied", function () {});
    return;
  }
  // The runner writes it, the service reads it by the same path.
  passwordFile = path.join(shared.dir, "attrwire-" + S + ".pw");
  fs.writeFileSync(passwordFile, DB_PASSWORD, { mode: 0o644 });
  try {
    await setUp();
    await definitions();
    if (PG_URL) {
      await kinds("PostgreSQL", {}, { a_int: ["42"],
        a_big: ["9007199254740993"], a_num: ["12.500"], a_bool: ["true"],
        a_list: ["one", "two"], a_none: [] });
    }
    if (MY_URL) {
      const url = new URL(MY_URL);
      await kinds("MariaDB", { dialect: "mysql", host: url.hostname,
        port: Number(url.port) || 3306, caCertificates: pemAt(MY_CA) },
        { a_int: ["42"], a_num: ["12.500"], a_none: [] });
    }
    if (PG_URL) {
      await signIns();
      await failures();
      await once();
      await scheduled();
      await acts();
      await chain();
    }
  } finally {
    await tearDown();
  }
}, 1);
