// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_report_family_sources.js
//
// ===========================================================================
// THE REPORT SOURCES OF TWO OTHER FAMILIES, OVER THE WIRE (#444, D12):
// `attributeSources`, and the three AuthZEN searches (#1176).
//
// In a development realm whose root policy permits "audit" for one person,
// on two applications, asked by the reporting application alone:
//
//   A. attributeSources: a row for each of the realm's definitions, with the
//      catalog's fields and no others, so nothing of the connection; a
//      filter; and what an administrator changes is in the next report.
//   S. authzenResources, authzenActions and authzenSubjects, each a report
//      job, which is kept with its owner: what the policy
//      permits THE REPORT'S OWNER, each row carrying what was asked;
//      somebody else's report of the same question is empty; a missing input
//      is refused (STS-REPORT-0054); past `authzen.searchMaxCandidates` only
//      the first are decided, which is recorded (STS-AUTHZEN-0045); each run
//      is a search of its owner's in the audit log.
//   R. refused (STS-REPORT-0055) for an owner of another realm; for an
//      application, which is not a person; for everybody where the query is
//      answered in its own request, which is read as nobody; and with
//      `authzen.searchEnabled` off.
//
// OWNED HERE (local: true): the reports are this service's own.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_report_family_sources");
const reportSignin = require("./report_signin.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const PASSWORD = "Rfs-" + K.rand(12) + "-Aa1!";
const OWNER = "rfs-owner-" + K.STAMP;
const OTHER = "rfs-other-" + K.STAMP;
const SERVICE = "rfs-service-" + K.STAMP;
const ANN = "rfs-ann-" + K.STAMP;
const FRONT = "rfs-front";
const APP = "rfs-app";
const BACK = "rfs-back";
const CLOSED = "rfs-closed";
const SEARCH_FIELDS = ["subjectType", "subjectId", "action", "resourceType",
                       "resourceId"];
const POLICY = [
  'namespace rfs {',
  '    attribute act { category = actionCat',
  '        id = "urn:oasis:names:tc:xacml:1.0:action:action-id"',
  '        type = string }',
  '    attribute protocol { category = environmentCat',
  '        id = "urn:sts:xacml:protocol" type = string }',
  '    attribute who { category = subjectCat',
  '        id = "urn:oasis:names:tc:xacml:1.0:subject:subject-id"',
  '        type = string }',
  '    attribute res { category = resourceCat',
  '        id = "urn:oasis:names:tc:xacml:1.0:resource:resource-id"',
  '        type = string }',
  '    attribute caller { category = environmentCat',
  '        id = "urn:sts:xacml:authzen:caller" type = string }',
  '    attribute app { category = environmentCat',
  '        id = "urn:sts:xacml:authzen:application" type = string }',
  '    policy rfsRoot {',
  '        id = "urn:test:rfs-root"',
  '        apply firstApplicable',
  '        target clause protocol == "authzen"',
  '        rule ownerAudits {',
  '            permit',
  '            target clause act == "audit"',
  '            target clause who == "' + ANN + '"',
  '            target clause res == "' + FRONT + '" or res == "' + BACK +
    '"',
  '            target clause caller == "' + OWNER + '" or caller == "' +
    APP + '"',
  '            target clause app == "sts-report"',
  '        }',
  '        rule nobodyDeletes {',
  '            deny',
  '            target clause act == "delete"',
  '        }',
  '    }',
  '}'
].join('\n');

let realm = null;

function api(path) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return K.rb(realm) + "/admin-api" + path;
}

async function person(base, name, groups) {
  log.debug("Entering person(). " + name);
  await K.ok(base + "/admin-api/users/create", { username: name,
    invent: false, attributes: { cn: name, givenName: "Report", sn: name,
                                 mail: name + "@rfs.example.net" },
    credential: "password", password: PASSWORD }, "created " + name);
  for (const group of groups) {
    await K.ok(base + "/admin-api/groups/add-member",
               { group: group, member: name }, name + " in " + group);
  }
  log.debug("Leaving person().");
}

// An application that may run reports, with its own token.
async function application() {
  log.debug("Entering application().");
  const secret = "Rfs-" + K.rand(24);
  await K.app(realm, APP, { oauthClientId: [APP], oauthClientSecret: secret,
    oauthTokenEndpointAuthMethod: "client_secret_post",
    oauthGrantType: ["client_credentials"],
    oauthDelegatedPermission: ["urn:sts:report-api:report:use"] },
    { protocols: ["oauth2"] });
  await K.ok(api("/roles/add-member"), { role: "REPORT_USE",
    kind: "application", member: APP }, "put " + APP + " in REPORT_USE");
  const issued = await K.send(K.rb(realm) + "/oauth2/token", { form: {
    grant_type: "client_credentials", client_id: APP, client_secret: secret,
    scope: "report:use", resource: K.rb(realm) + "/report-api" } });
  assert.strictEqual(issued.status, HttpStatus.OK, K.shown(issued));
  log.debug("Leaving application().");
  return { token: issued.json.access_token, key: null };
}

// One call to the realm's /report-api as a session, with a fresh proof;
// made again once where the server asks for a nonce. An application's token
// is a bearer's.
async function report(session, method, path, body) {
  log.debug("Entering report(). " + method + " " + path);
  const url = K.rb(realm) + "/report-api" + path;
  let r = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    r = await K.send(url, { method: method, json: body,
      headers: Object.assign({ Accept: "application/json" }, session.key
        ? { Authorization: "DPoP " + session.token,
            DPoP: session.key.proof(method, url, session.token) }
        : { Authorization: "Bearer " + session.token }) });
    if (!session.key) {
      break;
    }
    session.key.keepNonce(r);
    if (r.status !== HttpStatus.UNAUTHORIZED || !/use_dpop_nonce/.test(
      String(r.headers.get("www-authenticate") || "") + r.text)) {
      break;
    }
  }
  log.debug("Leaving report(). " + r.status);
  return r;
}

function query(source, select, inputs, more) {
  log.debug("Entering query(). " + source);
  const args = Object.keys(inputs || {}).map(function (field) {
    return { op: "eq", field: field, value: inputs[field] };
  });
  log.debug("Leaving query().");
  return Object.assign({ source: source, select: select, limit: 100 },
    args.length ? { where: { op: "and", args: args } } : {}, more || {});
}

// The document run as a job: the job as it ended, and its result.
async function asJob(session, document) {
  log.debug("Entering asJob().");
  const queued = await report(session, "POST", "/queries",
    Object.assign({}, document, { mode: "async" }));
  assert.strictEqual(queued.status, HttpStatus.ACCEPTED, K.shown(queued));
  const id = queued.json.job.id;
  let job = queued.json.job;
  for (let i = 0; i < 120 && /^(queued|running)$/.test(job.status); i += 1) {
    await K.sleep(500);
    job = ((await report(session, "GET", "/jobs/" + id)).json || {}).job || job;
  }
  const result = await report(session, "GET", "/jobs/" + id + "/result");
  log.debug("Leaving asJob(). " + job.status);
  return Object.assign(result, { job: job });
}

function column(r, name) {
  log.debug("Entering column(). " + name);
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving column().");
  return r.json.rows.map(function (row) {
    return row[name];
  }).sort();
}

function definition(id, more) {
  log.debug("Entering definition(). " + id);
  log.debug("Leaving definition().");
  return Object.assign({ id: id, dialect: "postgres",
    host: "db-secret-host.example.com", port: 5432, database: "people",
    user: "secret-reader", passwordProvider: "none", table: "hr.staff",
    keyColumn: "login", keyAttribute: "uid",
    columns: { cost_center: "departmentNumber" },
    refresh: ["sign-in", "schedule"], enabled: false }, more || {});
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("rfs", "development");
  const RB = K.rb(realm);
  await person(RB, OWNER, ["report-admins", "report-users"]);
  await person(RB, OTHER, ["report-admins", "report-users"]);
  await person(RB, ANN, []);
  await person(K.base, SERVICE, ["report-users"]);
  await K.ok(K.base + "/admin-api/rbac/grant",
             { username: SERVICE, role: "write" }, "a service administrator");
  for (const id of [FRONT, BACK, CLOSED]) {
    await K.app(realm, id, { oauthClientId: [id] }, { protocols: ["oauth2"] });
  }
  await K.ok(api("/xacml/import-alfa"), { name: "rfs-root", alfa: POLICY },
             "the root policy");
  log.debug("Leaving setUp().");
}

async function attributeSources(owner) {
  log.debug("Entering attributeSources().");
  log.info("=== A. the attribute sources ===");
  const described = await report(owner, "GET", "/catalog/attributeSources");
  const fields = described.json.source.fields.map(function (one) {
    return one.id;
  });
  let r = await report(owner, "POST", "/queries",
                       query("attributeSources", fields));
  check("A1. a realm with no attribute source has no rows", function () {
    assert.deepStrictEqual(column(r, "id"), []);
  });
  await K.ok(api("/attribute-sources/add-source"), definition("rfs-hr"),
             "added a source");
  await K.ok(api("/attribute-sources/add-source"),
    definition("rfs-crm", { dialect: "mysql", port: 3306, table: "crm",
      columns: { phone: "telephoneNumber" }, refresh: ["once"],
      onFailure: "refuse", enabled: true }),
    "added another");
  r = await report(owner, "POST", "/queries",
                   query("attributeSources", fields));
  check("A2. a row for each source, with the catalog's fields",
        function () {
    column(r, "id");
    const rows = r.json.rows.slice().sort(function (a, b) {
      return a.id < b.id ? -1 : 1;
    });
    assert.deepStrictEqual(rows, [
      { id: "rfs-crm", dialect: "mysql", database: "people", table: "crm",
        keyAttribute: "uid", mode: "once", onFailure: "refuse",
        enabled: true },
      { id: "rfs-hr", dialect: "postgres", database: "people",
        table: "hr.staff", keyAttribute: "uid", mode: "sign-in,schedule",
        onFailure: "keep", enabled: false }]);
  });
  check("A3. and nothing of the connection", function () {
    assert.ok(!/secret/.test(r.text), r.text);
  });
  r = await report(owner, "POST", "/queries",
                   query("attributeSources", ["id"], { onFailure: "refuse" }));
  check("A4. a filter keeps the source it names", function () {
    assert.deepStrictEqual(column(r, "id"), ["rfs-crm"]);
  });
  await K.ok(api("/attribute-sources/remove-source"), { id: "rfs-crm" },
             "removed a source");
  r = await report(owner, "POST", "/queries",
                   query("attributeSources", ["id"]));
  check("A5. a source removed is in no later report", function () {
    assert.deepStrictEqual(column(r, "id"), ["rfs-hr"]);
  });
  log.debug("Leaving attributeSources().");
}

const RESOURCES = { subjectType: "user", subjectId: ANN, action: "audit",
                    resourceType: "application" };

async function searches(owner, other) {
  log.debug("Entering searches().");
  log.info("=== S. the AuthZEN searches ===");
  const asked = query("authzenResources", SEARCH_FIELDS, RESOURCES);
  let r = await asJob(owner, asked);
  check("S1. authzenResources: the applications the policy permits, each " +
        "row carrying what was asked", function () {
    assert.deepStrictEqual(column(r, "resourceId"), [BACK, FRONT]);
    r.json.rows.forEach(function (row) {
      assert.deepStrictEqual(Object.assign({}, row, { resourceId: "" }),
                             Object.assign({ resourceId: "" }, RESOURCES));
    });
  });
  r = await asJob(other, asked);
  check("S2. somebody else's report of the same question is empty: it runs " +
        "as its owner", function () {
    assert.deepStrictEqual(column(r, "resourceId"), []);
  });
  r = await asJob(owner,
    query("authzenActions", SEARCH_FIELDS, { subjectType: "user",
      subjectId: ANN, resourceType: "application", resourceId: FRONT }));
  check("S3. authzenActions: the actions the policy permits", function () {
    assert.deepStrictEqual(column(r, "action"), ["audit"]);
  });
  r = await asJob(owner,
    query("authzenSubjects", SEARCH_FIELDS, { subjectType: "user",
      action: "audit", resourceType: "application", resourceId: BACK }));
  check("S4. authzenSubjects: the people the policy permits", function () {
    assert.deepStrictEqual(column(r, "subjectId"), [ANN]);
  });
  r = await asJob(owner,
    query("authzenSubjects", SEARCH_FIELDS, { subjectType: "user",
      action: "audit", resourceType: "application", resourceId: CLOSED }));
  check("S5. and nobody where it permits nobody", function () {
    assert.deepStrictEqual(column(r, "subjectId"), []);
  });
  const partial = Object.assign({}, RESOURCES);
  delete partial.subjectId;
  let c = await K.coded(realm, "STS-REPORT-0054", function () {
    return report(owner, "POST", "/queries",
                  query("authzenResources", SEARCH_FIELDS, partial));
  });
  check("S6. a missing input is refused and named (STS-REPORT-0054)",
        function () {
    assert.strictEqual(c.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(c.answer));
    assert.strictEqual(c.answer.json.error, "invalid_query");
    assert.ok(/missing: subjectId/.test(c.answer.text), c.answer.text);
    assert.ok(!/STS-REPORT/.test(c.answer.text), c.answer.text);
  });
  await K.set(realm, "authzen.searchMaxCandidates", 1);
  c = await K.coded(realm, "STS-AUTHZEN-0045", function () {
    return asJob(owner, asked);
  });
  await K.unset(realm, "authzen.searchMaxCandidates");
  check("S7. past authzen.searchMaxCandidates only the first are decided, " +
        "which is recorded (STS-AUTHZEN-0045)", function () {
    assert.ok(column(c.answer, "resourceId").length <= 1, c.answer.text);
    assert.ok(c.rose >= 1, "it rose " + c.rose);
  });
  const events = await K.send(api("/audit?per=200&q=authzen.search"));
  check("S8. each run is a search in the audit log, its owner the actor",
        function () {
    assert.strictEqual(events.status, HttpStatus.OK, K.shown(events));
    const mine = ((events.json || {}).events || []).filter(function (one) {
      return one.action === "authzen.search" && one.actor === OWNER;
    });
    assert.ok(mine.length >= 5, "there were " + mine.length + ": " +
              events.text.slice(0, 600));
    mine.forEach(function (one) {
      assert.ok(/report searched (sub|res|act)/.test(one.summary),
                JSON.stringify(one));
    });
  });
  log.debug("Leaving searches().");
}

async function refusals(owner) {
  log.debug("Entering refusals().");
  log.info("=== R. what is refused ===");
  const asked = query("authzenResources", SEARCH_FIELDS, RESOURCES);
  const service = await reportSignin.signInToReport(K.base, SERVICE, null,
                                                    { password: PASSWORD });
  let c = await K.coded(realm, "STS-REPORT-0055", function () {
    return asJob(service, asked);
  });
  check("R1. an owner of another realm is refused rather than asked about " +
        "(STS-REPORT-0055)", function () {
    assert.strictEqual(c.answer.job.status, "failed",
                       JSON.stringify(c.answer.job));
    assert.ok(c.answer.status >= HttpStatus.BAD_REQUEST, K.shown(c.answer));
    assert.strictEqual(c.answer.job.error, "forbidden",
                       JSON.stringify(c.answer.job));
    assert.ok(c.rose >= 1, "it rose " + c.rose);
  });
  const app = await application();
  c = await K.coded(realm, "STS-REPORT-0055", function () {
    return asJob(app, asked);
  });
  check("R3. an application is refused, which the policy would permit: a " +
        "search is asked as a person (STS-REPORT-0055)", function () {
    assert.strictEqual(c.answer.job.status, "failed",
                       JSON.stringify(c.answer.job));
    assert.strictEqual(c.answer.job.error, "forbidden",
                       JSON.stringify(c.answer.job));
    assert.ok(c.answer.status >= HttpStatus.BAD_REQUEST, K.shown(c.answer));
    assert.ok(!(c.answer.json || {}).rows, K.shown(c.answer));
    assert.ok(c.rose >= 1, "it rose " + c.rose);
  });
  for (const one of [
    asked,
    query("authzenActions", SEARCH_FIELDS, { subjectType: "user",
      subjectId: ANN, resourceType: "application", resourceId: FRONT }),
    query("authzenSubjects", SEARCH_FIELDS, { subjectType: "user",
      action: "audit", resourceType: "application", resourceId: BACK })]) {
    c = await K.coded(realm, "STS-REPORT-0055", function () {
      return report(owner, "POST", "/queries",
                    Object.assign({ mode: "sync" }, one));
    });
    check("R4. " + one.source + " answered in its own request is refused " +
          "for a person the policy permits (STS-REPORT-0055)", function () {
      assert.strictEqual(c.answer.status, HttpStatus.BAD_REQUEST,
                         K.shown(c.answer));
      assert.strictEqual(c.answer.json.error, "forbidden");
      assert.strictEqual(c.answer.json.error_description, "An AuthZEN " +
        "search runs as the report's owner, who has to be a person of this " +
        "realm; this report's owner is unknown.");
      assert.ok(!/STS-REPORT/.test(c.answer.text), c.answer.text);
      assert.ok(c.rose >= 1, "it rose " + c.rose);
    });
  }
  await K.set(realm, "authzen.searchEnabled", false);
  c = await K.coded(realm, "STS-REPORT-0055", function () {
    return report(owner, "POST", "/queries", asked);
  });
  await K.unset(realm, "authzen.searchEnabled");
  check("R2. with authzen.searchEnabled off the source is refused " +
        "(STS-REPORT-0055)", function () {
    assert.ok(c.answer.status >= HttpStatus.BAD_REQUEST, K.shown(c.answer));
    assert.strictEqual(c.answer.json.error, "unavailable");
    assert.ok(/authzen\.searchEnabled/.test(c.answer.text), c.answer.text);
  });
  log.debug("Leaving refusals().");
}

async function test() {
  log.debug("Entering test().");
  const signIn = function (name) {
    return reportSignin.signInToReport(K.rb(realm), name, null,
                                       { password: PASSWORD });
  };
  try {
    await setUp();
    const owner = await signIn(OWNER);
    const other = await signIn(OTHER);
    await attributeSources(owner);
    await searches(owner, other);
    await refusals(owner);
  } finally {
    // The one person outside the realm the kit removes.
    const gone = await K.send(K.base + "/admin-api/users/delete",
                              { json: { username: SERVICE } });
    log.info("removing " + SERVICE + " answered " + gone.status);
  }
  log.debug("Leaving test().");
}

K.main(test, 19);
