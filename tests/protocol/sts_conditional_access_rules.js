// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_conditional_access_rules.js
//
// ===========================================================================
// WHAT A CONDITIONAL ACCESS DOCUMENT SAYS, OVER THE WIRE (#1396, D12 of
// #444).
//
// `sts_conditional_access_wire.js` holds the operations and one refusal at
// one door. This job holds the rules, as `tests/conditional_access.js` and
// `tests/conditional_access_doors.js` do in process:
//
//   S. THROUGH `simulate`, which decides of a context the caller writes:
//      every condition type; a fact that is missing, in each `onMissing` and
//      each `onIndeterminate`; `all`, `any` and `negate`; the modes and the
//      priorities; the step-up a door can and cannot do; the windows; the
//      networks.
//   F. THE REFUSALS the other job has not: STS-CA-0008, 0009, 0012, 0017,
//      0018, no answer carrying a code or kept by a cache.
//   D. AT THE DOORS: a group, a missing fact, the network of the person's
//      sign-in and not of whoever redeems the code, a client's own grant,
//      and another trust realm.
//
// NOT HERE, because nothing outside the process can make them happen: a
// store that fails, a stored cap from another node, the sweep.
//
// OWNED HERE (local: true): the operations are this service's own.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_conditional_access_rules");
const authnSignin = require("./authn_signin.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;

const S = K.STAMP.slice(-7).toLowerCase();
const CLIENT = "car-client-" + S;
const MACHINE = "car-machine-" + S;
const IN = "car-in-" + S;
const OUT = "car-out-" + S;
const STAFF = "car-staff-" + S;
const PASSWORD = "Car-" + K.rand(12) + "-Aa1!";
const SECRET = "car-secret-" + K.rand(12);
const REDIRECT = "https://rp.car.example/cb";
// 23:30 and 12:00 in New York, and 23:00 there the next day.
const NIGHT = "2026-01-15T04:30:00Z";
const NOON = "2026-01-15T17:00:00Z";
const NEXT = "2026-01-16T04:00:00Z";
const CAP_S = 30;
// No document has anything to say.
const MISS = "not-applicable";
let realm = null;
let other = null;

// One condition of each type, and the context below satisfies every one.
const TYPES = [
  ["risk.score", "gt", [5]],
  ["risk.level", "eq", ["low"]],
  ["risk.user", "eq", ["ada"]],
  ["risk.indicator", "in", ["travel"]],
  ["risk.indicator.critical", "in", ["travel"]],
  ["application.id", "eq", ["wiki"]],
  ["application.classification", "eq", ["internal"]],
  ["application.sensitivity", "eq", ["low"]],
  ["resource.id", "eq", ["page"]],
  ["audience", "in", ["api"]],
  ["scope", "in", ["read"]],
  ["operation", "eq", ["start-session"]],
  ["protocol", "eq", ["OpenID Connect"]],
  ["flow", "eq", ["code"]],
  ["interactive", "eq", [true]],
  ["amr", "in", ["otp"]],
  ["acr", "eq", ["urn:mfa"]],
  ["mfa.performed", "eq", [true]],
  ["mfa.origin", "eq", ["local"]],
  ["freshness", "lt", [60]],
  ["network.cidr", "in", ["lab=10.1.2.0/24"]],
  ["network.country", "eq", ["US"]],
  ["device.registered", "eq", [true]],
  ["device.compliant", "eq", [true]],
  ["device.platform", "eq", ["linux"]],
  ["identity.group", "in", ["staff"]],
  ["identity.role", "in", ["reader"]],
  ["identity.attribute", "in", ["dept=lab"]],
  ["identity.kind", "eq", ["user"]],
  ["session.age", "gt", [10]],
  ["federation.federated", "eq", [true]],
  ["federation.idp", "eq", ["partner"]],
  ["delegation.delegated", "eq", [true]],
  ["delegation.actor", "eq", ["bob"]],
  ["signal.type", "in", ["session-revoked"]]
];

function context(more) {
  log.debug("Entering context().");
  const out = Object.assign({
    kind: "start-session",
    now: NIGHT,
    subject: { kind: "user", name: "ada", groups: ["staff"],
               roles: ["reader"], attributes: ["dept=lab"] },
    application: { id: "wiki", classification: "internal",
                   sensitivity: "low" },
    resource: "page",
    audience: ["api"],
    scopes: ["read"],
    protocol: "OpenID Connect",
    flow: "code",
    interactive: true,
    risk: { score: 10, level: "low", user: "ada",
            indicators: [{ id: "travel", severity: "critical" }] },
    ip: "10.1.2.3",
    country: "US",
    authentication: { amr: ["otp"], acr: "urn:mfa", freshnessSeconds: 30 },
    mfa: { performed: true, origin: "local" },
    device: { registered: true, compliant: true, platform: "linux" },
    federation: { federated: true, idp: "partner" },
    delegation: { delegated: true, actor: "bob" },
    session: { ageSeconds: 20 },
    signal: { type: "session-revoked" }
  }, more || {});
  Object.keys(out).forEach(function (key) {
    if (out[key] === undefined) {
      delete out[key];
    }
  });
  log.debug("Leaving context().");
  return out;
}

async function act(action, body, id) {
  log.debug("Entering act(). " + action);
  const r = await K.send(K.rb(id || realm) +
                         "/admin-api/conditional-access/" + action,
                         { json: body === undefined ? {} : body });
  log.debug("Leaving act(). " + r.status);
  return r;
}

function deny(id, conditions, more) {
  log.debug("Entering deny(). " + id);
  log.debug("Leaving deny().");
  return Object.assign({ id: id, name: id, conditions: conditions || [],
                         actions: [{ type: "deny" }] }, more || {});
}

// These documents and no others.
async function only(policies) {
  log.debug("Entering only(). " + policies.length);
  const r = await act("import", { version: 1, replace: true,
                                  policies: policies });
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving only().");
}

async function simulated(asked) {
  log.debug("Entering simulated().");
  const r = await act("simulate", { context: asked || context() });
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  assert.ok(r.text.indexOf("STS-") < 0, K.shown(r));
  log.debug("Leaving simulated(). " + r.json.decision);
  return r.json;
}

// What these documents decide of that context.
async function decided(policies, asked) {
  log.debug("Entering decided().");
  await only(policies);
  const out = await simulated(asked);
  log.debug("Leaving decided().");
  return out;
}

function country(value, more) {
  log.debug("Entering country(). " + value);
  log.debug("Leaving country().");
  return Object.assign({ type: "network.country", op: "eq",
                         values: [value] }, more || {});
}

// What was decided to be done: `decision` says only that it denies, and the
// explanation begins with which way.
function actionOf(answer) {
  log.debug("Entering actionOf().");
  const said = /^Conditional access ([a-z-]+)\./.exec(answer.explanation);
  log.debug("Leaving actionOf().");
  return said ? said[1] : MISS;
}

// Rows of `[what, policies, context, action, matched]`, one check.
async function table(what, rows) {
  log.debug("Entering table().");
  const found = [];
  for (const row of rows) {
    const got = await decided(row[1], row[2]);
    found.push([row[0], actionOf(got), got.matched.slice().sort()]);
  }
  check(what, function () {
    assert.deepStrictEqual(found, rows.map(function (row) {
      return [row[0], row[3], row[4].slice().sort()];
    }));
  });
  log.debug("Leaving table().");
}

async function conditionTypes() {
  log.debug("Entering conditionTypes().");
  log.info("=== S. through simulate ===");
  const named = TYPES.map(function (row, at) {
    return deny("c" + at, [{ type: row[0], op: row[1], values: row[2] }]);
  });
  const all = await decided(named);
  check("S1. each of the " + TYPES.length + " condition types holds of a " +
        "context that has its fact, and the compiled rules agree",
        function () {
    assert.strictEqual(all.decision, "deny");
    const wrong = all.policies.filter(function (row) {
      return !row.matched || row.pdpAgrees !== true ||
             row.conditions[0].state !== "TRUE";
    }).map(function (row) {
      return TYPES[Number(row.id.slice(1))][0];
    });
    assert.deepStrictEqual(wrong, []);
    assert.strictEqual(all.policies.length, TYPES.length);
  });
  const bare = await simulated({ now: NIGHT, kind: "start-session",
    subject: { kind: "user", name: "ada" }, application: "" });
  check("S2. of a context without them no condition holds, and one whose " +
        "fact is missing still denies", function () {
    const held = ["operation", "identity.kind", "protocol",
                  "interactive"];
    const states = {};
    bare.policies.forEach(function (row) {
      states[TYPES[Number(row.id.slice(1))][0]] = row.conditions[0].state;
    });
    const holds = Object.keys(states).filter(function (type) {
      return states[type] === "TRUE" && held.indexOf(type) < 0;
    });
    assert.deepStrictEqual(holds, []);
    ["risk.score", "network.country", "network.cidr"].forEach(
      function (type) {
        assert.strictEqual(states[type], "UNKNOWN", type);
      });
    assert.strictEqual(bare.decision, "deny");
  });
  await table("S3. a list of critical indicators that names none is any " +
              "critical one", [
    ["critical", [deny("any", [{ type: "risk.indicator.critical",
                                 values: [] }])], context(), "deny", ["any"]]
  ]);
  log.debug("Leaving conditionTypes().");
}

async function missingFacts() {
  log.debug("Entering missingFacts().");
  const bare = context({ country: undefined });
  const on = function (onMissing, more) {
    log.debug("Entering on(). " + onMissing);
    log.debug("Leaving on().");
    return [deny("one", [country("US", { onMissing: onMissing })], more)];
  };
  await table("S4. a missing fact is what the condition says it is, and " +
              "denies where nothing is said", [
    ["said nothing", [deny("one", [country("US")])], bare, "deny", ["one"]],
    ["match", on("match"), bare, "deny", ["one"]],
    ["unknown", on("unknown"), bare, "deny", ["one"]],
    ["not-applicable", on("not-applicable"), bare, MISS, []],
    ["no-match", on("no-match"), bare, MISS, []],
    ["continue", on("unknown", { onIndeterminate: "continue" }), bare,
     MISS, []]
  ]);
  log.debug("Leaving missingFacts().");
}

async function folding() {
  log.debug("Entering folding().");
  const two = [country("US"), country("ZZ")];
  await table("S5. all, any and negate", [
    ["all", [deny("one", two, { combine: "all" })], context(), MISS, []],
    ["any", [deny("one", two, { combine: "any" })], context(), "deny",
     ["one"]],
    ["not US", [deny("one", [country("US", { negate: true })])], context(),
     MISS, []],
    ["not ZZ", [deny("one", [country("ZZ", { negate: true })])], context(),
     "deny", ["one"]],
    ["no application", [deny("one", [{ type: "application.id", op: "eq",
                                       values: ["wiki"] }])],
     context({ application: "" }), MISS, []]
  ]);
  log.debug("Leaving folding().");
}

async function modes() {
  log.debug("Entering modes().");
  const revoke = { actions: [{ type: "revoke-session" }] };
  const step = deny("step", [], { actions: [{ type: "step-up",
                                              factor: "mfa" }] });
  const able = context({ caStepUp: true });
  await table("S6. the modes, and the lower priority first", [
    ["report-only", [deny("one", [], { mode: "report-only" })], context(),
     "report", ["one"]],
    ["audit-only", [deny("one", [], { mode: "audit-only" })], context(),
     "report", ["one"]],
    ["an enforcing deny wins", [deny("one", [], { mode: "report-only" }),
                                deny("two")], context(), "deny",
     ["one", "two"]],
    ["a permit stays one", [
      { id: "ok", name: "ok", effect: "permit", actions: [] },
      deny("one", [], { mode: "report-only" })], context(), "permit",
     ["ok", "one"]],
    ["revoke first", [deny("one", [], Object.assign({ priority: 10 },
                                                    revoke)),
                      deny("two", [], { priority: 50 })], context(),
     "revoke", ["one", "two"]],
    ["deny first", [deny("one", [], { priority: 10 }),
                    deny("two", [], Object.assign({ priority: 50 },
                                                  revoke))], context(),
     "deny", ["one", "two"]],
    ["switched off", [deny("one", [], { enabled: false })], context(),
     MISS, []]
  ]);
  await table("S7. a step-up is asked only of a door that can do one, and " +
              "a deny is before it", [
    ["cannot", [step], context(), "unsupported-step-up", ["step"]],
    ["can", [step], able, "step-up", ["step"]],
    ["no browser", [step], context({ caStepUp: true, browser: false }),
     "unsupported-step-up", ["step"]],
    ["denied", [step, deny("one", [], { priority: 1 })], able, "deny",
     ["one", "step"]]
  ]);
  log.debug("Leaving modes().");
}

async function windows() {
  log.debug("Entering windows().");
  const at = function (now) {
    log.debug("Entering at(). " + now);
    log.debug("Leaving at().");
    return context({ now: now });
  };
  const within = function (more) {
    log.debug("Entering within().");
    log.debug("Leaving within().");
    return [deny("one", [{ type: "time.window", window: Object.assign({
      zone: "America/New_York", start: "09:00", end: "17:00", days: []
    }, more) }])];
  };
  const night = within({ start: "22:00", end: "06:00" });
  const holiday = within({ holidays: ["2026-01-14"], onHoliday: "match" });
  await table("S8. a window is read in its own zone, over midnight, with " +
              "its holidays and its dates", [
    ["23:30", night, at(NIGHT), "deny", ["one"]],
    ["noon", night, at(NOON), MISS, []],
    ["office hours at noon", within({}), at(NOON), "deny", ["one"]],
    ["a holiday outside the hours", holiday, at(NIGHT), "deny", ["one"]],
    ["the night after", holiday, at(NEXT), MISS, []],
    ["a skipped holiday", within({ holidays: ["2026-01-14"],
                                   onHoliday: "skip" }), at(NIGHT),
     MISS, []],
    ["before its date", within({ notBefore: "2026-01-20" }), at(NOON),
     MISS, []],
    ["a policy not yet in force", [deny("one", [],
                                        { notBefore: "2026-01-16" })],
     at(NIGHT), MISS, []],
    ["a policy past its date", [deny("one", [],
                                     { notAfter: "2026-01-14" })],
     at(NIGHT), MISS, []]
  ]);
  log.debug("Leaving windows().");
}

async function networks() {
  log.debug("Entering networks().");
  const from = function (cidr, ip, decision) {
    log.debug("Entering from(). " + cidr);
    log.debug("Leaving from().");
    return [cidr + " " + ip, [deny("one", [{ type: "network.cidr", op: "in",
                                             values: ["lab=" + cidr] }])],
            context({ ip: ip }), decision,
            decision === "deny" ? ["one"] : []];
  };
  await table("S9. a network holds its addresses and no other", [
    from("0.0.0.0/0", "8.8.8.8", "deny"),
    from("10.1.2.3/32", "10.1.2.3", "deny"),
    from("10.1.2.3/32", "10.1.2.4", MISS),
    from("10.0.0.0/8", "11.0.0.1", MISS),
    from("10.0.0.0/8", "10.255.255.255", "deny")
  ]);
  log.debug("Leaving networks().");
}

// `r` was refused with `status` and errors, and `code` was recorded.
async function refusedWith(code, action, body, status) {
  log.debug("Entering refusedWith(). " + code);
  const got = await K.coded(realm, code, function () {
    return act(action, body);
  });
  const r = got.answer;
  assert.strictEqual(r.status, status || HttpStatus.BAD_REQUEST,
                     code + " " + K.shown(r));
  assert.ok(r.json.errors.length > 0, code + " " + K.shown(r));
  assert.ok(r.text.indexOf("STS-") < 0, code + " " + K.shown(r));
  assert.ok(/no-store/.test(r.headers.get("cache-control") || ""), code);
  assert.ok(got.rose > 0, "no " + code + " row for " + action);
  log.debug("Leaving refusedWith().");
}

async function refusals() {
  log.debug("Entering refusals().");
  log.info("=== F. the refusals ===");
  const window = { zone: "Not/A_Zone", start: "09:00", end: "17:00" };
  const documents = [
    deny("one", [], { password: "x" }),
    deny("one", [], { trusted: true }),
    deny("Bad"),
    deny("one", [{ type: "nope", op: "eq", values: ["a"] }]),
    deny("one", [{ type: "time.window", window: window }]),
    deny("one", [{ type: "network.cidr", op: "in",
                   values: ["lab=10.0.0.0/99"] }]),
    deny("one", [{ type: "network.cidr", op: "in", values: ["noprefix"] }])
  ];
  await only([]);
  for (const policy of documents) {
    await refusedWith("STS-CA-0001", "save", { policy: policy });
  }
  const none = await K.send(K.rb(realm) + "/admin-api/conditional-access");
  check("F1. a document with a secret, a claim to be trusted, a wrong id, " +
        "type, zone or network is refused and not kept", function () {
    assert.deepStrictEqual(none.json.policies, []);
  });
  const others = [
    ["STS-CA-0012", "remove", { id: "missing" }],
    ["STS-CA-0008", "simulate", { context: "ada" }],
    ["STS-CA-0008", "simulate", { context: { password: "x" } }],
    ["STS-CA-0008", "simulate", { context: { trusted: true } }],
    ["STS-CA-0009", "import", { policies: "all" }],
    ["STS-CA-0017", "clear", { username: "car-nobody" }]
  ];
  let held = 0;
  for (const row of others) {
    await refusedWith(row[0], row[1], row[2]);
    held += 1;
  }
  check("F2. an unknown policy, a context that is none or holds a secret, a " +
        "set that is none and nobody are each refused by their code", function () {
    assert.strictEqual(held, others.length);
  });
  await K.set(realm, "conditionalAccess.maxPolicies", 2);
  await only([deny("one"), deny("two")]);
  await refusedWith("STS-CA-0018", "save", { policy: deny("three") });
  await refusedWith("STS-CA-0018", "import", { version: 1, replace: true,
    policies: [deny("a"), deny("b"), deny("c")] });
  const again = await act("save", { policy: deny("two", [],
                                                 { name: "again" }) });
  const kept = await K.send(K.rb(realm) + "/admin-api/conditional-access");
  await K.unset(realm, "conditionalAccess.maxPolicies");
  check("F3. past conditionalAccess.maxPolicies nothing is added " +
        "(STS-CA-0018), and what is there can be changed", function () {
    assert.strictEqual(again.status, HttpStatus.OK, K.shown(again));
    assert.deepStrictEqual(kept.json.policies.map(function (one) {
      return one.id;
    }).sort(), ["one", "two"]);
  });
  log.debug("Leaving refusals().");
}

async function setUp() {
  log.debug("Entering setUp().");
  const on = { "conditionalAccess.enabled": true };
  realm = await K.realm("carule", "development", on);
  other = await K.realm("carother", "development", on);
  for (const id of [realm, other]) {
    await K.app(id, CLIENT, { oauthClientId: [CLIENT],
      oauthClientSecret: SECRET, oauthRedirectUri: [REDIRECT],
      oauthGrantType: ["authorization_code", "refresh_token", "password"],
      oauthAllowedScope: ["openid", "offline_access"],
      oauthTokenEndpointAuthMethod: "client_secret_post" });
    await K.app(id, MACHINE, { oauthClientId: [MACHINE],
      oauthClientSecret: SECRET, oauthGrantType: ["client_credentials"],
      oauthAllowedScope: ["read"],
      oauthTokenEndpointAuthMethod: "client_secret_post" });
    for (const name of [IN, OUT]) {
      await K.person(id, name, PASSWORD);
    }
  }
  await K.ok(K.rb(realm) + "/admin-api/groups/create", { group: STAFF },
             "created " + STAFF);
  await K.ok(K.rb(realm) + "/admin-api/groups/add-member",
             { group: STAFF, member: IN }, "put a person in " + STAFF);
  log.debug("Leaving setUp().");
}

function tokens(id, form, headers) {
  log.debug("Entering tokens(). " + form.grant_type);
  log.debug("Leaving tokens().");
  return K.send(K.rb(id) + "/oauth2/token", { headers: headers,
    form: Object.assign({ client_id: CLIENT, client_secret: SECRET },
                        form) });
}

function person(name, id) {
  log.debug("Entering person(). " + name);
  log.debug("Leaving person().");
  return tokens(id || realm, { grant_type: "password", username: name,
                               password: PASSWORD, scope: "openid" });
}

function machine(id) {
  log.debug("Entering machine().");
  log.debug("Leaving machine().");
  return tokens(id || realm, { grant_type: "client_credentials",
                               client_id: MACHINE, scope: "read" });
}

async function doors() {
  log.debug("Entering doors().");
  log.info("=== D. at the doors ===");
  await only([deny("staff", [], { assignments: { groups: [STAFF] } })]);
  const inside = await K.coded(realm, "STS-CA-0003", function () {
    return person(IN);
  });
  const outside = await person(OUT);
  check("D1. a policy for a group refuses its member (STS-CA-0003) and " +
        "nobody else", function () {
    assert.strictEqual(inside.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(inside.answer));
    assert.ok(inside.answer.text.indexOf("STS-") < 0);
    assert.ok(inside.rose > 0, "no STS-CA-0003 row");
    assert.strictEqual(outside.status, HttpStatus.OK, K.shown(outside));
  });
  await only([deny("where", [country("ZZ")])]);
  const unknown = await K.coded(realm, "STS-CA-0007", function () {
    return person(OUT);
  });
  check("D2. a fact the door does not hold refuses (STS-CA-0007)",
        function () {
    assert.strictEqual(unknown.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(unknown.answer));
    assert.ok(unknown.rose > 0, "no STS-CA-0007 row");
  });
  await only([]);
  const free = await machine();
  await only([deny("machine", [],
                   { assignments: { applications: [MACHINE] } })]);
  const stopped = await machine();
  const elsewhere = await machine(other);
  await only([deny("short", [], {
    assignments: { applications: [MACHINE] },
    actions: [{ type: "restrict-token", maxLifetimeSeconds: CAP_S }] })]);
  const short = await machine();
  check("D3. a client's own grant is refused and is capped, in this trust " +
        "realm and not in another", function () {
    assert.strictEqual(free.status, HttpStatus.OK, K.shown(free));
    assert.strictEqual(stopped.status, HttpStatus.BAD_REQUEST,
                       K.shown(stopped));
    assert.strictEqual(elsewhere.status, HttpStatus.OK, K.shown(elsewhere));
    assert.strictEqual(short.status, HttpStatus.OK, K.shown(short));
    assert.ok(free.json.expires_in > CAP_S);
    assert.strictEqual(short.json.expires_in, CAP_S);
  });
  log.debug("Leaving doors().");
}

// A sign-in at the screen from `address`: the parameters it answered.
async function signsIn(address) {
  log.debug("Entering signsIn(). " + address);
  const b = K.browser();
  const headers = { "X-Forwarded-For": address };
  const pkce = K.pkce();
  const first = await b.go(K.rb(realm) + "/oauth2/authorize?" +
    new URLSearchParams({ client_id: CLIENT, response_type: "code",
      redirect_uri: REDIRECT, scope: "openid offline_access", state: "s",
      nonce: K.rand(8), code_challenge: pkce.challenge,
      code_challenge_method: "S256" }).toString(), { headers: headers });
  const at = new URL(first.location, K.rb(realm)).toString();
  const answer = await authnSignin.submit(K.rb(realm), at,
    { action: "login", username: OUT, password: PASSWORD },
    { cookie: Object.keys(b.jar).map(function (name) {
      return name + "=" + b.jar[name];
    }).join("; "), headers: headers });
  if (answer.next !== "redirect") {
    log.debug("Leaving signsIn(). Refused at the screen.");
    return null;
  }
  const r = await K.send(answer.location, { headers: Object.assign(
    { cookie: answer.cookie }, headers) });
  log.debug("Leaving signsIn(). " + r.status);
  const back = K.answerAt(r, REDIRECT);
  return back && back.get("code")
    ? { code: back.get("code"), verifier: pkce.verifier } : null;
}

async function network() {
  log.debug("Entering network().");
  await K.set(realm, "global.trustProxy", true);
  await only([deny("office", [{ type: "network.cidr", op: "in",
                                values: ["office=10.0.0.0/8"],
                                negate: true }])]);
  const away = { "X-Forwarded-For": "192.0.2.7" };
  const office = await signsIn("10.1.2.3");
  const redeemed = office && await tokens(realm, {
    grant_type: "authorization_code", code: office.code,
    code_verifier: office.verifier, redirect_uri: REDIRECT }, away);
  const refreshed = redeemed && redeemed.json &&
    redeemed.json.refresh_token && await tokens(realm, {
      grant_type: "refresh_token",
      refresh_token: redeemed.json.refresh_token }, away);
  const outside = await signsIn("192.0.2.7");
  check("D4. the network is the person's at the sign-in: from the office " +
        "it is let through, and the client redeems and refreshes from " +
        "outside; from outside it is refused", function () {
    assert.ok(office, "refused from the office");
    assert.strictEqual(redeemed.status, HttpStatus.OK, K.shown(redeemed));
    assert.ok(refreshed, "no refresh token: " + K.shown(redeemed));
    assert.strictEqual(refreshed.status, HttpStatus.OK,
                       K.shown(refreshed));
    assert.strictEqual(outside, null);
  });
  await K.unset(realm, "global.trustProxy");
  await only([]);
  log.debug("Leaving network().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  await conditionTypes();
  await missingFacts();
  await folding();
  await modes();
  await windows();
  await networks();
  await refusals();
  await doors();
  await network();
  log.debug("Leaving test().");
}

K.main(test, 16);
