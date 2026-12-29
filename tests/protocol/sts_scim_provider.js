// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_scim_provider.js
//
// ===========================================================================
// THE OUTBOUND SCIM CLIENT AGAINST A SERVICE PROVIDER THAT REFUSES THINGS
// (#444, D12, phase 12).
//
// The checks of `tests/scim_client.js` over the wire: the service provider is
// on the runner (scim_wire_kit.js), the people and the groups are written
// over the realm's own /scim/v2, and the clients are kept and driven through
// /admin-api/scim/clients. `sts_scim_client.js` pushes from one realm into
// another; this job is for what a provider of ours never answers.
//
//   A. a client that may not be added;
//   B. people and a group pushed over Basic, and what a create carries;
//   C. a change, a 412, a 409, and a person disabled;
//   F. the scope: a group, an LDAP filter, deactivate and delete;
//   G. a 503 pauses the client, and deliver-now lifts the pause;
//   H. dead letters: retried and purged;
//   I. OAuth 2.0; J, R. TLS client certificates, issued and uploaded;
//   L. the four group modes; M. adoption; N. a provider's own rules;
//   O. paging; Q. a stale DELETE; S. the request rate; U. custom attributes;
//   V, X. administrators and role groups are kept out.
//
// NOT CARRIED, because nothing outside can cause it: the order of a row and
// its commit (T), the listing kept between changes (C2, C3), a roster that
// cannot be read (Y), and what an older release left behind (W).
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const kit = require("./oauth_wire_kit.js");
const scimKit = require("./scim_wire_kit.js");
const HttpStatus = require("../../common/http_status");

const K = kit.kit("sts_scim_provider");
const log = K.log;
const USER = scimKit.USER;
const GROUP = scimKit.GROUP;
const ENTERPRISE = scimKit.ENTERPRISE;
const CUSTOM = scimKit.CUSTOM;
const BADGE = "urn:example:scim:ext:Badge";
const FLOOR = 41;
const ROUNDS = 60;
const QUIET = 4;
const PAUSE_MS = 250;

let R = "";
let scim = null;
let sp = null;

// ---------------------------------------------------------------------------
// THE CLIENTS, AND THEIR DELIVERIES.
// ---------------------------------------------------------------------------
function act(action, body) {
  log.debug("Entering act(). " + action);
  log.debug("Leaving act().");
  return K.send(K.rb(R) + "/admin-api/scim/clients/" + action,
                { json: body });
}

async function done(action, body) {
  log.debug("Entering done(). " + action);
  const r = await act(action, body);
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
            action + ": " + r.status + " " + r.text.slice(0, 500));
  log.debug("Leaving done().");
  return r.json;
}

function add(id, extra) {
  log.debug("Entering add(). " + id);
  log.debug("Leaving add().");
  return done("add-client", Object.assign({ identifier: id,
    baseUrl: sp.base, authMethod: "basic", username: scimKit.BASIC_USER,
    password: sp.password, caCertificates: sp.ca, enabled: "true" },
    extra || {}));
}

async function view(id) {
  log.debug("Entering view(). " + id);
  const r = await K.send(K.rb(R) + "/admin-api/scim/clients?client=" + id);
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving view().");
  return r.json.client;
}

async function dead(id) {
  log.debug("Entering dead().");
  const out = (await view(id)).queues.dead;
  log.debug("Leaving dead(). " + out.length);
  return out;
}

// Delivers until nothing is waiting and nothing more reaches the provider.
async function drain(id) {
  log.debug("Entering drain(). " + id);
  let quiet = 0;
  for (let i = 0; i < ROUNDS && quiet < QUIET; i += 1) {
    const before = sp.state.requests.length;
    await done("deliver-now", { id: id });
    await K.sleep(PAUSE_MS);
    const counts = (await view(id)).queues.counts;
    const waiting = (counts.queued || 0) + (counts.retrying || 0);
    quiet = sp.state.requests.length === before && !waiting ? quiet + 1 : 0;
  }
  log.debug("Leaving drain().");
}

async function reconcile(id) {
  log.debug("Entering reconcile(). " + id);
  const out = await done("reconcile", { id: id });
  await drain(id);
  log.debug("Leaving reconcile().");
  return out;
}

function update(id, fields) {
  log.debug("Entering update(). " + id);
  log.debug("Leaving update().");
  return done("update-client", Object.assign({ id: id }, fields));
}

function remove(id) {
  log.debug("Entering remove(). " + id);
  log.debug("Leaving remove().");
  return done("remove-client", { id: id });
}

// ---------------------------------------------------------------------------
// THE DIRECTORY, OVER THE REALM'S OWN /scim/v2.
// ---------------------------------------------------------------------------
const ids = {};

async function person(userName, given, family, extra) {
  log.debug("Entering person(). " + userName);
  const made = scimKit.made(await scim("POST", "/Users", Object.assign({
    schemas: [USER], userName: userName,
    name: { givenName: given, familyName: family } }, extra || {})));
  ids[userName] = made.id;
  log.debug("Leaving person().");
  return made.id;
}

async function group(name, members) {
  log.debug("Entering group(). " + name);
  const made = scimKit.made(await scim("POST", "/Groups", {
    schemas: [GROUP], displayName: name,
    members: members.map(function (one) {
      return { value: ids[one] };
    }) }));
  log.debug("Leaving group().");
  return made.id;
}

async function patch(userName, operations) {
  log.debug("Entering patch(). " + userName);
  const r = await scim("PATCH", "/Users/" + ids[userName],
    { schemas: [scimKit.PATCH], Operations: operations });
  assert.ok(r.status === HttpStatus.OK || r.status === HttpStatus.NO_CONTENT,
            K.shown(r));
  log.debug("Leaving patch().");
}

function title(userName, value) {
  log.debug("Entering title(). " + value);
  log.debug("Leaving title().");
  return patch(userName, [{ op: "replace", path: "title", value: value }]);
}

async function gone(userName) {
  log.debug("Entering gone(). " + userName);
  const r = await scim("DELETE", "/Users/" + ids[userName]);
  assert.strictEqual(r.status, HttpStatus.NO_CONTENT, K.shown(r));
  log.debug("Leaving gone().");
}

function lastPut(from) {
  log.debug("Entering lastPut().");
  const out = sp.state.requests.slice(from || 0).filter(function (one) {
    return one.method === "PUT" && /\/Users\//.test(one.path);
  }).pop();
  assert.ok(out, "nothing was replaced at the provider");
  log.debug("Leaving lastPut().");
  return out.body;
}

function noDead(list) {
  log.debug("Entering noDead().");
  assert.deepStrictEqual(list, []);
  log.debug("Leaving noDead().");
}

// ---------------------------------------------------------------------------
async function refusedClients() {
  log.debug("Entering refusedClients().");
  const plain = { identifier: "sp-a", baseUrl: sp.base, authMethod: "basic",
                  username: "u", password: "p" };
  const cases = [
    ["a plain http base URI",
      { baseUrl: sp.base.replace("https:", "http:") }, /https/],
    ["a credential in the URI",
      { baseUrl: sp.base.replace("https://", "https://u:p@") },
      /user name or password/],
    ["a query on the URI", { baseUrl: sp.base + "?x=1" }, /query/],
    ["an LDAP filter that does not parse",
      { scopeMode: "filter", scopeFilter: "(((" }, /RFC 4515/],
    ["no authentication", { authMethod: "none", username: undefined,
                            password: undefined }, /must authenticate/],
    ["a request rate that is no number", { maxRequestsPerSecond: "fast" },
      /./]];
  const answers = [];
  for (const one of cases) {
    answers.push(await act("add-client", Object.assign({}, plain, one[1])));
  }
  const listed = await K.send(K.rb(R) + "/admin-api/scim/clients");
  K.check("A. refused, and nothing written: " + cases.map(function (one) {
    return one[0];
  }).join("; "), function () {
    answers.forEach(function (r, i) {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, K.shown(r));
      assert.match(JSON.stringify(r.json), cases[i][2], cases[i][0]);
    });
    assert.ok(!listed.text.includes('"sp-a"'));
  });
  log.debug("Leaving refusedClients().");
}

async function pushed() {
  log.debug("Entering pushed().");
  await person("anya", "Anya", "Smith",
               { emails: [{ value: "anya@example.test", type: "work" }] });
  await person("boris", "Bob", "Jones");
  await group("staff", ["anya"]);
  const added = await add("sp-basic", { name: "Basic",
                                        groupMode: "member-groups" });
  const result = await reconcile("sp-basic");
  const shown = await view("sp-basic");
  K.check("B1. a Basic client is added, reconciles, and its page counts " +
          "what was sent", function () {
    assert.ok(added.client.usable && added.client.passwordSet);
    assert.ok(!JSON.stringify([added, shown]).includes(sp.password));
    assert.ok(result.users >= 2, JSON.stringify(result));
    assert.ok(shown.queues.counts.sent >= 3 && shown.linked >= 3,
              JSON.stringify(shown.queues.counts));
    assert.strictEqual(shown.discovery.patch, true);
  });
  K.check("B2. a create carries externalId and the core schema, and no id, " +
          "meta or groups", function () {
    const post = sp.sent("POST", "/Users").filter(function (one) {
      return one.body.userName === "anya";
    })[0];
    assert.match(post.headers["content-type"], /^application\/scim\+json/);
    assert.strictEqual(post.body.schemas[0], USER);
    assert.strictEqual(post.body.externalId, ids.anya);
    ["id", "meta", "groups"].forEach(function (name) {
      assert.strictEqual(post.body[name], undefined, name);
    });
  });
  K.check("B3. a group names its member by the provider's id", function () {
    assert.deepStrictEqual(sp.group("staff").body.members.map(
      function (one) {
        return one.value;
      }), [sp.user("anya").id]);
    assert.ok(sp.user("boris"));
  });
  log.debug("Leaving pushed().");
}

async function changed() {
  log.debug("Entering changed().");
  sp.state.fail.push({ method: "PUT", path: "/Users/",
                       status: HttpStatus.PRECONDITION_FAILED });
  await title("boris", "Engineer");
  await drain("sp-basic");
  K.check("C1. a change is a PUT to the linked id; a 412 re-reads and " +
          "tries again with If-Match", function () {
    const bob = sp.user("boris");
    const puts = sp.sent("PUT", "/Users/" + bob.id);
    assert.strictEqual(bob.body.title, "Engineer");
    assert.ok(puts.length >= 2);
    assert.ok(puts[puts.length - 1].headers["if-match"]);
  });
  sp.state.users["sp-pre"] = { id: "sp-pre", v: 1,
                               body: { schemas: [USER], userName: "carla" } };
  await person("carla", "Carla", "Day");
  await drain("sp-basic");
  const adopted = Object.keys(sp.state.users).filter(function (one) {
    return sp.state.users[one].body.userName === "carla";
  });
  K.check("C2. a 409 uniqueness adopts the resource found by userName",
  function () {
    assert.deepStrictEqual(adopted, ["sp-pre"]);
    assert.strictEqual(sp.state.users["sp-pre"].body.externalId, ids.carla);
  });
  await patch("carla", [{ op: "replace", path: "active", value: false }]);
  await drain("sp-basic");
  K.check("C3. a disabled person is deactivated there", function () {
    assert.strictEqual(sp.state.users["sp-pre"].body.active, false);
  });
  log.debug("Leaving changed().");
}

async function scoped() {
  log.debug("Entering scoped().");
  sp.state.patch = false;
  await update("sp-basic", { scopeMode: "groups", scopeGroups: "staff" });
  await reconcile("sp-basic");
  const bob = sp.user("boris");
  K.check("F1. out of the scope is deactivated, and with no PATCH there by " +
          "a GET and a PUT", function () {
    assert.strictEqual(bob.body.active, false);
    assert.notStrictEqual(sp.user("anya").body.active, false);
    assert.ok(sp.sent("GET", "/Users/" + bob.id).length > 0);
    assert.strictEqual(sp.sent("PATCH", "/Users/" + bob.id).length, 0);
  });
  sp.state.patch = true;
  await update("sp-basic", { scopeMode: "filter", deprovision: "delete",
                             scopeFilter: "(givenName=Anya)" });
  delete sp.state.users[bob.id];
  await reconcile("sp-basic");
  const list = await dead("sp-basic");
  K.check("F2. by an LDAP filter, deprovision=delete deletes what left, " +
          "and a 404 on a DELETE is done", function () {
    assert.ok(sp.user("anya") && !sp.user("carla"));
    assert.ok(sp.sent("DELETE", "/Users/").length > 0);
    noDead(list);
  });
  log.debug("Leaving scoped().");
}

async function paused() {
  log.debug("Entering paused().");
  await update("sp-basic", { scopeMode: "all", deprovision: "deactivate" });
  await reconcile("sp-basic");
  sp.state.fail.push({ method: "PUT", path: "/Users/",
                       status: HttpStatus.SERVICE_UNAVAILABLE,
                       headers: { "Retry-After": "120" } });
  await title("anya", "Lead");
  await done("deliver-now", { id: "sp-basic" });
  let held = null;
  for (let i = 0; i < ROUNDS && !(held && held.pausedUntil); i += 1) {
    await K.sleep(PAUSE_MS);
    held = await view("sp-basic");
  }
  K.check("G1. a 503 is retried no sooner than its Retry-After, and pauses " +
          "the client", function () {
    assert.ok(held.pausedUntil, JSON.stringify(held.queues.counts));
    assert.strictEqual(held.failures, 1);
    const wait = Date.parse(held.queues.retrying[0].nextAttemptAt) -
      Date.now();
    assert.ok(wait > 90000, wait + " ms");
  });
  const before = sp.state.requests.length;
  await title("boris", "Held");
  await K.sleep(2000);
  const during = sp.state.requests.length;
  await drain("sp-basic");
  const after = await view("sp-basic");
  K.check("G2. its other deliveries are held, and deliver-now lifts the " +
          "pause and sends both", function () {
    assert.strictEqual(during, before);
    assert.ok(!after.pausedUntil);
    assert.strictEqual(after.failures, 0);
    assert.strictEqual(sp.user("anya").body.title, "Lead");
    assert.strictEqual(sp.user("boris").body.title, "Held");
  });
  log.debug("Leaving paused().");
}

async function deadLetters() {
  log.debug("Entering deadLetters().");
  sp.state.fail.push({ method: "PUT", path: "/Users/",
    status: HttpStatus.BAD_REQUEST, scimType: "invalidValue" });
  await title("anya", "Rejected");
  await drain("sp-basic");
  const first = await view("sp-basic");
  K.check("H1. a 400 is a dead letter that says why, and pauses nobody",
  function () {
    assert.strictEqual(first.queues.dead.length, 1);
    assert.strictEqual(first.queues.dead[0].errorCode, "STS-SCIMC-0007");
    assert.match(first.queues.dead[0].why, /invalidValue/);
    assert.ok(!first.pausedUntil);
  });
  await done("retry-delivery", { id: first.queues.dead[0].id });
  await drain("sp-basic");
  const retried = await dead("sp-basic");
  K.check("H2. retry-delivery sends it again", function () {
    noDead(retried);
    assert.strictEqual(sp.user("anya").body.title, "Rejected");
  });
  sp.state.fail.push({ method: "PUT", path: "/Users/",
                       status: HttpStatus.BAD_REQUEST });
  await title("anya", "Again");
  await drain("sp-basic");
  const all = await done("retry-dead", { id: "sp-basic" });
  await drain("sp-basic");
  const resent = await dead("sp-basic");
  sp.state.fail.push({ method: "PUT", path: "/Users/",
                       status: HttpStatus.REQUEST_TIMEOUT });
  await title("anya", "Timed");
  await drain("sp-basic");
  const timed = await dead("sp-basic");
  const purged = await done("purge-dead", { id: "sp-basic" });
  const empty = await dead("sp-basic");
  K.check("H3. retry-dead sends all of them, a 408 is not retried, and " +
          "purge-dead empties the queue", function () {
    assert.strictEqual(all.count, 1, JSON.stringify(all));
    noDead(resent);
    assert.strictEqual(timed.length, 1);
    assert.strictEqual(timed[0].attempts, 1);
    assert.strictEqual(purged.count, 1, JSON.stringify(purged));
    noDead(empty);
  });
  await remove("sp-basic");
  const listed = await K.send(K.rb(R) + "/admin-api/scim/clients");
  K.check("H4. remove-client removes it", function () {
    assert.ok(!listed.text.includes('"sp-basic"'));
  });
  log.debug("Leaving deadLetters().");
}

function oauthClient(extra) {
  log.debug("Entering oauthClient().");
  log.debug("Leaving oauthClient().");
  return Object.assign({ authMethod: "oauth2", username: undefined,
    password: undefined, tokenEndpoint: sp.origin + "/token",
    oauthClientId: scimKit.OAUTH_CLIENT, oauthClientSecret: sp.secret },
    extra || {});
}

async function oauth() {
  log.debug("Entering oauth().");
  sp.fresh().auth = "bearer";
  for (const how of ["client_secret_basic", "client_secret_post"]) {
    await add("sp-oauth", oauthClient({ oauthClientAuth: how,
                                        oauthScope: "scim" }));
    const tested = await act("test-connection", { id: "sp-oauth" });
    await remove("sp-oauth");
    K.check("I1. a token by " + how + ", and the connection works",
    function () {
      assert.strictEqual(tested.status, HttpStatus.OK, K.shown(tested));
      assert.deepStrictEqual(sp.state.tokenRequests.pop(),
        { how: how, grant: "client_credentials", scope: "scim" });
    });
  }
  await add("sp-oauth", oauthClient());
  await done("test-connection", { id: "sp-oauth" });
  const once = sp.state.tokenRequests.length;
  await done("test-connection", { id: "sp-oauth" });
  const kept = sp.state.tokenRequests.length;
  sp.state.spoilTokens = true;
  await done("test-connection", { id: "sp-oauth" });
  const fresh = sp.state.tokenRequests.length;
  await remove("sp-oauth");
  K.check("I2. the token is kept, and a 401 gets one fresh one",
  function () {
    assert.strictEqual(kept, once);
    assert.strictEqual(fresh, once + 1);
  });
  log.debug("Leaving oauth().");
}

async function certificates() {
  log.debug("Entering certificates().");
  const main = sp;
  const waiting = await add("sp-mtls", { baseUrl: sp.base, enabled: "false",
    authMethod: "none", username: undefined, password: undefined,
    tlsSource: "issued" });
  const issued = await done("issue-certificate", { id: "sp-mtls" });
  sp = await scimKit.provider(K, { clientCa: issued.certificate.rootPem });
  try {
    sp.state.auth = "certificate";
    await update("sp-mtls", { baseUrl: sp.base, caCertificates: sp.ca,
                              enabled: "true" });
    const tested = await act("test-connection", { id: "sp-mtls" });
    K.check("J. a client waits for its certificate, and presents the one " +
            "the realm's CA issued", function () {
      assert.strictEqual(waiting.client.usable, false);
      assert.strictEqual(tested.status, HttpStatus.OK, K.shown(tested));
      assert.match(JSON.stringify(sp.state.peer.subject), /sp-mtls/);
    });
  } finally {
    sp.close();
    sp = main;
    await remove("sp-mtls");
  }
  sp = await scimKit.provider(K, { clientCa: "own" });
  try {
    const pair = await sp.clientCertificate("uploaded-client");
    const uploaded = { tlsSource: "uploaded", tlsCertificate: pair.cert,
                       tlsPrivateKey: pair.key };
    await add("sp-up", uploaded);
    const basic = await act("test-connection", { id: "sp-up" });
    const seen = JSON.stringify(sp.state.peer.subject);
    const shown = await view("sp-up");
    await remove("sp-up");
    sp.fresh().auth = "bearer";
    await add("sp-up", oauthClient(uploaded));
    const token = await act("test-connection", { id: "sp-up" });
    const again = JSON.stringify(sp.state.peer.subject);
    await remove("sp-up");
    K.check("R. an uploaded certificate is presented with Basic and with a " +
            "token, and its key is never shown", function () {
      assert.strictEqual(basic.status, HttpStatus.OK, K.shown(basic));
      assert.match(seen, /uploaded-client/);
      assert.strictEqual(token.status, HttpStatus.OK, K.shown(token));
      assert.match(again, /uploaded-client/);
      assert.strictEqual(shown.tlsPrivateKeySet, true);
      const key = pair.key.replace(/-----[^-]+-----/g, "")
        .replace(/\s+/g, "").slice(0, 40);
      assert.ok(!JSON.stringify(shown).includes(key));
    });
  } finally {
    sp.close();
    sp = main;
  }
  log.debug("Leaving certificates().");
}

function operations(id, op) {
  log.debug("Entering operations(). " + op);
  log.debug("Leaving operations().");
  return sp.sent("PATCH", "/Groups/" + id).reduce(function (all, one) {
    return all.concat(one.body.Operations);
  }, []).filter(function (one) {
    return one.op === op;
  });
}

async function groupModes() {
  log.debug("Entering groupModes().");
  sp.fresh();
  await group("other", ["boris"]);
  const id = "sp-groups";
  await add(id, { groupMode: "none" });
  await reconcile(id);
  const none = Object.keys(sp.state.groups).length;
  await update(id, { groupMode: "selected", groups: "staff" });
  await reconcile(id);
  const selected = !!sp.group("staff") && !sp.group("other");
  await update(id, { groupMode: "member-groups", scopeMode: "filter",
                     scopeFilter: "(givenName=Anya)" });
  await reconcile(id);
  const member = !!sp.group("staff") && !sp.group("other");
  await update(id, { groupMode: "all" });
  await reconcile(id);
  const other = sp.group("other");
  const empty = (other.body.members || []).length;
  K.check("L1. group modes none, selected, member-groups and all",
  function () {
    assert.ok(sp.user("anya"));
    assert.strictEqual(none, 0);
    assert.ok(selected);
    assert.ok(member);
    assert.strictEqual(empty, 0);
  });
  await update(id, { scopeMode: "all" });
  await reconcile(id);
  const bob = sp.user("boris").id;
  const added = operations(other.id, "add");
  const joined = sp.group("other").body.members;
  await update(id, { scopeMode: "filter",
                     scopeFilter: "(givenName=Anya)" });
  await reconcile(id);
  const taken = operations(other.id, "remove");
  const list = await dead(id);
  await remove(id);
  K.check("L2. a member who comes into the scope is added by a PATCH, and " +
          "one who leaves it is removed by one", function () {
    assert.ok(added.some(function (one) {
      return one.path === "members" &&
        JSON.stringify(one.value) === JSON.stringify([{ value: bob }]);
    }), JSON.stringify(added));
    assert.strictEqual(joined.length, 1);
    assert.ok(taken.some(function (one) {
      return one.path === 'members[value eq "' + bob + '"]';
    }), JSON.stringify(taken));
    assert.strictEqual(sp.group("other").body.members.length, 0);
    noDead(list);
  });
  log.debug("Leaving groupModes().");
}

async function adoption() {
  log.debug("Entering adoption().");
  sp.fresh();
  const id = "sp-adopt";
  await person("denis", "Dave", "Adopt");
  await add(id, { scopeMode: "filter", scopeFilter: "(sn=Adopt)" });
  await reconcile(id);
  const first = sp.user("denis");
  delete sp.state.users[first.id];
  sp.state.users["sp-moved"] = Object.assign({}, first, { id: "sp-moved" });
  const mark = sp.state.requests.length;
  await title("denis", "Moved");
  await drain(id);
  const after = sp.state.requests.slice(mark);
  K.check("M1. a 409 uniqueness adopts what externalId finds, without " +
          "asking for the userName", function () {
    const asked = after.filter(function (one) {
      return one.method === "GET";
    }).map(function (one) {
      return decodeURIComponent(one.path.replace(/\+/g, " "));
    });
    assert.ok(after.some(function (one) {
      return one.method === "POST" && /\/Users$/.test(one.path);
    }));
    assert.ok(asked.some(function (one) {
      return one.includes('externalId eq "' + ids.denis + '"');
    }), asked.join("\n"));
    assert.ok(!asked.some(function (one) {
      return one.includes("userName eq");
    }));
    assert.strictEqual(sp.state.users["sp-moved"].body.title, "Moved");
  });
  sp.state.fail.push({ method: "POST", path: "/Users",
                       status: HttpStatus.CONFLICT });
  await person("fyodor", "Frank", "Adopt");
  await drain(id);
  const conflict = await dead(id);
  await done("purge-dead", { id: id });
  K.check("M2. a 409 that is no uniqueness is a dead letter", function () {
    assert.strictEqual(conflict.length, 1);
    assert.strictEqual(conflict[0].errorCode, "STS-SCIMC-0007");
    assert.match(conflict[0].why, /409/);
    assert.strictEqual(sp.user("fyodor"), null);
  });
  const uuid = await person("hana", "Hana", "Adopt");
  await drain(id);
  const kept = sp.user("hana");
  await gone("hana");
  await drain(id);
  const second = await person("hana", "Hana", "Adopt",
                              { title: "Namesake" });
  await drain(id);
  const namesake = await dead(id);
  await remove(id);
  K.check("M3. a namesake does not adopt the User a deleted person left " +
          "there", function () {
    const there = Object.keys(sp.state.users).map(function (one) {
      return sp.state.users[one];
    }).filter(function (one) {
      return one.body.userName === "hana";
    });
    assert.notStrictEqual(second, uuid);
    assert.strictEqual(there.length, 1);
    assert.strictEqual(there[0].id, kept.id);
    assert.strictEqual(there[0].body.externalId, uuid);
    assert.strictEqual(there[0].body.active, false);
    assert.notStrictEqual(there[0].body.title, "Namesake");
    assert.deepStrictEqual(namesake.map(function (one) {
      return one.errorCode;
    }), ["STS-SCIMC-0035"]);
  });
  log.debug("Leaving adoption().");
}

async function rules() {
  log.debug("Entering rules().");
  sp.fresh().required = [ENTERPRISE];
  const id = "sp-rules";
  await add(id, { scopeMode: "filter", scopeFilter: "(sn=Green)" });
  await person("gina", "Gina", "Green", { title: "Analyst",
    emails: [{ value: "gina@example.test", type: "work" }] });
  await drain(id);
  const post = sp.sent("POST", "/Users")[0].body;
  sp.state.required = [BADGE];
  await done("test-connection", { id: id });
  await title("gina", "Lead");
  await drain(id);
  const unknown = await dead(id);
  const still = sp.user("gina").body.title;
  K.check("N1. a required enterprise extension is sent, and any other " +
          "required one is a dead letter that names it", function () {
    assert.ok(post.schemas.indexOf(ENTERPRISE) > 0);
    assert.strictEqual(typeof post[ENTERPRISE], "object");
    assert.strictEqual(unknown.length, 1);
    assert.strictEqual(unknown[0].errorCode, "STS-SCIMC-0029");
    assert.ok(unknown[0].why.includes(BADGE));
    assert.strictEqual(still, "Analyst");
  });
  await done("purge-dead", { id: id });
  sp.state.required = [];
  await done("test-connection", { id: id });
  await title("gina", "Chief");
  await drain(id);
  await patch("gina", [{ op: "remove", path: "title" },
                       { op: "remove", path: "emails" }]);
  await drain(id);
  const cleared = lastPut();
  K.check("N2. a replace clears what the entry lost: null, and [] for a " +
          "multi-valued attribute", function () {
    assert.strictEqual(cleared.title, null);
    assert.deepStrictEqual(cleared.emails, []);
  });
  const mark = sp.state.requests.length;
  sp.state.fail.push({ method: "PUT", path: "/Users/",
    status: HttpStatus.BAD_REQUEST, scimType: "invalidVers" });
  await title("gina", "Versioned");
  await drain(id);
  const list = await dead(id);
  await remove(id);
  K.check("N3. a 400 invalidVers re-reads the version and tries again",
  function () {
    const order = sp.state.requests.slice(mark).filter(function (one) {
      return one.path.includes("/Users/" + sp.user("gina").id);
    }).map(function (one) {
      return one.method;
    }).join(" ");
    assert.match(order, /PUT GET PUT/);
    assert.strictEqual(sp.user("gina").body.title, "Versioned");
    noDead(list);
  });
  log.debug("Leaving rules().");
}

async function paging() {
  log.debug("Entering paging().");
  const state = sp.fresh();
  state.omitTotal = true;
  state.tooManyAbove = 3;
  const id = "sp-page";
  const everybody = await scim("GET", "/Users?count=1000");
  const others = everybody.json.Resources.filter(function (one) {
    return !one.name || one.name.givenName !== "Anya";
  });
  others.forEach(function (one, i) {
    state.users["seed-" + i] = { id: "seed-" + i, v: 1, body: {
      schemas: [USER], userName: "seed-" + i, externalId: one.id } };
  });
  ["f0", "f1"].forEach(function (one) {
    state.users[one] = { id: one, v: 1, body: { schemas: [USER],
      userName: one, externalId: nodeCrypto.randomUUID() } };
  });
  await add(id, { scopeMode: "filter", scopeFilter: "(givenName=Anya)" });
  const result = await reconcile(id);
  const asked = sp.sent("GET", "/Users?").map(function (one) {
    return new URL(one.path, "https://localhost").searchParams;
  }).filter(function (one) {
    return !one.get("filter");
  });
  K.check("O1. with no totalResults every page is read, and tooMany " +
          "halves the page", function () {
    assert.strictEqual(result.deprovisioned, others.length,
                       JSON.stringify(result));
    assert.ok(asked.some(function (one) {
      return one.get("count") === "50";
    }));
    assert.ok(asked.some(function (one) {
      return one.get("count") === "3" && Number(one.get("startIndex")) > 1;
    }));
    ["f0", "f1"].forEach(function (one) {
      assert.strictEqual(state.users[one].v, 1);
    });
  });
  state.tooManyAbove = 0;
  state.fail.push({ method: "GET", path: "/Users", query: "filter=",
    status: HttpStatus.BAD_REQUEST, scimType: "tooMany" });
  await person("hank", "Anya", "Hank");
  await drain(id);
  const list = await dead(id);
  await remove(id);
  K.check("O2. a lookup answered tooMany asks for a page of two",
  function () {
    assert.ok(sp.user("hank"));
    assert.ok(sp.sent("GET", "filter=").some(function (one) {
      return /count=2(&|$)/.test(one.path);
    }));
    noDead(list);
  });
  log.debug("Leaving paging().");
}

async function staleDelete() {
  log.debug("Entering staleDelete().");
  sp.fresh();
  const id = "sp-delete";
  await add(id, { scopeMode: "filter", scopeFilter: "(sn=Hank)",
                  deprovision: "delete" });
  await reconcile(id);
  const there = sp.user("hank").id;
  sp.state.fail.push({ method: "DELETE", path: "/Users/",
                       status: HttpStatus.PRECONDITION_FAILED });
  await update(id, { scopeFilter: "(sn=Nobody)" });
  await reconcile(id);
  const list = await dead(id);
  await update(id, { enabled: "false" });
  const off = await act("reconcile", { id: id });
  await remove(id);
  K.check("Q. a DELETE answered 412 re-reads and deletes again with " +
          "If-Match", function () {
    const order = sp.state.requests.filter(function (one) {
      return one.path.includes("/Users/" + there);
    }).map(function (one) {
      return one.method + (one.headers["if-match"] ? "+If-Match" : "");
    }).join(" ");
    assert.match(order, /DELETE\+If-Match GET DELETE\+If-Match/);
    assert.strictEqual(sp.state.users[there], undefined);
    noDead(list);
  });
  K.check("P. a client turned off is not reconciled", function () {
    assert.strictEqual(off.status, HttpStatus.BAD_REQUEST, K.shown(off));
  });
  log.debug("Leaving staleDelete().");
}

async function rate() {
  log.debug("Entering rate().");
  sp.fresh();
  const id = "sp-rate";
  await add(id, { scopeMode: "filter", scopeFilter: "(givenName=Anya)",
                  maxRequestsPerSecond: "4" });
  await reconcile(id);
  const shown = await view(id);
  await remove(id);
  K.check("S. at four a second every request waits for its slot",
  function () {
    const times = sp.state.requests.map(function (one) {
      return one.at;
    });
    assert.strictEqual(String(shown.maxRequestsPerSecond), "4");
    assert.ok(times.length >= 5, times.length + " requests");
    // Arrivals, not sends: 200 ms is allowed for a slow connection, over
    // every pair rather than every neighbour.
    times.forEach(function (from, i) {
      times.slice(i + 1).forEach(function (to, k) {
        assert.ok(to - from >= (k + 1) * 250 - 200, JSON.stringify(times));
      });
    });
  });
  log.debug("Leaving rate().");
}

async function customAttributes() {
  log.debug("Entering customAttributes().");
  for (const one of [["costCenter", "integer", false],
    ["badgeIds", "string", true], ["hiredOn", "date", false],
    ["deskCode", "string", false], ["roomCodes", "string", true]]) {
    await K.ok(K.rb(R) + "/admin-api/policies/define-person-attribute",
               { name: one[0], label: one[0], syntax: one[1],
                 multiValued: one[2] }, "defined " + one[0]);
  }
  sp.fresh();
  const id = "sp-custom";
  await add(id, { scopeMode: "filter", scopeFilter: "(sn=Custom)" });
  await person("cora", "Cora", "Custom", { schemas: [USER, CUSTOM],
    [CUSTOM]: { costCenter: 4711, badgeIds: ["B1", "B2"],
                hiredOn: "2024-01-15", deskCode: "D9",
                roomCodes: ["R1", "R2"] } });
  await drain(id);
  const post = sp.sent("POST", "/Users")[0].body;
  const unread = sp.sent("GET", "/Schemas").length;
  sp.state.customMembers = [{ name: "costCenter", type: "integer" },
    { name: "BADGEIDS", type: "string", multiValued: true },
    { name: "hiredOn", type: "dateTime" },
    { name: "roomCodes", type: "string" },
    { name: "serial", type: "string", mutability: "readOnly" }];
  await done("test-connection", { id: id });
  await title("cora", "Accountant");
  await drain(id);
  const put = lastPut();
  const custom = (await view(id)).discovery.customAttributes;
  K.check("U1. a provider that does not list the extension gets none of " +
          "it, and one that does gets what its /Schemas defines",
  function () {
    assert.strictEqual(post.schemas.indexOf(CUSTOM), -1);
    assert.strictEqual(post[CUSTOM], undefined);
    assert.strictEqual(unread, 0);
    assert.ok(put.schemas.indexOf(CUSTOM) > 0);
    assert.deepStrictEqual(put[CUSTOM], { costCenter: 4711,
      BADGEIDS: ["B1", "B2"], hiredOn: "2024-01-15T00:00:00Z" });
  });
  K.check("U2. the client's page names what is sent and what is not",
  function () {
    assert.strictEqual(custom.offered, true);
    assert.deepStrictEqual(custom.sent.slice().sort(),
                           ["badgeIds", "costCenter", "hiredOn"]);
    assert.deepStrictEqual(custom.notDefined.slice().sort(),
                           ["deskCode", "roomCodes"]);
  });
  await patch("cora", [{ op: "remove", path: CUSTOM + ":costCenter" },
                       { op: "remove", path: CUSTOM + ":badgeIds" }]);
  await drain(id);
  const cleared = lastPut()[CUSTOM];
  sp.state.schemaByIdMissing = true;
  sp.state.customMembers = [{ name: "costCenter", type: "string" }];
  await done("test-connection", { id: id });
  await patch("cora", [{ op: "add", path: CUSTOM + ":costCenter",
                         value: 12 }]);
  await drain(id);
  const text = lastPut()[CUSTOM];
  sp.state.customMembers = null;
  await done("test-connection", { id: id });
  await title("cora", "Auditor");
  await drain(id);
  const without = lastPut();
  await patch("cora", [{ op: "remove", path: CUSTOM + ":costCenter" }]);
  await drain(id);
  sp.state.customMembers = [{ name: "costCenter", type: "string" }];
  await done("test-connection", { id: id });
  await title("cora", "Director");
  await drain(id);
  const late = lastPut()[CUSTOM];
  const list = await dead(id);
  await remove(id);
  K.check("U3. what the entry lost is cleared, also when the provider " +
          "defines the member again only later", function () {
    assert.strictEqual(cleared.costCenter, null);
    assert.deepStrictEqual(cleared.BADGEIDS, []);
    assert.strictEqual(cleared.hiredOn, "2024-01-15T00:00:00Z");
    assert.strictEqual(late.costCenter, null);
    noDead(list);
  });
  K.check("U4. /Schemas is read from the list where /Schemas/{id} is not " +
          "answered, and a provider that stops listing the extension gets " +
          "none of it", function () {
    assert.deepStrictEqual(text, { costCenter: "12" });
    assert.strictEqual(without.schemas.indexOf(CUSTOM), -1);
    assert.strictEqual(without[CUSTOM], undefined);
  });
  log.debug("Leaving customAttributes().");
}

function role(action, username) {
  log.debug("Entering role(). " + action);
  log.debug("Leaving role().");
  return K.ok(K.rb(R) + "/admin-api/rbac/" + action,
              { username: username, role: "write" },
              action + " " + username);
}

async function administrators() {
  log.debug("Entering administrators().");
  sp.fresh();
  const id = "sp-kept";
  await person("ada", "Ada", "Admin");
  await person("lee", "Lee", "Late");
  await role("grant", "ada");
  await group("mixed", ["ada", "lee"]);
  await add(id, { groupMode: "all", scopeMode: "all" });
  await reconcile(id);
  const rows = (await view(id)).keptOut;
  const mixed = sp.group("mixed").body.members;
  K.check("V1. an administrator and a role's group are never sent, and " +
          "the client's page says why", function () {
    assert.strictEqual(sp.user("ada"), null);
    assert.ok(!sp.state.requests.some(function (one) {
      return one.body && one.body.userName === "ada";
    }));
    assert.deepStrictEqual(mixed.map(function (one) {
      return one.value;
    }), [sp.user("lee").id]);
    const ada = rows.filter(function (one) {
      return one.type === "User" && one.uuid === ids.ada;
    })[0];
    assert.strictEqual(ada.reason, "console-role");
    assert.ok(ada.roles.indexOf("write") >= 0);
    const groups = rows.filter(function (one) {
      return one.type === "Group" && one.reason === "role-group";
    });
    assert.ok(groups.some(function (one) {
      return one.roles.indexOf("ADMIN_WRITE") >= 0 && !sp.group(one.name);
    }), JSON.stringify(rows));
  });
  const again = await K.coded(R, "STS-SCIMC-0037", function () {
    return reconcile(id);
  });
  await role("grant", "lee");
  await reconcile(id);
  const off = sp.user("lee").body.active;
  const left = (sp.group("mixed").body.members || []).length;
  const kept = (await view(id)).keptOut;
  await role("revoke", "lee");
  await reconcile(id);
  const back = await view(id);
  await remove(id);
  K.check("V2. each is recorded once; a person who becomes an " +
          "administrator is deactivated, and pushed again afterwards",
  function () {
    const lee = function (one) {
      log.debug("Entering lee().");
      log.debug("Leaving lee().");
      return one.uuid === ids.lee;
    };
    assert.strictEqual(again.rose, 0);
    assert.strictEqual(off, false);
    assert.strictEqual(left, 0);
    assert.ok(kept.some(lee));
    assert.notStrictEqual(sp.user("lee").body.active, false);
    assert.ok(!back.keptOut.some(lee));
    noDead(back.queues.dead);
  });
  sp.fresh().users.there = { id: "there", v: 1, body: { userName: "there",
    externalId: ids.ada, active: true } };
  await add(id, { groupMode: "none", scopeMode: "all" });
  sp.state.fail.push({ method: "PATCH", path: "/Users/there",
                       status: HttpStatus.FORBIDDEN });
  await reconcile(id);
  const refused = await dead(id);
  const untouched = sp.state.users.there.body.active;
  await done("retry-delivery", { id: (refused[0] || {}).id });
  await drain(id);
  const after = sp.state.users.there.body.active;
  const quiet = await reconcile(id);
  await update(id, { scopeMode: "filter",
                     scopeFilter: "(givenName=Anya)" });
  await reconcile(id);
  const narrowed = (await view(id)).keptOut;
  await remove(id);
  K.check("X. an administrator found there by externalId is deactivated: a " +
          "403 is a dead letter, and a retry does it", function () {
    assert.deepStrictEqual(refused.map(function (one) {
      return one.errorCode;
    }), ["STS-SCIMC-0009"]);
    assert.strictEqual(untouched, true);
    assert.strictEqual(after, false);
    assert.strictEqual(quiet.deprovisioned, 0, JSON.stringify(quiet));
  });
  K.check("Z. a narrower scope takes off the list whom it would not push",
  function () {
    assert.deepStrictEqual(narrowed, []);
  });
  log.debug("Leaving administrators().");
}

async function test() {
  log.debug("Entering test().");
  R = await K.realm("spp", "development", { "scim.inventOnCreate": false });
  // A group's members are changed only by somebody who holds Admin Write.
  await scimKit.admin(K, R, "writer", "write");
  scim = scimKit.caller(K, R, scimKit.basic("writer", "anything"));
  sp = await scimKit.provider(K);
  try {
    await refusedClients();
    await pushed();
    await changed();
    await scoped();
    await paused();
    await deadLetters();
    await oauth();
    await certificates();
    await groupModes();
    await adoption();
    await rules();
    await paging();
    await staleDelete();
    await rate();
    await customAttributes();
    await administrators();
  } finally {
    sp.close();
  }
  log.debug("Leaving test().");
}

K.main(test, FLOOR);
