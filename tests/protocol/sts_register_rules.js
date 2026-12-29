// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_register_rules.js
//
// ===========================================================================
// WHAT THE REGISTERS KEEP, TAKE AND ANSWER, over HTTP, in a development and a
// product realm of its own:
//
//   1. a dynamically registered client's stored registration document holds
//      neither its client secret nor its registration access token, in the
//      application's own answer and in the directory's;
//   2. one policy is the root: a disabled one carrying the flag gives it up,
//      a promotion that is refused leaves it, and ten promotions at once
//      leave one;
//   3. ALFA that would lose a rule or a policy is refused, and so is a
//      document nested past the bound;
//   4. a key identifies one device, whoever registers it first; the register
//      answers for a device marked compromised;
//   5. a `wtrealm` an application declares is that application's.
//
// OWNED HERE (local: true). Its realms are removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_register_rules");
const HttpStatus = require('../../common/http_status');

const log = K.log;

function api(w, path, body) {
  log.debug("Entering api(). " + path);
  log.debug("Leaving api().");
  return K.send(K.rb(w.id) + "/admin-api" + path,
                body === undefined ? {} : { json: body });
}

// ------------------------------------------------------------------- 1
async function registration(w) {
  log.debug("Entering registration().");
  log.info("=== 1. [" + w.mode + "] a stored registration ===");
  if (w.mode === "product") {
    await K.set(w.id, "oauth2.openRegistration", true);
  }
  const made = await K.send(K.rb(w.id) + "/oauth2/register", { json: {
    client_name: "Register rules", redirect_uris: ["https://srr.example/cb"],
    token_endpoint_auth_method: "client_secret_basic" } });
  const client = made.json || {};
  K.check("[" + w.mode + "] 1. (a control: a client registered and was " +
          "given both credentials)", function () {
    assert.strictEqual(made.status, HttpStatus.CREATED, K.shown(made));
    assert.ok(client.client_secret && client.registration_access_token,
              Object.keys(client).join());
  });
  for (const path of ["/applications?application=" +
                      encodeURIComponent(client.client_id),
                      "/ldap/applications", "/ldap/directory"]) {
    const r = await api(w, path);
    K.check("[" + w.mode + "] 1. GET " + path.split("?")[0] + " carries " +
            "neither credential", function () {
      assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
      assert.ok(r.text.indexOf(client.client_secret) < 0, "the secret");
      assert.ok(r.text.indexOf(client.registration_access_token) < 0,
                "the registration access token");
    });
  }
  log.debug("Leaving registration().");
}

async function roots(w) {
  log.debug("Entering roots().");
  const r = await api(w, "/xacml/policies");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving roots().");
  return (r.json.policies || r.json.rows || []).filter(function (one) {
    return one.isRoot;
  }).map(function (one) {
    return one.name;
  });
}

// ------------------------------------------------------------------- 2, 3
async function policies(w) {
  log.debug("Entering policies().");
  log.info("=== 2. [" + w.mode + "] one root ===");
  const names = ["srr-one", "srr-two", "srr-three"];
  for (const name of names) {
    await K.ok(K.rb(w.id) + "/admin-api/xacml/create-from-template",
      { name: name, template: "abac", p_subjectAttribute: "employeeType",
        p_subjectValue: "staff" }, "created " + name);
  }
  await K.ok(K.rb(w.id) + "/admin-api/xacml/set-root", { name: names[0] },
             "the first root");
  await K.ok(K.rb(w.id) + "/admin-api/xacml/disable", { name: names[0] },
             "disabled it");
  const over = await api(w, "/xacml/set-root", { name: names[1] });
  const held = await roots(w);
  K.check("[" + w.mode + "] 2. a disabled root gives the flag up",
          function () {
    assert.strictEqual(over.status, HttpStatus.OK, K.shown(over));
    assert.deepStrictEqual(held, [names[1]]);
  });
  const refused = await api(w, "/xacml/set-root", { name: "srr-nobody" });
  const kept = await roots(w);
  K.check("[" + w.mode + "] 2. a refused promotion leaves the root",
          function () {
    assert.ok(refused.status >= HttpStatus.BAD_REQUEST, K.shown(refused));
    assert.deepStrictEqual(kept, [names[1]]);
  });
  await K.ok(K.rb(w.id) + "/admin-api/xacml/enable", { name: names[0] },
             "enabled it");
  await Promise.all(Array.from({ length: 10 }, function (_one, i) {
    return api(w, "/xacml/set-root", { name: names[i % 3] });
  }));
  const after = await roots(w);
  K.check("[" + w.mode + "] 2. ten promotions at once leave one root",
          function () {
    assert.strictEqual(after.length, 1, after.join());
  });

  log.info("=== 3. [" + w.mode + "] what a document may leave out ===");
  const deep = 20000;
  const documents = [
    ["a rule in a policyset", "import-alfa",
     "namespace x { policyset s { apply denyOverrides rule r { deny } " +
     "policy p { apply permitOverrides rule q { permit } } } }"],
    ["a policy in a policy", "import-alfa",
     "namespace x { policy p { apply permitOverrides rule q { permit } " +
     "policy d { apply denyOverrides rule r { deny } } } }"],
    ["ALFA nested past the bound", "import-alfa",
     "namespace x { " + "policyset s { apply denyOverrides ".repeat(deep) +
     "}".repeat(deep) + " }"]
  ];
  for (const one of documents) {
    const r = await api(w, "/xacml/" + one[1],
      { name: "srr-refused", alfa: one[2] });
    K.check("[" + w.mode + "] 3. " + one[0] + " is refused, and said so",
            function () {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, K.shown(r));
      assert.ok(!/call stack/i.test(r.text), r.text.slice(0, 300));
      assert.ok(!/Unknown action/.test(r.text), r.text.slice(0, 300));
    });
  }
  log.debug("Leaving policies().");
}

// ------------------------------------------------------------------- 4
async function devices(w) {
  log.debug("Entering devices().");
  log.info("=== 4. [" + w.mode + "] devices ===");
  const people = ["srr-a-" + K.rand(3), "srr-b-" + K.rand(3)];
  for (const name of people) {
    await K.ok(K.rb(w.id) + "/admin-api/users/create", { username: name,
      invent: false, credential: "none", attributes: { cn: name,
        givenName: "Register", sn: name,
        mail: name + "@" + w.id + ".example.net" } }, "created " + name);
  }
  const key = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" })
    .publicKey.export({ format: "jwk" });
  const made = await Promise.all(Array.from({ length: 8 },
    function (_one, i) {
      return api(w, "/devices/create", { owner: people[i % 2],
        label: "srr " + i, platform: "linux",
        keys: [{ kind: "jwk", value: key }] });
    }));
  const won = made.filter(function (r) {
    return r.status === HttpStatus.OK;
  });
  K.check("[" + w.mode + "] 4. eight registrations of one key at once make " +
          "one device", function () {
    assert.strictEqual(won.length, 1, made.map(function (r) {
      return r.status + " " + r.text.slice(0, 120);
    }).join("\n"));
  });
  const id = won[0].json.device.id;
  await K.ok(K.rb(w.id) + "/admin-api/devices/set-status", { id: id,
    status: "compromised", reason: "lost" }, "compromised");
  const listed = await api(w, "/devices");
  const one = await api(w, "/users/devices?user=" +
    encodeURIComponent(people[0]));
  const two = await api(w, "/users/devices?user=" +
    encodeURIComponent(people[1]));
  K.check("[" + w.mode + "] 4. the register answers for a compromised " +
          "device", function () {
    assert.strictEqual(listed.status, HttpStatus.OK, K.shown(listed));
    assert.strictEqual(one.status, HttpStatus.OK, K.shown(one));
    assert.strictEqual(two.status, HttpStatus.OK, K.shown(two));
    assert.ok((one.text + two.text).indexOf(id) >= 0, "not listed");
  });
  log.debug("Leaving devices().");
}

// ------------------------------------------------------------------- 5
async function wsfed(w) {
  log.debug("Entering wsfed().");
  log.info("=== 5. [" + w.mode + "] whose a wtrealm is ===");
  const realm = "urn:srr:" + w.mode + ":" + K.STAMP;
  const reply = "https://srr-" + K.STAMP + ".example/wsfed";
  await K.ok(K.rb(w.id) + "/admin-api/applications/create", {
    identifier: "srr-app", name: "srr-app", protocols: ["wsfed"],
    fields: { wsfedRealm: [realm], wsfedReplyUrl: [reply] } },
  "created the application");
  const ask = function (wreply) {
    log.debug("Entering ask().");
    log.debug("Leaving ask().");
    return K.send(K.rb(w.id) + "/wsfed?" + new URLSearchParams({
      wa: "wsignin1.0", wtrealm: realm, wreply: wreply }));
  };
  const good = await ask(reply);
  const elsewhere = await ask("https://elsewhere.example/wsfed");
  K.check("[" + w.mode + "] 5. a declared wtrealm is answered with its " +
          "application's own reply address", function () {
    assert.ok(good.status < HttpStatus.BAD_REQUEST, K.shown(good));
    if (w.mode === "product") {
      assert.ok(elsewhere.status >= HttpStatus.BAD_REQUEST,
                K.shown(elsewhere));
    }
  });
  if (w.mode === "product") {
    // A password is set there under a transaction, which is not this job's.
    log.debug("Leaving wsfed(). Product.");
    return;
  }
  await K.ok(K.rb(w.id) + "/admin-api/roles/create-role",
             { role: "srr-role" },
             "created the role");
  await K.ok(K.rb(w.id) + "/admin-api/applications/add", {
    application: "srr-app", attribute: "appRequiredRole",
    value: "srr-role" }, "required the role");
  const name = "srr-w-" + K.rand(3);
  const password = "Srr-" + K.rand(12) + "-9z";
  await K.person(w.id, name, password);
  const b = K.browser();
  const first = await b.go(K.rb(w.id) + "/wsfed?" + new URLSearchParams({
    wa: "wsignin1.0", wtrealm: realm, wreply: reply }));
  const r = await K.signIn(w.id, b, first, name, password);
  K.check("[" + w.mode + "] 5. and the role that application requires is " +
          "asked for", function () {
    // The sign-in screen refuses it, before a session starts.
    assert.ok(r.status >= HttpStatus.BAD_REQUEST, K.shown(r));
    assert.ok(/requires srr-role/.test(r.text), K.shown(r));
    assert.ok(!/name="wresult"/.test(r.text));
  });
  log.debug("Leaving wsfed().");
}

async function test() {
  log.debug("Entering test().");
  for (const mode of ["development", "product"]) {
    const w = { mode: mode, id: await K.realm("srr-" + mode.slice(0, 1),
                                              mode) };
    await registration(w);
    await policies(w);
    await devices(w);
    await wsfed(w);
  }
  log.debug("Leaving test().");
}

K.main(test, 27);
