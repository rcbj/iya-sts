// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: sts_risk_realm_admin.js
//
// ===========================================================================
// A REALM'S OWN ADMINISTRATOR AND RISK, OVER THE WIRE (#62; #444 D12).
//
// `tests/risk_realm_admin.js` asks the console's gate and the view itself.
// Here somebody granted Admin Write in one realm signs in to its console,
// and asks the two operations the pages are drawn from with their token:
//
//   1. the view is their realm's: its two operator lists, no service
//      dataset, no provider's terms, no settings;
//   2. the scoring view is their realm's and has nothing of the process,
//      which the service's administrator is shown;
//   3. their own realm's operator list is theirs to change;
//   4. a service dataset, a provider's terms and another realm's list are
//      refused (STS-API-0112), and change nothing.
//
// OWNED HERE (local: true). Its realms are removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_risk_realm_admin");
const risk = require("./risk_wire_kit.js").riskKit(K);
const consoleSignIn = require("./console_signin.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const WHO = "rra-admin";
let R = null;
let other = null;

// The operator lists of a realm that hold anything, as the service's
// administrator sees them.
async function active(id) {
  log.debug("Entering active().");
  const r = await K.send(K.rb(id) + "/admin-api/risk");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving active().");
  return r.json.datasets.filter(function (one) {
    return one.perRealm && one.activeVersion;
  }).map(function (one) {
    return one.dataset;
  });
}

async function views(client) {
  log.debug("Entering views().");
  const mine = await client.api("GET", "/admin-api/risk");
  const service = await K.send(K.base + "/admin-api/risk");
  K.check("1. a realm administrator sees their realm's two operator lists " +
          "and nothing of the service's", function () {
    assert.strictEqual(mine.status, HttpStatus.OK, mine.text);
    assert.strictEqual(mine.json.realm, R);
    assert.strictEqual(mine.json.realmOnly, true);
    assert.deepStrictEqual(mine.json.datasets.map(function (one) {
      return one.dataset + " " + one.realm;
    }).sort(), [risk.ALLOW + " " + R, risk.DENY + " " + R]);
    assert.deepStrictEqual([mine.json.providers, mine.json.acceptances],
                           [[], []]);
    assert.strictEqual(mine.json.settings, undefined);
    assert.ok(service.json.datasets.length > 2 &&
              service.json.providers.length > 0 && service.json.settings);
  });
  const scoring = await client.api("GET", "/admin-api/risk/metrics");
  const all = await K.send(K.base + "/admin-api/risk/metrics");
  K.check("2. their scoring view has nothing of the process", function () {
    assert.strictEqual(scoring.status, HttpStatus.OK, scoring.text);
    assert.strictEqual(scoring.json.realm, R);
    assert.strictEqual(scoring.json.process, undefined);
    assert.ok(all.json.process);
  });
  log.debug("Leaving views().");
}

function load(client, fields) {
  log.debug("Entering load().");
  log.debug("Leaving load().");
  return client.api("POST", "/admin-api/risk/import", Object.assign(
    { format: "ip-list", content: risk.NOWHERE, version: "rra-" + K.STAMP },
    fields));
}

async function acts(client) {
  log.debug("Entering acts().");
  const own = await load(client, { dataset: risk.DENY, realm: R });
  const now = await active(R);
  K.check("3. their own realm's operator list is theirs to change",
  function () {
    assert.strictEqual(own.status, HttpStatus.OK, own.text);
    assert.deepStrictEqual(now, [risk.DENY]);
  });
  const refused = [];
  for (const [what, act] of [
    ["a service dataset", function () {
      return load(client, { dataset: "iplist.reputation" });
    }],
    ["a provider's terms", function () {
      return client.api("POST", "/admin-api/risk/accept-terms",
                        { provider: "firehol" });
    }],
    ["another realm's list", function () {
      return load(client, { dataset: risk.DENY, realm: other });
    }]]) {
    const got = await K.coded(R, "STS-API-0112", act);
    refused.push([what, got.answer.status, got.rose >= 1]);
  }
  const theirs = await active(other);
  K.check("4. a service dataset, a provider's terms and another realm's " +
          "list are refused (STS-API-0112)", function () {
    refused.forEach(function (one) {
      assert.strictEqual(one[1], HttpStatus.FORBIDDEN, JSON.stringify(one));
      assert.strictEqual(one[2], true, one[0] + ": no STS-API-0112 row");
    });
    assert.deepStrictEqual(theirs, []);
  });
  log.debug("Leaving acts().");
}

async function test() {
  log.debug("Entering test().");
  R = await risk.riskRealm("rra");
  other = await risk.riskRealm("rrb");
  await K.set(R, "risk.assessSignIns", false);
  await K.person(R, WHO, risk.PASSWORD);
  await K.ok(K.rb(R) + "/admin-api/rbac/grant",
             { username: WHO, role: "write" }, "granted Admin Write");
  await K.send(K.rb(R) + "/admin");
  const client = await consoleSignIn.signInToTheConsole(K.rb(R), WHO, log,
    { password: risk.PASSWORD });
  await views(client);
  await acts(client);
  log.debug("Leaving test().");
}

K.main(test, 4);
