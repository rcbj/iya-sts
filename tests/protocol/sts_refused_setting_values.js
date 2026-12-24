// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_refused_setting_values.js
//
// ---------------------------------------------------------------------------
// A VALUE THE SERVICE COULD NOT KEEP ITS WORD ON IS NOT STORED.
//
// Some settings have a type that takes more than their meaning allows: a
// listener under a name that is taken, a role for everybody who registers
// that makes them an administrator. Each is refused when it is written, because the next thing
// to read it is a start, a handshake or a registration, where nobody who
// could correct it is looking.
//
//   A. the service's own, `listeners.custom`. Every write here is one that
//      must be refused, so nothing of the service is changed, and the value
//      is read before and after to hold that;
//   B. a realm's: `selfService.defaultRoles`, `.defaultGroups`
//      (STS-SREG-0012), `.requiredAttributes` (0024),
//      `.defaultAccountStatus`; and, as the control, values of each that are
//      taken.
//
// The codes are an operator's and are in no answer; the unit test
// `registration_policy.js` holds them.
// ---------------------------------------------------------------------------

const assert = require("assert");
const HttpStatus = require("../../common/http_status");
const K = require("./oauth_wire_kit.js").kit("sts_refused_setting_values");
const log = K.log;

const OF_THE_SERVICE = [
  ["listeners.custom", "[{\"id\":\"main\",\"port\":19443," +
    "\"publicBaseUrl\":\"https://a.example\"}]", /main/],
  ["listeners.custom", "[{\"id\":\"clear\",\"port\":19443," +
    "\"publicBaseUrl\":\"http://a.example\"}]", /publicBaseUrl/]
];
const OF_A_REALM = [
  ["selfService.defaultRoles", "REPORT_USE,ADMIN_WRITE", /ADMIN_WRITE/],
  ["selfService.defaultRoles", "EVERYBODY", /EVERYBODY/],
  ["selfService.defaultRoles", "no-such-role", /no-such-role/],
  ["selfService.defaultGroups", "Admin-Write", /Admin-Write/],
  ["selfService.requiredAttributes", "givenName,employeeType",
    /employeeType/],
  ["selfService.defaultAccountStatus", "suspended", /inactive/]
];
const TAKEN = [
  ["selfService.defaultRoles", "REPORT_USE"],
  ["selfService.defaultGroups", "readers"],
  ["selfService.requiredAttributes", "givenName,sn"],
  ["selfService.defaultAccountStatus", "active"]
];

function post(path, body) {
  log.debug("Entering post(). " + path);
  log.debug("Leaving post().");
  return K.send(K.base + path, { json: body });
}

// One setting's row as GET /admin-api/config draws it.
async function valueOf(api, key) {
  log.debug("Entering valueOf(). " + key);
  const r = await K.send(K.base + api + "/admin-api/config");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  let found;
  (function walk(at) {
    if (!at || typeof at !== "object") {
      return;
    }
    if (at.key === key && "value" in at) {
      found = at.value;
    }
    Object.keys(at).forEach(function (k) {
      walk(at[k]);
    });
  })(r.json);
  assert.notStrictEqual(found, undefined, "no row for " + key);
  log.debug("Leaving valueOf().");
  return JSON.stringify(found);
}

async function refused(realm, rows) {
  log.debug("Entering refused(). " + (realm || "the service"));
  const api = realm ? "/realm/" + realm : "";
  for (const row of rows) {
    const before = await valueOf(api, row[0]);
    const r = realm
      ? await post("/admin-api/realms/set",
                   { id: realm, key: row[0], value: row[1] })
      : await post("/admin-api/config/set", { key: row[0], value: row[1] });
    const after = await valueOf(api, row[0]);
    K.check(row[0] + " is not set to " + row[1], function () {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, K.shown(r));
      assert.ok(row[2].test(r.text), K.shown(r));
      assert.strictEqual(after, before);
    });
  }
  log.debug("Leaving refused().");
}

async function test() {
  log.debug("Entering test().");
  await refused("", OF_THE_SERVICE);
  const realm = await K.realm("refused", "development");
  await refused(realm, OF_A_REALM);
  for (const row of TAKEN) {
    await K.set(realm, row[0], row[1]);
    const now = await valueOf("/realm/" + realm, row[0]);
    K.check(row[0] + " is set to " + row[1], function () {
      row[1].split(",").forEach(function (one) {
        assert.ok(now.indexOf(one) >= 0, now);
      });
    });
  }
  log.debug("Leaving test().");
}

K.main(test, 12);
