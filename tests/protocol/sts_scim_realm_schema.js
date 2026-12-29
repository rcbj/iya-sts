// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_scim_realm_schema.js
//
// ===========================================================================
// WHAT /Schemas SAYS OF ONE REALM, AND WHAT A WRITE IS HELD TO (#444, D12,
// phase 12): `tests/scim_realm_schema.js` over the wire.
//
//   S. A product realm with an attribute policy and three custom attributes
//      marks what the policy requires; a development realm with one custom
//      attribute marks nothing; neither sees the other's, and a realm that
//      defines none lists no extension.
//   W. In the product realm a create without a required value is refused, a
//      value its syntax refuses is refused, and a complete one is stored
//      and answered; a PUT that leaves the extension out leaves the values
//      alone, and one that names it replaces them all.
// ===========================================================================

const assert = require("assert");
const kit = require("./oauth_wire_kit.js");
const scimKit = require("./scim_wire_kit.js");
const HttpStatus = require("../../common/http_status");

const K = kit.kit("sts_scim_realm_schema");
const log = K.log;
const USER = scimKit.USER;
const CUSTOM = scimKit.CUSTOM;
const PASSWORD = "Srs-Client-Pass-2026-!" + K.rand(3);
const CLIENT = "srs-client";
const WANDA = "srs-wanda";
const FLOOR = 14;

function define(id, fields) {
  log.debug("Entering define(). " + fields.name);
  log.debug("Leaving define().");
  return K.ok(K.rb(id) + "/admin-api/policies/define-person-attribute",
              fields, "defined " + fields.name);
}

function requiring(id, names) {
  log.debug("Entering requiring().");
  log.debug("Leaving requiring().");
  return K.ok(K.rb(id) + "/admin-api/policies/save-attributes-policy",
              { requiredAttributes: names }, "the policy requires " + names);
}

function extension(r) {
  log.debug("Entering extension().");
  log.debug("Leaving extension().");
  return ((r.json && r.json.schemaExtensions) || []).filter(function (one) {
    return one.schema === CUSTOM;
  })[0];
}

async function documents(P, D, N) {
  log.debug("Entering documents().");
  const named = scimKit.named;
  const user = (await P("GET", "/Schemas/" + USER)).json;
  const at = user.attributes;
  K.check("S1. the product realm marks name, name.familyName and " +
          "name.givenName, and not name.formatted", function () {
    const name = named(at, "name");
    assert.strictEqual(name.required, true);
    assert.strictEqual(named(name.subAttributes, "familyName").required,
                       true);
    assert.strictEqual(named(name.subAttributes, "givenName").required,
                       true);
    assert.notStrictEqual(named(name.subAttributes, "formatted").required,
                          true);
  });
  K.check("S2. emails and phoneNumbers are required, and phoneNumbers " +
          "says of which type", function () {
    assert.strictEqual(named(at, "emails").required, true);
    assert.strictEqual(named(at, "phoneNumbers").required, true);
    assert.match(named(at, "phoneNumbers").description,
                 /type "work" \(telephoneNumber\)/);
    assert.notStrictEqual(named(at, "displayName").required, true);
    assert.strictEqual(named(at, "userName").required, true);
  });
  K.check("S3. a required attribute no SCIM member carries is named",
  function () {
    assert.match(user.description,
                 /also requires roomNumber, which no SCIM member carries/);
  });
  const all = await P("GET", "/Schemas");
  const type = await P("GET", "/ResourceTypes/User");
  K.check("S4. the realm's own custom attributes are listed, typed, and " +
          "the extension is required where one of them is", function () {
    const custom = all.json.Resources.filter(function (one) {
      return one.id === CUSTOM;
    })[0].attributes;
    assert.strictEqual(named(custom, "costCentreCode").type, "integer");
    assert.strictEqual(named(custom, "costCentreCode").required, true);
    assert.strictEqual(named(custom, "badgeIds").type, "string");
    assert.strictEqual(named(custom, "badgeIds").multiValued, true);
    assert.notStrictEqual(named(custom, "hiredOn").required, true);
    assert.ok(!named(custom, "deskCode"));
    assert.strictEqual(extension(type).required, true);
  });
  const dev = (await D("GET", "/Schemas/" + USER)).json.attributes;
  const own = await D("GET", "/Schemas/" + CUSTOM);
  K.check("S5. the development realm marks nothing, and lists its own",
  function () {
    const name = named(dev, "name");
    assert.notStrictEqual(name.required, true);
    assert.notStrictEqual(named(name.subAttributes, "familyName").required,
                          true);
    assert.notStrictEqual(named(dev, "emails").required, true);
    assert.deepStrictEqual(own.json.attributes.map(function (one) {
      return one.name;
    }), ["deskCode"]);
  });
  const empty = await N("GET", "/Schemas/" + CUSTOM);
  const without = await N("GET", "/Schemas");
  const plain = await N("GET", "/ResourceTypes/User");
  K.check("S6. a realm that defines none lists no extension", function () {
    assert.strictEqual(empty.status, HttpStatus.OK, K.shown(empty));
    assert.deepStrictEqual(empty.json.attributes, []);
    assert.ok(Array.isArray(plain.json.schemaExtensions));
    assert.strictEqual(extension(plain), undefined);
    const list = without.json.Resources;
    assert.ok(!list.some(function (one) {
      return one.id === CUSTOM;
    }));
    assert.strictEqual(without.json.totalResults, list.length);
  });
  log.debug("Leaving documents().");
}

function wanda(custom) {
  log.debug("Entering wanda().");
  const out = { schemas: custom ? [USER, CUSTOM] : [USER], userName: WANDA,
    name: { givenName: "Wanda", familyName: "Writer" },
    emails: [{ value: WANDA + "@example.test", type: "work" }],
    phoneNumbers: [{ value: "+46 8 123 456", type: "work" }] };
  if (custom) {
    out[CUSTOM] = custom;
  }
  log.debug("Leaving wanda().");
  return out;
}

async function writes(R, P) {
  log.debug("Entering writes().");
  // What the directory holds, as the person's page lists it.
  const held = async function (name) {
    log.debug("Entering held(). " + name);
    const r = await K.send(K.rb(R) + "/admin-api/users?user=" + WANDA);
    const row = r.json.attributeEditor.attributes.filter(function (one) {
      return one.name.toLowerCase() === name.toLowerCase();
    })[0];
    log.debug("Leaving held().");
    return ((row && row.values) || []).map(String);
  };
  const missing = await P("POST", "/Users", wanda({ hiredOn: "2026-01-31" }));
  K.check("W1. a create without the required value is refused", function () {
    scimKit.refused(missing, HttpStatus.BAD_REQUEST, "invalidValue");
    assert.match(missing.json.detail, /costCentreCode/);
  });
  const bad = await K.coded(R, "STS-SCIM-0087", function () {
    return P("POST", "/Users", wanda({ costCentreCode: 42,
                                       hiredOn: "2026-13-45" }));
  });
  const nobody = await P("GET", "/Users?filter=" +
    encodeURIComponent('userName eq "' + WANDA + '"'));
  K.check("W2. a value its syntax refuses is refused, and nobody is made",
  function () {
    scimKit.refused(bad.answer, HttpStatus.BAD_REQUEST, "invalidValue");
    assert.match(bad.answer.json.detail, /hiredOn/);
    assert.strictEqual(bad.rose, 1);
    assert.strictEqual(nobody.json.totalResults, 0);
  });
  const one = scimKit.made(await P("POST", "/Users", wanda({
    costCentreCode: 42, badgeIds: ["b-1", "b-2"],
    hiredOn: "2026-01-31" })));
  const stored = { cost: await held("costCentreCode"),
                   hired: await held("hiredOn"),
                   badges: await held("badgeIds") };
  K.check("W3. a complete create answers each value, and the directory " +
          "holds its normal form", function () {
    assert.deepStrictEqual(one[CUSTOM], { costCentreCode: 42,
      badgeIds: ["b-1", "b-2"], hiredOn: "2026-01-31" });
    assert.ok(one.schemas.indexOf(CUSTOM) >= 0);
    assert.deepStrictEqual(stored.cost, ["42"]);
    assert.deepStrictEqual(stored.hired, ["20260131"]);
    assert.deepStrictEqual(stored.badges.slice().sort(), ["b-1", "b-2"]);
  });
  const at = "/Users/" + one.id;
  const without = await P("PUT", at, wanda(null));
  K.check("W4. a PUT that leaves the extension out leaves the values alone",
  function () {
    assert.strictEqual(without.status, HttpStatus.OK, K.shown(without));
    assert.deepStrictEqual(without.json[CUSTOM], one[CUSTOM]);
  });
  const patched = await P("PATCH", at, { schemas: [scimKit.PATCH],
    Operations: [
      { op: "replace", path: CUSTOM + ":costCentreCode", value: 7 },
      { op: "remove", path: CUSTOM + ":badgeIds" }] });
  K.check("W5. a PATCH replaces one value, removes another and leaves the " +
          "third", function () {
    assert.strictEqual(patched.status, HttpStatus.OK, K.shown(patched));
    assert.deepStrictEqual(patched.json[CUSTOM],
                           { costCentreCode: 7, hiredOn: "2026-01-31" });
  });
  const whole = await P("PUT", at, wanda({ costCentreCode: 9 }));
  const taken = await P("PUT", at, wanda({ badgeIds: ["b-3"] }));
  const after = await P("GET", at);
  K.check("W6. a PUT that names the extension replaces every value, and " +
          "one that takes the required value away is refused", function () {
    assert.strictEqual(whole.status, HttpStatus.OK, K.shown(whole));
    scimKit.refused(taken, HttpStatus.BAD_REQUEST, "invalidValue");
    assert.deepStrictEqual(after.json[CUSTOM], { costCentreCode: 9 });
  });
  const found = await P("GET", "/Users?filter=" +
    encodeURIComponent(CUSTOM + ":costCentreCode eq 9"));
  K.check("W7. a filter on a custom attribute finds the person", function () {
    assert.strictEqual(found.json.totalResults, 1, K.shown(found));
    assert.strictEqual(found.json.Resources[0].userName, WANDA);
  });
  log.debug("Leaving writes().");
}

async function test() {
  log.debug("Entering test().");
  const R = await K.realm("srsp", "product", {
    "authn.allowOptionalSecondFactor": true,
    "security.allowUnscopedPeople": true });
  const dev = await K.realm("srsd", "development");
  const none = await K.realm("srsn", "development");
  await K.person(R, CLIENT, PASSWORD);
  await K.ok(K.rb(R) + "/admin-api/rbac/grant",
             { username: CLIENT, role: "write" }, "granted " + CLIENT);
  await scimKit.admin(K, dev, CLIENT, "write");
  await define(R, { name: "costCentreCode", label: "Cost centre",
    syntax: "integer", description: "Finance's code." });
  await define(R, { name: "badgeIds", label: "Badges", syntax: "string",
                    multiValued: true });
  await define(R, { name: "hiredOn", label: "Hired on", syntax: "date" });
  await define(dev, { name: "deskCode", label: "Desk", syntax: "string" });
  await requiring(R, ["givenName", "mail", "telephoneNumber", "roomNumber",
                     "costCentreCode"]);
  const auth = scimKit.basic(CLIENT, PASSWORD);
  const P = scimKit.caller(K, R, auth);
  const D = scimKit.caller(K, dev, auth);
  await documents(P, D, scimKit.caller(K, none, auth));
  // roomNumber, which no SCIM member carries, would refuse every create.
  await requiring(R, ["givenName", "mail", "telephoneNumber",
                     "costCentreCode"]);
  await writes(R, P);
  const dee = scimKit.made(await D("POST", "/Users", {
    schemas: [USER, CUSTOM], userName: "srs-dee",
    [CUSTOM]: { deskCode: "D-12" } }));
  K.check("D. the development realm takes a custom value and requires " +
          "nothing else", function () {
    assert.deepStrictEqual(dee[CUSTOM], { deskCode: "D-12" });
  });
  log.debug("Leaving test().");
}

K.main(test, FLOOR);
