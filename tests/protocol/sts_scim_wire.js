// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_scim_wire.js
//
// ===========================================================================
// WHAT /scim/v2 ANSWERS, ONE RULE AT A TIME (#444, D12, phase 12).
//
// The checks of `tests/scim_conformance_fixes.js`,
// `tests/scim_created_equals_last_modified.js` and
// `tests/scim_filter_backtracking.js` over the wire, in a development realm:
//
//   S. the published schemas say what the directory holds;
//   M. a manager and a group's members go out as ids with a `$ref`;
//   D. multi-valued members; F. filters; P. If-Match; U. an unknown path;
//   X. an extension patched whole; L. an add of a value held already;
//   I. scim.inventOnCreate; B. pages past the end;
//   C. a new resource's lastModified is its created;
//   T. a text a filter tokeniser would work on for seconds is refused at
//      once, wherever a filter may stand.
//
// NOT CARRIED: a create refused between its two writes (R), which nothing
// outside can cause.
// ===========================================================================

const assert = require("assert");
const kit = require("./oauth_wire_kit.js");
const scimKit = require("./scim_wire_kit.js");
const HttpStatus = require("../../common/http_status");

const K = kit.kit("sts_scim_wire");
const log = K.log;
const USER = scimKit.USER;
const GROUP = scimKit.GROUP;
const ENT = scimKit.ENTERPRISE;
const PATCH = scimKit.PATCH;
const SEARCH = scimKit.SEARCH;
const CLIENT = "sw-client";
const FLOOR = 25;
// Far above an answer's time on a busy machine, far below the tokeniser's.
const BOUND_MS = 5000;
const CRAFTED = "\\a".repeat(28);

const q = encodeURIComponent;

function namesOf(r) {
  log.debug("Entering namesOf().");
  log.debug("Leaving namesOf().");
  return ((r.json && r.json.Resources) || []).map(function (one) {
    return one.userName || one.displayName || "";
  });
}

async function user(scim, userName, extra) {
  log.debug("Entering user(). " + userName);
  const r = await scim("POST", "/Users", Object.assign({ schemas: [USER],
    userName: userName }, extra || {}));
  log.debug("Leaving user().");
  return scimKit.made(r, userName);
}

async function schemas(scim) {
  log.debug("Entering schemas().");
  const users = (await scim("GET", "/Schemas/" + USER)).json;
  const groups = (await scim("GET", "/Schemas/" + GROUP)).json;
  const at = users.attributes;
  K.check("S1. /Schemas lists no User attribute the directory cannot hold",
  function () {
    assert.ok(scimKit.named(at, "userName"));
    ["nickName", "locale", "timezone", "ims", "photos", "roles",
      "entitlements", "x509Certificates"].forEach(function (name) {
      assert.ok(!scimKit.named(at, name), name);
    });
  });
  K.check("S2. emails.type offers only work, and no primary, display or " +
          "middleName is published", function () {
    const emails = scimKit.named(at, "emails").subAttributes;
    assert.deepStrictEqual(scimKit.named(emails, "type").canonicalValues,
                           ["work"]);
    assert.ok(!scimKit.named(emails, "primary") &&
              !scimKit.named(emails, "display"));
    assert.ok(!scimKit.named(scimKit.named(at, "name").subAttributes,
                             "middleName"));
  });
  K.check("S3. a Group member has no display (RFC 7643 section 8.7.1)",
  function () {
    const members = scimKit.named(groups.attributes, "members");
    assert.ok(members && !scimKit.named(members.subAttributes, "display"));
  });
  log.debug("Leaving schemas().");
}

async function references(scim) {
  log.debug("Entering references().");
  const boss = await user(scim, "sw-manager");
  const report = await user(scim, "sw-report", { schemas: [USER, ENT],
    [ENT]: { manager: { value: boss.id } } });
  K.check("M1. a manager goes out as an id with a $ref, never as a DN",
  function () {
    const manager = report[ENT].manager;
    assert.strictEqual(manager.value, boss.id);
    assert.ok(manager.$ref.endsWith("/scim/v2/Users/" + boss.id),
              manager.$ref);
    assert.ok(!/dc=/i.test(JSON.stringify(manager)));
  });
  const narrow = await scim("GET", "/Users/" + report.id +
                            "?attributes=userName");
  K.check("S4. ?attributes=userName still returns schemas", function () {
    assert.ok(Array.isArray(narrow.json.schemas));
    assert.strictEqual(narrow.json.userName, "sw-report");
    assert.strictEqual(narrow.json[ENT], undefined);
  });
  const group = scimKit.made(await scim("POST", "/Groups", {
    schemas: [GROUP], displayName: "sw-group",
    members: [{ value: report.id }] }), "sw-group");
  const emptied = await scim("PATCH", "/Groups/" + group.id, {
    schemas: [PATCH], Operations: [{ op: "remove", path: "members" }] });
  K.check("M2. a member carries a $ref and no display, and a removed " +
          "members is left out", function () {
    const member = group.members[0];
    assert.strictEqual(member.value, report.id);
    assert.strictEqual(member.type, "User");
    assert.strictEqual(member.display, undefined);
    assert.ok(member.$ref.endsWith("/scim/v2/Users/" + report.id));
    assert.strictEqual(emptied.status, HttpStatus.OK, K.shown(emptied));
    assert.strictEqual(emptied.json.members, undefined);
  });
  log.debug("Leaving references().");
  return report;
}

async function values(R, scim, report) {
  log.debug("Entering values().");
  const twice = await user(scim, "sw-dup", {
    emails: [{ value: "dup@example.test", type: "work" },
             { value: "DUP@example.test", type: "work" }],
    phoneNumbers: [{ value: "+1 555 0100", type: "work", primary: false }] });
  const home = await scim("POST", "/Users", { schemas: [USER],
    userName: "sw-home", emails: [{ value: "h@example.test",
                                    type: "home" }] });
  K.check("D. an email sent twice is stored once, primary is not invented, " +
          "and a type the directory cannot hold is refused", function () {
    assert.strictEqual(twice.emails.length, 1);
    assert.strictEqual(twice.phoneNumbers[0].primary, undefined);
    scimKit.refused(home, HttpStatus.BAD_REQUEST, "invalidValue");
  });
  const loose = await scim("GET", "/Users?filter=" +
                           q('userName eq "SW-REPORT"'));
  const exact = await scim("GET", "/Users?filter=" +
                           q('id eq "' + report.id.toUpperCase() + '"'));
  const ordered = await K.coded(R, "STS-SCIM-0082", function () {
    return scim("GET", "/Users?filter=" + q("active gt true"));
  });
  K.check("F. a filter ignores case where the attribute does, and a " +
          "boolean has no order", function () {
    assert.strictEqual(loose.json.totalResults, 1);
    assert.strictEqual(exact.json.totalResults, 0);
    scimKit.refused(ordered.answer, HttpStatus.BAD_REQUEST, "invalidFilter");
    assert.strictEqual(ordered.rose, 1);
  });
  const stale = await K.coded(R, "STS-SCIM-0081", function () {
    return scim("PUT", "/Users/" + report.id, { schemas: [USER],
      userName: "sw-report" }, { "If-Match": 'W/"1"' });
  });
  const star = await scim("PUT", "/Users/" + report.id, { schemas: [USER],
    userName: "sw-report" }, { "If-Match": "*" });
  K.check("P. a write under a version is 412, and under * is done",
  function () {
    assert.strictEqual(stale.answer.status, HttpStatus.PRECONDITION_FAILED);
    assert.strictEqual(stale.rose, 1);
    assert.strictEqual(star.status, HttpStatus.OK, K.shown(star));
  });
  const nowhere = await K.coded(R, "STS-SCIM-0080", function () {
    return scim("GET", "/NoSuchThing");
  });
  K.check("U. an unknown path is a SCIM 404", function () {
    scimKit.refused(nowhere.answer, HttpStatus.NOT_FOUND);
    assert.match(nowhere.answer.headers.get("content-type"), /scim\+json/);
    assert.strictEqual(nowhere.rose, 1);
  });
  log.debug("Leaving values().");
}

async function patches(scim, report) {
  log.debug("Entering patches().");
  const added = await scim("PATCH", "/Users/" + report.id, {
    schemas: [PATCH], Operations: [{ op: "add", path: ENT,
      value: { schemas: [ENT], employeeNumber: "42" } }] });
  const removed = await scim("PATCH", "/Users/" + report.id, {
    schemas: [PATCH], Operations: [{ op: "remove", path: ENT }] });
  K.check("X. an extension that names its own schema is applied, and " +
          "removed whole", function () {
    assert.strictEqual(added.status, HttpStatus.OK, K.shown(added));
    assert.strictEqual(added.json[ENT].employeeNumber, "42");
    assert.strictEqual(removed.status, HttpStatus.OK, K.shown(removed));
    assert.strictEqual(removed.json[ENT], undefined);
  });
  const held = await user(scim, "sw-held", { displayName: "Held Already" });
  await K.sleep(1200);
  const again = await scim("PATCH", "/Users/" + held.id, { schemas: [PATCH],
    Operations: [{ op: "add", path: "displayName",
                   value: "Held Already" }] });
  const after = (await scim("GET", "/Users/" + held.id)).json;
  K.check("L. adding a value held already moves no lastModified",
  function () {
    assert.ok([HttpStatus.OK, HttpStatus.NO_CONTENT]
      .indexOf(again.status) >= 0, K.shown(again));
    assert.strictEqual(after.meta.lastModified, held.meta.lastModified);
  });
  log.debug("Leaving patches().");
}

async function instants(R, scim) {
  log.debug("Entering instants().");
  function same(one) {
    log.debug("Entering same().");
    assert.ok(one.meta.created);
    assert.strictEqual(one.meta.lastModified, one.meta.created);
    log.debug("Leaving same().");
  }
  const plain = await user(scim, "sw-plain");
  await K.set(R, "scim.inventOnCreate", true);
  const filled = await user(scim, "sw-filled");
  await K.set(R, "scim.inventOnCreate", false);
  K.check("I. a create holds only what was sent, and with " +
          "scim.inventOnCreate on is filled in", function () {
    assert.strictEqual(plain.emails, undefined);
    assert.strictEqual(plain.name, undefined);
    assert.ok(Array.isArray(filled.emails));
  });
  // Enough of them that a second is crossed while one is made.
  const many = [];
  for (let i = 0; i < 24; i += 1) {
    many.push(await user(scim, "sw-many-" + i,
                         { displayName: "Many " + i }));
  }
  const group = scimKit.made(await scim("POST", "/Groups", {
    schemas: [GROUP], displayName: "sw-new",
    members: [{ value: plain.id }] }));
  const five = await Promise.all([1, 2, 3, 4, 5].map(function (i) {
    return user(scim, "sw-five-" + i);
  }));
  K.check("C1. a new resource's lastModified is its created", function () {
    [plain, filled, group].concat(many, five).forEach(same);
  });
  await K.sleep(1200);
  const put = await scim("PUT", "/Users/" + plain.id, { schemas: [USER],
    userName: "sw-plain", displayName: "Changed" });
  K.check("C2. a change moves lastModified past created", function () {
    assert.strictEqual(put.status, HttpStatus.OK, K.shown(put));
    assert.strictEqual(put.json.meta.created, plain.meta.created);
    assert.ok(Date.parse(put.json.meta.lastModified) >
              Date.parse(plain.meta.created));
  });
  log.debug("Leaving instants().");
}

async function pages(scim) {
  log.debug("Entering pages().");
  const people = ["a", "b", "c", "d"];
  for (const one of people) {
    await user(scim, "sw-page-" + one);
  }
  for (const one of ["g1", "g2", "g3"]) {
    scimKit.made(await scim("POST", "/Groups", { schemas: [GROUP],
      displayName: "sw-page-" + one }));
  }
  function page(r, total, start, names) {
    log.debug("Entering page().");
    const shown = K.shown(r);
    assert.strictEqual(r.status, HttpStatus.OK, shown);
    assert.strictEqual(r.json.totalResults, total, shown);
    assert.strictEqual(r.json.startIndex, start, shown);
    assert.strictEqual(r.json.itemsPerPage, names.length, shown);
    assert.deepStrictEqual(namesOf(r), names);
    log.debug("Leaving page().");
  }
  const of = "/Users?filter=" + q('userName sw "sw-page-"');
  const whole = await scim("GET", of + "&count=1000&startIndex=1");
  const order = namesOf(whole);
  K.check("B1. every match is on the first page once", function () {
    assert.deepStrictEqual(order.slice().sort(), people.map(function (one) {
      return "sw-page-" + one;
    }));
  });
  const past = [await scim("GET", of + "&count=1000&startIndex=5"),
                await scim("GET", of + "&count=2&startIndex=100"),
                await scim("POST", "/Users/.search", { schemas: [SEARCH],
                  filter: 'userName sw "sw-page-"', startIndex: 5,
                  count: 1000 })];
  const groups = await scim("GET", "/Groups?filter=" +
    q('displayName sw "sw-page-"') + "&count=2&startIndex=9");
  const root = await scim("POST", "/.search", { schemas: [SEARCH],
    startIndex: 100000, count: 2 });
  K.check("B2. a page past the end is empty, for Users, Groups and .search",
  function () {
    page(past[0], 4, 5, []);
    page(past[1], 4, 100, []);
    page(past[2], 4, 5, []);
    page(groups, 3, 9, []);
    assert.ok(root.json.totalResults > 0, K.shown(root));
    page(root, root.json.totalResults, 100000, []);
  });
  const two = await scim("GET", of + "&count=2&startIndex=3");
  const short = await scim("GET", of + "&count=10&startIndex=3");
  const last = await scim("GET", of + "&count=10&startIndex=4");
  K.check("B3. a page says how many it returned", function () {
    page(two, 4, 3, order.slice(2));
    page(short, 4, 3, order.slice(2));
    page(last, 4, 4, order.slice(3));
  });
  const nobody = await scim("GET", "/Users?count=10&filter=" +
                            q('userName eq "sw-page-nobody"'));
  const none = await scim("GET", of + "&count=0");
  const zero = await scim("GET", of + "&count=2&startIndex=0");
  const below = await scim("GET", of + "&count=2&startIndex=-1");
  K.check("B4. no match, a count of 0, and a startIndex below 1",
  function () {
    assert.strictEqual(nobody.json.totalResults, 0);
    assert.strictEqual(nobody.json.itemsPerPage, 0);
    page(none, 4, 1, []);
    page(zero, 4, 1, order.slice(0, 2));
    page(below, 4, 1, order.slice(0, 2));
  });
  log.debug("Leaving pages().");
}

async function tokeniser(R, scim) {
  log.debug("Entering tokeniser().");
  const one = await user(scim, "sw-person");
  const value = 'x" and (a eq "' + CRAFTED + ') or b eq "x';
  const inside = { op: "remove",
                   path: 'emails[value eq "' + CRAFTED + "]" };
  const at = "/Users/" + one.id;
  const ordinary = { filter: 'userName eq "sw-person"',
                     attributes: "userName", excludedAttributes: "userName" };
  const crafted = { filter: 'userName eq "' + CRAFTED,
                    attributes: '"' + CRAFTED,
                    excludedAttributes: '"' + CRAFTED };
  const doors = [
    ["a filter", "GET", "/Users?filter=" + q(crafted.filter)],
    ["attributes", "GET", "/Groups?attributes=" + q(crafted.attributes)],
    ["excludedAttributes", "GET", "/Users?excludedAttributes=" +
      q(crafted.excludedAttributes)],
    ["a search", "POST", "/Users/.search",
      { schemas: [SEARCH], filter: crafted.filter }],
    ["a search at the root", "POST", "/.search",
      { schemas: [SEARCH], filter: crafted.filter }],
    ["a resource id", "GET", "/Users/" + q(value)],
    ["a PATCH path", "PATCH", at, { schemas: [PATCH],
      Operations: [inside] }],
    ["a PATCH value", "PATCH", at, { schemas: [PATCH],
      Operations: [{ op: "remove", path: "emails",
                     value: [{ value: value }] }] }],
    ["a Bulk", "POST", "/Bulk", { schemas: [scimKit.BULK],
      Operations: [{ method: "PATCH", path: at,
        data: { schemas: [PATCH], Operations: [inside] } }] }]];
  Object.keys(ordinary).forEach(function (name) {
    const first = name + "=" + q(ordinary[name]);
    const second = name + "=" + q(crafted[name]);
    doors.push([name + " sent twice", "GET",
                "/Users?" + first + "&" + second]);
    doors.push([name + " sent twice, the other way round", "GET",
                "/Users?" + second + "&" + first]);
  });
  for (const door of doors) {
    const from = Date.now();
    const r = await K.coded(R, "STS-SCIM-0092", function () {
      return scim(door[1], door[2], door[3]);
    });
    const took = Date.now() - from;
    K.check("T. too many escapes in " + door[0] + " is refused at once",
    function () {
      scimKit.refused(r.answer, HttpStatus.BAD_REQUEST, "invalidFilter");
      assert.strictEqual(r.rose, 1);
      assert.ok(took < BOUND_MS, took + " ms");
    });
  }
  const found = await scim("GET", "/Users?filter=" + q(ordinary.filter));
  const few = await scim("GET", "/Users?filter=" +
                         q('userName eq "a\\\\b\\\\c"'));
  const searched = await scim("POST", "/Users/.search", { schemas: [SEARCH],
    filter: ordinary.filter, attributes: ["userName"] });
  K.check("T. ordinary filters still answer", function () {
    assert.strictEqual(found.json.totalResults, 1);
    assert.strictEqual(few.status, HttpStatus.OK, K.shown(few));
    assert.strictEqual(few.json.totalResults, 0);
    assert.strictEqual(searched.json.totalResults, 1);
  });
  log.debug("Leaving tokeniser().");
}

async function test() {
  log.debug("Entering test().");
  const R = await K.realm("scw", "development",
                          { "scim.inventOnCreate": false });
  // A group's members are changed only by somebody who holds Admin Write.
  await scimKit.admin(K, R, CLIENT, "write");
  const scim = scimKit.caller(K, R, scimKit.basic(CLIENT, "anything"));
  await schemas(scim);
  const report = await references(scim);
  await values(R, scim, report);
  await patches(scim, report);
  await instants(R, scim);
  await pages(scim);
  await tokeniser(R, scim);
  log.debug("Leaving test().");
}

K.main(test, FLOOR);
