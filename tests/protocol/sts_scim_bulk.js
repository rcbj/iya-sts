// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_scim_bulk.js
//
// ===========================================================================
// A SCIM BULK, EACH OPERATION BY ITSELF (#444; RFC 7644 section 3.7).
//
//   A. TWO BULKS AT ONCE OVER ONE GROUP, each adding members of its own:
//      every operation is answered as done, and the group holds them all. An
//      operation somebody else was faster with is the service's to do again,
//      since the client cannot send one operation of a Bulk again.
//   B. AN OPERATION THAT FAILS does not take the others with it.
//   C. failOnErrors: the operations after the last error allowed are not
//      done and not answered.
//   D. A bulkId REFERENCE to another operation is resolved, and one to an
//      operation that failed is refused with 412.
//
// Every write is in a throwaway development realm, which verifies no SCIM
// credential and requires one. `local: true`: this repository's /scim/v2.
// ===========================================================================

"use strict";

const assert = require("assert");
const HttpStatus = require("../../common/http_status");
const names = require("./random_username.js");
const log = require("bunyan").createLogger({ name: "sts_scim_bulk",
  level: process.env.LOG_LEVEL || "info" });

const stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
const base = String(process.env.OID4VCI_ISSUER_URL ||
                    stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const REALM = "sbk" + names.runStamp().toLowerCase()
  .replace(/[^a-z0-9]/g, "").slice(-12);
const BULK = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const USER = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PROVISIONER = "sbk-provisioner";
const EACH = 12;
const FLOOR = 10;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check(). " + what);
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

async function call(method, url, body, headers) {
  log.debug("Entering call(). " + method + " " + url);
  const r = await fetch(url, { method: method, redirect: "manual",
    headers: Object.assign({ "Content-Type": "application/json" },
                           headers || {}),
    body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in call(): " + ((e && e.message) || e));
    // Not JSON; `text` carries it into the message.
    json = null;
  }
  log.debug("Leaving call(). " + r.status);
  return { status: r.status, json: json, text: text };
}

function scim(method, path, body) {
  log.debug("Entering scim(). " + method + " " + path);
  log.debug("Leaving scim().");
  return call(method, base + "/realm/" + REALM + "/scim/v2" + path, body,
              { "Content-Type": "application/scim+json",
                Accept: "application/scim+json",
                Authorization: "Basic " +
                  Buffer.from(PROVISIONER + ":anything")
                    .toString("base64") });
}

// The operations a Bulk answered, each `{ status, ... }`.
async function bulk(operations, failOnErrors) {
  log.debug("Entering bulk(). " + operations.length);
  const body = { schemas: [BULK], Operations: operations };
  if (failOnErrors) {
    body.failOnErrors = failOnErrors;
  }
  const answer = await scim("POST", "/Bulk", body);
  assert.strictEqual(answer.status, HttpStatus.OK,
                     answer.text.slice(0, 400));
  log.debug("Leaving bulk().");
  return answer.json.Operations;
}

function statuses(operations) {
  log.debug("Entering statuses().");
  log.debug("Leaving statuses().");
  return operations.map(function (one) {
    return Number(one.status);
  });
}

function person(name) {
  log.debug("Entering person(). " + name);
  log.debug("Leaving person().");
  return { method: "POST", path: "/Users", bulkId: name,
           data: { schemas: [USER], userName: name,
                   name: { givenName: "Bulk", familyName: name } } };
}

function idOf(operation) {
  log.debug("Entering idOf().");
  log.debug("Leaving idOf().");
  return String(operation.location).split("/").pop();
}

async function known(name) {
  log.debug("Entering known(). " + name);
  const found = await scim("GET", "/Users?filter=" +
                           encodeURIComponent("userName eq \"" + name + "\""));
  assert.strictEqual(found.status, HttpStatus.OK, found.text.slice(0, 300));
  log.debug("Leaving known().");
  return found.json.totalResults === 1;
}

async function membersOf(id) {
  log.debug("Entering membersOf().");
  const read = await scim("GET", "/Groups/" + id);
  assert.strictEqual(read.status, HttpStatus.OK, read.text.slice(0, 300));
  log.debug("Leaving membersOf().");
  return (read.json.members || []).map(function (one) {
    return one.value;
  }).sort();
}

function join(group, member) {
  log.debug("Entering join().");
  log.debug("Leaving join().");
  return { method: "PATCH", path: "/Groups/" + group,
           data: { schemas: [PATCH],
                   Operations: [{ op: "add", path: "members",
                                  value: [{ value: member }] }] } };
}

async function twoAtOnce() {
  log.debug("Entering twoAtOnce().");
  log.info("=== A. two Bulks at once over one group ===");
  const people = [];
  for (let i = 0; i < 2 * EACH; i += 1) {
    people.push(person("race" + i));
  }
  const made = await bulk(people);
  check("the people are created", function () {
    assert.deepStrictEqual(statuses(made), people.map(function () {
      return HttpStatus.CREATED;
    }));
  });
  const ids = made.map(idOf);
  const group = await scim("POST", "/Groups",
                           { schemas: [GROUP], displayName: "raced" });
  assert.strictEqual(group.status, HttpStatus.CREATED,
                     group.text.slice(0, 300));
  const both = await Promise.all([ids.slice(0, EACH), ids.slice(EACH)]
    .map(function (half) {
      return bulk(half.map(function (id) {
        return join(group.json.id, id);
      }));
    }));
  check("every operation of both is done", function () {
    both.forEach(function (operations) {
      assert.strictEqual(operations.length, EACH);
      operations.forEach(function (one) {
        assert.ok([HttpStatus.OK, HttpStatus.NO_CONTENT]
          .indexOf(Number(one.status)) >= 0, JSON.stringify(one));
      });
    });
  });
  const members = await membersOf(group.json.id);
  check("the group holds the members of both", function () {
    assert.deepStrictEqual(members, ids.slice().sort());
  });
  log.debug("Leaving twoAtOnce().");
}

async function oneFails() {
  log.debug("Entering oneFails().");
  log.info("=== B. an operation that fails ===");
  const gone = { method: "DELETE",
                 path: "/Users/00000000-0000-4000-8000-000000000000" };
  const mixed = await bulk([person("before"), gone, person("after")]);
  const there = [await known("before"), await known("after")];
  check("only the one that fails is refused", function () {
    assert.deepStrictEqual(statuses(mixed), [HttpStatus.CREATED,
      HttpStatus.NOT_FOUND, HttpStatus.CREATED]);
  });
  check("and the others are kept", function () {
    assert.deepStrictEqual(there, [true, true]);
  });

  log.info("=== C. failOnErrors ===");
  const some = await bulk([gone, person("allowed"), gone, person("toolate")],
                          2);
  const kept = [await known("allowed"), await known("toolate")];
  check("nothing is answered after the last error allowed", function () {
    assert.deepStrictEqual(statuses(some), [HttpStatus.NOT_FOUND,
      HttpStatus.CREATED, HttpStatus.NOT_FOUND]);
  });
  check("nor done", function () {
    assert.deepStrictEqual(kept, [true, false]);
  });
  log.debug("Leaving oneFails().");
}

async function references() {
  log.debug("Entering references().");
  log.info("=== D. what refers to another operation ===");
  const team = function (name, member) {
    return { method: "POST", path: "/Groups", bulkId: name,
             data: { schemas: [GROUP], displayName: name,
                     members: [{ value: "bulkId:" + member }] } };
  };
  const made = await bulk([person("later"), team("ahead", "later")]);
  check("an operation and the one that refers to it are done", function () {
    assert.deepStrictEqual(statuses(made),
                           [HttpStatus.CREATED, HttpStatus.CREATED],
                           JSON.stringify(made));
  });
  const members = await membersOf(idOf(made[1]));
  check("and the reference is the other's id", function () {
    assert.deepStrictEqual(members, [idOf(made[0])]);
  });
  const failed = await bulk([person("later"), team("lost", "later")]);
  check("one to an operation that failed is refused", function () {
    assert.deepStrictEqual(statuses(failed), [HttpStatus.CONFLICT,
      HttpStatus.PRECONDITION_FAILED]);
  });
  log.debug("Leaving references().");
}

async function test() {
  log.debug("Entering test().");
  const made = await call("POST", base + "/admin-api/realms/create", {
    id: REALM, domain: REALM + ".example.net", name: "SCIM Bulk",
    overrides: { "global.mode": "development" } });
  assert.ok(made.status === HttpStatus.OK && made.json && made.json.ok,
            "created the realm: " + made.status + " " +
            made.text.slice(0, 300));
  // A group's members are a protected field (#2971): the caller has to hold
  // ADMIN_WRITE in this realm.
  const api = base + "/realm/" + REALM + "/admin-api";
  for (const [path, body] of [
    ["/users/create", { username: PROVISIONER, invent: false }],
    ["/rbac/grant", { username: PROVISIONER, role: "write" }]]) {
    const done = await call("POST", api + path, body);
    assert.ok(done.status === HttpStatus.OK && done.json && done.json.ok,
              path + ": " + done.status + " " + done.text.slice(0, 300));
  }
  await twoAtOnce();
  await oneFails();
  await references();
  // A FLOOR on the count: a section that stops running must fail the job.
  assert.ok(checks >= FLOOR,
            "only " + checks + " checks ran; a section stopped running.");
  log.info(checks + " checks passed.");
  log.debug("Leaving test().");
}

test().then(function () {
  log.info("Test completed successfully.");
}).catch(function (e) {
  log.error((e && e.stack) || String(e));
  process.exit(1);
});
