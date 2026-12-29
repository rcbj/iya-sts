// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_cells_single.js
//
// ===========================================================================
// A SERVICE THAT IS NOT DEPLOYED AS CELLS SAYS SO, AND PLACES NOTHING
// (#444, D12, phase 13; #98).
//
// The single-cell half of the in-process `tests/cell_*.js` files, over the
// wire. What two cells do is the `cells` mode's, in the `sts_cells_*.js`
// jobs beside this one.
//
//   A. `?cell=` on an operation is answered here;
//   B. a SCIM create that names a home cell makes the person here, who is
//      read and changed here;
//   C. the browser is pinned to no cell: no cookie names one;
//   D. GET /admin-api/cells: one cell, no peer, no inter-cell listener, a
//      store that is not tiered;
//   E. the residents of another cell: there is none, at both operations.
//
// It declines in a service that is deployed as cells.
// ===========================================================================

const assert = require("assert");
const kit = require("./oauth_wire_kit.js");
const HttpStatus = require("../../common/http_status");

const K = kit.kit("sts_cells_single");
const log = K.log;
const USER = "urn:ietf:params:scim:schemas:core:2.0:User";
const HOME = "urn:ietf:params:scim:schemas:extension:iya-sts:2.0:User";
const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const TYPE = "application/scim+json";
const OTHER = "cell-b";
const FLOOR = 8;

// The realm's /scim/v2 as a caller the development mode takes by name.
function scim(id, method, path, json) {
  log.debug("Entering scim(). " + method + " " + path);
  log.debug("Leaving scim().");
  return K.send(K.rb(id) + "/scim/v2" + path, { method: method, json: json,
    headers: { "Content-Type": TYPE, Accept: TYPE,
               Authorization: "Basic " + Buffer.from("cs-client:anything")
                 .toString("base64") } });
}

function described(r) {
  log.debug("Entering described().");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  const view = r.json;
  K.check("D1. GET /admin-api/cells: not deployed as cells, no peer",
  function () {
    assert.strictEqual(view.multi, false);
    assert.deepStrictEqual(view.peers, []);
  });
  K.check("D2. no inter-cell listener, and a store of one tier", function () {
    assert.ok(!(view.channel && view.channel.listening),
              JSON.stringify(view.channel));
    assert.strictEqual(view.store && view.store.tiered, false,
                       JSON.stringify(view.store));
  });
  log.debug("Leaving described().");
}

async function residents() {
  log.debug("Entering residents().");
  const people = await K.send(K.base + "/admin-api/cells/people?cell=" +
                              OTHER);
  K.check("E1. another cell's residents: there is no other cell",
  function () {
    assert.strictEqual(people.status, HttpStatus.OK, K.shown(people));
    assert.strictEqual(people.json.cell, OTHER);
    assert.ok(people.json.refused, K.shown(people));
    assert.strictEqual(people.json.people, undefined);
  });
  const page = await K.send(K.base + "/admin-api/cells?people=" + OTHER);
  K.check("E2. and the page's own reading of them says the same",
  function () {
    assert.strictEqual(page.status, HttpStatus.OK, K.shown(page));
    assert.ok(page.json.people && page.json.people.refused,
              JSON.stringify(page.json.people));
  });
  log.debug("Leaving residents().");
}

async function selector(id) {
  log.debug("Entering selector().");
  const r = await K.send(K.base + "/admin-api/realms?per=500&cell=" + OTHER);
  K.check("A. an operation naming a cell is answered here", function () {
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    assert.ok(r.json.realms.some(function (one) {
      return one.id === id;
    }), "this realm is not in the answer");
  });
  log.debug("Leaving selector().");
}

async function provisioned(id) {
  log.debug("Entering provisioned().");
  await K.ok(K.rb(id) + "/admin-api/users/create",
             { username: "cs-client", invent: false }, "created cs-client");
  const body = { schemas: [USER, HOME], userName: "cs-person" };
  body[HOME] = { homeCell: OTHER };
  const r = await scim(id, "POST", "/Users", body);
  K.check("B1. a SCIM create that names a home cell makes the person here",
  function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, K.shown(r));
  });
  const patched = await scim(id, "PATCH", "/Users/" + r.json.id, {
    schemas: [PATCH], Operations: [
      { op: "replace", path: "displayName", value: "Cs Person" }] });
  const read = await scim(id, "GET", "/Users/" + r.json.id);
  K.check("B2. who is read and changed here", function () {
    assert.ok(patched.status === HttpStatus.OK ||
              patched.status === HttpStatus.NO_CONTENT, K.shown(patched));
    assert.strictEqual(read.json && read.json.displayName, "Cs Person",
                       K.shown(read));
  });
  log.debug("Leaving provisioned().");
}

async function pinned(id) {
  log.debug("Entering pinned().");
  const jar = {};
  for (const path of ["/oauth2/authorize?client_id=none", "/portal",
                      "/authn/login"]) {
    await K.send(K.rb(id) + path, { jar: jar });
  }
  K.check("C. no cookie names a cell", function () {
    assert.ok(!Object.keys(jar).some(function (name) {
      return /cell/i.test(name);
    }), Object.keys(jar).join(", "));
  });
  log.debug("Leaving pinned().");
}

async function test() {
  log.debug("Entering test().");
  const r = await K.send(K.base + "/admin-api/cells");
  if (r.json && r.json.multi) {
    log.info("This service is deployed as cells: nothing is asked here.");
    log.debug("Leaving test(). Declined.");
    process.exit(0);
  }
  const id = await K.realm("csg", "development",
                           { "scim.inventOnCreate": false });
  await selector(id);
  await provisioned(id);
  await pinned(id);
  described(r);
  await residents();
  log.debug("Leaving test().");
}

K.main(test, FLOOR);
