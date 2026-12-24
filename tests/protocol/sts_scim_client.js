// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_scim_client.js
//
// ---------------------------------------------------------------------------
// THE OUTBOUND SCIM CLIENT, OVER HTTP, INTO THIS SERVICE'S OWN /scim/v2
// (#552, 2026-10-13).
//
// What #552 promised beside the in-process test (`tests/scim_client.js`,
// which drives the client against a fake service provider written in the
// test): "a client in one realm provisioning into ANOTHER realm's own
// /scim/v2 on the same service". Two throwaway realms:
//
//   * the TARGET realm is the service provider. Its /scim/v2 needs a
//     credential in both modes, so a confidential client is registered there
//     (client_credentials, client_secret_basic) and declared for scim:read
//     and scim:write (#110: the SCIM scopes are issued only to a client whose
//     oauthAllowedScope declares them) — what sts_scim_conformance.js does —
//     and made a member of the realm's ADMIN_WRITE role, because a group's
//     members are a protected field (#2971);
//   * the SOURCE realm holds a person, a group with that person in it, and a
//     scim-client application entry (POST /admin-api/scim/clients/add-client)
//     pointed at the target's /scim/v2, authenticating with OAuth 2.0
//     client_credentials at the TARGET realm's token endpoint.
//
// Then, over HTTP only:
//   1. test-connection reads the target's discovery documents;
//   2. a reconciliation pushes the person and the group; the target's
//      /scim/v2 holds a User whose externalId is the source entry's UUID
//      (the person's `sub` is urn:uuid:<that>) and a Group naming that
//      User's id as a member;
//   3. a change (`title`) propagates; and the realm's CUSTOM ATTRIBUTE
//      (#2732): both realms define `costCenter` (an integer) before the
//      client exists, so the target's /ResourceTypes lists the
//      CustomAttributes extension and its /Schemas defines the member at
//      whichever node reads the discovery; a value set in the source
//      arrives at the target as a number, and a changed value replaces it;
//      twelve quick changes, each while the row may be being sent, end with
//      the last one at the target (#1906);
//      and before those (#1590 P6), a REFUSED field-grid save carrying a
//      new title — refused whole for two values of an attribute that
//      holds one — never reaches the target: each costCenter delivery after it
//      finds the title step 3 set;
//   4. a disable propagates as `active: false` (#552: a disabled account is
//      always active false there, whatever deprovisioning says);
//   5. the client's queue drains: nothing queued or retrying, no dead letter;
//   6. ADMINISTRATORS ARE KEPT OUT (#2733): a person granted Admin Write in
//      the source realm, in the client's scope with the Admin Write group
//      among the groups it would push, is never pushed, nor is that group;
//      both are listed on the client's page; and a SCIM PATCH of the
//      target's own Admin Write group, with the very token the client
//      pushes with (scim:write), is refused 403 by the target
//      (scim.protectAdministrators, on by default).
//
// THE CLIENT REQUIRES TLS WITH THE SERVER IDENTITY CHECKED (RFC 7644 section
// 7.2) in both modes, and it does not take this service's own certificate on
// trust: the job hands it the anchor the launcher gave the job
// (NODE_EXTRA_CA_CERTS, the service Root or the listener certificate) as the
// client's `caCertificates`, which is exactly what an operator pointing a
// client at a private service provider does. The service then dials the
// address the job was given (`https://sts:8081` in the local modes, the
// balancer in `cluster`) — so it must reach itself there under a name its
// certificate carries; in the local stacks it does. A run against a
// deployment whose public address does not route back to its own nodes (an
// NLB that does not hairpin) cannot make that connection, and this job says
// so in its failure rather than passing.
//
// IN THE `cells` MODE (STS_TEST_CELL_A_URL and STS_TEST_CELL_B_URL set) the
// person is homed in one cell and pushed only from there, and only where the
// issuance policy releases them to the provider's jurisdiction (#553 section
// 2): a client that declares no jurisdiction is in an unknown one, which the
// strict default never releases to, so every cell reconciled nobody (CI run
// #250, and every cells run before it). So in that mode the client declares
// `eu` and the source realm lists `*>eu` in `cells.permittedTransfers`,
// waited for at cell B, as `sts_cells_scim_client.js` does; and step 2 reads
// the merged counts a reconciliation in every cell answers at the top level
// (`users` summed, `groups` the most one cell queued — each cell queues the
// group for its own share). The single-cell run is unchanged.
//
// OWNED HERE (local: true): this repository's outbound SCIM client, its SCIM
// service provider, its authorization server and its management API.
// tests/CLAUDE.md's question 2 — asserted over HTTP against a running
// service — and the only one an AWS target or the product mode can run.
// ---------------------------------------------------------------------------

const assert = require("assert");
const fs = require("fs");
const nodeCrypto = require("crypto");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const cellsKit = require("./cells_kit.js");
const facts = require("./service_facts.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_scim_client",
                                level: appconfig.LOG_LEVEL ||
                                       process.env.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var root = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const TAG = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(0, 12);
const SOURCE = "scimcs-" + TAG;
const TARGET = "scimct-" + TAG;
const sourceBase = root + "/realm/" + SOURCE;
const targetBase = root + "/realm/" + TARGET;
const sourceApi = sourceBase + "/admin-api";
const targetApi = targetBase + "/admin-api";
const TARGET_SCIM = targetBase + "/scim/v2";
const PERSON = names.usernameFor("scimc-pat");
const GROUP = "scimc-group-" + TAG;
const ADMIN = names.usernameFor("scimc-adm");
const CLIENT = "scimc-push-" + TAG;
// The custom attribute both realms define (#2732).
const CUSTOM = "urn:ietf:params:scim:schemas:extension:iya-sts:2.0:" +
  "CustomAttributes";
const COST_CENTER = { name: "costCenter", label: "Cost center",
                      syntax: "integer" };
// How long one propagation may take: the act sends at once (deliver-now),
// and the scim-client.deliver sweep (scimClient.sweepS, 15 s) is the net.
const WAIT_MS = 120000;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

async function call(method, url, options) {
  log.debug("Entering call(). " + method + " " + url);
  const given = options || {};
  const headers = Object.assign({}, given.headers || {});
  let body;
  if (given.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(given.json);
  } else if (given.form !== undefined) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(given.form).toString();
  }
  const r = await fetch(url, { method: method, headers: headers, body: body });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in call(): " + ((e && e.message) || e));
    json = null;
  }
  log.debug("Leaving call(). " + r.status);
  return { status: r.status, text: text, json: json };
}

async function ok(url, json, what) {
  log.debug("Entering ok().");
  const r = await call("POST", url, { json: json });
  assert.ok(r.status === HttpStatus.OK || r.status === HttpStatus.CREATED,
    what + ": " + r.status + " " + r.text.slice(0, 600));
  log.info("  " + what);
  log.debug("Leaving ok().");
  return r.json;
}

function sleep(ms) {
  log.debug("Entering sleep().");
  log.debug("Leaving sleep().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// The anchor the launcher gave this job for the service's certificate, as
// PEM, or '' on a hand run against a publicly trusted one.
function serviceAnchor() {
  log.debug("Entering serviceAnchor().");
  const file = process.env.NODE_EXTRA_CA_CERTS || "";
  let pem = "";
  if (file) {
    try {
      pem = fs.readFileSync(file, "utf8");
    } catch (e) {
      log.debug("Caught in serviceAnchor(): " + ((e && e.message) || e));
      throw new Error("NODE_EXTRA_CA_CERTS names " + file + ", which could " +
                      "not be read: " + e.message);
    }
  }
  log.debug("Leaving serviceAnchor(). " + (pem ? "an anchor" : "none"));
  return pem;
}

// The target realm: SCIM creates nothing invented, and a confidential
// client there holds scim:read and scim:write. Answers its credentials.
async function setUpTarget() {
  log.debug("Entering setUpTarget().");
  await ok(root + "/admin-api/realms/create", { id: TARGET,
    domain: TARGET + ".example.net", name: "SCIM client target " + TARGET },
    "created the target realm " + TARGET);
  await ok(targetApi + "/config/set",
           { key: "oauth2.openRegistration", value: true },
           "opened registration in " + TARGET);
  await ok(targetApi + "/config/set",
           { key: "scim.inventOnCreate", value: false },
           "a SCIM create in " + TARGET + " invents nothing");
  // THE TARGET MUST DEFINE THE ATTRIBUTE TO ACCEPT IT (#2732): its
  // /ResourceTypes lists the extension only where one is defined.
  await ok(targetApi + "/policies/define-person-attribute", COST_CENTER,
           "defined the custom attribute costCenter in " + TARGET);
  const reg = await call("POST", targetBase + "/oauth2/register", { json: {
    grant_types: ["client_credentials"],
    token_endpoint_auth_method: "client_secret_basic",
    client_name: "The source realm's outbound SCIM client" } });
  assert.strictEqual(reg.status, HttpStatus.CREATED, "registration: " +
                     reg.text.slice(0, 300));
  for (const scope of ["scim:read", "scim:write"]) {
    await ok(targetApi + "/applications/add",
             { application: reg.json.client_id,
               attribute: "oauthAllowedScope", value: scope },
             "declared " + scope + " on " + reg.json.client_id);
  }
  // A GROUP'S MEMBERS ARE A PROTECTED FIELD (#2971): a SCIM PATCH of
  // `members` needs a caller holding ADMIN_WRITE, whatever its scope, so a
  // provisioning application is a member of the realm's ADMIN_WRITE role —
  // docs/v1.3.x/scim.md, *Setting up a provisioning application*. Without it
  // the group's push is refused 403 (STS-SCIM-0093) and dead-lettered.
  // Step 6 still holds: scim.protectAdministrators keeps the realm's own
  // Admin Write group out of its reach whatever role it is in.
  await ok(targetApi + "/roles/add-member",
           { role: "ADMIN_WRITE", kind: "application",
             member: reg.json.client_id },
           "made " + reg.json.client_id + " a member of ADMIN_WRITE in " +
           TARGET);
  log.debug("Leaving setUpTarget().");
  return { id: reg.json.client_id, secret: reg.json.client_secret };
}

// A token of the target realm's, for this job's own reads of its /scim/v2.
async function targetToken(client) {
  log.debug("Entering targetToken().");
  const token = await call("POST", targetBase + "/oauth2/token", {
    headers: { Authorization: "Basic " + Buffer.from(client.id + ":" +
      client.secret).toString("base64") },
    form: { grant_type: "client_credentials", scope: "scim:read scim:write",
            resource: targetBase + "/resource" } });
  assert.strictEqual(token.status, HttpStatus.OK, "token: " + token.text
    .slice(0, 300));
  log.debug("Leaving targetToken().");
  return token.json.access_token;
}

// One SCIM list query at the target, answered as its Resources.
async function targetList(token, type, filter) {
  log.debug("Entering targetList(). " + type);
  const r = await call("GET", TARGET_SCIM + "/" + type + "?filter=" +
                       encodeURIComponent(filter),
                       { headers: { Authorization: "Bearer " + token,
                                    Accept: "application/scim+json" } });
  assert.strictEqual(r.status, HttpStatus.OK, "GET " + type +
                     " at the target: " +
                     r.status + " " + r.text.slice(0, 300));
  log.debug("Leaving targetList().");
  return (r.json && r.json.Resources) || [];
}

// The client's page as /admin-api draws it.
async function clientView() {
  log.debug("Entering clientView().");
  const r = await call("GET", sourceApi + "/scim/clients?client=" +
                       encodeURIComponent(CLIENT));
  assert.strictEqual(r.status, HttpStatus.OK, "GET /admin-api/scim/clients: " +
                     r.status + " " + r.text.slice(0, 300));
  log.debug("Leaving clientView().");
  return r.json.client;
}

// Polls until `test` answers something truthy; fails naming what was
// waited for and the client's queues as they stand.
async function waitFor(what, test) {
  log.debug("Entering waitFor(). " + what);
  const until = Date.now() + WAIT_MS;
  let last = null;
  while (Date.now() < until) {
    last = await test();
    if (last) {
      log.debug("Leaving waitFor(). Seen.");
      return last;
    }
    await sleep(1000);
  }
  const view = await clientView();
  log.debug("Leaving waitFor(). Timed out.");
  throw new Error("waited " + (WAIT_MS / 1000) + "s for " + what + "; the " +
    "client's queues: " + JSON.stringify(view && view.queues).slice(0, 3000) +
    "; pausedUntil " + (view && view.pausedUntil) + ". A network failure " +
    "here (STS-SCIMC-0006) means the service could not reach " + root +
    " from inside itself under a name its certificate carries.");
}

async function theUser(token, uuid) {
  log.debug("Entering theUser().");
  const found = await targetList(token, "Users",
                                 "externalId eq " + JSON.stringify(uuid));
  log.debug("Leaving theUser(). " + found.length);
  return found.length === 1 ? found[0] : null;
}

async function test() {
  log.debug("Entering test().");
  const product = await facts.isProduct(root + "/admin-api");
  log.info("=== 0. two throwaway realms (" +
           (product ? "product" : "development") + " mode) ===");
  const credentials = await setUpTarget();
  const token = await targetToken(credentials);
  await ok(root + "/admin-api/realms/create", { id: SOURCE,
    domain: SOURCE + ".example.net", name: "SCIM client source " + SOURCE },
    "created the source realm " + SOURCE);
  await ok(sourceApi + "/policies/define-person-attribute", COST_CENTER,
           "defined the custom attribute costCenter in " + SOURCE);
  await ok(sourceApi + "/users/create", { username: PERSON, invent: false,
    attributes: { cn: "Pat " + PERSON, givenName: "Pat", sn: PERSON,
                  mail: PERSON + "@scim-client.test" } },
    "created " + PERSON + " in the source realm");
  await ok(sourceApi + "/groups/create", { group: GROUP, members: [PERSON] },
           "created " + GROUP + " with " + PERSON + " in it");
  const who = await call("GET", sourceApi + "/users?user=" +
                         encodeURIComponent(PERSON));
  const subject = String((who.json && who.json.subject) || "");
  assert.ok(/^urn:uuid:[0-9a-f-]{36}$/.test(subject),
            "the person's subject: " + who.text.slice(0, 300));
  const uuid = subject.slice("urn:uuid:".length);

  log.info("=== 1. the client, and its service provider's discovery ===");
  const anchor = serviceAnchor();
  if (/^http:/.test(root)) {
    // STS_HTTPS=false: RFC 7644 section 7.2 requires TLS, and the client
    // dials plain http only in development with scimClient.allowHttp on.
    assert.ok(!product, "this service answers plain http, and a product " +
              "realm's SCIM client never dials it (RFC 7644 section 7.2)");
    await ok(sourceApi + "/config/set", { key: "scimClient.allowHttp",
                                          value: true },
             "let the source realm's client dial plain http (development)");
  }
  // THE CELLS MODE: the transfer to the provider's jurisdiction listed, at
  // both cells, before the client exists (see the header).
  const cells = cellsKit.cellsFromEnv();
  if (cells) {
    await ok(sourceApi + "/config/set", { key: "cells.permittedTransfers",
                                          value: "*>eu" },
             "listed the transfer *>eu in the source realm (cells)");
    await cellsKit.until("cell B reads the listed transfer", WAIT_MS,
                         async function () {
                           const v = await cellsKit.settingAt(
                             cells.b + "/realm/" + SOURCE,
                             "cells.permittedTransfers");
                           return String(v || "").indexOf("*>eu") >= 0;
                         });
  }
  const added = await ok(sourceApi + "/scim/clients/add-client", Object.assign({
    identifier: CLIENT, name: "Into " + TARGET, baseUrl: TARGET_SCIM,
    authMethod: "oauth2", tokenEndpoint: targetBase + "/oauth2/token",
    oauthClientId: credentials.id, oauthClientSecret: credentials.secret,
    oauthClientAuth: "client_secret_basic",
    oauthScope: "scim:read scim:write",
    oauthResource: targetBase + "/resource",
    scopeMode: "groups", scopeGroups: GROUP,
    groupMode: "selected", groups: GROUP,
    deprovision: "deactivate", enabled: "true" },
    anchor ? { caCertificates: anchor } : {},
    cells ? { jurisdiction: "eu" } : {}), "added the client " + CLIENT);
  check("the client is usable, its secret set and never shown", function () {
    assert.ok(added.client && added.client.usable &&
              added.client.oauthClientSecretSet,
              JSON.stringify(added).slice(0, 1000));
    assert.ok(JSON.stringify(added).indexOf(credentials.secret) < 0,
              "the secret came back");
  });
  const tested = await call("POST", sourceApi +
                            "/scim/clients/test-connection",
                            { json: { id: CLIENT } });
  check("test-connection reads the target's /ServiceProviderConfig over " +
        "verified TLS with a token from the target's token endpoint",
        function () {
    assert.strictEqual(tested.status, HttpStatus.OK, tested.text.slice(0,
      1000));
    assert.ok(tested.json.discovery && tested.json.discovery.ok &&
              tested.json.discovery.filter,
              JSON.stringify(tested.json).slice(0, 1000));
  });

  log.info("=== 2. a reconciliation pushes the person and the group ===");
  const reconciled = await ok(sourceApi + "/scim/clients/reconcile",
                              { id: CLIENT }, "reconciled " + CLIENT);
  check("the reconciliation queued the person and the group" +
        (cells ? " (the counts merged across both cells)" : ""), function () {
    assert.ok(reconciled.users === 1 && reconciled.groups === 1,
              JSON.stringify(reconciled));
    if (cells) {
      assert.ok(Array.isArray(reconciled.cells) &&
                reconciled.cells.length === 2,
                "one result per cell: " + JSON.stringify(reconciled));
    }
  });
  const user = await waitFor("the person at the target", function () {
    return theUser(token, uuid);
  });
  check("the target holds a User whose externalId is the source entry's " +
        "UUID", function () {
    assert.strictEqual(user.userName, PERSON, JSON.stringify(user));
    assert.strictEqual(user.externalId, uuid, JSON.stringify(user));
    assert.notStrictEqual(user.active, false, JSON.stringify(user));
  });
  const group = await waitFor("the group at the target, with its member",
                              async function () {
    const found = await targetList(token, "Groups", "displayName eq " +
                                   JSON.stringify(GROUP));
    return found.length === 1 && (found[0].members || []).some(
      function (m) {
        return m.value === user.id;
      }) ? found[0] : null;
  });
  check("the target holds the Group, its member the target's own id for " +
        "the User", function () {
    assert.strictEqual(group.displayName, GROUP, JSON.stringify(group));
  });

  log.info("=== 3. a change propagates ===");
  const title = "Provisioned " + nodeCrypto.randomBytes(3).toString("hex");
  await ok(sourceApi + "/users/set-attribute", { user: PERSON,
    attribute: "title", value: title }, "set " + PERSON + "'s title");
  await ok(sourceApi + "/scim/clients/deliver-now", { id: CLIENT },
           "asked for delivery now");
  const changed = await waitFor("the title at the target",
                                async function () {
    const one = await theUser(token, uuid);
    return one && one.title === title ? one : null;
  });
  check("the changed title is at the target, on the same resource",
        function () {
    assert.strictEqual(changed.id, user.id, JSON.stringify(changed));
  });
  // CHANGED AGAIN DURING A SEND (#1906). Changes one after another, each
  // with a delivery asked for and none waited for, so in `cluster` one node
  // marks the row changed while another sends it. The last value must reach
  // the target with nothing else queued: a lost mark leaves an earlier one
  // there and every queue empty.
  let lastTitle = title;
  for (let i = 1; i <= 12; i++) {
    lastTitle = title + " " + i;
    const set = await call("POST", sourceApi + "/users/set-attribute",
      { json: { user: PERSON, attribute: "title", value: lastTitle } });
    assert.strictEqual(set.status, HttpStatus.OK, set.text.slice(0, 600));
    // Not awaited here: the next change goes while this one is delivered.
    const asked = call("POST", sourceApi + "/scim/clients/deliver-now",
                       { json: { id: CLIENT } });
    asked.catch(function (e) {
      log.debug("Caught in test(): " + ((e && e.message) || e));
    });
    if (i % 4 === 0) {
      assert.strictEqual((await asked).status, HttpStatus.OK,
                         "a delivery asked for between changes");
    }
  }
  await waitFor("the last of twelve quick changes at the target",
                async function () {
    const one = await theUser(token, uuid);
    return one && one.title === lastTitle ? one : null;
  });
  check("twelve changes made while the row was being sent: the last one is " +
        "at the target", function () {
    assert.notStrictEqual(lastTitle, title);
  });
  // Back to the title the checks below hold the target to.
  await ok(sourceApi + "/users/set-attribute", { user: PERSON,
    attribute: "title", value: title }, "set the first title again");
  await ok(sourceApi + "/scim/clients/deliver-now", { id: CLIENT },
           "asked for delivery now");
  await waitFor("the first title at the target again", async function () {
    const one = await theUser(token, uuid);
    return one && one.title === title ? one : null;
  });
  // Discovery is kept per process, so in `cluster` the node answering the
  // page may not have read it; where it has, it says what goes.
  const view = await clientView();
  check("the client's view says costCenter is sent, and nothing is left " +
        "out (where the answering node holds the discovery)", function () {
    if (!view || !view.discovery) {
      log.info("  (this node has not read the discovery; not asserted)");
      return;
    }
    const custom = view.discovery.customAttributes;
    assert.ok(custom && custom.offered === true &&
              custom.sent.indexOf("costCenter") >= 0 &&
              custom.notDefined.length === 0,
              JSON.stringify(view && view.discovery));
  });
  // A REFUSED SAVE SENDS NOTHING (#1590 P6, rcbj 2026-12-14). A tab save
  // that sets a new title and two values of an attribute that holds one is
  // refused whole; the title it set first is rolled back, and so is
  // anything that change queued for this client. The costCenter deliveries
  // below come after it, and each holds the target's title to step 3's —
  // so the refused title never reached the other party.
  const editorRows = ((await call("GET", sourceApi + "/users?user=" +
                                  encodeURIComponent(PERSON))).json || {})
    .attributeEditor;
  const single = ((editorRows && editorRows.attributes) || [])
    .filter(function (one) {
      return one.editable === true && one.multi === false &&
        ["title", "mail", "uid", "cn", "sn", "givenName", "costCenter"]
          .indexOf(one.name) < 0;
    })[0];
  assert.ok(single, "the editor lists no attribute that holds one value: " +
            JSON.stringify(editorRows).slice(0, 2000));
  // THE TARGET IS NOT WRITTEN AT ALL (the review of #2930): the queue is
  // drained, a second passes (meta.lastModified has a resolution of one),
  // and after the refused save and a delivery asked for at once the
  // resource's lastModified is the one before. WHAT THIS CANNOT TELL
  // APART: a build without P7's savepoints. Its by-hand put-back (#1555)
  // writes the entry twice in the one request, but the client delivers
  // the entry's STATE, which is unchanged, so nothing reaches the target
  // there either (tried on 2026-12-18: green with P7 taken out on both
  // nodes). What it holds is a refused save whose value, or a send of
  // it, would reach the other party; `sts_unit_atomicity.js` section B
  // is the check that goes red without P7 (the entry's modifyTimestamp).
  const queueDrained = async function (what) {
    return waitFor("the client's queue to drain " + what, async function () {
      const view = await clientView();
      const counts = view && view.queues && view.queues.counts;
      return counts && counts.queued === 0 && counts.retrying === 0
        ? counts : null;
    });
  };
  await queueDrained("before the refused save");
  const lastModified = async function () {
    const one = await theUser(token, uuid);
    return String((one && one.meta && one.meta.lastModified) || "");
  };
  const modifiedBefore = await lastModified();
  await new Promise(function (resolve) {
    setTimeout(resolve, 1100);
  });
  const refusedFields = { title: "Refused " + title };
  refusedFields[single.name] = ["refused-1-" + TAG, "refused-2-" + TAG];
  const refusedSave = await call("POST", sourceApi + "/users/update-fields",
                                 { json: { user: PERSON,
                                           fields: refusedFields } });
  check("a save setting title and two values of " + single.name +
        " is refused with nothing changed", function () {
    assert.strictEqual(refusedSave.status, HttpStatus.BAD_REQUEST,
                       refusedSave.text.slice(0, 600));
    assert.ok(refusedSave.json && refusedSave.json.ok === false &&
              (refusedSave.json.changed || []).length === 0,
              refusedSave.text.slice(0, 600));
  });
  await ok(sourceApi + "/scim/clients/deliver-now", { id: CLIENT },
           "asked for delivery now, after the refused save");
  await queueDrained("after the refused save");
  const modifiedAfter = await lastModified();
  check("the refused save sent nothing: the target's resource was not " +
        "written (meta.lastModified unchanged)", function () {
    assert.ok(modifiedBefore && modifiedAfter === modifiedBefore,
              JSON.stringify({ before: modifiedBefore,
                               after: modifiedAfter }));
  });
  for (const value of [4711, 815]) {
    await ok(sourceApi + "/users/set-attribute", { user: PERSON,
      attribute: "costCenter", value: String(value) },
      "set " + PERSON + "'s costCenter to " + value);
    await ok(sourceApi + "/scim/clients/deliver-now", { id: CLIENT },
             "asked for delivery now");
    const carried = await waitFor("costCenter " + value + " at the target",
                                  async function () {
      const one = await theUser(token, uuid);
      return one && one[CUSTOM] && one[CUSTOM].costCenter === value
        ? one : null;
    });
    check("the custom attribute costCenter " + value + " is at the " +
          "target, as a number, on the same resource", function () {
      assert.strictEqual(carried.id, user.id, JSON.stringify(carried));
      assert.strictEqual(carried.title, title, JSON.stringify(carried));
    });
  }

  log.info("=== 4. a disable propagates as active false ===");
  await ok(sourceApi + "/users/disable", { user: PERSON },
           "disabled " + PERSON + " in the source realm");
  await ok(sourceApi + "/scim/clients/deliver-now", { id: CLIENT },
           "asked for delivery now");
  const off = await waitFor("active false at the target", async function () {
    const one = await theUser(token, uuid);
    return one && one.active === false ? one : null;
  });
  check("the person is active false at the target, and still there",
        function () {
    assert.strictEqual(off.id, user.id, JSON.stringify(off));
  });

  log.info("=== 5. the queue drains, with no dead letter ===");
  const drained = await waitFor("the client's queue to drain",
                                async function () {
    const view = await clientView();
    const counts = view && view.queues && view.queues.counts;
    return counts && counts.queued === 0 && counts.retrying === 0
      ? view : null;
  });
  check("nothing queued, nothing retrying, no dead letter, no pause",
        function () {
    assert.strictEqual(drained.queues.counts.dead, 0,
                       JSON.stringify(drained.queues.dead).slice(0, 2000));
    assert.ok(drained.queues.counts.sent >= 2,
              JSON.stringify(drained.queues.counts));
    assert.ok(!drained.pausedUntil, "paused until " + drained.pausedUntil);
  });
  log.info("=== 6. administrators are kept out, at both ends ===");
  const writeGroup = String(await cellsKit.settingAt(sourceBase,
                                                     "admin.writeGroup") ||
                            "admin-write");
  await ok(sourceApi + "/users/create", { username: ADMIN, invent: false,
    attributes: { cn: "Ada " + ADMIN, givenName: "Ada", sn: ADMIN,
                  mail: ADMIN + "@scim-client.test" } },
    "created " + ADMIN + " in the source realm");
  await ok(sourceApi + "/rbac/grant", { username: ADMIN, role: "write" },
           "granted " + ADMIN + " Admin Write in the source realm");
  const adminWho = await call("GET", sourceApi + "/users?user=" +
                              encodeURIComponent(ADMIN));
  const adminUuid = String((adminWho.json && adminWho.json.subject) || "")
    .slice("urn:uuid:".length);
  await ok(sourceApi + "/scim/clients/update-client", { id: CLIENT,
    scopeMode: "filter", scopeFilter: "(|(uid=" + PERSON + ")(uid=" + ADMIN +
                                      "))",
    groupMode: "member-groups" },
    "widened the client's scope to " + ADMIN + " and every group of theirs");
  await ok(sourceApi + "/scim/clients/reconcile", { id: CLIENT },
           "reconciled " + CLIENT + " again");
  const kept = await waitFor("the administrator and the Admin Write group " +
                             "listed as kept out", async function () {
    const view = await clientView();
    const rows = (view && view.keptOut) || [];
    const user = rows.some(function (r) {
      return r.type === "User" && r.uuid === adminUuid &&
             r.reason === "console-role";
    });
    const roleGroup = rows.some(function (r) {
      return r.type === "Group" && r.name === writeGroup &&
             r.reason === "role-group";
    });
    // In cells the page lists this cell's records only, and the person
    // may be homed in the other cell: the role group is kept out in both.
    return (user || cells) && roleGroup ? view : null;
  });
  check("the client's page lists both as kept out, with why", function () {
    assert.ok(kept.keptOut.length >= (cells ? 1 : 2),
              JSON.stringify(kept.keptOut));
  });
  await waitFor("the client's queue to drain again", async function () {
    const view = await clientView();
    const counts = view && view.queues && view.queues.counts;
    return counts && counts.queued === 0 && counts.retrying === 0;
  });
  const pushedAdmin = await theUser(token, adminUuid);
  check("the administrator was never pushed to the target", function () {
    assert.strictEqual(pushedAdmin, null, JSON.stringify(pushedAdmin));
  });
  const targetGroups = await targetList(token, "Groups", "displayName eq " +
                                        JSON.stringify(writeGroup));
  check("the target's own Admin Write group names nobody the client " +
        "pushed", function () {
    (targetGroups[0] ? targetGroups[0].members || [] : [])
      .forEach(function (m) {
        assert.notStrictEqual(m.value, user.id, JSON.stringify(m));
      });
  });
  if (targetGroups[0]) {
    const r = await fetch(TARGET_SCIM + "/Groups/" +
                          encodeURIComponent(targetGroups[0].id), {
      method: "PATCH",
      headers: { Authorization: "Bearer " + token,
                 "Content-Type": "application/scim+json",
                 Accept: "application/scim+json" },
      body: JSON.stringify({
        schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        Operations: [{ op: "add", path: "members",
                       value: [{ value: user.id }] }] }) });
    const text = await r.text();
    check("a SCIM PATCH of the target's Admin Write group with the " +
          "client's scim:write token is refused 403", function () {
      assert.strictEqual(r.status, HttpStatus.FORBIDDEN, text.slice(0, 600));
      assert.ok(/scim\.protectAdministrators/.test(text), text.slice(0, 600));
    });
  } else {
    log.info("  the target realm has no " + writeGroup + " group to patch; " +
             "the refusal is held by tests/scim_protect_administrators.js");
  }

  await ok(sourceApi + "/scim/clients/remove-client", { id: CLIENT },
           "removed " + CLIENT);

  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

new Command()
  .description("The outbound SCIM client (#552): a client in one realm " +
    "provisioning into another realm's own /scim/v2 on the same service.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
