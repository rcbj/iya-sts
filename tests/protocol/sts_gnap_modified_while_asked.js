// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_gnap_modified_while_asked.js
//
// ---------------------------------------------------------------------------
// A GNAP GRANT MODIFIED WHILE ITS OWNER IS BEING ASKED, OVER HTTP (RFC 9635
// sections 4 and 5.3), at the realm's own `gnap.continueWaitS`.
//
//   1. A modification REFUSED for want of interaction, with the approval page
//      open: the page's approval issues what the page showed, and the subject
//      information the refusal asked for is not released.
//   2. A modification refused because its interaction cannot start: the same.
//   3. A modification ACCEPTED: the old page answers nothing, and the new one
//      shows and issues the new rights.
//   4. An approval that does not say what it was shown, or says something
//      else, is refused 409 and the page can still be answered.
//   5. ON THE OWNER'S PORTAL: a refused modification changes nothing there
//      either, and an accepted one ends the request that was waiting.
//   6. A right needing a stronger sign-in, added by an accepted modification,
//      is stepped up for like one asked for at first.
//
// The races between nodes are `tests/gnap_interaction.js`'s. Everything runs
// in a THROWAWAY TRUST REALM that is left behind.
// ---------------------------------------------------------------------------

const assert = require("assert");
const { Command, Option } = require("commander");
const { usernameFor, passwordFor } = require("./random_username.js");
const gnap = require("./gnap_client.js");
const flowLib = require("./gnap_flow.js");
const portalSignin = require("./portal_signin.js");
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
var log = bunyan.createLogger({ name: "sts_gnap_modified_while_asked",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is empty: ' +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const PASSWORD = passwordFor();
const h = flowLib.harness({
  base: base,
  realm: usernameFor("gnapmod").replace(/[^a-z0-9-]/g, "").slice(0, 30),
  password: PASSWORD,
  log: log
});
const check = h.check;
const OWNER = usernameFor("gnap-mod-owner");
const TYPE = "gmod-photos-" + h.realm;
const STRONG = "gmod-strong-" + h.realm;

// Section 5's wait, honoured: what the last answer asked for, and a little.
function waited(cont) {
  log.debug("Entering waited().");
  const ms = (Number(cont && cont.wait) || 0) * 1000 + 300;
  log.debug("Leaving waited(). " + ms);
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

function access(actions) {
  log.debug("Entering access().");
  log.debug("Leaving access().");
  return [{ type: TYPE, actions: actions }];
}

async function modify(client, cont, body) {
  log.debug("Entering modify().");
  await waited(cont);
  const r = await client.send("PATCH", cont.uri,
                              { token: cont.access_token.value, json: body });
  log.debug("Leaving modify(). " + r.status);
  return r;
}

// A grant for `read`, its approval page open in a browser.
async function pageOpen(client, browser) {
  log.debug("Entering pageOpen().");
  const r = await client.send("POST", h.GRANT, { json: h.grantBody(client,
    { access_token: { access: access(["read"]) } }) });
  assert.strictEqual(r.status, HttpStatus.OK, r.text);
  const approval = await h.reachApproval(browser, r.json.interact.redirect,
                                         OWNER);
  log.debug("Leaving pageOpen().");
  return { pending: r.json, approval: approval };
}

async function collect(client, cont, finish) {
  log.debug("Entering collect().");
  await waited(cont);
  const r = await client.send("POST", cont.uri, {
    token: cont.access_token.value, json: { interact_ref: finish.ref } });
  assert.strictEqual(r.status, HttpStatus.OK, r.text);
  log.debug("Leaving collect().");
  return r.json;
}

function actionsOf(released) {
  log.debug("Entering actionsOf().");
  log.debug("Leaving actionsOf().");
  return released.access_token.access.map(function (one) {
    return (one.actions || []).join(" ");
  }).join(";");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving modifications of grants being approved at " + h.realmBase);
  await h.createRealm("GNAP modified while asked");
  await h.ensurePerson(OWNER);
  const RS = "gmod-rs-" + h.realm;
  const rsKey = new gnap.Client({ key: gnap.newKey("ES256") });
  await h.ok(h.realmApi + "/applications/create", {
    identifier: RS, kind: "gnap-resource-server", protocols: ["gnap"],
    fields: { gnapKey: JSON.stringify(rsKey.keyObject()),
              gnapResourceServerUri: "https://gmod.gnap.test/api" } },
             "registered the resource server");
  await h.ok(h.realmApi + "/applications/set-access-type", {
    application: RS, type: TYPE, actions: ["read", "delete"] },
    "declared " + TYPE);
  await h.ok(h.realmApi + "/applications/set-access-type", {
    application: RS, type: STRONG, acr: "mfa" }, "declared " + STRONG);

  log.info("=== 1. refused: no interaction offered ===");
  const client = new gnap.Client({ key: gnap.newKey("ES256") });
  let b = h.browser();
  let one = await pageOpen(client, b);
  let r = await modify(client, one.pending.continue, {
    access_token: { access: access(["delete"]) },
    subject: { sub_id_formats: ["email"] } });
  check("1a. more rights and no interaction is request_denied", function () {
    h.refused(r, "request_denied", "a modification with no interaction");
    assert.ok(r.json.continue, r.text);
  });
  let cont = r.json.continue;
  let a = await h.answer(b, one.approval, "allow", [], { subject: "yes" });
  let released = await collect(client, cont, h.finishParams(a.location, a));
  check("1b. the open page's approval issues what the page showed",
        function () {
    assert.strictEqual(actionsOf(released), "read", JSON.stringify(released));
    assert.ok(!released.subject, JSON.stringify(released.subject));
  });

  log.info("=== 2. refused: the interaction cannot start ===");
  const second = new gnap.Client({ key: gnap.newKey("ES256") });
  b = h.browser();
  one = await pageOpen(second, b);
  r = await modify(second, one.pending.continue, {
    access_token: { access: access(["delete"]) },
    interact: { start: ["no-such-mode"] } });
  check("2a. an interaction that cannot start is refused", function () {
    h.refused(r, "invalid_interaction", "no usable start mode");
  });
  a = await h.answer(b, one.approval, "allow");
  released = await collect(second, one.pending.continue,
                           h.finishParams(a.location, a));
  check("2b. and the open page still issues what it showed", function () {
    assert.strictEqual(actionsOf(released), "read", JSON.stringify(released));
  });

  log.info("=== 3. accepted ===");
  const third = new gnap.Client({ key: gnap.newKey("ES256") });
  b = h.browser();
  one = await pageOpen(third, b);
  r = await modify(third, one.pending.continue, {
    access_token: { access: access(["delete"]) },
    interact: h.grantBody(third).interact });
  check("3a. with interaction offered it is accepted", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.ok(r.json.interact && r.json.interact.redirect, r.text);
  });
  const modified = r.json;
  a = await h.answer(b, one.approval, "allow");
  check("3b. the old page answers nothing", function () {
    assert.strictEqual(a.status, HttpStatus.BAD_REQUEST, a.text);
    assert.strictEqual(a.view && a.view.kind, "problem", a.text);
  });
  const fresh = await h.reachApproval(b, modified.interact.redirect, OWNER);
  check("3c. the new one shows the new rights", function () {
    assert.ok(/delete/.test(h.rightsText(fresh.view)) &&
              !/read/.test(h.rightsText(fresh.view)), h.rightsText(fresh.view));
  });

  a = await h.answer(b, one.approval, "deny");
  check("3d. and a No on the old page is not an answer to the new one",
        function () {
    assert.strictEqual(a.status, HttpStatus.BAD_REQUEST, a.text);
  });

  log.info("=== 4. an answer to something else ===");
  const told = [];
  for (const shown of [undefined, "", "not-what-was-shown",
                       one.approval.view.shown]) {
    told.push(await b.json("POST", h.apiOf(fresh.approve),
      Object.assign({ action: "allow", right: ["t0r0"] },
                    shown === undefined ? {} : { shown: shown }),
      fresh.csrf));
  }
  check("4a. an approval without the page's own `shown` is refused 409",
        function () {
    told.forEach(function (x) {
      assert.strictEqual(x.status, HttpStatus.CONFLICT, x.text);
      assert.ok(/changed after it was shown/.test(x.json.errors[0]), x.text);
      assert.ok(!/STS-/.test(x.text), x.text);
    });
  });
  a = await h.answer(b, fresh, "allow");
  released = await collect(third, modified.continue,
                           h.finishParams(a.location, a));
  check("4b. and the page itself can still be answered", function () {
    assert.strictEqual(actionsOf(released), "delete",
                       JSON.stringify(released));
  });

  log.info("=== 5. on the owner's portal ===");
  await h.setting("gnap.ownerApproval", true);
  await h.setting("gnap.ownerApprovalLifetimeS", 120);
  const portal = await portalSignin.signInToThePortal(h.realmBase, OWNER,
    null, { password: PASSWORD });
  const absent = new gnap.Client({ key: gnap.newKey("ES256") });
  const waitingNow = async function () {
    log.debug("Entering waitingNow().");
    const page = await portal.page("/portal/ciba");
    log.debug("Leaving waitingNow().");
    return (page.json && page.json.gnap) || [];
  };
  const queued = async function () {
    log.debug("Entering queued().");
    const made = await absent.send("POST", h.GRANT, { json: {
      access_token: { access: access(["read"]) },
      client: { key: absent.keyObject() },
      user: { sub_ids: [{ format: "email", email: OWNER + "@gnap.test" }] }
    } });
    assert.strictEqual(made.status, HttpStatus.OK, made.text);
    log.debug("Leaving queued().");
    return made.json.continue;
  };
  cont = await queued();
  let rows = await waitingNow();
  assert.strictEqual(rows.length, 1, JSON.stringify(rows));
  r = await modify(absent, cont, {
    access_token: { access: access(["delete"]) } });
  h.refused(r, "request_denied", "a modification with no interaction");
  cont = r.json.continue;
  a = await portal.act("/portal/ciba", { action: "gnap-approve",
    id: rows[0].id, right: "t0r0" });
  check("5a. an approval that does not say what was shown is refused",
        function () {
    assert.strictEqual(a.status, HttpStatus.BAD_REQUEST, a.text);
  });
  a = await portal.act("/portal/ciba", { action: "gnap-approve",
    id: rows[0].id, shown: rows[0].shown, right: "t0r0" });
  assert.strictEqual(a.status, HttpStatus.OK, a.text);
  await waited(cont);
  r = await absent.send("POST", cont.uri, { token: cont.access_token.value });
  check("5b. after a refused modification the owner's approval issues what " +
        "the portal showed", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.strictEqual(actionsOf(r.json), "read", r.text);
  });
  cont = await queued();
  rows = await waitingNow();
  r = await modify(absent, cont, {
    access_token: { access: access(["delete"]) },
    interact: h.grantBody(absent).interact });
  assert.strictEqual(r.status, HttpStatus.OK, r.text);
  a = await portal.act("/portal/ciba", { action: "gnap-approve",
    id: rows[0].id, shown: rows[0].shown, right: "t0r0" });
  const left = await waitingNow();
  check("5c. an accepted one ends the request that was waiting", function () {
    assert.strictEqual(a.status, HttpStatus.BAD_REQUEST, a.text);
    assert.strictEqual(left.length, 0, JSON.stringify(left));
  });
  await h.setting("gnap.ownerApproval", false);

  log.info("=== 6. a right needing a stronger sign-in ===");
  const stronger = new gnap.Client({ key: gnap.newKey("ES256") });
  b = h.browser();
  one = await pageOpen(stronger, b);
  r = await modify(stronger, one.pending.continue, {
    access_token: { access: [{ type: STRONG }] },
    interact: h.grantBody(stronger).interact });
  assert.strictEqual(r.status, HttpStatus.OK, r.text);
  const started = await b.go("GET", r.json.interact.redirect);
  const strong = await b.go("GET", started.location);
  check("6. the password session is sent to sign in again, not shown the " +
        "page", function () {
    assert.strictEqual(strong.status, HttpStatus.SEE_OTHER, strong.text);
    assert.ok(/\/authn\/login/.test(strong.location), strong.location);
  });

  log.info("=== 7. a bearer token in place of a key-bound one ===");
  const holder = new gnap.Client({ key: gnap.newKey("ES256") });
  b = h.browser();
  one = await pageOpen(holder, b);
  a = await h.answer(b, one.approval, "allow");
  released = await collect(holder, one.pending.continue,
                           h.finishParams(a.location, a));
  assert.ok((released.access_token.flags || []).indexOf("bearer") < 0,
            JSON.stringify(released));
  const asBearer = { access_token: { access: access(["read"]),
                                     flags: ["bearer"] } };
  r = await modify(holder, released.continue, asBearer);
  check("7a. the approved right on a bearer token needs the owner again",
        function () {
    h.refused(r, "request_denied", "a bearer token nobody approved");
    assert.ok(!r.json.access_token, r.text);
  });
  r = await modify(holder, r.json.continue, Object.assign({
    interact: h.grantBody(holder).interact }, asBearer));
  assert.strictEqual(r.status, HttpStatus.OK, r.text);
  const bearerCont = r.json.continue;
  const bearerPage = await h.reachApproval(b, r.json.interact.redirect,
                                           OWNER);
  check("7b. the approval remembered for the key-bound one does not answer " +
        "it, and the page says it is a bearer token", function () {
    assert.strictEqual(bearerPage.view && bearerPage.view.kind, "approve",
                       bearerPage.page.text.slice(0, 300));
    assert.strictEqual(bearerPage.view.tokens[0].bearer, true);
  });
  a = await h.answer(b, bearerPage, "allow");
  released = await collect(holder, bearerCont, h.finishParams(a.location, a));
  check("7c. approved as one, it is issued as one", function () {
    assert.deepStrictEqual(released.access_token.flags, ["bearer"]);
  });
  r = await modify(holder, released.continue, asBearer);
  check("7d. and then asked for again without the owner", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.deepStrictEqual(r.json.access_token.flags, ["bearer"], r.text);
  });

  log.info(h.checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_gnap_modified_while_asked")
  .description("A GNAP grant modified while its owner is being asked, on " +
    "the approval page and on the portal.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
