// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_gnap_interaction.js
//
// ---------------------------------------------------------------------------
// WHO MUST BE ASKED FOR A GNAP GRANT, HOW STRONGLY THEY MUST HAVE SIGNED IN,
// AND APPROVAL BY AN ABSENT RESOURCE OWNER, OVER HTTP (#432 PHASE 6), in
// whichever mode the service is in.
//
//   0. THE CATALOGUE: four types on one resource server — interaction
//      `never`, `always`, a `default` one with a consent action, and one
//      needing acr `mfa` — and a client trusted to skip interaction.
//   1. A `never` TYPE is issued to a client nobody trusts, with no
//      interaction and nobody asked.
//   2. THE TRUSTED CLIENT skips a `default` type, and not an `always` one:
//      refused invalid_interaction without interaction, the approval page
//      drawn with it.
//   3. A REMEMBERED APPROVAL never stands in for an `always` type: the page
//      is drawn again for the same client and person, where a `default`
//      type's remembered approval skips it.
//   4. STEP-UP: the `mfa` type sends a password session back to the sign-in
//      screen instead of drawing the page; back with the marker and still
//      short, the request is denied and the client told request_denied.
//   5. APPROVAL BY AN ABSENT OWNER (`gnap.ownerApproval`): a request with no
//      interaction naming the owner waits; `too_fast` holds while the
//      client polls; the request is listed on the owner's `/portal/ciba` (the
//      static portal since #568, drawn from `/account-api`)
//      and nobody else's; approved on a subset, the client's poll collects
//      the token; a second, denied, is user_denied; and another person
//      signing in at the approval page sends the grant to the owner, who
//      approves it on the portal.
//   6. `gnap.allowCrossUser` IS GONE: setting it is refused.
//
// The in-process half is `tests/gnap_interaction.js`. Everything runs in a
// THROWAWAY TRUST REALM that is left behind.
//
// OWNED HERE (local: true): GNAP exists in this repository and nowhere else.
// ---------------------------------------------------------------------------

const assert = require("assert");
const { Command, Option } = require("commander");
const { usernameFor } = require("./random_username.js");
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
var log = bunyan.createLogger({ name: "sts_gnap_interaction",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is empty: ' +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const PASSWORD = "gnap-int-Passw0rd!-" + String(Date.now()).slice(-6);
const h = flowLib.harness({
  base: base,
  realm: usernameFor("gnapint").replace(/[^a-z0-9-]/g, "").slice(0, 30),
  password: PASSWORD,
  log: log
});
const check = h.check;
const OWNER = usernameFor("gnap-int-owner");
const OTHER = usernameFor("gnap-int-other");
const NEVER = "int-never";
const ALWAYS = "int-always";
const DFLT = "int-default";
const MFA = "int-mfa";

function pause(ms) {
  log.debug("Entering pause().");
  log.debug("Leaving pause().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// THE PERSON'S PORTAL (#568): the static portal's own sign-in, as its
// public client with PKCE and a DPoP-bound token for the realm's
// /account-api — one per person, kept — and the page at `path` drawn by the
// portal's renderers from its operation's answer. `b` is unused since the
// portal holds no cookie of its own; it stays so the sections read as they
// did, one browser per person.
const portals = {};
async function portalOf(who) {
  log.debug("Entering portalOf().");
  if (!portals[who]) {
    portals[who] = await portalSignin.signInToThePortal(h.realmBase, who,
      null, { password: PASSWORD });
  }
  log.debug("Leaving portalOf().");
  return portals[who];
}

async function portal(b, who, path) {
  log.debug("Entering portal().");
  const drawn = await (await portalOf(who)).draw(path);
  log.debug("Leaving portal().");
  return { status: drawn.status, text: drawn.html, json: drawn.json };
}

// The waiting GNAP request on a /portal/ciba page: its id.
function waitingOn(page) {
  log.debug("Entering waitingOn().");
  const m = /name="action" value="gnap-approve"><input type="hidden" name="id" value="([^"]+)"/.exec(page.text);
  const shown = /name="shown" value="([^"]+)"/.exec(page.text);
  log.debug("Leaving waitingOn().");
  return { id: m ? m[1] : "", shown: shown ? shown[1] : "" };
}

// An answer on the portal: the form's /account-api operation.
async function answer(who, fields) {
  log.debug("Entering answer().");
  const r = await (await portalOf(who)).act("/portal/ciba", fields);
  log.debug("Leaving answer(). " + r.status);
  return r;
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving per-type interaction, step-up and approval by an absent " +
           "owner at " + h.realmBase);
  await h.createRealm("GNAP interaction");
  await h.setting("gnap.continueWaitS", 0);
  await h.ensurePerson(OWNER);
  await h.ensurePerson(OTHER);

  // =========================================================================
  // 0. THE CATALOGUE AND A TRUSTED CLIENT.
  // =========================================================================
  log.info("=== 0. the catalogue ===");
  const RS = "int-rs-" + h.realm;
  const rsKey = new gnap.Client({ key: gnap.newKey("ES256") });
  await h.ok(h.realmApi + "/applications/create", {
    identifier: RS, kind: "gnap-resource-server", protocols: ["gnap"],
    fields: { gnapKey: JSON.stringify(rsKey.keyObject()),
              gnapResourceServerUri: "https://int.gnap.test/api" } },
             "registered the resource server");
  const declare = function (fields) {
    log.debug("Entering declare().");
    log.debug("Leaving declare().");
    return h.ok(h.realmApi + "/applications/set-access-type",
                Object.assign({ application: RS }, fields),
                "declared " + fields.type);
  };
  await declare({ type: NEVER, interaction: "never" });
  await declare({ type: ALWAYS, interaction: "always" });
  await declare({ type: DFLT, actions: ["read", "delete"],
                  consentActions: ["delete"] });
  await declare({ type: MFA, acr: "mfa" });
  const trusted = new gnap.Client({ key: gnap.newKey("ES256") });
  await h.ok(h.realmApi + "/applications/create", {
    identifier: "int-trusted-" + h.realm, kind: "gnap-client",
    protocols: ["gnap"],
    fields: { gnapKey: JSON.stringify(trusted.keyObject()),
              gnapSkipInteraction: "TRUE", gnapFinishUri: [h.FINISH] } },
             "registered the trusted client");
  const plain = new gnap.Client({ key: gnap.newKey("ES256") });
  const noInteraction = function (client, access, extra) {
    log.debug("Entering noInteraction().");
    log.debug("Leaving noInteraction().");
    return client.send("POST", h.GRANT, { json: Object.assign({
      access_token: { access: access },
      client: { key: client.keyObject() } }, extra || {}) });
  };

  // =========================================================================
  // 1. A never TYPE.
  // =========================================================================
  log.info("=== 1. interaction: never ===");
  let r = await noInteraction(plain, [{ type: NEVER }]);
  check("1. a never type is issued to an untrusted client with nobody asked",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.ok(r.json.access_token && r.json.access_token.value, r.text);
    assert.ok(!r.json.interact, r.text);
  });

  // =========================================================================
  // 2. THE TRUSTED CLIENT.
  // =========================================================================
  log.info("=== 2. the trusted client ===");
  r = await noInteraction(trusted, [{ type: DFLT, actions: ["read"] }]);
  check("2a. the trusted client skips a default type", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.ok(r.json.access_token && r.json.access_token.value, r.text);
  });
  r = await noInteraction(trusted, [{ type: ALWAYS }]);
  check("2b. and not an always type: invalid_interaction with none offered",
        function () {
    h.refused(r, "invalid_interaction", "an always type without interaction");
  });
  r = await noInteraction(trusted, [{ type: DFLT, actions: ["delete"] }]);
  check("2c. nor a right naming a consent action", function () {
    h.refused(r, "invalid_interaction", "a consent action");
  });
  r = await trusted.send("POST", h.GRANT, { json: h.grantBody(trusted, {
    access_token: { access: [{ type: ALWAYS }] } }) });
  check("2d. with interaction offered, the always type goes to the page",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.ok(r.json.interact && r.json.interact.redirect, r.text);
    assert.ok(!r.json.access_token, r.text);
  });
  const trustedApproval = await h.reachApproval(h.browser(),
                                                r.json.interact.redirect,
                                                OWNER);
  check("2e. and the approval page is drawn for the person", function () {
    assert.strictEqual(trustedApproval.page.status, HttpStatus.OK,
                       trustedApproval.page.text.slice(0, 300));
    // The page is drawn from its view since #578.
    assert.ok(trustedApproval.view &&
              trustedApproval.view.kind === "approve",
              JSON.stringify(trustedApproval.view));
  });

  // =========================================================================
  // 3. REMEMBERED APPROVALS.
  // =========================================================================
  log.info("=== 3. remembered approvals ===");
  const rememberer = new gnap.Client({ key: gnap.newKey("ES256") });
  const b = h.browser();
  await h.redirectGrant(rememberer, OWNER,
                        { access_token: { access: [{ type: ALWAYS }] } },
                        { browser: b });
  await h.redirectGrant(rememberer, OWNER,
                        { access_token: { access: [{ type: DFLT,
                                                     actions: ["read"] }] } },
                        { browser: b });
  const again = async function (access) {
    log.debug("Entering again().");
    const res = await rememberer.send("POST", h.GRANT, { json: h.grantBody(
      rememberer, { access_token: { access: access } }) });
    assert.strictEqual(res.status, HttpStatus.OK, res.text);
    const approval = await h.reachApproval(b, res.json.interact.redirect,
                                           OWNER);
    log.debug("Leaving again().");
    return approval.page;
  };
  let page = await again([{ type: ALWAYS }]);
  check("3a. an always type's remembered approval does not skip the page",
        function () {
    assert.strictEqual(page.status, HttpStatus.OK, page.status + " " + page
      .location);
    assert.ok(page.view && page.view.kind === "approve",
              JSON.stringify(page.view) + " " + page.text.slice(0, 300));
  });
  page = await again([{ type: DFLT, actions: ["read"] }]);
  check("3b. control: a default type's remembered approval skips it",
        function () {
    assert.ok(page.status === HttpStatus.SEE_OTHER && /hash=/.test(page
      .location),
              page.status + " " + page.location);
  });

  // =========================================================================
  // 4. STEP-UP.
  // =========================================================================
  log.info("=== 4. step-up ===");
  const stepper = new gnap.Client({ key: gnap.newKey("ES256") });
  r = await stepper.send("POST", h.GRANT, { json: h.grantBody(stepper, {
    access_token: { access: [{ type: MFA }] } }) });
  assert.strictEqual(r.status, HttpStatus.OK, r.text);
  const stepPending = r.json;
  const sb = h.browser();
  const stepApproval = await h.reachApproval(sb, stepPending.interact.redirect,
                                             OWNER);
  check("4a. a password session is sent to sign in again instead of being " +
        "shown the page", function () {
    assert.ok(stepApproval.page.status === HttpStatus.SEE_OTHER &&
              /\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(stepApproval.page.location),
              stepApproval.page.status + " " + stepApproval.page.location +
              " " + stepApproval.page.text.slice(0, 200));
  });
  r = await sb.go("GET", stepApproval.approve + "?step_up_honoured=1");
  const stepFinish = h.finishParams(r.location, r);
  r = await stepper.send("POST", stepPending.continue.uri, {
    token: stepPending.continue.access_token.value,
    json: { interact_ref: stepFinish.ref } });
  check("4b. back from the sign-in still short of it, the request is " +
        "denied request_denied", function () {
    h.refused(r, "request_denied", "an unmet step-up");
  });

  // =========================================================================
  // 5. APPROVAL BY AN ABSENT OWNER.
  // =========================================================================
  log.info("=== 5. approval by an absent owner ===");
  await h.setting("gnap.ownerApproval", true);
  // A WAIT LONG ENOUGH TO POLL INSIDE (2026-10-13). The wait while an owner
  // is away is the lifetime spread over gnap.maxPolls (60): at 60 s that is
  // ceil(60 / 59) = 2 s, counted in whole seconds, so as little as one second
  // in fact — and on two nodes behind the balancer the poll in 5b arrived
  // after it and was answered 200 (CI, cluster, d2221e6f). 300 s makes it
  // 6 s; the polls that must NOT be too fast (5f, 5j) wait it out first.
  await h.setting("gnap.ownerApprovalLifetimeS", 300);
  const absent = new gnap.Client({ key: gnap.newKey("ES256") });
  const naming = { user: { sub_ids: [{ format: "email",
                                       email: OWNER + "@gnap.test" }] } };
  r = await noInteraction(absent, [{ type: DFLT, actions: ["read"] },
                                   { type: NEVER }], naming);
  check("5a. no interaction and a named owner: the grant waits", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.ok(r.json.continue && !r.json.access_token && !r.json.interact,
              r.text);
  });
  let cont = r.json.continue;
  r = await absent.send("POST", cont.uri,
                        { token: cont.access_token.value });
  check("5b. too_fast holds while the client polls", function () {
    h.refused(r, "too_fast", "a poll inside the wait");
  });
  cont = r.json.continue || cont;
  const ownerBrowser = h.browser();
  page = await portal(ownerBrowser, OWNER, "/portal/ciba");
  const waiting = waitingOn(page);
  check("5c. the request is listed on the owner's /portal/ciba", function () {
    assert.strictEqual(page.status, HttpStatus.OK, page.text.slice(0, 300));
    assert.ok(/Access requests/.test(page.text), page.text.slice(0, 300));
    assert.ok(waiting.id, "no gnap-approve form");
    assert.ok(!/<script/i.test(page.text), "a script on the page");
  });
  const otherPage = await portal(h.browser(), OTHER, "/portal/ciba");
  check("5d. and on nobody else's", function () {
    assert.strictEqual(otherPage.status, HttpStatus.OK, otherPage.text.slice(0,
      300));
    assert.ok(otherPage.text.indexOf(waiting.id) < 0);
  });
  r = await answer(OWNER, { action: "gnap-approve", id: waiting.id,
                            shown: waiting.shown,
                            right: "t0r0" });
  check("5e. the owner approves the first right only", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    assert.ok(/Approved/.test(String(r.json && r.json.message)), r.text);
  });
  await pause((Number(cont.wait) || 0) * 1000 + 200);
  r = await absent.send("POST", cont.uri, { token: cont.access_token.value });
  check("5f. the client's next poll collects a token carrying what the " +
        "owner left ticked", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    const access = r.json.access_token.access;
    assert.strictEqual(access.length, 1, r.text);
    assert.strictEqual(access[0].type, DFLT, r.text);
  });
  // A denial.
  r = await noInteraction(absent, [{ type: NEVER }], naming);
  assert.strictEqual(r.status, HttpStatus.OK, r.text);
  cont = r.json.continue;
  page = await portal(ownerBrowser, OWNER, "/portal/ciba");
  const second = waitingOn(page);
  r = await answer(OWNER, { action: "gnap-deny", id: second.id });
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  await pause((Number(cont.wait) || 0) * 1000 + 200);
  r = await absent.send("POST", cont.uri, { token: cont.access_token.value });
  check("5g. a request the owner denies is user_denied", function () {
    h.refused(r, "user_denied", "the owner's denial");
  });
  // Another person at the approval page.
  const named = new gnap.Client({ key: gnap.newKey("ES256") });
  const body = h.grantBody(named, Object.assign({
    access_token: { access: [{ type: DFLT, actions: ["read"] }] } }, naming));
  r = await named.send("POST", h.GRANT, { json: body });
  assert.strictEqual(r.status, HttpStatus.OK, r.text);
  const crossPending = r.json;
  const cross = await h.reachApproval(h.browser(),
                                      crossPending.interact.redirect, OTHER);
  const crossFinish = h.finishParams(cross.page.location, cross.page);
  r = await named.send("POST", crossPending.continue.uri, {
    token: crossPending.continue.access_token.value,
    json: { interact_ref: crossFinish.ref } });
  check("5h. another person signing in at the page sends the grant to its " +
        "owner, and the client is told to keep waiting", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.ok(r.json.continue && !r.json.access_token, r.text);
  });
  cont = r.json.continue;
  page = await portal(ownerBrowser, OWNER, "/portal/ciba");
  const third = waitingOn(page);
  check("5i. it is waiting on the owner's portal, naming who asked",
        function () {
    assert.ok(third.id, page.text.slice(0, 300));
    assert.ok(page.text.indexOf(OTHER) >= 0, "the requester is not named");
  });
  r = await answer(OWNER, { action: "gnap-approve", id: third.id,
                            shown: third.shown,
                            right: "t0r0" });
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  await pause((Number(cont.wait) || 0) * 1000 + 200);
  r = await named.send("POST", cont.uri, { token: cont.access_token.value });
  check("5j. and the owner's approval releases it", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.ok(r.json.access_token && r.json.access_token.value, r.text);
  });
  await h.setting("gnap.ownerApproval", false);

  // =========================================================================
  // 6. gnap.allowCrossUser IS GONE.
  // =========================================================================
  log.info("=== 6. gnap.allowCrossUser ===");
  const gone = await h.apiPost(h.realmApi + "/config/set",
                               { key: "gnap.allowCrossUser", value: "true" });
  check("6. setting gnap.allowCrossUser is refused: there is no such " +
        "setting", function () {
    assert.ok(gone.status >= HttpStatus.BAD_REQUEST && gone
      .status < HttpStatus.INTERNAL_SERVER_ERROR,
              gone.status + " " + String(gone.raw).slice(0, 300));
  });

  log.info(h.checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_gnap_interaction")
  .description("Per-type interaction, step-up to a type's acr and approval " +
    "by an absent resource owner for GNAP (#432 phase 6), in whichever mode " +
    "the service is in.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
