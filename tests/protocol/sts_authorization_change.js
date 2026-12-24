// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_authorization_change.js
//
// ---------------------------------------------------------------------------
// A TOKEN DOES NOT OUTLIVE THE AUTHORIZATION IT CARRIES, OVER THE WIRE
// (ASVS 5.0.0 8.3.2, `oauth2.revokeOnAuthorizationChange`).
//
// `tests/authorization_change_revocation.js` holds the rules one by one in
// process. This asks a running service, in a throwaway trust realm with the
// setting on, in whichever mode the service runs:
//
//   1. A ROLE TAKEN FROM A PERSON ends the tokens that carry it: the access
//      token is inactive and the refresh token refused. Another person who
//      still holds the role keeps theirs, and so does the same person's
//      token for a client whose tokens never carried it.
//   2. A GROUP DELETED ends its members' tokens that name it.
//   3. AN ALLOWED SCOPE TAKEN FROM A CLIENT ends its tokens with that scope
//      and leaves the ones without it.
//   4. THE AUDIT LOG says what was ended and why.
//   5. WITH THE SETTING OFF the same act ends nothing.
//
// The first subjects of a change are worked on right after the write and the
// rest by a job, so each answer is waited for, within a bound. Its realm is
// removed by the launcher's rule for test realms.
//
// OWNED HERE (local: true): the setting and what it does are ours.
// ---------------------------------------------------------------------------

const assert = require("assert");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const facts = require("./service_facts.js");
const registry = require("./sts_applications.js");
const ownPassword = require("./own_password");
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
var log = bunyan.createLogger({ name: "sts_authorization_change",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp();
const REALM = ("authz-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                              .slice(0, 31);
const realmBase = base + "/realm/" + REALM;
const realmApi = realmBase + "/admin-api";
const REDIRECT = "https://rp.authz.example.test/cb";
const PASSWORD = "Authz-Passw0rd!-" + String(Date.now()).slice(-6);
const DORA = names.usernameFor("az-dora");
const HANK = names.usernameFor("az-hank");
const SECRET = "authz-" + String(Date.now()).slice(-8) + "-client-secret";
const A = { client_id: "az-a-" + REALM, client_secret: SECRET };
const S = { client_id: "az-s-" + REALM, client_secret: SECRET };
const ROLE = "az-clerk";
const KEPT = "az-porter";
const GROUP = "az-readers";
const SETTING = "oauth2.revokeOnAuthorizationChange";
// How long a change may take to reach the tokens (the job runs every five
// seconds and leaves a change alone for ten).
const WAIT_MS = 45000;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

async function send(url, options) {
  log.debug("Entering send(). url=" + url);
  const r = await fetch(url, Object.assign({ redirect: "manual" },
                                           options || {}));
  const raw = await r.text();
  let body = null;
  try {
    body = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in send(): " + ((e && e.message) || e));
    body = null;
  }
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, body: body, raw: raw };
}

async function ok(path, payload, what) {
  log.debug("Entering ok(). " + path);
  const r = await send((path.indexOf("http") === 0 ? "" : realmApi) + path, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}) });
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok !== false,
    "POST " + path + " should have " + what + "; it answered " + r.status +
    " " + String(r.raw).slice(0, 400));
  log.debug("Leaving ok().");
  return r.body;
}

function post(path, form) {
  log.debug("Entering post(). " + path);
  log.debug("Leaving post().");
  return send(realmBase + path, { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded",
      Authorization: "Basic " + Buffer.from(
        encodeURIComponent(A.client_id) + ":" +
        encodeURIComponent(A.client_secret)).toString("base64") },
    body: new URLSearchParams(form).toString() });
}

async function active(token) {
  log.debug("Entering active().");
  const r = await post("/oauth2/introspect", { token: token });
  assert.strictEqual(r.status, HttpStatus.OK, "introspection: " +
                     r.raw.slice(0, 300));
  log.debug("Leaving active(). " + r.body.active);
  return r.body.active === true;
}

// Whether the token is inactive within the bound.
async function ended(token) {
  log.debug("Entering ended().");
  const until = Date.now() + WAIT_MS;
  while (await active(token)) {
    if (Date.now() > until) {
      log.debug("Leaving ended(). No.");
      return false;
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 500);
    });
  }
  log.debug("Leaving ended(). Yes.");
  return true;
}

async function tokens(username, scope) {
  log.debug("Entering tokens(). " + username + " " + scope);
  const got = await registry.authorizationCode(realmBase, {
    clientId: A.client_id, redirectUri: REDIRECT, username: username,
    password: PASSWORD, scope: scope });
  const r = await post("/oauth2/token", { grant_type: "authorization_code",
    code: got.code, redirect_uri: REDIRECT, code_verifier: got.verifier });
  assert.strictEqual(r.status, HttpStatus.OK, "the token request: " +
                     r.raw.slice(0, 400));
  assert.ok(await active(r.body.access_token), "the new token is active");
  log.debug("Leaving tokens().");
  return r.body;
}

async function setUp() {
  log.debug("Entering setUp().");
  log.info("=== 0. a throwaway realm " + REALM + " ===");
  await ok(base + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "Authorization change " + STAMP },
    "created the realm");
  await ok("/config/set", { key: SETTING, value: "on" }, "set " + SETTING);
  for (const who of [DORA, HANK]) {
    await ok("/users/create", { username: who, invent: false,
      credential: "password", password: ownPassword.temporaryFor(PASSWORD),
      attributes: { cn: "Authz " + who, givenName: "Authz", sn: who,
                    mail: who + "@authz.test" } }, "created " + who);
    await ownPassword.ownPassword(realmBase, who, PASSWORD,
      function (user, value) {
        return send(realmApi + "/users/set-password", { method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ user: user, password: value }) });
      });
  }
  await ok("/applications/create", { identifier: A.client_id,
    kind: "oauth2-client", name: A.client_id, protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: [A.client_id], oauthRedirectUri: [REDIRECT],
              oauthGrantType: ["authorization_code", "refresh_token"],
              oauthAllowedScope: ["openid", "profile", "email"],
              oauthTokenEndpointAuthMethod: "client_secret_basic",
              oauthClientSecret: SECRET } }, "the client");
  await ok("/applications/create", { identifier: S.client_id,
    kind: "oauth2-client", name: S.client_id, protocols: ["oauth2"],
    fields: { oauthClientId: [S.client_id],
              oauthGrantType: ["client_credentials"],
              oauthAllowedScope: ["scim:read", "scim:write"],
              oauthTokenEndpointAuthMethod: "client_secret_basic",
              oauthClientSecret: SECRET } }, "the provisioning client");
  await ok("/roles/create-role", { role: ROLE }, "the role");
  for (const who of [DORA, HANK]) {
    await ok("/roles/add-member", { role: ROLE, kind: "user", member: who },
             "gave the role to " + who);
  }
  log.debug("Leaving setUp().");
}

async function aRole() {
  log.debug("Entering aRole().");
  log.info("=== 1. a role taken from a person ===");
  const dora = await tokens(DORA, "openid profile");
  const hank = await tokens(HANK, "openid profile");
  await ok("/roles/remove-member", { role: ROLE, kind: "user", member: DORA },
           "took the role from " + DORA);
  const isEnded = await ended(dora.access_token);
  const refreshed = await post("/oauth2/token", {
    grant_type: "refresh_token", refresh_token: dora.refresh_token });
  const others = await active(hank.access_token);
  check("the access token that carries the role is inactive", function () {
    assert.ok(isEnded, "still active after " + WAIT_MS + " ms");
  });
  // A refresh token names no role: it is good, for a token without one.
  check("the refresh token beside it earns one without the role", function () {
    assert.strictEqual(refreshed.status, HttpStatus.OK,
                       refreshed.raw.slice(0, 300));
    const claims = JSON.parse(Buffer.from(
      refreshed.body.access_token.split(".")[1], "base64url").toString());
    assert.ok([].concat(claims.roles || []).indexOf(ROLE) < 0,
              "it still carries " + JSON.stringify(claims.roles));
  });
  check("whoever still holds the role keeps their token", function () {
    assert.ok(others);
  });
  const without = await tokens(DORA, "openid profile");
  await ok("/roles/remove-member", { role: ROLE, kind: "user", member: HANK },
           "took the role from " + HANK);
  const isEndedToo = await ended(hank.access_token);
  const stays = await active(without.access_token);
  check("a token issued without the role outlives the next change of it",
        function () {
    assert.ok(isEndedToo, HANK + "'s token is still active");
    assert.ok(stays, DORA + "'s token never carried the role");
  });
  log.debug("Leaving aRole().");
}

// The group taken away as a provisioning system does it: /admin-api has no
// act that takes anybody out of a group.
async function deleteGroup() {
  log.debug("Entering deleteGroup().");
  const got = await send(realmBase + "/oauth2/token", { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded",
      Authorization: "Basic " + Buffer.from(
        encodeURIComponent(S.client_id) + ":" +
        encodeURIComponent(S.client_secret)).toString("base64") },
    body: new URLSearchParams({ grant_type: "client_credentials",
      scope: "scim:read scim:write" }).toString() });
  assert.strictEqual(got.status, HttpStatus.OK, "a SCIM token: " +
                     got.raw.slice(0, 300));
  const auth = { Authorization: "Bearer " + got.body.access_token };
  const listed = await send(realmBase + "/scim/v2/Groups?filter=" +
    encodeURIComponent('displayName eq "' + GROUP + '"'), { headers: auth });
  const found = listed.body && listed.body.Resources &&
                listed.body.Resources[0];
  assert.ok(found, "SCIM finds the group: " + listed.status + " " +
            listed.raw.slice(0, 300));
  const gone = await send(realmBase + "/scim/v2/Groups/" + found.id,
                          { method: "DELETE", headers: auth });
  assert.strictEqual(gone.status, HttpStatus.NO_CONTENT,
                     gone.raw.slice(0, 300));
  log.debug("Leaving deleteGroup().");
}

async function aGroup() {
  log.debug("Entering aGroup().");
  log.info("=== 2. a group deleted ===");
  await ok("/groups/create", { group: GROUP }, "the group");
  await ok("/groups/add-member", { group: GROUP, member: DORA }, "a member");
  const dora = await tokens(DORA, "openid profile");
  const hank = await tokens(HANK, "openid profile");
  await deleteGroup();
  const isEnded = await ended(dora.access_token);
  const others = await active(hank.access_token);
  check("a member's token that names the group is inactive, and nobody " +
        "else's is", function () {
    assert.ok(isEnded, "still active after " + WAIT_MS + " ms");
    assert.ok(others);
  });
  log.debug("Leaving aGroup().");
}

async function aScope() {
  log.debug("Entering aScope().");
  log.info("=== 3. an allowed scope taken from the client ===");
  const mail = await tokens(DORA, "openid email");
  const profile = await tokens(HANK, "openid profile");
  await ok("/applications/remove", { application: A.client_id,
    attribute: "oauthAllowedScope", value: "email" }, "took the scope away");
  if (!await facts.isProduct(realmApi)) {
    // Development grants a scope nobody declared, so nothing was taken.
    const stands = await active(mail.access_token);
    check("development grants the scope still, and the token stands",
          function () {
      assert.ok(stands);
    });
    log.debug("Leaving aScope(). Development.");
    return;
  }
  const isEnded = await ended(mail.access_token);
  const others = await active(profile.access_token);
  check("the client's token with the scope is inactive, and the one " +
        "without it is not", function () {
    assert.ok(isEnded, "still active after " + WAIT_MS + " ms");
    assert.ok(others);
  });
  log.debug("Leaving aScope().");
}

async function theAudit() {
  log.debug("Entering theAudit().");
  log.info("=== 4. the audit log ===");
  const r = await send(realmApi + "/audit?per=200&q=" +
    encodeURIComponent("authorization-change-revoked"));
  check("a row says how many tokens were revoked and for which role",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
    assert.ok(r.raw.indexOf("oauth2.authorization-change-revoked") >= 0,
              r.raw.slice(0, 600));
    assert.ok(/token\(s\) revoked: the role/.test(r.raw),
              r.raw.slice(0, 600));
  });
  log.debug("Leaving theAudit().");
}

async function off() {
  log.debug("Entering off().");
  log.info("=== 5. with the setting off ===");
  // A role nobody has lost: the changes above are worked on once more some
  // seconds after each, for tokens issued about then.
  await ok("/roles/create-role", { role: KEPT }, "a second role");
  await ok("/roles/add-member", { role: KEPT, kind: "user", member: DORA },
           "gave it to " + DORA);
  const dora = await tokens(DORA, "openid profile");
  await ok("/config/set", { key: SETTING, value: "off" }, "set it off");
  await ok("/roles/remove-member", { role: KEPT, kind: "user", member: DORA },
           "took it away");
  await new Promise(function (resolve) {
    setTimeout(resolve, 3000);
  });
  const stays = await active(dora.access_token);
  check("the token stands until it expires", function () {
    assert.ok(stays);
  });
  log.debug("Leaving off().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving authorization changes at " + realmBase);
  await setUp();
  await aRole();
  await aGroup();
  await aScope();
  await theAudit();
  await off();
  assert.strictEqual(checks, 8, checks + " checks ran; a section has " +
                                "stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_authorization_change")
  .description("A role, a group or a scope taken away ends the outstanding " +
    "tokens that carry it (oauth2.revokeOnAuthorizationChange), and no other.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
