// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_uma_party.js
//
// ===========================================================================
// WHO AN RPT IS ISSUED TO, AND WHAT IT IS UPGRADED FROM (UMA 2.0), over the
// wire, in a realm of this job's own:
//
//   R. an RPT revoked at /oauth2/revoke is not upgraded: the grant refuses it
//      with STS-UMA-0204, and one still live is upgraded;
//   N. a realm policy and an owner's document that permit everybody permit a
//      person nobody has named yet, and there is nobody an RPT would be
//      about: request_denied, never a 500 and never a token. The same request
//      with a claim_token is granted.
//
// OWNED HERE (local: true): UMA exists in this repository.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const portalSignin = require("./portal_signin.js");
const K = require("./oauth_wire_kit.js").kit("sts_uma_party");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const GRANT = "urn:ietf:params:oauth:grant-type:uma-ticket";
const ID_TOKEN = "http://openid.net/specs/openid-connect-core-1_0.html" +
  "#IDToken";
const PASSWORD = "Ump-" + K.rand(12) + "-Aa1!";
const RS = "ump-rs-" + K.STAMP;
const CLIENT = "ump-client-" + K.STAMP;
const OWNER = "ump-olive-" + K.STAMP;
const PARTY = "ump-pat-" + K.STAMP;
const SECRETS = {};
let realm = null;
let pat = "";
let photo = "";
let party = "";

function api(path) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return K.rb(realm) + "/admin-api" + path;
}

function as(id, path, form) {
  log.debug("Entering as(). " + id + " " + path);
  log.debug("Leaving as().");
  return K.send(K.rb(realm) + path, {
    headers: { Authorization: K.basic(id, SECRETS[id]) }, form: form });
}

function withPat(path, o) {
  log.debug("Entering withPat(). " + path);
  log.debug("Leaving withPat().");
  return K.send(K.rb(realm) + path, Object.assign({
    headers: { Authorization: "Bearer " + pat } }, o));
}

function issued(r) {
  log.debug("Entering issued().");
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.access_token,
            K.shown(r));
  log.debug("Leaving issued().");
}

// One request for `scopes`, by the person `party` names, or by nobody.
async function asks(scopes, more, isNamed) {
  log.debug("Entering asks(). " + scopes);
  const made = await withPat("/uma/perm", { json: {
    resource_id: photo, resource_scopes: scopes } });
  assert.strictEqual(made.status, HttpStatus.CREATED, K.shown(made));
  const r = await as(CLIENT, "/oauth2/token", Object.assign({
    grant_type: GRANT, ticket: made.json.ticket },
    isNamed ? { claim_token: party, claim_token_format: ID_TOKEN } : {},
    more || {}));
  log.debug("Leaving asks().");
  return r;
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("ump", "development");
  await K.set(realm, "uma.enabled", true);
  await K.set(realm, "uma.ownerAlfaEditing", true);
  for (const who of [OWNER, PARTY]) {
    await K.person(realm, who, PASSWORD);
  }
  for (const one of [[RS, ["client_credentials", "password"], ["oauth2"]],
                     [CLIENT, [GRANT, "password"], ["oauth2", "oidc"]]]) {
    SECRETS[one[0]] = "ump-" + nodeCrypto.randomBytes(24)
      .toString("base64url");
    await K.app(realm, one[0], { oauthClientId: [one[0]],
      oauthClientSecret: SECRETS[one[0]], oauthGrantType: one[1],
      oauthTokenEndpointAuthMethod: "client_secret_basic" },
      { protocols: one[2] });
  }
  await K.ok(api("/uma/enable-resource-server"), { application: RS },
             "made " + RS + " a resource server");
  let r = await as(RS, "/oauth2/token", { grant_type: "password",
    username: OWNER, password: PASSWORD, scope: "uma_protection",
    resource: K.rb(realm) + "/uma" });
  issued(r);
  pat = r.json.access_token;
  r = await withPat("/uma/rreg", { json: { name: "photo",
    resource_scopes: ["view", "print"] } });
  assert.strictEqual(r.status, HttpStatus.CREATED, K.shown(r));
  photo = r.json._id;
  r = await as(CLIENT, "/oauth2/token", { grant_type: "password",
    username: PARTY, password: PASSWORD, scope: "openid" });
  issued(r);
  party = r.json.id_token;
  log.debug("Leaving setUp().");
}

async function revoked() {
  log.debug("Entering revoked().");
  log.info("=== R. what an RPT is upgraded from ===");
  const live = await asks(["view"], {}, true);
  issued(live);
  const upgraded = await asks(["print"], { rpt: live.json.access_token }, true);
  check("R1. an RPT still live is upgraded", function () {
    issued(upgraded);
    assert.strictEqual(upgraded.json.upgraded, true, K.shown(upgraded));
  });
  const old = upgraded.json.access_token;
  const gone = await as(CLIENT, "/oauth2/revoke", { token: old });
  assert.strictEqual(gone.status, HttpStatus.OK, K.shown(gone));
  const c = await K.coded(realm, "STS-UMA-0204", function () {
    return asks(["view"], { rpt: old }, true);
  });
  check("R2. one its client revoked is not (STS-UMA-0204)", function () {
    assert.strictEqual(c.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(c.answer));
    assert.strictEqual(c.answer.json.error, "invalid_grant");
    assert.ok(c.rose >= 1, "STS-UMA-0204 rose " + c.rose);
  });
  log.debug("Leaving revoked().");
}

function permitsAll(name) {
  log.debug("Entering permitsAll().");
  log.debug("Leaving permitsAll().");
  return ["namespace ump {", "  policy " + name + " {",
          "    id = \"urn:test:" + name + "\"",
          "    apply firstApplicable", "    rule all { permit }", "  }",
          "}"].join("\n");
}

async function nobody(act) {
  log.debug("Entering nobody().");
  log.info("=== N. a policy that permits everybody, and nobody named ===");
  await K.ok(api("/xacml/import-alfa"), { name: "ump-root",
    alfa: permitsAll("umpRoot") }, "an ordinary root policy");
  await K.ok(api("/xacml/import-alfa"), { name: "ump-anybody",
    alfa: permitsAll("umpAnybody") }, "a realm policy that permits everybody");
  await K.set(realm, "uma.authorizationPolicy", "ump-anybody");
  const kept = await act({ action: "alfa", alfa: permitsAll("umpOwner") });
  assert.strictEqual(kept.status, HttpStatus.OK, JSON.stringify(kept.json));
  const r = await asks(["view"], {}, false);
  check("N1. nobody named: request_denied, and no token",
        function () {
    assert.strictEqual(r.status, HttpStatus.FORBIDDEN, K.shown(r));
    assert.strictEqual(r.json.error, "request_denied", K.shown(r));
    assert.ok(!r.json.access_token, K.shown(r));
  });
  const named = await asks(["view"], {}, true);
  check("N2. the same request by somebody is granted", function () {
    issued(named);
  });
  log.debug("Leaving nobody().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  const portal = await portalSignin.signInToThePortal(K.rb(realm), OWNER,
    null, { password: PASSWORD });
  const act = function (fields) {
    log.debug("Entering act(). " + fields.action);
    log.debug("Leaving act().");
    return portal.api("POST", "/account-api/shared", fields);
  };
  const made = await act({ action: "share", resource: photo,
    scope: ["view", "print"], recipientKind: "person", recipient: PARTY });
  assert.strictEqual(made.status, HttpStatus.OK, JSON.stringify(made.json));
  await revoked();
  await nobody(act);
  log.debug("Leaving test().");
}

K.main(test, 4);
