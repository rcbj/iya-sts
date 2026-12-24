// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_uma_layers.js
//
// ===========================================================================
// WHAT ELSE DECIDES A UMA PERMISSION BESIDE ITS OWNER, OVER THE WIRE (#444
// D12; #1193).
//
// `tests/uma_grant.js` holds the layers of a decision in process. This job
// asks a running service for the same, in a development realm of its own:
//
//   F. the resource server's fine-grained policy: with its default one, a
//      share is needed still and is enough; with one that denies, a share
//      is not enough;
//   I. the issuance policy: a client whose role the person does not hold is
//      issued nothing (STS-UMA-0217);
//   C. conditional access: a policy that caps the client's tokens caps an
//      RPT;
//   X. a share carrying an obligation nobody here can discharge permits
//      nothing (STS-UMA-0214);
//   W. an owner's withdrawal ends the RPT over it at introspection, and a
//      persisted claims token is revoked by its own client only
//      (STS-UMA-0218).
//
// OWNED HERE (local: true): UMA is ours.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_uma_layers");
const HttpStatus = require('../../common/http_status');
const portalSignin = require("./portal_signin.js");

const log = K.log;
const check = K.check;
const GRANT = "urn:ietf:params:oauth:grant-type:uma-ticket";
const ID_TOKEN =
  "http://openid.net/specs/openid-connect-core-1_0.html#IDToken";
const PASSWORD = "Uml-" + nodeCrypto.randomBytes(12).toString("base64url") +
                 "-9aA";

let realm = null;
let RS = "";
let CLIENT = "";
let CLIENT2 = "";
let OWNER = "";
const CAP_S = 70;
let PARTY = "";
let pat = "";
let photo = "";
let party = "";
const SECRETS = {};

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

async function asks(scopes) {
  log.debug("Entering asks(). " + scopes);
  const made = await withPat("/uma/perm", { json: {
    resource_id: photo, resource_scopes: scopes } });
  assert.strictEqual(made.status, HttpStatus.CREATED, K.shown(made));
  const r = await as(CLIENT, "/oauth2/token", { grant_type: GRANT,
    ticket: made.json.ticket, claim_token: party,
    claim_token_format: ID_TOKEN });
  log.debug("Leaving asks().");
  return r;
}

function denied(r) {
  log.debug("Entering denied().");
  assert.ok(r.status === HttpStatus.FORBIDDEN && r.json &&
            r.json.error === "request_denied", K.shown(r));
  log.debug("Leaving denied().");
}

function issued(r) {
  log.debug("Entering issued().");
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.access_token,
            K.shown(r));
  log.debug("Leaving issued().");
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("uml", "development");
  await K.set(realm, "uma.enabled", true);
  await K.set(realm, "uma.ownerAlfaEditing", true);
  RS = "uml-rs-" + K.STAMP;
  CLIENT = "uml-client-" + K.STAMP;
  CLIENT2 = "uml-client2-" + K.STAMP;
  OWNER = "uml-olive-" + K.STAMP;
  PARTY = "uml-pat-" + K.STAMP;
  for (const who of [OWNER, PARTY]) {
    await K.person(realm, who, PASSWORD);
  }
  for (const one of [[RS, ["client_credentials", "password"], ["oauth2"]],
                     [CLIENT, [GRANT, "password"], ["oauth2", "oidc"]],
                     [CLIENT2, [GRANT], ["oauth2"]]]) {
    SECRETS[one[0]] = "uml-" + nodeCrypto.randomBytes(24)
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

async function fineGrained(act) {
  log.debug("Entering fineGrained().");
  log.info("=== F. the resource server's fine-grained policy ===");
  const made = await act({ action: "share", resource: photo,
    scope: ["view"], recipientKind: "person", recipient: PARTY });
  assert.strictEqual(made.status, HttpStatus.OK, JSON.stringify(made.json));
  await K.ok(api("/applications/fga-enable"), { application: RS },
             "enabled FGA on " + RS);
  const unshared = await asks(["print"]);
  const shared = await asks(["view"]);
  check("F1. its default policy is no consent of the owner's", function () {
    denied(unshared);
  });
  check("F2. and takes nothing from a share", function () {
    issued(shared);
  });
  const listed = await K.send(api("/applications?application=" + RS));
  const fga = (listed.json && listed.json.page &&
               listed.json.page.fga) || {};
  const name = fga.reference || (fga.policy && fga.policy.name) || "";
  assert.ok(name, "the fine-grained policy's name: " +
            listed.text.slice(0, 2000));
  // The first policy of a repository is made its root, which this may not be.
  await K.ok(api("/xacml/import-alfa"), { name: "uml-root", alfa: [
    "namespace umlroot {", "  policy umlRoot {",
    "    id = \"urn:test:uml-root\"", "    apply firstApplicable",
    "    rule all { permit }", "  }", "}"].join("\n") },
    "an ordinary root policy");
  await K.ok(api("/xacml/import-alfa"), { name: name, alfa: [
    "namespace uml {", "  policy umlNobody {",
    "    id = \"urn:test:uml-nobody\"", "    apply denyUnlessPermit",
    "    rule none { deny }", "  }", "}"].join("\n") },
    "wrote a policy that denies as " + name);
  const closed = await asks(["view"]);
  check("F3. one that denies is not overridden by a share", function () {
    denied(closed);
  });
  await K.ok(api("/applications/fga-disable"), { application: RS },
             "disabled FGA on " + RS);
  log.debug("Leaving fineGrained().");
}

async function issuance() {
  log.debug("Entering issuance().");
  log.info("=== I. the issuance policy ===");
  const role = { application: CLIENT, attribute: "appRequiredRole",
                 value: "uml-nobody-holds-this" };
  await K.ok(api("/applications/add"), role, "required a role");
  const c = await K.coded(realm, "STS-UMA-0217", function () {
    return asks(["view"]);
  });
  await K.ok(api("/applications/remove"), role, "required it no longer");
  const after = await asks(["view"]);
  check("I1. a role the person does not hold is no RPT (STS-UMA-0217)",
        function () {
    denied(c.answer);
    assert.ok(c.rose >= 1, "STS-UMA-0217 rose " + c.rose);
    issued(after);
  });
  log.debug("Leaving issuance().");
}

async function capped() {
  log.debug("Entering capped().");
  log.info("=== C. conditional access ===");
  await K.set(realm, "conditionalAccess.enabled", true);
  await K.ok(api("/conditional-access/save"), { policy: { id: "uml-cap",
    name: "uml-cap", effect: "permit",
    assignments: { applications: [CLIENT] },
    actions: [{ type: "restrict-token", maxLifetimeSeconds: CAP_S }] } },
    "a policy that caps the client's tokens");
  const held = await asks(["view"]);
  await K.ok(api("/conditional-access/remove"), { id: "uml-cap" },
             "removed the cap");
  await K.set(realm, "conditionalAccess.enabled", false);
  check("C1. a policy that caps the client's tokens caps an RPT", function () {
    issued(held);
    const claims = K.decode(held.json.access_token).payload;
    assert.strictEqual(claims.exp - claims.iat, CAP_S);
    assert.strictEqual(held.json.expires_in, CAP_S);
  });
  log.debug("Leaving capped().");
}

async function withdrawn(shared) {
  log.debug("Entering withdrawn().");
  log.info("=== W. what ends ===");
  const held = await asks(["view"]);
  issued(held);
  const isActive = async function () {
    log.debug("Entering isActive().");
    const r = await withPat("/oauth2/introspect", { form: {
      token: held.json.access_token } });
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    log.debug("Leaving isActive().");
    return r.json.active;
  };
  const revoke = function (id) {
    log.debug("Entering revoke(). " + id);
    log.debug("Leaving revoke().");
    return as(id, "/oauth2/revoke", { token: held.json.pct });
  };
  const c = await K.coded(realm, "STS-UMA-0218", function () {
    return revoke(CLIENT2);
  });
  const own = await revoke(CLIENT);
  check("W1. a persisted claims token is its client's to revoke " +
        "(STS-UMA-0218)", function () {
    assert.strictEqual(c.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(c.answer));
    assert.ok(c.rose >= 1, "STS-UMA-0218 rose " + c.rose);
    assert.strictEqual(own.status, HttpStatus.OK, K.shown(own));
  });
  const before = await isActive();
  const gone = await shared.act({ action: "unshare", share: shared.id });
  const after = await isActive();
  const next = await asks(["view"]);
  check("W2. a share taken back ends what was issued over it", function () {
    assert.strictEqual(gone.status, HttpStatus.OK, JSON.stringify(gone.json));
    assert.deepStrictEqual([before, after], [true, false]);
    denied(next);
  });
  log.debug("Leaving withdrawn().");
}

async function obliged(act, view) {
  log.debug("Entering obliged().");
  log.info("=== X. an obligation ===");
  const before = (await view()).alfa;
  const made = await act({ action: "share", resource: photo,
    scope: ["view"], recipientKind: "person", recipient: PARTY,
    askMe: "on" });
  assert.strictEqual(made.status, HttpStatus.OK, JSON.stringify(made.json));
  const alfa = (await view()).alfa;
  const other = alfa.replace(/urn:sts:[a-z:-]*approval[a-z:-]*/g,
                             "urn:example:obligation:unknown");
  assert.notStrictEqual(other, alfa, "the obligation's name in: " + alfa);
  const kept = await act({ action: "alfa", alfa: other });
  assert.strictEqual(kept.status, HttpStatus.OK, JSON.stringify(kept.json));
  const r = await asks(["view"]);
  check("X1. a permit with an obligation nobody can discharge is none",
        function () {
    denied(r);
  });
  const back = await act({ action: "alfa", alfa: before });
  assert.strictEqual(back.status, HttpStatus.OK, JSON.stringify(back.json));
  log.debug("Leaving obliged().");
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
  const view = async function () {
    log.debug("Entering view().");
    const r = await portal.api("GET", "/account-api/shared");
    assert.strictEqual(r.status, HttpStatus.OK, JSON.stringify(r.json));
    log.debug("Leaving view().");
    return r.json;
  };
  const made = await act({ action: "share", resource: photo,
    scope: ["view"], recipientKind: "person", recipient: PARTY });
  assert.strictEqual(made.status, HttpStatus.OK, JSON.stringify(made.json));
  const id = (await view()).resources[0].shares[0].id;
  await issuance();
  await capped();
  await withdrawn({ act: act, id: id });
  await obliged(act, view);
  await fineGrained(act);
  log.debug("Leaving test().");
}

K.main(test, 8);
