// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_uma_settings.js
//
// ===========================================================================
// THE uma.* SETTINGS, EACH ONE ACTING, OVER THE WIRE (#444).
//
// `sts_uma_codes.js` shows three of the fifteen (uma.enabled,
// uma.maxResourceScopes and uma.maxResourcesPerOwner). This job turns each
// of the others in a development realm of its own and reads what a client,
// a resource owner or an administrator is answered:
//
//   T. how long: uma.ticketLifetimeS, uma.rptLifetimeS, uma.pctLifetimeS
//      and uma.pendingLifetimeS, read off what was issued;
//   G. what is issued: uma.partialRpt on and off, uma.rptRefreshToken;
//   P. who decides: uma.authorizationPolicy naming a policy of the realm
//      that lets nobody in, disabled, and naming none;
//   O. what an owner may do: uma.maxOwnerRules, uma.maxOwnerPolicyBytes,
//      uma.maxPendingPerOwner, uma.ownerAlfaEditing, and
//      uma.requestingPartyAttributes read by an owner's own rule.
//
// OWNED HERE (local: true): UMA is ours.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_uma_settings");
const HttpStatus = require('../../common/http_status');
const portalSignin = require("./portal_signin.js");

const log = K.log;
const check = K.check;
const GRANT = "urn:ietf:params:oauth:grant-type:uma-ticket";
const ID_TOKEN =
  "http://openid.net/specs/openid-connect-core-1_0.html#IDToken";
const PASSWORD = "Ums-" + nodeCrypto.randomBytes(12).toString("base64url") +
                 "-9aA";

let realm = null;
let RS = "";
let CLIENT = "";
let OWNER = "";
let PARTY = "";
let OTHER = "";
let pat = "";
let photo = "";
const SECRETS = {};

function api(path) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return K.rb(realm) + "/admin-api" + path;
}

function tokenAs(id, form) {
  log.debug("Entering tokenAs(). " + id);
  log.debug("Leaving tokenAs().");
  return K.send(K.rb(realm) + "/oauth2/token", {
    headers: { Authorization: K.basic(id, SECRETS[id]) }, form: form });
}

function withPat(token, path, payload) {
  log.debug("Entering withPat(). " + path);
  log.debug("Leaving withPat().");
  return K.send(K.rb(realm) + path, { json: payload,
    headers: { Authorization: "Bearer " + token } });
}

async function register(token, name) {
  log.debug("Entering register(). " + name);
  const made = await withPat(token, "/uma/rreg",
                             { name: name, resource_scopes: ["view",
                                                             "print"] });
  assert.strictEqual(made.status, HttpStatus.CREATED, K.shown(made));
  log.debug("Leaving register().");
  return made.json._id;
}

async function idToken(who) {
  log.debug("Entering idToken(). " + who);
  const r = await tokenAs(CLIENT, { grant_type: "password", username: who,
                                    password: PASSWORD, scope: "openid" });
  assert.ok(r.status === HttpStatus.OK && r.json.id_token,
            "an ID Token for " + who + ": " + K.shown(r));
  log.debug("Leaving idToken().");
  return r.json.id_token;
}

async function ticketFor(token, resource, scopes) {
  log.debug("Entering ticketFor().");
  const r = await withPat(token, "/uma/perm",
                          { resource_id: resource, resource_scopes: scopes });
  assert.strictEqual(r.status, HttpStatus.CREATED, K.shown(r));
  log.debug("Leaving ticketFor().");
  return r.json.ticket;
}

// What `who` is answered for `scopes` of a resource.
async function asks(who, scopes, token, resource) {
  log.debug("Entering asks(). " + who + " " + scopes);
  const ticket = await ticketFor(token || pat, resource || photo, scopes);
  const r = await tokenAs(CLIENT, { grant_type: GRANT, ticket: ticket,
    claim_token: await idToken(who), claim_token_format: ID_TOKEN });
  log.debug("Leaving asks().");
  return r;
}

function refusedWith(r, status, error) {
  log.debug("Entering refusedWith().");
  assert.ok(r.status === status && r.json && r.json.error === error,
            "expected " + status + " " + error + ": " + K.shown(r));
  log.debug("Leaving refusedWith().");
}

function share(more) {
  log.debug("Entering share().");
  log.debug("Leaving share().");
  return K.send(api("/uma/owner-share"), { json: Object.assign({
    owner: RS, resource: photo, scope: ["view"], recipientKind: "person",
    recipient: PARTY }, more || {}) });
}

async function view() {
  log.debug("Entering view().");
  const r = await K.send(api("/uma?owner=" + RS + "&per=100"));
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving view().");
  return r.json;
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("ums", "development");
  await K.set(realm, "uma.enabled", true);
  RS = "ums-rs-" + K.STAMP;
  CLIENT = "ums-client-" + K.STAMP;
  OWNER = "ums-olive-" + K.STAMP;
  PARTY = "ums-pat-" + K.STAMP;
  OTHER = "ums-quinn-" + K.STAMP;
  for (const who of [OWNER, PARTY, OTHER]) {
    await K.person(realm, who, PASSWORD);
  }
  for (const one of [[RS, ["client_credentials", "password"], ["oauth2"]],
                     [CLIENT, [GRANT, "password", "refresh_token"],
                      ["oauth2", "oidc"]]]) {
    SECRETS[one[0]] = "ums-" + nodeCrypto.randomBytes(24)
      .toString("base64url");
    await K.app(realm, one[0], { oauthClientId: [one[0]],
      oauthClientSecret: SECRETS[one[0]], oauthGrantType: one[1],
      oauthTokenEndpointAuthMethod: "client_secret_basic" },
      { protocols: one[2] });
  }
  await K.ok(api("/uma/enable-resource-server"), { application: RS },
             "made " + RS + " a resource server");
  await K.ok(api("/uma/set-owns-resources"), { application: RS,
                                               value: "TRUE" },
             "let " + RS + " own resources");
  const made = await tokenAs(RS, { grant_type: "client_credentials",
    scope: "uma_protection", resource: K.rb(realm) + "/uma" });
  assert.strictEqual(made.status, HttpStatus.OK, K.shown(made));
  pat = made.json.access_token;
  photo = await register(pat, "photo");
  const shared = await share();
  assert.strictEqual(shared.status, HttpStatus.OK, K.shown(shared));
  log.debug("Leaving setUp().");
}

async function lifetimes() {
  log.debug("Entering lifetimes().");
  log.info("=== T. how long ===");
  await K.set(realm, "uma.ticketLifetimeS", 77);
  await ticketFor(pat, photo, ["view"]);
  const held = (await view()).tickets.rows;
  check("T1. a ticket lives uma.ticketLifetimeS", function () {
    assert.ok(held.some(function (row) {
      return row.expiresAt - row.issuedAt === 77;
    }), JSON.stringify(held).slice(0, 400));
  });
  await K.unset(realm, "uma.ticketLifetimeS");
  await K.set(realm, "uma.rptLifetimeS", 45);
  const short = await asks(PARTY, ["view"]);
  await K.unset(realm, "uma.rptLifetimeS");
  check("T2. an RPT lives no longer than uma.rptLifetimeS", function () {
    assert.strictEqual(short.status, HttpStatus.OK, K.shown(short));
    assert.ok(short.json.expires_in > 0 && short.json.expires_in <= 45,
              "expires_in " + short.json.expires_in);
  });
  // The shortest the setting takes is a minute, so it is waited out.
  await K.set(realm, "uma.pctLifetimeS", 60);
  const known = await asks(PARTY, ["view"]);
  await K.unset(realm, "uma.pctLifetimeS");
  assert.ok(known.json && known.json.pct, K.shown(known));
  const again = async function () {
    log.debug("Entering again().");
    const ticket = await ticketFor(pat, photo, ["view"]);
    log.debug("Leaving again().");
    return tokenAs(CLIENT, { grant_type: GRANT, ticket: ticket,
                             pct: known.json.pct });
  };
  const inTime = await again();
  await K.sleep(62000);
  const late = await again();
  check("T3. a persisted claims token stands for uma.pctLifetimeS and no " +
        "longer", function () {
    assert.strictEqual(inTime.status, HttpStatus.OK, K.shown(inTime));
    refusedWith(late, HttpStatus.BAD_REQUEST, "invalid_grant");
  });
  log.debug("Leaving lifetimes().");
}

async function issued() {
  log.debug("Entering issued().");
  log.info("=== G. what is issued ===");
  const scopesOf = function (r) {
    log.debug("Entering scopesOf().");
    const body = K.decode(r.json && r.json.access_token);
    log.debug("Leaving scopesOf().");
    return JSON.stringify(body && body.payload.permissions
      .map(function (one) {
        return one.resource_scopes;
      }));
  };
  const some = await asks(PARTY, ["view", "print"]);
  await K.set(realm, "uma.partialRpt", false);
  const none = await asks(PARTY, ["view", "print"]);
  const all = await asks(PARTY, ["view"]);
  await K.unset(realm, "uma.partialRpt");
  check("G1. uma.partialRpt on, what is permitted of a ticket is issued",
        function () {
    assert.strictEqual(some.status, HttpStatus.OK, K.shown(some));
    assert.strictEqual(scopesOf(some), '[["view"]]');
  });
  check("G2. off, a ticket is issued whole or refused", function () {
    refusedWith(none, HttpStatus.FORBIDDEN, "request_denied");
    assert.strictEqual(all.status, HttpStatus.OK, K.shown(all));
  });
  await K.set(realm, "uma.rptRefreshToken", true);
  const renewed = await asks(PARTY, ["view"]);
  await K.unset(realm, "uma.rptRefreshToken");
  check("G3. an RPT comes with a refresh token only under " +
        "uma.rptRefreshToken", function () {
    assert.ok(!some.json.refresh_token, "one came with it off");
    assert.ok(renewed.json && renewed.json.refresh_token, K.shown(renewed));
  });
  log.debug("Leaving issued().");
}

async function decided() {
  log.debug("Entering decided().");
  log.info("=== P. who decides ===");
  // A document that lets in only its owner, who is nobody here.
  const name = "ums-nobody-" + K.STAMP;
  await K.ok(api("/xacml/create-from-template"), {
    template: "uma-owner-default", name: name, p_owner: "nobody" },
    "wrote the realm's policy " + name);
  await K.set(realm, "uma.authorizationPolicy", name);
  const closed = await asks(PARTY, ["view"]);
  check("P1. uma.authorizationPolicy names the policy that decides",
        function () {
    refusedWith(closed, HttpStatus.FORBIDDEN, "request_denied");
  });
  await K.ok(api("/xacml/disable"), { name: name }, "disabled " + name);
  const off = await K.coded(realm, "STS-UMA-0211", function () {
    return asks(PARTY, ["view"]);
  });
  check("P2. disabled, nothing is decided and nothing stands in for it " +
        "(STS-UMA-0211)", function () {
    refusedWith(off.answer, HttpStatus.INTERNAL_SERVER_ERROR,
                "server_error");
    assert.ok(off.rose >= 1, "STS-UMA-0211 rose " + off.rose);
  });
  await K.set(realm, "uma.authorizationPolicy", name + "-none");
  const open = await asks(PARTY, ["view"]);
  check("P3. a name of no policy is the built-in one", function () {
    assert.strictEqual(open.status, HttpStatus.OK, K.shown(open));
  });
  await K.unset(realm, "uma.authorizationPolicy");
  log.debug("Leaving decided().");
}

async function bounds() {
  log.debug("Entering bounds().");
  log.info("=== O. what an owner may do ===");
  // The owner's own rule and the one share are held already.
  await K.set(realm, "uma.maxOwnerRules", 2);
  const third = await K.coded(realm, "STS-UMA-0003", function () {
    return share({ scope: ["print"] });
  });
  await K.unset(realm, "uma.maxOwnerRules");
  check("O1. a document holds uma.maxOwnerRules rules (STS-UMA-0003)",
        function () {
    assert.strictEqual(third.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(third.answer));
  });
  await K.set(realm, "uma.maxOwnerPolicyBytes", 4096);
  let long = null;
  for (let i = 0; i < 4 && (!long || long.status === HttpStatus.OK); i += 1) {
    long = await share({ recipientKind: "claim", claim: "department",
                         recipient: "x".repeat(250) + i });
  }
  await K.unset(realm, "uma.maxOwnerPolicyBytes");
  check("O2. and uma.maxOwnerPolicyBytes bytes", function () {
    assert.strictEqual(long.status, HttpStatus.BAD_REQUEST, K.shown(long));
    assert.ok(/uma\.maxOwnerPolicyBytes/.test(long.text), long.text);
  });

  const asked = await share({ scope: ["print"], askMe: "on" });
  assert.strictEqual(asked.status, HttpStatus.OK, K.shown(asked));
  await K.set(realm, "uma.maxPendingPerOwner", 1);
  await K.set(realm, "uma.pendingLifetimeS", 88);
  const waits = await asks(PARTY, ["print"]);
  const album = await register(pat, "album");
  const second = await share({ resource: album, askMe: "on" });
  assert.strictEqual(second.status, HttpStatus.OK, K.shown(second));
  const full = await K.coded(realm, "STS-UMA-0402", function () {
    return asks(PARTY, ["view"], pat, album);
  });
  const waiting = (await view()).pending.rows;
  await K.unset(realm, "uma.maxPendingPerOwner");
  await K.unset(realm, "uma.pendingLifetimeS");
  check("O3. a request waits for its owner for uma.pendingLifetimeS",
        function () {
    refusedWith(waits, HttpStatus.FORBIDDEN, "request_submitted");
    assert.strictEqual(waiting.length, 1, JSON.stringify(waiting));
    assert.strictEqual(waiting[0].expiresAt - waiting[0].createdAt, 88);
  });
  check("O4. and no more than uma.maxPendingPerOwner wait (STS-UMA-0402)",
        function () {
    refusedWith(full.answer, HttpStatus.FORBIDDEN, "request_denied");
    assert.ok(full.rose >= 1, "STS-UMA-0402 rose " + full.rose);
  });
  log.debug("Leaving bounds().");
}

// A person's own resource, and their document edited as text.
async function edited() {
  log.debug("Entering edited().");
  const theirs = await tokenAs(RS, { grant_type: "password",
    username: OWNER, password: PASSWORD, scope: "uma_protection",
    resource: K.rb(realm) + "/uma" });
  assert.strictEqual(theirs.status, HttpStatus.OK, K.shown(theirs));
  const token = theirs.json.access_token;
  const diary = await register(token, "diary");
  const portal = await portalSignin.signInToThePortal(K.rb(realm), OWNER,
    null, { password: PASSWORD });
  const act = async function (fields) {
    log.debug("Entering act(). " + fields.action);
    const r = await portal.api("POST", "/account-api/shared", fields);
    log.debug("Leaving act().");
    return r;
  };
  // A share by a gathered claim, which the text makes a rule about what the
  // directory holds.
  const made = await act({ action: "share", resource: diary,
    scope: ["view"], recipientKind: "claim", claim: "uid",
    recipient: PARTY });
  assert.strictEqual(made.status, HttpStatus.OK, JSON.stringify(made.json));
  const shut = await act({ action: "alfa", alfa: "namespace x { }" });
  await K.set(realm, "uma.ownerAlfaEditing", true);
  const seen = await portal.api("GET", "/account-api/shared");
  const alfa = String((seen.json && seen.json.alfa) || "");
  const written = alfa.replace("urn:sts:xacml:uma:claim:uid", "uid");
  assert.notStrictEqual(written, alfa, "the text names the claim: " + alfa);
  const kept = await act({ action: "alfa", alfa: written });
  await K.unset(realm, "uma.ownerAlfaEditing");
  check("O5. a document is edited as text only under uma.ownerAlfaEditing",
        function () {
    assert.strictEqual(shut.status, HttpStatus.FORBIDDEN,
                       JSON.stringify(shut.json));
    assert.strictEqual(kept.status, HttpStatus.OK, JSON.stringify(kept.json));
  });
  const read = await asks(PARTY, ["view"], token, diary);
  const other = await asks(OTHER, ["view"], token, diary);
  await K.set(realm, "uma.requestingPartyAttributes", "mail");
  const unread = await asks(PARTY, ["view"], token, diary);
  await K.unset(realm, "uma.requestingPartyAttributes");
  check("O6. an owner's rule reads the directory's attributes that " +
        "uma.requestingPartyAttributes names, and no other", function () {
    assert.strictEqual(read.status, HttpStatus.OK, K.shown(read));
    refusedWith(other, HttpStatus.FORBIDDEN, "request_denied");
    assert.strictEqual(unread.status, HttpStatus.FORBIDDEN, K.shown(unread));
  });
  log.debug("Leaving edited().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  await issued();
  await decided();
  await bounds();
  await edited();
  await lifetimes();
  log.debug("Leaving test().");
}

K.main(test, 15);
