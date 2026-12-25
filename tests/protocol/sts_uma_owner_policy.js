// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_uma_owner_policy.js
//
// ===========================================================================
// WHAT A PERSON SHARES, AND WITH WHOM, OVER THE WIRE (#1168 phase 3, #1192;
// #444 D12, phase 9; `tests/uma_owner_policy.js`).
//
// `sts_uma.js` walks one share to one person; `sts_uma_settings.js` has the
// bounds and the ALFA switch, `sts_uma_layers.js` the withdrawal. In a
// development realm of its own, an owner on the portal's `/account-api/shared`
// and three requesting parties at the uma-ticket grant:
//
//   A. a share with a person, a group, anyone in the realm and a claim each
//      reads back as the card that was written, its expiry, acr and "ask me"
//      with it;
//   E. each permits whom it names, for the scopes it names, and nobody else;
//      and until its expiry, not after;
//   B. what is refused, and leaves the document as it was: another owner's
//      resource, an unregistered or no scope, nobody known, the owner
//      themselves, no such group, a bad claim, a past expiry, a share that is
//      not there (STS-UMA-0300 to 0305 and 0308);
//   C. a rule the owner wrote by hand is drawn as its text and decides, and is
//      kept when a share is added;
//   H. the owner removed: what was issued over their resources is revoked, and
//      another owner's is not.
//
// OWNED HERE (local: true): UMA is ours.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_uma_owner_policy");
const HttpStatus = require('../../common/http_status');
const portalSignin = require("./portal_signin.js");

const log = K.log;
const check = K.check;
const GRANT = "urn:ietf:params:oauth:grant-type:uma-ticket";
const ID_TOKEN =
  "http://openid.net/specs/openid-connect-core-1_0.html#IDToken";
const PASSWORD = "Uop-" + K.rand(12) + "-9aA";
const ANN = "uop-ann-" + K.STAMP;
const EVE = "uop-eve-" + K.STAMP;
const BOB = "uop-bob-" + K.STAMP;
const CAT = "uop-cat-" + K.STAMP;
const DAN = "uop-dan-" + K.STAMP;
const TEAM = "uop-team-" + K.STAMP;
const RS = "uop-rs-" + K.STAMP;
const CLIENT = "uop-client-" + K.STAMP;
const SECRETS = {};
const TOKENS = {};
let realm = null;
let portal = null;

function api(path) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return K.rb(realm) + "/admin-api" + path;
}

function as(id, path, form) {
  log.debug("Entering as().");
  log.debug("Leaving as().");
  return K.send(K.rb(realm) + path, {
    headers: { Authorization: K.basic(id, SECRETS[id]) }, form: form });
}

function withPat(owner, path, o) {
  log.debug("Entering withPat().");
  log.debug("Leaving withPat().");
  return K.send(K.rb(realm) + path, Object.assign({
    headers: { Authorization: "Bearer " + TOKENS[owner] } }, o));
}

async function registers(owner, name, scopes) {
  log.debug("Entering registers(). " + name);
  const r = await withPat(owner, "/uma/rreg", { json: { name: name,
    resource_scopes: scopes } });
  assert.strictEqual(r.status, HttpStatus.CREATED, K.shown(r));
  log.debug("Leaving registers().");
  return r.json._id;
}

// What `who` is issued for these scopes of a resource.
async function asks(who, owner, resource, scopes) {
  log.debug("Entering asks(). " + who);
  const made = await withPat(owner, "/uma/perm", { json: {
    resource_id: resource, resource_scopes: scopes } });
  assert.strictEqual(made.status, HttpStatus.CREATED, K.shown(made));
  const r = await as(CLIENT, "/oauth2/token", { grant_type: GRANT,
    ticket: made.json.ticket, claim_token: TOKENS[who],
    claim_token_format: ID_TOKEN });
  log.debug("Leaving asks(). " + r.status);
  return r;
}

function issued(r) {
  log.debug("Entering issued().");
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.access_token,
            K.shown(r));
  log.debug("Leaving issued().");
}

function denied(r) {
  log.debug("Entering denied().");
  assert.ok(r.status === HttpStatus.FORBIDDEN && r.json &&
            r.json.error === "request_denied", K.shown(r));
  log.debug("Leaving denied().");
}

function act(fields) {
  log.debug("Entering act().");
  log.debug("Leaving act().");
  return portal.api("POST", "/account-api/shared", fields);
}

async function view() {
  log.debug("Entering view().");
  const r = await portal.api("GET", "/account-api/shared");
  assert.strictEqual(r.status, HttpStatus.OK, JSON.stringify(r.json));
  log.debug("Leaving view().");
  return r.json;
}

async function shares(fields) {
  log.debug("Entering shares().");
  const r = await act(Object.assign({ action: "share" }, fields));
  assert.strictEqual(r.status, HttpStatus.OK, JSON.stringify(r.json));
  log.debug("Leaving shares().");
}

// The cards of one resource, as the owner reads them.
async function cards(resource) {
  log.debug("Entering cards().");
  const all = (await view()).resources.filter(function (one) {
    return (one.id || one._id) === resource;
  })[0];
  log.debug("Leaving cards().");
  return all ? all.shares : [];
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("uop", "development", { "uma.enabled": true,
                                                "uma.ownerAlfaEditing": true });
  for (const who of [ANN, EVE, BOB, CAT, DAN]) {
    await K.person(realm, who, PASSWORD);
  }
  await K.ok(api("/groups/create"), { group: TEAM }, "created " + TEAM);
  await K.ok(api("/groups/add-member"), { group: TEAM, member: CAT },
             "put " + CAT + " in it");
  for (const one of [[RS, ["client_credentials", "password"], ["oauth2"]],
                     [CLIENT, [GRANT, "password"], ["oauth2", "oidc"]]]) {
    SECRETS[one[0]] = "uop-" + K.rand(24);
    await K.app(realm, one[0], { oauthClientId: [one[0]],
      oauthClientSecret: SECRETS[one[0]], oauthGrantType: one[1],
      oauthTokenEndpointAuthMethod: "client_secret_basic" },
      { protocols: one[2] });
  }
  await K.ok(api("/uma/enable-resource-server"), { application: RS },
             "made " + RS + " a resource server");
  for (const owner of [ANN, EVE]) {
    const r = await as(RS, "/oauth2/token", { grant_type: "password",
      username: owner, password: PASSWORD, scope: "uma_protection",
      resource: K.rb(realm) + "/uma" });
    issued(r);
    TOKENS[owner] = r.json.access_token;
  }
  for (const who of [BOB, CAT, DAN]) {
    const r = await as(CLIENT, "/oauth2/token", { grant_type: "password",
      username: who, password: PASSWORD, scope: "openid" });
    issued(r);
    TOKENS[who] = r.json.id_token;
  }
  portal = await portalSignin.signInToThePortal(K.rb(realm), ANN, null,
                                                { password: PASSWORD });
  log.debug("Leaving setUp().");
}

async function written() {
  log.debug("Entering written().");
  log.info("=== A. read back ===");
  const future = new Date(Date.now() + 86400000).toISOString()
    .replace(/\.\d+Z$/, "Z");
  const form = await registers(ANN, "form", ["view", "print"]);
  await shares({ resource: form, scope: ["view", "print"],
    recipientKind: "person", recipient: BOB, expires: future, acr: "phr",
    askMe: "on" });
  await shares({ resource: form, scope: ["view"], recipientKind: "group",
                 recipient: TEAM });
  await shares({ resource: form, scope: ["view"], recipientKind: "realm" });
  await shares({ resource: form, scope: ["print"], recipientKind: "claim",
                 claim: "email", recipient: "x@example.com" });
  const read = await cards(form);
  log.info("the cards: " + JSON.stringify(read));
  check("A1. each share is the card that was written", function () {
    assert.deepStrictEqual(read.map(function (one) {
      return [one.recipient.kind, one.recipient.label ||
              one.recipient.claim + "=" + one.recipient.value, one.scopes,
              one.expires, one.acr, one.askMe];
    }).sort(), [
      ["claim", "email=x@example.com", ["print"], "", "", false],
      ["group", TEAM, ["view"], "", "", false],
      ["person", BOB, ["view", "print"], future, "phr", true],
      ["realm", "undefined=", ["view"], "", "", false]]);
  });
  log.debug("Leaving written().");
}

async function decided(photo, notes) {
  log.debug("Entering decided().");
  log.info("=== E. whom each permits ===");
  await shares({ resource: photo, scope: ["view", "print"],
                 recipientKind: "person", recipient: BOB });
  await shares({ resource: photo, scope: ["view"], recipientKind: "group",
                 recipient: TEAM });
  await shares({ resource: notes, scope: ["read"], recipientKind: "realm" });
  const got = {};
  for (const row of [["bob views", BOB, photo, "view"],
                     ["bob prints", BOB, photo, "print"],
                     ["bob edits", BOB, photo, "edit"],
                     ["cat views", CAT, photo, "view"],
                     ["cat prints", CAT, photo, "print"],
                     ["dan views", DAN, photo, "view"],
                     ["dan reads", DAN, notes, "read"]]) {
    got[row[0]] = await asks(row[1], ANN, row[2], [row[3]]);
  }
  check("E1. a person has the scopes shared with them and no other",
        function () {
    issued(got["bob views"]);
    issued(got["bob prints"]);
    denied(got["bob edits"]);
  });
  check("E2. a member of the group has what the group has, and somebody in " +
        "neither has nothing", function () {
    issued(got["cat views"]);
    denied(got["cat prints"]);
    denied(got["dan views"]);
  });
  check("E3. what is shared with the realm is anybody's in it", function () {
    issued(got["dan reads"]);
  });

  const brief = await registers(ANN, "brief", ["view"]);
  const ends = Math.ceil(Date.now() / 1000) * 1000 + 6000;
  await shares({ resource: brief, scope: ["view"], recipientKind: "person",
                 recipient: BOB, expires: new Date(ends).toISOString() });
  const during = await asks(BOB, ANN, brief, ["view"]);
  const inTime = Date.now() < ends;
  await K.sleep(Math.max(0, ends - Date.now()) + 1100);
  const after = await asks(BOB, ANN, brief, ["view"]);
  check("E4. a share permits until its expiry, and not after", function () {
    assert.ok(inTime, "asked too late to say");
    issued(during);
    denied(after);
  });
  log.debug("Leaving decided().");
  return got["bob views"];
}

async function refusals(photo, eves) {
  log.debug("Entering refusals().");
  log.info("=== B. what is refused ===");
  const before = JSON.stringify((await view()).resources);
  const said = [];
  for (const row of [
    ["STS-UMA-0300", { resource: eves, scope: ["view"],
                       recipientKind: "realm" }],
    ["STS-UMA-0301", { resource: photo, scope: ["delete"],
                       recipientKind: "realm" }],
    ["STS-UMA-0301", { resource: photo, scope: [], recipientKind: "realm" }],
    ["STS-UMA-0302", { resource: photo, scope: ["view"],
                       recipientKind: "person", recipient: "uop-nobody" }],
    ["STS-UMA-0302", { resource: photo, scope: ["view"],
                       recipientKind: "person", recipient: ANN }],
    ["STS-UMA-0303", { resource: photo, scope: ["view"],
                       recipientKind: "group", recipient: "uop-no-group" }],
    ["STS-UMA-0304", { resource: photo, scope: ["view"], claim: "bad name",
                       recipientKind: "claim", recipient: "x" }],
    ["STS-UMA-0305", { resource: photo, scope: ["view"],
                       recipientKind: "realm", expires: "2001-01-01" }],
    ["STS-UMA-0308", { action: "unshare", share: "no-such-share" }]]) {
    const c = await K.coded(realm, row[0], function () {
      return act(Object.assign({ action: "share" }, row[1]));
    });
    said.push([row, c]);
  }
  const after = JSON.stringify((await view()).resources);
  check("B1. each is refused under its code, and nothing is shared by it",
        function () {
    said.forEach(function (one) {
      const what = JSON.stringify(one[0]) + ": " + one[1].answer.status + " " +
        JSON.stringify(one[1].answer.json);
      assert.ok(one[1].answer.status >= HttpStatus.BAD_REQUEST &&
                one[1].answer.status < HttpStatus.INTERNAL_SERVER_ERROR, what);
      assert.ok(one[1].rose >= 1, what);
    });
    assert.strictEqual(after, before);
  });
  log.debug("Leaving refusals().");
}

async function byHand(photo) {
  log.debug("Entering byHand().");
  log.info("=== C. a rule written by hand ===");
  const alfa = String((await view()).alfa);
  const at = alfa.lastIndexOf("}", alfa.lastIndexOf("}") - 1);
  const text = alfa.slice(0, at) + '    rule uopByHand { permit }\n  ' +
    alfa.slice(at);
  const kept = await act({ action: "alfa", alfa: text });
  assert.strictEqual(kept.status, HttpStatus.OK, JSON.stringify(kept.json) +
                     "\n" + text);
  const mine = async function () {
    return (await view()).custom.filter(function (one) {
      return one.id === "uopByHand";
    });
  };
  const seen = await mine();
  const open = await asks(DAN, ANN, photo, ["edit"]);
  await shares({ resource: photo, scope: ["view"], recipientKind: "person",
                 recipient: DAN });
  const later = await mine();
  const still = await asks(DAN, ANN, photo, ["edit"]);
  check("C1. it is drawn as its text, and it decides", function () {
    assert.strictEqual(seen.length, 1, JSON.stringify(seen));
    assert.ok(/rule uopByHand/.test(seen[0].alfa), seen[0].alfa);
    issued(open);
  });
  check("C2. a share added later leaves it where it is, and it decides still",
        function () {
    assert.deepStrictEqual(later, seen);
    issued(still);
  });
  log.debug("Leaving byHand().");
}

async function removed(over, eves) {
  log.debug("Entering removed().");
  log.info("=== H. the owner removed ===");
  const eve = await portalSignin.signInToThePortal(K.rb(realm), EVE, null,
                                                   { password: PASSWORD });
  const r = await eve.api("POST", "/account-api/shared", { action: "share",
    resource: eves, scope: ["view"], recipientKind: "person",
    recipient: BOB });
  assert.strictEqual(r.status, HttpStatus.OK, JSON.stringify(r.json));
  const other = await asks(BOB, EVE, eves, ["view"]);
  issued(other);
  const isActive = async function (rpt) {
    const s = await as(RS, "/oauth2/introspect", {
      token: rpt.json.access_token });
    assert.strictEqual(s.status, HttpStatus.OK, K.shown(s));
    return s.json.active;
  };
  const before = [await isActive(over), await isActive(other)];
  await K.ok(api("/users/delete"), { user: ANN }, "removed " + ANN);
  const after = [await isActive(over), await isActive(other)];
  const held = await K.send(api("/uma?per=100"));
  check("H1. what was issued over their resources is revoked, their " +
        "resources are gone, and another owner's stay", function () {
    assert.deepStrictEqual(before, [true, true]);
    assert.deepStrictEqual(after, [false, true]);
    assert.strictEqual(held.status, HttpStatus.OK, K.shown(held));
    assert.ok(held.text.indexOf(eves) >= 0, held.text.slice(0, 1500));
    assert.ok(held.text.indexOf('"brief"') < 0, held.text.slice(0, 1500));
  });
  log.debug("Leaving removed().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  const photo = await registers(ANN, "photo", ["view", "edit", "print"]);
  const notes = await registers(ANN, "notes", ["read"]);
  const eves = await registers(EVE, "eves", ["view"]);
  await written();
  await decided(photo, notes);
  await refusals(photo, eves);
  await byHand(photo);
  // Asked for again: an edit by hand ends what was issued before it.
  const over = await asks(BOB, ANN, photo, ["view"]);
  issued(over);
  await removed(over, eves);
  log.debug("Leaving test().");
}

K.main(test, 9);
