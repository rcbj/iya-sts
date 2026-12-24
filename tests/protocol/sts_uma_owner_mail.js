// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_uma_owner_mail.js
//
// ===========================================================================
// THE MAIL TO A RESOURCE OWNER WHOSE APPROVAL A UMA REQUEST WAITS FOR, OVER
// THE WIRE (#444; #1193).
//
// A share that asks the owner each time leaves the client with
// `request_submitted`, and the owner is told by mail. The realm's transport
// is `capture`, so this job needs no mail server: what was sent is read from
// the realm's outbox.
//
//   M1. one request is one message, to the address on the owner's entry, from
//       the template of an approval, naming who asks, the resource, the
//       scope and the portal's page;
//   M2. a decision at once (a share that asks nobody) sends nothing;
//   M3. a second request is a message of its own;
//   M4. a request over the owner's limit waits for nobody and sends nothing;
//   M5. with no transport the request waits all the same.
//
// OWNED HERE (local: true): UMA is ours.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_uma_owner_mail");
const HttpStatus = require('../../common/http_status');
const portalSignin = require("./portal_signin.js");

const log = K.log;
const check = K.check;
const GRANT = "urn:ietf:params:oauth:grant-type:uma-ticket";
const ID_TOKEN =
  "http://openid.net/specs/openid-connect-core-1_0.html#IDToken";
const TEMPLATE = "uma-approval";
const PASSWORD = "Umo-" + nodeCrypto.randomBytes(12).toString("base64url") +
                 "-9aA";
// How long a message may take to be handed to the transport.
const WAIT_MS = 20000;

const RS = "umo-rs-" + K.STAMP;
const CLIENT = "umo-client-" + K.STAMP;
const OWNER = "umo-olive-" + K.STAMP;
const PARTY = "umo-pat-" + K.STAMP;
const ADDRESS = OWNER + "@owners.example";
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

function as(id, form) {
  log.debug("Entering as(). " + id);
  log.debug("Leaving as().");
  return K.send(K.rb(realm) + "/oauth2/token", {
    headers: { Authorization: K.basic(id, SECRETS[id]) }, form: form });
}

function withPat(path, body) {
  log.debug("Entering withPat(). " + path);
  log.debug("Leaving withPat().");
  return K.send(K.rb(realm) + path, {
    headers: { Authorization: "Bearer " + pat }, json: body });
}

async function asks(scope) {
  log.debug("Entering asks(). " + scope);
  const made = await withPat("/uma/perm", {
    resource_id: photo, resource_scopes: [scope] });
  assert.strictEqual(made.status, HttpStatus.CREATED, K.shown(made));
  const r = await as(CLIENT, { grant_type: GRANT,
    ticket: made.json.ticket, claim_token: party,
    claim_token_format: ID_TOKEN });
  log.debug("Leaving asks().");
  return r;
}

function submitted(r) {
  log.debug("Entering submitted().");
  assert.ok(r.status === HttpStatus.FORBIDDEN && r.json &&
            r.json.error === "request_submitted", K.shown(r));
  log.debug("Leaving submitted().");
}

// The messages of the approval template, each with its body where the
// outbox shows one.
async function messages() {
  log.debug("Entering messages().");
  const listed = await K.send(api("/mail/outbox?per=100"));
  assert.strictEqual(listed.status, HttpStatus.OK, K.shown(listed));
  const rows = listed.json.rows
    .filter(function (row) {
      return row.template === TEMPLATE;
    });
  log.debug("Leaving messages(). " + rows.length);
  return rows;
}

// Waits until there are `count` captured messages.
async function captured(count) {
  log.debug("Entering captured(). " + count);
  const until = Date.now() + WAIT_MS;
  let rows = await messages();
  while (Date.now() < until && rows.filter(function (row) {
    return row.state === "captured";
  }).length < count) {
    await K.sleep(250);
    rows = await messages();
  }
  log.debug("Leaving captured(). " + rows.length);
  return rows;
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("umo", "development");
  await K.set(realm, "uma.enabled", true);
  await K.set(realm, "mail.transport", "capture");
  await K.ok(api("/users/create"), { username: OWNER, invent: false,
    credential: "password", password: PASSWORD,
    attributes: { cn: OWNER, sn: "Olive", mail: ADDRESS } },
    "made the owner, who has an address");
  await K.person(realm, PARTY, PASSWORD);
  for (const one of [[RS, ["client_credentials", "password"], ["oauth2"]],
                     [CLIENT, [GRANT, "password"], ["oauth2", "oidc"]]]) {
    SECRETS[one[0]] = "umo-" + nodeCrypto.randomBytes(24)
      .toString("base64url");
    await K.app(realm, one[0], { oauthClientId: [one[0]],
      oauthClientSecret: SECRETS[one[0]], oauthGrantType: one[1],
      oauthTokenEndpointAuthMethod: "client_secret_basic" },
      { protocols: one[2] });
  }
  await K.ok(api("/uma/enable-resource-server"), { application: RS },
             "made " + RS + " a resource server");
  let r = await as(RS, { grant_type: "password",
    username: OWNER, password: PASSWORD, scope: "uma_protection",
    resource: K.rb(realm) + "/uma" });
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  pat = r.json.access_token;
  r = await withPat("/uma/rreg", { name: "holiday photo",
    resource_scopes: ["view", "print", "copy"] });
  assert.strictEqual(r.status, HttpStatus.CREATED, K.shown(r));
  photo = r.json._id;
  r = await as(CLIENT, { grant_type: "password",
    username: PARTY, password: PASSWORD, scope: "openid" });
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  party = r.json.id_token;
  log.debug("Leaving setUp().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  const portal = await portalSignin.signInToThePortal(K.rb(realm), OWNER,
    null, { password: PASSWORD });
  const act = async function (fields) {
    log.debug("Entering act(). " + fields.action);
    const r = await portal.api("POST", "/account-api/shared", fields);
    assert.strictEqual(r.status, HttpStatus.OK, JSON.stringify(r.json));
    log.debug("Leaving act().");
    return r;
  };
  await act({ action: "share", resource: photo, scope: ["view"],
    recipientKind: "person", recipient: PARTY });
  await act({ action: "share", resource: photo, scope: ["print"],
    recipientKind: "person", recipient: PARTY, askMe: "on" });

  const first = await asks("print");
  const one = await captured(1);
  let body = null;
  if (one.length) {
    const shown = await K.send(api("/mail/outbox?message=" +
                                   encodeURIComponent(one[0].id)));
    assert.strictEqual(shown.status, HttpStatus.OK, K.shown(shown));
    body = JSON.stringify(shown.json.message);
  }
  check("M1. a request that waits is one message to its owner", function () {
    submitted(first);
    assert.strictEqual(one.length, 1, JSON.stringify(one));
    assert.strictEqual(one[0].state, "captured", JSON.stringify(one[0]));
    assert.strictEqual(one[0].to, ADDRESS, JSON.stringify(one[0]));
    [PARTY, "holiday photo", "print", "/portal/shared"]
      .forEach(function (said) {
        assert.ok(body.indexOf(said) >= 0, said + " in " + body);
      });
  });

  const open = await asks("view");
  const still = await messages();
  check("M2. a share that asks nobody sends nothing", function () {
    assert.strictEqual(open.status, HttpStatus.OK, K.shown(open));
    assert.strictEqual(still.length, 1, JSON.stringify(still));
  });

  const second = await asks("print");
  const two = await captured(2);
  check("M3. a second request is a message of its own", function () {
    submitted(second);
    assert.strictEqual(two.length, 2, JSON.stringify(two));
  });

  await K.set(realm, "uma.maxPendingPerOwner", 2);
  const over = await K.coded(realm, "STS-UMA-0402", function () {
    return asks("print");
  });
  await K.unset(realm, "uma.maxPendingPerOwner");
  const after = await messages();
  check("M4. one over the owner's limit sends nothing (STS-UMA-0402)",
        function () {
    assert.ok(over.answer.status === HttpStatus.FORBIDDEN &&
              over.answer.json.error === "request_denied",
              K.shown(over.answer));
    assert.ok(over.rose >= 1, "STS-UMA-0402 rose " + over.rose);
    assert.strictEqual(after.length, 2, JSON.stringify(after));
  });

  await K.set(realm, "mail.transport", "off");
  const quiet = await asks("print");
  const unsent = await messages();
  check("M5. with no transport a request waits all the same", function () {
    submitted(quiet);
    assert.strictEqual(unsent.length, 2, JSON.stringify(unsent));
  });

  log.debug("Leaving test().");
}

K.main(test, 5);
