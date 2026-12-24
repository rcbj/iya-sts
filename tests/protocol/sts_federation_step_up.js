// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_federation_step_up.js
//
// ===========================================================================
// A CONDITIONAL ACCESS POLICY ASKS MORE OF SOMEBODY A PARTNER SIGNED IN,
// OVER THE WIRE (#1396, D12 of #444).
//
// The partner is `oidc_partner_kit.js`'s OpenID Provider, in this process,
// which the service dials at OUTBOUND_TEST_HOST. A policy asks a second
// factor of whoever came through a partner and has shown none here:
//
//   1. with no policy the partner's word is enough;
//   2. with it, whoever holds an authenticator app here is sent to its page
//      with no session, a wrong code changes nothing, and the right one
//      finishes the sign-in, once;
//   3. the answer that was held is worth nothing without the factor;
//   4. a policy that denies is a refusal and no page;
//   5. the risk of the sign-in (#565) asks for the same step as a policy.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_federation_step_up");
const P = require("./oidc_partner_kit.js");
const authnSignin = require("./authn_signin.js");
const passkeys = require("./passkey_wire_kit.js");
const portalSignin = require("./portal_signin.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;

const REL = "fsu-partner";
const LEDGER = "fsu-ledger";
const REDIRECT = "https://rp.fsu.example/cb";
const PASSWORD = "Fsu-" + K.rand(12) + "-Aa1!";
const SECRET = "fsu-secret-" + K.rand(12);
// Of a question that says nothing of a partner this is not true.
const BY_PARTNER = { type: "federation.federated", op: "eq", values: [true],
                     onMissing: "no-match" };
let realm = null;
let OP = null;
// Whom the partner signs in.
let subject = "fsu-person";

function ok(path, body, what) {
  log.debug("Entering ok(). " + path);
  log.debug("Leaving ok().");
  return K.ok(K.rb(realm) + "/admin-api" + path, body, what);
}

// RFC 6238 with HMAC-SHA-1, six digits, thirty seconds; `ahead` steps on,
// since a code is taken once.
function codeOf(secret, ahead) {
  log.debug("Entering codeOf().");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = String(secret).replace(/[\s=]/g, "").toUpperCase().split("")
    .map(function (ch) {
      return alphabet.indexOf(ch).toString(2).padStart(5, "0");
    }).join("");
  const key = Buffer.from((bits.match(/.{8}/g) || []).map(function (byte) {
    return parseInt(byte, 2);
  }));
  const at = Buffer.alloc(8);
  at.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + ahead));
  const mac = nodeCrypto.createHmac("sha1", key).update(at).digest();
  const from = mac[mac.length - 1] & 0xf;
  log.debug("Leaving codeOf().");
  return String((mac.readUInt32BE(from) & 0x7fffffff) % 1000000)
    .padStart(6, "0");
}

function cookieOf(b) {
  log.debug("Entering cookieOf().");
  log.debug("Leaving cookieOf().");
  return Object.keys(b.jar).map(function (name) {
    return name + "=" + b.jar[name];
  }).join("; ");
}

function keep(b, cookie) {
  log.debug("Entering keep().");
  String(cookie).split("; ").forEach(function (pair) {
    const at = pair.indexOf("=");
    if (at > 0) {
      b.jar[pair.slice(0, at)] = pair.slice(at + 1);
    }
  });
  log.debug("Leaving keep().");
}

// The authorization request for the application, asking nobody anything:
// whether this browser is signed in to it.
async function signedIn(b) {
  log.debug("Entering signedIn().");
  const r = await b.go(authorize({ prompt: "none" }));
  const back = K.answerAt(r, REDIRECT);
  assert.ok(back, K.shown(r));
  log.debug("Leaving signedIn().");
  return !!back.get("code");
}

function authorize(more) {
  log.debug("Entering authorize().");
  log.debug("Leaving authorize().");
  return K.rb(realm) + "/oauth2/authorize?" + new URLSearchParams(
    Object.assign({ client_id: LEDGER, response_type: "code",
      redirect_uri: REDIRECT, scope: "openid", state: "s", nonce: K.rand(8),
      code_challenge: K.pkce().challenge, code_challenge_method: "S256" },
                  more || {})).toString();
}

// The whole way round by the partner, up to what the service answers it.
async function byPartner(b) {
  log.debug("Entering byPartner().");
  const started = await b.go(K.rb(realm) + "/federation/login/" + REL);
  const asked = new URL(started.location).searchParams;
  const now = Math.floor(Date.now() / 1000);
  OP.op.scenario = { sub: subject, backClaims: function () {
    return { iss: OP.base, sub: subject, aud: "fsu-client", iat: now,
             exp: now + 300, nonce: asked.get("nonce") };
  } };
  const r = await b.go(K.rb(realm) + "/federation/acs/" + REL + "?state=" +
    encodeURIComponent(asked.get("state")) + "&code=c-1");
  log.debug("Leaving byPartner(). " + r.status);
  return r;
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("fsu", "development", {
    "conditionalAccess.enabled": true,
    "federation.outboundAllowHttp": "true",
    "federation.outboundSkipTlsVerification": "true" });
  await K.app(realm, LEDGER, { oauthClientId: [LEDGER],
    oauthClientSecret: SECRET, oauthRedirectUri: [REDIRECT],
    oauthGrantType: ["authorization_code"], oauthAllowedScope: ["openid"],
    oauthTokenEndpointAuthMethod: "client_secret_post" });
  await ok("/federation/create", { id: REL, role: "service-provider",
    protocol: "oidc", peer: OP.base }, "created the relationship");
  const fields = { fedClientId: "fsu-client", fedClientSecret: SECRET,
    fedAutocreateUsers: "TRUE", fedSsoUrl: OP.base + "authorize",
    fedTokenUrl: OP.base + "token", fedJwksUri: OP.base + "jwks",
    fedUserinfoUrl: OP.base + "userinfo", fedScope: "openid" };
  for (const field of Object.keys(fields)) {
    await ok("/federation/set", { id: REL, field: field,
                                  value: fields[field] }, "set " + field);
  }
  await ok("/federation/enable", { id: REL }, "switched it on");
  log.debug("Leaving setUp().");
}

// An authenticator app for the person the partner named, set up as anybody
// sets one up when a second factor is required of them.
async function enrols(name) {
  log.debug("Entering enrols(). " + name);
  await ok("/users/set-password", { user: name, password: PASSWORD },
           "a password for " + name);
  await ok("/users/require-mfa", { user: name }, "required a factor");
  const b = K.browser();
  const first = await b.go(authorize());
  const at = new URL(first.location, K.rb(realm)).toString();
  const a = await authnSignin.submit(K.rb(realm), at, { action: "login",
    username: name, password: PASSWORD }, { cookie: cookieOf(b) });
  assert.strictEqual(a.next, "mfa", a.text);
  const opened = await authnSignin.step(a.location, { cookie: a.cookie });
  const begun = await authnSignin.stepAct(opened, "setup/totp", {});
  const shown = await authnSignin.step(begun.location,
                                       { cookie: opened.cookie });
  const secret = ((shown.view.setup || {}).totp || {}).secret || "";
  const done = await authnSignin.stepAct(shown, "setup/confirm",
                                         { code: codeOf(secret, 0) });
  assert.strictEqual(done.next, "redirect", done.text);
  await ok("/users/stop-requiring-mfa", { user: name },
           "stopped requiring one");
  log.debug("Leaving enrols().");
  return secret;
}

function policy(actions, conditions) {
  log.debug("Entering policy().");
  log.debug("Leaving policy().");
  return ok("/conditional-access/save", { policy: { id: "more", name: "more",
    effect: "deny",
    conditions: conditions, actions: actions } }, "saved the policy");
}

// The browser at the page of its second factor, with no session.
async function atTheStep(b) {
  log.debug("Entering atTheStep().");
  const r = await byPartner(b);
  const at = new URL(r.location || "/", K.rb(realm));
  assert.ok(/\/authn\/totp$/.test(at.pathname), K.shown(r));
  const opened = await authnSignin.step(at.toString(),
                                        { cookie: cookieOf(b) });
  assert.ok(opened.view, opened.text);
  log.debug("Leaving atTheStep().");
  return opened;
}

async function test() {
  log.debug("Entering test().");
  OP = await P.partner(K, { sub: "fsu-person" });
  try {
    await setUp();
    let b = K.browser();
    const plain = await byPartner(b);
    const wasIn = await signedIn(b);
    check("1. with no policy the partner's word signs the person in",
          function () {
      assert.ok(plain.status < HttpStatus.BAD_REQUEST, K.shown(plain));
      assert.strictEqual(wasIn, true);
    });
    const name = await linked();
    const secret = await enrols(name);
    await policy([{ type: "step-up", factor: "mfa" }],
                 [BY_PARTNER, { type: "mfa.performed", op: "eq",
                                values: [false] }]);

    b = K.browser();
    let opened = await atTheStep(b);
    keep(b, opened.cookie);
    const before = await signedIn(b);
    const wrong = await authnSignin.stepAct(opened, "totp",
                                            { code: "000000" });
    const still = await signedIn(b);
    check("2a. asked more of, the person is at the page of the factor they " +
          "hold and not signed in, and a wrong code changes nothing",
          function () {
      assert.strictEqual(before, false);
      assert.notStrictEqual(wrong.next, "redirect", wrong.text);
      assert.strictEqual(still, false);
    });
    const right = await authnSignin.stepAct(opened, "totp",
                                            { code: codeOf(secret, 1) });
    assert.strictEqual(right.next, "redirect", right.text);
    keep(b, right.cookie);
    const done = await b.go(right.location);
    const isIn = await signedIn(b);
    const again = await b.go(right.location);
    check("2b. the right one finishes the sign-in, once", function () {
      assert.ok(done.status < HttpStatus.BAD_REQUEST, K.shown(done));
      assert.strictEqual(isIn, true);
      assert.ok(again.status >= HttpStatus.BAD_REQUEST, K.shown(again));
    });

    b = K.browser();
    opened = await atTheStep(b);
    keep(b, opened.cookie);
    const early = await b.go(right.location);
    const none = await signedIn(b);
    check("3. another browser gets nothing from that address, and is not " +
          "signed in", function () {
      assert.ok(early.status >= HttpStatus.BAD_REQUEST, K.shown(early));
      assert.strictEqual(none, false);
    });

    await policy([{ type: "deny" }], [BY_PARTNER]);
    b = K.browser();
    const got = await K.coded(realm, "STS-CA-0003", function () {
      return byPartner(b);
    });
    check("4. a policy that denies is a refusal (STS-CA-0003), with no page " +
          "to go on to and no code in the answer", function () {
      assert.strictEqual(got.answer.status, HttpStatus.FORBIDDEN,
                         K.shown(got.answer));
      assert.ok(got.answer.text.indexOf("STS-") < 0);
      assert.ok(got.rose > 0, "no STS-CA-0003 row");
    });
    await onRisk(name);
  } finally {
    OP.close();
  }
  log.debug("Leaving test().");
}

// The same step where it is the RISK of the sign-in that asks. Any score is
// MEDIUM in this realm once there is a history to score against, and MEDIUM
// asks for a security key.
async function onRisk(first) {
  log.debug("Entering onRisk().");
  await ok("/conditional-access/remove", { id: "more" }, "no policy");
  subject = "fsu-keyed";
  const came = await byPartner(K.browser());
  assert.ok(came.status < HttpStatus.BAD_REQUEST, K.shown(came));
  const name = await linked(first);
  await ok("/users/set-password", { user: name, password: PASSWORD },
           "a password for " + name);
  const kit = passkeys.kit("sts_federation_step_up", { log: log });
  const key = kit.authenticator({});
  const portal = await portalSignin.signInToThePortal(K.rb(realm),
    name, null, { password: PASSWORD });
  const added = await kit.enrol(portal, key);
  assert.ok(added.done && added.done.status === HttpStatus.OK,
            JSON.stringify((added.done || added.begun).json));
  const scoring = { "risk.assessSignIns": true, "risk.minimumHistory": 1,
    "risk.mediumScorePercent": 1, "risk.highScorePercent": 1000000 };
  for (const setting of Object.keys(scoring)) {
    await K.set(realm, setting, scoring[setting]);
  }
  for (const who of ["fsu-keyed", "fsu-person"]) {
    subject = who;
    for (let i = 0; i < 3; i += 1) {
      const seen = await byPartner(K.browser());
      assert.ok(seen.status < HttpStatus.BAD_REQUEST, K.shown(seen));
    }
  }
  await K.set(realm, "risk.enforceInDevelopment", true);
  let b = K.browser();
  const without = await K.coded(realm, "STS-RISK-0018", function () {
    return byPartner(b);
  });
  const outside = await signedIn(b);
  check("5a. a risk that asks for a security key refuses whoever holds an " +
        "authenticator app alone (STS-RISK-0018)", function () {
    assert.strictEqual(without.answer.status, HttpStatus.FORBIDDEN,
                       K.shown(without.answer));
    assert.ok(without.rose > 0, "no STS-RISK-0018 row");
    assert.strictEqual(outside, false);
  });
  subject = "fsu-keyed";
  b = K.browser();
  const r = await byPartner(b);
  const at = new URL(r.location || "/", K.rb(realm));
  assert.ok(/\/authn\/webauthn$/.test(at.pathname), K.shown(r));
  const opened = await authnSignin.step(at.toString(),
                                        { cookie: cookieOf(b) });
  keep(b, opened.cookie);
  const before = await signedIn(b);
  const right = await kit.ceremony(opened, function (armed) {
    return key.assert(armed.challenge);
  });
  assert.strictEqual(right.next, "redirect", JSON.stringify(right.json));
  keep(b, right.cookie);
  const done = await b.go(right.location);
  const isIn = await signedIn(b);
  check("5b. whoever holds a key is asked for it, and it finishes the " +
        "sign-in", function () {
    assert.strictEqual(before, false);
    assert.ok(done.status < HttpStatus.BAD_REQUEST, K.shown(done));
    assert.strictEqual(isIn, true);
  });
  log.debug("Leaving onRisk().");
}

// The one person signed in to this realm, `other` aside: whom the partner
// named.
async function linked(other) {
  log.debug("Entering linked().");
  let names = [];
  // The list may be a moment behind a sign-in.
  for (let i = 0; i < 40 && names.length !== 1; i += 1) {
    await K.sleep(i ? 250 : 0);
    const r = await K.send(K.rb(realm) + "/admin-api/users?per=500");
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    names = r.json.users.filter(function (one) {
      return one.liveSessions > 0 && one.name !== other;
    }).map(function (one) {
      return one.name;
    });
  }
  assert.strictEqual(names.length, 1, names.join());
  log.debug("Leaving linked(). " + names[0]);
  return names[0];
}

K.main(test, 7);
