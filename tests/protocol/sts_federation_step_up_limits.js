// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_federation_step_up_limits.js
//
// ===========================================================================
// WHAT ANSWERS A POLICY THAT ASKS MORE OF SOMEBODY A PARTNER SIGNED IN, AND
// WHAT DOES NOT (#565, #1396).
//
// The partner is `oidc_partner_kit.js`'s OpenID Provider, in this process.
// The step is for a factor the person holds HERE. In a throwaway realm:
//
//   1. a policy for the whole realm, which says nothing of a partner, asks
//      for the step too, and the held factor finishes the sign-in;
//   2. a password is no answer to it, right or wrong, and starts no session;
//   3. a person who holds no factor here is refused, also where one is
//      required of them: nobody enrols one after a partner's sign-in.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_federation_step_up_limits");
const P = require("./oidc_partner_kit.js");
const authnSignin = require("./authn_signin.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;

const REL = "fsl-partner";
const LEDGER = "fsl-ledger";
const REDIRECT = "https://rp.fsl.example/cb";
const PASSWORD = "Fsl-" + K.rand(12) + "-Aa1!";
const SECRET = "fsl-secret-" + K.rand(12);
// Of a question that says nothing of a partner this is not true.
const BY_PARTNER = { type: "federation.federated", op: "eq", values: [true],
                     onMissing: "no-match" };
let realm = null;
let OP = null;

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
  OP.op.scenario = { backClaims: function () {
    return { iss: OP.base, sub: "fsl-person", aud: "fsl-client", iat: now,
             exp: now + 300, nonce: asked.get("nonce") };
  } };
  const r = await b.go(K.rb(realm) + "/federation/acs/" + REL + "?state=" +
    encodeURIComponent(asked.get("state")) + "&code=c-1");
  log.debug("Leaving byPartner(). " + r.status);
  return r;
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("fsl", "development", {
    "conditionalAccess.enabled": true,
    "federation.outboundAllowHttp": "true",
    "federation.outboundSkipTlsVerification": "true" });
  await K.app(realm, LEDGER, { oauthClientId: [LEDGER],
    oauthClientSecret: SECRET, oauthRedirectUri: [REDIRECT],
    oauthGrantType: ["authorization_code"], oauthAllowedScope: ["openid"],
    oauthTokenEndpointAuthMethod: "client_secret_post" });
  await ok("/federation/create", { id: REL, role: "service-provider",
    protocol: "oidc", peer: OP.base }, "created the relationship");
  const fields = { fedClientId: "fsl-client", fedClientSecret: SECRET,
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
  OP = await P.partner(K, { sub: "fsl-person" });
  try {
    await setUp();
    await byPartner(K.browser());
    const name = await linked();
    await ok("/users/set-password", { user: name, password: PASSWORD },
             "a password for " + name);
    const NO_FACTOR = [{ type: "mfa.performed", op: "eq", values: [false] }];
    const STEP = [{ type: "step-up", factor: "mfa" }];

    await policy(STEP, [BY_PARTNER].concat(NO_FACTOR));
    for (const required of [false, true]) {
      await ok(required ? "/users/require-mfa" : "/users/stop-requiring-mfa",
               { user: name }, "a factor required: " + required);
      const b = K.browser();
      const r = await byPartner(b);
      const isIn = await signedIn(b);
      check("3. whoever holds no factor here is refused" + (required
        ? ", also where one is required of them" : ""), function () {
        assert.strictEqual(r.status, HttpStatus.FORBIDDEN, K.shown(r) + " " +
                           r.location);
        assert.strictEqual(isIn, false);
      });
    }
    await ok("/conditional-access/remove", { id: "more" }, "no policy");
    const secret = await enrols(name);

    await policy(STEP, NO_FACTOR);
    let b = K.browser();
    let opened = await atTheStep(b);
    keep(b, opened.cookie);
    const right = await authnSignin.stepAct(opened, "totp",
                                            { code: codeOf(secret, 1) });
    assert.strictEqual(right.next, "redirect", right.text);
    keep(b, right.cookie);
    const done = await b.go(right.location);
    check("1. a policy for the whole realm asks for the step, and the held " +
          "factor finishes the sign-in", function () {
      assert.ok(done.status < HttpStatus.BAD_REQUEST, K.shown(done));
    });

    b = K.browser();
    opened = await atTheStep(b);
    const kept = opened.cookie;
    for (const word of ["not-it", PASSWORD]) {
      const got = await authnSignin.stepAct(opened, "password",
                                            { password: word });
      keep(b, kept);
      keep(b, got.cookie || "");
      const inNow = await signedIn(b);
      check("2. a password does not answer it (" + (word === PASSWORD
        ? "the right one" : "a wrong one") + ")", function () {
        assert.notStrictEqual(got.next, "redirect", got.text);
        assert.strictEqual(inNow, false);
      });
    }
  } finally {
    OP.close();
  }
  log.debug("Leaving test().");
}

// The one person signed in to this realm: whom the partner named.
async function linked() {
  log.debug("Entering linked().");
  const r = await K.send(K.rb(realm) + "/admin-api/users?per=500");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  const names = r.json.users.filter(function (one) {
    return one.liveSessions > 0;
  }).map(function (one) {
    return one.name;
  });
  assert.strictEqual(names.length, 1, names.join());
  log.debug("Leaving linked(). " + names[0]);
  return names[0];
}

K.main(test, 5);
