// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_opaque_access_token.js
//
// ---------------------------------------------------------------------------
// AN OPAQUE ACCESS TOKEN IS A HANDLE, AND THE DEFAULT STAYS A JWT (#501),
// OVER THE WIRE.
//
// D12 (#444): carries `tests/opaque_access_token.js` to a running service,
// in throwaway realms whose `oauth2.accessTokenFormat` is written through
// `/admin-api/realms/set`:
//
//   1. the default issues an RFC 9068 JWT (`typ` at+jwt);
//   2. `opaque`: the token endpoint answers a handle of 43 characters of
//      unpadded base64url with no dot (256 bits), which introspects active
//      with its client, jti and expiry, and which UserInfo accepts;
//   3. a one-character change introspects exactly like any other miss
//      (`active: false` and nothing else), neither answer echoing the handle
//      or saying the guess was close, and UserInfo refuses both alike;
//   4. a handle revoked through RFC 7009 introspects inactive;
//   5. clearing the setting: the next token is a JWT again, and a handle
//      minted while it was on still resolves;
//   6. a full store (`oauth2.maxOpaqueAccessTokens` at its minimum, 16)
//      refuses the next mint rather than evicting a live token, and the
//      earlier handles still introspect active. The refusal is 503
//      temporarily_unavailable, recorded STS-OAUTH-0979 (until
//      fix/node-defects-1114 it was a 500 recorded STS-OAUTH-0228);
//   7. the format per application (#3236, `oauthAccessTokenFormat`): the
//      resource server's choice, then the client's, then the realm's.
//
// NOT carried, and why: the store's row shape (the handle's SHA-256 as the
// key, no handle in the row, the jti index), an expired row deleted on read
// and a revocation only in the token register are store internals, class
// (d); the miss counter per ADDRESS is per process and keyed by the caller's
// address, so on a stack every job shares it (class (d), as
// `sts_rate_limits` argues); `jtiOf()` / `lifetimeSeconds()` are library
// readers, observed here only through introspection's `jti` and `exp`.
//
// OWNED HERE (local: true): this repository's own management API.
// ---------------------------------------------------------------------------

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_opaque_access_token");
const HttpStatus = require('../../common/http_status');
const log = K.log;

const ID = "opq-client";
const SECRET = "opq-secret-" + K.rand(16) + "-0123456789abcdef";
const PERSON = "opq-ada-" + K.STAMP;
const PASSWORD = "Opq-" + K.rand(9) + "-pw!";
const FLOOR = 24;

function check(what, fn) {
  K.check(what, fn);
}

async function setUp(realm) {
  log.debug("Entering setUp().");
  await K.app(realm, ID, { oauthClientId: [ID], oauthClientSecret: SECRET,
    oauthTokenEndpointAuthMethod: "client_secret_basic",
    oauthGrantType: ["password", "client_credentials", "refresh_token"],
    oauthAllowedScope: ["openid", "profile"] });
  await K.person(realm, PERSON, PASSWORD);
  log.debug("Leaving setUp().");
}

function token(realm, grant) {
  log.debug("Entering token(). " + grant);
  const form = grant === "password"
    ? { grant_type: "password", username: PERSON, password: PASSWORD,
        scope: "openid profile" }
    : { grant_type: "client_credentials" };
  log.debug("Leaving token().");
  return K.send(K.rb(realm) + "/oauth2/token", {
    headers: { Authorization: K.basic(ID, SECRET) }, form: form });
}

function introspect(realm, value) {
  log.debug("Entering introspect().");
  log.debug("Leaving introspect().");
  return K.send(K.rb(realm) + "/oauth2/introspect", {
    headers: { Authorization: K.basic(ID, SECRET) },
    form: { token: value } });
}

function userinfo(realm, value) {
  log.debug("Entering userinfo().");
  log.debug("Leaving userinfo().");
  return K.send(K.rb(realm) + "/oauth2/userinfo", {
    headers: { Authorization: "Bearer " + value } });
}

function mutate(handle) {
  log.debug("Entering mutate().");
  const last = handle.charAt(handle.length - 1);
  log.debug("Leaving mutate().");
  return handle.slice(0, -1) + (last === "A" ? "B" : "A");
}

async function test() {
  log.debug("Entering test().");
  const R = await K.realm("opq", "development");
  await setUp(R);

  log.info("=== 1. the default is a JWT ===");
  const jwt = await token(R, "client_credentials");
  check("1. the default format issues an RFC 9068 JWT (typ at+jwt)",
        function () {
    assert.strictEqual(jwt.status, HttpStatus.OK, K.shown(jwt));
    const d = K.decode(jwt.json.access_token);
    assert.ok(d, jwt.json.access_token);
    assert.strictEqual(d.header.typ, "at+jwt");
  });

  log.info("=== 2. opaque: a handle ===");
  await K.set(R, "oauth2.accessTokenFormat", "opaque");
  const opaque = await token(R, "password");
  const handle = String((opaque.json && opaque.json.access_token) || "");
  check("2a. oauth2.accessTokenFormat=opaque answers a handle: 43 " +
        "characters of unpadded base64url, no dot", function () {
    assert.strictEqual(opaque.status, HttpStatus.OK, K.shown(opaque));
    assert.strictEqual(handle.length, 43, handle);
    assert.ok(/^[A-Za-z0-9_-]+$/.test(handle), handle);
    assert.ok(handle.indexOf(".") < 0);
  });
  const active = await introspect(R, handle);
  check("2b. it introspects active, with its client, jti and expiry",
        function () {
    assert.strictEqual(active.status, HttpStatus.OK, K.shown(active));
    assert.strictEqual(active.json.active, true, active.text);
    assert.strictEqual(active.json.client_id, ID);
    assert.ok(active.json.jti, active.text);
    assert.ok(Number(active.json.exp) > Date.now() / 1000, active.text);
  });
  const ui = await userinfo(R, handle);
  check("2c. and UserInfo accepts it as the person's token", function () {
    assert.strictEqual(ui.status, HttpStatus.OK, K.shown(ui));
    assert.ok(/^urn:uuid:/.test(ui.json.sub), ui.text);
  });

  log.info("=== 3. a miss is a miss ===");
  const near = await introspect(R, mutate(handle));
  const far = await introspect(R, "z".repeat(43));
  check("3a. a one-character change introspects like any other miss",
        function () {
    assert.strictEqual(near.status, HttpStatus.OK, K.shown(near));
    assert.deepStrictEqual(near.json, { active: false });
    assert.strictEqual(near.text, far.text);
  });
  check("3b. neither answer echoes the handle or says the guess was close",
        function () {
    const both = near.text + far.text;
    assert.ok(both.indexOf(handle) < 0 && !/close/i.test(both), both);
  });
  const nearUi = await userinfo(R, mutate(handle));
  const farUi = await userinfo(R, "z".repeat(43));
  check("3c. and UserInfo refuses both alike, 401", function () {
    assert.strictEqual(nearUi.status, HttpStatus.UNAUTHORIZED, K.shown(nearUi));
    assert.strictEqual(farUi.status, HttpStatus.UNAUTHORIZED, K.shown(farUi));
    assert.strictEqual(nearUi.text, farUi.text);
    assert.ok(nearUi.text.indexOf(handle) < 0);
  });

  log.info("=== 4. revoked ===");
  const second = await token(R, "client_credentials");
  const victim = String(second.json && second.json.access_token);
  const rv = await K.send(K.rb(R) + "/oauth2/revoke", {
    headers: { Authorization: K.basic(ID, SECRET) },
    form: { token: victim, token_type_hint: "access_token" } });
  const gone = await introspect(R, victim);
  check("4. a handle revoked through RFC 7009 introspects inactive",
        function () {
    assert.strictEqual(rv.status, HttpStatus.OK, K.shown(rv));
    assert.strictEqual(victim.length, 43, victim);
    assert.strictEqual(gone.json.active, false, gone.text);
  });

  log.info("=== 5. the setting cleared ===");
  await K.unset(R, "oauth2.accessTokenFormat");
  const back = await token(R, "client_credentials");
  const still = await introspect(R, handle);
  check("5a. clearing the setting: the next token is a JWT again",
        function () {
    assert.ok(K.decode(back.json && back.json.access_token), K.shown(back));
  });
  check("5b. and a handle minted while it was on still resolves",
        function () {
    assert.strictEqual(still.json.active, true, still.text);
  });

  log.info("=== 6. a full store refuses ===");
  const F = await K.realm("opqcap", "development",
                          { "oauth2.accessTokenFormat": "opaque",
                            "oauth2.maxOpaqueAccessTokens": 16 });
  await setUp(F);
  const filled = [];
  for (let i = 0; i < 16; i++) {
    const one = await token(F, "client_credentials");
    if (one.status === HttpStatus.OK) {
      filled.push(one.json.access_token);
    }
  }
  const c0979 = await K.codeCount(F, "STS-OAUTH-0979");
  const c0228 = await K.codeCount(F, "STS-OAUTH-0228");
  const r = await token(F, "client_credentials");
  await K.sleep(1500);
  const rose0979 = (await K.codeCount(F, "STS-OAUTH-0979")) - c0979;
  const rose0228 = (await K.codeCount(F, "STS-OAUTH-0228")) - c0228;
  check("6a. sixteen handles fit a store capped at sixteen", function () {
    assert.strictEqual(filled.length, 16, String(filled.length));
  });
  check("6b. the seventeenth mint is refused: no token, and no code sent",
        function () {
    assert.ok(r.status >= HttpStatus.BAD_REQUEST, K.shown(r));
    assert.ok(!(r.json && r.json.access_token), K.shown(r));
    assert.ok(!/STS-[A-Z]+-\d{4}/.test(r.text), r.text);
  });
  check("6c. it is answered 503 temporarily_unavailable and recorded " +
        "STS-OAUTH-0979, not STS-OAUTH-0228", function () {
    assert.strictEqual(r.status, HttpStatus.SERVICE_UNAVAILABLE, K.shown(r));
    assert.strictEqual(r.json && r.json.error, "temporarily_unavailable",
                       K.shown(r));
    assert.ok(rose0979 >= 1, "STS-OAUTH-0979 rows: " + rose0979);
    assert.strictEqual(rose0228, 0, "STS-OAUTH-0228 rows: " + rose0228);
  });
  const first = await introspect(F, filled[0]);
  check("6d. rather than evicting a live token: the first still " +
        "introspects active", function () {
    assert.strictEqual(first.json.active, true, first.text);
  });

  log.info("=== 7. the format per application (#3236) ===");
  const A = await K.realm("opqapp", "development");
  await setUp(A);
  const RS = "https://opaque-rs.example.net/";
  const RS2 = "https://jwt-rs.example.net/";
  await K.app(A, "opaque-rs", { oauthAudience: [RS] });
  await K.app(A, "jwt-rs", { oauthAudience: [RS2] });
  // The format of a token for a resource, for several, or for none:
  // "opaque" or "jwt".
  const formatFor = async function (resource) {
    const r = await K.send(K.rb(A) + "/oauth2/token", {
      headers: { Authorization: K.basic(ID, SECRET) },
      form: new URLSearchParams([["grant_type", "client_credentials"]]
        .concat([].concat(resource || []).map(function (one) {
          return ["resource", one];
        }))).toString() });
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    const value = String(r.json.access_token);
    return { value: value, format: K.decode(value) ? "jwt"
      : /^[A-Za-z0-9_-]{43}$/.test(value) ? "opaque" : "neither" };
  };
  const setFormat = async function (id, value) {
    const r = await K.appSet(A, id, "oauthAccessTokenFormat", value);
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  };
  const plain = await formatFor(null);
  check("7a. nothing set anywhere: a JWT", function () {
    assert.strictEqual(plain.format, "jwt");
  });
  await setFormat(ID, "opaque");
  const mine = await formatFor(null);
  const read = await introspect(A, mine.value);
  const miss = await userinfo(A, mutate(mine.value));
  check("7b. opaque on the client, the realm still jwt: a handle that " +
        "introspects active", function () {
    assert.strictEqual(mine.format, "opaque");
    assert.strictEqual(read.json.active, true, read.text);
  });
  check("7c. and an unknown handle is refused 401, as where the realm " +
        "issues them", function () {
    assert.strictEqual(miss.status, HttpStatus.UNAUTHORIZED, K.shown(miss));
  });
  await setFormat("jwt-rs", "jwt");
  const decided = await formatFor(RS2);
  check("7d. jwt on the resource server beats opaque on the client",
        function () {
    assert.strictEqual(decided.format, "jwt");
  });
  await setFormat(ID, "");
  await setFormat("opaque-rs", "opaque");
  const forRs = await formatFor(RS);
  const elsewhere = await formatFor(null);
  check("7e. opaque on the resource server decides for its audience, and " +
        "for no other token of the same client", function () {
    assert.strictEqual(forRs.format, "opaque");
    assert.strictEqual(elsewhere.format, "jwt");
  });
  const both = await formatFor([RS, RS2]);
  check("7h. one token for both resource servers, which disagree: opaque",
        function () {
    assert.strictEqual(both.format, "opaque");
  });
  await setFormat("opaque-rs", "");
  const after = await introspect(A, mine.value);
  const missAfter = await userinfo(A, mutate(mine.value));
  check("7i. with no application or realm asking for opaque tokens any " +
        "more, a handle already issued still introspects active", function () {
    assert.strictEqual(after.json.active, true, after.text);
    assert.strictEqual(missAfter.status, HttpStatus.UNAUTHORIZED,
                       K.shown(missAfter));
  });
  // The other mint: a person's token, and the one its refresh token buys.
  await setFormat(ID, "opaque");
  const signedIn = await token(A, "password");
  const again = await K.send(K.rb(A) + "/oauth2/token", {
    headers: { Authorization: K.basic(ID, SECRET) },
    form: { grant_type: "refresh_token",
            refresh_token: String(signedIn.json.refresh_token) } });
  check("7j. a person's token follows the client's format, and so does the " +
        "one a refresh answers", function () {
    assert.strictEqual(again.status, HttpStatus.OK, K.shown(again));
    [signedIn, again].forEach(function (one) {
      assert.ok(/^[A-Za-z0-9_-]{43}$/.test(String(one.json.access_token)),
                K.shown(one));
    });
  });
  await setFormat(ID, "jwt");
  await K.set(A, "oauth2.accessTokenFormat", "opaque");
  const kept = await formatFor(null);
  check("7f. jwt on the client, the realm opaque: a JWT", function () {
    assert.strictEqual(kept.format, "jwt");
  });
  const wrong = await K.appSet(A, ID, "oauthAccessTokenFormat", "macaroon");
  const unchanged = await formatFor(null);
  check("7g. a format that is neither is refused, and changes nothing",
        function () {
    assert.ok(wrong.status >= HttpStatus.BAD_REQUEST ||
              (wrong.json && wrong.json.ok === false), K.shown(wrong));
    assert.strictEqual(unchanged.format, "jwt");
  });
  log.debug("Leaving test().");
}

K.main(test, FLOOR);
