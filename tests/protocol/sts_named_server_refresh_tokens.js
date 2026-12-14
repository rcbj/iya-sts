// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_named_server_refresh_tokens.js
//
// ---------------------------------------------------------------------------
// A NAMED AUTHORIZATION SERVER'S OWN REFRESH TOKENS, OVER THE WIRE (#2712).
//
// #2694 gave a named authorization server `refresh_token_signing_alg` and
// #2712 gave it `refresh_token_encryption_alg` and `…_enc`, all three
// published in no document and set through `/admin-api/authorization-servers`
// like every other member. #2700 tested the realm settings end to end and
// left the named server's path untested; this job drives it in a throwaway
// realm left at its defaults:
//
//   1. the realm's own server seals A256KW / A256GCM (CNSA 1.0's AES-256),
//      never a post-quantum or hybrid default;
//   2. the two new members refuse what the realm settings do not offer —
//      PBES2, an unknown enc — with 400, recorded STS-ADMIN-1130 and -1131;
//   3. a named server carrying ML-DSA-65 inside ML-KEM-768 / A256GCM, and
//      the composite ML-DSA-65-ES384 inside HPKE-10-KE (X-Wing) / A256GCM:
//      its refresh token's outer JWE names exactly that alg and enc and is a
//      nested JWT (cty JWT); introspection at the named server opens it; the
//      refresh grant there redeems it and hands back one sealed the same
//      way; the realm's JWK Set publishes the key of each inner algorithm;
//   4. the members reset, the named server follows the realm again, and
//      a token sealed under its old choice still redeems.
//
// WHAT THE WIRE CANNOT SHOW, AND WHERE IT IS HELD: the INNER JWS. A refresh
// token is sealed by its realm to itself (RFC 6749 section 1.5: opaque to
// the client), to keys never published, so no client — this job included —
// can open it; that is the design, not a gap in the job. The inner header's
// alg and its signature, verified against /oauth2/jwks by noble and node
// alone, are asserted for the same named server in
// `tests/pq_signing_choices.js` D6b-D6d, whose child runs the whole stack
// and opens the token with the realm's own keys.
//
// OWNED HERE (local: true): this repository's own management API.
// ---------------------------------------------------------------------------

const assert = require("assert");
const HttpStatus = require("../../common/http_status");
const names = require("./random_username.js");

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
var log = bunyan.createLogger({ name: "sts_named_server_refresh_tokens",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(-10);

const REALM = "nsrt-" + STAMP;
const SERVER = "nsrt";
const CREATED = [];
const SECRET = "nsrt-" + STAMP + "-0123456789abcdef-secret";
const PERSON = "nsrt-" + STAMP;
// The two pairings: an inner JWS algorithm, then the outer JWE's alg and
// enc. Post-quantum and hybrid only where a named server chose them.
const PAIRINGS = [["ML-DSA-65", "ML-KEM-768", "A256GCM"],
                  ["ML-DSA-65-ES384", "HPKE-10-KE", "A256GCM"]];

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function sleep(ms) {
  log.debug("Entering sleep().");
  log.debug("Leaving sleep().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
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
    // Not JSON — an empty answer; the caller reads `raw`.
    body = null;
  }
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, body: body, raw: raw };
}

function postJson(url, payload) {
  log.debug("Entering postJson().");
  log.debug("Leaving postJson().");
  return send(url, { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}) });
}

async function ok(url, payload, what) {
  log.debug("Entering ok().");
  const r = await postJson(url, payload);
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok !== false,
    "POST " + url + " should have " + what + "; it answered " + r.status +
    " " + String(r.raw).slice(0, 400));
  log.debug("Leaving ok().");
  return r.body;
}

function setting(realm, key, value) {
  log.debug("Entering setting(). " + realm + " " + key + "=" + value);
  log.debug("Leaving setting().");
  return ok(base + "/admin-api/realms/set", { id: realm, key: key,
    value: String(value) }, "set " + key + " on " + realm);
}

function headerOf(token) {
  log.debug("Entering headerOf().");
  const h = JSON.parse(Buffer.from(String(token).split(".")[0], "base64url")
    .toString("utf8"));
  log.debug("Leaving headerOf().");
  return h;
}

async function realm(id) {
  log.debug("Entering realm(). " + id);
  await ok(base + "/admin-api/realms/create", { id: id,
    domain: id + ".example.net", name: "Named server RT " + STAMP },
    "created the realm " + id);
  CREATED.push(id);
  // Development is what this job asserts; a product stack's realms would
  // otherwise inherit the process's mode (and refuse the password grant).
  await setting(id, "global.mode", "development");
  const rb = base + "/realm/" + id;
  await ok(rb + "/admin-api/users/create", { username: PERSON,
    invent: false, credential: "password", password: SECRET,
    attributes: { cn: "NSRT " + PERSON, givenName: "NSRT", sn: PERSON,
                  mail: PERSON + "@nsrt.test" } }, "created " + PERSON);
  await ok(rb + "/admin-api/applications/create", { identifier: "nsrt-c",
    name: "nsrt-c", protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: ["nsrt-c"], oauthClientSecret: SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_post",
              oauthGrantType: ["password", "refresh_token"] } },
    "registered nsrt-c");
  log.debug("Leaving realm().");
}

// A form post to an endpoint of the realm, at the named server `server`
// ('' for the realm's own).
function form(server, path, fields) {
  log.debug("Entering form(). " + server + path);
  log.debug("Leaving form().");
  return send(base + "/realm/" + REALM + (server ? "/" + server : "") + path,
    { method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(Object.assign({ client_id: "nsrt-c",
        client_secret: SECRET }, fields)).toString() });
}

function issue(server) {
  log.debug("Entering issue().");
  log.debug("Leaving issue().");
  return form(server, "/oauth2/token", { grant_type: "password",
    username: PERSON, password: SECRET, scope: "openid offline_access" });
}

function redeem(server, token) {
  log.debug("Entering redeem().");
  log.debug("Leaving redeem().");
  return form(server, "/oauth2/token", { grant_type: "refresh_token",
    refresh_token: token });
}

function member(name, value) {
  log.debug("Entering member(). " + name + "=" + value);
  log.debug("Leaving member().");
  return postJson(base + "/realm/" + REALM +
                  "/admin-api/authorization-servers/set",
                  { id: SERVER, member: name, value: value });
}

async function codeCount(code, above) {
  log.debug("Entering codeCount(). " + code);
  const floor = Number(above || 0);
  let n = 0;
  for (let i = 0; i < 20; i += 1) {
    const r = await send(base + "/realm/" + REALM +
                         "/admin-api/audit?per=500&code=" +
                         encodeURIComponent(code));
    n = Number((r.body && r.body.matched) || 0);
    if (n > floor) {
      break;
    }
    await sleep(150);
  }
  log.debug("Leaving codeCount(). " + n);
  return n;
}

async function test() {
  log.debug("Entering test().");
  await realm(REALM);
  const api = base + "/realm/" + REALM + "/admin-api";

  log.info("=== 1. the realm's own server: CNSA 1.0 ===");
  const own = await issue("");
  check("1. the realm's own server seals A256KW / A256GCM by default, " +
        "neither post-quantum nor hybrid", function () {
    assert.strictEqual(own.status, HttpStatus.OK, own.raw.slice(0, 300));
    const h = headerOf(own.body.refresh_token);
    assert.strictEqual(h.alg, "A256KW", JSON.stringify(h));
    assert.strictEqual(h.enc, "A256GCM", JSON.stringify(h));
    assert.strictEqual(h.cty, "JWT", JSON.stringify(h));
  });

  log.info("=== 2. the members refuse what the realm does not offer ===");
  await ok(api + "/authorization-servers/create",
           { id: SERVER, label: "Named refresh tokens" },
           "created the named server " + SERVER);
  const badAlg = await member("refresh_token_encryption_alg",
                              "PBES2-HS256+A128KW");
  const c1130 = await codeCount("STS-ADMIN-1130", 0);
  check("2a. refresh_token_encryption_alg refuses PBES2 (400, " +
        "STS-ADMIN-1130 recorded, no code sent)", function () {
    assert.strictEqual(badAlg.status, HttpStatus.BAD_REQUEST,
                       badAlg.raw.slice(0, 300));
    assert.ok(!/STS-[A-Z]+-\d{4}/.test(badAlg.raw), badAlg.raw);
    assert.ok(c1130 >= 1, String(c1130));
  });
  const badEnc = await member("refresh_token_encryption_enc", "A512GCM");
  const c1131 = await codeCount("STS-ADMIN-1131", 0);
  check("2b. refresh_token_encryption_enc refuses an enc no table holds " +
        "(400, STS-ADMIN-1131 recorded)", function () {
    assert.strictEqual(badEnc.status, HttpStatus.BAD_REQUEST,
                       badEnc.raw.slice(0, 300));
    assert.ok(c1131 >= 1, String(c1131));
  });

  log.info("=== 3. the named server's own choices ===");
  let sealedEarlier = null;
  for (const one of PAIRINGS) {
    for (const pair of [["refresh_token_signing_alg", one[0]],
                        ["refresh_token_encryption_alg", one[1]],
                        ["refresh_token_encryption_enc", one[2]]]) {
      const r = await member(pair[0], pair[1]);
      assert.strictEqual(r.status, HttpStatus.OK,
                         pair[0] + "=" + pair[1] + ": " +
                         r.raw.slice(0, 300));
    }
    const r = await issue(SERVER);
    const refresh = r.body && r.body.refresh_token;
    check("3a. " + one[0] + " in " + one[1] + "/" + one[2] + ": the named " +
          "server's refresh token is a nested JWT sealed under its own alg " +
          "and enc", function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
      assert.strictEqual(String(refresh).split(".").length, 5);
      const h = headerOf(refresh);
      assert.strictEqual(h.alg, one[1], JSON.stringify(h));
      assert.strictEqual(h.enc, one[2], JSON.stringify(h));
      assert.strictEqual(h.cty, "JWT", JSON.stringify(h));
      assert.ok(h.kid, JSON.stringify(h));
    });
    const ins = await form(SERVER, "/oauth2/introspect", { token: refresh });
    check("3b. " + one[0] + ": introspection at the named server opens it",
          function () {
      assert.strictEqual(ins.status, HttpStatus.OK, ins.raw.slice(0, 300));
      assert.strictEqual(ins.body.active, true, ins.raw.slice(0, 300));
      assert.strictEqual(ins.body.token_type, "refresh_token");
    });
    const redeemed = await redeem(SERVER, refresh);
    check("3c. " + one[0] + ": the refresh grant there redeems it, and its " +
          "successor is sealed the same way", function () {
      assert.strictEqual(redeemed.status, HttpStatus.OK,
                         redeemed.raw.slice(0, 300));
      const h = headerOf(redeemed.body.refresh_token);
      assert.strictEqual(h.alg, one[1], JSON.stringify(h));
      assert.strictEqual(h.enc, one[2], JSON.stringify(h));
    });
    sealedEarlier = sealedEarlier || redeemed.body.refresh_token;
  }
  const jwks = await send(base + "/realm/" + REALM + "/oauth2/jwks");
  check("3d. the realm's JWK Set publishes a signing key for each inner " +
        "algorithm the named server chose", function () {
    assert.strictEqual(jwks.status, HttpStatus.OK, jwks.raw.slice(0, 300));
    const algs = (jwks.body.keys || []).map(function (k) {
      return k.alg;
    });
    PAIRINGS.forEach(function (one) {
      assert.ok(algs.indexOf(one[0]) >= 0, one[0] + " not in " +
                JSON.stringify(algs));
    });
  });

  log.info("=== 4. reset, it follows the realm ===");
  for (const name of ["refresh_token_signing_alg",
                      "refresh_token_encryption_alg",
                      "refresh_token_encryption_enc"]) {
    await ok(api + "/authorization-servers/reset",
             { id: SERVER, member: name }, "reset " + name);
  }
  const followed = await issue(SERVER);
  const stillRedeems = await redeem(SERVER, sealedEarlier);
  check("4. the members reset, the named server seals A256KW / A256GCM " +
        "like its realm, and a token sealed under its ML-KEM-768 choice " +
        "still redeems", function () {
    assert.strictEqual(followed.status, HttpStatus.OK,
                       followed.raw.slice(0, 300));
    const h = headerOf(followed.body.refresh_token);
    assert.strictEqual(h.alg, "A256KW", JSON.stringify(h));
    assert.strictEqual(h.enc, "A256GCM", JSON.stringify(h));
    assert.strictEqual(stillRedeems.status, HttpStatus.OK,
                       stillRedeems.raw.slice(0, 300));
  });

  // Eleven checks, and a dropped section fails here: the realm's own
  // server (1), the two refusals (2), both pairings' outer JWE,
  // introspection and redeem (2 x 3), the JWK Set (1) and the reset (1).
  assert.ok(checks >= 11, "only " + checks + " checks ran; a section has " +
                          "stopped being called.");
  log.info(checks + " check(s) passed.");
  log.debug("Leaving test().");
}

// A PASSING RUN REMOVES ITS REALM, A FAILED ONE LEAVES IT STANDING as the
// record of what the job did (rcbj, 2026-11-18); STS_TEST_REMOVE_REALMS=1
// removes it either way.
async function removeRealms(failed) {
  log.debug("Entering removeRealms().");
  if (failed && process.env.STS_TEST_REMOVE_REALMS !== "1") {
    log.debug("Leaving removeRealms(). Kept as the failure's evidence.");
    return;
  }
  for (const id of CREATED) {
    const r = await postJson(base + "/admin-api/realms/remove", { id: id });
    log.info("removed the realm " + id + " (" + r.status + ")");
  }
  log.debug("Leaving removeRealms().");
}

async function main() {
  log.debug("Entering main().");
  let failure = null;
  try {
    await test();
  } catch (e) {
    log.debug("Caught in main(): " + ((e && e.message) || e));
    // Reported below, after the realm is dealt with.
    failure = e;
  }
  try {
    await removeRealms(!!failure);
  } catch (e) {
    log.debug("Caught in main(): " + ((e && e.message) || e));
    log.warn("could not remove the realm: " + e.message);
  }
  if (failure) {
    log.error(failure.stack || failure.message);
    log.debug("Leaving main(). failed");
    process.exit(1);
  }
  log.info("Test completed successfully.");
  log.debug("Leaving main().");
}

main();
