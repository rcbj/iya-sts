// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_token_exchange_response.js
//
// ---------------------------------------------------------------------------
// WHAT AN RFC 8693 EXCHANGE ANSWERS, MEMBER BY MEMBER (iya-sts #156).
//
// An exchange of a person's `openid profile` access token for another
// resource server, with no `scope` on the request, answered
// `"scope": ""` — not a value under RFC 6749 section 3.3 — and an `id_token`
// beside an access token whose scope named no `openid`. The rule since:
//
//   * no `scope` on the exchange carries the subject_token's forward, then
//     narrowed as every grant is — RFC 9068's plan takes the OpenID Connect
//     scopes off a token for another resource server;
//   * the response's `scope` names what the access token carries, and is
//     LEFT OUT when it carries nothing;
//   * an `id_token` comes back only when the issued token's scope carries
//     `openid`.
//
// In a throwaway realm left standing, in whichever mode the service is in
// (the subject token comes from the code flow, which product allows):
//
//   E1. no scope, an audience that is another resource server: an access
//       token for it, no `scope` member, no `scope` claim, no `id_token`,
//       `issued_token_type` an access token.
//   E2. `scope=openid` asked for that audience: the same — asking for
//       `openid` does not put it on a token for another resource server.
//   E3. no scope and no audience — a SELF exchange, for the subject token's
//       own audience: the subject's `openid profile` carried forward, on
//       the token and in the response, and the `id_token` with it.
//   E4. a grant about Alice for another authorization server is issued.
//   N.  a token this service did not verify brings none of these
//       (`notVerified()`).
//
// OWNED HERE (local: true): the response is this repository's own.
// ---------------------------------------------------------------------------

// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require("./url_match.js");
const assert = require("assert");
const crypto = require("crypto");
const { Command, Option } = require("commander");
const { usernameFor } = require("./random_username.js");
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
var log = bunyan.createLogger({ name: "sts_token_exchange_response",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is empty: ' +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const REALM = usernameFor("txresp").replace(/[^a-z0-9-]/g, "").slice(0, 30);
const realmBase = base + "/realm/" + REALM;
const realmApi = realmBase + "/admin-api";
const PASSWORD = "Tx!" + crypto.randomBytes(12).toString("base64url") + "9z";
const SECRET = "exchange-response-" + crypto.randomBytes(8).toString("hex");
const ALICE = "tx-alice";
// The client: it signs Alice in, then exchanges her token. S, so it may
// delegate to API.
const CLIENT = "tx-client";
const REDIRECT = "https://" + CLIENT + ".example/callback";
// R: another resource server, registered so product's policy knows it.
const API = "tx-api";
// A client that acts as itself.
const SERVICE = "tx-service";
const API_URL = "https://" + API + ".example";
// Another authorization server, which CLIENT may take a grant to.
const OTHER_AS = "https://as." + REALM + ".example";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS = "urn:ietf:params:oauth:token-type:access_token";

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

async function call(method, target, body, headers) {
  log.debug("Entering call().");
  const r = await fetch(target, { method: method, redirect: "manual",
    headers: Object.assign({ "Content-Type": "application/json" },
                           headers || {}),
    body: body === undefined ? undefined :
          (typeof body === "string" ? body : JSON.stringify(body)) });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in call(): " + ((e && e.message) || e));
    // Not JSON; `text` carries it into the message.
    json = null;
  }
  log.debug("Leaving call().");
  return { status: r.status, json: json, text: text };
}

async function ok(target, body, what) {
  log.debug("Entering ok().");
  const r = await call("POST", target, body);
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
            what + ": " + r.status + " " + r.text.slice(0, 400));
  log.debug("Leaving ok().");
  return r.json;
}

function claimsOf(jwt) {
  log.debug("Entering claimsOf().");
  const part = String(jwt || "").split(".")[1] || "";
  log.debug("Leaving claimsOf().");
  return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
}

async function token(form) {
  log.debug("Entering token().");
  const params = new URLSearchParams();
  Object.keys(form).forEach(function (k) {
    if (form[k] !== null && form[k] !== undefined) {
      params.append(k, form[k]);
    }
  });
  const r = await call("POST", realmBase + "/oauth2/token", params.toString(),
    { "Content-Type": "application/x-www-form-urlencoded" });
  log.debug("Leaving token(). " + r.status);
  return r;
}

// Alice's access token, through the code flow, for `openid profile`.
async function aliceToken() {
  log.debug("Entering aliceToken().");
  const granted = await registry.authorizationCode(realmBase, {
    clientId: CLIENT, redirectUri: REDIRECT, username: ALICE,
    password: PASSWORD, scope: "openid profile" });
  const r = await token({ grant_type: "authorization_code",
    code: granted.code, redirect_uri: REDIRECT,
    code_verifier: granted.verifier, client_id: CLIENT,
    client_secret: SECRET });
  assert.strictEqual(r.status, HttpStatus.OK, "Alice's code redeemed: " +
                     r.text.slice(0, 400));
  const claims = claimsOf(r.json.access_token);
  assert.deepStrictEqual(String(claims.scope || "").split(" ").sort(),
                         ["openid", "profile"],
                         "the subject token carries openid profile: " +
                         JSON.stringify(claims));
  log.debug("Leaving aliceToken().");
  return r.json.access_token;
}

// An exchange by CLIENT of `subjectToken`, with `extra` on top (a null
// value sends no parameter).
function exchange(subjectToken, extra) {
  log.debug("Entering exchange().");
  log.debug("Leaving exchange().");
  return token(Object.assign({ grant_type: EXCHANGE, client_id: CLIENT,
    client_secret: SECRET, subject_token: subjectToken,
    subject_token_type: ACCESS }, extra || {}));
}

// A grant for OTHER_AS: an identity assertion, or RFC 10092's.
function grantFor(subjectToken, type, form) {
  log.debug("Entering grantFor().");
  log.debug("Leaving grantFor().");
  return exchange(subjectToken, { audience: OTHER_AS,
    subject_token_type: "urn:ietf:params:oauth:token-type:" + type,
    requested_token_type: "urn:ietf:params:oauth:token-type:" + form });
}

// The members every answer here must have right, whatever the scope.
function assertIssued(r, what) {
  log.debug("Entering assertIssued().");
  assert.strictEqual(r.status, HttpStatus.OK, what + ": " + r.text.slice(0,
    400));
  assert.strictEqual(r.json.issued_token_type, ACCESS, r.text.slice(0, 400));
  assert.ok(r.json.access_token, r.text.slice(0, 400));
  assert.ok(/^(Bearer|DPoP)$/.test(r.json.token_type), r.text.slice(0, 400));
  assert.notStrictEqual(r.json.scope, "",
    "\"scope\": \"\" is not a scope (RFC 6749 section 3.3): " +
    r.text.slice(0, 400));
  log.debug("Leaving assertIssued().");
}

// Answers Alice's subject.
async function exchanges() {
  log.debug("Entering exchanges().");
  log.info("=== E. RFC 8693 token exchange responses ===");
  const subjectToken = await aliceToken();

  let r = await exchange(subjectToken, { audience: API_URL });
  check("E1. no scope, an audience that is another resource server: no " +
        "`scope` member, no `scope` claim, no `id_token`", function () {
    assertIssued(r, "E1");
    assert.ok(!Object.prototype.hasOwnProperty.call(r.json, "scope"),
              "no scope member: " + r.text.slice(0, 400));
    assert.ok(!r.json.id_token, "no id_token: " + r.text.slice(0, 400));
    const claims = claimsOf(r.json.access_token);
    assert.ok(!("scope" in claims), JSON.stringify(claims));
    assert.ok(urls.holds(claims.aud, API_URL),
              JSON.stringify(claims.aud));
  });

  r = await exchange(subjectToken, { audience: API_URL, scope: "openid" });
  check("E2. scope=openid for that audience: the same — openid is not put " +
        "on a token for another resource server, so no id_token",
        function () {
          assertIssued(r, "E2");
          assert.ok(!/\bopenid\b/.test(String(r.json.scope || "")),
                    r.text.slice(0, 400));
          assert.ok(!r.json.id_token, "no id_token: " +
                    r.text.slice(0, 400));
        });

  r = await exchange(subjectToken, {});
  check("E3. no scope and no audience (a self exchange): the subject's " +
        "openid profile carried forward, in the response and on the " +
        "token, and the id_token with it", function () {
    assertIssued(r, "E3");
    assert.deepStrictEqual(String(r.json.scope || "").split(" ").sort(),
                           ["openid", "profile"], r.text.slice(0, 400));
    const claims = claimsOf(r.json.access_token);
    assert.deepStrictEqual(String(claims.scope || "").split(" ").sort(),
                           ["openid", "profile"], JSON.stringify(claims));
    assert.ok(r.json.id_token, "an id_token: " + r.text.slice(0, 400));
  });
  // The bound forms are `sts_agent_idjag.js`'s; product asks for a key.
  r = await grantFor(subjectToken, "access_token", "jwt");
  check("E4. Alice signed in here, so a grant about her is issued for " +
        "another authorization server", function () {
    if (r.status === HttpStatus.OK) {
      assert.strictEqual(claimsOf(r.json.access_token).aud, OTHER_AS);
    } else {
      assert.ok(/key/.test(r.json.error_description), r.text);
    }
  });
  log.debug("Leaving exchanges().");
  return claimsOf(subjectToken).sub;
}

// A token about a client and no person comes with no ID Token (#3705).
async function clientsOwn() {
  log.debug("Entering clientsOwn().");
  log.info("=== C. a client acting as itself is given no ID Token ===");
  const asService = { client_id: SERVICE, client_secret: SECRET };
  let own = "";
  for (const scope of ["openid", "openid profile"]) {
    const r = await token(Object.assign({ grant_type: "client_credentials",
                                          scope: scope }, asService));
    check("C1. client_credentials for `" + scope + "`: the access token " +
          "with that scope, and no id_token", function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
      const claims = claimsOf(r.json.access_token);
      assert.ok([SERVICE, "urn:sts:client:" + SERVICE]
        .indexOf(claims.sub) >= 0, JSON.stringify(claims));
      assert.strictEqual(r.json.scope, claims.scope, r.text.slice(0, 400));
      assert.ok(/\bopenid\b/.test(claims.scope), JSON.stringify(claims));
      assert.ok(!r.json.id_token, "no id_token: " + r.text.slice(0, 400));
    });
    own = own || r.json.access_token;
  }
  const r = await token(Object.assign({ grant_type: EXCHANGE,
    subject_token: own, subject_token_type: ACCESS, scope: "openid",
    requested_token_type: "urn:ietf:params:oauth:token-type:id_token" },
  asService));
  check("C2. that token exchanged with an ID Token asked for: an access " +
        "token, and no id_token", function () {
    assertIssued(r, "C2");
    assert.ok(!r.json.id_token, "no id_token: " + r.text.slice(0, 400));
  });
  const told = await call("GET", realmBase + "/oauth2/userinfo", undefined,
                          { Authorization: "Bearer " + own });
  check("C3. UserInfo answers the client's token with its subject",
        function () {
          assert.strictEqual(told.status, HttpStatus.OK, told.text.slice(0, 400));
          assert.strictEqual(told.json.sub, claimsOf(own).sub);
        });
  log.debug("Leaving clientsOwn().");
}

// The JWT that `/sts` issues CLIENT about whoever `token` names, or "" where
// it refuses.
async function wsTrustJwt(token) {
  log.debug("Entering wsTrustJwt().");
  const trust = "http://docs.oasis-open.org/ws-sx/ws-trust/200512";
  const type = "urn:ietf:params:oauth:token-type:jwt";
  const response = await fetch(realmBase + "/sts", { method: "POST",
    headers: { "Content-Type": "application/soap+xml" },
    body: '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ' +
      'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-' +
      'wssecurity-secext-1.0.xsd"><s:Header><wsse:Security>' +
      "<wsse:UsernameToken><wsse:Username>" + CLIENT + "</wsse:Username>" +
      "<wsse:Password>" + SECRET + "</wsse:Password></wsse:UsernameToken>" +
      "</wsse:Security></s:Header><s:Body><wst:RequestSecurityToken " +
      'xmlns:wst="' + trust + '"><wst:RequestType>' + trust + "/Issue" +
      "</wst:RequestType><wst:TokenType>" + type + "</wst:TokenType>" +
      '<wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/' +
      'policy"><wsa:EndpointReference xmlns:wsa="http://www.w3.org/2005/08/' +
      'addressing"><wsa:Address>https://' + CLIENT + ".example</wsa:Address>" +
      "</wsa:EndpointReference></wsp:AppliesTo><wst:OnBehalfOf>" +
      '<wsse:BinarySecurityToken ValueType="' + type + '">' + token +
      "</wsse:BinarySecurityToken></wst:OnBehalfOf>" +
      "</wst:RequestSecurityToken></s:Body></s:Envelope>" });
  const text = await response.text();
  log.debug("Leaving wsTrustJwt(). " + response.status);
  return response.status === HttpStatus.OK
    ? (/BinarySecurityToken[^>]*>([^<]+)</.exec(text) || [])[1] || "" : "";
}

// An exchange comes with an ID Token only where this service verified the
// subject token, whether that names nobody known (#3711) or Alice, and a
// refresh keeps its subject. Product refuses the token, which it cannot verify.
// Nor is a grant about them issued for another authorization server.
async function notVerified(aliceSub) {
  log.debug("Entering notVerified().");
  log.info("=== N. a token not verified brings no ID Token ===");
  const part = function (o) {
    return Buffer.from(JSON.stringify(o), "utf8").toString("base64url");
  };
  const stranger = "nobody-" + REALM;
  for (const [whom, sub, username] of [
    ["nobody known", stranger, "stranger-" + REALM],
    ["Alice, by subject", aliceSub, undefined],
    ["Alice, by name", stranger + "-2", ALICE]]) {
    const elsewhere = part({ alg: "none", typ: "JWT" }) + "." + part({
      iss: "https://elsewhere.example", sub: sub, username: username,
      scope: "openid", exp: Math.floor(Date.now() / 1000) + 600 }) + ".";
    const none = function (r) {
      if (r.status === HttpStatus.BAD_REQUEST) {
        assert.strictEqual(r.json.error, "invalid_request", r.text);
        assert.ok(/can verify/.test(r.json.error_description),
                  r.text.slice(0, 400));
        return;
      }
      assertIssued(r, "N");
      assert.strictEqual(claimsOf(r.json.access_token).sub, sub);
      assert.ok(/\bopenid\b/.test(r.json.scope), r.text.slice(0, 400));
      assert.ok(!r.json.id_token, "no id_token: " + r.text.slice(0, 400));
    };
    const answers = [];
    for (const extra of [{}, { scope: "openid" }, { requested_token_type:
      "urn:ietf:params:oauth:token-type:id_token" }]) {
      answers.push(await exchange(elsewhere, extra));
    }
    check("N1. " + whom + ", by its own scope, by openid and by " +
          "requested_token_type: no id_token", function () {
      answers.forEach(none);
    });
    const kept = await exchange(elsewhere, { requested_token_type:
      "urn:ietf:params:oauth:token-type:refresh_token" });
    const issued = kept.status === HttpStatus.OK;
    const renewed = issued ? await token({ grant_type: "refresh_token",
      client_id: CLIENT, client_secret: SECRET,
      refresh_token: String(kept.json.refresh_token) }) : null;
    const onward = issued ? await exchange(renewed.json.access_token) : null;
    check("N2. " + whom + ", nor with a refresh token, nor from its refresh, " +
          "which keeps the subject, nor from an exchange of that",
          function () {
      none(kept);
      if (issued) {
        assert.strictEqual(renewed.status, HttpStatus.OK, renewed.text);
        assert.strictEqual(claimsOf(renewed.json.access_token).sub, sub);
        assert.ok(!renewed.json.id_token, "no id_token: " +
                  renewed.text.slice(0, 400));
        none(onward);
      }
    });
    const about = [await wsTrustJwt(elsewhere),
                   issued ? await wsTrustJwt(kept.json.access_token) : ""];
    const traded = [];
    for (const jwt of about.filter(Boolean)) {
      traded.push(await exchange(jwt, { scope: "openid" }));
    }
    check("N4. " + whom + ", nor from a WS-Trust token about them",
          function () {
      assert.strictEqual(traded.length, issued ? 2 : 0);
      traded.forEach(function (r) {
        assertIssued(r, "N");
        assert.ok(!r.json.id_token, "no id_token: " + r.text.slice(0, 400));
      });
    });
    const grants = issued ? [
      await grantFor(kept.json.access_token, "access_token", "jwt"),
      await grantFor(onward.json.access_token, "access_token", "jwt"),
      await grantFor(renewed.json.refresh_token || kept.json.refresh_token,
                     "refresh_token", "jwt"),
      await grantFor(renewed.json.refresh_token || kept.json.refresh_token,
                     "refresh_token", "id-jag")] : [];
    check("N3. " + whom + ", nor is a grant about them issued for another " +
          "authorization server, from any of these", function () {
      grants.forEach(function (r) {
        assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.text);
        assert.strictEqual(r.json.error, "invalid_request", r.text);
        assert.ok(!r.json.access_token, r.text.slice(0, 400));
      });
    });
  }
  log.debug("Leaving notVerified().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving token exchange responses at " + realmBase);
  await ok(base + "/admin-api/realms/create",
           { id: REALM, domain: REALM + ".example.net",
             name: "Token exchange responses" }, "created the realm");
  // The realm's attribute policy (#396) requires givenName, sn and mail of
  // every person in product mode.
  // THE PASSWORD IS ALICE'S OWN (#2160): a typed one is temporary in
  // product, so she is made with a temporary one and chooses PASSWORD at
  // the sign-in screen (`own_password.js`; in development it is set).
  await ok(realmApi + "/users/create",
           { username: ALICE, invent: false, credential: "password",
             password: ownPassword.temporaryFor(PASSWORD),
             attributes: { cn: "Exchange " + ALICE, givenName: "Exchange",
                           sn: "Alice",
                           mail: ALICE + "@" + REALM + ".example.net" } },
           "created " + ALICE);
  await ownPassword.ownPassword(realmBase, ALICE, PASSWORD,
    function (who, value) {
      return call("POST", realmApi + "/users/set-password",
                  { user: who, password: value });
    });
  await ok(realmApi + "/applications/create", { identifier: API,
    protocols: ["oauth2"],
    fields: { oauthClientId: [API], oauthClientSecret: SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_post",
              oauthGrantType: ["client_credentials"],
              oauthAudience: [API_URL] } }, "the resource server " + API);
  await ok(realmApi + "/applications/create", { identifier: CLIENT,
    protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: [CLIENT], oauthClientSecret: SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_post",
              oauthAllowedScope: ["openid", "profile"],
              oauthRedirectUri: [REDIRECT],
              oauthResponseType: ["code"],
              oauthGrantType: ["authorization_code", "refresh_token",
                               EXCHANGE],
              oauthAudience: ["https://" + CLIENT + ".example"],
              oauthIdentityAssertionAudience: [OTHER_AS],
              appAllowedToDelegateTo: [API] } }, "the client " + CLIENT);
  await ok(realmApi + "/applications/create", { identifier: SERVICE,
    protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: [SERVICE], oauthClientSecret: SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_post",
              oauthAllowedScope: ["openid", "profile"],
              oauthGrantType: ["client_credentials", EXCHANGE] } },
           "the client " + SERVICE);
  for (const one of ["openid", "profile"]) {
    await ok(realmApi + "/consent/grant-global-consent",
             { client: CLIENT, scope: one }, "consented " + one);
  }
  const aliceSub = await exchanges();
  await clientsOwn();
  await notVerified(aliceSub);
  assert.ok(checks >= 20, "only " + checks + " of 20 checks ran; a section " +
            "has stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_token_exchange_response")
  .description("What an RFC 8693 token exchange answers: no empty scope, " +
    "no id_token beside a token without openid, and the subject's scope " +
    "carried forward when none is asked for.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
