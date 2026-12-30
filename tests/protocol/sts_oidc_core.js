// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oidc_core.js
//
// ---------------------------------------------------------------------------
// OPENID CONNECT CORE 1.0, READ AGAINST THE CODE, OVER THE WIRE (#118,
// 2026-09-22).
//
// What the #45 review found this authorization server getting wrong, held
// from where a relying party meets it — and runnable in `product` mode and
// against the AWS targets, which an in-process test is not. In a throwaway
// realm it leaves behind, with dynamic registration opened for the realm so
// that clients can register the metadata under test:
//
//   a. DISCOVERY: pairwise, every prompt value, display values, the address
//      and phone scopes and their claims.
//   b. at_hash AND c_hash WITH THE HASH OF THE ID TOKEN'S alg — RS256, RS384,
//      ES384 (the default since iya-sts #3598), PS512, ES512, EdDSA and
//      ML-DSA-44 — computed here independently.
//  b2. THE SAME METADATA ON A CLIENT /admin-api CREATED (#290): an ES256 ID
//      Token and an ES256-signed UserInfo response for a client no
//      registration made, from `oauthIdTokenSignedResponseAlg` and
//      `oauthUserinfoSignedResponseAlg`; an unsigned ID Token refused at the
//      write, naming the attribute.
//   c. ERRORS IN THE FRAGMENT for a hybrid request, in the query for code.
//   d. POST AT THE AUTHORIZATION ENDPOINT.
//   e. THE REQUEST RULES: openid for an ID Token, prompt=none alone, nonce for
//      the implicit flow.
//   f. id_token_hint: the signed-in person's own, another person's under
//      prompt=none, and one that does not verify; select_account.
//   g. SECTION 5.4: scope claims at UserInfo (address and phone included) and
//      in the ID Token only for response_type=id_token; no `typ` claim.
//   h. UserInfo's form-body access token, and the refusal of two.
//   i. THE CODE'S BINDINGS: another client, a missing redirect_uri; exact
//      redirect_uri matching for a registered client.
//   j. token_endpoint_auth_signing_alg.
//   k. PAIRWISE subjects.
//   l. offline_access, and an online refresh token ending with its session.
//   m. an essential acr claims request as a requirement.
//   p. OpenID Connect for Identity Assurance 1.0 (#127): discovery, a
//      verification recorded through /admin-api, verified_claims chosen by
//      trust framework and evidence type, omitted when nothing satisfies it,
//      and section 6's refusal of a request with no verification.
//   q. D12 (#444), tests/client_response_attributes.js over the wire: the
//      eleven response members as attributes — offered as closed choices;
//      the grammar refused at a set and the field grid's update-fields,
//      recorded STS-REG-0340; an alg then its enc taken; a registration
//      naming a symmetric UserInfo encryption refused
//      invalid_client_metadata, STS-REG-0339; an RFC 7591 registration
//      writing each member to its attribute, an operator's edit handed back
//      by the RFC 7592 read, an RFC 7592 update that leaves a member out
//      clearing it; and a console-set JARM algorithm used on the response.
//      Not carried: the source checks of which reader each module calls
//      (class (d)).
//
// OWNED HERE (local: true): this repository's own authorization server.
// ---------------------------------------------------------------------------

// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require("./url_match.js");
// The sign-in screen over `/authn-api` (#571).
const authnSignin = require("./authn_signin");
const ownPassword = require("./own_password");
const assert = require("assert");
const nodeCrypto = require("crypto");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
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
var log = bunyan.createLogger({ name: "sts_oidc_core",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp();
const REALM = ("oidccore-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                                  .slice(0, 31);
const R = "/realm/" + REALM;
const realmApi = base + R + "/admin-api";
const REDIRECT = "https://rp.oidccore.example.test/cb";
const REDIRECT2 = "https://rp2.oidccore.example.test/cb";
const PASSWORD = "oidc-Core-Passw0rd!-" + String(Date.now()).slice(-6);
const ALICE = names.usernameFor("oc-alice");
const BOB = names.usernameFor("oc-bob");

// OIDC Core 3.1.3.6's table, and this service's choice where it is silent —
// written out here rather than read from the service, so the test is a
// second opinion rather than a copy.
const HASH_OF = { RS256: "sha256", RS384: "sha384", ES384: "sha384",
                  PS512: "sha512", ES512: "sha512", EdDSA: "sha512",
                  "ML-DSA-44": "sha256" };

// Whether RFC 9700 mode is on in the realm — product mode implies it — which
// refuses every response type that returns an access token from the
// authorization endpoint (section 2.1.2). Read in setUp().
let strict = false;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function form(o) {
  log.debug("Entering form().");
  log.debug("Leaving form().");
  return new URLSearchParams(o).toString();
}

function absolute(location) {
  log.debug("Entering absolute().");
  log.debug("Leaving absolute().");
  return /^https?:\/\//i.test(String(location || ""))
    ? String(location) : base + String(location || "");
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
    // Not JSON — a page; the caller reads `raw`.
    body = null;
  }
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, body: body, raw: raw,
           location: r.headers.get("location") || "" };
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

// One browser, with a cookie jar.
// RP-Initiated Logout asks the person to confirm a sign-out that carries no
// hint for this session (#124): GET the sign-out, and where the answer is that
// page, submit its own form — what the person would press.
async function signOut(b, url) {
  log.debug("Entering signOut().");
  const first = await b.go("GET", url);
  if (!/name="confirm_for"/.test(first.text || "")) {
    log.debug("Leaving signOut(). No confirmation asked.");
    return first;
  }
  const fields = {};
  (first.text.match(/<input type="hidden"[^>]*>/g) || []).forEach(
    function (tag) {
      const name = /name="([^"]+)"/.exec(tag);
      const value = /value="([^"]*)"/.exec(tag);
      if (name) {
        fields[name[1]] = value ? value[1].replace(/&amp;/g, "&") : "";
      }
    });
  fields.confirm = "yes";
  log.debug("Leaving signOut(). Confirmed.");
  return b.go("POST", String(url).split("?")[0],
              new URLSearchParams(fields).toString());
}

// The cookies an `/authn-api` answer set, into a browser's jar (#571).
function keepCookies(b, answer) {
  log.debug("Entering keepCookies().");
  answer.headers.getSetCookie().forEach(function (one) {
    const pair = String(one).split(";")[0];
    const name = pair.split("=")[0];
    const value = pair.slice(name.length + 1);
    if (value === "") {
      delete b.jar[name];
    } else {
      b.jar[name] = value;
    }
  });
  if (typeof b.cookieHeader === "function") {
    b.cookie = b.cookieHeader();
  }
  log.debug("Leaving keepCookies().");
}

// A browser's jar as one Cookie header (#571).
function jarHeader(b) {
  log.debug("Entering jarHeader().");
  log.debug("Leaving jarHeader().");
  return Object.keys(b.jar).map(function (k) {
    return k + "=" + b.jar[k];
  }).join("; ");
}

function browser(name) {
  log.debug("Entering browser(). " + name);
  const jar = {};
  const self = {
    jar: jar,
    async go(method, path, body) {
      log.debug("Entering go(). " + method + " " + path);
      const headers = {};
      const cookie = Object.keys(jar).map(function (k) {
        return k + "=" + jar[k];
      }).join("; ");
      if (cookie) {
        headers.cookie = cookie;
      }
      if (body !== undefined) {
        headers["Content-Type"] = "application/x-www-form-urlencoded";
      }
      const r = await fetch(absolute(path), { method: method,
        redirect: "manual", headers: headers, body: body });
      const set = r.headers.getSetCookie ? r.headers.getSetCookie() : [];
      set.forEach(function (one) {
        const pair = String(one).split(";")[0];
        const at = pair.indexOf("=");
        if (at <= 0) {
          return;
        }
        const value = pair.slice(at + 1);
        if (value === "" || /Expires=Thu, 01 Jan 1970/i.test(String(one))) {
          delete jar[pair.slice(0, at)];
        } else {
          jar[pair.slice(0, at)] = value;
        }
      });
      const text = await r.text();
      log.debug("Leaving go(). status=" + r.status);
      return { status: r.status, location: r.headers.get("location") || "",
               text: text };
    }
  };
  log.debug("Leaving browser().");
  return self;
}

function decode(jwt) {
  log.debug("Entering decode().");
  const parts = String(jwt).split(".");
  log.debug("Leaving decode().");
  return { header: JSON.parse(Buffer.from(parts[0], "base64url")
                                .toString("utf8")),
           claims: JSON.parse(Buffer.from(parts[1], "base64url")
                                .toString("utf8")) };
}

function halfHash(value, hash) {
  log.debug("Entering halfHash().");
  const digest = nodeCrypto.createHash(hash).update(String(value), "ascii")
    .digest();
  log.debug("Leaving halfHash().");
  return digest.subarray(0, digest.length / 2).toString("base64url");
}

function pkce() {
  log.debug("Entering pkce().");
  const verifier = nodeCrypto.randomBytes(32).toString("base64url");
  log.debug("Leaving pkce().");
  return { verifier: verifier,
           challenge: nodeCrypto.createHash("sha256").update(verifier)
             .digest("base64url") };
}

// Where a redirect to REDIRECT put its parameters: `{ where, params }`, or
// null when it went anywhere else.
function atClient(r, redirect) {
  log.debug("Entering atClient().");
  const target = redirect || REDIRECT;
  if (!(r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) ||
      !urls.isAt(r.location, target)) {
    log.debug("Leaving atClient(). Not at the client.");
    return null;
  }
  const url = new URL(r.location);
  const fragment = url.hash ? new URLSearchParams(url.hash.slice(1)) : null;
  log.debug("Leaving atClient().");
  return fragment && Array.from(fragment.keys()).length
    ? { where: "fragment", params: fragment }
    : { where: "query", params: url.searchParams };
}

async function signIn(b, location, who) {
  log.debug("Entering signIn(). who=" + who);
  // THE SCREEN OVER `/authn-api` (#571), through the one helper; its
  // answer read as the form's POST was.
  const answer = await authnSignin.submit(base + R, location,
    { action: "login", username: who, password: PASSWORD },
    { cookie: jarHeader(b) });
  assert.ok(answer.view, "the sign-in screen: " + answer.status + " " +
            JSON.stringify(answer.errors));
  keepCookies(b, answer);
  const posted = await authnSignin.asFormAnswer(answer, function (m, u) {
    return b.go(m, u);
  });
  log.debug("Leaving signIn().");
  return posted;
}

// An authorization request; follows a sign-in when there is no session.
async function authorize(b, params, who) {
  log.debug("Entering authorize().");
  let r = await b.go("GET", R + "/oauth2/authorize?" + form(params));
  if ((r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) &&
      /\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(r.location) && who) {
    const signed = await signIn(b, r.location, who);
    r = await b.go("GET", signed.location);
  }
  log.debug("Leaving authorize(). " + r.status);
  return r;
}

function basicFor(client) {
  log.debug("Entering basicFor().");
  log.debug("Leaving basicFor().");
  return "Basic " + Buffer.from(encodeURIComponent(client.client_id) + ":" +
                                encodeURIComponent(client.client_secret))
    .toString("base64");
}

function token(client, body) {
  log.debug("Entering token().");
  log.debug("Leaving token().");
  return send(base + R + "/oauth2/token", { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded",
               Authorization: basicFor(client) },
    body: form(body) });
}

async function register(metadata) {
  log.debug("Entering register().");
  // `none` since #125 (Multiple Response Type Encoding Practices section 4),
  // registered because a registered list is enforced (#120).
  const types = ["code", "code id_token", "id_token", "none"].concat(strict ? []
    : ["id_token token", "code token", "code id_token token"]);
  const r = await postJson(base + R + "/oauth2/register", Object.assign({
    redirect_uris: [REDIRECT], token_endpoint_auth_method:
      "client_secret_basic",
    grant_types: ["authorization_code", "refresh_token"].concat(strict ? []
      : ["implicit"]),
    response_types: types
  }, metadata || {}));
  log.debug("Leaving register(). " + r.status);
  return r;
}

async function registered(metadata, scope) {
  log.debug("Entering registered().");
  const consented = String(scope || "openid profile email address phone");
  // THE SCOPES IT WILL ASK FOR, DECLARED IN ITS REGISTRATION (#2169): RFC
  // 7591's `scope` member is the declaration, and in product a client that
  // declares none is issued `openid` alone (#1589). The consented ones by
  // default; a caller asking for one it is not consented (`plain`'s
  // offline_access, section l) names the whole list in `metadata.scope`.
  const r = await register(Object.assign({ scope: consented },
                                         metadata || {}));
  assert.strictEqual(r.status, HttpStatus.CREATED, "a registration: " + r
    .status + " " +
                     r.raw.slice(0, 400));
  // One scope per grant: the register holds (client, scope) pairs.
  for (const one of consented.split(" ")) {
    await ok(realmApi + "/consent/grant-global-consent",
             { client: r.body.client_id, scope: one },
             "consented " + one + " for everybody on " + r.body.client_id);
  }
  log.debug("Leaving registered().");
  return r.body;
}

function codeRequest(client, extra) {
  log.debug("Entering codeRequest().");
  const p = pkce();
  const params = Object.assign({ response_type: "code",
    client_id: client.client_id, redirect_uri: REDIRECT,
    scope: "openid", state: "st-" + STAMP,
    nonce: "n-" + nodeCrypto.randomBytes(4).toString("hex"),
    code_challenge: p.challenge, code_challenge_method: "S256" },
    extra || {});
  log.debug("Leaving codeRequest().");
  return { params: params, verifier: p.verifier };
}

async function codeTokens(b, client, extra, who) {
  log.debug("Entering codeTokens().");
  const asked = codeRequest(client, extra);
  const r = await authorize(b, asked.params, who);
  const back = atClient(r);
  assert.ok(back && back.params.get("code"), "a code: " + r.status + " " +
            r.location + " " + r.text.slice(0, 300));
  const t = await token(client, { grant_type: "authorization_code",
    code: back.params.get("code"), redirect_uri: REDIRECT,
    code_verifier: asked.verifier });
  assert.strictEqual(t.status, HttpStatus.OK, "the tokens: " + t.raw.slice(0,
    400));
  log.debug("Leaving codeTokens().");
  return t.body;
}

async function setUp() {
  log.debug("Entering setUp().");
  log.info("=== 0. a throwaway realm " + REALM + " ===");
  await ok(base + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "OIDC Core " + STAMP },
    "created the realm");
  await ok(realmApi + "/config/set", { key: "oauth2.openRegistration",
                                       value: true },
           "opened dynamic registration in the realm");
  // EdDSA is in HASH_OF below, and since #1292 a realm signs with it only
  // with `keys.eddsaSigning` on (off by default, for the OpenID
  // conformance suite's sake).
  await ok(realmApi + "/config/set", { key: "keys.eddsaSigning",
                                       value: true },
           "turned EdDSA signing on in the realm");
  const mode = await send(base + R + "/oauth2/rfc9700");
  strict = !!(mode.body && mode.body.enabled);
  log.info("RFC 9700 mode in the realm: " + strict +
           (strict ? " — hybrid responses carry no access token here" : ""));
  for (const who of [ALICE, BOB]) {
    await ok(realmApi + "/users/create", {
      username: who, invent: false, credential: "password",
      password: ownPassword.temporaryFor(PASSWORD),
      attributes: { cn: "OIDC " + who, givenName: "OIDC", sn: who,
                    mail: who + "@oidccore.test",
                    telephoneNumber: "+12065550100",
                    street: "1 Test Street", l: "Testville",
                    postalCode: "98101", c: "US" } },
      "created " + who);
    // THE PASSWORD IS THE PERSON'S OWN (#2160): a typed one is temporary
    // in product, so they choose PASSWORD at the sign-in screen
    // (`own_password.js`; in development it is simply set).
    await ownPassword.ownPassword(base + R, who, PASSWORD,
      function (one, value) {
        return send(realmApi + "/users/set-password",
          { method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ user: one, password: value }) });
      });
  }
  log.debug("Leaving setUp().");
}

// =========================================================================
// q. D12 (#444): tests/client_response_attributes.js over the wire.
// =========================================================================
async function codeCount(code) {
  log.debug("Entering codeCount(). " + code);
  let n = 0;
  const r = await send(realmApi + "/audit?per=500&code=" +
                       encodeURIComponent(code));
  n = Number((r.body && r.body.matched) || 0);
  log.debug("Leaving codeCount(). " + n);
  return n;
}

async function codesSettle(code, atLeast) {
  log.debug("Entering codesSettle(). " + code);
  let n = await codeCount(code);
  for (let i = 0; i < 20 && n < atLeast; i += 1) {
    await new Promise(function (resolve) { setTimeout(resolve, 150); });
    n = await codeCount(code);
  }
  log.debug("Leaving codesSettle(). " + n);
  return n;
}

async function fieldsOf(id) {
  log.debug("Entering fieldsOf(). " + id);
  const r = await send(realmApi + "/applications?application=" +
                       encodeURIComponent(id));
  assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
  log.debug("Leaving fieldsOf().");
  return r.body.fields || {};
}

function one(value) {
  log.debug("Entering one().");
  log.debug("Leaving one().");
  return value === undefined ? undefined : [].concat(value)[0];
}

async function responseAttributes() {
  log.debug("Entering responseAttributes().");
  log.info("=== q. the response members as attributes (#290) ===");
  const rows = ((await send(realmApi + "/applications/new")).body || {})
    .fields || [];
  const rowOf = function (name) {
    return rows.filter(function (row) {
      return row.attribute === name;
    })[0] || { choices: [] };
  };
  check("q1. the algorithms are offered as closed choices: no none for an " +
        "ID Token, none for UserInfo, no symmetric key wrap for JARM",
        function () {
    const idAlg = rowOf("oauthIdTokenSignedResponseAlg").choices || [];
    const uiAlg = rowOf("oauthUserinfoSignedResponseAlg").choices || [];
    const jarm = rowOf("oauthAuthorizationEncryptedResponseAlg").choices ||
                 [];
    assert.ok(idAlg.indexOf("ES256") >= 0 && idAlg.indexOf("none") < 0,
              JSON.stringify(idAlg));
    assert.ok(uiAlg.indexOf("none") >= 0, JSON.stringify(uiAlg));
    assert.ok(jarm.indexOf("RSA-OAEP-256") >= 0 &&
              jarm.indexOf("A128KW") < 0, JSON.stringify(jarm));
  });
  const ID = "q-console-" + STAMP.toLowerCase().slice(-8);
  const SECRET = "q-secret-" + STAMP + "-0123456789abcdef0123456789abcdef";
  await ok(realmApi + "/applications/create", { identifier: ID, name: ID,
    kind: "oauth2-client", protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: [ID], oauthClientSecret: SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_basic",
              oauthRedirectUri: [REDIRECT],
              oauthGrantType: ["authorization_code"],
              oauthResponseType: ["code"],
              oauthIdTokenSignedResponseAlg: "ES256",
              oauthAuthorizationSignedResponseAlg: "PS256",
              oauthDefaultAcrValues: "mfa 1",
              oauthDefaultMaxAge: "300" } },
    "created a client with usable response members");
  const made = await fieldsOf(ID);
  check("q2. a create with usable values stores them", function () {
    assert.strictEqual(one(made.oauthIdTokenSignedResponseAlg), "ES256");
    assert.strictEqual(one(made.oauthAuthorizationSignedResponseAlg),
                       "PS256");
    assert.strictEqual(one(made.oauthDefaultAcrValues), "mfa 1");
  });
  const before = await codeCount("STS-REG-0340");
  const cases = [
    ["oauthUserinfoEncryptedResponseAlg", "A128KW",
     "a symmetric UserInfo encryption"],
    ["oauthUserinfoEncryptedResponseEnc", "A256GCM",
     "a UserInfo enc with no alg on the entry"],
    ["oauthIdTokenEncryptedResponseEnc", "A256GCM",
     "an ID Token enc with no alg on the entry"],
    ["oauthAuthorizationSignedResponseAlg", "none",
     "an unsigned JARM response"],
    ["oauthDefaultMaxAge", "-5", "a negative max age"],
    ["oauthDefaultMaxAge", "soon", "a max age that is not a number"],
    ["oauthDefaultAcrValues", "mfa \"x", "a malformed acr value"]
  ];
  for (const c of cases) {
    const r = await postJson(realmApi + "/applications/set", {
      application: ID, attribute: c[0], value: c[1] });
    check("q3. a set of " + c[2] + " is refused 400, naming " + c[0],
          function () {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
      assert.ok((r.body.errors || []).join(" ").indexOf(c[0]) >= 0,
                r.raw.slice(0, 300));
    });
  }
  const grid = await postJson(realmApi + "/applications/update-fields", {
    application: ID, fields: { oauthUserinfoSignedResponseAlg: "NOPE256" } });
  check("q4. the field grid's update-fields refuses an unknown algorithm " +
        "the same way", function () {
    assert.strictEqual(grid.status, HttpStatus.BAD_REQUEST, grid.raw.slice(0,
      300));
    assert.ok(/oauthUserinfoSignedResponseAlg/.test(
      (grid.body.errors || []).join(" ")), grid.raw.slice(0, 300));
  });
  const counted = await codesSettle("STS-REG-0340", before + cases.length);
  check("q5. the grammar's refusals are recorded STS-REG-0340", function () {
    assert.ok(counted - before >= cases.length,
              "rows added: " + (counted - before));
  });
  const paired = await postJson(realmApi + "/applications/update-fields", {
    application: ID, fields: { oauthUserinfoSignedResponseAlg: "RS256",
      oauthUserinfoEncryptedResponseAlg: "RSA-OAEP-256" } });
  const enc = await postJson(realmApi + "/applications/set", {
    application: ID, attribute: "oauthUserinfoEncryptedResponseEnc",
    value: "A256GCM" });
  check("q6. an alg and then its enc are taken", function () {
    assert.strictEqual(paired.status, HttpStatus.OK, paired.raw.slice(0, 300));
    assert.strictEqual(enc.status, HttpStatus.OK, enc.raw.slice(0, 300));
  });
  const regBefore = await codeCount("STS-REG-0339");
  const symmetric = await register({
    userinfo_encrypted_response_alg: "A128KW" });
  const regAfter = await codesSettle("STS-REG-0339", regBefore + 1);
  check("q7. a registration naming a symmetric UserInfo encryption is " +
        "refused invalid_client_metadata, recorded STS-REG-0339",
        function () {
    assert.strictEqual(symmetric.status, HttpStatus.BAD_REQUEST, symmetric.raw
      .slice(0, 300));
    assert.strictEqual(symmetric.body.error, "invalid_client_metadata");
    assert.ok(regAfter - regBefore >= 1, "rows added: " +
              (regAfter - regBefore));
  });
  const reg = await register({ id_token_signed_response_alg: "ES384",
    userinfo_signed_response_alg: "PS256",
    authorization_signed_response_alg: "ES256",
    default_acr_values: ["mfa", "1"], default_max_age: 120 });
  assert.strictEqual(reg.status, HttpStatus.CREATED, "a registration: " +
                     reg.raw.slice(0, 300));
  const dcr = reg.body;
  const written = await fieldsOf(dcr.client_id);
  check("q8. a registration writes each member to its attribute, the acr " +
        "values in order in one value", function () {
    assert.strictEqual(one(written.oauthIdTokenSignedResponseAlg), "ES384",
                       JSON.stringify(written).slice(0, 600));
    assert.strictEqual(one(written.oauthUserinfoSignedResponseAlg), "PS256");
    assert.strictEqual(one(written.oauthAuthorizationSignedResponseAlg),
                       "ES256");
    assert.strictEqual(one(written.oauthDefaultAcrValues), "mfa 1");
    assert.strictEqual(one(written.oauthDefaultMaxAge), "120");
  });
  await ok(realmApi + "/applications/add", { application: dcr.client_id,
    attribute: "appAllowedProtocol", value: "oidc" },
    "declared the registered client for OpenID Connect");
  await ok(realmApi + "/applications/set", { application: dcr.client_id,
    attribute: "oauthIdTokenSignedResponseAlg", value: "PS384" },
    "an operator changed the registered client's algorithm");
  const managed = { Authorization: "Bearer " +
                    dcr.registration_access_token };
  const read = await send(dcr.registration_client_uri,
                          { headers: managed });
  check("q9. the RFC 7592 read hands them back from the attributes, the " +
        "operator's edit included", function () {
    assert.strictEqual(read.status, HttpStatus.OK, read.raw.slice(0, 300));
    assert.strictEqual(read.body.id_token_signed_response_alg, "PS384");
    assert.deepStrictEqual(read.body.default_acr_values, ["mfa", "1"]);
    assert.strictEqual(read.body.default_max_age, 120);
  });
  const put = await send(dcr.registration_client_uri, { method: "PUT",
    headers: Object.assign({ "Content-Type": "application/json" }, managed),
    body: JSON.stringify({ client_id: dcr.client_id,
      client_name: read.body.client_name, redirect_uris: [REDIRECT],
      grant_types: ["authorization_code"], response_types: ["code"],
      token_endpoint_auth_method: "client_secret_basic",
      id_token_signed_response_alg: "ES256" }) });
  const cleared = await fieldsOf(dcr.client_id);
  check("q10. an RFC 7592 update that leaves a member out clears it",
        function () {
    assert.strictEqual(put.status, HttpStatus.OK, put.raw.slice(0, 300));
    assert.strictEqual(one(cleared.oauthIdTokenSignedResponseAlg), "ES256");
    assert.strictEqual(cleared.oauthUserinfoSignedResponseAlg, undefined);
    assert.strictEqual(cleared.oauthAuthorizationSignedResponseAlg,
                       undefined);
    assert.strictEqual(cleared.oauthDefaultAcrValues, undefined);
    assert.strictEqual(cleared.oauthDefaultMaxAge, undefined);
    assert.strictEqual(put.body.default_max_age, undefined);
  });
  await ok(realmApi + "/consent/grant-global-consent", { client: ID,
    scope: "openid" }, "consented openid for " + ID);
  const b = browser("q");
  const asked = codeRequest({ client_id: ID }, { response_mode: "jwt" });
  const r = await authorize(b, asked.params, ALICE);
  const back = atClient(r);
  const response = back && back.params.get("response");
  check("q11. the console-set JARM algorithm signs the response: PS256",
        function () {
    assert.ok(response, r.status + " " + r.location);
    assert.strictEqual(decode(response).header.alg, "PS256");
  });
  log.debug("Leaving responseAttributes().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving OIDC Core at " + base + R);
  await setUp();

  log.info("=== a. discovery ===");
  let r = await send(base + R + "/.well-known/openid-configuration");
  check("the provider publishes pairwise, the four prompt values, display " +
        "values, the address and phone scopes and their claims", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 200));
    assert.deepStrictEqual(r.body.subject_types_supported.slice().sort(),
                           ["ephemeral", "pairwise", "public"]);
    ["none", "login", "consent", "select_account"].forEach(function (one) {
      assert.ok(r.body.prompt_values_supported.indexOf(one) >= 0, one);
    });
    assert.ok(Array.isArray(r.body.display_values_supported));
    ["address", "phone"].forEach(function (one) {
      assert.ok(r.body.scopes_supported.indexOf(one) >= 0, one);
    });
    // And the Identity Assurance Claims Registration's (#128).
    ["address", "phone_number", "birthdate", "acr", "nationalities",
     "place_of_birth", "title", "msisdn", "birth_family_name"]
      .forEach(function (one) {
        assert.ok(r.body.claims_supported.indexOf(one) >= 0, one);
      });
  });
  const issuer = r.body.issuer;

  log.info("=== b. at_hash and c_hash with the ID Token's own hash ===");
  const alice = browser("alice");
  // offline_access declared and NOT consented: section l asks for it with
  // the screen off and nothing recorded, and OIDC Core 11 removes it.
  const plain = await registered({
    scope: "openid profile email address phone offline_access" });
  // The session, made on the first request.
  await codeTokens(alice, plain, {}, ALICE);
  for (const alg of Object.keys(HASH_OF)) {
    const client = await registered({ id_token_signed_response_alg: alg });
    const nonce = "n-" + nodeCrypto.randomBytes(4).toString("hex");
    r = await authorize(alice, { response_type: strict ? "code id_token"
      : "code id_token token", client_id: client.client_id,
      redirect_uri: REDIRECT, scope: "openid", nonce: nonce, state: "s" });
    const back = atClient(r);
    check("a hybrid response for an ID Token signed " + alg + " is in the " +
          "fragment and its c_hash" + (strict ? "" : " and at_hash") +
          " use " + HASH_OF[alg].toUpperCase(), function () {
      assert.ok(back && back.where === "fragment",
                r.status + " " + r.location);
      const idt = decode(back.params.get("id_token"));
      assert.strictEqual(idt.header.alg, alg);
      assert.strictEqual(idt.claims.c_hash,
                         halfHash(back.params.get("code"), HASH_OF[alg]));
      if (!strict) {
        assert.strictEqual(idt.claims.at_hash,
                           halfHash(back.params.get("access_token"),
                                    HASH_OF[alg]));
      }
      assert.strictEqual(idt.claims.nonce, nonce);
      assert.strictEqual(idt.claims.typ, undefined,
                         "an ID Token carries no typ claim");
    });
  }

  log.info("=== b2. the response algorithms on a client /admin-api made " +
           "(#290) ===");
  const made = { client_id: "oidccore-api-" + STAMP.toLowerCase()
                   .replace(/[^a-z0-9-]/g, ""),
                 client_secret: nodeCrypto.randomBytes(24).toString("hex") };
  await ok(realmApi + "/applications/create", { identifier: made.client_id,
    kind: "oauth2-client", name: made.client_id,
    protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: [made.client_id],
              oauthClientSecret: made.client_secret,
              oauthTokenEndpointAuthMethod: "client_secret_basic",
              oauthRedirectUri: [REDIRECT],
              oauthGrantType: ["authorization_code"],
              oauthResponseType: ["code"],
              oauthAllowedScope: ["openid"],
              oauthIdTokenSignedResponseAlg: "ES256",
              oauthUserinfoSignedResponseAlg: "ES256" } },
    "created a client with an ES256 ID Token and UserInfo response");
  await ok(realmApi + "/consent/grant-global-consent",
           { client: made.client_id, scope: "openid" },
           "consented openid for everybody on " + made.client_id);
  const madeTokens = await codeTokens(alice, made, {}, ALICE);
  check("AN ID TOKEN FOR A CLIENT NO REGISTRATION MADE IS SIGNED WITH ITS " +
        "oauthIdTokenSignedResponseAlg (ES256)", function () {
    assert.strictEqual(decode(madeTokens.id_token).header.alg, "ES256",
                       JSON.stringify(decode(madeTokens.id_token).header));
  });
  r = await send(base + R + "/oauth2/userinfo",
                 { headers: { Authorization: "Bearer " +
                              madeTokens.access_token } });
  check("and its UserInfo response is a JWT signed with its " +
        "oauthUserinfoSignedResponseAlg (ES256)", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
    const signed = decode(r.raw.trim());
    assert.strictEqual(signed.header.alg, "ES256",
                       JSON.stringify(signed.header));
    assert.strictEqual(signed.claims.aud, made.client_id,
                       JSON.stringify(signed.claims));
  });
  r = await postJson(realmApi + "/applications/set", {
    application: made.client_id, attribute: "oauthIdTokenSignedResponseAlg",
    value: "none" });
  check("an unsigned ID Token is refused at the write, as a registration " +
        "refuses it, naming the attribute", function () {
    assert.ok(r.status !== HttpStatus.OK || (r.body && r.body.ok === false),
              r.status + " " + r.raw.slice(0, 300));
    assert.ok(/oauthIdTokenSignedResponseAlg/.test(r.raw),
              r.raw.slice(0, 300));
  });

  log.info("=== c. errors where the response would have gone ===");
  r = await authorize(alice, { response_type: "code id_token",
    client_id: plain.client_id, redirect_uri: REDIRECT, scope: "openid",
    nonce: "n", state: "s", prompt: "none login" });
  let back = atClient(r);
  check("A HYBRID REQUEST'S ERROR IS IN THE FRAGMENT, and prompt=none with " +
        "another value is invalid_request (OIDC Core 3.1.2.1, 3.3.2.6)",
        function () {
    assert.ok(back && back.where === "fragment", r.status + " " + r.location);
    assert.strictEqual(back.params.get("error"), "invalid_request");
  });
  r = await authorize(alice, codeRequest(plain, { prompt: "none login" })
    .params);
  back = atClient(r);
  check("the same refusal for response_type=code is in the query",
        function () {
    assert.ok(back && back.where === "query", r.status + " " + r.location);
    assert.strictEqual(back.params.get("error"), "invalid_request");
  });

  log.info("=== d. POST at the authorization endpoint ===");
  const posted = codeRequest(plain);
  r = await alice.go("POST", R + "/oauth2/authorize", form(posted.params));
  back = atClient(r);
  check("POST /oauth2/authorize with a form-serialized request is answered " +
        "like a GET (OIDC Core 3.1.2.1)", function () {
    assert.ok(back && back.params.get("code"), r.status + " " + r.location);
  });

  log.info("=== e. the request rules ===");
  r = await authorize(alice, { response_type: "id_token",
    client_id: plain.client_id, redirect_uri: REDIRECT, scope: "profile",
    nonce: "n", state: "s" });
  back = atClient(r);
  check("an ID Token without the openid scope is refused invalid_scope, in " +
        "the fragment", function () {
    assert.ok(back && back.where === "fragment", r.status + " " + r.location);
    assert.strictEqual(back.params.get("error"), "invalid_scope");
  });
  r = await authorize(alice, { response_type: "id_token",
    client_id: plain.client_id, redirect_uri: REDIRECT, scope: "openid",
    state: "s" });
  back = atClient(r);
  check("THE IMPLICIT FLOW WITHOUT A NONCE IS REFUSED in every mode " +
        "(OIDC Core 3.2.2.1)", function () {
    assert.ok(back && back.params.get("error") === "invalid_request",
              r.status + " " + r.location);
  });
  r = await authorize(alice, { response_type: "code id_token",
    client_id: plain.client_id, redirect_uri: REDIRECT, scope: "openid",
    state: "s" });
  back = atClient(r);
  check("AND SO IS THE HYBRID code id_token WITHOUT ONE (OIDC Core 3.3.2.1: " +
        "nonce is REQUIRED when an ID Token comes back from the " +
        "authorization endpoint; #187, the conformance suite's hybrid plan)",
        function () {
    assert.ok(back && back.where === "fragment" &&
              back.params.get("error") === "invalid_request",
              r.status + " " + r.location);
  });

  log.info("=== f. id_token_hint and select_account ===");
  const own = await codeTokens(alice, plain, {}, ALICE);
  r = await authorize(alice, codeRequest(plain, { prompt: "none",
    id_token_hint: own.id_token }).params);
  check("prompt=none with the signed-in person's own id_token_hint is " +
        "answered with a code", function () {
    back = atClient(r);
    assert.ok(back && back.params.get("code"), r.status + " " + r.location);
  });
  const bob = browser("bob");
  const bobs = await codeTokens(bob, plain, {}, BOB);
  r = await authorize(alice, codeRequest(plain, { prompt: "none",
    id_token_hint: bobs.id_token }).params);
  back = atClient(r);
  check("ANOTHER PERSON'S id_token_hint UNDER prompt=none IS login_required " +
        "(OIDC Core 3.1.2.1)", function () {
    assert.ok(back && back.params.get("error") === "login_required",
              r.status + " " + r.location);
  });
  const forged = own.id_token.split(".").slice(0, 2).join(".") + ".AAAA";
  r = await authorize(alice, codeRequest(plain, { id_token_hint: forged })
    .params);
  back = atClient(r);
  check("an id_token_hint that does not verify is invalid_request",
        function () {
    assert.ok(back && back.params.get("error") === "invalid_request",
              r.status + " " + r.location);
  });
  r = await alice.go("GET", R + "/oauth2/authorize?" +
                     form(codeRequest(plain, { prompt: "select_account" })
                       .params));
  // The account picker since #561 (`/authn/accounts`), where a browser
  // holding an account set chooses among its accounts or signs in another;
  // the sign-in screen where the browser has none.
  check("prompt=select_account sends a signed-in person to choose the " +
        "account: the account picker, or the sign-in screen", function () {
    assert.ok((r.status === HttpStatus.FOUND || r
      .status === HttpStatus.SEE_OTHER) &&
              /\/authn\/(login|accounts)(?:\?app=[^#]*)?[?#]authn=/.test(r.location),
              r.status + " " + r.location);
  });

  log.info("=== g. section 5.4 ===");
  const scoped = await codeTokens(alice, plain,
    { scope: "openid profile email address phone" });
  const scopedIdt = decode(scoped.id_token).claims;
  check("A CODE-FLOW ID TOKEN CARRIES NO PROFILE CLAIMS — they are " +
        "UserInfo's " +
        "(section 5.4)", function () {
    assert.strictEqual(scopedIdt.email, undefined, JSON.stringify(scopedIdt));
    assert.strictEqual(scopedIdt.name, undefined, JSON.stringify(scopedIdt));
  });
  r = await send(base + R + "/oauth2/userinfo",
                 { headers: { Authorization: "Bearer " +
                              scoped.access_token } });
  check("UserInfo answers profile, email, address and phone, with the ID " +
        "Token's sub", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
    assert.strictEqual(r.body.sub, scopedIdt.sub);
    // An address, not a particular one: development answers the address it
    // invents for everybody, product the entry's `mail`.
    assert.ok(/@/.test(String(r.body.email || "")), r.body.email);
    assert.strictEqual(r.body.phone_number, "+12065550100");
    assert.ok(r.body.address && r.body.address.locality === "Testville",
              JSON.stringify(r.body.address));
  });
  r = await authorize(alice, { response_type: "id_token",
    client_id: plain.client_id, redirect_uri: REDIRECT,
    scope: "openid email", nonce: "n-" + STAMP, state: "s" });
  back = atClient(r);
  check("while response_type=id_token, which issues no access token, puts " +
        "the scope claims in the ID Token", function () {
    assert.ok(back && back.params.get("id_token"),
              r.status + " " + r.location);
    const idt = decode(back.params.get("id_token")).claims;
    assert.ok(/@/.test(String(idt.email || "")), JSON.stringify(idt));
  });

  log.info("=== h. UserInfo's form-body access token ===");
  r = await send(base + R + "/oauth2/userinfo", { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({ access_token: scoped.access_token }) });
  check("an access token in a form body is accepted (RFC 6750 2.2)",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
    assert.strictEqual(r.body.sub, scopedIdt.sub);
  });
  r = await send(base + R + "/oauth2/userinfo", { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded",
               Authorization: "Bearer " + scoped.access_token },
    body: form({ access_token: scoped.access_token }) });
  check("and one in the header AND the body is refused", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
  });

  log.info("=== i. the code's bindings, and exact redirect matching ===");
  const other = await registered({});
  let asked = codeRequest(plain);
  r = await authorize(alice, asked.params);
  back = atClient(r);
  let t = await token(other, { grant_type: "authorization_code",
    code: back.params.get("code"), redirect_uri: REDIRECT,
    code_verifier: asked.verifier });
  check("A CODE REDEEMED BY ANOTHER CLIENT IS invalid_grant, in every mode",
        function () {
    assert.strictEqual(t.status, HttpStatus.BAD_REQUEST, t.raw.slice(0, 300));
    assert.strictEqual(t.body.error, "invalid_grant");
  });
  t = await token(plain, { grant_type: "authorization_code",
    code: back.params.get("code"), code_verifier: asked.verifier });
  check("and one redeemed without its redirect_uri is invalid_grant",
        function () {
    assert.strictEqual(t.status, HttpStatus.BAD_REQUEST, t.raw.slice(0, 300));
    assert.strictEqual(t.body.error, "invalid_grant");
  });
  r = await alice.go("GET", R + "/oauth2/authorize?" + form(
    codeRequest(plain, { redirect_uri: REDIRECT + "/elsewhere" }).params));
  check("A REGISTERED CLIENT'S redirect_uri IS MATCHED EXACTLY in every " +
        "mode, and a mismatch is answered here, never redirected",
        function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.status + " " + r
      .location);
  });

  log.info("=== j. token_endpoint_auth_signing_alg ===");
  const pinned = await registered({
    token_endpoint_auth_method: "client_secret_jwt",
    token_endpoint_auth_signing_alg: "HS512" });
  const assertion = function (alg) {
    log.debug("Entering assertion().");
    const head = Buffer.from(JSON.stringify({ alg: alg, typ: "JWT" }))
      .toString("base64url");
    const now = Math.floor(Date.now() / 1000);
    const body = Buffer.from(JSON.stringify({ iss: pinned.client_id,
      sub: pinned.client_id, aud: issuer + "/oauth2/token",
      jti: nodeCrypto.randomBytes(8).toString("hex"), iat: now,
      exp: now + 60 })).toString("base64url");
    const mac = nodeCrypto.createHmac(alg === "HS512" ? "sha512" : "sha256",
      pinned.client_secret).update(head + "." + body).digest("base64url");
    log.debug("Leaving assertion().");
    return head + "." + body + "." + mac;
  };
  asked = codeRequest(pinned);
  r = await authorize(alice, asked.params);
  back = atClient(r);
  t = await send(base + R + "/oauth2/token", { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({ grant_type: "authorization_code",
      code: back.params.get("code"), redirect_uri: REDIRECT,
      code_verifier: asked.verifier, client_id: pinned.client_id,
      client_assertion_type:
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: assertion("HS256") }) });
  check("AN ASSERTION NOT SIGNED WITH THE REGISTERED " +
        "token_endpoint_auth_signing_alg IS invalid_client (OIDC Core 9)",
        function () {
    assert.strictEqual(t.status, HttpStatus.UNAUTHORIZED, t.raw.slice(0, 300));
    assert.strictEqual(t.body.error, "invalid_client");
  });

  log.info("=== k. pairwise subjects ===");
  const pairwiseA = await registered({ subject_type: "pairwise" });
  const pairwiseB = await registered({ subject_type: "pairwise",
                                       redirect_uris: [REDIRECT2] });
  const publicSub = decode(own.id_token).claims.sub;
  const pa = await codeTokens(alice, pairwiseA);
  const paSub = decode(pa.id_token).claims.sub;
  asked = codeRequest(pairwiseB, { redirect_uri: REDIRECT2 });
  r = await authorize(alice, asked.params);
  back = atClient(r, REDIRECT2);
  t = await token(pairwiseB, { grant_type: "authorization_code",
    code: back.params.get("code"), redirect_uri: REDIRECT2,
    code_verifier: asked.verifier });
  const pbSub = decode(t.body.id_token).claims.sub;
  r = await send(base + R + "/oauth2/userinfo",
                 { headers: { Authorization: "Bearer " + pa.access_token } });
  check("A PAIRWISE CLIENT IS GIVEN A sub OF ITS OWN, another sector a " +
        "different one, and UserInfo names the same sub as its ID Token " +
        "(OIDC Core 8)", function () {
    assert.ok(paSub && paSub !== publicSub, paSub + " vs " + publicSub);
    assert.ok(pbSub && pbSub !== paSub && pbSub !== publicSub, pbSub);
    assert.strictEqual(r.body.sub, paSub);
  });
  r = await register({ subject_type: "pairwise",
                       redirect_uris: [REDIRECT, REDIRECT2] });
  check("a pairwise registration whose redirect URIs span two hosts with no " +
        "sector_identifier_uri is refused", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
    assert.strictEqual(r.body.error, "invalid_client_metadata");
  });
  r = await register({ subject_type: "pairwise",
    sector_identifier_uri: "https://sector.invalid/uris.json" });
  check("and one whose sector_identifier_uri cannot be fetched is refused " +
        "(section 8.1: the OP MUST validate it)", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
    assert.ok(/sector_identifier_uri/.test(r.body.error_description),
              r.raw.slice(0, 300));
  });

  log.info("=== l. offline_access ===");
  // With the consent screen on, asking for offline_access DRAWS it, and
  // agreeing records the consent section 11 accepts in place of
  // prompt=consent. The case section 11 removes the scope in is the one with
  // nothing to show that anybody agreed: the screen off and no prompt=consent.
  await ok(realmApi + "/config/set", { key: "oauth2.consentRequired",
                                       value: false },
           "turned the consent screen off in the realm");
  const stripped = await codeTokens(alice, plain,
    { scope: "openid offline_access" });
  check("offline_access with neither prompt=consent nor a recorded consent " +
        "is not granted (OIDC Core 11)", function () {
    assert.ok(String(stripped.scope || "").split(" ")
      .indexOf("offline_access") < 0, stripped.scope);
    assert.ok(stripped.refresh_token, "a refresh token is still issued");
  });
  await ok(realmApi + "/config/set", { key: "oauth2.consentRequired",
                                       value: true },
           "turned the consent screen back on");
  const offlineClient = await registered({}, "openid offline_access");
  const offline = await codeTokens(alice, offlineClient,
    { scope: "openid offline_access" });
  check("while a recorded consent to it grants it", function () {
    assert.ok(String(offline.scope || "").split(" ")
      .indexOf("offline_access") >= 0, offline.scope);
  });
  const online = await codeTokens(alice, plain, { scope: "openid" });
  t = await token(plain, { grant_type: "refresh_token",
                           refresh_token: online.refresh_token });
  check("an online refresh token works while the session lasts",
        function () {
    assert.strictEqual(t.status, HttpStatus.OK, t.raw.slice(0, 300));
  });
  const onlineAgain = t.body.refresh_token || online.refresh_token;
  // RP-Initiated Logout's end_session_endpoint: the session ends. (The
  // global `/logout` would disown every token the person holds, offline ones
  // included, which is a different promise.)
  const out = await signOut(alice, R + "/oauth2/logout");
  assert.ok(out.status < HttpStatus.INTERNAL_SERVER_ERROR, "sign-out: " + out
    .status);
  t = await token(plain, { grant_type: "refresh_token",
                           refresh_token: onlineAgain });
  check("AND IS REFUSED ONCE THE PERSON HAS SIGNED OUT — it was granted " +
        "without offline_access", function () {
    assert.strictEqual(t.status, HttpStatus.BAD_REQUEST, t.raw.slice(0, 300));
    assert.strictEqual(t.body.error, "invalid_grant");
  });
  t = await token(offlineClient, { grant_type: "refresh_token",
                                   refresh_token: offline.refresh_token });
  check("while the offline one outlives the session", function () {
    assert.strictEqual(t.status, HttpStatus.OK, t.raw.slice(0, 300));
  });

  log.info("=== m. an essential acr claims request ===");
  const carol = browser("carol");
  await codeTokens(carol, plain, {}, BOB);
  r = await authorize(carol, codeRequest(plain, { prompt: "none",
    claims: JSON.stringify({ id_token: { acr: { essential: true,
      values: ["urn:example:oidccore:unmeetable"] } } }) }).params);
  back = atClient(r);
  check("AN ESSENTIAL acr THE SESSION CANNOT MEET IS A REFUSAL, not a " +
        "hint (section 5.5.1.1)", function () {
    assert.ok(back && ["login_required", "unmet_authentication_requirements"]
      .indexOf(back.params.get("error")) >= 0, r.status + " " + r.location);
  });

  log.info("=== n. response_type=none and an explicit query (#125) ===");
  // Signed in again: section l signed alice out.
  r = await authorize(alice, { response_type: "none",
    client_id: plain.client_id, redirect_uri: REDIRECT, scope: "openid",
    state: "s-none" }, ALICE);
  back = atClient(r);
  check("response_type=none issues nothing: state and iss alone, in the " +
        "query (section 4)", function () {
    assert.ok(back && back.where === "query", r.status + " " + r.location);
    assert.strictEqual(back.params.get("state"), "s-none");
    assert.ok(back.params.get("iss"), r.location);
    ["code", "access_token", "id_token", "error"].forEach(function (one) {
      assert.strictEqual(back.params.get(one), null, one + " in " +
                         r.location);
    });
  });
  r = await authorize(alice, { response_type: "none code",
    client_id: plain.client_id, redirect_uri: REDIRECT, scope: "openid",
    state: "s" });
  back = atClient(r);
  check("none combined with another type is unsupported_response_type",
        function () {
    assert.ok(back, r.status + " " + r.location);
    assert.strictEqual(back.params.get("error"), "unsupported_response_type");
  });
  r = await authorize(alice, { response_type: "id_token",
    response_mode: "query", client_id: plain.client_id,
    redirect_uri: REDIRECT, scope: "openid", nonce: "n", state: "s" });
  back = atClient(r);
  check("response_mode=query for an ID Token is REFUSED, and the refusal " +
        "is in the fragment (section 2.1's MUST NOT)", function () {
    assert.ok(back && back.where === "fragment", r.status + " " + r.location);
    assert.strictEqual(back.params.get("error"), "invalid_request");
  });

  log.info("=== o. form_post, a successful code response (#126) ===");
  const formPost = codeRequest(plain, { response_mode: "form_post" });
  r = await authorize(alice, formPost.params, ALICE);
  const hidden = function (name) {
    const m = new RegExp('name="' + name + '" value="([^"]*)"').exec(r.text);
    return m ? m[1].replace(/&amp;/g, "&") : null;
  };
  check("response_mode=form_post answers a form POSTing code, state and iss " +
        "to the redirect URI, with a real button (Form Post Response Mode " +
        "section 2)", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.status + " " + r.location);
    assert.ok(new RegExp('<form[^>]+method="post"[^>]+action="' +
      REDIRECT.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + '"').test(r.text),
      r.text.slice(0, 400));
    assert.ok(hidden("code"), "no code field");
    assert.strictEqual(hidden("state"), formPost.params.state);
    assert.ok(hidden("iss"), "no iss field");
    assert.ok(/type="submit"/.test(r.text), "no button");
  });

  log.info("=== p. verified_claims (#127) ===");
  await ok(realmApi + "/config/set", { key: "oauth2.idaTrustFrameworks",
                                       value: "urn:example:oidccore,eidas" },
           "configured the realm's trust frameworks");
  r = await send(base + R + "/.well-known/openid-configuration");
  check("discovery publishes Identity Assurance's section 7 members",
        function () {
    assert.strictEqual(r.body.verified_claims_supported, true);
    assert.ok(r.body.trust_frameworks_supported.indexOf("eidas") >= 0,
              JSON.stringify(r.body.trust_frameworks_supported));
    assert.deepStrictEqual(r.body.evidence_supported.slice(0).sort(),
      ["document", "electronic_record", "electronic_signature", "vouch"]);
    assert.ok(r.body.documents_supported.indexOf("passport") >= 0);
    assert.ok(r.body.claims_supported.indexOf("verified_claims") >= 0);
    assert.ok(r.body.claims_in_verified_claims_supported
      .indexOf("given_name") >= 0);
  });
  const refusedRecord = await postJson(realmApi +
    "/users/record-verification", { user: ALICE,
      verification: { trust_framework: "eidas", evidence: [
        { type: "document", document_details: { type: "library" } }] },
      claims: ["given_name"] });
  check("a verification with a document type outside the vocabulary is " +
        "refused", function () {
    assert.strictEqual(refusedRecord.status, HttpStatus.BAD_REQUEST,
                       refusedRecord.raw);
  });
  const recorded = await ok(realmApi + "/users/record-verification", {
    user: ALICE,
    verification: { trust_framework: "eidas", assurance_level: "high",
      evidence: [{ type: "document",
        check_details: [{ check_method: "vpip" }],
        document_details: { type: "passport", document_number: "P1" } }] },
    claims: ["given_name", "family_name"] }, "recorded a verification");
  r = await send(realmApi + "/users/verifications?user=" +
                 encodeURIComponent(ALICE));
  check("the verification is recorded with the entry's values, and listed",
        function () {
    assert.strictEqual(recorded.verification.claims.given_name, "OIDC");
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
    assert.ok(r.body.verifications.some(function (one) {
      return one.id === recorded.verification.id;
    }), r.raw.slice(0, 400));
  });
  const dave = browser("dave");
  const verified = await codeTokens(dave, plain, { claims: JSON.stringify({
    userinfo: { verified_claims: {
      verification: { trust_framework: { value: "eidas" },
        evidence: [{ type: { value: "document" },
                     document_details: { type: null } }] },
      claims: { given_name: null, family_name: null,
                birthdate: { purpose: "To check your age" } } } },
    id_token: { verified_claims: {
      verification: { trust_framework: { value: "de_aml" } },
      claims: { given_name: null } } } }) }, ALICE);
  r = await send(base + R + "/oauth2/userinfo",
                 { headers: { Authorization: "Bearer " +
                              verified.access_token } });
  check("UserInfo answers verified_claims from the eIDAS passport check, " +
        "with only the members asked for", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
    const vc = r.body.verified_claims;
    assert.ok(vc && !Array.isArray(vc), r.raw.slice(0, 400));
    assert.strictEqual(vc.verification.trust_framework, "eidas");
    assert.strictEqual(vc.verification.assurance_level, undefined);
    assert.strictEqual(vc.verification.evidence[0].type, "document");
    assert.strictEqual(vc.verification.evidence[0].document_details.type,
                       "passport");
    assert.strictEqual(
      vc.verification.evidence[0].document_details.document_number,
      undefined);
    assert.strictEqual(vc.claims.given_name, "OIDC");
    assert.strictEqual(vc.claims.family_name, ALICE);
    assert.strictEqual(vc.claims.birthdate, undefined);
  });
  check("an ID Token asking for a framework nothing was verified under " +
        "carries no verified_claims (section 6)", function () {
    assert.strictEqual(decode(verified.id_token).claims.verified_claims,
                       undefined);
  });
  r = await authorize(dave, codeRequest(plain, { claims: JSON.stringify({
    userinfo: { verified_claims: { claims: { given_name: null } } } })
  }).params);
  back = atClient(r);
  check("a verified_claims request with no verification is invalid_request",
        function () {
    assert.ok(back, r.status + " " + r.location);
    assert.strictEqual(back.params.get("error"), "invalid_request");
  });

  await responseAttributes();

  assert.ok(checks >= 62, "only " + checks + " checks ran; a section has " +
                                             "stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_oidc_core")
  .description("OpenID Connect Core over the wire (#118): the ID Token's " +
    "hashes by alg, error encoding, POST, the request rules, id_token_hint, " +
    "section 5.4, the code's bindings, pairwise subjects and offline_access.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

// REMOVAL IS OPT-IN: with STS_TEST_REMOVE_REALMS=1 (a private probe) the
// realm this run made is removed at the end, pass or fail. A suite run
// leaves it standing (tests/CLAUDE.md, *No job removes a realm*).
async function removeRealms() {
  log.debug("Entering removeRealms().");
  if (process.env.STS_TEST_REMOVE_REALMS !== "1") {
    log.debug("Leaving removeRealms(). Not asked to.");
    return;
  }
  const r = await postJson(base + "/admin-api/realms/remove", { id: REALM });
  log.info("removed the realm " + REALM + " (" + r.status + ")");
  log.debug("Leaving removeRealms().");
}

test().then(function () {
  return removeRealms();
}, async function (e) {
  log.debug("Caught in test(): " + ((e && e.message) || e));
  await removeRealms().catch(function (f) {
    log.debug("Caught in removeRealms(): " + ((f && f.message) || f));
  });
  log.error(e.stack || e.message);
  process.exit(1);
}).catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
