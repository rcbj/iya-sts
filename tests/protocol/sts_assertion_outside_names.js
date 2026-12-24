// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_assertion_outside_names.js
//
// ===========================================================================
// WHO A DECLARED ISSUER'S ASSERTION NAMES, when its subject is an address,
// over the wire, in a product realm of this job's own.
//
// An issuer names a person of this realm by their name, or by that name at
// the realm's own domain. `<name>@partner.example` is somebody at the
// partner, and is nobody here even where the realm holds `<name>`:
//
//   J. the JWT bearer grant (RFC 7523);
//   S. the SAML 2.0 bearer grant (RFC 7522);
//   X. a token exchange (RFC 8693) of the same assertion;
//   U. a UMA claim_token.
//
// Each door is asked them all, so a refusal is the name's and not the
// door's.
//
// OWNED HERE (local: true). Its realm is left standing unless
// STS_TEST_REMOVE_REALMS=1.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const saml = require("./saml_xmldsig.js");
const portalSignin = require("./portal_signin.js");
const K = require("./oauth_wire_kit.js").kit("sts_assertion_outside_names");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const SAML_GRANT = "urn:ietf:params:oauth:grant-type:saml2-bearer";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const UMA_GRANT = "urn:ietf:params:oauth:grant-type:uma-ticket";
const JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt";
const ID_TOKEN = "http://openid.net/specs/openid-connect-core-1_0.html" +
  "#IDToken";
const JWT_ISS = "https://aon-jwt.example/" + K.STAMP;
const SAML_ISS = "https://aon-saml.example/" + K.STAMP;
const CLIENT = "aon-client-" + K.STAMP;
const RS = "aon-rs-" + K.STAMP;
const PERSON = "aon-ada-" + K.STAMP;
const OWNER = "aon-olive-" + K.STAMP;
const PASSWORD = "Aon-" + K.rand(12) + "-Aa1!";
const SECRETS = {};
const KEYS = {};
let realm = null;
let photo = "";
let pat = "";
let subject = "";

function api(path) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return K.rb(realm) + "/admin-api" + path;
}

function tokenUrl() {
  log.debug("Entering tokenUrl().");
  log.debug("Leaving tokenUrl().");
  return K.rb(realm) + "/oauth2/token";
}

function as(id, form) {
  log.debug("Entering as(). " + id);
  log.debug("Leaving as().");
  return K.send(tokenUrl(), { headers: {
    Authorization: K.basic(id, SECRETS[id]) }, form: form });
}

function jwtFor(name, audience) {
  log.debug("Entering jwtFor(). " + name);
  const at = Math.floor(Date.now() / 1000);
  const part = function (o) {
    log.debug("Entering part().");
    log.debug("Leaving part().");
    return Buffer.from(JSON.stringify(o)).toString("base64url");
  };
  const input = part({ alg: "RS256", typ: "JWT", kid: "aon" }) + "." +
    part({ iss: JWT_ISS, sub: name, aud: audience, iat: at, exp: at + 120,
           jti: "aon-" + nodeCrypto.randomBytes(9).toString("hex") });
  log.debug("Leaving jwtFor().");
  return input + "." + nodeCrypto.sign("sha256", Buffer.from(input), KEYS.jwt)
    .toString("base64url");
}

function samlFor(name) {
  log.debug("Entering samlFor(). " + name);
  const doc = saml.buildAssertion({ issuer: SAML_ISS, subject: name,
                                    audience: tokenUrl(),
                                    recipient: tokenUrl() });
  log.debug("Leaving samlFor().");
  return saml.b64u(saml.sign(doc, KEYS.saml.key, KEYS.saml.cert, {}));
}

async function setUp() {
  log.debug("Entering setUp().");
  // The key pair is issued and read back in development, which product does
  // not allow; everything asked below is asked in product.
  realm = await K.realm("aon", "development");
  const pair = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
  KEYS.jwt = pair.privateKey;
  await K.set(realm, "uma.enabled", true);
  await K.person(realm, PERSON, PASSWORD);
  const jwk = Object.assign({ kid: "aon", use: "sig", alg: "RS256" },
                            pair.publicKey.export({ format: "jwk" }));
  for (const one of [
    [CLIENT, { oauthGrantType: [JWT_GRANT, SAML_GRANT, EXCHANGE, UMA_GRANT],
               oauthAssertionIssuer: [JWT_ISS],
               oauthAssertionJwks: JSON.stringify({ keys: [jwk] }),
               oauthSamlAssertionIssuer: [SAML_ISS] }],
    [RS, { oauthGrantType: ["client_credentials", "password"] }]]) {
    SECRETS[one[0]] = "aon-" + nodeCrypto.randomBytes(24)
      .toString("base64url");
    await K.app(realm, one[0], Object.assign({ oauthClientId: [one[0]],
      oauthClientSecret: SECRETS[one[0]],
      oauthTokenEndpointAuthMethod: "client_secret_basic" }, one[1]));
  }
  await K.ok(api("/pki/issue"), { identifier: CLIENT, purpose: "saml" },
             "issued the client an RFC 7522 key pair");
  const view = await K.send(api("/applications?application=" +
                                encodeURIComponent(CLIENT)));
  const revealed = await K.ok(api("/applications/reveal-secret"),
    { application: CLIENT, secret: "oauthSamlAssertionPrivateKey" },
    "revealed the RFC 7522 private key");
  KEYS.saml = { key: revealed.value,
    cert: (view.json.application || view.json).fields
      .oauthSamlAssertionCertificate };
  await umaSetUp();
  await K.set(realm, "global.mode", "product");
  const who = await K.send(api("/users?user=" + encodeURIComponent(PERSON)));
  subject = String(who.json.subject || "");
  assert.ok(/^urn:uuid:/.test(subject), K.shown(who));
  log.debug("Leaving setUp().");
}

// The three names at one door: `asks(name)` sends the request.
async function door(letter, what, asks, refused) {
  log.debug("Entering door(). " + letter);
  log.info("=== " + letter + ". " + what + " ===");
  const plain = await asks(PERSON);
  check(letter + "1. the person by their name", function () {
    assert.strictEqual(plain.status, HttpStatus.OK, K.shown(plain));
    assert.strictEqual(K.decode(plain.json.access_token).payload.sub, subject);
  });
  const own = await asks(PERSON + "@" + realm + ".example.net");
  check(letter + "2. the person by their name at the realm's own domain",
        function () {
    assert.strictEqual(own.status, HttpStatus.OK, K.shown(own));
    assert.strictEqual(K.decode(own.json.access_token).payload.sub, subject);
  });
  const other = await asks(PERSON + "@partner.example");
  check(letter + "3. the same name at another domain is nobody here",
        function () {
    assert.ok(!(other.json && other.json.access_token),
              "a token was issued: " + K.shown(other));
    refused(other);
  });
  const legacy = await asks("urn:sts:user:" + PERSON + "@partner.example");
  check(letter + "4. nor is it in the older form of a subject", function () {
    assert.ok(!(legacy.json && legacy.json.access_token),
              "a token was issued: " + K.shown(legacy));
    refused(legacy);
  });
  log.debug("Leaving door().");
}

function invalidGrant(r) {
  log.debug("Entering invalidGrant().");
  assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, K.shown(r));
  assert.strictEqual(r.json.error, "invalid_grant", K.shown(r));
  log.debug("Leaving invalidGrant().");
}

// A person's resource, shared with PERSON, while the password grant that gets
// the owner's token is still open (development).
async function umaSetUp() {
  log.debug("Entering umaSetUp().");
  await K.person(realm, OWNER, PASSWORD);
  await K.ok(api("/uma/enable-resource-server"), { application: RS },
             "made " + RS + " a resource server");
  let r = await as(RS, { grant_type: "password", username: OWNER,
    password: PASSWORD, scope: "uma_protection",
    resource: K.rb(realm) + "/uma" });
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  pat = r.json.access_token;
  r = await K.send(K.rb(realm) + "/uma/rreg", {
    headers: { Authorization: "Bearer " + pat },
    json: { name: "photo", resource_scopes: ["view"] } });
  assert.strictEqual(r.status, HttpStatus.CREATED, K.shown(r));
  photo = r.json._id;
  const portal = await portalSignin.signInToThePortal(K.rb(realm), OWNER,
    null, { password: PASSWORD });
  r = await portal.api("POST", "/account-api/shared", { action: "share",
    resource: photo, scope: ["view"], recipientKind: "person",
    recipient: PERSON });
  assert.strictEqual(r.status, HttpStatus.OK, JSON.stringify(r.json));
  log.debug("Leaving umaSetUp().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  await door("J", "the JWT bearer grant", function (name) {
    return as(CLIENT, { grant_type: JWT_GRANT,
                        assertion: jwtFor(name, tokenUrl()) });
  }, invalidGrant);
  await door("S", "the SAML 2.0 bearer grant", function (name) {
    return as(CLIENT, { grant_type: SAML_GRANT, assertion: samlFor(name) });
  }, invalidGrant);
  await door("X", "a token exchange", function (name) {
    return as(CLIENT, { grant_type: EXCHANGE, subject_token_type: JWT_TYPE,
                        subject_token: jwtFor(name, tokenUrl()) });
  }, function (r) {
    log.debug("Entering refused().");
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, K.shown(r));
    log.debug("Leaving refused().");
  });
  await door("U", "a UMA claim_token", async function (name) {
    log.debug("Entering asks(). " + name);
    const made = await K.send(K.rb(realm) + "/uma/perm", {
      headers: { Authorization: "Bearer " + pat },
      json: { resource_id: photo, resource_scopes: ["view"] } });
    assert.strictEqual(made.status, HttpStatus.CREATED, K.shown(made));
    log.debug("Leaving asks().");
    return as(CLIENT, { grant_type: UMA_GRANT, ticket: made.json.ticket,
                        claim_token: jwtFor(name, CLIENT),
                        claim_token_format: ID_TOKEN });
  }, function (r) {
    log.debug("Entering refused().");
    assert.ok(r.status === HttpStatus.FORBIDDEN ||
              r.status === HttpStatus.BAD_REQUEST, K.shown(r));
    log.debug("Leaving refused().");
  });
  log.debug("Leaving test().");
}

K.main(test, 16);
