// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_user_credentials.js
//
// ===========================================================================
// A PERSON'S RFC 7523 AND RFC 7522 KEY PAIRS, REPLACED THROUGH /admin-api AND
// USED AT A REAL TOKEN ENDPOINT (2026-09-13).
//
// The Credentials section of `/admin/users?user=…` shows the key pairs on a
// person's own entry — one for RFC 7523's JWT bearer grant, one for RFC 7522's
// SAML 2.0 bearer grant — and replaces either by issuing one from this realm's
// certificate authority or by uploading a certificate the person already
// holds, which from an external authority must come with its full chain.
// `tests/person_credentials.js` holds the register and the rules in process;
// what is here is the half that says the feature WORKS:
//
//   * AN RFC 7522 KEY PAIR ISSUED TO A PERSON SIGNS A SAML ASSERTION THE TOKEN
//     ENDPOINT ACCEPTS — about that person, and about nobody else. Until this
//     date a person could not hold one at all; the refusal is retired.
//   * THE PERSON'S RFC 7523 KEY PAIR DOES NOT SIGN FOR RFC 7522, which is the
//     crossing `tests/protocol/sts_saml2_bearer_grant.js` already asserts for
//     an application.
//   * AN EXTERNAL CERTIFICATE WITH ITS FULL CHAIN REPLACES A PERSON'S KEY PAIR:
//     the key the service issued before is refused afterwards and the key the
//     person holds is accepted. An incomplete chain changes nothing.
//   * A CERTIFICATE THIS REALM ISSUED TO AN APPLICATION IS REFUSED FOR A
//     PERSON, and the person's own is accepted alone — after which the person
//     still signs with the key they were given and this service holds none.
//   * `GET /admin-api/users?user=` ANSWERS `credentials` WITH NO PRIVATE KEY,
//     and taking one profile off leaves the other working at the endpoint.
//   * `POST /admin-api/users/create` ANSWERS A GENERATED PASSWORD AND AN
//     ACTIVATION LINK, AND NO STORED CREDENTIAL (2026-11-14, found by #444):
//     the entry it answers masks every secret attribute, in product too.
//
// `local: true`, on `tests/CLAUDE.md`'s first question: the controls are this
// repository's own console and `/admin-api`, and the assertion spans those
// doors and `/oauth2/token`. It works in a throwaway trust realm, which it
// leaves standing.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const path = require("path");
const { Command, Option } = require("commander");
const { usernameFor } = require("./random_username.js");
// This suite's own XML Signature — canonical by construction — so a document
// built by the module that verifies it is never what is under test.
const signer = require("./saml_xmldsig.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, for the reason tests/protocol/wait_for.js gives.
  appconfigProblem = e;
  appconfig = {};
}

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_user_credentials",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

// The debugger's own certificate encoder, for the EXTERNAL authority.
const REPO = process.env.MOCK_STS_DIR || path.join(__dirname, "..", "..");
const x509 = require(path.join(REPO, "common", "crypto_impl", "x509.js"));
const keys = require(path.join(REPO, "common", "crypto_impl",
                               "key_material.js"));

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = process.env.OID4VCI_ISSUER_URL || stsUrl.replace(/\/sts\/?$/, "");
base = String(base).replace(/\/+$/, "");
var api = base + "/admin-api";

var REALM = usernameFor("usercreds").replace(/[^a-z0-9-]/g, "").slice(0, 30);
var realmBase = base + "/realm/" + REALM;
var realmApi = realmBase + "/admin-api";
var TOKEN_ENDPOINT = realmBase + "/oauth2/token";

var PERSON = usernameFor("usercredalice");
var OTHER = usernameFor("usercredbob");
var GENERATED = usernameFor("usercredgen");
var ACTIVATED = usernameFor("usercredact");
var APP = "usercreds-app";

// The credential attributes a create can write, from the list in
// `models/directory/names.tsp` (a job drives a stack and has no generated
// copy of it), and the sentence `/admin-api` answers in place of a value.
// The hash-shape check below covers every other attribute.
var SECRET_FLOOR = ["userpassword", "pwdhistory", "stsactivationtoken",
                    "stspasswordresettoken"];
var MASK = "(set \u2014 not returned)";

// Every string in a value, however deep.
function stringsIn(value, out) {
  log.debug("Entering stringsIn().");
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    value.forEach(function (one) {
      stringsIn(one, out);
    });
  } else if (value && typeof value === "object") {
    Object.keys(value).forEach(function (key) {
      stringsIn(value[key], out);
    });
  }
  log.debug("Leaving stringsIn().");
  return out;
}

// No stored credential in a create's answer: every secret attribute its
// entry names is the mask, and no string anywhere in it has the shape of a
// stored hash (`$scheme$…$…`) — except the values the caller is handed.
function assertNoStoredSecret(answer, handed) {
  log.debug("Entering assertNoStoredSecret().");
  const attrs = (answer.entry && answer.entry.attributes) || {};
  Object.keys(attrs).forEach(function (name) {
    if (SECRET_FLOOR.indexOf(name.toLowerCase()) >= 0) {
      [].concat(attrs[name]).forEach(function (one) {
        assert.strictEqual(one, MASK, name + " was answered: " +
                           String(one).slice(0, 12) + "…");
      });
    }
  });
  stringsIn(answer, []).forEach(function (one) {
    if (handed.indexOf(one) >= 0) {
      return;
    }
    assert.ok(!/^\$[a-z0-9-]+\$.*\$/i.test(one),
              "a stored hash's shape is in the answer: " +
              one.slice(0, 12) + "…");
  });
  log.debug("Leaving assertNoStoredSecret().");
}
var JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
var SAML_GRANT = "urn:ietf:params:oauth:grant-type:saml2-bearer";

var checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  ✓ " + what);
  log.debug("Leaving check().");
}

function b64u(buf) {
  log.debug("Entering b64u().");
  log.debug("Leaving b64u().");
  return Buffer.from(buf).toString("base64url");
}

// THIS FILE'S OWN JWS SIGNER, for `sts_dpop.js`'s reason.
function signJws(header, payload, privateKeyPem) {
  log.debug("Entering signJws().");
  const signing = b64u(JSON.stringify(header)) + "." +
                  b64u(JSON.stringify(payload));
  const sig = nodeCrypto.sign("sha256", Buffer.from(signing), privateKeyPem);
  log.debug("Leaving signJws().");
  return signing + "." + b64u(sig);
}

function now() {
  log.debug("Entering now().");
  log.debug("Leaving now().");
  return Math.floor(Date.now() / 1000);
}

async function send(url, options) {
  log.debug("Entering send().");
  const r = await fetch(url, options);
  const raw = await r.text();
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in send(): " + ((e && e.message) || e));
    // Not JSON — quoting the page whole says more than a parse failure.
    parsed = raw;
  }
  log.debug("Leaving send().");
  return { status: r.status, body: parsed, raw: raw };
}

async function post(url, body) {
  log.debug("Entering post().");
  const r = await send(url, { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}) });
  log.debug("Leaving post().");
  return r;
}

async function ok(url, body, what) {
  log.debug("Entering ok().");
  const r = await post(url, body);
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok !== false,
    "POST " + url + " should have " + what + "; it answered " + r.status +
    " " + JSON.stringify((r.body && (r.body.errors || r.body.why)) || r.body)
      .slice(0, 500));
  log.debug("Leaving ok().");
  return r.body;
}

async function tokenRequest(fields) {
  log.debug("Entering tokenRequest().");
  const r = await send(TOKEN_ENDPOINT, { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields).toString() });
  log.debug("Leaving tokenRequest().");
  return r;
}

async function jwtGrant(iss, sub, kid, privateKeyPem) {
  log.debug("Entering jwtGrant().");
  const r = await tokenRequest({ grant_type: JWT_GRANT,
    assertion: signJws({ alg: "RS256", typ: "JWT", kid: kid },
                       { iss: iss, sub: sub, aud: TOKEN_ENDPOINT, iat: now(),
                         exp: now() + 120, jti: nodeCrypto.randomUUID() },
                       privateKeyPem) });
  log.debug("Leaving jwtGrant().");
  return r;
}

async function samlGrant(iss, sub, privateKeyPem, certificatePem) {
  log.debug("Entering samlGrant().");
  const built = signer.buildAssertion({ issuer: iss, subject: sub,
                                        audience: TOKEN_ENDPOINT,
                                        recipient: TOKEN_ENDPOINT });
  const r = await tokenRequest({ grant_type: SAML_GRANT,
    assertion: signer.b64u(signer.sign(built, privateKeyPem,
                                       certificatePem || "", {})) });
  log.debug("Leaving samlGrant().");
  return r;
}

async function credentialsOf(username) {
  log.debug("Entering credentialsOf().");
  const r = await send(realmApi + "/users?user=" +
                       encodeURIComponent(username));
  assert.strictEqual(r.status, HttpStatus.OK, JSON.stringify(r.body).slice(0,
    300));
  const byPurpose = {};
  (((r.body || {}).credentials || {}).keyPairs || []).forEach(function (one) {
    byPurpose[one.purpose] = one;
  });
  log.debug("Leaving credentialsOf().");
  return { raw: JSON.stringify((r.body || {}).credentials || null),
           jwt: byPurpose.jwt || { keys: [] },
           saml: byPurpose.saml || { keys: [] } };
}

// One key pair of a profile by its handle (#1290: several per profile).
function keyOf(profile, handle) {
  log.debug("Entering keyOf().");
  log.debug("Leaving keyOf().");
  return (profile.keys || []).filter(function (one) {
    return one.handle === handle;
  })[0] || {};
}

// An external certificate authority — a root and an intermediate — and an RSA
// leaf under it whose private key only this job holds. RSA because this
// suite's XML signer signs RSA-SHA256.
//
// **THE INTERMEDIATE AND THE LEAF EACH NAME THEIR ISSUER'S CRL (#174)**, served
// from this process by `test_crl_host.js`: a product-mode service refuses,
// under hard-fail, a registered certificate from an authority it does not
// hold that names no list and no responder — nobody could ever revoke it.
async function externalHierarchy() {
  log.debug("Entering externalHierarchy().");
  const lists = require("./test_crl_host.js");
  const rootList = await lists.reserve("external-root");
  const interList = await lists.reserve("external-intermediate");
  // RSA-3072 throughout: product holds a new peer certificate, and a key
  // that signs XML, to 3072 (keys.peerRsaMinBits, saml.xmlSignatureMinRsaBits;
  // #2479).
  const rootPair = await keys.generateKeyPair("rsa-3072");
  const root = await x509.issueCertificate({
    subject: [{ name: "CN", value: "Usercreds External Root" }],
    subjectPublicKey: rootPair.publicPem, signatureAlg: "sha256-rsa",
    profile: "root-ca",
    issuer: { privateKeyPem: rootPair.privatePem, keyAlg: "rsa-3072" },
    extensions: {
      basicConstraints: { present: true, critical: true, ca: true,
                          pathLen: null },
      keyUsage: { present: true, critical: true,
                  usages: ["keyCertSign", "cRLSign"] }
    }
  });
  const interPair = await keys.generateKeyPair("rsa-3072");
  const inter = await x509.issueCertificate({
    subject: [{ name: "CN", value: "Usercreds External Intermediate" }],
    subjectPublicKey: interPair.publicPem, signatureAlg: "sha256-rsa",
    profile: "intermediate-ca",
    issuer: { certificatePem: root.pem, privateKeyPem: rootPair.privatePem,
              keyAlg: "rsa-3072" },
    extensions: {
      basicConstraints: { present: true, critical: true, ca: true,
                          pathLen: 0 },
      keyUsage: { present: true, critical: true,
                  usages: ["keyCertSign", "cRLSign"] },
      cRLDistributionPoints: { present: true, critical: false,
                               urls: [rootList.url] }
    }
  });
  const leafPair = await keys.generateKeyPair("rsa-3072");
  const leaf = await x509.issueCertificate({
    subject: [{ name: "CN", value: PERSON }],
    subjectPublicKey: leafPair.publicPem, signatureAlg: "sha256-rsa",
    profile: "digital-signature",
    issuer: { certificatePem: inter.pem,
              privateKeyPem: interPair.privatePem, keyAlg: "rsa-3072" },
    extensions: {
      basicConstraints: { present: true, critical: true, ca: false },
      keyUsage: { present: true, critical: true,
                  usages: ["digitalSignature"] },
      cRLDistributionPoints: { present: true, critical: false,
                               urls: [interList.url] }
    }
  });
  await rootList.publish({ pem: root.pem,
                           privateKeyPem: rootPair.privatePem });
  await interList.publish({ pem: inter.pem,
                            privateKeyPem: interPair.privatePem });
  log.debug("Leaving externalHierarchy().");
  return { rootPem: root.pem, interPem: inter.pem, leafPem: leaf.pem,
           leafPrivatePem: leafPair.privatePem };
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving " + base + " in the trust realm \"" + REALM + "\".");

  // -------------------------------------------------------------------------
  log.info("=== 0. a realm, a certificate authority, two people ===");
  await ok(api + "/realms/create", { id: REALM,
                                     domain: REALM + ".example.net",
                                     name: "User credentials" },
           "created the trust realm");
  await ok(realmApi + "/pki/build", { organisation: "Usercreds",
                                      country: "US" },
           "built a certificate authority");
  // The realm's attribute policy (#396) requires givenName, sn and mail of
  // every person in product mode.
  await ok(realmApi + "/users/create",
           { username: PERSON, invent: false, credential: "none",
             attributes: { cn: "Usercreds Alice", givenName: "Usercreds",
                           sn: PERSON,
                           mail: PERSON + "@" + REALM + ".example.net" } },
           "created the person");
  await ok(realmApi + "/users/create",
           { username: OTHER, invent: false, credential: "none",
             attributes: { cn: "Usercreds Bob", givenName: "Usercreds",
                           sn: OTHER,
                           mail: OTHER + "@" + REALM + ".example.net" } },
           "created a second person");
  await ok(realmApi + "/applications/create",
           { identifier: APP, protocols: ["oauth2"],
             fields: { oauthClientId: APP } },
           "created an application to issue a certificate to");

  // -------------------------------------------------------------------------
  log.info("=== 0b. a create answers what was handed over, and no stored " +
           "credential ===");
  // #444's port found `entry` answered as stored, after the password and
  // the activation token had been written to it. In product mode too, which
  // is why it is asserted here rather than only in `tests/`.
  const generated = await ok(realmApi + "/users/create",
           { username: GENERATED, invent: false, credential: "generate",
             attributes: { cn: "Usercreds Gen", givenName: "Usercreds",
                           sn: GENERATED,
                           mail: GENERATED + "@" + REALM + ".example.net" } },
           "created a person with a generated password");
  check("THE GENERATED PASSWORD IS ANSWERED, ONCE, AND THE ENTRY CARRIES " +
        "NO STORED HASH — every secret attribute it names is masked",
        function () {
          assert.ok(typeof generated.password === "string" &&
                    generated.password.length > 0,
                    JSON.stringify(Object.keys(generated)));
          assert.strictEqual(generated.passwordSet, true);
          assertNoStoredSecret(generated, [generated.password]);
        });
  const activated = await ok(realmApi + "/users/create",
           { username: ACTIVATED, invent: false, credential: "activation",
             attributes: { cn: "Usercreds Act", givenName: "Usercreds",
                           sn: ACTIVATED,
                           mail: ACTIVATED + "@" + REALM + ".example.net" } },
           "created a person with an activation link");
  check("THE ACTIVATION LINK IS ANSWERED AND THE ENTRY CARRIES NO STORED " +
        "TOKEN HASH", function () {
          assert.ok(/#token=/.test(String(activated.activationUrl || "")),
                    JSON.stringify(Object.keys(activated)));
          assertNoStoredSecret(activated, [activated.activationUrl]);
        });

  // -------------------------------------------------------------------------
  log.info("=== 1. an RFC 7522 key pair issued to a person ===");
  // 3072: product holds a key that signs XML to
  // saml.xmlSignatureMinRsaBits (#2479).
  const samlIssued = await ok(realmApi + "/pki/issue",
    { identifier: PERSON, target: "person", purpose: "saml",
      keyAlg: "rsa-3072" }, "issued an RFC 7522 key pair to a PERSON");
  check("the reply carries the private key once, a thumbprint and no JWKS",
        function () {
          assert.ok(/PRIVATE KEY/.test(samlIssued.privateKeyPem || ""),
            JSON.stringify(samlIssued).slice(0, 300));
          assert.ok(samlIssued.thumbprint && !samlIssued.jwks);
        });
  let creds = await credentialsOf(PERSON);
  check("GET /admin-api/users?user= reads it as ISSUED, with the private key " +
        "NOT HELD (#3036) and not carried", function () {
          assert.strictEqual(creds.saml.held, true, creds.raw.slice(0, 300));
          const held = keyOf(creds.saml, samlIssued.thumbprint);
          assert.strictEqual(held.source, "issued", creds.raw.slice(0, 300));
          // #3036: a person's private half is handed over, not kept.
          assert.strictEqual(held.privateKeyHeld, false);
          assert.strictEqual(held.state, "valid");
          assert.strictEqual(creds.jwt.held, false);
          assert.ok(creds.raw.indexOf("PRIVATE KEY") < 0,
            "a private key is in the credentials member");
        });
  const samlSelf = await samlGrant(PERSON, PERSON, samlIssued.privateKeyPem,
                                   samlIssued.certificatePem);
  check("A SAML ASSERTION THE PERSON SIGNED ABOUT THEMSELVES IS ACCEPTED at " +
        "the token endpoint", function () {
          assert.strictEqual(samlSelf.status, HttpStatus.OK,
            JSON.stringify(samlSelf.body).slice(0, 400));
          assert.ok(samlSelf.body.access_token);
        });
  const samlOther = await samlGrant(PERSON, OTHER, samlIssued.privateKeyPem,
                                    samlIssued.certificatePem);
  check("and one naming SOMEBODY ELSE as <Subject> is refused invalid_grant, " +
        "saying why", function () {
          assert.strictEqual(samlOther.status, HttpStatus.BAD_REQUEST);
          assert.strictEqual(samlOther.body.error, "invalid_grant");
          assert.ok(/only be about themselves/
                      .test(samlOther.body.error_description || ""),
            JSON.stringify(samlOther.body).slice(0, 300));
        });

  // -------------------------------------------------------------------------
  log.info("=== 2. the RFC 7523 key pair beside it ===");
  const jwtIssued = await ok(realmApi + "/pki/issue",
    { identifier: PERSON, target: "person", purpose: "jwt",
      keyAlg: "rsa-3072" }, "issued an RFC 7523 key pair to the person");
  const jwtSelf = await jwtGrant(PERSON, PERSON, jwtIssued.kid,
                                 jwtIssued.privateKeyPem);
  check("a JWT the person signed about themselves is accepted", function () {
    assert.strictEqual(jwtSelf.status, HttpStatus.OK,
      JSON.stringify(jwtSelf.body).slice(0, 400));
  });
  const crossed = await samlGrant(PERSON, PERSON, jwtIssued.privateKeyPem,
                                  jwtIssued.certificatePem);
  check("THE RFC 7523 KEY DOES NOT SIGN A SAML ASSERTION for the same person",
        function () {
          assert.strictEqual(crossed.status, HttpStatus.BAD_REQUEST,
            JSON.stringify(crossed.body).slice(0, 300));
          assert.strictEqual(crossed.body.error, "invalid_grant");
        });
  creds = await credentialsOf(PERSON);
  check("and the read model holds two key pairs, one per profile", function () {
    assert.strictEqual(keyOf(creds.jwt, jwtIssued.kid).source, "issued");
    assert.strictEqual(keyOf(creds.saml, samlIssued.thumbprint).source,
                       "issued");
  });

  // -------------------------------------------------------------------------
  log.info("=== 3. an external certificate is ADDED beside it (#1290) ===");
  const ext = await externalHierarchy();
  const incomplete = await post(realmApi + "/pki/upload-certificate",
    { identifier: PERSON, target: "person", purpose: "saml",
      certificate: ext.leafPem, chain: ext.interPem });
  check("without its root it is refused 400 as an incomplete chain",
        function () {
          assert.strictEqual(incomplete.status, HttpStatus.BAD_REQUEST,
            JSON.stringify(incomplete.body).slice(0, 300));
          assert.ok(/incomplete/
                      .test((incomplete.body.errors || []).join(" ")));
        });
  creds = await credentialsOf(PERSON);
  check("and the entry still holds only the issued SAML key pair",
        function () {
          assert.strictEqual(creds.saml.keys.length, 1, creds.raw);
          assert.strictEqual(keyOf(creds.saml, samlIssued.thumbprint).source,
                             "issued");
        });
  const uploaded = await ok(realmApi + "/pki/upload-certificate",
    { identifier: PERSON, target: "person", purpose: "saml",
      certificate: ext.leafPem, chain: ext.rootPem + ext.interPem },
    "uploaded the external certificate for the person");
  check("the upload is accepted as an external authority's, through the " +
        "chain it names", function () {
          assert.strictEqual(uploaded.source, "uploaded-external-ca");
          assert.deepStrictEqual(uploaded.chain,
            ["CN=Usercreds External Intermediate",
             "CN=Usercreds External Root"]);
        });
  creds = await credentialsOf(PERSON);
  const external = keyOf(creds.saml, uploaded.thumbprint);
  check("THE UPLOAD IS A SECOND SAML KEY PAIR, with no private key held and " +
        "a chain two long; the issued one and the JWT key pair are untouched",
        function () {
          assert.strictEqual(creds.saml.keys.length, 2, creds.raw);
          assert.strictEqual(external.source, "uploaded-external-ca");
          assert.strictEqual(external.privateKeyHeld, false);
          assert.strictEqual((external.chain || []).length, 2);
          assert.strictEqual(keyOf(creds.saml, samlIssued.thumbprint).state,
                             "valid");
          assert.strictEqual(keyOf(creds.jwt, jwtIssued.kid).source,
                             "issued");
        });
  const oldStill = await samlGrant(PERSON, PERSON, samlIssued.privateKeyPem,
                                   samlIssued.certificatePem);
  check("an assertion signed with the issued key is STILL accepted — an " +
        "upload adds, and no longer replaces", function () {
          assert.strictEqual(oldStill.status, HttpStatus.OK,
            JSON.stringify(oldStill.body).slice(0, 300));
        });
  await ok(realmApi + "/pki/revoke",
           { identifier: PERSON, target: "person", purpose: "saml",
             handle: samlIssued.thumbprint, reason: "keyCompromise" },
           "revoked the issued RFC 7522 key pair");
  const oldSaml = await samlGrant(PERSON, PERSON, samlIssued.privateKeyPem,
                                  samlIssued.certificatePem);
  check("AN ASSERTION SIGNED WITH THE REVOKED KEY IS REFUSED", function () {
    assert.strictEqual(oldSaml.status, HttpStatus.BAD_REQUEST,
      JSON.stringify(oldSaml.body).slice(0, 300));
  });
  const ownSaml = await samlGrant(PERSON, PERSON, ext.leafPrivatePem,
                                  ext.leafPem);
  check("AND ONE SIGNED WITH THE KEY THE PERSON HOLDS — whose private half " +
        "this service never saw — IS ACCEPTED", function () {
          assert.strictEqual(ownSaml.status, HttpStatus.OK,
            JSON.stringify(ownSaml.body).slice(0, 400));
        });

  // -------------------------------------------------------------------------
  log.info("=== 4. this realm's certificates, and whose they are ===");
  await ok(realmApi + "/pki/issue", { identifier: APP, purpose: "jwt" },
           "issued a key pair to the application");
  const appView = await send(realmApi + "/applications?application=" +
                             encodeURIComponent(APP));
  const appCert = ((appView.body.application || appView.body).fields || {})
    .oauthAssertionCertificate;
  const asApp = await post(realmApi + "/pki/upload-certificate",
    { identifier: PERSON, target: "person", purpose: "jwt",
      certificate: appCert });
  check("AN APPLICATION'S CERTIFICATE FROM THIS REALM IS REFUSED FOR A " +
        "PERSON, naming whom it was issued to", function () {
          assert.strictEqual(asApp.status, HttpStatus.BAD_REQUEST,
            JSON.stringify(asApp.body).slice(0, 300));
          assert.ok(/urn:sts:application:/
                      .test((asApp.body.errors || []).join(" ")));
        });
  const ownUpload = await ok(realmApi + "/pki/upload-certificate",
    { identifier: PERSON, target: "person", purpose: "jwt",
      certificate: jwtIssued.certificatePem },
    "uploaded the person's own certificate from this realm alone");
  check("the person's own certificate is accepted alone, as this realm's",
        function () {
          assert.strictEqual(ownUpload.source, "uploaded-realm-ca");
        });
  creds = await credentialsOf(PERSON);
  check("the same certificate uploaded is the same key pair, now recorded " +
        "as uploaded, and this service holds no private key for it",
        function () {
          const mine = keyOf(creds.jwt, ownUpload.kid);
          assert.strictEqual(creds.jwt.keys.length, 1, creds.raw);
          assert.strictEqual(mine.source, "uploaded-realm-ca");
          assert.strictEqual(mine.privateKeyHeld, false);
        });
  const stillSigns = await jwtGrant(PERSON, PERSON, ownUpload.kid,
                                    jwtIssued.privateKeyPem);
  check("THE PERSON STILL SIGNS WITH THE KEY THEY WERE GIVEN, verified " +
        "against the certificate they registered", function () {
          assert.strictEqual(stillSigns.status, HttpStatus.OK,
            JSON.stringify(stillSigns.body).slice(0, 400));
        });

  // -------------------------------------------------------------------------
  log.info("=== 5. one profile's last key pair revoked ===");
  await ok(realmApi + "/pki/revoke",
           { identifier: PERSON, target: "person", purpose: "saml",
             handle: uploaded.thumbprint },
           "revoked the person's last valid RFC 7522 key pair");
  creds = await credentialsOf(PERSON);
  const samlGone = await samlGrant(PERSON, PERSON, ext.leafPrivatePem,
                                   ext.leafPem);
  const jwtStays = await jwtGrant(PERSON, PERSON, ownUpload.kid,
                                  jwtIssued.privateKeyPem);
  check("THE SAML ASSERTION IS REFUSED AND THE JWT ONE STILL ACCEPTED — " +
        "revoking one profile's key pairs leaves the other", function () {
          assert.strictEqual(creds.saml.held, false);
          assert.strictEqual(samlGone.status, HttpStatus.BAD_REQUEST,
            JSON.stringify(samlGone.body).slice(0, 300));
          assert.strictEqual(jwtStays.status, HttpStatus.OK,
            JSON.stringify(jwtStays.body).slice(0, 300));
        });

  assert.ok(checks >= 20,
    "only " + checks + " checks ran; a section has stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_user_credentials")
  .description("A person's RFC 7523 and RFC 7522 key pairs replaced through " +
      "/admin-api and used at a real token endpoint: an RFC 7522 key pair " +
      "signing an accepted SAML assertion about the person and a refused one " +
      "about somebody else, the JWT key refused for SAML, an external " +
      "certificate with its full chain replacing the SAML key pair, an " +
      "application's certificate refused for a person and the person's own " +
      "accepted alone, and one profile taken off leaving the other.")
  .addOption(new Option("-u, --url <url>",
      "base url (unused: this test needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
