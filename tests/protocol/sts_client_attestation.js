// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_client_attestation.js
//
// ---------------------------------------------------------------------------
// OAUTH 2.0 ATTESTATION-BASED CLIENT AUTHENTICATION, OVER THE WIRE (#229,
// draft-ietf-oauth-attestation-based-client-auth-11).
//
// A throwaway realm (left behind), a client attester made HERE at run time —
// a certificate authority and an attester certificate it issued, by
// node-forge — and client instance keys made by node:
//
//   a. A realm that trusts no attester advertises neither method nor a
//      challenge endpoint, and POST /oauth2/challenge refuses.
//   b. The anchor configured: discovery names both methods, the
//      challenge_endpoint and section 8's lists; the challenge endpoint
//      answers a fresh, uncacheable challenge.
//   c. PAR for an attest_jwt_client_auth client: no attestation, no
//      challenge (400 use_attestation_challenge with a fresh one in the
//      OAuth-Client-Attestation-Challenge header), an attester nobody
//      trusts — refused; then accepted, with a fresh challenge again.
//   d. The code, bound through PAR to the client instance: redeemed by
//      another instance key refused, by the right one issued; the same PoP
//      again is a replay.
//   e. The refresh token, bound to the instance key: another key and no
//      attestation refused, the right one accepted.
//   f. The DPoP combined mode for an attest_jwt_client_auth_dpop client:
//      the attested key's DPoP proof alone authenticates it; another
//      key's, or a PoP JWT beside it, is refused.
//   g. Introspection takes the PoP mode too.
//   h. Paranoid PKI mode (#1360): an attester whose keyUsage forbids signing is
//      refused, one that may sign is accepted though its chain names no list, and
//      with the row off the first is accepted again.
//
//   i. (D12, #444) Every refusal `tests/client_attestation.js` held in
//      process, asked of the realm's PAR endpoint, by its OAuth error and
//      its code off the realm's audit log: the attestation's typ, alg,
//      claims, expiry, private cnf key, sub and a stranger's x5c (0722,
//      0723, 0725, 0727-0729, 0731); the PoP's typ, key, jti, aud and iat
//      (0733-0737); a challenge never issued (0739), a PoP replayed
//      (0740), a field outside token68 (0720), no proof (0743), no
//      attestation (0751), and the freshness window (0730).
//
// What stays in process, and why: the module-level questions — a JWKS
// trust's kid and signature (0724, 0726: the anchor is a PEM here and a
// configured JWKS is a second trust mode no other job writes), a
// post-quantum client instance key, `requestRefusal()`/`bindingRefusal()`
// as functions, and client_auth / oauth2_bcp / FAPI's method lists (G, H).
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
const forge = require("node-forge");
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
var log = bunyan.createLogger({ name: "sts_client_attestation",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp();
const REALM = ("attest-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                               .slice(0, 31);
const R = "/realm/" + REALM;
const realmApi = base + R + "/admin-api";
const REDIRECT = "https://wallet.attest.example.test/cb";
const PASSWORD = "Attest-Passw0rd!-" + String(Date.now()).slice(-6);
const ALICE = names.usernameFor("attest-alice");
const SCOPE = "openid profile";
const CHALLENGE_HEADER = "oauth-client-attestation-challenge";
const FLOOR = 26;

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

// The last challenge this service handed out, from whichever response
// carried one — the client's side of section 6.2.
let lastChallenge = "";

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
  const challenge = r.headers.get(CHALLENGE_HEADER) || "";
  if (challenge) {
    lastChallenge = challenge;
  }
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, body: body, raw: raw, challenge: challenge,
           cacheControl: r.headers.get("cache-control") || "",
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
function browser(name) {
  log.debug("Entering browser(). " + name);
  const jar = {};
  const self = {
    // The jar, for the sign-in over /authn-api (#571).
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

function hiddenFields(html) {
  log.debug("Entering hiddenFields().");
  const out = {};
  (String(html).match(/<input type="hidden"[^>]*>/g) || [])
    .forEach(function (tag) {
      const name = /name="([^"]+)"/.exec(tag);
      const value = /value="([^"]*)"/.exec(tag);
      if (name) {
        out[name[1]] = value ? value[1].replace(/&amp;/g, "&") : "";
      }
    });
  log.debug("Leaving hiddenFields().");
  return out;
}

async function signIn(b, location, who) {
  log.debug("Entering signIn(). who=" + who);
  // THE SCREEN OVER `/authn-api` (#571), through the one helper, with this
  // browser's jar: the answer is read as the form's 303 was.
  const posted = await authnSignin.signInWithJar(base + R, location,
    { action: "login", username: who, password: PASSWORD }, b.jar);
  assert.ok(posted.answer.view, "the sign-in screen: " +
            posted.answer.status + " " + JSON.stringify(posted.answer.json));
  log.debug("Leaving signIn().");
  return posted;
}

// Follows redirects inside this service, signing in when asked, until the
// answer leaves it or is a page.
async function follow(b, first, who) {
  log.debug("Entering follow().");
  let r = first;
  for (let i = 0; i < 12; i++) {
    if (!(r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER)) {
      break;
    }
    const where = absolute(r.location);
    if (!urls.isUnder(where, base)) {
      break;
    }
    if (/\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(where) && who) {
      r = await signIn(b, where, who);
      continue;
    }
    r = await b.go("GET", where);
  }
  log.debug("Leaving follow(). " + r.status);
  return r;
}

function pkce() {
  log.debug("Entering pkce().");
  const verifier = nodeCrypto.randomBytes(32).toString("base64url");
  log.debug("Leaving pkce().");
  return { verifier: verifier,
           challenge: nodeCrypto.createHash("sha256").update(verifier)
             .digest("base64url") };
}

// ---------------------------------------------------------------------------
// THE ATTESTER, made here: a root and an attester certificate it issued (RSA,
// which is what forge makes), and a stranger's root beside it. Nothing is
// kept on disk. Both keys are 3072 bits: product holds a peer's RSA key to
// keys.peerRsaMinBits (3072, #2479), and an attestation signed with a
// 2048-bit attester key is refused STS-OAUTH-0726 there.
// ---------------------------------------------------------------------------
function certificate(subject, publicKey, issuer, signingKey, ca, usage) {
  log.debug("Entering certificate(). " + subject);
  const cert = forge.pki.createCertificate();
  cert.publicKey = publicKey;
  // "01" and not "0": forge pads an odd-length hex serial to 00 xx..., a
  // non-minimal DER INTEGER OpenSSL refuses as "illegal padding" whenever
  // xx < 0x80 (an intermittent failure of this job).
  cert.serialNumber = "01" + nodeCrypto.randomBytes(8).toString("hex");
  cert.validity.notBefore = new Date(Date.now() - 3600 * 1000);
  cert.validity.notAfter = new Date(Date.now() + 86400 * 1000);
  cert.setSubject([{ name: "commonName", value: subject }]);
  cert.setIssuer([{ name: "commonName", value: issuer }]);
  cert.setExtensions(ca
    ? [{ name: "basicConstraints", cA: true, critical: true },
       { name: "keyUsage", keyCertSign: true, cRLSign: true,
         critical: true }]
    : [{ name: "basicConstraints", cA: false },
       Object.assign({ name: "keyUsage", critical: true },
                     usage || { digitalSignature: true })]);
  cert.sign(signingKey, forge.md.sha256.create());
  log.debug("Leaving certificate().");
  return cert;
}

function attesterOf(rootName, usage) {
  log.debug("Entering attesterOf(). " + rootName);
  const rootKeys = forge.pki.rsa.generateKeyPair(3072);
  const root = certificate(rootName, rootKeys.publicKey, rootName,
                           rootKeys.privateKey, true);
  const leafKeys = forge.pki.rsa.generateKeyPair(3072);
  const leaf = certificate(rootName + " attester", leafKeys.publicKey,
                           rootName, rootKeys.privateKey, false, usage);
  log.debug("Leaving attesterOf().");
  return {
    rootPem: forge.pki.certificateToPem(root),
    leafDer: forge.util.encode64(forge.asn1.toDer(
      forge.pki.certificateToAsn1(leaf)).getBytes()),
    key: nodeCrypto.createPrivateKey(forge.pki.privateKeyToPem(
      leafKeys.privateKey))
  };
}

function instanceKey() {
  log.debug("Entering instanceKey().");
  const pair = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  log.debug("Leaving instanceKey().");
  return { privateKey: pair.privateKey,
           jwk: pair.publicKey.export({ format: "jwk" }) };
}

function jws(header, claims, key) {
  log.debug("Entering jws(). " + header.alg);
  const input = Buffer.from(JSON.stringify(header)).toString("base64url") +
                "." + Buffer.from(JSON.stringify(claims))
                  .toString("base64url");
  const sig = header.alg === "ES256"
    ? nodeCrypto.sign("sha256", Buffer.from(input),
                      { key: key, dsaEncoding: "ieee-p1363" })
    : nodeCrypto.sign("sha256", Buffer.from(input), key);
  log.debug("Leaving jws().");
  return input + "." + sig.toString("base64url");
}

function now() {
  log.debug("Entering now().");
  log.debug("Leaving now().");
  return Math.floor(Date.now() / 1000);
}

// Section 4: the attester's statement about a client instance's key.
function attestationFor(attester, clientId, instance) {
  log.debug("Entering attestationFor().");
  log.debug("Leaving attestationFor().");
  return jws({ typ: "oauth-client-attestation+jwt", alg: "RS256",
               x5c: [attester.leafDer] },
             { iss: "https://attester.example.test", sub: clientId,
               iat: now(), exp: now() + 600,
               cnf: { jwk: instance.jwk } }, attester.key);
}

// Section 5.1: the instance's proof, carrying the last challenge.
function popFor(instance, issuer) {
  log.debug("Entering popFor().");
  log.debug("Leaving popFor().");
  return jws({ typ: "oauth-client-attestation-pop+jwt", alg: "ES256" },
             { aud: issuer, jti: nodeCrypto.randomUUID(), iat: now(),
               challenge: lastChallenge }, instance.privateKey);
}

function dpopProof(instance, url) {
  log.debug("Entering dpopProof().");
  log.debug("Leaving dpopProof().");
  return jws({ typ: "dpop+jwt", alg: "ES256", jwk: instance.jwk },
             { jti: nodeCrypto.randomUUID(), htm: "POST", htu: url,
               iat: now() }, instance.privateKey);
}

function postForm(url, fields, headers) {
  log.debug("Entering postForm().");
  log.debug("Leaving postForm().");
  return send(url, { method: "POST",
    headers: Object.assign({ "Content-Type":
                               "application/x-www-form-urlencoded" },
                           headers || {}),
    body: form(fields) });
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving OAuth 2.0 Attestation-Based Client Authentication at " +
           base + R);

  log.info("=== 0. a throwaway realm " + REALM + " ===");
  await ok(base + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "Client attestation " + STAMP },
    "created the realm");
  await ok(realmApi + "/config/set", { key: "oauth2.openRegistration",
                                       value: true },
           "opened dynamic registration in the realm");
  // Temporary, then the person's own (#2160, `own_password.js`): the
  // sign-ins below use PASSWORD.
  await ok(realmApi + "/users/create", {
    username: ALICE, invent: false, credential: "password",
    password: ownPassword.temporaryFor(PASSWORD),
    attributes: { cn: "Attest " + ALICE, givenName: "Attest", sn: ALICE,
                  mail: ALICE + "@attest.test" } }, "created " + ALICE);
  await ownPassword.ownPassword(base + R, ALICE, PASSWORD,
    function (who, value) {
      return postJson(realmApi + "/users/set-password",
                      { user: who, password: value });
    });
  const attester = attesterOf("attest root " + STAMP);
  const stranger = attesterOf("stranger root " + STAMP);
  const k1 = instanceKey();
  const k2 = instanceKey();

  log.info("=== a. a realm that trusts no attester ===");
  let disco = (await send(base + R +
                          "/.well-known/oauth-authorization-server")).body;
  check("neither method nor a challenge endpoint is advertised", function () {
    assert.ok(disco.token_endpoint_auth_methods_supported
      .indexOf("attest_jwt_client_auth") < 0);
    assert.strictEqual(disco.challenge_endpoint, undefined);
  });
  let r = await postForm(base + R + "/oauth2/challenge", {});
  check("POST /oauth2/challenge refuses", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
  });

  log.info("=== b. the anchor configured ===");
  await ok(realmApi + "/config/set",
           { key: "oauth2.clientAttestationTrustAnchors",
             value: attester.rootPem }, "trusted the attester's root");
  disco = (await send(base + R +
                      "/.well-known/oauth-authorization-server")).body;
  const issuer = disco.issuer;
  check("discovery names both methods, the challenge endpoint and " +
        "section 8's lists", function () {
    ["attest_jwt_client_auth", "attest_jwt_client_auth_dpop"]
      .forEach(function (m) {
        assert.ok(disco.token_endpoint_auth_methods_supported.indexOf(m) >=
                  0, m);
      });
    assert.strictEqual(disco.challenge_endpoint,
                       base + R + "/oauth2/challenge");
    assert.ok(disco.client_attestation_signing_alg_values_supported
      .indexOf("RS256") >= 0);
    assert.ok(disco.client_attestation_pop_signing_alg_values_supported
      .indexOf("ES256") >= 0);
    assert.deepStrictEqual(disco.client_attestation_pop_methods_supported,
                           ["attestation_pop_jwt", "dpop_combined", "none"]);
  });
  r = await postForm(disco.challenge_endpoint, {});
  check("the challenge endpoint answers a fresh challenge, uncacheable",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
    assert.ok(/no-store/.test(r.cacheControl), r.cacheControl);
    assert.ok(/^[A-Za-z0-9_-]{16,}$/.test(r.body.attestation_challenge),
              r.raw);
  });
  lastChallenge = r.body.attestation_challenge;

  log.info("=== c. PAR for an attest_jwt_client_auth client ===");
  const registered = await postJson(base + R + "/oauth2/register", {
    redirect_uris: [REDIRECT], token_endpoint_auth_method:
      "attest_jwt_client_auth",
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"], scope: SCOPE,
    client_name: "attested wallet " + STAMP });
  check("a client registers attest_jwt_client_auth", function () {
    assert.strictEqual(registered.status, HttpStatus.CREATED, registered.raw
      .slice(0, 400));
  });
  const clientId = registered.body.client_id;
  for (const one of SCOPE.split(" ")) {
    await ok(realmApi + "/consent/grant-global-consent",
             { client: clientId, scope: one },
             "consented " + one + " for everybody");
  }
  const p = pkce();
  const params = { client_id: clientId, response_type: "code",
    redirect_uri: REDIRECT, scope: SCOPE, state: "st-" + STAMP,
    code_challenge: p.challenge, code_challenge_method: "S256" };
  const parUrl = base + R + "/oauth2/par";
  const attested = function (instance, att) {
    return { "OAuth-Client-Attestation":
               att || attestationFor(attester, clientId, instance),
             "OAuth-Client-Attestation-PoP": popFor(instance, issuer) };
  };
  r = await postForm(parUrl, params);
  check("a push with no attestation is refused invalid_client", function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
    assert.strictEqual(r.body.error, "invalid_client");
  });
  r = await postForm(parUrl, params, {
    "OAuth-Client-Attestation": attestationFor(attester, clientId, k1),
    "OAuth-Client-Attestation-PoP": jws(
      { typ: "oauth-client-attestation-pop+jwt", alg: "ES256" },
      { aud: issuer, jti: nodeCrypto.randomUUID(), iat: now() },
      k1.privateKey) });
  check("a PoP without a challenge is 400 use_attestation_challenge, with " +
        "a fresh one in the header (section 6.1)", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
    assert.strictEqual(r.body.error, "use_attestation_challenge");
    assert.ok(r.challenge, "no OAuth-Client-Attestation-Challenge");
  });
  r = await postForm(parUrl, params, attested(k1,
    attestationFor(stranger, clientId, k1)));
  check("an attester nobody trusts is refused invalid_client", function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
    assert.strictEqual(r.body.error, "invalid_client");
  });
  r = await postForm(parUrl, params, attested(k1));
  check("an attested push with the challenge is accepted, and hands out " +
        "the next challenge", function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.raw.slice(0, 300));
    assert.ok(r.challenge, "no fresh challenge on the success");
  });
  const requestUri = r.body.request_uri;

  log.info("=== d. the code, bound to the client instance ===");
  const alice = browser("alice");
  r = await follow(alice, await alice.go("GET", R + "/oauth2/authorize?" +
    form({ client_id: clientId, request_uri: requestUri })), ALICE);
  const back = r.location && urls.isAt(r.location, REDIRECT)
    ? new URL(r.location).searchParams : null;
  check("the code comes back to the wallet", function () {
    assert.ok(back && back.get("code"), r.status + " " + r.location + " " +
              String(r.text).slice(0, 300));
  });
  const tokenUrl = base + R + "/oauth2/token";
  const redeem = { grant_type: "authorization_code", code: back.get("code"),
                   redirect_uri: REDIRECT, code_verifier: p.verifier };
  r = await postForm(tokenUrl, redeem, attested(k2));
  check("the code redeemed by another client instance key is refused " +
        "invalid_grant (section 10.4)", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
    assert.strictEqual(r.body.error, "invalid_grant");
  });
  // That refusal SPENT the code in product mode: a code is presented once,
  // whatever the outcome (RFC 6749 section 4.1.2, #424). The right
  // instance redeems a fresh one, pushed and authorized again.
  r = await postForm(parUrl, params, attested(k1));
  r = await follow(alice, await alice.go("GET", R + "/oauth2/authorize?" +
    form({ client_id: clientId, request_uri: r.body.request_uri })), ALICE);
  const again = r.location && urls.isAt(r.location, REDIRECT)
    ? new URL(r.location).searchParams : null;
  check("a fresh authorization gives another code", function () {
    assert.ok(again && again.get("code"), r.status + " " + r.location);
  });
  redeem.code = again.get("code");
  const proof = attested(k1);
  r = await postForm(tokenUrl, redeem, proof);
  check("and by the instance it was pushed by, issued", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 400));
    assert.ok(r.body.refresh_token, "no refresh token");
    assert.ok(r.challenge, "no fresh challenge on the token response");
  });
  const tokens = r.body;
  r = await postForm(tokenUrl, { grant_type: "refresh_token",
                                 refresh_token: tokens.refresh_token },
                     proof);
  check("the same PoP a second time is a replay, refused invalid_client",
        function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
    assert.strictEqual(r.body.error, "invalid_client");
  });

  log.info("=== e. the refresh token, bound to the client instance ===");
  const refresh = { grant_type: "refresh_token",
                    refresh_token: tokens.refresh_token };
  r = await postForm(tokenUrl, refresh);
  check("a refresh with no attestation is refused (section 10.3) — " +
        "invalid_grant, since nothing names the client", function () {
    assert.ok(r.status === HttpStatus.BAD_REQUEST || r
      .status === HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
    assert.ok(["invalid_grant", "invalid_client"].indexOf(r.body.error) >= 0,
              r.raw.slice(0, 300));
  });
  r = await postForm(tokenUrl, refresh, attested(k2));
  check("a refresh by another instance key is refused invalid_grant",
        function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
    assert.strictEqual(r.body.error, "invalid_grant");
  });
  r = await postForm(tokenUrl, refresh, attested(k1));
  check("a refresh by the bound instance key is accepted", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
  });
  const accessToken = r.body.access_token;

  log.info("=== g. introspection takes the PoP mode ===");
  r = await postForm(base + R + "/oauth2/introspect",
                     { token: accessToken, client_id: clientId },
                     Object.assign({ Accept: "application/json" },
                                   attested(k1)));
  check("an attested caller introspects the token it holds", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
    assert.strictEqual(r.body.active, true, r.raw.slice(0, 300));
  });

  log.info("=== f. the DPoP combined mode ===");
  const combinedRegistration = await postJson(base + R + "/oauth2/register", {
    redirect_uris: [REDIRECT], token_endpoint_auth_method:
      "attest_jwt_client_auth_dpop",
    grant_types: ["client_credentials"],
    scope: "profile", client_name: "combined wallet " + STAMP });
  check("a client registers attest_jwt_client_auth_dpop", function () {
    assert.strictEqual(combinedRegistration.status, HttpStatus.CREATED,
                       combinedRegistration.raw.slice(0, 400));
  });
  const combinedId = combinedRegistration.body.client_id;
  const cc = { grant_type: "client_credentials", scope: "profile" };
  r = await postForm(tokenUrl, cc, {
    "OAuth-Client-Attestation": attestationFor(attester, combinedId, k1),
    DPoP: dpopProof(k2, tokenUrl) });
  check("a DPoP proof by another key than the attested one is refused",
        function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
  });
  r = await postForm(tokenUrl, cc, {
    "OAuth-Client-Attestation": attestationFor(attester, combinedId, k1),
    "OAuth-Client-Attestation-PoP": popFor(k1, issuer),
    DPoP: dpopProof(k1, tokenUrl) });
  check("a PoP JWT beside the DPoP proof is refused: the client declared " +
        "the combined mode", function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
  });
  r = await postForm(tokenUrl, cc, {
    "OAuth-Client-Attestation": attestationFor(attester, combinedId, k1),
    DPoP: dpopProof(k1, tokenUrl) });
  check("the attested key's DPoP proof alone authenticates the client, and " +
        "the token is DPoP-bound (section 5.2)", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 400));
    assert.strictEqual(r.body.token_type, "DPoP");
  });

  // -------------------------------------------------------------------------
  // i. EVERY REFUSAL BY ITS CODE (D12, #444): what
  // `tests/client_attestation.js` asked of the module in process, asked of the realm's PAR endpoint, each
  // refusal by its OAuth error and its code off the realm's audit log (a
  // code is recorded, never sent). A fresh challenge before each case, so
  // the case is the only thing wrong with the request.
  // -------------------------------------------------------------------------
  log.info("=== i. every refusal by its code ===");
  const codeCount = async function (code) {
    log.debug("Entering codeCount(). " + code);
    const a = await send(realmApi + "/audit?per=500&code=" +
                         encodeURIComponent(code));
    log.debug("Leaving codeCount().");
    return Number((a.body && a.body.matched) || 0);
  };
  const fresh = async function () {
    log.debug("Entering fresh().");
    const c = await postForm(disco.challenge_endpoint, {});
    lastChallenge = c.body.attestation_challenge;
    log.debug("Leaving fresh().");
  };
  // An attestation or a PoP with `o`: header members, claims replaced,
  // claims dropped, another signing key.
  const shaped = function (header, claims, key, o) {
    log.debug("Entering shaped().");
    const h = Object.assign({}, header, (o && o.header) || {});
    const c = Object.assign({}, claims, (o && o.claims) || {});
    ((o && o.drop) || []).forEach(function (name) {
      delete c[name];
    });
    log.debug("Leaving shaped().");
    if (h.alg === "HS256") {
      const input = Buffer.from(JSON.stringify(h)).toString("base64url") +
        "." + Buffer.from(JSON.stringify(c)).toString("base64url");
      return input + "." + nodeCrypto.createHmac("sha256", "k")
        .update(input).digest("base64url");
    }
    return jws(h, c, (o && o.signWith) || key);
  };
  const attestationShaped = function (o) {
    log.debug("Entering attestationShaped().");
    log.debug("Leaving attestationShaped().");
    return shaped({ typ: "oauth-client-attestation+jwt", alg: "RS256",
                    x5c: [attester.leafDer] },
                  { iss: "https://attester.example.test", sub: clientId,
                    iat: now(), exp: now() + 600, cnf: { jwk: k1.jwk } },
                  attester.key, o);
  };
  const popShaped = function (o) {
    log.debug("Entering popShaped().");
    log.debug("Leaving popShaped().");
    return shaped({ typ: "oauth-client-attestation-pop+jwt", alg: "ES256" },
                  { aud: issuer, jti: nodeCrypto.randomUUID(), iat: now(),
                    challenge: lastChallenge }, k1.privateKey, o);
  };
  const problems = [];
  const refusedBy = async function (label, headers, code, error) {
    log.debug("Entering refusedBy(). " + label);
    const before = await codeCount(code);
    const answer = await postForm(parUrl, params, headers);
    let n = await codeCount(code);
    for (let i = 0; i < 20 && n <= before; i += 1) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 100);
      });
      n = await codeCount(code);
    }
    if (answer.status < HttpStatus.BAD_REQUEST || (error && answer.body
      .error !== error) ||
        n <= before || /STS-[A-Z]+-\d{4}/.test(answer.raw)) {
      problems.push(label + " (" + code + "): " + answer.status + " " +
                    answer.raw.slice(0, 200) + " rows " + before + "->" + n);
    }
    log.debug("Leaving refusedBy().");
  };
  const attestationCases = [
    ["typ JWT", { header: { typ: "JWT" } }, "STS-OAUTH-0722"],
    ["an HMAC alg", { header: { alg: "HS256" } }, "STS-OAUTH-0723"],
    ["no sub", { drop: ["sub"] }, "STS-OAUTH-0727"],
    ["no exp", { drop: ["exp"] }, "STS-OAUTH-0727"],
    ["no cnf", { drop: ["cnf"] }, "STS-OAUTH-0727"],
    ["an exp in the past", { claims: { exp: now() - 3600 } },
     "STS-OAUTH-0728"],
    ["an iat in the future", { claims: { iat: now() + 3600 } },
     "STS-OAUTH-0728"],
    ["a private cnf key", { claims: { cnf: { jwk: Object.assign(
      { d: "AAAA" }, k1.jwk) } } }, "STS-OAUTH-0729"],
    ["a sub naming another client",
     { claims: { sub: "https://other.example.test" } }, "STS-OAUTH-0731"],
    ["a stranger's x5c", { header: { x5c: [stranger.leafDer] },
                           signWith: stranger.key }, "STS-OAUTH-0725"]
  ];
  for (const one of attestationCases) {
    await fresh();
    await refusedBy("attestation: " + one[0], {
      "OAuth-Client-Attestation": attestationShaped(one[1]),
      "OAuth-Client-Attestation-PoP": popShaped() }, one[2],
    "invalid_client");
  }
  const popCases = [
    ["typ JWT", { header: { typ: "JWT" } }, "STS-OAUTH-0733"],
    ["another key", { signWith: instanceKey().privateKey },
     "STS-OAUTH-0734"],
    ["no jti", { drop: ["jti"] }, "STS-OAUTH-0735"],
    ["no aud", { drop: ["aud"] }, "STS-OAUTH-0735"],
    ["the token endpoint as aud", { claims: { aud: issuer + "/oauth2/token" } },
     "STS-OAUTH-0736"],
    ["two audiences", { claims: { aud: [issuer, "https://elsewhere.test"] } },
     "STS-OAUTH-0736"],
    ["an iat ten minutes old", { claims: { iat: now() - 600 } },
     "STS-OAUTH-0737"],
    ["an iat in the future", { claims: { iat: now() + 600 } },
     "STS-OAUTH-0737"]
  ];
  for (const one of popCases) {
    await fresh();
    await refusedBy("PoP: " + one[0], {
      "OAuth-Client-Attestation": attestationShaped(),
      "OAuth-Client-Attestation-PoP": popShaped(one[1]) }, one[2],
    "invalid_client");
  }
  await fresh();
  await refusedBy("a challenge never issued", {
    "OAuth-Client-Attestation": attestationShaped(),
    "OAuth-Client-Attestation-PoP": popShaped({ claims: {
      challenge: "not-one-this-server-issued-ever" } }) },
  "STS-OAUTH-0739", "use_attestation_challenge");
  await fresh();
  const spentPop = popShaped();
  const firstPop = await postForm(parUrl, params, {
    "OAuth-Client-Attestation": attestationShaped(),
    "OAuth-Client-Attestation-PoP": spentPop });
  await refusedBy("the same PoP again", {
    "OAuth-Client-Attestation": attestationShaped(),
    "OAuth-Client-Attestation-PoP": spentPop }, "STS-OAUTH-0740",
  "invalid_client");
  await fresh();
  await refusedBy("an attestation outside token68", {
    "OAuth-Client-Attestation": attestationShaped() + " x",
    "OAuth-Client-Attestation-PoP": popShaped() }, "STS-OAUTH-0720",
  "invalid_client");
  await fresh();
  await refusedBy("neither a PoP nor a DPoP proof", {
    "OAuth-Client-Attestation": attestationShaped() }, "STS-OAUTH-0743",
  "invalid_client");
  await refusedBy("no attestation at all", {}, "STS-OAUTH-0751",
                  "invalid_client");
  await ok(realmApi + "/config/set",
           { key: "oauth2.clientAttestationMaxAgeS", value: "600" },
           "set the attestation freshness window to 600 s");
  await fresh();
  await refusedBy("an attestation older than the window", {
    "OAuth-Client-Attestation": attestationShaped({ claims: {
      iat: now() - 3600, exp: now() + 3600 } }),
    "OAuth-Client-Attestation-PoP": popShaped() }, "STS-OAUTH-0730",
  "use_fresh_attestation");
  await ok(realmApi + "/config/reset",
           { key: "oauth2.clientAttestationMaxAgeS" },
           "put the freshness window back");
  check("i1. each attestation refusal at PAR is invalid_client with its " +
        "code on the realm's audit log and none in the answer: typ " +
        "(0722), an HMAC alg (0723), a missing sub, exp or cnf (0727), " +
        "expiry and a future iat (0728), a private cnf key (0729), " +
        "another client's sub (0731), a stranger's x5c (0725)", function () {
    assert.deepStrictEqual(problems.filter(function (one) {
      return /^attestation:/.test(one);
    }), []);
  });
  check("i2. each PoP refusal likewise: typ (0733), a key the attestation " +
        "does not bind (0734), a missing jti or aud (0735), the token " +
        "endpoint or two audiences (0736), an iat ten minutes either side " +
        "(0737)", function () {
    assert.deepStrictEqual(problems.filter(function (one) {
      return /^PoP:/.test(one);
    }), []);
  });
  check("i3. a challenge never issued is use_attestation_challenge (0739); " +
        "a PoP spent once is a replay (0740); a field outside token68 " +
        "(0720), no proof at all (0743) and no attestation (0751) are " +
        "invalid_client; an attestation older than " +
        "clientAttestationMaxAgeS is 400 use_fresh_attestation (0730)",
        function () {
    assert.strictEqual(firstPop.status, HttpStatus.CREATED, firstPop.raw
      .slice(0, 300));
    assert.deepStrictEqual(problems.filter(function (one) {
      return !/^(attestation|PoP):/.test(one);
    }), []);
  });

  log.info("=== h. paranoid PKI mode: the attester's certificate (#1360) ===");
  const mayNotSign = attesterOf("Paranoid Attester " + Date.now(),
                                { keyEncipherment: true });
  await ok(realmApi + "/config/set",
           { key: "oauth2.clientAttestationTrustAnchors",
             value: attester.rootPem + "\n" + mayNotSign.rootPem },
           "trusted a second attester, whose leaf may not sign");
  await ok(realmApi + "/config/set", { key: "pki.paranoid", value: "on" },
           "turned paranoid PKI mode on in this realm");
  const asAttester = function (who) {
    log.debug("Entering asAttester().");
    log.debug("Leaving asAttester().");
    return postForm(tokenUrl, cc, {
      "OAuth-Client-Attestation": attestationFor(who, combinedId, k1),
      DPoP: dpopProof(k1, tokenUrl) });
  };
  r = await asAttester(mayNotSign);
  check("in force, an attester whose keyUsage forbids signing is refused",
        function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
  });
  r = await asAttester(attester);
  check("and one that may sign, whose chain names no list, is accepted",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 400));
  });
  await ok(realmApi + "/config/set",
           { key: "pki.paranoidClientAttestation", value: false },
           "turned the client attestation row off");
  r = await asAttester(mayNotSign);
  check("with the row off the first is accepted again", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 400));
  });

  assert.ok(checks >= FLOOR, "only " + checks + " checks ran; a section " +
                                             "has stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_client_attestation")
  .description("OAuth 2.0 Attestation-Based Client Authentication over the " +
               "wire (#229).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
