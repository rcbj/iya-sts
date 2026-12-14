// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_fapi2.js
//
// ---------------------------------------------------------------------------
// THE FAPI 2.0 SECURITY PROFILE, OVER THE WIRE (#140, 2026-09-22).
//
// A throwaway realm (left behind) carrying `oauth2.fapi=2-security`:
//
//   a. GET /oauth2/fapi reports FAPI 2.0 with its own table.
//   b. DISCOVERY: code alone, PAR required, PS256/ES256/EdDSA, and no public
//      or secret client method.
//   c. REGISTRATION refuses a public client, client_secret_jwt, code
//      id_token and RS256, and takes private_key_jwt on ES256.
//   d. PAR: an authorization request not pushed, a push without client
//      authentication, without PKCE and without redirect_uri, a client
//      assertion with an array aud and one dated two minutes ahead — all
//      refused.
//   e. THE FLOW: pushed, signed in (the ordinary consent rules — a global
//      consent counts under 2.0), a code for 60 seconds at most, an unbound
//      token refused and a DPoP-bound one issued PS256.
//   f. NO ROTATION: the refresh token is redeemed twice.
//   g. THE PORTAL signs its person in under FAPI 2.0 (PAR, code, DPoP).
//   h. TLS: BCP 195 — TLS 1.3 preferred, TLS 1.2 only with an ECDHE AES-GCM
//      suite, a CBC suite refused.
//   i. D12 (#444), `tests/fapi2_units.js` over the wire: the report's
//      no-rotation row; DPoP's algorithms and the client methods in
//      discovery; registration (ES256 and a loopback http address taken;
//      EdDSA refused as discovery says, STS-REG-0185; an http address
//      elsewhere, 0176, and a 1024-bit RSA key refused; 0175, 0177, 0178
//      off the audit log); section d's codes as the wire records them
//      (STS-OAUTH-0573 and 0590 the profile's, 0021, 0160 and 0283 the
//      general gates', which answer before fapi.js's 0589 and 0574); an
//      assertion ten seconds ahead taken and an nbf two minutes ahead
//      refused (0007); a client_secret_basic client refused (0421, not the
//      units file's 0580); a request_uri of 599 seconds when 600 is
//      configured; rotation forced by oauth2.refreshTokenRotation; a code
//      refused after 62 seconds. Not carried (class (d)): the predicates
//      as functions, the exemption list as a constant (the portal's
//      sign-in, g, is its observable half), and FAPI 1.0's own consent and
//      rotation (sts_fapi_baseline.js's).
//
// OWNED HERE (local: true): this repository's own authorization server.
// ---------------------------------------------------------------------------

// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require("./url_match.js");
// The sign-in screen over `/authn-api` (#571).
const authnSignin = require("./authn_signin");
const assert = require("assert");
const nodeCrypto = require("crypto");
const tls = require("tls");
const serviceTrust = require("../tools/service_trust.js");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const portalSignin = require("./portal_signin.js");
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
var log = bunyan.createLogger({ name: "sts_fapi2",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp();
const REALM = ("fapi2-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                               .slice(0, 31);
const R = "/realm/" + REALM;
const realmApi = base + R + "/admin-api";
const REDIRECT = "https://rp.fapi2.example.test/cb";
const PASSWORD = "fapi-Two-Passw0rd!-" + String(Date.now()).slice(-6);
const ALICE = names.usernameFor("fapi2-alice");
const SCOPE = "openid profile email";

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

function decode(jwt) {
  log.debug("Entering decode().");
  const parts = String(jwt).split(".");
  log.debug("Leaving decode().");
  return { header: JSON.parse(Buffer.from(parts[0], "base64url")
                                .toString("utf8")),
           claims: JSON.parse(Buffer.from(parts[1], "base64url")
                                .toString("utf8")) };
}

function pkce() {
  log.debug("Entering pkce().");
  const verifier = nodeCrypto.randomBytes(32).toString("base64url");
  log.debug("Leaving pkce().");
  return { verifier: verifier,
           challenge: nodeCrypto.createHash("sha256").update(verifier)
             .digest("base64url") };
}

// Where a redirect to REDIRECT put its parameters, or null.
function atClient(r) {
  log.debug("Entering atClient().");
  if (!(r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) ||
      !urls.isAt(r.location, REDIRECT)) {
    log.debug("Leaving atClient(). Not at the client.");
    return null;
  }
  const url = new URL(r.location);
  log.debug("Leaving atClient().");
  return url.searchParams;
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
// answer leaves it or is a page. `onConsent` answers a consent screen.
async function follow(b, first, who, onConsent) {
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
      const signed = await signIn(b, where, who);
      r = signed;
      continue;
    }
    // THE CONSENT SCREEN IS A PAGE OF THE SIGN-IN SURFACE SINCE #576: its
    // view and its answer are `/authn-api/consent`'s, through the one
    // helper, with this browser's jar; the answer is read as the form's 303.
    if (authnSignin.isConsent(where) && onConsent) {
      onConsent.shown += 1;
      r = await authnSignin.consentWithJar(where, "allow", b.jar);
      continue;
    }
    r = await b.go("GET", where);
  }
  log.debug("Leaving follow(). " + r.status);
  return r;
}

// An EC P-256 key the client proves possession of, and its public JWK.
function clientKey(kid) {
  log.debug("Entering clientKey().");
  const pair = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = pair.publicKey.export({ format: "jwk" });
  jwk.kid = kid;
  jwk.use = "sig";
  jwk.alg = "ES256";
  log.debug("Leaving clientKey().");
  return { privateKey: pair.privateKey, jwk: jwk };
}

// RFC 7523 section 3's client assertion, signed ES256.
function assertion(clientId, key, aud) {
  log.debug("Entering assertion().");
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "ES256", typ: "JWT", kid: key.jwk.kid };
  const claims = { iss: clientId, sub: clientId, aud: aud,
                   jti: nodeCrypto.randomBytes(12).toString("base64url"),
                   iat: now, exp: now + 60 };
  const input = Buffer.from(JSON.stringify(header)).toString("base64url") +
                "." + Buffer.from(JSON.stringify(claims))
                  .toString("base64url");
  const sig = nodeCrypto.sign("sha256", Buffer.from(input),
    { key: key.privateKey, dsaEncoding: "ieee-p1363" });
  log.debug("Leaving assertion().");
  return input + "." + sig.toString("base64url");
}

// The parameters a redirect to REDIRECT carried, query or fragment.
function paramsAt(r) {
  log.debug("Entering paramsAt().");
  if (!(r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) ||
      !urls.isAt(r.location, REDIRECT)) {
    log.debug("Leaving paramsAt(). Not at the client.");
    return null;
  }
  const url = new URL(r.location);
  log.debug("Leaving paramsAt().");
  return url.hash ? new URLSearchParams(url.hash.slice(1)) : url.searchParams;
}

// Sign a JWT with the client's EC key (ES256).
function signEs256(header, claims, key) {
  log.debug("Entering signEs256().");
  const input = Buffer.from(JSON.stringify(header)).toString("base64url") +
                "." + Buffer.from(JSON.stringify(claims)).toString("base64url");
  const sig = nodeCrypto.sign("sha256", Buffer.from(input),
    { key: key, dsaEncoding: "ieee-p1363" });
  log.debug("Leaving signEs256().");
  return input + "." + sig.toString("base64url");
}

// A JWS this realm signed, verified against its JWKS by kid; the claims.
function verifyWithJwks(jwt, jwks) {
  log.debug("Entering verifyWithJwks().");
  const parts = String(jwt).split(".");
  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString());
  const jwk = jwks.keys.filter(function (k) {
    return k.kid === header.kid;
  })[0];
  assert.ok(jwk, "no JWKS key " + header.kid);
  const key = nodeCrypto.createPublicKey({ key: jwk, format: "jwk" });
  const data = Buffer.from(parts[0] + "." + parts[1]);
  const sig = Buffer.from(parts[2], "base64url");
  let ok = false;
  switch (header.alg) {
    case "PS256":
      ok = nodeCrypto.verify("sha256", data, { key: key,
        padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 32 }, sig);
      break;
    case "ES256":
      ok = nodeCrypto.verify("sha256", data, { key: key,
                                               dsaEncoding: "ieee-p1363" },
                                                 sig);
      break;
    case "RS256":
      ok = nodeCrypto.verify("sha256", data, key, sig);
      break;
  }
  assert.ok(ok, "the " + header.alg + " signature does not verify");
  log.debug("Leaving verifyWithJwks().");
  return { header: header,
           claims: JSON.parse(Buffer.from(parts[1], "base64url").toString()) };
}

function halfHash(value) {
  log.debug("Entering halfHash().");
  const digest = nodeCrypto.createHash("sha256").update(String(value), "ascii")
    .digest();
  log.debug("Leaving halfHash().");
  return digest.subarray(0, 16).toString("base64url");
}

// A TLS handshake with the main port, as `options` asks. Resolves with the
// protocol and cipher, or the error. VERIFIED against the service's chain
// (tools/service_trust.js), and it REJECTS when this client refused the
// server's certificate: a check here that a suite is refused must not pass
// on a stale anchor refusing the handshake instead.
function handshake(options) {
  log.debug("Entering handshake().");
  const url = new URL(base);
  return new Promise(function (resolve, reject) {
    const socket = tls.connect(Object.assign({
      host: url.hostname, port: Number(url.port || 443),
      servername: url.hostname, ca: serviceTrust.trustedCa()
    }, options), function () {
      const answer = { ok: true, protocol: socket.getProtocol(),
                       cipher: socket.getCipher().name };
      socket.end();
      log.debug("Leaving handshake(). " + answer.protocol);
      resolve(answer);
    });
    socket.on("error", function (e) {
      log.debug("Leaving handshake(). " + e.message);
      if (serviceTrust.isUntrusted(e)) {
        reject(new Error("the server's certificate did not verify " +
          "against the service's chain (" + e.code + ": " + e.message +
          "); that is the anchor, not a refusal"));
        return;
      }
      resolve({ ok: false, error: e.message });
    });
  });
}

// How many rows of this realm's audit log carry `code`, waited for briefly
// until there are more than `above` (default 0): the row is written as the
// refusal is sent.
async function codeCount(code, above) {
  log.debug("Entering codeCount(). " + code);
  const floor = Number(above || 0);
  let n = 0;
  for (let i = 0; i < 20; i += 1) {
    const r = await send(realmApi + "/audit?per=500&code=" +
                         encodeURIComponent(code));
    n = Number((r.body && r.body.matched) || 0);
    if (n > floor) {
      break;
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 150);
    });
  }
  log.debug("Leaving codeCount(). " + n);
  return n;
}

function sleep(ms) {
  log.debug("Entering sleep().");
  log.debug("Leaving sleep().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// D12 (#444): what `tests/fapi2_units.js` asked of fapi.js in process, asked
// of the realm over the wire. `f` carries test()'s client and helpers.
async function unitsOverTheWire(f) {
  log.debug("Entering unitsOverTheWire().");
  log.info("=== i. the profile's rules, as fapi2_units.js held them ===");
  const report = (await send(base + R + "/oauth2/fapi")).body;
  check("i/A. the report carries the no-rotation row, and no FAPI 1.0 row",
        function () {
    const ids = report.requirements.map(function (row) {
      return row.id;
    });
    assert.ok(ids.indexOf("no-rotation") >= 0, JSON.stringify(ids));
    assert.ok(/FAPI 2.0 Security Profile/.test(report.specification),
              report.specification);
  });
  check("i/I. discovery: DPoP's algorithms and the client methods are the " +
        "profile's, and no signed request object is required (that is " +
        "Message Signing's)", function () {
    (f.disco.dpop_signing_alg_values_supported || []).forEach(function (a) {
      assert.ok(["PS256", "ES256", "EdDSA"].indexOf(a) >= 0, a);
    });
    assert.ok((f.disco.dpop_signing_alg_values_supported || []).length > 0);
    f.disco.token_endpoint_auth_methods_supported.forEach(function (m) {
      assert.ok(["private_key_jwt", "tls_client_auth",
                 "self_signed_tls_client_auth"].indexOf(m) >= 0, m);
    });
    assert.notStrictEqual(f.disco.require_signed_request_object, true);
  });

  // D. REGISTRATION, its codes read off the audit log.
  const register = function (overrides) {
    return postJson(base + R + "/oauth2/register",
                    Object.assign({}, f.metadata, overrides));
  };
  // THE PROFILE ALLOWS EdDSA (5.4.1), BUT THIS SERVICE SIGNS NO ID TOKEN
  // WITH IT: discovery leaves it out, and registration agrees with
  // discovery (STS-REG-0185), where fapi2_units.js asked the profile's
  // filter alone. The wire is asserted.
  let r = await register({ id_token_signed_response_alg: "ES256" });
  check("i/D. an ID Token signed ES256 registers (5.4.1)", function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.raw.slice(0, 300));
  });
  r = await register({ id_token_signed_response_alg: "EdDSA" });
  const r185 = await codeCount("STS-REG-0185");
  check("i/D. EdDSA, which discovery does not list for ID Tokens, is " +
        "refused as an algorithm this service does not sign with " +
        "(STS-REG-0185)", function () {
    assert.ok(f.disco.id_token_signing_alg_values_supported
      .indexOf("EdDSA") < 0);
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
    assert.ok(r185 >= 1, String(r185));
  });
  r = await register({ redirect_uris: ["http://127.0.0.1:9000/cb"] });
  check("i/D. a loopback http redirect URI registers (5.3.2.2 item 8)",
        function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.raw.slice(0, 300));
  });
  const loopback = r.body;
  r = await register({ redirect_uris: ["http://rp.fapi2.example.test/cb"] });
  check("i/B. an http redirect URI anywhere else does not", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
  });
  const rsa1024 = nodeCrypto.generateKeyPairSync("rsa",
    { modulusLength: 1024 }).publicKey.export({ format: "jwk" });
  rsa1024.kid = "rsa1024-" + STAMP;
  r = await register({ jwks: { keys: [rsa1024] },
                       token_endpoint_auth_signing_alg: "PS256" });
  check("i/D. a 1024-bit RSA key is refused", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
  });
  const regCodes = {};
  for (const code of ["STS-REG-0175", "STS-REG-0177", "STS-REG-0178"]) {
    regCodes[code] = await codeCount(code);
  }
  check("i/D. registration's refusals are recorded STS-REG-0175 (the key), " +
        "0177 (RS256) and 0178 (code id_token)", function () {
    Object.keys(regCodes).forEach(function (code) {
      assert.ok(regCodes[code] >= 1, JSON.stringify(regCodes));
    });
  });

  // B. THE PUSH AT A LOOPBACK http ADDRESS, and the codes of section d.
  const nowB = Math.floor(Date.now() / 1000);
  const loopAuth = { client_id: loopback.client_id,
    client_assertion_type:
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: signEs256({ alg: "ES256", typ: "JWT", kid: f.pub.kid },
      { iss: loopback.client_id, sub: loopback.client_id, aud: f.issuer,
        jti: nodeCrypto.randomBytes(12).toString("base64url"), iat: nowB,
        exp: nowB + 60 }, f.pair.privateKey) };
  r = await f.push(Object.assign({}, f.params,
                   { redirect_uri: "http://127.0.0.1:9000/cb" }), loopAuth);
  check("i/B. a push to that loopback http address is accepted (5.3.2.2 " +
        "item 8)", function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.raw.slice(0, 300));
  });
  // ON THE WIRE THE GENERAL GATES ANSWER FIRST for two of them: a push
  // without client authentication is STS-OAUTH-0021 (client
  // authentication), never fapi.js's 0589, and one without redirect_uri is
  // STS-OAUTH-0160, never 0574; an array aud is STS-OAUTH-0283. PKCE (0573)
  // and the future iat (0590) are the profile's own.
  const pushCodes = {};
  for (const code of ["STS-OAUTH-0573", "STS-OAUTH-0590", "STS-OAUTH-0021",
                      "STS-OAUTH-0160", "STS-OAUTH-0283", "STS-REG-0176"]) {
    pushCodes[code] = await codeCount(code);
  }
  check("i/B, J, E. section d's refusals are recorded: STS-OAUTH-0573 (no " +
        "PKCE), 0590 (an assertion dated ahead), 0021 (an unauthenticated " +
        "push), 0160 (no redirect_uri), 0283 (an array aud); and the http " +
        "address elsewhere STS-REG-0176", function () {
    Object.keys(pushCodes).forEach(function (code) {
      assert.ok(pushCodes[code] >= 1, JSON.stringify(pushCodes));
    });
  });
  const unreached = (await codeCount("STS-OAUTH-0589")) +
                    (await codeCount("STS-OAUTH-0574"));
  check("i/J. fapi.js's own STS-OAUTH-0589 and 0574 are not what a client " +
        "meets", function () {
    assert.strictEqual(unreached, 0, String(unreached));
  });

  // E. TIMESTAMPS: ten seconds ahead is taken; an nbf two minutes ahead is
  // not.
  const now = Math.floor(Date.now() / 1000);
  r = await f.push(f.params, f.clientAuth({ iat: now + 10, nbf: now + 5 }));
  check("i/E. a client assertion dated ten seconds ahead is accepted " +
        "(5.3.2.1 item 13)", function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.raw.slice(0, 300));
  });
  // The units file had the profile refuse a future nbf (0590); a client
  // meets the assertion's own verification first, which refuses an nbf not
  // yet reached as STS-OAUTH-0007 (invalid_client). The wire is asserted.
  const before = await codeCount("STS-OAUTH-0007");
  r = await f.push(f.params, f.clientAuth({ nbf: now + 120 }));
  const after = await codeCount("STS-OAUTH-0007", before);
  check("i/E. an nbf two minutes ahead is refused invalid_client, " +
        "STS-OAUTH-0007", function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
    assert.ok(after > before, before + " -> " + after);
  });

  // C. A CLIENT METHOD THE PROFILE REFUSES, registered through the
  // management API (which the registration endpoint would not take).
  const secretId = "f2-secret-" + STAMP.toLowerCase().slice(-10);
  const secret = "fapi2-units-" + STAMP + "-secret";
  const made = await postJson(realmApi + "/applications/create",
    { identifier: secretId, name: secretId, protocols: ["oauth2"],
      fields: { oauthClientId: [secretId], oauthClientSecret: secret,
                oauthTokenEndpointAuthMethod: "client_secret_basic",
                oauthRedirectUri: [REDIRECT],
                oauthGrantType: ["authorization_code",
                                 "client_credentials"] } });
  const basic = "Basic " + Buffer.from(secretId + ":" + secret)
    .toString("base64");
  const c421 = await codeCount("STS-OAUTH-0421");
  r = await send(base + R + "/oauth2/par", { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded",
               Authorization: basic },
    body: form(f.params) });
  const c421after = await codeCount("STS-OAUTH-0421", c421);
  // The units file had fapi.js refuse the method (0580); a client meets
  // the server's own list first: the method is not in
  // token_endpoint_auth_methods_supported, STS-OAUTH-0421 at the push.
  check("i/C. a client_secret_basic client is refused at the push as a " +
        "method the server does not list, STS-OAUTH-0421", function () {
    assert.strictEqual(made.status, HttpStatus.OK, made.raw.slice(0, 300));
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
    assert.ok(c421after > c421, c421 + " -> " + c421after);
  });
  r = await send(base + R + "/oauth2/token", { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded",
               Authorization: basic },
    body: form({ grant_type: "client_credentials" }) });
  check("i/C. and at the token endpoint: no token", function () {
    assert.ok(r.status === HttpStatus.BAD_REQUEST || r
      .status === HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
    assert.ok(!(r.body && r.body.access_token), r.raw.slice(0, 300));
  });

  // G. A request_uri lives under 600 seconds even when 600 is configured.
  await ok(realmApi + "/config/set", { key: "oauth2.parRequestUriLifetimeS",
                                       value: "600" },
           "asked for request_uris of 600 seconds");
  r = await f.push(f.params);
  check("i/G. with 600 configured a request_uri is given 599 seconds " +
        "(5.3.2.2 item 12)", function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.raw.slice(0, 300));
    assert.strictEqual(r.body.expires_in, 599, r.raw.slice(0, 300));
  });
  await ok(realmApi + "/config/reset",
           { key: "oauth2.parRequestUriLifetimeS" }, "put it back");

  // F. ROTATION FORCED: oauth2.refreshTokenRotation turns it on.
  await ok(realmApi + "/config/set", { key: "oauth2.refreshTokenRotation",
                                       value: "true" },
           "forced refresh token rotation in the realm");
  // A FRESH PKCE PAIR EACH TIME: RFC 9700 mode refuses a code_challenge
  // already used in this realm (section 2.1.1).
  const issue = async function () {
    const fresh = pkce();
    const pushed = await f.push(Object.assign({}, f.params,
      { code_challenge: fresh.challenge }));
    const back = await follow(f.alice, await f.alice.go("GET",
      R + "/oauth2/authorize?" + form({ client_id: f.client.client_id,
                                        request_uri: pushed.body.request_uri
                                      })), ALICE, { shown: 0 });
    return { code: (paramsAt(back) || new URLSearchParams()).get("code"),
             verifier: fresh.verifier,
             where: back.status + " " + String(back.location).slice(0, 200) };
  };
  let code = await issue();
  let t = await f.token({ grant_type: "authorization_code", code: code.code,
                          redirect_uri: REDIRECT,
                          code_verifier: code.verifier }, true);
  const rt = t.body && t.body.refresh_token;
  const once = await f.token({ grant_type: "refresh_token",
                               refresh_token: rt }, true);
  const twice = await f.token({ grant_type: "refresh_token",
                                refresh_token: rt }, true);
  check("i/F. with oauth2.refreshTokenRotation the refresh token rotates: " +
        "its second redemption is refused", function () {
    assert.strictEqual(t.status, HttpStatus.OK, code.where + " " + t.raw
      .slice(0, 300));
    assert.strictEqual(once.status, HttpStatus.OK, once.raw.slice(0, 300));
    assert.ok(once.body.refresh_token &&
              once.body.refresh_token !== rt, "not rotated");
    assert.strictEqual(twice.status, HttpStatus.BAD_REQUEST, twice.raw.slice(0,
      300));
  });
  await ok(realmApi + "/config/reset", { key: "oauth2.refreshTokenRotation" },
           "put rotation back");

  // G. A CODE LIVES 60 SECONDS AT MOST (5.3.2.1 item 11): one held for 62
  // seconds is refused.
  code = await issue();
  log.info("  (holding a code for 62 seconds)");
  await sleep(62000);
  t = await f.token({ grant_type: "authorization_code", code: code.code,
                      redirect_uri: REDIRECT,
                      code_verifier: code.verifier }, true);
  check("i/G. a code presented after 62 seconds is refused invalid_grant",
        function () {
    assert.ok(code.code, "no code was issued: " + code.where);
    assert.strictEqual(t.status, HttpStatus.BAD_REQUEST, t.raw.slice(0, 300));
    assert.strictEqual(t.body.error, "invalid_grant", t.raw.slice(0, 300));
  });
  log.debug("Leaving unitsOverTheWire().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving the FAPI 2.0 Security Profile at " + base + R);

  log.info("=== 0. a throwaway realm " + REALM + " ===");
  await ok(base + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "FAPI 2.0 " + STAMP },
    "created the realm");
  await ok(realmApi + "/config/set", { key: "oauth2.fapi",
                                       value: "2-security" },
           "put the realm in the FAPI 2.0 Security Profile");
  await ok(realmApi + "/config/set", { key: "oauth2.openRegistration",
                                       value: true },
           "opened dynamic registration in the realm");
  // Temporary, then the person's own (#2160, `own_password.js`): the
  // sign-ins below use PASSWORD.
  await ok(realmApi + "/users/create", {
    username: ALICE, invent: false, credential: "password",
    password: ownPassword.temporaryFor(PASSWORD),
    attributes: { cn: "FAPI2 " + ALICE, givenName: "FAPI", sn: ALICE,
                  mail: ALICE + "@fapi2.test" } }, "created " + ALICE);
  await ownPassword.ownPassword(base + R, ALICE, PASSWORD,
    function (who, value) {
      return postJson(realmApi + "/users/set-password",
                      { user: who, password: value });
    });

  log.info("=== a. the report ===");
  let r = await send(base + R + "/oauth2/fapi");
  check("GET /oauth2/fapi reports FAPI 2.0 with its own table", function () {
    assert.strictEqual(r.body.profile, "2-security", r.raw.slice(0, 200));
    assert.ok(r.body.requirements.every(function (row) {
      return /^FAPI 2.0 /.test(row.section);
    }));
    assert.strictEqual(r.body.access_token_signing_alg, "PS256");
  });

  log.info("=== b. discovery ===");
  r = await send(base + R + "/.well-known/openid-configuration");
  const disco = r.body;
  const issuer = disco.issuer;
  check("discovery: code alone, PAR required, PS256/ES256/EdDSA, no public " +
        "or secret client method", function () {
    assert.deepStrictEqual(disco.response_types_supported, ["code"]);
    assert.strictEqual(disco.require_pushed_authorization_requests, true);
    disco.id_token_signing_alg_values_supported.forEach(function (alg) {
      assert.ok(["PS256", "ES256", "EdDSA"].indexOf(alg) >= 0, alg);
    });
    ["none", "client_secret_basic", "client_secret_post",
     "client_secret_jwt"].forEach(function (method) {
      assert.ok(disco.token_endpoint_auth_methods_supported
        .indexOf(method) < 0, method);
    });
  });
  const jwks = (await send(base + R + "/oauth2/jwks")).body;

  log.info("=== c. registration ===");
  const pair = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pub = pair.publicKey.export({ format: "jwk" });
  pub.kid = "f2-" + STAMP;
  pub.use = "sig";
  pub.alg = "ES256";
  const metadata = { redirect_uris: [REDIRECT],
    token_endpoint_auth_method: "private_key_jwt",
    token_endpoint_auth_signing_alg: "ES256",
    jwks: { keys: [pub] },
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"], scope: SCOPE };
  const refusedRegistration = async function (overrides, what) {
    const answer = await postJson(base + R + "/oauth2/register",
                                  Object.assign({}, metadata, overrides));
    check(what, function () {
      assert.strictEqual(answer.status, HttpStatus.BAD_REQUEST, answer.raw
        .slice(0, 300));
    });
  };
  await refusedRegistration({ token_endpoint_auth_method: "none" },
                            "a public client is refused (5.3.2.1 item 3)");
  await refusedRegistration({ token_endpoint_auth_method: "client_secret_jwt" },
                            "client_secret_jwt is refused (item 6)");
  await refusedRegistration({ response_types: ["code id_token"] },
                            "code id_token is refused (5.3.2.2 item 1)");
  await refusedRegistration({ id_token_signed_response_alg: "RS256" },
                            "RS256 is refused (5.4.1)");
  r = await postJson(base + R + "/oauth2/register", metadata);
  check("a private_key_jwt client on ES256 is registered", function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.raw.slice(0, 400));
  });
  const client = r.body;
  for (const one of SCOPE.split(" ")) {
    await ok(realmApi + "/consent/grant-global-consent",
             { client: client.client_id, scope: one },
             "consented " + one + " for everybody");
  }
  const assertion = function (overrides) {
    const now = Math.floor(Date.now() / 1000);
    return signEs256({ alg: "ES256", typ: "JWT", kid: pub.kid },
      Object.assign({ iss: client.client_id, sub: client.client_id,
        aud: issuer, jti: nodeCrypto.randomBytes(12).toString("base64url"),
        iat: now, exp: now + 60 }, overrides || {}), pair.privateKey);
  };
  const clientAuth = function (overrides) {
    return { client_id: client.client_id,
             client_assertion_type:
               "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
             client_assertion: assertion(overrides) };
  };
  const dpopKey = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const dpopProof = function (url) {
    const jwk = dpopKey.publicKey.export({ format: "jwk" });
    return signEs256({ typ: "dpop+jwt", alg: "ES256", jwk: jwk },
      { jti: nodeCrypto.randomBytes(12).toString("base64url"), htm: "POST",
        htu: url, iat: Math.floor(Date.now() / 1000) }, dpopKey.privateKey);
  };
  const tokenUrl = base + R + "/oauth2/token";
  const token = function (fields, proof) {
    const headers = { "Content-Type": "application/x-www-form-urlencoded" };
    if (proof) {
      headers.DPoP = dpopProof(tokenUrl);
    }
    return send(tokenUrl, { method: "POST", headers: headers,
      body: form(Object.assign(clientAuth(), fields)) });
  };
  const parUrl = base + R + "/oauth2/par";
  const push = function (params, auth) {
    return send(parUrl, { method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form(Object.assign(auth === undefined ? clientAuth() : auth,
                               params)) });
  };

  log.info("=== d. PAR ===");
  const alice = browser("alice");
  const p = pkce();
  const params = { response_type: "code", redirect_uri: REDIRECT,
    scope: SCOPE, state: "st-" + STAMP, code_challenge: p.challenge,
    code_challenge_method: "S256" };
  r = await alice.go("GET", R + "/oauth2/authorize?" + form(Object.assign(
    { client_id: client.client_id }, params)));
  check("an authorization request that was not pushed is refused (5.3.2.2 " +
        "item 3)", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.status + " " + r
      .location);
  });
  r = await push(params, { client_id: client.client_id });
  check("a push without client authentication is refused (item 4)",
        function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
  });
  r = await push(Object.assign({}, params, { code_challenge: "",
                                             code_challenge_method: "" }));
  check("a push without PKCE is refused (item 5)", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
  });
  r = await push(Object.assign({}, params, { redirect_uri: "" }));
  check("a push without redirect_uri is refused (item 6)", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 300));
  });
  r = await push(params, clientAuth({ aud: [issuer] }));
  check("a client assertion whose aud is an array is refused (5.3.2.1 " +
        "item 8)", function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
  });
  r = await push(params, clientAuth({ iat: Math.floor(Date.now() / 1000) +
                                            120 }));
  check("a client assertion dated two minutes ahead is refused (item 13)",
        function () {
    assert.ok(r.status === HttpStatus.BAD_REQUEST || r
      .status === HttpStatus.UNAUTHORIZED, r.raw.slice(0, 300));
  });

  log.info("=== e. the flow ===");
  r = await push(params);
  check("a pushed request is accepted, its request_uri under 600 seconds",
        function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.raw.slice(0, 300));
    assert.ok(r.body.expires_in < 600, String(r.body.expires_in));
  });
  const consent = { shown: 0 };
  r = await follow(alice, await alice.go("GET", R + "/oauth2/authorize?" +
    form({ client_id: client.client_id, request_uri: r.body.request_uri })),
    ALICE, consent);
  const back = paramsAt(r);
  check("the code comes back with iss, and the global consent counted (the " +
        "ordinary rules under 2.0)", function () {
    assert.ok(back && back.get("code"), r.status + " " + r.location + " " +
              String(r.text).slice(0, 300));
    assert.strictEqual(back.get("iss"), issuer);
    assert.strictEqual(consent.shown, 0, "consent screens: " + consent.shown);
  });
  let t = await token({ grant_type: "authorization_code",
                        code: back.get("code"),
                        redirect_uri: REDIRECT, code_verifier: p.verifier });
  check("a token request with no binding is refused (5.3.2.1 item 4)",
        function () {
    assert.strictEqual(t.status, HttpStatus.BAD_REQUEST, t.raw.slice(0, 300));
  });
  // That refusal SPENT the code: a code is presented once, whatever the
  // outcome (RFC 6749 section 4.1.2, #424). The bound request needs a
  // fresh one, pushed and authorized again.
  r = await push(params);
  r = await follow(alice, await alice.go("GET", R + "/oauth2/authorize?" +
    form({ client_id: client.client_id, request_uri: r.body.request_uri })),
    ALICE, { shown: 0 });
  const code = (paramsAt(r) || new URLSearchParams()).get("code");
  check("the code a refused request presented is refused again, and a " +
        "fresh authorization gives another", function () {
    assert.ok(code && code !== back.get("code"),
              r.status + " " + r.location);
  });
  t = await token({ grant_type: "authorization_code", code: code,
                    redirect_uri: REDIRECT, code_verifier: p.verifier }, true);
  check("with DPoP it is issued, signed PS256", function () {
    assert.strictEqual(t.status, HttpStatus.OK, t.raw.slice(0, 400));
    assert.strictEqual(t.body.token_type, "DPoP");
    assert.strictEqual(verifyWithJwks(t.body.access_token, jwks).header.alg,
                       "PS256");
    assert.ok(t.body.refresh_token, "no refresh token");
  });

  log.info("=== f. no rotation ===");
  const refresh = t.body.refresh_token;
  const first = await token({ grant_type: "refresh_token",
                              refresh_token: refresh }, true);
  const second = await token({ grant_type: "refresh_token",
                               refresh_token: refresh }, true);
  check("the refresh token is not rotated: it is redeemed twice (5.3.2.1 " +
        "item 9)", function () {
    assert.strictEqual(first.status, HttpStatus.OK, first.raw.slice(0, 300));
    assert.strictEqual(second.status, HttpStatus.OK, second.raw.slice(0, 300));
  });

  log.info("=== g. the portal ===");
  // THE STATIC PORTAL (#568) signs in IN THE BROWSER, as the public client
  // `sts-user-portal` with PKCE and a DPoP-bound token — the one public client
  // besides the console a FAPI profile lets through (`fapi.js`
  // PUBLIC_CLIENT_EXEMPT) — so the sign-in is driven the way its runtime
  // drives it, and the account API answers the person.
  let portalProblem = "";
  let portalMe = null;
  try {
    const portal = await portalSignin.signInToThePortal(absolute(R), ALICE,
      null, { password: PASSWORD });
    portalMe = await portal.api("GET", "/account-api/me");
  } catch (e) {
    portalProblem = String((e && e.message) || e);
  }
  check("the portal signs its person in under FAPI 2.0 — pushed, code, " +
        "PKCE, DPoP-bound — and its account API answers them", function () {
    assert.strictEqual(portalProblem, "", portalProblem.slice(0, 600));
    assert.ok(portalMe && portalMe.status === HttpStatus.OK && portalMe.json &&
              portalMe.json.user.username === ALICE,
              portalMe ? portalMe.text.slice(0, 300) : "no answer");
  });

  log.info("=== h. TLS ===");
  if (/^https:/.test(base)) {
    const preferred = await handshake({});
    check("TLS 1.3 is what a modern client gets", function () {
      assert.strictEqual(preferred.protocol, "TLSv1.3",
                         JSON.stringify(preferred));
    });
    // TLS 1.3 ONLY BY DEFAULT SINCE #429. FAPI 2.0 section 5.2.2 allows
    // TLS 1.2 with BCP 195's suites and requires no more than TLS 1.2, so
    // either answer conforms; what is asserted is that the main port does
    // what this service says it does — read from /admin-api/listeners.
    const listeners = await send(base + "/admin-api/listeners", {});
    const twelveOn = !!(listeners.body && listeners.body.process &&
                        listeners.body.process.tls12);
    const gcm = await handshake({ maxVersion: "TLSv1.2",
      ciphers: "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256" });
    check(twelveOn
      ? "TLS 1.2 is on here, and accepted with an ECDHE AES-GCM suite " +
        "(BCP 195)"
      : "TLS 1.2 is refused: the main port is TLS 1.3 only, the default " +
        "(#429)", function () {
      if (twelveOn) {
        assert.ok(gcm.ok && gcm.protocol === "TLSv1.2", JSON.stringify(gcm));
      } else {
        assert.strictEqual(gcm.ok, false, JSON.stringify(gcm));
      }
    });
    const cbc = await handshake({ maxVersion: "TLSv1.2",
      ciphers: "ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES128-SHA:AES128-SHA" });
    check("and refused with a CBC suite BCP 195 does not recommend",
          function () {
      assert.strictEqual(cbc.ok, false, JSON.stringify(cbc));
    });
  } else {
    log.info("  (the service is plain HTTP here; TLS is not checked)");
  }

  await unitsOverTheWire({ issuer: issuer, disco: disco, metadata: metadata,
    client: client, push: push, token: token, params: params, alice: alice,
    clientAuth: clientAuth, pub: pub, pair: pair });

  assert.ok(checks >= 40, "only " + checks + " checks ran; a section has " +
                                             "stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_fapi2")
  .description("The FAPI 2.0 Security Profile over the wire (#140).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
