// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_device_key_binding.js
//
// ---------------------------------------------------------------------------
// RFC 8628 DEVICE AUTHORIZATION AND OPENID CONNECT KEY BINDING (#150,
// 2026-09-26), over HTTP, in a throwaway realm.
//
//   1. DISCOVERY: the device authorization endpoint and grant, bound_key,
//      and ML-DSA among the DPoP algorithms.
//   2. THE DEVICE FLOW: codes with a DPoP proof; authorization_pending, then
//      slow_down; the person finds the code on /portal/device (a wrong one
//      is refused) and approves it.
//   3. KEY BINDING at the device_code grant: no c_s256 is refused; the right
//      one gets a DPoP-bound token and an ID Token with cnf.jwk and
//      typ dpop+id_token; a second redemption is refused.
//   4. REFRESH: another key is refused, the same key re-binds.
//   5. SECTION 7: the bound ID Token as a token exchange subject_token
//      without a proof from its key is refused.
//   6. THE AUTHORIZATION REQUEST: bound_key without dpop_jkt is refused; with
//      an ML-DSA-44 key the code flow issues an ID Token bound to an AKP key.
//   7. KEY BINDING OFF (#315): `oauth2.keyBinding` false in the realm.
//      bound_key leaves discovery; a request carrying it without dpop_jkt
//      is not refused, the scope is not granted and nothing is bound; a
//      refresh of the grant bound in 4 still needs its key, and drops the
//      scope.
//
// AND D12 (#444, 2026-11-15), what `tests/device_key_binding.js` held in
// process that a client sees, each read off the realm's audit log: before
// the device code in 3 is redeemed, no proof at all (STS-OAUTH-0701, the
// key-bound device code's own refusal, which comes first), a c_s256 that
// is not the code's (0703), a proof header's jwk carrying private material
// (0101) or of another key type than its alg (0102); in 5 the unproved
// presentation (0707). STS-OAUTH-0702 (a bound_key code redeemed with no
// proof) has no door over the wire: bound_key requires dpop_jkt at the
// authorization request, and a code bound by dpop_jkt is refused
// invalid_grant without a proof before Key Binding is asked. Not carried
// (class (d)): the device codes held under their digests, the user code's
// normalisation and the interval arithmetic of the store (only the answers
// are on the wire, and sections 2 and 3 assert them).
//
// OWNED HERE (local: true): this repository's authorization server, portal
// and API. Since #568 the person approves on the STATIC portal: signed in as
// it signs in (`portal_signin.js`), `/portal/device` its operation's answer
// drawn by its renderers, Approve that form's operation (200, not 303).
// ---------------------------------------------------------------------------

// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require("./url_match.js");
// The sign-in screen over `/authn-api` (#571).
const authnSignin = require("./authn_signin");
const assert = require("assert");
const crypto = require("crypto");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const registry = require("./sts_applications.js");
const PORTAL_SIGNIN = require("./portal_signin.js");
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
var log = bunyan.createLogger({ name: "sts_device_key_binding",
                                level: appconfig.LOG_LEVEL ||
                                       process.env.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var root = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp();
const TAG = STAMP.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 12);
const REALM = "kb-" + TAG;
const base = root + "/realm/" + REALM;
const api = base + "/admin-api";
const PERSON = names.usernameFor("kb-person");
const PASSWORD = "Kb-" + crypto.randomBytes(9).toString("base64url") + "-Aa1!";
const RP_REDIRECT = "https://rp.keybinding.example/cb";
const TOKEN = base + "/oauth2/token";
const DEVICE = base + "/oauth2/device_authorization";
const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function payloadOf(jwt) {
  log.debug("Entering payloadOf().");
  log.debug("Leaving payloadOf().");
  return JSON.parse(Buffer.from(String(jwt).split(".")[1], "base64url")
    .toString("utf8"));
}

// A cookie jar that keeps each cookie's Path, as a browser does: the two
// realms are on one host, and their session cookies share names, so a jar
// keyed by name alone lets the provider realm's sign-in overwrite the OP
// realm's session.
function jar() {
  log.debug("Entering jar().");
  const cookies = {};
  log.debug("Leaving jar().");
  return {
    header: function header(url) {
      log.debug("Entering header().");
      const at = new URL(url).pathname;
      const out = Object.keys(cookies).map(function (k) {
        return cookies[k];
      }).filter(function (c) {
        return at === c.path || at.indexOf(c.path.replace(/\/?$/, "/")) ===
          0 || c.path === "/";
      }).sort(function (a, b) {
        return b.path.length - a.path.length;
      }).map(function (c) {
        return c.name + "=" + c.value;
      }).join("; ");
      log.debug("Leaving header().");
      return out;
    },
    take: function take(response, url) {
      log.debug("Entering take().");
      const set = typeof response.headers.getSetCookie === "function"
        ? response.headers.getSetCookie() : [];
      set.forEach(function (line) {
        const pair = line.split(";")[0];
        const eq = pair.indexOf("=");
        const name = pair.slice(0, eq).trim();
        const value = pair.slice(eq + 1).trim();
        const p = (/;\s*path=([^;]*)/i.exec(line) || [])[1];
        const cpath = p ? p.trim() :
          new URL(url).pathname.replace(/\/[^/]*$/, "") || "/";
        const key = name + " " + cpath;
        if (/Max-Age=0/i.test(line) || value === "") {
          delete cookies[key];
        } else {
          cookies[key] = { name: name, value: value, path: cpath };
        }
      });
      log.debug("Leaving take().");
      return set;
    }
  };
}

async function hop(who, method, url, opts) {
  log.debug("Entering hop(). " + method + " " + url);
  const o = opts || {};
  const headers = Object.assign({}, o.headers || {});
  let body;
  if (o.form) {
    body = new URLSearchParams(o.form).toString();
    headers["content-type"] = "application/x-www-form-urlencoded";
  } else if (o.json !== undefined) {
    body = JSON.stringify(o.json);
    headers["content-type"] = "application/json";
  }
  if (who && who.header(url)) {
    headers.cookie = who.header(url);
  }
  const r = await fetch(url, { method: method, headers: headers,
                               body: body, redirect: "manual" });
  if (who) {
    who.take(r, url);
  }
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in hop(): " + ((e && e.message) || e));
    json = null;
  }
  const location = r.headers.get("location") || "";
  log.debug("Leaving hop(). " + r.status);
  if (process.env.CA_TRACE) {
    log.info("HOP " + method + " " + url + " -> " + r.status + " " +
             (location || ""));
  }
  return { status: r.status, text: text, json: json,
           location: location ? new URL(location, url).toString() : "" };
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

async function ok(url, payload, what) {
  log.debug("Entering ok().");
  const r = await hop(null, "POST", url, { json: payload || {} });
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
    "POST " + url + " should have " + what + "; it answered " + r.status +
    " " + r.text.slice(0, 400));
  log.debug("Leaving ok().");
  return r.json;
}

// Signs `username` in at the screen `location` names, over `/authn-api`
// (#571), keeping this jar's cookies; answered in `hop()`'s shape, read as
// the form's 303 was.
async function signInHere(who, location, username) {
  log.debug("Entering signInHere(). " + username);
  const answer = await authnSignin.submit(base, location,
    { action: "login", username: username, password: PASSWORD },
    { cookie: who.header(location) });
  who.take({ headers: answer.headers }, location);
  const like = authnSignin.responseLike(answer);
  log.debug("Leaving signInHere(). " + answer.next);
  return { status: like.status, text: answer.text || "", json: answer.json,
           location: answer.location };
}

// Follows redirects inside this service, signing the person in on the
// realm's screen and allowing a consent screen, until the answer leaves the
// service or is a page.
async function follow(who, first) {
  log.debug("Entering follow().");
  let r = first;
  for (let i = 0; i < 20; i++) {
    // THE SIGN-IN SCREEN IS A STATIC PAGE OVER `/authn-api` SINCE #571:
    // signed in through the one helper where the flow is sent to it.
    if ((r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) &&
        /\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(r.location)) {
      r = await signInHere(who, r.location, PERSON);
      continue;
    }
    // THE CONSENT SCREEN IS A PAGE OF THE SIGN-IN SURFACE SINCE #576:
    // answered over `/authn-api/consent` through the one helper, this jar
    // kept, and read as the 303 the form was answered with.
    if ((r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) &&
        authnSignin.isConsent(r.location)) {
      const answer = await authnSignin.consentFor(r.location,
                                                  who.header(r.location));
      who.take({ headers: answer.headers }, r.location);
      r = { status: authnSignin.responseLike(answer).status,
            text: answer.text || "", json: answer.json,
            location: answer.location };
      continue;
    }
    if (!(r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) ||
        !urls.isUnder(r.location, root + "/")) {
      break;
    }
    r = await hop(who, "GET", r.location);
  }
  log.debug("Leaving follow(). " + r.status);
  return r;
}

function authorizeUrl(client, extra) {
  log.debug("Entering authorizeUrl().");
  const verifier = crypto.randomBytes(32).toString("base64url");
  const q = new URLSearchParams(Object.assign({
    response_type: "code", client_id: client.client_id,
    redirect_uri: RP_REDIRECT, scope: "openid", state: "s-" + TAG,
    // A FRESH NONCE PER REQUEST (2026-10-13): in RFC 9700 mode, which product
    // implies, a nonce that went with a redeemed code is refused as a second
    // transaction reusing the first's (section 2.1.1) — section 7's plain
    // flow met exactly that in single-node.
    nonce: "n-" + TAG + "-" + crypto.randomBytes(6).toString("hex"),
    code_challenge: crypto.createHash("sha256")
      .update(verifier).digest("base64url"),
    code_challenge_method: "S256" }, extra || {}));
  log.debug("Leaving authorizeUrl().");
  return { url: base + "/oauth2/authorize?" + q.toString(),
           verifier: verifier };
}

function sha256(text) {
  log.debug("Entering sha256().");
  log.debug("Leaving sha256().");
  return crypto.createHash("sha256").update(String(text), "ascii")
    .digest("base64url");
}

// A DPoP key: ES256 or one of the three ML-DSA algorithms (kty AKP).
function newKey(alg) {
  log.debug("Entering newKey(). " + alg);
  const pq = /^ML-DSA-/.test(alg);
  const pair = pq ? crypto.generateKeyPairSync(alg.toLowerCase())
    : crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const j = pair.publicKey.export({ format: "jwk" });
  const jwk = pq ? { kty: "AKP", alg: alg, pub: j.pub }
    : { kty: "EC", crv: j.crv, x: j.x, y: j.y };
  const canonical = pq
    ? JSON.stringify({ alg: jwk.alg, kty: jwk.kty, pub: jwk.pub })
    : JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  log.debug("Leaving newKey().");
  return { alg: alg, pq: pq, privateKey: pair.privateKey, jwk: jwk,
           jkt: crypto.createHash("sha256").update(canonical, "utf8")
             .digest("base64url") };
}

function proof(key, htu, extra) {
  log.debug("Entering proof().");
  const header = { typ: "dpop+jwt", alg: key.alg, jwk: key.jwk };
  const payload = Object.assign({ jti: crypto.randomBytes(16)
    .toString("base64url"), htm: "POST", htu: htu,
    iat: Math.floor(Date.now() / 1000) }, extra || {});
  const input = Buffer.from(JSON.stringify(header)).toString("base64url") +
    "." + Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = key.pq
    ? crypto.sign(null, Buffer.from(input, "ascii"), key.privateKey)
    : crypto.sign("sha256", Buffer.from(input, "ascii"),
                  { key: key.privateKey, dsaEncoding: "ieee-p1363" });
  log.debug("Leaving proof().");
  return input + "." + signature.toString("base64url");
}

function headerOf(jwt) {
  log.debug("Entering headerOf().");
  log.debug("Leaving headerOf().");
  return JSON.parse(Buffer.from(String(jwt).split(".")[0], "base64url")
    .toString("utf8"));
}

// THE CODES ARE RECORDED, NEVER SENT (D12): read off this realm's audit log.
async function codeCount(code) {
  log.debug("Entering codeCount(). " + code);
  const r = await fetch(api + "/audit?per=500&code=" +
                        encodeURIComponent(code));
  const body = await r.json();
  log.debug("Leaving codeCount().");
  return Number((body && body.matched) || 0);
}

async function codesSettle(code, atLeast) {
  log.debug("Entering codesSettle(). " + code);
  let n = await codeCount(code);
  for (let i = 0; i < 40 && n < atLeast; i += 1) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 150);
    });
    n = await codeCount(code);
  }
  log.debug("Leaving codesSettle(). " + n);
  return n;
}

// One refused token request, its error, and the code it is recorded under.
async function refusedAt(code, fields, dpop, what) {
  log.debug("Entering refusedAt(). " + code);
  const before = await codeCount(code);
  const headers = dpop ? { DPoP: dpop } : {};
  const r = await hop(null, "POST", TOKEN, { form: fields,
                                             headers: headers });
  const after = await codesSettle(code, before + 1);
  check("refused invalid_dpop_proof, recorded " + code + ": " + what,
        function () {
    assert.strictEqual(r.json && r.json.error, "invalid_dpop_proof",
                       r.text.slice(0, 300));
    assert.ok(!/STS-[A-Z]+-\d{4}/.test(r.text), r.text.slice(0, 300));
    assert.ok(after > before, code + " " + before + " -> " + after);
  });
  log.debug("Leaving refusedAt().");
  return r;
}

async function register(extra) {
  log.debug("Entering register().");
  const r = await hop(null, "POST", base + "/oauth2/register", { json:
    Object.assign({ redirect_uris: [RP_REDIRECT],
      token_endpoint_auth_method: "client_secret_post",
      grant_types: ["authorization_code", "refresh_token", DEVICE_GRANT,
                    EXCHANGE_GRANT],
      response_types: ["code"], scope: "openid offline_access bound_key",
      client_name: "Device " + TAG }, extra || {}) });
  assert.strictEqual(r.status, HttpStatus.CREATED, "registration: " + r.text
    .slice(0, 300));
  log.debug("Leaving register().");
  return r.json;
}

function form(client, fields) {
  log.debug("Entering form().");
  log.debug("Leaving form().");
  return Object.assign({ client_id: client.client_id,
                         client_secret: client.client_secret }, fields);
}

async function test() {
  log.debug("Entering test().");
  log.info("=== 0. a throwaway realm " + REALM + " ===");
  await ok(root + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "Key Binding " + TAG },
    "created the realm");
  await ok(api + "/config/set", { key: "oauth2.openRegistration",
                                  value: true }, "opened registration");
  await ok(api + "/config/set", { key: "oauth2.deviceAuthorization",
                                  value: true }, "turned the device flow on");
  await ok(api + "/config/set", { key: "oauth2.deviceCodeIntervalS",
                                  value: 1 }, "shortened the interval");
  await registry.ensurePerson(base, PERSON, PASSWORD);

  log.info("=== 1. discovery ===");
  const as = (await hop(null, "GET", base +
                        "/.well-known/oauth-authorization-server")).json;
  check("the device endpoint and grant, bound_key and every post-quantum " +
        "DPoP algorithm are published", function () {
    assert.strictEqual(as.device_authorization_endpoint, DEVICE);
    assert.ok(as.grant_types_supported.indexOf(DEVICE_GRANT) >= 0);
    assert.ok(as.scopes_supported.indexOf("bound_key") >= 0);
    // Every post-quantum JWS algorithm since 2026-12-08, not ML-DSA alone.
    ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s",
     "SLH-DSA-SHAKE-128s", "ML-DSA-44-ES256", "ML-DSA-65-ES256",
     "ML-DSA-65-ES384", "ML-DSA-87-ES384", "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519",
     "ML-DSA-87-Ed448"].forEach(function (alg) {
      assert.ok(as.dpop_signing_alg_values_supported.indexOf(alg) >= 0, alg);
    });
  });

  log.info("=== 2. the device flow ===");
  const client = await register();
  const key = newKey("ES256");
  const started = await hop(null, "POST", DEVICE, {
    form: form(client, { scope: "openid offline_access bound_key" }),
    headers: { DPoP: proof(key, DEVICE) } });
  const codes = started.json || {};
  const pending = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: DEVICE_GRANT, device_code: codes.device_code }) });
  // POLL AGAIN FOR A MOMENT (cluster, 2026-10-28): the record's
  // lastPolledAt is written on the node the first poll landed on and
  // reaches the other through the change log, so a second poll through the
  // balancer can meet a node that has not seen the first and answer
  // authorization_pending once more. Up to eight polls, all inside the
  // one-second interval set above: whichever node answers twice says
  // slow_down. A bounded re-read, never an unbounded one.
  let slow = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: DEVICE_GRANT, device_code: codes.device_code }) });
  for (let attempt = 0; attempt < 7 && slow.json &&
       slow.json.error === "authorization_pending"; attempt++) {
    slow = await hop(null, "POST", TOKEN, { form: form(client, {
      grant_type: DEVICE_GRANT, device_code: codes.device_code }) });
  }
  check("codes are issued; polling answers authorization_pending, then " +
        "slow_down", function () {
    assert.strictEqual(started.status, HttpStatus.OK, started.text.slice(0,
      300));
    assert.ok(/^[A-Z]{4}-[A-Z]{4}$/.test(codes.user_code), codes.user_code);
    assert.strictEqual(codes.verification_uri, base + "/portal/device");
    assert.ok(codes.verification_uri_complete.indexOf("user_code=" +
      codes.user_code.replace("-", "")) > 0);
    assert.strictEqual(pending.json.error, "authorization_pending",
                       pending.text.slice(0, 200));
    assert.strictEqual(slow.json.error, "slow_down", slow.text.slice(0, 200));
  });

  // THE PERSON, AS THE STATIC PORTAL SIGNS THEM IN (#568): `/portal/device`
  // is drawn from `/account-api/device`'s answer by the portal's renderers,
  // and the approval is that page's form sent to the operation mirroring it.
  const browser = jar();
  const portal = await PORTAL_SIGNIN.signInToThePortal(base, PERSON, null,
                                                       { password: PASSWORD });
  const wrong = await portal.page("/portal/device",
                                  { user_code: "ZZZZ-ZZZZ" });
  const found = await portal.draw("/portal/device", { user_code:
    new URL(codes.verification_uri_complete).searchParams.get("user_code") });
  check("a wrong code finds nothing; the right one shows the client and " +
        "scopes before anything is approved", function () {
    assert.strictEqual(wrong.status, HttpStatus.NOT_FOUND, String(wrong.text)
      .slice(0, 200));
    assert.strictEqual(found.status, HttpStatus.OK,
                       JSON.stringify(found.json).slice(0, 300));
    assert.ok(/id="device-request"/.test(found.html));
    assert.ok(found.html.indexOf("Device " + TAG) >= 0);
    assert.ok(found.html.indexOf("bound_key") >= 0);
  });
  const approved = await portal.act("/portal/device",
    { action: "approve", user_code: codes.user_code });
  check("the person approves", function () {
    assert.ok(approved.status === HttpStatus.OK && approved.json && approved
      .json.ok,
              String(approved.text).slice(0, 300));
  });

  log.info("=== 3. Key Binding at the device_code grant ===");
  // D12 (device_key_binding.js 1, 2): what a proof may not be, by code,
  // before the grant is redeemed — none of these spends the device code.
  const grant = form(client, { grant_type: DEVICE_GRANT,
                               device_code: codes.device_code });
  // A device code bound to a key answers its own refusal first: 0701.
  await refusedAt("STS-OAUTH-0701", grant, null,
                  "a key-bound device code redeemed with no DPoP proof");
  await refusedAt("STS-OAUTH-0703", grant,
                  proof(key, TOKEN, { c_s256: sha256("not the code") }),
                  "a c_s256 that is not the hash of the code");
  const exported = key.privateKey.export({ format: "jwk" });
  await refusedAt("STS-OAUTH-0101", grant,
                  proof(Object.assign({}, key, { jwk: Object.assign({},
                    key.jwk, { d: exported.d }) }), TOKEN,
                        { c_s256: sha256(codes.device_code) }),
                  "a proof header's jwk carrying private material");
  await refusedAt("STS-OAUTH-0102", grant,
                  proof(Object.assign({}, key, { alg: "RS256" }), TOKEN,
                        { c_s256: sha256(codes.device_code) }),
                  "a proof header's jwk whose key type is not its alg's");
  const noHash = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: DEVICE_GRANT, device_code: codes.device_code }),
    headers: { DPoP: proof(key, TOKEN) } });
  const issued = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: DEVICE_GRANT, device_code: codes.device_code }),
    headers: { DPoP: proof(key, TOKEN,
                           { c_s256: sha256(codes.device_code) }) } });
  const twice = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: DEVICE_GRANT, device_code: codes.device_code }),
    headers: { DPoP: proof(key, TOKEN,
                           { c_s256: sha256(codes.device_code) }) } });
  const idToken = (issued.json || {}).id_token;
  check("no c_s256 is refused; the right one gets a bound ID Token, once",
        function () {
    assert.strictEqual(noHash.json.error, "invalid_dpop_proof",
                       noHash.text.slice(0, 200));
    assert.strictEqual(issued.status, HttpStatus.OK, issued.text.slice(0, 300));
    assert.strictEqual(issued.json.token_type, "DPoP");
    assert.strictEqual(headerOf(idToken).typ, "dpop+id_token");
    assert.deepStrictEqual(payloadOf(idToken).cnf.jwk, key.jwk);
    assert.strictEqual(payloadOf(issued.json.access_token).cnf.jkt, key.jkt);
    assert.strictEqual(twice.json.error, "invalid_grant");
  });

  log.info("=== 4. refresh ===");
  const other = newKey("ES256");
  const stolen = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: "refresh_token", refresh_token: issued.json.refresh_token }),
    headers: { DPoP: proof(other, TOKEN) } });
  const renewed = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: "refresh_token", refresh_token: issued.json.refresh_token }),
    headers: { DPoP: proof(key, TOKEN) } });
  check("a refresh with another key is refused; the same key re-binds",
        function () {
    assert.strictEqual(stolen.json.error, "invalid_dpop_proof",
                       stolen.text.slice(0, 200));
    assert.strictEqual(renewed.status, HttpStatus.OK, renewed.text.slice(0,
      300));
    assert.deepStrictEqual(payloadOf(renewed.json.id_token).cnf.jwk,
                           key.jwk);
  });

  log.info("=== 5. section 7: a bound ID Token presented ===");
  const unproved = await codeCount("STS-OAUTH-0707");
  const bare = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: EXCHANGE_GRANT, subject_token: idToken,
    subject_token_type: "urn:ietf:params:oauth:token-type:id_token" }) });
  const proved = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: EXCHANGE_GRANT, subject_token: idToken,
    subject_token_type: "urn:ietf:params:oauth:token-type:id_token" }),
    headers: { DPoP: proof(key, TOKEN) } });
  check("without a proof from its key it is refused; with one it is not " +
        "refused for the key", function () {
    assert.strictEqual(bare.json.error, "invalid_dpop_proof",
                       bare.text.slice(0, 200));
    assert.ok(!proved.json || proved.json.error !== "invalid_dpop_proof",
              proved.text.slice(0, 200));
  });
  const unprovedAfter = await codesSettle("STS-OAUTH-0707", unproved + 1);
  check("the unproved presentation is recorded STS-OAUTH-0707", function () {
    assert.ok(unprovedAfter > unproved, unproved + " -> " + unprovedAfter);
  });

  log.info("=== 6. the authorization request, and ML-DSA ===");
  // THE REQUEST THAT SUCCEEDS GOES FIRST, BECAUSE IT SIGNS THE PERSON IN.
  // RFC 9700 section 4.11.2 (product mode implies that mode): an error is
  // redirected to the client only once somebody is signed in, and is shown
  // as a 400 otherwise. Until #568 this jar was signed in by the portal's
  // device approval above; since then the portal signs in with a jar of its
  // own, so the refused request, sent first, was shown rather than
  // redirected, in product mode only.
  const pq = newKey("ML-DSA-44");
  const asked = authorizeUrl(client, { scope: "openid bound_key",
                                       dpop_jkt: pq.jkt });
  const landed = await follow(browser, await hop(browser, "GET", asked.url));
  const code = new URL(landed.location || RP_REDIRECT).searchParams
    .get("code");
  const pqIssued = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: "authorization_code", code: code, redirect_uri: RP_REDIRECT,
    code_verifier: asked.verifier }),
    headers: { DPoP: proof(pq, TOKEN, { c_s256: sha256(code) }) } });
  const naked = authorizeUrl(client, { scope: "openid bound_key" });
  const refused = await follow(browser, await hop(browser, "GET",
                                                   naked.url));
  check("bound_key without dpop_jkt is refused; an ML-DSA-44 key binds the " +
        "ID Token", function () {
    assert.ok(/[?&]error=invalid_request/.test(refused.location),
              refused.status + " " + refused.location);
    assert.ok(code, landed.status + " " + landed.location);
    assert.strictEqual(pqIssued.status, HttpStatus.OK, pqIssued.text.slice(0,
      300));
    assert.deepStrictEqual(payloadOf(pqIssued.json.id_token).cnf.jwk,
                           pq.jwk);
    assert.strictEqual(payloadOf(pqIssued.json.access_token).cnf.jkt,
                       pq.jkt);
  });

  log.info("=== 7. Key Binding turned off (#315) ===");
  // What an OpenID Connect Core relying party that knows nothing of Key
  // Binding does: asks for every advertised scope, with no dpop_jkt and no
  // DPoP proof. The idptools.com debugger was refused this on testidp.
  await ok(api + "/config/set", { key: "oauth2.keyBinding", value: false },
           "turned Key Binding off");
  const asOff = (await hop(null, "GET", base +
                           "/.well-known/oauth-authorization-server")).json;
  const plain = authorizeUrl(client, { scope: "openid bound_key" });
  const plainLanded = await follow(browser, await hop(browser, "GET",
                                                       plain.url));
  const plainCode = new URL(plainLanded.location || RP_REDIRECT)
    .searchParams.get("code");
  const plainIssued = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: "authorization_code", code: plainCode,
    redirect_uri: RP_REDIRECT, code_verifier: plain.verifier }) });
  check("off: bound_key is not advertised, a request carrying it is not " +
        "refused, and nothing is granted or bound", function () {
    assert.ok(asOff.scopes_supported.indexOf("bound_key") < 0);
    assert.ok(asOff.scopes_supported.indexOf("openid") >= 0);
    assert.ok(plainCode, plainLanded.status + " " + plainLanded.location);
    assert.strictEqual(plainIssued.status, HttpStatus.OK,
                       plainIssued.text.slice(0, 300));
    assert.ok(String(plainIssued.json.scope || "").split(" ")
      .indexOf("bound_key") < 0, plainIssued.json.scope);
    assert.notStrictEqual(headerOf(plainIssued.json.id_token).typ,
                          "dpop+id_token");
    assert.ok(!payloadOf(plainIssued.json.id_token).cnf);
  });
  // The grant bound in section 4 is refreshed with the setting off: its key
  // check stays (it reads the grant's kb_jkt, not the setting), and the
  // scope the reply reports no longer holds bound_key.
  const boundRefresh = (renewed.json && renewed.json.refresh_token) ||
    issued.json.refresh_token;
  const offStolen = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: "refresh_token", refresh_token: boundRefresh }),
    headers: { DPoP: proof(other, TOKEN) } });
  const offRenewed = await hop(null, "POST", TOKEN, { form: form(client, {
    grant_type: "refresh_token", refresh_token: boundRefresh }),
    headers: { DPoP: proof(key, TOKEN) } });
  check("off: a grant bound before keeps its key check on refresh, and is " +
        "no longer reported as bound_key", function () {
    assert.strictEqual(offStolen.json.error, "invalid_dpop_proof",
                       offStolen.text.slice(0, 200));
    assert.strictEqual(offRenewed.status, HttpStatus.OK, offRenewed.text
      .slice(0, 300));
    assert.ok(String(offRenewed.json.scope || "").split(" ")
      .indexOf("bound_key") < 0, offRenewed.json.scope);
  });

  assert.ok(checks >= 15, "only " + checks + " checks ran");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

new Command()
  .description("RFC 8628 device authorization and OpenID Connect Key " +
    "Binding (#150), and turning it off (#315), over HTTP.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
