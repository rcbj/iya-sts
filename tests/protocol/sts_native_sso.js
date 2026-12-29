// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_native_sso.js
//
// ---------------------------------------------------------------------------
// OPENID CONNECT NATIVE SSO FOR MOBILE APPS 1.0, AND THE DEVICE REGISTER
// (#130, 2026-09-23), over HTTP, in a throwaway realm.
//
//   1. DISCOVERY: native_sso_supported, and device_sso among the scopes.
//   2. THE FIRST APP: an authorization-code grant for `openid device_sso`
//      returns a device_secret, and its ID Token carries `ds_hash` and `sid`.
//      The device is an entry in ou=devices, owned by the person and linked to
//      the first app (/admin-api/users/devices).
//   3. THE SECOND APP, in the same Native SSO group, exchanges the ID Token
//      and the device secret (section 4) for tokens of its own in the SAME
//      session; the device now names both apps.
//   4. THE REFUSALS: a client not enabled asking for device_sso
//      (invalid_scope); a client of another group exchanging
//      (unauthorized_client); the wrong audience, a wrong secret, and RFC
//      8693's token types — none declared, and an ID Token declared an
//      access token (invalid_request).
//   5. THE SAME DEVICE AGAIN: a new sign-in whose code grant presents the
//      secret is bound to the same device and handed the same secret.
//   6. THE SESSION ENDS: once it is revoked, the exchange is refused.
//   7. REVOCATION: /oauth2/revoke takes the device secret away; the device
//      stays, and is removed through /admin-api.
//
// AND D12 (#444, 2026-11-15), what `tests/native_sso.js` held in process
// that a client sees: section 4's refusals read off the realm's audit log —
// device_sso refused to a client not enabled (STS-OAUTH-0624); RFC 8693
// section 2.1's presence rules, an actor_token with no actor_token_type and
// an actor_token_type with no token (STS-OAUTH-0626); and a token type this
// service does not exchange, the device secret as the subject or as the
// actor beside an access token (STS-OAUTH-0627). Not carried (class (d)):
// `exchangeTypeProblem()` saying nothing of the saml1/saml2 and jwt types
// (an exchange of those reaches other refusals first), the eviction order
// at devices.maxPerPerson, a registration's own members against a trusted
// software statement's, and `ownTokenKind()` — library answers.
//
// AND WHAT A RECEIVER IS TOLD (#294, for #239/#240), on a poll stream in the
// realm that takes session-presented and credential-change:
//   * the first app's device secret is a credential-change `create` whose
//     credential_type is the device secret's URN;
//   * the second app's exchange is ONE session-presented naming Native SSO —
//     the first app's session honoured for a second client, no new
//     authentication — and a refused exchange presents nothing;
//   * /oauth2/revoke of the device secret is a credential-change `revoke`
//     for the same credential type, initiating_entity `user`.
//
// OWNED HERE (local: true): this repository's authorization server and its
// management API.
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
const consentScreen = require("./consent_screen.js");
const PORTAL_SIGNIN = require("./portal_signin.js");
const ssfRoles = require("./ssf_roles.js");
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
var log = bunyan.createLogger({ name: "sts_native_sso",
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
const REALM = ("nsso-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                             .slice(0, 31);
const base = root + "/realm/" + REALM;
const api = base + "/admin-api";
const HOLDER = names.usernameFor("nsso-holder");
const PASSWORD = "Nsso-holder-" + crypto.randomBytes(9).toString("base64url") +
                 "-Aa1!";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token";
const ACCESS = "urn:ietf:params:oauth:token-type:access_token";
const DEVICE = "urn:openid:params:token-type:device-secret";
const CAEP = "https://schemas.openid.net/secevent/caep/event-type/";
const POLL = "urn:ietf:rfc:8936";
// A device's Native SSO secret as CAEP names it (common/devices.ts).
const SECRET_TYPE = "urn:iya:sts:credential-type:device-secret";
// The realm's SSF receiver: a confidential client of its own.
const RECEIVER = "nsso-receiver";
const RECEIVER_SECRET = "nsso-" + crypto.randomBytes(12).toString("hex");

// Four public clients: two in one group, one in another, one not enabled.
const APPS = {
  first: { id: "nsso-first", group: "vendor.one" },
  second: { id: "nsso-second", group: "vendor.one" },
  other: { id: "nsso-other", group: "vendor.two" },
  plain: { id: "nsso-plain", group: "" }
};
function redirectOf(app) {
  log.debug("Entering redirectOf().");
  log.debug("Leaving redirectOf().");
  return "https://" + app.id + ".example.test/cb";
}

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

function headerOf(jwt) {
  log.debug("Entering headerOf().");
  log.debug("Leaving headerOf().");
  return JSON.parse(Buffer.from(String(jwt).split(".")[0], "base64url")
    .toString("utf8"));
}

// Native SSO section 3.4 hashes `ds_hash` as OIDC Core 3.1.3.6 hashes
// at_hash: the left half of the hash of the ID Token header's own alg. That
// alg is ES384 by default since iya-sts #3598, so it is read from the header
// rather than assumed. Written out here, as OIDC Core's table, rather than
// read from the service.
const HASH_OF = {
  RS256: "sha256", PS256: "sha256", ES256: "sha256",
  RS384: "sha384", PS384: "sha384", ES384: "sha384",
  RS512: "sha512", PS512: "sha512", ES512: "sha512", EdDSA: "sha512"
};

function halfHash(value, alg) {
  log.debug("Entering halfHash(). alg=" + alg);
  const hash = HASH_OF[alg];
  if (!hash) {
    log.debug("Leaving halfHash(). No hash for " + alg + ".");
    throw new Error("this job hashes no ID Token signed " + alg);
  }
  const digest = crypto.createHash(hash).update(String(value), "ascii")
    .digest();
  log.debug("Leaving halfHash().");
  return digest.subarray(0, digest.length / 2).toString("base64url");
}

function jar() {
  log.debug("Entering jar().");
  const cookies = {};
  log.debug("Leaving jar().");
  return {
    header: function header() {
      log.debug("Entering header().");
      log.debug("Leaving header().");
      return Object.keys(cookies).map(function (k) {
        return k + "=" + cookies[k];
      }).join("; ");
    },
    take: function take(response) {
      log.debug("Entering take().");
      const set = typeof response.headers.getSetCookie === "function"
        ? response.headers.getSetCookie() : [];
      set.forEach(function (line) {
        const pair = line.split(";")[0];
        const eq = pair.indexOf("=");
        const name = pair.slice(0, eq).trim();
        const value = pair.slice(eq + 1).trim();
        if (/Max-Age=0/i.test(line) || value === "") {
          delete cookies[name];
        } else {
          cookies[name] = value;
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
  if (who && who.header()) {
    headers.cookie = who.header();
  }
  const absolute = new URL(url, base).toString();
  const r = await fetch(absolute, { method: method, headers: headers,
                                    body: body, redirect: "manual" });
  if (who) {
    who.take(r);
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
  return { status: r.status, text: text, json: json,
           location: location ? new URL(location, absolute).toString() :
                                "" };
}

function pkce() {
  log.debug("Entering pkce().");
  const verifier = crypto.randomBytes(32).toString("base64url");
  log.debug("Leaving pkce().");
  return { verifier: verifier,
           challenge: crypto.createHash("sha256").update(verifier)
             .digest("base64url") };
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

// An authorization-code grant for `app`, signing in with the password where
// the browser has no session, and redeeming the code. `extra` goes on the
// token request (a presented device_secret). Answers { authorized, tokens }.
async function codeGrant(who, app, scope, extra) {
  log.debug("Entering codeGrant(). " + app.id);
  const pair = pkce();
  let r = await hop(who, "GET", base + "/oauth2/authorize?" +
    new URLSearchParams({ response_type: "code", client_id: app.id,
      redirect_uri: redirectOf(app), scope: scope, state: "s-" + STAMP,
      nonce: "n-" + crypto.randomBytes(4).toString("hex"),
      code_challenge: pair.challenge, code_challenge_method: "S256" })
      .toString());
  const authorized = r;
  for (let n = 0; n < 8 && r.location && urls.isUnder(r.location, root) &&
                  !consentScreen.isConsentScreen(r.location); n += 1) {
    if (/\/authn\/login\?/.test(r.location)) {
      // THE SCREEN OVER `/authn-api` (#571), through the one helper, with
      // this jar's cookies; its answer's `location` is where the flow goes.
      const answer = await authnSignin.submit(base, r.location,
        { action: "login", username: HOLDER, password: PASSWORD },
        { cookie: who.header() });
      who.take({ headers: answer.headers });
      r = { status: authnSignin.responseLike(answer).status,
            text: answer.text || "", json: answer.json,
            location: answer.location };
    } else {
      r = await hop(who, "GET", r.location);
    }
  }
  const settled = await consentScreen.settleAuthorization({
    base: base, location: r.location, cookie: who.header() });
  const landed = settled.location || r.location || "";
  const url = landed ? new URL(landed) : null;
  const code = url ? url.searchParams.get("code") : null;
  const tokens = code ? await hop(null, "POST", base + "/oauth2/token",
    { form: Object.assign({ grant_type: "authorization_code", code: code,
                            redirect_uri: redirectOf(app), client_id: app.id,
                            code_verifier: pair.verifier }, extra || {}) })
    : null;
  log.debug("Leaving codeGrant(). code=" + !!code);
  return { authorized: authorized, landed: landed,
           error: url ? url.searchParams.get("error") : null,
           tokens: tokens };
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

async function exchange(app, fields) {
  log.debug("Entering exchange(). " + app.id);
  const r = await hop(null, "POST", base + "/oauth2/token", { form:
    Object.assign({ grant_type: EXCHANGE, client_id: app.id }, fields) });
  log.debug("Leaving exchange(). " + r.status);
  return r;
}

// A client-credentials token for the receiver, for the stream and the poll.
async function receiverToken() {
  log.debug("Entering receiverToken().");
  await ssfRoles.mapApplication(ssfRoles.hopOptsPost(hop), api, RECEIVER, "ssf.read ssf.manage");
  const r = await hop(null, "POST", base + "/oauth2/token", { form: {
    grant_type: "client_credentials", client_id: RECEIVER,
    client_secret: RECEIVER_SECRET, scope: "ssf.read ssf.manage" } });
  assert.ok(r.json && r.json.access_token,
            "a receiver token: " + r.text.slice(0, 300));
  log.debug("Leaving receiverToken().");
  return r.json.access_token;
}

// Everything the stream delivered, kept so a later check can count.
const SEEN = [];

// Every SET waiting on the stream, decoded, acknowledged and kept.
async function drain(token, streamId) {
  log.debug("Entering drain().");
  const auth = { Authorization: "Bearer " + token };
  const r = await hop(null, "POST", base + "/ssf/poll", { headers: auth,
    json: { stream_id: streamId, returnImmediately: true, maxEvents: 100 } });
  assert.strictEqual(r.status, HttpStatus.OK, "poll: " + r.text.slice(0, 300));
  const sets = (r.json && r.json.sets) || {};
  const jtis = Object.keys(sets);
  if (jtis.length) {
    await hop(null, "POST", base + "/ssf/poll", { headers: auth,
      json: { stream_id: streamId, ack: jtis, returnImmediately: true,
              maxEvents: 0 } });
  }
  jtis.forEach(function (jti) {
    SEEN.push(payloadOf(sets[jti]));
  });
  log.debug("Leaving drain(). " + jtis.length + " SET(s).");
}

// Waits, polling, until `predicate` is met by a SET that arrived since
// `from` (an index into SEEN): delivery follows the act on a promise.
async function waitFor(token, streamId, predicate, from) {
  log.debug("Entering waitFor().");
  let hit = null;
  for (let i = 0; i < 24 && !hit; i++) {
    await drain(token, streamId);
    hit = SEEN.slice(from).filter(predicate)[0] || null;
    if (!hit) {
      await new Promise(function (r) { setTimeout(r, 250); });
    }
  }
  log.debug("Leaving waitFor(). " + !!hit);
  return hit;
}

function eventOf(set, type) {
  log.debug("Entering eventOf().");
  log.debug("Leaving eventOf().");
  return ((set && set.events) || {})[CAEP + type] || null;
}

function presentedByNativeSso(set) {
  log.debug("Entering presentedByNativeSso().");
  const ev = eventOf(set, "session-presented");
  log.debug("Leaving presentedByNativeSso().");
  return !!ev && JSON.stringify(ev).indexOf("Native SSO") >= 0;
}

function secretChanged(changeType) {
  log.debug("Entering secretChanged().");
  log.debug("Leaving secretChanged().");
  return function (set) {
    const ev = eventOf(set, "credential-change");
    return !!ev && ev.credential_type === SECRET_TYPE &&
           ev.change_type === changeType;
  };
}

async function devicesOf() {
  log.debug("Entering devicesOf().");
  const r = await hop(null, "GET", api + "/users/devices?user=" +
                      encodeURIComponent(HOLDER));
  log.debug("Leaving devicesOf().");
  return (r.json && r.json.devices) || [];
}

async function test() {
  log.debug("Entering test().");
  log.info("=== 0. a throwaway realm " + REALM + " ===");
  await ok(root + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "Native SSO " + STAMP,
    // EVERY PERSON'S EVENTS ON AN APPLICATION'S STREAM, AS BEFORE #2234:
    // this job's receivers hear about people never signed in to them
    // (`ssf.applicationStreamScope`; the scope itself is
    // `sts_ssf_application_sessions.js`'s).
    overrides: { "ssf.applicationStreamScope": "all" } },
    "created the realm");
  for (const key of Object.keys(APPS)) {
    const app = APPS[key];
    await registry.provision(base, {
      identifier: app.id, name: "Native SSO job " + key,
      protocols: ["oauth2", "oidc"],
      fields: Object.assign({ oauthClientId: app.id,
        oauthGrantType: ["authorization_code", "refresh_token", EXCHANGE],
        oauthTokenEndpointAuthMethod: "none", oauthConfidential: "FALSE",
        oauthRedirectUri: [redirectOf(app)], oauthResponseType: ["code"],
        oauthScope: ["openid", "device_sso"] },
        app.group ? { oauthNativeSso: "TRUE",
                      oauthNativeSsoGroup: app.group } : {}),
      why: "the " + key + " app sts_native_sso.js shares a sign-in through"
    });
  }
  await registry.ensurePerson(base, HOLDER, PASSWORD);
  await registry.provision(base, {
    identifier: RECEIVER, name: "Native SSO job receiver",
    protocols: ["oauth2", "ssf"],
    fields: { oauthClientId: RECEIVER, oauthClientSecret: RECEIVER_SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_post",
              oauthGrantType: ["client_credentials"],
              oauthAllowedScope: ["ssf.read", "ssf.manage"] },
    why: "the SSF receiver sts_native_sso.js reads its CAEP events with"
  });
  const ssfToken = await receiverToken();
  const stream = await hop(null, "POST", base + "/ssf/stream", {
    headers: { Authorization: "Bearer " + ssfToken },
    json: { delivery: { method: POLL },
            events_requested: [CAEP + "session-presented",
                               CAEP + "credential-change"] } });
  check("a poll stream takes session-presented and credential-change",
        function () {
    assert.strictEqual(stream.status, HttpStatus.CREATED, stream.text.slice(0,
      400));
    const delivered = stream.json.events_delivered || [];
    assert.ok(urls.holds(delivered, CAEP + "session-presented") &&
              urls.holds(delivered, CAEP + "credential-change"),
              JSON.stringify(delivered));
  });
  const streamId = stream.json.stream_id;

  log.info("=== 1. discovery ===");
  let r = await hop(null, "GET", base + "/.well-known/openid-configuration");
  check("native_sso_supported, and device_sso among the scopes", function () {
    assert.strictEqual(r.json.native_sso_supported, true);
    assert.ok(r.json.scopes_supported.indexOf("device_sso") >= 0);
  });
  const issuer = r.json.issuer;

  log.info("=== 2. the first app ===");
  const browser = jar();
  const firstGrant = await codeGrant(browser, APPS.first,
                                     "openid device_sso");
  const firstTokens = firstGrant.tokens && firstGrant.tokens.json || {};
  const idToken = firstTokens.id_token || "";
  const claims = idToken ? payloadOf(idToken) : {};
  const secret = firstTokens.device_secret || "";
  check("the code grant returns a device_secret, and the ID Token its " +
        "ds_hash and sid", function () {
    assert.ok(firstGrant.tokens, "no code: " + firstGrant.landed);
    assert.strictEqual(firstGrant.tokens.status, HttpStatus.OK,
                       firstGrant.tokens.text.slice(0, 300));
    assert.ok(/^[A-Za-z0-9_-]{43}$/.test(secret), firstGrant.tokens.text);
    assert.strictEqual(claims.ds_hash,
                       halfHash(secret, headerOf(idToken).alg));
    assert.ok(claims.sid, JSON.stringify(claims));
  });
  let held = await devicesOf();
  check("the device is an entry in ou=devices, owned by the person, " +
        "linked to the first app, its session live", function () {
    assert.strictEqual(held.length, 1, JSON.stringify(held));
    assert.ok(/,ou=devices,/.test(held[0].dn), held[0].dn);
    assert.ok(/^uid=/i.test(held[0].owner), held[0].owner);
    assert.strictEqual(held[0].applications.length, 1);
    assert.strictEqual(held[0].nativeSso, true);
    assert.strictEqual(held[0].sessionLive, true);
  });

  const minted = await waitFor(ssfToken, streamId, secretChanged("create"),
                               0);
  check("the device secret is a CAEP credential-change create, its " +
        "credential_type the device secret's", function () {
    assert.ok(minted, JSON.stringify(SEEN).slice(0, 1500));
  });

  log.info("=== 3. the second app ===");
  let mark = SEEN.length;
  const exchanged = await exchange(APPS.second, { subject_token: idToken,
    subject_token_type: ID_TOKEN, actor_token: secret,
    actor_token_type: DEVICE, audience: issuer, scope: "openid" });
  const secondId = exchanged.json && exchanged.json.id_token ?
    payloadOf(exchanged.json.id_token) : {};
  check("the second app exchanges the ID Token and the device secret for " +
        "tokens of its own, in the same session", function () {
    assert.strictEqual(exchanged.status, HttpStatus.OK, exchanged.text.slice(0,
      400));
    assert.ok(exchanged.json.access_token && exchanged.json.id_token);
    assert.strictEqual(exchanged.json.issued_token_type, ACCESS);
    assert.strictEqual(exchanged.json.device_secret, secret);
    assert.strictEqual(secondId.sid, claims.sid);
    assert.strictEqual(secondId.aud, APPS.second.id);
    assert.strictEqual(secondId.sub, claims.sub);
  });
  const presented = await waitFor(ssfToken, streamId, presentedByNativeSso,
                                  mark);
  check("the exchange is a CAEP session-presented naming Native SSO " +
        "(#240): the first app's session honoured for a second client",
        function () {
    assert.ok(presented, JSON.stringify(SEEN.slice(mark)).slice(0, 1500));
    assert.strictEqual(presented.sub_id.format, "complex",
                       JSON.stringify(presented.sub_id));
    assert.ok(presented.sub_id.session, JSON.stringify(presented.sub_id));
  });
  await new Promise(function (r) { setTimeout(r, 1000); });
  await drain(ssfToken, streamId);
  check("and it is ONE event for the one exchange", function () {
    assert.strictEqual(SEEN.slice(mark).filter(presentedByNativeSso).length,
                       1, JSON.stringify(SEEN.slice(mark)).slice(0, 1500));
  });
  held = await devicesOf();
  check("the device now names both applications", function () {
    assert.strictEqual(held.length, 1);
    assert.strictEqual(held[0].applications.length, 2,
                       JSON.stringify(held[0]));
  });

  log.info("=== 4. the refusals ===");
  mark = SEEN.length;
  const notEnabled = await codeCount("STS-OAUTH-0624");
  const plain = await codeGrant(jar(), APPS.plain, "openid device_sso");
  check("a client not enabled for Native SSO is refused device_sso " +
        "(invalid_scope)", function () {
    assert.strictEqual(plain.error, "invalid_scope", plain.landed);
  });
  const notEnabledAfter = await codesSettle("STS-OAUTH-0624",
                                            notEnabled + 1);
  check("and the refusal is recorded STS-OAUTH-0624", function () {
    assert.ok(notEnabledAfter > notEnabled,
              notEnabled + " -> " + notEnabledAfter);
  });
  // RFC 8693 section 2.1's presence rules and the types this service
  // exchanges (native_sso.js 4a, 4b), each by its recorded code.
  const typed = [
    ["an actor_token with no actor_token_type", "STS-OAUTH-0626",
     { subject_token: idToken, subject_token_type: ID_TOKEN,
       actor_token: secret, audience: issuer }],
    ["an actor_token_type with no actor_token", "STS-OAUTH-0626",
     { subject_token: idToken, subject_token_type: ID_TOKEN,
       actor_token_type: DEVICE, audience: issuer }],
    ["a subject_token_type nobody defined", "STS-OAUTH-0627",
     { subject_token: idToken,
       subject_token_type: "urn:ietf:params:oauth:token-type:unknown",
       audience: issuer }],
    ["the device secret as the subject", "STS-OAUTH-0627",
     { subject_token: secret, subject_token_type: DEVICE,
       audience: issuer }],
    ["the device secret as the actor beside an access token",
     "STS-OAUTH-0627",
     { subject_token: idToken, subject_token_type: ACCESS,
       actor_token: secret, actor_token_type: DEVICE, audience: issuer }]
  ];
  for (const one of typed) {
    const before = await codeCount(one[1]);
    const got = await exchange(APPS.second, one[2]);
    const after = await codesSettle(one[1], before + 1);
    check("refused invalid_request and recorded " + one[1] + ": " + one[0],
          function () {
      assert.strictEqual(got.status, HttpStatus.BAD_REQUEST, got.text.slice(0,
        300));
      assert.strictEqual(got.json.error, "invalid_request",
                         got.text.slice(0, 300));
      assert.ok(!/STS-[A-Z]+-\d{4}/.test(got.text), got.text.slice(0, 300));
      assert.ok(after > before, one[1] + " " + before + " -> " + after);
    });
  }
  const refusals = [
    ["a client of another group (unauthorized_client)", APPS.other,
     { subject_token: idToken, subject_token_type: ID_TOKEN,
       actor_token: secret, actor_token_type: DEVICE, audience: issuer },
     "unauthorized_client"],
    ["the wrong audience", APPS.second,
     { subject_token: idToken, subject_token_type: ID_TOKEN,
       actor_token: secret, actor_token_type: DEVICE,
       audience: "https://elsewhere.example" }, "invalid_request"],
    ["a device secret that is not the ID Token's", APPS.second,
     { subject_token: idToken, subject_token_type: ID_TOKEN,
       actor_token: crypto.randomBytes(32).toString("base64url"),
       actor_token_type: DEVICE, audience: issuer }, "invalid_request"],
    ["no subject_token_type (RFC 8693 section 2.1)", APPS.second,
     { subject_token: idToken, actor_token: secret,
       actor_token_type: DEVICE, audience: issuer }, "invalid_request"],
    ["an ID Token declared an access token", APPS.second,
     { subject_token: idToken, subject_token_type: ACCESS },
     "invalid_request"]
  ];
  for (const one of refusals) {
    const got = await exchange(one[1], one[2]);
    check("refused: " + one[0], function () {
      assert.strictEqual(got.status, HttpStatus.BAD_REQUEST, got.text.slice(0,
        300));
      assert.strictEqual(got.json.error, one[3], got.text.slice(0, 300));
    });
  }

  await new Promise(function (r) { setTimeout(r, 1000); });
  await drain(ssfToken, streamId);
  check("a refused exchange presents nothing", function () {
    assert.strictEqual(SEEN.slice(mark).filter(presentedByNativeSso).length,
                       0, JSON.stringify(SEEN.slice(mark)).slice(0, 1500));
  });

  log.info("=== 5. the same device again ===");
  const again = await codeGrant(jar(), APPS.first, "openid device_sso",
                                { device_secret: secret });
  const againTokens = (again.tokens && again.tokens.json) || {};
  held = await devicesOf();
  check("a new sign-in presenting the secret keeps the same device and the " +
        "same secret, bound to the new session", function () {
    assert.strictEqual(againTokens.device_secret, secret,
                       again.tokens && again.tokens.text);
    assert.strictEqual(held.length, 1, JSON.stringify(held));
    assert.notStrictEqual(payloadOf(againTokens.id_token).sid, claims.sid);
  });
  const newSid = payloadOf(againTokens.id_token).sid;

  log.info("=== 6. the session ends ===");
  await ok(api + "/sessions/revoke", { key: HOLDER,
    select: "session:" + newSid }, "ended the session");
  const after = await exchange(APPS.second, {
    subject_token: againTokens.id_token, subject_token_type: ID_TOKEN,
    actor_token: secret, actor_token_type: DEVICE, audience: issuer });
  check("once the session has ended, the device secret exchanges nothing",
        function () {
    assert.strictEqual(after.status, HttpStatus.BAD_REQUEST, after.text.slice(0,
      300));
    assert.strictEqual(after.json.error, "invalid_request");
  });

  log.info("=== 7. revocation and removal ===");
  const fresh = await codeGrant(jar(), APPS.first, "openid device_sso",
                                { device_secret: secret });
  const freshTokens = (fresh.tokens && fresh.tokens.json) || {};
  mark = SEEN.length;
  const revoked = await hop(null, "POST", base + "/oauth2/revoke", { form: {
    token: secret, client_id: APPS.first.id } });
  const afterRevoke = await exchange(APPS.second, {
    subject_token: freshTokens.id_token, subject_token_type: ID_TOKEN,
    actor_token: secret, actor_token_type: DEVICE, audience: issuer });
  held = await devicesOf();
  check("/oauth2/revoke takes the secret away and the device stays",
        function () {
    assert.strictEqual(fresh.tokens.status, HttpStatus.OK, fresh.tokens.text);
    assert.strictEqual(revoked.status, HttpStatus.OK, revoked.text.slice(0,
      300));
    assert.strictEqual(afterRevoke.status, HttpStatus.BAD_REQUEST,
                       afterRevoke.text.slice(0, 300));
    assert.strictEqual(held.length, 1);
    assert.strictEqual(held[0].nativeSso, false);
  });
  const taken = await waitFor(ssfToken, streamId, secretChanged("revoke"),
                              mark);
  check("the revocation is a CAEP credential-change revoke for the device " +
        "secret, initiating_entity user", function () {
    assert.ok(taken, JSON.stringify(SEEN.slice(mark)).slice(0, 1500));
    assert.strictEqual(eventOf(taken, "credential-change").initiating_entity,
                       "user");
  });
  // The person's own page, in the browser section 2 signed in: the portal's
  // code flow rides on that sign-on session. Since #568 the portal is a
  // static application, so the flow is the one its script runs
  // (`portal_signin.js`, single sign-on on the browser's cookie) and the
  // page is `/account-api/devices`' answer drawn by its renderers.
  const portal = await PORTAL_SIGNIN.signInToThePortal(base, HOLDER, null,
    { cookie: browser.header() });
  const page = await portal.draw("/portal/devices");
  check("/portal/devices lists the device, with a Remove", function () {
    assert.strictEqual(page.status, HttpStatus.OK,
                       JSON.stringify(page.json).slice(0, 300));
    assert.ok(page.html.indexOf(held[0].id) >= 0, "the device is listed");
    assert.ok(/value="remove"/.test(page.html), "no Remove form");
  });
  await ok(api + "/users/remove-device", { user: HOLDER, id: held[0].id },
           "removed the device");
  held = await devicesOf();
  check("an administrator removes the device", function () {
    assert.strictEqual(held.length, 0, JSON.stringify(held));
  });

  assert.ok(checks >= 27, "only " + checks + " checks ran");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

new Command()
  .description("OpenID Connect Native SSO (#130): the device secret, the " +
    "ou=devices entry, the section 4 exchange and its refusals, RFC 8693's " +
    "token types, the same device again, a session ending, revocation.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
