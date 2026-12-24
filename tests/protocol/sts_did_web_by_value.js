// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_did_web_by_value.js
//
// ---------------------------------------------------------------------------
// A did:web AN ADMINISTRATOR ENROLS BY VALUE, AND THE KEY PINNED WITH IT, OVER
// HTTP.
//
// D12 (#444): what of `tests/siop.js` can be seen from outside about a did:web
// nobody proved, which `sts_siop_did_web.js` (enrolled by proof) does not ask.
// The test peer publishes the documents and records each fetch. In a
// throwaway development realm:
//
//   1. ENROLLED BY VALUE: the document is fetched once, only the keys it names
//      under `authentication` are pinned, and the subject is listed as
//      enrolled by an administrator and not proved;
//   2. NOT ENROLLED: one whose document is not published, and one whose
//      document names no authentication key; one that is enrolled already,
//      for the same person or another, without fetching anything;
//   3. THE SIGN-IN: the pinned key signs the person in; the document's other
//      key does not, nor does a key the document names since.
//
// `testPeer: true`: with no peer the job is skipped and says so.
// ---------------------------------------------------------------------------

// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require("./url_match.js");
const assert = require("assert");
const crypto = require("crypto");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const registry = require("./sts_applications.js");
const consentScreen = require("./consent_screen.js");
const walletSignin = require("./wallet_signin.js");
const testPeer = require("./test_peer.js");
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
var log = bunyan.createLogger({ name: "sts_did_web_by_value",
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
const DEV = ("didval-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                             .slice(0, 31);
const CLIENT_ID = "sts-did-web-by-value";
const REDIRECT_URI = "https://rp.sts-did-web-by-value.example.test/cb";
const HOLDER = names.usernameFor("didval-holder");
const PASSWORD = "Didval-holder-" + crypto.randomBytes(9)
  .toString("base64url") + "-Aa1!";

const FLOOR = 7;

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

function realmBase(realm) {
  log.debug("Entering realmBase().");
  log.debug("Leaving realmBase().");
  return root + "/realm/" + realm;
}

// A P-256 key and its RFC 7638 thumbprint, as the pin records it.
function key() {
  log.debug("Entering key().");
  const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const j = pair.publicKey.export({ format: "jwk" });
  const jwk = { kty: "EC", crv: "P-256", x: j.x, y: j.y };
  const thumbprint = crypto.createHash("sha256").update(JSON.stringify(
    { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest("base64url");
  log.debug("Leaving key().");
  return { privateKey: pair.privateKey, jwk: jwk, thumbprint: thumbprint };
}

// The DID document: one JsonWebKey2020 method per key, `#key-<n>`, each in
// `authentication`.
function documentOf(did, keys) {
  log.debug("Entering documentOf().");
  const methods = keys.map(function (k, i) {
    return { id: did + "#key-" + (i + 1), type: "JsonWebKey2020",
             controller: did, publicKeyJwk: k.jwk };
  });
  log.debug("Leaving documentOf().");
  return { "@context": ["https://www.w3.org/ns/did/v1"], id: did,
           verificationMethod: methods,
           authentication: methods.map(function (m) {
             return m.id;
           }) };
}

// A self-issued ID Token for the DID, signed by `k`, naming it as `kid`.
function selfIssued(did, kid, k, aud, nonce) {
  log.debug("Entering selfIssued().");
  const now = Math.floor(Date.now() / 1000);
  const input = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT",
                                             kid: kid }))
    .toString("base64url") + "." +
    Buffer.from(JSON.stringify({ iss: did, sub: did, aud: aud, nonce: nonce,
                                 iat: now, exp: now + 300 }))
      .toString("base64url");
  const signature = crypto.sign("sha256", Buffer.from(input),
    { key: k.privateKey, dsaEncoding: "ieee-p1363" });
  log.debug("Leaving selfIssued().");
  return input + "." + signature.toString("base64url");
}

function jar(seed) {
  log.debug("Entering jar().");
  const cookies = {};
  String(seed || "").split(/;\s*/).forEach(function (pair) {
    const eq = pair.indexOf("=");
    if (eq > 0) {
      cookies[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
    }
  });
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
  const r = await fetch(url, { method: method, headers: headers, body: body,
                               redirect: "manual" });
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
           location: location ? new URL(location, url).toString() : "" };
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

async function setting(realm, key_, value) {
  log.debug("Entering setting(). " + realm + " " + key_);
  await ok(realmBase(realm) + "/admin-api/config/set",
           { key: key_, value: value }, realm + ": set " + key_);
  log.debug("Leaving setting().");
}

// Publishes (or replaces) the tenant's document `name` at the peer.
async function publish(view, name, doc) {
  log.debug("Entering publish(). " + name);
  const r = await hop(null, "PUT", testPeer.url() + "/t/" +
                      encodeURIComponent(view.tenant) + "/did/" + name +
                      "/did.json", { json: doc });
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok,
            "the peer refused " +
            "the document: " + r.status + " " + r.text.slice(0, 300));
  log.debug("Leaving publish().");
}

// The `did` role's fetches of `name` after `since`.
async function fetchesOf(view, name, since) {
  log.debug("Entering fetchesOf(). " + name);
  const got = await testPeer.received(view.tenant, "did", since);
  log.debug("Leaving fetchesOf().");
  return got.events.filter(function (row) {
    return row.name === name;
  });
}

// The wallet's request for a transaction the wait page `waitUrl` names.
async function walletRequest(base, who, waitUrl) {
  log.debug("Entering walletRequest().");
  const state = walletSignin.fromWaitUrl(waitUrl).state;
  const waiting = await walletSignin.view(base, who, state);
  const view = (waiting.json && waiting.json.view) || {};
  const requestUri = view.sameDevice ?
    new URL(view.sameDevice).searchParams.get("request_uri") : "";
  assert.ok(requestUri, "no request_uri on the wait page: " +
            String(waiting.text).slice(0, 300));
  const ro = await hop(null, "GET", requestUri);
  log.debug("Leaving walletRequest().");
  return payloadOf(ro.text);
}

// Answers a wallet request with an ID Token, under its response mode
// (`direct_post.jwt`, encrypted, by default), and collects in `who` where
// the response endpoint sent the wallet back. Asserts nothing: a refusal
// may come from either step. Answers { answered, collected }.
async function answerAndCollect(base, who, request, idToken, waitUrl) {
  log.debug("Entering answerAndCollect().");
  const answered = await hop(null, "POST", request.response_uri, {
    form: walletSignin.answerForm(request, { state: request.state,
                                             id_token: idToken }) });
  const back = answered.json && answered.json.redirect_uri;
  const collected = await walletSignin.collect(base, who, back || waitUrl);
  log.debug("Leaving answerAndCollect(). " + answered.status + " " +
            collected.status);
  return { answered: answered, collected: collected };
}

// An enrolment by proof of `did`, answered by `make(request)`.
async function enrol(base, who, did, make) {
  log.debug("Entering enrol().");
  const door = (await walletSignin.start(base, who,
                                         { siop: "1", enrol: "1" })).door;
  assert.strictEqual(door.status, HttpStatus.SEE_OTHER,
                     "the enrolment did not start: " +
                     door.status + " " + String(door.text).slice(0, 300));
  const request = await walletRequest(base, who, door.location);
  const out = await answerAndCollect(base, who, request, make(request),
                                     door.location);
  log.debug("Leaving enrol().");
  return out;
}

function enrolledOk(out) {
  log.debug("Entering enrolledOk().");
  log.debug("Leaving enrolledOk().");
  return out.answered.status === HttpStatus.OK && out.collected
    .status === HttpStatus.SEE_OTHER &&
         /\/portal\/self-issued\?enrolled=1/.test(out.collected.location);
}

async function rowFor(base, did) {
  log.debug("Entering rowFor().");
  const r = await hop(null, "GET", base + "/admin-api/users/" +
                      "self-issued-subjects?user=" +
                      encodeURIComponent(HOLDER));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug("Leaving rowFor().");
  return (r.json.subjects || []).filter(function (one) {
    return one.subject === did;
  })[0] || null;
}

// A sign-in through the screen's self-issued link, answered by
// `make(request)`, the authorization request followed to the code and the
// code redeemed. Answers { collected, tokens }.
async function signIn(base, make) {
  log.debug("Entering signIn().");
  const who = jar();
  const verifier = crypto.randomBytes(32).toString("base64url");
  const authorized = await hop(who, "GET", base + "/oauth2/authorize?" +
    new URLSearchParams({ response_type: "code", client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI, scope: "openid", state: "s-" + STAMP,
      nonce: "n-" + STAMP,
      code_challenge: crypto.createHash("sha256").update(verifier)
        .digest("base64url"),
      code_challenge_method: "S256" }).toString());
  // The step id is in the query in development and in the fragment in
  // product (`mode.hidesStepIds()`, `#authn=`), so it is read from either.
  const authnId = decodeURIComponent((/[?&#]authn=([^&#]+)/
    .exec(String(authorized.location || "")) || [])[1] || "");
  await hop(who, "GET", authorized.location);
  const started = await walletSignin.start(base, who,
                                           { authn: authnId, siop: "1" });
  assert.strictEqual(started.door.status, HttpStatus.SEE_OTHER,
                     "the sign-in did not " +
                     "start: " + String(started.door.text).slice(0, 300));
  const request = await walletRequest(base, who, started.door.location);
  const out = await answerAndCollect(base, who, request, make(request),
                                     started.door.location);
  let at = out.collected.status === HttpStatus.SEE_OTHER ? out.collected
    .location : "";
  for (let n = 0; n < 6 && at && urls.isUnder(at, root) &&
                  !consentScreen.isConsentScreen(at); n += 1) {
    at = (await hop(who, "GET", at)).location;
  }
  if (at) {
    const settled = await consentScreen.settleAuthorization({
      base: base, location: at, cookie: who.header() });
    at = settled.location || at;
  }
  const code = at ? new URL(at).searchParams.get("code") : null;
  const tokens = code ? await hop(null, "POST", base + "/oauth2/token", {
    form: { grant_type: "authorization_code", code: code,
            redirect_uri: REDIRECT_URI, client_id: CLIENT_ID,
            code_verifier: verifier } }) : null;
  log.debug("Leaving signIn(). code=" + !!code);
  return { collected: out.collected, answered: out.answered,
           tokens: tokens };
}

async function setUpRealm(realm) {
  log.debug("Entering setUpRealm(). " + realm);
  const base = realmBase(realm);
  // RISK SCORING (#62) is off for sts_admin_client_policies.js's reason.
  await setting(realm, "risk.assessSignIns", false);
  await setting(realm, "oid4vp.signInSelfIssued", true);
  if (process.env.TEST_PEER_CA_FILE) {
    await setting(realm, "federation.outboundCaFile",
                  process.env.TEST_PEER_CA_FILE);
  } else if (realm === DEV) {
    log.info(DEV + ": no directory is shared with the service, so the " +
             "peer's certificate is NOT verified here " +
             "(federation.outboundSkipTlsVerification, development only).");
    await setting(realm, "federation.outboundSkipTlsVerification", true);
  }
  await registry.provision(base, {
    identifier: CLIENT_ID, name: "did:web by value job",
    protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: CLIENT_ID,
              oauthGrantType: ["authorization_code"],
              oauthTokenEndpointAuthMethod: "none",
              oauthConfidential: "FALSE",
              oauthRedirectUri: [REDIRECT_URI],
              oauthResponseType: ["code"],
              oauthScope: ["openid"] },
    why: "the relying party sts_did_web_by_value.js signs its holder in for"
  });
  await registry.ensurePerson(base, HOLDER, PASSWORD);
  const signedIn = await registry.authorizationCode(base, {
    clientId: CLIENT_ID, redirectUri: REDIRECT_URI, username: HOLDER,
    password: PASSWORD, scope: "openid" });
  const view = await testPeer.tenant(testPeer.tenantId("did-" + realm),
                                     base, root);
  log.debug("Leaving setUpRealm().");
  return { base: base, browser: jar(signedIn.cookie), view: view };
}

// The person's subject enrolled by an administrator, with no proof.
function enrolByValue(base, username, did) {
  log.debug("Entering enrolByValue(). " + did);
  log.debug("Leaving enrolByValue().");
  return hop(null, "POST",
             base + "/admin-api/users/enrol-self-issued-subject",
             { json: { user: username, subject: did } });
}

function refused(r) {
  log.debug("Entering refused().");
  log.debug("Leaving refused().");
  return r.status >= HttpStatus.BAD_REQUEST &&
         r.status < HttpStatus.INTERNAL_SERVER_ERROR;
}

async function test() {
  log.debug("Entering test().");
  if (!testPeer.available()) {
    log.info(testPeer.skipReason("the https host a did:web document is " +
                                 "published on"));
    log.info("Test completed successfully.");
    log.debug("Leaving test(). No peer.");
    return;
  }
  await ok(root + "/admin-api/realms/create",
           { id: DEV, domain: DEV + ".example.net",
             name: "did:web by value",
             overrides: { "global.mode": "development" } },
           "created the realm");
  const dev = await setUpRealm(DEV);
  const base = dev.base;
  const other = names.usernameFor("didval-other");
  await registry.ensurePerson(base, other, PASSWORD);

  log.info("=== 1. enrolled by value ===");
  const did = dev.view.did.prefix + "typed";
  const signer = key();
  const spare = key();
  const doc = documentOf(did, [signer, spare]);
  doc.authentication = [did + "#key-1"];
  await publish(dev.view, "typed", doc);
  let since = await testPeer.mark(dev.view.tenant);
  const done = await enrolByValue(base, HOLDER, did);
  const row = await rowFor(base, did);
  let fetched = await fetchesOf(dev.view, "typed", since);
  check("a did:web typed for a person is enrolled after one fetch, its " +
        "authentication key alone pinned", function () {
    assert.strictEqual(done.status, HttpStatus.OK, done.text.slice(0, 300));
    assert.ok(row, "not listed");
    assert.deepStrictEqual([].concat(row.pinnedKeys || []),
                           [signer.thumbprint]);
    assert.strictEqual(fetched.length, 1, JSON.stringify(fetched));
  });
  check("it is listed as an administrator's, not as proved", function () {
    assert.strictEqual(row.proof, "admin", JSON.stringify(row));
  });

  log.info("=== 2. not enrolled ===");
  const nowhere = dev.view.did.prefix + "nowhere";
  const keyless = dev.view.did.prefix + "keyless";
  const bare = documentOf(keyless, [key()]);
  bare.authentication = [];
  await publish(dev.view, "keyless", bare);
  const refusals = [await enrolByValue(base, HOLDER, nowhere),
                    await enrolByValue(base, HOLDER, keyless)];
  const rows = [await rowFor(base, nowhere), await rowFor(base, keyless)];
  check("one whose document is not published, or names no authentication " +
        "key, is not enrolled", function () {
    refusals.forEach(function (r) {
      assert.ok(refused(r), r.status + " " + r.text.slice(0, 300));
    });
    assert.deepStrictEqual(rows, [null, null]);
  });
  since = await testPeer.mark(dev.view.tenant);
  const twice = [await enrolByValue(base, HOLDER, did),
                 await enrolByValue(base, other, did)];
  fetched = await fetchesOf(dev.view, "typed", since);
  check("one that is enrolled is refused for its person and for another, " +
        "and its document is not fetched", function () {
    twice.forEach(function (r) {
      assert.ok(refused(r), r.status + " " + r.text.slice(0, 300));
    });
    assert.strictEqual(fetched.length, 0, JSON.stringify(fetched));
  });

  log.info("=== 3. the sign-in ===");
  const answer = function (name, k) {
    return function (request) {
      return selfIssued(did, did + name, k, request.client_id,
                        request.nonce);
    };
  };
  const good = await signIn(base, answer("#key-1", signer));
  check("the pinned key signs the person in", function () {
    assert.ok(good.tokens && good.tokens.status === HttpStatus.OK,
              good.answered.text.slice(0, 300) + " / " +
              String(good.collected.text).slice(0, 300));
  });
  const wrong = await signIn(base, answer("#key-2", spare));
  check("the document's other key signs nobody in", function () {
    assert.ok(!wrong.tokens, "it signed somebody in");
  });
  const next = key();
  await publish(dev.view, "typed", documentOf(did, [next]));
  const rotated = await signIn(base, answer("#key-1", next));
  const after = await rowFor(base, did);
  check("a key the document names since signs nobody in, and the pin is " +
        "what it was", function () {
    assert.ok(!rotated.tokens, "it signed somebody in");
    assert.deepStrictEqual([].concat(after.pinnedKeys || []),
                           [signer.thumbprint]);
  });
  assert.ok(checks >= FLOOR, "only " + checks + " checks ran; a section " +
            "has stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

new Command()
  .description("A did:web an administrator enrols by value: fetched once, " +
    "pinned, refused without a key, and signed in with (#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
