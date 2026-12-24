// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_person_did_custody.js
//
// ---------------------------------------------------------------------------
// A PERSON'S PUBLISHED did:web: WHO HOLDS ITS KEY, AND WHAT IS REFUSED, OVER
// HTTP.
//
// D12 (#444): what of `tests/person_did.js` can be seen from outside, which
// `sts_person_did.js` does not ask already. In a throwaway realm:
//
//   1. OFF, nothing is published;
//   2. `realm` CUSTODY: a key added and a key rotated in one act each, the
//      history answered by `versionId` and by `versionTime`, a version that
//      never was refused, a wallet's act on such a DID refused, and the DID
//      preferred;
//   3. THE LIMIT: one DID more than `did.personMaxPerPerson` is refused, and
//      one deactivated makes room, and many asked for at once are held to it;
//   4. `download` CUSTODY: the private key answered once, the DID signing
//      nobody in until a wallet proves the key, and signing its person in
//      from then on;
//   5. A KEY ENROLLED FOR SIGN-IN IS NOT PUBLISHED, a DID of another
//      person's is not this person's to change, and one key enrolled for two
//      people at once is one person's.
//
// THE WALLET IS INDEPENDENT: its keys and JWS are node's own `crypto`.
// ---------------------------------------------------------------------------

"use strict";

// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require("./url_match.js");
const assert = require("assert");
const crypto = require("crypto");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const registry = require("./sts_applications.js");
const consentScreen = require("./consent_screen.js");
const portalSignin = require("./portal_signin.js");
const walletSignin = require("./wallet_signin.js");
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
var log = bunyan.createLogger({ name: "sts_person_did_custody",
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
const REALM = ("pdcu-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                             .slice(0, 31);
const base = root + "/realm/" + REALM;
const api = base + "/admin-api";
const HOLDER = names.usernameFor("pdcu-holder");
const OTHER = names.usernameFor("pdcu-other");
const PASSWORD = "Pdcu-" + crypto.randomBytes(9).toString("base64url") +
                 "-Aa1!";
const CLIENT_ID = "sts-person-did-custody-rp";
const REDIRECT_URI = "https://rp.sts-person-did-custody.example.test/cb";
const DIDS = "/portal/self-issued/dids";

const FLOOR = 14;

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

// A wallet key: P-256, its public JWK, its RFC 7638 thumbprint, and the
// did:jwk it is.
function walletKey() {
  log.debug("Entering walletKey().");
  const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const j = pair.publicKey.export({ format: "jwk" });
  const jwk = { kty: "EC", crv: "P-256", x: j.x, y: j.y };
  const thumbprint = crypto.createHash("sha256")
    .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x,
                             y: jwk.y })).digest("base64url");
  const did = "did:jwk:" + Buffer.from(JSON.stringify(jwk))
    .toString("base64url");
  log.debug("Leaving walletKey().");
  return { privateKey: pair.privateKey, jwk: jwk, thumbprint: thumbprint,
           did: did, kid: did + "#0" };
}

// A compact ES256 JWS.
function es256(header, payload, key) {
  log.debug("Entering es256().");
  const input = Buffer.from(JSON.stringify(header)).toString("base64url") +
    "." + Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = crypto.sign("sha256", Buffer.from(input),
    { key: key.privateKey, dsaEncoding: "ieee-p1363" });
  log.debug("Leaving es256().");
  return input + "." + signature.toString("base64url");
}

// A self-issued ID Token naming `did` as iss and sub, signed by `key` under
// `kid`.
function selfIssued(did, kid, key, aud, nonce) {
  log.debug("Entering selfIssued().");
  const now = Math.floor(Date.now() / 1000);
  log.debug("Leaving selfIssued().");
  return es256({ alg: "ES256", typ: "JWT", kid: kid },
               { iss: did, sub: did, aud: aud, nonce: nonce, iat: now,
                 exp: now + 300 }, key);
}

// A browser: a cookie jar, seeded from a Cookie header when given.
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
  const absolute = new URL(url, base).toString();
  const r = await fetch(absolute,
                        { method: method, headers: headers, body: body,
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
           headers: { contentType: r.headers.get("content-type") || "",
                      cacheControl: r.headers.get("cache-control") || "" },
           location: location ? new URL(location, absolute).toString() :
                                "" };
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

async function setting(key, value) {
  log.debug("Entering setting(). " + key);
  await ok(api + "/config/set", { key: key, value: value },
           "set " + key + " in the realm");
  log.debug("Leaving setting().");
}

// The wallet's request object for the transaction a wait page names.
async function walletRequest(who, waitUrl) {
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

// Answers a wallet request with an ID Token and collects in `who` where the
// response endpoint sent the wallet back. Asserts nothing.
async function answerAndCollect(who, request, idToken, waitUrl) {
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

// A published DID's wallet act from the holder's browser: the start (which
// may refuse), then the wallet's answer by `make(request)`. Answers
// { door, collected }.
async function didAct(who, act, make) {
  log.debug("Entering didAct(). " + act.split(".")[0]);
  const door = (await walletSignin.start(base, who,
    { siop: "1", enrol: "1", did_act: act })).door;
  if (door.status !== HttpStatus.SEE_OTHER) {
    log.debug("Leaving didAct(). The start refused.");
    return { door: door, collected: null };
  }
  const request = await walletRequest(who, door.location);
  const out = await answerAndCollect(who, request, make(request),
                                     door.location);
  log.debug("Leaving didAct(). " + out.collected.status);
  return { door: door, collected: out.collected };
}

function landed(out, step) {
  log.debug("Entering landed().");
  log.debug("Leaving landed().");
  return !!out.collected && out.collected.status === HttpStatus.SEE_OTHER &&
         new RegExp("/portal/self-issued\\?did=" + step).test(
           out.collected.location);
}

// A self-issued sign-in through the screen, answered by `make(request)`,
// followed to the code. Answers { collected, code }.
async function signIn(make) {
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
  const request = await walletRequest(who, started.door.location);
  const out = await answerAndCollect(who, request, make(request),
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
  log.debug("Leaving signIn(). code=" + !!code);
  return { collected: out.collected, code: code };
}

async function published() {
  log.debug("Entering published().");
  const r = await hop(null, "GET", api + "/users/published-dids?user=" +
                      encodeURIComponent(HOLDER));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug("Leaving published().");
  return r.json.dids || [];
}

function documentPath(rid, query) {
  log.debug("Entering documentPath().");
  log.debug("Leaving documentPath().");
  return base + "/users/" + rid + "/did.json" + (query ? "?" + query : "");
}

function keysOf(doc) {
  log.debug("Entering keysOf().");
  log.debug("Leaving keysOf().");
  return ((doc && doc.verificationMethod) || []).map(function (vm) {
    return String(vm.id).split("#")[1];
  }).join(",");
}

function refused(r) {
  log.debug("Entering refused().");
  log.debug("Leaving refused().");
  return r.status >= HttpStatus.BAD_REQUEST || !r.json || r.json.ok === false;
}

function mustBeDone(r, what) {
  log.debug("Entering mustBeDone().");
  assert.ok(!refused(r), what + ": " + r.status + " " +
            String(r.text).slice(0, 300));
  log.debug("Leaving mustBeDone().");
}

// The person's newest DID that is active.
async function newest() {
  log.debug("Entering newest().");
  const active = (await published()).filter(function (one) {
    return one.state === "active";
  });
  log.debug("Leaving newest().");
  return active[active.length - 1] || {};
}

async function person(username) {
  log.debug("Entering person().");
  await registry.ensurePerson(base, username, PASSWORD);
  const signedIn = await registry.authorizationCode(base, {
    clientId: CLIENT_ID, redirectUri: REDIRECT_URI, username: username,
    password: PASSWORD, scope: "openid" });
  const browser = jar(signedIn.cookie);
  const portal = await portalSignin.signInToThePortal(base, username, null,
    { cookie: browser.header() });
  log.debug("Leaving person().");
  return { browser: browser, portal: portal };
}

async function realmCustody(holder) {
  log.debug("Entering realmCustody().");
  log.info("=== 2. realm custody ===");
  await setting("did.personCustody", "realm");
  mustBeDone(await holder.portal.act(DIDS, { action: "publish" }),
             "publishing");
  const mine = await newest();
  const first = await hop(null, "GET", documentPath(mine.rid));
  // The version's instants are whole seconds, so the next is another one.
  await new Promise(function (done) {
    setTimeout(done, 1500);
  });
  const between = new Date().toISOString().replace(/\.\d+Z$/, "Z");
  await new Promise(function (done) {
    setTimeout(done, 1500);
  });
  mustBeDone(await holder.portal.act(DIDS, { action: "add-key",
                                             rid: mine.rid }), "adding a key");
  const added = await hop(null, "GET", documentPath(mine.rid));
  mustBeDone(await holder.portal.act(DIDS, { action: "rotate-key",
                                             rid: mine.rid }), "rotating");
  const rotated = await hop(null, "GET", documentPath(mine.rid));
  check("a key is added, and the keys rotated, in one act each", function () {
    assert.strictEqual(keysOf(first.json).split(",").length, 1);
    assert.strictEqual(keysOf(added.json).split(",").length, 2);
    assert.ok(keysOf(added.json).indexOf(keysOf(first.json)) >= 0);
    assert.strictEqual(keysOf(rotated.json).split(",").length, 1);
    assert.ok(keysOf(added.json).indexOf(keysOf(rotated.json)) < 0);
  });
  const byId = await hop(null, "GET",
                         documentPath(mine.rid, "versionId=2"));
  const byTime = await hop(null, "GET", documentPath(mine.rid,
    "versionTime=" + encodeURIComponent(between)));
  check("the history is answered by versionId and by versionTime",
        function () {
    assert.strictEqual(keysOf(byId.json), keysOf(added.json), byId.text);
    assert.strictEqual(keysOf(byTime.json), keysOf(first.json), byTime.text);
  });
  const never = await hop(null, "GET",
                          documentPath(mine.rid, "versionId=9"));
  const unknown = await hop(null, "GET",
                            documentPath("AAAAAAAAAAAAAAAAAAAAAA"));
  check("a version that never was, and a DID that never was, are not found",
        function () {
    assert.strictEqual(never.status, HttpStatus.NOT_FOUND, never.text);
    assert.strictEqual(unknown.status, HttpStatus.NOT_FOUND, unknown.text);
  });
  const asWallet = (await walletSignin.start(base, holder.browser,
    { siop: "1", enrol: "1", did_act: "authorize-add." + mine.rid })).door;
  check("a wallet cannot authorize a key change of a DID the realm holds",
        function () {
    assert.notStrictEqual(asWallet.status, HttpStatus.SEE_OTHER);
  });
  const preferred = await holder.portal.act("/portal/self-issued",
    { action: "prefer", subject: mine.did });
  check("it may be the person's preferred DID", function () {
    mustBeDone(preferred, "preferring");
  });
  log.debug("Leaving realmCustody().");
  return mine;
}

async function limit(holder, mine) {
  log.debug("Entering limit().");
  log.info("=== 3. the limit ===");
  await setting("did.personMaxPerPerson", 1);
  const over = await holder.portal.act(DIDS, { action: "publish" });
  mustBeDone(await holder.portal.act(DIDS, { action: "deactivate",
                                             rid: mine.rid }), "deactivating");
  const old = await hop(null, "GET", documentPath(mine.rid, "versionId=1"));
  const room = await holder.portal.act(DIDS, { action: "publish" });
  check("one DID more than the realm allows is refused; one deactivated " +
        "makes room, and no version of it is answered", function () {
    assert.ok(refused(over), String(over.text).slice(0, 300));
    mustBeDone(room, "publishing with room");
    assert.strictEqual(old.status, HttpStatus.GONE, old.text);
  });
  await setting("did.personMaxPerPerson", 3);
  const many = await Promise.all([1, 2, 3, 4, 5, 6].map(function () {
    return holder.portal.act(DIDS, { action: "publish" });
  }));
  const active = (await published()).filter(function (one) {
    return one.state === "active";
  });
  check("six asked for at once are held to the limit too", function () {
    assert.strictEqual(many.filter(function (one) {
      return !refused(one);
    }).length, 2, many.map(function (one) {
      return one.status;
    }).join(","));
    assert.strictEqual(active.length, 3);
  });
  await setting("did.personMaxPerPerson", 5);
  log.debug("Leaving limit().");
}

async function download(holder) {
  log.debug("Entering download().");
  log.info("=== 4. download custody ===");
  await setting("did.personCustody", "download");
  const made = await holder.portal.act(DIDS, { action: "publish" });
  mustBeDone(made, "publishing");
  const mine = await newest();
  const fresh = (made.json.view && made.json.view.fresh) || {};
  const jwk = JSON.parse(Buffer.from((fresh.file || {}).base64 || "",
                                     "base64").toString("utf8"));
  const again = await holder.portal.draw("/portal/self-issued", {});
  check("the private key is answered once, for the key the document names",
        function () {
    assert.strictEqual(mine.custody, "download");
    assert.strictEqual(mine.proof, "issued");
    assert.strictEqual(typeof jwk.d, "string");
    assert.ok(JSON.stringify(again.json).indexOf(jwk.d) < 0);
  });
  const key = { privateKey: crypto.createPrivateKey({ key: jwk,
                                                      format: "jwk" }) };
  const kid = mine.did + "#" + mine.versions[0].keys[0].id;
  const make = function (request) {
    return selfIssued(mine.did, kid, key, request.client_id, request.nonce);
  };
  const unproved = await signIn(make);
  const change = (await walletSignin.start(base, holder.browser,
    { siop: "1", enrol: "1", did_act: "authorize-add." + mine.rid })).door;
  check("until a wallet proves the key it signs nobody in, and authorizes " +
        "no key change", function () {
    assert.ok(!unproved.code);
    assert.notStrictEqual(change.status, HttpStatus.SEE_OTHER);
  });
  const door = (await walletSignin.start(base, holder.browser,
                                         { siop: "1", enrol: "1" })).door;
  assert.strictEqual(door.status, HttpStatus.SEE_OTHER, door.text);
  const request = await walletRequest(holder.browser, door.location);
  const proved = await answerAndCollect(holder.browser, request,
                                        make(request), door.location);
  const now = (await published()).filter(function (one) {
    return one.rid === mine.rid;
  })[0] || {};
  const signedIn = await signIn(make);
  check("proved with the wallet, it signs its person in", function () {
    assert.strictEqual(proved.collected.status, HttpStatus.SEE_OTHER,
                       String(proved.collected.text).slice(0, 300));
    assert.strictEqual(now.proof, "wallet", JSON.stringify(now));
    assert.ok(signedIn.code,
              JSON.stringify(signedIn.collected).slice(0, 300));
  });
  log.debug("Leaving download().");
  return mine;
}

async function whose(holder, other, mine) {
  log.debug("Entering whose().");
  log.info("=== 5. a sign-in key, and another person's DID ===");
  await setting("did.personCustody", "wallet");
  const key = walletKey();
  const prove = function (request) {
    return selfIssued(key.did, key.kid, key, request.client_id,
                      request.nonce);
  };
  const door = (await walletSignin.start(base, holder.browser,
                                         { siop: "1", enrol: "1" })).door;
  assert.strictEqual(door.status, HttpStatus.SEE_OTHER, door.text);
  const request = await walletRequest(holder.browser, door.location);
  const enrolled = await answerAndCollect(holder.browser, request,
                                          prove(request), door.location);
  const count = (await published()).length;
  const act = await didAct(holder.browser, "publish", prove);
  const after = (await published()).length;
  check("a key enrolled for sign-in is not published as a DID's",
        function () {
    assert.strictEqual(enrolled.collected.status, HttpStatus.SEE_OTHER,
                       String(enrolled.collected.text).slice(0, 300));
    assert.ok(!landed(act, "published"), JSON.stringify(act.collected));
    assert.strictEqual(after, count);
  });
  const theirs = await other.portal.act(DIDS, { action: "deactivate",
                                                rid: mine.rid });
  const still = await hop(null, "GET", documentPath(mine.rid));
  check("another person cannot deactivate it", function () {
    assert.ok(refused(theirs), String(theirs.text).slice(0, 300));
    assert.strictEqual(still.status, HttpStatus.OK, still.text);
  });
  const wanted = walletKey();
  const both = await Promise.all([HOLDER, OTHER].map(function (username) {
    return hop(null, "POST", api + "/users/enrol-self-issued-subject",
               { json: { user: username, subject: wanted.did } });
  }));
  check("one key enrolled for two people at once is one person's",
        function () {
    assert.strictEqual(both.filter(function (one) {
      return !refused(one);
    }).length, 1, both.map(function (one) {
      return one.status + " " + one.text.slice(0, 200);
    }).join(" / "));
  });
  log.debug("Leaving whose().");
}

async function test() {
  log.debug("Entering test().");
  log.info("=== 0. a throwaway realm " + REALM + " ===");
  await ok(root + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "person DID custody " + STAMP },
    "created the realm");
  // RISK SCORING (#62) is off for sts_admin_client_policies.js's reason.
  await setting("risk.assessSignIns", false);
  await setting("oid4vp.signInSelfIssued", true);
  await setting("did.personKeyAlgorithm", "ES256");
  await setting("global.publicBaseUrl", root);
  await registry.provision(base, {
    identifier: CLIENT_ID, name: "person DID custody relying party",
    protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: CLIENT_ID,
              oauthGrantType: ["authorization_code"],
              oauthTokenEndpointAuthMethod: "none",
              oauthConfidential: "FALSE",
              oauthRedirectUri: [REDIRECT_URI],
              oauthResponseType: ["code"],
              oauthScope: ["openid"], oauthAllowedScope: ["openid"] },
    why: "the relying party sts_person_did_custody.js signs people in for"
  });
  const holder = await person(HOLDER);
  const other = await person(OTHER);

  log.info("=== 1. off ===");
  const off = await holder.portal.act(DIDS, { action: "publish" });
  const offWallet = (await walletSignin.start(base, holder.browser,
    { siop: "1", enrol: "1", did_act: "publish" })).door;
  check("while the realm publishes none, neither the portal nor a wallet " +
        "publishes a DID", function () {
    assert.ok(refused(off), String(off.text).slice(0, 300));
    assert.notStrictEqual(offWallet.status, HttpStatus.SEE_OTHER);
  });
  await setting("did.personPublishing", true);

  const mine = await realmCustody(holder);
  await limit(holder, mine);
  const downloaded = await download(holder);
  await whose(holder, other, downloaded);
  await setting("did.personPublishing", false);
  const kept = await hop(null, "GET", documentPath(downloaded.rid));
  log.info("with publishing off again, a published document answers " +
           kept.status + ".");

  assert.ok(checks >= FLOOR, "only " + checks + " checks ran; a section has " +
            "stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

new Command()
  .description("Who holds the key of a person's published did:web, its " +
    "history, its limit and what is refused (#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
