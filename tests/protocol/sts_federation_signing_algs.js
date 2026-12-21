// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_federation_signing_algs.js
//
// ===========================================================================
// A RELATIONSHIP'S SIGNING ALGORITHMS, AS THE PARTNER SEES THEM (#2715,
// follow-up of #2694).
//
// #2694 gave an inbound relationship two choices: `fedFapiSigningAlg`, the
// algorithm of a FAPI relationship's `private_key_jwt` and request object
// (PS256 by default), and `fedDpopAlg`, the algorithm of the DPoP proofs
// sent to a FAPI 2.x or Bluesky partner (ES256 by default).
// `tests/pq_signing_choices.js` holds the choices as functions. Here a real
// relationship is driven against a partner on the runner —
// `oidc_partner_kit.js`'s stand-in OpenID Provider as the FAPI
// authorization server, and a Bluesky authorization server, PLC directory
// and data server served by the same listener — and the partner checks what
// arrived WITH CODE OF ITS OWN: node's crypto for RSA-PSS and ECDSA, noble's
// ML-DSA for ML-DSA, and both for a composite (draft-ietf-jose-pq-composite-
// sigs-07: the ML-DSA half by noble under the label as context, the ECDSA
// half by node over M'). Nothing here asks the service whether its own
// signature is good.
//
// For the default (PS256 / ES256), ML-DSA-65 and ML-DSA-65-ES256:
//
//   F. a FAPI 2.0 relationship that registers itself (RFC 7591): what it
//      registers names the choice and carries one key, which is also in the
//      realm's `/oauth2/jwks` under the same kid; the pushed request's
//      client assertion and (2-message-signing) request object carry the
//      chosen alg and verify against that key; every DPoP proof — the
//      push, the token request, UserInfo — carries the chosen alg and a
//      public jwk of its kind, and verifies; a 2-security sign-in completes;
//   B. a Bluesky (`atproto-oauth`) relationship whose server lists the
//      chosen DPoP alg: the push and the token request, each answered
//      `use_dpop_nonce` once as Bluesky's servers do, carry proofs in the
//      chosen alg under one key, all four verify, and the sign-in completes;
//   R. a Bluesky server listing ES256 alone and a relationship choosing
//      ML-DSA-65: refused before anything is pushed (STS-FED-0270), the
//      relationship's recorded refusal naming both; and the control, a
//      server that lists nothing, is asked.
//
// Runs in a DEVELOPMENT realm it makes, with `federation.outboundAllowHttp`,
// `federation.consumerProviders` and `federation.atprotoPlcDirectory` (the
// partner's directory) set there. The partner listens on every interface
// and is dialled at OUTBOUND_TEST_HOST.
//
// OWNED HERE (local: true). Its realm is removed when it passes.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const mldsa = require("@noble/post-quantum/ml-dsa.js");
const K = require("./oauth_wire_kit.js").kit("sts_federation_signing_algs");
const P = require("./oidc_partner_kit.js");
const HttpStatus = require("../../common/http_status");

const log = K.log;
let SP = null;
let OP = null;
let op = null;
// The Bluesky authorization server's issuer, on the partner's listener.
let BSKY = "";

// The Bluesky half of the partner: what its metadata lists, the nonce it
// demands, and the push it holds.
const bsky = { listed: null, par: null };
const BSKY_NONCE = "fsa-bsky-nonce";
const BSKY_DID = "did:plc:fsaabcdefghijklmnopqrstu";

const DISCOVERING = { fedDiscovery: "TRUE", fedSsoUrl: null,
                      fedTokenUrl: null, fedJwksUri: null,
                      fedUserinfoUrl: null };
const REGISTERING = { fedRegister: "TRUE", fedClientId: null,
                      fedClientSecret: null };

// The three choices each section covers: the default (no field written),
// ML-DSA-65 and one composite.
const CASES = [
  { tag: "dflt", fapi: null, dpop: null, wantFapi: "PS256",
    wantDpop: "ES256" },
  { tag: "mldsa65", fapi: "ML-DSA-65", dpop: "ML-DSA-65",
    wantFapi: "ML-DSA-65", wantDpop: "ML-DSA-65" },
  { tag: "comp", fapi: "ML-DSA-65-ES256", dpop: "ML-DSA-65-ES256",
    wantFapi: "ML-DSA-65-ES256", wantDpop: "ML-DSA-65-ES256" }
];

// ---------------------------------------------------------------------------
// THE PARTNER'S OWN VERIFIER. Written here, not imported from the service.
// ---------------------------------------------------------------------------

const ML_DSA = {
  "ML-DSA-44": { impl: mldsa.ml_dsa44, pub: 1312, sig: 2420 },
  "ML-DSA-65": { impl: mldsa.ml_dsa65, pub: 1952, sig: 3309 },
  "ML-DSA-87": { impl: mldsa.ml_dsa87, pub: 2592, sig: 4627 }
};

// draft-ietf-jose-pq-composite-sigs-07, Tables 2 and 4: the ML-DSA half,
// the pre-hash of M', the label, and the ECDSA half's curve and hash.
const COMPOSITES = {
  "ML-DSA-44-ES256": { ml: "ML-DSA-44", ph: "sha256", crv: "P-256",
    hash: "sha256", coord: 32,
    label: "COMPSIG-MLDSA44-ECDSA-P256-SHA256" },
  "ML-DSA-65-ES256": { ml: "ML-DSA-65", ph: "sha512", crv: "P-256",
    hash: "sha256", coord: 32,
    label: "COMPSIG-MLDSA65-ECDSA-P256-SHA512" },
  "ML-DSA-65-ES384": { ml: "ML-DSA-65", ph: "sha512", crv: "P-384",
    hash: "sha384", coord: 48,
    label: "COMPSIG-MLDSA65-ECDSA-P384-SHA512" }
};

const COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025";

function headerOf(jws) {
  log.debug("Entering headerOf().");
  const parsed = P.jwtParts(jws);
  log.debug("Leaving headerOf().");
  return parsed ? parsed.header : {};
}

// A composite JWS, both halves: ML-DSA over M' with the label as its
// context, then ECDSA over M'. The public key's ECDSA half is -07's
// uncompressed point (or -03's x || y), its signature DER (or r || s).
function compositeVerifies(cfg, input, sig, pub) {
  log.debug("Entering compositeVerifies(). " + cfg.label);
  const ml = ML_DSA[cfg.ml];
  const label = Buffer.from(cfg.label, "ascii");
  const mPrime = Buffer.concat([Buffer.from(COMPOSITE_PREFIX, "ascii"),
    label, Buffer.from([0]),
    nodeCrypto.createHash(cfg.ph).update(input).digest()]);
  let point = pub.subarray(ml.pub);
  if (point.length === 2 * cfg.coord + 1 && point[0] === 4) {
    point = point.subarray(1);
  }
  if (point.length !== 2 * cfg.coord) {
    log.debug("Leaving compositeVerifies(). The ECDSA key's length.");
    return false;
  }
  const ec = nodeCrypto.createPublicKey({ format: "jwk", key: {
    kty: "EC", crv: cfg.crv,
    x: point.subarray(0, cfg.coord).toString("base64url"),
    y: point.subarray(cfg.coord).toString("base64url") } });
  const ecSig = sig.subarray(ml.sig);
  const mlOk = ml.impl.verify(new Uint8Array(pub.subarray(0, ml.pub)),
                              new Uint8Array(mPrime),
                              new Uint8Array(sig.subarray(0, ml.sig)),
                              new Uint8Array(label));
  const ecOk = nodeCrypto.verify(cfg.hash, mPrime, { key: ec,
    dsaEncoding: ecSig.length === 2 * cfg.coord ? "ieee-p1363" : "der" },
  ecSig);
  log.debug("Leaving compositeVerifies(). ml=" + mlOk + " ec=" + ecOk);
  return mlOk && ecOk;
}

// Whether `jws` verifies against `jwk` under the alg its header names, and
// the key is one that alg may use.
function verifies(jws, jwk) {
  log.debug("Entering verifies().");
  const parts = String(jws || "").split(".");
  const alg = headerOf(jws).alg;
  if (parts.length !== 3 || !jwk || !alg) {
    log.debug("Leaving verifies(). Nothing to verify.");
    return false;
  }
  const input = Buffer.from(parts[0] + "." + parts[1], "ascii");
  const sig = Buffer.from(parts[2], "base64url");
  let good = false;
  try {
    if (jwk.kty === "AKP") {
      const pub = Buffer.from(String(jwk.pub || ""), "base64url");
      if (jwk.alg !== alg) {
        good = false;
      } else if (ML_DSA[alg]) {
        good = ML_DSA[alg].impl.verify(new Uint8Array(pub),
                                       new Uint8Array(input),
                                       new Uint8Array(sig));
      } else if (COMPOSITES[alg]) {
        good = compositeVerifies(COMPOSITES[alg], input, sig, pub);
      }
    } else {
      const key = nodeCrypto.createPublicKey({ format: "jwk",
        key: Object.assign({}, jwk, { alg: undefined }) });
      if (alg === "PS256" && jwk.kty === "RSA") {
        good = nodeCrypto.verify("sha256", input, { key: key,
          padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING,
          saltLength: 32 }, sig);
      } else if ((alg === "ES256" && jwk.crv === "P-256") ||
                 (alg === "ES384" && jwk.crv === "P-384")) {
        good = nodeCrypto.verify(alg === "ES384" ? "sha384" : "sha256",
                                 input, { key: key,
                                          dsaEncoding: "ieee-p1363" }, sig);
      }
    }
  } catch (e) {
    log.debug("Caught in verifies(): " + ((e && e.message) || e));
    // A key or signature the partner cannot read is a signature that does
    // not verify, which is what the check reading this reports.
    good = false;
  }
  log.debug("Leaving verifies(). " + alg + " " + good);
  return good;
}

// The public members a DPoP proof's jwk carries for its alg, and nothing
// private (RFC 9449 section 4.2; RFC 9964 section 3 for AKP).
function dpopJwkShaped(jwk, alg) {
  log.debug("Entering dpopJwkShaped(). " + alg);
  const k = jwk || {};
  const noPrivate = !k.d && !k.priv && !k.kid;
  let shaped = false;
  if (alg === "ES256") {
    shaped = k.kty === "EC" && k.crv === "P-256" && !!k.x && !!k.y;
  } else {
    shaped = k.kty === "AKP" && k.alg === alg && !!k.pub;
  }
  log.debug("Leaving dpopJwkShaped(). " + (shaped && noPrivate));
  return shaped && noPrivate;
}

// The same key, read by its public members.
function sameKey(a, b) {
  log.debug("Entering sameKey().");
  const one = a || {};
  const two = b || {};
  const same = !!one.kty && one.kty === two.kty &&
    String(one.pub || "") === String(two.pub || "") &&
    String(one.n || "") === String(two.n || "") &&
    String(one.x || "") === String(two.x || "") &&
    String(one.y || "") === String(two.y || "");
  log.debug("Leaving sameKey(). " + same);
  return same;
}

// The key a JWS names by kid in a key set, or the set's only key.
function keyFor(jws, set) {
  log.debug("Entering keyFor().");
  const keys = (set && set.keys) || [];
  const kid = headerOf(jws).kid;
  const found = kid
    ? keys.filter(function (k) {
      return k.kid === kid;
    })[0]
    : (keys.length === 1 ? keys[0] : null);
  log.debug("Leaving keyFor(). " + !!found);
  return found || null;
}

// ---------------------------------------------------------------------------
// THE BLUESKY AUTHORIZATION SERVER, DIRECTORY AND DATA SERVER, as routes of
// the partner's listener under /bsky. Every request is already in
// `op.calls` when this runs. A hot path of the partner's handler: no
// Entering/Leaving pair, for `oidc_partner_kit.js`'s reason.
// ---------------------------------------------------------------------------
function bskyRoute(url, req, res, body) {
  if (url.pathname.indexOf("/bsky/") !== 0) {
    return false;
  }
  const send = function (status, json, headers) {
    res.writeHead(status, Object.assign({
      "Content-Type": "application/json", "Cache-Control": "no-store" },
    headers || {}));
    res.end(JSON.stringify(json));
  };
  const path = url.pathname.slice("/bsky".length);
  const proof = (P.jwtParts(req.headers.dpop) || { claims: {} }).claims;
  if (path === "/.well-known/oauth-authorization-server") {
    const doc = { issuer: BSKY,
      pushed_authorization_request_endpoint: BSKY + "/par",
      authorization_endpoint: BSKY + "/authorize",
      token_endpoint: BSKY + "/token",
      require_pushed_authorization_requests: true };
    if (bsky.listed) {
      doc.dpop_signing_alg_values_supported = bsky.listed;
    }
    send(200, doc);
    return true;
  }
  if (path === "/par" || path === "/token") {
    // Bluesky's servers demand their nonce on every request.
    if (String(proof.nonce || "") !== BSKY_NONCE) {
      send(400, { error: "use_dpop_nonce" }, { "DPoP-Nonce": BSKY_NONCE });
      return true;
    }
    if (path === "/par") {
      bsky.par = new URLSearchParams(body);
      send(201, { request_uri: "urn:fsa:bsky:" + K.STAMP,
                  expires_in: 300 });
      return true;
    }
    send(200, { access_token: "fsa-bsky-at", token_type: "DPoP",
                expires_in: 300, scope: "atproto", sub: BSKY_DID });
    return true;
  }
  if (path === "/plc/" + BSKY_DID) {
    send(200, { id: BSKY_DID, service: [{ id: "#atproto_pds",
      type: "AtprotoPersonalDataServer", serviceEndpoint: BSKY + "/pds" }] });
    return true;
  }
  if (path === "/pds/.well-known/oauth-protected-resource") {
    send(200, { authorization_servers: [BSKY] });
    return true;
  }
  if (path === "/profile") {
    send(200, { did: BSKY_DID, handle: "fsa.bsky.example",
                displayName: "Fsa Bluesky" });
    return true;
  }
  send(404, { error: "not_found" });
  return true;
}

// ---------------------------------------------------------------------------
// THE SERVICE'S SIDE: relationships through /admin-api.
// ---------------------------------------------------------------------------

function api(path, body) {
  log.debug("Entering api(). " + path);
  log.debug("Leaving api().");
  return K.send(K.rb(SP) + "/admin-api" + path,
                body === undefined ? {} : { json: body });
}

async function setFields(id, fields) {
  log.debug("Entering setFields(). " + id);
  for (const field of Object.keys(fields)) {
    if (fields[field] === null || fields[field] === undefined) {
      continue;
    }
    const r = await api("/federation/set", { id: id, field: field,
                                             value: String(fields[field]) });
    assert.strictEqual(r.status, HttpStatus.OK,
                       "setting " + field + " on " + id +
                       ": " + r.text.slice(0, 300));
  }
  log.debug("Leaving setFields().");
}

async function enable(id) {
  log.debug("Entering enable(). " + id);
  const on = await api("/federation/enable", { id: id });
  assert.strictEqual(on.status, HttpStatus.OK, on.text.slice(0, 300));
  log.debug("Leaving enable().");
}

// A FAPI relationship that discovers the partner and registers itself.
async function makeFapi(id, profile, c) {
  log.debug("Entering makeFapi(). " + id);
  const made = await api("/federation/create", { id: id,
    role: "service-provider", protocol: "oidc", peer: OP.base });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 300));
  await setFields(id, Object.assign({ fedAutocreateUsers: "TRUE",
    fedScope: "openid profile email", fedFapi: profile,
    fedFapiSigningAlg: c.fapi, fedDpopAlg: c.dpop }, DISCOVERING,
  REGISTERING));
  await enable(id);
  log.debug("Leaving makeFapi().");
  return id;
}

// A Bluesky relationship from the provider profile, pointed at the partner.
async function makeBluesky(id, dpop) {
  log.debug("Entering makeBluesky(). " + id);
  const made = await api("/federation/create", { id: id,
                                                 provider: "bluesky" });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 300));
  await setFields(id, { fedPeer: BSKY, fedSsoUrl: BSKY + "/authorize",
    fedTokenUrl: BSKY + "/token", fedUserinfoUrl: BSKY + "/profile",
    fedDpopAlg: dpop });
  await enable(id);
  log.debug("Leaving makeBluesky().");
  return id;
}

async function begin(id, b) {
  log.debug("Entering begin(). " + id);
  const r = await b.go(K.rb(SP) + "/federation/login/" + id);
  const at = new URL(r.location || "http://x/");
  log.debug("Leaving begin(). " + r.status);
  return { status: r.status, location: r.location, params: at.searchParams,
           text: r.text };
}

function acs(id) {
  log.debug("Entering acs(). " + id);
  log.debug("Leaving acs().");
  return K.rb(SP) + "/federation/acs/" + id;
}

function callsTo(re) {
  log.debug("Entering callsTo().");
  log.debug("Leaving callsTo().");
  return op.calls.filter(function (c) {
    return re.test(c.path);
  });
}

async function publishedJwks() {
  log.debug("Entering publishedJwks().");
  const r = await K.send(K.rb(SP) + "/oauth2/jwks");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving publishedJwks().");
  return r.json || { keys: [] };
}

// A proof's header and claims, with whether it verifies against its own
// jwk and is of the chosen alg and shape.
function proofOf(call, alg) {
  log.debug("Entering proofOf().");
  const parsed = P.jwtParts(call && call.dpop) ||
    { header: {}, claims: {} };
  const out = { header: parsed.header, claims: parsed.claims,
    jwk: parsed.header.jwk || {},
    ok: parsed.header.typ === "dpop+jwt" && parsed.header.alg === alg &&
        dpopJwkShaped(parsed.header.jwk, alg) &&
        verifies(call && call.dpop, parsed.header.jwk) };
  log.debug("Leaving proofOf(). " + out.ok);
  return out;
}

// ------------------------------------------------------------------- F
async function fapiCase(c) {
  log.debug("Entering fapiCase(). " + c.tag);
  log.info("=== F. FAPI 2.0, " + c.wantFapi + " / " + c.wantDpop + " ===");
  const at = "F[" + c.tag + "]";
  // 2-message-signing: the push carries the client assertion, the request
  // object and a DPoP proof at once.
  const MS = await makeFapi("fsa-ms-" + c.tag, "2-message-signing", c);
  op.calls = [];
  op.par = null;
  op.registered = null;
  op.scenario = { issuer: OP.base, base: OP.base, discovery: {
    pushed_authorization_request_endpoint: OP.base + "par" } };
  const started = await begin(MS, K.browser());
  const reg = op.registered || {};
  const registered = reg.jwks || { keys: [] };
  const regKey = (registered.keys || [])[0] || {};
  const published = await publishedJwks();
  const pubKey = (published.keys || []).filter(function (k) {
    return regKey.kid && k.kid === regKey.kid;
  })[0] || null;
  const par = op.par || new URLSearchParams();
  const assertion = par.get("client_assertion");
  const request = par.get("request");
  const pushProof = proofOf(callsTo(/\/op\/par$/)[0], c.wantDpop);
  K.check(at + "1. the relationship registers " + c.wantFapi + " for its " +
          "client assertion and request object, with one public key of " +
          "that alg", function () {
    assert.strictEqual(started.status, HttpStatus.FOUND, K.shown(started));
    assert.strictEqual(reg.token_endpoint_auth_method, "private_key_jwt");
    assert.strictEqual(reg.token_endpoint_auth_signing_alg, c.wantFapi);
    assert.strictEqual(reg.request_object_signing_alg, c.wantFapi);
    assert.strictEqual((registered.keys || []).length, 1,
                       JSON.stringify(registered).slice(0, 300));
    assert.strictEqual(regKey.alg, c.wantFapi);
    assert.ok(regKey.kid && !regKey.d && !regKey.priv,
              JSON.stringify(regKey).slice(0, 200));
  });
  K.check(at + "2. the registered key is in the realm's /oauth2/jwks " +
          "under the same kid", function () {
    assert.ok(pubKey, regKey.kid + " not among " +
              (published.keys || []).map(function (k) {
                return k.kid;
              }).join(", "));
    assert.ok(sameKey(pubKey, regKey));
  });
  K.check(at + "3. the pushed client assertion is " + c.wantFapi +
          " and verifies against the registered and the published key " +
          "(an independent verifier)", function () {
    assert.ok(assertion, par.toString().slice(0, 300));
    assert.strictEqual(headerOf(assertion).alg, c.wantFapi);
    assert.ok(verifies(assertion, keyFor(assertion, registered)),
              "not against the registered key");
    assert.ok(verifies(assertion, pubKey), "not against /oauth2/jwks");
  });
  K.check(at + "4. the pushed request object is " + c.wantFapi +
          ", typ oauth-authz-req+jwt, and verifies against the same key",
          function () {
            assert.ok(request, par.toString().slice(0, 300));
            assert.strictEqual(headerOf(request).alg, c.wantFapi);
            assert.strictEqual(headerOf(request).typ,
                               "oauth-authz-req+jwt");
            assert.ok(verifies(request, keyFor(request, registered)));
            assert.ok(verifies(request, pubKey));
          });
  K.check(at + "5. the push's DPoP proof is " + c.wantDpop + ", carries a " +
          "public jwk of its kind, verifies, and names POST and the push",
          function () {
            assert.ok(pushProof.ok, JSON.stringify(pushProof.header)
              .slice(0, 300));
            assert.strictEqual(pushProof.claims.htm, "POST");
            assert.strictEqual(pushProof.claims.htu, OP.base + "par");
          });
  // 2-security, through to a sign-in: the token request's assertion and
  // proof, and UserInfo's proof.
  const SEC = await makeFapi("fsa-sec-" + c.tag, "2-security", c);
  op.calls = [];
  op.par = null;
  op.registered = null;
  op.scenario = { issuer: OP.base, base: OP.base, discovery: {
    pushed_authorization_request_endpoint: OP.base + "par" } };
  const b = K.browser();
  await begin(SEC, b);
  const secReg = (op.registered || {}).jwks || { keys: [] };
  const issuedId = "dyn-" + op.registrations;
  const secPar = op.par || new URLSearchParams();
  const secPush = proofOf(callsTo(/\/op\/par$/)[0], c.wantDpop);
  op.calls = [];
  op.scenario.backClaims = function () {
    const now = Math.floor(Date.now() / 1000);
    return { iss: OP.base, sub: "fsa-person", aud: issuedId, iat: now,
             exp: now + 300, nonce: secPar.get("nonce") || "" };
  };
  const r = await b.go(acs(SEC) + "?state=" +
    encodeURIComponent(secPar.get("state") || "") + "&code=c-fsa-" + c.tag +
    "&iss=" + encodeURIComponent(OP.base));
  const token = callsTo(/\/op\/token$/)[0] || { body: "", dpop: "" };
  const tokenAssertion = new URLSearchParams(token.body)
    .get("client_assertion");
  const tokenProof = proofOf(token, c.wantDpop);
  const user = callsTo(/\/op\/userinfo$/)[0] || { auth: "", dpop: "" };
  const userProof = proofOf(user, c.wantDpop);
  K.check(at + "6. a 2-security sign-in completes, its code redeemed with " +
          "a " + c.wantFapi + " client assertion that verifies against the " +
          "registered key", function () {
    assert.ok(r.status < HttpStatus.BAD_REQUEST, K.shown(r));
    assert.strictEqual(headerOf(tokenAssertion).alg, c.wantFapi);
    assert.ok(verifies(tokenAssertion, keyFor(tokenAssertion, secReg)));
  });
  K.check(at + "7. the push's and the token request's DPoP proofs are " +
          c.wantDpop + ", verify, and are made with one key", function () {
    assert.ok(secPush.ok, JSON.stringify(secPush.header).slice(0, 300));
    assert.ok(tokenProof.ok, JSON.stringify(tokenProof.header)
      .slice(0, 300));
    assert.strictEqual(tokenProof.claims.htu, OP.base + "token");
    assert.ok(sameKey(secPush.jwk, tokenProof.jwk));
  });
  const ath = nodeCrypto.createHash("sha256").update("at-back")
    .digest("base64url");
  K.check(at + "8. UserInfo is asked as DPoP with a " + c.wantDpop +
          " proof that verifies, under the same key, with the token's ath",
          function () {
            assert.strictEqual(user.auth.indexOf("DPoP "), 0, user.auth);
            assert.ok(userProof.ok, JSON.stringify(userProof.header)
              .slice(0, 300));
            assert.strictEqual(userProof.claims.htm, "GET");
            assert.strictEqual(userProof.claims.ath, ath);
            assert.ok(sameKey(secPush.jwk, userProof.jwk));
          });
  log.debug("Leaving fapiCase().");
}

// ------------------------------------------------------------------- B
async function blueskyCase(c) {
  log.debug("Entering blueskyCase(). " + c.tag);
  log.info("=== B. Bluesky, DPoP " + c.wantDpop + " ===");
  const at = "B[" + c.tag + "]";
  const REL = await makeBluesky("fsa-bsky-" + c.tag, c.dpop);
  bsky.listed = [c.wantDpop];
  bsky.par = null;
  op.calls = [];
  const b = K.browser();
  const started = await begin(REL, b);
  const pushes = callsTo(/^\/bsky\/par$/).map(function (one) {
    return proofOf(one, c.wantDpop);
  });
  K.check(at + "1. the push is answered use_dpop_nonce once and made " +
          "again; both proofs are " + c.wantDpop + ", verify, name POST " +
          "and the push, and the second carries the nonce", function () {
    assert.strictEqual(started.status, HttpStatus.FOUND, K.shown(started));
    assert.strictEqual(String(started.location).indexOf(BSKY +
                                                        "/authorize?"), 0,
    started.location);
    assert.strictEqual(pushes.length, 2, String(pushes.length));
    pushes.forEach(function (one) {
      assert.ok(one.ok, JSON.stringify(one.header).slice(0, 300));
      assert.strictEqual(one.claims.htm, "POST");
      assert.strictEqual(one.claims.htu, BSKY + "/par");
    });
    assert.ok(!pushes[0].claims.nonce);
    assert.strictEqual(pushes[1].claims.nonce, BSKY_NONCE);
  });
  op.calls = [];
  const state = (bsky.par || new URLSearchParams()).get("state") || "";
  const r = await b.go(acs(REL) + "?state=" + encodeURIComponent(state) +
    "&code=c-bsky-" + c.tag + "&iss=" + encodeURIComponent(BSKY));
  const tokens = callsTo(/^\/bsky\/token$/).map(function (one) {
    return proofOf(one, c.wantDpop);
  });
  K.check(at + "2. the token request's two proofs are " + c.wantDpop +
          ", verify, and name the token endpoint", function () {
    assert.strictEqual(tokens.length, 2, String(tokens.length));
    tokens.forEach(function (one) {
      assert.ok(one.ok, JSON.stringify(one.header).slice(0, 300));
      assert.strictEqual(one.claims.htu, BSKY + "/token");
    });
    assert.strictEqual(tokens[1].claims.nonce, BSKY_NONCE);
  });
  K.check(at + "3. every proof of the sign-in is made with one key",
          function () {
            pushes.concat(tokens).forEach(function (one) {
              assert.ok(sameKey(pushes[0].jwk, one.jwk));
            });
          });
  K.check(at + "4. the sign-in completes", function () {
    assert.ok(r.status < HttpStatus.BAD_REQUEST, K.shown(r));
    assert.ok(callsTo(/^\/bsky\/plc\//).length >= 1);
  });
  log.debug("Leaving blueskyCase().");
}

// ------------------------------------------------------------------- R
async function refusals() {
  log.debug("Entering refusals().");
  log.info("=== R. a Bluesky server that does not list the choice ===");
  const REL = await makeBluesky("fsa-bsky-refuse", "ML-DSA-65");
  bsky.listed = ["ES256"];
  op.calls = [];
  const got = await K.coded(SP, "STS-FED-0270", function () {
    return begin(REL, K.browser());
  });
  // The refusal page is a static surface drawn by its script, so the words
  // are read where `refuse()` records them: the relationship's last error.
  const view = await api("/federation?relationship=" +
                         encodeURIComponent(REL));
  const lastError = String(((view.json || {}).lastError) || "");
  K.check("R1. a server listing ES256 alone refuses an ML-DSA-65 choice " +
          "before anything is pushed (STS-FED-0270), the relationship's " +
          "recorded refusal naming both", function () {
            assert.strictEqual(got.answer.status, HttpStatus.BAD_GATEWAY,
                               K.shown(got.answer));
            assert.ok(got.rose >= 1, "STS-FED-0270 was not recorded");
            assert.strictEqual(callsTo(/^\/bsky\/par$/).length, 0);
            assert.ok(lastError.indexOf("fedDpopAlg") >= 0, lastError);
            assert.ok(lastError.indexOf("ML-DSA-65") >= 0, lastError);
            assert.ok(lastError.indexOf("ES256") >= 0, lastError);
          });
  bsky.listed = null;
  op.calls = [];
  const asked = await begin(REL, K.browser());
  const pushes = callsTo(/^\/bsky\/par$/);
  K.check("R2. a server that lists nothing is asked, with an ML-DSA-65 " +
          "proof that verifies", function () {
    assert.strictEqual(asked.status, HttpStatus.FOUND, K.shown(asked));
    assert.ok(pushes.length >= 1);
    assert.ok(proofOf(pushes[pushes.length - 1], "ML-DSA-65").ok);
  });
  log.debug("Leaving refusals().");
}

async function test() {
  log.debug("Entering test().");
  OP = await P.partner(K, { sub: "fsa-person", route: bskyRoute });
  op = OP.op;
  BSKY = new URL(OP.base).origin + "/bsky";
  try {
    SP = await K.realm("fsa", "development", {
      "federation.outboundAllowHttp": "true",
      "federation.outboundSkipTlsVerification": "true",
      "federation.consumerProviders": "true",
      "federation.atprotoPlcDirectory": BSKY + "/plc",
      "keys.postQuantumSigning": "true" });
    for (const c of CASES) {
      await fapiCase(c);
    }
    for (const c of CASES) {
      await blueskyCase(c);
    }
    await refusals();
  } finally {
    OP.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 38);
