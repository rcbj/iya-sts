// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_did_holder_binding.js
//
// ---------------------------------------------------------------------------
// CREDENTIALS BOUND TO A DID, AT ISSUANCE AND AT PRESENTATION, OVER HTTP.
//
// D12 (#444): what of `tests/oid4vci_did_binding.js` and `tests/did_claim.js`
// can be seen from outside, which `sts_did_claim.js` does not ask already.
// In a throwaway realm:
//
//   1. A CONFIGURATION BOUND TO A KEY (the default): its metadata names no
//      DID method for a key-bound format, a proof naming a did:jwk or a
//      did:key (Ed25519, P-256) by `kid` binds to that key, and each `kid`
//      that names no key a proof may use is refused `invalid_proof`: no
//      fragment, not a DID, another DID method, a did:web, a method the
//      document does not have, one with no `authentication`, another
//      wallet's key;
//   2. A CONFIGURATION BOUND TO THE PERSON'S DID: a name the issuer does not
//      offer is refused on Save; `dc+sd-jwt`, `jwt_vc_json` and `ldp_vc`
//      name the proved did:jwk or did:key; a batch's copies name the one
//      DID; another person's proved DID is refused;
//   3. THE SIGN-IN: a DID-bound credential signs its holder in with
//      OpenID4VP, in `dc+sd-jwt` and `jwt_vc_json`, and one presented with
//      another key signs nobody in; what the first disclosed is kept as an
//      identity verification;
//   4. WHOM IT IS ISSUED TO: a deferred issuance is asked again at
//      collection, so a DID removed while it waited is refused there and one
//      still proved is issued; an access token this realm did not sign names
//      nobody; a disabled account is issued nothing;
//   5. THE did CLAIM'S SETTING: off, nothing is released to a person and a
//      client for whom all else holds and discovery is silent; on, both are;
//      and a claim an administrator configured under that name releases
//      nothing, in the ID Token or at UserInfo.
//
// THE WALLET IS INDEPENDENT: its keys, JWS and DIDs are node's own `crypto`.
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
const portal = require("./portal_signin.js");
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
var log = bunyan.createLogger({ name: "sts_did_holder_binding",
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
const REALM = ("didb-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                             .slice(0, 31);
const base = root + "/realm/" + REALM;
const api = base + "/admin-api";
const HOLDER = names.usernameFor("didb-holder");
const OTHER = names.usernameFor("didb-other");
const PASSWORD = "Didb-" + crypto.randomBytes(9).toString("base64url") +
                 "-Aa1!";

const RP = "sts-did-binding-rp";
const RP_REDIRECT = "https://rp.sts-did-binding.example.test/cb";
const SECRET = "did-binding-" + crypto.randomBytes(18).toString("base64url");
const WALLET = "sts-did-binding-wallet";
const WALLET_REDIRECT = "https://wallet.sts-did-binding.example.test/cb";

const SD_JWT = "IdentityCredential";
const JWT_VC = "IdentityCredentialJwtVcJson";
const LDP_VC = "IdentityCredentialLdpVc";
const PRE_AUTH = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

// Enough checks that a section which stopped running is noticed.
const FLOOR = 24;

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

// A wallet key: P-256, its public JWK, and the did:jwk it is (did:jwk's
// method: the base64url of the JWK's JSON), whose one method is `#0`.
function didJwkKey() {
  log.debug("Entering didJwkKey().");
  const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const j = pair.publicKey.export({ format: "jwk" });
  const jwk = { kty: "EC", crv: "P-256", x: j.x, y: j.y };
  const did = "did:jwk:" + Buffer.from(JSON.stringify(jwk))
    .toString("base64url");
  log.debug("Leaving didJwkKey().");
  return { privateKey: pair.privateKey, jwk: jwk, did: did,
           kid: did + "#0" };
}

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function base58(bytes) {
  log.debug("Entering base58().");
  let n = BigInt("0x" + bytes.toString("hex"));
  let out = "";
  while (n > 0n) {
    out = BASE58[Number(n % 58n)] + out;
    n = n / 58n;
  }
  log.debug("Leaving base58().");
  return out;
}

// The did:key of a public JWK: its multicodec prefix and the raw key, or the
// compressed point.
function didKeyOf(jwk) {
  log.debug("Entering didKeyOf().");
  const x = Buffer.from(jwk.x, "base64url");
  const bytes = jwk.kty === "OKP"
    ? Buffer.concat([Buffer.from([0xed, 0x01]), x])
    : Buffer.concat([Buffer.from([0x80, 0x24,
        2 + (Buffer.from(jwk.y, "base64url")[31] & 1)]), x]);
  log.debug("Leaving didKeyOf().");
  return "did:key:z" + base58(bytes);
}

// A wallet key whose DID is a did:key; `curve` is Ed25519 or P-256.
function didKeyKey(curve) {
  log.debug("Entering didKeyKey(). " + curve);
  const edwards = curve === "Ed25519";
  const pair = edwards ? crypto.generateKeyPairSync("ed25519")
    : crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const j = pair.publicKey.export({ format: "jwk" });
  const jwk = edwards ? { kty: "OKP", crv: "Ed25519", x: j.x }
    : { kty: "EC", crv: "P-256", x: j.x, y: j.y };
  const did = didKeyOf(jwk);
  log.debug("Leaving didKeyKey().");
  return { privateKey: pair.privateKey, jwk: jwk, did: did,
           kid: did + "#" + did.slice("did:key:".length) };
}

// A compact JWS, ES256 or EdDSA by the key's kind.
function signed(header, payload, key) {
  log.debug("Entering signed().");
  const edwards = key.jwk.kty === "OKP";
  const full = Object.assign({ alg: edwards ? "EdDSA" : "ES256" }, header);
  const input = Buffer.from(JSON.stringify(full)).toString("base64url") +
    "." + Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = edwards
    ? crypto.sign(null, Buffer.from(input), key.privateKey)
    : crypto.sign("sha256", Buffer.from(input),
                  { key: key.privateKey, dsaEncoding: "ieee-p1363" });
  log.debug("Leaving signed().");
  return input + "." + signature.toString("base64url");
}

// A self-issued ID Token for a DID subject (SIOPv2 section 11): iss and sub
// the DID, the method named by `kid`, no sub_jwk.
function selfIssued(key, aud, nonce) {
  log.debug("Entering selfIssued().");
  const now = Math.floor(Date.now() / 1000);
  log.debug("Leaving selfIssued().");
  return signed({ typ: "JWT", kid: key.kid },
                { iss: key.did, sub: key.did, aud: aud, nonce: nonce,
                  iat: now, exp: now + 300 }, key);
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

function basic(clientId) {
  log.debug("Entering basic().");
  log.debug("Leaving basic().");
  return "Basic " + Buffer.from(encodeURIComponent(clientId) + ":" +
                                encodeURIComponent(SECRET)).toString("base64");
}

function pkce() {
  log.debug("Entering pkce().");
  const verifier = crypto.randomBytes(32).toString("base64url");
  log.debug("Leaving pkce().");
  return { verifier: verifier,
           challenge: crypto.createHash("sha256").update(verifier)
             .digest("base64url") };
}

// An authorization request for a confidential relying party on the session
// `cookie` holds, the consent screen answered Allow, and the code redeemed.
// Answers { landed, error, tokens, idClaims }.
async function signInTo(clientId, scope, cookie, extra) {
  log.debug("Entering signInTo(). " + clientId + " " + scope);
  const pair = pkce();
  const r = await hop(null, "GET", base + "/oauth2/authorize?" +
    new URLSearchParams(Object.assign({
      response_type: "code", client_id: clientId, redirect_uri: RP_REDIRECT,
      scope: scope, state: "s-" + crypto.randomBytes(6).toString("hex"),
      nonce: "n-" + crypto.randomBytes(6).toString("hex"),
      code_challenge: pair.challenge, code_challenge_method: "S256" },
                        extra || {})).toString(),
    { headers: { cookie: cookie } });
  const settled = await consentScreen.settleAuthorization({
    base: base, location: r.location, cookie: cookie });
  const landed = settled.location || r.location || "";
  const at = landed ? new URL(landed) : null;
  const code = at ? at.searchParams.get("code") : null;
  const error = at ? at.searchParams.get("error") : null;
  const tokens = code ? await hop(null, "POST", base + "/oauth2/token", {
    headers: { authorization: basic(clientId) },
    form: { grant_type: "authorization_code", code: code,
            redirect_uri: RP_REDIRECT, code_verifier: pair.verifier } })
    : null;
  const idToken = tokens && tokens.json && tokens.json.id_token;
  log.debug("Leaving signInTo(). code=" + !!code + " error=" + error);
  return { landed: landed, error: error, tokens: tokens,
           idClaims: idToken ? payloadOf(idToken) : null,
           accessToken: tokens && tokens.json && tokens.json.access_token };
}

// The person proves `key`'s did:jwk with their wallet, from the browser
// `who`, which holds their session (oid4vc/CLAUDE.md, 3ba).
async function enrolByProof(who, key) {
  log.debug("Entering enrolByProof().");
  const door = (await walletSignin.start(base, who,
                                         { siop: "1", enrol: "1" })).door;
  assert.strictEqual(door.status, HttpStatus.SEE_OTHER,
                     "the enrolment did not start: " +
                     door.status + " " + String(door.text).slice(0, 300));
  const state = walletSignin.fromWaitUrl(door.location).state;
  const waiting = await walletSignin.view(base, who, state);
  const view = (waiting.json && waiting.json.view) || {};
  const requestUri = view.sameDevice ?
    new URL(view.sameDevice).searchParams.get("request_uri") : "";
  assert.ok(requestUri, "no request_uri on the wait page: " +
            String(waiting.text).slice(0, 300));
  const ro = await hop(null, "GET", requestUri);
  const request = payloadOf(ro.text);
  const answered = await hop(null, "POST", request.response_uri, {
    form: walletSignin.answerForm(request, {
      state: request.state,
      id_token: selfIssued(key, request.client_id, request.nonce) }) });
  assert.strictEqual(answered.status, HttpStatus.OK, "the wallet's answer: " +
                     answered.text.slice(0, 300));
  const collected = await walletSignin.collect(base, who,
                                               answered.json.redirect_uri);
  log.debug("Leaving enrolByProof(). " + collected.status);
  return collected;
}

async function issuerMetadata() {
  log.debug("Entering issuerMetadata().");
  const r = await hop(null, "GET",
                      base + "/.well-known/openid-credential-issuer");
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug("Leaving issuerMetadata().");
  return r.json;
}

async function setting(key, value) {
  log.debug("Entering setting(). " + key);
  await ok(api + "/config/set", { key: key, value: value },
           "set " + key + " in the realm");
  log.debug("Leaving setting().");
}

// A Credential Request with one `jwt` proof per header in `hows`, each naming
// its key by `kid` or `jwk` and signed by `key`.
async function requestCredentials(meta, configId, accessToken, key, hows) {
  log.debug("Entering requestCredentials(). " + configId);
  const nonce = await hop(null, "POST", meta.nonce_endpoint, { form: {} });
  const proofs = hows.map(function (how) {
    return signed(Object.assign({ typ: "openid4vci-proof+jwt" }, how),
                  { iss: WALLET, aud: meta.credential_issuer,
                    iat: Math.floor(Date.now() / 1000),
                    nonce: nonce.json && nonce.json.c_nonce }, key);
  });
  const r = await hop(null, "POST", meta.credential_endpoint, {
    headers: { authorization: "Bearer " + accessToken },
    json: { credential_configuration_id: configId,
            proofs: { jwt: proofs } } });
  const credentials = ((r.json && r.json.credentials) || [])
    .map(function (one) {
      return one.credential;
    });
  log.debug("Leaving requestCredentials(). " + r.status);
  return { status: r.status, json: r.json, text: r.text,
           credentials: credentials, credential: credentials[0] || null };
}

// Refused for whom it is about, or because the token is no token here.
function refusedPerson(r) {
  log.debug("Entering refusedPerson().");
  log.debug("Leaving refusedPerson().");
  return r.status >= HttpStatus.BAD_REQUEST &&
         r.status < HttpStatus.INTERNAL_SERVER_ERROR && r.json &&
         ["credential_request_denied", "invalid_token"]
           .indexOf(r.json.error) >= 0 && !r.credential;
}

function refusedProof(r) {
  log.debug("Entering refusedProof().");
  log.debug("Leaving refusedProof().");
  return r.status === HttpStatus.BAD_REQUEST && r.json &&
         r.json.error === "invalid_proof" && !r.credential;
}

function sdPayload(credential) {
  log.debug("Entering sdPayload().");
  log.debug("Leaving sdPayload().");
  return payloadOf(String(credential).split("~")[0]);
}

// With every Disclosure the credential was issued with.
function presentSdJwt(credential, key, nonce, aud) {
  log.debug("Entering presentSdJwt().");
  const withoutKb = String(credential).split("~").filter(Boolean)
    .join("~") + "~";
  log.debug("Leaving presentSdJwt().");
  return withoutKb + signed({ typ: "kb+jwt" },
    { iat: Math.floor(Date.now() / 1000), nonce: nonce, aud: aud,
      sd_hash: crypto.createHash("sha256").update(withoutKb)
        .digest("base64url") }, key);
}

function presentJwtVc(credential, key, nonce, aud) {
  log.debug("Entering presentJwtVc().");
  log.debug("Leaving presentJwtVc().");
  return signed({ typ: "JWT", kid: key.kid },
    { iss: key.did, aud: aud, nonce: nonce,
      iat: Math.floor(Date.now() / 1000),
      vp: { "@context": ["https://www.w3.org/2018/credentials/v1"],
            type: ["VerifiablePresentation"],
            verifiableCredential: [credential] } }, key);
}

// An authorization request answered from the sign-in screen with one
// presentation. Answers { answered, collected, code }.
async function walletSignIn(format, credential, key) {
  log.debug("Entering walletSignIn(). " + format);
  const who = jar();
  const pair = pkce();
  const authorized = await hop(who, "GET", base + "/oauth2/authorize?" +
    new URLSearchParams({ response_type: "code", client_id: RP,
      redirect_uri: RP_REDIRECT, scope: "openid",
      state: "s-" + crypto.randomBytes(6).toString("hex"),
      code_challenge: pair.challenge,
      code_challenge_method: "S256" }).toString());
  // The step id is in the query in development and in the fragment in
  // product (`mode.hidesStepIds()`), so it is read from either.
  const authnId = decodeURIComponent((/[?&#]authn=([^&#]+)/
    .exec(String(authorized.location || "")) || [])[1] || "");
  await hop(who, "GET", authorized.location);
  const started = await walletSignin.start(base, who, { authn: authnId });
  assert.ok(started.requestUri, "the wallet sign-in did not start: " +
            started.door.status + " " +
            String(started.door.text).slice(0, 300));
  const request = payloadOf((await hop(null, "GET", started.requestUri))
    .text);
  const query = request.dcql_query.credentials.find(function (one) {
    return one.format === format;
  });
  assert.ok(query, "the request does not ask for " + format + ": " +
            JSON.stringify(request.dcql_query).slice(0, 400));
  const make = format === "dc+sd-jwt" ? presentSdJwt : presentJwtVc;
  const token = {};
  token[query.id] = [make(credential, key, request.nonce,
                          request.client_id)];
  const answered = await hop(null, "POST", request.response_uri, {
    form: walletSignin.answerForm(request, { state: request.state,
      vp_token: JSON.stringify(token) }) });
  const back = answered.json && answered.json.redirect_uri;
  const collected = await walletSignin.collect(base, who,
                                               back || started.door.location);
  let at = collected.status === HttpStatus.SEE_OTHER ? collected.location
    : "";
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
    headers: { authorization: basic(RP) },
    form: { grant_type: "authorization_code", code: code,
            redirect_uri: RP_REDIRECT, code_verifier: pair.verifier } })
    : null;
  const idToken = tokens && tokens.json && tokens.json.id_token;
  log.debug("Leaving walletSignIn(). " + collected.status);
  return { answered: answered, collected: collected,
           sub: idToken ? payloadOf(idToken).sub : "" };
}

// A person of the realm signed in at the wallet's own request: the browser
// and an access token for the three credential scopes.
async function walletToken(username, scopes) {
  log.debug("Entering walletToken().");
  const got = await registry.authorizationCode(base, {
    clientId: WALLET, redirectUri: WALLET_REDIRECT, username: username,
    password: PASSWORD, scope: scopes.join(" ") });
  const tokens = await hop(null, "POST", base + "/oauth2/token", {
    form: { grant_type: "authorization_code", code: got.code,
            redirect_uri: WALLET_REDIRECT, client_id: WALLET,
            code_verifier: got.verifier } });
  const token = tokens.json && tokens.json.access_token;
  assert.ok(token, "no wallet access token: " + tokens.text.slice(0, 300));
  log.debug("Leaving walletToken().");
  return { browser: jar(got.cookie), token: token,
           sub: payloadOf(token).sub };
}

async function discovery() {
  log.debug("Entering discovery().");
  const r = await hop(null, "GET", base + "/.well-known/openid-configuration");
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug("Leaving discovery().");
  return { scope: (r.json.scopes_supported || []).indexOf("did") >= 0,
           claim: (r.json.claims_supported || []).indexOf("did") >= 0 };
}

async function provision() {
  log.debug("Entering provision().");
  await ok(root + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "DID binding " + STAMP },
    "created the realm");
  // RISK SCORING (#62) is off for sts_admin_client_policies.js's reason.
  await setting("risk.assessSignIns", false);
  await setting("oid4vp.signIn", true);
  await setting("oid4vp.signInSelfIssued", true);
  await setting("oid4vp.signInFormats", "dc+sd-jwt,jwt_vc_json");
  const meta = await issuerMetadata();
  const configs = meta.credential_configurations_supported || {};
  const scopes = [SD_JWT, JWT_VC, LDP_VC].map(function (id) {
    assert.ok(configs[id] && configs[id].scope, "the issuer offers no " +
              id + ": " + Object.keys(configs).join(", "));
    return configs[id].scope;
  });
  await registry.provision(base, {
    identifier: RP, name: "DID binding relying party",
    protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: RP, oauthGrantType: ["authorization_code"],
              oauthClientSecret: SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_basic",
              oauthRedirectUri: [RP_REDIRECT], oauthResponseType: ["code"],
              oauthScope: ["openid", "did"],
              oauthAllowedScope: ["openid", "did"] },
    why: "the relying party sts_did_holder_binding.js signs in at"
  });
  await registry.provision(base, {
    identifier: WALLET, name: "DID binding wallet",
    protocols: ["oauth2", "oid4vci"],
    fields: { oauthClientId: WALLET, oauthGrantType: ["authorization_code"],
              oauthTokenEndpointAuthMethod: "none",
              oauthConfidential: "FALSE",
              oauthRedirectUri: [WALLET_REDIRECT],
              oauthResponseType: ["code"], oauthScope: scopes,
              oauthAllowedScope: scopes },
    why: "the wallet sts_did_holder_binding.js collects credentials with"
  });
  await registry.ensurePerson(base, HOLDER, PASSWORD);
  await registry.ensurePerson(base, OTHER, PASSWORD);
  log.debug("Leaving provision().");
  return { meta: meta, configs: configs, scopes: scopes };
}

function methodsOf(configs, id) {
  log.debug("Entering methodsOf(). " + id);
  log.debug("Leaving methodsOf().");
  return configs[id].cryptographic_binding_methods_supported;
}

async function keyBound(realm, holder) {
  log.debug("Entering keyBound().");
  log.info("=== 1. a configuration bound to a key ===");
  const meta = realm.meta;
  check("by default the JWT formats bind to a jwk and ldp_vc to a did:jwk",
        function () {
    assert.deepStrictEqual([SD_JWT, JWT_VC, LDP_VC].map(function (id) {
      return methodsOf(realm.configs, id);
    }), [["jwk"], ["jwk"], ["did:jwk"]]);
  });
  const key = didJwkKey();
  const accepted = [[SD_JWT, key], [JWT_VC, didKeyKey("Ed25519")],
                    [JWT_VC, didKeyKey("P-256")]];
  for (const one of accepted) {
    const got = await requestCredentials(meta, one[0], holder.token, one[1],
                                         [{ kid: one[1].kid }]);
    check(one[0] + " for a proof naming a " +
          one[1].did.split(":").slice(0, 2).join(":") + " (" +
          one[1].jwk.crv + ") by kid is bound to that key", function () {
      assert.strictEqual(got.status, HttpStatus.OK, got.text.slice(0, 400));
      const cnf = sdPayload(got.credential).cnf;
      assert.strictEqual(cnf.jwk.x, one[1].jwk.x, JSON.stringify(cnf));
      assert.strictEqual(cnf.kid, undefined);
    });
  }
  const forEncryption = "did:jwk:" + Buffer.from(JSON.stringify(
    Object.assign({}, key.jwk, { use: "enc" }))).toString("base64url") + "#0";
  const bad = [
    ["a DID with no fragment", { kid: key.did }],
    ["a kid that is no DID", { kid: "key-1" }],
    ["another DID method", { kid: "did:example:123#key-1" }],
    ["a did:web this realm did not publish",
     { kid: "did:web:wallet.example#key-1" }],
    ["a method the document does not have", { kid: key.did + "#1" }],
    ["a key for encryption alone", { kid: forEncryption }],
    ["another wallet's key", { kid: didJwkKey().kid }]
  ];
  const wrong = [];
  for (const one of bad) {
    const got = await requestCredentials(meta, SD_JWT, holder.token, key,
                                         [one[1]]);
    if (!refusedProof(got)) {
      wrong.push(one[0] + ": " + got.status + " " + got.text.slice(0, 200));
    }
  }
  check("a kid naming no key the proof may use is refused invalid_proof: " +
        bad.map(function (one) {
          return one[0];
        }).join(", "), function () {
    assert.deepStrictEqual(wrong, []);
  });
  log.debug("Leaving keyBound().");
}

async function didBound(realm, holder, other) {
  log.debug("Entering didBound().");
  log.info("=== 2. a configuration bound to the person's DID ===");
  const meta = realm.meta;
  const bound = [SD_JWT, JWT_VC, LDP_VC].join(",");
  await setting("oid4vci.didHolderBinding", bound);
  const unknown = await hop(null, "POST", api + "/config/set", { json: {
    key: "oid4vci.didHolderBinding", value: "NoSuchConfiguration" } });
  const configs = (await issuerMetadata())
    .credential_configurations_supported;
  check("a configuration the issuer does not offer is refused on Save, and " +
        "the three named say did:jwk and did:key with their proof types " +
        "unchanged", function () {
    assert.ok(unknown.status >= HttpStatus.BAD_REQUEST ||
              (unknown.json && unknown.json.ok === false),
              unknown.status + " " + unknown.text.slice(0, 300));
    [SD_JWT, JWT_VC, LDP_VC].forEach(function (id) {
      assert.deepStrictEqual(methodsOf(configs, id), ["did:jwk", "did:key"]);
      assert.deepStrictEqual(configs[id].proof_types_supported,
                             realm.configs[id].proof_types_supported);
    });
  });
  const jwkKey = didJwkKey();
  const keyKey = didKeyKey("Ed25519");
  const others = didJwkKey();
  const enrolled = [await enrolByProof(holder.browser, jwkKey),
                    await enrolByProof(holder.browser, keyKey),
                    await enrolByProof(other.browser, others)];
  check("a did:jwk and an Ed25519 did:key are proved with a wallet",
        function () {
    enrolled.forEach(function (one) {
      assert.strictEqual(one.status, HttpStatus.SEE_OTHER,
                         String(one.text).slice(0, 300));
    });
  });
  const sd = await requestCredentials(meta, SD_JWT, holder.token, jwkKey,
                                      [{ kid: jwkKey.kid }]);
  const vc = await requestCredentials(meta, JWT_VC, holder.token, keyKey,
                                      [{ kid: keyKey.kid }]);
  check("dc+sd-jwt names the did:jwk in cnf.kid and the person in sub",
        function () {
    assert.strictEqual(sd.status, HttpStatus.OK, sd.text.slice(0, 400));
    const held = sdPayload(sd.credential);
    assert.deepStrictEqual(held.cnf, { kid: jwkKey.kid });
    assert.strictEqual(held.sub, holder.sub);
  });
  check("jwt_vc_json names the did:key as sub, credentialSubject.id and " +
        "cnf.kid", function () {
    assert.strictEqual(vc.status, HttpStatus.OK, vc.text.slice(0, 400));
    const held = payloadOf(vc.credential);
    assert.strictEqual(held.sub, keyKey.did);
    assert.strictEqual(held.vc.credentialSubject.id, keyKey.did);
    assert.deepStrictEqual(held.cnf, { kid: keyKey.kid });
  });
  const linked = [];
  for (const key of [jwkKey, keyKey]) {
    linked.push(await requestCredentials(meta, LDP_VC, holder.token, key,
                                         [{ kid: key.kid }]));
  }
  check("ldp_vc names either DID as credentialSubject.id", function () {
    linked.forEach(function (one, at) {
      assert.strictEqual(one.status, HttpStatus.OK, one.text.slice(0, 400));
      assert.strictEqual(one.credential.credentialSubject.id,
                         [jwkKey, keyKey][at].did);
    });
  });
  const batch = await requestCredentials(meta, SD_JWT, holder.token, jwkKey,
    [{ kid: jwkKey.kid }, { kid: jwkKey.kid }]);
  check("a batch of two proofs by the one DID is two credentials bound to " +
        "it", function () {
    assert.strictEqual(batch.status, HttpStatus.OK, batch.text.slice(0, 400));
    assert.deepStrictEqual(batch.credentials.map(function (one) {
      return sdPayload(one).cnf.kid;
    }), [jwkKey.kid, jwkKey.kid]);
  });
  const stolen = await requestCredentials(meta, SD_JWT, holder.token, others,
                                          [{ kid: others.kid }]);
  check("a DID another person proved is refused", function () {
    assert.ok(refusedProof(stolen), stolen.status + " " +
              stolen.text.slice(0, 300));
  });
  log.debug("Leaving didBound().");
  return { jwkKey: jwkKey, keyKey: keyKey, others: others,
           sd: sd.credential, vc: vc.credential };
}

// A deferred issuance the holder starts from the offer they make on their
// portal, asked for with `key`'s DID. Answers { first, token, tx }.
async function deferred(meta, client, key) {
  log.debug("Entering deferred().");
  const made = await client.act("/portal/wallet",
                                { configuration: SD_JWT, mode: "deferred" });
  const offer = (made.json && made.json.offer) || {};
  const grant = ((offer.credentialOffer || {}).grants || {})[PRE_AUTH] || {};
  const form = { grant_type: PRE_AUTH,
                 "pre-authorized_code": grant["pre-authorized_code"] || "" };
  if (offer.txCode) {
    form.tx_code = offer.txCode;
  }
  const redeemed = await hop(null, "POST", base + "/oauth2/token",
                             { form: form });
  const token = redeemed.json && redeemed.json.access_token;
  assert.ok(token, "the deferred offer was not redeemed: " + made.status +
            " " + made.text.slice(0, 300) + " / " +
            redeemed.text.slice(0, 300));
  const first = await requestCredentials(meta, SD_JWT, token, key,
                                         [{ kid: key.kid }]);
  log.debug("Leaving deferred(). " + first.status);
  return { first: first, token: token,
           tx: first.json && first.json.transaction_id };
}

async function collect(meta, waiting) {
  log.debug("Entering collect().");
  const r = await hop(null, "POST", meta.deferred_credential_endpoint, {
    headers: { authorization: "Bearer " + waiting.token },
    json: { transaction_id: waiting.tx } });
  const one = ((r.json && r.json.credentials) || [])[0];
  log.debug("Leaving collect(). " + r.status);
  return { status: r.status, json: r.json, text: r.text,
           credential: one ? one.credential : null };
}

async function whom(realm, holder, other, held) {
  log.debug("Entering whom().");
  log.info("=== 4. whom a DID-bound credential is issued to ===");
  const meta = realm.meta;
  await setting("oid4vci.deferredReadyMs", 0);
  const late = didJwkKey();
  const proved = await enrolByProof(holder.browser, late);
  assert.strictEqual(proved.status, HttpStatus.SEE_OTHER,
                     String(proved.text).slice(0, 300));
  const client = await portal.signInToThePortal(base, HOLDER, null,
                                                { password: PASSWORD });
  const going = await deferred(meta, client, late);
  const staying = await deferred(meta, client, held.jwkKey);
  await ok(api + "/users/remove-self-issued-subject",
           { user: HOLDER, subject: late.did }, "removed the DID");
  const gone = await collect(meta, going);
  const kept = await collect(meta, staying);
  check("a deferred issuance whose DID was removed while it waited is " +
        "refused at collection", function () {
    assert.strictEqual(going.first.status, HttpStatus.ACCEPTED,
                       going.first.text.slice(0, 300));
    assert.ok(going.tx, going.first.text.slice(0, 300));
    assert.ok(refusedPerson(gone), gone.status + " " +
              gone.text.slice(0, 300));
  });
  check("one whose DID is still proved is issued, bound to it", function () {
    assert.strictEqual(kept.status, HttpStatus.OK, kept.text.slice(0, 300));
    assert.deepStrictEqual(sdPayload(kept.credential).cnf,
                           { kid: held.jwkKey.kid });
  });
  const real = payloadOf(holder.token);
  const forged = signed({ typ: "at+jwt", kid: "not-this-realms" },
    Object.assign({}, real, { jti: crypto.randomUUID() }), didJwkKey());
  const from = await requestCredentials(meta, SD_JWT, forged, held.jwkKey,
                                        [{ kid: held.jwkKey.kid }]);
  check("an access token this realm did not sign, naming the holder, is " +
        "issued nothing", function () {
    assert.ok(refusedPerson(from), from.status + " " +
              from.text.slice(0, 300));
  });
  const ask = function () {
    return requestCredentials(meta, SD_JWT, other.token, held.others,
                              [{ kid: held.others.kid }]);
  };
  const before = await ask();
  await ok(api + "/users/disable", { user: OTHER, reason: "did binding" },
           "disabled the account");
  const after = await ask();
  check("an account is issued a credential until it is disabled, and none " +
        "after", function () {
    assert.strictEqual(before.status, HttpStatus.OK,
                       before.text.slice(0, 300));
    assert.ok(refusedPerson(after), after.status + " " +
              after.text.slice(0, 300));
  });
  log.debug("Leaving whom().");
}

async function userInfo(token) {
  log.debug("Entering userInfo().");
  const r = await hop(null, "GET", base + "/oauth2/userinfo",
                      { headers: { authorization: "Bearer " + token } });
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug("Leaving userInfo().");
  return r.json;
}

async function presented(holder, held) {
  log.debug("Entering presented().");
  log.info("=== 3. signed in with a DID-bound credential ===");
  const cases = [["dc+sd-jwt", held.sd, held.jwkKey],
                 ["jwt_vc_json", held.vc, held.keyKey]];
  for (const one of cases) {
    const got = await walletSignIn(one[0], one[1], one[2]);
    check("a " + one[0] + " bound to a DID signs its holder in", function () {
      assert.strictEqual(got.sub, holder.sub, got.answered.status + " " +
        got.answered.text.slice(0, 300) + " / " + got.collected.status +
        " " + String(got.collected.text).slice(0, 300));
    });
  }
  const kept = await hop(null, "GET", api + "/users/verifications?user=" +
                         encodeURIComponent(HOLDER));
  check("the claims it disclosed are kept as an identity verification of " +
        "the person's", function () {
    assert.strictEqual(kept.status, HttpStatus.OK, kept.text.slice(0, 300));
    assert.ok(kept.text.indexOf("electronic_record") >= 0,
              kept.text.slice(0, 600));
  });
  const thief = await walletSignIn("dc+sd-jwt", held.sd, didJwkKey());
  check("presented with another key it signs nobody in", function () {
    assert.strictEqual(thief.sub, "");
    assert.notStrictEqual(thief.collected.status, HttpStatus.SEE_OTHER);
  });
  log.debug("Leaving presented().");
}

async function claim(holder, held) {
  log.debug("Entering claim().");
  log.info("=== 5. the did claim's setting ===");
  await ok(api + "/users/set-preferred-self-issued-subject",
           { user: HOLDER, subject: held.jwkKey.did },
           "preferred the person's proved DID");
  const cookie = holder.browser.header();
  const silent = await discovery();
  // A scope the server does not offer may be refused outright; the claim is
  // absent either way.
  const off = await signInTo(RP, "openid did", cookie);
  await setting("oauth2.didClaim", true);
  const offered = await discovery();
  const on = await signInTo(RP, "openid did", cookie);
  check("off, the did scope and claim are not advertised and no did is " +
        "released", function () {
    assert.deepStrictEqual(silent, { scope: false, claim: false });
    assert.ok(off.idClaims || off.error, "neither an ID Token nor an " +
              "error: " + off.landed);
    assert.strictEqual((off.idClaims || {}).did, undefined,
                       JSON.stringify(off.idClaims));
  });
  check("on, both are advertised and the DID an administrator preferred " +
        "for the person is released", function () {
    assert.deepStrictEqual(offered, { scope: true, claim: true });
    assert.strictEqual((on.idClaims || {}).did, held.jwkKey.did,
                       on.landed + " " + JSON.stringify(on.idClaims));
  });
  const typed = "did:example:typed-by-an-administrator";
  await ok(api + "/claims/add", { set: "id_token", name: "did",
                                  value: typed }, "configured the claim");
  await ok(api + "/userinfo-claims/add", { set: "userinfo", name: "did",
                                           value: typed },
           "configured the claim at UserInfo");
  const unasked = await signInTo(RP, "openid", cookie);
  const asked = await signInTo(RP, "openid did", cookie);
  const answers = [await userInfo(unasked.accessToken),
                   await userInfo(asked.accessToken)];
  check("a claim configured under that name is in no ID Token and no " +
        "UserInfo answer of a client that did not ask for the scope",
        function () {
    assert.ok(unasked.idClaims, unasked.landed);
    assert.strictEqual(unasked.idClaims.did, undefined);
    assert.strictEqual(answers[0].did, undefined);
  });
  check("and one that did is told the person's own DID", function () {
    assert.strictEqual((asked.idClaims || {}).did, held.jwkKey.did);
    assert.strictEqual(answers[1].did, held.jwkKey.did);
  });
  log.debug("Leaving claim().");
}

async function test() {
  log.debug("Entering test().");
  log.info("=== 0. a throwaway realm " + REALM + " ===");
  const realm = await provision();
  const holder = await walletToken(HOLDER, realm.scopes);
  const other = await walletToken(OTHER, realm.scopes);
  await keyBound(realm, holder);
  const held = await didBound(realm, holder, other);
  await presented(holder, held);
  await whom(realm, holder, other, held);
  await claim(holder, held);
  assert.ok(checks >= FLOOR, "only " + checks + " checks ran; a section " +
            "has stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

new Command()
  .description("Credentials bound to a DID at issuance and presentation, " +
    "and the did claim's setting (#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
