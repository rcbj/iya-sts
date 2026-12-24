// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: sts_wallet_risk.js
//
// ===========================================================================
// THE RISK OF A SIGN-IN WITH A WALLET, OVER THE WIRE (#62, #667; #444 D12).
//
// A sign-in by a self-issued ID Token is assessed before its session starts,
// and the policy decides on it. In a development realm whose scoring calls
// any score MEDIUM, for a person with password sign-ins behind them:
//
//   1. a level that is only OBSERVED signs in;
//   2. MEDIUM, enforced, asks for a second factor, and somebody holding none
//      is refused (STS-RISK-0018) rather than offered one to set up;
//   3. HIGH is refused whatever they hold (STS-RISK-0016);
//   4. neither refusal left a session behind.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_wallet_risk");
const authnSignin = require("./authn_signin.js");
const walletSignin = require("./wallet_signin.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const APP = "swr-app-" + K.STAMP;
const BACK = "https://swr-" + K.STAMP + ".example.test/cb";
const PERSON = "swr-person";
const PASSWORD = "Swr-Passw0rd!-" + K.rand(3);
let R = null;

// The key that answers, and the subject it is: its RFC 7638 thumbprint.
const pair = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const exported = pair.publicKey.export({ format: "jwk" });
const JWK = { crv: "P-256", kty: "EC", x: exported.x, y: exported.y };
const SUBJECT = nodeCrypto.createHash("sha256").update(JSON.stringify(JWK))
  .digest("base64url");

function authorize(more) {
  log.debug("Entering authorize().");
  log.debug("Leaving authorize().");
  return K.rb(R) + "/oauth2/authorize?" + new URLSearchParams(Object.assign({
    client_id: APP, response_type: "code", redirect_uri: BACK,
    scope: "openid", state: "s", nonce: K.rand(8),
    code_challenge: K.pkce().challenge, code_challenge_method: "S256" },
  more || {})).toString();
}

// A browser's jar as `wallet_signin.js` takes one.
function walletJar(b) {
  log.debug("Entering walletJar().");
  log.debug("Leaving walletJar().");
  return {
    header: function header() {
      log.debug("Entering header().");
      log.debug("Leaving header().");
      return Object.keys(b.jar).map(function (name) {
        return name + "=" + b.jar[name];
      }).join("; ");
    },
    take: function take(response) {
      log.debug("Entering take().");
      const set = response.headers.getSetCookie();
      set.forEach(function (line) {
        const text = line.split(";")[0];
        const at = text.indexOf("=");
        const value = text.slice(at + 1).trim();
        if (/Max-Age=0/i.test(line) || value === "") {
          delete b.jar[text.slice(0, at).trim()];
        } else {
          b.jar[text.slice(0, at).trim()] = value;
        }
      });
      log.debug("Leaving take().");
      return set;
    }
  };
}

function idToken(request) {
  log.debug("Entering idToken().");
  const now = Math.floor(Date.now() / 1000);
  const part = function (value) {
    log.debug("Entering part().");
    log.debug("Leaving part().");
    return Buffer.from(JSON.stringify(value)).toString("base64url");
  };
  const input = part({ alg: "ES256", typ: "JWT" }) + "." +
    part({ iss: SUBJECT, sub: SUBJECT, aud: request.client_id,
           nonce: request.nonce, iat: now, exp: now + 300, sub_jwk: JWK });
  log.debug("Leaving idToken().");
  return input + "." + nodeCrypto.sign("sha256", Buffer.from(input),
    { key: pair.privateKey, dsaEncoding: "ieee-p1363" })
    .toString("base64url");
}

// The browser signs in with the wallet: the answer it is given.
async function byWallet(b) {
  log.debug("Entering byWallet().");
  const first = await b.go(authorize());
  assert.ok(K.toSignIn(first), K.shown(first));
  const authn = decodeURIComponent((/[?&#]authn=([^&#]+)/
    .exec(first.location) || [])[1] || "");
  const who = walletJar(b);
  const s = await walletSignin.start(K.rb(R), who, { authn: authn,
                                                     siop: "1" });
  assert.ok(s.requestUri, "no request: " + s.door.status + " " +
            String(s.door.text).slice(0, 300));
  const signed = await K.send(s.requestUri);
  const request = JSON.parse(Buffer.from(String(signed.text).split(".")[1],
                                         "base64url").toString("utf8"));
  const answered = await fetch(request.response_uri, { method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(walletSignin.answerForm(request, {
      state: request.state, id_token: idToken(request) })).toString() });
  const text = await answered.text();
  assert.strictEqual(answered.status, HttpStatus.OK, text.slice(0, 300));
  const got = await walletSignin.collect(K.rb(R), who,
                                         JSON.parse(text).redirect_uri);
  log.debug("Leaving byWallet(). " + got.status);
  return got;
}

async function signedIn(b) {
  log.debug("Entering signedIn().");
  const r = await b.go(authorize({ prompt: "none" }));
  const back = K.answerAt(r, BACK);
  assert.ok(back, K.shown(r));
  log.debug("Leaving signedIn().");
  return !!back.get("code");
}

async function setUp() {
  log.debug("Entering setUp().");
  R = await K.realm("swr", "development");
  await K.person(R, PERSON, PASSWORD);
  await K.app(R, APP, { oauthClientId: [APP], oauthRedirectUri: [BACK],
    oauthGrantType: ["authorization_code"], oauthAllowedScope: ["openid"],
    oauthTokenEndpointAuthMethod: "none" });
  await K.ok(K.rb(R) + "/admin-api/users/enrol-self-issued-subject",
             { user: PERSON, subject: SUBJECT }, "enrolled the key");
  for (const [key, value] of [["oid4vp.signIn", true],
                              ["oid4vp.signInSelfIssued", true],
                              ["risk.assessSignIns", true],
                              ["risk.mediumScorePercent", 1],
                              ["risk.highScorePercent", 1000000],
                              ["risk.minimumHistory", 1]]) {
    await K.set(R, key, value);
  }
  // Sign-ins of history, so that the next is scored.
  for (let i = 0; i < 2; i += 1) {
    const b = K.browser();
    const first = await b.go(authorize());
    await authnSignin.signInWithJar(K.rb(R), K.base + first.location,
      { action: "login", username: PERSON, password: PASSWORD }, b.jar);
    await K.sleep(800);
  }
  log.debug("Leaving setUp().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  const observed = K.browser();
  const plain = await byWallet(observed);
  const wasIn = await signedIn(observed);
  K.check("1. a wallet's sign-in at MEDIUM, only observed, signs the person " +
          "in", function () {
    assert.strictEqual(plain.status, HttpStatus.SEE_OTHER,
                       String(plain.text).slice(0, 300));
    assert.ok(wasIn);
  });
  await K.set(R, "risk.enforceInDevelopment", true);
  const medium = K.browser();
  const asked = await K.coded(R, "STS-RISK-0018", function () {
    return byWallet(medium);
  });
  K.check("2. enforced, it asks for a second factor, and who holds none is " +
          "refused 403 (STS-RISK-0018), offered none to set up", function () {
    assert.strictEqual(asked.answer.status, HttpStatus.FORBIDDEN,
                       String(asked.answer.text).slice(0, 300));
    assert.ok(asked.rose >= 1);
  });
  await K.set(R, "risk.highScorePercent", 1);
  const high = K.browser();
  const refused = await K.coded(R, "STS-RISK-0016", function () {
    return byWallet(high);
  });
  K.check("3. at HIGH it is refused 403 (STS-RISK-0016)", function () {
    assert.strictEqual(refused.answer.status, HttpStatus.FORBIDDEN,
                       String(refused.answer.text).slice(0, 300));
    assert.ok(refused.rose >= 1);
  });
  const left = [await signedIn(medium), await signedIn(high)];
  K.check("4. neither refusal left a session behind", function () {
    assert.deepStrictEqual(left, [false, false]);
  });
  log.debug("Leaving test().");
}

K.main(test, 4);
