// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: sts_certificate_risk.js
//
// ===========================================================================
// THE RISK OF A SIGN-IN WITH A CLIENT CERTIFICATE, OVER THE WIRE (#62; #444
// D12).
//
// A certificate continued with at the sign-in screen is assessed before its
// session starts, and the policy decides on it. In a development realm whose
// scoring calls any score MEDIUM, for a person with password sign-ins behind
// them who holds no second factor:
//
//   1. a level that is only OBSERVED signs in, and the assessment names the
//      session it was decided for;
//   2. MEDIUM, enforced, asks for the password as the second factor, and
//      starts no session on the certificate alone;
//   3. HIGH is refused (STS-RISK-0016), and no code is sent;
//   4. neither left a session behind.
//
// And at `GET /tls/sign-in`:
//
//   5. the session it starts is assessed too.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const https = require("https");
const path = require("path");
const K = require("./oauth_wire_kit.js").kit("sts_certificate_risk");
const authnSignin = require("./authn_signin.js");
const est = require("./est_client.js");
const HttpStatus = require('../../common/http_status');

const REPO = process.env.MOCK_STS_DIR || path.join(__dirname, "..", "..");
const x509 = require(path.join(REPO, "common", "crypto_impl", "x509.js"));
const keys = require(path.join(REPO, "common", "crypto_impl",
                               "key_material.js"));

const log = K.log;
const APP = "scr-app-" + K.STAMP;
const BACK = "https://scr-" + K.STAMP + ".example.test/cb";
const PERSON = "scr-person";
const PASSWORD = "Scr-Passw0rd!-" + K.rand(3);
let R = null;
let TLS = null;

function authorize(more) {
  log.debug("Entering authorize().");
  log.debug("Leaving authorize().");
  return K.rb(R) + "/oauth2/authorize?" + new URLSearchParams(Object.assign({
    client_id: APP, response_type: "code", redirect_uri: BACK,
    scope: "openid", state: "s", nonce: K.rand(8),
    code_challenge: K.pkce().challenge, code_challenge_method: "S256" },
  more || {})).toString();
}

// A TLS client certificate for the person, enrolled over EST, with the chain
// the realm publishes: the leaf alone does not verify at the handshake.
async function enrol() {
  log.debug("Entering enrol().");
  const door = K.rb(R) + "/.well-known/est/tls-client/";
  const pair = await keys.generateKeyPair("ec-p256");
  const csr = await x509.certificationRequest({ subject: "CN=" + PERSON,
    publicKeyPem: pair.publicPem, privateKeyPem: pair.privatePem });
  const r = await est.send({ method: "POST", url: door + "simpleenroll",
    headers: { "Content-Type": "application/pkcs10" },
    body: est.requestBody(csr.der), basic: [PERSON, PASSWORD] });
  assert.strictEqual(r.status, HttpStatus.OK, "EST enrolment: " + r.status +
                     " " + String(r.body).slice(0, 200));
  const leaf = est.parseCertsOnly(est.base64Body(r.body)).certificates[0];
  const ca = await est.send({ method: "GET", url: door + "cacerts" });
  const chain = est.parseCertsOnly(est.base64Body(ca.body)).certificates;
  log.debug("Leaving enrol().");
  return { cert: leaf + chain.join(""), key: pair.privatePem };
}

// One request on a connection of its own that presents the certificate. The
// cookies of `jar` are sent, and what is set is kept in it.
function presenting(method, url, jar, headers) {
  log.debug("Entering presenting(). " + method);
  const u = new URL(url);
  const cookie = Object.keys(jar).map(function (name) {
    return name + "=" + jar[name];
  }).join("; ");
  const sent = Object.assign({ accept: "application/json" }, headers || {});
  if (cookie) {
    sent.cookie = cookie;
  }
  const body = method === "POST" ? "{}" : "";
  if (body) {
    sent["content-type"] = "application/json";
    sent["content-length"] = body.length;
  }
  log.debug("Leaving presenting().");
  return new Promise(function (resolve, reject) {
    const req = https.request({ host: u.hostname, port: u.port,
      path: u.pathname + u.search, method: method, headers: sent,
      agent: false, cert: TLS.cert, key: TLS.key }, function (res) {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", function (chunk) {
        text += chunk;
      });
      res.on("end", function () {
        [].concat(res.headers["set-cookie"] || []).forEach(function (line) {
          const pair = line.split(";")[0];
          const at = pair.indexOf("=");
          if (/Max-Age=0/i.test(line) || pair.length === at + 1) {
            delete jar[pair.slice(0, at)];
          } else {
            jar[pair.slice(0, at)] = pair.slice(at + 1);
          }
        });
        let json = null;
        try {
          json = JSON.parse(text);
        } catch (e) {
          log.debug("Caught in presenting(): " + ((e && e.message) || e));
          // A page: the caller reads `text`.
          json = null;
        }
        resolve({ status: res.statusCode, text: text, json: json });
      });
    });
    req.on("error", reject);
    req.end(body || undefined);
  });
}

// The browser continues with the certificate at the screen.
async function byCertificate(b) {
  log.debug("Entering byCertificate().");
  const first = await b.go(authorize());
  assert.ok(K.toSignIn(first), K.shown(first));
  const at = new URL(first.location, K.base).toString();
  const door = K.rb(R) + "/authn-api/pending/" +
    encodeURIComponent(authnSignin.pendingIdOf(at));
  await presenting("GET", at, b.jar);
  const view = await presenting("GET", door, b.jar);
  assert.ok(view.json && view.json.view && view.json.view.certificate,
            "no certificate was offered: " + view.text.slice(0, 300));
  const acted = await presenting("POST", door + "/certificate", b.jar,
    { origin: new URL(K.base).origin, "x-csrf-token": view.json.csrf });
  log.debug("Leaving byCertificate(). " + acted.status);
  return acted;
}

async function signedIn(b) {
  log.debug("Entering signedIn().");
  const r = await b.go(authorize({ prompt: "none" }));
  const back = K.answerAt(r, BACK);
  assert.ok(back, K.shown(r));
  log.debug("Leaving signedIn().");
  return !!back.get("code");
}

// The sign-ins assessed. The realm is this job's alone, and so is everybody
// in it; a live session whose TLS client changed is assessed as well, which
// a browser driven through two clients meets, and is not counted.
async function assessments() {
  log.debug("Entering assessments().");
  const r = await K.send(K.rb(R) + "/admin-api/risk?per=500");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving assessments().");
  return r.json.assessments.rows.filter(function (row) {
    return row.phase === "user";
  });
}

// The assessments once there are more than `before`: one made after a
// session started is written after the answer.
async function assessedAfter(before) {
  log.debug("Entering assessedAfter(). " + before);
  let rows = await assessments();
  for (let i = 0; i < 20 && rows.length <= before; i += 1) {
    await K.sleep(150);
    rows = await assessments();
  }
  log.debug("Leaving assessedAfter(). " + rows.length);
  return rows;
}

async function setUp() {
  log.debug("Entering setUp().");
  R = await K.realm("scr", "development");
  await K.ok(K.rb(R) + "/admin-api/pki/build", { organisation: "Scr" },
             "built the CA");
  await K.person(R, PERSON, PASSWORD);
  await K.app(R, APP, { oauthClientId: [APP], oauthRedirectUri: [BACK],
    oauthGrantType: ["authorization_code"], oauthAllowedScope: ["openid"],
    oauthTokenEndpointAuthMethod: "none" });
  for (const [key, value] of [["risk.assessSignIns", true],
                              ["risk.mediumScorePercent", 1],
                              ["risk.highScorePercent", 1000000],
                              ["risk.minimumHistory", 1]]) {
    await K.set(R, key, value);
  }
  TLS = await enrol();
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
  const history = (await assessments()).length;
  const observed = K.browser();
  const plain = await byCertificate(observed);
  const wasIn = await signedIn(observed);
  const rows = await assessedAfter(history);
  K.check("1. a certificate's sign-in at MEDIUM, only observed, signs the " +
          "person in, and is assessed", function () {
    assert.strictEqual(plain.status, HttpStatus.OK, plain.text.slice(0, 300));
    assert.ok(wasIn);
    assert.strictEqual(rows.length, history + 1, JSON.stringify(rows));
  });
  await K.set(R, "risk.enforceInDevelopment", true);
  const medium = K.browser();
  const asked = await byCertificate(medium);
  const afterMedium = await signedIn(medium);
  K.check("2. at MEDIUM, enforced, the password is asked for as the second " +
          "factor, and the certificate alone starts no session", function () {
    const said = asked.text.slice(0, 300);
    assert.strictEqual(asked.status, HttpStatus.OK, said);
    assert.strictEqual(asked.json.next, "mfa", said);
    assert.strictEqual(asked.json.step, "password", said);
    assert.ok(!afterMedium, said);
  });
  await K.set(R, "risk.highScorePercent", 1);
  const high = K.browser();
  const refused = await K.coded(R, "STS-RISK-0016", function () {
    return byCertificate(high);
  });
  K.check("3. at HIGH it is refused (STS-RISK-0016), and no code is sent",
          function () {
    assert.strictEqual(refused.answer.status, HttpStatus.BAD_REQUEST,
                       refused.answer.text.slice(0, 300));
    assert.ok(refused.rose >= 1);
    assert.ok(!/STS-[A-Z0-9]+-\d{4}/.test(refused.answer.text));
  });
  const afterHigh = await signedIn(high);
  K.check("4. nor did the one refused leave a session behind", function () {
    assert.ok(!afterHigh);
  });
  await K.set(R, "risk.highScorePercent", 1000000);
  await K.set(R, "risk.enforceInDevelopment", false);
  const before = (await assessments()).length;
  const direct = await presenting("GET", K.rb(R) + "/tls/sign-in", {});
  const now = await assessedAfter(before);
  K.check("5. the session GET /tls/sign-in starts is assessed too",
          function () {
    assert.ok(direct.json && direct.json.signedIn, direct.text.slice(0, 300));
    assert.strictEqual(now.length, before + 1, JSON.stringify(now));
  });
  log.debug("Leaving test().");
}

K.main(test, 5);
